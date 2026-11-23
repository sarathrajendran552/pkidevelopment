mod api;
mod pki;
mod signing;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use clap::Parser;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use crate::{api::AppState, pki::token::TokenService, pki::file_keys::FileKeyService};

#[derive(Parser, Debug)]
#[command(
    name = "jsonsigner",
    version,
    about = "Local PKCS#11 JSON signing service for the Feitian ePass2003 / HYP2003 token",
    long_about = "Serves the signing popup and a small JSON API on 127.0.0.1:5050. \
                  The PIN is entered only on the signer origin. The caller receives only \
                  the signed envelope."
)]
struct Args {
    /// Address to listen on.
    #[arg(
        long,
        env = "JSONSIGNER_BIND",
        default_value = "127.0.0.1:5050",
        value_name = "ADDR"
    )]
    bind: String,

    /// Path to the vendor PKCS#11 module. Auto-discovered when omitted.
    #[arg(long, env = "QRSIGN_PKCS11_MODULE", value_name = "PATH")]
    module: Option<PathBuf>,

    /// PKCS#11 slot that holds the signing key.
    #[arg(
        long,
        env = "JSONSIGNER_SLOT",
        default_value_t = 1,
        value_name = "SLOT"
    )]
    slot: u64,

    /// List the PKCS#11 slots and exit.
    #[arg(long)]
    list_slots: bool,

    /// Directory containing file-based keys (.key / .crt pairs).
    #[arg(
        long,
        env = "JSONSIGNER_KEYS_DIR",
        value_name = "DIR"
    )]
    keys_dir: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("jsonsigner=info")),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let args = Args::parse();
    let module_path = args.module.clone().or_else(discover_module);

    let (service, module_error) = match module_path.as_ref() {
        Some(path) => match TokenService::open(path.clone()) {
            Ok(service) => {
                tracing::info!(module = %path.display(), "PKCS#11 module loaded");
                (Some(Arc::new(service)), None)
            }
            Err(error) => {
                tracing::error!(
                    module = %path.display(),
                    error = %error.message,
                    "could not load the PKCS#11 module"
                );
                (None, Some(format!("{}: {}", error.code, error.message)))
            }
        },
        None => {
            let expected = module_file_names().join(" or ");
            let message = format!(
                "No PKCS#11 module was found (expected {expected}). Use --module or set \
                 QRSIGN_PKCS11_MODULE."
            );
            tracing::error!("{message}");
            (None, Some(message))
        }
    };

    if args.list_slots {
        let Some(ref service) = service else {
            let message = module_error
                .as_deref()
                .unwrap_or("The PKCS#11 module is not loaded.");
            eprintln!("{message}");
            std::process::exit(1);
        };
        match service.slots() {
            Ok(slots) => match serde_json::to_string_pretty(&slots) {
                Ok(json) => {
                    println!("{json}");
                    std::process::exit(0);
                }
                Err(error) => {
                    eprintln!("Could not serialize the slot list: {error}");
                    std::process::exit(1);
                }
            },
            Err(error) => {
                eprintln!("{}: {}", error.code, error.message);
                if let Some(details) = error.details {
                    eprintln!("{details}");
                }
                std::process::exit(1);
            }
        }
    }

    let file_keys_service = args
        .keys_dir
        .clone()
        .or_else(discover_keys_dir)
        .and_then(|p| FileKeyService::scan(p).map(|s| Arc::new(s)));

    if let Some(ref service) = file_keys_service {
        let keys = service.list_keys();
        tracing::info!(
            keys_dir = %args.keys_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| discover_keys_dir().map(|p| p.display().to_string()).unwrap_or_default()),
            file_key_count = keys.len(),
            "file-based keys scanned"
        );
    }

    let state = Arc::new(AppState {
        service,
        module_path,
        module_error,
        slot: args.slot,
        file_keys_service,
        started_at: Instant::now(),
    });

    let app = Router::new()
        .route("/", get(api::index))
        .route("/sign", get(api::sign_page))
        .route("/api/health", get(api::health))
        .route("/api/status", get(api::status))
        .route("/api/keys", get(api::keys))
        .route("/api/slots", get(api::slots))
        .route("/api/sign", post(api::sign))
        .route("/favicon.ico", get(favicon))
        .layer(middleware::from_fn(security_headers))
        .with_state(state.clone());

    let address: SocketAddr = match args.bind.parse() {
        Ok(address) => address,
        Err(error) => {
            eprintln!("Invalid --bind address {:?}: {error}", args.bind);
            std::process::exit(2);
        }
    };

    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Could not bind {address}: {error}");
            std::process::exit(1);
        }
    };

    print_startup(&address, &state);

    if let Err(error) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        eprintln!("Server error: {error}");
    }
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// Add conservative headers to every response. The pages use inline scripts and
/// styles, so CSP allows only inline code and same-origin API calls.
async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; \
             connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; \
             frame-ancestors 'none'",
        ),
    );
    response
}

fn print_startup(address: &SocketAddr, state: &AppState) {
    println!("jsonsigner {}", env!("CARGO_PKG_VERSION"));
    println!("  URL:    http://{address}/");
    println!("  Popup:  http://{address}/sign");
    println!("  Slot:   {}", state.slot);
    match state.module_path.as_ref() {
        Some(path) => println!("  Module: {}", path.display()),
        None => println!("  Module: not found"),
    }
    if let Some(error) = &state.module_error {
        println!("  Module error: {error}");
    }
    if let Some(ref service) = state.file_keys_service {
        let keys = service.list_keys();
        println!("  Keys:   {} file-based key(s) in {}", keys.len(), service.keys_dir.display());
    }
    println!("  Press Ctrl+C to stop.");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    println!("\nStopping jsonsigner.");
}

/// Vendor module filenames for the current platform, in preference order.
fn module_file_names() -> &'static [&'static str] {
    #[cfg(windows)]
    const NAMES: &[&str] = &[
        "HYP2003csp11IND64.dll",
        "eps2003csp1164.dll",
        "eps2003csp11.dll",
        "libcastle_v2.dll",
    ];
    #[cfg(not(windows))]
    const NAMES: &[&str] = &["libcastle_v2.so.1.0.0"];
    NAMES
}

/// Directories to search for the module and the keys directory. The executable
/// directory comes first so a copied release bundle works regardless of the
/// current working directory (shortcuts often change it).
fn search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();

    if let Some(exe_dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        roots.push(exe_dir);
    }
    if let Ok(cwd) = std::env::current_dir()
        && !roots.contains(&cwd)
    {
        roots.push(cwd);
    }
    // Useful for `cargo run`; on an installed copy this directory usually does
    // not exist and is simply skipped.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();
    if !roots.contains(&manifest) {
        roots.push(manifest);
    }

    roots
}

fn discover_module() -> Option<PathBuf> {
    let names = module_file_names();
    let mut candidates = Vec::new();

    for root in search_roots() {
        for name in names {
            candidates.push(root.join(name));
        }
        for name in names {
            candidates.push(root.join("vendor").join(platform_dir()).join(name));
        }
        // Legacy flat vendor layout (the Linux `.so` lives here).
        for name in names {
            candidates.push(root.join("vendor").join(name));
        }
    }

    #[cfg(windows)]
    if let Some(system_root) = std::env::var_os("SystemRoot") {
        let system32 = PathBuf::from(system_root).join("System32");
        for name in names {
            candidates.push(system32.join(name));
        }
    }
    #[cfg(not(windows))]
    for name in names {
        candidates.push(Path::new("/usr/lib").join(name));
    }

    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .and_then(|candidate| candidate.canonicalize().ok())
}

fn platform_dir() -> &'static str {
    #[cfg(windows)]
    const DIR: &str = "windows";
    #[cfg(not(windows))]
    const DIR: &str = "linux";
    DIR
}

fn discover_keys_dir() -> Option<PathBuf> {
    for root in search_roots() {
        for name in &["cert", "certs", "keys"] {
            let candidate = root.join(name);
            if candidate.is_dir() {
                return candidate.canonicalize().ok();
            }
        }
    }
    None
}

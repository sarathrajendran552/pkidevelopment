mod api;
mod cert;
mod error;
mod token;
mod usb;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use axum::{
    Router,
    routing::{get, post},
};
use chrono::Utc;
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use crate::{api::AppState, token::TokenService, usb::scan_usb_dongles};

const DEFAULT_BIND: &str = "127.0.0.1:5050";

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("qrsign=info,tower_http=info")),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{}\n", Args::usage());
        return;
    }

    let args = match Args::parse(raw_args.into_iter()) {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}\n\n{}", Args::usage());
            std::process::exit(2);
        }
    };

    let static_dir = discover_static_dir();
    let index_file = static_dir.join("index.html");
    if !index_file.is_file() {
        tracing::warn!(
            path = %index_file.display(),
            "static/index.html was not found; API endpoints will still work"
        );
    }

    let module_path = args
        .module
        .clone()
        .or_else(|| std::env::var_os("QRSIGN_PKCS11_MODULE").map(PathBuf::from))
        .or_else(discover_module);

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
                (None, Some(error.message))
            }
        },
        None => {
            let message = "No libcastle_v2.so.1.0.0 module was found. Use --module to point at the vendor library.".to_string();
            tracing::error!("{message}");
            (None, Some(message))
        }
    };

    let state = Arc::new(AppState {
        service,
        module_path,
        module_error,
        started_at: Instant::now(),
        started_at_utc: Utc::now(),
    });

    let app = Router::new()
        .route("/api/health", get(api::health))
        .route("/api/devices", get(api::devices))
        .route("/api/slots", get(api::slots))
        .route("/api/slots/{slot}", get(api::slot_detail))
        .route("/api/curves", get(api::curves))
        .route(
            "/api/slots/{slot}/certificates",
            post(api::list_certificates),
        )
        .route("/api/slots/{slot}/objects", post(api::list_objects))
        .route("/api/slots/{slot}/keys/rsa", post(api::generate_rsa))
        .route("/api/slots/{slot}/keys/ec", post(api::generate_ec))
        .route(
            "/api/slots/{slot}/keys/import",
            post(api::import_private_key),
        )
        .route(
            "/api/slots/{slot}/certificates/import",
            post(api::import_certificate),
        )
        .route("/api/slots/{slot}/sign", post(api::sign))
        .route("/api/slots/{slot}/pin/change", post(api::change_pin))
        .route("/api/slots/{slot}/init", post(api::init_token))
        .fallback_service(ServeDir::new(&static_dir).fallback(ServeFile::new(index_file)))
        .layer(TraceLayer::new_for_http())
        .with_state(state.clone());

    let bind = args.bind.unwrap_or_else(|| DEFAULT_BIND.to_string());
    let address: SocketAddr = match bind.parse() {
        Ok(address) => address,
        Err(error) => {
            eprintln!("Invalid --bind address {bind:?}: {error}");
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

fn print_startup(address: &SocketAddr, state: &AppState) {
    println!("qrsign {}", env!("CARGO_PKG_VERSION"));
    println!("  URL:    http://{address}/");
    match state.module_path.as_ref() {
        Some(path) => println!("  Module: {}", path.display()),
        None => println!("  Module: not found"),
    }
    if let Some(error) = &state.module_error {
        println!("  Module error: {error}");
    }

    let dongles = scan_usb_dongles();
    if dongles.is_empty() {
        println!("  USB:    no Feitian dongle found");
    } else {
        for dongle in dongles {
            println!(
                "  USB:    {}:{}{} ({})",
                dongle.vendor_id,
                dongle.product_id,
                dongle
                    .serial
                    .as_ref()
                    .map(|serial| format!(" serial {serial}"))
                    .unwrap_or_default(),
                dongle.device_node.as_deref().unwrap_or("no device node")
            );
        }
    }
    println!("  Press Ctrl+C to stop.");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    println!("\nStopping qrsign.");
}

struct Args {
    module: Option<PathBuf>,
    bind: Option<String>,
}

impl Args {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut parsed = Self {
            module: None,
            bind: None,
        };
        let mut args = args.peekable();
        while let Some(argument) = args.next() {
            match argument.as_str() {
                "--module" | "-m" => {
                    let value = args.next().ok_or("--module needs a path")?;
                    parsed.module = Some(PathBuf::from(value));
                }
                "--bind" | "-b" => {
                    let value = args.next().ok_or("--bind needs an address")?;
                    parsed.bind = Some(value);
                }
                other if other.starts_with("--module=") => {
                    parsed.module = Some(PathBuf::from(&other["--module=".len()..]));
                }
                other if other.starts_with("--bind=") => {
                    parsed.bind = Some(other["--bind=".len()..].to_string());
                }
                other => return Err(format!("Unknown argument: {other}")),
            }
        }
        Ok(parsed)
    }

    fn usage() -> &'static str {
        "Usage: qrsign [--module /path/to/libcastle_v2.so.1.0.0] [--bind 127.0.0.1:5050]\n\
         \n\
         Environment:\n\
           QRSIGN_PKCS11_MODULE   PKCS#11 module path\n\
           QRSIGN_STATIC_DIR      Static UI directory\n\
           RUST_LOG               Log filter (default: qrsign=info,tower_http=info)"
    }
}

fn discover_static_dir() -> PathBuf {
    if let Some(value) = std::env::var_os("QRSIGN_STATIC_DIR") {
        return PathBuf::from(value);
    }

    let manifest_static = Path::new(env!("CARGO_MANIFEST_DIR")).join("static");
    if manifest_static.is_dir() {
        return manifest_static;
    }

    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("static")
}

fn discover_module() -> Option<PathBuf> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf();

    let candidates = [
        cwd.join("vendor/libcastle_v2.so.1.0.0"),
        manifest.join("vendor/libcastle_v2.so.1.0.0"),
        PathBuf::from("/usr/lib/libcastle_v2.so.1.0.0"),
        cwd.join("../token-sign-web/vendor/libcastle_v2.so.1.0.0"),
        manifest.join("../token-sign-web/vendor/libcastle_v2.so.1.0.0"),
        cwd.join("../hyp2003/libcastle_v2.so.1.0.0"),
        manifest.join("../hyp2003/libcastle_v2.so.1.0.0"),
    ];

    candidates
        .into_iter()
        .find(|candidate| candidate.is_file())
        .and_then(|candidate| candidate.canonicalize().ok())
}

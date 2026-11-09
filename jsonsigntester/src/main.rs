use std::{net::SocketAddr, sync::Arc, time::Instant};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, Response},
    routing::get,
};
use clap::Parser;
use serde::Serialize;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

const INDEX_HTML: &str = include_str!("../static/index.html");
const SIGNER_URL_PLACEHOLDER: &str = "__SIGNER_URL__";

#[derive(Parser, Debug)]
#[command(
    name = "jsonsigntester",
    version,
    about = "Browser test client for the local jsonsigner popup",
    long_about = "Serves a small page on 127.0.0.1:6060. The page opens the signing popup \
                  from jsonsigner (5050), sends the JSON payload to that popup, and displays \
                  the signed envelope returned by it. The PIN is never typed into or visible \
                  to this origin."
)]
struct Args {
    /// Address to listen on.
    #[arg(
        long,
        env = "JSONSIGNTESTER_BIND",
        default_value = "127.0.0.1:6060",
        value_name = "ADDR"
    )]
    bind: String,

    /// Base URL of the jsonsigner service.
    #[arg(
        long,
        env = "JSONSIGNER_URL",
        default_value = "http://127.0.0.1:5050",
        value_name = "URL"
    )]
    signer_url: String,
}

#[derive(Clone)]
struct AppState {
    signer_url: String,
    started_at: Instant,
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    name: &'static str,
    version: &'static str,
    signer_url: String,
    uptime_seconds: u64,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("jsonsigntester=info")),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let args = Args::parse();
    let signer_url = args.signer_url.trim_end_matches('/').to_string();
    if !(signer_url.starts_with("http://") || signer_url.starts_with("https://")) {
        eprintln!(
            "Invalid --signer-url {:?}: expected an http:// or https:// URL.",
            args.signer_url
        );
        std::process::exit(2);
    }

    let state = Arc::new(AppState {
        signer_url,
        started_at: Instant::now(),
    });

    let app = Router::new()
        .route("/", get(index))
        .route("/api/health", get(health))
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

async fn index(State(state): State<Arc<AppState>>) -> Html<String> {
    // The URL is injected as a JavaScript string literal. serde_json escapes it
    // correctly for that context.
    let signer_literal = serde_json::to_string(&state.signer_url)
        .unwrap_or_else(|_| "\"http://127.0.0.1:5050\"".to_string());
    Html(INDEX_HTML.replace(SIGNER_URL_PLACEHOLDER, &signer_literal))
}

async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        name: "jsonsigntester",
        version: env!("CARGO_PKG_VERSION"),
        signer_url: state.signer_url.clone(),
        uptime_seconds: state.started_at.elapsed().as_secs(),
    })
}

async fn favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

/// The test page has no API of its own, so it only needs inline assets and no
/// network access. Opening a popup and using postMessage are not restricted by
/// CSP.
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
             img-src 'self' data:; base-uri 'none'; form-action 'none'; \
             frame-ancestors 'none'",
        ),
    );
    response
}

fn print_startup(address: &SocketAddr, state: &AppState) {
    println!("jsonsigntester {}", env!("CARGO_PKG_VERSION"));
    println!("  Tester: http://{address}/");
    println!("  Signer: {}/sign", state.signer_url);
    println!("  Press Ctrl+C to stop.");
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    println!("\nStopping jsonsigntester.");
}

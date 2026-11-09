use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::pki::{error::AppError, token::TokenService};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::signing::{SignedEnvelope, canonical_signing_bytes};

/// Shared state for every request.
#[derive(Clone)]
pub struct AppState {
    pub service: Option<Arc<TokenService>>,
    pub module_path: Option<PathBuf>,
    pub module_error: Option<String>,
    pub slot: u64,
    pub started_at: Instant,
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

/// Wrapper that lets the local `AppError` be returned from axum handlers.
pub struct ApiError(pub AppError);

impl From<AppError> for ApiError {
    fn from(error: AppError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let error = self.0;
        let status = status_for(error.code);
        let body = serde_json::json!({
            "ok": false,
            "code": error.code,
            "error": error.message,
            "hint": error.hint,
            "details": error.details,
        });
        (status, Json(body)).into_response()
    }
}

fn status_for(code: &str) -> StatusCode {
    match code {
        "pin_incorrect" | "pin_not_initialized" | "login_required" => StatusCode::UNAUTHORIZED,
        "pin_locked" => StatusCode::LOCKED,
        "key_not_found" | "certificate_not_found" | "certificate_ambiguous" => {
            StatusCode::NOT_FOUND
        }
        "module_unavailable" | "token_not_present" | "module_load_failed" => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        "internal_error" => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    }
}

fn module_unavailable(state: &AppState) -> ApiError {
    ApiError(
        AppError::new(
            "module_unavailable",
            "The vendor PKCS#11 module is not loaded.",
        )
        .with_hint(
            "Start jsonsigner with --module /path/to/libcastle_v2.so.1.0.0, or place the \
             library in jsonsigner/vendor/.",
        )
        .with_details(
            state
                .module_error
                .clone()
                .unwrap_or_else(|| "No module error was recorded.".to_string()),
        ),
    )
}

async fn run_blocking<T, F>(state: &AppState, operation: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(Arc<TokenService>) -> Result<T, AppError> + Send + 'static,
{
    let service = state
        .service
        .clone()
        .ok_or_else(|| module_unavailable(state))?;
    tokio::task::spawn_blocking(move || operation(service))
        .await
        .map_err(|error| {
            ApiError(AppError::internal(format!(
                "The token worker failed: {error}"
            )))
        })?
        .map_err(ApiError)
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

/// Small landing page for the service.
pub async fn index() -> Html<&'static str> {
    Html(include_str!("../static/index.html"))
}

/// The signing popup. This page is always served from the signer's origin so
/// the PIN is typed into a document owned by port 5050, never by the caller.
pub async fn sign_page() -> Html<&'static str> {
    Html(include_str!("../static/sign.html"))
}

// ---------------------------------------------------------------------------
// API
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub name: &'static str,
    pub version: &'static str,
    pub slot: u64,
    pub module_loaded: bool,
    pub module_path: Option<String>,
    pub module_error: Option<String>,
    pub uptime_seconds: u64,
}

pub async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        name: "jsonsigner",
        version: env!("CARGO_PKG_VERSION"),
        slot: state.slot,
        module_loaded: state.service.is_some(),
        module_path: state
            .module_path
            .as_ref()
            .map(|path| path.display().to_string()),
        module_error: state.module_error.clone(),
        uptime_seconds: state.started_at.elapsed().as_secs(),
    })
}

#[derive(Debug, Serialize)]
pub struct KeysResponse {
    pub ok: bool,
    pub slot: u64,
    pub keys: Vec<KeyEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct KeyEntry {
    pub key_id: String,
    pub label: Option<String>,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub key_type: Option<String>,
    pub bits: Option<usize>,
    pub not_after: Option<String>,
    pub has_certificate: bool,
}

impl KeyEntry {
    fn new(key_id: String) -> Self {
        Self {
            key_id,
            label: None,
            subject: None,
            issuer: None,
            key_type: None,
            bits: None,
            not_after: None,
            has_certificate: false,
        }
    }
}

/// List the public signing identities visible without a PIN.
///
/// Public-key objects provide the CKA_ID, label, type and size. Certificates
/// provide the subject and validity. A key is included if either object exists.
/// Whether the matching private key is present can only be checked after login,
/// so the actual sign call remains the authority on that.
pub async fn keys(State(state): State<Arc<AppState>>) -> Result<Json<KeysResponse>, ApiError> {
    let slot = state.slot;
    let objects = run_blocking(&state, move |service| service.list_objects(slot, None)).await?;

    let mut entries: BTreeMap<String, KeyEntry> = BTreeMap::new();

    for key in objects.public_keys {
        let Some(id) = key.id_hex else {
            continue;
        };
        let entry = entries
            .entry(id.clone())
            .or_insert_with(|| KeyEntry::new(id));
        if key.label.is_some() {
            entry.label = key.label;
        }
        entry.key_type = key
            .key_type
            .map(|value| value.trim_start_matches("CKK_").to_string());
        entry.bits = key.key_bits;
    }

    for certificate in objects.certificates {
        let Some(id) = certificate.id_hex else {
            continue;
        };
        let entry = entries
            .entry(id.clone())
            .or_insert_with(|| KeyEntry::new(id));
        if entry.label.is_none() {
            entry.label = certificate.label;
        }
        if let Some(parsed) = certificate.certificate {
            entry.subject = Some(parsed.subject);
            entry.issuer = Some(parsed.issuer);
            entry.not_after = Some(parsed.not_after);
            entry.has_certificate = true;
        }
    }

    Ok(Json(KeysResponse {
        ok: true,
        slot: objects.slot_id,
        keys: entries.into_values().collect(),
        warnings: objects.warnings,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SignRequest {
    /// The JSON payload to sign. It may be any JSON value.
    pub payload: Value,
    /// Token user PIN. Used for PKCS#11 login only and never logged.
    pub pin: String,
    /// CKA_ID of the private key. Required unless the caller knows a default.
    #[serde(default)]
    pub key_id: Option<String>,
    /// Optional override of the configured slot.
    #[serde(default)]
    pub slot: Option<u64>,
}

/// Sign a JSON payload and return `{"d": ..., "t": ..., "s": ...}`.
pub async fn sign(
    State(state): State<Arc<AppState>>,
    Json(request): Json<SignRequest>,
) -> Result<Json<SignedEnvelope>, ApiError> {
    let key_id = request.key_id.unwrap_or_default().trim().to_string();
    if key_id.is_empty() {
        return Err(ApiError(AppError::bad_request(
            "key_id_required",
            "Select a signing key before submitting the payload.",
        )));
    }
    if request.pin.is_empty() {
        return Err(ApiError(AppError::bad_request(
            "pin_required",
            "Enter the token user PIN in the signing window.",
        )));
    }

    let slot = request.slot.unwrap_or(state.slot);
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| {
            ApiError(AppError::internal(format!(
                "The system clock is before the Unix epoch: {error}"
            )))
        })?
        .as_secs() as i64;

    // The signed bytes are the compact, key-sorted document {"d":...,"t":...}.
    let canonical = canonical_signing_bytes(&request.payload, t).map_err(ApiError)?;
    let message = String::from_utf8(canonical).map_err(|error| {
        ApiError(AppError::internal(format!(
            "The canonical JSON document was not valid UTF-8: {error}"
        )))
    })?;

    let pin = request.pin;
    let key_id_for_log = key_id.clone();
    let result = run_blocking(&state, move |service| {
        service.sign(slot, &pin, &key_id, &message, "SHA256-RSA-PKCS")
    })
    .await?;

    tracing::info!(
        key_id = %key_id_for_log,
        bytes = result.signature_bytes,
        "signed a JSON payload"
    );

    Ok(Json(SignedEnvelope {
        d: request.payload,
        t,
        s: result.signature_base64,
    }))
}

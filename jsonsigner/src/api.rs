use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use crate::pki::{error::AppError, token::TokenService, file_keys::FileKeyService};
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
    pub file_keys_service: Option<Arc<FileKeyService>>,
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
            "Start jsonsigner with --module <path to the PKCS#11 module>, or place the \
             module next to the executable or in jsonsigner/vendor/.",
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
pub struct SlotsResponse {
    pub ok: bool,
    pub slots: Vec<crate::pki::token::SlotSummary>,
}

/// Enumerate PKCS#11 slots and token presence. Useful when the configured
/// slot number does not match the platform module.
pub async fn slots(State(state): State<Arc<AppState>>) -> Result<Json<SlotsResponse>, ApiError> {
    let slots = run_blocking(&state, |service| service.slots()).await?;
    Ok(Json(SlotsResponse { ok: true, slots }))
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub ok: bool,
    /// PKCS#11 slots that currently report a token (a connected signing device).
    pub devices: usize,
    /// Total X.509 certificates found on tokens and in the keys directory.
    pub certificates: usize,
    pub token_certificates: usize,
    pub file_certificates: usize,
    pub warnings: Vec<String>,
}

/// Summarize what the service can see right now: connected token devices and
/// certificates on tokens or in the file-based keys directory.
///
/// The landing page uses this instead of loading the full key list. Token
/// failures become warnings so file-based counts are still returned.
pub async fn status(State(state): State<Arc<AppState>>) -> Json<StatusResponse> {
    let mut devices = 0;
    let mut token_certificates = 0;
    let mut warnings = Vec::new();

    if state.service.is_some() {
        let slot = state.slot;
        match run_blocking(&state, move |service| {
            let mut warnings = Vec::new();

            let devices = match service.slots() {
                Ok(slots) => slots.into_iter().filter(|slot| slot.token_present).count(),
                Err(error) => {
                    warnings.push(format!("{}: {}", error.code, error.message));
                    0
                }
            };

            let token_certificates = match service.list_objects(slot, None) {
                Ok(objects) => {
                    warnings.extend(objects.warnings);
                    objects.certificates.len()
                }
                Err(error) => {
                    warnings.push(format!("{}: {}", error.code, error.message));
                    0
                }
            };

            Ok::<_, AppError>((devices, token_certificates, warnings))
        })
        .await
        {
            Ok((found_devices, found_certificates, found_warnings)) => {
                devices = found_devices;
                token_certificates = found_certificates;
                warnings.extend(found_warnings);
            }
            Err(error) => warnings.push(format!("{}: {}", error.0.code, error.0.message)),
        }
    } else if let Some(error) = &state.module_error {
        warnings.push(error.clone());
    }

    let file_certificates = state
        .file_keys_service
        .as_ref()
        .map(|service| {
            service
                .list_keys()
                .iter()
                .filter(|key| key.has_certificate)
                .count()
        })
        .unwrap_or(0);

    Json(StatusResponse {
        ok: true,
        devices,
        certificates: token_certificates + file_certificates,
        token_certificates,
        file_certificates,
        warnings,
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
    /// Where the key lives: `"token"` (PKCS#11) or `"file"` (on-disk PEM).
    pub source: String,
}

impl KeyEntry {
    fn new(key_id: String, source: String) -> Self {
        Self {
            key_id,
            label: None,
            subject: None,
            issuer: None,
            key_type: None,
            bits: None,
            not_after: None,
            has_certificate: false,
            source,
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
    let mut entries: BTreeMap<String, KeyEntry> = BTreeMap::new();
    let mut warnings: Vec<String> = Vec::new();

    // Collect token keys (PKCS#11). A missing token must not hide file-based
    // keys, so token errors become warnings instead of failing the request.
    if let Some(ref _service) = state.service {
        let slot = state.slot;
        match run_blocking(&state, move |service| service.list_objects(slot, None)).await {
            Ok(objects) => {
                for key in objects.public_keys {
                    let Some(id) = key.id_hex else {
                        continue;
                    };
                    let entry = entries
                        .entry(id.clone())
                        .or_insert_with(|| KeyEntry::new(id, "token".to_string()));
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
                        .or_insert_with(|| KeyEntry::new(id, "token".to_string()));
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

                warnings.extend(objects.warnings);
            }
            Err(error) => {
                let detail = &error.0;
                warnings.push(format!("{}: {}", detail.code, detail.message));
            }
        }
    }

    // Collect file-based keys.
    if let Some(ref file_service) = state.file_keys_service {
        for file_key in file_service.list_keys() {
            let entry = entries
                .entry(file_key.key_id.clone())
                .or_insert_with(|| KeyEntry::new(file_key.key_id.clone(), "file".to_string()));
            if entry.label.is_none() {
                entry.label = file_key.label;
            }
            if file_key.subject.is_some() {
                entry.subject = file_key.subject;
            }
            if file_key.issuer.is_some() {
                entry.issuer = file_key.issuer;
            }
            if file_key.not_after.is_some() {
                entry.not_after = file_key.not_after;
            }
            if file_key.has_certificate {
                entry.has_certificate = true;
            }
            entry.key_type = Some(file_key.key_type);
            entry.bits = Some(file_key.bits);
        }
    }

    Ok(Json(KeysResponse {
        ok: true,
        slot: state.slot,
        keys: entries.into_values().collect(),
        warnings,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SignRequest {
    /// The JSON payload to sign. It may be any JSON value.
    pub payload: Value,
    /// Token user PIN. Used for PKCS#11 login only and never logged.
    #[serde(default)]
    pub pin: Option<String>,
    /// CKA_ID of the private key. Required unless the caller knows a default.
    #[serde(default)]
    pub key_id: Option<String>,
    /// Optional override of the configured slot.
    #[serde(default)]
    pub slot: Option<u64>,
    /// Passphrase for file-based keys. Not used for token keys.
    #[serde(default)]
    pub passphrase: Option<String>,
    /// Where the key lives: `"token"` (PKCS#11) or `"file"` (on-disk PEM).
    #[serde(default)]
    pub source: Option<String>,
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

    let source = request.source.as_deref().unwrap_or("token");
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

    let key_id_for_log = key_id.clone();

    if source == "file" {
        // File-based key signing.
        let passphrase = request
            .passphrase
            .as_deref()
            .unwrap_or_default()
            .to_owned();
        if passphrase.is_empty() {
            return Err(ApiError(AppError::bad_request(
                "passphrase_required",
                "Enter the passphrase for the file-based key.",
            )));
        }

        let file_service = state
            .file_keys_service
            .clone()
            .ok_or_else(|| {
                ApiError(AppError::new(
                    "file_keys_unavailable",
                    "File-based keys are not configured.",
                ))
            })?;

        let loaded = tokio::task::spawn_blocking(move || {
            file_service.load_key(&key_id, &passphrase).map_err(|err| match err {
                crate::pki::file_keys::FileKeyError::NotFound => ApiError(AppError::not_found(
                    "key_not_found",
                    err.message(&key_id),
                )),
                crate::pki::file_keys::FileKeyError::DecryptFailed => ApiError(
                    AppError::bad_request("invalid_passphrase", err.message(&key_id)),
                ),
                crate::pki::file_keys::FileKeyError::ReadFailed => ApiError(
                    AppError::internal(err.message(&key_id)),
                ),
            })
        })
        .await
        .map_err(|error| {
            ApiError(AppError::internal(format!(
                "The file key worker failed: {error}"
            )))
        })??;

        // Sign locally using the rsa crate.
        let signing_result = tokio::task::spawn_blocking(move || {
            use rsa::signature::{RandomizedSigner, SignatureEncoding};
            use rand::rngs::OsRng;

            let signing_key = rsa::pkcs1v15::SigningKey::<sha2_v10::Sha256>::new(loaded.private_key);
            let signature = signing_key.sign_with_rng(&mut OsRng, message.as_bytes());
            Ok::<_, ApiError>(signature.to_vec())
        })
        .await
        .map_err(|error| {
            ApiError(AppError::internal(format!(
                "The signing worker failed: {error}"
            )))
        })??;

        let signature_base64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &signing_result,
        );

        tracing::info!(
            key_id = %key_id_for_log,
            source = "file",
            bytes = signature_base64.len(),
            "signed a JSON payload (file key)"
        );

        return Ok(Json(SignedEnvelope {
            d: request.payload,
            t,
            s: signature_base64,
        }));
    }

    // PKCS#11 token signing (original path).
    if request.pin.as_ref().map_or(true, |p| p.is_empty()) {
        return Err(ApiError(AppError::bad_request(
            "pin_required",
            "Enter the token user PIN in the signing window.",
        )));
    }

    let slot = request.slot.unwrap_or(state.slot);
    let pin = request.pin.unwrap_or_default();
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

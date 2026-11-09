use std::{path::PathBuf, sync::Arc, time::Instant};

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    error::AppError,
    token::{CURVES, TokenService},
    usb::{UsbDongle, scan_usb_dongles},
};

pub type ApiResult<T> = Result<Json<OkResponse<T>>, AppError>;

#[derive(Clone)]
pub struct AppState {
    pub service: Option<Arc<TokenService>>,
    pub module_path: Option<PathBuf>,
    pub module_error: Option<String>,
    pub started_at: Instant,
    pub started_at_utc: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct OkResponse<T> {
    pub ok: bool,
    #[serde(flatten)]
    pub data: T,
}

impl<T> OkResponse<T> {
    fn new(data: T) -> Self {
        Self { ok: true, data }
    }
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    name: &'static str,
    version: &'static str,
    uptime_seconds: u64,
    module_path: Option<String>,
    module_loaded: bool,
    module_error: Option<String>,
    started_at: String,
}

#[derive(Debug, Serialize)]
pub struct DevicesResponse {
    module_path: Option<String>,
    module_loaded: bool,
    module_error: Option<String>,
    usb_dongles: Vec<UsbDongle>,
    slots: Vec<crate::token::SlotSummary>,
}

#[derive(Debug, Deserialize)]
pub struct PinRequest {
    #[serde(default)]
    pub pin: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RsaKeyRequest {
    pub pin: String,
    pub label: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default = "default_rsa_bits")]
    pub key_bits: usize,
}

#[derive(Debug, Deserialize)]
pub struct EcKeyRequest {
    pub pin: String,
    pub label: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default = "default_curve")]
    pub curve: String,
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Deserialize)]
pub struct CertificateImportRequest {
    pub pin: String,
    pub label: String,
    #[serde(default)]
    pub id: Option<String>,
    pub certificate: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub replace: bool,
}

#[derive(Debug, Deserialize)]
pub struct SignRequest {
    pub pin: String,
    pub key_id: String,
    pub message: String,
    #[serde(default = "default_mechanism")]
    pub mechanism: String,
}

#[derive(Debug, Deserialize)]
pub struct PinChangeRequest {
    pub role: String,
    pub old_pin: String,
    pub new_pin: String,
}

#[derive(Debug, Deserialize)]
pub struct TokenInitRequest {
    pub so_pin: String,
    pub user_pin: String,
    pub label: String,
    pub confirm: String,
}

#[derive(Debug, Serialize)]
pub struct CurvesResponse {
    curves: Vec<CurveInfo>,
}

#[derive(Debug, Serialize)]
pub struct CurveInfo {
    name: &'static str,
    oid: &'static str,
    bits: usize,
}

fn default_rsa_bits() -> usize {
    2048
}

fn default_curve() -> String {
    CURVES[0].name.to_string()
}

fn default_mechanism() -> String {
    "SHA256-RSA-PKCS".to_string()
}

fn service(state: &AppState) -> Result<Arc<TokenService>, AppError> {
    state.service.clone().ok_or_else(|| {
        AppError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "module_unavailable",
            "The vendor PKCS#11 module is not loaded.",
        )
        .with_hint(
            "Check the module path shown at the top of the page, or start qrsign with \
             --module /path/to/libcastle_v2.so.1.0.0.",
        )
        .with_details(state.module_error.clone().unwrap_or_default())
    })
}

async fn run_blocking<T, F>(state: &AppState, operation: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(Arc<TokenService>) -> Result<T, AppError> + Send + 'static,
{
    let service = service(state)?;
    tokio::task::spawn_blocking(move || operation(service))
        .await
        .map_err(|error| AppError::internal(format!("Token worker failed: {error}")))?
}

async fn slots_inner(state: &AppState) -> Result<Vec<crate::token::SlotSummary>, AppError> {
    run_blocking(state, |service| service.slots()).await
}

pub async fn health(State(state): State<Arc<AppState>>) -> ApiResult<HealthResponse> {
    Ok(Json(OkResponse::new(HealthResponse {
        name: "qrsign",
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: state.started_at.elapsed().as_secs(),
        module_path: state
            .module_path
            .as_ref()
            .map(|path| path.display().to_string()),
        module_loaded: state.service.is_some(),
        module_error: state.module_error.clone(),
        started_at: state.started_at_utc.to_rfc3339(),
    })))
}

pub async fn devices(State(state): State<Arc<AppState>>) -> ApiResult<DevicesResponse> {
    let slots = match slots_inner(&state).await {
        Ok(slots) => slots,
        Err(error) if state.service.is_some() => {
            return Err(error);
        }
        Err(_) => Vec::new(),
    };
    Ok(Json(OkResponse::new(DevicesResponse {
        module_path: state
            .module_path
            .as_ref()
            .map(|path| path.display().to_string()),
        module_loaded: state.service.is_some(),
        module_error: state.module_error.clone(),
        usb_dongles: scan_usb_dongles(),
        slots,
    })))
}

pub async fn slots(
    State(state): State<Arc<AppState>>,
) -> ApiResult<Vec<crate::token::SlotSummary>> {
    Ok(Json(OkResponse::new(slots_inner(&state).await?)))
}

pub async fn slot_detail(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
) -> ApiResult<crate::token::SlotSummary> {
    let slots = slots_inner(&state).await?;
    slots
        .into_iter()
        .find(|summary| summary.slot_id == slot)
        .map(|summary| Json(OkResponse::new(summary)))
        .ok_or_else(|| {
            AppError::new(
                StatusCode::NOT_FOUND,
                "slot_not_found",
                format!("No PKCS#11 slot with ID {slot} was found."),
            )
        })
}

pub async fn curves() -> Json<OkResponse<CurvesResponse>> {
    Json(OkResponse::new(CurvesResponse {
        curves: CURVES
            .iter()
            .map(|curve| CurveInfo {
                name: curve.name,
                oid: curve.oid,
                bits: curve.bits,
            })
            .collect(),
    }))
}

pub async fn list_certificates(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<PinRequest>,
) -> ApiResult<crate::token::CertificateList> {
    let pin = request.pin.filter(|value| !value.is_empty());
    let result = run_blocking(&state, move |service| {
        service.list_certificates(slot, pin.as_deref())
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

pub async fn list_objects(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<PinRequest>,
) -> ApiResult<crate::token::ObjectList> {
    let pin = request.pin.filter(|value| !value.is_empty());
    let result = run_blocking(&state, move |service| {
        service.list_objects(slot, pin.as_deref())
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

pub async fn generate_rsa(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<RsaKeyRequest>,
) -> ApiResult<crate::token::KeyGenerationResult> {
    let result = run_blocking(&state, move |service| {
        service.generate_rsa_key(
            slot,
            &request.pin,
            &request.label,
            request.id.as_deref(),
            request.key_bits,
        )
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

pub async fn generate_ec(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<EcKeyRequest>,
) -> ApiResult<crate::token::KeyGenerationResult> {
    let result = run_blocking(&state, move |service| {
        service.generate_ec_key(
            slot,
            &request.pin,
            &request.label,
            request.id.as_deref(),
            &request.curve,
            request.force,
        )
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

pub async fn import_certificate(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<CertificateImportRequest>,
) -> ApiResult<crate::token::CertificateImportResult> {
    let result = run_blocking(&state, move |service| {
        service.import_certificate(
            slot,
            &request.pin,
            &request.label,
            request.id.as_deref(),
            &request.certificate,
            request.format.as_deref(),
            request.replace,
        )
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

pub async fn import_private_key(
    State(state): State<Arc<AppState>>,
    Path(_slot): Path<u64>,
    Json(_request): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, AppError> {
    let service = service(&state)?;
    Err(service.import_private_key_unsupported())
}

pub async fn sign(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<SignRequest>,
) -> ApiResult<crate::token::SignResult> {
    let result = run_blocking(&state, move |service| {
        service.sign(
            slot,
            &request.pin,
            &request.key_id,
            &request.message,
            &request.mechanism,
        )
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

pub async fn change_pin(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<PinChangeRequest>,
) -> ApiResult<crate::token::PinChangeResult> {
    let result = run_blocking(&state, move |service| {
        service.change_pin(slot, &request.role, &request.old_pin, &request.new_pin)
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

pub async fn init_token(
    State(state): State<Arc<AppState>>,
    Path(slot): Path<u64>,
    Json(request): Json<TokenInitRequest>,
) -> ApiResult<crate::token::TokenInitResult> {
    let result = run_blocking(&state, move |service| {
        service.init_token(
            slot,
            &request.so_pin,
            &request.user_pin,
            &request.label,
            &request.confirm,
        )
    })
    .await?;
    Ok(Json(OkResponse::new(result)))
}

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use cryptoki::error::{Error as CryptokiError, RvError};
use serde::Serialize;

/// Error type used by every API handler.
///
/// The message is safe to show in the browser: it never contains a PIN or the
/// contents of a request body.
#[derive(Debug)]
pub struct AppError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
    pub details: Option<String>,
}

impl AppError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            hint: None,
            details: None,
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }

    /// Translate a cryptoki error into a useful HTTP response.
    pub fn from_cryptoki(error: CryptokiError, action: &str) -> Self {
        let mut mapped = match &error {
            CryptokiError::Pkcs11(rv, _) => match rv {
                RvError::PinIncorrect => Self::new(
                    StatusCode::UNAUTHORIZED,
                    "pin_incorrect",
                    "The token rejected the PIN.",
                )
                .with_hint(
                    "Check the PIN before trying again. Repeated wrong attempts can lock the token.",
                ),
                RvError::PinLocked => Self::new(
                    StatusCode::LOCKED,
                    "pin_locked",
                    "The token PIN is locked.",
                )
                .with_hint(
                    "Use the PUK/vendor administration workflow or reinitialize the token if permitted.",
                ),
                RvError::UserPinNotInitialized => Self::new(
                    StatusCode::CONFLICT,
                    "pin_not_initialized",
                    "The user PIN has not been initialized on this token.",
                )
                .with_hint("Initialize the token with an SO PIN and a user PIN first."),
                RvError::UserNotLoggedIn => Self::new(
                    StatusCode::UNAUTHORIZED,
                    "login_required",
                    "This operation requires a token login.",
                )
                .with_hint("Enter the user PIN and try again."),
                RvError::UserAlreadyLoggedIn => Self::new(
                    StatusCode::OK,
                    "already_logged_in",
                    "The token user is already logged in.",
                ),
                RvError::TokenNotPresent | RvError::DeviceRemoved => Self::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "token_not_present",
                    "The token is not present in the selected slot.",
                )
                .with_hint("Reconnect the dongle and refresh the device list."),
                RvError::MechanismInvalid | RvError::FunctionNotSupported => Self::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "mechanism_unsupported",
                    "The token or PKCS#11 module does not support this mechanism.",
                )
                .with_hint(
                    "The bundled Feitian/HYP2003 module advertises RSA key generation but not EC key generation.",
                ),
                RvError::TemplateInconsistent => Self::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "template_inconsistent",
                    "The token rejected the object template.",
                )
                .with_hint(
                    "This token only supports on-token key generation. Importing an external private key is normally rejected with CKR_TEMPLATE_INCONSISTENT.",
                ),
                RvError::AttributeTypeInvalid | RvError::AttributeValueInvalid => Self::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "attribute_invalid",
                    "The token rejected one of the requested object attributes.",
                ),
                RvError::GeneralError => Self::new(
                    StatusCode::BAD_GATEWAY,
                    "token_general_error",
                    "The vendor module reported CKR_GENERAL_ERROR for this token.",
                )
                .with_hint(
                    "This usually means the token is erased, uninitialized, or not recognized by the vendor firmware. Reinitialize it with the correct SO PIN, or use the vendor HyperPKI Manager.",
                ),
                RvError::CryptokiAlreadyInitialized => Self::new(
                    StatusCode::OK,
                    "already_initialized",
                    "The PKCS#11 library was already initialized.",
                ),
                _ => Self::new(
                    StatusCode::BAD_GATEWAY,
                    "pkcs11_error",
                    format!("PKCS#11 operation failed: {rv:?}."),
                ),
            },
            CryptokiError::LibraryLoading(_) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "module_load_failed",
                "The PKCS#11 module could not be loaded.",
            )
            .with_hint("Check the module path and whether the vendor library is executable."),
            CryptokiError::NotSupported => Self::new(
                StatusCode::NOT_IMPLEMENTED,
                "not_supported",
                "This operation is not supported by the loaded module.",
            ),
            _ => Self::new(
                StatusCode::BAD_GATEWAY,
                "pkcs11_error",
                "The token operation failed.",
            ),
        };

        mapped.message = format!("{action}: {}", mapped.message);
        mapped.details = Some(error.to_string());
        mapped
    }

    /// A compact error string suitable for slot/token discovery responses.
    pub fn describe_cryptoki(error: &CryptokiError) -> String {
        if let CryptokiError::Pkcs11(rv, function) = error {
            match rv {
                RvError::GeneralError => format!(
                    "CKR_GENERAL_ERROR while calling {function:?}. The token is likely erased, uninitialized, or not recognized by the vendor firmware."
                ),
                RvError::TokenNotPresent => "CKR_TOKEN_NOT_PRESENT".to_string(),
                RvError::DeviceRemoved => "CKR_DEVICE_REMOVED".to_string(),
                _ => format!("{rv:?} while calling {function:?}"),
            }
        } else {
            error.to_string()
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub ok: bool,
    pub code: &'static str,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status;
        let body = ErrorBody {
            ok: false,
            code: self.code,
            error: self.message,
            hint: self.hint,
            details: self.details,
        };
        (status, Json(body)).into_response()
    }
}

use std::fmt;

use cryptoki::error::{Error as CryptokiError, RvError};

/// Error type shared by the CLI commands and the PKCS#11 token layer.
///
/// Messages never contain a PIN or request payload. The command-line entry
/// point prints the code, message, hint, and details on stderr.
#[derive(Debug, Clone)]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
    pub details: Option<String>,
}

impl AppError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            details: None,
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    pub fn unprocessable(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal_error", message)
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    /// Translate a cryptoki error into a useful CLI error.
    pub fn from_cryptoki(error: CryptokiError, action: &str) -> Self {
        let mut mapped = match &error {
            CryptokiError::Pkcs11(rv, _) => match rv {
                RvError::PinIncorrect => Self::new(
                    "pin_incorrect",
                    "The token rejected the PIN. Check it before trying again; repeated wrong attempts can lock the token.",
                ),
                RvError::PinLocked => Self::new(
                    "pin_locked",
                    "The token PIN is locked.",
                )
                .with_hint(
                    "Use the PUK/vendor administration workflow or reinitialize the token if permitted.",
                ),
                RvError::UserPinNotInitialized => Self::new(
                    "pin_not_initialized",
                    "The user PIN has not been initialized on this token.",
                )
                .with_hint("Initialize the token with an SO PIN and a user PIN first."),
                RvError::UserNotLoggedIn => Self::new(
                    "login_required",
                    "This operation requires a token login.",
                )
                .with_hint("Supply the user PIN, set QRSIGN_PIN, or let the command prompt for it."),
                RvError::UserAlreadyLoggedIn => Self::new(
                    "already_logged_in",
                    "The token user is already logged in.",
                ),
                RvError::TokenNotPresent | RvError::DeviceRemoved => Self::new(
                    "token_not_present",
                    "The token is not present in the selected slot.",
                )
                .with_hint("Reconnect the dongle and run `qrsign-cli slots` again."),
                RvError::MechanismInvalid | RvError::FunctionNotSupported => Self::new(
                    "mechanism_unsupported",
                    "The token or PKCS#11 module does not support this mechanism.",
                )
                .with_hint(
                    "The bundled Feitian/HYP2003 module advertises RSA key generation but not EC key generation.",
                ),
                RvError::TemplateInconsistent => Self::new(
                    "template_inconsistent",
                    "The token rejected the object template.",
                )
                .with_hint(
                    "This token only supports on-token key generation. Importing an external private key is normally rejected with CKR_TEMPLATE_INCONSISTENT.",
                ),
                RvError::AttributeTypeInvalid | RvError::AttributeValueInvalid => Self::new(
                    "attribute_invalid",
                    "The token rejected one of the requested object attributes.",
                ),
                RvError::DataLenRange | RvError::EncryptedDataLenRange => Self::new(
                    "data_length_invalid",
                    "The data length is not valid for this RSA mechanism.",
                )
                .with_hint(
                    "PKCS#1 v1.5 encryption accepts at most key_bytes - 11 plaintext bytes and a ciphertext of exactly key_bytes bytes.",
                ),
                RvError::EncryptedDataInvalid | RvError::DataInvalid => Self::new(
                    "invalid_ciphertext",
                    "The token rejected the ciphertext as invalid.",
                )
                .with_hint(
                    "Check that the ciphertext was produced by the matching public key with CKM_RSA_PKCS.",
                ),
                RvError::KeyTypeInconsistent | RvError::KeyHandleInvalid => Self::new(
                    "key_type_inconsistent",
                    "The selected key cannot be used for this operation.",
                )
                .with_hint(
                    "Encrypt needs a token RSA public key; decrypt needs the matching token RSA private key.",
                ),
                RvError::GeneralError => Self::new(
                    "token_general_error",
                    "The vendor module reported CKR_GENERAL_ERROR for this token.",
                )
                .with_hint(
                    "This usually means the token is erased, uninitialized, or not recognized by the vendor firmware. Reinitialize it with the correct SO PIN, or use the vendor HyperPKI Manager.",
                ),
                RvError::CryptokiAlreadyInitialized => Self::new(
                    "already_initialized",
                    "The PKCS#11 library was already initialized.",
                ),
                _ => Self::new(
                    "pkcs11_error",
                    format!("PKCS#11 operation failed: {rv:?}."),
                ),
            },
            CryptokiError::LibraryLoading(_) => Self::new(
                "module_load_failed",
                "The PKCS#11 module could not be loaded.",
            )
            .with_hint("Check the module path and whether the vendor library is executable."),
            CryptokiError::NotSupported => Self::new(
                "not_supported",
                "This operation is not supported by the loaded module.",
            ),
            _ => Self::new("pkcs11_error", "The token operation failed."),
        };

        mapped.message = format!("{action}: {}", mapped.message);
        mapped.details = Some(error.to_string());
        mapped
    }

    /// A compact error string suitable for slot/token discovery output.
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

impl fmt::Display for AppError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for AppError {}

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
    ///
    /// The original CKR return-code name and hex value are always preserved
    /// in `details`, so failures can be cross-referenced against the
    /// PKCS#11 specification.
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
                RvError::PinInvalid | RvError::PinLenRange => Self::new(
                    "invalid_pin",
                    "The token rejected the PIN value or its length.",
                )
                .with_hint("Use a PIN supported by the token's PIN length range."),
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
                RvError::UserAlreadyLoggedIn | RvError::UserAnotherAlreadyLoggedIn => Self::new(
                    "already_logged_in",
                    "The token user is already logged in.",
                ),
                RvError::TokenNotPresent | RvError::DeviceRemoved => Self::new(
                    "token_not_present",
                    "The token is not present in the selected slot.",
                )
                .with_hint("Reconnect the dongle and run `qrsign-cli slots` again."),
                RvError::TokenNotRecognized => Self::new(
                    "token_not_recognized",
                    "The PKCS#11 module does not recognize the token in this slot.",
                )
                .with_hint(
                    "Reinsert the token; if the problem persists the token may need vendor reinitialization.",
                ),
                RvError::MechanismInvalid | RvError::FunctionNotSupported => Self::new(
                    "mechanism_unsupported",
                    "The token or PKCS#11 module does not support this mechanism.",
                )
                .with_hint(
                    "Run `qrsign-cli capabilities` to compare the mechanisms the token advertises with the ones this CLI exposes.",
                ),
                RvError::MechanismParamInvalid => Self::new(
                    "mechanism_param_invalid",
                    "The token rejected the mechanism parameters.",
                )
                .with_hint(
                    "Check the mechanism-specific parameters (for example PSS salt length or OAEP parameters).",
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
                RvError::AttributeReadOnly => Self::new(
                    "attribute_read_only",
                    "This object attribute is read-only on this token.",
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
                RvError::ObjectHandleInvalid => Self::new(
                    "object_not_found",
                    "The token object no longer exists.",
                )
                .with_hint(
                    "Run `qrsign-cli objects` to list the current objects; the object may have been deleted.",
                ),
                RvError::KeyUnextractable => Self::new(
                    "key_unextractable",
                    "The token refuses to release this key material.",
                )
                .with_hint(
                    "Private keys never leave the token; use sign or verify operations instead of exporting.",
                ),
                RvError::SignatureInvalid => Self::new(
                    "signature_invalid",
                    "The token reported the signature as invalid.",
                ),
                RvError::SessionHandleInvalid => Self::new(
                    "session_invalid",
                    "The PKCS#11 session is no longer valid.",
                )
                .with_hint(
                    "Retry the command; a transient session loss usually succeeds on a second attempt.",
                ),
                RvError::DeviceError => Self::new(
                    "device_error",
                    "The token reported a device error.",
                )
                .with_hint(
                    "Reinsert the token and retry; if the error persists the token or its firmware may be faulty.",
                ),
                RvError::FunctionFailed => Self::new(
                    "function_failed",
                    "The vendor module reported CKR_FUNCTION_FAILED.",
                )
                .with_hint(
                    "Retry once; if the error persists, reinsert the token. This firmware uses the code for a variety of internal failures.",
                ),
                RvError::GeneralError => Self::new(
                    "token_general_error",
                    "The vendor module reported CKR_GENERAL_ERROR for this token.",
                )
                .with_hint(
                    "This usually means the token is erased, uninitialized, or the operation is not \
                     supported by the vendor firmware. The HYP2003 also reports this code for \
                     unsupported mechanisms (for example SHA-1 RSA signing) and for failed RSA \
                     PKCS#1 v1.5 signature verification instead of CKR_SIGNATURE_INVALID. If other \
                     operations succeed, treat this as an operation-level rejection; otherwise \
                     reinitialize with the correct SO PIN or use the vendor HyperPKI Manager.",
                ),
                RvError::CryptokiAlreadyInitialized => Self::new(
                    "already_initialized",
                    "The PKCS#11 library was already initialized.",
                ),
                _ => {
                    let (name, hex) = ckr_identity(rv);
                    Self::new(
                        "pkcs11_error",
                        format!("PKCS#11 operation failed with {name} ({hex})."),
                    )
                }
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
        mapped.details = match &error {
            CryptokiError::Pkcs11(rv, function) => {
                let (name, hex) = ckr_identity(rv);
                Some(format!("{name} ({hex}) while calling {function:?}: {rv}"))
            }
            _ => Some(error.to_string()),
        };
        mapped
    }

    /// A compact error string suitable for slot/token discovery output.
    pub fn describe_cryptoki(error: &CryptokiError) -> String {
        if let CryptokiError::Pkcs11(rv, function) = error {
            let (name, hex) = ckr_identity(rv);
            if matches!(rv, RvError::GeneralError) {
                format!(
                    "{name} ({hex}) while calling {function:?}. The token is likely erased, uninitialized, or not recognized by the vendor firmware."
                )
            } else {
                format!("{name} ({hex}) while calling {function:?}")
            }
        } else {
            error.to_string()
        }
    }
}

/// The PKCS#11 CKR name and numeric code for a cryptoki error variant.
///
/// The table mirrors cryptoki 0.12.1's `From<CK_RV>` mapping; the values are
/// the standard PKCS#11 return codes. `RvError` drops the raw `CK_RV` for
/// mapped variants, so the table is kept here to preserve the original code
/// in CLI output.
fn ckr_code(rv: &RvError) -> (&'static str, u64) {
    match rv {
        RvError::Cancel => ("CKR_CANCEL", 0x00000001),
        RvError::HostMemory => ("CKR_HOST_MEMORY", 0x00000002),
        RvError::SlotIdInvalid => ("CKR_SLOT_ID_INVALID", 0x00000003),
        RvError::GeneralError => ("CKR_GENERAL_ERROR", 0x00000005),
        RvError::FunctionFailed => ("CKR_FUNCTION_FAILED", 0x00000006),
        RvError::ArgumentsBad => ("CKR_ARGUMENTS_BAD", 0x00000007),
        RvError::NoEvent => ("CKR_NO_EVENT", 0x00000008),
        RvError::NeedToCreateThreads => ("CKR_NEED_TO_CREATE_THREADS", 0x00000009),
        RvError::CantLock => ("CKR_CANT_LOCK", 0x0000000A),
        RvError::AttributeReadOnly => ("CKR_ATTRIBUTE_READ_ONLY", 0x00000010),
        RvError::AttributeSensitive => ("CKR_ATTRIBUTE_SENSITIVE", 0x00000011),
        RvError::AttributeTypeInvalid => ("CKR_ATTRIBUTE_TYPE_INVALID", 0x00000012),
        RvError::AttributeValueInvalid => ("CKR_ATTRIBUTE_VALUE_INVALID", 0x00000013),
        RvError::ActionProhibited => ("CKR_ACTION_PROHIBITED", 0x0000001B),
        RvError::DataInvalid => ("CKR_DATA_INVALID", 0x00000020),
        RvError::DataLenRange => ("CKR_DATA_LEN_RANGE", 0x00000021),
        RvError::DeviceError => ("CKR_DEVICE_ERROR", 0x00000030),
        RvError::DeviceMemory => ("CKR_DEVICE_MEMORY", 0x00000031),
        RvError::DeviceRemoved => ("CKR_DEVICE_REMOVED", 0x00000032),
        RvError::EncryptedDataInvalid => ("CKR_ENCRYPTED_DATA_INVALID", 0x00000040),
        RvError::EncryptedDataLenRange => ("CKR_ENCRYPTED_DATA_LEN_RANGE", 0x00000041),
        RvError::FunctionCanceled => ("CKR_FUNCTION_CANCELED", 0x00000050),
        RvError::FunctionNotParallel => ("CKR_FUNCTION_NOT_PARALLEL", 0x00000051),
        RvError::FunctionNotSupported => ("CKR_FUNCTION_NOT_SUPPORTED", 0x00000054),
        RvError::CurveNotSupported => ("CKR_CURVE_NOT_SUPPORTED", 0x00000140),
        RvError::KeyHandleInvalid => ("CKR_KEY_HANDLE_INVALID", 0x00000060),
        RvError::KeySizeRange => ("CKR_KEY_SIZE_RANGE", 0x00000062),
        RvError::KeyTypeInconsistent => ("CKR_KEY_TYPE_INCONSISTENT", 0x00000063),
        RvError::KeyNotNeeded => ("CKR_KEY_NOT_NEEDED", 0x00000064),
        RvError::KeyChanged => ("CKR_KEY_CHANGED", 0x00000065),
        RvError::KeyNeeded => ("CKR_KEY_NEEDED", 0x00000066),
        RvError::KeyIndigestible => ("CKR_KEY_INDIGESTIBLE", 0x00000067),
        RvError::KeyFunctionNotPermitted => ("CKR_KEY_FUNCTION_NOT_PERMITTED", 0x00000068),
        RvError::KeyNotWrappable => ("CKR_KEY_NOT_WRAPPABLE", 0x00000069),
        RvError::KeyUnextractable => ("CKR_KEY_UNEXTRACTABLE", 0x0000006A),
        RvError::MechanismInvalid => ("CKR_MECHANISM_INVALID", 0x00000070),
        RvError::MechanismParamInvalid => ("CKR_MECHANISM_PARAM_INVALID", 0x00000071),
        RvError::ObjectHandleInvalid => ("CKR_OBJECT_HANDLE_INVALID", 0x00000082),
        RvError::OperationActive => ("CKR_OPERATION_ACTIVE", 0x00000090),
        RvError::OperationNotInitialized => ("CKR_OPERATION_NOT_INITIALIZED", 0x00000091),
        RvError::PinIncorrect => ("CKR_PIN_INCORRECT", 0x000000A0),
        RvError::PinInvalid => ("CKR_PIN_INVALID", 0x000000A1),
        RvError::PinLenRange => ("CKR_PIN_LEN_RANGE", 0x000000A2),
        RvError::PinExpired => ("CKR_PIN_EXPIRED", 0x000000A3),
        RvError::PinLocked => ("CKR_PIN_LOCKED", 0x000000A4),
        RvError::SessionClosed => ("CKR_SESSION_CLOSED", 0x000000B0),
        RvError::SessionCount => ("CKR_SESSION_COUNT", 0x000000B1),
        RvError::SessionHandleInvalid => ("CKR_SESSION_HANDLE_INVALID", 0x000000B3),
        RvError::SessionParallelNotSupported => ("CKR_SESSION_PARALLEL_NOT_SUPPORTED", 0x000000B4),
        RvError::SessionReadOnly => ("CKR_SESSION_READ_ONLY", 0x000000B5),
        RvError::SessionExists => ("CKR_SESSION_EXISTS", 0x000000B6),
        RvError::SessionReadOnlyExists => ("CKR_SESSION_READ_ONLY_EXISTS", 0x000000B7),
        RvError::SessionReadWriteSoExists => ("CKR_SESSION_READ_WRITE_SO_EXISTS", 0x000000B8),
        RvError::SignatureInvalid => ("CKR_SIGNATURE_INVALID", 0x000000C0),
        RvError::SignatureLenRange => ("CKR_SIGNATURE_LEN_RANGE", 0x000000C1),
        RvError::TemplateIncomplete => ("CKR_TEMPLATE_INCOMPLETE", 0x000000D0),
        RvError::TemplateInconsistent => ("CKR_TEMPLATE_INCONSISTENT", 0x000000D1),
        RvError::TokenNotPresent => ("CKR_TOKEN_NOT_PRESENT", 0x000000E0),
        RvError::TokenNotRecognized => ("CKR_TOKEN_NOT_RECOGNIZED", 0x000000E1),
        RvError::TokenWriteProtected => ("CKR_TOKEN_WRITE_PROTECTED", 0x000000E2),
        RvError::UnwrappingKeyHandleInvalid => ("CKR_UNWRAPPING_KEY_HANDLE_INVALID", 0x000000F0),
        RvError::UnwrappingKeySizeRange => ("CKR_UNWRAPPING_KEY_SIZE_RANGE", 0x000000F1),
        RvError::UnwrappingKeyTypeInconsistent => {
            ("CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT", 0x000000F2)
        }
        RvError::UserAlreadyLoggedIn => ("CKR_USER_ALREADY_LOGGED_IN", 0x00000100),
        RvError::UserNotLoggedIn => ("CKR_USER_NOT_LOGGED_IN", 0x00000101),
        RvError::UserPinNotInitialized => ("CKR_USER_PIN_NOT_INITIALIZED", 0x00000102),
        RvError::UserTypeInvalid => ("CKR_USER_TYPE_INVALID", 0x00000103),
        RvError::UserAnotherAlreadyLoggedIn => ("CKR_USER_ANOTHER_ALREADY_LOGGED_IN", 0x00000104),
        RvError::UserTooManyTypes => ("CKR_USER_TOO_MANY_TYPES", 0x00000105),
        RvError::WrappedKeyInvalid => ("CKR_WRAPPED_KEY_INVALID", 0x00000110),
        RvError::WrappedKeyLenRange => ("CKR_WRAPPED_KEY_LEN_RANGE", 0x00000112),
        RvError::WrappingKeyHandleInvalid => ("CKR_WRAPPING_KEY_HANDLE_INVALID", 0x00000113),
        RvError::WrappingKeySizeRange => ("CKR_WRAPPING_KEY_SIZE_RANGE", 0x00000114),
        RvError::WrappingKeyTypeInconsistent => ("CKR_WRAPPING_KEY_TYPE_INCONSISTENT", 0x00000115),
        RvError::RandomSeedNotSupported => ("CKR_RANDOM_SEED_NOT_SUPPORTED", 0x00000120),
        RvError::RandomNoRng => ("CKR_RANDOM_NO_RNG", 0x00000121),
        RvError::DomainParamsInvalid => ("CKR_DOMAIN_PARAMS_INVALID", 0x00000130),
        RvError::BufferTooSmall => ("CKR_BUFFER_TOO_SMALL", 0x00000150),
        RvError::SavedStateInvalid => ("CKR_SAVED_STATE_INVALID", 0x00000160),
        RvError::InformationSensitive => ("CKR_INFORMATION_SENSITIVE", 0x00000170),
        RvError::StateUnsaveable => ("CKR_STATE_UNSAVEABLE", 0x00000180),
        RvError::CryptokiNotInitialized => ("CKR_CRYPTOKI_NOT_INITIALIZED", 0x00000190),
        RvError::CryptokiAlreadyInitialized => ("CKR_CRYPTOKI_ALREADY_INITIALIZED", 0x00000191),
        RvError::MutexBad => ("CKR_MUTEX_BAD", 0x000001A0),
        RvError::MutexNotLocked => ("CKR_MUTEX_NOT_LOCKED", 0x000001A1),
        RvError::NewPinMode => ("CKR_NEW_PIN_MODE", 0x000001B0),
        RvError::NextOtp => ("CKR_NEXT_OTP", 0x000001B1),
        RvError::ExceededMaxIterations => ("CKR_EXCEEDED_MAX_ITERATIONS", 0x000001B5),
        RvError::FipsSelfTestFailed => ("CKR_FIPS_SELF_TEST_FAILED", 0x000001B6),
        RvError::LibraryLoadFailed => ("CKR_LIBRARY_LOAD_FAILED", 0x000001B7),
        RvError::PinTooWeak => ("CKR_PIN_TOO_WEAK", 0x000001B8),
        RvError::PublicKeyInvalid => ("CKR_PUBLIC_KEY_INVALID", 0x000001B9),
        RvError::FunctionRejected => ("CKR_FUNCTION_REJECTED", 0x00000200),
        RvError::VendorDefined(code) => ("CKR_VENDOR_DEFINED", *code),
        RvError::UnknownErrorCode(code) => ("unmapped CKR", *code),
    }
}

/// The CKR return-code name and hex value for display, e.g.
/// `("CKR_PIN_INCORRECT", "0x000000a0")`.
///
/// The hex preserves the exact value the token or module returned so the
/// error can be cross-referenced against the PKCS#11 specification.
pub fn ckr_identity(rv: &RvError) -> (String, String) {
    let (name, code) = ckr_code(rv);
    (name.to_string(), format!("0x{code:08x}"))
}

impl fmt::Display for AppError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for AppError {}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptoki::context::Function;

    #[test]
    fn pin_incorrect_maps_and_keeps_hex_code() {
        let error = AppError::from_cryptoki(
            CryptokiError::Pkcs11(RvError::PinIncorrect, Function::Login),
            "Logging in",
        );
        assert_eq!(error.code, "pin_incorrect");
        assert!(error.message.starts_with("Logging in: "));
        let details = error.details.as_deref().expect("details");
        assert!(details.contains("CKR_PIN_INCORRECT"));
        assert!(details.contains("0x000000a0"));
        assert!(details.contains("while calling Login"));
    }

    #[test]
    fn fallback_arm_includes_name_and_hex() {
        let error = AppError::from_cryptoki(
            CryptokiError::Pkcs11(RvError::MutexBad, Function::GetSlotList),
            "Listing slots",
        );
        assert_eq!(error.code, "pkcs11_error");
        assert!(error.message.contains("CKR_MUTEX_BAD"));
        assert!(error.message.contains("0x000001a0"));
    }

    #[test]
    fn vendor_and_unknown_codes_keep_their_values() {
        let vendor = ckr_identity(&RvError::VendorDefined(0x8000_0123));
        assert_eq!(vendor.0, "CKR_VENDOR_DEFINED");
        assert_eq!(vendor.1, "0x80000123");

        let unknown = ckr_identity(&RvError::UnknownErrorCode(0x0000_1234));
        assert_eq!(unknown.0, "unmapped CKR");
        assert_eq!(unknown.1, "0x00001234");
    }

    #[test]
    fn describe_cryptoki_includes_hex() {
        let described = AppError::describe_cryptoki(&CryptokiError::Pkcs11(
            RvError::DeviceRemoved,
            Function::GetTokenInfo,
        ));
        assert!(described.contains("CKR_DEVICE_REMOVED"));
        assert!(described.contains("0x00000032"));
        assert!(described.contains("GetTokenInfo"));

        let general = AppError::describe_cryptoki(&CryptokiError::Pkcs11(
            RvError::GeneralError,
            Function::GetTokenInfo,
        ));
        assert!(general.contains("CKR_GENERAL_ERROR"));
        assert!(general.contains("erased"));
    }

    #[test]
    fn object_handle_invalid_maps_to_object_not_found() {
        let error = AppError::from_cryptoki(
            CryptokiError::Pkcs11(RvError::ObjectHandleInvalid, Function::DestroyObject),
            "Deleting the object",
        );
        assert_eq!(error.code, "object_not_found");
        let details = error.details.as_deref().expect("details");
        assert!(details.contains("CKR_OBJECT_HANDLE_INVALID"));
        assert!(details.contains("0x00000082"));
    }
}

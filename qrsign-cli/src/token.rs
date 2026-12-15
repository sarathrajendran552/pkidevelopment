use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as CryptokiError, RvError},
    mechanism::{Mechanism, MechanismType},
    object::{Attribute, AttributeType, CertificateType, KeyType, ObjectClass, ObjectHandle},
    session::{Session, SessionState, UserType},
    slot::{Slot, TokenInfo},
    types::{AuthPin, Ulong},
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_parser::{parse_x509_certificate, public_key::PublicKey};

use crate::{
    cert::{ParsedCertificate, decode_certificate_input, parse_certificate},
    error::AppError,
};

static GENERATED_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct TokenService {
    context: Pkcs11,
    module_path: PathBuf,
    operation_lock: Arc<Mutex<()>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenSummary {
    pub label: String,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub hardware_version: String,
    pub firmware_version: String,
    pub min_pin_length: usize,
    pub max_pin_length: usize,
    pub flags: Vec<String>,
    pub token_initialized: bool,
    pub user_pin_initialized: bool,
    pub user_pin_locked: bool,
    pub so_pin_locked: bool,
    pub user_pin_to_be_changed: bool,
    pub so_pin_to_be_changed: bool,
    pub login_required: bool,
    pub error_state: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlotSummary {
    pub slot_id: u64,
    pub slot_description: String,
    pub slot_manufacturer: String,
    pub token_present: bool,
    pub removable_device: bool,
    pub hardware_slot: bool,
    pub token: Option<TokenSummary>,
    pub token_error: Option<String>,
    pub mechanisms: Vec<String>,
    pub mechanism_error: Option<String>,
    pub ec_keygen_supported: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeySummary {
    pub class: String,
    pub id_hex: Option<String>,
    pub label: Option<String>,
    pub key_type: Option<String>,
    pub key_bits: Option<usize>,
    pub usage: Vec<String>,
    pub access: Vec<String>,
    pub ec_params_der_hex: Option<String>,
}

/// RSA public-key material read directly from the token.
#[derive(Debug, Clone)]
pub struct TokenRsaPublicKey {
    pub slot_id: u64,
    pub id_hex: String,
    pub label: Option<String>,
    pub modulus: Vec<u8>,
    pub public_exponent: Vec<u8>,
    pub key_bits: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateEntry {
    pub id_hex: Option<String>,
    pub label: Option<String>,
    pub certificate: Option<ParsedCertificate>,
    pub parse_error: Option<String>,
    pub has_private_key: bool,
    pub private_key_label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjectList {
    pub slot_id: u64,
    pub token_label: Option<String>,
    pub pin_used: bool,
    pub certificates: Vec<CertificateEntry>,
    pub public_keys: Vec<KeySummary>,
    pub private_keys: Vec<KeySummary>,
    pub secret_keys: Vec<KeySummary>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateList {
    pub slot_id: u64,
    pub token_label: Option<String>,
    pub pin_used: bool,
    pub certificates: Vec<CertificateEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyGenerationResult {
    pub slot_id: u64,
    pub id_hex: String,
    pub label: String,
    pub key_type: String,
    pub key_bits: Option<usize>,
    pub mechanism: String,
    pub public_key: Option<KeySummary>,
    pub private_key: Option<KeySummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateImportResult {
    pub slot_id: u64,
    pub id_hex: String,
    pub label: String,
    pub replaced_existing: usize,
    pub certificate: ParsedCertificate,
}

#[derive(Debug, Clone, Serialize)]
pub struct AesKeyGenerationResult {
    pub slot_id: u64,
    pub id_hex: String,
    pub label: String,
    pub key_type: String,
    pub key_bits: usize,
    pub mechanism: String,
    pub key: Option<KeySummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignResult {
    pub slot_id: u64,
    pub key_id_hex: String,
    pub mechanism: String,
    pub message_sha256: String,
    pub signature_base64: String,
    pub signature_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EncryptResult {
    pub slot_id: u64,
    pub key_id_hex: String,
    pub mechanism: String,
    pub plaintext_bytes: usize,
    pub ciphertext_base64: String,
    pub ciphertext_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecryptResult {
    pub slot_id: u64,
    pub key_id_hex: String,
    pub mechanism: String,
    pub ciphertext_bytes: usize,
    pub plaintext_base64: String,
    pub plaintext_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenInitResult {
    pub slot_id: u64,
    pub label: String,
    pub user_pin_initialized: bool,
    pub token: Option<TokenSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PinChangeResult {
    pub slot_id: u64,
    pub role: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PinInfo {
    pub slot_id: u64,
    pub token_label: Option<String>,
    pub so_pin_max_retries: u8,
    pub so_pin_current_counter: u8,
    pub user_pin_max_retries: u8,
    pub user_pin_current_counter: u8,
    pub pin_flags: u64,
    pub pin_flags_hex: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenLabelResult {
    pub slot_id: u64,
    pub old_label: String,
    pub new_label: String,
    pub role: String,
    pub label_changed: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Curve {
    pub name: &'static str,
    pub oid: &'static str,
    #[serde(skip)]
    pub der: &'static [u8],
    pub bits: usize,
}

pub const CURVES: &[Curve] = &[
    Curve {
        name: "P-256 (prime256v1)",
        oid: "1.2.840.10045.3.1.7",
        der: &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
        bits: 256,
    },
    Curve {
        name: "P-384 (secp384r1)",
        oid: "1.3.132.0.34",
        der: &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22],
        bits: 384,
    },
    Curve {
        name: "P-521 (secp521r1)",
        oid: "1.3.132.0.35",
        der: &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23],
        bits: 521,
    },
    Curve {
        name: "secp256k1",
        oid: "1.3.132.0.10",
        der: &[0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x0a],
        bits: 256,
    },
];

#[cfg(unix)]
mod vendor {
    use super::*;
    use std::{ffi::CString, os::unix::ffi::OsStrExt, ptr};

    type CkRv = libc::c_ulong;

    const CKR_OK: CkRv = 0;
    const CKU_SO: CkRv = 0;
    const CKU_USER: CkRv = 1;

    const AUX_FUNC_VERSION_LEN: usize = 2;
    const AUX_FUNC_MAX_COUNT: usize = 20;
    const EP_SET_TOKEN_LABEL: usize = 1;
    const EP_GET_PIN_INFO: usize = 2;
    const AUX_PIN_INFO_FIXED_LEN: usize = 4;

    type GetAuxFunctionList = unsafe extern "C" fn(*mut *mut libc::c_void) -> CkRv;
    type SetTokenLabel = unsafe extern "C" fn(CkRv, CkRv, *const u8, CkRv, *const u8) -> CkRv;
    type GetPinInfo = unsafe extern "C" fn(CkRv, *mut u8) -> CkRv;

    struct VendorModule {
        handle: *mut libc::c_void,
        table: *const u8,
    }

    impl VendorModule {
        fn load(module_path: &Path) -> Result<Self, AppError> {
            let path = CString::new(module_path.as_os_str().as_bytes()).map_err(|_| {
                AppError::new(
                    "vendor_module_load_failed",
                    "The PKCS#11 module path contains an embedded NUL byte.",
                )
            })?;

            let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if handle.is_null() {
                return Err(AppError::new(
                    "vendor_module_load_failed",
                    "The PKCS#11 module could not be opened for vendor auxiliary functions.",
                )
                .with_hint("Check the module path and the dynamic loader output.")
                .with_details(last_dl_error()));
            }

            let symbol = unsafe { libc::dlsym(handle, c"E_GetAuxFunctionList".as_ptr()) };
            if symbol.is_null() {
                unsafe {
                    libc::dlclose(handle);
                }
                return Err(AppError::new(
                    "vendor_extension_unsupported",
                    "The loaded PKCS#11 module does not export E_GetAuxFunctionList.",
                )
                .with_hint(
                    "This CLI needs the Feitian/HYP2003 vendor module for `pin info` and `token label`.",
                )
                .with_details(last_dl_error()));
            }

            let get_aux: GetAuxFunctionList = unsafe { std::mem::transmute(symbol) };
            let mut table = ptr::null_mut();
            let rv = unsafe { get_aux(&mut table) };
            if rv != CKR_OK {
                unsafe {
                    libc::dlclose(handle);
                }
                return Err(vendor_error(
                    rv,
                    "E_GetAuxFunctionList",
                    "Loading the vendor auxiliary function table",
                ));
            }
            if table.is_null() {
                unsafe {
                    libc::dlclose(handle);
                }
                return Err(AppError::new(
                    "vendor_extension_error",
                    "The vendor module returned an empty auxiliary function table.",
                ));
            }

            Ok(Self {
                handle,
                table: table.cast::<u8>(),
            })
        }

        fn function(&self, index: usize, name: &str) -> Result<*mut libc::c_void, AppError> {
            if index >= AUX_FUNC_MAX_COUNT {
                return Err(AppError::new(
                    "vendor_extension_unsupported",
                    format!("{name} is outside the vendor auxiliary function table."),
                ));
            }

            // AUX_FUNC_LIST is packed: CK_VERSION (2 bytes), then pFunc[].
            let offset = AUX_FUNC_VERSION_LEN + index * std::mem::size_of::<*mut libc::c_void>();
            let function =
                unsafe { ptr::read_unaligned(self.table.add(offset).cast::<*mut libc::c_void>()) };
            if function.is_null() {
                return Err(AppError::new(
                    "vendor_extension_unsupported",
                    format!("The vendor module does not provide {name}."),
                )
                .with_hint(
                    "This firmware or module build may be older than the CLI's vendor-extension support.",
                ));
            }
            Ok(function)
        }
    }

    impl Drop for VendorModule {
        fn drop(&mut self) {
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }

    pub fn get_pin_info(module_path: &Path, slot_id: u64) -> Result<PinInfo, AppError> {
        let module = VendorModule::load(module_path)?;
        let function = module.function(EP_GET_PIN_INFO, "EP_GetPinInfo")?;
        let get_pin_info: GetPinInfo = unsafe { std::mem::transmute(function) };

        let mut raw = [0u8; AUX_PIN_INFO_FIXED_LEN + std::mem::size_of::<libc::c_ulong>()];
        let rv = unsafe { get_pin_info(slot_id as CkRv, raw.as_mut_ptr()) };
        if rv != CKR_OK {
            return Err(vendor_error(
                rv,
                "EP_GetPinInfo",
                "Reading vendor PIN information",
            ));
        }

        let pin_flags = unsafe {
            ptr::read_unaligned(
                raw.as_ptr()
                    .add(AUX_PIN_INFO_FIXED_LEN)
                    .cast::<libc::c_ulong>(),
            )
        } as u64;

        Ok(PinInfo {
            slot_id,
            token_label: None,
            so_pin_max_retries: raw[0],
            so_pin_current_counter: raw[1],
            user_pin_max_retries: raw[2],
            user_pin_current_counter: raw[3],
            pin_flags,
            pin_flags_hex: format!("0x{pin_flags:x}"),
        })
    }

    pub fn set_token_label(
        module_path: &Path,
        slot_id: u64,
        role: &str,
        pin: &str,
        label: &str,
    ) -> Result<(), AppError> {
        let user_type = match role {
            "user" => CKU_USER,
            "so" => CKU_SO,
            _ => {
                return Err(AppError::bad_request(
                    "invalid_role",
                    "Role must be \"user\" or \"so\".",
                ));
            }
        };

        let label = CString::new(label).map_err(|_| {
            AppError::bad_request(
                "invalid_token_label",
                "The token label contains an embedded NUL byte.",
            )
        })?;
        let pin = CString::new(pin).map_err(|_| {
            AppError::bad_request("invalid_pin", "The PIN contains an embedded NUL byte.")
        })?;

        let module = VendorModule::load(module_path)?;
        let function = module.function(EP_SET_TOKEN_LABEL, "EP_SetTokenLabel")?;
        let set_token_label: SetTokenLabel = unsafe { std::mem::transmute(function) };

        let rv = unsafe {
            set_token_label(
                slot_id as CkRv,
                user_type,
                pin.as_ptr().cast::<u8>(),
                pin.as_bytes().len() as CkRv,
                label.as_ptr().cast::<u8>(),
            )
        };
        if rv != CKR_OK {
            return Err(vendor_error(
                rv,
                "EP_SetTokenLabel",
                "Changing the token label",
            ));
        }
        Ok(())
    }

    fn last_dl_error() -> String {
        unsafe {
            let error = libc::dlerror();
            if error.is_null() {
                "The dynamic loader did not provide an error message.".to_string()
            } else {
                std::ffi::CStr::from_ptr(error)
                    .to_string_lossy()
                    .into_owned()
            }
        }
    }

    fn vendor_error(rv: CkRv, function: &str, action: &str) -> AppError {
        let code = rv;
        let mut mapped = match code {
            0x0000_0003 => AppError::new("invalid_slot", "The token slot ID is not valid."),
            0x0000_0005 => AppError::new(
                "token_general_error",
                "The vendor module reported CKR_GENERAL_ERROR for this token.",
            )
            .with_hint(
                "Check `qrsign-cli slots` and `qrsign-cli pin info`. Do not retry PINs blindly.",
            ),
            0x0000_0006 => AppError::new(
                "vendor_extension_failed",
                "The vendor auxiliary function failed without a more specific error.",
            ),
            0x0000_0007 => AppError::new(
                "vendor_arguments_bad",
                "The vendor auxiliary function rejected its arguments.",
            )
            .with_hint("Check the role, PIN, and token label length."),
            0x0000_0054 => AppError::new(
                "vendor_extension_unsupported",
                "The vendor module does not support this auxiliary function.",
            )
            .with_hint(
                "The loaded module may be an older build without EP_SetTokenLabel or EP_GetPinInfo.",
            ),
            0x0000_00a0 => AppError::new(
                "pin_incorrect",
                "The token rejected the PIN. Check it before trying again; repeated wrong attempts can lock the token.",
            )
            .with_hint("Use `pin info` to inspect the retry counters before retrying."),
            0x0000_00a1 | 0x0000_00a2 => AppError::new(
                "invalid_pin",
                "The token rejected the PIN value or its length.",
            )
            .with_hint("Use a PIN supported by the token's PIN length range."),
            0x0000_00a3 => AppError::new("pin_expired", "The token PIN has expired."),
            0x0000_00a4 => AppError::new("pin_locked", "The token PIN is locked.")
                .with_hint("Use the vendor/PUK administration workflow instead of guessing."),
            0x0000_00e0 | 0x0000_00e2 => AppError::new(
                "token_not_present",
                "The token is not present in the selected slot.",
            )
            .with_hint("Reconnect the dongle and run `qrsign-cli slots` again."),
            0x0000_0100 => AppError::new(
                "already_logged_in",
                "A token user is already logged in.",
            ),
            0x0000_0101 => AppError::new(
                "login_required",
                "The vendor auxiliary function requires a token login.",
            )
            .with_hint("Try the same command with the SO role or with a valid user PIN."),
            0x0000_0102 => AppError::new(
                "pin_not_initialized",
                "The user PIN has not been initialized on this token.",
            ),
            0x0000_0103 => AppError::new(
                "invalid_role",
                "The token rejected the requested PIN role.",
            ),
            _ => AppError::new(
                "vendor_extension_error",
                format!("The vendor auxiliary function returned 0x{code:08x}."),
            ),
        };
        mapped.message = format!("{action}: {}", mapped.message);
        mapped.details = Some(format!("{function} returned 0x{code:08x}."));
        mapped
    }
}

#[cfg(not(unix))]
mod vendor {
    use super::*;

    pub fn get_pin_info(_module_path: &PathBuf, _slot_id: u64) -> Result<PinInfo, AppError> {
        Err(unsupported())
    }

    pub fn set_token_label(
        _module_path: &Path,
        _slot_id: u64,
        _role: &str,
        _pin: &str,
        _label: &str,
    ) -> Result<(), AppError> {
        Err(unsupported())
    }

    fn unsupported() -> AppError {
        AppError::new(
            "vendor_extension_unsupported",
            "Vendor auxiliary functions are only available on Unix/Linux.",
        )
    }
}

impl TokenService {
    pub fn open(module_path: PathBuf) -> Result<Self, AppError> {
        let context = Pkcs11::new(&module_path).map_err(|error| {
            AppError::from_cryptoki(error, "Loading the PKCS#11 module")
                .with_details(module_path.display().to_string())
        })?;

        if let Err(error) =
            context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            && !matches!(
                error,
                CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)
            )
        {
            return Err(AppError::from_cryptoki(
                error,
                "Initializing the PKCS#11 module",
            ));
        }

        Ok(Self {
            context,
            module_path,
            operation_lock: Arc::new(Mutex::new(())),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.operation_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn slot(&self, slot_id: u64) -> Result<Slot, AppError> {
        Slot::try_from(slot_id).map_err(|_| {
            AppError::bad_request(
                "invalid_slot",
                format!("Slot {slot_id} is not a valid PKCS#11 slot ID."),
            )
        })
    }

    pub fn slots(&self) -> Result<Vec<SlotSummary>, AppError> {
        let _guard = self.lock();
        let slots = self
            .context
            .get_all_slots()
            .map_err(|error| AppError::from_cryptoki(error, "Enumerating PKCS#11 slots"))?;

        let mut summaries = Vec::with_capacity(slots.len());
        for slot in slots {
            let slot_info = self.context.get_slot_info(slot).ok();
            let token_info = self.context.get_token_info(slot);
            let mechanisms = self.context.get_mechanism_list(slot);

            let token = token_info.as_ref().ok().map(token_summary);
            let token_error = token_info.as_ref().err().map(AppError::describe_cryptoki);

            let mechanism_names = mechanisms
                .as_ref()
                .map(|list| list.iter().map(ToString::to_string).collect::<Vec<_>>())
                .unwrap_or_default();
            let mechanism_error = mechanisms.as_ref().err().map(AppError::describe_cryptoki);
            let ec_keygen_supported = mechanisms
                .as_ref()
                .map(|list| list.contains(&MechanismType::ECC_KEY_PAIR_GEN))
                .unwrap_or(false);

            summaries.push(SlotSummary {
                slot_id: slot.id(),
                slot_description: slot_info
                    .as_ref()
                    .map(|info| clean_token_string(info.slot_description()))
                    .unwrap_or_else(|| format!("Slot {}", slot.id())),
                slot_manufacturer: slot_info
                    .as_ref()
                    .map(|info| clean_token_string(info.manufacturer_id()))
                    .unwrap_or_default(),
                token_present: slot_info
                    .as_ref()
                    .map(|info| info.token_present())
                    .unwrap_or(token.is_some()),
                removable_device: slot_info
                    .as_ref()
                    .map(|info| info.removable_device())
                    .unwrap_or(false),
                hardware_slot: slot_info
                    .as_ref()
                    .map(|info| info.hardware_slot())
                    .unwrap_or(false),
                token,
                token_error,
                mechanisms: mechanism_names,
                mechanism_error,
                ec_keygen_supported,
            });
        }
        Ok(summaries)
    }

    pub fn list_certificates(
        &self,
        slot_id: u64,
        pin: Option<&str>,
    ) -> Result<CertificateList, AppError> {
        let objects = self.list_objects(slot_id, pin)?;
        Ok(CertificateList {
            slot_id: objects.slot_id,
            token_label: objects.token_label,
            pin_used: objects.pin_used,
            certificates: objects.certificates,
            warnings: objects.warnings,
        })
    }

    pub fn list_objects(&self, slot_id: u64, pin: Option<&str>) -> Result<ObjectList, AppError> {
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let token_label = self
            .context
            .get_token_info(slot)
            .ok()
            .map(|info| clean_token_string(info.label()));

        self.with_session(
            slot,
            false,
            pin,
            "Listing objects on the token",
            |session| {
                let mut warnings = Vec::new();

                let certificate_handles = session
                    .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
                    .map_err(|error| {
                        AppError::from_cryptoki(error, "Listing certificate objects")
                    })?;

                let public_handles =
                    match session.find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY)]) {
                        Ok(handles) => handles,
                        Err(error) => {
                            warnings.push(AppError::describe_cryptoki(&error));
                            Vec::new()
                        }
                    };

                let private_handles =
                    match session.find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)]) {
                        Ok(handles) => handles,
                        Err(error) => {
                            warnings.push(format!(
                                "Private keys could not be listed: {}",
                                AppError::describe_cryptoki(&error)
                            ));
                            Vec::new()
                        }
                    };

                let secret_handles =
                    match session.find_objects(&[Attribute::Class(ObjectClass::SECRET_KEY)]) {
                        Ok(handles) => handles,
                        Err(error) => {
                            warnings.push(format!(
                                "Secret keys could not be listed: {}",
                                AppError::describe_cryptoki(&error)
                            ));
                            Vec::new()
                        }
                    };

                let mut public_keys = Vec::with_capacity(public_handles.len());
                for handle in public_handles {
                    match key_summary(session, handle, "public_key") {
                        Ok(key) => public_keys.push(key),
                        Err(error) => warnings.push(error.message),
                    }
                }

                let bits_by_id: HashMap<Vec<u8>, usize> = public_keys
                    .iter()
                    .filter_map(|key| {
                        let id = key.id_hex.as_ref()?;
                        let bytes = parse_hex_id(id).ok()?;
                        Some((bytes, key.key_bits?))
                    })
                    .collect();

                let mut private_keys = Vec::with_capacity(private_handles.len());
                for handle in private_handles {
                    match key_summary(session, handle, "private_key") {
                        Ok(mut key) => {
                            if key.key_bits.is_none()
                                && let Some(id) =
                                    key.id_hex.as_ref().and_then(|id| parse_hex_id(id).ok())
                            {
                                key.key_bits = bits_by_id.get(&id).copied();
                            }
                            private_keys.push(key);
                        }
                        Err(error) => warnings.push(error.message),
                    }
                }

                let private_by_id: HashMap<Vec<u8>, &KeySummary> = private_keys
                    .iter()
                    .filter_map(|key| {
                        let id = parse_hex_id(key.id_hex.as_deref()?).ok()?;
                        Some((id, key))
                    })
                    .collect();

                let mut secret_keys = Vec::with_capacity(secret_handles.len());
                for handle in secret_handles {
                    match secret_key_summary(session, handle) {
                        Ok(key) => secret_keys.push(key),
                        Err(error) => warnings.push(error.message),
                    }
                }

                let mut certificates = Vec::with_capacity(certificate_handles.len());
                for handle in certificate_handles {
                    let attributes = match session.get_attributes(
                        handle,
                        &[
                            AttributeType::Id,
                            AttributeType::Label,
                            AttributeType::Value,
                        ],
                    ) {
                        Ok(attributes) => attributes,
                        Err(error) => {
                            warnings.push(format!(
                                "A certificate object could not be read: {}",
                                AppError::describe_cryptoki(&error)
                            ));
                            continue;
                        }
                    };

                    let mut id = None;
                    let mut label = None;
                    let mut value = None;
                    for attribute in attributes {
                        match attribute {
                            Attribute::Id(bytes) => id = Some(bytes),
                            Attribute::Label(bytes) => {
                                label = Some(String::from_utf8_lossy(&bytes).to_string())
                            }
                            Attribute::Value(bytes) => value = Some(bytes),
                            _ => {}
                        }
                    }

                    let (certificate, parse_error) = match value {
                        Some(der) => match parse_certificate(&der) {
                            Ok(parsed) => (Some(parsed), None),
                            Err(error) => (None, Some(error.message)),
                        },
                        None => (
                            None,
                            Some("The certificate object has no CKA_VALUE.".to_string()),
                        ),
                    };

                    let id_hex = id.as_ref().map(|bytes| format_hex_id(bytes));
                    let private_key_label = id
                        .as_ref()
                        .and_then(|id| private_by_id.get(id))
                        .and_then(|key| key.label.clone());

                    certificates.push(CertificateEntry {
                        id_hex,
                        label,
                        certificate,
                        parse_error,
                        has_private_key: id
                            .as_ref()
                            .map(|id| private_by_id.contains_key(id))
                            .unwrap_or(false),
                        private_key_label,
                    });
                }

                certificates.sort_by(|left, right| left.id_hex.cmp(&right.id_hex));

                Ok(ObjectList {
                    slot_id,
                    token_label,
                    pin_used: pin.is_some(),
                    certificates,
                    public_keys,
                    private_keys,
                    secret_keys,
                    warnings,
                })
            },
        )
    }

    pub fn generate_rsa_key(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        key_bits: usize,
    ) -> Result<KeyGenerationResult, AppError> {
        validate_login_pin(pin)?;
        if !matches!(key_bits, 1024 | 2048) {
            return Err(AppError::bad_request(
                "invalid_key_size",
                "This token advertises RSA-1024 and RSA-2048 key generation only.",
            ));
        }
        let label = validate_label(label)?;
        let id = match id {
            Some(value) if !value.trim().is_empty() => parse_hex_id(value)?,
            _ => generate_object_id(&label),
        };

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);

        self.with_session(
            slot,
            true,
            Some(pin),
            "Generating an RSA keypair",
            |session| {
                ensure_object_id_available(session, &id)?;

                let public_template = [
                    Attribute::Class(ObjectClass::PUBLIC_KEY),
                    Attribute::KeyType(KeyType::RSA),
                    Attribute::Token(true),
                    Attribute::Private(false),
                    Attribute::ModulusBits(Ulong::try_from(key_bits)?),
                    Attribute::PublicExponent(vec![0x01, 0x00, 0x01]),
                    Attribute::Id(id.clone()),
                    Attribute::Label(label.as_bytes().to_vec()),
                    Attribute::Encrypt(true),
                    Attribute::Verify(true),
                    Attribute::Wrap(true),
                ];
                let private_template = [
                    Attribute::Class(ObjectClass::PRIVATE_KEY),
                    Attribute::KeyType(KeyType::RSA),
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sensitive(true),
                    Attribute::Extractable(false),
                    Attribute::Id(id.clone()),
                    Attribute::Label(label.as_bytes().to_vec()),
                    Attribute::Decrypt(true),
                    Attribute::Sign(true),
                    Attribute::Unwrap(true),
                ];

                session
                    .generate_key_pair(
                        &Mechanism::RsaPkcsKeyPairGen,
                        &public_template,
                        &private_template,
                    )
                    .map_err(|error| {
                        AppError::from_cryptoki(error, "Generating the RSA keypair")
                    })?;

                let mut public_key = find_key(session, ObjectClass::PUBLIC_KEY, &id, "public_key")?;
                let mut private_key =
                    find_key(session, ObjectClass::PRIVATE_KEY, &id, "private_key")?;
                for key in [public_key.as_mut(), private_key.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    if key.key_bits.is_none() {
                        key.key_bits = Some(key_bits);
                    }
                }

                Ok(KeyGenerationResult {
                    slot_id,
                    id_hex: id_for_result.clone(),
                    label: label.clone(),
                    key_type: "RSA".to_string(),
                    key_bits: public_key.as_ref().and_then(|key| key.key_bits),
                    mechanism: "CKM_RSA_PKCS_KEY_PAIR_GEN".to_string(),
                    public_key,
                    private_key,
                })
            },
        )
    }

    pub fn generate_ec_key(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        curve_name: &str,
        force: bool,
    ) -> Result<KeyGenerationResult, AppError> {
        validate_login_pin(pin)?;
        let label = validate_label(label)?;
        let curve = CURVES
            .iter()
            .find(|curve| {
                curve.name.eq_ignore_ascii_case(curve_name)
                    || curve.oid == curve_name
                    || (curve_name.eq_ignore_ascii_case("P-256")
                        && curve.oid == "1.2.840.10045.3.1.7")
            })
            .copied()
            .ok_or_else(|| {
                AppError::bad_request(
                    "invalid_curve",
                    format!(
                        "Unknown curve {curve_name:?}. Expected one of: {}.",
                        CURVES
                            .iter()
                            .map(|curve| curve.name)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            })?;

        let id = match id {
            Some(value) if !value.trim().is_empty() => parse_hex_id(value)?,
            _ => generate_object_id(&label),
        };

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        let mechanisms = self
            .context
            .get_mechanism_list(slot)
            .map_err(|error| AppError::from_cryptoki(error, "Reading token mechanisms"))?;
        let advertised = mechanisms.contains(&MechanismType::ECC_KEY_PAIR_GEN);
        if !advertised && !force {
            let mut error = AppError::unprocessable(
                "ec_unsupported",
                "This PKCS#11 module does not advertise EC key generation.",
            )
            .with_hint(
                "The loaded module does not advertise CKM_EC_KEY_PAIR_GEN. \
                 Use --force to try the underlying function anyway.",
            )
            .with_details(format!(
                "Advertised mechanisms: {}",
                mechanisms
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            error.message = format!(
                "{} The token may support EC internally, but this vendor module does not expose it.",
                error.message
            );
            return Err(error);
        }

        let id_for_result = format_hex_id(&id);
        self.with_session(
            slot,
            true,
            Some(pin),
            "Generating an EC keypair",
            |session| {
                ensure_object_id_available(session, &id)?;

                let public_template = [
                    Attribute::Class(ObjectClass::PUBLIC_KEY),
                    Attribute::KeyType(KeyType::EC),
                    Attribute::Token(true),
                    Attribute::Private(false),
                    Attribute::EcParams(curve.der.to_vec()),
                    Attribute::Id(id.clone()),
                    Attribute::Label(label.as_bytes().to_vec()),
                    Attribute::Verify(true),
                ];
                let private_template = [
                    Attribute::Class(ObjectClass::PRIVATE_KEY),
                    Attribute::KeyType(KeyType::EC),
                    Attribute::Token(true),
                    Attribute::Private(true),
                    Attribute::Sensitive(true),
                    Attribute::Extractable(false),
                    Attribute::Id(id.clone()),
                    Attribute::Label(label.as_bytes().to_vec()),
                    Attribute::Sign(true),
                ];

                if let Err(error) = session.generate_key_pair(
                    &Mechanism::EccKeyPairGen,
                    &public_template,
                    &private_template,
                ) {
                    let unsupported = matches!(
                        &error,
                        CryptokiError::Pkcs11(
                            RvError::DeviceError
                                | RvError::MechanismInvalid
                                | RvError::FunctionNotSupported,
                            _
                        )
                    );
                    if unsupported {
                        return Err(AppError::unprocessable(
                            "ec_unsupported",
                            "The token rejected EC key generation even though the attempt was forced.",
                        )
                        .with_hint(
                            "The loaded module does not advertise CKM_EC_KEY_PAIR_GEN and returned \
                             an unsupported/device error. Use RSA when EC is unavailable.",
                        )
                        .with_details(error.to_string()));
                    }
                    return Err(AppError::from_cryptoki(
                        error,
                        "Generating the EC keypair",
                    ));
                }

                let mut public_key = find_key(session, ObjectClass::PUBLIC_KEY, &id, "public_key")?;
                let mut private_key =
                    find_key(session, ObjectClass::PRIVATE_KEY, &id, "private_key")?;
                for key in [public_key.as_mut(), private_key.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    if key.key_bits.is_none() {
                        key.key_bits = Some(curve.bits);
                    }
                }

                Ok(KeyGenerationResult {
                    slot_id,
                    id_hex: id_for_result.clone(),
                    label: label.clone(),
                    key_type: "EC".to_string(),
                    key_bits: Some(curve.bits),
                    mechanism: "CKM_EC_KEY_PAIR_GEN".to_string(),
                    public_key,
                    private_key,
                })
            },
        )
    }

    pub fn generate_aes_key(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        key_bits: usize,
    ) -> Result<AesKeyGenerationResult, AppError> {
        validate_login_pin(pin)?;
        if !matches!(key_bits, 128 | 192 | 256) {
            return Err(AppError::bad_request(
                "invalid_key_size",
                "This token advertises AES-128 and AES-256 key generation.",
            ));
        }
        let label = validate_label(label)?;
        let id = match id {
            Some(value) if !value.trim().is_empty() => parse_hex_id(value)?,
            _ => generate_object_id(&label),
        };
        let value_len = Ulong::try_from(key_bits / 8).map_err(|_| {
            AppError::bad_request("invalid_key_size", "The AES key size is out of range.")
        })?;

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);

        self.with_session(slot, true, Some(pin), "Generating an AES key", |session| {
            ensure_object_id_available(session, &id)?;

            let template = [
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::KeyType(KeyType::AES),
                Attribute::Token(true),
                Attribute::Private(false),
                Attribute::Sensitive(true),
                Attribute::Encrypt(true),
                Attribute::Decrypt(true),
                Attribute::ValueLen(value_len),
                Attribute::Id(id.clone()),
                Attribute::Label(label.as_bytes().to_vec()),
            ];

            let handle = session
                .generate_key(&Mechanism::AesKeyGen, &template)
                .map_err(|error| AppError::from_cryptoki(error, "Generating the token AES key"))?;

            let key = secret_key_summary(session, handle).ok();

            Ok(AesKeyGenerationResult {
                slot_id,
                id_hex: id_for_result.clone(),
                label: label.clone(),
                key_type: "AES".to_string(),
                key_bits,
                mechanism: "CKM_AES_KEY_GEN".to_string(),
                key,
            })
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn import_certificate(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        certificate_input: &str,
        format: Option<&str>,
        replace: bool,
    ) -> Result<CertificateImportResult, AppError> {
        validate_login_pin(pin)?;
        let label = validate_label(label)?;
        let der = decode_certificate_input(certificate_input, format)?;
        let certificate = parse_certificate(&der)?;

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(
            slot,
            true,
            Some(pin),
            "Importing the certificate",
            |session| {
                let id = match id {
                    Some(value) if !value.trim().is_empty() => parse_hex_id(value)?,
                    _ => find_matching_key_id(session, &der)?.ok_or_else(|| {
                        AppError::bad_request(
                            "matching_key_not_found",
                            "Could not find an on-token public key that matches this certificate.",
                        )
                        .with_hint(
                            "Enter the CKA_ID of the matching token key explicitly. A certificate \
                             can be imported without a matching key, but it cannot sign.",
                        )
                    })?,
                };

                let existing = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::CERTIFICATE),
                        Attribute::Id(id.clone()),
                    ])
                    .map_err(|error| {
                        AppError::from_cryptoki(error, "Checking for an existing certificate")
                    })?;

                let mut replaced_existing = 0;
                if !existing.is_empty() && !replace {
                    return Err(AppError::conflict(
                        "certificate_exists",
                        "A certificate with this CKA_ID already exists on the token.",
                    )
                    .with_hint("Pass --replace to overwrite the existing certificate."));
                }
                for handle in existing {
                    session.destroy_object(handle).map_err(|error| {
                        AppError::from_cryptoki(error, "Replacing the existing certificate")
                    })?;
                    replaced_existing += 1;
                }

                session
                    .create_object(&[
                        Attribute::Class(ObjectClass::CERTIFICATE),
                        Attribute::CertificateType(CertificateType::X_509),
                        Attribute::Token(true),
                        Attribute::Private(false),
                        Attribute::Id(id.clone()),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::Value(der.clone()),
                    ])
                    .map_err(|error| {
                        AppError::from_cryptoki(error, "Creating the certificate object")
                    })?;

                Ok(CertificateImportResult {
                    slot_id,
                    id_hex: format_hex_id(&id),
                    label,
                    replaced_existing,
                    certificate,
                })
            },
        )
    }

    pub fn sign(
        &self,
        slot_id: u64,
        pin: &str,
        key_id: &str,
        message: &str,
        mechanism_name: &str,
    ) -> Result<SignResult, AppError> {
        validate_login_pin(pin)?;
        if message.is_empty() {
            return Err(AppError::bad_request(
                "empty_message",
                "Write a message before signing.",
            ));
        }
        let id = parse_hex_id(key_id)?;
        let mechanism = match mechanism_name.to_ascii_uppercase().as_str() {
            "SHA256-RSA-PKCS" | "SHA256_RSA_PKCS" => Mechanism::Sha256RsaPkcs,
            "SHA1-RSA-PKCS" | "SHA1_RSA_PKCS" => Mechanism::Sha1RsaPkcs,
            "SHA384-RSA-PKCS" | "SHA384_RSA_PKCS" => Mechanism::Sha384RsaPkcs,
            "SHA512-RSA-PKCS" | "SHA512_RSA_PKCS" => Mechanism::Sha512RsaPkcs,
            other => {
                return Err(AppError::bad_request(
                    "invalid_mechanism",
                    format!("Unsupported signing mechanism {other:?}."),
                ));
            }
        };

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);

        self.with_session(
            slot,
            true,
            Some(pin),
            "Signing with the token key",
            |session| {
                let handles = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::Id(id.clone()),
                    ])
                    .map_err(|error| AppError::from_cryptoki(error, "Finding the private key"))?;
                let key = handles.first().copied().ok_or_else(|| {
                    AppError::not_found(
                        "key_not_found",
                        "No private key with that CKA_ID exists on the token.",
                    )
                })?;

                let signature = session
                    .sign(&mechanism, key, message.as_bytes())
                    .map_err(|error| AppError::from_cryptoki(error, "Signing the message"))?;

                let digest = Sha256::digest(message.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();

                Ok(SignResult {
                    slot_id,
                    key_id_hex: id_for_result.clone(),
                    mechanism: mechanism_name.to_ascii_uppercase(),
                    message_sha256: digest,
                    signature_base64: STANDARD.encode(&signature),
                    signature_bytes: signature.len(),
                })
            },
        )
    }

    /// Encrypt a small payload with the token RSA public key using `CKM_RSA_PKCS`.
    ///
    /// No login is required because only the public key object is used. The
    /// PKCS#1 v1.5 padding limits the plaintext to `key_bytes - 11` bytes.
    pub fn encrypt(
        &self,
        slot_id: u64,
        key_id: &str,
        plaintext: &[u8],
        mechanism_name: &str,
    ) -> Result<EncryptResult, AppError> {
        if plaintext.is_empty() {
            return Err(AppError::bad_request(
                "empty_plaintext",
                "There is no data to encrypt.",
            ));
        }
        let id = parse_hex_id(key_id)?;
        let mechanism = parse_rsa_crypt_mechanism(mechanism_name)?;
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);

        self.with_session(
            slot,
            false,
            None,
            "Encrypting with the token public key",
            |session| {
                let handles = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PUBLIC_KEY),
                        Attribute::Id(id.clone()),
                    ])
                    .map_err(|error| AppError::from_cryptoki(error, "Finding the public key"))?;
                let key = handles.first().copied().ok_or_else(|| {
                    AppError::not_found(
                        "public_key_not_found",
                        "No public key with that CKA_ID exists on the token.",
                    )
                    .with_hint("Run `qrsign-cli objects` to list public keys and their CKA_IDs.")
                })?;

                if let Some(bits) = rsa_modulus_bits(session, key) {
                    let maximum = max_pkcs1_plaintext_len(bits);
                    if plaintext.len() > maximum {
                        return Err(AppError::bad_request(
                            "payload_too_large",
                            format!(
                                "The payload is {} bytes, but a {bits}-bit RSA key can encrypt at \
                                 most {maximum} bytes with PKCS#1 v1.5.",
                                plaintext.len()
                            ),
                        )
                        .with_hint(
                            "RSA encryption is for small secrets, not files. Encrypt a symmetric \
                             key or a short secret instead.",
                        ));
                    }
                }

                let ciphertext = session
                    .encrypt(&mechanism, key, plaintext)
                    .map_err(|error| AppError::from_cryptoki(error, "Encrypting the payload"))?;

                Ok(EncryptResult {
                    slot_id,
                    key_id_hex: id_for_result.clone(),
                    mechanism: mechanism_name.to_ascii_uppercase(),
                    plaintext_bytes: plaintext.len(),
                    ciphertext_base64: STANDARD.encode(&ciphertext),
                    ciphertext_bytes: ciphertext.len(),
                })
            },
        )
    }

    /// Decrypt ciphertext with the token RSA private key using `CKM_RSA_PKCS`.
    ///
    /// This needs the user PIN because the private key is a protected object.
    pub fn decrypt(
        &self,
        slot_id: u64,
        pin: &str,
        key_id: &str,
        ciphertext: &[u8],
        mechanism_name: &str,
    ) -> Result<DecryptResult, AppError> {
        validate_login_pin(pin)?;
        if ciphertext.is_empty() {
            return Err(AppError::bad_request(
                "empty_ciphertext",
                "There is no ciphertext to decrypt.",
            ));
        }
        let id = parse_hex_id(key_id)?;
        let mechanism = parse_rsa_crypt_mechanism(mechanism_name)?;
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);

        self.with_session(
            slot,
            false,
            Some(pin),
            "Decrypting with the token private key",
            |session| {
                let handles = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::Id(id.clone()),
                    ])
                    .map_err(|error| AppError::from_cryptoki(error, "Finding the private key"))?;
                let key = handles.first().copied().ok_or_else(|| {
                    AppError::not_found(
                        "key_not_found",
                        "No private key with that CKA_ID exists on the token.",
                    )
                })?;

                if let Some(bits) =
                    rsa_modulus_bits(session, key).or_else(|| public_key_modulus_bits(session, &id))
                {
                    let expected = rsa_key_bytes(bits);
                    if expected > 0 && ciphertext.len() != expected {
                        return Err(AppError::bad_request(
                            "invalid_ciphertext_length",
                            format!(
                                "The ciphertext is {} bytes, but a {bits}-bit RSA key expects \
                                 exactly {expected} bytes.",
                                ciphertext.len()
                            ),
                        )
                        .with_hint(
                            "Pass the raw ciphertext produced by the matching public key, or its \
                             base64 form with --ciphertext.",
                        ));
                    }
                }

                let plaintext = session
                    .decrypt(&mechanism, key, ciphertext)
                    .map_err(|error| AppError::from_cryptoki(error, "Decrypting the ciphertext"))?;

                Ok(DecryptResult {
                    slot_id,
                    key_id_hex: id_for_result.clone(),
                    mechanism: mechanism_name.to_ascii_uppercase(),
                    ciphertext_bytes: ciphertext.len(),
                    plaintext_base64: STANDARD.encode(&plaintext),
                    plaintext_bytes: plaintext.len(),
                })
            },
        )
    }

    /// Encrypt arbitrary-size data on the token with a persistent AES key.
    ///
    /// The token only implements AES multipart operations correctly, so this
    /// uses `C_EncryptInit`/`C_EncryptUpdate`/`C_EncryptFinal`. A random 16-byte
    /// IV is generated on the token and prepended to the ciphertext, so the
    /// output is `IV || AES-CBC-PAD(plaintext)`.
    pub fn encrypt_aes(
        &self,
        slot_id: u64,
        pin: Option<&str>,
        key_id: &str,
        plaintext: &[u8],
    ) -> Result<EncryptResult, AppError> {
        if plaintext.is_empty() {
            return Err(AppError::bad_request(
                "empty_plaintext",
                "There is no data to encrypt.",
            ));
        }
        let id = parse_hex_id(key_id)?;
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);

        self.with_session(
            slot,
            false,
            pin,
            "Encrypting with the token AES key",
            |session| {
                let key = find_secret_key(session, &id, "encrypt")?;
                let iv = session.generate_random_vec(16).map_err(|error| {
                    AppError::from_cryptoki(error, "Generating the AES initialization vector")
                })?;
                let iv: [u8; 16] = iv.try_into().map_err(|_| {
                    AppError::internal("The token returned an invalid AES initialization vector.")
                })?;

                let mechanism = Mechanism::AesCbcPad(iv);
                session.encrypt_init(&mechanism, key).map_err(|error| {
                    AppError::from_cryptoki(error, "Initializing AES encryption")
                })?;
                let mut ciphertext = session
                    .encrypt_update(plaintext)
                    .map_err(|error| AppError::from_cryptoki(error, "Encrypting the payload"))?;
                ciphertext.extend(
                    session.encrypt_final().map_err(|error| {
                        AppError::from_cryptoki(error, "Finishing AES encryption")
                    })?,
                );

                // Prepend the IV so decryption is self-contained.
                let mut output = Vec::with_capacity(16 + ciphertext.len());
                output.extend_from_slice(&iv);
                output.extend_from_slice(&ciphertext);

                Ok(EncryptResult {
                    slot_id,
                    key_id_hex: id_for_result.clone(),
                    mechanism: "AES-CBC-PAD".to_string(),
                    plaintext_bytes: plaintext.len(),
                    ciphertext_base64: STANDARD.encode(&output),
                    ciphertext_bytes: output.len(),
                })
            },
        )
    }

    /// Decrypt `IV || AES-CBC-PAD(ciphertext)` with a persistent AES key.
    pub fn decrypt_aes(
        &self,
        slot_id: u64,
        pin: Option<&str>,
        key_id: &str,
        ciphertext: &[u8],
    ) -> Result<DecryptResult, AppError> {
        if ciphertext.len() <= 16 || !(ciphertext.len() - 16).is_multiple_of(16) {
            return Err(AppError::bad_request(
                "invalid_ciphertext_length",
                format!(
                    "The ciphertext is {} bytes, but AES-CBC-PAD data must be an IV (16 bytes) \
                     followed by one or more 16-byte blocks.",
                    ciphertext.len()
                ),
            )
            .with_hint(
                "Pass the raw output of `qrsign-cli encrypt --mechanism aes-cbc-pad`, or its \
                 base64 form with --ciphertext.",
            ));
        }
        // Persistent (CKA_TOKEN) keys can only be decrypted after a token login.
        // The vendor module enforces this in C_DecryptInit but reports a missing
        // login as CKR_SESSION_HANDLE_INVALID, so require the PIN up front and
        // give a clear error instead.
        if pin.is_none() {
            return Err(AppError::new(
                "login_required",
                "Decrypting with a token AES key requires a token login.",
            )
            .with_hint(
                "Supply the user PIN with --pin, set QRSIGN_PIN, or let the command prompt for it.",
            ));
        }
        let id = parse_hex_id(key_id)?;
        let iv: [u8; 16] = ciphertext[..16].try_into().map_err(|_| {
            AppError::bad_request("invalid_ciphertext_length", "The AES IV must be 16 bytes.")
        })?;
        let body = &ciphertext[16..];

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);

        self.with_session(
            slot,
            false,
            pin,
            "Decrypting with the token AES key",
            |session| {
                let key = find_secret_key(session, &id, "decrypt")?;
                let mechanism = Mechanism::AesCbcPad(iv);
                session.decrypt_init(&mechanism, key).map_err(|error| {
                    // The HYP2003 module returns CKR_SESSION_HANDLE_INVALID when
                    // a token key is used without login, even on an open session.
                    if matches!(
                        error,
                        CryptokiError::Pkcs11(RvError::SessionHandleInvalid, _)
                    ) {
                        AppError::new(
                            "login_required",
                            "Decrypting with a token AES key requires a token login.",
                        )
                        .with_hint(
                            "Supply the user PIN with --pin, set QRSIGN_PIN, or let the command prompt for it.",
                        )
                    } else {
                        AppError::from_cryptoki(error, "Initializing AES decryption")
                    }
                })?;
                let mut plaintext = session
                    .decrypt_update(body)
                    .map_err(|error| AppError::from_cryptoki(error, "Decrypting the ciphertext"))?;
                plaintext.extend(
                    session.decrypt_final().map_err(|error| {
                        AppError::from_cryptoki(error, "Finishing AES decryption")
                    })?,
                );

                Ok(DecryptResult {
                    slot_id,
                    key_id_hex: id_for_result.clone(),
                    mechanism: "AES-CBC-PAD".to_string(),
                    ciphertext_bytes: ciphertext.len(),
                    plaintext_base64: STANDARD.encode(&plaintext),
                    plaintext_bytes: plaintext.len(),
                })
            },
        )
    }

    /// Read an RSA public key by CKA_ID or label without touching private material.
    pub fn read_rsa_public_key(
        &self,
        slot_id: u64,
        pin: Option<&str>,
        key_id: Option<&str>,
        label: Option<&str>,
    ) -> Result<TokenRsaPublicKey, AppError> {
        let id = key_id.map(parse_hex_id).transpose()?;
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(slot, false, pin, "Reading the public key", |session| {
            let mut template = vec![Attribute::Class(ObjectClass::PUBLIC_KEY)];
            if let Some(id) = &id {
                template.push(Attribute::Id(id.clone()));
            }
            if let Some(label) = label {
                template.push(Attribute::Label(label.as_bytes().to_vec()));
            }

            let handles = session
                .find_objects(&template)
                .map_err(|error| AppError::from_cryptoki(error, "Finding the public key object"))?;
            let handle = match handles.as_slice() {
                [handle] => *handle,
                [] => {
                    let description = match (&id, label) {
                        (Some(id), _) => format!("CKA_ID {}", format_hex_id(id)),
                        (None, Some(label)) => format!("label {label:?}"),
                        (None, None) => "the supplied selector".to_string(),
                    };
                    return Err(AppError::not_found(
                        "public_key_not_found",
                        format!("No public key with {description} exists on the token."),
                    )
                    .with_hint("Run `qrsign-cli objects` to list public keys and their CKA_IDs."));
                }
                _ => {
                    return Err(AppError::conflict(
                        "public_key_ambiguous",
                        "More than one public key matches that selector.",
                    )
                    .with_hint("Select the key with `--id <HEX>` instead."));
                }
            };

            let attributes = session
                .get_attributes(
                    handle,
                    &[
                        AttributeType::Id,
                        AttributeType::Label,
                        AttributeType::KeyType,
                        AttributeType::Modulus,
                        AttributeType::PublicExponent,
                    ],
                )
                .map_err(|error| AppError::from_cryptoki(error, "Reading the public key"))?;

            let mut object_id = None;
            let mut object_label = None;
            let mut is_rsa = None;
            let mut modulus = None;
            let mut public_exponent = None;

            for attribute in attributes {
                match attribute {
                    Attribute::Id(bytes) => object_id = Some(bytes),
                    Attribute::Label(bytes) => {
                        object_label = Some(String::from_utf8_lossy(&bytes).to_string())
                    }
                    Attribute::KeyType(kind) => is_rsa = Some(matches!(kind, KeyType::RSA)),
                    Attribute::Modulus(bytes) => modulus = Some(bytes),
                    Attribute::PublicExponent(bytes) => public_exponent = Some(bytes),
                    _ => {}
                }
            }

            if is_rsa == Some(false) {
                return Err(AppError::unprocessable(
                    "unsupported_key_type",
                    "The selected public key is not an RSA key.",
                )
                .with_hint(
                    "This token only supports RSA keys. Run `qrsign-cli objects` to inspect it.",
                ));
            }

            let modulus = modulus.filter(|value| !value.is_empty()).ok_or_else(|| {
                AppError::not_found(
                    "public_key_not_found",
                    "The selected public key does not expose CKA_MODULUS.",
                )
            })?;
            let public_exponent = public_exponent
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    AppError::not_found(
                        "public_key_not_found",
                        "The selected public key does not expose CKA_PUBLIC_EXPONENT.",
                    )
                })?;

            let object_id = object_id.or(id).ok_or_else(|| {
                AppError::not_found(
                    "public_key_not_found",
                    "The selected public key has no CKA_ID.",
                )
            })?;

            Ok(TokenRsaPublicKey {
                slot_id,
                id_hex: format_hex_id(&object_id),
                label: object_label,
                key_bits: significant_bits(&modulus),
                modulus,
                public_exponent,
            })
        })
    }

    /// Sign arbitrary bytes with `CKM_SHA256_RSA_PKCS` for certificate and CSR construction.
    pub fn sign_raw_sha256_rsa_pkcs(
        &self,
        slot_id: u64,
        pin: &str,
        key_id: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        validate_login_pin(pin)?;
        if key_id.is_empty() {
            return Err(AppError::bad_request(
                "invalid_object_id",
                "The CKA_ID cannot be empty.",
            ));
        }

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(
            slot,
            true,
            Some(pin),
            "Signing the certificate data",
            |session| {
                let handles = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PRIVATE_KEY),
                        Attribute::Id(key_id.to_vec()),
                    ])
                    .map_err(|error| AppError::from_cryptoki(error, "Finding the private key"))?;
                let key = handles.first().copied().ok_or_else(|| {
                    AppError::not_found(
                        "key_not_found",
                        "No private key with that CKA_ID exists on the token.",
                    )
                })?;

                session
                    .sign(&Mechanism::Sha256RsaPkcs, key, data)
                    .map_err(|error| AppError::from_cryptoki(error, "Signing the certificate data"))
            },
        )
    }

    pub fn change_pin(
        &self,
        slot_id: u64,
        role: &str,
        old_pin: &str,
        new_pin: &str,
    ) -> Result<PinChangeResult, AppError> {
        validate_login_pin(old_pin)?;
        validate_new_pin(new_pin)?;
        let role = role.to_ascii_lowercase();
        let user_type = match role.as_str() {
            "user" => UserType::User,
            "so" | "security-officer" => UserType::So,
            _ => {
                return Err(AppError::bad_request(
                    "invalid_role",
                    "Role must be \"user\" or \"so\".",
                ));
            }
        };

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        let session = self
            .context
            .open_rw_session(slot)
            .map_err(|error| AppError::from_cryptoki(error, "Opening a read/write session"))?;

        let old_auth = AuthPin::from(old_pin.to_string());
        match session.login(user_type, Some(&old_auth)) {
            Ok(()) => {}
            Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(error) => {
                return Err(AppError::from_cryptoki(
                    error,
                    "Logging in to change the PIN",
                ));
            }
        }

        let new_auth = AuthPin::from(new_pin.to_string());
        let result = session
            .set_pin(&old_auth, &new_auth)
            .map_err(|error| AppError::from_cryptoki(error, "Changing the PIN"));
        let _ = session.logout();
        result?;

        Ok(PinChangeResult {
            slot_id,
            role: role.to_string(),
        })
    }

    /// Read the vendor PIN retry counters and raw PIN flags with EP_GetPinInfo.
    ///
    /// This is a read-only vendor auxiliary call and does not authenticate.
    pub fn get_pin_info(&self, slot_id: u64) -> Result<PinInfo, AppError> {
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let token_label = self
            .context
            .get_token_info(slot)
            .ok()
            .map(|info| clean_token_string(info.label()));

        let mut info = vendor::get_pin_info(&self.module_path, slot_id)?;
        info.token_label = token_label;
        Ok(info)
    }

    /// Change the token label with EP_SetTokenLabel without calling C_InitToken.
    ///
    /// Keys, certificates, and other token objects are not erased by this
    /// vendor metadata operation.
    pub fn set_token_label(
        &self,
        slot_id: u64,
        role: &str,
        pin: &str,
        label: &str,
    ) -> Result<TokenLabelResult, AppError> {
        validate_login_pin(pin)?;
        let role = match role.to_ascii_lowercase().as_str() {
            "user" => "user",
            "so" | "security-officer" => "so",
            _ => {
                return Err(AppError::bad_request(
                    "invalid_role",
                    "Role must be \"user\" or \"so\".",
                ));
            }
        };
        let label = validate_token_label(label)?;

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let old_label = self
            .context
            .get_token_info(slot)
            .map(|info| clean_token_string(info.label()))
            .map_err(|error| AppError::from_cryptoki(error, "Reading the current token label"))?;

        vendor::set_token_label(&self.module_path, slot_id, role, pin, &label)?;

        let new_label = self
            .context
            .get_token_info(slot)
            .ok()
            .map(|info| clean_token_string(info.label()))
            .unwrap_or_else(|| label.clone());

        Ok(TokenLabelResult {
            slot_id,
            label_changed: old_label != new_label,
            old_label,
            new_label,
            role: role.to_string(),
        })
    }

    pub fn init_token(
        &self,
        slot_id: u64,
        so_pin: &str,
        user_pin: &str,
        label: &str,
        confirm: &str,
    ) -> Result<TokenInitResult, AppError> {
        if confirm != "INITIALIZE" {
            return Err(AppError::bad_request(
                "confirmation_required",
                "Token initialization is destructive.",
            )
            .with_hint("Type INITIALIZE exactly in the confirmation field."));
        }
        validate_new_pin(so_pin)?;
        validate_new_pin(user_pin)?;
        let label = validate_label(label)?;
        if label.len() > 32 {
            return Err(AppError::bad_request(
                "label_too_long",
                "The token label must be at most 32 bytes.",
            ));
        }

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let so_auth = AuthPin::from(so_pin.to_string());
        let user_auth = AuthPin::from(user_pin.to_string());

        self.context
            .init_token(slot, &so_auth, &label)
            .map_err(|error| {
                let pin_incorrect =
                    matches!(&error, CryptokiError::Pkcs11(RvError::PinIncorrect, _));
                let mut mapped = AppError::from_cryptoki(error, "Initializing the token");
                if pin_incorrect {
                    mapped = mapped.with_hint(
                        "On an already initialized token, this must be the current SO PIN. C_InitToken does not change the SO PIN; use `pin change --role so` after initialization to set a different one.",
                    );
                }
                mapped
            })?;

        let session = self.context.open_rw_session(slot).map_err(|error| {
            AppError::from_cryptoki(error, "Opening a session after initialization")
        })?;
        match session.login(UserType::So, Some(&so_auth)) {
            Ok(()) => {}
            Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {
                // Some vendor modules leave the SO logged in after C_InitToken.
                // Only accept an existing login if it really is the SO; otherwise
                // clear it and retry with the new SO PIN.
                let state = session
                    .get_session_info()
                    .map(|info| info.session_state())
                    .ok();
                if state != Some(SessionState::RwSecurityOfficer) {
                    let _ = session.logout();
                    session
                        .login(UserType::So, Some(&so_auth))
                        .map_err(|error| {
                            AppError::from_cryptoki(
                                error,
                                "Logging in as security officer after reinitialization",
                            )
                        })?;
                }
            }
            Err(error) => {
                return Err(AppError::from_cryptoki(
                    error,
                    "Logging in as security officer",
                ));
            }
        }

        let init_pin_result = session.init_pin(&user_auth).map_err(|error| {
            let mut mapped = AppError::from_cryptoki(error, "Setting the initial user PIN");
            mapped.code = "user_pin_init_failed";
            mapped.message =
                "The token was reinitialized, but the new user PIN could not be set.".to_string();
            mapped.with_hint(
                "C_InitToken already completed. Retry the user-PIN setup with the new SO PIN, or use the vendor recovery workflow if the SO PIN is unknown.",
            )
        });
        let _ = session.logout();
        init_pin_result?;

        let token = self
            .context
            .get_token_info(slot)
            .ok()
            .map(|info| token_summary(&info));

        Ok(TokenInitResult {
            slot_id,
            label,
            user_pin_initialized: true,
            token,
        })
    }

    fn with_session<T>(
        &self,
        slot: Slot,
        read_write: bool,
        pin: Option<&str>,
        action: &str,
        operation: impl FnOnce(&Session) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let session = if read_write {
            self.context.open_rw_session(slot)
        } else {
            self.context.open_ro_session(slot)
        }
        .map_err(|error| AppError::from_cryptoki(error, action))?;

        if let Some(pin) = pin {
            let auth = AuthPin::from(pin.to_string());
            match session.login(UserType::User, Some(&auth)) {
                Ok(()) => {}
                Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
                Err(error) => {
                    return Err(AppError::from_cryptoki(
                        error,
                        "Logging in with the user PIN",
                    ));
                }
            }
        }

        let result = operation(&session);
        if pin.is_some() {
            let _ = session.logout();
        }
        result
    }
}

impl From<CryptokiError> for AppError {
    fn from(error: CryptokiError) -> Self {
        Self::from_cryptoki(error, "Token operation")
    }
}

fn token_summary(info: &TokenInfo) -> TokenSummary {
    let mut flags = Vec::new();
    if info.token_initialized() {
        flags.push("token initialized");
    }
    if info.user_pin_initialized() {
        flags.push("PIN initialized");
    }
    if info.login_required() {
        flags.push("login required");
    }
    if info.rng() {
        flags.push("RNG");
    }
    if info.user_pin_locked() {
        flags.push("user PIN locked");
    }
    if info.so_pin_locked() {
        flags.push("SO PIN locked");
    }
    if info.user_pin_to_be_changed() {
        flags.push("user PIN to be changed");
    }
    if info.so_pin_to_be_changed() {
        flags.push("SO PIN to be changed");
    }
    if info.write_protected() {
        flags.push("write protected");
    }
    if info.error_state() {
        flags.push("error state");
    }

    TokenSummary {
        label: clean_token_string(info.label()),
        manufacturer: clean_token_string(info.manufacturer_id()),
        model: clean_token_string(info.model()),
        serial: clean_token_string(info.serial_number()),
        hardware_version: info.hardware_version().to_string(),
        firmware_version: info.firmware_version().to_string(),
        min_pin_length: info.min_pin_length(),
        max_pin_length: info.max_pin_length(),
        flags: flags.into_iter().map(str::to_string).collect(),
        token_initialized: info.token_initialized(),
        user_pin_initialized: info.user_pin_initialized(),
        user_pin_locked: info.user_pin_locked(),
        so_pin_locked: info.so_pin_locked(),
        user_pin_to_be_changed: info.user_pin_to_be_changed(),
        so_pin_to_be_changed: info.so_pin_to_be_changed(),
        login_required: info.login_required(),
        error_state: info.error_state(),
    }
}

fn key_summary(
    session: &Session,
    handle: cryptoki::object::ObjectHandle,
    class: &str,
) -> Result<KeySummary, AppError> {
    let attributes = session
        .get_attributes(
            handle,
            &[
                AttributeType::Id,
                AttributeType::Label,
                AttributeType::KeyType,
                AttributeType::ModulusBits,
                AttributeType::EcParams,
                AttributeType::Sign,
                AttributeType::Decrypt,
                AttributeType::Encrypt,
                AttributeType::Verify,
                AttributeType::Wrap,
                AttributeType::Unwrap,
                AttributeType::SignRecover,
                AttributeType::VerifyRecover,
                AttributeType::Sensitive,
                AttributeType::AlwaysSensitive,
                AttributeType::Extractable,
                AttributeType::NeverExtractable,
                AttributeType::Local,
                AttributeType::Private,
            ],
        )
        .map_err(|error| AppError::from_cryptoki(error, "Reading key attributes"))?;

    let mut id = None;
    let mut label = None;
    let mut key_type = None;
    let mut key_bits = None;
    let mut ec_params = None;
    let mut usage = Vec::new();
    let mut access = Vec::new();

    for attribute in attributes {
        match attribute {
            Attribute::Id(bytes) => id = Some(bytes),
            Attribute::Label(bytes) => label = Some(String::from_utf8_lossy(&bytes).to_string()),
            Attribute::KeyType(kind) => key_type = Some(kind.to_string()),
            Attribute::ModulusBits(bits) => key_bits = Some(*bits as usize),
            Attribute::EcParams(bytes) => ec_params = Some(hex::encode(bytes)),
            Attribute::Sign(true) => usage.push("sign".to_string()),
            Attribute::Decrypt(true) => usage.push("decrypt".to_string()),
            Attribute::Encrypt(true) => usage.push("encrypt".to_string()),
            Attribute::Verify(true) => usage.push("verify".to_string()),
            Attribute::Wrap(true) => usage.push("wrap".to_string()),
            Attribute::Unwrap(true) => usage.push("unwrap".to_string()),
            Attribute::SignRecover(true) => usage.push("signRecover".to_string()),
            Attribute::VerifyRecover(true) => usage.push("verifyRecover".to_string()),
            Attribute::Sensitive(true) => access.push("sensitive".to_string()),
            Attribute::AlwaysSensitive(true) => access.push("always sensitive".to_string()),
            Attribute::Extractable(false) => access.push("not extractable".to_string()),
            Attribute::Extractable(true) => access.push("extractable".to_string()),
            Attribute::NeverExtractable(true) => access.push("never extractable".to_string()),
            Attribute::Local(true) => access.push("local".to_string()),
            Attribute::Private(true) => access.push("private".to_string()),
            _ => {}
        }
    }

    Ok(KeySummary {
        class: class.to_string(),
        id_hex: id.as_ref().map(|bytes| format_hex_id(bytes)),
        label,
        key_type,
        key_bits,
        usage,
        access,
        ec_params_der_hex: ec_params,
    })
}

fn secret_key_summary(
    session: &Session,
    handle: cryptoki::object::ObjectHandle,
) -> Result<KeySummary, AppError> {
    let attributes = session
        .get_attributes(
            handle,
            &[
                AttributeType::Id,
                AttributeType::Label,
                AttributeType::KeyType,
                AttributeType::ValueLen,
                AttributeType::Encrypt,
                AttributeType::Decrypt,
                AttributeType::Sensitive,
                AttributeType::Private,
            ],
        )
        .map_err(|error| AppError::from_cryptoki(error, "Reading secret key attributes"))?;

    let mut id = None;
    let mut label = None;
    let mut key_type = None;
    let mut key_bits = None;
    let mut usage = Vec::new();
    let mut access = Vec::new();

    for attribute in attributes {
        match attribute {
            Attribute::Id(bytes) => id = Some(bytes),
            Attribute::Label(bytes) => label = Some(String::from_utf8_lossy(&bytes).to_string()),
            Attribute::KeyType(kind) => key_type = Some(kind.to_string()),
            Attribute::ValueLen(len) => key_bits = Some(*len as usize * 8),
            Attribute::Encrypt(true) => usage.push("encrypt".to_string()),
            Attribute::Decrypt(true) => usage.push("decrypt".to_string()),
            Attribute::Sensitive(true) => access.push("sensitive".to_string()),
            Attribute::Private(true) => access.push("private".to_string()),
            _ => {}
        }
    }

    Ok(KeySummary {
        class: "CKO_SECRET_KEY".to_string(),
        id_hex: id.as_ref().map(|bytes| format_hex_id(bytes)),
        label,
        key_type,
        key_bits,
        usage,
        access,
        ec_params_der_hex: None,
    })
}

fn find_secret_key(session: &Session, id: &[u8], usage: &str) -> Result<ObjectHandle, AppError> {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Id(id.to_vec()),
        ])
        .map_err(|error| AppError::from_cryptoki(error, "Finding the AES key"))?;
    let handle = handles.first().copied().ok_or_else(|| {
        AppError::not_found(
            "key_not_found",
            "No secret key with that CKA_ID exists on the token.",
        )
        .with_hint(
            "Run `qrsign-cli keygen aes` to create one, or `qrsign-cli objects` to list existing keys.",
        )
    })?;

    let supported = session
        .get_attributes(handle, &[AttributeType::Encrypt, AttributeType::Decrypt])
        .map(|attributes| {
            attributes.iter().any(|attribute| {
                matches!(
                    (usage, attribute),
                    ("encrypt", Attribute::Encrypt(true)) | ("decrypt", Attribute::Decrypt(true))
                )
            })
        })
        .unwrap_or(true);
    if !supported {
        return Err(AppError::bad_request(
            "key_usage_unsupported",
            format!(
                "The secret key with CKA_ID {} cannot be used for {usage}.",
                format_hex_id(id)
            ),
        )
        .with_hint(
            "Generate a dedicated AES key with `qrsign-cli keygen aes`; existing keys may be \
             restricted to a different operation.",
        ));
    }

    Ok(handle)
}

fn ensure_object_id_available(session: &Session, id: &[u8]) -> Result<(), AppError> {
    let existing = session
        .find_objects(&[Attribute::Id(id.to_vec())])
        .map_err(|error| AppError::from_cryptoki(error, "Checking the requested CKA_ID"))?;
    if existing.is_empty() {
        return Ok(());
    }
    Err(AppError::conflict(
        "object_id_exists",
        format!(
            "CKA_ID {} is already in use on this token.",
            format_hex_id(id)
        ),
    )
    .with_hint("Use a different CKA_ID or leave the field blank to auto-generate one."))
}

fn find_key(
    session: &Session,
    class: ObjectClass,
    id: &[u8],
    class_name: &str,
) -> Result<Option<KeySummary>, AppError> {
    let handles = session
        .find_objects(&[Attribute::Class(class), Attribute::Id(id.to_vec())])
        .map_err(|error| AppError::from_cryptoki(error, "Reading the generated key"))?;
    match handles.first() {
        Some(handle) => key_summary(session, *handle, class_name).map(Some),
        None => Ok(None),
    }
}

fn find_matching_key_id(
    session: &Session,
    certificate_der: &[u8],
) -> Result<Option<Vec<u8>>, AppError> {
    let (_, certificate) = parse_x509_certificate(certificate_der).map_err(|error| {
        AppError::bad_request(
            "invalid_certificate",
            format!("Could not parse the certificate: {error}"),
        )
    })?;

    let Ok(PublicKey::RSA(rsa)) = certificate.public_key().parsed() else {
        return Ok(None);
    };
    let certificate_modulus = strip_leading_zeroes(rsa.modulus);

    let handles = session
        .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY)])
        .map_err(|error| AppError::from_cryptoki(error, "Finding a matching token key"))?;

    for handle in handles {
        let Ok(attributes) =
            session.get_attributes(handle, &[AttributeType::Id, AttributeType::Modulus])
        else {
            continue;
        };
        let mut id = None;
        let mut modulus = None;
        for attribute in attributes {
            match attribute {
                Attribute::Id(bytes) => id = Some(bytes),
                Attribute::Modulus(bytes) => modulus = Some(bytes),
                _ => {}
            }
        }
        let (Some(id), Some(modulus)) = (id, modulus) else {
            continue;
        };
        if strip_leading_zeroes(&modulus) == certificate_modulus {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn strip_leading_zeroes(bytes: &[u8]) -> &[u8] {
    let first_significant = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    &bytes[first_significant..]
}

fn significant_bits(bytes: &[u8]) -> usize {
    match strip_leading_zeroes(bytes).split_first() {
        Some((first, rest)) => rest.len() * 8 + (8 - first.leading_zeros() as usize),
        None => 0,
    }
}

/// Size of an RSA modulus in bytes for a key of `bits` bits.
fn rsa_key_bytes(bits: usize) -> usize {
    bits.div_ceil(8)
}

/// Largest plaintext accepted by PKCS#1 v1.5 encryption for a `bits`-bit RSA key.
fn max_pkcs1_plaintext_len(bits: usize) -> usize {
    rsa_key_bytes(bits).saturating_sub(11)
}

/// Read `CKA_MODULUS_BITS` from a key object, returning `None` when the
/// attribute is not exposed (private keys normally hide it).
fn rsa_modulus_bits(session: &Session, handle: ObjectHandle) -> Option<usize> {
    let attributes = session
        .get_attributes(handle, &[AttributeType::ModulusBits])
        .ok()?;
    attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            Attribute::ModulusBits(bits) => Some(*bits as usize),
            _ => None,
        })
}

/// Read the RSA modulus size from the public key with the given CKA_ID.
fn public_key_modulus_bits(session: &Session, id: &[u8]) -> Option<usize> {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Id(id.to_vec()),
        ])
        .ok()?;
    let handle = handles.first().copied()?;
    rsa_modulus_bits(session, handle)
}

/// Map a CLI mechanism name to the PKCS#11 mechanism used for encryption.
fn parse_rsa_crypt_mechanism(name: &str) -> Result<Mechanism<'_>, AppError> {
    match name.to_ascii_uppercase().replace('_', "-").as_str() {
        "RSA-PKCS" | "RSA-PKCS1" | "RSA-PKCS-V1.5" => Ok(Mechanism::RsaPkcs),
        other => Err(AppError::bad_request(
            "invalid_mechanism",
            format!("Unsupported encryption mechanism {other:?}."),
        )
        .with_hint(
            "This token exposes CKM_RSA_PKCS (PKCS#1 v1.5) only for `encrypt` and `decrypt`.",
        )),
    }
}

pub fn parse_hex_id(value: &str) -> Result<Vec<u8>, AppError> {
    let cleaned = value
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .chars()
        .filter(|character| !matches!(character, ':' | '-' | '_' | ' '))
        .collect::<String>();

    if cleaned.is_empty() {
        return Err(AppError::bad_request(
            "invalid_object_id",
            "The CKA_ID cannot be empty.",
        ));
    }
    if cleaned.len() % 2 != 0 {
        return Err(AppError::bad_request(
            "invalid_object_id",
            "The CKA_ID must contain an even number of hexadecimal digits.",
        ));
    }
    if cleaned.len() > 128 {
        return Err(AppError::bad_request(
            "invalid_object_id",
            "The CKA_ID is too long (maximum 64 bytes).",
        ));
    }
    hex::decode(&cleaned).map_err(|_| {
        AppError::bad_request("invalid_object_id", "The CKA_ID is not valid hexadecimal.")
    })
}

pub fn format_hex_id(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn generate_object_id(label: &str) -> Vec<u8> {
    let counter = GENERATED_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();

    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(counter.to_le_bytes());
    hasher.finalize()[..20].to_vec()
}

fn validate_login_pin(pin: &str) -> Result<(), AppError> {
    if pin.is_empty() {
        return Err(AppError::bad_request(
            "pin_required",
            "Enter the token user PIN.",
        ));
    }
    Ok(())
}

fn validate_new_pin(pin: &str) -> Result<(), AppError> {
    if !(8..=255).contains(&pin.len()) {
        return Err(AppError::bad_request(
            "invalid_pin_length",
            "The PIN must be between 8 and 255 characters.",
        ));
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<String, AppError> {
    let label = label.trim();
    if label.is_empty() {
        return Err(AppError::bad_request(
            "label_required",
            "Enter a label for the object.",
        ));
    }
    if label.len() > 64 {
        return Err(AppError::bad_request(
            "label_too_long",
            "The label must be at most 64 bytes.",
        ));
    }
    Ok(label.to_string())
}

fn validate_token_label(label: &str) -> Result<String, AppError> {
    let label = label.trim();
    if label.is_empty() {
        return Err(AppError::bad_request(
            "label_required",
            "Enter a token label.",
        ));
    }
    if label.len() > 32 {
        return Err(AppError::bad_request(
            "label_too_long",
            "The token label must be between 1 and 32 bytes.",
        ));
    }
    if label.as_bytes().contains(&0) {
        return Err(AppError::bad_request(
            "invalid_token_label",
            "The token label contains an embedded NUL byte.",
        ));
    }
    Ok(label.to_string())
}

fn clean_token_string(value: &str) -> String {
    value
        .trim_matches(|character: char| character == '\0' || character.is_whitespace())
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_key_size_is_rounded_up_to_bytes() {
        assert_eq!(rsa_key_bytes(1024), 128);
        assert_eq!(rsa_key_bytes(2048), 256);
        assert_eq!(rsa_key_bytes(2049), 257);
    }

    #[test]
    fn pkcs1_plaintext_limit_reserves_eleven_bytes() {
        assert_eq!(max_pkcs1_plaintext_len(1024), 117);
        assert_eq!(max_pkcs1_plaintext_len(2048), 245);
    }

    #[test]
    fn crypt_mechanism_accepts_rsa_pkcs_aliases() {
        assert!(parse_rsa_crypt_mechanism("rsa-pkcs").is_ok());
        assert!(parse_rsa_crypt_mechanism("RSA_PKCS").is_ok());
        assert!(parse_rsa_crypt_mechanism("rsa-pkcs1").is_ok());
    }

    #[test]
    fn crypt_mechanism_rejects_unknown_names() {
        let error = parse_rsa_crypt_mechanism("rsa-oaep").unwrap_err();
        assert_eq!(error.code, "invalid_mechanism");
    }
}

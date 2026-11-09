use std::{
    collections::HashMap,
    path::PathBuf,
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
    object::{Attribute, AttributeType, CertificateType, KeyType, ObjectClass},
    session::{Session, UserType},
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
pub struct SignResult {
    pub slot_id: u64,
    pub key_id_hex: String,
    pub mechanism: String,
    pub message_sha256: String,
    pub signature_base64: String,
    pub signature_bytes: usize,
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

#[derive(Debug, Clone, Copy)]
pub struct Curve {
    pub name: &'static str,
    pub oid: &'static str,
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
            let mut error = AppError::new(
                axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                "ec_unsupported",
                "This PKCS#11 module does not advertise EC key generation.",
            )
            .with_hint(
                "The HYP2003 module advertises RSA key generation but not CKM_EC_KEY_PAIR_GEN. \
                 You can tick “force attempt” to try the underlying function anyway.",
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
                        return Err(AppError::new(
                            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
                            "ec_unsupported",
                            "The token rejected EC key generation even though qrsign forced the attempt.",
                        )
                        .with_hint(
                            "The vendor module does not advertise CKM_EC_KEY_PAIR_GEN and returned \
                             an unsupported/device error. Use RSA on this token.",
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
                    return Err(AppError::new(
                        axum::http::StatusCode::CONFLICT,
                        "certificate_exists",
                        "A certificate with this CKA_ID already exists on the token.",
                    )
                    .with_hint("Enable “replace existing certificate” to overwrite it."));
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
                    AppError::new(
                        axum::http::StatusCode::NOT_FOUND,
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
            .map_err(|error| AppError::from_cryptoki(error, "Initializing the token"))?;

        let session = self.context.open_rw_session(slot).map_err(|error| {
            AppError::from_cryptoki(error, "Opening a session after initialization")
        })?;
        session
            .login(UserType::So, Some(&so_auth))
            .map_err(|error| AppError::from_cryptoki(error, "Logging in as security officer"))?;
        session
            .init_pin(&user_auth)
            .map_err(|error| AppError::from_cryptoki(error, "Setting the initial user PIN"))?;
        let _ = session.logout();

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

    /// The vendor token refuses externally generated private keys. This function
    /// exists so the UI can explain that limitation instead of pretending to
    /// import a key.
    pub fn import_private_key_unsupported(&self) -> AppError {
        AppError::new(
            axum::http::StatusCode::UNPROCESSABLE_ENTITY,
            "private_key_import_unsupported",
            "This token does not accept externally generated private keys.",
        )
        .with_hint(
            "Generate a new keypair on the token, create a CSR for that public key, and import only \
             the CA-issued certificate. The vendor module rejects private-key import with \
             CKR_TEMPLATE_INCONSISTENT.",
        )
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

fn ensure_object_id_available(session: &Session, id: &[u8]) -> Result<(), AppError> {
    let existing = session
        .find_objects(&[Attribute::Id(id.to_vec())])
        .map_err(|error| AppError::from_cryptoki(error, "Checking the requested CKA_ID"))?;
    if existing.is_empty() {
        return Ok(());
    }
    Err(AppError::new(
        axum::http::StatusCode::CONFLICT,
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

fn clean_token_string(value: &str) -> String {
    value
        .trim_matches(|character: char| character == '\0' || character.is_whitespace())
        .to_string()
}

use std::{
    collections::{BTreeSet, HashMap},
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
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::{parse_x509_certificate, public_key::PublicKey};

use crate::{
    cert::{ParsedCertificate, decode_certificate_input, parse_certificate},
    error::AppError,
    pubkey::{ImportedPublicKey, parse_spki},
    sigfmt,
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
    /// Token-reported memory pools in bytes. The HYP2003 uses a single shared
    /// pool: `total_private_memory`/`free_private_memory` are always 0.
    pub total_public_memory: Option<usize>,
    pub free_public_memory: Option<usize>,
    pub total_private_memory: Option<usize>,
    pub free_private_memory: Option<usize>,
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

/// EC public-key material read directly from the token.
#[derive(Debug, Clone)]
pub struct TokenEcPublicKey {
    pub slot_id: u64,
    pub id_hex: String,
    pub label: Option<String>,
    pub curve: Curve,
    /// Normalized uncompressed point (`0x04 || X || Y`).
    pub point: Vec<u8>,
}

/// Public-key material read directly from the token, dispatched on CKA_KEY_TYPE.
#[derive(Debug, Clone)]
pub enum TokenPublicKey {
    Rsa(TokenRsaPublicKey),
    Ec(TokenEcPublicKey),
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
    pub data_objects: Vec<DataObjectSummary>,
    /// Client-side class filter applied to the listing, if any (e.g. `CKO_PUBLIC_KEY`).
    pub class_filter: Option<String>,
    pub warnings: Vec<String>,
}

/// Identity summary for a `CKO_DATA` object (no value bytes are read).
#[derive(Debug, Clone, Serialize)]
pub struct DataObjectSummary {
    pub id_hex: Option<String>,
    pub label: Option<String>,
    pub application: Option<String>,
    pub value_len: Option<usize>,
}

/// Result of `data put`: the stored `CKO_DATA` object.
#[derive(Debug, Clone, Serialize)]
pub struct DataPutResult {
    pub slot_id: u64,
    pub id_hex: Option<String>,
    pub label: String,
    pub application: Option<String>,
    pub value_bytes: usize,
    pub private: bool,
    pub replaced_existing: bool,
    pub memory_estimate_bytes: usize,
    pub memory_warning: Option<String>,
}

/// Result of `data get`: the `CKO_DATA` identity plus base64 value bytes.
#[derive(Debug, Clone, Serialize)]
pub struct DataGetResult {
    pub slot_id: u64,
    pub id_hex: Option<String>,
    pub label: Option<String>,
    pub application: Option<String>,
    pub private: Option<bool>,
    pub value_base64: String,
    pub value_bytes: usize,
}

/// Result of `data delete`: exact target list and whether it was removed.
#[derive(Debug, Clone, Serialize)]
pub struct DataDeleteResult {
    pub slot_id: u64,
    pub dry_run: bool,
    pub objects: Vec<ObjectRef>,
    pub deleted: Vec<ObjectRef>,
}

/// One token object identified for listing, deletion plans, and results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObjectRef {
    pub class: String,
    pub id_hex: Option<String>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjectDeleteResult {
    pub slot_id: u64,
    pub class_filter: Option<String>,
    pub pair_delete: bool,
    pub dry_run: bool,
    /// Exact target list (planned deletions for `--dry-run`, deleted objects otherwise).
    pub objects: Vec<ObjectRef>,
    pub deleted: Vec<ObjectRef>,
}

/// Per-mechanism capability row. The three states are independent:
/// what the token advertises live, whether this project has live-tested it,
/// and whether the CLI currently exposes it.
#[derive(Debug, Clone, Serialize)]
pub struct MechanismCapability {
    pub mechanism: String,
    pub advertised: bool,
    pub tested: bool,
    pub test_status: &'static str,
    pub tested_note: Option<&'static str>,
    pub cli_exposed: bool,
    pub cli_command: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilitiesReport {
    pub slot_id: u64,
    pub token_label: Option<String>,
    pub advertised_count: usize,
    pub documented_count: usize,
    pub discrepancy_note: String,
    pub mechanisms: Vec<MechanismCapability>,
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
    /// Uncompressed public point of an EC key (`04:X:Y` colon-hex), when the
    /// pair was generated and the public object is still readable.
    pub ec_public_point_hex: Option<String>,
    /// Public key file written by `--export-public`, if requested.
    pub exported_public_key: Option<String>,
    /// Advisory about token memory headroom before generating the key.
    pub memory_warning: Option<String>,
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
    /// Advisory about token memory headroom before generating the key.
    pub memory_warning: Option<String>,
}

/// Result of `keygen hmac`: the generated `CKK_GENERIC_SECRET` key object.
#[derive(Debug, Clone, Serialize)]
pub struct HmacKeyGenerationResult {
    pub slot_id: u64,
    pub id_hex: String,
    pub label: String,
    pub key_type: String,
    pub key_bytes: usize,
    pub mechanism: String,
    pub key: Option<KeySummary>,
    /// Advisory about token memory headroom before generating the key.
    pub memory_warning: Option<String>,
}

/// Result of `digest`: the token-computed hash of the input.
#[derive(Debug, Clone, Serialize)]
pub struct DigestResult {
    pub slot_id: u64,
    pub mechanism: String,
    /// Human-readable hash name, e.g. `SHA-256`.
    pub algorithm: String,
    pub input_bytes: usize,
    pub digest_hex: String,
    pub digest_bytes: usize,
}

/// Result of `random`: token-generated random bytes from `C_GenerateRandom`.
#[derive(Debug, Clone, Serialize)]
pub struct RandomResult {
    pub slot_id: u64,
    pub length: usize,
    pub random_hex: String,
}

/// Result of `key import-public`: the stored public key object.
#[derive(Debug, Clone, Serialize)]
pub struct PublicKeyImportResult {
    pub slot_id: u64,
    pub id_hex: String,
    pub label: String,
    /// `EC` or `RSA`, from the imported SubjectPublicKeyInfo.
    pub key_type: String,
    pub persistent: bool,
    /// Read back from the token after creation; `None` when the module does
    /// not allow reading the object back in this session.
    pub key: Option<KeySummary>,
}

/// Result of `object set-label`: one object relabelled.
#[derive(Debug, Clone, Serialize)]
pub struct ObjectLabelResult {
    pub slot_id: u64,
    /// The object reference carrying the NEW label.
    pub object: ObjectRef,
    pub old_label: Option<String>,
    pub new_label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignResult {
    pub slot_id: u64,
    pub key_id_hex: String,
    pub mechanism: String,
    pub message_sha256: String,
    /// Signature encoding: `p1363` or `der` for ECDSA, `pkcs1v15` for RSA-PKCS,
    /// `raw` for HMAC (the MAC bytes as produced by the token).
    pub signature_format: String,
    pub signature_base64: String,
    pub signature_bytes: usize,
}

/// Where `verify` gets the public key from.
#[derive(Debug, Clone)]
pub enum VerifyKey {
    /// CKA_ID of a key already on the token (public key object preferred).
    TokenId(String),
    /// External `SubjectPublicKeyInfo`, loaded as a session object only.
    Imported(ImportedPublicKey),
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub slot_id: u64,
    /// Human-readable source of the verification key.
    pub key_source: String,
    pub key_id_hex: Option<String>,
    pub mechanism: String,
    pub message_sha256: String,
    /// Signature encoding the CLI accepted from the caller.
    pub signature_format: String,
    pub signature_bytes: usize,
    pub verified: bool,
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

/// Result of `token devinfo`: populated `AUX_DEV_INFO` fields from the vendor
/// auxiliary function.
#[derive(Debug, Clone, Serialize)]
pub struct TokenDevInfoResult {
    pub slot_id: u64,
    pub version: String,
    pub product_type: u8,
    pub product_type_name: Option<String>,
    pub frequency: u8,
    pub hardware_version: String,
    pub atr_hex: String,
    pub atr_ascii: String,
    pub atr_len: usize,
    pub date: String,
    pub serial_number: String,
    pub serial_len: usize,
    pub total_space: u64,
}

/// Result of `token timeout get`.
#[derive(Debug, Clone, Serialize)]
pub struct TokenTimeoutResult {
    pub slot_id: u64,
    pub timeout_ms: u64,
    pub timeout_seconds: f64,
}

/// Result of `token timeout set`.
#[derive(Debug, Clone, Serialize)]
pub struct TokenTimeoutSetResult {
    pub slot_id: u64,
    pub previous_timeout_ms: u64,
    pub previous_timeout_seconds: f64,
    pub requested_timeout_ms: u64,
    pub requested_timeout_seconds: f64,
    pub timeout_ms: u64,
    pub timeout_seconds: f64,
    pub changed: bool,
}

/// Result of `token state`. The vendor buffer format is undocumented, so the
/// raw bytes are authoritative and every decoded field is explicitly a
/// best-effort interpretation.
#[derive(Debug, Clone, Serialize)]
pub struct TokenStateResult {
    pub slot_id: u64,
    pub b_timeout: bool,
    pub raw_len: usize,
    pub raw_hex: String,
    pub ascii_preview: String,
    pub utf8_text: Option<String>,
    pub little_endian_u64: Option<u64>,
    pub note: String,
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

struct MechanismCatalogEntry {
    mechanism: &'static str,
    test_status: &'static str,
    tested_note: Option<&'static str>,
    cli_command: Option<&'static str>,
}

/// Live-test and CLI-exposure knowledge for mechanisms this project knows about.
///
/// `test_status` is one of `"pass"`, `"fail"`, or `"not_tested"`. Keep entries
/// honest: update them only from a real HYP2003 run.
const MECHANISM_CATALOG: &[MechanismCatalogEntry] = &[
    MechanismCatalogEntry {
        mechanism: "CKM_AES_CBC",
        test_status: "not_tested",
        tested_note: Some(
            "CBC with caller-supplied IV is not wrapped by the CLI; CBC-PAD is the supported path.",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_AES_CBC_PAD",
        test_status: "pass",
        tested_note: Some("Live encrypt/decrypt round-trip verified on 2026-12-25."),
        cli_command: Some("encrypt/decrypt --mechanism aes-cbc-pad"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_AES_ECB",
        test_status: "not_tested",
        tested_note: Some("Deliberately not exposed: ECB has no semantic security."),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_AES_KEY_GEN",
        test_status: "pass",
        tested_note: Some(
            "Persistent 256-bit AES key generated, round-tripped, and deleted in the live hardware harness on 2026-12-25.",
        ),
        cli_command: Some("keygen aes"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_ECDSA",
        test_status: "pass",
        tested_note: Some(
            "Live on 2026-12-25: P-256 sign/verify round-trip and OpenSSL interop passed. Raw mechanism takes a pre-hash, so the CLI hashes locally and calls this internally; kept out of the public surface to avoid caller-prehash misuse.",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_ECDSA_SHA256",
        test_status: "fail",
        tested_note: Some(
            "Advertised by C_GetMechanismList, but SignInit returned CKR_GENERAL_ERROR live on 2026-12-25; the CLI implements sha256-ecdsa by hashing locally and calling raw CKM_ECDSA instead.",
        ),
        cli_command: Some("sign --mechanism sha256-ecdsa"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_ECDSA_SHA384",
        test_status: "fail",
        tested_note: Some(
            "Advertised by C_GetMechanismList, but SignInit returned CKR_GENERAL_ERROR live on 2026-12-25. The CLI rejects sha384-ecdsa over P-256 up front (hash/curve width mismatch).",
        ),
        cli_command: Some("sign --mechanism sha384-ecdsa"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_ECDSA_SHA512",
        test_status: "fail",
        tested_note: Some(
            "Advertised by C_GetMechanismList, but SignInit returned CKR_GENERAL_ERROR live on 2026-12-25. The CLI rejects sha512-ecdsa over P-256 up front (hash/curve width mismatch).",
        ),
        cli_command: Some("sign --mechanism sha512-ecdsa"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_EC_KEY_PAIR_GEN",
        test_status: "pass",
        tested_note: Some(
            "P-256 keypair generated and pair-deleted live on 2026-12-25 (baseline memory restored). P-384/P-521 keygen returned CKR_ARGUMENTS_BAD on this firmware.",
        ),
        cli_command: Some("keygen ec"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_GENERIC_SECRET_KEY_GEN",
        test_status: "pass",
        tested_note: Some(
            "32-byte secret key generated, used for HMAC sign/verify, and deleted in the live hardware harness on 2026-12-26.",
        ),
        cli_command: Some("keygen hmac"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_RSA_PKCS",
        test_status: "fail",
        tested_note: Some(
            "EncryptInit returned CKR_GENERAL_ERROR live on 2026-12-25; decryption is also documented as broken on this module.",
        ),
        cli_command: Some("encrypt/decrypt --mechanism rsa-pkcs"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_RSA_PKCS_KEY_PAIR_GEN",
        test_status: "pass",
        tested_note: Some(
            "2048-bit RSA keypair generated, signed with SHA256-RSA-PKCS, and pair-deleted in the live hardware harness on 2026-12-25.",
        ),
        cli_command: Some("keygen rsa"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_RSA_PKCS_OAEP",
        test_status: "fail",
        tested_note: Some(
            "Advertised but unimplemented: EncryptInit and DecryptInit both returned CKR_MECHANISM_INVALID live on 2026-12-26 (SHA-256/SHA-1 hashes, MGF1, empty and data-specified labels, token round-trip and OpenSSL-generated ciphertext).",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA1_RSA_PKCS",
        test_status: "fail",
        tested_note: Some(
            "Not advertised by C_GetMechanismList; SignInit returned CKR_GENERAL_ERROR live on 2026-12-25.",
        ),
        cli_command: Some("sign --mechanism sha1-rsa-pkcs"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA256",
        test_status: "pass",
        tested_note: Some("Token-side digest matches OpenSSL SHA-256 live on 2026-12-26."),
        cli_command: Some("digest --mechanism sha256"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA256_HMAC",
        test_status: "pass",
        tested_note: Some(
            "Not advertised by C_GetMechanismList, yet sign/verify work live on 2026-12-26: HMAC matches `openssl dgst -sha256 -mac HMAC` and token-side verify accepts its own MAC.",
        ),
        cli_command: Some("sign --mechanism sha256-hmac"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA256_RSA_PKCS",
        test_status: "pass",
        tested_note: Some("Live sign with an on-token RSA private key verified on 2026-12-25."),
        cli_command: Some("sign --mechanism sha256-rsa-pkcs"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA256_RSA_PKCS_PSS",
        test_status: "fail",
        tested_note: Some(
            "Advertised but unimplemented: SignInit returned CKR_GENERAL_ERROR live on 2026-12-26 (salt 0 and 32), and VerifyInit returned CKR_GENERAL_ERROR for valid OpenSSL PSS signatures.",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA384",
        test_status: "fail",
        tested_note: Some(
            "Advertised but unimplemented for digesting: DigestInit returned CKR_GENERAL_ERROR live on 2026-12-26. The CLI rejects sha384 locally with a firmware-bug hint.",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA384_HMAC",
        test_status: "pass",
        tested_note: Some(
            "Not advertised by C_GetMechanismList, yet sign/verify work live on 2026-12-26: HMAC matches `openssl dgst -sha384 -mac HMAC` and token-side verify accepts its own MAC.",
        ),
        cli_command: Some("sign --mechanism sha384-hmac"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA384_RSA_PKCS",
        test_status: "fail",
        tested_note: Some(
            "Sign returned CKR_DEVICE_ERROR live on 2026-12-25 even though the mechanism is advertised.",
        ),
        cli_command: Some("sign --mechanism sha384-rsa-pkcs"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA384_RSA_PKCS_PSS",
        test_status: "fail",
        tested_note: Some(
            "Advertised but unimplemented: SignInit returned CKR_GENERAL_ERROR live on 2026-12-26 (salt 48).",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA512",
        test_status: "fail",
        tested_note: Some(
            "Advertised but unimplemented for digesting: DigestInit returned CKR_GENERAL_ERROR live on 2026-12-26. The CLI rejects sha512 locally with a firmware-bug hint.",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA512_HMAC",
        test_status: "fail",
        tested_note: Some(
            "Not advertised by C_GetMechanismList. Sign works live on 2026-12-26 (64-byte MAC matches `openssl dgst -sha512 -mac HMAC`), but C_Verify rejects the token's own 64-byte MAC with CKR_SIGNATURE_LEN_RANGE, so the verify path is broken and the CLI deliberately does not expose sha512-hmac.",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA512_RSA_PKCS",
        test_status: "fail",
        tested_note: Some(
            "Sign returned CKR_DEVICE_ERROR live on 2026-12-25 even though the mechanism is advertised.",
        ),
        cli_command: Some("sign --mechanism sha512-rsa-pkcs"),
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA512_RSA_PKCS_PSS",
        test_status: "fail",
        tested_note: Some(
            "Advertised but unimplemented: SignInit returned CKR_GENERAL_ERROR live on 2026-12-26 (salt 64).",
        ),
        cli_command: None,
    },
    MechanismCatalogEntry {
        mechanism: "CKM_SHA_1_HMAC",
        test_status: "pass",
        tested_note: Some(
            "Sign/verify match `openssl dgst -sha1 -mac HMAC` and token-side verify works live on 2026-12-26. The only advertised HMAC mechanism, but SHA-1 is a legacy hash: the CLI labels sha1-hmac as a fallback.",
        ),
        cli_command: Some("sign --mechanism sha1-hmac"),
    },
];

/// Mechanisms documented in docs/pki-summary.md: 39 from the historical
/// `pkcs11-tool -M` output plus the three `CKM_SHA{256,384,512}_HMAC`
/// mechanisms found by live probing on 2026-12-26 (they work but are not
/// advertised by `C_GetMechanismList`).
const DOCUMENTED_MECHANISM_COUNT: usize = 42;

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
    const EP_SET_TOKEN_TIMEOUT: usize = 5;
    const EP_GET_TOKEN_TIMEOUT: usize = 6;
    const EP_GET_TOKEN_STATE: usize = 7;
    const EP_GET_DEV_INFO: usize = 9;
    const AUX_PIN_INFO_FIXED_LEN: usize = 4;
    /// Packed `AUX_DEV_INFO` size from the vendor header (8-byte CK_ULONG).
    const AUX_DEV_INFO_LEN: usize = 84;
    const MAX_STATE_BUFFER_LEN: usize = 4096;

    type GetAuxFunctionList = unsafe extern "C" fn(*mut *mut libc::c_void) -> CkRv;
    type SetTokenLabel = unsafe extern "C" fn(CkRv, CkRv, *const u8, CkRv, *const u8) -> CkRv;
    type GetPinInfo = unsafe extern "C" fn(CkRv, *mut u8) -> CkRv;
    type GetDevInfo = unsafe extern "C" fn(CkRv, *mut u8) -> CkRv;
    type GetTokenTimeout = unsafe extern "C" fn(CkRv, *mut CkRv) -> CkRv;
    type SetTokenTimeout = unsafe extern "C" fn(CkRv, CkRv) -> CkRv;
    type GetTokenState = unsafe extern "C" fn(CkRv, u8, *mut u8, *mut CkRv) -> CkRv;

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

    pub fn get_dev_info(module_path: &Path, slot_id: u64) -> Result<TokenDevInfoResult, AppError> {
        let module = VendorModule::load(module_path)?;
        let function = module.function(EP_GET_DEV_INFO, "EP_GetDevInfo")?;
        let get_dev_info: GetDevInfo = unsafe { std::mem::transmute(function) };

        // The caller must supply CK_VERSION 1.0 in the first two bytes.
        let mut raw = [0u8; AUX_DEV_INFO_LEN];
        raw[0] = 1;
        raw[1] = 0;
        let rv = unsafe { get_dev_info(slot_id as CkRv, raw.as_mut_ptr()) };
        if rv != CKR_OK {
            return Err(vendor_error(
                rv,
                "EP_GetDevInfo",
                "Reading vendor device information",
            ));
        }

        // Live probe 2026-12-26: this firmware's EP_GetDevInfo returns CKR_OK
        // but never writes the DEV_INFO structure (disassembly shows a stub
        // that only locks the slot and returns). Never present untouched
        // bytes as real device metadata.
        if raw[0] == 1 && raw[1] == 0 && raw[2..].iter().all(|&byte| byte == 0) {
            return Err(AppError::new(
                "vendor_devinfo_unavailable",
                "EP_GetDevInfo returned CKR_OK without populating the device-info structure.",
            )
            .with_hint(
                "This firmware/module build ships EP_GetDevInfo as a stub, so the CLI \
                 refuses to report fabricated fields. The read-only `token timeout`, \
                 `token state`, `pin info`, and `token label` commands still work.",
            )
            .with_details(
                "EP_GetDevInfo returned 0x00000000 and left every AUX_DEV_INFO field untouched.",
            ));
        }

        let version = format!("{}.{}", raw[0], raw[1]);
        let product_type = raw[2];
        let product_type_name = match product_type {
            0x01 => Some("PKI".to_string()),
            0x02 => Some("DONGLE".to_string()),
            0x04 => Some("NULL".to_string()),
            _ => None,
        };
        let frequency = raw[3];
        let hardware_version = format!("{}.{}", raw[4], raw[5]);

        let atr_len = read_packed_ulong(&raw, 38).min(32) as usize;
        let atr = &raw[6..6 + atr_len];
        let atr_hex = hex::encode(atr);
        let atr_ascii = printable_bytes(atr);

        let date = label_or_hex(&raw[46..52]);

        let serial_len = read_packed_ulong(&raw, 68).min(16) as usize;
        let serial = &raw[52..52 + serial_len];
        let serial_number = label_or_hex(serial);

        let total_space = read_packed_ulong(&raw, 76);

        Ok(TokenDevInfoResult {
            slot_id,
            version,
            product_type,
            product_type_name,
            frequency,
            hardware_version,
            atr_hex,
            atr_ascii,
            atr_len,
            date,
            serial_number,
            serial_len,
            total_space,
        })
    }

    pub fn get_token_timeout(module_path: &Path, slot_id: u64) -> Result<u64, AppError> {
        let module = VendorModule::load(module_path)?;
        let function = module.function(EP_GET_TOKEN_TIMEOUT, "EP_GetTokenTimeout")?;
        let get_token_timeout: GetTokenTimeout = unsafe { std::mem::transmute(function) };

        let mut timeout: CkRv = 0;
        let rv = unsafe { get_token_timeout(slot_id as CkRv, &mut timeout) };
        if rv != CKR_OK {
            return Err(vendor_error(
                rv,
                "EP_GetTokenTimeout",
                "Reading the token timeout",
            ));
        }
        Ok(timeout as u64)
    }

    pub fn set_token_timeout(
        module_path: &Path,
        slot_id: u64,
        timeout_ms: u64,
    ) -> Result<(), AppError> {
        let module = VendorModule::load(module_path)?;
        let function = module.function(EP_SET_TOKEN_TIMEOUT, "EP_SetTokenTimeout")?;
        let set_token_timeout: SetTokenTimeout = unsafe { std::mem::transmute(function) };

        let rv = unsafe { set_token_timeout(slot_id as CkRv, timeout_ms as CkRv) };
        if rv != CKR_OK {
            return Err(vendor_error(
                rv,
                "EP_SetTokenTimeout",
                "Setting the token timeout",
            ));
        }
        Ok(())
    }

    pub fn get_token_state(module_path: &Path, slot_id: u64) -> Result<Vec<u8>, AppError> {
        let module = VendorModule::load(module_path)?;
        let function = module.function(EP_GET_TOKEN_STATE, "EP_GetTokenState")?;
        let get_token_state: GetTokenState = unsafe { std::mem::transmute(function) };

        // Live probe 2026-12-26: bTimeout must be true (1). A zero-length
        // request with a valid pointer reports the required buffer size (8)
        // and CKR_BUFFER_TOO_SMALL (0x150) on this firmware.
        let mut probe = [0u8; 1];
        let mut length: CkRv = 0;
        let rv = unsafe { get_token_state(slot_id as CkRv, 1, probe.as_mut_ptr(), &mut length) };
        if rv != CKR_OK && rv != 0x0000_0150 {
            return Err(vendor_error(
                rv,
                "EP_GetTokenState",
                "Querying the token state buffer size",
            ));
        }
        let required = length as usize;
        if required == 0 || required > MAX_STATE_BUFFER_LEN {
            return Err(AppError::new(
                "vendor_extension_error",
                format!(
                    "EP_GetTokenState reported an unusable state buffer size ({required} bytes)."
                ),
            )
            .with_details(format!(
                "EP_GetTokenState size query returned 0x{rv:08x} with ulStatLen={required}."
            )));
        }

        let mut buffer = vec![0u8; required];
        let mut length = required as CkRv;
        let rv = unsafe { get_token_state(slot_id as CkRv, 1, buffer.as_mut_ptr(), &mut length) };
        if rv != CKR_OK {
            return Err(vendor_error(
                rv,
                "EP_GetTokenState",
                "Reading the token state",
            ));
        }
        let returned = (length as usize).min(buffer.len());
        buffer.truncate(returned);
        Ok(buffer)
    }

    fn read_packed_ulong(raw: &[u8], offset: usize) -> u64 {
        unsafe { ptr::read_unaligned(raw.as_ptr().add(offset).cast::<libc::c_ulong>()) as u64 }
    }

    fn printable_bytes(bytes: &[u8]) -> String {
        bytes
            .iter()
            .map(|&byte| {
                if (0x20..=0x7e).contains(&byte) {
                    byte as char
                } else {
                    '.'
                }
            })
            .collect()
    }

    fn label_or_hex(bytes: &[u8]) -> String {
        if !bytes.is_empty()
            && bytes
                .iter()
                .all(|&byte| byte == 0 || (0x20..=0x7e).contains(&byte))
        {
            let text = String::from_utf8_lossy(bytes)
                .trim_matches(|character: char| character == '\0' || character.is_whitespace())
                .to_string();
            if !text.is_empty() {
                return text;
            }
        }
        hex::encode(bytes)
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

    pub fn get_dev_info(
        _module_path: &Path,
        _slot_id: u64,
    ) -> Result<TokenDevInfoResult, AppError> {
        Err(unsupported())
    }

    pub fn get_token_timeout(_module_path: &Path, _slot_id: u64) -> Result<u64, AppError> {
        Err(unsupported())
    }

    pub fn set_token_timeout(
        _module_path: &Path,
        _slot_id: u64,
        _timeout_ms: u64,
    ) -> Result<(), AppError> {
        Err(unsupported())
    }

    pub fn get_token_state(_module_path: &Path, _slot_id: u64) -> Result<Vec<u8>, AppError> {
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

    /// Advisory when the token's free public memory looks too small for the
    /// requested key generation. Computed before generation so the caller sees
    /// the headroom the operation starts from. Returns `None` when the pool is
    /// unknown or the headroom looks sufficient.
    ///
    /// The HYP2003 reports a single shared pool, so `free_private_memory` is
    /// always 0 and is intentionally not checked here.
    fn memory_pressure_warning(
        &self,
        slot: Slot,
        key_type: &str,
        key_bits: usize,
    ) -> Option<String> {
        let info = self.context.get_token_info(slot).ok()?;
        let free = info.free_public_memory()?;
        let estimate = memory_usage_estimate(key_type, key_bits);
        if free < estimate {
            Some(format!(
                "Token reports only {free} bytes of free public memory; generating a \
                 {key_type}-{key_bits} key typically needs about {estimate} bytes. The token \
                 may reject the operation if memory is exhausted."
            ))
        } else {
            None
        }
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

    /// Build a three-state capability report from the live mechanism list.
    pub fn capabilities(&self, slot_id: u64) -> Result<CapabilitiesReport, AppError> {
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let token_label = self
            .context
            .get_token_info(slot)
            .ok()
            .map(|info| clean_token_string(info.label()));
        let mechanisms = self
            .context
            .get_mechanism_list(slot)
            .map_err(|error| AppError::from_cryptoki(error, "Reading the advertised mechanisms"))?;

        let advertised: BTreeSet<String> = mechanisms.iter().map(ToString::to_string).collect();
        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();

        for entry in MECHANISM_CATALOG {
            let is_advertised = advertised.contains(entry.mechanism);
            if !is_advertised && entry.cli_command.is_none() {
                continue;
            }
            rows.push(MechanismCapability {
                mechanism: entry.mechanism.to_string(),
                advertised: is_advertised,
                tested: entry.test_status != "not_tested",
                test_status: entry.test_status,
                tested_note: entry.tested_note,
                cli_exposed: entry.cli_command.is_some(),
                cli_command: entry.cli_command,
            });
            seen.insert(entry.mechanism.to_string());
        }

        // Never hide a live-advertised mechanism just because the catalog is stale.
        for mechanism in &advertised {
            if !seen.contains(mechanism) {
                rows.push(MechanismCapability {
                    mechanism: mechanism.clone(),
                    advertised: true,
                    tested: false,
                    test_status: "not_tested",
                    tested_note: Some(
                        "Advertised by the token but not yet cataloged or live-tested.",
                    ),
                    cli_exposed: false,
                    cli_command: None,
                });
            }
        }

        Ok(CapabilitiesReport {
            slot_id,
            token_label,
            advertised_count: advertised.len(),
            documented_count: DOCUMENTED_MECHANISM_COUNT,
            discrepancy_note: format!(
                "docs/pki-summary.md documents {DOCUMENTED_MECHANISM_COUNT} mechanisms (39 from \
                 the historical `pkcs11-tool -M` output plus three HMAC mechanisms found by live \
                 probing on 2026-12-26), but live C_GetMechanismList on this module/firmware \
                 returns {}. This report treats the live enumeration as authoritative; the \
                 historical tool output was not reproducible in this environment.",
                advertised.len()
            ),
            mechanisms: rows,
        })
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

                // Data objects: identities only, never the value bytes. Some
                // modules reject the combined query, so fall back to Id+Label.
                let data_objects = list_data_objects(session, &mut warnings);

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
                    data_objects,
                    class_filter: None,
                    warnings,
                })
            },
        )
    }

    /// Delete one object (or an optional key pair) after showing exact matches.
    ///
    /// Safety rules: a selector (`--id` or `--label`) is required, ambiguity
    /// across classes requires `--class`, certificates can only be deleted when
    /// named by CKA_ID, pairing is opt-in, `--dry-run` never changes the token,
    /// and an actual deletion requires `--yes` after the target list is known.
    #[allow(clippy::too_many_arguments)]
    pub fn delete_objects(
        &self,
        slot_id: u64,
        pin: &str,
        id: Option<&str>,
        label: Option<&str>,
        class_filter: Option<&str>,
        pair: bool,
        dry_run: bool,
        yes: bool,
    ) -> Result<ObjectDeleteResult, AppError> {
        validate_login_pin(pin)?;
        match (id, label) {
            (Some(_), Some(_)) => {
                return Err(AppError::bad_request(
                    "conflicting_selector",
                    "Use either --id or --label, not both.",
                ));
            }
            (None, None) => {
                return Err(AppError::bad_request(
                    "object_selector_required",
                    "Name the object to delete with --id or --label.",
                )
                .with_hint(
                    "Run `qrsign-cli objects --pin ...` to list object CKA_IDs and labels.",
                ));
            }
            _ => {}
        }

        let id_bytes = id.map(parse_hex_id).transpose()?;
        let desired_class = match class_filter {
            Some(value) => Some(parse_object_class_filter(value)?),
            None => None,
        };
        let selector_description = match (&id_bytes, label) {
            (Some(id), _) => format!("CKA_ID {}", format_hex_id(id)),
            (None, Some(label)) => format!("label {label:?}"),
            _ => unreachable!("selector presence checked above"),
        };
        let class_filter_owned = class_filter.map(str::to_string);

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(slot, true, Some(pin), "Deleting token objects", |session| {
            let mut matches: Vec<MatchedObject> = Vec::new();
            for &(class, class_name) in DELETE_CLASSES {
                if let Some(wanted) = desired_class
                    && class != wanted
                {
                    continue;
                }
                let template = match &id_bytes {
                    Some(id) => vec![Attribute::Class(class), Attribute::Id(id.clone())],
                    None => vec![
                        Attribute::Class(class),
                        Attribute::Label(label.expect("label checked").as_bytes().to_vec()),
                    ],
                };
                let handles = session.find_objects(&template).map_err(|error| {
                    AppError::from_cryptoki(error, "Searching for matching token objects")
                })?;
                for handle in handles {
                    let (object_id, object_label) = read_object_identity(session, handle);
                    matches.push(MatchedObject {
                        class,
                        class_name,
                        handle,
                        id_bytes: object_id,
                        label: object_label,
                    });
                }
            }

            if matches.is_empty() {
                return Err(AppError::not_found(
                    "object_not_found",
                    format!("No token object matches {selector_description} on slot {slot_id}."),
                )
                .with_hint(
                    "Run `qrsign-cli objects --pin ...` to list objects, and remember that \
                         private keys are only visible after login.",
                ));
            }

            matches.sort_by(|left, right| {
                left.class_name
                    .cmp(right.class_name)
                    .then_with(|| left.id_bytes.cmp(&right.id_bytes))
                    .then_with(|| left.label.cmp(&right.label))
            });

            if matches.len() > 1 {
                let details = format_matcher_list(&matches);
                return Err(AppError::conflict(
                    "object_ambiguous",
                    format!(
                        "{} token objects match {selector_description}; refusing to guess \
                             which one to delete.",
                        matches.len()
                    ),
                )
                .with_hint(
                    "Add `--class <certificate|public-key|private-key|secret-key|data>` to \
                         disambiguate; a common key and its certificate share the same CKA_ID.",
                )
                .with_details(details));
            }

            let primary = matches.remove(0);
            if primary.class == ObjectClass::CERTIFICATE && id_bytes.is_none() {
                return Err(AppError::bad_request(
                    "certificate_delete_requires_id",
                    "Certificates are only deleted when named individually by CKA_ID.",
                )
                .with_hint(
                    "Run `qrsign-cli cert list` to find the certificate CKA_ID, then pass \
                         `--id <HEX> --class certificate`.",
                )
                .with_details(format_matcher_list(std::slice::from_ref(&primary))));
            }

            let mut targets = vec![primary.clone()];
            if pair
                && matches!(
                    primary.class,
                    ObjectClass::PUBLIC_KEY | ObjectClass::PRIVATE_KEY
                )
                && let Some(object_id) = &primary.id_bytes
            {
                let counterpart_class = match primary.class {
                    ObjectClass::PUBLIC_KEY => ObjectClass::PRIVATE_KEY,
                    ObjectClass::PRIVATE_KEY => ObjectClass::PUBLIC_KEY,
                    _ => unreachable!("guarded by matches!"),
                };
                let counterpart_name = object_class_constant_name(counterpart_class);
                let handles = session
                    .find_objects(&[
                        Attribute::Class(counterpart_class),
                        Attribute::Id(object_id.clone()),
                    ])
                    .map_err(|error| {
                        AppError::from_cryptoki(error, "Finding the paired key object")
                    })?;
                if handles.len() > 1 {
                    return Err(AppError::conflict(
                        "counterpart_ambiguous",
                        format!(
                            "{} {counterpart_name} objects share CKA_ID {}; refusing to \
                                 delete an ambiguous pair.",
                            handles.len(),
                            format_hex_id(object_id)
                        ),
                    )
                    .with_hint(
                        "Delete the objects individually by class instead of using --pair.",
                    ));
                }
                for handle in handles {
                    let (object_id, object_label) = read_object_identity(session, handle);
                    targets.push(MatchedObject {
                        class: counterpart_class,
                        class_name: counterpart_name,
                        handle,
                        id_bytes: object_id,
                        label: object_label,
                    });
                }
            }

            let objects: Vec<ObjectRef> = targets.iter().map(MatchedObject::to_ref).collect();

            if dry_run {
                return Ok(ObjectDeleteResult {
                    slot_id,
                    class_filter: class_filter_owned.clone(),
                    pair_delete: pair,
                    dry_run: true,
                    objects,
                    deleted: Vec::new(),
                });
            }

            if !yes {
                return Err(AppError::new(
                    "confirmation_required",
                    format!(
                        "Refusing to delete {} token object(s) without --yes.",
                        objects.len()
                    ),
                )
                .with_hint(
                    "Review the exact object list below, then rerun with --yes to delete \
                         them. Use --dry-run to inspect without changing the token.",
                )
                .with_details(format_object_refs(&objects)));
            }

            let mut deleted: Vec<ObjectRef> = Vec::with_capacity(targets.len());
            for target in &targets {
                if let Err(error) = session.destroy_object(target.handle) {
                    let mut mapped = AppError::from_cryptoki(error, "Deleting the token object");
                    if !deleted.is_empty() {
                        let partial = format!("Already deleted: {}", format_object_refs(&deleted));
                        mapped.details = Some(match mapped.details.take() {
                            Some(details) => format!("{details}. {partial}"),
                            None => partial,
                        });
                    }
                    return Err(mapped);
                }
                deleted.push(target.to_ref());
            }

            Ok(ObjectDeleteResult {
                slot_id,
                class_filter: class_filter_owned,
                pair_delete: pair,
                dry_run: false,
                objects,
                deleted,
            })
        })
    }

    /// Imports an external `SubjectPublicKeyInfo` as a persistent token public
    /// key object.
    ///
    /// The object is stored with `CKA_TOKEN(true)` + `CKA_PRIVATE(false)`
    /// (matching the generated-public template) so it survives the session and
    /// shows up in `objects`. An explicit `--id` is only checked against
    /// existing PUBLIC_KEY objects, so the import may share a CKA_ID with the
    /// matching private key; a generated id must be globally unique.
    pub fn import_public_key(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        public_key_input: &[u8],
    ) -> Result<PublicKeyImportResult, AppError> {
        validate_login_pin(pin)?;
        let label = validate_label(label)?;
        let imported = parse_spki(public_key_input)?;
        let key_type = match &imported {
            ImportedPublicKey::Ec(_) => "EC",
            ImportedPublicKey::Rsa(_) => "RSA",
        };

        let (id, id_is_explicit) = match id {
            Some(value) if !value.trim().is_empty() => (parse_hex_id(value)?, true),
            _ => (generate_object_id(&label), false),
        };
        let id_for_result = format_hex_id(&id);

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(slot, true, Some(pin), "Importing a public key", |session| {
            if id_is_explicit {
                // Only collide against public keys: an imported public key
                // is expected to share its CKA_ID with the private key.
                let existing = session
                    .find_objects(&[
                        Attribute::Class(ObjectClass::PUBLIC_KEY),
                        Attribute::Id(id.clone()),
                    ])
                    .map_err(|error| {
                        AppError::from_cryptoki(error, "Checking the requested CKA_ID")
                    })?;
                if !existing.is_empty() {
                    return Err(AppError::conflict(
                        "object_id_exists",
                        format!(
                            "A public key with CKA_ID {} already exists on this token.",
                            format_hex_id(&id)
                        ),
                    )
                    .with_hint(
                        "Use a different CKA_ID, or remove the existing public key with \
                             `qrsign-cli object delete --class public-key` first.",
                    ));
                }
            } else {
                ensure_object_id_available(session, &id)?;
            }

            let (handle, _, _, _) =
                create_imported_public_key(session, &imported, Some(&id), Some(&label), true)?;
            let key = key_summary(session, handle, "public_key").ok();

            Ok(PublicKeyImportResult {
                slot_id,
                id_hex: id_for_result,
                label: label.clone(),
                key_type: key_type.to_string(),
                persistent: true,
                key,
            })
        })
    }

    /// Relabels exactly one token object selected by CKA_ID or label.
    ///
    /// The selector must match exactly one object (optionally narrowed with
    /// `--class`), and the new label is validated like every other label.
    /// Requires login because CKA_LABEL is writable only in an RW session.
    #[allow(clippy::too_many_arguments)]
    pub fn set_object_label(
        &self,
        slot_id: u64,
        pin: &str,
        id: Option<&str>,
        label: Option<&str>,
        class_filter: Option<&str>,
        new_label: &str,
    ) -> Result<ObjectLabelResult, AppError> {
        validate_login_pin(pin)?;
        match (id, label) {
            (Some(_), Some(_)) => {
                return Err(AppError::bad_request(
                    "conflicting_selector",
                    "Use either --id or --label, not both.",
                ));
            }
            (None, None) => {
                return Err(AppError::bad_request(
                    "object_selector_required",
                    "Name the object to relabel with --id or --label.",
                )
                .with_hint(
                    "Run `qrsign-cli objects --pin ...` to list object CKA_IDs and labels.",
                ));
            }
            _ => {}
        }
        let new_label = validate_label(new_label)?;

        let id_bytes = id.map(parse_hex_id).transpose()?;
        let desired_class = match class_filter {
            Some(value) => Some(parse_object_class_filter(value)?),
            None => None,
        };
        let selector_description = match (&id_bytes, label) {
            (Some(id), _) => format!("CKA_ID {}", format_hex_id(id)),
            (None, Some(label)) => format!("label {label:?}"),
            _ => unreachable!("selector presence checked above"),
        };

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(
            slot,
            true,
            Some(pin),
            "Updating the object label",
            |session| {
                let mut matches: Vec<MatchedObject> = Vec::new();
                for &(class, class_name) in DELETE_CLASSES {
                    if let Some(wanted) = desired_class
                        && class != wanted
                    {
                        continue;
                    }
                    let template = match &id_bytes {
                        Some(id) => vec![Attribute::Class(class), Attribute::Id(id.clone())],
                        None => vec![
                            Attribute::Class(class),
                            Attribute::Label(label.expect("label checked").as_bytes().to_vec()),
                        ],
                    };
                    let handles = session.find_objects(&template).map_err(|error| {
                        AppError::from_cryptoki(error, "Searching for matching token objects")
                    })?;
                    for handle in handles {
                        let (object_id, object_label) = read_object_identity(session, handle);
                        matches.push(MatchedObject {
                            class,
                            class_name,
                            handle,
                            id_bytes: object_id,
                            label: object_label,
                        });
                    }
                }

                if matches.is_empty() {
                    return Err(AppError::not_found(
                        "object_not_found",
                        format!(
                            "No token object matches {selector_description} on slot {slot_id}."
                        ),
                    )
                    .with_hint(
                        "Run `qrsign-cli objects --pin ...` to list objects, and remember that \
                         private keys are only visible after login.",
                    ));
                }

                if matches.len() > 1 {
                    let details = format_matcher_list(&matches);
                    return Err(AppError::conflict(
                        "object_ambiguous",
                        format!(
                            "{} token objects match {selector_description}; refusing to guess \
                             which one to relabel.",
                            matches.len()
                        ),
                    )
                    .with_hint(
                        "Add `--class <certificate|public-key|private-key|secret-key|data>` to \
                         disambiguate.",
                    )
                    .with_details(details));
                }

                let target = matches.remove(0);
                let old_label = target.label.clone();

                session
                    .update_attributes(
                        target.handle,
                        &[Attribute::Label(new_label.as_bytes().to_vec())],
                    )
                    .map_err(|error| AppError::from_cryptoki(error, "Updating the object label"))?;

                Ok(ObjectLabelResult {
                    slot_id,
                    object: ObjectRef {
                        class: target.class_name.to_string(),
                        id_hex: target.id_bytes.as_ref().map(|bytes| format_hex_id(bytes)),
                        label: Some(new_label.clone()),
                    },
                    old_label,
                    new_label,
                })
            },
        )
    }

    /// Stores a `CKO_DATA` object (persistent, private by default).
    ///
    /// Uniqueness is enforced on (label, application): an existing match requires
    /// `--replace`, which updates CKA_VALUE, CKA_LABEL, CKA_APPLICATION, and
    /// CKA_PRIVATE in place without changing CKA_ID.
    #[allow(clippy::too_many_arguments)]
    pub fn put_data_object(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        application: Option<&str>,
        value: &[u8],
        private: bool,
        replace: bool,
    ) -> Result<DataPutResult, AppError> {
        validate_login_pin(pin)?;
        let label = validate_label(label)?;
        let application = validate_application(application)?;
        let explicit_id = match id {
            Some(value) if !value.trim().is_empty() => Some(parse_hex_id(value)?),
            _ => None,
        };
        let memory_estimate_bytes = data_object_memory_estimate(value.len());
        let value_bytes = value.len();

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let token_info = self.context.get_token_info(slot).ok();
        let free_memory = token_info
            .as_ref()
            .and_then(|info| info.free_public_memory());
        let total_memory = token_info
            .as_ref()
            .and_then(|info| info.total_public_memory());
        let memory_warning = if value.len() > 1024 {
            Some(format!(
                "The value is {value_bytes} bytes; CKO_DATA storage on this token is \
                 allocated in coarse 1 KiB chunks (about {memory_estimate_bytes} bytes \
                 expected for this object). {}",
                match free_memory {
                    Some(free) => format!(
                        "The token reported {free} bytes of free public memory before the write."
                    ),
                    None => "The token did not report free public memory.".to_string(),
                }
            ))
        } else {
            None
        };

        self.with_session(
            slot,
            true,
            Some(pin),
            "Storing the data object",
            |session| {
                let existing = enumerate_data_objects(session)?;
                let identity_matches: Vec<DataObjectMeta> = existing
                    .iter()
                    .filter(|object| {
                        object.label.as_deref() == Some(label.as_str())
                            && object.application.as_deref() == application.as_deref()
                    })
                    .cloned()
                    .collect();

                if let Some(explicit_id) = &explicit_id {
                    let id_matches: Vec<DataObjectMeta> = existing
                        .iter()
                        .filter(|object| object.id.as_deref() == Some(explicit_id.as_slice()))
                        .cloned()
                        .collect();
                    if !id_matches.is_empty() {
                        let same_as_replace_target = replace
                            && identity_matches.len() == 1
                            && id_matches.len() == 1
                            && id_matches[0].handle == identity_matches[0].handle;
                        if !same_as_replace_target {
                            return Err(AppError::conflict(
                                "data_object_exists",
                                format!(
                                    "A data object with CKA_ID {} already exists on this token.",
                                    format_hex_id(explicit_id)
                                ),
                            )
                            .with_hint(
                                "Use a different --id, or update the existing object by its \
                                 label/application with `data put --replace`.",
                            )
                            .with_details(format_data_matches(&id_matches)));
                        }
                    }
                }

                let (replaced_existing, result_id) = if identity_matches.is_empty() {
                    let id = match &explicit_id {
                        Some(id) => id.clone(),
                        None => generate_unique_data_id(session, &label)?,
                    };
                    enforce_data_memory_precheck(
                        free_memory,
                        total_memory,
                        memory_estimate_bytes,
                        0,
                        value_bytes,
                    )?;
                    let mut template = vec![
                        Attribute::Class(ObjectClass::DATA),
                        Attribute::Token(true),
                        Attribute::Private(private),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::Id(id.clone()),
                        Attribute::Value(value.to_vec()),
                    ];
                    if let Some(application) = &application {
                        template.push(Attribute::Application(application.as_bytes().to_vec()));
                    }
                    session.create_object(&template).map_err(|error| {
                        AppError::from_cryptoki(error, "Creating the data object")
                    })?;
                    (false, Some(id))
                } else if identity_matches.len() > 1 {
                    return Err(AppError::conflict(
                        "data_object_ambiguous",
                        format!(
                            "{} data objects match label {:?} and application {:?}; refusing \
                             to replace an ambiguous object.",
                            identity_matches.len(),
                            label,
                            application
                        ),
                    )
                    .with_hint(
                        "Remove the duplicate objects first (select them with `data get --id` \
                         or `data delete --id`).",
                    )
                    .with_details(format_data_matches(&identity_matches)));
                } else {
                    let target = &identity_matches[0];
                    if !replace {
                        return Err(AppError::conflict(
                            "data_object_exists",
                            format!(
                                "A data object with label {:?} and application {:?} already \
                                 exists on this token.",
                                label, application
                            ),
                        )
                        .with_hint(
                            "Use --replace to update the existing object in place, or choose a \
                             different label/application.",
                        )
                        .with_details(format_data_matches(&identity_matches)));
                    }
                    if let Some(explicit_id) = &explicit_id
                        && target.id.as_deref() != Some(explicit_id.as_slice())
                    {
                        return Err(AppError::conflict(
                            "data_object_id_conflict",
                            format!(
                                "The existing data object has CKA_ID {}, not {}.",
                                target
                                    .id
                                    .as_ref()
                                    .map(|bytes| format_hex_id(bytes))
                                    .unwrap_or_else(|| "(none)".to_string()),
                                format_hex_id(explicit_id)
                            ),
                        )
                        .with_hint(
                            "CKA_ID cannot be changed by --replace; omit --id or pass the \
                             existing CKA_ID.",
                        ));
                    }
                    let old_estimate = data_object_memory_estimate(target.value_len.unwrap_or(0));
                    enforce_data_memory_precheck(
                        free_memory,
                        total_memory,
                        memory_estimate_bytes,
                        old_estimate,
                        value_bytes,
                    )?;
                    let mut updates = vec![
                        Attribute::Value(value.to_vec()),
                        Attribute::Label(label.as_bytes().to_vec()),
                        Attribute::Private(private),
                    ];
                    if let Some(application) = &application {
                        updates.push(Attribute::Application(application.as_bytes().to_vec()));
                    }
                    session
                        .update_attributes(target.handle, &updates)
                        .map_err(|error| {
                            AppError::from_cryptoki(error, "Updating the data object")
                        })?;
                    (true, target.id.clone())
                };

                Ok(DataPutResult {
                    slot_id,
                    id_hex: result_id.as_ref().map(|bytes| format_hex_id(bytes)),
                    label,
                    application,
                    value_bytes,
                    private,
                    replaced_existing,
                    memory_estimate_bytes,
                    memory_warning,
                })
            },
        )
    }

    /// Reads one `CKO_DATA` object value. The PIN is optional so public data
    /// objects can be read anonymously.
    pub fn get_data_object(
        &self,
        slot_id: u64,
        pin: Option<&str>,
        id: Option<&str>,
        label: Option<&str>,
        application: Option<&str>,
    ) -> Result<DataGetResult, AppError> {
        if let Some(pin) = pin {
            validate_login_pin(pin)?;
        }
        let (id_bytes, label, application, description) =
            normalize_data_selector(id, label, application)?;
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        self.with_session(slot, false, pin, "Reading the data object", |session| {
            let matches: Vec<DataObjectMeta> = enumerate_data_objects(session)?
                .into_iter()
                .filter(|object| {
                    data_selector_matches(
                        object,
                        id_bytes.as_deref(),
                        label.as_deref(),
                        application.as_deref(),
                    )
                })
                .collect();
            let target = match matches.len() {
                0 => {
                    return Err(data_not_found_error(slot_id, &description, pin.is_none()));
                }
                1 => matches.into_iter().next().expect("one match"),
                count => {
                    return Err(data_ambiguous_error(count, &description, &matches, "read"));
                }
            };
            let value = read_data_value(session, target.handle)?;
            Ok(DataGetResult {
                slot_id,
                id_hex: target.id.as_ref().map(|bytes| format_hex_id(bytes)),
                label: target.label,
                application: target.application,
                private: target.private,
                value_base64: STANDARD.encode(&value),
                value_bytes: value.len(),
            })
        })
    }

    /// Deletes exactly one `CKO_DATA` object with dry-run and `--yes` safeguards.
    #[allow(clippy::too_many_arguments)]
    pub fn delete_data_object(
        &self,
        slot_id: u64,
        pin: &str,
        id: Option<&str>,
        label: Option<&str>,
        application: Option<&str>,
        dry_run: bool,
        yes: bool,
    ) -> Result<DataDeleteResult, AppError> {
        validate_login_pin(pin)?;
        let (id_bytes, label, application, description) =
            normalize_data_selector(id, label, application)?;
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        self.with_session(
            slot,
            true,
            Some(pin),
            "Deleting the data object",
            |session| {
                let matches: Vec<DataObjectMeta> = enumerate_data_objects(session)?
                    .into_iter()
                    .filter(|object| {
                        data_selector_matches(
                            object,
                            id_bytes.as_deref(),
                            label.as_deref(),
                            application.as_deref(),
                        )
                    })
                    .collect();
                let target = match matches.len() {
                    0 => return Err(data_not_found_error(slot_id, &description, false)),
                    1 => matches.into_iter().next().expect("one match"),
                    count => {
                        return Err(data_ambiguous_error(
                            count,
                            &description,
                            &matches,
                            "delete",
                        ));
                    }
                };
                let objects = vec![data_meta_ref(&target)];
                if dry_run {
                    return Ok(DataDeleteResult {
                        slot_id,
                        dry_run: true,
                        objects,
                        deleted: Vec::new(),
                    });
                }
                if !yes {
                    return Err(AppError::new(
                        "confirmation_required",
                        "Refusing to delete 1 data object without --yes.",
                    )
                    .with_hint(
                        "Review the exact object below, then rerun with --yes to delete it. \
                         Use --dry-run to inspect without changing the token.",
                    )
                    .with_details(format_object_refs(&objects)));
                }
                session
                    .destroy_object(target.handle)
                    .map_err(|error| AppError::from_cryptoki(error, "Deleting the data object"))?;
                Ok(DataDeleteResult {
                    slot_id,
                    dry_run: false,
                    deleted: objects.clone(),
                    objects,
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
        let memory_warning = self.memory_pressure_warning(slot, "RSA", key_bits);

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
                    ec_public_point_hex: None,
                    exported_public_key: None,
                    memory_warning,
                })
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn generate_ec_key(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        curve_name: &str,
        force: bool,
        private_only: bool,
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
        let memory_warning = self.memory_pressure_warning(slot, "EC", curve.bits);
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

                let (public_handle, _private_handle) =
                    match session.generate_key_pair(
                        &Mechanism::EccKeyPairGen,
                        &public_template,
                        &private_template,
                    ) {
                        Ok(handles) => handles,
                        Err(error) => {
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
                    };

                // Read the public point while the public object definitely
                // exists (before any --private-only destruction below).
                let ec_public_point_hex = read_ec_point_hex(session, public_handle)?;

                let mut private_key =
                    find_key(session, ObjectClass::PRIVATE_KEY, &id, "private_key")?;
                if let Some(key) = private_key.as_mut()
                    && key.key_bits.is_none()
                {
                    key.key_bits = Some(curve.bits);
                }

                let mut public_key = None;
                if private_only {
                    // Keep only the private key on the token; the public point
                    // was already captured above for the caller to export.
                    session.destroy_object(public_handle).map_err(|error| {
                        AppError::from_cryptoki(error, "Destroying the EC public key object")
                    })?;
                } else {
                    public_key = find_key(session, ObjectClass::PUBLIC_KEY, &id, "public_key")?;
                    if let Some(key) = public_key.as_mut()
                        && key.key_bits.is_none()
                    {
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
                    ec_public_point_hex,
                    exported_public_key: None,
                    memory_warning,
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
        let memory_warning = self.memory_pressure_warning(slot, "AES", key_bits);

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
                memory_warning,
            })
        })
    }

    /// Generate a persistent `CKK_GENERIC_SECRET` key for token-side HMAC.
    ///
    /// Uses `CKM_GENERIC_SECRET_KEY_GEN` (advertised and live-tested on this
    /// firmware). The key value is never read back; the token keeps it
    /// sensitive. The 16..=64 byte range covers the HMAC key sizes the token
    /// was probed with (SHA-1/256/384 MACs, 2026-12-26).
    pub fn generate_hmac_key(
        &self,
        slot_id: u64,
        pin: &str,
        label: &str,
        id: Option<&str>,
        key_bytes: usize,
    ) -> Result<HmacKeyGenerationResult, AppError> {
        validate_login_pin(pin)?;
        if !(16..=64).contains(&key_bytes) {
            return Err(AppError::bad_request(
                "invalid_key_size",
                "HMAC key size must be between 16 and 64 bytes.",
            ));
        }
        let label = validate_label(label)?;
        let id = match id {
            Some(value) if !value.trim().is_empty() => parse_hex_id(value)?,
            _ => generate_object_id(&label),
        };
        let value_len = Ulong::try_from(key_bytes).map_err(|_| {
            AppError::bad_request("invalid_key_size", "The HMAC key size is out of range.")
        })?;

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        let id_for_result = format_hex_id(&id);
        let memory_warning = self.memory_pressure_warning(slot, "HMAC", key_bytes);

        self.with_session(slot, true, Some(pin), "Generating an HMAC key", |session| {
            ensure_object_id_available(session, &id)?;

            let template = [
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::KeyType(KeyType::GENERIC_SECRET),
                Attribute::Token(true),
                Attribute::Private(false),
                Attribute::Sensitive(true),
                Attribute::Sign(true),
                Attribute::Verify(true),
                Attribute::ValueLen(value_len),
                Attribute::Id(id.clone()),
                Attribute::Label(label.as_bytes().to_vec()),
            ];

            let handle = session
                .generate_key(&Mechanism::GenericSecretKeyGen, &template)
                .map_err(|error| AppError::from_cryptoki(error, "Generating the token HMAC key"))?;

            let key = secret_key_summary(session, handle).ok();

            Ok(HmacKeyGenerationResult {
                slot_id,
                id_hex: id_for_result,
                label,
                key_type: "GENERIC_SECRET".to_string(),
                key_bytes,
                mechanism: "CKM_GENERIC_SECRET_KEY_GEN".to_string(),
                key,
                memory_warning,
            })
        })
    }

    /// Compute a token-side hash with `C_Digest`.
    ///
    /// Only SHA-256 is exposed: `CKM_SHA384`/`CKM_SHA512` are advertised but
    /// fail at `C_DigestInit` with `CKR_GENERAL_ERROR` (live-tested
    /// 2026-12-26); `parse_digest_mechanism` rejects them up front.
    ///
    /// A user PIN is required even though no key is involved: the firmware
    /// rejects `C_DigestInit` from an anonymous session with
    /// `CKR_USER_NOT_LOGGED_IN` (live-tested 2026-12-26).
    pub fn digest(
        &self,
        slot_id: u64,
        pin: &str,
        mechanism_name: &str,
        input: &[u8],
    ) -> Result<DigestResult, AppError> {
        if input.is_empty() {
            return Err(AppError::bad_request(
                "empty_input",
                "There is no data to digest.",
            ));
        }
        validate_login_pin(pin)?;
        let (canonical_mechanism, mechanism, algorithm) = parse_digest_mechanism(mechanism_name)?;

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(
            slot,
            true,
            Some(pin),
            "Computing a token digest",
            |session| {
                let digest = session.digest(&mechanism, input).map_err(|error| {
                    AppError::from_cryptoki(error, "Computing the token digest")
                })?;
                Ok(DigestResult {
                    slot_id,
                    mechanism: canonical_mechanism.to_string(),
                    algorithm: algorithm.to_string(),
                    input_bytes: input.len(),
                    digest_hex: digest.iter().map(|byte| format!("{byte:02x}")).collect(),
                    digest_bytes: digest.len(),
                })
            },
        )
    }

    /// Generate random bytes with `C_GenerateRandom`.
    ///
    /// No login is required. Lengths are capped at 1024 bytes so a typo
    /// cannot ask the token for an unbounded amount of entropy.
    pub fn random(&self, slot_id: u64, length: usize) -> Result<RandomResult, AppError> {
        if !(1..=1024).contains(&length) {
            return Err(AppError::bad_request(
                "invalid_length",
                "Random length must be between 1 and 1024 bytes.",
            ));
        }
        let requested = u32::try_from(length).expect("length is validated to fit in u32");

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(slot, false, None, "Generating random bytes", |session| {
            let bytes = session
                .generate_random_vec(requested)
                .map_err(|error| AppError::from_cryptoki(error, "Generating random bytes"))?;
            Ok(RandomResult {
                slot_id,
                length: bytes.len(),
                random_hex: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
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
        signature_format: &str,
    ) -> Result<SignResult, AppError> {
        validate_login_pin(pin)?;
        if message.is_empty() {
            return Err(AppError::bad_request(
                "empty_message",
                "Write a message before signing.",
            ));
        }
        let id = parse_hex_id(key_id)?;
        let (canonical_mechanism, mechanism, kind) = parse_signing_mechanism(mechanism_name)?;
        let requested_format = match kind {
            SigningKind::Ecdsa(_) => Some(sigfmt::parse_format(signature_format)?),
            SigningKind::Rsa | SigningKind::Hmac(_) => None,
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
                let key = match kind {
                    SigningKind::Hmac(_) => find_hmac_key(session, &id, &id_for_result)?,
                    SigningKind::Rsa | SigningKind::Ecdsa(_) => {
                        let handles = session
                            .find_objects(&[
                                Attribute::Class(ObjectClass::PRIVATE_KEY),
                                Attribute::Id(id.clone()),
                            ])
                            .map_err(|error| {
                                AppError::from_cryptoki(error, "Finding the private key")
                            })?;
                        unique_object(
                            &handles,
                            "private key",
                            &format!("CKA_ID {}", id_for_result),
                            "key_not_found",
                            "key_ambiguous",
                        )?
                    }
                };

                let component_len = match kind {
                    SigningKind::Ecdsa(hash) => {
                        let component_len = ecdsa_component_len_for_key(session, key, &id)?;
                        validate_ecdsa_digest_len(hash, component_len, canonical_mechanism)?;
                        Some(component_len)
                    }
                    SigningKind::Rsa | SigningKind::Hmac(_) => None,
                };

                let signing_input = signing_input(kind, message.as_bytes());
                let token_signature = session
                    .sign(&mechanism, key, &signing_input)
                    .map_err(|error| AppError::from_cryptoki(error, "Signing the message"))?;

                let (signature_format, signature) = match (kind, component_len) {
                    (SigningKind::Ecdsa(_), Some(component_len)) => {
                        convert_token_ecdsa_signature(
                            &token_signature,
                            component_len,
                            requested_format.expect("ECDSA signing parses a signature format"),
                        )?
                    }
                    (SigningKind::Hmac(hash), None) => {
                        // The SHA-512-HMAC probe showed this firmware can misbehave
                        // around MAC lengths, so verify the expected width up front.
                        let expected = hash.mac_len();
                        if token_signature.len() != expected {
                            return Err(AppError::internal(format!(
                                "The token returned a {}-byte MAC for {canonical_mechanism}; expected {expected} bytes.",
                                token_signature.len()
                            )));
                        }
                        ("raw".to_string(), token_signature)
                    }
                    (SigningKind::Rsa, None) => ("pkcs1v15".to_string(), token_signature),
                    _ => {
                        return Err(AppError::internal(
                            "ECDSA signing requires a resolved curve width.",
                        ));
                    }
                };

                Ok(SignResult {
                    slot_id,
                    key_id_hex: id_for_result.clone(),
                    mechanism: canonical_mechanism.to_string(),
                    message_sha256: sha256_hex(message.as_bytes()),
                    signature_format,
                    signature_base64: STANDARD.encode(&signature),
                    signature_bytes: signature.len(),
                })
            },
        )
    }

    /// Verify a signature against a message with token-side `C_Verify`.
    ///
    /// The verification key comes either from the token (`--key-id`, a public
    /// key object by CKA_ID; a supplied PIN also unlocks a search of hidden
    /// private key objects) or from an external SubjectPublicKeyInfo loaded
    /// into a temporary session object (`--pubkey`). External keys are never
    /// persisted on the token.
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        slot_id: u64,
        pin: Option<&str>,
        key: VerifyKey,
        message: &str,
        signature: &[u8],
        mechanism_name: &str,
        signature_format: &str,
    ) -> Result<VerifyResult, AppError> {
        if message.is_empty() {
            return Err(AppError::bad_request(
                "empty_message",
                "Write a message before verifying a signature.",
            ));
        }
        if signature.is_empty() {
            return Err(AppError::bad_request(
                "empty_signature",
                "The signature is empty.",
            ));
        }
        let (canonical_mechanism, mechanism, kind) = parse_signing_mechanism(mechanism_name)?;
        let supplied_format = sigfmt::parse_format(signature_format)?;
        if matches!(kind, SigningKind::Hmac(_)) {
            // HMAC verification needs the secret key itself, so neither an
            // external public key nor an anonymous session applies.
            if matches!(key, VerifyKey::Imported(_)) {
                return Err(AppError::bad_request(
                    "invalid_verify_key",
                    "HMAC verification requires a token secret key; an external public key does not apply to a keyed MAC.",
                )
                .with_hint(
                    "Pass --key-id with the CKA_ID of the token secret key created by `keygen hmac`.",
                ));
            }
            if pin.is_none() {
                return Err(AppError::bad_request(
                    "missing_pin",
                    "HMAC verification requires --pin: the token secret key must be used in a logged-in session.",
                ));
            }
        }
        let token_key_id = match &key {
            VerifyKey::TokenId(value) => Some(parse_hex_id(value)?),
            VerifyKey::Imported(_) => None,
        };
        let read_write = pin.is_some() || matches!(key, VerifyKey::Imported(_));

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(slot, read_write, pin, "Verifying a signature", |session| {
            let (handle, key_type, imported_component_len, key_source, key_id_hex) = match key {
                VerifyKey::Imported(imported) => {
                    let (handle, key_type, component_len, summary) =
                        create_imported_public_key(session, &imported, None, None, false)?;
                    (
                        handle,
                        key_type,
                        component_len,
                        format!("external public key ({summary})"),
                        None,
                    )
                }
                VerifyKey::TokenId(_) => {
                    let id = token_key_id
                        .as_ref()
                        .expect("token key id is parsed before the session opens");
                    let id_hex = format_hex_id(id);
                    if matches!(kind, SigningKind::Hmac(_)) {
                        let handle = find_hmac_key(session, id, &id_hex)?;
                        let key_type = key_type_of(session, handle)?;
                        (
                            handle,
                            key_type,
                            None,
                            format!("token secret key with CKA_ID {id_hex}"),
                            Some(id_hex),
                        )
                    } else {
                        let (handle, class) =
                            resolve_token_verify_key(session, id, &id_hex, pin.is_some())?;
                        let key_type = key_type_of(session, handle)?;
                        (
                            handle,
                            key_type,
                            None,
                            format!(
                                "token {} with CKA_ID {}",
                                object_class_name(class),
                                id_hex
                            ),
                            Some(id_hex),
                        )
                    }
                }
            };

            match kind {
                SigningKind::Rsa if key_type != KeyType::RSA => {
                    return Err(AppError::bad_request(
                        "key_type_mismatch",
                        format!(
                            "Mechanism {canonical_mechanism} needs an RSA key, but the selected key is {key_type}."
                        ),
                    ));
                }
                SigningKind::Ecdsa(_) if key_type != KeyType::EC => {
                    return Err(AppError::bad_request(
                        "key_type_mismatch",
                        format!(
                            "Mechanism {canonical_mechanism} needs an EC key, but the selected key is {key_type}."
                        ),
                    ));
                }
                _ => {}
            }

            let component_len = match kind {
                SigningKind::Ecdsa(hash) => {
                    let component_len = match imported_component_len {
                        Some(component_len) => component_len,
                        None => {
                            let id = token_key_id
                                .as_ref()
                                .expect("token key id is parsed before the session opens");
                            ecdsa_component_len_for_key(session, handle, id)?
                        }
                    };
                    validate_ecdsa_digest_len(hash, component_len, canonical_mechanism)?;
                    Some(component_len)
                }
                SigningKind::Rsa | SigningKind::Hmac(_) => None,
            };

            let (signature_format, token_signature) = match (kind, component_len) {
                (SigningKind::Ecdsa(_), Some(component_len)) => {
                    let converted = match (supplied_format, ECDSA_TOKEN_SIGNATURE_FORMAT) {
                        (from, to) if from == to => signature.to_vec(),
                        (sigfmt::DER, sigfmt::P1363) => {
                            sigfmt::der_to_p1363(signature, component_len)?
                        }
                        (sigfmt::P1363, sigfmt::DER) => sigfmt::p1363_to_der(signature)?,
                        _ => {
                            return Err(AppError::internal(
                                "Unhandled ECDSA signature format conversion.",
                            ));
                        }
                    };
                    (supplied_format.to_string(), converted)
                }
                (SigningKind::Hmac(_), None) => ("raw".to_string(), signature.to_vec()),
                (SigningKind::Rsa, _) => ("pkcs1v15".to_string(), signature.to_vec()),
                _ => {
                    return Err(AppError::internal(
                        "ECDSA verification requires a resolved curve width.",
                    ));
                }
            };

            let verification_input = signing_input(kind, message.as_bytes());
            session
                .verify(&mechanism, handle, &verification_input, &token_signature)
                .map_err(|error| AppError::from_cryptoki(error, "Verifying the signature"))?;

            Ok(VerifyResult {
                slot_id,
                key_source,
                key_id_hex,
                mechanism: canonical_mechanism.to_string(),
                message_sha256: sha256_hex(message.as_bytes()),
                signature_format,
                signature_bytes: signature.len(),
                verified: true,
            })
        })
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
                let key = unique_object(
                    &handles,
                    "public key",
                    &format!("CKA_ID {}", id_for_result),
                    "public_key_not_found",
                    "public_key_ambiguous",
                )?;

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
                let key = unique_object(
                    &handles,
                    "private key",
                    &format!("CKA_ID {}", id_for_result),
                    "key_not_found",
                    "key_ambiguous",
                )?;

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
            let handle = find_public_key_handle(
                session,
                id.as_deref(),
                label,
                "Finding the public key object",
            )?;
            build_rsa_public_key(session, handle, slot_id, id.as_deref())
        })
    }

    /// Reads a public key object from the token, dispatching on CKA_KEY_TYPE so
    /// the caller can export either RSA or EC material.
    pub fn read_public_key(
        &self,
        slot_id: u64,
        pin: Option<&str>,
        key_id: Option<&str>,
        label: Option<&str>,
    ) -> Result<TokenPublicKey, AppError> {
        let id = key_id.map(parse_hex_id).transpose()?;
        let _guard = self.lock();
        let slot = self.slot(slot_id)?;

        self.with_session(slot, false, pin, "Reading the public key", |session| {
            let handle = find_public_key_handle(
                session,
                id.as_deref(),
                label,
                "Finding the public key object",
            )?;
            let key_type = key_type_of(session, handle)?;
            match key_type {
                KeyType::RSA => build_rsa_public_key(session, handle, slot_id, id.as_deref())
                    .map(TokenPublicKey::Rsa),
                KeyType::EC => {
                    let attributes = session
                        .get_attributes(
                            handle,
                            &[
                                AttributeType::Id,
                                AttributeType::Label,
                                AttributeType::EcParams,
                                AttributeType::EcPoint,
                            ],
                        )
                        .map_err(|error| {
                            AppError::from_cryptoki(error, "Reading the EC public key")
                        })?;

                    let mut object_id = None;
                    let mut object_label = None;
                    let mut ec_params = None;
                    let mut ec_point = None;

                    for attribute in attributes {
                        match attribute {
                            Attribute::Id(bytes) => object_id = Some(bytes),
                            Attribute::Label(bytes) => {
                                object_label = Some(String::from_utf8_lossy(&bytes).to_string())
                            }
                            Attribute::EcParams(bytes) => ec_params = Some(bytes),
                            Attribute::EcPoint(bytes) => ec_point = Some(bytes),
                            _ => {}
                        }
                    }

                    let ec_params = ec_params.ok_or_else(|| {
                        AppError::not_found(
                            "public_key_not_found",
                            "The selected EC public key does not expose CKA_EC_PARAMS.",
                        )
                    })?;
                    let curve = CURVES
                        .iter()
                        .find(|curve| curve.der == ec_params.as_slice())
                        .copied()
                        .ok_or_else(|| {
                            AppError::unprocessable(
                                "unsupported_curve",
                                "The selected EC public key uses a curve this CLI does not know.",
                            )
                            .with_details(format!("CKA_EC_PARAMS: {}", hex::encode(&ec_params)))
                        })?;

                    let ec_point = ec_point.ok_or_else(|| {
                        AppError::not_found(
                            "public_key_not_found",
                            "The selected EC public key does not expose CKA_EC_POINT.",
                        )
                    })?;
                    let point = normalize_ec_point(&ec_point).ok_or_else(|| {
                        AppError::unprocessable(
                            "invalid_ec_point",
                            "The selected EC public key has an unreadable CKA_EC_POINT.",
                        )
                        .with_details(format!("CKA_EC_POINT: {}", hex::encode(&ec_point)))
                    })?;

                    let expected_len = 1 + 2 * curve.bits.div_ceil(8);
                    if point.len() != expected_len {
                        return Err(AppError::unprocessable(
                            "invalid_ec_point",
                            "The EC public point has an unexpected length for its curve.",
                        )
                        .with_details(format!(
                            "expected {expected_len} bytes for {}, got {}",
                            curve.name,
                            point.len()
                        )));
                    }

                    let object_id = object_id.or_else(|| id.clone()).ok_or_else(|| {
                        AppError::not_found(
                            "public_key_not_found",
                            "The selected public key has no CKA_ID.",
                        )
                    })?;

                    Ok(TokenPublicKey::Ec(TokenEcPublicKey {
                        slot_id,
                        id_hex: format_hex_id(&object_id),
                        label: object_label,
                        curve,
                        point,
                    }))
                }
                other => Err(AppError::unprocessable(
                    "unsupported_key_type",
                    format!("The selected public key is a {other} key, which is not supported."),
                )
                .with_hint("Run `qrsign-cli objects` to inspect the token's keys.")),
            }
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

    /// Read device metadata through the vendor `EP_GetDevInfo` auxiliary call.
    ///
    /// The current firmware returns `CKR_OK` without writing the `AUX_DEV_INFO`
    /// structure; the vendor layer reports `vendor_devinfo_unavailable` instead
    /// of returning fabricated zero fields.
    pub fn token_device_info(&self, slot_id: u64) -> Result<TokenDevInfoResult, AppError> {
        let _guard = self.lock();
        let _slot = self.slot(slot_id)?;
        vendor::get_dev_info(&self.module_path, slot_id)
    }

    /// Read the token inactivity timeout in milliseconds (read-only, no login).
    pub fn get_token_timeout(&self, slot_id: u64) -> Result<TokenTimeoutResult, AppError> {
        let _guard = self.lock();
        let _slot = self.slot(slot_id)?;
        let timeout_ms = vendor::get_token_timeout(&self.module_path, slot_id)?;
        Ok(TokenTimeoutResult {
            slot_id,
            timeout_ms,
            timeout_seconds: timeout_ms as f64 / 1000.0,
        })
    }

    /// Change the token inactivity timeout.
    ///
    /// The vendor write function itself works without login on this firmware,
    /// but the CLI deliberately requires a valid user PIN (authenticated
    /// session) and explicit `--yes` confirmation before writing.
    pub fn set_token_timeout(
        &self,
        slot_id: u64,
        pin: &str,
        timeout_ms: u64,
        yes: bool,
    ) -> Result<TokenTimeoutSetResult, AppError> {
        validate_login_pin(pin)?;
        if !yes {
            return Err(AppError::new(
                "confirmation_required",
                "Refusing to change the token timeout without --yes.",
            )
            .with_hint(
                "Rerun the command with --yes to apply the timeout change. The vendor \
                 function does not require login on its own, but this CLI only changes \
                 the timeout with an authenticated user session and explicit confirmation.",
            )
            .with_details(format!("requested_timeout_ms={timeout_ms}")));
        }

        let _guard = self.lock();
        let slot = self.slot(slot_id)?;
        self.with_session(
            slot,
            true,
            Some(pin),
            "Changing the token timeout",
            |_session| {
                let previous_timeout_ms = vendor::get_token_timeout(&self.module_path, slot_id)?;
                vendor::set_token_timeout(&self.module_path, slot_id, timeout_ms)?;
                let actual_timeout_ms = vendor::get_token_timeout(&self.module_path, slot_id)?;
                Ok(TokenTimeoutSetResult {
                    slot_id,
                    previous_timeout_ms,
                    previous_timeout_seconds: previous_timeout_ms as f64 / 1000.0,
                    requested_timeout_ms: timeout_ms,
                    requested_timeout_seconds: timeout_ms as f64 / 1000.0,
                    timeout_ms: actual_timeout_ms,
                    timeout_seconds: actual_timeout_ms as f64 / 1000.0,
                    changed: previous_timeout_ms != actual_timeout_ms,
                })
            },
        )
    }

    /// Read the vendor token-state buffer (`EP_GetTokenState`) verbatim.
    pub fn token_state(&self, slot_id: u64) -> Result<TokenStateResult, AppError> {
        let _guard = self.lock();
        let _slot = self.slot(slot_id)?;
        let raw = vendor::get_token_state(&self.module_path, slot_id)?;
        let ascii_preview = raw
            .iter()
            .map(|&byte| {
                if (0x20..=0x7e).contains(&byte) {
                    byte as char
                } else {
                    '.'
                }
            })
            .collect::<String>();
        let utf8_text = std::str::from_utf8(&raw)
            .ok()
            .filter(|text| {
                !text.is_empty() && text.chars().all(|character| !character.is_control())
            })
            .map(str::to_string);
        let little_endian_u64 = if raw.len() == 8 {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&raw);
            Some(u64::from_le_bytes(bytes))
        } else {
            None
        };
        Ok(TokenStateResult {
            slot_id,
            b_timeout: true,
            raw_len: raw.len(),
            raw_hex: hex::encode(&raw),
            ascii_preview,
            utf8_text,
            little_endian_u64,
            note: "The vendor EP_GetTokenState buffer layout is undocumented. raw_hex \
                   contains the bytes verbatim; ascii_preview, utf8_text, and \
                   little_endian_u64 are best-effort interpretations, not a documented \
                   schema."
                .to_string(),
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
        total_public_memory: info.total_public_memory(),
        free_public_memory: info.free_public_memory(),
        total_private_memory: info.total_private_memory(),
        free_private_memory: info.free_private_memory(),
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

#[derive(Debug, Clone)]
struct DataObjectMeta {
    handle: ObjectHandle,
    id: Option<Vec<u8>>,
    label: Option<String>,
    application: Option<String>,
    private: Option<bool>,
    value_len: Option<usize>,
}

fn single_attribute(
    session: &Session,
    handle: ObjectHandle,
    attribute_type: AttributeType,
) -> Option<Attribute> {
    session
        .get_attributes(handle, &[attribute_type])
        .ok()?
        .into_iter()
        .next()
}

fn data_object_meta(session: &Session, handle: ObjectHandle) -> DataObjectMeta {
    let id = match single_attribute(session, handle, AttributeType::Id) {
        Some(Attribute::Id(bytes)) => Some(bytes),
        _ => None,
    };
    let label = match single_attribute(session, handle, AttributeType::Label) {
        Some(Attribute::Label(bytes)) => Some(String::from_utf8_lossy(&bytes).to_string()),
        _ => None,
    };
    let application = match single_attribute(session, handle, AttributeType::Application) {
        Some(Attribute::Application(bytes)) => Some(String::from_utf8_lossy(&bytes).to_string()),
        _ => None,
    };
    let private = match single_attribute(session, handle, AttributeType::Private) {
        Some(Attribute::Private(value)) => Some(value),
        _ => None,
    };
    let value_len = match single_attribute(session, handle, AttributeType::ValueLen) {
        Some(Attribute::ValueLen(length)) => Some(usize::from(length)),
        _ => None,
    };
    DataObjectMeta {
        handle,
        id,
        label,
        application,
        private,
        value_len,
    }
}

fn enumerate_data_objects(session: &Session) -> Result<Vec<DataObjectMeta>, AppError> {
    let handles = session
        .find_objects(&[Attribute::Class(ObjectClass::DATA)])
        .map_err(|error| AppError::from_cryptoki(error, "Listing data objects"))?;
    Ok(handles
        .into_iter()
        .map(|handle| data_object_meta(session, handle))
        .collect())
}

fn read_data_value(session: &Session, handle: ObjectHandle) -> Result<Vec<u8>, AppError> {
    let attributes = session
        .get_attributes(handle, &[AttributeType::Value])
        .map_err(|error| AppError::from_cryptoki(error, "Reading the data object value"))?;
    attributes
        .into_iter()
        .find_map(|attribute| match attribute {
            Attribute::Value(bytes) => Some(bytes),
            _ => None,
        })
        .ok_or_else(|| {
            AppError::new(
                "data_value_unavailable",
                "The token did not return CKA_VALUE for the data object.",
            )
        })
}

fn validate_application(application: Option<&str>) -> Result<Option<String>, AppError> {
    match application {
        None => Ok(None),
        Some(value) => {
            let value = value.trim();
            if value.is_empty() {
                return Err(AppError::bad_request(
                    "invalid_application",
                    "The application name cannot be empty.",
                ));
            }
            if value.len() > 64 {
                return Err(AppError::bad_request(
                    "application_too_long",
                    "The application name must be at most 64 bytes.",
                ));
            }
            Ok(Some(value.to_string()))
        }
    }
}

#[allow(clippy::type_complexity)]
fn normalize_data_selector(
    id: Option<&str>,
    label: Option<&str>,
    application: Option<&str>,
) -> Result<(Option<Vec<u8>>, Option<String>, Option<String>, String), AppError> {
    let (id_bytes, label) = match (id, label) {
        (Some(_), Some(_)) => {
            return Err(AppError::bad_request(
                "conflicting_selector",
                "Use either --id or --label, not both.",
            ));
        }
        (None, None) => {
            return Err(AppError::bad_request(
                "data_selector_required",
                "Name the data object with --id or --label.",
            )
            .with_hint(
                "Run `qrsign-cli objects --class data` to list data object CKA_IDs, labels, \
                 and applications.",
            ));
        }
        (Some(id), None) => (Some(parse_hex_id(id)?), None),
        (None, Some(label)) => (None, Some(validate_label(label)?)),
    };
    let application = validate_application(application)?;
    let mut description = match (&id_bytes, &label) {
        (Some(id), _) => format!("CKA_ID {}", format_hex_id(id)),
        (None, Some(label)) => format!("label {label:?}"),
        _ => unreachable!("selector presence checked above"),
    };
    if let Some(application) = &application {
        description.push_str(&format!(" and application {application:?}"));
    }
    Ok((id_bytes, label, application, description))
}

fn data_selector_matches(
    object: &DataObjectMeta,
    id: Option<&[u8]>,
    label: Option<&str>,
    application: Option<&str>,
) -> bool {
    if let Some(id) = id
        && object.id.as_deref() != Some(id)
    {
        return false;
    }
    if let Some(label) = label
        && object.label.as_deref() != Some(label)
    {
        return false;
    }
    if let Some(application) = application
        && object.application.as_deref() != Some(application)
    {
        return false;
    }
    true
}

fn data_not_found_error(slot_id: u64, description: &str, pin_missing: bool) -> AppError {
    let error = AppError::not_found(
        "data_object_not_found",
        format!("No data object matches {description} on slot {slot_id}."),
    );
    if pin_missing {
        error.with_hint(
            "Private data objects are only visible after login; pass --pin, set QRSIGN_PIN, \
             or use --public when storing. Run `qrsign-cli objects --class data` to list \
             data objects.",
        )
    } else {
        error.with_hint("Run `qrsign-cli objects --class data --pin ...` to list data objects.")
    }
}

fn data_ambiguous_error(
    count: usize,
    description: &str,
    matches: &[DataObjectMeta],
    action: &str,
) -> AppError {
    AppError::conflict(
        "data_object_ambiguous",
        format!(
            "{count} data objects match {description}; refusing to guess which one to {action}."
        ),
    )
    .with_hint(
        "Add `--application <APPLICATION>` to narrow the match, or use --id with a unique \
         CKA_ID. Duplicate labels can be created by other PKCS#11 tools; remove extras first.",
    )
    .with_details(format_data_matches(matches))
}

fn format_data_matches(matches: &[DataObjectMeta]) -> String {
    matches
        .iter()
        .enumerate()
        .map(|(index, object)| {
            format!(
                "[{}] CKO_DATA  CKA_ID {}  label {}  application {}",
                index + 1,
                object
                    .id
                    .as_ref()
                    .map(|bytes| format_hex_id(bytes))
                    .unwrap_or_else(|| "(none)".to_string()),
                object
                    .label
                    .as_ref()
                    .map(|label| format!("{label:?}"))
                    .unwrap_or_else(|| "(none)".to_string()),
                object
                    .application
                    .as_ref()
                    .map(|application| format!("{application:?}"))
                    .unwrap_or_else(|| "(none)".to_string()),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn data_meta_ref(object: &DataObjectMeta) -> ObjectRef {
    ObjectRef {
        class: "CKO_DATA".to_string(),
        id_hex: object.id.as_ref().map(|bytes| format_hex_id(bytes)),
        label: object.label.clone(),
    }
}

fn generate_unique_data_id(session: &Session, label: &str) -> Result<Vec<u8>, AppError> {
    for _ in 0..8 {
        let candidate = generate_object_id(label);
        let existing = session
            .find_objects(&[Attribute::Id(candidate.clone())])
            .map_err(|error| AppError::from_cryptoki(error, "Checking the generated CKA_ID"))?;
        if existing.is_empty() {
            return Ok(candidate);
        }
    }
    Err(AppError::internal(
        "Could not generate a unique CKA_ID for the data object.",
    ))
}

/// Conservative estimate of token memory for a `CKO_DATA` object: 1 KiB storage
/// chunks plus 512 bytes of object overhead. Live measurement: four 1 KiB data
/// objects consumed 6144 bytes (1536 bytes each).
fn data_object_memory_estimate(value_len: usize) -> usize {
    value_len.max(1).div_ceil(1024) * 1024 + 512
}

fn enforce_data_memory_precheck(
    free_memory: Option<usize>,
    total_memory: Option<usize>,
    estimate: usize,
    reclaimable: usize,
    value_len: usize,
) -> Result<(), AppError> {
    let Some(free) = free_memory else {
        return Ok(());
    };
    let available = free.saturating_add(reclaimable);
    if estimate > available {
        return Err(AppError::new(
            "insufficient_token_memory",
            format!(
                "The data object needs about {estimate} bytes, but the token reports only \
                 {free} bytes of free public memory."
            ),
        )
        .with_hint(
            "Delete unused token objects or use a smaller value. This is a conservative \
             precheck using coarse 1 KiB storage accounting.",
        )
        .with_details(format!(
            "value_bytes={value_len}; estimated_bytes={estimate}; free_public_memory={free}; \
             total_public_memory={}; reclaimable_estimate={reclaimable}",
            total_memory
                .map(|value| value.to_string())
                .unwrap_or_else(|| "unknown".to_string())
        )));
    }
    Ok(())
}

/// Lists `CKO_DATA` object identities (CKA_ID/CKA_LABEL/CKA_APPLICATION plus
/// CKA_VALUE_LEN when readable). The value bytes themselves are never read.
fn list_data_objects(session: &Session, warnings: &mut Vec<String>) -> Vec<DataObjectSummary> {
    let handles = match session.find_objects(&[Attribute::Class(ObjectClass::DATA)]) {
        Ok(handles) => handles,
        Err(error) => {
            warnings.push(format!(
                "Data objects could not be listed: {}",
                AppError::describe_cryptoki(&error)
            ));
            return Vec::new();
        }
    };

    let mut summaries = Vec::with_capacity(handles.len());
    for handle in handles {
        let meta = data_object_meta(session, handle);
        summaries.push(DataObjectSummary {
            id_hex: meta.id.as_ref().map(|bytes| format_hex_id(bytes)),
            label: meta.label,
            application: meta.application,
            value_len: meta.value_len,
        });
    }

    summaries.sort_by(|left, right| {
        left.id_hex
            .cmp(&right.id_hex)
            .then_with(|| left.label.cmp(&right.label))
            .then_with(|| left.application.cmp(&right.application))
    });
    summaries
}

/// Normalizes a `CKA_EC_POINT` value read from the token into the canonical
/// uncompressed point (`0x04 || X || Y`).
///
/// The HYP2003 returns the point either raw (`0x04 || X || Y`, odd length) or
/// wrapped in a DER OCTET STRING (`0x04 <len> 0x04 || X || Y`). This strips the
/// wrapper when present and otherwise expects the raw uncompressed form. Values
/// matching neither shape yield `None`; curve-length validation is left to the
/// caller, which knows the expected point size.
///
/// The wrapper detector can in principle misfire on a raw point whose first
/// coordinate byte happens to equal `len - 2` (about 1 in 65536); a hardware
/// sign/verify round-trip against the exported key would catch such a case.
fn normalize_ec_point(raw: &[u8]) -> Option<Vec<u8>> {
    // DER OCTET STRING-wrapped point: tag 0x04, short-form length, then 0x04.
    if raw.len() >= 3 && raw[0] == 0x04 && raw[1] as usize == raw.len() - 2 && raw[2] == 0x04 {
        return Some(raw[2..].to_vec());
    }
    // Raw uncompressed point: 0x04 prefix.
    if raw.len() >= 2 && raw[0] == 0x04 {
        return Some(raw.to_vec());
    }
    None
}

/// Reads and normalizes the `CKA_EC_POINT` of an EC public key object, returning
/// it as colon-separated hex (`04:X:Y...`). Returns `None` when the object
/// carries no readable EC point.
fn read_ec_point_hex(session: &Session, handle: ObjectHandle) -> Result<Option<String>, AppError> {
    let attributes = session
        .get_attributes(handle, &[AttributeType::EcPoint])
        .map_err(|error| AppError::from_cryptoki(error, "Reading the EC public point"))?;
    for attribute in attributes {
        if let Attribute::EcPoint(bytes) = attribute {
            return Ok(normalize_ec_point(&bytes).map(|point| format_hex_id(&point)));
        }
    }
    Ok(None)
}

/// Human-readable name for an object class, for error messages.
pub(crate) fn object_class_name(class: ObjectClass) -> &'static str {
    match class {
        ObjectClass::DATA => "data object",
        ObjectClass::CERTIFICATE => "certificate",
        ObjectClass::PUBLIC_KEY => "public key",
        ObjectClass::PRIVATE_KEY => "private key",
        ObjectClass::SECRET_KEY => "secret key",
        ObjectClass::DOMAIN_PARAMETERS => "domain parameters",
        ObjectClass::HARDWARE_FEATURE => "hardware feature",
        ObjectClass::MECHANISM => "mechanism",
        _ => "object",
    }
}

const DELETE_CLASSES: &[(ObjectClass, &str)] = &[
    (ObjectClass::DATA, "CKO_DATA"),
    (ObjectClass::CERTIFICATE, "CKO_CERTIFICATE"),
    (ObjectClass::PUBLIC_KEY, "CKO_PUBLIC_KEY"),
    (ObjectClass::PRIVATE_KEY, "CKO_PRIVATE_KEY"),
    (ObjectClass::SECRET_KEY, "CKO_SECRET_KEY"),
];

#[derive(Debug, Clone)]
struct MatchedObject {
    class: ObjectClass,
    class_name: &'static str,
    handle: ObjectHandle,
    id_bytes: Option<Vec<u8>>,
    label: Option<String>,
}

impl MatchedObject {
    fn to_ref(&self) -> ObjectRef {
        ObjectRef {
            class: self.class_name.to_string(),
            id_hex: self.id_bytes.as_ref().map(|bytes| format_hex_id(bytes)),
            label: self.label.clone(),
        }
    }
}

fn object_class_constant_name(class: ObjectClass) -> &'static str {
    match class {
        ObjectClass::DATA => "CKO_DATA",
        ObjectClass::CERTIFICATE => "CKO_CERTIFICATE",
        ObjectClass::PUBLIC_KEY => "CKO_PUBLIC_KEY",
        ObjectClass::PRIVATE_KEY => "CKO_PRIVATE_KEY",
        ObjectClass::SECRET_KEY => "CKO_SECRET_KEY",
        _ => "CKO_UNKNOWN",
    }
}

fn parse_object_class_filter(value: &str) -> Result<ObjectClass, AppError> {
    match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "certificate" | "cko-certificate" | "cert" => Ok(ObjectClass::CERTIFICATE),
        "public-key" | "cko-public-key" | "pubkey" => Ok(ObjectClass::PUBLIC_KEY),
        "private-key" | "cko-private-key" | "privkey" => Ok(ObjectClass::PRIVATE_KEY),
        "secret-key" | "cko-secret-key" | "secret" => Ok(ObjectClass::SECRET_KEY),
        "data" | "data-object" | "cko-data" => Ok(ObjectClass::DATA),
        other => Err(AppError::bad_request(
            "invalid_object_class",
            format!("Unknown object class filter {other:?}."),
        )
        .with_hint("Use certificate, public-key, private-key, secret-key, or data.")),
    }
}

fn read_object_identity(
    session: &Session,
    handle: ObjectHandle,
) -> (Option<Vec<u8>>, Option<String>) {
    let mut id = None;
    let mut label = None;

    let mut apply = |attributes: Vec<Attribute>| {
        for attribute in attributes {
            match attribute {
                Attribute::Id(bytes) => id = Some(bytes),
                Attribute::Label(bytes) => {
                    label = Some(String::from_utf8_lossy(&bytes).to_string())
                }
                _ => {}
            }
        }
    };

    if let Ok(attributes) =
        session.get_attributes(handle, &[AttributeType::Id, AttributeType::Label])
    {
        apply(attributes);
    } else {
        if let Ok(attributes) = session.get_attributes(handle, &[AttributeType::Id]) {
            apply(attributes);
        }
        if let Ok(attributes) = session.get_attributes(handle, &[AttributeType::Label]) {
            apply(attributes);
        }
    }
    (id, label)
}

fn format_matcher_list(matches: &[MatchedObject]) -> String {
    let refs: Vec<ObjectRef> = matches.iter().map(MatchedObject::to_ref).collect();
    format_object_refs(&refs)
}

pub(crate) fn format_object_refs(objects: &[ObjectRef]) -> String {
    objects
        .iter()
        .enumerate()
        .map(|(index, object)| {
            format!(
                "[{}] {}  CKA_ID {}  label {}",
                index + 1,
                object.class,
                object.id_hex.as_deref().unwrap_or("(none)"),
                object
                    .label
                    .as_ref()
                    .map(|label| format!("{label:?}"))
                    .unwrap_or_else(|| "(none)".to_string())
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigningKind {
    Rsa,
    Ecdsa(EcdsaHash),
    Hmac(HmacHash),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EcdsaHash {
    Sha256,
    Sha384,
    Sha512,
}

/// HMAC hashes the CLI exposes for token-side signing/verification.
///
/// SHA-512 is deliberately absent: the token signs correctly with
/// `CKM_SHA512_HMAC` (live-tested 2026-12-26, matches OpenSSL) but its own
/// `C_Verify` rejects the 64-byte MAC with `CKR_SIGNATURE_LEN_RANGE`, so the
/// verify path is broken and the mechanism is not exposed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HmacHash {
    Sha1,
    Sha256,
    Sha384,
}

impl HmacHash {
    fn mac_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
}

impl EcdsaHash {
    fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Rejects hash/curve pairs whose digest width differs from the curve's
/// signature component width before calling the token.
///
/// The HYP2003 module's raw `CKM_ECDSA` returns `CKR_DATA_LEN_RANGE` (with an
/// RSA-oriented diagnostic) when given a digest wider than the curve component
/// (live-tested with SHA-384/SHA-512 on P-256), and shorter digests cannot be
/// live-tested because only P-256 keys work on this firmware. Requiring exact
/// width parity gives a clear local error for every mismatch.
fn validate_ecdsa_digest_len(
    hash: EcdsaHash,
    component_len: usize,
    mechanism: &str,
) -> Result<(), AppError> {
    let digest_len = hash.digest_len();
    if digest_len == component_len {
        return Ok(());
    }
    Err(AppError::bad_request(
        "hash_curve_mismatch",
        format!(
            "Mechanism {mechanism} produces a {digest_len}-byte digest, but the selected EC key \
             has {component_len}-byte ({}-bit) signature components.",
            component_len * 8
        ),
    )
    .with_hint(
        "Use a digest width matching the curve. On the HYP2003 module only P-256 keys work for \
         ECDSA, so pair a P-256 key with --mechanism sha256-ecdsa.",
    ))
}

/// Encoding the HYP2003 module uses for ECDSA signatures returned by `C_Sign`
/// and accepted by `C_Verify`. Established by live probing (see
/// `docs/pki-summary.md`).
const ECDSA_TOKEN_SIGNATURE_FORMAT: &str = sigfmt::P1363;

fn parse_signing_mechanism(
    mechanism_name: &str,
) -> Result<(&'static str, Mechanism<'_>, SigningKind), AppError> {
    let upper = mechanism_name.trim().to_ascii_uppercase();
    let parsed = match upper.as_str() {
        "SHA256-RSA-PKCS" | "SHA256_RSA_PKCS" => (
            "SHA256-RSA-PKCS",
            Mechanism::Sha256RsaPkcs,
            SigningKind::Rsa,
        ),
        "SHA1-RSA-PKCS" | "SHA1_RSA_PKCS" => {
            ("SHA1-RSA-PKCS", Mechanism::Sha1RsaPkcs, SigningKind::Rsa)
        }
        "SHA384-RSA-PKCS" | "SHA384_RSA_PKCS" => (
            "SHA384-RSA-PKCS",
            Mechanism::Sha384RsaPkcs,
            SigningKind::Rsa,
        ),
        "SHA512-RSA-PKCS" | "SHA512_RSA_PKCS" => (
            "SHA512-RSA-PKCS",
            Mechanism::Sha512RsaPkcs,
            SigningKind::Rsa,
        ),
        // The HYP2003 module advertises CKM_ECDSA_SHA{256,384,512} but
        // SignInit fails with CKR_GENERAL_ERROR (live-tested 2026-12-25). The
        // CLI therefore hashes the message locally and uses raw CKM_ECDSA,
        // which keeps the caller-supplied-prehash misuse risk out of the CLI.
        "SHA256-ECDSA" | "SHA256_ECDSA" => (
            "SHA256-ECDSA",
            Mechanism::Ecdsa,
            SigningKind::Ecdsa(EcdsaHash::Sha256),
        ),
        "SHA384-ECDSA" | "SHA384_ECDSA" => (
            "SHA384-ECDSA",
            Mechanism::Ecdsa,
            SigningKind::Ecdsa(EcdsaHash::Sha384),
        ),
        "SHA512-ECDSA" | "SHA512_ECDSA" => (
            "SHA512-ECDSA",
            Mechanism::Ecdsa,
            SigningKind::Ecdsa(EcdsaHash::Sha512),
        ),
        // Token-side HMAC. The module advertises only CKM_SHA_1_HMAC, yet
        // CKM_SHA256_HMAC and CKM_SHA384_HMAC also work (live-tested
        // 2026-12-26, matching `openssl dgst -mac HMAC`). The token hashes
        // the message itself, so the raw message goes to C_Sign/C_Verify.
        "SHA256-HMAC" | "SHA256_HMAC" => (
            "SHA256-HMAC",
            Mechanism::Sha256Hmac,
            SigningKind::Hmac(HmacHash::Sha256),
        ),
        "SHA384-HMAC" | "SHA384_HMAC" => (
            "SHA384-HMAC",
            Mechanism::Sha384Hmac,
            SigningKind::Hmac(HmacHash::Sha384),
        ),
        "SHA1-HMAC" | "SHA1_HMAC" => (
            "SHA1-HMAC",
            Mechanism::Sha1Hmac,
            SigningKind::Hmac(HmacHash::Sha1),
        ),
        "SHA512-HMAC" | "SHA512_HMAC" => {
            return Err(AppError::bad_request(
                "invalid_mechanism",
                "SHA512-HMAC is not exposed: the token signs correctly with \
                 CKM_SHA512_HMAC, but C_Verify rejects its own 64-byte MAC with \
                 CKR_SIGNATURE_LEN_RANGE (live-tested 2026-12-26).",
            )
            .with_hint("Use SHA256-HMAC or SHA384-HMAC instead."));
        }
        other => {
            return Err(AppError::bad_request(
                "invalid_mechanism",
                format!(
                    "Unsupported signing mechanism {other:?}. Expected one of: \
                     SHA256-RSA-PKCS, SHA1-RSA-PKCS, SHA384-RSA-PKCS, SHA512-RSA-PKCS, \
                     SHA256-ECDSA, SHA384-ECDSA, SHA512-ECDSA, SHA256-HMAC, \
                     SHA384-HMAC, SHA1-HMAC."
                ),
            ));
        }
    };
    Ok(parsed)
}

/// Parses the mechanism name accepted by `digest`.
///
/// Only SHA-256 ships: the module advertises `CKM_SHA384` and `CKM_SHA512`,
/// but `C_DigestInit` fails with `CKR_GENERAL_ERROR` for both (live-tested
/// 2026-12-26), so the CLI rejects them locally instead of surfacing the
/// firmware bug deep in a PKCS#11 call.
fn parse_digest_mechanism(
    mechanism_name: &str,
) -> Result<(&'static str, Mechanism<'_>, &'static str), AppError> {
    let upper = mechanism_name.trim().to_ascii_uppercase();
    let parsed = match upper.as_str() {
        "SHA256" => ("SHA256", Mechanism::Sha256, "SHA-256"),
        "SHA384" | "SHA512" => {
            return Err(AppError::bad_request(
                "invalid_mechanism",
                format!(
                    "CKM_{upper} is advertised by this token but not implemented: \
                     C_DigestInit returned CKR_GENERAL_ERROR (live-tested 2026-12-26)."
                ),
            )
            .with_hint(
                "Only CKM_SHA256 digesting works on this firmware; use a local \
                 `openssl dgst -sha384`/`-sha512` for the other hashes.",
            ));
        }
        other => {
            return Err(AppError::bad_request(
                "invalid_mechanism",
                format!("Unsupported digest mechanism {other:?}. Expected one of: SHA256."),
            ));
        }
    };
    Ok(parsed)
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Bytes handed to the PKCS#11 mechanism: the raw message for RSA and HMAC
/// (the token hashes it itself), or the locally computed digest for ECDSA
/// (raw CKM_ECDSA).
fn signing_input(kind: SigningKind, message: &[u8]) -> Vec<u8> {
    match kind {
        SigningKind::Rsa | SigningKind::Hmac(_) => message.to_vec(),
        SigningKind::Ecdsa(EcdsaHash::Sha256) => Sha256::digest(message).to_vec(),
        SigningKind::Ecdsa(EcdsaHash::Sha384) => Sha384::digest(message).to_vec(),
        SigningKind::Ecdsa(EcdsaHash::Sha512) => Sha512::digest(message).to_vec(),
    }
}

/// Converts the token's ECDSA signature into the format the caller asked for.
fn convert_token_ecdsa_signature(
    token_signature: &[u8],
    component_len: usize,
    requested_format: &'static str,
) -> Result<(String, Vec<u8>), AppError> {
    let native_format = sigfmt::detect_format(token_signature, component_len)?;
    if native_format == requested_format {
        return Ok((requested_format.to_string(), token_signature.to_vec()));
    }
    let converted = match (native_format, requested_format) {
        (sigfmt::DER, sigfmt::P1363) => sigfmt::der_to_p1363(token_signature, component_len)?,
        (sigfmt::P1363, sigfmt::DER) => sigfmt::p1363_to_der(token_signature)?,
        _ => {
            return Err(AppError::internal(
                "Unhandled ECDSA signature format conversion.",
            ));
        }
    };
    Ok((requested_format.to_string(), converted))
}

/// Returns the byte width of one ECDSA signature component for the curve of `key`.
fn ecdsa_component_len_for_key(
    session: &Session,
    key: ObjectHandle,
    id: &[u8],
) -> Result<usize, AppError> {
    if let Some(component_len) = read_ec_component_len(session, key)? {
        return Ok(component_len);
    }
    // Some modules only expose CKA_EC_PARAMS on the public half of the pair.
    let public = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Id(id.to_vec()),
        ])
        .map_err(|error| AppError::from_cryptoki(error, "Finding the matching public key"))?;
    for handle in public {
        if let Some(component_len) = read_ec_component_len(session, handle)? {
            return Ok(component_len);
        }
    }
    Err(AppError::unprocessable(
        "ec_params_missing",
        "The key has no CKA_EC_PARAMS attribute, so its curve width is unknown.",
    )
    .with_hint("Expected an EC key with CKA_EC_PARAMS set to its curve OID."))
}

fn read_ec_component_len(session: &Session, key: ObjectHandle) -> Result<Option<usize>, AppError> {
    let attributes = session
        .get_attributes(key, &[AttributeType::EcParams])
        .map_err(|error| AppError::from_cryptoki(error, "Reading CKA_EC_PARAMS"))?;
    let params = attributes.iter().find_map(|attribute| match attribute {
        Attribute::EcParams(bytes) => Some(bytes.clone()),
        _ => None,
    });
    let Some(params) = params else {
        return Ok(None);
    };
    let curve = CURVES
        .iter()
        .find(|curve| {
            curve.der == params.as_slice()
                || curve.der.get(2..) == Some(params.as_slice())
                || params.as_slice() == curve.oid.as_bytes()
                || params.as_slice() == curve.name.as_bytes()
        })
        .ok_or_else(|| {
            AppError::unprocessable(
                "unsupported_curve",
                "The key uses a curve this CLI cannot convert ECDSA signature formats for.",
            )
            .with_details(format!("CKA_EC_PARAMS: {}", hex::encode(&params)))
        })?;
    Ok(Some(curve.bits.div_ceil(8)))
}

/// Finds the verification key for `--key-id`: the public key object first,
/// then (only when logged in) a private key object with the same CKA_ID.
fn resolve_token_verify_key(
    session: &Session,
    id: &[u8],
    id_hex: &str,
    logged_in: bool,
) -> Result<(ObjectHandle, ObjectClass), AppError> {
    let selector = format!("CKA_ID {id_hex}");
    let public = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Id(id.to_vec()),
        ])
        .map_err(|error| AppError::from_cryptoki(error, "Finding the public key"))?;
    if let [handle] = public.as_slice() {
        return Ok((*handle, ObjectClass::PUBLIC_KEY));
    }
    if public.len() > 1 {
        unique_object(
            &public,
            "public key",
            &selector,
            "key_not_found",
            "key_ambiguous",
        )?;
    }
    if logged_in {
        let private = session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::Id(id.to_vec()),
            ])
            .map_err(|error| AppError::from_cryptoki(error, "Finding the private key"))?;
        if !private.is_empty() {
            let handle = unique_object(
                &private,
                "private key",
                &selector,
                "key_not_found",
                "key_ambiguous",
            )?;
            return Ok((handle, ObjectClass::PRIVATE_KEY));
        }
    }
    let hint = if logged_in {
        "Run `qrsign-cli objects` to list the objects on the token."
    } else {
        "Run `qrsign-cli objects` to list the public objects on the token. \
         If only a hidden private key uses this CKA_ID, pass --pin so the lookup can search private keys too."
    };
    Err(AppError::not_found(
        "key_not_found",
        format!("No public key with {selector} exists on the token."),
    )
    .with_hint(hint))
}

fn key_type_of(session: &Session, handle: ObjectHandle) -> Result<KeyType, AppError> {
    let attributes = session
        .get_attributes(handle, &[AttributeType::KeyType])
        .map_err(|error| AppError::from_cryptoki(error, "Reading the key type"))?;
    attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::KeyType(kind) => Some(*kind),
            _ => None,
        })
        .ok_or_else(|| {
            AppError::unprocessable(
                "key_type_missing",
                "The key object has no CKA_KEY_TYPE attribute.",
            )
        })
}

/// Finds the single `CKO_PUBLIC_KEY` object matching an optional CKA_ID and/or
/// label, with consistent not-found and ambiguity errors.
fn find_public_key_handle(
    session: &Session,
    id: Option<&[u8]>,
    label: Option<&str>,
    action: &str,
) -> Result<ObjectHandle, AppError> {
    let mut template = vec![Attribute::Class(ObjectClass::PUBLIC_KEY)];
    if let Some(id) = id {
        template.push(Attribute::Id(id.to_vec()));
    }
    if let Some(label) = label {
        template.push(Attribute::Label(label.as_bytes().to_vec()));
    }

    let handles = session
        .find_objects(&template)
        .map_err(|error| AppError::from_cryptoki(error, action))?;
    let description = match (id, label) {
        (Some(id), _) => format!("CKA_ID {}", format_hex_id(id)),
        (None, Some(label)) => format!("label {label:?}"),
        (None, None) => "the supplied selector".to_string(),
    };
    unique_object(
        &handles,
        "public key",
        &description,
        "public_key_not_found",
        "public_key_ambiguous",
    )
}

/// Reads RSA public-key material from an already-located public key handle.
///
/// `selector_id` is the CKA_ID the caller searched for, used as a fallback when
/// the object itself does not report one.
fn build_rsa_public_key(
    session: &Session,
    handle: ObjectHandle,
    slot_id: u64,
    selector_id: Option<&[u8]>,
) -> Result<TokenRsaPublicKey, AppError> {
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
            "This command needs an RSA key. Run `qrsign-cli objects` to inspect the token.",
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

    let object_id = object_id
        .or_else(|| selector_id.map(|value| value.to_vec()))
        .ok_or_else(|| {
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
}

/// Builds a `CKO_PUBLIC_KEY` object for an external key.
///
/// Without `persistent`, no `CKA_TOKEN` attribute is set, so the object exists
/// only in the calling session and disappears when the command finishes (the
/// `verify --pubkey` path). With `persistent`, the object is stored on the token
/// (`CKA_TOKEN(true)` + `CKA_PRIVATE(false)`, matching the generated-public
/// template) and survives the session (the `key import-public` path).
fn create_imported_public_key(
    session: &Session,
    imported: &ImportedPublicKey,
    object_id: Option<&[u8]>,
    label: Option<&str>,
    persistent: bool,
) -> Result<(ObjectHandle, KeyType, Option<usize>, String), AppError> {
    let (mut template, key_type, component_len) = match imported {
        ImportedPublicKey::Ec(key) => (
            vec![
                Attribute::Class(ObjectClass::PUBLIC_KEY),
                Attribute::KeyType(KeyType::EC),
                Attribute::EcParams(key.curve.der.to_vec()),
                // Vendor quirk (live-tested 2026-12-25): the HYP2003 module's
                // C_CreateObject prepends the 0x04 uncompressed-point prefix
                // itself, so CKA_EC_POINT must be raw X || Y (64 bytes for
                // P-256) without the prefix. Reading the attribute back on
                // the module's own keys returns the 0x04-prefixed point.
                Attribute::EcPoint(key.point[1..].to_vec()),
                Attribute::Verify(true),
            ],
            KeyType::EC,
            Some(key.component_len),
        ),
        ImportedPublicKey::Rsa(key) => (
            vec![
                Attribute::Class(ObjectClass::PUBLIC_KEY),
                Attribute::KeyType(KeyType::RSA),
                Attribute::Modulus(key.modulus.clone()),
                Attribute::PublicExponent(key.exponent.clone()),
                Attribute::Verify(true),
            ],
            KeyType::RSA,
            None,
        ),
    };
    if persistent {
        template.push(Attribute::Token(true));
        template.push(Attribute::Private(false));
    }
    if let Some(id) = object_id {
        template.push(Attribute::Id(id.to_vec()));
    }
    if let Some(label) = label {
        template.push(Attribute::Label(label.as_bytes().to_vec()));
    }
    let handle = session
        .create_object(&template)
        .map_err(|error| AppError::from_cryptoki(error, "Creating the public key object"))?;
    Ok((handle, key_type, component_len, imported.summary()))
}

/// Resolves `find_objects` results to exactly one object handle with
/// consistent not-found and ambiguity errors.
///
/// `what` names the class in prose ("private key"), `selector` describes how
/// the object was looked up ("CKA_ID 01" or `label "qrsign key"`), and the
/// two error codes preserve each command's established error contract.
/// Duplicate CKA_IDs within a class are rejected instead of silently picking
/// the first match.
pub(crate) fn unique_object(
    handles: &[ObjectHandle],
    what: &str,
    selector: &str,
    not_found_code: &'static str,
    ambiguous_code: &'static str,
) -> Result<ObjectHandle, AppError> {
    match handles {
        [handle] => Ok(*handle),
        [] => Err(AppError::not_found(
            not_found_code,
            format!("No {what} with {selector} exists on the token."),
        )
        .with_hint("Run `qrsign-cli objects` to list the objects on the token.")),
        found => {
            let found_handles = found
                .iter()
                .map(|handle| handle.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(AppError::conflict(
                ambiguous_code,
                format!(
                    "{count} {what} objects match {selector} (handles {found_handles}); \
                     refusing to guess which one to use.",
                    count = found.len()
                ),
            )
            .with_hint(
                "Select the object with `--id <HEX>`, or delete or recreate the duplicates so \
                 the objects can be told apart.",
            ))
        }
    }
}

fn find_secret_key(session: &Session, id: &[u8], usage: &str) -> Result<ObjectHandle, AppError> {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Id(id.to_vec()),
        ])
        .map_err(|error| AppError::from_cryptoki(error, "Finding the AES key"))?;
    let handle = unique_object(
        &handles,
        "secret key",
        &format!("CKA_ID {}", format_hex_id(id)),
        "key_not_found",
        "secret_key_ambiguous",
    )
    .map_err(|mut error| {
        if error.code == "key_not_found" {
            error.hint = Some(
                "Run `qrsign-cli keygen aes` to create one, or `qrsign-cli objects` to list existing keys."
                    .to_string(),
            );
        }
        error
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

/// Finds the `CKA_ID`-matching `CKO_SECRET_KEY` used for token-side HMAC.
///
/// Deliberately does NOT go through `find_secret_key`: that helper gates on
/// the CKA_ENCRYPT/CKA_DECRYPT attributes, which describe AES usage and say
/// nothing about HMAC. HMAC keys are `CKK_GENERIC_SECRET` objects, so the
/// key type is checked instead.
fn find_hmac_key(session: &Session, id: &[u8], id_hex: &str) -> Result<ObjectHandle, AppError> {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::Id(id.to_vec()),
        ])
        .map_err(|error| AppError::from_cryptoki(error, "Finding the HMAC secret key"))?;
    let handle = unique_object(
        &handles,
        "secret key",
        &format!("CKA_ID {id_hex}"),
        "key_not_found",
        "key_ambiguous",
    )
    .map_err(|mut error| {
        if error.code == "key_not_found" {
            error.hint = Some(
                "Run `qrsign-cli keygen hmac` to create one, or `qrsign-cli objects` to list existing keys."
                    .to_string(),
            );
        }
        error
    })?;

    let key_type = key_type_of(session, handle)?;
    if key_type != KeyType::GENERIC_SECRET {
        return Err(AppError::bad_request(
            "key_type_mismatch",
            format!(
                "HMAC mechanisms need a CKK_GENERIC_SECRET key, but the object with CKA_ID {id_hex} is {key_type}."
            ),
        )
        .with_hint("Create one with `qrsign-cli keygen hmac`."));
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

/// Conservative estimate (bytes) of token memory a key generation is expected
/// to consume, used only to power an advisory warning. The constants are
/// deliberately generous and are calibrated from live memory deltas; treat them
/// as hints, not guarantees.
fn memory_usage_estimate(key_type: &str, key_bits: usize) -> usize {
    match key_type {
        "RSA" => {
            if key_bits <= 1024 {
                2048
            } else {
                4096
            }
        }
        "EC" => 2048,
        "AES" => {
            if key_bits <= 128 {
                512
            } else {
                1024
            }
        }
        _ => 2048,
    }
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

    #[test]
    fn parse_hex_id_accepts_common_separators_and_prefix() {
        assert_eq!(parse_hex_id("01").unwrap(), vec![0x01]);
        assert_eq!(parse_hex_id("0x01ab").unwrap(), vec![0x01, 0xab]);
        assert_eq!(parse_hex_id("01:AB").unwrap(), vec![0x01, 0xab]);
        assert_eq!(
            parse_hex_id("01-ab_cd ef").unwrap(),
            vec![0x01, 0xab, 0xcd, 0xef]
        );
    }

    #[test]
    fn parse_hex_id_rejects_empty_odd_and_overlong_values() {
        assert_eq!(parse_hex_id("").unwrap_err().code, "invalid_object_id");
        assert_eq!(parse_hex_id("abc").unwrap_err().code, "invalid_object_id");
        assert_eq!(parse_hex_id("zz").unwrap_err().code, "invalid_object_id");
        let too_long = "aa".repeat(65);
        assert_eq!(
            parse_hex_id(&too_long).unwrap_err().code,
            "invalid_object_id"
        );
    }

    #[test]
    fn format_hex_id_matches_parse_hex_id() {
        let bytes = vec![0x00, 0x01, 0xab, 0xff];
        assert_eq!(format_hex_id(&bytes), "00:01:ab:ff");
        assert_eq!(parse_hex_id(&format_hex_id(&bytes)).unwrap(), bytes);
    }

    #[test]
    fn normalize_ec_point_handles_raw_and_wrapped_forms() {
        // Raw uncompressed point passes through untouched.
        let raw: Vec<u8> = std::iter::once(0x04)
            .chain((0..32u8).map(|index| 0xa0 + index))
            .collect();
        assert_eq!(normalize_ec_point(&raw).as_deref(), Some(raw.as_slice()));

        // DER OCTET STRING-wrapped point (HYP2003 readback form) loses the
        // two-byte wrapper: 0x04 <len=65> || (0x04 || X || Y).
        let point: Vec<u8> = std::iter::once(0x04)
            .chain(std::iter::repeat_n(0x11, 64))
            .collect();
        let mut wrapped = vec![0x04, 0x41];
        wrapped.extend_from_slice(&point);
        assert_eq!(wrapped.len(), 67);
        assert_eq!(
            normalize_ec_point(&wrapped).as_deref(),
            Some(point.as_slice())
        );

        // Anything else is rejected.
        assert_eq!(normalize_ec_point(&[]), None);
        assert_eq!(normalize_ec_point(&[0x02, 0x01, 0x02]), None);
    }

    #[test]
    fn memory_usage_estimate_covers_supported_key_types() {
        assert_eq!(memory_usage_estimate("RSA", 1024), 2048);
        assert_eq!(memory_usage_estimate("RSA", 2048), 4096);
        assert_eq!(memory_usage_estimate("EC", 256), 2048);
        assert_eq!(memory_usage_estimate("AES", 128), 512);
        assert_eq!(memory_usage_estimate("AES", 256), 1024);
        assert_eq!(memory_usage_estimate("unknown", 0), 2048);
    }

    #[test]
    fn validate_label_trims_and_enforces_bounds() {
        assert_eq!(validate_label("  demo key  ").unwrap(), "demo key");
        assert_eq!(validate_label("   ").unwrap_err().code, "label_required");
        assert_eq!(
            validate_label(&"a".repeat(65)).unwrap_err().code,
            "label_too_long"
        );
        assert_eq!(validate_label(&"a".repeat(64)).unwrap(), "a".repeat(64));
    }

    #[test]
    fn object_class_filter_accepts_cli_and_pkcs11_names() {
        assert!(matches!(
            parse_object_class_filter("certificate"),
            Ok(ObjectClass::CERTIFICATE)
        ));
        assert!(matches!(
            parse_object_class_filter("CKO_PUBLIC_KEY"),
            Ok(ObjectClass::PUBLIC_KEY)
        ));
        assert!(matches!(
            parse_object_class_filter("private-key"),
            Ok(ObjectClass::PRIVATE_KEY)
        ));
        assert!(matches!(
            parse_object_class_filter("secret_key"),
            Ok(ObjectClass::SECRET_KEY)
        ));
        assert!(matches!(
            parse_object_class_filter("data-object"),
            Ok(ObjectClass::DATA)
        ));
        assert_eq!(
            parse_object_class_filter("bogus").unwrap_err().code,
            "invalid_object_class"
        );
    }

    #[test]
    fn ecdsa_hash_curve_width_validation_accepts_matching_pairs() {
        assert!(validate_ecdsa_digest_len(EcdsaHash::Sha256, 32, "SHA256-ECDSA").is_ok());
        assert!(validate_ecdsa_digest_len(EcdsaHash::Sha384, 48, "SHA384-ECDSA").is_ok());
        assert!(validate_ecdsa_digest_len(EcdsaHash::Sha512, 64, "SHA512-ECDSA").is_ok());
        // P-521 has 66-byte components, so even SHA-512's 64-byte digest is rejected.
        assert!(validate_ecdsa_digest_len(EcdsaHash::Sha512, 66, "SHA512-ECDSA").is_err());
    }

    #[test]
    fn ecdsa_hash_curve_width_validation_rejects_mismatches() {
        for hash in [EcdsaHash::Sha384, EcdsaHash::Sha512] {
            let error = validate_ecdsa_digest_len(hash, 32, "MECH").unwrap_err();
            assert_eq!(error.code, "hash_curve_mismatch");
            assert!(error.message.contains("32-byte (256-bit)"));
        }
        let error = validate_ecdsa_digest_len(EcdsaHash::Sha256, 48, "MECH").unwrap_err();
        assert_eq!(error.code, "hash_curve_mismatch");
        assert!(error.message.contains("48-byte (384-bit)"));
    }

    #[test]
    fn capability_catalog_has_unique_entries_and_valid_states() {
        let mut seen = BTreeSet::new();
        for entry in MECHANISM_CATALOG {
            assert!(
                seen.insert(entry.mechanism),
                "duplicate mechanism catalog entry: {}",
                entry.mechanism
            );
            assert!(
                matches!(entry.test_status, "pass" | "fail" | "not_tested"),
                "invalid test_status for {}: {}",
                entry.mechanism,
                entry.test_status
            );
            if let Some(command) = entry.cli_command {
                assert!(
                    !command.is_empty(),
                    "empty CLI command for {}",
                    entry.mechanism
                );
            }
        }
    }

    #[test]
    fn parse_signing_mechanism_accepts_hmac_variants() {
        // Both dash and underscore spellings, case-insensitive.
        for name in ["sha256-hmac", "SHA256_HMAC", "Sha256-Hmac"] {
            let (canonical, _, kind) = parse_signing_mechanism(name).unwrap();
            assert_eq!(canonical, "SHA256-HMAC");
            assert!(matches!(kind, SigningKind::Hmac(HmacHash::Sha256)));
        }
        for name in ["sha384-hmac", "SHA384_HMAC"] {
            let (canonical, _, kind) = parse_signing_mechanism(name).unwrap();
            assert_eq!(canonical, "SHA384-HMAC");
            assert!(matches!(kind, SigningKind::Hmac(HmacHash::Sha384)));
        }
        for name in ["sha1-hmac", "SHA1_HMAC"] {
            let (canonical, _, kind) = parse_signing_mechanism(name).unwrap();
            assert_eq!(canonical, "SHA1-HMAC");
            assert!(matches!(kind, SigningKind::Hmac(HmacHash::Sha1)));
        }
    }

    #[test]
    fn parse_signing_mechanism_rejects_sha512_hmac_with_hint() {
        // The token signs SHA-512-HMAC correctly but its own C_Verify rejects
        // the 64-byte MAC, so the mechanism is deliberately not exposed.
        let error = parse_signing_mechanism("sha512-hmac").unwrap_err();
        assert_eq!(error.code, "invalid_mechanism");
        assert!(
            error
                .hint
                .as_deref()
                .is_some_and(|hint| hint.contains("SHA256-HMAC")),
            "expected a fallback hint, got {:?}",
            error.hint
        );
    }

    #[test]
    fn hmac_mac_lengths_match_the_hash_output_widths() {
        assert_eq!(HmacHash::Sha1.mac_len(), 20);
        assert_eq!(HmacHash::Sha256.mac_len(), 32);
        assert_eq!(HmacHash::Sha384.mac_len(), 48);
    }

    #[test]
    fn signing_input_passes_the_raw_message_for_hmac() {
        // The token hashes the message itself for HMAC, so the raw bytes go
        // straight to C_Sign/C_Verify (unlike ECDSA, which pre-hashes locally).
        let message = b"raw hmac input";
        for hash in [HmacHash::Sha1, HmacHash::Sha256, HmacHash::Sha384] {
            assert_eq!(
                signing_input(SigningKind::Hmac(hash), message),
                message.to_vec()
            );
        }
    }

    #[test]
    fn parse_digest_mechanism_accepts_sha256_only() {
        for name in ["sha256", "SHA256", "Sha256"] {
            let (canonical, _, algorithm) = parse_digest_mechanism(name).unwrap();
            assert_eq!(canonical, "SHA256");
            assert_eq!(algorithm, "SHA-256");
        }
    }

    #[test]
    fn parse_digest_mechanism_rejects_broken_and_unknown_hashes() {
        // CKM_SHA384/CKM_SHA512 are advertised but fail at DigestInit, so the
        // CLI rejects them up front with a firmware-bug hint.
        for name in ["sha384", "sha512"] {
            let error = parse_digest_mechanism(name).unwrap_err();
            assert_eq!(error.code, "invalid_mechanism");
            assert!(
                error
                    .hint
                    .as_deref()
                    .is_some_and(|hint| hint.contains("CKM_SHA256")),
                "expected a CKM_SHA256 hint for {name}, got {:?}",
                error.hint
            );
        }
        let error = parse_digest_mechanism("md5").unwrap_err();
        assert_eq!(error.code, "invalid_mechanism");
    }

    #[test]
    fn data_memory_estimate_uses_one_kib_chunks_plus_overhead() {
        assert_eq!(data_object_memory_estimate(0), 1536);
        assert_eq!(data_object_memory_estimate(1), 1536);
        assert_eq!(data_object_memory_estimate(1024), 1536);
        assert_eq!(data_object_memory_estimate(1025), 2560);
        assert_eq!(data_object_memory_estimate(2048), 2560);
        assert_eq!(data_object_memory_estimate(4096), 4608);
    }

    #[test]
    fn data_application_is_trimmed_and_bounded() {
        assert_eq!(validate_application(None).unwrap(), None);
        assert_eq!(
            validate_application(Some("  my-app  ")).unwrap(),
            Some("my-app".to_string())
        );
        assert_eq!(
            validate_application(Some("   ")).unwrap_err().code,
            "invalid_application"
        );
        let too_long = "a".repeat(65);
        assert_eq!(
            validate_application(Some(&too_long)).unwrap_err().code,
            "application_too_long"
        );
    }

    #[test]
    fn data_selector_requires_exactly_one_identity_field() {
        let conflict = normalize_data_selector(Some("01"), Some("label"), None).unwrap_err();
        assert_eq!(conflict.code, "conflicting_selector");
        let missing = normalize_data_selector(None, None, None).unwrap_err();
        assert_eq!(missing.code, "data_selector_required");
        let (id, label, application, description) =
            normalize_data_selector(Some("0x01"), None, Some(" app ")).unwrap();
        assert_eq!(id, Some(vec![1]));
        assert!(label.is_none());
        assert_eq!(application.as_deref(), Some("app"));
        assert!(description.contains("CKA_ID 01"));
        assert!(description.contains("application \"app\""));
        let invalid = normalize_data_selector(Some("zz"), None, None).unwrap_err();
        assert_eq!(invalid.code, "invalid_object_id");
    }
}

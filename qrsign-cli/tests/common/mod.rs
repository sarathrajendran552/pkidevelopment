//! Shared harness for hardware-backed tests.
//!
//! Hardware tests only do work when `QRSIGN_HW_TESTS=1` (or `true`/`yes`).
//! Every test captures the token inventory and memory counters before it runs,
//! tracks any objects it creates so failures can still clean them up in `Drop`,
//! and verifies the token returned to the captured baseline in `finish()`.

#![allow(dead_code)]

use std::{
    env,
    path::PathBuf,
    process::{Command, Output},
    sync::{Mutex, MutexGuard},
};

use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as CryptokiError, RvError},
    object::{Attribute, AttributeType, KeyType, ObjectClass},
    session::{Session, UserType},
    types::AuthPin,
};
use serde_json::Value;

pub const DEFAULT_PIN: &str = "12345678";

static HARDWARE_LOCK: Mutex<()> = Mutex::new(());

/// Hardware tests are opt-in so ordinary `cargo test --offline` never needs a token.
pub fn hardware_enabled() -> bool {
    matches!(
        env::var("QRSIGN_HW_TESTS").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES")
    )
}

pub fn module_path() -> PathBuf {
    if let Some(explicit) = env::var_os("QRSIGN_PKCS11_MODULE") {
        return PathBuf::from(explicit);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vendor/libcastle_v2.so.1.0.0")
}

pub fn pin() -> String {
    env::var("QRSIGN_PIN")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_PIN.to_string())
}

pub fn parse_hex_id(value: &str) -> Vec<u8> {
    let cleaned = value
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .chars()
        .filter(|character| !matches!(character, ':' | '-' | '_' | ' '))
        .collect::<String>();
    hex::decode(&cleaned).expect("valid hex CKA_ID")
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectRecord {
    pub class: String,
    pub id_hex: String,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub free_public_memory: Option<usize>,
    pub total_public_memory: Option<usize>,
    pub free_private_memory: Option<usize>,
    pub total_private_memory: Option<usize>,
    pub objects: Vec<ObjectRecord>,
}

fn load_context(module: &PathBuf) -> Result<Pkcs11, String> {
    let context = Pkcs11::new(module).map_err(|error| format!("load module: {error}"))?;
    if let Err(error) = context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        && !matches!(
            error,
            CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)
        )
    {
        return Err(format!("C_Initialize: {error}"));
    }
    Ok(context)
}

fn login_if_needed(session: &Session, pin: &str) -> Result<(), String> {
    let auth = AuthPin::from(pin.to_string());
    match session.login(UserType::User, Some(&auth)) {
        Ok(()) => Ok(()),
        Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => Ok(()),
        Err(error) => Err(format!("C_Login: {error}")),
    }
}

impl Snapshot {
    pub fn capture(module: &PathBuf, pin: &str) -> Result<Self, String> {
        let context = load_context(module)?;
        let slot = *context
            .get_slots_with_token()
            .map_err(|error| format!("C_GetSlotList: {error}"))?
            .first()
            .ok_or_else(|| "no slot with a token is present".to_string())?;
        let info = context
            .get_token_info(slot)
            .map_err(|error| format!("C_GetTokenInfo: {error}"))?;

        let session = context
            .open_ro_session(slot)
            .map_err(|error| format!("C_OpenSession: {error}"))?;
        login_if_needed(&session, pin)?;

        let mut objects = Vec::new();
        for &(class, class_name) in &[
            (ObjectClass::DATA, "CKO_DATA"),
            (ObjectClass::CERTIFICATE, "CKO_CERTIFICATE"),
            (ObjectClass::PUBLIC_KEY, "CKO_PUBLIC_KEY"),
            (ObjectClass::PRIVATE_KEY, "CKO_PRIVATE_KEY"),
            (ObjectClass::SECRET_KEY, "CKO_SECRET_KEY"),
        ] {
            let handles = session
                .find_objects(&[Attribute::Class(class)])
                .map_err(|error| format!("find {class_name}: {error}"))?;
            for handle in handles {
                let (id, label) = read_identity(&session, handle);
                objects.push(ObjectRecord {
                    class: class_name.to_string(),
                    id_hex: id.map(hex::encode).unwrap_or_default(),
                    label: label.unwrap_or_default(),
                });
            }
        }
        objects.sort();

        Ok(Self {
            free_public_memory: info.free_public_memory(),
            total_public_memory: info.total_public_memory(),
            free_private_memory: info.free_private_memory(),
            total_private_memory: info.total_private_memory(),
            objects,
        })
    }

    pub fn describe_difference(&self, after: &Snapshot) -> Vec<String> {
        let mut differences = Vec::new();
        if self.free_public_memory != after.free_public_memory {
            differences.push(format!(
                "free_public_memory before={:?} after={:?}",
                self.free_public_memory, after.free_public_memory
            ));
        }
        if self.total_public_memory != after.total_public_memory {
            differences.push(format!(
                "total_public_memory before={:?} after={:?}",
                self.total_public_memory, after.total_public_memory
            ));
        }
        if self.free_private_memory != after.free_private_memory {
            differences.push(format!(
                "free_private_memory before={:?} after={:?}",
                self.free_private_memory, after.free_private_memory
            ));
        }
        if self.total_private_memory != after.total_private_memory {
            differences.push(format!(
                "total_private_memory before={:?} after={:?}",
                self.total_private_memory, after.total_private_memory
            ));
        }
        if self.objects != after.objects {
            let before: Vec<&ObjectRecord> = self
                .objects
                .iter()
                .filter(|record| !after.objects.contains(record))
                .collect();
            let added: Vec<&ObjectRecord> = after
                .objects
                .iter()
                .filter(|record| !self.objects.contains(record))
                .collect();
            differences.push(format!(
                "objects before={} after={} missing={before:?} unexpected={added:?}",
                self.objects.len(),
                after.objects.len()
            ));
        }
        differences
    }
}

fn read_identity(
    session: &Session,
    handle: cryptoki::object::ObjectHandle,
) -> (Option<Vec<u8>>, Option<String>) {
    let mut id = None;
    let mut label = None;
    if let Ok(attributes) =
        session.get_attributes(handle, &[AttributeType::Id, AttributeType::Label])
    {
        for attribute in attributes {
            match attribute {
                Attribute::Id(bytes) => id = Some(bytes),
                Attribute::Label(bytes) => {
                    label = Some(String::from_utf8_lossy(&bytes).to_string())
                }
                _ => {}
            }
        }
    }
    (id, label)
}

pub struct HardwareScope {
    pub module: PathBuf,
    pub pin: String,
    pub baseline: Snapshot,
    tracked: Vec<(ObjectClass, Vec<u8>)>,
    finished: bool,
    _lock: MutexGuard<'static, ()>,
}

impl HardwareScope {
    pub fn begin(test_name: &str) -> Self {
        let lock = HARDWARE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let module = module_path();
        let pin = pin();
        let baseline = Snapshot::capture(&module, &pin)
            .unwrap_or_else(|error| panic!("[{test_name}] baseline snapshot failed: {error}"));
        eprintln!(
            "[hw:{test_name}] baseline free_public_memory={:?} total_public_memory={:?} objects={}",
            baseline.free_public_memory,
            baseline.total_public_memory,
            baseline.objects.len()
        );
        Self {
            module,
            pin,
            baseline,
            tracked: Vec::new(),
            finished: false,
            _lock: lock,
        }
    }

    /// Register an object (by class and CKA_ID) for cleanup even if the test panics.
    pub fn track(&mut self, class: ObjectClass, id: &[u8]) {
        let entry = (class, id.to_vec());
        if !self.tracked.contains(&entry) {
            self.tracked.push(entry);
        }
    }

    pub fn run_cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_qrsign-cli"))
            .args(args)
            .env("QRSIGN_PKCS11_MODULE", &self.module)
            .env("QRSIGN_PIN", &self.pin)
            .output()
            .expect("run qrsign-cli binary")
    }

    pub fn run_cli_json(&self, args: &[&str]) -> Value {
        let output = self.run_cli(args);
        if !output.status.success() {
            panic!(
                "command {args:?} failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "command {args:?} did not emit valid JSON: {error}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    fn cleanup_tracked(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.tracked.is_empty() {
            return warnings;
        }
        let pending = std::mem::take(&mut self.tracked);
        for (class, id) in pending {
            if let Err(error) = destroy_object(&self.module, &self.pin, class, &id) {
                warnings.push(format!("{class:?} {}: {error}", hex::encode(&id)));
            }
        }
        warnings
    }

    /// Clean up tracked objects and verify the token matches the captured baseline.
    pub fn finish(mut self) {
        let warnings = self.cleanup_tracked();
        for warning in &warnings {
            eprintln!("[hw cleanup warning] {warning}");
        }
        let after = Snapshot::capture(&self.module, &self.pin)
            .unwrap_or_else(|error| panic!("post-test snapshot failed: {error}"));
        let differences = self.baseline.describe_difference(&after);
        self.finished = true;
        if !differences.is_empty() {
            panic!(
                "token did not return to baseline:\n  - {}\nbefore: {:#?}\nafter: {:#?}",
                differences.join("\n  - "),
                self.baseline,
                after
            );
        }
        eprintln!(
            "[hw] baseline verified: free_public_memory={:?} objects={}",
            after.free_public_memory,
            after.objects.len()
        );
    }
}

impl Drop for HardwareScope {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // Failure path (panic/unwind): best-effort cleanup, then report any drift
        // without panicking again (a panic inside Drop during unwinding aborts).
        let warnings = self.cleanup_tracked();
        for warning in &warnings {
            eprintln!("[hw cleanup warning] {warning}");
        }
        match Snapshot::capture(&self.module, &self.pin) {
            Ok(after) => {
                let differences = self.baseline.describe_difference(&after);
                if differences.is_empty() {
                    eprintln!("[hw] failure-path cleanup restored the captured baseline");
                } else {
                    eprintln!(
                        "[hw] WARNING: failure-path cleanup left baseline drift:\n  - {}",
                        differences.join("\n  - ")
                    );
                }
            }
            Err(error) => {
                eprintln!("[hw] WARNING: could not verify baseline after cleanup: {error}")
            }
        }
    }
}

/// A scratch path inside a per-process temporary directory for hardware tests.
pub fn temp_path(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("qrsign-hw-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create hardware temp dir");
    dir.join(name)
}

/// Reads a token EC public key's `CKA_EC_POINT` and wraps it in a P-256
/// SubjectPublicKeyInfo DER document.
///
/// Only used by hardware tests (Phase 1 scope is P-256): this is how the test
/// gives the token's public key to `openssl dgst -verify` before the CLI has
/// an EC public-key export command.
pub fn ec_p256_spki_der(module: &PathBuf, pin: &str, id: &[u8]) -> Result<Vec<u8>, String> {
    let context = load_context(module)?;
    let slot = *context
        .get_slots_with_token()
        .map_err(|error| format!("C_GetSlotList: {error}"))?
        .first()
        .ok_or_else(|| "no slot with a token is present".to_string())?;
    let session = context
        .open_ro_session(slot)
        .map_err(|error| format!("C_OpenSession: {error}"))?;
    login_if_needed(&session, pin)?;
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Id(id.to_vec()),
        ])
        .map_err(|error| format!("find EC public key: {error}"))?;
    let handle = *handles
        .first()
        .ok_or_else(|| format!("no public key with CKA_ID {}", hex::encode(id)))?;
    let attributes = session
        .get_attributes(handle, &[AttributeType::EcPoint])
        .map_err(|error| format!("read CKA_EC_POINT: {error}"))?;
    let raw = attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::EcPoint(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .ok_or_else(|| "EC public key has no CKA_EC_POINT".to_string())?;

    // HYP2003 stores CKA_EC_POINT as raw 0x04 || X || Y (65 bytes). Accept a
    // DER OCTET STRING wrapper too so the helper stays useful if a module
    // returns the spec-encoded form.
    let point: &[u8] = if raw.len() == 65 && raw[0] == 0x04 {
        &raw
    } else if raw.len() == 67 && raw[0] == 0x04 && raw[1] == 0x41 && raw[2] == 0x04 {
        &raw[2..]
    } else {
        return Err(format!(
            "unexpected CKA_EC_POINT encoding ({} bytes): {}",
            raw.len(),
            hex::encode(&raw)
        ));
    };

    const P256_SPKI_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";
    let mut der = hex::decode(P256_SPKI_PREFIX).expect("valid P-256 SPKI prefix");
    der.extend_from_slice(point);
    Ok(der)
}

fn destroy_object(
    module: &PathBuf,
    pin: &str,
    class: ObjectClass,
    id: &[u8],
) -> Result<(), String> {
    let context = load_context(module)?;
    let slot = *context
        .get_slots_with_token()
        .map_err(|error| format!("C_GetSlotList: {error}"))?
        .first()
        .ok_or_else(|| "no slot with a token is present".to_string())?;
    let session = context
        .open_rw_session(slot)
        .map_err(|error| format!("C_OpenSession: {error}"))?;
    login_if_needed(&session, pin)?;
    let handles = session
        .find_objects(&[Attribute::Class(class), Attribute::Id(id.to_vec())])
        .map_err(|error| format!("find object: {error}"))?;
    for handle in handles {
        session
            .destroy_object(handle)
            .map_err(|error| format!("C_DestroyObject: {error}"))?;
    }
    Ok(())
}

/// Creates a persistent `CKK_GENERIC_SECRET` token object whose `CKA_VALUE` the
/// caller already knows, so a hardware test can cross-check the CLI's token-side
/// HMAC output against OpenSSL.
///
/// The CLI deliberately ships no secret-key import command (importing key
/// material is a foot-gun), so the test provisions the fixture key directly
/// through PKCS#11. The template matches the proven spike probe from
/// `tests/hmac_digest_spike.rs`: `CKA_SENSITIVE` is tried as `true` first
/// (matching `keygen hmac`) and falls back to `false` if the module rejects a
/// secret value paired with `CKA_SENSITIVE(true)`.
pub fn create_hmac_test_key(
    module: &PathBuf,
    pin: &str,
    id: &[u8],
    value: &[u8],
    label: &[u8],
) -> Result<(), String> {
    let context = load_context(module)?;
    let slot = *context
        .get_slots_with_token()
        .map_err(|error| format!("C_GetSlotList: {error}"))?
        .first()
        .ok_or_else(|| "no slot with a token is present".to_string())?;
    let session = context
        .open_rw_session(slot)
        .map_err(|error| format!("C_OpenSession: {error}"))?;
    login_if_needed(&session, pin)?;
    for sensitive in [true, false] {
        let template = [
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::GENERIC_SECRET),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Sensitive(sensitive),
            Attribute::Value(value.to_vec()),
            Attribute::Id(id.to_vec()),
            Attribute::Label(label.to_vec()),
        ];
        if session.create_object(&template).is_ok() {
            return Ok(());
        }
    }
    Err("could not create a CKK_GENERIC_SECRET key with CKA_VALUE (CKA_SENSITIVE true and false both rejected)".to_string())
}

//! Phase 4 spike: HMAC, token-side digest, and random probes on the
//! HYP2003 token ("spike first" per FeatureCompletionPlan.md items 4.2–4.4).
//!
//! The spike is a discovery tool: it records what works and what fails and
//! never asserts on token behaviour (only on its own OpenSSL sanity checks
//! and the harness baseline). Gated behind `QRSIGN_HW_TESTS=1` like the rest
//! of the hardware suite.
//!
//! Key context: `C_GetMechanismList` advertises `CKM_SHA_1_HMAC` but NOT
//! `CKM_SHA{256,384,512}_HMAC` (verified 2026-12-26 via the capabilities
//! report; 23 advertised mechanisms). The SHA-256/384/512 HMAC variants are
//! still probed here in case the enumeration lies in the other direction
//! (this firmware advertises mechanisms it does not implement, so the
//! reverse is possible).

mod common;

use common::{HardwareScope, hardware_enabled, temp_path};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as CryptokiError, RvError},
    mechanism::Mechanism,
    object::{Attribute, KeyType, ObjectClass},
    session::{Session, UserType},
    types::{AuthPin, Ulong},
};
use std::process::Command;

const HMAC_MESSAGE: &[u8] = b"qrsign phase 4 hmac/digest spike message";
const DIGEST_DATA: &[u8] = b"The quick brown fox jumps over the lazy dog";
/// Fixed, clearly unique CKA_IDs for the two key-provisioning probes.
const GEN_KEY_ID_HEX: &str = "71727369676e2d686d61632d67656e"; // "qrsign-hmac-gen"
const IMPORT_KEY_ID_HEX: &str = "71727369676e2d686d61632d696d70"; // "qrsign-hmac-imp"
/// Known 32-byte key imported via CKA_VALUE so token HMAC output can be
/// cross-checked against OpenSSL.
const IMPORTED_KEY: &[u8] = b"qrsign-spike-hmac-key-0123456789";

fn open_session(module: &std::path::Path, pin: &str) -> Session {
    let context = Pkcs11::new(module).expect("load module");
    if let Err(error) = context.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        && !matches!(
            error,
            CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)
        )
    {
        panic!("C_Initialize: {error}");
    }
    let slot = *context
        .get_slots_with_token()
        .expect("C_GetSlotList")
        .first()
        .expect("slot with token");
    let session = context.open_rw_session(slot).expect("C_OpenSession");
    let auth = AuthPin::from(pin.to_string());
    match session.login(UserType::User, Some(&auth)) {
        Ok(()) => {}
        Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
        Err(error) => panic!("C_Login: {error}"),
    }
    session
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Compute `openssl dgst -<hash> -mac HMAC -macopt hexkey:<key> -binary` and
/// return the raw MAC, or None if OpenSSL rejected the invocation.
fn openssl_hmac(hash: &str, key: &[u8], data_path: &str) -> Option<Vec<u8>> {
    let key_hex = hex_bytes(key);
    let macopt = format!("hexkey:{key_hex}");
    let output = Command::new("openssl")
        .args([
            "dgst",
            &format!("-{hash}"),
            "-mac",
            "HMAC",
            "-macopt",
            &macopt,
            "-binary",
            data_path,
        ])
        .output()
        .ok()?;
    if output.status.success() {
        Some(output.stdout)
    } else {
        None
    }
}

/// Compute `openssl dgst -<hash> -binary` over a file and return the digest.
fn openssl_digest(hash: &str, data_path: &str) -> Option<Vec<u8>> {
    let output = Command::new("openssl")
        .args(["dgst", &format!("-{hash}"), "-binary", data_path])
        .output()
        .ok()?;
    if output.status.success() {
        Some(output.stdout)
    } else {
        None
    }
}

#[test]
fn hmac_digest_spike() {
    if !hardware_enabled() {
        eprintln!("skipping spike (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("hmac_digest_spike");
    let session = open_session(&scope.module, &scope.pin);

    // --- Probe A: provision an HMAC-capable secret key -----------------------
    // A1: CKM_GENERIC_SECRET_KEY_GEN (advertised).
    let gen_id = common::parse_hex_id(GEN_KEY_ID_HEX);
    let gen_handle = session
        .generate_key(
            &Mechanism::GenericSecretKeyGen,
            &[
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::KeyType(KeyType::GENERIC_SECRET),
                Attribute::Token(true),
                Attribute::Private(false),
                Attribute::Sensitive(false),
                Attribute::ValueLen(Ulong::from(32u64)),
                Attribute::Id(gen_id.clone()),
                Attribute::Label(b"qrsign-hmac-spike-gen".to_vec()),
            ],
        )
        .map_err(|error| {
            eprintln!("[spike] A1 GENERIC_SECRET_KEY_GEN generate_key FAIL: {error}");
            error
        })
        .ok();
    if gen_handle.is_some() {
        scope.track(ObjectClass::SECRET_KEY, &gen_id);
        eprintln!("[spike] A1 GENERIC_SECRET_KEY_GEN: key generated (value not read back)");
    }

    // A2: C_CreateObject with a known CKA_VALUE, so the token's HMAC output
    // can be cross-checked against OpenSSL. Try Sensitive(false) first, then
    // Sensitive(true) in case the module rejects readable secret values.
    let import_id = common::parse_hex_id(IMPORT_KEY_ID_HEX);
    let mut import_handle = None;
    for sensitive in [false, true] {
        match session.create_object(&[
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::GENERIC_SECRET),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Sensitive(sensitive),
            Attribute::Value(IMPORTED_KEY.to_vec()),
            Attribute::Id(import_id.clone()),
            Attribute::Label(b"qrsign-hmac-spike-imp".to_vec()),
        ]) {
            Ok(handle) => {
                import_handle = Some(handle);
                eprintln!("[spike] A2 C_CreateObject CKA_VALUE import OK (Sensitive={sensitive})");
                break;
            }
            Err(error) => {
                eprintln!(
                    "[spike] A2 C_CreateObject CKA_VALUE import FAIL (Sensitive={sensitive}): {error}"
                );
            }
        }
    }
    if import_handle.is_some() {
        scope.track(ObjectClass::SECRET_KEY, &import_id);
    }

    // --- Probe B: HMAC sign/verify across mechanisms --------------------------
    let hmac_mechanisms: &[(&str, Mechanism, &str, usize)] = &[
        ("CKM_SHA_1_HMAC", Mechanism::Sha1Hmac, "sha1", 20),
        ("CKM_SHA256_HMAC", Mechanism::Sha256Hmac, "sha256", 32),
        ("CKM_SHA384_HMAC", Mechanism::Sha384Hmac, "sha384", 48),
        ("CKM_SHA512_HMAC", Mechanism::Sha512Hmac, "sha512", 64),
    ];

    let msg_path = temp_path("spike-hmac-msg.bin");
    std::fs::write(&msg_path, HMAC_MESSAGE).expect("write HMAC message fixture");
    let msg_path_s = msg_path.to_str().expect("UTF-8 temp path").to_string();

    let mut hmac_results: Vec<String> = Vec::new();
    for (key_name, key, known_value) in [
        ("A1-generated", gen_handle, None),
        ("A2-imported", import_handle, Some(IMPORTED_KEY)),
    ] {
        let Some(key) = key else { continue };
        for (mech_name, mechanism, openssl_hash, expected_len) in hmac_mechanisms {
            let signature = match session.sign(mechanism, key, HMAC_MESSAGE) {
                Ok(signature) => signature,
                Err(error) => {
                    eprintln!("[spike] B {mech_name} sign on {key_name} key FAIL: {error}");
                    continue;
                }
            };
            let mut note = format!(
                "{mech_name} sign OK on {key_name} key ({} bytes, expected {expected_len})",
                signature.len()
            );
            if signature.len() != *expected_len {
                note.push_str(" [LENGTH MISMATCH]");
            }
            // Cross-check against OpenSSL when the key value is known.
            if let Some(value) = known_value {
                match openssl_hmac(openssl_hash, value, &msg_path_s) {
                    Some(expected) if expected == signature => {
                        note.push_str(" [OpenSSL HMAC MATCH]");
                    }
                    Some(_) => note.push_str(" [OpenSSL HMAC MISMATCH]"),
                    None => note.push_str(" [OpenSSL HMAC unavailable]"),
                }
            }
            // Token-side verify with the token's own signature.
            match session.verify(mechanism, key, HMAC_MESSAGE, &signature) {
                Ok(()) => note.push_str(" [token verify OK]"),
                Err(error) => note.push_str(&format!(" [token verify FAIL: {error}]")),
            }
            eprintln!("[spike] B {note}");
            hmac_results.push(note);
        }
    }

    // Negative probe: a tampered message must not verify (only meaningful if
    // at least one sign succeeded; recorded either way).
    if let (Some(key), Some((_name, mech, _, _))) =
        (import_handle.or(gen_handle), hmac_mechanisms.first())
        && let Ok(signature) = session.sign(mech, key, HMAC_MESSAGE)
    {
        let tampered = b"qrsign phase 4 hmac/digest spike MESSAGE (tampered)";
        match session.verify(mech, key, tampered, &signature) {
            Ok(()) => eprintln!("[spike] B negative: tampered message VERIFIED (unexpected!)"),
            Err(error) => eprintln!("[spike] B negative: tampered message rejected: {error}"),
        }
    }

    // --- Probe C: token-side digest -------------------------------------------
    let digest_path = temp_path("spike-digest-data.bin");
    std::fs::write(&digest_path, DIGEST_DATA).expect("write digest fixture");
    let digest_path_s = digest_path.to_str().expect("UTF-8 temp path").to_string();

    for (mech_name, mechanism, openssl_hash, expected_len) in [
        ("CKM_SHA256", Mechanism::Sha256, "sha256", 32usize),
        ("CKM_SHA384", Mechanism::Sha384, "sha384", 48),
        ("CKM_SHA512", Mechanism::Sha512, "sha512", 64),
    ] {
        let token_digest = match session.digest(&mechanism, DIGEST_DATA) {
            Ok(digest) => digest,
            Err(error) => {
                eprintln!("[spike] C {mech_name} digest FAIL: {error}");
                continue;
            }
        };
        let mut note = format!(
            "{mech_name} digest OK ({} bytes, expected {expected_len})",
            token_digest.len()
        );
        match openssl_digest(openssl_hash, &digest_path_s) {
            Some(expected) if expected == token_digest => note.push_str(" [OpenSSL MATCH]"),
            Some(_) => note.push_str(" [OpenSSL MISMATCH]"),
            None => note.push_str(" [OpenSSL unavailable]"),
        }
        eprintln!("[spike] C {note}");
    }

    // --- Probe D: random -------------------------------------------------------
    match session.generate_random_vec(32) {
        Ok(first) => {
            let second = session.generate_random_vec(32);
            let differ = second.as_ref().map(|s| s != &first).unwrap_or(false);
            let all_zero = first.iter().all(|byte| *byte == 0);
            eprintln!(
                "[spike] D C_GenerateRandom(32) OK ({} bytes, second call differ={differ}, all-zero={all_zero})",
                first.len()
            );
        }
        Err(error) => eprintln!("[spike] D C_GenerateRandom FAIL: {error}"),
    }

    // --- Summary ----------------------------------------------------------------
    eprintln!(
        "[spike] === HMAC sign results: {} total",
        hmac_results.len()
    );
    for result in &hmac_results {
        eprintln!("[spike]   - {result}");
    }

    for path in [&msg_path, &digest_path] {
        let _ = std::fs::remove_file(path);
    }

    scope.finish();
}

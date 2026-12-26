//! Phase 3 spike: probe RSA-PSS and RSA-OAEP support on the HYP2003 token
//! before wiring anything into the CLI ("test first" per FeatureCompletionPlan.md).
//!
//! The spike is a discovery tool: it records what works and what fails and
//! never asserts on token mechanism results (only on its own OpenSSL sanity
//! checks and the harness baseline). Gated behind `QRSIGN_HW_TESTS=1` like
//! the rest of the hardware suite.
//!
//! Live result (2026-12-26, firmware as-shipped): the token ADVERTISES
//! CKM_SHA{256,384,512}_RSA_PKCS_PSS and CKM_RSA_PKCS_OAEP in
//! C_GetMechanismList but implements neither:
//!
//! - PSS sign (5 configs: SHA-256/384/512 + raw CKM_RSA_PKCS_PSS, salt
//!   0/32/48/64): `CKR_GENERAL_ERROR` at C_SignInit.
//! - PSS verify of valid OpenSSL signatures (salt 32 and 0, public key
//!   imported via `key import-public`): `CKR_GENERAL_ERROR` at C_VerifyInit.
//! - OAEP encrypt (SHA-256, SHA-1, data-specified label): `CKR_MECHANISM_INVALID`
//!   at C_EncryptInit; OAEP decrypt of an OpenSSL ciphertext likewise fails at
//!   C_DecryptInit.
//!
//! Consequence: neither PSS nor OAEP is exposed by the CLI (see
//! MECHANISM_CATALOG in src/token.rs). Re-run this spike after any firmware
//! change to re-check.

mod common;

use common::{HardwareScope, hardware_enabled, temp_path};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as CryptokiError, RvError},
    mechanism::{
        Mechanism, MechanismType,
        rsa::{PkcsMgfType, PkcsOaepParams, PkcsOaepSource, PkcsPssParams},
    },
    object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    types::{AuthPin, Ulong},
};
use std::process::Command;

const SPIKE_MESSAGE: &[u8] = b"qrsign phase 3 pss/oaep spike";
/// Fixed, clearly unique CKA_ID for the PSS-verification probe import
/// (ASCII "qrsign-pss-spike").
const PSS_VERIFY_KEY_ID_HEX: &str = "71727369676e2d7073732d7370696b65";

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

fn find_first(session: &Session, class: ObjectClass, key_type: KeyType) -> ObjectHandle {
    let handles = session
        .find_objects(&[Attribute::Class(class), Attribute::KeyType(key_type)])
        .expect("find_objects");
    *handles.first().expect("no key of the requested class/type")
}

fn find_by_id(session: &Session, class: ObjectClass, id: &[u8]) -> Option<ObjectHandle> {
    let handles = session
        .find_objects(&[Attribute::Class(class), Attribute::Id(id.to_vec())])
        .expect("find_objects by id");
    handles.first().copied()
}

fn read_id(session: &Session, handle: ObjectHandle) -> Vec<u8> {
    let attributes = session
        .get_attributes(handle, &[AttributeType::Id])
        .expect("read CKA_ID");
    attributes
        .iter()
        .find_map(|attribute| match attribute {
            Attribute::Id(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .expect("object has no CKA_ID")
}

fn hex_id(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Run openssl and panic on failure (for steps the probe cannot proceed without).
fn run_openssl_checked(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl {args:?} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Run openssl and report success without panicking (for optional probes).
fn run_openssl_optional(args: &[&str]) -> bool {
    match Command::new("openssl").args(args).output() {
        Ok(output) => output.status.success(),
        Err(error) => {
            eprintln!("[spike] could not run openssl {args:?}: {error}");
            false
        }
    }
}

#[test]
fn pss_oaep_spike() {
    if !hardware_enabled() {
        eprintln!("skipping spike (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("pss_oaep_spike");
    let session = open_session(&scope.module, &scope.pin);

    let private = find_first(&session, ObjectClass::PRIVATE_KEY, KeyType::RSA);
    let private_id = read_id(&session, private);
    let public = find_by_id(&session, ObjectClass::PUBLIC_KEY, &private_id)
        .expect("baseline RSA pair has a public half");
    eprintln!(
        "[spike] baseline RSA private key CKA_ID = {}",
        hex_id(&private_id)
    );

    // --- Probe A: PSS signing -------------------------------------------------
    let pss_probes: Vec<(&str, Mechanism)> = vec![
        (
            "SHA256-RSA-PSS mgf1-sha256 salt=32",
            Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
                hash_alg: MechanismType::SHA256,
                mgf: PkcsMgfType::MGF1_SHA256,
                s_len: Ulong::from(32u64),
            }),
        ),
        (
            "SHA256-RSA-PSS mgf1-sha256 salt=0",
            Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
                hash_alg: MechanismType::SHA256,
                mgf: PkcsMgfType::MGF1_SHA256,
                s_len: Ulong::from(0u64),
            }),
        ),
        (
            "SHA384-RSA-PSS mgf1-sha384 salt=48",
            Mechanism::Sha384RsaPkcsPss(PkcsPssParams {
                hash_alg: MechanismType::SHA384,
                mgf: PkcsMgfType::MGF1_SHA384,
                s_len: Ulong::from(48u64),
            }),
        ),
        (
            "SHA512-RSA-PSS mgf1-sha512 salt=64",
            Mechanism::Sha512RsaPkcsPss(PkcsPssParams {
                hash_alg: MechanismType::SHA512,
                mgf: PkcsMgfType::MGF1_SHA512,
                s_len: Ulong::from(64u64),
            }),
        ),
        (
            "CKM_RSA_PKCS_PSS hash=SHA256 mgf1-sha256 salt=32",
            Mechanism::RsaPkcsPss(PkcsPssParams {
                hash_alg: MechanismType::SHA256,
                mgf: PkcsMgfType::MGF1_SHA256,
                s_len: Ulong::from(32u64),
            }),
        ),
    ];

    let mut pss_passes = Vec::new();
    for (name, mechanism) in &pss_probes {
        match session.sign(mechanism, private, SPIKE_MESSAGE) {
            Ok(signature) => {
                pss_passes.push(name.to_string());
                eprintln!("[spike] PSS sign OK: {name} ({} bytes)", signature.len());
            }
            Err(error) => eprintln!("[spike] PSS sign FAIL: {name}: {error}"),
        }
    }

    // --- Probe B1: OAEP encrypt + token-side round-trip -----------------------
    let oaep_probes: Vec<(&str, PkcsOaepParams<'static>)> = vec![
        (
            "OAEP SHA256/MGF1SHA256 empty-label",
            PkcsOaepParams::new(
                MechanismType::SHA256,
                PkcsMgfType::MGF1_SHA256,
                PkcsOaepSource::empty(),
            ),
        ),
        (
            "OAEP SHA1/MGF1SHA1 empty-label",
            PkcsOaepParams::new(
                MechanismType::SHA1,
                PkcsMgfType::MGF1_SHA1,
                PkcsOaepSource::empty(),
            ),
        ),
        (
            "OAEP SHA256/MGF1SHA256 label=data",
            PkcsOaepParams::new(
                MechanismType::SHA256,
                PkcsMgfType::MGF1_SHA256,
                PkcsOaepSource::data_specified(b"label"),
            ),
        ),
    ];

    let mut oaep_roundtrips = Vec::new();
    for (name, params) in &oaep_probes {
        let mechanism = Mechanism::RsaPkcsOaep(*params);
        let ciphertext = match session.encrypt(&mechanism, public, SPIKE_MESSAGE) {
            Ok(ciphertext) => ciphertext,
            Err(error) => {
                eprintln!("[spike] OAEP encrypt FAIL: {name}: {error}");
                continue;
            }
        };
        match session.decrypt(&mechanism, private, &ciphertext) {
            Ok(plaintext) if plaintext == SPIKE_MESSAGE => {
                oaep_roundtrips.push(name.to_string());
                eprintln!(
                    "[spike] OAEP round-trip OK: {name} ({} bytes)",
                    ciphertext.len()
                );
            }
            Ok(plaintext) => eprintln!(
                "[spike] OAEP round-trip MISMATCH: {name}: {} bytes back",
                plaintext.len()
            ),
            Err(error) => eprintln!("[spike] OAEP decrypt FAIL: {name}: {error}"),
        }
    }

    // --- Probe B2: OAEP decrypt of an OpenSSL-generated ciphertext -------------
    // Uses the baseline public key exported as PEM, so a token that supports
    // OAEP decryption (even without encryption) would show up here.
    let export_path = temp_path("spike-oaep-baseline-pub.pem");
    let oaep_msg_path = temp_path("spike-oaep-msg.bin");
    let oaep_ct_path = temp_path("spike-oaep-openssl-ct.bin");
    std::fs::write(&oaep_msg_path, SPIKE_MESSAGE).expect("write OAEP message fixture");
    let export_output = scope.run_cli(&[
        "key",
        "export",
        "--id",
        &hex_id(&private_id),
        "--out",
        export_path.to_str().expect("UTF-8 temp path"),
    ]);
    if export_output.status.success() {
        run_openssl_checked(&[
            "pkeyutl",
            "-encrypt",
            "-pubin",
            "-inkey",
            export_path.to_str().expect("UTF-8 temp path"),
            "-in",
            oaep_msg_path.to_str().expect("UTF-8 temp path"),
            "-pkeyopt",
            "rsa_padding_mode:oaep",
            "-out",
            oaep_ct_path.to_str().expect("UTF-8 temp path"),
        ]);
        let ciphertext = std::fs::read(&oaep_ct_path).expect("read openssl ciphertext");
        let mechanism = Mechanism::RsaPkcsOaep(PkcsOaepParams::new(
            MechanismType::SHA256,
            PkcsMgfType::MGF1_SHA256,
            PkcsOaepSource::empty(),
        ));
        match session.decrypt(&mechanism, private, &ciphertext) {
            Ok(plaintext) if plaintext == SPIKE_MESSAGE => {
                eprintln!("[spike] OAEP decrypt of OpenSSL ciphertext OK (token can DECRYPT OAEP)");
            }
            Ok(plaintext) => eprintln!(
                "[spike] OAEP decrypt MISMATCH: {} bytes back",
                plaintext.len()
            ),
            Err(error) => eprintln!("[spike] OAEP decrypt of OpenSSL ciphertext FAIL: {error}"),
        }
    } else {
        eprintln!(
            "[spike] could not export baseline public key for OAEP-decrypt probe: {}",
            String::from_utf8_lossy(&export_output.stderr)
        );
    }

    // --- Probe C: token-side PSS verify of an OpenSSL-generated signature ------
    // Generates a fresh RSA keypair OUTSIDE the token, imports only the public
    // half, and asks the token to verify OpenSSL PSS signatures.
    //
    // NOTE: OpenSSL 4.x `pkeyutl -sign` does NOT hash its input (the provider
    // requires tbslen == digest size), so the message must be digested with
    // `openssl dgst` first and the raw digest signed with `-pkeyopt digest:`.
    let priv_path = temp_path("spike-pss-priv.pem");
    let pub_path = temp_path("spike-pss-pub.pem");
    let pss_digest_path = temp_path("spike-pss-digest.bin");
    let pss_sig_path = temp_path("spike-pss-salt32.sig");
    let pss_sig0_path = temp_path("spike-pss-salt0.sig");
    let pss_msg_path = temp_path("spike-pss-msg.bin");
    std::fs::write(&pss_msg_path, SPIKE_MESSAGE).expect("write PSS message fixture");

    run_openssl_checked(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        priv_path.to_str().expect("UTF-8 temp path"),
    ]);
    run_openssl_checked(&[
        "pkey",
        "-in",
        priv_path.to_str().expect("UTF-8 temp path"),
        "-pubout",
        "-out",
        pub_path.to_str().expect("UTF-8 temp path"),
    ]);
    run_openssl_checked(&[
        "dgst",
        "-sha256",
        "-binary",
        "-out",
        pss_digest_path.to_str().expect("UTF-8 temp path"),
        pss_msg_path.to_str().expect("UTF-8 temp path"),
    ]);
    let salt32_ok = run_openssl_optional(&[
        "pkeyutl",
        "-sign",
        "-inkey",
        priv_path.to_str().expect("UTF-8 temp path"),
        "-in",
        pss_digest_path.to_str().expect("UTF-8 temp path"),
        "-pkeyopt",
        "digest:sha256",
        "-pkeyopt",
        "rsa_padding_mode:pss",
        "-pkeyopt",
        "rsa_pss_saltlen:32",
        "-out",
        pss_sig_path.to_str().expect("UTF-8 temp path"),
    ]);
    let salt0_ok = run_openssl_optional(&[
        "pkeyutl",
        "-sign",
        "-inkey",
        priv_path.to_str().expect("UTF-8 temp path"),
        "-in",
        pss_digest_path.to_str().expect("UTF-8 temp path"),
        "-pkeyopt",
        "digest:sha256",
        "-pkeyopt",
        "rsa_padding_mode:pss",
        "-pkeyopt",
        "rsa_pss_saltlen:0",
        "-out",
        pss_sig0_path.to_str().expect("UTF-8 temp path"),
    ]);

    if salt32_ok {
        // Sanity-check the OpenSSL signature itself so the probe is meaningful.
        run_openssl_checked(&[
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            pub_path.to_str().expect("UTF-8 temp path"),
            "-in",
            pss_digest_path.to_str().expect("UTF-8 temp path"),
            "-sigfile",
            pss_sig_path.to_str().expect("UTF-8 temp path"),
            "-pkeyopt",
            "digest:sha256",
            "-pkeyopt",
            "rsa_padding_mode:pss",
            "-pkeyopt",
            "rsa_pss_saltlen:32",
        ]);

        let import_output = scope.run_cli(&[
            "key",
            "import-public",
            "--in",
            pub_path.to_str().expect("UTF-8 temp path"),
            "--id",
            PSS_VERIFY_KEY_ID_HEX,
            "--label",
            "spike-pss-verify",
        ]);
        if import_output.status.success() {
            scope.track(
                ObjectClass::PUBLIC_KEY,
                &common::parse_hex_id(PSS_VERIFY_KEY_ID_HEX),
            );
            if let Some(handle) = find_by_id(
                &session,
                ObjectClass::PUBLIC_KEY,
                &common::parse_hex_id(PSS_VERIFY_KEY_ID_HEX),
            ) {
                let signature = std::fs::read(&pss_sig_path).expect("read PSS signature");
                let mechanism = Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
                    hash_alg: MechanismType::SHA256,
                    mgf: PkcsMgfType::MGF1_SHA256,
                    s_len: Ulong::from(32u64),
                });
                match session.verify(&mechanism, handle, SPIKE_MESSAGE, &signature) {
                    Ok(()) => {
                        eprintln!("[spike] PSS verify OK (OpenSSL salt=32 signature, token-side)")
                    }
                    Err(error) => {
                        eprintln!("[spike] PSS verify FAIL (OpenSSL salt=32 signature): {error}")
                    }
                }

                if salt0_ok {
                    let signature0 =
                        std::fs::read(&pss_sig0_path).expect("read PSS salt0 signature");
                    let mechanism0 = Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
                        hash_alg: MechanismType::SHA256,
                        mgf: PkcsMgfType::MGF1_SHA256,
                        s_len: Ulong::from(0u64),
                    });
                    match session.verify(&mechanism0, handle, SPIKE_MESSAGE, &signature0) {
                        Ok(()) => eprintln!(
                            "[spike] PSS verify OK (OpenSSL salt=0 signature, token-side)"
                        ),
                        Err(error) => {
                            eprintln!("[spike] PSS verify FAIL (OpenSSL salt=0 signature): {error}")
                        }
                    }
                }
            } else {
                eprintln!("[spike] imported PSS-verify public key not findable by CKA_ID");
            }
        } else {
            eprintln!(
                "[spike] key import-public failed: {}",
                String::from_utf8_lossy(&import_output.stderr)
            );
        }
    } else {
        eprintln!("[spike] openssl could not produce a PSS signature; skipping probe C");
    }

    // --- Summary ----------------------------------------------------------------
    eprintln!("[spike] === PSS sign passes: {pss_passes:?}");
    eprintln!("[spike] === OAEP token round-trips: {oaep_roundtrips:?}");

    for path in [
        &export_path,
        &oaep_msg_path,
        &oaep_ct_path,
        &priv_path,
        &pub_path,
        &pss_digest_path,
        &pss_sig_path,
        &pss_sig0_path,
        &pss_msg_path,
    ] {
        let _ = std::fs::remove_file(path);
    }

    scope.finish();
}

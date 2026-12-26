//! Hardware tests for Phase 0 foundation.
//!
//! These tests only run when `QRSIGN_HW_TESTS=1` (or `true`/`yes`) is set.
//! Without it every test returns immediately, so plain `cargo test --offline`
//! stays token-free. With it, each test captures the token inventory and
//! free-memory baseline before running, cleans up created objects even on
//! failure, and fails if the token does not match the baseline afterwards.

mod common;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::{HardwareScope, hardware_enabled};
use cryptoki::object::ObjectClass;
use serde_json::Value;

/// Fixed external P-256 public key (SPKI PEM) used for `verify --pubkey`
/// hardware tests. It never exists on the token; the CLI loads it as a
/// session-only public-key object.
const EXT_VERIFY_MESSAGE: &str = "qrsign hardware verify fixture";
const EXT_P256_PUBLIC_KEY_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEF168VufEPey+RopAcwXwKz65bOM/
N4xQVNKQZisa6iZx/8Q3IWdmSKhWbdEMzGoED1evl3tXfXAAkqAqOU6Cbw==
-----END PUBLIC KEY-----
";
const EXT_P256_PUBLIC_KEY_DER_HEX: &str = "\
3059301306072a8648ce3d020106082a8648ce3d030107034200\
04175ebc56e7c43decbe468a407305f02b3eb96ce33f378c5054d290662b1aea26\
71ffc43721676648a8566dd10ccc6a040f57af977b577d700092a02a394e826f";
const EXT_P256_DER_SIGNATURE_HEX: &str = "\
3045022100c23130ec24b4a3484f568230147afbb0a4ae59707a2fc8f4672ddceb80\
328fe902206751634467d1d27544141a7a42625523167df905f934ad80872c6dfd5ad557f5";
const EXT_P256_P1363_SIGNATURE_HEX: &str = "\
c23130ec24b4a3484f568230147afbb0a4ae59707a2fc8f4672ddceb80328fe9\
6751634467d1d27544141a7a42625523167df905f934ad80872c6dfd5ad557f5";

fn path_string(path: &std::path::Path) -> String {
    path.to_str().expect("UTF-8 temp path").to_string()
}

fn write_fixture(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes)
        .unwrap_or_else(|error| panic!("write fixture {}: {error}", path.display()));
}

fn run_openssl(args: &[&str]) {
    let output = std::process::Command::new("openssl")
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

/// Runs `openssl` and returns its stdout bytes, failing the test on error.
fn run_openssl_stdout(args: &[&str]) -> Vec<u8> {
    let output = std::process::Command::new("openssl")
        .args(args)
        .output()
        .expect("run openssl");
    assert!(
        output.status.success(),
        "openssl {args:?} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Looks up one mechanism row in a `capabilities --json` report.
fn capability_row<'a>(rows: &'a [Value], mechanism: &str) -> &'a Value {
    rows.iter()
        .find(|row| row["mechanism"] == mechanism)
        .unwrap_or_else(|| panic!("missing capabilities row for {mechanism}"))
}

fn remove_files(paths: &[&std::path::Path]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

/// Runs the CLI without `QRSIGN_PIN` in the environment, for commands that
/// should work anonymously or that must reject a missing PIN without prompting.
fn run_cli_without_pin(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_qrsign-cli"))
        .args(args)
        .env("QRSIGN_PKCS11_MODULE", common::module_path())
        .env_remove("QRSIGN_PIN")
        .output()
        .expect("run qrsign-cli without PIN")
}

fn run_cli_json_no_pin(args: &[&str]) -> Value {
    let output = run_cli_without_pin(args);
    assert!(
        output.status.success(),
        "command {args:?} without PIN failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "command {args:?} did not emit valid JSON: {error}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// Best-effort restore of the token timeout if a hardware test panics after
/// changing it. `HardwareScope::finish` verifies objects and memory, not the
/// timeout, so this guard is checked and cleared explicitly at the end of the
/// test as well.
struct TimeoutRestoreGuard {
    original_ms: u64,
    restored: bool,
}

impl TimeoutRestoreGuard {
    fn restore(&mut self) {
        if self.restored {
            return;
        }
        let original = self.original_ms.to_string();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_qrsign-cli"))
            .args([
                "token",
                "timeout",
                "set",
                "--milliseconds",
                &original,
                "--yes",
                "--json",
            ])
            .env("QRSIGN_PKCS11_MODULE", common::module_path())
            .env("QRSIGN_PIN", common::pin())
            .output();
        match output {
            Ok(output) if output.status.success() => self.restored = true,
            Ok(output) => eprintln!(
                "[hw] WARNING: could not restore token timeout: {}",
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) => eprintln!("[hw] WARNING: could not restore token timeout: {error}"),
        }
    }
}

impl Drop for TimeoutRestoreGuard {
    fn drop(&mut self) {
        if !self.restored {
            self.restore();
        }
    }
}

#[test]
fn capabilities_reports_live_three_state_matrix() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let scope = HardwareScope::begin("capabilities");

    let report = scope.run_cli_json(&["capabilities", "--json"]);
    let advertised_count = report["advertised_count"]
        .as_u64()
        .expect("advertised_count");
    assert!(advertised_count > 0, "token should advertise mechanisms");
    // 39 from the historical `pkcs11-tool -M` output plus the three
    // non-advertised HMAC mechanisms live-probed on 2026-12-26.
    assert_eq!(report["documented_count"], 42);

    let slots = scope.run_cli_json(&["slots", "--json"]);
    let live_slot = slots
        .as_array()
        .expect("slots array")
        .iter()
        .find(|slot| slot["token_present"] == true)
        .expect("slot with token");
    assert_eq!(
        live_slot["mechanisms"]
            .as_array()
            .expect("mechanisms")
            .len() as u64,
        advertised_count,
        "capabilities advertised_count must match slots mechanism count"
    );

    let rows = report["mechanisms"].as_array().expect("mechanisms rows");
    let advertised_rows = rows.iter().filter(|row| row["advertised"] == true).count();
    assert_eq!(
        advertised_rows as u64, advertised_count,
        "every advertised mechanism must appear as a row with advertised=true"
    );
    for row in rows {
        assert!(row["mechanism"].is_string());
        assert!(row["advertised"].is_boolean());
        assert!(row["tested"].is_boolean());
        assert!(row["cli_exposed"].is_boolean());
        assert!(
            matches!(
                row["test_status"].as_str(),
                Some("pass" | "fail" | "not_tested")
            ),
            "unexpected test_status in {row}"
        );
    }

    // Phase 4 catalog rows: HMAC works even for the non-advertised variants,
    // so those rows must be present and CLI-exposed; SHA-512-HMAC is withheld.
    for mechanism in ["CKM_SHA256_HMAC", "CKM_SHA384_HMAC"] {
        let row = capability_row(rows, mechanism);
        assert_eq!(row["advertised"], false, "{mechanism} is not advertised");
        assert_eq!(row["test_status"], "pass", "{mechanism}");
        assert_eq!(row["tested"], true, "{mechanism}");
        assert_eq!(row["cli_exposed"], true, "{mechanism}");
    }
    let sha1_hmac = capability_row(rows, "CKM_SHA_1_HMAC");
    assert_eq!(sha1_hmac["test_status"], "pass");
    assert_eq!(sha1_hmac["cli_exposed"], true);
    assert!(
        !rows.iter().any(|row| row["mechanism"] == "CKM_SHA512_HMAC"),
        "SHA-512-HMAC is withheld (verify is broken) and not advertised"
    );
    let sha256_digest = capability_row(rows, "CKM_SHA256");
    assert_eq!(sha256_digest["test_status"], "pass");
    assert_eq!(sha256_digest["cli_exposed"], true);
    for mechanism in ["CKM_SHA384", "CKM_SHA512"] {
        let row = capability_row(rows, mechanism);
        assert_eq!(row["test_status"], "fail", "{mechanism}");
        assert_eq!(row["cli_exposed"], false, "{mechanism}");
    }

    scope.finish();
}

#[test]
fn aes_key_lifecycle_roundtrip_and_safe_delete() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("aes_lifecycle");

    let generated = scope.run_cli_json(&[
        "keygen",
        "aes",
        "--label",
        "qrsign-hw-aes",
        "--bits",
        "256",
        "--json",
    ]);
    let id = generated["id_hex"]
        .as_str()
        .expect("generated AES id_hex")
        .to_string();
    let id_bytes = common::parse_hex_id(&id);
    scope.track(ObjectClass::SECRET_KEY, &id_bytes);

    // Dry run must list one object and delete nothing.
    let dry_run = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "secret-key",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry_run["dry_run"], true);
    assert_eq!(dry_run["objects"].as_array().expect("objects").len(), 1);
    assert_eq!(dry_run["deleted"].as_array().expect("deleted").len(), 0);

    // Round-trip through the CLI token path.
    let plaintext = b"hardware harness AES probe\x00binary";
    let plaintext_file = std::env::temp_dir().join("qrsign-hw-aes-plaintext.bin");
    std::fs::write(&plaintext_file, plaintext).expect("write plaintext fixture");
    let plaintext_path = plaintext_file.to_string_lossy().to_string();
    let encrypted = scope.run_cli_json(&[
        "encrypt",
        "--key-id",
        &id,
        "--mechanism",
        "aes-cbc-pad",
        "--message-file",
        &plaintext_path,
        "--json",
    ]);
    let ciphertext_b64 = encrypted["ciphertext_base64"]
        .as_str()
        .expect("ciphertext_base64");
    let decrypted = scope.run_cli_json(&[
        "decrypt",
        "--key-id",
        &id,
        "--mechanism",
        "aes-cbc-pad",
        "--ciphertext",
        ciphertext_b64,
        "--json",
    ]);
    let decrypted_bytes = STANDARD
        .decode(
            decrypted["plaintext_base64"]
                .as_str()
                .expect("plaintext_base64"),
        )
        .expect("decode plaintext");
    assert_eq!(decrypted_bytes, plaintext);
    let _ = std::fs::remove_file(&plaintext_file);

    // Deleting without --yes must fail and leave the object intact.
    let refused = scope.run_cli(&["object", "delete", "--id", &id, "--class", "secret-key"]);
    assert!(!refused.status.success(), "delete without --yes must fail");
    let refusal_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        refusal_stderr.contains("confirmation_required"),
        "unexpected stderr: {refusal_stderr}"
    );

    let still_there = scope.run_cli_json(&["objects", "--json"]);
    let listed_ids: Vec<&str> = still_there["secret_keys"]
        .as_array()
        .expect("secret_keys")
        .iter()
        .filter_map(|key| key["id_hex"].as_str())
        .collect();
    assert!(
        listed_ids.contains(&id.as_str()),
        "refused delete must not remove the key"
    );

    // Actual deletion.
    let deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "secret-key",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 1);

    let after = scope.run_cli_json(&["objects", "--json"]);
    let remaining_ids: Vec<&str> = after["secret_keys"]
        .as_array()
        .expect("secret_keys")
        .iter()
        .filter_map(|key| key["id_hex"].as_str())
        .collect();
    assert!(
        !remaining_ids.contains(&id.as_str()),
        "deleted AES key still listed"
    );

    scope.finish();
}

#[test]
fn rsa_keygen_sign_and_pair_delete() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("rsa_pair_lifecycle");

    let generated = scope.run_cli_json(&[
        "keygen",
        "rsa",
        "--label",
        "qrsign-hw-rsa",
        "--bits",
        "2048",
        "--json",
    ]);
    let id = generated["id_hex"]
        .as_str()
        .expect("generated RSA id_hex")
        .to_string();
    let id_bytes = common::parse_hex_id(&id);
    scope.track(ObjectClass::PUBLIC_KEY, &id_bytes);
    scope.track(ObjectClass::PRIVATE_KEY, &id_bytes);

    assert_eq!(generated["key_type"], "RSA");
    assert_eq!(generated["key_bits"], 2048);

    let signed = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-rsa-pkcs",
        "--message",
        "hardware harness RSA probe",
        "--json",
    ]);
    let signature = STANDARD
        .decode(signed["signature_base64"].as_str().expect("signature"))
        .expect("decode signature");
    assert_eq!(signature.len(), 256, "RSA-2048 signature must be 256 bytes");
    assert_eq!(signed["signature_format"], "pkcs1v15");

    // Verify the token signature with the token public key.
    let rsa_message = "hardware harness RSA probe";
    let sig_path = common::temp_path("rsa-signature.sig");
    let sig_path_s = path_string(&sig_path);
    write_fixture(&sig_path, &signature);
    let verified = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-rsa-pkcs",
        "--message",
        rsa_message,
        "--signature-file",
        &sig_path_s,
        "--json",
    ]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["signature_format"], "pkcs1v15");
    assert_eq!(verified["key_id_hex"], id.as_str());

    // Tampered message must fail. HYP2003 firmware reports a failed
    // RSA PKCS#1 v1.5 verification as CKR_GENERAL_ERROR instead of the
    // standard CKR_SIGNATURE_INVALID (live-verified 2026-12-25, also for
    // random full-length signatures); ECDSA does return CKR_SIGNATURE_INVALID.
    // Accept either diagnostic, but the command must still fail.
    let tampered_message = format!("{rsa_message} tampered");
    let tampered = scope.run_cli(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-rsa-pkcs",
        "--message",
        &tampered_message,
        "--signature-file",
        &sig_path_s,
    ]);
    assert!(!tampered.status.success());
    let tampered_stderr = String::from_utf8_lossy(&tampered.stderr);
    assert!(
        tampered_stderr.contains("signature_invalid")
            || tampered_stderr.contains("token_general_error"),
        "tampered signature was not rejected: {tampered_stderr}"
    );

    // Export the token RSA public key and verify through the external-key path.
    let exported_pem = common::temp_path("rsa-public.pem");
    let exported_pem_s = path_string(&exported_pem);
    let exported = scope.run_cli_json(&[
        "key",
        "export",
        "--id",
        &id,
        "--out",
        &exported_pem_s,
        "--json",
    ]);
    assert_eq!(exported["key_type"], "RSA");
    let external_verified = scope.run_cli_json(&[
        "verify",
        "--pubkey",
        &exported_pem_s,
        "--mechanism",
        "sha256-rsa-pkcs",
        "--message",
        rsa_message,
        "--signature-file",
        &sig_path_s,
        "--json",
    ]);
    assert_eq!(external_verified["verified"], true);
    assert_eq!(external_verified["signature_format"], "pkcs1v15");
    assert!(
        external_verified["key_source"]
            .as_str()
            .expect("key_source")
            .contains("external public key")
    );

    // ECDSA-only signature-format flags are rejected for RSA-PKCS.
    let format_rejected = scope.run_cli(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-rsa-pkcs",
        "--message",
        rsa_message,
        "--signature-file",
        &sig_path_s,
        "--signature-format",
        "der",
    ]);
    assert!(!format_rejected.status.success());
    assert!(
        String::from_utf8_lossy(&format_rejected.stderr).contains("invalid_signature_format"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&format_rejected.stderr)
    );
    remove_files(&[&sig_path, &exported_pem]);

    // Without --pair, only the selected class is planned; with --pair both halves.
    let single_plan = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "public-key",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(single_plan["objects"].as_array().expect("objects").len(), 1);

    let pair_plan = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "public-key",
        "--pair",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(pair_plan["objects"].as_array().expect("objects").len(), 2);

    let deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "public-key",
        "--pair",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 2);

    let after = scope.run_cli_json(&["objects", "--json"]);
    for section in ["public_keys", "private_keys"] {
        let still_present = after[section]
            .as_array()
            .expect(section)
            .iter()
            .any(|key| key["id_hex"].as_str() == Some(id.as_str()));
        assert!(!still_present, "{section} still contains deleted pair");
    }

    scope.finish();
}

#[test]
fn ec_keygen_sign_verify_and_pair_delete() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("ec_keygen_sign_verify");

    let generated = scope.run_cli_json(&[
        "keygen",
        "ec",
        "--label",
        "qrsign-hw-ec",
        "--curve",
        "p256",
        "--json",
    ]);
    let id = generated["id_hex"]
        .as_str()
        .expect("generated EC id_hex")
        .to_string();
    let id_bytes = common::parse_hex_id(&id);
    scope.track(ObjectClass::PUBLIC_KEY, &id_bytes);
    scope.track(ObjectClass::PRIVATE_KEY, &id_bytes);
    assert_eq!(generated["key_type"], "EC");
    assert_eq!(generated["key_bits"], 256);

    let message = "hardware harness ECDSA probe";

    // Explicit P1363 signing (64 bytes for P-256).
    let p1363_sig = common::temp_path("ec-p1363.sig");
    let p1363_sig_s = path_string(&p1363_sig);
    let signed_p1363 = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--format",
        "p1363",
        "--signature-out",
        &p1363_sig_s,
        "--json",
    ]);
    assert_eq!(signed_p1363["mechanism"], "SHA256-ECDSA");
    assert_eq!(signed_p1363["signature_format"], "p1363");
    assert_eq!(signed_p1363["signature_bytes"], 64);
    assert_eq!(
        std::fs::metadata(&p1363_sig)
            .expect("P1363 signature file")
            .len(),
        64
    );

    // Default format is P1363.
    let signed_default = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-out",
        &p1363_sig_s,
        "--json",
    ]);
    assert_eq!(signed_default["signature_format"], "p1363");
    assert_eq!(signed_default["signature_bytes"], 64);

    // Token-side verify via the token public key, default P1363 format.
    let verified = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-file",
        &p1363_sig_s,
        "--json",
    ]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["signature_format"], "p1363");
    assert_eq!(verified["signature_bytes"], 64);
    assert_eq!(verified["key_id_hex"], id.as_str());
    let key_source = verified["key_source"].as_str().expect("key_source");
    assert!(
        key_source.starts_with("token public key"),
        "unexpected key_source: {key_source}"
    );

    // DER signature conversion and verification in both directions.
    let der_sig = common::temp_path("ec-der.sig");
    let der_sig_s = path_string(&der_sig);
    let signed_der = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--format",
        "der",
        "--signature-out",
        &der_sig_s,
        "--json",
    ]);
    assert_eq!(signed_der["signature_format"], "der");
    let der_len = signed_der["signature_bytes"]
        .as_u64()
        .expect("signature_bytes");
    assert!(
        (64..=72).contains(&der_len),
        "unexpected P-256 DER signature length {der_len}"
    );
    assert_eq!(
        std::fs::metadata(&der_sig)
            .expect("DER signature file")
            .len(),
        der_len
    );
    let verified_der = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-file",
        &der_sig_s,
        "--signature-format",
        "der",
        "--json",
    ]);
    assert_eq!(verified_der["verified"], true);
    assert_eq!(verified_der["signature_format"], "der");

    // A tampered message must fail with the token's signature-invalid code.
    let tampered_message = format!("{message} tampered");
    let tampered = scope.run_cli(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        &tampered_message,
        "--signature-file",
        &p1363_sig_s,
    ]);
    assert!(!tampered.status.success());
    let tampered_stderr = String::from_utf8_lossy(&tampered.stderr);
    assert!(
        tampered_stderr.contains("signature_invalid"),
        "unexpected stderr: {tampered_stderr}"
    );
    assert!(
        tampered_stderr.contains("CKR_SIGNATURE_INVALID"),
        "unexpected stderr: {tampered_stderr}"
    );

    // Digest width mismatch is rejected locally with a clear diagnostic.
    let mismatch = scope.run_cli(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha384-ecdsa",
        "--message",
        message,
    ]);
    assert!(!mismatch.status.success());
    let mismatch_stderr = String::from_utf8_lossy(&mismatch.stderr);
    assert!(
        mismatch_stderr.contains("hash_curve_mismatch"),
        "unexpected stderr: {mismatch_stderr}"
    );
    assert!(
        mismatch_stderr.contains("48-byte digest"),
        "unexpected stderr: {mismatch_stderr}"
    );

    // Mechanism/key-type mismatch.
    let wrong_type = scope.run_cli(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-rsa-pkcs",
        "--message",
        message,
        "--signature-file",
        &p1363_sig_s,
    ]);
    assert!(!wrong_type.status.success());
    assert!(
        String::from_utf8_lossy(&wrong_type.stderr).contains("key_type_mismatch"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&wrong_type.stderr)
    );

    let deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "private-key",
        "--pair",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 2);

    remove_files(&[&p1363_sig, &der_sig]);
    scope.finish();
}

#[test]
fn verify_external_public_key_fixtures() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let scope = HardwareScope::begin("external_public_key_verify");

    let pub_pem = common::temp_path("ext-p256.pem");
    let pub_der = common::temp_path("ext-p256.der");
    let sig_p1363 = common::temp_path("ext-p1363.sig");
    let sig_der = common::temp_path("ext-der.sig");
    write_fixture(&pub_pem, EXT_P256_PUBLIC_KEY_PEM.as_bytes());
    write_fixture(
        &pub_der,
        &hex::decode(EXT_P256_PUBLIC_KEY_DER_HEX).expect("fixture DER"),
    );
    write_fixture(
        &sig_p1363,
        &hex::decode(EXT_P256_P1363_SIGNATURE_HEX).expect("fixture P1363 signature"),
    );
    write_fixture(
        &sig_der,
        &hex::decode(EXT_P256_DER_SIGNATURE_HEX).expect("fixture DER signature"),
    );
    let pub_pem_s = path_string(&pub_pem);
    let pub_der_s = path_string(&pub_der);
    let sig_p1363_s = path_string(&sig_p1363);
    let sig_der_s = path_string(&sig_der);

    // PEM external key + P1363 signature.
    let verified = scope.run_cli_json(&[
        "verify",
        "--pubkey",
        &pub_pem_s,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        EXT_VERIFY_MESSAGE,
        "--signature-file",
        &sig_p1363_s,
        "--json",
    ]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["signature_format"], "p1363");
    assert_eq!(verified["signature_bytes"], 64);
    assert_eq!(verified["key_id_hex"], Value::Null);
    let key_source = verified["key_source"].as_str().expect("key_source");
    assert!(
        key_source.contains("external public key") && key_source.contains("EC P-256"),
        "unexpected key_source: {key_source}"
    );

    // DER external key + DER signature.
    let verified_der = scope.run_cli_json(&[
        "verify",
        "--pubkey",
        &pub_der_s,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        EXT_VERIFY_MESSAGE,
        "--signature-file",
        &sig_der_s,
        "--signature-format",
        "der",
        "--json",
    ]);
    assert_eq!(verified_der["verified"], true);
    assert_eq!(verified_der["signature_format"], "der");
    assert_eq!(verified_der["signature_bytes"], 71);

    // Tampered message with the external key fails with signature_invalid.
    let tampered_message = format!("{EXT_VERIFY_MESSAGE}!");
    let tampered = scope.run_cli(&[
        "verify",
        "--pubkey",
        &pub_pem_s,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        &tampered_message,
        "--signature-file",
        &sig_p1363_s,
    ]);
    assert!(!tampered.status.success());
    let tampered_stderr = String::from_utf8_lossy(&tampered.stderr);
    assert!(
        tampered_stderr.contains("signature_invalid"),
        "unexpected stderr: {tampered_stderr}"
    );

    remove_files(&[&pub_pem, &pub_der, &sig_p1363, &sig_der]);
    scope.finish();
}

#[test]
fn ecdsa_openssl_interop_both_directions() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("ecdsa_openssl_interop");

    let generated = scope.run_cli_json(&[
        "keygen",
        "ec",
        "--label",
        "qrsign-hw-ec-interop",
        "--curve",
        "p256",
        "--json",
    ]);
    let id = generated["id_hex"]
        .as_str()
        .expect("generated EC id_hex")
        .to_string();
    let id_bytes = common::parse_hex_id(&id);
    scope.track(ObjectClass::PUBLIC_KEY, &id_bytes);
    scope.track(ObjectClass::PRIVATE_KEY, &id_bytes);

    let message = "qrsign openssl interop probe";
    let message_file = common::temp_path("interop-message.txt");
    write_fixture(&message_file, message.as_bytes());
    let message_s = path_string(&message_file);

    // Direction 1: token signs DER, OpenSSL verifies with the token public key.
    let token_sig = common::temp_path("interop-token.sig");
    let token_sig_s = path_string(&token_sig);
    let signed = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--format",
        "der",
        "--message",
        message,
        "--signature-out",
        &token_sig_s,
        "--json",
    ]);
    assert_eq!(signed["signature_format"], "der");

    let token_spki =
        common::ec_p256_spki_der(&scope.module, &scope.pin, &common::parse_hex_id(&id))
            .expect("unwrap token P-256 public point into SPKI DER");
    let token_spki_file = common::temp_path("interop-token-spki.der");
    let token_spki_s = path_string(&token_spki_file);
    write_fixture(&token_spki_file, &token_spki);

    // Also verify the same SPKI through `verify --pubkey` (external key path).
    let own_spki_verified = scope.run_cli_json(&[
        "verify",
        "--pubkey",
        &token_spki_s,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-file",
        &token_sig_s,
        "--signature-format",
        "der",
        "--json",
    ]);
    assert_eq!(own_spki_verified["verified"], true);

    run_openssl(&[
        "dgst",
        "-sha256",
        "-verify",
        &token_spki_s,
        "-keyform",
        "DER",
        "-signature",
        &token_sig_s,
        &message_s,
    ]);

    // Direction 2: OpenSSL signs, qrsign-cli verifies against the OpenSSL public key.
    let openssl_key = common::temp_path("interop-ossl-key.pem");
    let openssl_pub = common::temp_path("interop-ossl-pub.pem");
    let openssl_sig = common::temp_path("interop-ossl.sig");
    let openssl_key_s = path_string(&openssl_key);
    let openssl_pub_s = path_string(&openssl_pub);
    let openssl_sig_s = path_string(&openssl_sig);
    run_openssl(&[
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
        &openssl_key_s,
    ]);
    run_openssl(&[
        "ec",
        "-in",
        &openssl_key_s,
        "-pubout",
        "-out",
        &openssl_pub_s,
    ]);
    run_openssl(&[
        "dgst",
        "-sha256",
        "-sign",
        &openssl_key_s,
        "-out",
        &openssl_sig_s,
        &message_s,
    ]);
    let verified = scope.run_cli_json(&[
        "verify",
        "--pubkey",
        &openssl_pub_s,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-file",
        &openssl_sig_s,
        "--signature-format",
        "der",
        "--json",
    ]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["signature_format"], "der");

    let deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "private-key",
        "--pair",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 2);

    remove_files(&[
        &message_file,
        &token_sig,
        &token_spki_file,
        &openssl_key,
        &openssl_pub,
        &openssl_sig,
    ]);
    scope.finish();
}

#[test]
fn object_lifecycle_set_label_and_public_key_import() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("object_lifecycle");

    // --- EC keygen with --private-only + public export ----------------------
    let exported_pem = common::temp_path("lifecycle-ec-public.pem");
    let exported_pem_s = path_string(&exported_pem);
    let generated = scope.run_cli_json(&[
        "keygen",
        "ec",
        "--label",
        "qrsign-hw-lifecycle",
        "--curve",
        "p256",
        "--private-only",
        "--export-public",
        &exported_pem_s,
        "--json",
    ]);
    let id = generated["id_hex"]
        .as_str()
        .expect("generated EC id_hex")
        .to_string();
    let id_bytes = common::parse_hex_id(&id);
    // Track both classes: the public object is destroyed by --private-only,
    // and tracking non-existent objects is a safe no-op at cleanup.
    scope.track(ObjectClass::PUBLIC_KEY, &id_bytes);
    scope.track(ObjectClass::PRIVATE_KEY, &id_bytes);

    assert_eq!(generated["key_type"], "EC");
    assert_eq!(generated["key_bits"], 256);
    assert_eq!(
        generated["public_key"],
        Value::Null,
        "--private-only must not leave a public object"
    );
    assert!(generated["private_key"].is_object(), "private key missing");

    // The public point is captured before destruction: 65 colon-separated
    // bytes starting with the uncompressed-point marker.
    let point_hex = generated["ec_public_point_hex"]
        .as_str()
        .expect("ec_public_point_hex");
    let point_parts: Vec<&str> = point_hex.split(':').collect();
    assert_eq!(
        point_parts.len(),
        65,
        "unexpected point encoding: {point_hex}"
    );
    assert_eq!(point_parts[0], "04", "unexpected point prefix: {point_hex}");

    // The export file was written and reports back in the result.
    assert_eq!(
        generated["exported_public_key"].as_str(),
        Some(exported_pem_s.as_str())
    );
    let pem_text = std::fs::read_to_string(&exported_pem).expect("exported PEM file");
    assert!(pem_text.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert!(pem_text.ends_with("-----END PUBLIC KEY-----\n"));
    eprintln!(
        "[hw:object_lifecycle] keygen memory_warning={:?}",
        generated["memory_warning"]
    );

    // --- Sign and verify through the exported PEM ---------------------------
    let message = "hardware harness lifecycle probe";
    let sig_file = common::temp_path("lifecycle-ec.sig");
    let sig_file_s = path_string(&sig_file);
    let signed = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-out",
        &sig_file_s,
        "--json",
    ]);
    assert_eq!(signed["signature_format"], "p1363");
    assert_eq!(signed["signature_bytes"], 64);

    // verify --pubkey parses the PEM export as a session-only external key.
    let verified = scope.run_cli_json(&[
        "verify",
        "--pubkey",
        &exported_pem_s,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-file",
        &sig_file_s,
        "--json",
    ]);
    assert_eq!(verified["verified"], true);

    // --- key export fails while no public object exists ---------------------
    let export_missing = scope.run_cli(&["key", "export", "--id", &id, "--json"]);
    assert!(!export_missing.status.success());
    let export_missing_stderr = String::from_utf8_lossy(&export_missing.stderr);
    assert!(
        export_missing_stderr.contains("public_key_not_found"),
        "unexpected stderr: {export_missing_stderr}"
    );

    // --- objects --class filtering ------------------------------------------
    let public_only = scope.run_cli_json(&["objects", "--class", "public-key", "--json"]);
    assert_eq!(public_only["class_filter"], "CKO_PUBLIC_KEY");
    assert!(
        !public_only["public_keys"]
            .as_array()
            .expect("public_keys")
            .is_empty(),
        "baseline public keys should survive the filter"
    );
    assert_eq!(
        public_only["private_keys"]
            .as_array()
            .expect("private_keys")
            .len(),
        0
    );
    assert_eq!(
        public_only["certificates"]
            .as_array()
            .expect("certificates")
            .len(),
        0
    );
    assert_eq!(
        public_only["secret_keys"]
            .as_array()
            .expect("secret_keys")
            .len(),
        0
    );
    assert_eq!(
        public_only["data_objects"]
            .as_array()
            .expect("data_objects")
            .len(),
        0
    );

    let data_only = scope.run_cli_json(&["objects", "--class", "data", "--json"]);
    assert_eq!(data_only["class_filter"], "CKO_DATA");
    assert!(
        !data_only["data_objects"]
            .as_array()
            .expect("data_objects")
            .is_empty(),
        "baseline data objects (bouncer) should be listed"
    );
    assert_eq!(
        data_only["public_keys"]
            .as_array()
            .expect("public_keys")
            .len(),
        0
    );

    // --- object set-label ----------------------------------------------------
    let renamed = scope.run_cli_json(&[
        "object",
        "set-label",
        "--id",
        &id,
        "--class",
        "private-key",
        "--new-label",
        "qrsign-hw-lifecycle-renamed",
        "--json",
    ]);
    assert_eq!(renamed["object"]["class"], "CKO_PRIVATE_KEY");
    assert_eq!(renamed["object"]["label"], "qrsign-hw-lifecycle-renamed");
    assert_eq!(renamed["old_label"], "qrsign-hw-lifecycle");
    assert_eq!(renamed["new_label"], "qrsign-hw-lifecycle-renamed");

    // Rename back through the label selector.
    let renamed_back = scope.run_cli_json(&[
        "object",
        "set-label",
        "--label",
        "qrsign-hw-lifecycle-renamed",
        "--class",
        "private-key",
        "--new-label",
        "qrsign-hw-lifecycle",
        "--json",
    ]);
    assert_eq!(renamed_back["object"]["label"], "qrsign-hw-lifecycle");
    assert_eq!(renamed_back["old_label"], "qrsign-hw-lifecycle-renamed");

    // Over-length labels are rejected locally before any token call.
    let long_label = scope.run_cli(&[
        "object",
        "set-label",
        "--id",
        &id,
        "--class",
        "private-key",
        "--new-label",
        &"x".repeat(65),
    ]);
    assert!(!long_label.status.success());
    assert!(
        String::from_utf8_lossy(&long_label.stderr).contains("label_too_long"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&long_label.stderr)
    );

    // --- persistent public-key import (EC, shares the private key's CKA_ID) --
    let imported = scope.run_cli_json(&[
        "key",
        "import-public",
        "--in",
        &exported_pem_s,
        "--id",
        &id,
        "--label",
        "qrsign-hw-lifecycle-imported",
        "--json",
    ]);
    assert_eq!(imported["key_type"], "EC");
    assert_eq!(imported["persistent"], true);
    assert_eq!(imported["id_hex"], id.as_str());
    assert_eq!(imported["label"], "qrsign-hw-lifecycle-imported");

    // Verify through the imported token public key.
    let verified_imported = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-ecdsa",
        "--message",
        message,
        "--signature-file",
        &sig_file_s,
        "--json",
    ]);
    assert_eq!(verified_imported["verified"], true);

    // key export succeeds now and must reproduce the keygen export exactly.
    let reexport_pem = common::temp_path("lifecycle-ec-reexport.pem");
    let reexport_pem_s = path_string(&reexport_pem);
    let reexported = scope.run_cli_json(&[
        "key",
        "export",
        "--id",
        &id,
        "--out",
        &reexport_pem_s,
        "--json",
    ]);
    assert_eq!(reexported["key_type"], "EC");
    assert_eq!(reexported["curve"], "P-256 (prime256v1)");
    assert_eq!(reexported["key_bits"], 256);
    let reexport_text = std::fs::read_to_string(&reexport_pem).expect("re-exported PEM file");
    assert_eq!(
        reexport_text, pem_text,
        "re-imported public key must export identically to the keygen export"
    );

    // A duplicate import under the same CKA_ID is rejected.
    let duplicate = scope.run_cli(&["key", "import-public", "--in", &exported_pem_s, "--id", &id]);
    assert!(!duplicate.status.success());
    assert!(
        String::from_utf8_lossy(&duplicate.stderr).contains("object_id_exists"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&duplicate.stderr)
    );

    // The imported public object now shares the CKA_ID with the private key,
    // so an unscoped set-label must refuse to guess.
    let ambiguous = scope.run_cli(&[
        "object",
        "set-label",
        "--id",
        &id,
        "--new-label",
        "qrsign-hw-should-not-happen",
    ]);
    assert!(!ambiguous.status.success());
    assert!(
        String::from_utf8_lossy(&ambiguous.stderr).contains("object_ambiguous"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&ambiguous.stderr)
    );

    // --- RSA persistent-import round trip against a baseline key -------------
    // Baseline CKA_IDs are arbitrary bytes, so discover one dynamically.
    let inventory = scope.run_cli_json(&["objects", "--json"]);
    let rsa_id = inventory["public_keys"]
        .as_array()
        .expect("public_keys")
        .iter()
        .find(|key| key["key_type"].as_str() == Some("CKK_RSA"))
        .and_then(|key| key["id_hex"].as_str())
        .expect("baseline RSA public key")
        .to_string();

    let rsa_pem = common::temp_path("lifecycle-rsa-public.pem");
    let rsa_pem_s = path_string(&rsa_pem);
    let rsa_exported = scope.run_cli_json(&[
        "key", "export", "--id", &rsa_id, "--out", &rsa_pem_s, "--json",
    ]);
    assert_eq!(rsa_exported["key_type"], "RSA");
    assert_eq!(rsa_exported["curve"], Value::Null);

    // Re-import under a generated random CKA_ID and verify the round trip.
    let rsa_imported = scope.run_cli_json(&[
        "key",
        "import-public",
        "--in",
        &rsa_pem_s,
        "--label",
        "qrsign-hw-rsa-imported",
        "--json",
    ]);
    assert_eq!(rsa_imported["key_type"], "RSA");
    assert_eq!(rsa_imported["persistent"], true);
    let rsa_import_id = rsa_imported["id_hex"]
        .as_str()
        .expect("imported RSA id_hex")
        .to_string();
    scope.track(
        ObjectClass::PUBLIC_KEY,
        &common::parse_hex_id(&rsa_import_id),
    );

    let rsa_reexported = scope.run_cli_json(&[
        "key",
        "export",
        "--id",
        &rsa_import_id,
        "--out",
        &rsa_pem_s,
        "--json",
    ]);
    assert_eq!(rsa_reexported["key_type"], "RSA");
    assert_eq!(
        rsa_reexported["der_base64"], rsa_exported["der_base64"],
        "RSA public key export must survive the import round trip"
    );

    // Clean up the imported RSA public key explicitly; the tracked entry is
    // the Drop-path safety net.
    let rsa_deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &rsa_import_id,
        "--class",
        "public-key",
        "--yes",
        "--json",
    ]);
    assert_eq!(rsa_deleted["deleted"].as_array().expect("deleted").len(), 1);

    remove_files(&[&exported_pem, &sig_file, &reexport_pem, &rsa_pem]);
    scope.finish();
}

// ---------------------------------------------------------------------------
// Phase 4: HMAC sign/verify, token-side digest, random, AES large file.
// ---------------------------------------------------------------------------

#[test]
fn hmac_keygen_sign_verify_roundtrip() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("hmac_roundtrip");

    // Default-size key (32 bytes).
    let generated = scope.run_cli_json(&["keygen", "hmac", "--label", "qrsign-hw-hmac", "--json"]);
    let id = generated["id_hex"]
        .as_str()
        .expect("generated HMAC id_hex")
        .to_string();
    let id_bytes = common::parse_hex_id(&id);
    scope.track(ObjectClass::SECRET_KEY, &id_bytes);
    assert_eq!(generated["key_type"], "GENERIC_SECRET");
    assert_eq!(generated["key_bytes"], 32);
    assert_eq!(generated["mechanism"], "CKM_GENERIC_SECRET_KEY_GEN");

    // Explicit 64-byte key for the SHA-384 MAC.
    let generated64 = scope.run_cli_json(&[
        "keygen",
        "hmac",
        "--label",
        "qrsign-hw-hmac-64",
        "--bytes",
        "64",
        "--json",
    ]);
    let id64 = generated64["id_hex"]
        .as_str()
        .expect("generated 64-byte HMAC id_hex")
        .to_string();
    scope.track(ObjectClass::SECRET_KEY, &common::parse_hex_id(&id64));
    assert_eq!(generated64["key_bytes"], 64);

    // Key-size validation: 16..=64 bytes, rejected before any token call.
    let too_small = scope.run_cli(&["keygen", "hmac", "--bytes", "8"]);
    assert!(
        !too_small.status.success(),
        "keygen hmac --bytes 8 must fail"
    );
    let too_small_stderr = String::from_utf8_lossy(&too_small.stderr);
    assert!(
        too_small_stderr.contains("invalid_key_size"),
        "unexpected stderr: {too_small_stderr}"
    );
    let too_big = scope.run_cli(&["keygen", "hmac", "--bytes", "65"]);
    assert!(
        !too_big.status.success(),
        "keygen hmac --bytes 65 must fail"
    );
    let too_big_stderr = String::from_utf8_lossy(&too_big.stderr);
    assert!(
        too_big_stderr.contains("invalid_key_size"),
        "unexpected stderr: {too_big_stderr}"
    );

    // SHA-256-HMAC sign/verify round trip.
    let message = "qrsign hardware HMAC probe";
    let signed = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-hmac",
        "--message",
        message,
        "--json",
    ]);
    assert_eq!(signed["mechanism"], "SHA256-HMAC");
    assert_eq!(signed["signature_format"], "raw");
    let mac = STANDARD
        .decode(signed["signature_base64"].as_str().expect("signature"))
        .expect("decode MAC");
    assert_eq!(mac.len(), 32, "SHA-256 HMAC must be 32 bytes");

    let sig_path = common::temp_path("hmac-signature.sig");
    let sig_path_s = path_string(&sig_path);
    write_fixture(&sig_path, &mac);
    let verified = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-hmac",
        "--message",
        message,
        "--signature-file",
        &sig_path_s,
        "--json",
    ]);
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["signature_format"], "raw");
    assert_eq!(verified["key_id_hex"], id.as_str());

    // Tampered message must be rejected. The firmware may report the failure
    // as CKR_SIGNATURE_INVALID or CKR_GENERAL_ERROR (see the RSA note above);
    // either way the command must fail.
    let tampered_message = format!("{message} tampered");
    let tampered = scope.run_cli(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-hmac",
        "--message",
        &tampered_message,
        "--signature-file",
        &sig_path_s,
    ]);
    assert!(!tampered.status.success());
    let tampered_stderr = String::from_utf8_lossy(&tampered.stderr);
    assert!(
        tampered_stderr.contains("signature_invalid")
            || tampered_stderr.contains("token_general_error"),
        "tampered MAC was not rejected: {tampered_stderr}"
    );

    // SHA-384-HMAC with the 64-byte key.
    let signed384 = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id64,
        "--mechanism",
        "sha384-hmac",
        "--message",
        message,
        "--json",
    ]);
    let mac384 = STANDARD
        .decode(signed384["signature_base64"].as_str().expect("signature"))
        .expect("decode MAC");
    assert_eq!(mac384.len(), 48, "SHA-384 HMAC must be 48 bytes");
    let sig384_path = common::temp_path("hmac-signature-384.sig");
    let sig384_path_s = path_string(&sig384_path);
    write_fixture(&sig384_path, &mac384);
    let verified384 = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &id64,
        "--mechanism",
        "sha384-hmac",
        "--message",
        message,
        "--signature-file",
        &sig384_path_s,
        "--json",
    ]);
    assert_eq!(verified384["verified"], true);

    // SHA-1-HMAC (clearly-labeled fallback) round trip.
    let signed1 = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha1-hmac",
        "--message",
        message,
        "--json",
    ]);
    let mac1 = STANDARD
        .decode(signed1["signature_base64"].as_str().expect("signature"))
        .expect("decode MAC");
    assert_eq!(mac1.len(), 20, "SHA-1 HMAC must be 20 bytes");
    let sig1_path = common::temp_path("hmac-signature-1.sig");
    let sig1_path_s = path_string(&sig1_path);
    write_fixture(&sig1_path, &mac1);
    let verified1 = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &id,
        "--mechanism",
        "sha1-hmac",
        "--message",
        message,
        "--signature-file",
        &sig1_path_s,
        "--json",
    ]);
    assert_eq!(verified1["verified"], true);

    // --format does not apply to HMAC mechanisms.
    let format_rejected = scope.run_cli(&[
        "sign",
        "--key-id",
        &id,
        "--mechanism",
        "sha256-hmac",
        "--message",
        message,
        "--format",
        "p1363",
    ]);
    assert!(!format_rejected.status.success());
    let format_stderr = String::from_utf8_lossy(&format_rejected.stderr);
    assert!(
        format_stderr.contains("invalid_signature_format"),
        "unexpected stderr: {format_stderr}"
    );

    // HMAC verify with an external public key must be rejected.
    let pubkey_path = common::temp_path("hmac-external-pubkey.pem");
    let pubkey_path_s = path_string(&pubkey_path);
    write_fixture(&pubkey_path, EXT_P256_PUBLIC_KEY_PEM.as_bytes());
    let pubkey_rejected = scope.run_cli(&[
        "verify",
        "--pubkey",
        &pubkey_path_s,
        "--mechanism",
        "sha256-hmac",
        "--message",
        message,
        "--signature-file",
        &sig_path_s,
    ]);
    assert!(!pubkey_rejected.status.success());
    let pubkey_stderr = String::from_utf8_lossy(&pubkey_rejected.stderr);
    assert!(
        pubkey_stderr.contains("invalid_verify_key"),
        "unexpected stderr: {pubkey_stderr}"
    );

    // HMAC verify without a PIN must be rejected. The harness always sets
    // QRSIGN_PIN, so invoke the binary directly without it.
    let no_pin = std::process::Command::new(env!("CARGO_BIN_EXE_qrsign-cli"))
        .args([
            "verify",
            "--key-id",
            &id,
            "--mechanism",
            "sha256-hmac",
            "--message",
            message,
            "--signature-file",
            &sig_path_s,
        ])
        .env("QRSIGN_PKCS11_MODULE", &scope.module)
        .env_remove("QRSIGN_PIN")
        .output()
        .expect("run qrsign-cli without a PIN");
    assert!(
        !no_pin.status.success(),
        "HMAC verify without PIN must fail"
    );
    let no_pin_stderr = String::from_utf8_lossy(&no_pin.stderr);
    assert!(
        no_pin_stderr.contains("missing_pin"),
        "unexpected stderr: {no_pin_stderr}"
    );

    // Delete both keys explicitly (also exercises the safe-delete path).
    let deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "secret-key",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 1);
    let deleted64 = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id64,
        "--class",
        "secret-key",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted64["deleted"].as_array().expect("deleted").len(), 1);

    remove_files(&[&sig_path, &sig384_path, &sig1_path, &pubkey_path]);
    scope.finish();
}

#[test]
fn hmac_openssl_interop_known_value_key() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("hmac_openssl_interop");

    // The CLI ships no secret-key import command (importing key material is a
    // foot-gun), so the fixture key is provisioned directly through PKCS#11
    // with a known CKA_VALUE the test can hand to OpenSSL.
    let fixture_id = b"qrsign-hmac-interop".to_vec();
    let fixture_key: Vec<u8> = (0..32u8).collect();
    common::create_hmac_test_key(
        &scope.module,
        &scope.pin,
        &fixture_id,
        &fixture_key,
        b"qrsign-hw-hmac-fixture",
    )
    .expect("create known-value HMAC fixture key");
    scope.track(ObjectClass::SECRET_KEY, &fixture_id);
    let fixture_id_hex = hex::encode(&fixture_id);

    let message = "qrsign hmac openssl interop probe";
    let message_file = common::temp_path("hmac-interop-message.txt");
    write_fixture(&message_file, message.as_bytes());
    let message_s = path_string(&message_file);

    let key_hex = hex::encode(&fixture_key);
    let macopt = format!("hexkey:{key_hex}");

    // Direction 1: the token's SHA-256 MAC matches OpenSSL byte for byte.
    let openssl_mac = run_openssl_stdout(&[
        "dgst", "-sha256", "-mac", "HMAC", "-macopt", &macopt, "-binary", &message_s,
    ]);
    assert_eq!(openssl_mac.len(), 32);
    let signed = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &fixture_id_hex,
        "--mechanism",
        "sha256-hmac",
        "--message-file",
        &message_s,
        "--json",
    ]);
    let token_mac = STANDARD
        .decode(signed["signature_base64"].as_str().expect("signature"))
        .expect("decode MAC");
    assert_eq!(
        token_mac, openssl_mac,
        "token SHA-256 HMAC does not match OpenSSL"
    );

    // Direction 2: the token verifies an OpenSSL-produced MAC.
    let openssl_sig = common::temp_path("hmac-interop-openssl.sig");
    let openssl_sig_s = path_string(&openssl_sig);
    write_fixture(&openssl_sig, &openssl_mac);
    let verified = scope.run_cli_json(&[
        "verify",
        "--key-id",
        &fixture_id_hex,
        "--mechanism",
        "sha256-hmac",
        "--message-file",
        &message_s,
        "--signature-file",
        &openssl_sig_s,
        "--json",
    ]);
    assert_eq!(verified["verified"], true);

    // SHA-1-HMAC fallback interop.
    let openssl_mac_sha1 = run_openssl_stdout(&[
        "dgst", "-sha1", "-mac", "HMAC", "-macopt", &macopt, "-binary", &message_s,
    ]);
    assert_eq!(openssl_mac_sha1.len(), 20);
    let signed_sha1 = scope.run_cli_json(&[
        "sign",
        "--key-id",
        &fixture_id_hex,
        "--mechanism",
        "sha1-hmac",
        "--message-file",
        &message_s,
        "--json",
    ]);
    let token_mac_sha1 = STANDARD
        .decode(signed_sha1["signature_base64"].as_str().expect("signature"))
        .expect("decode MAC");
    assert_eq!(
        token_mac_sha1, openssl_mac_sha1,
        "token SHA-1 HMAC does not match OpenSSL"
    );

    // Delete the fixture key explicitly.
    let deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &fixture_id_hex,
        "--class",
        "secret-key",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 1);

    remove_files(&[&message_file, &openssl_sig]);
    scope.finish();
}

#[test]
fn digest_and_random_probes() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let scope = HardwareScope::begin("digest_random");

    // SHA-256 digest matches OpenSSL over a text message.
    let message = "qrsign hardware digest probe";
    let message_file = common::temp_path("digest-message.txt");
    write_fixture(&message_file, message.as_bytes());
    let message_s = path_string(&message_file);

    let openssl_digest = run_openssl_stdout(&["dgst", "-sha256", "-binary", &message_s]);
    let digested = scope.run_cli_json(&["digest", "--message-file", &message_s, "--json"]);
    assert_eq!(digested["mechanism"], "SHA256");
    assert_eq!(digested["algorithm"], "SHA-256");
    assert_eq!(digested["digest_bytes"], 32);
    assert_eq!(digested["input_bytes"], message.len());
    assert_eq!(
        hex::encode(&openssl_digest),
        digested["digest_hex"].as_str().expect("digest_hex"),
        "token SHA-256 digest does not match OpenSSL"
    );

    // Raw binary input (including NUL bytes) digests identically.
    let binary_file = common::temp_path("digest-binary.bin");
    let binary_data: Vec<u8> = vec![0x00, 0xff, 0x7f, 0x80, 0x0d, 0x0a, 0x00, 0x42];
    write_fixture(&binary_file, &binary_data);
    let binary_s = path_string(&binary_file);
    let openssl_binary = run_openssl_stdout(&["dgst", "-sha256", "-binary", &binary_s]);
    let digested_binary = scope.run_cli_json(&["digest", "--message-file", &binary_s, "--json"]);
    assert_eq!(
        hex::encode(&openssl_binary),
        digested_binary["digest_hex"].as_str().expect("digest_hex")
    );

    // sha384/sha512 are advertised but broken on this firmware; the CLI must
    // reject them locally with a firmware-bug hint before any token call.
    for mechanism in ["sha384", "sha512"] {
        let rejected = scope.run_cli(&[
            "digest",
            "--mechanism",
            mechanism,
            "--message",
            "must not reach the token",
        ]);
        assert!(
            !rejected.status.success(),
            "digest --mechanism {mechanism} must be rejected"
        );
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(
            stderr.contains("invalid_mechanism"),
            "unexpected stderr for {mechanism}: {stderr}"
        );
        assert!(
            stderr.contains("CKM_SHA256"),
            "expected a CKM_SHA256 fallback hint for {mechanism}: {stderr}"
        );
    }

    // Random: requested lengths, hex output shape, and distinctness.
    let rand32 = scope.run_cli_json(&["random", "--length", "32", "--json"]);
    assert_eq!(rand32["length"], 32);
    let hex32 = rand32["random_hex"].as_str().expect("random_hex");
    assert_eq!(hex32.len(), 64);
    assert!(hex32.chars().all(|c| c.is_ascii_hexdigit()));
    let rand32_again = scope.run_cli_json(&["random", "--length", "32", "--json"]);
    assert_ne!(
        rand32_again["random_hex"], hex32,
        "two C_GenerateRandom calls returned identical bytes"
    );

    let rand16 = scope.run_cli_json(&["random", "--length", "16", "--json"]);
    assert_eq!(rand16["length"], 16);
    assert_eq!(rand16["random_hex"].as_str().expect("random_hex").len(), 32);
    let rand1024 = scope.run_cli_json(&["random", "--length", "1024", "--json"]);
    assert_eq!(rand1024["length"], 1024);
    assert_eq!(
        rand1024["random_hex"].as_str().expect("random_hex").len(),
        2048
    );

    // Length validation happens before any token call.
    let zero = scope.run_cli(&["random", "--length", "0"]);
    assert!(!zero.status.success(), "random --length 0 must fail");
    let zero_stderr = String::from_utf8_lossy(&zero.stderr);
    assert!(
        zero_stderr.contains("invalid_length"),
        "unexpected stderr: {zero_stderr}"
    );
    let too_big = scope.run_cli(&["random", "--length", "1025"]);
    assert!(!too_big.status.success(), "random --length 1025 must fail");
    let too_big_stderr = String::from_utf8_lossy(&too_big.stderr);
    assert!(
        too_big_stderr.contains("invalid_length"),
        "unexpected stderr: {too_big_stderr}"
    );

    // --out writes the raw bytes to a file.
    let out_path = common::temp_path("random-bytes.bin");
    let out_path_s = path_string(&out_path);
    let rand_out =
        scope.run_cli_json(&["random", "--length", "48", "--out", &out_path_s, "--json"]);
    let out_bytes = std::fs::read(&out_path).expect("read random --out file");
    assert_eq!(out_bytes.len(), 48);
    assert_eq!(
        hex::encode(&out_bytes),
        rand_out["random_hex"].as_str().expect("random_hex")
    );

    remove_files(&[&message_file, &binary_file, &out_path]);
    scope.finish();
}

#[test]
fn aes_large_file_roundtrip() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("aes_large_file");

    let generated = scope.run_cli_json(&[
        "keygen",
        "aes",
        "--label",
        "qrsign-hw-aes-large",
        "--bits",
        "256",
        "--json",
    ]);
    let id = generated["id_hex"]
        .as_str()
        .expect("generated AES id_hex")
        .to_string();
    scope.track(ObjectClass::SECRET_KEY, &common::parse_hex_id(&id));

    // ~1 MiB of deterministic data through a single multipart update. This is
    // the ergonomics check for large payloads: if the token rejects a large
    // single update, the CLI needs client-side chunking (FeatureCompletionPlan
    // item 4.5).
    const SIZE: usize = 1024 * 1024;
    let data: Vec<u8> = (0..SIZE)
        .map(|i| ((i as u64).wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let plain_file = common::temp_path("aes-large-plain.bin");
    write_fixture(&plain_file, &data);
    let plain_s = path_string(&plain_file);
    let cipher_file = common::temp_path("aes-large-cipher.bin");
    let cipher_s = path_string(&cipher_file);

    let encrypted = scope.run_cli_json(&[
        "encrypt",
        "--key-id",
        &id,
        "--mechanism",
        "aes-cbc-pad",
        "--message-file",
        &plain_s,
        "--out",
        &cipher_s,
        "--json",
    ]);
    assert_eq!(encrypted["plaintext_bytes"], SIZE);
    // IV (16 bytes) + PKCS#7 padding (a full 16-byte block, since SIZE is a
    // block-size multiple).
    assert_eq!(encrypted["ciphertext_bytes"], SIZE + 32);
    let cipher_bytes = std::fs::read(&cipher_file).expect("read ciphertext file");
    assert_eq!(cipher_bytes.len(), SIZE + 32);

    let roundtrip_file = common::temp_path("aes-large-roundtrip.bin");
    let roundtrip_s = path_string(&roundtrip_file);
    let decrypted = scope.run_cli_json(&[
        "decrypt",
        "--key-id",
        &id,
        "--mechanism",
        "aes-cbc-pad",
        "--ciphertext-file",
        &cipher_s,
        "--out",
        &roundtrip_s,
        "--json",
    ]);
    assert_eq!(decrypted["plaintext_bytes"], SIZE);
    let roundtrip = std::fs::read(&roundtrip_file).expect("read round-tripped plaintext");
    assert_eq!(
        roundtrip, data,
        "1 MiB AES round trip did not reproduce the plaintext"
    );

    let deleted = scope.run_cli_json(&[
        "object",
        "delete",
        "--id",
        &id,
        "--class",
        "secret-key",
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 1);

    remove_files(&[&plain_file, &cipher_file, &roundtrip_file]);
    scope.finish();
}

#[test]
fn data_object_lifecycle_roundtrip_and_safe_delete() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let mut scope = HardwareScope::begin("data_object_lifecycle");

    let label = "qrsign-hw-data";
    let application = "qrsign-hw-app";
    let payload: Vec<u8> = (0..1200u32)
        .map(|index| ((index * 37 + 11) % 256) as u8)
        .collect();
    assert!(payload.contains(&0));
    assert!(payload.contains(&0xff));
    let value_file = common::temp_path("data-value.bin");
    write_fixture(&value_file, &payload);
    let value_s = path_string(&value_file);

    // --- data put: >1 KiB binary value, private by default -----------------
    let put = scope.run_cli_json(&[
        "data",
        "put",
        "--label",
        label,
        "--application",
        application,
        "--value-file",
        &value_s,
        "--json",
    ]);
    let id = put["id_hex"]
        .as_str()
        .expect("data object id_hex")
        .to_string();
    scope.track(ObjectClass::DATA, &common::parse_hex_id(&id));
    assert_eq!(put["label"], label);
    assert_eq!(put["application"], application);
    assert_eq!(put["value_bytes"].as_u64(), Some(1200));
    assert_eq!(put["private"].as_bool(), Some(true));
    assert_eq!(put["replaced_existing"].as_bool(), Some(false));
    assert_eq!(put["memory_estimate_bytes"].as_u64(), Some(2560));
    assert!(
        put["memory_warning"].as_str().is_some(),
        "a value over 1 KiB must carry a memory warning: {put}"
    );

    // Duplicate label+application without --replace is rejected.
    let duplicate = scope.run_cli(&[
        "data",
        "put",
        "--label",
        label,
        "--application",
        application,
        "--value",
        "second",
        "--json",
    ]);
    assert!(!duplicate.status.success(), "duplicate data put must fail");
    let duplicate_stderr = String::from_utf8_lossy(&duplicate.stderr);
    assert!(
        duplicate_stderr.contains("data_object_exists"),
        "unexpected stderr: {duplicate_stderr}"
    );

    // --- data get by id: binary value round-trips exactly -------------------
    let got = scope.run_cli_json(&["data", "get", "--id", &id, "--json"]);
    assert_eq!(got["value_bytes"].as_u64(), Some(1200));
    assert_eq!(
        got["value_base64"].as_str().expect("value_base64"),
        STANDARD.encode(&payload)
    );
    assert_eq!(got["label"], label);
    assert_eq!(got["application"], application);
    assert_eq!(got["private"].as_bool(), Some(true));
    assert_eq!(got["id_hex"], id);

    // Private data must not be readable without a PIN.
    let anonymous_private = run_cli_without_pin(&[
        "data",
        "get",
        "--label",
        label,
        "--application",
        application,
        "--json",
    ]);
    assert!(
        !anonymous_private.status.success(),
        "private data object must not be readable without a PIN"
    );
    let anonymous_private_stderr = String::from_utf8_lossy(&anonymous_private.stderr);
    assert!(
        anonymous_private_stderr.contains("login")
            || anonymous_private_stderr.contains("data_object_not_found"),
        "unexpected stderr: {anonymous_private_stderr}"
    );

    // --- data get by label+application with --out writes raw bytes ---------
    let out_file = common::temp_path("data-out.bin");
    let out_s = path_string(&out_file);
    scope.run_cli_json(&[
        "data",
        "get",
        "--label",
        label,
        "--application",
        application,
        "--out",
        &out_s,
        "--json",
    ]);
    assert_eq!(
        std::fs::read(&out_file).expect("read data get --out file"),
        payload
    );

    // --- data put --replace: in-place value + CKA_PRIVATE update ------------
    let replaced = scope.run_cli_json(&[
        "data",
        "put",
        "--label",
        label,
        "--application",
        application,
        "--value",
        "public-replacement",
        "--public",
        "--replace",
        "--json",
    ]);
    assert_eq!(replaced["replaced_existing"].as_bool(), Some(true));
    assert_eq!(replaced["private"].as_bool(), Some(false));
    assert_eq!(replaced["value_bytes"].as_u64(), Some(18));
    assert_eq!(replaced["id_hex"], id, "--replace must keep CKA_ID");
    assert!(replaced["memory_warning"].is_null());
    assert_eq!(replaced["memory_estimate_bytes"].as_u64(), Some(1536));

    // Public objects are readable with no PIN and no login.
    let anonymous_public = run_cli_without_pin(&["data", "get", "--id", &id, "--json"]);
    assert!(
        anonymous_public.status.success(),
        "public data object must be readable anonymously: {}",
        String::from_utf8_lossy(&anonymous_public.stderr)
    );
    let public_json: Value =
        serde_json::from_slice(&anonymous_public.stdout).expect("anonymous get JSON");
    assert_eq!(
        public_json["value_base64"],
        STANDARD.encode(b"public-replacement")
    );
    assert_eq!(public_json["private"].as_bool(), Some(false));

    // `objects --class data` lists the new object with its application.
    let objects = scope.run_cli_json(&["objects", "--class", "data", "--json"]);
    let entry = objects["data_objects"]
        .as_array()
        .expect("data_objects")
        .iter()
        .find(|entry| entry["id_hex"].as_str() == Some(id.as_str()))
        .unwrap_or_else(|| panic!("new data object not listed: {objects}"));
    assert_eq!(entry["label"], label);
    assert_eq!(entry["application"], application);
    // CKA_VALUE_LEN is not readable for CKO_DATA on this module (null), so
    // the listing reports identity only; `data get` reports the actual length.

    // --- data delete safeguards ---------------------------------------------
    let dry_run = scope.run_cli_json(&[
        "data",
        "delete",
        "--label",
        label,
        "--application",
        application,
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry_run["dry_run"].as_bool(), Some(true));
    assert_eq!(dry_run["objects"].as_array().expect("objects").len(), 1);
    assert_eq!(dry_run["objects"][0]["class"], "CKO_DATA");
    assert_eq!(dry_run["deleted"].as_array().expect("deleted").len(), 0);

    let refused = scope.run_cli(&[
        "data",
        "delete",
        "--label",
        label,
        "--application",
        application,
        "--json",
    ]);
    assert!(
        !refused.status.success(),
        "data delete without --yes must fail"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("confirmation_required"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );

    let deleted = scope.run_cli_json(&[
        "data",
        "delete",
        "--label",
        label,
        "--application",
        application,
        "--yes",
        "--json",
    ]);
    assert_eq!(deleted["dry_run"].as_bool(), Some(false));
    assert_eq!(deleted["deleted"].as_array().expect("deleted").len(), 1);
    assert_eq!(deleted["deleted"][0]["class"], "CKO_DATA");
    assert_eq!(deleted["deleted"][0]["id_hex"], id);

    let missing = scope.run_cli(&["data", "get", "--id", &id, "--json"]);
    assert!(
        !missing.status.success(),
        "deleted data object must be gone"
    );
    assert!(
        String::from_utf8_lossy(&missing.stderr).contains("data_object_not_found"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&missing.stderr)
    );

    remove_files(&[&value_file, &out_file]);
    scope.finish();
}

#[test]
fn token_vendor_aux_timeout_state_and_devinfo() {
    if !hardware_enabled() {
        eprintln!("skipping hardware test (set QRSIGN_HW_TESTS=1)");
        return;
    }
    let scope = HardwareScope::begin("token_vendor_aux");

    // --- 5.2 EP_GetDevInfo ------------------------------------------------
    // This firmware's EP_GetDevInfo is a stub that returns CKR_OK without
    // touching the DEV_INFO struct; the CLI must fail honestly instead of
    // printing fabricated zero fields.
    let devinfo = run_cli_without_pin(&["token", "devinfo", "--json"]);
    assert!(
        !devinfo.status.success(),
        "stubbed EP_GetDevInfo must not report fabricated data"
    );
    let devinfo_stderr = String::from_utf8_lossy(&devinfo.stderr);
    assert!(
        devinfo_stderr.contains("vendor_devinfo_unavailable"),
        "unexpected stderr: {devinfo_stderr}"
    );

    // --- 5.3 EP_GetTokenTimeout / EP_SetTokenTimeout ----------------------
    // Read-only get needs no login.
    let initial = run_cli_json_no_pin(&["token", "timeout", "get", "--json"]);
    let original_ms = initial["timeout_ms"].as_u64().expect("timeout_ms");
    assert_eq!(
        initial["timeout_seconds"].as_f64(),
        Some(original_ms as f64 / 1000.0)
    );
    let mut guard = TimeoutRestoreGuard {
        original_ms,
        restored: false,
    };

    let new_ms = if original_ms != 60_000 {
        60_000u64
    } else {
        120_000u64
    };
    let new_ms_s = new_ms.to_string();
    let new_seconds_s = (new_ms / 1000).to_string();

    // Without --yes the change is refused and nothing changes.
    let refused = scope.run_cli(&[
        "token",
        "timeout",
        "set",
        "--milliseconds",
        &new_ms_s,
        "--json",
    ]);
    assert!(
        !refused.status.success(),
        "timeout set without --yes must fail"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("confirmation_required"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&refused.stderr)
    );
    let still_initial = run_cli_json_no_pin(&["token", "timeout", "get", "--json"]);
    assert_eq!(still_initial["timeout_ms"].as_u64(), Some(original_ms));

    // Even with --yes the CLI requires a PIN (the vendor write itself does not).
    let no_pin = scope.run_cli(&[
        "token",
        "timeout",
        "set",
        "--milliseconds",
        &new_ms_s,
        "--yes",
        "--pin",
        "",
        "--json",
    ]);
    assert!(
        !no_pin.status.success(),
        "timeout set without PIN must fail"
    );
    assert!(
        String::from_utf8_lossy(&no_pin.stderr).contains("pin_required"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&no_pin.stderr)
    );

    // With login + --yes + --seconds the change is applied and read back.
    let changed = scope.run_cli_json(&[
        "token",
        "timeout",
        "set",
        "--seconds",
        &new_seconds_s,
        "--yes",
        "--json",
    ]);
    assert_eq!(changed["previous_timeout_ms"].as_u64(), Some(original_ms));
    assert_eq!(changed["requested_timeout_ms"].as_u64(), Some(new_ms));
    assert_eq!(changed["timeout_ms"].as_u64(), Some(new_ms));
    assert_eq!(changed["changed"].as_bool(), Some(true));
    let after_change = run_cli_json_no_pin(&["token", "timeout", "get", "--json"]);
    assert_eq!(after_change["timeout_ms"].as_u64(), Some(new_ms));

    // --- 5.4 EP_GetTokenState ---------------------------------------------
    let state = run_cli_json_no_pin(&["token", "state", "--json"]);
    assert_eq!(state["b_timeout"].as_bool(), Some(true));
    let raw_hex = state["raw_hex"].as_str().expect("raw_hex");
    let raw_len = state["raw_len"].as_u64().expect("raw_len") as usize;
    assert!(raw_len > 0, "token state buffer must not be empty: {state}");
    assert_eq!(raw_hex.len(), raw_len * 2);
    assert!(
        raw_hex
            .chars()
            .all(|character| character.is_ascii_hexdigit()),
        "raw_hex is not hex: {raw_hex}"
    );
    assert!(
        state["note"]
            .as_str()
            .unwrap_or("")
            .contains("undocumented"),
        "token state note must flag the undocumented format: {state}"
    );
    assert!(
        state["little_endian_u64"].is_number(),
        "live 8-byte token state should decode as a best-effort u64: {state}"
    );

    let state_text = run_cli_without_pin(&["token", "state"]);
    assert!(
        state_text.status.success(),
        "token state text failed: {}",
        String::from_utf8_lossy(&state_text.stderr)
    );
    let state_stdout = String::from_utf8_lossy(&state_text.stdout);
    assert!(state_stdout.contains("Raw hex:"));
    assert!(state_stdout.contains("undocumented"));

    // --- Restore the original timeout -------------------------------------
    let original_s = original_ms.to_string();
    let restored = scope.run_cli_json(&[
        "token",
        "timeout",
        "set",
        "--milliseconds",
        &original_s,
        "--yes",
        "--json",
    ]);
    assert_eq!(restored["timeout_ms"].as_u64(), Some(original_ms));
    guard.restored = true;
    let final_timeout = run_cli_json_no_pin(&["token", "timeout", "get", "--json"]);
    assert_eq!(final_timeout["timeout_ms"].as_u64(), Some(original_ms));
    drop(guard);

    scope.finish();
}

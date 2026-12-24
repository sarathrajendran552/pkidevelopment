# Plan: Enumerate AES/Secret Keys in qrsign-cli objects
## Goal
Make qrsign-cli objects list CKO_SECRET_KEY objects (including AES) with metadata only. Do not read or display CKA_VALUE, and do not add key generation/import/encryption in this scope.
## Design decisions (confirmed)
- Scope: list-only.
- Types: all secret-key types, not just AES; show CKA_KEY_TYPE and derive size from CKA_VALUE_LEN.
- Output: new Secret keys (N) section and JSON field secret_keys, using existing KeySummary shape.
## Changes
### src/token.rs
1. Add pub secret_keys: Vec<KeySummary> to ObjectList.
2. In list_objects (around lines 685–835):
- Query session.find_objects(&[Attribute::Class(ObjectClass::SECRET_KEY)]).
- Treat enumeration errors as a non-fatal warning, matching public/private-key handling.
- Summarize each handle with key_summary(session, handle, "secret_key"), collecting per-object warnings instead of aborting.
3. In key_summary (around line 1909):
- Request AttributeType::ValueLen.
- Map Attribute::ValueLen(bytes) to key_bits = Some(bytes as usize * 8); PKCS#11 defines CKA_VALUE_LEN in bytes for secret keys.
- Never request CKA_VALUE.
- Confirm whether the token returns CKA_VALUE_LEN; if the combined get_attributes call rejects it, fall back to a targeted attribute read so missing size does not fail the whole key summary.
4. Extract a small helper for byte-length-to-bits conversion and add a unit test near the existing #[cfg(test)] block at token.rs:2250.
### src/main.rs
1. In print_objects (main.rs:2015):
- Add a Secret keys ({}) section after Private keys.
- Render entries with existing print_key_summary; existing key_type_text already turns CKK_AES + bits into AES 256 bits.
- Show (none visible) when empty.
- Adjust the PIN status wording to mention secret keys alongside private keys, e.g. not supplied (private and secret keys may be hidden).
2. No JSON printer changes needed: ObjectList derives Serialize, so secret_keys appears automatically.
README.md
## Update:
- objects command description to include secret keys.
- JSON shape table for objects to mention secret_keys.
- Note that secret keys can be hidden without a PIN when CKA_PRIVATE = true, and that only metadata (CKA_TYPE, CKA_VALUE_LEN, usage/access flags) is shown.
## Verification
1. cargo fmt --check, cargo clippy, cargo test, cargo build.
2. Unit test for byte-length-to-bits conversion.
3. Hardware check:
- cargo run objects without PIN: new Secret keys section appears; private/AES keys hidden if CKA_PRIVATE.
- QRSIGN_PIN='<PIN>' cargo run objects: AES entries visible with CKA_ID, label, Type: AES 128/192/256 bits, usage/access flags.
- QRSIGN_PIN='<PIN>' cargo run objects --json: JSON contains secret_keys with the same fields as other KeySummary entries.
4. Confirm output never contains raw key bytes.
## Acceptance criteria
- AES and other secret-key objects are enumerated under CKO_SECRET_KEY.
- Human and JSON output include them without changing existing certificate/public/private-key fields.
- Missing PIN hides private secret keys but does not error.
- No secret key material is read or printed.

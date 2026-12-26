# Plan: feature-complete qrsign-cli for HYP2003 (rev. 2)

Revision 2 supersedes the original plan. Key changes: foundation work comes
first; safe object deletion moves into the foundation phase (hardware tests
need it for cleanup); AES-ECB and CKA_ID editing are dropped; ECDSA
signature-format handling and three-state capability reporting are added;
memory baselines are captured dynamically instead of hardcoded.

## Status

- [x] Phase 0 — Foundation (CKR diagnostics, shared helpers, I/O conventions,
      test harness, `capabilities`). All 4 hardware tests pass live
      (QRSIGN_HW_TESTS=1); token verified back to baseline. `object delete`
      safety implemented and live-tested. MECHANISM_CATALOG updated with
      2026-12-25 live results.
- [x] Phase 1 — ECDSA sign + verify. All hardware tests pass live
      (6/6, QRSIGN_HW_TESTS=1): EC P-256 keygen → P1363/DER sign → verify via
      key-id and `--pubkey`, tamper rejection, pair delete, and OpenSSL interop
      in both directions; token verified back to baseline. Token findings:
      `CKM_ECDSA_SHA*` SignInit fails with CKR_GENERAL_ERROR, so the CLI hashes
      locally and calls raw CKM_ECDSA; native signature format is P1363; only
      P-256 works (P-384/P-521 keygen → CKR_ARGUMENTS_BAD, imported-key
      VerifyInit → CKR_GENERAL_ERROR); C_CreateObject for EC public keys needs
      CKA_EC_POINT without the 0x04 prefix; RSA-PKCS verification failures come
      back as CKR_GENERAL_ERROR (not CKR_SIGNATURE_INVALID) on this firmware.
- [x] Phase 2 — Object lifecycle. All hardware tests pass live (7/7,
      QRSIGN_HW_TESTS=1); token verified back to baseline. New live test
      `object_lifecycle_set_label_and_public_key_import` covers: EC
      `--private-only --export-public` (point captured before destruction,
      65-byte `04:X:Y` hex), sign + `verify --pubkey` against the exported
      PEM, `key export` failing with `public_key_not_found` while no public
      object exists, `objects --class` filtering (incl. CKO_DATA listing),
      `object set-label` by `--id`/`--label` with `--class` disambiguation,
      `label_too_long` rejection, persistent `key import-public` (EC under
      the private key's CKA_ID, RSA under a generated random ID),
      byte-identical export round trip, `object_id_exists` duplicate
      rejection, and `object_ambiguous` on unscoped `set-label`. Findings:
      persistent public imports work for both EC and RSA on this firmware;
      imported objects accept `CKA_TOKEN=true` + `CKA_PRIVATE=false`;
      memory advisory never fired (free_public_memory=30720 vs ~2 KiB
      estimate), private pool still reports 0.
- [x] Phase 3 — RSA enhancements (PSS, OAEP): live-test gated, and the gate
      failed both ways — **no CLI surface ships**. The token advertises
      `CKM_SHA{256,384,512}_RSA_PKCS_PSS` and `CKM_RSA_PKCS_OAEP` in
      `C_GetMechanismList` but implements neither (live spike, 2026-12-26):
      PSS sign fails all 5 probed configs (SHA-256/384/512 + raw
      `CKM_RSA_PKCS_PSS`, salt 0/32/48/64) with `CKR_GENERAL_ERROR` at
      `C_SignInit`, and token-side verify of valid OpenSSL PSS signatures
      (salt 32 and 0, public key imported via `key import-public`) fails with
      `CKR_GENERAL_ERROR` at `C_VerifyInit`; OAEP encrypt (SHA-256, SHA-1,
      data-specified label) fails with `CKR_MECHANISM_INVALID` at
      `C_EncryptInit`, and OAEP decrypt of an OpenSSL ciphertext likewise fails
      at `C_DecryptInit`. `MECHANISM_CATALOG` entries updated to `fail` with
      dated notes; `parse_signing_mechanism`/`parse_rsa_crypt_mechanism`
      already reject PSS/OAEP names cleanly (unit test
      `crypt_mechanism_rejects_unknown_names` still correct, no change
      needed). The probe `tests/pss_oaep_spike.rs` is kept (not deleted) as a
      re-investigation tool to re-run after any firmware change; it records
      results without asserting on token behaviour. Token verified back to
      baseline after the spike. Side finding: OpenSSL 4.x `pkeyutl -sign`
      does **not** hash its input (provider requires tbslen == mdsize), so
      PSS probes must pre-hash via `openssl dgst -sha256 -binary` and pass
      `-pkeyopt digest:sha256`.
- [x] Phase 4 — Symmetric & utility crypto. All 11 hardware tests pass live
      (QRSIGN_HW_TESTS=1); token verified back to baseline after every test.
      New live tests: `hmac_keygen_sign_verify_roundtrip`,
      `hmac_openssl_interop_known_value_key`, `digest_and_random_probes`, and
      `aes_large_file_roundtrip`; the `capabilities` test now asserts the
      Phase 4 catalog rows. Findings (spike `tests/hmac_digest_spike.rs` +
      harness, 2026-12-26):
      - HMAC (4.2): `CKM_SHA256_HMAC` and `CKM_SHA384_HMAC` work although the
        module advertises only `CKM_SHA_1_HMAC`; `CKM_SHA256_HMAC`,
        `CKM_SHA384_HMAC`, and `CKM_SHA_1_HMAC` ship as `sha256-hmac`
        (primary), `sha384-hmac`, and `sha1-hmac` (labeled fallback) in
        `sign`/`verify`, backed by `keygen hmac` (`CKM_GENERIC_SECRET_KEY_GEN`,
        16–64 bytes, default 32; no secret-key import command). MACs match
        OpenSSL byte-for-byte and token-side verify accepts OpenSSL MACs.
        `CKM_SHA512_HMAC` signs correctly (matches OpenSSL) but the token's own
        `C_Verify` rejects its 64-byte MAC with `CKR_SIGNATURE_LEN_RANGE`, so
        `sha512-hmac` is rejected locally with a hint instead of shipped.
        HMAC verify requires `--pin` (secret key in a logged-in session);
        `--pubkey` is rejected (`invalid_verify_key`).
      - Digest (4.3): only `CKM_SHA256` works; `CKM_SHA384`/`CKM_SHA512` are
        advertised but `C_DigestInit` returns `CKR_GENERAL_ERROR` (rejected
        locally with a firmware-bug hint). `C_DigestInit` also requires a user
        login (`CKR_USER_NOT_LOGGED_IN` from an anonymous session), so
        `digest` requires the PIN. SHA-256 matches OpenSSL for text and binary
        input.
      - Random (4.4): `C_GenerateRandom` works without login; `random` emits
        hex or `--out` raw bytes, 1–1024 bytes (verified for 16/32/48/1024).
      - AES large-file (4.5): a 1 MiB payload round-trips byte-identical
        through a single `C_EncryptUpdate`/`C_DecryptUpdate` pair (IV prefix +
        PKCS#7 padding), so no client-side chunking was added.
      - AES-ECB (4.1) stays dropped. `MECHANISM_CATALOG` now has 42 entries
        (39 historical + 3 live-probed HMAC mechanisms);
        `CKM_GENERIC_SECRET_KEY_GEN`/`CKM_SHA256`/`CKM_SHA_1_HMAC`/
        `CKM_SHA256_HMAC`/`CKM_SHA384_HMAC` are `pass`,
        `CKM_SHA384`/`CKM_SHA512`/`CKM_SHA512_HMAC` are `fail` with dated
        notes; `DOCUMENTED_MECHANISM_COUNT` and the discrepancy note updated.
- [x] Phase 5 — Data objects & vendor aux. All 13 hardware tests pass live
      (QRSIGN_HW_TESTS=1); token verified back to baseline. New live tests:
      `data_object_lifecycle_roundtrip_and_safe_delete` and
      `token_vendor_aux_timeout_state_and_devinfo`. Findings (spike
      `tests/vendor_data_spike.rs` + disassembly, 2026-12-26):
      - Data (5.1): `data put/get/delete` shipped for persistent `CKO_DATA`
        objects. Binary values (including NUL/0xFF and >1 KiB) round-trip
        byte-exact; values >1 KiB carry a `memory_warning`; the memory estimate
        is `ceil(max(len,1)/1024)*1024 + 512` (live: 1 KiB object ≈1536 bytes)
        with a hard precheck against `free_public_memory`. In-place `--replace`
        updates `CKA_VALUE`/`CKA_LABEL`/`CKA_APPLICATION`/`CKA_PRIVATE`
        (verified public/private toggle) without changing `CKA_ID`; the module
        allows duplicate labels and duplicate `CKA_ID`s, so the CLI enforces
        `(label, application)` uniqueness client-side and rejects ambiguous
        selections. Public data (`--public`, `CKA_PRIVATE=false`) is readable
        anonymously; private data needs login. Empty values are allowed. The
        baseline data object `bouncer-storage-a` has no `CKA_ID` and
        `CKA_VALUE_LEN` is not readable for `CKO_DATA` on this module (listing
        shows `value_len: null`; `data get` reports the actual byte count).
        `data delete` requires PIN, `--dry-run`/confirmation `--yes`, and
        refuses ambiguous matches.
      - Device info (5.2): `EP_GetDevInfo` (index 9) is a **stub** on this
        firmware — it returns `CKR_OK` without writing the `AUX_DEV_INFO`
        struct (live probe: buffer unchanged except the caller-supplied
        version 1.0; disassembly shows lock-slot/set-rv-0/return). The CLI
        ships `token devinfo` as an honest failure with error code
        `vendor_devinfo_unavailable` and details, rather than reporting
        fabricated zero fields (same limitation-first precedent as
        `keygen import-private`).
      - Timeout (5.3): `EP_GetTokenTimeout` (index 6) returns `CK_ULONG`
        milliseconds (default `0`) and works without login.
        `EP_SetTokenTimeout` (index 5) takes `(slot, ms)`; the vendor function
        itself accepts writes without login (same-value probe), but the CLI
        deliberately requires a PIN-backed logged-in session and `--yes`
        confirmation. `token timeout set` takes `--seconds` or
        `--milliseconds`, reports previous/requested/actual values, and was
        live-tested `0 -> 60000 -> 0` (seconds and milliseconds paths) with
        restoration verified.
      - Token state (5.4): `EP_GetTokenState` (index 7) requires `bTimeout=true`
        (`false` -> `0x7` `vendor_arguments_bad`). A length-0 query returns
        required length `8` with `CKR_BUFFER_TOO_SMALL` (`0x150`); a buffer of
        at least 8 then returns `CKR_OK` and an 8-byte little-endian value
        (live: `02 00 00 00 00 00 00 00` = `2`, from
        `Slot::IsTokenTimeout()` per disassembly; the buffer layout itself is
        undocumented). The CLI performs the two-step query, uses an 8-byte
        buffer, and reports `raw_hex`/`raw_len`/`ascii_preview`/`utf8_text`/
        `little_endian_u64`/`note` with the interpretation clearly labeled as
        best-effort.
      - The vendor auxiliary table is version 1.0; indices 0–9 and 14–19 are
        present. Destructive/foot-gun entries (0 init-private, 8 blank, 10–13
        InterPass, 14–16 APDU, 3 wait-for-slot-event, 4 parse-combo-cert)
        remain deliberately unexposed.
- [x] Phase 6 — Docs & final sweep. Full hardware suite run:
      `QRSIGN_HW_TESTS=1 cargo test --offline --test hardware -- --nocapture
      --test-threads=1` → **13 passed, 0 failed** in 590.05s; every test logged
      `baseline verified: free_public_memory=Some(30720) objects=11` (baseline
      restored 13/13 times). Non-hardware `cargo test --offline` passes (49
      library/unit tests; hardware tests skip without `QRSIGN_HW_TESTS=1`;
      spikes pass). README updated with every command (`capabilities`, `object
      delete/set-label`, `data put/get/delete`, `key import-public`, `keygen
      aes`, `verify`, `token devinfo/timeout/state`), a generated Capabilities
      table from `qrsign-cli capabilities --json` (23 advertised live / 42
      documented historically / 21 advertised-and-tested / 17 CLI-exposed),
      expanded error-code list, vendor-extension notes, and stale statements
      removed (no-object-delete and no-timeouts). `docs/pki-summary.md` §12
      updated with all Phase 5 findings and §11 item 8 marked implemented.
      `--json` consistency verified across read-only commands (`devices`,
      `info`, `slots`, `capabilities`, `objects`, `cert list`, `curves`,
      `token timeout get`, `token state`, `pin info`, `objects --class data`)
      and the JSON error shape (`token devinfo --json` →
      `{ok:false, code:"vendor_devinfo_unavailable", ...}`). Binary help
      (`about`/`long_about`/`AFTER_HELP`) refreshed for the new commands; no
      functional code changed after the hardware sweep.

## Guiding rules

- Ship only what's live-tested. Every command gets a HYP2003 test run; each
  hardware test captures token inventory + free memory **before**, cleans up
  created objects **even on failure**, and verifies inventory + memory back to
  the captured baseline **after**. Baselines are dynamic (the 2026-12-24
  snapshot shows freePublicMemory=31744; older plans hardcoded 30720).
- Exclude the foot-guns: EP_INIT_TOKEN_PRIVATE (0), EP_BLANK_TOKEN (8), raw
  APDU passthrough (14-16), InterPass (10-13), EP_WAITFORSLOTEVENT (3),
  EP_PARSE_COMBO_CERT (4). The repo history (damaged vendor filesystem,
  recover-lowlevel.py) justifies this.
- No new crates — keep --offline builds working. All EC work uses token-side
  CKM_ECDSA/C_Verify. Private key material never leaves the token.
- Private keys never exported as a workaround; verification uses public keys.
- Security posture over mechanism count: 15 reliable commands beat 23
  questionable ones.

## Phase 0 — Foundation (before any new crypto commands)

| # | Item | Notes |
|---|------|-------|
| 0.1 | CKR -> diagnostic mapping | Extend `error.rs`; table for CKR_PIN_INCORRECT, CKR_USER_NOT_LOGGED_IN, CKR_OBJECT_HANDLE_INVALID, CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CKR_DEVICE_ERROR, etc. Always preserve the original hex return code in output. |
| 0.2 | Shared token helpers | In `token.rs`: find-object by id/label/class with explicit ambiguity errors, login wrapper, memory-snapshot helper (inventory + free memory). |
| 0.3 | I/O conventions | Keep existing `--message-file`/`--out` naming; stdin (`-`) support where missing; `--json` on every new command. |
| 0.4 | Test harness | Unit tests (param encoding, signature-format conversion, error mapping — no token). Hardware tests gated behind an env flag; pre/post inventory + memory verification; cleanup on failure. |
| 0.5 | `capabilities` command | Live-enumerate slot mechanisms; three independent states per mechanism: **advertised / tested / CLI-exposed**. Reconciles the 39-vs-23 mechanism-count discrepancy honestly. |

## Phase 1 — ECDSA + verification (biggest functional gap)

| # | Feature | Mechanism / API | Notes |
|---|---------|-----------------|-------|
| 1.1 | ECDSA signing | CKM_ECDSA_SHA{256,384,512} | Extend SignMechanism; `--key-id` must accept EC keys. Raw CKM_ECDSA stays internal (caller-must-prehash misuse risk). |
| 1.2 | `verify` command | C_Verify | Two modes: `--key-id` (token-side, public key on token) and `--pubkey FILE` (loaded as a **session object only**, never persisted). Covers RSA-PKCS + ECDSA. |
| 1.3 | Signature format | P1363 vs DER | Live-test what the token returns; default accordingly; `--format p1363\|der` conversion both ways; OpenSSL interop tests in both directions. Document the format. |

## Phase 2 — Object lifecycle

| # | Feature | API | Guardrails |
|---|---------|-----|------------|
| 2.1 | `object delete` | C_DestroyObject | Lists all matching objects first; `--class` required to disambiguate; `--dry-run`; `--yes` confirmation showing exact objects; login required; pair-delete only via explicit opt-in flag; certificates never deleted unless individually named. |
| 2.2 | `object set-label` | C_SetAttributeValue | Label only. CKA_ID editing dropped (breaks key<->cert pairing; revisit separately with collision detection if ever). |
| 2.3 | Memory reporting | C_GetTokenInfo | total/free public **and** private memory in info/slots. Note: private pool is always 0 on this token (shared pool, verified 2026-12-24) — expose but document. Keygen warns when free memory < estimated cost. |
| 2.4 | `keygen ec --private-only --export-public FILE` | CKM_EC_KEY_PAIR_GEN | Writes SPKI DER/PEM; only way to recover the public half since it isn't persisted otherwise. |
| 2.5 | `key import-public` | C_CreateObject | CKA_EC_POINT / RSA modulus+exponent. Completes private-only workflow so verify --key-id works. Costs an extra public slot (~1 KiB). |
| 2.6 | `objects --class` filter | C_GetAttributeValue | Include CKO_DATA / secret keys currently hidden. |

## Phase 3 — RSA enhancements (live-test gated)

| # | Feature | Mechanism | Notes |
|---|---------|-----------|-------|
| 3.1 | RSA-PSS signing | CKM_SHA{256,384,512}_RSA_PKCS_PSS | Optional `--salt-len`. **Outcome: not shipped** — advertised but unimplemented (see Status). |
| 3.2 | RSA-OAEP | CKM_RSA_PKCS_OAEP | Explicit param struct: hash, MGF, MGF1 hash, source/source data (with sane defaults). Ship only if encrypt+decrypt+OpenSSL interop all pass live; otherwise document as unsupported. README says RSA-PKCS *decryption* is broken on this module; OAEP may be the working path — test first. **Outcome: not shipped** — advertised but unimplemented (`CKR_MECHANISM_INVALID` at EncryptInit/DecryptInit); documented as unsupported. |

## Phase 4 — Symmetric & utility crypto

| # | Feature | Mechanism | Notes |
|---|---------|-----------|-------|
| 4.1 | ~~AES-ECB~~ | CKM_AES_ECB | **Dropped.** No semantic security, no use case here. Not exposed, not documented as an option. |
| 4.2 | HMAC | CKM_SHA256_HMAC | Spike first: can we create/import a token-persistent secret key the module accepts for HMAC? If yes, ship sign/verify with SHA-256; SHA-1 only as fallback and clearly labeled. If blocked, drop and document. **Outcome: shipped** — `keygen hmac` (CKM_GENERIC_SECRET_KEY_GEN, 16–64 bytes) + `sign`/`verify` with `sha256-hmac` (primary), `sha384-hmac`, `sha1-hmac` (fallback). `CKM_SHA256_HMAC`/`CKM_SHA384_HMAC` work despite not being advertised. `sha512-hmac` withheld: signing works but the token's own C_Verify rejects its 64-byte MAC (`CKR_SIGNATURE_LEN_RANGE`). |
| 4.3 | Token-side digest | CKM_SHA{256,384,512} via C_Digest | Trivial. **Outcome: `sha256` only** — SHA384/SHA512 advertise but `C_DigestInit` fails with `CKR_GENERAL_ERROR` (rejected locally with a hint). `C_DigestInit` also requires a user login (`CKR_USER_NOT_LOGGED_IN` anonymously), so `digest` requires the PIN. |
| 4.4 | Random | C_GenerateRandom | Trivial; useful for test vectors. **Outcome: shipped** — `random` 1–1024 bytes, hex / `--out` / `--json`; works without login. |
| 4.5 | AES large-file streaming | C_EncryptUpdate/C_DecryptUpdate | Multipart path already exists (`tests/aes_multipart.rs`); verify/finish large-file ergonomics only. **Outcome: verified** — 1 MiB plaintext round-trips byte-identical through a single update pair (IV prefix + PKCS#7); no client-side chunking needed. |

## Phase 5 — Data objects & vendor aux

| # | Feature | API | Notes |
|---|---------|-----|-------|
| 5.1 | `data put/get/delete` | CKO_DATA + CKA_VALUE | Behavior already proven (binary round-trip, in-place update, replug persistence, clean delete). Free-memory precheck; warn >1 KiB (coarse 1 KiB accounting, ~1.5 KiB actual per object). **Outcome: shipped** — `data put` (private by default, `--public`, `--replace`, optional `--application`, stdin/file/text values), `data get` (optional PIN for public data, `--out` raw or base64 stdout), `data delete` (`--dry-run`, `--yes`). Enforces `(label, application)` uniqueness client-side because the module allows duplicates; in-place replace keeps `CKA_ID` and updates `CKA_PRIVATE` too. `CKO_DATA` `CKA_VALUE_LEN` is unreadable on this module. |
| 5.2 | `token devinfo` | EP_GET_DEV_INFO (9) | Read-only; ATR, hw version, serial, total user space. **Outcome: honest limitation** — `EP_GetDevInfo` is a stub on this firmware (returns `CKR_OK`, never fills `AUX_DEV_INFO`); `token devinfo` reports `vendor_devinfo_unavailable` instead of fabricating zeros. |
| 5.3 | `token timeout get/set` | EP_GET_TOKEN_TIMEOUT (6) / EP_SET_TOKEN_TIMEOUT (5) | Set requires login + confirmation. **Outcome: shipped** — get is read-only/no-login; set takes `--seconds` or `--milliseconds`, requires user PIN login + `--yes` (stricter than the vendor function, which writes without login). |
| 5.4 | `token state` | EP_GET_TOKEN_STATE (7) | Read-only; buffer format undocumented -> raw hex + any decodable bytes, clearly labeled. **Outcome: shipped** — two-step `ulStatLen` query yields 8 bytes of little-endian state; JSON/text report raw hex plus clearly labeled best-effort preview/ASCII/u64 interpretations. `bTimeout` must be `true`. |

## Phase 6 — Docs & final sweep

- README: command reference + generated capabilities table (from the
  `capabilities` command, not hand-written).
- `--json` consistency pass across all commands.
- Final hardware test sweep: inventory + memory verified back to captured
  baseline.
- Update docs/pki-summary.md with any new findings.

## Suggested implementation order

1. Phase 0 (foundation incl. safe delete + capabilities)
2. Phase 1 (ECDSA sign + verify)
3. Phase 2 (lifecycle productization)
4. Phase 3 (PSS, OAEP — live confirmation first)
5. Phase 4 (HMAC spike, digest, random)
6. Phase 5 (data objects, vendor aux)
7. Phase 6 (docs, final sweep)

## Resolved open questions (from rev. 1)

1. Verify scope: **both** modes — token-side `--key-id` first, then
   `--pubkey FILE` session object (never persisted).
2. OAEP: live-test during implementation; ship only if it works end-to-end.
3. ECDSA: expose SHA variants only; raw CKM_ECDSA stays internal.
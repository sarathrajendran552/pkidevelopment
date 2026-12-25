# Plan: feature-complete qrsign-cli for HYP2003
## Guiding rules
- Ship only what's live-tested. Every command gets a HYP2003 test run with baseline restore afterwards (delete all created objects, verify memory back to freePublicMemory=30720).
- Exclude the foot-guns: EP_INIT_TOKEN_PRIVATE (0), EP_BLANK_TOKEN (8), raw APDU passthrough (14–16), InterPass (10–13). The repo history (damaged vendor filesystem, recover-lowlevel.py) justifies this.
- No new crates — keep --offline builds working. All EC work uses token-side CKM_ECDSA/C_Verify.
## Phase A — Signature & verification completeness
#	Feature	Mechanism / API	Notes
A1	ECDSA signing	CKM_ECDSA_SHA256/384/512 (+ raw CKM_ECDSA)	Extends SignMechanism enum; key selection by --key-id must accept EC keys
A2	RSA-PSS signing	CKM_SHA{256,384,512}_RSA_PKCS_PSS	Optional --salt-len flag
A3	New verify command	C_Verify (token-side), RSA-PKCS/PSS + ECDSA	Verifies against token public key by --key-id, or --pubkey FILE (loaded into a session object)
A4	RSA-OAEP encrypt/decrypt	CKM_RSA_PKCS_OAEP	Live-test first — README says RSA-PKCS decryption is broken on this module; OAEP may be the working path. Needs hash param struct
## Phase B — Object lifecycle
#	Feature	API	Guardrails
B1	object delete	C_DestroyObject	Requires explicit --id/--label (no wildcards), --yes confirmation, login, refuses cert/label-less ambiguity; deletes the private+public pair together when both share an ID
B2	object set-label	C_SetAttributeValue (exported ✓)	Label and CKA_ID only
B3	Memory/quota reporting	C_GetTokenInfo fields	Show totalPublicMemory/freePublicMemory in info/slots; warn in keygen when free memory < key cost
B4	keygen ec --private-only + --export-public FILE	as tested manually today	Writes SPKI DER/PEM; the only way to recover the public half since it's not persisted otherwise
B5	key import-public	C_CreateObject (CKA_EC_POINT / RSA mod-exp)	Completes the private-only workflow: import the public half so A3's verify works. Note: costs an extra public slot (1 KiB)
B6	objects --all	already lists; add --class filter	Include CKO_DATA/secret keys currently hidden
## Phase C — Symmetric & utility crypto
#	Feature	Mechanism	Notes
C1	AES-ECB encrypt/decrypt	CKM_AES_ECB	Advertised; low practical value but free to add
C2	Multi-part AES	C_EncryptUpdate/C_DecryptUpdate	For files > single APDU chunk; --message-file/--out-file streaming
C3	Token-side hash	CKM_SHA{256,384,512} via C_Digest*	Trivial
C4	hmac	CKM_SHA_1_HMAC	Gate on live test — needs an importable/storable secret key; firmware may reject CKA_TOKEN secrets of class HMAC. If blocked, document and drop
C5	random	C_GenerateRandom	Trivial, nice for test vectors
## Phase D — Data objects
#	Feature	Notes
D1	data put/get/delete	CKO_DATA blobs with --label; pki-summary proved 4×1 KiB works. Size cap check against free memory; warn >1 KiB
Phase E — Safe vendor aux functions
#	Feature	Index	Safety
E1	token devinfo	EP_GET_DEV_INFO (9)	Read-only; well-defined struct (ATR, hw version, serial, total user space). Best value/effort ratio
E2	token timeout get/set	EP_GET_TOKEN_TIMEOUT (6) / EP_SET_TOKEN_TIMEOUT (5)	Set requires login + confirmation; simple scalar
E3	token state	EP_GET_TOKEN_STATE (7)	Read-only, but the state buffer format is undocumented → print raw hex + any decodable bytes; label clearly as raw
—	Skip	EP_WAITFORSLOTEVENT (3), EP_PARSE_COMBO_CERT (4)	Slot-event waiting duplicates devices; PKCS#12 parsing duplicates OpenSSL and needlessly materializes private keys in host memory
Phase F — Cross-cutting
- JSON output (--json) for every new command, consistent with existing shape.
- README: command overview + per-command details + a "capabilities vs mechanisms" table showing 1:1 coverage of the 23 advertised mechanisms.
- qrsign-cli capabilities (bonus): live-enumerate slot mechanisms and map each to the CLI command that implements it — self-documenting proof of "everything the dongle can do."
- Test harness: extend /tmp/opencode/ec_p256_test.py patterns into a repeatable per-feature smoke-test script; baseline snapshot/restore check at the end of each phase.
Suggested order of implementation
1. A1+A3 (ECDSA sign + verify) — biggest functional gap
2. B1 (object delete) — removes the need for the Python harness
3. B3+B4+B5 (memory reporting, private-only EC, public import) — the workflow we validated manually this session, productized
4. A2+A4 (PSS, OAEP) — needs live confirmation OAEP works
5. E1–E3 (aux functions) — small, well-documented
6. C1–C5, D1 — completeness
7. F — README, capabilities command, final test sweep
## Open questions for you
1. Verify scope: token-side C_Verify only, or also --pubkey FILE (requires B5's session-object import)? Token-only is simpler and needs no new deps; I recommend token-only first, file-based later.
2. OAEP: OK if I live-test CKM_RSA_PKCS_OAEP encryption during implementation? If it fails like RSA-PKCS decryption reportedly does, we document it as unsupported rather than ship a broken flag.
3. sign message input: ECDSA signatures over long messages — hash on token (CKM_ECDSA_SHA256 handles it) vs raw CKM_ECDSA (caller must pre-hash, ≤ curve size). I'd expose the SHA* variants only and skip raw CKM_ECDSA to avoid misuse. Agree?

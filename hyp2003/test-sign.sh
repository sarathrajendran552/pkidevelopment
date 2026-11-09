#!/usr/bin/env bash
# End-to-end sign + verify test for the HYP2003 token.
# Prompts for the token PIN; or set TOKEN_PIN in the environment.
#
# NOTE: every wrong PIN consumes one retry. Do not loop on this script.
set -euo pipefail

MOD="${MOD:-/usr/lib/libcastle_v2.so.1.0.0}"
# Signing key/certificate ID on this token. Override with ID=... if a different
# token or key is used.
ID="${ID:-01}"

if [ -z "${TOKEN_PIN:-}" ]; then
  read -r -s -p "Token PIN: " TOKEN_PIN
  echo
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

printf 'hyp2003 signing test %s\n' "$(date -Is)" > "$tmp/msg.txt"

# Public key from the leaf certificate (no login needed).
pkcs11-tool --module "$MOD" --read-object --type cert --id "$ID" \
  --output-file "$tmp/cert.der" >/dev/null
openssl x509 -inform DER -in "$tmp/cert.der" -pubkey -noout > "$tmp/pub.pem"

# Single signing attempt: never retry automatically on a wrong PIN.
pkcs11-tool --module "$MOD" --login --pin "$TOKEN_PIN" \
  --sign --mechanism SHA256-RSA-PKCS --id "$ID" \
  --input-file "$tmp/msg.txt" --output-file "$tmp/sig.bin"

openssl dgst -sha256 -verify "$tmp/pub.pem" -signature "$tmp/sig.bin" "$tmp/msg.txt"

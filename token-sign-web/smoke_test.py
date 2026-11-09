#!/usr/bin/env python3
"""End-to-end smoke test for the running token-signing demo.

Start the server first:

    uv run python app.py

Then run this in another terminal:

    uv run python smoke_test.py

It prompts for the token PIN, sends a test statement to /api/sign, and
independently verifies the returned signature with the returned certificate.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import sys
import urllib.error
import urllib.request

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Server base URL.")
    parser.add_argument("--pin", default=None, help="Token PIN (prompted if omitted).")
    parser.add_argument(
        "--statement",
        default="Smoke test: this statement was signed by the token.",
        help="Statement to sign (maximum 200 characters).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if len(args.statement) > 200:
        print("Statement must be at most 200 characters.", file=sys.stderr)
        return 2
    pin = args.pin if args.pin is not None else getpass.getpass("Token PIN: ")

    payload = json.dumps({"statement": args.statement, "pin": pin}).encode("utf-8")
    request = urllib.request.Request(
        args.url.rstrip("/") + "/api/sign",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        print(f"HTTP {exc.code}: {body}", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001
        print(f"Request failed: {exc}", file=sys.stderr)
        return 1

    if not result.get("ok"):
        print(f"Signing failed: {result.get('error')}", file=sys.stderr)
        return 1

    try:
        signature = base64.b64decode(result["signature_base64"], validate=True)
        certificate = x509.load_pem_x509_certificate(
            result["certificate"]["pem"].encode("ascii")
        )
        certificate.public_key().verify(
            signature,
            args.statement.encode("utf-8"),
            padding.PKCS1v15(),
            hashes.SHA256(),
        )
    except (KeyError, ValueError, InvalidSignature) as exc:
        print(f"Signature verification failed: {exc}", file=sys.stderr)
        return 1

    print("Signature verified OK")
    print(f"  Subject:     {result['certificate']['subject']}")
    print(f"  Fingerprint: {result['certificate']['sha256_fingerprint']}")
    print(f"  SHA-256:     {result['statement_sha256']}")
    print(f"  Bytes:       {result['signature_bytes']}")
    print(f"  Elapsed:     {result['elapsed_ms']} ms")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

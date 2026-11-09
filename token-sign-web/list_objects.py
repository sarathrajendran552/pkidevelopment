#!/usr/bin/env python3
"""List certificate and key objects on the PKCS#11 token.

Run with uv:

    uv run python list_objects.py

The private-key entries require the user PIN.  If --pin is omitted, the script
prompts for it on a terminal.  Press Enter without a PIN to list public objects
only.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

import pkcs11
from pkcs11 import Attribute, ObjectClass
from pkcs11 import exceptions as p11_errors

from app import format_hex_id, resolve_module


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--module", default=None, help="PKCS#11 module path.")
    parser.add_argument("--token-label", default="HYP2003", help="Token label.")
    parser.add_argument("--pin", default=None, help="Token user PIN.")
    return parser.parse_args()


def object_id(obj) -> str:
    try:
        value = obj[Attribute.ID]
    except Exception:  # noqa: BLE001 - some objects have no CKA_ID
        return "(no id)"
    return format_hex_id(bytes(value))


def object_label(obj) -> str:
    try:
        return obj.label or "(no label)"
    except Exception:  # noqa: BLE001 - some objects have no CKA_LABEL
        return "(no label)"


def main() -> int:
    args = parse_args()
    pin = args.pin if args.pin is not None else os.environ.get("TOKEN_PIN")
    if pin is None and sys.stdin.isatty():
        pin = getpass.getpass("Token PIN (blank to list public objects only): ")

    module = resolve_module(args.module)
    print(f"Module: {module}")
    try:
        lib = pkcs11.lib(str(module))
        token = lib.get_token(token_label=args.token_label)
    except Exception as exc:  # noqa: BLE001
        print(f"Could not open token {args.token_label!r}: {exc}", file=sys.stderr)
        return 1

    print(f"Token:  {args.token_label}")

    try:
        with token.open(user_pin=pin or None) as session:
            for object_class, title in (
                (ObjectClass.CERTIFICATE, "certificates"),
                (ObjectClass.PUBLIC_KEY, "public keys"),
                (ObjectClass.PRIVATE_KEY, "private keys"),
            ):
                print(f"\n{title}:")
                try:
                    objects = list(session.get_objects({Attribute.CLASS: object_class}))
                except p11_errors.UserNotLoggedIn:
                    print("  (login required; rerun with a PIN to list these)")
                    continue
                except Exception as exc:  # noqa: BLE001
                    print(f"  (could not list: {exc.__class__.__name__})")
                    continue

                if not objects:
                    print("  (none)")
                    continue
                for obj in objects:
                    print(f"  id={object_id(obj)}  label={object_label(obj)!r}")
    except p11_errors.PinIncorrect:
        print("Incorrect token PIN.", file=sys.stderr)
        return 2
    except p11_errors.PinLocked:
        print("The token PIN is locked.", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        print(f"Token error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

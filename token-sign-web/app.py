#!/usr/bin/env python3
"""Local web demo for signing a short statement with a PKCS#11 token key.

The private key stays on the token.  The server talks to the vendor PKCS#11
module directly through python-pkcs11, and uses cryptography for certificate
parsing and local signature verification.

Run it with uv:

    uv sync
    uv run python app.py
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import mimetypes
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

try:
    import pkcs11
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.serialization import Encoding
    from pkcs11 import Attribute, Mechanism, ObjectClass
    from pkcs11 import exceptions as p11_errors
except ImportError as exc:  # pragma: no cover - only hit before `uv sync`
    raise SystemExit(
        "Missing Python dependencies. Run `uv sync` in this directory, "
        "then start with `uv run python app.py`."
    ) from exc

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
VENDOR_MODULE = BASE_DIR / "vendor" / "libcastle_v2.so.1.0.0"

MAX_STATEMENT_CHARS = 200
MAX_BODY_BYTES = 16 * 1024
DEFAULT_TOKEN_LABEL = "HYP2003"
MECHANISM_NAME = "SHA256-RSA-PKCS"

# The certificate and private key currently matched on the local test token.
DEFAULT_KEY_ID = "01"


class SignError(Exception):
    """An error that can safely be shown to the browser."""

    def __init__(self, message: str, status: int = HTTPStatus.BAD_REQUEST):
        super().__init__(message)
        self.message = message
        self.status = int(status)


@dataclass(frozen=True)
class Settings:
    module: Path
    token_label: str
    key_id: bytes
    cert_id: bytes
    host: str
    port: int
    max_statement_chars: int = MAX_STATEMENT_CHARS


@dataclass(frozen=True)
class CertMaterial:
    der: bytes
    pem: str
    subject: str
    issuer: str
    serial: str
    not_before: str
    not_after: str
    fingerprint: str
    public_key: object

    @classmethod
    def from_der(cls, der: bytes) -> "CertMaterial":
        cert = x509.load_der_x509_certificate(der)
        public_key = cert.public_key()
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise SignError("The certificate public key is not RSA.", 500)

        # cryptography 42+ has timezone-aware properties.  Keep the older
        # names as a fallback so this also works with slightly older versions.
        not_before = getattr(cert, "not_valid_before_utc", None)
        not_after = getattr(cert, "not_valid_after_utc", None)
        if not_before is None:
            not_before = cert.not_valid_before
        if not_after is None:
            not_after = cert.not_valid_after

        fingerprint = ":".join(
            f"{byte:02X}" for byte in cert.fingerprint(hashes.SHA256())
        )
        return cls(
            der=der,
            pem=cert.public_bytes(Encoding.PEM).decode("ascii"),
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            serial=format(cert.serial_number, "X"),
            not_before=not_before.isoformat(),
            not_after=not_after.isoformat(),
            fingerprint=fingerprint,
            public_key=public_key,
        )


def parse_hex_id(value: str) -> bytes:
    cleaned = (
        value.strip()
        .replace(":", "")
        .replace(" ", "")
        .replace("-", "")
        .replace("_", "")
    )
    if not cleaned or len(cleaned) % 2:
        raise SystemExit(f"Invalid object ID (expected hex bytes): {value!r}")
    try:
        return bytes.fromhex(cleaned)
    except ValueError as exc:
        raise SystemExit(f"Invalid object ID (expected hex bytes): {value!r}") from exc


def format_hex_id(value: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in value)


def resolve_module(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if not path.is_file():
            raise SystemExit(f"PKCS#11 module not found: {path}")
        return path.resolve()

    candidates = [
        VENDOR_MODULE,
        Path("/usr/lib/libcastle_v2.so.1.0.0"),
        BASE_DIR.parent / "hyp2003" / "libcastle_v2.so.1.0.0",
    ]
    for path in candidates:
        if path.is_file():
            return path.resolve()
    raise SystemExit(
        "Could not find libcastle_v2.so.1.0.0. "
        "Put it in vendor/ or pass --module /path/to/libcastle_v2.so.1.0.0."
    )


def friendly_pkcs11_error(exc: BaseException) -> tuple[str, int]:
    if isinstance(exc, p11_errors.PinIncorrect):
        return (
            "Incorrect token PIN. Be careful: repeated wrong PIN attempts can "
            "lock the token.",
            HTTPStatus.UNAUTHORIZED,
        )
    if isinstance(exc, p11_errors.PinLocked):
        return (
            "The token PIN is locked. Use the vendor tool or PUK to unlock it.",
            HTTPStatus.LOCKED,
        )
    if isinstance(exc, p11_errors.PinExpired):
        return "The token PIN has expired. Change it with the vendor tool.", HTTPStatus.FORBIDDEN
    if isinstance(exc, p11_errors.UserNotLoggedIn):
        return "The token did not accept the login. Check the PIN.", HTTPStatus.UNAUTHORIZED
    if isinstance(exc, (p11_errors.NoSuchToken, p11_errors.TokenNotPresent, p11_errors.DeviceRemoved)):
        return "The token is not present. Connect it and try again.", HTTPStatus.SERVICE_UNAVAILABLE
    if isinstance(
        exc,
        (
            p11_errors.NoSuchKey,
            p11_errors.ObjectHandleInvalid,
            p11_errors.KeyHandleInvalid,
        ),
    ):
        return (
            "The configured key or certificate was not found on the token. "
            "Check --key-id and --cert-id.",
            HTTPStatus.BAD_GATEWAY,
        )
    if isinstance(exc, (p11_errors.MechanismInvalid, p11_errors.FunctionNotSupported)):
        return (
            "The token or module does not support the requested signing mechanism.",
            HTTPStatus.BAD_GATEWAY,
        )
    if isinstance(exc, (p11_errors.DeviceError, p11_errors.GeneralError)):
        return "The token reported a device or general error.", HTTPStatus.BAD_GATEWAY
    if isinstance(exc, p11_errors.PKCS11Error):
        return f"Token operation failed: {exc.__class__.__name__}.", HTTPStatus.BAD_GATEWAY
    return f"Token operation failed: {exc.__class__.__name__}.", HTTPStatus.BAD_GATEWAY


class TokenManager:
    """Owns the PKCS#11 library, token handle, and cached public certificate."""

    def __init__(self, settings: Settings):
        self.settings = settings
        self._lock = threading.Lock()
        self._token = None
        self._cert_cache: CertMaterial | None = None
        try:
            self._lib = pkcs11.lib(str(settings.module))
        except Exception as exc:  # noqa: BLE001 - report module load failures
            raise SignError(
                f"Could not load PKCS#11 module {settings.module}: {exc}",
                HTTPStatus.INTERNAL_SERVER_ERROR,
            ) from exc

    def _get_token_locked(self):
        if self._token is None:
            try:
                self._token = self._lib.get_token(token_label=self.settings.token_label)
            except Exception as exc:  # noqa: BLE001 - map PKCS#11 failures
                message, status = friendly_pkcs11_error(exc)
                raise SignError(
                    f"Could not select token {self.settings.token_label!r}: {message}",
                    status,
                ) from exc
        return self._token

    def _clear_token_locked(self) -> None:
        self._token = None

    def _read_certificate_locked(self, session) -> CertMaterial:
        if self._cert_cache is not None:
            return self._cert_cache
        try:
            certs = list(
                session.get_objects(
                    {
                        Attribute.CLASS: ObjectClass.CERTIFICATE,
                        Attribute.ID: self.settings.cert_id,
                    }
                )
            )
        except Exception as exc:  # noqa: BLE001 - map PKCS#11 failures
            message, status = friendly_pkcs11_error(exc)
            raise SignError(f"Could not read the certificate: {message}", status) from exc

        if not certs:
            raise SignError(
                "The configured certificate was not found on the token. "
                "Check --cert-id.",
                HTTPStatus.BAD_GATEWAY,
            )
        der = certs[0][Attribute.VALUE]
        if not isinstance(der, bytes):
            der = bytes(der)
        try:
            self._cert_cache = CertMaterial.from_der(der)
        except SignError:
            raise
        except Exception as exc:  # noqa: BLE001 - malformed certificate
            raise SignError(
                f"Could not parse the token certificate: {exc}",
                HTTPStatus.INTERNAL_SERVER_ERROR,
            ) from exc
        return self._cert_cache

    def preload_certificate(self) -> CertMaterial:
        """Read the public certificate without logging in, if the token allows it."""
        with self._lock:
            token = self._get_token_locked()
            try:
                with token.open() as session:
                    return self._read_certificate_locked(session)
            except SignError:
                raise
            except Exception as exc:  # noqa: BLE001 - preload is best effort
                message, status = friendly_pkcs11_error(exc)
                raise SignError(f"Could not preload the certificate: {message}", status) from exc

    def sign(self, statement: str, pin: str) -> dict:
        message = statement.encode("utf-8")
        started = time.monotonic()

        with self._lock:
            token = self._get_token_locked()
            try:
                with token.open(user_pin=pin) as session:
                    key = session.get_key(
                        object_class=ObjectClass.PRIVATE_KEY,
                        id=self.settings.key_id,
                    )
                    signature = key.sign(message, mechanism=Mechanism.SHA256_RSA_PKCS)
                    certificate = self._read_certificate_locked(session)
            except SignError:
                raise
            except Exception as exc:  # noqa: BLE001 - map PKCS#11 failures
                if isinstance(
                    exc,
                    (
                        p11_errors.NoSuchToken,
                        p11_errors.TokenNotPresent,
                        p11_errors.DeviceRemoved,
                    ),
                ):
                    self._clear_token_locked()
                message_text, status = friendly_pkcs11_error(exc)
                raise SignError(message_text, status) from exc

        if not isinstance(signature, bytes) or not signature:
            raise SignError("The token returned an empty signature.", HTTPStatus.BAD_GATEWAY)

        try:
            certificate.public_key.verify(
                signature,
                message,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            verified = True
        except InvalidSignature as exc:
            raise SignError(
                "Signature was created but local verification failed.",
                HTTPStatus.INTERNAL_SERVER_ERROR,
            ) from exc
        except Exception as exc:  # noqa: BLE001 - unexpected crypto failure
            raise SignError(
                f"Could not verify the signature: {exc.__class__.__name__}.",
                HTTPStatus.INTERNAL_SERVER_ERROR,
            ) from exc

        elapsed_ms = int((time.monotonic() - started) * 1000)
        return {
            "statement": statement,
            "statement_sha256": hashlib.sha256(message).hexdigest(),
            "signature_base64": base64.b64encode(signature).decode("ascii"),
            "signature_bytes": len(signature),
            "mechanism": MECHANISM_NAME,
            "verified": verified,
            "signed_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_ms": elapsed_ms,
            "key_id": format_hex_id(self.settings.key_id),
            "token_label": self.settings.token_label,
            "certificate": {
                "subject": certificate.subject,
                "issuer": certificate.issuer,
                "serial": certificate.serial,
                "not_before": certificate.not_before,
                "not_after": certificate.not_after,
                "sha256_fingerprint": certificate.fingerprint,
                "pem": certificate.pem,
            },
        }


class TokenSignHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, settings: Settings, token_manager: TokenManager):
        super().__init__(address, handler)
        self.settings = settings
        self.token_manager = token_manager


class Handler(BaseHTTPRequestHandler):
    server_version = "TokenSignDemo/1.0"

    @property
    def settings(self) -> Settings:
        return self.server.settings  # type: ignore[attr-defined]

    @property
    def token_manager(self) -> TokenManager:
        return self.server.token_manager  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args) -> None:
        # Keep the request path in the log, but never log request bodies (PINs).
        print(f"[{self.log_date_time_string()}] {fmt % args}", flush=True)

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length_header = self.headers.get("Content-Length")
        if not length_header:
            raise SignError("Missing request body.", 411)
        try:
            length = int(length_header)
        except ValueError as exc:
            raise SignError("Invalid Content-Length.", 400) from exc
        if length <= 0:
            raise SignError("Empty request body.", 400)
        if length > MAX_BODY_BYTES:
            raise SignError("Request body is too large.", 413)

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SignError("Request body must be valid JSON.", 400) from exc
        if not isinstance(data, dict):
            raise SignError("Request body must be a JSON object.", 400)
        return data

    def _serve_static(self, path: str) -> None:
        if path in ("/", "/index.html"):
            target = STATIC_DIR / "index.html"
        elif path.startswith("/static/"):
            relative = path[len("/static/") :]
            target = (STATIC_DIR / relative).resolve()
            if STATIC_DIR.resolve() not in target.parents and target != STATIC_DIR.resolve():
                self.send_error(HTTPStatus.FORBIDDEN)
                return
        else:
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        if not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        body = target.read_bytes()
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/info":
            self._send_json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "token_label": self.settings.token_label,
                    "key_id": format_hex_id(self.settings.key_id),
                    "cert_id": format_hex_id(self.settings.cert_id),
                    "module": str(self.settings.module),
                    "mechanism": MECHANISM_NAME,
                    "max_statement_chars": self.settings.max_statement_chars,
                },
            )
            return
        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return
        self._serve_static(path)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path != "/api/sign":
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        try:
            data = self._read_json()
            statement = data.get("statement")
            pin = data.get("pin")

            if not isinstance(statement, str):
                raise SignError("Statement must be text.", 400)
            if not statement.strip():
                raise SignError("Write a statement before signing.", 400)
            if len(statement) > self.settings.max_statement_chars:
                raise SignError(
                    f"Statement must be at most {self.settings.max_statement_chars} characters.",
                    400,
                )
            if not isinstance(pin, str) or not pin:
                raise SignError("Enter the token user PIN.", 400)

            result = self.token_manager.sign(statement, pin)
            self._send_json(HTTPStatus.OK, {"ok": True, **result})
        except SignError as exc:
            self._send_json(exc.status, {"ok": False, "error": exc.message})
        except Exception as exc:  # noqa: BLE001 - local demo, do not leak details
            print(f"Unexpected error: {exc!r}", flush=True)
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": "Unexpected server error."},
            )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Sign a short statement with a private key on a PKCS#11 token."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address.")
    parser.add_argument("--port", type=int, default=8000, help="TCP port.")
    parser.add_argument(
        "--module",
        default=None,
        help="PKCS#11 module path (default: vendor/libcastle_v2.so.1.0.0).",
    )
    parser.add_argument(
        "--token-label",
        default=DEFAULT_TOKEN_LABEL,
        help=f"Token label (default: {DEFAULT_TOKEN_LABEL}).",
    )
    parser.add_argument(
        "--key-id",
        default=DEFAULT_KEY_ID,
        help="Private key CKA_ID to sign with.",
    )
    parser.add_argument(
        "--cert-id",
        default=None,
        help="Certificate CKA_ID; defaults to --key-id.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if not (STATIC_DIR / "index.html").is_file():
        raise SystemExit(f"Missing static page: {STATIC_DIR / 'index.html'}")

    settings = Settings(
        module=resolve_module(args.module),
        token_label=args.token_label,
        key_id=parse_hex_id(args.key_id),
        cert_id=parse_hex_id(args.cert_id or args.key_id),
        host=args.host,
        port=args.port,
    )

    print("Token signing demo", flush=True)
    try:
        token_manager = TokenManager(settings)
    except SignError as exc:
        raise SystemExit(exc.message) from exc

    try:
        certificate = token_manager.preload_certificate()
        print(f"  Certificate: {certificate.subject}", flush=True)
    except SignError as exc:
        print(
            f"  Certificate: not preloaded ({exc.message}); "
            "it will be read on the first signature.",
            flush=True,
        )

    server = TokenSignHTTPServer(
        (args.host, args.port), Handler, settings, token_manager
    )
    url = f"http://{args.host}:{args.port}/"
    print(f"  URL:       {url}", flush=True)
    print(f"  Token:     {settings.token_label}", flush=True)
    print(f"  Key ID:    {format_hex_id(settings.key_id)}", flush=True)
    print(f"  Cert ID:   {format_hex_id(settings.cert_id)}", flush=True)
    print(f"  Module:    {settings.module}", flush=True)
    print(f"  Mechanism: {MECHANISM_NAME}", flush=True)
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

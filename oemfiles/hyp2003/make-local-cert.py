#!/usr/bin/env python3
"""Create a self-signed LOCAL TEST certificate for the on-token key id 01.

This is not a DSC and is not trusted.  It exists only so the local web demo has
a certificate next to the new private key.  The TBS certificate is signed by
the token private key; the key never leaves the token.

cryptography's CertificateBuilder only accepts its own private-key types, so we
build the certificate with a throwaway RSA key and then replace the signature
with the token signature over the exact TBS bytes.  Both keys are RSA-2048, so
the signature field has the same length.
"""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pkcs11
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

MODULE = "/usr/lib/libcastle_v2.so.1.0.0"
TOKEN_LABEL = "HYP2003"
PIN = "12345678"
KEY_ID = b"\x01"
OUT_DER = Path("/tmp/opencode/local-test-cert.der")
OUT_PEM = Path("/tmp/opencode/local-test-cert.pem")


def der_tlv(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_length) for a DER TLV at offset."""
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        length = first
    return tag, offset, length


def main() -> int:
    lib = pkcs11.lib(MODULE)
    token = lib.get_token(token_label=TOKEN_LABEL)
    with token.open(user_pin=PIN) as session:
        pub = session.get_key(
            object_class=pkcs11.ObjectClass.PUBLIC_KEY, id=KEY_ID
        )
        modulus = int.from_bytes(bytes(pub[pkcs11.Attribute.MODULUS]), "big")
        exponent = int.from_bytes(
            bytes(pub[pkcs11.Attribute.PUBLIC_EXPONENT]), "big"
        )
        public_key = rsa.RSAPublicNumbers(exponent, modulus).public_key()

    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Test User"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Local Test"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
        ]
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.EMAIL_PROTECTION]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name("test.user@example.invalid")]),
            critical=False,
        )
    )
    placeholder_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    der = builder.sign(placeholder_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.DER
    )

    # Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    tag, cert_start, cert_len = der_tlv(der, 0)
    assert tag == 0x30
    tbs_tag, tbs_content_start, tbs_content_len = der_tlv(der, cert_start)
    assert tbs_tag == 0x30
    tbs_start = cert_start
    tbs_end = tbs_content_start + tbs_content_len
    tbs_der = der[tbs_start:tbs_end]

    alg_tag, alg_content_start, alg_content_len = der_tlv(der, tbs_end)
    assert alg_tag == 0x30
    sig_tag, sig_content_start, sig_content_len = der_tlv(
        der, alg_content_start + alg_content_len
    )
    assert sig_tag == 0x03
    unused_bits = der[sig_content_start]
    assert unused_bits == 0
    sig_start = sig_content_start + 1
    sig_end = sig_start + sig_content_len - 1
    old_signature = der[sig_start:sig_end]

    with token.open(user_pin=PIN) as session:
        key = session.get_key(
            object_class=pkcs11.ObjectClass.PRIVATE_KEY, id=KEY_ID
        )
        signature = key.sign(tbs_der, mechanism=pkcs11.Mechanism.SHA256_RSA_PKCS)

    if len(signature) != len(old_signature):
        raise SystemExit(
            f"signature length mismatch: token={len(signature)} placeholder={len(old_signature)}"
        )

    new_der = bytearray(der)
    new_der[sig_start:sig_end] = signature
    new_der = bytes(new_der)
    cert = x509.load_der_x509_certificate(new_der)
    cert.public_key().verify(
        signature, tbs_der, padding.PKCS1v15(), hashes.SHA256()
    )

    OUT_DER.write_bytes(new_der)
    OUT_PEM.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    print(f"wrote {OUT_DER} and {OUT_PEM}")
    print(f"subject: {cert.subject.rfc4514_string()}")
    print(f"sha256:  {cert.fingerprint(hashes.SHA256()).hex(':').upper()}")
    print("token signature verified against TBS certificate")
    return 0


if __name__ == "__main__":
    sys.exit(main())

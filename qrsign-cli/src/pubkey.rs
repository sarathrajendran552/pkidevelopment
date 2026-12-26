//! Parsing of external public keys supplied to `verify --pubkey`.
//!
//! Accepts an X.509 `SubjectPublicKeyInfo` in PEM (`BEGIN PUBLIC KEY`) or DER
//! form and turns it into the attribute values needed to build a temporary
//! PKCS#11 `CKO_PUBLIC_KEY` session object. Nothing is ever persisted on the
//! token from this input.

use der::{Decode, DecodePem, Encode};
use spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};

use crate::{
    error::AppError,
    tlv,
    token::{CURVES, Curve},
};

const ID_EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
const RSA_ENCRYPTION_OID: &str = "1.2.840.113549.1.1.1";

#[derive(Debug, Clone)]
pub(crate) struct ImportedEcKey {
    pub curve: Curve,
    pub component_len: usize,
    pub point: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) struct ImportedRsaKey {
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) enum ImportedPublicKey {
    Ec(ImportedEcKey),
    Rsa(ImportedRsaKey),
}

impl ImportedPublicKey {
    /// Short human-readable label for result output.
    pub(crate) fn summary(&self) -> String {
        match self {
            Self::Ec(key) => format!("EC {}", key.curve.name),
            Self::Rsa(key) => format!("RSA {} bits", key.modulus.len() * 8),
        }
    }
}

fn invalid_key(message: impl Into<String>) -> AppError {
    AppError::bad_request("invalid_public_key", message).with_hint(
        "Pass an X.509 SubjectPublicKeyInfo public key as PEM (`-----BEGIN PUBLIC KEY-----`) or DER.",
    )
}

/// Parses a PEM or DER `SubjectPublicKeyInfo` into the values needed for an
/// in-session PKCS#11 public key object.
pub(crate) fn parse_spki(input: &[u8]) -> Result<ImportedPublicKey, AppError> {
    if input.is_empty() {
        return Err(invalid_key("The public key input is empty."));
    }
    let trimmed = input.trim_ascii_start();
    let pem_der;
    let der_bytes = if trimmed.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(trimmed)
            .map_err(|_| invalid_key("The PEM public key is not valid UTF-8 text."))?;
        let owned = SubjectPublicKeyInfoOwned::from_pem(text)
            .map_err(|error| invalid_key(format!("Could not parse the PEM public key: {error}")))?;
        pem_der = owned.to_der().map_err(|error| {
            AppError::internal(format!("Could not re-encode the PEM public key: {error}"))
        })?;
        pem_der.as_slice()
    } else {
        input
    };

    let spki = SubjectPublicKeyInfoRef::from_der(der_bytes).map_err(|error| {
        invalid_key(format!("Could not parse the SubjectPublicKeyInfo: {error}"))
    })?;

    let algorithm_oid = spki.algorithm.oid.to_string();
    let key_bits = spki.subject_public_key;
    if key_bits.unused_bits() != 0 {
        return Err(invalid_key(
            "The public key BIT STRING does not start on a byte boundary.",
        ));
    }
    let key_bytes = key_bits.raw_bytes();

    match algorithm_oid.as_str() {
        ID_EC_PUBLIC_KEY_OID => parse_ec_key(&spki, key_bytes),
        RSA_ENCRYPTION_OID => parse_rsa_key(key_bytes),
        other => Err(AppError::bad_request(
            "unsupported_public_key",
            format!("The SubjectPublicKeyInfo algorithm OID {other} is not an EC or RSA key."),
        )
        .with_hint("Only id-ecPublicKey (EC) and rsaEncryption (RSA) public keys are supported.")),
    }
}

fn parse_ec_key(
    spki: &SubjectPublicKeyInfoRef<'_>,
    point: &[u8],
) -> Result<ImportedPublicKey, AppError> {
    let curve_oid = spki.algorithm.parameters_oid().map_err(|error| {
        invalid_key(format!(
            "The EC public key does not name its curve: {error}"
        ))
    })?;
    let curve_oid = curve_oid.to_string();
    let curve = CURVES
        .iter()
        .find(|curve| curve.oid == curve_oid)
        .ok_or_else(|| {
            AppError::bad_request(
                "unsupported_curve",
                format!("The public key uses curve OID {curve_oid}, which is not supported."),
            )
            .with_details(format!(
                "Supported curves: {}",
                CURVES
                    .iter()
                    .map(|curve| format!("{} ({})", curve.name, curve.oid))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
    let component_len = curve.bits.div_ceil(8);
    let expected_len = 1 + 2 * component_len;
    if point.len() != expected_len || point[0] != 0x04 {
        let hint = match point.first() {
            Some(0x02 | 0x03) => {
                "The key uses a compressed EC point. Convert it to the uncompressed form (0x04 || X || Y) first."
            }
            _ => "Expected an uncompressed EC point encoded as 0x04 || X || Y for the named curve.",
        };
        return Err(invalid_key(format!(
            "The EC public key point is {} bytes, but {} requires {} bytes (0x04 || X || Y).",
            point.len(),
            curve.name,
            expected_len
        ))
        .with_hint(hint));
    }
    Ok(ImportedPublicKey::Ec(ImportedEcKey {
        curve: *curve,
        component_len,
        point: point.to_vec(),
    }))
}

fn parse_rsa_key(key_bytes: &[u8]) -> Result<ImportedPublicKey, AppError> {
    let bad = |detail: &str| {
        invalid_key(format!(
            "The RSA public key inside the SPKI is invalid: {detail}"
        ))
    };
    let (tag, body, rest) = tlv::read_tlv(key_bytes).map_err(bad)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(bad(
            "expected an RSAPublicKey SEQUENCE with no trailing bytes",
        ));
    }
    let (modulus_tag, modulus_value, rest) = tlv::read_tlv(body).map_err(bad)?;
    let (exponent_tag, exponent_value, tail) = tlv::read_tlv(rest).map_err(bad)?;
    if modulus_tag != 0x02 || exponent_tag != 0x02 || !tail.is_empty() {
        return Err(bad(
            "expected exactly two INTEGER values (modulus, exponent)",
        ));
    }
    let modulus = tlv::positive_integer(modulus_value, "modulus").map_err(|detail| bad(&detail))?;
    let exponent =
        tlv::positive_integer(exponent_value, "public exponent").map_err(|detail| bad(&detail))?;
    Ok(ImportedPublicKey::Rsa(ImportedRsaKey {
        modulus: modulus.to_vec(),
        exponent: exponent.to_vec(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EC_P256_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAhfmF/C2RDkoJ4+WmZ5pojpPLBUr\n\
321s32bluAKC1O0ZSn3ry5dxLS3aPKhaqHZaVvRfx1hZllLyiXxlMG5XlA==\n\
-----END PUBLIC KEY-----\n";

    const EC_P256_DER: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";

    const EC_P521_DER: &str = "30819b301006072a8648ce3d020106052b810400230381860004004e54b334cb2a1e40cc9712808f78e4adf7e1cd31acb0bc0d969efdfa82de8fbada7ca6c3e22ba5d47b5dc024e93ffd8c2cb3f1f88d3224050914a8ad9dcd593a59010b8759ce9c47342e92da648fd25aeaadd28c3f6cfad8c5fa1beec990ca9e7fbf0939bf66c1b8d9918db4795980329872afcf99e0f774f84b144bfa60e5587d7abd";

    const RSA_DER: &str = "30819f300d06092a864886f70d010101050003818d0030818902818100af9662c8cbd4fe39ecd8164ed055c1ff2f58e5dc07dfe1fff2e58f16fc36daa07c2adbf85c52876f7bfaa29a45658f8f1f5c58e524ebb250a0053361d7f6fd7402b83386330f4dc8ce7d92bb77d61e9701106271da2b31f0b2164e050aae70435e97b6944bfe1af2576922bd9f71ba79c52799b0c983bedf20762d4cc91d32af0203010001";

    #[test]
    fn parses_ec_p256_pem_and_der() {
        let der = hex::decode(EC_P256_DER).unwrap();
        for (input, label) in [(EC_P256_PEM.as_bytes(), "pem"), (der.as_slice(), "der")] {
            match parse_spki(input) {
                Ok(ImportedPublicKey::Ec(key)) => {
                    assert_eq!(key.curve.name, "P-256 (prime256v1)", "{label}");
                    assert_eq!(key.component_len, 32, "{label}");
                    assert_eq!(key.point.len(), 65, "{label}");
                    assert_eq!(key.point[0], 0x04, "{label}");
                }
                other => panic!("unexpected parse result for {label}: {other:?}"),
            }
        }
    }

    #[test]
    fn parses_ec_p521_point_width() {
        match parse_spki(&hex::decode(EC_P521_DER).unwrap()).unwrap() {
            ImportedPublicKey::Ec(key) => {
                assert_eq!(key.curve.name, "P-521 (secp521r1)");
                assert_eq!(key.component_len, 66);
                assert_eq!(key.point.len(), 133);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn parses_rsa_spki() {
        match parse_spki(&hex::decode(RSA_DER).unwrap()).unwrap() {
            ImportedPublicKey::Rsa(key) => {
                assert_eq!(key.modulus.len(), 128);
                assert_eq!(
                    hex::encode(&key.modulus[..4]),
                    "af9662c8",
                    "leading DER zero must be stripped from the modulus"
                );
                assert_eq!(key.exponent, vec![0x01, 0x00, 0x01]);
            }
            other => panic!("unexpected parse result: {other:?}"),
        }
    }

    #[test]
    fn rejects_garbage_and_unknown_curves() {
        assert!(parse_spki(&[]).is_err());
        assert!(parse_spki(b"not a key").is_err());
        // id-ecPublicKey with curve OID 1.2.3.4 that this CLI does not support.
        let unsupported = [
            0x30, 0x14, 0x30, 0x0d, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x02, 0x2a, 0x03, 0x03, 0x03, 0x00, 0x00, 0x00,
        ];
        let error = parse_spki(&unsupported).unwrap_err();
        assert_eq!(error.code, "unsupported_curve");
    }
}

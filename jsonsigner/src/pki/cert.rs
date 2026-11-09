use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use x509_parser::{parse_x509_certificate, public_key::PublicKey};

use crate::pki::error::AppError;

#[derive(Debug, Clone, Serialize)]
pub struct ParsedCertificate {
    pub der_base64: String,
    pub pem: String,
    pub subject: String,
    pub subject_cn: Option<String>,
    pub issuer: String,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
    pub key_algorithm: String,
    pub key_bits: Option<usize>,
    pub signature_algorithm: String,
    pub sha256_fingerprint: String,
}

/// Accepts a PEM certificate, base64-encoded DER, or a string containing a PEM
/// certificate with surrounding text.
pub fn decode_certificate_input(value: &str, format: Option<&str>) -> Result<Vec<u8>, AppError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(AppError::bad_request(
            "certificate_empty",
            "Paste a PEM certificate or base64-encoded DER certificate.",
        ));
    }

    let explicit = format.unwrap_or("auto").to_ascii_lowercase();

    let base64_payload = if explicit == "pem" || value.contains("-----BEGIN") {
        let begin = value.find("-----BEGIN CERTIFICATE-----").ok_or_else(|| {
            AppError::bad_request(
                "invalid_pem",
                "The PEM input does not contain a BEGIN CERTIFICATE block.",
            )
        })?;
        let end = value.find("-----END CERTIFICATE-----").ok_or_else(|| {
            AppError::bad_request(
                "invalid_pem",
                "The PEM input does not contain an END CERTIFICATE block.",
            )
        })?;
        if end <= begin {
            return Err(AppError::bad_request(
                "invalid_pem",
                "The PEM certificate block is malformed.",
            ));
        }
        let body_start = begin + "-----BEGIN CERTIFICATE-----".len();
        value[body_start..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    } else {
        value
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    };

    let der = STANDARD.decode(base64_payload.as_bytes()).map_err(|_| {
        AppError::bad_request(
            "invalid_certificate",
            "The certificate is not valid PEM or base64-encoded DER.",
        )
    })?;

    if der.len() < 64 || der.first() != Some(&0x30) {
        return Err(AppError::bad_request(
            "invalid_certificate",
            "The decoded certificate does not look like an X.509 DER certificate.",
        ));
    }
    Ok(der)
}

pub fn parse_certificate(der: &[u8]) -> Result<ParsedCertificate, AppError> {
    let (remaining, cert) = parse_x509_certificate(der).map_err(|error| {
        AppError::bad_request(
            "invalid_certificate",
            format!("Could not parse the X.509 certificate: {error}"),
        )
    })?;
    if !remaining.is_empty() {
        return Err(AppError::bad_request(
            "invalid_certificate",
            "The certificate contains trailing data after the X.509 object.",
        ));
    }

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attribute| attribute.as_str().ok())
        .map(str::to_string);

    let (key_algorithm, key_bits) = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let leading_zeroes = rsa.modulus.iter().take_while(|byte| **byte == 0).count();
            let significant = rsa.modulus.len().saturating_sub(leading_zeroes);
            ("RSA".to_string(), Some(significant * 8))
        }
        Ok(PublicKey::EC(ec)) => ("EC".to_string(), Some(ec.key_size())),
        Ok(PublicKey::DSA(dsa)) => ("DSA".to_string(), Some(dsa.len() * 8)),
        Ok(PublicKey::GostR3410(gost)) => ("GOST R 34.10".to_string(), Some(gost.len() * 8)),
        Ok(other) => (format!("{other:?}"), None),
        Err(_) => (cert.public_key().algorithm.algorithm.to_id_string(), None),
    };

    let fingerprint = Sha256::digest(der)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");

    let validity = cert.validity();
    let not_before = format_timestamp(validity.not_before.timestamp());
    let not_after = format_timestamp(validity.not_after.timestamp());

    Ok(ParsedCertificate {
        der_base64: STANDARD.encode(der),
        pem: der_to_pem(der),
        subject,
        subject_cn,
        issuer: issuer.clone(),
        serial: cert.raw_serial_as_string(),
        not_before,
        not_after,
        expired: !validity.is_valid(),
        self_signed: cert.subject() == cert.issuer(),
        key_algorithm,
        key_bits,
        signature_algorithm: signature_algorithm_name(
            &cert.signature_algorithm.algorithm.to_id_string(),
        ),
        sha256_fingerprint: fingerprint,
    })
}

pub fn der_to_pem(der: &[u8]) -> String {
    let encoded = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn format_timestamp(timestamp: i64) -> String {
    chrono::DateTime::from_timestamp(timestamp, 0)
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| format!("unix:{timestamp}"))
}

fn signature_algorithm_name(oid: &str) -> String {
    let name = match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        _ => oid,
    };
    name.to_string()
}

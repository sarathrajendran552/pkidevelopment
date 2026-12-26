//! Pure-Rust X.509 construction on top of the token's RSA private key.
//!
//! The token never exports private-key material. This module builds the
//! to-be-signed DER locally, sends it to the token through
//! `CKM_SHA256_RSA_PKCS`, and assembles the certificate or PKCS#10 request
//! around the returned signature.

use std::{
    cell::RefCell,
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use const_oid::db::rfc5912::SHA_256_WITH_RSA_ENCRYPTION;
use der::{Encode, EncodePem, asn1::Any, pem::LineEnding};
use rsa::{BoxedUint, PublicKey, pkcs1v15::Signature as RsaSignature};
use sha2::{Digest, Sha256};
use signature::{Keypair, Signer};
use spki::{
    AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, EncodePublicKey,
    SignatureBitStringEncoding, SubjectPublicKeyInfo,
};
use x509_cert::{
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    certificate::TbsCertificate,
    ext::{
        Extension, ToExtension,
        pkix::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
        },
    },
    name::Name,
    request::{CertReq, CertReqInfo},
    serial_number::SerialNumber,
    spki::SubjectPublicKeyInfoRef,
    time::Validity,
};

use crate::{
    error::AppError,
    tlv,
    token::{Curve, TokenRsaPublicKey, TokenService},
};

static SERIAL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A DER/PEM pair produced by one of the builders.
#[derive(Debug, Clone)]
pub struct BuiltArtifact {
    pub der: Vec<u8>,
    pub pem: String,
}

/// A PKCS#10 request plus the canonical subject used to build it.
#[derive(Debug, Clone)]
pub struct BuiltCsr {
    pub artifact: BuiltArtifact,
    pub subject: String,
}

/// Rebuild an RSA public key from the attributes read from the token.
pub fn rsa_public_key(data: &TokenRsaPublicKey) -> Result<PublicKey, AppError> {
    if data.modulus.is_empty() {
        return Err(AppError::new(
            "invalid_public_key",
            "The token public key has no RSA modulus.",
        ));
    }
    if data.public_exponent.is_empty() {
        return Err(AppError::new(
            "invalid_public_key",
            "The token public key has no public exponent.",
        ));
    }

    let modulus = BoxedUint::from_be_slice_vartime(&data.modulus);
    let exponent = BoxedUint::from_be_slice_vartime(&data.public_exponent);
    PublicKey::new(modulus, exponent).map_err(|error| {
        AppError::new(
            "invalid_public_key",
            format!("Could not construct the token RSA public key: {error}"),
        )
    })
}

/// Encode a public key as an X.509 SubjectPublicKeyInfo DER/PEM pair.
pub fn encode_spki(key: &PublicKey) -> Result<BuiltArtifact, AppError> {
    let document = key.to_public_key_der().map_err(|error| {
        AppError::new(
            "public_key_export_failed",
            format!("Could not encode the public key: {error}"),
        )
    })?;
    let pem = document
        .to_pem("PUBLIC KEY", LineEnding::LF)
        .map_err(|error| {
            AppError::new(
                "public_key_export_failed",
                format!("Could not encode the public key as PEM: {error}"),
            )
        })?;

    Ok(BuiltArtifact {
        der: document.as_bytes().to_vec(),
        pem,
    })
}

/// Builds an EC public key SubjectPublicKeyInfo as a DER/PEM pair.
///
/// The workspace has no EC encoder dependency, so the SPKI is assembled by
/// hand: `SEQUENCE { SEQUENCE { id-ecPublicKey, curve parameters }, BIT STRING }`
/// with the BIT STRING carrying the uncompressed point (`0x04 || X || Y`)
/// behind a zero unused-bits byte. Point-length validation is left to the
/// caller, which knows the expected point size for the selected curve.
pub fn ec_public_key(curve: &Curve, point: &[u8]) -> Result<BuiltArtifact, AppError> {
    if point.is_empty() {
        return Err(AppError::new(
            "invalid_public_key",
            "The EC public key has an empty public point.",
        ));
    }

    // AlgorithmIdentifier: id-ecPublicKey (1.2.840.10045.2.1) + curve.
    const EC_PUBLIC_KEY_OID: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let mut algorithm = Vec::with_capacity(EC_PUBLIC_KEY_OID.len() + curve.der.len() + 4);
    algorithm.push(0x30);
    tlv::write_length(&mut algorithm, EC_PUBLIC_KEY_OID.len() + curve.der.len());
    algorithm.extend_from_slice(EC_PUBLIC_KEY_OID);
    algorithm.extend_from_slice(curve.der);

    // BIT STRING: unused-bits byte + uncompressed point.
    let mut bit_string = Vec::with_capacity(point.len() + 4);
    bit_string.push(0x03);
    tlv::write_length(&mut bit_string, point.len() + 1);
    bit_string.push(0x00);
    bit_string.extend_from_slice(point);

    // Outer SEQUENCE over the two elements above.
    let mut der = Vec::with_capacity(algorithm.len() + bit_string.len() + 4);
    der.push(0x30);
    tlv::write_length(&mut der, algorithm.len() + bit_string.len());
    der.extend_from_slice(&algorithm);
    der.extend_from_slice(&bit_string);

    // Wrap in a DER document, which re-validates the encoding, then render
    // PEM so encoding mistakes fail here instead of in downstream consumers.
    let document = der::Document::try_from(der.as_slice()).map_err(|error| {
        AppError::new(
            "public_key_export_failed",
            format!("Could not parse the assembled EC public key: {error}"),
        )
    })?;
    let pem = document
        .to_pem("PUBLIC KEY", LineEnding::LF)
        .map_err(|error| {
            AppError::new(
                "public_key_export_failed",
                format!("Could not encode the EC public key as PEM: {error}"),
            )
        })?;

    Ok(BuiltArtifact { der, pem })
}

/// Fail early on an empty or malformed subject name.
pub fn validate_subject(subject: &str) -> Result<(), AppError> {
    parse_name(subject).map(|_| ())
}

/// Build a self-signed v3 certificate with the token private key.
pub fn build_self_signed(
    service: &TokenService,
    slot_id: u64,
    pin: &str,
    token_key: &TokenRsaPublicKey,
    subject: &str,
    days: u64,
) -> Result<BuiltArtifact, AppError> {
    let subject_name = parse_name(subject)?;
    let public_key = rsa_public_key(token_key)?;
    let spki = SubjectPublicKeyInfo::from_key(&public_key).map_err(|error| {
        AppError::new(
            "certificate_build_failed",
            format!("Could not encode the subject public key: {error}"),
        )
    })?;
    let signer = TokenSigner::new(service, slot_id, pin, token_key, public_key);
    let serial = random_serial(subject, &token_key.modulus)?;
    let validity =
        Validity::from_now(Duration::from_secs(days.saturating_mul(86_400))).map_err(|error| {
            AppError::new(
                "certificate_build_failed",
                format!("Could not build the certificate validity period: {error}"),
            )
        })?;

    let builder = CertificateBuilder::new(
        SelfSignedProfile {
            subject: subject_name,
        },
        serial,
        validity,
        spki,
    )
    .map_err(|error| {
        AppError::new(
            "certificate_build_failed",
            format!("Could not start the certificate builder: {error}"),
        )
    })?;

    let certificate = builder.build::<_, RsaSignature>(&signer).map_err(|error| {
        signer.take_error().unwrap_or_else(|| {
            AppError::new(
                "certificate_build_failed",
                format!("Could not build the self-signed certificate: {error}"),
            )
        })
    })?;

    finish(&certificate)
}

/// Build a PKCS#10 certificate signing request with the token private key.
pub fn build_csr(
    service: &TokenService,
    slot_id: u64,
    pin: &str,
    token_key: &TokenRsaPublicKey,
    subject: &str,
) -> Result<BuiltCsr, AppError> {
    let subject_name = parse_name(subject)?;
    let public_key = rsa_public_key(token_key)?;
    let spki = SubjectPublicKeyInfo::from_key(&public_key).map_err(|error| {
        AppError::new(
            "csr_build_failed",
            format!("Could not encode the subject public key: {error}"),
        )
    })?;
    let signer = TokenSigner::new(service, slot_id, pin, token_key, public_key);

    // Construct the request directly so no empty `extensionRequest` attribute
    // is emitted. The CA supplies the certificate extensions.
    let info = CertReqInfo {
        version: Default::default(),
        subject: subject_name,
        public_key: spki,
        attributes: Default::default(),
    };
    let tbs = info.to_der().map_err(|error| {
        AppError::new(
            "csr_build_failed",
            format!("Could not encode the certificate request: {error}"),
        )
    })?;
    let signature = signer.try_sign(&tbs).map_err(|_| {
        signer.take_error().unwrap_or_else(|| {
            AppError::new(
                "csr_build_failed",
                "The token did not produce a signature for the certificate request.",
            )
        })
    })?;
    let algorithm = signer.signature_algorithm_identifier().map_err(|error| {
        AppError::new(
            "csr_build_failed",
            format!("Could not encode the signature algorithm: {error}"),
        )
    })?;
    let signature = signature.to_bitstring().map_err(|error| {
        AppError::new(
            "csr_build_failed",
            format!("Could not encode the request signature: {error}"),
        )
    })?;

    let request = CertReq {
        info,
        algorithm,
        signature,
    };

    Ok(BuiltCsr {
        artifact: finish(&request)?,
        subject: request.info.subject.to_string(),
    })
}

fn finish<T: EncodePem>(value: &T) -> Result<BuiltArtifact, AppError> {
    let der = value.to_der().map_err(|error| {
        AppError::new(
            "pki_build_failed",
            format!("Could not encode the PKI object as DER: {error}"),
        )
    })?;
    let pem = value.to_pem(LineEnding::LF).map_err(|error| {
        AppError::new(
            "pki_build_failed",
            format!("Could not encode the PKI object as PEM: {error}"),
        )
    })?;
    Ok(BuiltArtifact { der, pem })
}

fn parse_name(subject: &str) -> Result<Name, AppError> {
    let subject = subject.trim();
    if subject.is_empty() {
        return Err(AppError::bad_request(
            "subject_required",
            "Enter a subject distinguished name.",
        )
        .with_hint("Use RFC 4514 form, for example \"CN=Test User,O=Local Test,C=IN\"."));
    }

    Name::from_str(subject).map_err(|_| {
        AppError::bad_request(
            "invalid_subject",
            "The subject distinguished name is not valid RFC 4514.",
        )
        .with_hint("Use RFC 4514 form, for example \"CN=Test User,O=Local Test,C=IN\".")
    })
}

fn random_serial(subject: &str, modulus: &[u8]) -> Result<SerialNumber, AppError> {
    let counter = SERIAL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();

    let mut hasher = Sha256::new();
    hasher.update(subject.as_bytes());
    hasher.update(modulus);
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(counter.to_le_bytes());
    let digest = hasher.finalize();

    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Keep the serial a positive INTEGER and never all-zero.
    bytes[0] &= 0x7f;
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[15] = 1;
    }

    SerialNumber::new(&bytes).map_err(|error| {
        AppError::new(
            "certificate_build_failed",
            format!("Could not encode the certificate serial number: {error}"),
        )
    })
}

struct SelfSignedProfile {
    subject: Name,
}

impl BuilderProfile for SelfSignedProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let extensions = vec![
            BasicConstraints {
                ca: false,
                path_len_constraint: None,
            }
            .to_extension(&self.subject, &[])
            .map_err(x509_cert::builder::Error::Asn1)?,
            KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation)
                .to_extension(&self.subject, &[])
                .map_err(x509_cert::builder::Error::Asn1)?,
            SubjectKeyIdentifier::try_from(spk)
                .map_err(x509_cert::builder::Error::Asn1)?
                .to_extension(&self.subject, &[])
                .map_err(x509_cert::builder::Error::Asn1)?,
            AuthorityKeyIdentifier::try_from(issuer_spk)
                .map_err(x509_cert::builder::Error::Asn1)?
                .to_extension(&self.subject, &[])
                .map_err(x509_cert::builder::Error::Asn1)?,
        ];

        Ok(extensions)
    }
}

#[derive(Clone)]
struct TokenVerifyingKey(PublicKey);

impl EncodePublicKey for TokenVerifyingKey {
    fn to_public_key_der(&self) -> spki::Result<der::Document> {
        self.0.to_public_key_der()
    }
}

struct TokenSigner<'a> {
    service: &'a TokenService,
    slot_id: u64,
    pin: &'a str,
    key_id: Vec<u8>,
    public_key: PublicKey,
    last_error: RefCell<Option<AppError>>,
}

impl<'a> TokenSigner<'a> {
    fn new(
        service: &'a TokenService,
        slot_id: u64,
        pin: &'a str,
        token_key: &TokenRsaPublicKey,
        public_key: PublicKey,
    ) -> Self {
        Self {
            service,
            slot_id,
            pin,
            key_id: token_key
                .id_hex
                .split(':')
                .filter(|part| !part.is_empty())
                .filter_map(|part| u8::from_str_radix(part, 16).ok())
                .collect(),
            public_key,
            last_error: RefCell::new(None),
        }
    }

    fn take_error(&self) -> Option<AppError> {
        self.last_error.borrow_mut().take()
    }
}

impl Keypair for TokenSigner<'_> {
    type VerifyingKey = TokenVerifyingKey;

    fn verifying_key(&self) -> Self::VerifyingKey {
        TokenVerifyingKey(self.public_key.clone())
    }
}

impl DynSignatureAlgorithmIdentifier for TokenSigner<'_> {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        Ok(AlgorithmIdentifierOwned {
            oid: SHA_256_WITH_RSA_ENCRYPTION,
            parameters: Some(Any::null()),
        })
    }
}

impl Signer<RsaSignature> for TokenSigner<'_> {
    fn try_sign(&self, message: &[u8]) -> Result<RsaSignature, signature::Error> {
        match self
            .service
            .sign_raw_sha256_rsa_pkcs(self.slot_id, self.pin, &self.key_id, message)
        {
            Ok(signature) => {
                RsaSignature::try_from(signature.as_slice()).map_err(|_| signature::Error::new())
            }
            Err(error) => {
                *self.last_error.borrow_mut() = Some(error);
                Err(signature::Error::new())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Known-good P-256 SubjectPublicKeyInfo (OpenSSL `ecparam -genkey` shape),
    /// shared with the hardware suite fixtures. The trailing 65 bytes are the
    /// uncompressed public point.
    const P256_SPKI_DER_HEX: &str = "\
3059301306072a8648ce3d020106082a8648ce3d030107034200\
04175ebc56e7c43decbe468a407305f02b3eb96ce33f378c5054d290662b1aea26\
71ffc43721676648a8566dd10ccc6a040f57af977b577d700092a02a394e826f";

    #[test]
    fn ec_public_key_matches_known_spki_der() {
        let expected = hex::decode(P256_SPKI_DER_HEX).expect("fixture DER");
        let point = &expected[expected.len() - 65..];
        let curve = crate::token::CURVES
            .iter()
            .find(|curve| curve.name == "P-256 (prime256v1)")
            .copied()
            .expect("P-256 curve entry");

        let artifact = ec_public_key(&curve, point).expect("EC SPKI build");
        assert_eq!(artifact.der, expected);
        assert!(artifact.pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(artifact.pem.ends_with("-----END PUBLIC KEY-----\n"));
    }

    #[test]
    fn ec_public_key_round_trips_through_parse_spki() {
        let expected = hex::decode(P256_SPKI_DER_HEX).expect("fixture DER");
        let point = &expected[expected.len() - 65..];
        let curve = crate::token::CURVES
            .iter()
            .find(|curve| curve.name == "P-256 (prime256v1)")
            .copied()
            .expect("P-256 curve entry");

        let artifact = ec_public_key(&curve, point).expect("EC SPKI build");
        match crate::pubkey::parse_spki(&artifact.der).expect("re-parse SPKI") {
            crate::pubkey::ImportedPublicKey::Ec(key) => {
                assert_eq!(key.curve.name, curve.name);
                assert_eq!(key.point, point);
            }
            other => panic!("expected an EC import, got {other:?}"),
        }
    }

    #[test]
    fn ec_public_key_rejects_empty_point() {
        let curve = crate::token::CURVES
            .iter()
            .find(|curve| curve.name == "P-256 (prime256v1)")
            .copied()
            .expect("P-256 curve entry");
        let error = ec_public_key(&curve, &[]).unwrap_err();
        assert_eq!(error.code, "invalid_public_key");
    }
}

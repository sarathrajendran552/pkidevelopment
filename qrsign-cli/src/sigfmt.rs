//! ECDSA signature format conversion between IEEE P1363 (`r || s`) and
//! ASN.1 DER (`SEQUENCE { r INTEGER, s INTEGER }`).
//!
//! PKCS#11 modules disagree on which encoding `CKM_ECDSA` and its hashing
//! variants use for C_Sign output and C_Verify input. The CLI accepts both
//! and converts around the format the token actually speaks, using the
//! component width implied by the key's curve.

use crate::{error::AppError, tlv};

pub(crate) const P1363: &str = "p1363";
pub(crate) const DER: &str = "der";

/// Parses a `--format` / `--signature-format` value.
pub(crate) fn parse_format(value: &str) -> Result<&'static str, AppError> {
    match value.trim().to_ascii_lowercase().as_str() {
        P1363 => Ok(P1363),
        DER => Ok(DER),
        other => Err(AppError::bad_request(
            "invalid_signature_format",
            format!("Unknown signature format {other:?}; expected p1363 or der."),
        )),
    }
}

fn invalid_der(detail: impl Into<String>) -> AppError {
    AppError::bad_request(
        "invalid_signature",
        format!("The signature is not a DER ECDSA signature: {}.", detail.into()),
    )
    .with_hint("Pass --format der only for `SEQUENCE { r INTEGER, s INTEGER }` signatures, or use --format p1363.")
}

/// Converts a fixed-width `r || s` signature into DER.
///
/// The two halves must be of equal length; their width is taken from the
/// input (for a P-256 key that is 32 + 32 = 64 bytes).
pub(crate) fn p1363_to_der(raw: &[u8]) -> Result<Vec<u8>, AppError> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return Err(AppError::bad_request(
            "invalid_signature",
            format!(
                "A P1363 ECDSA signature must have an even, non-zero byte length; got {} bytes.",
                raw.len()
            ),
        ));
    }
    let half = raw.len() / 2;
    let r = encode_integer(&raw[..half]);
    let s = encode_integer(&raw[half..]);
    let mut out = Vec::with_capacity(4 + r.len() + s.len());
    out.push(0x30);
    tlv::write_length(&mut out, r.len() + s.len());
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

/// Converts a DER `SEQUENCE { r INTEGER, s INTEGER }` signature into a
/// fixed-width `r || s` concatenation with `component_len` bytes per integer.
pub(crate) fn der_to_p1363(der: &[u8], component_len: usize) -> Result<Vec<u8>, AppError> {
    if component_len == 0 {
        return Err(AppError::internal(
            "Cannot convert an ECDSA signature for a zero-width curve component.",
        ));
    }
    let (tag, body, rest) = tlv::read_tlv(der).map_err(|detail| invalid_der(detail.to_string()))?;
    if tag != 0x30 {
        return Err(invalid_der(format!(
            "expected SEQUENCE tag 0x30, found 0x{tag:02x}"
        )));
    }
    if !rest.is_empty() {
        return Err(invalid_der("trailing bytes after the SEQUENCE"));
    }
    let (r_tag, r_value, rest) =
        tlv::read_tlv(body).map_err(|detail| invalid_der(detail.to_string()))?;
    let (s_tag, s_value, tail) =
        tlv::read_tlv(rest).map_err(|detail| invalid_der(detail.to_string()))?;
    if !tail.is_empty() {
        return Err(invalid_der("trailing bytes after the second INTEGER"));
    }
    let r = component(r_tag, r_value, "r", component_len)?;
    let s = component(s_tag, s_value, "s", component_len)?;
    let mut out = Vec::with_capacity(component_len * 2);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

/// Classifies a raw ECDSA signature returned by `C_Sign`.
///
/// A signature whose length matches `2 * component_len` is treated as P1363;
/// otherwise a valid DER sequence is required.
pub(crate) fn detect_format(raw: &[u8], component_len: usize) -> Result<&'static str, AppError> {
    if raw.len() == component_len * 2 {
        return Ok(P1363);
    }
    if der_to_p1363(raw, component_len).is_ok() {
        return Ok(DER);
    }
    Err(AppError::bad_request(
        "invalid_signature",
        format!(
            "The token returned a {} byte ECDSA signature for a {}-bit curve component; \
             expected {} bytes of P1363 or a DER SEQUENCE.",
            raw.len(),
            component_len * 8,
            component_len * 2
        ),
    )
    .with_details(format!("Signature bytes (hex): {}", hex::encode(raw))))
}

fn encode_integer(component: &[u8]) -> Vec<u8> {
    let start = component
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(component.len());
    let value = &component[start..];
    let mut out = Vec::with_capacity(value.len() + 4);
    out.push(0x02);
    if value.is_empty() {
        tlv::write_length(&mut out, 1);
        out.push(0x00);
        return out;
    }
    let needs_pad = value[0] & 0x80 != 0;
    tlv::write_length(&mut out, value.len() + usize::from(needs_pad));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(value);
    out
}

fn component(tag: u8, value: &[u8], name: &str, component_len: usize) -> Result<Vec<u8>, AppError> {
    if tag != 0x02 {
        return Err(invalid_der(format!(
            "expected INTEGER tag 0x02 for {name}, found 0x{tag:02x}"
        )));
    }
    let positive = tlv::positive_integer(value, name).map_err(invalid_der)?;
    if positive.len() > component_len {
        return Err(invalid_der(format!(
            "{name} is {} bytes, larger than the {component_len}-byte curve component",
            positive.len()
        )));
    }
    let mut out = vec![0u8; component_len];
    out[component_len - positive.len()..].copy_from_slice(positive);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Real P-256 signature over b"hello" (RFC 6979-independent sample).
    const P256_DER: &str = "3045022100ef5d6c2e69c61f9d6fcdd1a1b0b3fe73df0950ac45850b3677d115c5d7ac6e2302203e14ae1f4af6de36033acd29d16c79dbef214da14a7155ef2e78b1b404dd880e";
    const P256_P1363: &str = "ef5d6c2e69c61f9d6fcdd1a1b0b3fe73df0950ac45850b3677d115c5d7ac6e233e14ae1f4af6de36033acd29d16c79dbef214da14a7155ef2e78b1b404dd880e";

    // Real P-521 signature (66-byte components, long-form DER length).
    const P521_DER: &str = "308188024201d8306c74ca54a3bf4e150bb4793dcff732190d8be2a5c4083a036cd41a8605406cceff324d26e51c66f88a64a290fa82e67bed48c3a4ee3647666ce0e7fd129a70024201fde999523ab3536adf1b00322abe5a82af4f010fba2e5e2baa9e276559a3c16374616ec101fe7ece7ab4fde7a9312b333de7f95e982d109dd56d97278658647652";
    const P521_P1363: &str = "01d8306c74ca54a3bf4e150bb4793dcff732190d8be2a5c4083a036cd41a8605406cceff324d26e51c66f88a64a290fa82e67bed48c3a4ee3647666ce0e7fd129a7001fde999523ab3536adf1b00322abe5a82af4f010fba2e5e2baa9e276559a3c16374616ec101fe7ece7ab4fde7a9312b333de7f95e982d109dd56d97278658647652";

    #[test]
    fn p256_der_to_p1363_and_back() {
        let der = hex::decode(P256_DER).unwrap();
        let raw = der_to_p1363(&der, 32).unwrap();
        assert_eq!(hex::encode(&raw), P256_P1363);
        assert_eq!(p1363_to_der(&raw).unwrap(), der);
    }

    #[test]
    fn p521_uses_long_form_lengths() {
        let der = hex::decode(P521_DER).unwrap();
        let raw = der_to_p1363(&der, 66).unwrap();
        assert_eq!(hex::encode(&raw), P521_P1363);
        assert_eq!(p1363_to_der(&raw).unwrap(), der);
        assert_eq!(&der[..3], &[0x30, 0x81, 0x88]);
    }

    #[test]
    fn p1363_pads_short_and_high_bit_components() {
        // r = 0x0080 (needs a 0x00 pad for the high bit), s = 0x0001 (short).
        let raw = [0x00, 0x80, 0x00, 0x01];
        let der = p1363_to_der(&raw).unwrap();
        assert_eq!(der, [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01]);
        assert_eq!(der_to_p1363(&der, 2).unwrap(), raw);
        // A zero component encodes as INTEGER 0.
        assert_eq!(
            p1363_to_der(&[0x00, 0x00, 0x00, 0x01]).unwrap(),
            [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]
        );
    }

    #[test]
    fn rejects_malformed_p1363() {
        assert!(p1363_to_der(&[]).is_err());
        assert!(p1363_to_der(&[0x01, 0x02, 0x03]).is_err());
    }

    #[test]
    fn rejects_wrong_component_width_and_trailing_bytes() {
        let der = hex::decode(P256_DER).unwrap();
        assert!(der_to_p1363(&der, 16).is_err());
        let mut trailing = der.clone();
        trailing.push(0x00);
        assert!(der_to_p1363(&trailing, 32).is_err());
        assert!(der_to_p1363(&[0x02, 0x01, 0x01], 32).is_err());
    }

    #[test]
    fn detects_format_by_shape() {
        let der = hex::decode(P256_DER).unwrap();
        let raw = hex::decode(P256_P1363).unwrap();
        assert_eq!(detect_format(&der, 32).unwrap(), DER);
        assert_eq!(detect_format(&raw, 32).unwrap(), P1363);
        assert!(detect_format(&[0u8; 10], 32).is_err());
    }

    #[test]
    fn parses_format_names() {
        assert_eq!(parse_format("DER").unwrap(), DER);
        assert_eq!(parse_format(" p1363 ").unwrap(), P1363);
        assert!(parse_format("raw").is_err());
    }
}

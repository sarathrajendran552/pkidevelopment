//! Minimal DER TLV helpers shared by the signature and public-key parsers.
//!
//! Only definite-length encodings are accepted. Multi-byte lengths are
//! limited to four bytes, which is far beyond any object the CLI parses.

/// Reads one DER TLV from the front of `input`.
///
/// Returns `(tag, value, rest)` where `value` excludes tag and length and
/// `rest` is everything after the value. Errors are short static strings so
/// callers can wrap them in their own diagnostics.
pub(crate) fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), &'static str> {
    let (&tag, rest) = input.split_first().ok_or("truncated tag")?;
    let (&first, rest) = rest.split_first().ok_or("truncated length")?;
    let (length, body) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 {
            return Err("indefinite DER lengths are not supported");
        }
        if count > 4 {
            return Err("DER length is too large");
        }
        if rest.len() < count {
            return Err("truncated DER length");
        }
        let mut length = 0usize;
        for &byte in &rest[..count] {
            length = (length << 8) | usize::from(byte);
        }
        (length, &rest[count..])
    };
    if body.len() < length {
        return Err("truncated DER value");
    }
    Ok((tag, &body[..length], &body[length..]))
}

/// Appends a minimally encoded DER length.
pub(crate) fn write_length(out: &mut Vec<u8>, length: usize) {
    if length < 0x80 {
        out.push(length as u8);
        return;
    }
    let bytes = length.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len() - 1);
    out.push(0x80 | (bytes.len() - first) as u8);
    out.extend_from_slice(&bytes[first..]);
}

/// Returns the unsigned value bytes of a DER `INTEGER`'s contents.
///
/// Leading zero bytes are stripped (DER adds one when the high bit of the
/// first value byte is set) and negative values are rejected.
pub(crate) fn positive_integer<'a>(bytes: &'a [u8], name: &str) -> Result<&'a [u8], String> {
    if bytes.is_empty() {
        return Err(format!("{name} is an empty INTEGER"));
    }
    if bytes[0] & 0x80 != 0 {
        return Err(format!("{name} is negative"));
    }
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    if start == bytes.len() {
        return Err(format!("{name} is zero"));
    }
    Ok(&bytes[start..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_form_lengths() {
        let (tag, value, rest) = read_tlv(&[0x02, 0x02, 0x12, 0x34, 0xff]).unwrap();
        assert_eq!(tag, 0x02);
        assert_eq!(value, &[0x12, 0x34]);
        assert_eq!(rest, &[0xff]);

        let mut long = vec![0x30, 0x81, 0x80];
        long.extend(std::iter::repeat_n(0xab, 128));
        let (tag, value, rest) = read_tlv(&long).unwrap();
        assert_eq!(tag, 0x30);
        assert_eq!(value.len(), 128);
        assert!(rest.is_empty());
    }

    #[test]
    fn rejects_truncated_input() {
        assert!(read_tlv(&[]).is_err());
        assert!(read_tlv(&[0x02]).is_err());
        assert!(read_tlv(&[0x02, 0x03, 0x01]).is_err());
        assert!(read_tlv(&[0x02, 0x80]).is_err());
    }

    #[test]
    fn writes_minimal_lengths() {
        let mut out = Vec::new();
        write_length(&mut out, 0x7f);
        assert_eq!(out, [0x7f]);
        out.clear();
        write_length(&mut out, 0x80);
        assert_eq!(out, [0x81, 0x80]);
        out.clear();
        write_length(&mut out, 0x1234);
        assert_eq!(out, [0x82, 0x12, 0x34]);
    }

    #[test]
    fn strips_integer_zero_padding_and_rejects_negative() {
        assert_eq!(
            positive_integer(&[0x00, 0x80, 0x01], "r").unwrap(),
            &[0x80, 0x01]
        );
        assert_eq!(positive_integer(&[0x01], "r").unwrap(), &[0x01]);
        assert!(positive_integer(&[0x00], "r").is_err());
        assert!(positive_integer(&[], "r").is_err());
        assert!(positive_integer(&[0x80], "r").is_err());
    }
}

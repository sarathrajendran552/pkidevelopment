//! Canonical JSON document construction and the signed envelope format.
//!
//! The signature covers the exact bytes of:
//!
//! ```json
//! {"d":<original payload>,"t":<unix seconds>}
//! ```
//!
//! `serde_json` serialises struct fields in declaration order and object keys in
//! lexicographic order (its default map implementation is a `BTreeMap`). The
//! resulting bytes are compact JSON with no insignificant whitespace. This is
//! the canonical form users must reproduce to verify an envelope externally.

use crate::pki::error::AppError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The value returned by `POST /api/sign`.
///
/// Field order matters for readability only; the signature itself covers
/// [`canonical_signing_bytes`], not this full envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedEnvelope {
    /// The original JSON payload.
    pub d: Value,
    /// POSIX time in seconds at the moment of signing.
    pub t: i64,
    /// Base64-encoded RSA PKCS#1 v1.5 SHA-256 signature.
    pub s: String,
}

#[derive(Serialize)]
struct SigningDocument<'a> {
    d: &'a Value,
    t: i64,
}

/// Build the exact bytes that are signed by the token.
pub fn canonical_signing_bytes(payload: &Value, t: i64) -> Result<Vec<u8>, AppError> {
    serde_json::to_vec(&SigningDocument { d: payload, t }).map_err(|error| {
        AppError::internal(format!(
            "Could not serialise the canonical signing document: {error}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_document_is_compact_and_sorted() {
        let payload = serde_json::json!({
            "z": 1,
            "a": {"y": 2, "b": 3}
        });
        let bytes = canonical_signing_bytes(&payload, 42).expect("serialise");
        assert_eq!(
            String::from_utf8(bytes).expect("utf8"),
            r#"{"d":{"a":{"b":3,"y":2},"z":1},"t":42}"#
        );
    }

    #[test]
    fn envelope_keeps_the_required_field_names() {
        let envelope = SignedEnvelope {
            d: serde_json::json!({"id": "12345"}),
            t: 1_794_230_400,
            s: "BASE64".to_string(),
        };
        let encoded = serde_json::to_string(&envelope).expect("serialise");
        assert_eq!(
            encoded,
            r#"{"d":{"id":"12345"},"t":1794230400,"s":"BASE64"}"#
        );
    }
}

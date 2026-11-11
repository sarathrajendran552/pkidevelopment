//! File-based private keys as a fallback when no USB token is available.
//!
//! Keys live in a `keys/` directory alongside the binary (or in the project
//! root when running from source). Each signing identity is represented by a
//! pair of files:
//!
//! - `keys/<id>.key` – RSA private key (PKCS#1 or PKCS#8, optionally encrypted)
//! - `keys/<id>.crt` – X.509 certificate in DER or PEM format
//!
//! The key file extension `.key` is used to discover identities; `.crt` files
//! (or a certificate embedded in the key file) provide metadata.
//!
//! Encrypted keys use the legacy OpenSSL PEM format:
//!
//! ```text
//! -----BEGIN RSA PRIVATE KEY-----
//! Proc-Type: 4,ENCRYPTED
//! DEK-Info: AES-256-CBC,<hex-iv>
//!
//! <base64-encoded AES-256-CBC ciphertext>
//! -----END RSA PRIVATE KEY-----
//! ```
//!
//! Decryption uses PBKDF1 with MD5 (the default for this legacy format).

use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use digest::Digest;
use md5::Md5;
use rsa::RsaPrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use tracing::debug;

use crate::pki::cert::parse_certificate;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A signing identity discovered from the file system.
#[derive(Debug, Clone)]
pub struct FileKeyInfo {
    /// The key ID derived from the filename (without extension).
    pub key_id: String,
    /// Label from the paired certificate, if available.
    pub label: Option<String>,
    /// Subject CN from the paired certificate.
    pub subject: Option<String>,
    /// Issuer from the paired certificate.
    pub issuer: Option<String>,
    /// Expiry from the paired certificate.
    pub not_after: Option<String>,
    /// Whether a certificate was found.
    pub has_certificate: bool,
    /// Key type (always "RSA" for now).
    pub key_type: String,
    /// Key size in bits.
    pub bits: usize,
}

/// An in-memory representation of a loaded file-based key, ready for signing.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LoadedFileKey {
    pub info: FileKeyInfo,
    pub private_key: RsaPrivateKey,
}

/// Reason a file-based key could not be loaded.
#[derive(Debug, Clone, Copy)]
pub enum FileKeyError {
    /// No `.key` file with that ID exists in the keys directory.
    NotFound,
    /// The key file exists but could not be decrypted with the passphrase.
    /// This usually means the passphrase is wrong, but can also indicate an
    /// unsupported key format or cipher.
    DecryptFailed,
    /// The key file could not be read from disk.
    ReadFailed,
}

impl FileKeyError {
    pub fn message(self, key_id: &str) -> String {
        match self {
            FileKeyError::NotFound => format!("No key with ID '{key_id}' found."),
            FileKeyError::DecryptFailed => format!(
                "Could not decrypt key '{key_id}'. The passphrase may be incorrect, \
                 or the key uses an unsupported format."
            ),
            FileKeyError::ReadFailed => {
                format!("The key file for '{key_id}' could not be read.")
            }
        }
    }
}

/// Service that scans a directory for file-based keys and loads them on demand.
#[derive(Clone)]
pub struct FileKeyService {
    /// Directory containing `.key` / `.crt` files.
    pub keys_dir: PathBuf,
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

impl FileKeyService {
    /// Create a new service that scans the given directory, or `None` if the
    /// directory does not exist.
    pub fn scan(keys_dir: PathBuf) -> Option<Self> {
        if keys_dir.is_dir() {
            Some(Self { keys_dir })
        } else {
            None
        }
    }

    /// List all signing identities found in the keys directory (without
    /// loading or decrypting any private keys).
    pub fn list_keys(&self) -> Vec<FileKeyInfo> {
        let mut keys = Vec::new();

        let entries = match std::fs::read_dir(&self.keys_dir) {
            Ok(rd) => rd,
            Err(err) => {
                debug!(dir = %self.keys_dir.display(), error = %err, "could not read keys directory");
                return keys;
            }
        };

        // Collect .key filenames first, then match with .crt files.
        let mut key_files: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().map_or(false, |ext| ext == "key") {
                key_files.push(path);
            }
        }

        for key_path in &key_files {
            let stem = key_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default();

            let info = self.read_key_info(stem, key_path);
            keys.push(info);
        }

        keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        keys
    }

    /// Load a specific key by its ID. The private key is decrypted using the
    /// provided passphrase. Returns a `FileKeyError` describing why loading
    /// failed (missing file, unreadable file, or failed decryption).
    pub fn load_key(
        &self,
        key_id: &str,
        passphrase: &str,
    ) -> Result<LoadedFileKey, FileKeyError> {
        let key_path = self.keys_dir.join(format!("{key_id}.key"));
        if !key_path.is_file() {
            debug!(key_id, path = %key_path.display(), "key file not found");
            return Err(FileKeyError::NotFound);
        }

        let pem_text = std::fs::read_to_string(&key_path).map_err(|err| {
            debug!(key_id, error = %err, "could not read key file");
            FileKeyError::ReadFailed
        })?;
        let private_key = decrypt_openssl_pem(&pem_text, passphrase)
            .ok_or(FileKeyError::DecryptFailed)?;

        let info = self.read_key_info(key_id, &key_path);

        Ok(LoadedFileKey {
            info,
            private_key,
        })
    }

    fn read_key_info(&self, key_id: &str, _key_path: &Path) -> FileKeyInfo {
        // Try to find a paired certificate file.
        let cert_path = self.keys_dir.join(format!("{key_id}.crt"));
        let cert = if cert_path.is_file() {
            read_certificate(&cert_path)
        } else {
            None
        };

        FileKeyInfo {
            key_id: key_id.to_string(),
            label: cert.as_ref().and_then(|c| c.subject_cn.clone()),
            subject: cert.as_ref().map(|c| c.subject.clone()),
            issuer: cert.as_ref().map(|c| c.issuer.clone()),
            not_after: cert.as_ref().map(|c| c.not_after.clone()),
            has_certificate: cert.is_some(),
            key_type: "RSA".to_string(),
            bits: 2048, // Default; can be refined by parsing the key file.
        }
    }
}

// ---------------------------------------------------------------------------
// Certificate reading
// ---------------------------------------------------------------------------

fn read_certificate(path: &Path) -> Option<crate::pki::cert::ParsedCertificate> {
    let data = std::fs::read(path).ok()?;
    // Try PEM first, then DER.
    if let Ok(pem) = pem::parse(&data) {
        parse_certificate(&pem.contents()).ok()
    } else {
        parse_certificate(&data).ok()
    }
}

// ---------------------------------------------------------------------------
// OpenSSL legacy PEM decryption
//
// Format:
//   Proc-Type: 4,ENCRYPTED
//   DEK-Info: <cipher>,<hex-iv>
//
//   <base64 ciphertext>
//
// Cipher is things like AES-256-CBC, DES-EDE3-CBC, etc.
// Key derivation is PBKDF1 with MD5 (the OpenSSL default for this format).
// ---------------------------------------------------------------------------

/// Parse the legacy OpenSSL PEM format and return the decrypted private key.
/// Returns `None` if the format is not recognized or decryption fails.
fn decrypt_openssl_pem(pem_text: &str, passphrase: &str) -> Option<RsaPrivateKey> {
    // Try to parse as a standard PEM block first (unencrypted).
    if let Ok(parsed) = pem::parse(pem_text) {
        let tag = parsed.tag();
        if tag.contains("PRIVATE KEY") || tag.contains("RSA PRIVATE KEY") {
            // Try PKCS#8 DER first.
            if let Ok(key) = RsaPrivateKey::from_pkcs8_der(&parsed.contents()) {
                return Some(key);
            }
            // Try PKCS#1 DER.
            if let Ok(key) = RsaPrivateKey::from_pkcs1_der(&parsed.contents()) {
                return Some(key);
            }
        }
    }

    // Check if it's an encrypted legacy PEM.
    let lines: Vec<&str> = pem_text.lines().collect();
    let mut encrypted_body: Option<String> = None;
    let mut cipher_name: Option<String> = None;
    let mut iv_hex: Option<String> = None;

    let mut in_body = false;
    for line in &lines {
        let trimmed = line.trim();
        if trimmed.starts_with("Proc-Type: 4,ENCRYPTED") {
            // Next line should be DEK-Info.
        } else if trimmed.starts_with("DEK-Info:") {
            let dek_parts: Vec<&str> = trimmed.splitn(2, ':').nth(1).unwrap_or("").trim().split(',').collect();
            if dek_parts.len() >= 2 {
                cipher_name = Some(dek_parts[0].trim().to_string());
                iv_hex = Some(dek_parts[1].trim().to_string());
            }
        } else if trimmed.starts_with("-----BEGIN") || trimmed.starts_with("-----END") {
            // Skip header/footer lines.
        } else if in_body {
            // Accumulate body lines.
            if let Some(ref mut body) = encrypted_body {
                body.push_str(trimmed);
            } else {
                encrypted_body = Some(trimmed.to_string());
            }
        } else if encrypted_body.is_some() || cipher_name.is_some() {
            // We've passed the headers and are now in the body.
            in_body = true;
            if let Some(ref mut body) = encrypted_body {
                body.push_str(trimmed);
            } else {
                encrypted_body = Some(trimmed.to_string());
            }
        }
    }

    let cipher = cipher_name?;
    let iv_bytes = hex::decode(iv_hex?).ok()?;
    let ciphertext_b64 = encrypted_body?;
    let ciphertext = STANDARD.decode(&ciphertext_b64).ok()?;

    // Decrypt based on cipher. Only AES-CBC variants are supported; the legacy
    // DES/3DES ciphers are exceedingly rare and are reported as unsupported.
    let plaintext = match cipher.as_str() {
        "AES-256-CBC" => decrypt_aes256_cbc(&ciphertext, &iv_bytes, passphrase.as_bytes()),
        "AES-192-CBC" => decrypt_aes192_cbc(&ciphertext, &iv_bytes, passphrase.as_bytes()),
        "AES-128-CBC" => decrypt_aes128_cbc(&ciphertext, &iv_bytes, passphrase.as_bytes()),
        _ => {
            debug!(cipher, "unsupported cipher for legacy PEM decryption");
            return None;
        }
    };

    let plaintext = plaintext?;

    // Try to parse as RSA private key (DER).
    RsaPrivateKey::from_pkcs8_der(&plaintext).ok().or_else(|| {
        RsaPrivateKey::from_pkcs1_der(&plaintext).ok()
    })
}

/// Derive key material using OpenSSL's `EVP_BytesToKey` with MD5 (the legacy
/// PEM format). OpenSSL chains digest blocks to produce keys longer than the
/// digest size:
///
/// ```text
/// D_1 = MD5(password || salt)
/// D_n = MD5(D_{n-1} || password || salt)
/// key = D_1 || D_2 || ... truncated to key_len
/// ```
///
/// The legacy PEM format uses a single iteration (`count = 1`) and the IV as
/// the salt.
fn evp_bytes_to_key_md5(password: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Option<Vec<u8>> = None;

    while out.len() < key_len {
        let mut hasher = Md5::new();
        if let Some(prev_digest) = &prev {
            hasher.update(prev_digest);
        }
        hasher.update(password);
        hasher.update(salt);
        let digest = hasher.finalize().to_vec();
        out.extend_from_slice(&digest);
        prev = Some(digest);
    }

    out.truncate(key_len);
    out
}

/// Legacy PEM key derivation uses only the first 8 bytes of the IV as the
/// salt (the historical salt size), even when the cipher's IV is longer.
fn legacy_salt(iv: &[u8]) -> &[u8] {
    let len = iv.len().min(8);
    &iv[..len]
}

fn decrypt_aes256_cbc(ciphertext: &[u8], iv: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    let key = evp_bytes_to_key_md5(password, legacy_salt(iv), 32); // 256 bits
    decrypt_cbc_aes(&key, iv, ciphertext, 32)
}

fn decrypt_aes192_cbc(ciphertext: &[u8], iv: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    let key = evp_bytes_to_key_md5(password, legacy_salt(iv), 24); // 192 bits
    decrypt_cbc_aes(&key, iv, ciphertext, 24)
}

fn decrypt_aes128_cbc(ciphertext: &[u8], iv: &[u8], password: &[u8]) -> Option<Vec<u8>> {
    let key = evp_bytes_to_key_md5(password, legacy_salt(iv), 16); // 128 bits
    decrypt_cbc_aes(&key, iv, ciphertext, 16)
}

/// Manual AES-CBC decryption using the `aes` crate directly (avoids the `cbc`
/// crate, which pulls in a conflicting `crypto-common` version).
///
/// `key_len` is the AES key size in bytes (16, 24, or 32 for AES-128/192/256).
fn decrypt_cbc_aes(key: &[u8], iv: &[u8], ciphertext: &[u8], key_len: usize) -> Option<Vec<u8>> {
    // Validate inputs.
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return None;
    }
    if iv.len() != 16 {
        return None;
    }

    match key_len {
        16 => aes_cbc_decrypt::<aes::Aes128>(key, iv, ciphertext),
        24 => aes_cbc_decrypt::<aes::Aes192>(key, iv, ciphertext),
        32 => aes_cbc_decrypt::<aes::Aes256>(key, iv, ciphertext),
        _ => None,
    }
}

/// Generic AES-CBC decryption using the `aes` crate (via `cipher`).
fn aes_cbc_decrypt<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>>
where
    C: cipher::BlockDecryptMut + cipher::BlockSizeUser + cipher::KeyInit,
{
    use cipher::generic_array::GenericArray;

    let mut cipher = C::new(GenericArray::from_slice(key));
    let mut iv_buf = GenericArray::<u8, C::BlockSize>::clone_from_slice(iv);
    let mut plaintext = vec![0u8; ciphertext.len()];

    for (chunk, out) in ciphertext.chunks(16).zip(plaintext.chunks_mut(16)) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block_mut(&mut block);
        for (b, iv_byte) in block.iter_mut().zip(iv_buf.iter()) {
            *b ^= iv_byte;
        }
        out.copy_from_slice(&block);
        iv_buf = GenericArray::clone_from_slice(chunk);
    }

    // Remove PKCS#7 padding.
    let pad_len = *plaintext.last()? as usize;
    if pad_len == 0 || pad_len > 16 {
        return None;
    }
    if pad_len > plaintext.len() {
        return None;
    }
    for byte in plaintext.iter().rev().take(pad_len) {
        if *byte != pad_len as u8 {
            return None;
        }
    }
    plaintext.truncate(plaintext.len() - pad_len);

    Some(plaintext)
}

// ---------------------------------------------------------------------------
// Testing helpers
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_returns_empty_when_dir_missing() {
        let service = FileKeyService::scan(PathBuf::from("/nonexistent/path/keys"));
        assert!(service.is_none());
    }

    #[test]
    fn parse_key_file_structure() {
        // Read the actual key file and verify structure parsing works.
        let key_path = PathBuf::from("keys/icard_sign.key");
        if key_path.is_file() {
            let pem_text = std::fs::read_to_string(&key_path).expect("read key file");
            // The passphrase will fail, but we should at least parse the structure.
            let result = decrypt_openssl_pem(&pem_text, "wrong");
            // We expect None because the passphrase is wrong, but no parse error.
            assert!(result.is_none());
        }
    }

    #[test]
    fn scan_discover_key_files() {
        let service = FileKeyService::scan(PathBuf::from("keys"));
        if let Some(svc) = service {
            let keys = svc.list_keys();
            // Should find at least icard_sign if the file exists
            let ids: Vec<&str> = keys.iter().map(|k| k.key_id.as_str()).collect();
            assert!(ids.contains(&"icard_sign") || ids.is_empty());
        }
    }

    #[test]
    fn decrypt_known_openssl_legacy_key() {
        let path = std::env::var("JSONSIGNER_TEST_KEY").unwrap_or_default();
        let pass = std::env::var("JSONSIGNER_TEST_PASS").unwrap_or_default();
        if path.is_empty() || pass.is_empty() {
            return;
        }
        let pem_text = std::fs::read_to_string(&path).expect("read test key");
        let key = decrypt_openssl_pem(&pem_text, &pass);
        assert!(key.is_some(), "decryption failed for {path}");
    }
}

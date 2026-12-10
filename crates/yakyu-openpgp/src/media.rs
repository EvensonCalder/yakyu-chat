// @scope.file yakyu_openpgp.media
// @hash sha256:bc6ba9eab0a336af
// XEP-0454 (`aesgcm://`) media encryption, decryption, and URI formatting/parsing using AES-256-GCM. Generates a fresh CSPRNG 12-byte IV and 32-byte key per file, preserves 16-byte legacy IV decryption compatibility, redacts/zeroizes key fragments on drop, and strictly rejects non-HTTPS URLs or tampered ciphertexts.

use aes_gcm::{
    aead::{consts::U16, Aead, KeyInit},
    aes::Aes256,
    Aes256Gcm, AesGcm, Nonce,
};
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use std::sync::atomic::Ordering;
use thiserror::Error;

/// Standard XEP-0454 AES-GCM IV size (12 bytes / 96 bits).
pub const AESGCM_IV_BYTES: usize = 12;

/// Legacy XEP-0454 IV size accepted on decode/decrypt for historical client
/// interoperability (16 bytes / 128 bits).
pub const AESGCM_LEGACY_IV_BYTES: usize = 16;

/// AES-256 key size (32 bytes / 256 bits).
pub const AESGCM_KEY_BYTES: usize = 32;

/// Appended AES-GCM authentication tag size (16 bytes / 128 bits).
pub const AESGCM_TAG_BYTES: usize = 16;

const HEX_FRAGMENT_STANDARD_LEN: usize = (AESGCM_IV_BYTES + AESGCM_KEY_BYTES) * 2; // 88
const HEX_FRAGMENT_LEGACY_LEN: usize = (AESGCM_LEGACY_IV_BYTES + AESGCM_KEY_BYTES) * 2; // 96

type Aes256Gcm16 = AesGcm<Aes256, U16>;

/// One-shot XEP-0454 key + IV pair carried in an `aesgcm://` URL fragment.
/// Redacts its contents in `Debug` and zeroizes memory on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct AesgcmFragment {
    /// 12-byte IV (standard) or 16-byte IV (legacy decode compatibility).
    pub iv: Vec<u8>,
    /// 32-byte AES-256 key.
    pub key: [u8; AESGCM_KEY_BYTES],
}

impl AesgcmFragment {
    /// Hex-encode as `<hex(iv)><hex(key)>` (88 lowercase hex chars for standard
    /// 12-byte IV + 32-byte key).
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity((self.iv.len() + self.key.len()) * 2);
        out.push_str(&hex::encode(&self.iv));
        out.push_str(&hex::encode(self.key));
        out
    }

    /// Decode a hex fragment containing `iv || key` (accepts 88 hex chars for
    /// 12-byte IV + 32-byte key, or 96 hex chars for 16-byte legacy IV + 32-byte key).
    pub fn from_hex(fragment: &str) -> Result<Self, MediaCryptoError> {
        let iv_len = match fragment.len() {
            HEX_FRAGMENT_STANDARD_LEN => AESGCM_IV_BYTES,
            HEX_FRAGMENT_LEGACY_LEN => AESGCM_LEGACY_IV_BYTES,
            other => {
                return Err(MediaCryptoError::InvalidFragment(format!(
                    "expected {HEX_FRAGMENT_STANDARD_LEN} or {HEX_FRAGMENT_LEGACY_LEN} hex chars, got {other}"
                )));
            }
        };
        let mut bytes = hex::decode(fragment)
            .map_err(|e| MediaCryptoError::InvalidFragment(format!("non-hex fragment: {e}")))?;
        let (iv_slice, key_slice) = bytes.split_at(iv_len);
        let mut key = [0u8; AESGCM_KEY_BYTES];
        key.copy_from_slice(key_slice);
        let iv = iv_slice.to_vec();
        for b in bytes.iter_mut() {
            // SAFETY: valid mutable reference to owned byte.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        bytes.clear();
        Ok(Self { iv, key })
    }
}

impl fmt::Debug for AesgcmFragment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AesgcmFragment")
            .field("iv_len", &self.iv.len())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Drop for AesgcmFragment {
    fn drop(&mut self) {
        for b in self.iv.iter_mut() {
            // SAFETY: valid mutable reference to owned byte.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        for b in self.key.iter_mut() {
            // SAFETY: valid mutable reference to owned byte.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        self.iv.clear();
    }
}

/// Decoded components of an `aesgcm://` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAesgcmUrl {
    /// HTTPS URL (without `#fragment`) ready for HTTP ciphertext retrieval.
    pub https_url: String,
    /// Decoded IV and AES-256 key from the URI fragment.
    pub fragment: AesgcmFragment,
}

/// Errors returned by XEP-0454 media encryption, decryption, and URI helpers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MediaCryptoError {
    #[error("invalid AES-GCM IV length: {0} bytes")]
    InvalidIvLength(usize),
    #[error("AES-256-GCM encryption failed")]
    EncryptionFailed,
    #[error("AES-256-GCM authentication or decryption failed")]
    AuthenticationFailed,
    #[error("invalid aesgcm URL: {0}")]
    InvalidUrl(String),
    #[error("invalid aesgcm fragment: {0}")]
    InvalidFragment(String),
}

/// Encrypt raw file bytes with a freshly generated CSPRNG 12-byte IV and
/// 32-byte AES-256-GCM key. Returns `(ciphertext_with_16byte_tag, fragment)`.
pub fn encrypt_media_bytes(
    plaintext: &[u8],
) -> Result<(Vec<u8>, AesgcmFragment), MediaCryptoError> {
    let mut key = [0u8; AESGCM_KEY_BYTES];
    let mut iv = [0u8; AESGCM_IV_BYTES];
    OsRng.fill_bytes(&mut key);
    OsRng.fill_bytes(&mut iv);

    let cipher =
        Aes256Gcm::new_from_slice(&key).map_err(|_| MediaCryptoError::EncryptionFailed)?;
    let nonce = Nonce::from_slice(&iv);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| MediaCryptoError::EncryptionFailed)?;

    Ok((
        ciphertext,
        AesgcmFragment {
            iv: iv.to_vec(),
            key,
        },
    ))
}

/// Decrypt AES-256-GCM ciphertext (with trailing 16-byte authentication tag)
/// using `fragment`. Supports standard 12-byte IVs and legacy 16-byte IVs.
/// Fails closed with [`MediaCryptoError::AuthenticationFailed`] on any
/// tampering or wrong key/IV.
pub fn decrypt_media_bytes(
    ciphertext: &[u8],
    fragment: &AesgcmFragment,
) -> Result<Vec<u8>, MediaCryptoError> {
    match fragment.iv.len() {
        AESGCM_IV_BYTES => {
            let cipher = Aes256Gcm::new_from_slice(&fragment.key)
                .map_err(|_| MediaCryptoError::AuthenticationFailed)?;
            let nonce = Nonce::from_slice(&fragment.iv);
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|_| MediaCryptoError::AuthenticationFailed)
        }
        AESGCM_LEGACY_IV_BYTES => {
            let cipher = Aes256Gcm16::new_from_slice(&fragment.key)
                .map_err(|_| MediaCryptoError::AuthenticationFailed)?;
            let nonce = Nonce::from_slice(&fragment.iv);
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|_| MediaCryptoError::AuthenticationFailed)
        }
        other => Err(MediaCryptoError::InvalidIvLength(other)),
    }
}

/// Build an `aesgcm://host/path[?query]#<hex(iv||key)>` URI from an HTTPS
/// upload URL and a standard 12-byte-IV [`AesgcmFragment`].
///
/// Rejects non-HTTPS URLs and strips any pre-existing `#fragment` or userinfo.
pub fn format_aesgcm_url(
    https_url: &str,
    fragment: &AesgcmFragment,
) -> Result<String, MediaCryptoError> {
    if fragment.iv.len() != AESGCM_IV_BYTES {
        return Err(MediaCryptoError::InvalidIvLength(fragment.iv.len()));
    }
    let trimmed = https_url.trim();
    if !trimmed
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        return Err(MediaCryptoError::InvalidUrl(
            "base URL must use https:// scheme".to_string(),
        ));
    }
    let rest = &trimmed[8..];
    // Drop any existing `#fragment` on the upload URL.
    let without_frag = rest.split('#').next().unwrap_or("");
    // Separate authority from path+query.
    let (authority, path_and_query) = match without_frag.find(['/', '?']) {
        Some(idx) => (&without_frag[..idx], &without_frag[idx..]),
        None => (without_frag, "/"),
    };
    // Strip userinfo (`user:pass@host`) if present, matching AesgcmUri.ts (`url.host`).
    let host = match authority.rsplit_once('@') {
        Some((_, h)) => h,
        None => authority,
    };
    validate_host(host)?;
    let normalized_tail = if path_and_query.starts_with('?') {
        format!("/{path_and_query}")
    } else {
        path_and_query.to_string()
    };
    Ok(format!(
        "aesgcm://{host}{normalized_tail}#{}",
        fragment.to_hex()
    ))
}

/// Parse an `aesgcm://` URI into its fetchable `https://` URL (without
/// fragment) and its [`AesgcmFragment`] (IV + AES-256 key).
pub fn parse_aesgcm_url(uri: &str) -> Result<ParsedAesgcmUrl, MediaCryptoError> {
    if !is_aesgcm_uri(uri) {
        return Err(MediaCryptoError::InvalidUrl(
            "scheme must be aesgcm://".to_string(),
        ));
    }
    let Some((without_frag, frag_hex)) = uri.split_once('#') else {
        return Err(MediaCryptoError::InvalidUrl(
            "missing # fragment with IV and key".to_string(),
        ));
    };
    let fragment = AesgcmFragment::from_hex(frag_hex)?;
    let body = &without_frag["aesgcm://".len()..];
    if body.is_empty()
        || body.contains('\\')
        || body.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MediaCryptoError::InvalidUrl(
            "body is not a valid URL".to_string(),
        ));
    }
    let authority = match body.find(['/', '?']) {
        Some(idx) => &body[..idx],
        None => body,
    };
    if authority.contains('@') {
        return Err(MediaCryptoError::InvalidUrl(
            "userinfo is not permitted in aesgcm URL".to_string(),
        ));
    }
    validate_host(authority)?;

    Ok(ParsedAesgcmUrl {
        https_url: format!("https://{body}"),
        fragment,
    })
}

/// Fast case-insensitive ASCII prefix check for `aesgcm://` URIs (e.g. to refuse linkification).
pub fn is_aesgcm_uri(value: &str) -> bool {
    value
        .as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"aesgcm://"))
}

fn validate_host(authority: &str) -> Result<(), MediaCryptoError> {
    if authority.is_empty()
        || authority.contains(['\\', '@', '/', '?', '#'])
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MediaCryptoError::InvalidUrl(
            "URL must contain a valid non-empty host".to_string(),
        ));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err(MediaCryptoError::InvalidUrl(
                "unterminated IPv6 host literal".to_string(),
            ));
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(MediaCryptoError::InvalidUrl(
                "invalid IPv6 host literal".to_string(),
            ));
        }
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return Err(MediaCryptoError::InvalidUrl(
                    "invalid port suffix after IPv6 host".to_string(),
                ));
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return Err(MediaCryptoError::InvalidUrl("invalid port".to_string()));
            }
        }
        return Ok(());
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty() || host.contains(':') {
        return Err(MediaCryptoError::InvalidUrl(
            "URL must contain a valid non-empty host".to_string(),
        ));
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return Err(MediaCryptoError::InvalidUrl("invalid port".to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aesgcm_encrypt_decrypt_and_url_roundtrip() {
        let plaintext = b"encrypted attachment bytes for XEP-0454";
        let (ciphertext, fragment) = encrypt_media_bytes(plaintext).unwrap();
        assert_eq!(ciphertext.len(), plaintext.len() + AESGCM_TAG_BYTES);
        assert_eq!(fragment.iv.len(), AESGCM_IV_BYTES);
        assert_eq!(fragment.to_hex().len(), 88);

        let uri = format_aesgcm_url(
            "https://upload.example.org/slot/abc123.bin?sig=xyz",
            &fragment,
        )
        .unwrap();
        assert!(is_aesgcm_uri(&uri));
        assert!(is_aesgcm_uri(&uri.replacen("aesgcm://", "AESGCM://", 1)));
        assert!(is_aesgcm_uri(&uri.replacen("aesgcm://", "AeSgCm://", 1)));
        assert!(uri.starts_with("aesgcm://upload.example.org/slot/abc123.bin?sig=xyz#"));

        let parsed = parse_aesgcm_url(&uri).unwrap();
        assert_eq!(
            parsed.https_url,
            "https://upload.example.org/slot/abc123.bin?sig=xyz"
        );
        assert_eq!(parsed.fragment, fragment);

        let recovered = decrypt_media_bytes(&ciphertext, &parsed.fragment).unwrap();
        assert_eq!(recovered, plaintext);

        // Tampered ciphertext must fail closed.
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0xff;
        assert_eq!(
            decrypt_media_bytes(&tampered, &parsed.fragment),
            Err(MediaCryptoError::AuthenticationFailed)
        );
    }

    #[test]
    fn supports_legacy_16_byte_iv_decode_and_decrypt() {
        let mut key = [0u8; AESGCM_KEY_BYTES];
        let mut iv16 = [0u8; AESGCM_LEGACY_IV_BYTES];
        OsRng.fill_bytes(&mut key);
        OsRng.fill_bytes(&mut iv16);

        let cipher = Aes256Gcm16::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(Nonce::from_slice(&iv16), b"legacy-16-byte-iv".as_ref())
            .unwrap();

        let uri = format!(
            "aesgcm://legacy.example.org/file.jpg#{}{}",
            hex::encode(iv16),
            hex::encode(key)
        );
        let parsed = parse_aesgcm_url(&uri).unwrap();
        assert_eq!(parsed.fragment.iv.len(), 16);
        let pt = decrypt_media_bytes(&ct, &parsed.fragment).unwrap();
        assert_eq!(pt, b"legacy-16-byte-iv");
    }

    #[test]
    fn rejects_non_https_and_malformed_aesgcm_urls() {
        let (_, frag) = encrypt_media_bytes(b"data").unwrap();
        assert!(format_aesgcm_url("http://insecure.example.org/a.bin", &frag).is_err());
        // Multi-byte UTF-8 input whose byte index 8 falls inside a codepoint must return Err, never panic.
        assert!(matches!(
            format_aesgcm_url("aéééé", &frag),
            Err(MediaCryptoError::InvalidUrl(_))
        ));
        assert!(parse_aesgcm_url("https://example.org/a.bin#deadbeef").is_err());
        assert!(parse_aesgcm_url("aesgcm://example.org/a.bin").is_err());
        assert!(parse_aesgcm_url("aesgcm://example.org/a.bin#short").is_err());
        assert!(parse_aesgcm_url(&format!("aesgcm://example.org/a.bin#{}", "z".repeat(88))).is_err());
    }

    #[test]
    fn parse_aesgcm_url_rejects_backslash_and_userinfo() {
        let (_, frag) = encrypt_media_bytes(b"data").unwrap();
        let hex = frag.to_hex();
        assert!(parse_aesgcm_url(&format!("aesgcm://user:pass@example.org/a.bin#{hex}")).is_err());
        assert!(parse_aesgcm_url(&format!("aesgcm://attacker.org\\@example.org/a.bin#{hex}")).is_err());
        assert!(parse_aesgcm_url(&format!("aesgcm://example.org\\path/a.bin#{hex}")).is_err());
        assert!(parse_aesgcm_url(&format!("aesgcm://example.org:99999/a.bin#{hex}")).is_err());
        // Valid IPv6 literal with port is still accepted.
        let ok = parse_aesgcm_url(&format!("aesgcm://[2001:db8::1]:8443/a.bin#{hex}")).unwrap();
        assert_eq!(ok.https_url, "https://[2001:db8::1]:8443/a.bin");
    }
}

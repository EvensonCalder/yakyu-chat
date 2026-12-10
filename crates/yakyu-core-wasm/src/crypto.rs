// @scope.file yakyu_core_wasm.crypto
// @hash sha256:e547fa7d277e6594
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core_wasm.error sha256:1bcbe7385f34d4fa
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref default yakyu_openpgp.media sha256:bc6ba9eab0a336af
// @ref default yakyu_openpgp.trust sha256:1393532151b88382
// Standalone pure-crypto WebAssembly helpers backed directly by `yakyu-openpgp` for Web Worker golden-vector parity checks (certificate inspection, XEP-0454 AES-256-GCM media crypto, and TrustStateSeal v2 verification).

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use yakyu_openpgp::{
    decrypt_media_bytes, encrypt_media_bytes, format_aesgcm_url as openpgp_format_aesgcm_url,
    inspect_key_fingerprint as openpgp_inspect_key_fingerprint, parse_aesgcm_url,
    parse_trust_records, validate_cert, verify_trust_state_seal_armored, AesgcmFragment,
    TrustStateStatus, TrustStateVerdict,
};

use crate::error::{to_js_error, WasmErrorPayload};

/// JSON payload returned by [`encrypt_media_aesgcm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmEncryptedMedia {
    pub ciphertext_base64: String,
    pub fragment_hex: String,
    pub iv_hex: String,
    pub key_hex: String,
}

/// JSON payload returned by [`parse_aesgcm_url_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmParsedAesgcmUrl {
    pub https_url: String,
    pub fragment_hex: String,
    pub iv_hex: String,
    pub key_hex: String,
}

pub(crate) fn inspect_key_fingerprint_inner(armored: &str) -> Result<String, WasmErrorPayload> {
    openpgp_inspect_key_fingerprint(armored)
        .map_err(|e| WasmErrorPayload::new("openpgp_error", format!("{e:#}")))
}

pub(crate) fn validate_cert_json_inner(public_armored: &str) -> Result<String, WasmErrorPayload> {
    let validation = validate_cert(public_armored)
        .map_err(|e| WasmErrorPayload::new("openpgp_error", format!("{e:#}")))?;
    serde_json::to_string(&validation)
        .map_err(|e| WasmErrorPayload::new("internal_error", format!("serialize validation: {e}")))
}

pub(crate) fn encrypt_media_aesgcm_inner(
    plaintext: &[u8],
) -> Result<WasmEncryptedMedia, WasmErrorPayload> {
    let (ciphertext, fragment) = encrypt_media_bytes(plaintext)
        .map_err(|e| WasmErrorPayload::new("media_crypto_error", e.to_string()))?;
    Ok(WasmEncryptedMedia {
        ciphertext_base64: B64.encode(&ciphertext),
        fragment_hex: fragment.to_hex(),
        iv_hex: hex::encode(&fragment.iv),
        key_hex: hex::encode(fragment.key),
    })
}

pub(crate) fn decrypt_media_aesgcm_inner(
    ciphertext: &[u8],
    fragment_hex: &str,
) -> Result<Vec<u8>, WasmErrorPayload> {
    let fragment = AesgcmFragment::from_hex(fragment_hex)
        .map_err(|e| WasmErrorPayload::new("invalid_argument", e.to_string()))?;
    decrypt_media_bytes(ciphertext, &fragment)
        .map_err(|e| WasmErrorPayload::new("media_crypto_error", e.to_string()))
}

pub(crate) fn format_aesgcm_url_inner(
    https_url: &str,
    fragment_hex: &str,
) -> Result<String, WasmErrorPayload> {
    let fragment = AesgcmFragment::from_hex(fragment_hex)
        .map_err(|e| WasmErrorPayload::new("invalid_argument", e.to_string()))?;
    openpgp_format_aesgcm_url(https_url, &fragment)
        .map_err(|e| WasmErrorPayload::new("invalid_argument", e.to_string()))
}

pub(crate) fn parse_aesgcm_url_json_inner(
    aesgcm_uri: &str,
) -> Result<WasmParsedAesgcmUrl, WasmErrorPayload> {
    let parsed = parse_aesgcm_url(aesgcm_uri)
        .map_err(|e| WasmErrorPayload::new("invalid_argument", e.to_string()))?;
    Ok(WasmParsedAesgcmUrl {
        https_url: parsed.https_url,
        fragment_hex: parsed.fragment.to_hex(),
        iv_hex: hex::encode(&parsed.fragment.iv),
        key_hex: hex::encode(parsed.fragment.key),
    })
}

pub(crate) fn verify_trust_seal_json_inner(
    seal_armored: Option<&str>,
    seal_written: bool,
    trust_records_json: &str,
    own_secret_armoreds_json: &str,
    own_public_armored: &str,
    own_fingerprint: &str,
) -> Result<TrustStateVerdict, WasmErrorPayload> {
    let Some(records) = parse_trust_records(trust_records_json.as_bytes()) else {
        return Ok(TrustStateVerdict {
            status: TrustStateStatus::Compromised,
            details: Some(vec!["Stored trust records JSON is corrupted".to_owned()]),
        });
    };
    let own_secrets: Vec<String> = serde_json::from_str(own_secret_armoreds_json).map_err(|e| {
        WasmErrorPayload::new(
            "invalid_argument",
            format!("invalid ownSecretArmoreds JSON: {e}"),
        )
    })?;
    let secret_refs: Vec<&str> = own_secrets.iter().map(String::as_str).collect();
    Ok(verify_trust_state_seal_armored(
        seal_armored,
        seal_written,
        &records,
        &secret_refs,
        own_public_armored,
        own_fingerprint,
    ))
}

/// Extract the uppercase hex primary OpenPGP fingerprint from any armored/binary certificate.
#[wasm_bindgen]
pub fn inspect_key_fingerprint(armored: &str) -> Result<String, JsValue> {
    inspect_key_fingerprint_inner(armored).map_err(|e| to_js_error(&e.code, e.message))
}

/// Validate an armored OpenPGP public key and return JSON-serialized `CertValidation`.
#[wasm_bindgen]
pub fn validate_cert_json(public_armored: &str) -> Result<String, JsValue> {
    validate_cert_json_inner(public_armored).map_err(|e| to_js_error(&e.code, e.message))
}

/// Encrypt raw bytes with XEP-0454 AES-256-GCM (fresh CSPRNG 12-byte IV + 32-byte key),
/// returning JSON `{ ciphertextBase64, fragmentHex, ivHex, keyHex }`.
#[wasm_bindgen]
pub fn encrypt_media_aesgcm(plaintext: &[u8]) -> Result<String, JsValue> {
    let out = encrypt_media_aesgcm_inner(plaintext).map_err(|e| to_js_error(&e.code, e.message))?;
    serde_json::to_string(&out)
        .map_err(|e| to_js_error("internal_error", format!("serialize encrypted media: {e}")))
}

/// Decrypt XEP-0454 AES-256-GCM ciphertext (with trailing 16-byte tag) using a hex
/// `<iv><key>` fragment (88 hex chars for 12-byte IV or 96 hex chars for legacy 16-byte IV).
#[wasm_bindgen]
pub fn decrypt_media_aesgcm(ciphertext: &[u8], fragment_hex: &str) -> Result<Vec<u8>, JsValue> {
    decrypt_media_aesgcm_inner(ciphertext, fragment_hex)
        .map_err(|e| to_js_error(&e.code, e.message))
}

/// Format an `https://` URL + 88-hex-char XEP-0454 fragment into a canonical `aesgcm://` URI.
#[wasm_bindgen]
pub fn format_aesgcm_url(https_url: &str, fragment_hex: &str) -> Result<String, JsValue> {
    format_aesgcm_url_inner(https_url, fragment_hex).map_err(|e| to_js_error(&e.code, e.message))
}

/// Parse an `aesgcm://` URI into JSON `{ httpsUrl, fragmentHex, ivHex, keyHex }`.
#[wasm_bindgen]
pub fn parse_aesgcm_url_json(aesgcm_uri: &str) -> Result<String, JsValue> {
    let parsed =
        parse_aesgcm_url_json_inner(aesgcm_uri).map_err(|e| to_js_error(&e.code, e.message))?;
    serde_json::to_string(&parsed)
        .map_err(|e| to_js_error("internal_error", format!("serialize parsed aesgcm URL: {e}")))
}

/// Verify an armored TrustStateSeal v2 against JSON-encoded `TrustRecordsData` and return
/// JSON-serialized `TrustStateVerdict`.
#[wasm_bindgen]
pub fn verify_trust_seal_json(
    seal_armored: Option<String>,
    seal_written: bool,
    trust_records_json: &str,
    own_secret_armoreds_json: &str,
    own_public_armored: &str,
    own_fingerprint: &str,
) -> Result<String, JsValue> {
    let verdict = verify_trust_seal_json_inner(
        seal_armored.as_deref(),
        seal_written,
        trust_records_json,
        own_secret_armoreds_json,
        own_public_armored,
        own_fingerprint,
    )
    .map_err(|e| to_js_error(&e.code, e.message))?;
    serde_json::to_string(&verdict)
        .map_err(|e| to_js_error("internal_error", format!("serialize trust verdict: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use yakyu_openpgp::{
        empty_trust_records, generate_key, seal_trust_state_armored, serialize_trust_records,
        CertValidation, KeyDecision, KeyProfile, KeyTrustRecord,
    };

    #[test]
    fn inspect_and_validate_pqc_cert_roundtrip() {
        let bundle = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let fp = inspect_key_fingerprint_inner(&bundle.public_armored).unwrap();
        assert_eq!(fp, bundle.fingerprint);

        let val_json = validate_cert_json_inner(&bundle.public_armored).unwrap();
        let val: CertValidation = serde_json::from_str(&val_json).unwrap();
        assert_eq!(val.fingerprint, bundle.fingerprint);
        assert!(val.is_post_quantum);
        assert!(val.has_encryption_subkey);
        assert_eq!(val.version, 6);
    }

    #[test]
    fn media_aesgcm_roundtrip_url_and_tamper_rejection() {
        let plaintext = b"yakyu post-quantum attachment bytes";
        let encrypted = encrypt_media_aesgcm_inner(plaintext).unwrap();
        assert_eq!(encrypted.fragment_hex.len(), 88);
        assert_eq!(encrypted.iv_hex.len(), 24);
        assert_eq!(encrypted.key_hex.len(), 64);

        let mut ciphertext = B64.decode(&encrypted.ciphertext_base64).unwrap();
        let decrypted = decrypt_media_aesgcm_inner(&ciphertext, &encrypted.fragment_hex).unwrap();
        assert_eq!(decrypted, plaintext);

        let uri =
            format_aesgcm_url_inner("https://upload.example.com/files/a.bin", &encrypted.fragment_hex)
                .unwrap();
        assert!(uri.starts_with("aesgcm://upload.example.com/files/a.bin#"));
        let parsed = parse_aesgcm_url_json_inner(&uri).unwrap();
        assert_eq!(parsed.https_url, "https://upload.example.com/files/a.bin");
        assert_eq!(parsed.fragment_hex, encrypted.fragment_hex);

        // Flip a byte in ciphertext -> must fail closed.
        ciphertext[0] ^= 0xFF;
        let err = decrypt_media_aesgcm_inner(&ciphertext, &encrypted.fragment_hex)
            .expect_err("tampered ciphertext must fail authentication");
        assert_eq!(err.code, "media_crypto_error");
    }

    #[test]
    fn verify_trust_seal_detects_valid_and_tampered_records() {
        let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        let mut records = empty_trust_records();
        let peer_fp = "A".repeat(64);
        records.peers.insert(
            "bob@example.com".to_owned(),
            BTreeMap::from([(
                peer_fp.clone(),
                KeyTrustRecord {
                    decision: KeyDecision::Verified,
                    decided_at: "2026-04-01T00:00:00Z".to_owned(),
                },
            )]),
        );

        let seal = seal_trust_state_armored(
            &records,
            alice.secret_armored.as_str(),
            &alice.public_armored,
            "2026-04-01T00:00:00Z".to_owned(),
        )
        .unwrap();
        let records_json = String::from_utf8(serialize_trust_records(&records).unwrap()).unwrap();
        let secrets_json = serde_json::to_string(&vec![alice.secret_armored.as_str()]).unwrap();

        let verdict = verify_trust_seal_json_inner(
            Some(&seal),
            true,
            &records_json,
            &secrets_json,
            &alice.public_armored,
            &alice.fingerprint,
        )
        .unwrap();
        assert_eq!(verdict.status, TrustStateStatus::Sealed);

        // Tamper with records after sealing -> must report Compromised.
        records
            .peers
            .get_mut("bob@example.com")
            .unwrap()
            .get_mut(&peer_fp)
            .unwrap()
            .decision = KeyDecision::Untrusted;
        let tampered_json = String::from_utf8(serialize_trust_records(&records).unwrap()).unwrap();
        let tampered_verdict = verify_trust_seal_json_inner(
            Some(&seal),
            true,
            &tampered_json,
            &secrets_json,
            &alice.public_armored,
            &alice.fingerprint,
        )
        .unwrap();
        assert_eq!(tampered_verdict.status, TrustStateStatus::Compromised);
    }
}

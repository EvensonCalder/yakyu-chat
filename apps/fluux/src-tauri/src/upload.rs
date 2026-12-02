// @scope.file tauri.upload
// @hash sha256:4e087b35154d2427
// @ref default tauri.invoke_headers sha256:8cfec4fa9e19549b
// Perform native XEP-0363 HTTP PUT uploads with optional XEP-0454 AES-256-GCM encryption and throttled progress events. Accepts raw Tauri IPC bodies or streams directly from disk paths to avoid JS number-array serialization freezes on large attachments.

//! Native XEP-0363 HTTP upload with optional AES-256-GCM media encryption
//! (XEP-0454).
//!
//! The WebView invokes `upload_file` with the file bytes as Tauri's RAW IPC
//! body. This replaces the `@tauri-apps/plugin-http` upload path, whose JS
//! shim converts the whole body into a plain number array
//! (`Array.from(new Uint8Array(buffer))`) and JSON-serializes it through
//! `invoke` — ~20ms of main-thread blocking per MB, i.e. a full ~1s UI freeze
//! for a 40MB attachment. The raw IPC body is a single memcpy instead.
//!
//! Metadata rides in invoke headers (raw-body invokes carry no JSON args),
//! each value base64-encoded UTF-8 (see `invoke_headers`):
//! - `x-put-url`: XEP-0363 slot PUT URL
//! - `x-content-type`: Content-Type for the PUT
//! - `x-encrypt`: "1" to AES-256-GCM-encrypt the bytes before upload
//! - `x-upload-id`: opaque id echoed in progress events
//! - `x-extra-headers`: JSON object of extra PUT headers from the slot
//!
//! Progress is emitted as `fluux://upload-progress` events (`{id, sent,
//! total}`), at most once per integer percent. Encryption matches
//! `MediaEncryption.encryptFile` on the web path: fresh 32-byte key +
//! 12-byte IV per call, 128-bit auth tag appended to the ciphertext.

use crate::invoke_headers;
use crate::streaming_gcm::{StreamingGcmEncryptReader, TAG_BYTES};
use aes_gcm::aead::{Aead, Generate};
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;
use std::io::Read;
use std::time::Duration;
use tauri::http::HeaderMap;
use tauri::ipc::InvokeBody;
use tauri::Emitter;

const PROGRESS_EVENT: &str = "fluux://upload-progress";
const UPLOAD_TIMEOUT_SECS: u64 = 600;

/// Parsed invoke-header metadata for one upload.
#[derive(Debug, PartialEq)]
pub struct UploadArgs {
    pub put_url: String,
    pub content_type: String,
    pub encrypt: bool,
    pub upload_id: String,
    pub extra_headers: Vec<(String, String)>,
}

/// AES-GCM key/IV returned to the WebView when `x-encrypt: 1`.
/// Base64 so it survives JSON; the JS side decodes back to `Uint8Array`.
#[derive(Serialize)]
pub struct UploadResponse {
    pub key: Option<String>,
    pub iv: Option<String>,
}

#[derive(Serialize, Clone)]
struct ProgressPayload {
    id: String,
    sent: u64,
    total: u64,
}

const COMMAND: &str = "upload_file";

/// Extract upload metadata from invoke headers. Pure, unit-tested.
pub fn parse_upload_args(headers: &HeaderMap) -> Result<UploadArgs, String> {
    let extra_json = invoke_headers::optional(headers, COMMAND, "x-extra-headers")?
        .unwrap_or_else(|| "{}".to_string());
    let extra: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&extra_json)
        .map_err(|e| format!("upload_file: invalid `x-extra-headers` JSON: {e}"))?;
    let extra_headers = extra
        .into_iter()
        .map(|(k, v)| match v {
            serde_json::Value::String(s) => Ok((k, s)),
            other => Err(format!("upload_file: extra header `{k}` must be a string, got {other}")),
        })
        .collect::<Result<Vec<_>, String>>()?;

    Ok(UploadArgs {
        put_url: invoke_headers::required(headers, COMMAND, "x-put-url")?,
        content_type: invoke_headers::required(headers, COMMAND, "x-content-type")?,
        encrypt: invoke_headers::required(headers, COMMAND, "x-encrypt")? == "1",
        upload_id: invoke_headers::required(headers, COMMAND, "x-upload-id")?,
        extra_headers,
    })
}

/// One AES-256-GCM encryption result. Key + IV are one-shot — never reuse.
pub struct EncryptedUpload {
    /// Ciphertext with the 128-bit auth tag appended (WebCrypto-compatible).
    pub ciphertext: Vec<u8>,
    pub key: [u8; 32],
    pub iv: [u8; 12],
}

/// Encrypt file bytes with a fresh AES-256-GCM key and IV.
///
/// Mirrors the WebCrypto path (`MediaEncryption.encryptFile`): the returned
/// ciphertext has the 128-bit auth tag appended, and key/IV are one-shot —
/// generated here, never accepted from a caller, so nonce reuse is
/// impossible by construction.
pub fn encrypt_for_upload(plaintext: &[u8]) -> Result<EncryptedUpload, String> {
    let key = Key::<Aes256Gcm>::generate();
    let nonce = Nonce::generate();
    let cipher = Aes256Gcm::new(&key);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| "upload_file: AES-GCM encryption failed".to_string())?;
    Ok(EncryptedUpload {
        ciphertext,
        key: key.into(),
        iv: nonce.into(),
    })
}

/// `Read` adapter that counts bytes handed to reqwest and emits one progress
/// event per integer-percent step (plus a final 100%).
struct ProgressReader<R: Read> {
    inner: R,
    sent: u64,
    total: u64,
    last_percent: u64,
    app: tauri::AppHandle,
    upload_id: String,
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.sent += n as u64;
        let percent = (self.sent * 100).checked_div(self.total).unwrap_or(100);
        if percent > self.last_percent {
            self.last_percent = percent;
            let _ = self.app.emit(
                PROGRESS_EVENT,
                ProgressPayload {
                    id: self.upload_id.clone(),
                    sent: self.sent,
                    total: self.total,
                },
            );
        }
        Ok(n)
    }
}

/// Blocking streaming PUT of `inner` (exact length `total`) to the slot URL.
/// Runs inside `spawn_blocking` — never on the main thread.
fn put_reader_blocking<R: Read + Send + 'static>(
    app: tauri::AppHandle,
    args: &UploadArgs,
    inner: R,
    total: u64,
) -> Result<(), String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(UPLOAD_TIMEOUT_SECS))
        .build()
        .map_err(|e| format!("upload_file: failed to build HTTP client: {e}"))?;

    let reader = ProgressReader {
        inner,
        sent: 0,
        total,
        last_percent: 0,
        app,
        upload_id: args.upload_id.clone(),
    };

    let mut request = client
        .put(&args.put_url)
        .header("Content-Type", &args.content_type)
        .body(reqwest::blocking::Body::sized(reader, total));
    for (name, value) in &args.extra_headers {
        request = request.header(name, value);
    }

    let response = request
        .send()
        .map_err(|e| format!("upload_file: PUT request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("Upload failed: {}", response.status().as_u16()));
    }
    Ok(())
}

/// Upload a file to an XEP-0363 slot, optionally AES-256-GCM-encrypting it on
/// the fly via `StreamingGcmEncryptReader` (no second full-file ciphertext copy).
#[tauri::command]
pub async fn upload_file(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<UploadResponse, String> {
    let args = parse_upload_args(request.headers())?;
    let bytes = match request.body() {
        InvokeBody::Raw(bytes) => bytes.clone(),
        InvokeBody::Json(_) => {
            return Err("upload_file: expected raw body, got JSON — invoke with an ArrayBuffer/Uint8Array payload".to_string())
        }
    };

    tauri::async_runtime::spawn_blocking(move || {
        let plain_len = bytes.len() as u64;
        if args.encrypt {
            let key: [u8; 32] = Key::<Aes256Gcm>::generate().into();
            let iv: [u8; 12] = aes_gcm::aead::Nonce::<Aes256Gcm>::generate().into();
            let enc_reader = StreamingGcmEncryptReader::new(std::io::Cursor::new(bytes), &key, &iv);
            put_reader_blocking(app, &args, enc_reader, plain_len + TAG_BYTES as u64)?;
            Ok(UploadResponse {
                key: Some(BASE64.encode(key)),
                iv: Some(BASE64.encode(iv)),
            })
        } else {
            put_reader_blocking(app, &args, std::io::Cursor::new(bytes), plain_len)?;
            Ok(UploadResponse { key: None, iv: None })
        }
    })
    .await
    .map_err(|e| format!("upload_file: task join error: {e}"))?
}

/// Upload a local file directly from disk with 64 KiB streaming AES-256-GCM.
/// Constant O(64 KiB) RAM regardless of file size (200 MiB+ videos).
#[tauri::command]
pub async fn upload_file_from_path(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<UploadResponse, String> {
    let args = parse_upload_args(request.headers())?;
    let file_path = invoke_headers::required(request.headers(), "upload_file_from_path", "x-file-path")?;

    tauri::async_runtime::spawn_blocking(move || {
        let file = std::fs::File::open(&file_path)
            .map_err(|e| format!("upload_file_from_path: failed to open `{file_path}`: {e}"))?;
        let plain_len = file
            .metadata()
            .map_err(|e| format!("upload_file_from_path: failed to stat `{file_path}`: {e}"))?
            .len();
        let buffered = std::io::BufReader::with_capacity(64 * 1024, file);
        if args.encrypt {
            let key: [u8; 32] = Key::<Aes256Gcm>::generate().into();
            let iv: [u8; 12] = aes_gcm::aead::Nonce::<Aes256Gcm>::generate().into();
            let enc_reader = StreamingGcmEncryptReader::new(buffered, &key, &iv);
            put_reader_blocking(app, &args, enc_reader, plain_len + TAG_BYTES as u64)?;
            Ok(UploadResponse {
                key: Some(BASE64.encode(key)),
                iv: Some(BASE64.encode(iv)),
            })
        } else {
            put_reader_blocking(app, &args, buffered, plain_len)?;
            Ok(UploadResponse { key: None, iv: None })
        }
    })
    .await
    .map_err(|e| format!("upload_file_from_path: task join error: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Payload;
    use aes_gcm::Key;
    use crate::invoke_headers::test_support::encoded_headers as headers;

    #[test]
    fn parse_upload_args_reads_all_fields() {
        let map = headers(&[
            ("x-put-url", "https://up.example.com/slot/1"),
            ("x-content-type", "image/jpeg"),
            ("x-encrypt", "1"),
            ("x-upload-id", "abc-123"),
            ("x-extra-headers", r#"{"Authorization":"Bearer t"}"#),
        ]);
        let args = parse_upload_args(&map).unwrap();
        assert_eq!(
            args,
            UploadArgs {
                put_url: "https://up.example.com/slot/1".into(),
                content_type: "image/jpeg".into(),
                encrypt: true,
                upload_id: "abc-123".into(),
                extra_headers: vec![("Authorization".into(), "Bearer t".into())],
            }
        );
    }

    #[test]
    fn parse_upload_args_decodes_non_latin1_url_and_extra_headers() {
        let map = headers(&[
            ("x-put-url", "https://up.example.com/slot/7/Отчёт%20за май.pdf"),
            ("x-content-type", "application/pdf"),
            ("x-encrypt", "0"),
            ("x-upload-id", "id-7"),
            ("x-extra-headers", r#"{"X-Upload-Note":"файл"}"#),
        ]);
        let args = parse_upload_args(&map).unwrap();
        assert_eq!(args.put_url, "https://up.example.com/slot/7/Отчёт%20за май.pdf");
        assert_eq!(args.extra_headers, vec![("X-Upload-Note".into(), "файл".into())]);
    }

    #[test]
    fn parse_upload_args_defaults_extra_headers_and_plain_mode() {
        let map = headers(&[
            ("x-put-url", "https://up.example.com/slot/2"),
            ("x-content-type", "application/pdf"),
            ("x-encrypt", "0"),
            ("x-upload-id", "id-2"),
        ]);
        let args = parse_upload_args(&map).unwrap();
        assert!(!args.encrypt);
        assert!(args.extra_headers.is_empty());
    }

    #[test]
    fn parse_upload_args_rejects_missing_url() {
        let map = headers(&[("x-content-type", "image/png")]);
        let err = parse_upload_args(&map).unwrap_err();
        assert!(err.contains("x-put-url"), "unexpected error: {err}");
    }

    #[test]
    fn encrypt_for_upload_appends_tag_and_roundtrips() {
        let plaintext = b"attachment bytes".to_vec();
        let encrypted = encrypt_for_upload(&plaintext).unwrap();

        // WebCrypto-compatible shape: ciphertext || 16-byte GCM tag.
        assert_eq!(encrypted.ciphertext.len(), plaintext.len() + 16);

        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(encrypted.key));
        let decrypted = cipher
            .decrypt(
                (&encrypted.iv).into(),
                Payload { msg: encrypted.ciphertext.as_slice(), aad: &[] },
            )
            .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn encrypt_for_upload_generates_fresh_key_and_iv() {
        let a = encrypt_for_upload(b"x").unwrap();
        let b = encrypt_for_upload(b"x").unwrap();
        assert_ne!(a.key, b.key);
        assert_ne!(a.iv, b.iv);
    }
}

// @scope.file tauri.download
// @hash sha256:fa1e9adba3c6d16a
// @ref default tauri.invoke_headers sha256:8cfec4fa9e19549b
// @ref default tauri.upload sha256:61e723bc886bee2e
// @ref.ignore yakyu_openpgp.crypto : Vec::as_slice name collision
// Perform native HTTP downloads with optional XEP-0454 AES-256-GCM decryption and throttled progress events. Uses Tauri raw IPC envelopes and atomic streaming-to-disk to avoid JSON array serialization stalls on large attachments.

//! Native HTTP download with optional AES-256-GCM media decryption
//! (XEP-0454).
//!
//! The WebView invokes `download_file` and gets the response bytes back as
//! Tauri's RAW IPC body (`tauri::ipc::Response`). This replaces the
//! `@tauri-apps/plugin-http` download path, whose `fetch_read_body` loop
//! returns every response chunk as a plain JS number array through JSON
//! invoke — ~20ms of main-thread blocking per MB, i.e. chunked UI stalls
//! when fetching large attachments/media (same `[MainThreadStall]` class as
//! the upload side fixed in `upload.rs`). The raw IPC body is a single
//! memcpy instead.
//!
//! Metadata rides in invoke headers, each value base64-encoded UTF-8 as for
//! `upload_file` (see `invoke_headers`):
//! - `x-get-url`: URL to GET
//! - `x-download-id`: opaque id echoed in progress events
//! - `x-decrypt-key` / `x-decrypt-iv`: base64 AES-256-GCM key (32 bytes) and
//!   IV (12 bytes); when present the response body is decrypted in Rust
//!   before being returned (XEP-0454 aesgcm attachments)
//!
//! Progress is emitted as `fluux://download-progress` events
//! (`{id, received, total}`), at most once per integer percent while the
//! Content-Length is known, plus a final event.
//!
//! A raw IPC response carries no headers, so the returned body is a small
//! envelope: a 4-byte little-endian JSON length, the JSON metadata
//! (`{"contentType": ...}`), then the file bytes. `tauriDownload.ts` parses
//! it back apart.

use crate::invoke_headers;
use crate::streaming_gcm::stream_to_file_atomic;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::Serialize;
use std::io::Read;
use std::sync::OnceLock;
use std::time::Duration;
use tauri::http::HeaderMap;
use tauri::Emitter;

const PROGRESS_EVENT: &str = "fluux://download-progress";
const DOWNLOAD_TIMEOUT_SECS: u64 = 600;
const READ_CHUNK_BYTES: usize = 64 * 1024;
/// Upper bound for in-memory IPC downloads (`download_file`). Larger attachments
/// must stream directly to disk via `download_file_to_path`.
const MAX_IN_MEMORY_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

fn shared_download_client() -> Result<&'static reqwest::blocking::Client, String> {
    static CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))
        .build()
        .map_err(|e| format!("download_file: failed to build HTTP client: {e}"))?;
    let _ = CLIENT.set(client);
    Ok(CLIENT.get().expect("download HTTP client initialized"))
}

/// Parsed invoke-header metadata for one download.
#[derive(Debug, PartialEq)]
pub struct DownloadArgs {
    pub get_url: String,
    pub download_id: String,
    /// AES-256-GCM (key, IV) when the payload must be decrypted in Rust.
    pub decrypt: Option<([u8; 32], [u8; 12])>,
}

#[derive(Serialize, Clone)]
struct ProgressPayload {
    id: String,
    received: u64,
    total: u64,
}

#[derive(Serialize)]
struct EnvelopeMeta<'a> {
    #[serde(rename = "contentType")]
    content_type: Option<&'a str>,
}

const COMMAND: &str = "download_file";

fn decode_fixed<const N: usize>(headers: &HeaderMap, name: &str) -> Result<[u8; N], String> {
    let raw = invoke_headers::required(headers, COMMAND, name)?;
    let bytes = BASE64
        .decode(raw)
        .map_err(|e| format!("download_file: header `{name}` is not valid base64: {e}"))?;
    <[u8; N]>::try_from(bytes.as_slice())
        .map_err(|_| format!("download_file: header `{name}` must decode to {N} bytes, got {}", bytes.len()))
}

/// Extract download metadata from invoke headers. Pure, unit-tested.
pub fn parse_download_args(headers: &HeaderMap) -> Result<DownloadArgs, String> {
    let has_key = headers.contains_key("x-decrypt-key");
    let has_iv = headers.contains_key("x-decrypt-iv");
    let decrypt = match (has_key, has_iv) {
        (true, true) => Some((
            decode_fixed::<32>(headers, "x-decrypt-key")?,
            decode_fixed::<12>(headers, "x-decrypt-iv")?,
        )),
        (false, false) => None,
        _ => {
            return Err(
                "download_file: `x-decrypt-key` and `x-decrypt-iv` must be provided together".to_string(),
            )
        }
    };

    Ok(DownloadArgs {
        get_url: invoke_headers::required(headers, COMMAND, "x-get-url")?,
        download_id: invoke_headers::required(headers, COMMAND, "x-download-id")?,
        decrypt,
    })
}

/// Decrypt an XEP-0454 attachment body (ciphertext with the 128-bit GCM tag
/// appended — the shape both `MediaEncryption.encryptFile` and
/// `upload::encrypt_for_upload` produce).
pub fn decrypt_for_download(
    ciphertext: &[u8],
    key: &[u8; 32],
    iv: &[u8; 12],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    cipher
        .decrypt(iv.into(), ciphertext)
        .map_err(|_| "download_file: AES-GCM decryption failed (wrong key/IV or corrupt payload)".to_string())
}

/// Wrap the response body in the raw-IPC envelope:
/// `[4-byte LE meta length][meta JSON][body bytes]`.
pub fn build_response_envelope(content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
    let meta = serde_json::to_vec(&EnvelopeMeta { content_type })
        .expect("EnvelopeMeta serialization cannot fail");
    let mut out = Vec::with_capacity(4 + meta.len() + body.len());
    out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
    out.extend_from_slice(&meta);
    out.extend_from_slice(body);
    out
}

/// Read an HTTP response body into memory with a strict `max_bytes` upper bound,
/// rejecting oversized payloads upfront via `Content-Length` and on every chunk
/// before allocation exceeds `max_bytes`.
fn read_response_bounded<R: Read>(
    reader: &mut R,
    content_length: Option<u64>,
    max_bytes: u64,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<Vec<u8>, String> {
    let total = content_length.unwrap_or(0);
    if total > max_bytes {
        return Err(format!(
            "download_file: response size ({total} bytes) exceeds in-memory limit ({max_bytes} bytes)"
        ));
    }

    let mut bytes: Vec<u8> = Vec::new();
    let mut buf = [0u8; READ_CHUNK_BYTES];
    let mut received: u64 = 0;
    let mut last_percent: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("download_file: reading response body failed: {e}"))?;
        if n == 0 {
            break;
        }
        let next_received = received.saturating_add(n as u64);
        if next_received > max_bytes {
            return Err(format!(
                "download_file: response exceeded in-memory limit ({max_bytes} bytes)"
            ));
        }
        bytes.extend_from_slice(&buf[..n]);
        received = next_received;
        // checked_div: None when Content-Length was unknown (total == 0) —
        // no intermediate events, just the final one below.
        if let Some(percent) = (received * 100).checked_div(total) {
            if percent > last_percent {
                last_percent = percent;
                on_progress(received, total);
            }
        }
    }
    // Final event — also covers the unknown-Content-Length case.
    on_progress(received, if total > 0 { total } else { received });

    Ok(bytes)
}

/// Blocking GET of the download URL. Runs inside `spawn_blocking` — never on
/// the main thread (see project rule on sync Tauri commands). Emits one
/// progress event per integer-percent step while Content-Length is known,
/// plus a final event.
fn get_blocking(
    app: tauri::AppHandle,
    args: &DownloadArgs,
) -> Result<(Vec<u8>, Option<String>), String> {
    let client = shared_download_client()?;

    let mut response = client
        .get(&args.get_url)
        .send()
        .map_err(|e| format!("download_file: GET request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("Download failed: {}", response.status().as_u16()));
    }

    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let content_length = response.content_length();

    let bytes = read_response_bounded(
        &mut response,
        content_length,
        MAX_IN_MEMORY_DOWNLOAD_BYTES,
        |received, total| {
            let _ = app.emit(
                PROGRESS_EVENT,
                ProgressPayload {
                    id: args.download_id.clone(),
                    received,
                    total,
                },
            );
        },
    )?;

    Ok((bytes, content_type))
}

/// Download a file, optionally AES-256-GCM-decrypting it (XEP-0454), and
/// return the bytes as the raw IPC body. Do NOT route large downloads
/// through `@tauri-apps/plugin-http`, whose chunked number-array marshaling
/// blocks the WebView main thread ~20ms per MB.
#[tauri::command]
pub async fn download_file(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<tauri::ipc::Response, String> {
    let args = parse_download_args(request.headers())?;

    tauri::async_runtime::spawn_blocking(move || {
        let (body, content_type) = get_blocking(app, &args)?;
        let payload = match &args.decrypt {
            Some((key, iv)) => decrypt_for_download(&body, key, iv)?,
            None => body,
        };
        Ok(tauri::ipc::Response::new(build_response_envelope(
            content_type.as_deref(),
            &payload,
        )))
    })
    .await
    .map_err(|e| format!("download_file: task join error: {e}"))?
}

#[derive(Serialize)]
pub struct DownloadToPathResponse {
    #[serde(rename = "contentType")]
    pub content_type: Option<String>,
    pub bytes: u64,
}

/// Download a file and stream-decrypt it directly to `x-dest-path` using 64 KiB
/// chunks + atomic temp-file rename after GCM tag verification. Zero file bytes
/// cross IPC into the WebView (constant < 1 MiB RAM even for 200 MiB+ videos).
#[tauri::command]
pub async fn download_file_to_path(
    app: tauri::AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<DownloadToPathResponse, String> {
    let args = parse_download_args(request.headers())?;
    let dest_path = invoke_headers::required(request.headers(), "download_file_to_path", "x-dest-path")?;

    tauri::async_runtime::spawn_blocking(move || {
        let client = shared_download_client()?;

        let mut response = client
            .get(&args.get_url)
            .send()
            .map_err(|e| format!("download_file_to_path: GET request failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("Download failed: {}", response.status().as_u16()));
        }

        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split(';').next().unwrap_or(v).trim().to_string());
        let total = response.content_length().unwrap_or(0);
        let mut last_percent: u64 = 0;

        let decrypt_ref = args.decrypt.as_ref().map(|(k, iv)| (k, iv));
        let received = stream_to_file_atomic(
            &mut response,
            std::path::Path::new(&dest_path),
            decrypt_ref,
            |bytes_so_far| {
                if let Some(percent) = (bytes_so_far * 100).checked_div(total) {
                    if percent > last_percent {
                        last_percent = percent;
                        let _ = app.emit(
                            PROGRESS_EVENT,
                            ProgressPayload {
                                id: args.download_id.clone(),
                                received: bytes_so_far,
                                total,
                            },
                        );
                    }
                }
            },
        )?;

        let _ = app.emit(
            PROGRESS_EVENT,
            ProgressPayload {
                id: args.download_id.clone(),
                received,
                total: if total > 0 { total } else { received },
            },
        );

        Ok(DownloadToPathResponse {
            content_type,
            bytes: received,
        })
    })
    .await
    .map_err(|e| format!("download_file_to_path: task join error: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upload::encrypt_for_upload;
    use crate::invoke_headers::test_support::encoded_headers as headers;

    #[test]
    fn parse_download_args_reads_plain_fields() {
        let map = headers(&[
            ("x-get-url", "https://dl.example.com/file/1"),
            ("x-download-id", "dl-123"),
        ]);
        let args = parse_download_args(&map).unwrap();
        assert_eq!(
            args,
            DownloadArgs {
                get_url: "https://dl.example.com/file/1".into(),
                download_id: "dl-123".into(),
                decrypt: None,
            }
        );
    }

    #[test]
    fn parse_download_args_decodes_non_latin1_url() {
        let map = headers(&[
            ("x-get-url", "https://dl.example.com/file/Отчёт за май.pdf"),
            ("x-download-id", "dl-7"),
        ]);
        let args = parse_download_args(&map).unwrap();
        assert_eq!(args.get_url, "https://dl.example.com/file/Отчёт за май.pdf");
    }

    #[test]
    fn parse_download_args_decodes_key_and_iv() {
        let key = [7u8; 32];
        let iv = [9u8; 12];
        let map = headers(&[
            ("x-get-url", "https://dl.example.com/file/2"),
            ("x-download-id", "dl-2"),
            ("x-decrypt-key", &BASE64.encode(key)),
            ("x-decrypt-iv", &BASE64.encode(iv)),
        ]);
        let args = parse_download_args(&map).unwrap();
        assert_eq!(args.decrypt, Some((key, iv)));
    }

    #[test]
    fn parse_download_args_rejects_missing_url() {
        let map = headers(&[("x-download-id", "dl-3")]);
        let err = parse_download_args(&map).unwrap_err();
        assert!(err.contains("x-get-url"), "unexpected error: {err}");
    }

    #[test]
    fn parse_download_args_rejects_key_without_iv() {
        let map = headers(&[
            ("x-get-url", "https://dl.example.com/file/4"),
            ("x-download-id", "dl-4"),
            ("x-decrypt-key", &BASE64.encode([1u8; 32])),
        ]);
        let err = parse_download_args(&map).unwrap_err();
        assert!(err.contains("together"), "unexpected error: {err}");
    }

    #[test]
    fn parse_download_args_rejects_wrong_key_length() {
        let map = headers(&[
            ("x-get-url", "https://dl.example.com/file/5"),
            ("x-download-id", "dl-5"),
            ("x-decrypt-key", &BASE64.encode([1u8; 16])),
            ("x-decrypt-iv", &BASE64.encode([2u8; 12])),
        ]);
        let err = parse_download_args(&map).unwrap_err();
        assert!(err.contains("32 bytes"), "unexpected error: {err}");
    }

    #[test]
    fn parse_download_args_rejects_invalid_base64() {
        let map = headers(&[
            ("x-get-url", "https://dl.example.com/file/6"),
            ("x-download-id", "dl-6"),
            ("x-decrypt-key", "!!!not-base64!!!"),
            ("x-decrypt-iv", &BASE64.encode([2u8; 12])),
        ]);
        let err = parse_download_args(&map).unwrap_err();
        assert!(err.contains("base64"), "unexpected error: {err}");
    }

    #[test]
    fn decrypt_for_download_roundtrips_upload_encryption() {
        // The download decryptor must accept exactly what the upload
        // encryptor (and the WebCrypto path it mirrors) produces.
        let plaintext = b"attachment bytes".to_vec();
        let encrypted = encrypt_for_upload(&plaintext).unwrap();
        let decrypted =
            decrypt_for_download(&encrypted.ciphertext, &encrypted.key, &encrypted.iv).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn decrypt_for_download_rejects_tampered_ciphertext() {
        let mut encrypted = encrypt_for_upload(b"payload").unwrap();
        encrypted.ciphertext[0] ^= 0xff;
        let err =
            decrypt_for_download(&encrypted.ciphertext, &encrypted.key, &encrypted.iv).unwrap_err();
        assert!(err.contains("decryption failed"), "unexpected error: {err}");
    }

    #[test]
    fn build_response_envelope_prefixes_meta_json() {
        let envelope = build_response_envelope(Some("image/png"), &[1, 2, 3]);
        let meta_len = u32::from_le_bytes(envelope[0..4].try_into().unwrap()) as usize;
        let meta: serde_json::Value =
            serde_json::from_slice(&envelope[4..4 + meta_len]).unwrap();
        assert_eq!(meta["contentType"], "image/png");
        assert_eq!(&envelope[4 + meta_len..], &[1, 2, 3]);
    }

    #[test]
    fn build_response_envelope_encodes_missing_content_type_as_null() {
        let envelope = build_response_envelope(None, &[]);
        let meta_len = u32::from_le_bytes(envelope[0..4].try_into().unwrap()) as usize;
        let meta: serde_json::Value =
            serde_json::from_slice(&envelope[4..4 + meta_len]).unwrap();
        assert!(meta["contentType"].is_null());
        assert_eq!(envelope.len(), 4 + meta_len);
    }

    #[test]
    fn read_response_bounded_rejects_oversized_content_length_upfront() {
        struct NeverRead;
        impl Read for NeverRead {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                panic!("reader must not be polled when Content-Length exceeds limit");
            }
        }

        let err = read_response_bounded(&mut NeverRead, Some(1025), 1024, |_, _| {})
            .unwrap_err();
        assert!(err.contains("exceeds in-memory limit"), "unexpected error: {err}");
    }

    #[test]
    fn read_response_bounded_rejects_streaming_overflow_without_content_length() {
        let payload = vec![0xABu8; 2048];
        let mut cursor = std::io::Cursor::new(payload);
        let err = read_response_bounded(&mut cursor, None, 1024, |_, _| {}).unwrap_err();
        assert!(err.contains("exceeded in-memory limit"), "unexpected error: {err}");
    }

    #[test]
    fn read_response_bounded_accepts_exact_limit_boundary() {
        let payload = vec![0x42u8; 1024];
        let mut cursor = std::io::Cursor::new(payload.clone());
        let mut events = Vec::new();
        let bytes = read_response_bounded(&mut cursor, Some(1024), 1024, |rec, tot| {
            events.push((rec, tot));
        })
        .unwrap();
        assert_eq!(bytes, payload);
        assert_eq!(events.last().copied(), Some((1024, 1024)));
    }
}

// @scope.file yakyu_cli.media
// @hash sha256:94b1fec2e15e3eb9
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_cli.config sha256:afb86021d15dd616
// @ref default yakyu_core.export sha256:9c9643b8acbe27c0
// @ref default yakyu_openpgp.media sha256:bc6ba9eab0a336af
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// @ref default yakyu_store.models sha256:51c023e139129147
// Attachment download and XEP-0454 `aesgcm://` decryption with deterministic `0o700`/`0o600` local media caching, strict path-traversal filename sanitization, passive-media allowlisted OS viewer launching, terminal ANSI/OSC/APC/C1/BiDi sanitization, and bounded Kitty/iTerm2/Lanczos3 half-block image preview rendering for `ratatui`.

use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use crossterm::cursor::MoveTo;
use crossterm::queue;
use image::imageops::FilterType;
use image::{ImageFormat, ImageReader, Limits as ImageLimits};
use ratatui::layout::Rect;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use yakyu_core::{AttachmentFetcher, ReqwestAttachmentFetcher, DEFAULT_MAX_ATTACHMENT_BYTES};
use yakyu_openpgp::atomic_write_0600;
use yakyu_openpgp::media::{
    decrypt_media_bytes, is_aesgcm_uri, parse_aesgcm_url, AESGCM_TAG_BYTES,
};
use yakyu_store::AttachmentRecord;

use crate::config::ensure_private_dir;

/// Default maximum downloadable attachment size (100 MiB).
pub const DEFAULT_MEDIA_MAX_BYTES: usize = DEFAULT_MAX_ATTACHMENT_BYTES;

/// Maximum permitted image width/height (pixels) for half-block decoding (decompression bomb defense).
const MAX_IMAGE_DIM: u32 = 8192;
/// Maximum permitted total pixel count (`width * height`) for half-block decoding (33M pixels).
const MAX_IMAGE_PIXELS: u64 = 33_554_432;
/// Maximum permitted memory allocation during image decoding (128 MiB).
const MAX_IMAGE_ALLOC_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum encoded PNG payload emitted to Kitty/iTerm2 terminal graphics (8 MiB).
pub const MAX_TERMINAL_PNG_BYTES: usize = 8 * 1024 * 1024;

/// Strict allowlist of passive media and document extensions permitted by [`open_in_system_viewer`].
/// Every other extension (executables, scripts, launchers, `.terminal`, `.webloc`, `.svg`, `.html`,
/// archives, disk images, missing extensions, trailing dots/whitespace) is refused.
const SAFE_VIEWER_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "avif", "bmp", "tiff", "tif", "pdf", "mp4", "webm",
    "mov", "mkv", "mp3", "ogg", "opus", "flac", "wav", "m4a", "txt", "md", "json", "csv",
];

/// Strip ANSI CSI, OSC, APC/DCS/PM/SOS, 2-byte ESC, 8-bit C1 sequences, remaining C0/C1 control
/// characters, and Unicode BiDi override/isolate controls from untrusted text before rendering to
/// a terminal or printing to stdout/stderr.
///
/// Maps `\t` to `' '`, drops `\r`, and keeps `\n` only when `allow_newlines` is `true` (otherwise
/// replaces `\n` with `' '`).
pub fn sanitize_terminal_text(s: &str, allow_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();

    let consume_csi = |iter: &mut std::iter::Peekable<std::str::Chars<'_>>| {
        while let Some(&c) = iter.peek() {
            let cp = c as u32;
            if (0x20..=0x3f).contains(&cp) {
                iter.next();
            } else if (0x40..=0x7e).contains(&cp) {
                iter.next();
                break;
            } else {
                break;
            }
        }
    };

    let consume_string_terminated = |iter: &mut std::iter::Peekable<std::str::Chars<'_>>| {
        while let Some(c) = iter.next() {
            if c == '\x07' || c == '\u{009c}' {
                break;
            }
            if c == '\x1b' && iter.peek() == Some(&'\\') {
                iter.next();
                break;
            }
        }
    };

    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    consume_csi(&mut chars);
                }
                Some(']' | '_' | 'P' | '^' | 'X') => {
                    chars.next();
                    consume_string_terminated(&mut chars);
                }
                Some(next) if (' '..='/').contains(&next) => {
                    while let Some(&ic) = chars.peek() {
                        if (' '..='/').contains(&ic) {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&final_ch) = chars.peek() {
                        if ('0'..='~').contains(&final_ch) {
                            chars.next();
                        }
                    }
                }
                Some(next) if ('@'..='~').contains(&next) => {
                    chars.next();
                }
                _ => {}
            },
            '\u{009b}' => {
                consume_csi(&mut chars);
            }
            '\u{009d}' | '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                consume_string_terminated(&mut chars);
            }
            '\n' => {
                if allow_newlines {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            '\t' => out.push(' '),
            '\r' => {}
            c if c.is_control() => {}
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
            other => out.push(other),
        }
    }

    out
}

/// Windows reserved device names (case-insensitive) that cannot be used as bare filename stems.
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Metadata describing a locally downloaded (and optionally XEP-0454 decrypted) attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadedAttachment {
    pub path: PathBuf,
    pub filename: String,
    pub bytes: usize,
    pub decrypted_aesgcm: bool,
    pub from_cache: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
}

/// Return the default local attachment cache directory (`<data_dir>/media-cache`).
pub fn media_cache_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("media-cache")
}

/// Resolve the effective download URL for an attachment (preferring `aesgcm_url` over `url`).
pub fn effective_attachment_url(att: &AttachmentRecord) -> Option<&str> {
    att.aesgcm_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let trimmed = att.url.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        })
}

/// Heuristic check for whether an attachment is a previewable raster image (PNG, JPEG, GIF, WebP).
pub fn is_previewable_image(att: &AttachmentRecord) -> bool {
    if let Some(ref mt) = att.media_type {
        let lower = mt.split(';').next().unwrap_or(mt).trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "image/png" | "image/jpeg" | "image/jpg" | "image/gif" | "image/webp"
        ) {
            return true;
        }
    }
    let name_candidate = att
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| effective_attachment_url(att))
        .unwrap_or("");
    let stripped = name_candidate
        .split('#')
        .next()
        .unwrap_or(name_candidate)
        .split('?')
        .next()
        .unwrap_or(name_candidate)
        .to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp"]
        .iter()
        .any(|ext| stripped.ends_with(ext))
}

/// Strictly sanitize an attachment filename against path traversal (`../`, `/`, `\`),
/// control characters, and leading dots, preserving extensions or falling back to MIME type.
pub fn sanitize_filename(
    declared_name: Option<&str>,
    url: &str,
    media_type: Option<&str>,
) -> String {
    let raw_candidate = declared_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let no_frag = url.split('#').next().unwrap_or(url);
            let no_query = no_frag.split('?').next().unwrap_or(no_frag);
            no_query
                .rsplit('/')
                .next()
                .map(str::trim)
                .filter(|seg| !seg.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "attachment".to_string());

    // Strip any path separators (`/` or `\`) by picking the final non-traversal segment.
    let last_seg = raw_candidate
        .rsplit(['/', '\\'])
        .find(|seg| {
            let trimmed = seg.trim_matches(|c: char| c.is_control() || c.is_whitespace());
            !trimmed.is_empty() && trimmed != "." && trimmed != ".."
        })
        .unwrap_or("attachment");

    // Strip control characters and replace unsafe characters with `_`.
    let mut cleaned: String = last_seg
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();

    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", "_");
    }
    // P1-7: Trim leading `.`, `_`, `-` (prevents `-flag` option injection) and trailing `.`.
    let cleaned = cleaned.trim_start_matches(['.', '_', '-']).trim_end_matches('.');

    let mut stem_and_ext = if cleaned.is_empty() {
        "attachment".to_string()
    } else if cleaned.len() > 96 {
        if let Some((stem, ext)) = cleaned.rsplit_once('.') {
            if !ext.is_empty() && ext.len() <= 12 {
                let max_stem = 96usize.saturating_sub(ext.len() + 1).max(1);
                let trunc_raw: String = stem.chars().take(max_stem).collect();
                let trunc_stem = trunc_raw.trim_end_matches('.');
                if trunc_stem.is_empty() {
                    format!("attachment.{ext}")
                } else {
                    format!("{trunc_stem}.{ext}")
                }
            } else {
                let trunc: String = cleaned.chars().take(96).collect();
                let trimmed = trunc.trim_end_matches('.');
                if trimmed.is_empty() {
                    "attachment".to_string()
                } else {
                    trimmed.to_owned()
                }
            }
        } else {
            let trunc: String = cleaned.chars().take(96).collect();
            let trimmed = trunc.trim_end_matches('.');
            if trimmed.is_empty() {
                "attachment".to_string()
            } else {
                trimmed.to_owned()
            }
        }
    } else {
        cleaned.to_string()
    };

    if !stem_and_ext.contains('.') {
        if let Some(ext) = extension_for_media_type(media_type) {
            stem_and_ext.push('.');
            stem_and_ext.push_str(ext);
        }
    } else if let Some((stem, ext)) = stem_and_ext.rsplit_once('.') {
        if ext.eq_ignore_ascii_case("bin") {
            if let Some(safe_ext) = extension_for_media_type(media_type) {
                let clean_stem = if stem.is_empty() { "attachment" } else { stem };
                stem_and_ext = format!("{clean_stem}.{safe_ext}");
            }
        }
    }

    // P2-17: Guard against Windows reserved device names (e.g. `CON.png`, `nul`, `COM1.txt`).
    let first_stem = stem_and_ext
        .split('.')
        .next()
        .unwrap_or(&stem_and_ext)
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&first_stem.as_str()) {
        stem_and_ext.insert(0, '_');
    }

    stem_and_ext
}

fn extension_for_media_type(media_type: Option<&str>) -> Option<&'static str> {
    let mt = media_type?.split(';').next()?.trim().to_ascii_lowercase();
    match mt.as_str() {
        "image/png" => Some("png"),
        "image/jpeg" | "image/jpg" => Some("jpg"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        "image/avif" => Some("avif"),
        "video/mp4" => Some("mp4"),
        "video/webm" => Some("webm"),
        "audio/ogg" => Some("ogg"),
        "audio/mpeg" => Some("mp3"),
        "audio/flac" => Some("flac"),
        "audio/wav" => Some("wav"),
        "application/pdf" => Some("pdf"),
        "text/plain" => Some("txt"),
        "application/json" => Some("json"),
        _ => None,
    }
}

fn replace_bin_extension(filename: &str, safe_ext: &str) -> Option<String> {
    let (stem, ext) = filename.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("bin") {
        let clean_stem = if stem.is_empty() { "attachment" } else { stem };
        Some(format!("{clean_stem}.{safe_ext}"))
    } else {
        None
    }
}

/// Magic-byte sniffing fallback used after downloading/decrypting `.bin` blobs so images and PDFs
/// receive a safe OS-openable extension instead of failing the `.bin` executable guard.
fn sniff_safe_extension_from_bytes(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(b"%PDF-") {
        return Some(("pdf", "application/pdf"));
    }
    match image::guess_format(bytes).ok()? {
        image::ImageFormat::Png => Some(("png", "image/png")),
        image::ImageFormat::Jpeg => Some(("jpg", "image/jpeg")),
        image::ImageFormat::Gif => Some(("gif", "image/gif")),
        image::ImageFormat::WebP => Some(("webp", "image/webp")),
        image::ImageFormat::Bmp => Some(("bmp", "image/bmp")),
        image::ImageFormat::Tiff => Some(("tiff", "image/tiff")),
        image::ImageFormat::Avif => Some(("avif", "image/avif")),
        _ => None,
    }
}

const SNIFFED_CACHE_EXTENSIONS: &[(&str, &str)] = &[
    ("png", "image/png"),
    ("jpg", "image/jpeg"),
    ("gif", "image/gif"),
    ("webp", "image/webp"),
    ("bmp", "image/bmp"),
    ("tiff", "image/tiff"),
    ("avif", "image/avif"),
    ("pdf", "application/pdf"),
];

/// Cryptographic SHA-256 hex digest used to namespace cached attachment filenames without collisions.
fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(digest)
}

/// Process-wide shared HTTP attachment fetcher so connection pools and TLS roots
/// are reused across downloads instead of constructing a fresh `reqwest::Client` per call.
fn shared_attachment_fetcher() -> &'static ReqwestAttachmentFetcher {
    static FETCHER: OnceLock<ReqwestAttachmentFetcher> = OnceLock::new();
    FETCHER.get_or_init(ReqwestAttachmentFetcher::default)
}

/// Download and (if `aesgcm://`) decrypt an attachment into `dest_dir` (`0o700` dir, `0o600` file),
/// reusing an existing non-empty cached file when present.
pub async fn download_and_decrypt_attachment(
    att: &AttachmentRecord,
    dest_dir: &Path,
    max_bytes: usize,
) -> Result<DownloadedAttachment> {
    download_and_decrypt_with(att, dest_dir, None, true, max_bytes, |url, cap| async move {
        shared_attachment_fetcher()
            .fetch(&url, cap)
            .await
            .map_err(|e| anyhow!("{e}"))
    })
    .await
}

/// Download and decrypt an attachment either to an explicit output path/directory or into `cache_dir`.
///
/// - When `output` is `None`, saves into `cache_dir` with deterministic URL-hashed naming and reuses cache.
/// - When `output` is `Some(path)` and `path` is an existing directory or ends with a path separator,
///   saves `<sanitized_name>` inside that directory (`0o700` dir, `0o600` file).
/// - When `output` is `Some(path)` pointing to a file path, writes directly to `path` (`0o600`).
pub async fn download_attachment_to_output(
    att: &AttachmentRecord,
    output: Option<&Path>,
    cache_dir: &Path,
    max_bytes: usize,
) -> Result<DownloadedAttachment> {
    let fetch_http = |url: String, cap: usize| async move {
        shared_attachment_fetcher()
            .fetch(&url, cap)
            .await
            .map_err(|e| anyhow!("{e}"))
    };

    match output {
        None => {
            download_and_decrypt_with(att, cache_dir, None, true, max_bytes, fetch_http).await
        }
        Some(out) => {
            let raw = out.to_string_lossy();
            let treat_as_dir = out.is_dir() || raw.ends_with('/') || raw.ends_with('\\');
            if treat_as_dir {
                download_and_decrypt_with(att, out, None, false, max_bytes, fetch_http).await
            } else {
                let parent = out
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                download_and_decrypt_with(att, parent, Some(out), false, max_bytes, fetch_http)
                    .await
            }
        }
    }
}

async fn download_and_decrypt_with<F, Fut>(
    att: &AttachmentRecord,
    dest_dir: &Path,
    explicit_file: Option<&Path>,
    use_cache: bool,
    max_bytes: usize,
    fetch_fn: F,
) -> Result<DownloadedAttachment>
where
    F: FnOnce(String, usize) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    if max_bytes == 0 {
        bail!("maximum attachment size must be greater than zero");
    }

    let effective_url = effective_attachment_url(att)
        .ok_or_else(|| anyhow!("attachment URL is empty"))?;

    let (parsed_aesgcm, url_for_name, is_aesgcm) = if is_aesgcm_uri(effective_url) {
        let parsed = parse_aesgcm_url(effective_url)
            .map_err(|e| anyhow!("invalid XEP-0454 aesgcm:// URI: {e}"))?;
        let clean_url = parsed.https_url.clone();
        (Some(parsed), clean_url, true)
    } else if effective_url.starts_with("https://") {
        (None, effective_url.to_owned(), false)
    } else {
        bail!(
            "refused attachment URL with unsupported or insecure scheme (only https:// and aesgcm:// are allowed): {effective_url}"
        );
    };

    let mut safe_name = sanitize_filename(
        att.name.as_deref(),
        &url_for_name,
        att.media_type.as_deref(),
    );
    let url_hash = if use_cache {
        Some(sha256_hex(effective_url))
    } else {
        None
    };

    let make_dest_path = |name: &str| -> Result<PathBuf> {
        if let Some(explicit) = explicit_file {
            if let Some(parent) = explicit.parent().filter(|p| !p.as_os_str().is_empty()) {
                if !parent.exists() {
                    if use_cache {
                        ensure_private_dir(parent)?;
                    } else {
                        fs::create_dir_all(parent)
                            .with_context(|| format!("create directory {}", parent.display()))?;
                    }
                }
            }
            Ok(explicit.to_path_buf())
        } else {
            if use_cache {
                ensure_private_dir(dest_dir)?;
            } else if !dest_dir.exists() {
                fs::create_dir_all(dest_dir)
                    .with_context(|| format!("create directory {}", dest_dir.display()))?;
            }
            let filename = if let Some(ref hash) = url_hash {
                format!("{hash}_{name}")
            } else {
                name.to_owned()
            };
            Ok(dest_dir.join(filename))
        }
    };

    let mut dest_path = make_dest_path(&safe_name)?;

    // P1-13 / P2-23: Reuse cached file ONLY if symlink_metadata confirms a regular file (no symlinks),
    // non-empty, and `len <= max_bytes as u64` (no 32-bit `usize` truncation).
    if use_cache && explicit_file.is_none() {
        // If the attachment metadata only gave `.bin`, check for an already sniff-recovered cached file first.
        if let Some(ref hash) = url_hash {
            if safe_name
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("bin"))
            {
                for &(cand_ext, cand_mt) in SNIFFED_CACHE_EXTENSIONS {
                    if let Some(recovered_name) = replace_bin_extension(&safe_name, cand_ext) {
                        let cand_path = dest_dir.join(format!("{hash}_{recovered_name}"));
                        if let Ok(meta) = fs::symlink_metadata(&cand_path) {
                            if meta.file_type().is_file()
                                && meta.len() > 0
                                && meta.len() <= max_bytes as u64
                            {
                                return Ok(DownloadedAttachment {
                                    path: cand_path,
                                    filename: recovered_name,
                                    bytes: meta.len() as usize,
                                    decrypted_aesgcm: is_aesgcm,
                                    from_cache: true,
                                    media_type: att
                                        .media_type
                                        .clone()
                                        .or_else(|| Some(cand_mt.to_owned())),
                                });
                            }
                        }
                    }
                }
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&dest_path) {
            if meta.file_type().is_file() && meta.len() > 0 && meta.len() <= max_bytes as u64 {
                return Ok(DownloadedAttachment {
                    path: dest_path,
                    filename: safe_name,
                    bytes: meta.len() as usize,
                    decrypted_aesgcm: is_aesgcm,
                    from_cache: true,
                    media_type: att.media_type.clone(),
                });
            }
        }
    }

    let plaintext = if let Some(parsed) = parsed_aesgcm {
        let fetch_cap = max_bytes.saturating_add(AESGCM_TAG_BYTES);
        let ciphertext = fetch_fn(parsed.https_url, fetch_cap).await?;
        let fragment = parsed.fragment;
        let plain = tokio::task::spawn_blocking(move || decrypt_media_bytes(&ciphertext, &fragment))
            .await
            .map_err(|e| anyhow!("AES-GCM decrypt worker failed: {e}"))?
            .map_err(|e| anyhow!("XEP-0454 AES-GCM decryption failed: {e}"))?;
        if plain.len() > max_bytes {
            bail!(
                "decrypted attachment size ({} bytes) exceeds limit ({max_bytes} bytes)",
                plain.len()
            );
        }
        plain
    } else {
        let bytes = fetch_fn(url_for_name, max_bytes).await?;
        if bytes.len() > max_bytes {
            bail!(
                "attachment size ({} bytes) exceeds limit ({max_bytes} bytes)",
                bytes.len()
            );
        }
        bytes
    };

    let mut resolved_media_type = att.media_type.clone();
    if explicit_file.is_none()
        && safe_name
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("bin"))
    {
        if let Some((sniffed_ext, sniffed_mt)) = sniff_safe_extension_from_bytes(&plaintext) {
            if let Some(recovered) = replace_bin_extension(&safe_name, sniffed_ext) {
                safe_name = recovered;
                dest_path = make_dest_path(&safe_name)?;
                let should_override_mt = resolved_media_type.as_deref().is_none_or(|mt| {
                    let base = mt.split(';').next().unwrap_or(mt).trim();
                    base.is_empty() || base.eq_ignore_ascii_case("application/octet-stream")
                });
                if should_override_mt {
                    resolved_media_type = Some(sniffed_mt.to_owned());
                }
            }
        }
    }

    let bytes_len = plaintext.len();
    let write_path = dest_path.clone();
    tokio::task::spawn_blocking(move || atomic_write_0600(&write_path, &plaintext))
        .await
        .map_err(|e| anyhow!("write attachment worker failed: {e}"))?
        .with_context(|| format!("write attachment {}", dest_path.display()))?;

    Ok(DownloadedAttachment {
        path: dest_path,
        filename: safe_name,
        bytes: bytes_len,
        decrypted_aesgcm: is_aesgcm,
        from_cache: false,
        media_type: resolved_media_type,
    })
}

/// Resolve a collision-free file path inside `dir` for `safe_name`, appending `-1`, `-2`, ...
/// before the extension when a file already exists.
pub fn unique_destination_path(dir: &Path, safe_name: &str) -> PathBuf {
    let candidate = dir.join(safe_name);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = match safe_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.len() <= 16 => (s, Some(e)),
        _ => (safe_name, None),
    };
    for idx in 1..10_000usize {
        let numbered = match ext {
            Some(e) => format!("{stem}-{idx}.{e}"),
            None => format!("{stem}-{idx}"),
        };
        let path = dir.join(numbered);
        if !path.exists() {
            return path;
        }
    }
    dir.join(format!("{stem}-{}", &sha256_hex(safe_name)[..16]))
}

/// Atomically create a collision-free file in `dir` with `create_new(true)` + Unix `0o600` mode,
/// eliminating check-then-write TOCTOU races when saving attachments to shared directories like `~/Downloads`.
fn write_unique_0600_no_clobber(dir: &Path, safe_name: &str, data: &[u8]) -> Result<PathBuf> {
    let (stem, ext) = match safe_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.len() <= 16 => (s, Some(e)),
        _ => (safe_name, None),
    };

    for idx in 0..10_000usize {
        let filename = if idx == 0 {
            safe_name.to_owned()
        } else {
            match ext {
                Some(e) => format!("{stem}-{idx}.{e}"),
                None => format!("{stem}-{idx}"),
            }
        };
        let path = dir.join(&filename);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut file) => {
                if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    return Err(err)
                        .with_context(|| format!("write attachment {}", path.display()));
                }
                return Ok(path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("create attachment {}", path.display()));
            }
        }
    }

    bail!("exhausted collision-free filenames for '{safe_name}' in {}", dir.display())
}

/// Download and decrypt an attachment into `~/Downloads/<safe_name>` (or `<data_dir>/downloads/`
/// when no OS downloads folder is available), avoiding overwrites atomically via `create_new(true)`
/// with `-1`, `-2` suffixes and `0o600` permissions without ever changing permissions on `~/Downloads`.
pub async fn save_attachment_to_downloads(
    att: &AttachmentRecord,
    data_dir: &Path,
    max_bytes: usize,
) -> Result<DownloadedAttachment> {
    let target_dir = dirs::download_dir().unwrap_or_else(|| data_dir.join("downloads"));
    let cache_dir = media_cache_dir(data_dir);
    let cached = download_and_decrypt_attachment(att, &cache_dir, max_bytes).await?;
    let cached_path = cached.path.clone();
    let filename = cached.filename.clone();
    let target_dir_c = target_dir.clone();
    let (saved_path, byte_len) = tokio::task::spawn_blocking(move || -> Result<(PathBuf, usize)> {
        if !target_dir_c.exists() {
            fs::create_dir_all(&target_dir_c).with_context(|| {
                format!("create downloads directory {}", target_dir_c.display())
            })?;
        }
        let plaintext = fs::read(&cached_path)
            .with_context(|| format!("read cached attachment {}", cached_path.display()))?;
        let saved_path = write_unique_0600_no_clobber(&target_dir_c, &filename, &plaintext)?;
        Ok((saved_path, plaintext.len()))
    })
    .await
    .map_err(|e| anyhow!("save attachment worker failed: {e}"))??;
    Ok(DownloadedAttachment {
        path: saved_path,
        filename: cached.filename,
        bytes: byte_len,
        decrypted_aesgcm: cached.decrypted_aesgcm,
        from_cache: false,
        media_type: cached.media_type,
    })
}

/// Maximum payload size (100 KiB) emitted via terminal OSC 52 clipboard escape sequences.
pub const MAX_OSC52_BYTES: usize = 100 * 1024;

/// Format an OSC 52 terminal clipboard escape sequence for `text` (capped at 100 KiB).
/// Intended to be written cleanly on the TUI render thread between `draw()` calls.
pub fn format_osc52_sequence(text: &str) -> Option<String> {
    if text.len() > MAX_OSC52_BYTES {
        return None;
    }
    let encoded = B64.encode(text.as_bytes());
    Some(format!("\x1b]52;c;{encoded}\x07"))
}

/// Copy `text` to the native OS clipboard (`pbcopy`, `wl-copy`, `xclip`, `xsel`, `clip`) without
/// touching `stdout`, always reaping the spawned child process so no zombies accumulate.
pub fn copy_text_to_os_clipboard(text: &str) -> bool {
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(target_os = "linux")]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    #[cfg(target_os = "windows")]
    let candidates: &[(&str, &[&str])] = &[("clip", &[])];
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let candidates: &[(&str, &[&str])] = &[];

    for &(bin, args) in candidates {
        if let Ok(mut child) = Command::new(bin)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let write_ok = if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(text.as_bytes()).is_ok()
            } else {
                false
            };
            // Always reap child process even if stdin write failed so no zombies accumulate.
            if let Ok(status) = child.wait() {
                if write_ok && status.success() {
                    return true;
                }
            }
        }
    }
    false
}

/// Copy `text` to the system clipboard via native OS clipboard tool plus OSC 52 fallback.
pub fn copy_text_to_clipboard(text: &str) -> Result<()> {
    let _ = copy_text_to_os_clipboard(text);
    if let Some(osc52) = format_osc52_sequence(text) {
        let mut osc_ok = false;
        #[cfg(unix)]
        {
            if let Ok(mut tty) = fs::OpenOptions::new().write(true).open("/dev/tty") {
                if tty.write_all(osc52.as_bytes()).is_ok() && tty.flush().is_ok() {
                    osc_ok = true;
                }
            }
        }
        if !osc_ok {
            let mut out = std::io::stdout();
            let _ = out.write_all(osc52.as_bytes());
            let _ = out.flush();
        }
    }
    Ok(())
}

/// Strip Windows verbatim path prefixes (`\\?\UNC\` -> `\\`, `\\?\` -> ``) produced by
/// `fs::canonicalize` so `rundll32.exe url.dll,FileProtocolHandler` accepts the path.
#[cfg(any(target_os = "windows", test))]
pub(crate) fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        stripped.to_owned()
    } else {
        raw.to_owned()
    }
}

/// Validate that `path` has a safe passive-media/document extension from [`SAFE_VIEWER_EXTENSIONS`],
/// rejecting missing extensions, trailing dots/whitespace, dotfiles, and all non-allowlisted types.
pub(crate) fn validate_safe_viewer_path(path: &Path) -> Result<()> {
    let Some(raw_name) = path.file_name().and_then(|n| n.to_str()) else {
        bail!(
            "refused to open attachment with missing or non-UTF-8 filename: {}",
            path.display()
        );
    };
    if raw_name.is_empty()
        || raw_name.ends_with('.')
        || raw_name.chars().last().is_some_and(|c| c.is_whitespace())
    {
        bail!(
            "refused to open attachment with unsafe trailing dot or whitespace: {}",
            path.display()
        );
    }
    let Some((stem, ext)) = raw_name.rsplit_once('.') else {
        bail!(
            "refused to open attachment without an allowlisted passive-media extension: {}",
            path.display()
        );
    };
    if stem.is_empty() || ext.is_empty() {
        bail!(
            "refused to open attachment with empty stem or extension: {}",
            path.display()
        );
    }
    let ext_lower = ext.to_ascii_lowercase();
    if !SAFE_VIEWER_EXTENSIONS.contains(&ext_lower.as_str()) {
        bail!(
            "refused to open attachment with non-allowlisted extension '.{ext_lower}': {}",
            path.display()
        );
    }
    Ok(())
}

/// Open a local regular file in the OS default viewer, enforcing a strict passive-media/document
/// extension allowlist, eliminating shell/flag injection across macOS/Linux/Windows, and reaping
/// the child cleanly.
pub fn open_in_system_viewer(path: &Path) -> Result<()> {
    validate_safe_viewer_path(path)?;

    let canon = fs::canonicalize(path)
        .with_context(|| format!("cannot open missing or unresolvable file: {}", path.display()))?;
    if !canon.is_file() {
        bail!("refused to open non-file path: {}", canon.display());
    }
    validate_safe_viewer_path(&canon)?;

    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg("--").arg(&canon);
        c
    };

    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(&canon);
        c
    };

    #[cfg(target_os = "windows")]
    let mut cmd = {
        let normalized = strip_windows_verbatim_prefix(&canon.to_string_lossy());
        let mut c = Command::new("rundll32.exe");
        c.arg("url.dll,FileProtocolHandler").arg(normalized);
        c
    };

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        bail!(
            "opening attachments in system viewer is not supported on this platform ({})",
            std::env::consts::OS
        );
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("launch system viewer for {}", canon.display()))?;
        // Reap launcher child on a tiny detached thread so Unix zombies never accumulate in TUI.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

/// Native high-DPI terminal graphics protocol supported by the host terminal emulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalImageProtocol {
    /// Kitty Graphics Protocol (Kitty, Ghostty, WezTerm, Kero).
    Kitty,
    /// iTerm2 OSC 1337 inline images (iTerm2, Warp, Tabby).
    ITerm2,
    /// Portable Unicode half-block (`▀`) truecolor fallback.
    Halfblocks,
}

/// Real or fallback pixel dimensions/aspect ratio of a single terminal character cell.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TerminalCellMetrics {
    /// Ratio `cell_height_px / cell_width_px` (defaults to `2.0` when pixel dimensions are unavailable).
    pub cell_aspect: f64,
    /// Real pixel width of one terminal cell, when reported by `crossterm::terminal::window_size()`.
    pub cell_w_px: Option<f64>,
    /// Real pixel height of one terminal cell, when reported by `crossterm::terminal::window_size()`.
    pub cell_h_px: Option<f64>,
}

impl Default for TerminalCellMetrics {
    fn default() -> Self {
        Self {
            cell_aspect: 2.0,
            cell_w_px: None,
            cell_h_px: None,
        }
    }
}

impl TerminalCellMetrics {
    /// Construct metrics from an explicit `cell_height / cell_width` aspect ratio (without pixel size).
    pub fn from_aspect(cell_aspect: f64) -> Self {
        let safe = if cell_aspect.is_finite() && cell_aspect > 0.1 {
            cell_aspect
        } else {
            2.0
        };
        Self {
            cell_aspect: safe,
            cell_w_px: None,
            cell_h_px: None,
        }
    }

    /// Construct metrics from real per-cell pixel dimensions (`cell_w_px`, `cell_h_px`).
    pub fn from_pixel_size(cell_w_px: f64, cell_h_px: f64) -> Self {
        if cell_w_px.is_finite()
            && cell_h_px.is_finite()
            && cell_w_px > 0.0
            && cell_h_px > 0.0
        {
            Self {
                cell_aspect: cell_h_px / cell_w_px,
                cell_w_px: Some(cell_w_px),
                cell_h_px: Some(cell_h_px),
            }
        } else {
            Self::default()
        }
    }
}

/// Query real terminal cell aspect ratio and pixel dimensions via `crossterm::terminal::window_size()`.
/// Falls back cleanly to `cell_aspect = 2.0` when pixel dimensions are unavailable.
pub fn query_terminal_cell_metrics() -> TerminalCellMetrics {
    if let Ok(ws) = crossterm::terminal::window_size() {
        if ws.width > 0 && ws.height > 0 && ws.columns > 0 && ws.rows > 0 {
            let cell_w_px = ws.width as f64 / ws.columns as f64;
            let cell_h_px = ws.height as f64 / ws.rows as f64;
            return TerminalCellMetrics::from_pixel_size(cell_w_px, cell_h_px);
        }
    }
    TerminalCellMetrics::default()
}

/// Compute a centered target `Rect` in terminal cells inside `canvas` preserving the image's real
/// pixel aspect ratio under `metrics`. When real cell pixel sizes (`cell_w_px`, `cell_h_px`) are
/// known, tiny images/icons are never upscaled past their native pixel size.
pub fn fit_image_rect_in_cells(
    orig_w: u32,
    orig_h: u32,
    canvas: Rect,
    metrics: TerminalCellMetrics,
) -> Rect {
    if canvas.width == 0 || canvas.height == 0 || orig_w == 0 || orig_h == 0 {
        return Rect::new(canvas.x, canvas.y, 0, 0);
    }

    let (cols, rows) = if let (Some(cw), Some(ch)) = (metrics.cell_w_px, metrics.cell_h_px) {
        if cw.is_finite() && ch.is_finite() && cw > 0.0 && ch > 0.0 {
            let nat_cols = orig_w as f64 / cw;
            let nat_rows = orig_h as f64 / ch;
            // Fit inside canvas WITHOUT upscaling tiny icons past 1.0x native pixels!
            let scale = (canvas.width as f64 / nat_cols)
                .min(canvas.height as f64 / nat_rows)
                .min(1.0);
            let c = ((nat_cols * scale).round() as u16).clamp(1, canvas.width);
            let r = ((nat_rows * scale).round() as u16).clamp(1, canvas.height);
            (c, r)
        } else {
            let aspect = if metrics.cell_aspect.is_finite() && metrics.cell_aspect > 0.1 {
                metrics.cell_aspect
            } else {
                2.0
            };
            let img_cols = orig_w as f64;
            let img_rows = orig_h as f64 / aspect;
            let scale = (canvas.width as f64 / img_cols).min(canvas.height as f64 / img_rows);
            let c = ((img_cols * scale).round() as u16).clamp(1, canvas.width);
            let r = ((img_rows * scale).round() as u16).clamp(1, canvas.height);
            (c, r)
        }
    } else {
        let aspect = if metrics.cell_aspect.is_finite() && metrics.cell_aspect > 0.1 {
            metrics.cell_aspect
        } else {
            2.0
        };
        let img_cols = orig_w as f64;
        let img_rows = orig_h as f64 / aspect;
        let scale = (canvas.width as f64 / img_cols).min(canvas.height as f64 / img_rows);
        let c = ((img_cols * scale).round() as u16).clamp(1, canvas.width);
        let r = ((img_rows * scale).round() as u16).clamp(1, canvas.height);
        (c, r)
    };

    let x = canvas.x + canvas.width.saturating_sub(cols) / 2;
    let y = canvas.y + canvas.height.saturating_sub(rows) / 2;
    Rect::new(x, y, cols, rows)
}

#[allow(clippy::too_many_arguments)]
fn detect_terminal_image_protocol_from_env(
    tmux: Option<&str>,
    sty: Option<&str>,
    kitty_window_id: Option<&str>,
    ghostty_resources_dir: Option<&str>,
    kero_pane: Option<&str>,
    term: &str,
    term_program: &str,
    lc_terminal: &str,
) -> TerminalImageProtocol {
    let nonempty = |opt: Option<&str>| opt.is_some_and(|v| !v.is_empty());
    let term_lower = term.to_ascii_lowercase();
    let prog_lower = term_program.to_ascii_lowercase();
    let lc_lower = lc_terminal.to_ascii_lowercase();

    // Terminal multiplexers (`tmux`, GNU `screen`) swallow or mangle direct graphics escapes.
    if nonempty(tmux) || nonempty(sty) || term_lower.starts_with("screen") {
        return TerminalImageProtocol::Halfblocks;
    }

    if nonempty(kitty_window_id)
        || nonempty(ghostty_resources_dir)
        || nonempty(kero_pane)
        || term_lower.contains("kitty")
        || term_lower.contains("ghostty")
        || matches!(prog_lower.as_str(), "wezterm" | "ghostty" | "kitty")
    {
        return TerminalImageProtocol::Kitty;
    }

    if matches!(prog_lower.as_str(), "iterm.app" | "warpterminal" | "tabby")
        || lc_lower == "iterm2"
    {
        return TerminalImageProtocol::ITerm2;
    }

    TerminalImageProtocol::Halfblocks
}

/// Detect the best supported terminal image protocol from standard environment variables.
/// Falls back cleanly to [`TerminalImageProtocol::Halfblocks`] inside `tmux`, GNU `screen`, or unknown terminals.
pub fn detect_terminal_image_protocol() -> TerminalImageProtocol {
    let tmux = std::env::var("TMUX").ok();
    let sty = std::env::var("STY").ok();
    let kitty_window_id = std::env::var("KITTY_WINDOW_ID").ok();
    let ghostty_resources_dir = std::env::var("GHOSTTY_RESOURCES_DIR").ok();
    let kero_pane = std::env::var("KERO_PANE").ok();
    let term = std::env::var("TERM").unwrap_or_default();
    let term_program = std::env::var("TERM_PROGRAM").unwrap_or_default();
    let lc_terminal = std::env::var("LC_TERMINAL").unwrap_or_default();

    detect_terminal_image_protocol_from_env(
        tmux.as_deref(),
        sty.as_deref(),
        kitty_window_id.as_deref(),
        ghostty_resources_dir.as_deref(),
        kero_pane.as_deref(),
        &term,
        &term_program,
        &lc_terminal,
    )
}

/// Inspect header dimensions without allocating pixel buffers, enforce decompression-bomb limits,
/// and decode a `DynamicImage` exactly once.
fn decode_image_checked(bytes: &[u8]) -> Result<(image::DynamicImage, (u32, u32))> {
    let dim_reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| anyhow!("inspect image header: {e}"))?;
    let (orig_w, orig_h) = dim_reader
        .into_dimensions()
        .map_err(|e| anyhow!("read image dimensions (PNG/JPEG/GIF/WebP): {e}"))?;
    if orig_w == 0 || orig_h == 0 {
        bail!("image has zero dimensions ({orig_w}x{orig_h})");
    }
    let total_pixels = (orig_w as u64).saturating_mul(orig_h as u64);
    if orig_w > MAX_IMAGE_DIM || orig_h > MAX_IMAGE_DIM || total_pixels > MAX_IMAGE_PIXELS {
        bail!(
            "refused oversized image ({orig_w}x{orig_h}, {total_pixels} px exceeds {}x{} / {} px limit)",
            MAX_IMAGE_DIM,
            MAX_IMAGE_DIM,
            MAX_IMAGE_PIXELS
        );
    }

    let mut limits = ImageLimits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIM);
    limits.max_image_height = Some(MAX_IMAGE_DIM);
    limits.max_alloc = Some(MAX_IMAGE_ALLOC_BYTES);

    let mut decode_reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| anyhow!("guess image format: {e}"))?;
    decode_reader.limits(limits);
    let img = decode_reader
        .decode()
        .map_err(|e| anyhow!("decode image (PNG/JPEG/GIF/WebP): {e}"))?;
    Ok((img, (orig_w, orig_h)))
}

/// Re-encode a decoded `DynamicImage` into a clean PNG (stripping all untrusted ancillary chunks
/// like multi-MiB `tEXt`/`iTXt` padding) bounded to `max_px × max_px` and `<= MAX_TERMINAL_PNG_BYTES`.
fn encode_clean_terminal_png(
    img: &image::DynamicImage,
    orig_w: u32,
    orig_h: u32,
    max_px: u32,
) -> Result<Vec<u8>> {
    if max_px == 0 {
        bail!("max_px must be greater than zero");
    }

    let (mut cur_w, mut cur_h) = fit_dimensions(orig_w, orig_h, max_px, max_px);
    loop {
        let mut cursor = Cursor::new(Vec::<u8>::new());
        if cur_w != orig_w || cur_h != orig_h {
            let resized = img.resize_exact(cur_w, cur_h, FilterType::Lanczos3);
            resized
                .write_to(&mut cursor, ImageFormat::Png)
                .map_err(|e| anyhow!("encode PNG for terminal graphics: {e}"))?;
        } else {
            img.write_to(&mut cursor, ImageFormat::Png)
                .map_err(|e| anyhow!("encode PNG for terminal graphics: {e}"))?;
        }
        let encoded = cursor.into_inner();
        if encoded.len() <= MAX_TERMINAL_PNG_BYTES {
            return Ok(encoded);
        }
        if cur_w.max(cur_h) <= 64 {
            bail!(
                "encoded terminal PNG ({} bytes) exceeds {} byte limit even after downscaling",
                encoded.len(),
                MAX_TERMINAL_PNG_BYTES
            );
        }
        let next_w = ((cur_w as f64 * 0.75).round() as u32).clamp(1, cur_w.saturating_sub(1).max(1));
        let next_h = ((cur_h as f64 * 0.75).round() as u32).clamp(1, cur_h.saturating_sub(1).max(1));
        if next_w == cur_w && next_h == cur_h {
            bail!(
                "encoded terminal PNG ({} bytes) exceeds {} byte limit",
                encoded.len(),
                MAX_TERMINAL_PNG_BYTES
            );
        }
        cur_w = next_w;
        cur_h = next_h;
    }
}

/// Validate decompression-bomb limits, decode an image, and re-encode a clean PNG sized to fit
/// within `max_px × max_px` and `<= MAX_TERMINAL_PNG_BYTES` for native terminal graphics rendering
/// (always stripping untrusted ancillary PNG chunks).
///
/// Returns `(png_bytes, (orig_width, orig_height))`.
pub fn prepare_png_for_terminal_graphics(
    bytes: &[u8],
    max_px: u32,
) -> Result<(Vec<u8>, (u32, u32))> {
    if max_px == 0 {
        bail!("max_px must be greater than zero");
    }
    let (img, (orig_w, orig_h)) = decode_image_checked(bytes)?;
    let png = encode_clean_terminal_png(&img, orig_w, orig_h, max_px)?;
    Ok((png, (orig_w, orig_h)))
}

/// Rendered TUI image preview payload: `(halfblock_lines, clean_png_bytes, original_dimensions)`.
pub type DecodedTerminalPreview = (Vec<Line<'static>>, Option<Vec<u8>>, (u32, u32));

/// Decode an image exactly once and prepare the preview payload for `protocol`:
/// - For [`TerminalImageProtocol::Kitty`] / [`TerminalImageProtocol::ITerm2`], encodes a clean
///   bounded PNG (falling back to Lanczos3 half-blocks if PNG encoding fails).
/// - For [`TerminalImageProtocol::Halfblocks`], renders directly to Lanczos3 half-block lines.
pub fn decode_and_render_preview_for_protocol(
    bytes: &[u8],
    protocol: TerminalImageProtocol,
    max_width: u16,
    max_height: u16,
    max_px: u32,
) -> Result<DecodedTerminalPreview> {
    let (img, (orig_w, orig_h)) = decode_image_checked(bytes)?;
    match protocol {
        TerminalImageProtocol::Kitty | TerminalImageProtocol::ITerm2 => {
            if let Ok(png) = encode_clean_terminal_png(&img, orig_w, orig_h, max_px) {
                Ok((Vec::new(), Some(png), (orig_w, orig_h)))
            } else {
                let lines =
                    render_dynamic_image_to_halfblocks(&img, orig_w, orig_h, max_width, max_height)?;
                Ok((lines, None, (orig_w, orig_h)))
            }
        }
        TerminalImageProtocol::Halfblocks => {
            let lines =
                render_dynamic_image_to_halfblocks(&img, orig_w, orig_h, max_width, max_height)?;
            Ok((lines, None, (orig_w, orig_h)))
        }
    }
}

/// Emit a PNG image using the Kitty Graphics Protocol in 4096-byte base64 chunks positioned at `(col, row)`.
pub fn write_kitty_image(
    w: &mut impl Write,
    png_bytes: &[u8],
    col: u16,
    row: u16,
    cols: u16,
    rows: u16,
) -> io::Result<()> {
    if cols == 0 || rows == 0 || png_bytes.is_empty() {
        return Ok(());
    }
    queue!(w, MoveTo(col, row))?;
    let b64 = B64.encode(png_bytes);
    let chunks: Vec<&[u8]> = b64.as_bytes().chunks(4096).collect();
    let total = chunks.len();
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let more = if idx + 1 < total { 1 } else { 0 };
        let chunk_str = std::str::from_utf8(chunk).unwrap_or("");
        if idx == 0 {
            write!(
                w,
                "\x1b_Ga=T,f=100,i=1,q=2,C=1,c={cols},r={rows},m={more};{chunk_str}\x1b\\"
            )?;
        } else {
            write!(w, "\x1b_Gm={more};{chunk_str}\x1b\\")?;
        }
    }
    w.flush()
}

/// Delete all displayed Kitty Graphics Protocol images so no ghost pixels remain after closing preview.
pub fn clear_kitty_images(w: &mut impl Write) -> io::Result<()> {
    w.write_all(b"\x1b_Ga=d,d=A,q=2\x1b\\")?;
    w.flush()
}

/// Emit a PNG image using the iTerm2 OSC 1337 inline image protocol positioned at `(col, row)`.
pub fn write_iterm2_image(
    w: &mut impl Write,
    png_bytes: &[u8],
    col: u16,
    row: u16,
    cols: u16,
    rows: u16,
) -> io::Result<()> {
    if cols == 0 || rows == 0 || png_bytes.is_empty() {
        return Ok(());
    }
    queue!(w, MoveTo(col, row))?;
    let b64 = B64.encode(png_bytes);
    write!(
        w,
        "\x1b]1337;File=inline=1;width={cols};height={rows};preserveAspectRatio=1:{b64}\x07"
    )?;
    w.flush()
}

/// Render an already-decoded `DynamicImage` into crisp truecolor Unicode half-block (`▀`) lines.
fn render_dynamic_image_to_halfblocks(
    img: &image::DynamicImage,
    orig_w: u32,
    orig_h: u32,
    max_width: u16,
    max_height: u16,
) -> Result<Vec<Line<'static>>> {
    if max_width == 0 || max_height == 0 {
        bail!("render target dimensions must be non-zero");
    }

    // Terminal cells have ~1:2 aspect ratio; half-block `▀` packs 2 vertical pixels per cell,
    // yielding ~1:1 square subpixels inside a `max_width × (max_height * 2)` pixel canvas.
    let max_px_w = max_width as u32;
    let max_px_h = (max_height as u32).saturating_mul(2);

    let (target_w, target_h) = fit_dimensions(orig_w, orig_h, max_px_w, max_px_h);
    let rgba = if target_w != orig_w || target_h != orig_h {
        img.resize_exact(target_w, target_h, FilterType::Lanczos3)
            .to_rgba8()
    } else {
        img.to_rgba8()
    };

    let (w, h) = (rgba.width(), rgba.height());
    let mut lines: Vec<Line<'static>> = Vec::with_capacity((h as usize).div_ceil(2));

    let mut y = 0u32;
    while y < h {
        let mut spans: Vec<Span<'static>> = Vec::with_capacity(w as usize);
        let mut run_len: usize = 0;
        let mut run_fg: Option<(u8, u8, u8)> = None;
        let mut run_bg: Option<Option<(u8, u8, u8)>> = None;

        for x in 0..w {
            let top = composite_rgba(rgba.get_pixel(x, y).0);
            let bot = if y + 1 < h {
                Some(composite_rgba(rgba.get_pixel(x, y + 1).0))
            } else {
                None
            };

            if run_fg == Some(top) && run_bg == Some(bot) {
                run_len += 1;
            } else {
                if run_len > 0 {
                    if let (Some(fg), Some(bg)) = (run_fg, run_bg) {
                        spans.push(make_halfblock_span(run_len, fg, bg));
                    }
                }
                run_fg = Some(top);
                run_bg = Some(bot);
                run_len = 1;
            }
        }
        if run_len > 0 {
            if let (Some(fg), Some(bg)) = (run_fg, run_bg) {
                spans.push(make_halfblock_span(run_len, fg, bg));
            }
        }
        lines.push(Line::from(spans));
        y += 2;
    }

    Ok(lines)
}

/// Decode PNG / JPEG / GIF / WebP bytes with strict decompression-bomb limits (`<= 8192x8192`,
/// `<= 33M pixels`, `<= 128 MiB` allocation) and render into crisp truecolor Unicode half-block
/// (`▀`) terminal lines preserving aspect ratio.
///
/// Returns `(lines, (orig_width, orig_height))`.
pub fn render_image_to_halfblocks(
    bytes: &[u8],
    max_width: u16,
    max_height: u16,
) -> Result<(Vec<Line<'static>>, (u32, u32))> {
    if max_width == 0 || max_height == 0 {
        bail!("render target dimensions must be non-zero");
    }
    let (img, (orig_w, orig_h)) = decode_image_checked(bytes)?;
    let lines = render_dynamic_image_to_halfblocks(&img, orig_w, orig_h, max_width, max_height)?;
    Ok((lines, (orig_w, orig_h)))
}

fn fit_dimensions(orig_w: u32, orig_h: u32, max_w: u32, max_h: u32) -> (u32, u32) {
    if orig_w <= max_w && orig_h <= max_h {
        return (orig_w, orig_h);
    }
    let scale = (max_w as f64 / orig_w as f64).min(max_h as f64 / orig_h as f64);
    let w = ((orig_w as f64 * scale).round() as u32).clamp(1, max_w);
    let h = ((orig_h as f64 * scale).round() as u32).clamp(1, max_h);
    (w, h)
}

fn composite_rgba(px: [u8; 4]) -> (u8, u8, u8) {
    let [r, g, b, a] = px;
    if a == 255 {
        return (r, g, b);
    }
    let alpha = a as u16;
    let inv = 255 - alpha;
    (
        ((r as u16 * alpha + 20 * inv) / 255) as u8,
        ((g as u16 * alpha + 20 * inv) / 255) as u8,
        ((b as u16 * alpha + 24 * inv) / 255) as u8,
    )
}

fn make_halfblock_span(
    count: usize,
    fg: (u8, u8, u8),
    bg: Option<(u8, u8, u8)>,
) -> Span<'static> {
    let mut style = Style::default().fg(Color::Rgb(fg.0, fg.1, fg.2));
    if let Some((br, bg_c, bb)) = bg {
        style = style.bg(Color::Rgb(br, bg_c, bb));
    }
    Span::styled("▀".repeat(count), style)
}

/// Format a byte count into a compact human-readable string (e.g. `42.5 KiB`).
pub fn format_byte_size(bytes: usize) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KiB", bytes as f64 / KIB)
    } else {
        format!("{:.2} MiB", bytes as f64 / MIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, ImageFormat, Rgba, RgbaImage};
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};
    use yakyu_openpgp::media::{encrypt_media_bytes, format_aesgcm_url};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "yakyu-cli-media-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn encode_rgba_png(img: RgbaImage) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::<u8>::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut cursor, ImageFormat::Png)
            .expect("encode test PNG");
        cursor.into_inner()
    }

    #[test]
    fn render_4x4_png_produces_exact_rgb_halfblock_spans_and_preserves_aspect_ratio() {
        // 4x4 image with distinct opaque row colors:
        // row 0: red, row 1: green, row 2: blue, row 3: yellow
        let mut img = RgbaImage::new(4, 4);
        for x in 0..4 {
            img.put_pixel(x, 0, Rgba([255, 0, 0, 255]));
            img.put_pixel(x, 1, Rgba([0, 255, 0, 255]));
            img.put_pixel(x, 2, Rgba([0, 0, 255, 255]));
            img.put_pixel(x, 3, Rgba([255, 255, 0, 255]));
        }
        let png = encode_rgba_png(img);

        let (lines, (orig_w, orig_h)) = render_image_to_halfblocks(&png, 40, 20).unwrap();
        assert_eq!((orig_w, orig_h), (4, 4));
        assert_eq!(lines.len(), 2, "4 vertical pixels should pack into 2 halfblock rows");

        // Row 0: fg = red (row 0), bg = green (row 1), 4 halfblock chars wide
        assert_eq!(lines[0].spans.len(), 1);
        assert_eq!(lines[0].spans[0].content.as_ref(), "▀▀▀▀");
        assert_eq!(lines[0].spans[0].style.fg, Some(Color::Rgb(255, 0, 0)));
        assert_eq!(lines[0].spans[0].style.bg, Some(Color::Rgb(0, 255, 0)));

        // Row 1: fg = blue (row 2), bg = yellow (row 3), 4 halfblock chars wide
        assert_eq!(lines[1].spans.len(), 1);
        assert_eq!(lines[1].spans[0].content.as_ref(), "▀▀▀▀");
        assert_eq!(lines[1].spans[0].style.fg, Some(Color::Rgb(0, 0, 255)));
        assert_eq!(lines[1].spans[0].style.bg, Some(Color::Rgb(255, 255, 0)));

        // Aspect ratio preservation on wide 80x20 image constrained to 20x20 cells (20x40 px canvas):
        // Expected scale = 0.25 -> 20x5 pixels -> 3 terminal rows, 20 columns wide.
        let wide = RgbaImage::from_pixel(80, 20, Rgba([10, 20, 30, 255]));
        let wide_png = encode_rgba_png(wide);
        let (wide_lines, (w_orig, h_orig)) =
            render_image_to_halfblocks(&wide_png, 20, 20).unwrap();
        assert_eq!((w_orig, h_orig), (80, 20));
        assert_eq!(wide_lines.len(), 3);
        for line in &wide_lines {
            let char_count: usize = line.spans.iter().map(|s| s.content.chars().count()).sum();
            assert_eq!(char_count, 20);
            assert!(line
                .spans
                .iter()
                .all(|s| s.content.chars().all(|c| c == '▀')));
        }
        // Final row represents the 5th (odd) pixel row -> no bottom pixel background.
        assert_eq!(wide_lines[2].spans[0].style.bg, None);
    }

    #[test]
    fn sanitize_filename_strips_traversal_and_control_chars() {
        let s1 = sanitize_filename(Some("../../etc/passwd"), "https://example.org/x", None);
        assert_eq!(s1, "passwd");
        assert!(!s1.contains(".."));
        assert!(!s1.contains('/'));

        let s2 = sanitize_filename(
            Some("..\\..\\evil\x00\x1b\nphoto.png"),
            "https://example.org/x",
            None,
        );
        assert_eq!(s2, "evilphoto.png");
        assert!(!s2.chars().any(|c| c.is_control()));

        let s3 = sanitize_filename(Some("../.."), "https://example.org/x", Some("image/webp"));
        assert_eq!(s3, "attachment.webp");

        let s4 = sanitize_filename(
            None,
            "https://upload.example.org/slot/my_file?sig=1#frag",
            Some("image/jpeg"),
        );
        assert_eq!(s4, "my_file.jpg");

        let s5 = sanitize_filename(Some(".hidden..name.gif"), "https://example.org/x", None);
        assert_eq!(s5, "hidden_name.gif");
    }

    #[tokio::test]
    async fn aesgcm_download_decrypt_writes_0600_and_reuses_cache() {
        let dir = unique_temp_dir("aesgcm");
        let cache_dir = dir.join("media-cache");

        let plaintext = b"decrypted-xep0454-image-payload".to_vec();
        let (ciphertext, fragment) = encrypt_media_bytes(&plaintext).unwrap();
        let aesgcm_uri =
            format_aesgcm_url("https://upload.example.org/slot/cat.png", &fragment).unwrap();

        let att = AttachmentRecord {
            url: "https://upload.example.org/slot/cat.png".into(),
            media_type: Some("image/png".into()),
            name: Some("../../cat.png".into()),
            size: Some(plaintext.len() as u64),
            aesgcm_url: Some(aesgcm_uri),
            ..AttachmentRecord::default()
        };

        let ct_clone = ciphertext.clone();
        let first = download_and_decrypt_with(
            &att,
            &cache_dir,
            None,
            true,
            DEFAULT_MEDIA_MAX_BYTES,
            move |url, _cap| async move {
                assert_eq!(url, "https://upload.example.org/slot/cat.png");
                Ok(ct_clone)
            },
        )
        .await
        .expect("decrypt download succeeds");

        assert!(first.decrypted_aesgcm);
        assert!(!first.from_cache);
        assert_eq!(first.filename, "cat.png");
        assert_eq!(fs::read(&first.path).unwrap(), plaintext);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&first.path).unwrap().permissions().mode() & 0o777;
            let dir_mode = fs::metadata(&cache_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            assert_eq!(dir_mode, 0o700);
        }

        // Second call must reuse cached file without invoking the fetcher.
        let second = download_and_decrypt_with(
            &att,
            &cache_dir,
            None,
            true,
            DEFAULT_MEDIA_MAX_BYTES,
            |_url, _cap| async move { bail!("network must not be called on cache hit") },
        )
        .await
        .expect("cache hit succeeds");

        assert!(second.from_cache);
        assert!(second.decrypted_aesgcm);
        assert_eq!(second.path, first.path);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn download_to_explicit_user_dir_never_chmods_existing_directory() {
        let dir = unique_temp_dir("user-downloads");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let att = AttachmentRecord {
            url: "https://upload.example.org/slot/report.pdf".into(),
            media_type: Some("application/pdf".into()),
            name: Some("report.pdf".into()),
            size: Some(9),
            ..AttachmentRecord::default()
        };

        let saved = download_and_decrypt_with(
            &att,
            &dir,
            None,
            false,
            DEFAULT_MEDIA_MAX_BYTES,
            |_url, _cap| async move { Ok(b"pdf-bytes".to_vec()) },
        )
        .await
        .expect("download to explicit dir succeeds");

        assert_eq!(saved.path, dir.join("report.pdf"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&saved.path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o755, "must NOT chmod existing user directory");
            assert_eq!(file_mode, 0o600, "saved attachment file must remain 0600");
        }

        // Verify collision avoidance (-1, -2)
        let second_path = unique_destination_path(&dir, "report.pdf");
        assert_eq!(second_path, dir.join("report-1.pdf"));
        fs::write(&second_path, b"x").unwrap();
        let third_path = unique_destination_path(&dir, "report.pdf");
        assert_eq!(third_path, dir.join("report-2.pdf"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_in_system_viewer_enforces_strict_passive_media_allowlist() {
        let dir = unique_temp_dir("viewer-allowlist");
        for ext in [
            "exe", "sh", "bat", "command", "app", "desktop", "ps1", "ps2", "jar", "dmg", "pkg",
            "vbs", "terminal", "webloc", "inetloc", "url", "svg", "html", "htm", "scpt", "chm",
            "iso", "bin",
        ] {
            let f = dir.join(format!("payload.{ext}"));
            fs::write(&f, b"not-safe").unwrap();
            let err = open_in_system_viewer(&f).expect_err(&format!(".{ext} must be rejected"));
            assert!(
                err.to_string().contains("non-allowlisted extension"),
                "unexpected error for .{ext}: {err}"
            );
        }

        // Double-extension trick (`photo.png.terminal`), missing extension, trailing space/dot
        for tricky in [
            "photo.png.terminal",
            "no_extension",
            ".png",
            "photo.png.",
            "photo.png ",
        ] {
            assert!(
                validate_safe_viewer_path(Path::new(tricky)).is_err(),
                "tricky path '{tricky}' must be refused"
            );
        }

        // Passive media & document extensions are allowlisted (case-insensitive)
        for allowed in [
            "photo.png",
            "PHOTO.JPG",
            "doc.pdf",
            "clip.mp4",
            "voice.opus",
            "notes.txt",
            "data.json",
        ] {
            assert!(
                validate_safe_viewer_path(Path::new(allowed)).is_ok(),
                "passive media '{allowed}' must be allowed"
            );
        }

        // `image/svg+xml` must NEVER auto-save with `.svg` extension
        assert_eq!(extension_for_media_type(Some("image/svg+xml")), None);

        // Directory must also be rejected
        assert!(open_in_system_viewer(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_filename_blocks_leading_dash_windows_reserved_and_truncation_dotdot() {
        // Leading `-` stripped so filenames cannot inject CLI flags
        let dash = sanitize_filename(Some("--help.png"), "https://example.org/x", None);
        assert!(!dash.starts_with('-'));
        assert_eq!(dash, "help.png");

        // Windows reserved device names prefixed with `_`
        assert_eq!(
            sanitize_filename(Some("CON.png"), "https://example.org/x", None),
            "_CON.png"
        );
        assert_eq!(
            sanitize_filename(Some("nul"), "https://example.org/x", None),
            "_nul"
        );
        assert_eq!(
            sanitize_filename(Some("com1.txt"), "https://example.org/x", None),
            "_com1.txt"
        );
        assert_eq!(
            sanitize_filename(Some("LPT9.jpg"), "https://example.org/x", None),
            "_LPT9.jpg"
        );

        // Long filename whose truncation boundary lands on a dot must NEVER re-introduce `..`
        let long_name = format!("{}.a.png", "a".repeat(90));
        let sanitized = sanitize_filename(Some(&long_name), "https://example.org/x", None);
        assert!(!sanitized.contains(".."), "got {sanitized}");
        assert!(sanitized.ends_with(".png"));
    }

    #[test]
    fn render_image_to_halfblocks_rejects_huge_dimension_png_bomb_without_allocating() {
        // Craft a minimal valid PNG header claiming 16000x16000 pixels (only 33 bytes!)
        let mut png_header: Vec<u8> = Vec::new();
        // PNG signature
        png_header.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
        // IHDR chunk length = 13
        png_header.extend_from_slice(&13u32.to_be_bytes());
        // IHDR type + 16000x16000 + 8-bit RGBA + compression/filter/interlace = 0
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&16_000u32.to_be_bytes());
        ihdr.extend_from_slice(&16_000u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png_header.extend_from_slice(&ihdr);
        // Dummy CRC (into_dimensions parses IHDR width/height immediately)
        png_header.extend_from_slice(&[0, 0, 0, 0]);

        let err = render_image_to_halfblocks(&png_header, 40, 20)
            .expect_err("oversized 16000x16000 PNG must be rejected");
        assert!(
            err.to_string().contains("oversized") || err.to_string().contains("dimensions"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn write_unique_0600_no_clobber_creates_sequential_files_atomically() {
        let dir = unique_temp_dir("atomic-unique");
        let p1 = write_unique_0600_no_clobber(&dir, "photo.png", b"first").unwrap();
        let p2 = write_unique_0600_no_clobber(&dir, "photo.png", b"second").unwrap();
        let p3 = write_unique_0600_no_clobber(&dir, "photo.png", b"third").unwrap();

        assert_eq!(p1, dir.join("photo.png"));
        assert_eq!(p2, dir.join("photo-1.png"));
        assert_eq!(p3, dir.join("photo-2.png"));
        assert_eq!(fs::read(&p1).unwrap(), b"first");
        assert_eq!(fs::read(&p2).unwrap(), b"second");
        assert_eq!(fs::read(&p3).unwrap(), b"third");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p2).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_and_unc_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\alice\photo.png"),
            r"C:\Users\alice\photo.png"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\UNC\server\share\file.pdf"),
            r"\\server\share\file.pdf"
        );
        assert_eq!(
            strip_windows_verbatim_prefix("/tmp/photo.png"),
            "/tmp/photo.png"
        );
        assert!(format_osc52_sequence("hello").is_some());
        assert!(format_osc52_sequence(&"x".repeat(MAX_OSC52_BYTES + 1)).is_none());
    }

    #[test]
    fn sanitize_filename_replaces_bin_with_safe_mime_extension() {
        assert_eq!(
            sanitize_filename(
                Some("550e8400-e29b-41d4-a716-446655440000.bin"),
                "https://upload.example.org/slot/blob.bin",
                Some("image/png"),
            ),
            "550e8400-e29b-41d4-a716-446655440000.png"
        );
        assert_eq!(
            sanitize_filename(
                None,
                "https://upload.example.org/slot/report.BIN",
                Some("application/pdf"),
            ),
            "report.pdf"
        );
        assert_eq!(
            sanitize_filename(
                Some("blob.bin"),
                "https://upload.example.org/slot/blob.bin",
                Some("application/octet-stream"),
            ),
            "blob.bin"
        );
        assert_eq!(
            sanitize_filename(
                Some("blob.bin"),
                "https://upload.example.org/slot/blob.bin",
                None,
            ),
            "blob.bin"
        );
    }

    #[tokio::test]
    async fn download_and_decrypt_recovers_png_and_pdf_extensions_from_bin_via_magic_bytes() {
        let dir = unique_temp_dir("bin-magic");
        let cache_dir = dir.join("media-cache");

        // 1. Encrypted PNG uploaded as `<uuid>.bin` with no MIME type
        let png_bytes = encode_rgba_png(RgbaImage::from_pixel(2, 2, Rgba([12, 34, 56, 255])));
        let (png_ct, png_frag) = encrypt_media_bytes(&png_bytes).unwrap();
        let png_aesgcm = format_aesgcm_url(
            "https://upload.example.org/slot/550e8400-e29b-41d4-a716-446655440000.bin",
            &png_frag,
        )
        .unwrap();
        let png_att = AttachmentRecord {
            url: "https://upload.example.org/slot/550e8400-e29b-41d4-a716-446655440000.bin".into(),
            media_type: None,
            name: None,
            size: Some(png_bytes.len() as u64),
            aesgcm_url: Some(png_aesgcm),
            ..AttachmentRecord::default()
        };

        let png_ct_c = png_ct.clone();
        let downloaded_png = download_and_decrypt_with(
            &png_att,
            &cache_dir,
            None,
            true,
            DEFAULT_MEDIA_MAX_BYTES,
            move |_url, _cap| async move { Ok(png_ct_c) },
        )
        .await
        .expect("decrypt PNG .bin succeeds");

        assert!(downloaded_png.decrypted_aesgcm);
        assert!(!downloaded_png.from_cache);
        assert!(
            downloaded_png.filename.ends_with(".png"),
            "expected .png filename, got {}",
            downloaded_png.filename
        );
        assert!(
            downloaded_png.path.extension().and_then(|e| e.to_str()) == Some("png"),
            "cached path must have .png extension: {}",
            downloaded_png.path.display()
        );
        assert!(validate_safe_viewer_path(&downloaded_png.path).is_ok());
        assert_eq!(downloaded_png.media_type.as_deref(), Some("image/png"));

        // Second download must hit the sniffed .png cache without touching network
        let cached_png = download_and_decrypt_with(
            &png_att,
            &cache_dir,
            None,
            true,
            DEFAULT_MEDIA_MAX_BYTES,
            |_url, _cap| async move { bail!("network must not be called on sniffed cache hit") },
        )
        .await
        .expect("sniffed cache hit succeeds");
        assert!(cached_png.from_cache);
        assert_eq!(cached_png.path, downloaded_png.path);
        assert_eq!(cached_png.filename, downloaded_png.filename);

        // 2. Encrypted PDF uploaded as `<uuid>.bin` with `application/octet-stream`
        let pdf_bytes = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n".to_vec();
        let (pdf_ct, pdf_frag) = encrypt_media_bytes(&pdf_bytes).unwrap();
        let pdf_aesgcm = format_aesgcm_url(
            "https://upload.example.org/slot/11112222-3333-4444-5555-666677778888.bin",
            &pdf_frag,
        )
        .unwrap();
        let pdf_att = AttachmentRecord {
            url: "https://upload.example.org/slot/11112222-3333-4444-5555-666677778888.bin".into(),
            media_type: Some("application/octet-stream".into()),
            name: Some("11112222-3333-4444-5555-666677778888.bin".into()),
            size: Some(pdf_bytes.len() as u64),
            aesgcm_url: Some(pdf_aesgcm),
            ..AttachmentRecord::default()
        };

        let downloaded_pdf = download_and_decrypt_with(
            &pdf_att,
            &cache_dir,
            None,
            true,
            DEFAULT_MEDIA_MAX_BYTES,
            move |_url, _cap| async move { Ok(pdf_ct) },
        )
        .await
        .expect("decrypt PDF .bin succeeds");

        assert!(downloaded_pdf.filename.ends_with(".pdf"));
        assert_eq!(
            downloaded_pdf.path.extension().and_then(|e| e.to_str()),
            Some("pdf")
        );
        assert!(validate_safe_viewer_path(&downloaded_pdf.path).is_ok());
        assert_eq!(
            downloaded_pdf.media_type.as_deref(),
            Some("application/pdf")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_kitty_image_emits_chunked_apc_escape_and_clear_sequence() {
        // 1. Small single-chunk payload (must include C=1 so cursor is never perturbed)
        let mut small_out = Vec::new();
        write_kitty_image(&mut small_out, b"small-png", 5, 3, 20, 10).unwrap();
        let small_str = String::from_utf8(small_out).unwrap();
        assert!(small_str.contains("\x1b[4;6H"), "must MoveTo(col=5,row=3) -> 1-based 4;6H");
        assert!(small_str.contains("\x1b_Ga=T,f=100,i=1,q=2,C=1,c=20,r=10,m=0;"));
        assert!(small_str.ends_with("\x1b\\"));

        // 2. Large payload (> 4096 base64 chars) splits into m=1 ... m=0 chunks
        let large_payload = vec![0xABu8; 4000]; // 4000 bytes -> 5336 base64 chars -> 2 chunks
        let mut large_out = Vec::new();
        write_kitty_image(&mut large_out, &large_payload, 2, 4, 40, 20).unwrap();
        let large_str = String::from_utf8(large_out).unwrap();
        assert!(large_str.contains("\x1b_Ga=T,f=100,i=1,q=2,C=1,c=40,r=20,m=1;"));
        assert!(large_str.contains("\x1b_Gm=0;"));
        assert!(large_str.ends_with("\x1b\\"));

        // 3. Clear sequence
        let mut clr = Vec::new();
        clear_kitty_images(&mut clr).unwrap();
        assert_eq!(clr, b"\x1b_Ga=d,d=A,q=2\x1b\\");
    }

    #[test]
    fn detect_terminal_image_protocol_handles_gnu_screen_tmux_kitty_and_iterm2() {
        // GNU screen (`STY` set OR `TERM=screen*`) must fall back to Halfblocks even if KITTY_WINDOW_ID is leaked
        assert_eq!(
            detect_terminal_image_protocol_from_env(
                None,
                Some("1234.pts-0.host"),
                Some("1"),
                None,
                None,
                "xterm-kitty",
                "kitty",
                "",
            ),
            TerminalImageProtocol::Halfblocks
        );
        assert_eq!(
            detect_terminal_image_protocol_from_env(
                None,
                None,
                Some("1"),
                None,
                None,
                "screen-256color",
                "WezTerm",
                "",
            ),
            TerminalImageProtocol::Halfblocks
        );
        // tmux also falls back cleanly to Halfblocks
        assert_eq!(
            detect_terminal_image_protocol_from_env(
                Some("/tmp/tmux-1000/default,1,0"),
                None,
                Some("1"),
                None,
                None,
                "xterm-kitty",
                "ghostty",
                "",
            ),
            TerminalImageProtocol::Halfblocks
        );
        // Kitty / Ghostty / Kero / WezTerm -> Kitty
        assert_eq!(
            detect_terminal_image_protocol_from_env(
                None,
                None,
                None,
                None,
                Some("%1"),
                "xterm-256color",
                "",
                "",
            ),
            TerminalImageProtocol::Kitty
        );
        // iTerm2 / Warp / Tabby -> ITerm2
        assert_eq!(
            detect_terminal_image_protocol_from_env(
                None,
                None,
                None,
                None,
                None,
                "xterm-256color",
                "iTerm.app",
                "",
            ),
            TerminalImageProtocol::ITerm2
        );
    }

    #[test]
    fn fit_image_rect_in_cells_handles_cell_aspects_tiny_icons_and_degenerate_rects() {
        let canvas = Rect::new(4, 2, 80, 30);

        // 1. Non-1:2 cell ratios on a square 1000x1000 image (without cell pixel size)
        let r_17 = fit_image_rect_in_cells(1000, 1000, canvas, TerminalCellMetrics::from_aspect(1.7));
        assert_eq!((r_17.width, r_17.height), (51, 30));

        let r_20 = fit_image_rect_in_cells(1000, 1000, canvas, TerminalCellMetrics::from_aspect(2.0));
        assert_eq!((r_20.width, r_20.height), (60, 30));

        let r_24 = fit_image_rect_in_cells(1000, 1000, canvas, TerminalCellMetrics::from_aspect(2.4));
        assert_eq!((r_24.width, r_24.height), (72, 30));

        // 2. Tiny 16x16 icon with real cell pixel size (10x20 px) must NOT upscale past native size
        let tiny = fit_image_rect_in_cells(
            16,
            16,
            canvas,
            TerminalCellMetrics::from_pixel_size(10.0, 20.0),
        );
        assert_eq!((tiny.width, tiny.height), (2, 1));
        assert!(tiny.x >= canvas.x && tiny.y >= canvas.y);

        // 3. Wide & tall large images fit inside canvas preserving aspect ratio
        let wide = fit_image_rect_in_cells(
            1600,
            400,
            canvas,
            TerminalCellMetrics::from_pixel_size(10.0, 20.0),
        );
        assert_eq!(wide.width, 80);
        assert_eq!(wide.height, 10);

        let tall = fit_image_rect_in_cells(
            400,
            1600,
            canvas,
            TerminalCellMetrics::from_pixel_size(10.0, 20.0),
        );
        assert_eq!(tall.height, 30);
        assert_eq!(tall.width, 15);

        // 4. Degenerate zero-dimension image or canvas returns zero rect safely
        let z_img = fit_image_rect_in_cells(0, 100, canvas, TerminalCellMetrics::default());
        assert_eq!((z_img.width, z_img.height), (0, 0));
        let z_canvas = fit_image_rect_in_cells(100, 100, Rect::new(0, 0, 0, 10), TerminalCellMetrics::default());
        assert_eq!((z_canvas.width, z_canvas.height), (0, 0));
    }

    #[test]
    fn write_iterm2_image_emits_osc1337_inline_framing() {
        let mut out = Vec::new();
        write_iterm2_image(&mut out, b"png-data", 7, 2, 30, 15).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("\x1b[3;8H"), "must MoveTo(col=7,row=2) -> 1-based 3;8H");
        let expected_b64 = B64.encode(b"png-data");
        assert!(s.contains(&format!(
            "\x1b]1337;File=inline=1;width=30;height=15;preserveAspectRatio=1:{expected_b64}\x07"
        )));
    }

    #[test]
    fn prepare_png_for_terminal_graphics_reencodes_clean_png_and_strips_huge_ancillary_chunks() {
        // 1. Small PNG <= max_px is cleanly re-encoded preserving dimensions
        let small_png = encode_rgba_png(RgbaImage::from_pixel(16, 12, Rgba([10, 20, 30, 255])));
        let (clean_png, dims) = prepare_png_for_terminal_graphics(&small_png, 1600).unwrap();
        assert_eq!(dims, (16, 12));
        let decoded_small = ImageReader::new(Cursor::new(&clean_png))
            .with_guessed_format()
            .unwrap()
            .decode()
            .unwrap();
        assert_eq!((decoded_small.width(), decoded_small.height()), (16, 12));

        // 2. Oversized image > max_px is resized cleanly and re-encoded as valid PNG
        let wide_png = encode_rgba_png(RgbaImage::from_pixel(200, 100, Rgba([200, 50, 10, 255])));
        let (resized_png, orig_dims) = prepare_png_for_terminal_graphics(&wide_png, 64).unwrap();
        assert_eq!(orig_dims, (200, 100));
        let decoded = ImageReader::new(Cursor::new(&resized_png))
            .with_guessed_format()
            .unwrap()
            .decode()
            .unwrap();
        assert_eq!((decoded.width(), decoded.height()), (64, 32));

        // 3. 1x1 PNG padded with a 3 MiB ancillary `tEXt` chunk MUST be stripped to a tiny PNG!
        let tiny_png = encode_rgba_png(RgbaImage::from_pixel(1, 1, Rgba([42, 84, 126, 255])));
        // Insert a valid-length `tEXt` chunk right before the trailing 12-byte IEND chunk
        assert!(tiny_png.len() > 12);
        let split_at = tiny_png.len() - 12;
        let text_payload = vec![b'A'; 3 * 1024 * 1024];
        let mut padded_png = Vec::with_capacity(tiny_png.len() + text_payload.len() + 12);
        padded_png.extend_from_slice(&tiny_png[..split_at]);
        padded_png.extend_from_slice(&(text_payload.len() as u32).to_be_bytes());
        padded_png.extend_from_slice(b"tEXt");
        padded_png.extend_from_slice(&text_payload);
        // Compute standard PNG CRC32 for the `tEXt` chunk so strict decoders accept it
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in b"tEXt".iter().chain(text_payload.iter()) {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        padded_png.extend_from_slice(&(!crc).to_be_bytes());
        padded_png.extend_from_slice(&tiny_png[split_at..]);
        assert!(padded_png.len() > 3 * 1024 * 1024);

        let (stripped, padded_dims) =
            prepare_png_for_terminal_graphics(&padded_png, 1600).expect("padded PNG decodes");
        assert_eq!(padded_dims, (1, 1));
        assert!(
            stripped.len() < 1024,
            "ancillary 3 MiB tEXt chunk must be stripped; got {} bytes",
            stripped.len()
        );

        // 4. Single-decode protocol helper returns clean PNG for Kitty and halfblocks for Halfblocks
        let (kitty_lines, kitty_png, kdims) = decode_and_render_preview_for_protocol(
            &padded_png,
            TerminalImageProtocol::Kitty,
            40,
            20,
            1600,
        )
        .unwrap();
        assert_eq!(kdims, (1, 1));
        assert!(kitty_lines.is_empty());
        assert!(kitty_png.unwrap().len() < 1024);

        let (hb_lines, hb_png, hdims) = decode_and_render_preview_for_protocol(
            &small_png,
            TerminalImageProtocol::Halfblocks,
            16,
            8,
            1600,
        )
        .unwrap();
        assert_eq!(hdims, (16, 12));
        assert!(!hb_lines.is_empty());
        assert!(hb_png.is_none());
    }

    #[test]
    fn sanitize_terminal_text_strips_csi_osc_apc_c1_cr_and_bidi_controls() {
        let payload = concat!(
            "\x1b[31;1mRED\x1b[0m ",
            "\x1b]52;c;SGVsbG8=\x07",
            "\x1b]0;spoofed-title\x1b\\",
            "\x1b_Ga=T,f=100;AAAA\x1b\\",
            "\x1bP1$r\x1b\\",
            "\u{009b}2JC1",
            "\u{009d}0;c1osc\u{009c}",
            "\u{202e}gnp.exe\u{202c}",
            "\u{2066}iso\u{2069}",
            "\u{200e}ltr\u{200f}",
            " line1\r\nline2\tcol\x07\x00"
        );

        let single_line = sanitize_terminal_text(payload, false);
        assert_eq!(single_line, "RED C1gnp.exeisoltr line1 line2 col");
        assert!(!single_line.contains('\x1b'));
        assert!(!single_line.contains('\r'));
        assert!(!single_line.contains('\n'));
        assert!(!single_line.chars().any(|c| c.is_control()));

        let multi_line = sanitize_terminal_text(payload, true);
        assert_eq!(multi_line, "RED C1gnp.exeisoltr line1\nline2 col");
        assert!(!multi_line.contains('\x1b'));
        assert!(!multi_line.contains('\r'));
        assert!(multi_line.contains('\n'));

        // Preserves valid Unicode / CJK / emoji intact
        let utf8 = "你好 世界 ⚾ café";
        assert_eq!(sanitize_terminal_text(utf8, true), utf8);
    }
}

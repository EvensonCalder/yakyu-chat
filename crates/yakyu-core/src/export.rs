// @scope.file yakyu_core.export
// @hash sha256:9c9643b8acbe27c0
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_core.error sha256:528cb4d47c1937b6
// @ref default yakyu_openpgp.media sha256:bc6ba9eab0a336af
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// @ref default yakyu_store.traits sha256:fb7da10b35e61d2c
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_core.lib sha256:c36a23c847977692
// Native-only CLI plaintext history exporter supporting Markdown, TXT, JSON, JSONL, and RFC 4180 CSV with conversation/time filtering, optional attachment download and XEP-0454 `aesgcm://` decryption, path-traversal filename sanitization, and atomic Unix `0o600` file writes.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use futures::StreamExt;
use serde::{Deserialize, Serialize};

use yakyu_openpgp::{
    atomic_write_0600, decrypt_media_bytes, is_aesgcm_uri, parse_aesgcm_url,
};
use yakyu_store::{
    AccountStore, AttachmentRecord, ConversationKind, ConversationRecord, MessagePageQuery,
    MessageRecord, MessageTrust,
};

use crate::error::{CoreError, CoreResult};
use crate::{canonical_bare_jid, now_utc};

/// Default per-attachment download cap (100 MiB).
pub const DEFAULT_MAX_ATTACHMENT_BYTES: usize = 100 * 1024 * 1024;

/// Supported plaintext history export formats for `yakyu export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    Markdown,
    Txt,
    Json,
    Jsonl,
    Csv,
}

impl ExportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Txt => "txt",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Csv => "csv",
        }
    }
}

impl FromStr for ExportFormat {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "md" | "markdown" => Ok(Self::Markdown),
            "txt" | "text" => Ok(Self::Txt),
            "json" => Ok(Self::Json),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "csv" => Ok(Self::Csv),
            other => Err(CoreError::InvalidArgument(format!(
                "unsupported export format '{other}' (expected markdown, txt, json, jsonl, csv)"
            ))),
        }
    }
}

/// Filtering and attachment-download options controlling plaintext history export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportFilter {
    /// Conversation selectors (empty = all conversations). Supports exact bare JIDs, `*` glob wildcards, or case-insensitive substrings.
    #[serde(default)]
    pub conversations: Vec<String>,
    /// Inclusive lower bound timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
    /// Inclusive upper bound timestamp (UTC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<DateTime<Utc>>,
    /// Include retracted message placeholders in the output.
    #[serde(default)]
    pub include_retracted: bool,
    /// Include attachment metadata (filenames, URLs, sizes, local paths) in output.
    #[serde(default = "default_true")]
    pub include_attachments_meta: bool,
    /// Download attachments locally and decrypt XEP-0454 `aesgcm://` files into plaintext.
    #[serde(default)]
    pub download_attachments: bool,
    /// Destination directory for downloaded attachments (defaults to `<out_stem>_attachments/` when exporting to a file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments_dir: Option<PathBuf>,
    /// Maximum allowed byte size per downloaded attachment (default 100 MiB).
    #[serde(default = "default_max_attachment_bytes")]
    pub max_attachment_bytes: usize,
    /// Allow plain `http://` attachment downloads in addition to `https://` and `aesgcm://` (default `false`).
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Optional cap on total exported messages (applied per conversation after time filtering).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl Default for ExportFilter {
    fn default() -> Self {
        Self {
            conversations: Vec::new(),
            since: None,
            until: None,
            include_retracted: false,
            include_attachments_meta: true,
            download_attachments: false,
            attachments_dir: None,
            max_attachment_bytes: DEFAULT_MAX_ATTACHMENT_BYTES,
            allow_insecure_http: false,
            limit: None,
        }
    }
}

/// Summary metrics produced by a completed plaintext history export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportSummary {
    pub conversations_exported: usize,
    pub messages_exported: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earliest_timestamp: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_timestamp: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    pub attachments_downloaded: usize,
    pub attachments_decrypted: usize,
    pub attachments_failed: usize,
}

/// Async byte-fetcher trait abstracting attachment HTTP downloads for testability.
#[async_trait]
pub trait AttachmentFetcher: Send + Sync {
    async fn fetch(&self, url: &str, max_bytes: usize) -> CoreResult<Vec<u8>>;
}

/// Production [`AttachmentFetcher`] backed by `reqwest` with streaming size-cap,
/// HTTPS scheme enforcement, redirect downgrade blocking, and SSRF IP filtering.
#[derive(Debug, Clone)]
pub struct ReqwestAttachmentFetcher {
    timeout: Duration,
    allow_insecure_http: bool,
}

impl Default for ReqwestAttachmentFetcher {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(60),
            allow_insecure_http: false,
        }
    }
}

impl ReqwestAttachmentFetcher {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout,
            allow_insecure_http: false,
        }
    }

    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }
}

fn is_disallowed_ssrf_ip(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 0
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
                || (!allow_loopback && v4.is_loopback())
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ssrf_ip(std::net::IpAddr::V4(mapped), allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let segs = v6.segments();
            let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0];
            let is_nat64 = (segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2..6] == [0, 0, 0, 0])
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001);
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_unspecified()
                || v6.is_multicast()
                || is_ipv4_compat
                || is_nat64
                || is_unique_local
                || is_link_local
        }
    }
}

fn validate_attachment_fetch_url(
    url: &reqwest::Url,
    allow_insecure_http: bool,
) -> std::result::Result<(), String> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err("refused attachment URL with embedded credentials".to_string());
    }
    let scheme = url.scheme();
    if scheme.eq_ignore_ascii_case("https") {
        // allowed
    } else if allow_insecure_http && scheme.eq_ignore_ascii_case("http") {
        // explicitly opted in (e.g. local test servers)
    } else {
        return Err(format!("disallowed attachment URL scheme '{scheme}'"));
    }

    let Some(host_str) = url.host_str() else {
        return Err("attachment URL is missing a host".to_string());
    };
    let bare_host = host_str
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Ok(ip) = bare_host.parse::<std::net::IpAddr>() {
        if is_disallowed_ssrf_ip(ip, allow_insecure_http) {
            return Err(format!(
                "refused attachment download from private/reserved IP {ip}"
            ));
        }
    } else {
        let lower = bare_host.trim_end_matches('.').to_ascii_lowercase();
        if !allow_insecure_http && (lower == "localhost" || lower.ends_with(".localhost")) {
            return Err(format!(
                "refused attachment download from loopback host '{host_str}'"
            ));
        }
    }
    Ok(())
}

#[async_trait]
impl AttachmentFetcher for ReqwestAttachmentFetcher {
    async fn fetch(&self, url: &str, max_bytes: usize) -> CoreResult<Vec<u8>> {
        let mut current = reqwest::Url::parse(url)
            .map_err(|e| CoreError::Export(format!("invalid attachment URL '{url}': {e}")))?;
        validate_attachment_fetch_url(&current, self.allow_insecure_http)
            .map_err(CoreError::Export)?;

        const MAX_REDIRECTS: usize = 5;
        let mut resp_opt = None;
        for hop in 0..=MAX_REDIRECTS {
            let host_raw = current
                .host_str()
                .ok_or_else(|| CoreError::Export("attachment URL is missing a host".into()))?;
            let host = host_raw.trim_matches(['[', ']']).to_owned();
            let port = current
                .port_or_known_default()
                .ok_or_else(|| CoreError::Export("attachment URL has unknown port".into()))?;

            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|e| {
                    CoreError::Export(format!("DNS resolution failed for '{host}': {e}"))
                })?
                .collect();
            if addrs.is_empty() {
                return Err(CoreError::Export(format!(
                    "DNS resolution returned no addresses for '{host}'"
                )));
            }
            for addr in &addrs {
                if is_disallowed_ssrf_ip(addr.ip(), self.allow_insecure_http) {
                    return Err(CoreError::Export(format!(
                        "refused attachment download: '{host}' resolved to disallowed IP {}",
                        addr.ip()
                    )));
                }
            }

            let client = reqwest::Client::builder()
                .timeout(self.timeout)
                .redirect(reqwest::redirect::Policy::none())
                .resolve(&host, addrs[0])
                .build()
                .map_err(|e| CoreError::Export(format!("build HTTP client: {e}")))?;

            let resp = client
                .get(current.clone())
                .send()
                .await
                .map_err(|e| CoreError::Export(format!("HTTP GET failed for {current}: {e}")))?;

            if resp.status().is_redirection() {
                if hop == MAX_REDIRECTS {
                    return Err(CoreError::Export("too many HTTP redirects (max 5)".into()));
                }
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        CoreError::Export("HTTP redirect missing Location header".into())
                    })?;
                let next_url = current
                    .join(loc)
                    .map_err(|e| CoreError::Export(format!("invalid redirect URL '{loc}': {e}")))?;
                if current.scheme().eq_ignore_ascii_case("https")
                    && !next_url.scheme().eq_ignore_ascii_case("https")
                {
                    return Err(CoreError::Export(
                        "refused https-to-http redirect downgrade".into(),
                    ));
                }
                validate_attachment_fetch_url(&next_url, self.allow_insecure_http)
                    .map_err(CoreError::Export)?;
                current = next_url;
                continue;
            }

            resp_opt = Some(resp);
            break;
        }
        let resp = resp_opt.ok_or_else(|| {
            CoreError::Export("too many HTTP redirects (max 5)".into())
        })?;

        if !resp.status().is_success() {
            return Err(CoreError::Export(format!(
                "HTTP GET {url} returned status {}",
                resp.status()
            )));
        }

        if let Some(cl) = resp.content_length() {
            if cl > max_bytes as u64 {
                return Err(CoreError::Export(format!(
                    "attachment size ({cl} bytes) exceeds limit ({max_bytes} bytes)"
                )));
            }
        }

        let mut buf = Vec::new();
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| CoreError::Export(format!("read HTTP body: {e}")))?;
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(CoreError::Export(format!(
                    "attachment exceeded maximum allowed size ({max_bytes} bytes)"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }
}

/// Enriched attachment structure embedded in exported JSON/JSONL/Markdown/TXT/CSV output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedAttachment {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aesgcm_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    pub decrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportedMessage {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    stanza_id: Option<String>,
    timestamp: String,
    timestamp_ms: i64,
    sender: String,
    sender_jid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sender_nick: Option<String>,
    outgoing: bool,
    body: String,
    retracted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    edited_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_to_id: Option<String>,
    encrypted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    is_pqc: bool,
    trust: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    security_notes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<ExportedAttachment>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reactions: Vec<yakyu_store::ReactionRecord>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ExportedConversation {
    jid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    kind: ConversationKind,
    messages: Vec<ExportedMessage>,
}

/// Export decrypted chat history to an in-memory formatted string using the default `reqwest` attachment fetcher.
pub async fn export_messages_to_string(
    store: &dyn AccountStore,
    account_jid: &str,
    filter: &ExportFilter,
    format: ExportFormat,
) -> CoreResult<(String, ExportSummary)> {
    let fetcher =
        ReqwestAttachmentFetcher::default().with_allow_insecure_http(filter.allow_insecure_http);
    export_messages_to_string_with_fetcher(store, account_jid, filter, format, &fetcher).await
}

/// Export decrypted chat history to a string using a caller-supplied [`AttachmentFetcher`].
pub async fn export_messages_to_string_with_fetcher(
    store: &dyn AccountStore,
    account_jid: &str,
    filter: &ExportFilter,
    format: ExportFormat,
    fetcher: &dyn AttachmentFetcher,
) -> CoreResult<(String, ExportSummary)> {
    let (rendered, summary) =
        export_internal(store, account_jid, filter, format, None, fetcher).await?;
    Ok((rendered, summary))
}

/// Export decrypted chat history to `path` with atomic Unix `0o600` permissions using the default `reqwest` fetcher.
pub async fn export_messages_to_file(
    store: &dyn AccountStore,
    account_jid: &str,
    filter: &ExportFilter,
    format: ExportFormat,
    path: impl AsRef<Path>,
) -> CoreResult<ExportSummary> {
    let fetcher =
        ReqwestAttachmentFetcher::default().with_allow_insecure_http(filter.allow_insecure_http);
    export_messages_to_file_with_fetcher(store, account_jid, filter, format, path, &fetcher).await
}

/// Export decrypted chat history to `path` with atomic Unix `0o600` permissions using a custom [`AttachmentFetcher`].
pub async fn export_messages_to_file_with_fetcher(
    store: &dyn AccountStore,
    account_jid: &str,
    filter: &ExportFilter,
    format: ExportFormat,
    path: impl AsRef<Path>,
    fetcher: &dyn AttachmentFetcher,
) -> CoreResult<ExportSummary> {
    let path = path.as_ref();
    let (rendered, mut summary) =
        export_internal(store, account_jid, filter, format, Some(path), fetcher).await?;
    atomic_write_0600(path, rendered.as_bytes())
        .map_err(|e| CoreError::Export(format!("write export file {}: {e:#}", path.display())))?;
    summary.output_path = Some(path.display().to_string());
    Ok(summary)
}

async fn export_internal(
    store: &dyn AccountStore,
    account_jid: &str,
    filter: &ExportFilter,
    format: ExportFormat,
    output_file: Option<&Path>,
    fetcher: &dyn AttachmentFetcher,
) -> CoreResult<(String, ExportSummary)> {
    let account_bare = canonical_bare_jid(account_jid);
    let all_convs = store.list_conversations().await?;
    let matched_convs: Vec<ConversationRecord> = all_convs
        .into_iter()
        .filter(|c| conversation_matches_filter(c, &filter.conversations))
        .collect();

    // Determine effective attachments directory if attachment downloading is enabled.
    let effective_att_dir: Option<PathBuf> = if filter.download_attachments {
        if let Some(ref dir) = filter.attachments_dir {
            Some(dir.clone())
        } else if let Some(out_file) = output_file {
            let parent = out_file
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let stem = out_file
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("export");
            Some(parent.join(format!("{stem}_attachments")))
        } else {
            None
        }
    } else {
        None
    };

    if let Some(ref att_dir) = effective_att_dir {
        create_missing_dirs_0700(att_dir)?;
    }

    let base_dir_for_rel: Option<&Path> = output_file.and_then(|p| p.parent());

    let mut exported_convs: Vec<ExportedConversation> = Vec::new();
    let mut total_messages = 0usize;
    let mut earliest_ms: Option<i64> = None;
    let mut latest_ms: Option<i64> = None;
    let mut attachments_downloaded = 0usize;
    let mut attachments_decrypted = 0usize;
    let mut attachments_failed = 0usize;

    let since_ms = filter.since.map(|dt| dt.timestamp_millis());
    let until_ms = filter.until.map(|dt| dt.timestamp_millis());

    for conv in matched_convs {
        let mut msgs = load_all_messages(store, &conv.jid).await?;
        msgs.retain(|m| {
            if !filter.include_retracted && m.retracted {
                return false;
            }
            if let Some(s) = since_ms {
                if m.timestamp_ms < s {
                    return false;
                }
            }
            if let Some(u) = until_ms {
                if m.timestamp_ms > u {
                    return false;
                }
            }
            true
        });
        if let Some(limit) = filter.limit {
            if msgs.len() > limit {
                msgs.truncate(limit);
            }
        }
        if msgs.is_empty() {
            continue;
        }

        let mut exported_msgs = Vec::with_capacity(msgs.len());
        for m in msgs {
            earliest_ms = Some(match earliest_ms {
                Some(e) => e.min(m.timestamp_ms),
                None => m.timestamp_ms,
            });
            latest_ms = Some(match latest_ms {
                Some(l) => l.max(m.timestamp_ms),
                None => m.timestamp_ms,
            });

            let mut exported_atts = Vec::new();
            if filter.include_attachments_meta || filter.download_attachments {
                for (idx, att) in m.attachments.iter().enumerate() {
                    let mut exp_att = ExportedAttachment {
                        url: att.url.clone(),
                        name: att.name.clone(),
                        media_type: att.media_type.clone(),
                        size: att.size,
                        aesgcm_url: att.aesgcm_url.clone(),
                        local_path: None,
                        decrypted: false,
                        download_error: None,
                    };

                    if let Some(ref att_dir) = effective_att_dir {
                        match download_and_save_attachment(
                            att,
                            &m.id,
                            idx,
                            att_dir,
                            base_dir_for_rel,
                            filter.max_attachment_bytes,
                            filter.allow_insecure_http,
                            fetcher,
                        )
                        .await
                        {
                            Ok((rel_path, decrypted)) => {
                                exp_att.local_path = Some(rel_path);
                                exp_att.decrypted = decrypted;
                                attachments_downloaded += 1;
                                if decrypted {
                                    attachments_decrypted += 1;
                                }
                            }
                            Err(err) => {
                                exp_att.download_error = Some(err.to_string());
                                attachments_failed += 1;
                            }
                        }
                    }

                    exported_atts.push(exp_att);
                }
            }

            exported_msgs.push(build_exported_message(m, exported_atts));
            total_messages += 1;
        }

        exported_convs.push(ExportedConversation {
            jid: conv.jid,
            name: conv.name,
            kind: conv.kind,
            messages: exported_msgs,
        });
    }

    let exported_at = now_utc();
    let rendered = match format {
        ExportFormat::Markdown => render_markdown(&account_bare, exported_at, &exported_convs),
        ExportFormat::Txt => render_txt(&account_bare, exported_at, &exported_convs),
        ExportFormat::Json => render_json(&account_bare, exported_at, filter, &exported_convs)?,
        ExportFormat::Jsonl => render_jsonl(&exported_convs)?,
        ExportFormat::Csv => render_csv(&exported_convs),
    };

    let summary = ExportSummary {
        conversations_exported: exported_convs.len(),
        messages_exported: total_messages,
        earliest_timestamp: earliest_ms.and_then(ms_to_utc),
        latest_timestamp: latest_ms.and_then(ms_to_utc),
        output_path: None,
        attachments_downloaded,
        attachments_decrypted,
        attachments_failed,
    };

    Ok((rendered, summary))
}

#[allow(clippy::too_many_arguments)]
async fn download_and_save_attachment(
    att: &AttachmentRecord,
    msg_id: &str,
    index: usize,
    att_dir: &Path,
    base_dir_for_rel: Option<&Path>,
    max_bytes: usize,
    allow_insecure_http: bool,
    fetcher: &dyn AttachmentFetcher,
) -> CoreResult<(String, bool)> {
    let effective_url = att.aesgcm_url.as_deref().unwrap_or(&att.url).trim();
    if effective_url.is_empty() {
        return Err(CoreError::Export("attachment URL is empty".into()));
    }

    let (plaintext, decrypted, url_for_name) = if is_aesgcm_uri(effective_url) {
        let parsed = parse_aesgcm_url(effective_url)?;
        // AES-256-GCM ciphertext carries a 16-byte authentication tag beyond plaintext length.
        let ciphertext = fetcher
            .fetch(
                &parsed.https_url,
                max_bytes.saturating_add(yakyu_openpgp::AESGCM_TAG_BYTES),
            )
            .await?;
        let plain = decrypt_media_bytes(&ciphertext, &parsed.fragment)?;
        (plain, true, parsed.https_url)
    } else if effective_url.starts_with("https://")
        || (allow_insecure_http && effective_url.starts_with("http://"))
    {
        let bytes = fetcher.fetch(effective_url, max_bytes).await?;
        (bytes, false, effective_url.to_owned())
    } else {
        return Err(CoreError::Export(format!(
            "refused attachment URL with unsupported or insecure scheme: {effective_url}"
        )));
    };

    let safe_name = sanitize_attachment_filename(
        msg_id,
        index,
        att.name.as_deref(),
        &url_for_name,
        att.media_type.as_deref(),
    );
    let dest = att_dir.join(&safe_name);
    atomic_write_0600(&dest, &plaintext)
        .map_err(|e| CoreError::Export(format!("write attachment {}: {e:#}", dest.display())))?;

    let display_path = match base_dir_for_rel {
        Some(base) => dest
            .strip_prefix(base)
            .unwrap_or(&dest)
            .to_string_lossy()
            .replace('\\', "/"),
        None => dest.to_string_lossy().replace('\\', "/"),
    };
    Ok((display_path, decrypted))
}

/// Strictly sanitize an attachment filename against path traversal (`../`, `/`, `\`),
/// control characters, leading dots, and collisions by prefixing with a safe message-id stem and index.
pub fn sanitize_attachment_filename(
    msg_id: &str,
    index: usize,
    declared_name: Option<&str>,
    url: &str,
    media_type: Option<&str>,
) -> String {
    let id_prefix: String = msg_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(16)
        .collect();
    let id_prefix = id_prefix.trim_start_matches('-').to_string();
    let id_prefix = if id_prefix.is_empty() {
        "msg".to_string()
    } else if msg_id.len() > 16 {
        let mut h: u32 = 0x811c_9dc5;
        for b in msg_id.as_bytes() {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        format!("{id_prefix}_{h:08x}")
    } else {
        id_prefix
    };

    let raw_candidate = declared_name
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.to_owned())
        .or_else(|| {
            let no_frag = url.split('#').next().unwrap_or(url);
            let no_query = no_frag.split('?').next().unwrap_or(no_frag);
            no_query
                .rsplit('/')
                .next()
                .filter(|seg| !seg.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "attachment".to_string());

    // Strip any path separators (`/` or `\`) by taking the final segment.
    let last_seg = raw_candidate
        .rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .unwrap_or("attachment");

    // Replace disallowed characters and collapse `..` sequences.
    let mut cleaned: String = last_seg
        .chars()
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
    let cleaned = cleaned
        .trim_start_matches(['.', '_', '-'])
        .trim_end_matches('.');
    let mut stem_and_ext = if cleaned.is_empty() {
        "attachment".to_string()
    } else {
        cleaned.chars().take(80).collect::<String>().trim_end_matches('.').to_string()
    };
    if stem_and_ext.is_empty() {
        stem_and_ext = "attachment".to_string();
    }

    if is_windows_reserved_stem(&stem_and_ext) {
        stem_and_ext = format!("_{stem_and_ext}");
    }

    if !stem_and_ext.contains('.') {
        if let Some(ext) = extension_for_media_type(media_type) {
            stem_and_ext.push('.');
            stem_and_ext.push_str(ext);
        }
    }

    let final_name = format!("{id_prefix}_{index}_{stem_and_ext}");
    if is_windows_reserved_stem(&final_name) {
        format!("_{final_name}")
    } else {
        final_name
    }
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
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
        "application/pdf" => Some("pdf"),
        "text/plain" => Some("txt"),
        _ => None,
    }
}

fn is_image_attachment(att: &ExportedAttachment) -> bool {
    if let Some(ref mt) = att.media_type {
        if mt.to_ascii_lowercase().starts_with("image/") {
            return true;
        }
    }
    let candidate = att
        .local_path
        .as_deref()
        .or(att.name.as_deref())
        .unwrap_or(&att.url)
        .to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg"]
        .iter()
        .any(|ext| candidate.ends_with(ext))
}

async fn load_all_messages(
    store: &dyn AccountStore,
    conversation_jid: &str,
) -> CoreResult<Vec<MessageRecord>> {
    const PAGE_SIZE: usize = 500;
    let mut all: Vec<MessageRecord> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut before_ts: Option<i64> = None;
    let mut before_id: Option<String> = None;

    loop {
        let page = store
            .list_messages(&MessagePageQuery {
                conversation_jid: conversation_jid.to_owned(),
                before_timestamp_ms: before_ts,
                before_id: before_id.clone(),
                limit: PAGE_SIZE,
            })
            .await?;
        if page.is_empty() {
            break;
        }
        let earliest = page.first().map(|m| (m.timestamp_ms, m.id.clone()));
        let page_len = page.len();
        let mut added = 0usize;
        for m in page {
            if seen_ids.insert(m.id.clone()) {
                all.push(m);
                added += 1;
            }
        }
        if page_len < PAGE_SIZE || added == 0 {
            break;
        }
        if let Some((ts, id)) = earliest {
            before_ts = Some(ts);
            before_id = Some(id);
        } else {
            break;
        }
    }

    all.sort_by(|a, b| {
        a.timestamp_ms
            .cmp(&b.timestamp_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
    Ok(all)
}

fn conversation_matches_filter(conv: &ConversationRecord, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let jid_lower = conv.jid.to_ascii_lowercase();
    let name_lower = conv.name.as_deref().unwrap_or("").to_ascii_lowercase();
    filters.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_lowercase();
        if p.is_empty() || p == "*" {
            return true;
        }
        if p.contains('*') {
            wildcard_match(&p, &jid_lower) || (!name_lower.is_empty() && wildcard_match(&p, &name_lower))
        } else {
            jid_lower == p || jid_lower.contains(&p) || (!name_lower.is_empty() && name_lower.contains(&p))
        }
    })
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut pos = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !text.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if idx == parts.len() - 1 {
            return text[pos..].ends_with(part);
        } else if let Some(found) = text[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

fn build_exported_message(
    msg: MessageRecord,
    attachments: Vec<ExportedAttachment>,
) -> ExportedMessage {
    let ts_str = ms_to_utc(msg.timestamp_ms)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
    let edited_at = msg
        .edited_at_ms
        .and_then(ms_to_utc)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
    let sender = msg
        .sender_nick
        .clone()
        .unwrap_or_else(|| msg.sender_jid.clone());
    let (encrypted, protocol, is_pqc, trust, security_notes) = match msg.security {
        Some(sec) => (
            true,
            Some(sec.protocol_id),
            sec.decrypted_with_pqc,
            trust_label(sec.trust).to_string(),
            sec.notes,
        ),
        None => (false, None, false, "plaintext".to_string(), Vec::new()),
    };

    ExportedMessage {
        id: msg.id,
        stanza_id: msg.stanza_id,
        timestamp: ts_str,
        timestamp_ms: msg.timestamp_ms,
        sender,
        sender_jid: msg.sender_jid,
        sender_nick: msg.sender_nick,
        outgoing: msg.outgoing,
        body: msg.body,
        retracted: msg.retracted,
        edited_at,
        reply_to_id: msg.reply_to_id,
        encrypted,
        protocol,
        is_pqc,
        trust,
        security_notes,
        attachments,
        reactions: msg.reactions,
    }
}

fn trust_label(trust: MessageTrust) -> &'static str {
    match trust {
        MessageTrust::Verified => "verified",
        MessageTrust::Tofu => "tofu",
        MessageTrust::Introduced => "introduced",
        MessageTrust::Untrusted => "untrusted",
        MessageTrust::Rejected => "rejected",
        MessageTrust::Plaintext => "plaintext",
    }
}

fn security_badge(m: &ExportedMessage) -> String {
    if !m.encrypted {
        return "Plain".to_string();
    }
    match m.trust.as_str() {
        "verified" if m.is_pqc => "PQC ✓".to_string(),
        "verified" => "Verified".to_string(),
        "tofu" if m.is_pqc => "PQC TOFU".to_string(),
        "tofu" => "TOFU".to_string(),
        "untrusted" | "rejected" => {
            if let Some(note) = m.security_notes.first() {
                format!("⚠ {note}")
            } else {
                "⚠ Untrusted".to_string()
            }
        }
        other => other.to_string(),
    }
}

fn render_markdown(
    account_jid: &str,
    exported_at: DateTime<Utc>,
    convs: &[ExportedConversation],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Chat History: {account_jid}\n\n"));
    out.push_str(&format!(
        "_Exported at {}_\n\n",
        exported_at.to_rfc3339_opts(SecondsFormat::Secs, true)
    ));

    for conv in convs {
        let heading = match &conv.name {
            Some(name) if !name.is_empty() => format!("{name} ({})", conv.jid),
            _ => conv.jid.clone(),
        };
        out.push_str(&format!("## {heading}\n\n"));

        let mut current_date = String::new();
        for m in &conv.messages {
            let dt = ms_to_utc(m.timestamp_ms).unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
            let date_str = dt.format("%Y-%m-%d").to_string();
            let time_str = dt.format("%H:%M:%S").to_string();
            if date_str != current_date {
                out.push_str(&format!("### {date_str}\n\n"));
                current_date = date_str;
            }

            let badge = security_badge(m);
            let mut body = if m.retracted {
                "_[retracted]_".to_string()
            } else {
                m.body.clone()
            };
            if m.edited_at.is_some() && !m.retracted {
                body.push_str(" _(edited)_");
            }

            out.push_str(&format!("- [{time_str}] **{}** [{badge}]: {body}\n", m.sender));

            if let Some(ref reply_id) = m.reply_to_id {
                out.push_str(&format!("  > Replying to `{reply_id}`\n"));
            }

            for att in &m.attachments {
                let raw_label = att.name.as_deref().unwrap_or(&att.url);
                let label = escape_markdown_label(raw_label);
                if let Some(ref rel_path) = att.local_path {
                    let safe_path = escape_markdown_url(rel_path);
                    let dec_note = if att.decrypted {
                        " (decrypted aesgcm)"
                    } else {
                        ""
                    };
                    if is_image_attachment(att) {
                        out.push_str(&format!("  ![{label}]({safe_path}){dec_note}\n"));
                    } else {
                        out.push_str(&format!("  [{label}]({safe_path}){dec_note}\n"));
                    }
                } else if let Some(ref err) = att.download_error {
                    out.push_str(&format!(
                        "  - Attachment `{}` (download failed: {err})\n",
                        raw_label.replace('`', "'")
                    ));
                } else if is_safe_markdown_http_url(&att.url) {
                    let safe_url = escape_markdown_url(&att.url);
                    out.push_str(&format!("  - Attachment: [{label}]({safe_url})\n"));
                } else {
                    out.push_str(&format!(
                        "  - Attachment: `{}` (`{}`)\n",
                        raw_label.replace('`', "'"),
                        att.url.replace('`', "'")
                    ));
                }
            }

            if !m.reactions.is_empty() {
                let rx: Vec<String> = m
                    .reactions
                    .iter()
                    .map(|r| format!("{} ({})", r.emoji, r.sender))
                    .collect();
                out.push_str(&format!("  - Reactions: {}\n", rx.join(", ")));
            }
        }
        out.push('\n');
    }

    out
}

fn render_txt(
    account_jid: &str,
    exported_at: DateTime<Utc>,
    convs: &[ExportedConversation],
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Yakyu Chat History Export - {account_jid} ({})\n\n",
        exported_at.to_rfc3339_opts(SecondsFormat::Secs, true)
    ));
    for conv in convs {
        out.push_str(&format!("=== {} ===\n", conv.jid));
        for m in &conv.messages {
            let dt = ms_to_utc(m.timestamp_ms).unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
            let stamp = dt.format("%Y-%m-%d %H:%M:%S UTC");
            let body = if m.retracted {
                "[retracted]"
            } else {
                m.body.as_str()
            };
            let edited = if m.edited_at.is_some() && !m.retracted {
                " (edited)"
            } else {
                ""
            };
            out.push_str(&format!("[{stamp}] {}: {body}{edited}\n", m.sender));
            for att in &m.attachments {
                let label = att.name.as_deref().unwrap_or(&att.url);
                if let Some(ref rel_path) = att.local_path {
                    let dec = if att.decrypted { " (decrypted aesgcm)" } else { "" };
                    out.push_str(&format!("  [attachment: {label} -> {rel_path}{dec}]\n"));
                } else if let Some(ref err) = att.download_error {
                    out.push_str(&format!("  [attachment: {label} (download failed: {err})]\n"));
                } else {
                    out.push_str(&format!("  [attachment: {label} ({})]\n", att.url));
                }
            }
        }
        out.push('\n');
    }
    out
}

fn render_json(
    account_jid: &str,
    exported_at: DateTime<Utc>,
    filter: &ExportFilter,
    convs: &[ExportedConversation],
) -> CoreResult<String> {
    let envelope = serde_json::json!({
        "exportedAt": exported_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        "accountJid": account_jid,
        "filter": filter,
        "conversations": convs,
    });
    Ok(serde_json::to_string_pretty(&envelope)?)
}

fn render_jsonl(convs: &[ExportedConversation]) -> CoreResult<String> {
    let mut out = String::new();
    for conv in convs {
        for m in &conv.messages {
            let row = serde_json::json!({
                "conversationJid": conv.jid,
                "conversationKind": conv.kind,
                "conversationName": conv.name,
                "message": m,
            });
            out.push_str(&serde_json::to_string(&row)?);
            out.push('\n');
        }
    }
    Ok(out)
}

fn render_csv(convs: &[ExportedConversation]) -> String {
    let mut out = String::from(
        "timestamp,conversation_jid,conversation_kind,message_id,sender,encrypted,protocol,is_pqc,trust,retracted,edited,body,attachments\n",
    );
    for conv in convs {
        let kind_str = conv.kind.as_str();
        for m in &conv.messages {
            let att_col: String = m
                .attachments
                .iter()
                .map(|a| {
                    if let Some(ref lp) = a.local_path {
                        lp.clone()
                    } else {
                        a.url.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join("; ");
            let fields = [
                m.timestamp.as_str(),
                conv.jid.as_str(),
                kind_str,
                m.id.as_str(),
                m.sender.as_str(),
                if m.encrypted { "true" } else { "false" },
                m.protocol.as_deref().unwrap_or(""),
                if m.is_pqc { "true" } else { "false" },
                m.trust.as_str(),
                if m.retracted { "true" } else { "false" },
                if m.edited_at.is_some() { "true" } else { "false" },
                m.body.as_str(),
                att_col.as_str(),
            ];
            let escaped: Vec<String> = fields.into_iter().map(csv_escape).collect();
            out.push_str(&escaped.join(","));
            out.push('\n');
        }
    }
    out
}

fn is_safe_markdown_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://"))
        && !trimmed.chars().any(|c| c.is_control())
}

fn escape_markdown_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace(['\n', '\r'], " ")
}

fn escape_markdown_url(s: &str) -> String {
    s.replace(' ', "%20")
        .replace('(', "%28")
        .replace(')', "%29")
        .replace('[', "%5B")
        .replace(']', "%5D")
}

/// RFC 4180 CSV field escaping with spreadsheet formula-injection neutralization.
fn csv_escape(field: &str) -> String {
    let neutralized: std::borrow::Cow<'_, str> = match field.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => std::borrow::Cow::Owned(format!("'{field}")),
        _ => std::borrow::Cow::Borrowed(field),
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        let mut s = String::with_capacity(neutralized.len() + 2);
        s.push('"');
        for ch in neutralized.chars() {
            if ch == '"' {
                s.push('"');
            }
            s.push(ch);
        }
        s.push('"');
        s
    } else {
        neutralized.into_owned()
    }
}

fn ms_to_utc(ms: i64) -> Option<DateTime<Utc>> {
    Utc.timestamp_millis_opt(ms).single()
}

fn create_missing_dirs_0700(dir: &Path) -> CoreResult<()> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    for sub in missing.into_iter().rev() {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&sub) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(CoreError::Export(format!(
                    "create directory {}: {e}",
                    sub.display()
                )));
            }
        }
    }
    Ok(())
}

fn default_true() -> bool {
    true
}

fn default_max_attachment_bytes() -> usize {
    DEFAULT_MAX_ATTACHMENT_BYTES
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn csv_escape_neutralizes_formula_injection() {
        assert_eq!(csv_escape("=CMD('calc')"), "'=CMD('calc')");
        assert_eq!(csv_escape("+1+1"), "'+1+1");
        assert_eq!(csv_escape("-2+3"), "'-2+3");
        assert_eq!(csv_escape("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(csv_escape("\t=1+1"), "'\t=1+1");
        assert_eq!(csv_escape("=A1,B1"), "\"'=A1,B1\"");
        assert_eq!(csv_escape("normal text"), "normal text");
    }

    #[test]
    fn sanitize_attachment_filename_handles_flags_dots_and_windows_reserved() {
        let name = sanitize_attachment_filename("-evil", 0, Some("CON.txt"), "", None);
        assert!(!name.starts_with('-'));
        assert!(name.contains("_CON.txt"));

        let trailing = sanitize_attachment_filename("m1", 1, Some("report.pdf..."), "", None);
        assert!(!trailing.ends_with('.'));

        // Messages longer than 16 chars sharing a 16-char prefix MUST NOT collide.
        let a = sanitize_attachment_filename(
            "0123456789abcdef-alpha",
            0,
            Some("photo.jpg"),
            "",
            None,
        );
        let b = sanitize_attachment_filename(
            "0123456789abcdef-bravo",
            0,
            Some("photo.jpg"),
            "",
            None,
        );
        assert_ne!(a, b);
    }

    #[test]
    fn ssrf_validator_blocks_private_link_local_and_loopback_by_default() {
        for bad in [
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/secret",
            "https://172.16.0.5/secret",
            "https://192.168.1.1/secret",
            "https://0.0.0.0/secret",
            "https://0.5.6.7/secret",
            "https://100.64.0.1/secret",
            "https://127.0.0.1/secret",
            "https://[::1]/secret",
            "https://[::10.0.0.1]/secret",
            "https://[64:ff9b::10.0.0.1]/secret",
            "https://[fe80::1]/secret",
            "https://[fc00::1]/secret",
            "https://localhost/secret",
            "https://user:pass@upload.example.org/file.bin",
            "http://example.com/file.bin",
        ] {
            let u = reqwest::Url::parse(bad).unwrap();
            assert!(
                validate_attachment_fetch_url(&u, false).is_err(),
                "must reject {bad}"
            );
        }
        let ok = reqwest::Url::parse("https://upload.example.org/file.bin").unwrap();
        assert!(validate_attachment_fetch_url(&ok, false).is_ok());
    }
}

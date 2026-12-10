// @scope.file tauri.link_preview
// @hash sha256:3e37d6824afdf3a0
// @ref default tauri.tls sha256:151429214fd011fd
// Fetch and parse Open Graph HTML metadata for link previews natively to bypass webview CORS restrictions while enforcing single-lookup SSRF DNS resolution (`SsrfSafeResolver`), IPv4/IPv6 special-range IP blocking, per-hop redirect validation, bounded HTML body reads (512 KiB), and strict `http://`/`https://` + host/IP/credential sanitization on extracted `og:url`/`og:image` links. Runs blocking reqwest I/O and !Send scraper HTML parsing on Tauri's blocking pool so the UI thread never stalls.

//! Open Graph metadata for link previews, fetched natively so the request is
//! not subject to the webview's CORS policy.

use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Maximum HTML bytes read for Open Graph preview extraction (512 KiB).
const MAX_PREVIEW_BYTES: usize = 512 * 1024;

/// Maximum HTTP redirect hops followed for link previews.
const MAX_PREVIEW_REDIRECTS: usize = 5;

/// Open Graph metadata extracted from a URL
#[derive(Serialize, Deserialize, Default)]
pub struct UrlMetadata {
    pub url: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub image: Option<String>,
    pub site_name: Option<String>,
}

/// Returns `true` if `ip` is a loopback, unspecified, link-local, private/ULA,
/// broadcast, multicast, CGNAT (`100.64.0.0/10`), benchmarking (`198.18.0.0/15`),
/// reserved (`240.0.0.0/4`), IPv4-compatible, IPv4-translated (`::ffff:0:0/96`),
/// NAT64, 6to4 (`2002::/16`), Teredo (`2001:0000::/32`), or deprecated IPv6
/// site-local (`fec0::/10`) address that link previews must never contact (SSRF defense).
fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 0
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
                || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
                || octets[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            // IPv4-compatible IPv6 (`::/96`), IPv4-translated (`::ffff:0:0/96`),
            // NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`),
            // Teredo (`2001:0000::/32`), unique-local (`fc00::/7`),
            // link-local (`fe80::/10`), and deprecated site-local (`fec0::/10`).
            let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0];
            let is_ipv4_translated =
                segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0;
            let is_nat64 = (segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2..6] == [0, 0, 0, 0])
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001);
            let is_6to4 = segs[0] == 0x2002;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ipv4_compat
                || is_ipv4_translated
                || is_nat64
                || is_6to4
                || is_teredo
                || is_unique_local
                || is_link_local
                || is_site_local
        }
    }
}

/// Validate a hostname or literal IP address against localhost and [`is_blocked_ip`].
/// Returns `Ok(Some(ip))` if `raw_host` is an allowed literal IP, or `Ok(None)` if it
/// is a domain name that must be resolved through [`SsrfSafeResolver`].
fn validate_preview_host(raw_host: &str) -> Result<Option<IpAddr>, String> {
    let host = raw_host.trim_matches(['[', ']']);
    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() || host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return Err("Blocked URL: target host is not allowed".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err(format!("Blocked URL: target IP {ip} is not allowed"));
        }
        return Ok(Some(ip));
    }
    Ok(None)
}

/// Validate a parsed link-preview URL for scheme, credentials, hostname, and
/// literal IP address (used for both initial requests and every redirect hop).
/// Domain-name DNS resolution is performed once per hop inside hyper via
/// [`SsrfSafeResolver`] to eliminate DNS rebinding TOCTOU.
fn validate_preview_url(parsed: &reqwest::Url) -> Result<(), String> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Invalid URL: must start with http:// or https://".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Invalid URL: embedded credentials are not allowed".to_string());
    }
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "Invalid URL: missing host".to_string())?;
    validate_preview_host(raw_host)?;
    Ok(())
}

fn validate_preview_url_str(url: &str) -> Result<reqwest::Url, String> {
    let parsed =
        reqwest::Url::parse(url).map_err(|e| format!("Invalid URL: {e}"))?;
    validate_preview_url(&parsed)?;
    Ok(parsed)
}

/// Validate resolved socket addresses for `host`, rejecting empty results or
/// any resolution containing an IP matched by [`is_blocked_ip`].
fn filter_resolved_addrs(
    host: &str,
    addrs: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, std::io::Error> {
    if addrs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("Failed to resolve host '{host}': no addresses returned"),
        ));
    }
    for addr in &addrs {
        if is_blocked_ip(addr.ip()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "Blocked URL: target host '{host}' resolved to disallowed IP {}",
                    addr.ip()
                ),
            ));
        }
    }
    Ok(addrs)
}

/// Perform a single authoritative host/DNS resolution and reject localhost or
/// any IP address matching [`is_blocked_ip`].
async fn resolve_and_validate_host(host: &str) -> Result<Vec<SocketAddr>, std::io::Error> {
    let trimmed = host.trim_matches(['[', ']']);
    match validate_preview_host(trimmed) {
        Err(reason) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                reason,
            ));
        }
        Ok(Some(ip)) => return Ok(vec![SocketAddr::new(ip, 0)]),
        Ok(None) => {}
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((trimmed, 0)).await?.collect();
    filter_resolved_addrs(trimmed, addrs)
}

/// Custom [`reqwest::dns::Resolve`] implementation wired into
/// [`shared_preview_client`] so DNS resolution happens once per hop inside hyper
/// and rejects any blocked IP before a TCP socket is opened (preventing DNS
/// rebinding TOCTOU on initial requests and all redirect hops).
struct SsrfSafeResolver;

impl reqwest::dns::Resolve for SsrfSafeResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_and_validate_host(&host)
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Sanitize an extracted `og:url` or `og:image` value: accept only `http://` or
/// `https://` URLs with a valid public host, rejecting `javascript:`, `file:`,
/// `data:`, embedded credentials, `localhost`/`.localhost`, and blocked literal IPs.
fn sanitize_http_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let parsed = reqwest::Url::parse(trimmed).ok()?;
    validate_preview_url(&parsed).ok()?;
    Some(trimmed.to_string())
}

/// Process-wide blocking HTTP client for link previews with single-lookup
/// [`SsrfSafeResolver`] DNS validation and per-hop SSRF redirect validation
/// (max [`MAX_PREVIEW_REDIRECTS`] hops).
fn shared_preview_client() -> Result<&'static reqwest::blocking::Client, String> {
    static CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client);
    }
    crate::tls::init_crypto_provider();
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= MAX_PREVIEW_REDIRECTS {
            return attempt.error("Too many redirects");
        }
        if let Err(reason) = validate_preview_url(attempt.url()) {
            return attempt.error(reason);
        }
        attempt.follow()
    });
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(policy)
        .dns_resolver(Arc::new(SsrfSafeResolver))
        .user_agent(
            "Mozilla/5.0 (compatible; YakyuChatBot/1.0; +https://github.com/EvensonCalder/yakyu-chat)",
        )
        .build()
        .map_err(|e| format!("Failed to create HTTP client: {e}"))?;
    let _ = CLIENT.set(client);
    Ok(CLIENT.get().expect("preview HTTP client initialized"))
}

/// Read at most `max_bytes` from `reader` and decode UTF-8 lossily so a huge
/// response cannot exhaust memory and a truncation inside a multi-byte char
/// still parses cleanly.
fn read_bounded_html<R: Read>(reader: R, max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read response: {e}"))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Fetch URL and extract Open Graph metadata for link previews.
///
/// The actual work (a blocking HTTP request with a multi-second timeout plus a
/// synchronous HTML parse) runs on the blocking thread pool via
/// [`tauri::async_runtime::spawn_blocking`] so the main thread stays free. A
/// synchronous command would run this on the main thread and freeze the UI for
/// the duration of the fetch — most visibly on Linux/WebKitGTK, where the
/// webview renders on that same thread.
#[tauri::command]
pub async fn fetch_url_metadata(url: String) -> Result<UrlMetadata, String> {
    tauri::async_runtime::spawn_blocking(move || fetch_url_metadata_blocking(url))
        .await
        .unwrap_or_else(|join_err| Err(format!("Link preview task panicked: {join_err}")))
}

/// Blocking implementation of [`fetch_url_metadata`]. Runs off the main thread.
/// Uses `reqwest::blocking` and `scraper` (whose parsed document is `!Send`, so
/// it must live entirely within this synchronous function).
fn fetch_url_metadata_blocking(url: String) -> Result<UrlMetadata, String> {
    // Validate initial URL scheme, host, and resolved IP addresses (SSRF defense).
    let parsed_url = validate_preview_url_str(&url)?;

    let client = shared_preview_client().map_err(|e| {
        tracing::warn!(url = %url, "Link preview: {}", e);
        e
    })?;

    // Fetch the URL (every redirect hop is re-validated by `shared_preview_client`).
    let response = client.get(parsed_url).send().map_err(|e| {
        tracing::warn!(url = %url, "Link preview: failed to fetch URL: {}", e);
        format!("Failed to fetch URL: {}", e)
    })?;

    // Check content type - only process HTML
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !content_type.to_ascii_lowercase().contains("text/html") {
        tracing::debug!(url = %url, content_type, "Link preview: non-HTML content type, skipping");
        return Err("URL does not return HTML content".to_string());
    }

    let html = read_bounded_html(response, MAX_PREVIEW_BYTES).map_err(|e| {
        tracing::warn!(url = %url, "Link preview: {}", e);
        e
    })?;

    let metadata = parse_og_metadata(&url, &html);

    // Only return success if we got at least a title
    if metadata.title.is_some() {
        Ok(metadata)
    } else {
        tracing::debug!(url = %url, "Link preview: no title found in page metadata");
        Err("Could not extract metadata from URL".to_string())
    }
}

/// Extract Open Graph (and fallback) metadata from an HTML document.
///
/// Pure function over `(request_url, html)` — no I/O — so it is unit-testable.
/// `og:*` tags win, with `<title>` and `<meta name="description">` as fallbacks;
/// `og:url` overrides the canonical url when present. Never fails: an empty
/// document yields a `UrlMetadata` with only `url` set (the caller enforces the
/// "must have a title" business rule).
fn parse_og_metadata(url: &str, html: &str) -> UrlMetadata {
    let document = Html::parse_document(html);

    // Selectors for Open Graph meta tags
    let og_title = Selector::parse(r#"meta[property="og:title"]"#).ok();
    let og_desc = Selector::parse(r#"meta[property="og:description"]"#).ok();
    let og_image = Selector::parse(r#"meta[property="og:image"]"#).ok();
    let og_site = Selector::parse(r#"meta[property="og:site_name"]"#).ok();
    let og_url = Selector::parse(r#"meta[property="og:url"]"#).ok();

    // Fallback selectors
    let title_tag = Selector::parse("title").ok();
    let meta_desc = Selector::parse(r#"meta[name="description"]"#).ok();

    let mut metadata = UrlMetadata {
        url: url.to_string(),
        ..Default::default()
    };

    // Extract og:title or fallback to <title>
    if let Some(sel) = og_title {
        metadata.title = document
            .select(&sel)
            .next()
            .and_then(|el| el.value().attr("content"))
            .map(|s| s.to_string());
    }
    if metadata.title.is_none() {
        if let Some(sel) = title_tag {
            metadata.title = document
                .select(&sel)
                .next()
                .map(|el| el.text().collect::<String>().trim().to_string())
                .filter(|s| !s.is_empty());
        }
    }

    // Extract og:description or fallback to meta description
    if let Some(sel) = og_desc {
        metadata.description = document
            .select(&sel)
            .next()
            .and_then(|el| el.value().attr("content"))
            .map(|s| s.to_string());
    }
    if metadata.description.is_none() {
        if let Some(sel) = meta_desc {
            metadata.description = document
                .select(&sel)
                .next()
                .and_then(|el| el.value().attr("content"))
                .map(|s| s.to_string());
        }
    }

    // Extract og:image (strictly require http:// or https://)
    if let Some(sel) = og_image {
        metadata.image = document
            .select(&sel)
            .next()
            .and_then(|el| el.value().attr("content"))
            .and_then(sanitize_http_url);
    }

    // Extract og:site_name
    if let Some(sel) = og_site {
        metadata.site_name = document
            .select(&sel)
            .next()
            .and_then(|el| el.value().attr("content"))
            .map(|s| s.to_string());
    }

    // Use og:url if available and uses a safe http:// or https:// scheme
    if let Some(sel) = og_url {
        if let Some(canonical_url) = document
            .select(&sel)
            .next()
            .and_then(|el| el.value().attr("content"))
            .and_then(sanitize_http_url)
        {
            metadata.url = canonical_url;
        }
    }

    metadata
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_og_metadata_full_open_graph() {
        let html = r#"
            <html><head>
              <meta property="og:title" content="The Rock">
              <meta property="og:description" content="A 1996 action film">
              <meta property="og:image" content="https://example.com/rock.jpg">
              <meta property="og:site_name" content="IMDb">
              <meta property="og:url" content="https://example.com/canonical">
            </head></html>
        "#;
        let m = parse_og_metadata("https://example.com/requested", html);
        assert_eq!(m.title.as_deref(), Some("The Rock"));
        assert_eq!(m.description.as_deref(), Some("A 1996 action film"));
        assert_eq!(m.image.as_deref(), Some("https://example.com/rock.jpg"));
        assert_eq!(m.site_name.as_deref(), Some("IMDb"));
        // og:url overrides the requested url as the canonical link.
        assert_eq!(m.url, "https://example.com/canonical");
    }

    #[test]
    fn test_parse_og_metadata_falls_back_to_title_and_meta_description() {
        let html = r#"
            <html><head>
              <title>  Plain Title  </title>
              <meta name="description" content="Plain description">
            </head></html>
        "#;
        let m = parse_og_metadata("https://example.com/a", html);
        // <title> is trimmed; used when og:title is absent.
        assert_eq!(m.title.as_deref(), Some("Plain Title"));
        assert_eq!(m.description.as_deref(), Some("Plain description"));
        assert_eq!(m.image, None);
        assert_eq!(m.site_name, None);
        // No og:url → keep the requested url.
        assert_eq!(m.url, "https://example.com/a");
    }

    #[test]
    fn test_parse_og_metadata_prefers_og_title_over_title_tag() {
        let html = r#"
            <html><head>
              <title>Fallback Title</title>
              <meta property="og:title" content="OG Title">
            </head></html>
        "#;
        let m = parse_og_metadata("https://example.com/a", html);
        assert_eq!(m.title.as_deref(), Some("OG Title"));
    }

    #[test]
    fn test_parse_og_metadata_empty_document_yields_only_url() {
        let m = parse_og_metadata("https://example.com/a", "<html></html>");
        assert_eq!(m.url, "https://example.com/a");
        assert_eq!(m.title, None);
        assert_eq!(m.description, None);
        assert_eq!(m.image, None);
        assert_eq!(m.site_name, None);
    }

    #[test]
    fn test_parse_og_metadata_ignores_empty_title_tag() {
        // A whitespace-only <title> must not become a spurious title.
        let m = parse_og_metadata("https://example.com/a", "<html><head><title>   </title></head></html>");
        assert_eq!(m.title, None);
    }

    #[test]
    fn test_parse_og_metadata_rejects_unsafe_og_url_and_og_image_schemes() {
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "ftp://example.com/file",
        ] {
            let html = format!(
                r#"<html><head>
                    <meta property="og:title" content="Safe Title">
                    <meta property="og:url" content="{bad}">
                    <meta property="og:image" content="{bad}">
                </head></html>"#
            );
            let m = parse_og_metadata("https://example.com/requested", &html);
            assert_eq!(
                m.url, "https://example.com/requested",
                "unsafe og:url `{bad}` must not override canonical url"
            );
            assert_eq!(
                m.image, None,
                "unsafe og:image `{bad}` must be rejected"
            );
        }
    }

    #[test]
    fn test_is_blocked_ip_blocks_private_loopback_link_local_cgnat_multicast() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
            "64:ff9b::169.254.169.254",
        ];
        for ip_str in blocked {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected IP {ip_str} to be blocked");
        }

        let allowed = [
            "93.184.216.34",
            "1.1.1.1",
            "8.8.8.8",
            "100.128.0.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for ip_str in allowed {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected public IP {ip_str} to be allowed");
        }
    }

    #[test]
    fn test_validate_preview_url_blocks_ssrf_and_bad_schemes() {
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://127.0.0.1/admin",
            "https://[::1]/secret",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/internal",
            "http://100.64.0.1/cgnat",
            "http://localhost/local",
            "http://sub.localhost/local",
            "https://user:pass@93.184.216.34/",
        ] {
            assert!(
                validate_preview_url_str(bad).is_err(),
                "expected URL `{bad}` to be blocked"
            );
        }
        assert!(validate_preview_url_str("https://93.184.216.34/page").is_ok());
    }

    #[test]
    fn test_read_bounded_html_caps_oversized_response_at_max_preview_bytes() {
        let oversized = vec![b'a'; MAX_PREVIEW_BYTES + 128 * 1024];
        let body = read_bounded_html(std::io::Cursor::new(oversized), MAX_PREVIEW_BYTES).unwrap();
        assert_eq!(body.len(), MAX_PREVIEW_BYTES);
    }

    #[test]
    fn test_is_blocked_ip_blocks_ipv6_special_and_ipv4_reserved_benchmarking_ranges() {
        let blocked = [
            // IPv4-translated (`::ffff:0:0/96`)
            "::ffff:0:127.0.0.1",
            "::ffff:0:93.184.216.34",
            "::ffff:0:0:1",
            // 6to4 (`2002::/16`)
            "2002::1",
            "2002:c0a8:0101::1",
            // Teredo (`2001:0000::/32`)
            "2001:0000::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            // Deprecated IPv6 site-local (`fec0::/10`)
            "fec0::1",
            "feff::1",
            // IPv4 benchmarking (`198.18.0.0/15`)
            "198.18.0.1",
            "198.19.255.254",
            // IPv4 reserved (`240.0.0.0/4`)
            "240.0.0.1",
            "250.10.20.30",
        ];
        for ip_str in blocked {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(is_blocked_ip(ip), "expected special/reserved IP {ip_str} to be blocked");
        }

        let allowed = [
            "198.17.255.254",
            "198.20.0.1",
            "2001:4860:4860::8888",
            "2003::1",
        ];
        for ip_str in allowed {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(!is_blocked_ip(ip), "expected public IP {ip_str} to be allowed");
        }
    }

    #[test]
    fn test_sanitize_http_url_rejects_credentials_localhost_and_blocked_ips() {
        for bad in [
            "https://user:pass@example.com/image.png",
            "https://user@example.com/image.png",
            "http://localhost/image.png",
            "https://sub.localhost/image.png",
            "https://sub.localhost./image.png",
            "http://127.0.0.1/image.png",
            "http://10.0.0.1/image.png",
            "http://169.254.169.254/latest/meta-data/",
            "http://198.18.0.1/image.png",
            "http://240.0.0.1/image.png",
            "http://[::1]/image.png",
            "http://[::ffff:0:127.0.0.1]/image.png",
            "http://[2002::1]/image.png",
            "http://[2001:0::1]/image.png",
            "http://[fec0::1]/image.png",
        ] {
            assert_eq!(
                sanitize_http_url(bad),
                None,
                "sanitize_http_url must reject `{bad}`"
            );
        }

        assert_eq!(
            sanitize_http_url("  https://example.com/rock.jpg  ").as_deref(),
            Some("https://example.com/rock.jpg")
        );
        assert_eq!(
            sanitize_http_url("https://93.184.216.34/rock.jpg").as_deref(),
            Some("https://93.184.216.34/rock.jpg")
        );
    }

    #[tokio::test]
    async fn test_ssrf_safe_resolver_rejects_loopback_private_and_mixed_resolutions() {
        for blocked_host in [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "169.254.169.254",
            "198.18.0.1",
            "240.0.0.1",
            "::ffff:0:127.0.0.1",
            "2002::1",
            "2001:0::1",
            "fec0::1",
            "localhost",
            "sub.localhost",
            "localhost.",
        ] {
            let err = resolve_and_validate_host(blocked_host)
                .await
                .expect_err(&format!("resolver must reject `{blocked_host}`"));
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for `{blocked_host}`, got {err}"
            );
        }

        let public_addrs = resolve_and_validate_host("93.184.216.34")
            .await
            .expect("public literal IP must be allowed");
        assert_eq!(public_addrs.len(), 1);
        assert_eq!(public_addrs[0].ip(), "93.184.216.34".parse::<IpAddr>().unwrap());

        // Empty resolution must be rejected.
        assert!(filter_resolved_addrs("empty.example", Vec::new()).is_err());

        // Mixed public + blocked resolution must reject the entire lookup.
        let mixed = vec![
            SocketAddr::new("93.184.216.34".parse().unwrap(), 0),
            SocketAddr::new("127.0.0.1".parse().unwrap(), 0),
        ];
        assert_eq!(
            filter_resolved_addrs("rebind.example", mixed)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );

        let mixed_v6 = vec![
            SocketAddr::new("93.184.216.34".parse().unwrap(), 0),
            SocketAddr::new("::ffff:0:127.0.0.1".parse().unwrap(), 0),
        ];
        assert_eq!(
            filter_resolved_addrs("rebind-v6.example", mixed_v6)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn test_ssrf_safe_resolver_wired_into_blocking_client_blocks_localhost() {
        assert!(shared_preview_client().is_ok());

        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .dns_resolver(Arc::new(SsrfSafeResolver))
            .build()
            .expect("client builds with SsrfSafeResolver");
        let err = client
            .get("http://localhost:9/")
            .send()
            .expect_err("SsrfSafeResolver must block localhost inside reqwest/hyper");
        assert!(
            err.is_connect() || err.to_string().contains("Blocked URL"),
            "unexpected error variant from SsrfSafeResolver: {err}"
        );
    }
}

// @scope.file yakyu_xmpp.transport_native
// @hash sha256:0497d4637bb3e891
// @ref default yakyu_xmpp.error sha256:146a04d222943891
// @ref default yakyu_xmpp.transport sha256:86a1b1c4d42e565f
// Implement native Tokio + rustls XMPP TCP transport with RFC 6120 / XEP-0368 DNS SRV discovery (`_xmpps-client._tcp` Direct TLS and `_xmpp-client._tcp` STARTTLS), system + webpki root certs, and XEP-0363 HTTP PUT upload helper.
// Compiled exclusively on non-wasm32 targets so core protocol crates remain 100% portable to browsers.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{Result, XmppError};
use crate::transport::{TransportFrame, TransportMode, XmlStreamFramer, XmppTransport};

/// Candidate XMPP server endpoint discovered via DNS SRV or explicit override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvEndpoint {
    pub host: String,
    pub port: u16,
    pub direct_tls: bool,
    pub priority: u16,
    pub weight: u16,
}

/// Connection parameters for [`NativeTcpTransport`].
#[derive(Debug, Clone)]
pub struct NativeTransportConfig {
    /// XMPP domain (also used as TLS SNI hostname and DNS SRV lookup base).
    pub domain: String,
    /// Optional explicit server hostname/IP bypassing DNS SRV lookup.
    pub host_override: Option<String>,
    /// Optional explicit port (defaults to 5223 if `direct_tls == Some(true)` else 5222).
    pub port_override: Option<u16>,
    /// Force Direct TLS (`Some(true)`), force STARTTLS (`Some(false)`), or auto-discover via SRV (`None`).
    pub direct_tls: Option<bool>,
    /// TCP connect + TLS handshake timeout per endpoint.
    pub connect_timeout: Duration,
    /// Optional extra DER-encoded root CA certificates (e.g. local test server CA).
    pub extra_root_certs_der: Vec<Vec<u8>>,
    /// Dangerously accept self-signed / untrusted TLS server certificates when explicitly enabled.
    pub tls_insecure: bool,
}

impl NativeTransportConfig {
    pub fn for_domain(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            host_override: None,
            port_override: None,
            direct_tls: None,
            connect_timeout: Duration::from_secs(15),
            extra_root_certs_der: Vec::new(),
            tls_insecure: false,
        }
    }
}

/// Resolve XMPP endpoints for `domain` using XEP-0368 (`_xmpps-client._tcp`) and RFC 6120 (`_xmpp-client._tcp`) SRV records,
/// falling back to `(domain, 5222)` STARTTLS when SRV records are absent or DNS lookup fails.
pub async fn resolve_xmpp_endpoints(domain: &str) -> Vec<SrvEndpoint> {
    let domain = domain.trim().trim_end_matches('.');
    let resolver = TokioAsyncResolver::tokio_from_system_conf()
        .unwrap_or_else(|_| TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default()));

    let mut endpoints = Vec::new();
    let mut xmpps_refused = false;
    let mut xmpp_refused = false;

    // Prefer Direct TLS (XEP-0368) endpoints first.
    let xmpps_query = format!("_xmpps-client._tcp.{domain}.");
    if let Ok(lookup) = resolver.srv_lookup(xmpps_query).await {
        let raw_items: Vec<_> = lookup.iter().collect();
        // RFC 2782: a single SRV record with target "." explicitly refuses this service.
        if raw_items.len() == 1
            && raw_items[0].target().to_utf8().trim_end_matches('.').is_empty()
        {
            xmpps_refused = true;
        } else {
            let mut records: Vec<SrvEndpoint> = raw_items
                .into_iter()
                .filter_map(|srv| {
                    let target = srv.target().to_utf8();
                    let host = target.trim_end_matches('.').to_owned();
                    if host.is_empty() || srv.port() == 0 {
                        return None;
                    }
                    Some(SrvEndpoint {
                        host,
                        port: srv.port(),
                        direct_tls: true,
                        priority: srv.priority(),
                        weight: srv.weight(),
                    })
                })
                .collect();
            records.sort_by(|a, b| a.priority.cmp(&b.priority).then(b.weight.cmp(&a.weight)));
            endpoints.extend(records);
        }
    }

    // Then STARTTLS (RFC 6120) endpoints.
    let xmpp_query = format!("_xmpp-client._tcp.{domain}.");
    if let Ok(lookup) = resolver.srv_lookup(xmpp_query).await {
        let raw_items: Vec<_> = lookup.iter().collect();
        if raw_items.len() == 1
            && raw_items[0].target().to_utf8().trim_end_matches('.').is_empty()
        {
            xmpp_refused = true;
        } else {
            let mut records: Vec<SrvEndpoint> = raw_items
                .into_iter()
                .filter_map(|srv| {
                    let target = srv.target().to_utf8();
                    let host = target.trim_end_matches('.').to_owned();
                    if host.is_empty() || srv.port() == 0 {
                        return None;
                    }
                    Some(SrvEndpoint {
                        host,
                        port: srv.port(),
                        direct_tls: false,
                        priority: srv.priority(),
                        weight: srv.weight(),
                    })
                })
                .collect();
            records.sort_by(|a, b| a.priority.cmp(&b.priority).then(b.weight.cmp(&a.weight)));
            endpoints.extend(records);
        }
    }

    if endpoints.is_empty() && !(xmpps_refused && xmpp_refused) {
        if !xmpp_refused {
            endpoints.push(SrvEndpoint {
                host: domain.to_owned(),
                port: 5222,
                direct_tls: false,
                priority: 0,
                weight: 0,
            });
        }
        if !xmpps_refused {
            endpoints.push(SrvEndpoint {
                host: domain.to_owned(),
                port: 5223,
                direct_tls: true,
                priority: 1,
                weight: 0,
            });
        }
    }

    endpoints
}

#[derive(Debug)]
struct InsecureServerCertVerifier {
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for InsecureServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Build a `rustls::ClientConfig` trusting OS native root certs, bundled Mozilla `webpki-roots`, and optional custom DER roots.
pub fn build_tls_config(extra_root_certs_der: &[Vec<u8>]) -> Result<Arc<rustls::ClientConfig>> {
    build_tls_config_with_options(extra_root_certs_der, false)
}

/// Build a `rustls::ClientConfig` with optional `tls_insecure` override accepting self-signed/untrusted certificates.
pub fn build_tls_config_with_options(
    extra_root_certs_der: &[Vec<u8>],
    tls_insecure: bool,
) -> Result<Arc<rustls::ClientConfig>> {
    // Prefer the process-wide CryptoProvider when installed (e.g. Tauri's PQC aws-lc-rs provider),
    // falling back to the pure-Rust `ring` provider for standalone native/CLI builds.
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        });
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| XmppError::Tls(format!("TLS protocol configuration failed: {e}")))?;

    if tls_insecure {
        tracing::warn!(
            "TLS certificate verification is DISABLED (tls_insecure = true); accepting self-signed or untrusted server certificates"
        );
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureServerCertVerifier {
                algs: provider.signature_verification_algorithms,
            }))
            .with_no_client_auth();
        return Ok(Arc::new(config));
    }

    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra_root_certs_der {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| XmppError::Tls(format!("invalid custom root certificate: {e}")))?;
    }

    let config = builder.with_root_certificates(roots).with_no_client_auth();
    Ok(Arc::new(config))
}

enum NativeStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Closed,
}

/// Native Tokio TCP/TLS XMPP transport implementing [`XmppTransport`].
pub struct NativeTcpTransport {
    stream: NativeStream,
    framer: XmlStreamFramer,
    tls_config: Arc<rustls::ClientConfig>,
    connect_timeout: Duration,
    read_buf: [u8; 8192],
}

impl NativeTcpTransport {
    /// Connect using DNS SRV discovery (or explicit host/port overrides in `config`).
    pub async fn connect(config: &NativeTransportConfig) -> Result<Self> {
        let tls_config =
            build_tls_config_with_options(&config.extra_root_certs_der, config.tls_insecure)?;

        let endpoints = if let Some(host) = &config.host_override {
            let direct_tls = config.direct_tls.unwrap_or(false);
            let port = config
                .port_override
                .unwrap_or(if direct_tls { 5223 } else { 5222 });
            vec![SrvEndpoint {
                host: host.clone(),
                port,
                direct_tls,
                priority: 0,
                weight: 0,
            }]
        } else {
            let mut eps = resolve_xmpp_endpoints(&config.domain).await;
            if let Some(force_direct) = config.direct_tls {
                eps.retain(|ep| ep.direct_tls == force_direct);
                if eps.is_empty() {
                    eps.push(SrvEndpoint {
                        host: config.domain.clone(),
                        port: config
                            .port_override
                            .unwrap_or(if force_direct { 5223 } else { 5222 }),
                        direct_tls: force_direct,
                        priority: 0,
                        weight: 0,
                    });
                }
            }
            if let Some(port) = config.port_override {
                for ep in &mut eps {
                    ep.port = port;
                }
            }
            eps
        };

        let mut last_err: Option<XmppError> = None;
        for ep in endpoints {
            let addr_display = format!("{}:{}", ep.host, ep.port);
            let tcp = match tokio::time::timeout(
                config.connect_timeout,
                TcpStream::connect((ep.host.as_str(), ep.port)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    last_err = Some(XmppError::Transport(format!("connect {addr_display}: {e}")));
                    continue;
                }
                Err(_) => {
                    last_err = Some(XmppError::Timeout(format!(
                        "TCP connect to {addr_display}"
                    )));
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);

            if ep.direct_tls {
                let server_name = ServerName::try_from(config.domain.clone()).map_err(|e| {
                    XmppError::Tls(format!("invalid SNI domain '{}': {e}", config.domain))
                })?;
                // XEP-0368 §3: advertise ALPN `xmpp-client` on Direct TLS connections.
                let mut direct_cfg = (*tls_config).clone();
                direct_cfg.alpn_protocols = vec![b"xmpp-client".to_vec()];
                let connector = TlsConnector::from(Arc::new(direct_cfg));
                match tokio::time::timeout(
                    config.connect_timeout,
                    connector.connect(server_name, tcp),
                )
                .await
                {
                    Ok(Ok(tls_stream)) => {
                        return Ok(Self {
                            stream: NativeStream::Tls(Box::new(tls_stream)),
                            framer: XmlStreamFramer::new(),
                            tls_config,
                            connect_timeout: config.connect_timeout,
                            read_buf: [0u8; 8192],
                        });
                    }
                    Ok(Err(e)) => {
                        last_err = Some(XmppError::Tls(format!(
                            "Direct TLS handshake {addr_display}: {e}"
                        )));
                        continue;
                    }
                    Err(_) => {
                        last_err = Some(XmppError::Timeout(format!(
                            "Direct TLS handshake to {addr_display}"
                        )));
                        continue;
                    }
                }
            } else {
                return Ok(Self {
                    stream: NativeStream::Plain(tcp),
                    framer: XmlStreamFramer::new(),
                    tls_config,
                    connect_timeout: config.connect_timeout,
                    read_buf: [0u8; 8192],
                });
            }
        }

        Err(last_err.unwrap_or_else(|| XmppError::Transport("no XMPP endpoints reachable".into())))
    }

    /// Wrap an already-connected plaintext `TcpStream` (useful for tests or custom dialers).
    pub fn from_tcp(stream: TcpStream, tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            stream: NativeStream::Plain(stream),
            framer: XmlStreamFramer::new(),
            tls_config,
            connect_timeout: Duration::from_secs(15),
            read_buf: [0u8; 8192],
        }
    }
}

#[async_trait::async_trait]
impl XmppTransport for NativeTcpTransport {
    fn mode(&self) -> TransportMode {
        TransportMode::TcpStream
    }

    async fn send_raw(&mut self, xml: &str) -> Result<()> {
        const NATIVE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
        let bytes = xml.as_bytes();
        let outcome = match &mut self.stream {
            NativeStream::Plain(s) => tokio::time::timeout(NATIVE_WRITE_TIMEOUT, async {
                s.write_all(bytes)
                    .await
                    .map_err(|e| XmppError::Transport(format!("TCP write: {e}")))?;
                s.flush()
                    .await
                    .map_err(|e| XmppError::Transport(format!("TCP flush: {e}")))
            })
            .await
            .map_err(|_| XmppError::Timeout("TCP write timed out".into())),
            NativeStream::Tls(s) => tokio::time::timeout(NATIVE_WRITE_TIMEOUT, async {
                s.write_all(bytes)
                    .await
                    .map_err(|e| XmppError::Transport(format!("TLS write: {e}")))?;
                s.flush()
                    .await
                    .map_err(|e| XmppError::Transport(format!("TLS flush: {e}")))
            })
            .await
            .map_err(|_| XmppError::Timeout("TLS write timed out".into())),
            NativeStream::Closed => return Err(XmppError::Disconnected("transport closed".into())),
        };
        match outcome {
            Ok(res) => res,
            Err(timeout_err) => {
                // Drop the stalled/half-open stream so a partial write can never corrupt
                // subsequent XML/TLS framing.
                self.stream = NativeStream::Closed;
                Err(timeout_err)
            }
        }
    }

    async fn next_frame(&mut self) -> Result<Option<TransportFrame>> {
        loop {
            if let Some(frame) = self.framer.next_frame() {
                return Ok(Some(frame));
            }
            let n = match &mut self.stream {
                NativeStream::Plain(s) => s
                    .read(&mut self.read_buf)
                    .await
                    .map_err(|e| XmppError::Transport(format!("TCP read: {e}")))?,
                NativeStream::Tls(s) => match s.read(&mut self.read_buf).await {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        // Many XMPP servers (Prosody/ejabberd) drop idle TCP connections without
                        // sending a TLS close_notify alert; treat as clean EOF for SM reconnect.
                        tracing::debug!("TLS peer closed stream without close_notify (EOF)");
                        return Ok(None);
                    }
                    Err(e) => return Err(XmppError::Transport(format!("TLS read: {e}"))),
                },
                NativeStream::Closed => return Ok(None),
            };
            if n == 0 {
                return Ok(None);
            }
            self.framer.push_bytes(&self.read_buf[..n])?;
        }
    }

    fn supports_starttls(&self) -> bool {
        matches!(self.stream, NativeStream::Plain(_))
    }

    async fn upgrade_tls(&mut self, domain: &str) -> Result<()> {
        let prev = std::mem::replace(&mut self.stream, NativeStream::Closed);
        let tcp = match prev {
            NativeStream::Plain(s) => s,
            NativeStream::Tls(s) => {
                self.stream = NativeStream::Tls(s);
                return Err(XmppError::Tls("connection is already TLS".into()));
            }
            NativeStream::Closed => {
                return Err(XmppError::Disconnected("cannot upgrade closed transport".into()));
            }
        };
        let server_name = ServerName::try_from(domain.to_owned())
            .map_err(|e| XmppError::Tls(format!("invalid TLS domain '{domain}': {e}")))?;
        let connector = TlsConnector::from(self.tls_config.clone());
        let tls_stream = tokio::time::timeout(
            self.connect_timeout,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| XmppError::Timeout(format!("STARTTLS handshake to '{domain}' timed out")))?
        .map_err(|e| XmppError::Tls(format!("STARTTLS handshake failed: {e}")))?;
        self.framer.reset();
        self.stream = NativeStream::Tls(Box::new(tls_stream));
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
        match std::mem::replace(&mut self.stream, NativeStream::Closed) {
            NativeStream::Plain(mut s) => {
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, s.shutdown()).await;
            }
            NativeStream::Tls(mut s) => {
                let _ = tokio::time::timeout(CLOSE_TIMEOUT, s.shutdown()).await;
            }
            NativeStream::Closed => {}
        }
        Ok(())
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed == "localhost" || trimmed.ends_with(".localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_forbidden_remote_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "localhost" || trimmed.ends_with(".localhost") {
        return true;
    }
    let Ok(ip) = trimmed.parse::<std::net::IpAddr>() else {
        return false;
    };
    is_forbidden_remote_ip(ip)
}

fn is_forbidden_remote_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 0
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_remote_ip(std::net::IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            // IPv4-compatible IPv6 (`::/96`) and NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`).
            let is_ipv4_compat = segs[0..6] == [0, 0, 0, 0, 0, 0];
            let is_nat64 = (segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2..6] == [0, 0, 0, 0])
                || (segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001);
            let is_unique_local = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ipv4_compat
                || is_nat64
                || is_unique_local
                || is_link_local
        }
    }
}

fn is_ip_allowed(ip: std::net::IpAddr, allow_loopback: bool) -> bool {
    if allow_loopback && ip.is_loopback() {
        return true;
    }
    !is_forbidden_remote_ip(ip)
}

/// Validate an XEP-0363 HTTP PUT URL against scheme, credential, and SSRF rules.
pub fn validate_upload_put_url(put_url: &str, allow_loopback: bool) -> Result<reqwest::Url> {
    let parsed_url = reqwest::Url::parse(put_url)
        .map_err(|e| XmppError::Protocol(format!("invalid XEP-0363 PUT URL: {e}")))?;
    if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
        return Err(XmppError::Protocol(
            "XEP-0363 PUT URL must not embed username/password credentials".into(),
        ));
    }
    let host_str = parsed_url
        .host_str()
        .ok_or_else(|| XmppError::Protocol("XEP-0363 PUT URL missing host".into()))?;
    let is_https = parsed_url.scheme().eq_ignore_ascii_case("https");
    let is_http = parsed_url.scheme().eq_ignore_ascii_case("http");
    if allow_loopback {
        if !is_https && !(is_http && is_loopback_host(host_str)) {
            return Err(XmppError::Protocol(format!(
                "XEP-0363 PUT URL must use https:// (got '{}')",
                parsed_url.scheme()
            )));
        }
        // Even with `allow_loopback == true`, non-loopback private/link-local/metadata IPs are still forbidden.
        if !is_loopback_host(host_str) && is_forbidden_remote_host(host_str) {
            return Err(XmppError::Protocol(format!(
                "XEP-0363 PUT URL targets forbidden private/link-local host '{host_str}'"
            )));
        }
    } else {
        if !is_https {
            return Err(XmppError::Protocol(format!(
                "XEP-0363 PUT URL must use https:// (got '{}')",
                parsed_url.scheme()
            )));
        }
        if is_forbidden_remote_host(host_str) {
            return Err(XmppError::Protocol(format!(
                "XEP-0363 PUT URL targets forbidden loopback/private host '{host_str}'"
            )));
        }
    }
    Ok(parsed_url)
}

/// Validate an HTTP(S) URL, resolve its DNS addresses via `tokio::net::lookup_host`, verify
/// EVERY resolved IP against SSRF rules (preventing DNS rebinding), and return `(url, host, pinned_addr)`.
pub async fn resolve_and_validate_http_url(
    url_str: &str,
    allow_loopback: bool,
) -> Result<(reqwest::Url, String, std::net::SocketAddr)> {
    let parsed_url = validate_upload_put_url(url_str, allow_loopback)?;
    let raw_host = parsed_url
        .host_str()
        .ok_or_else(|| XmppError::Protocol("XEP-0363 PUT URL missing host".into()))?;
    let host = raw_host.trim_matches(['[', ']']).to_owned();
    let port = parsed_url
        .port_or_known_default()
        .ok_or_else(|| XmppError::Protocol("XEP-0363 PUT URL missing known port".into()))?;
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| XmppError::Transport(format!("DNS resolution failed for '{host}': {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(XmppError::Transport(format!(
            "DNS resolution returned no addresses for '{host}'"
        )));
    }
    for addr in &addrs {
        if !is_ip_allowed(addr.ip(), allow_loopback) {
            return Err(XmppError::Protocol(format!(
                "HTTP target '{host}' resolved to forbidden IP address {}",
                addr.ip()
            )));
        }
    }
    Ok((parsed_url, host, addrs[0]))
}

/// Upload raw file bytes to an XEP-0363 HTTP File Upload PUT slot URL (remote HTTPS-only).
pub async fn upload_bytes_put(
    put_url: &str,
    bytes: Vec<u8>,
    content_type: &str,
    extra_headers: &HashMap<String, String>,
) -> Result<()> {
    upload_bytes_put_with_options(put_url, bytes, content_type, extra_headers, false).await
}

/// Upload raw file bytes to an XEP-0363 HTTP File Upload PUT slot URL with explicit loopback policy,
/// DNS-resolved IP pinning (SSRF / DNS-rebinding protection), and optional `SSL_CERT_FILE` PEM root CA support.
pub async fn upload_bytes_put_with_options(
    put_url: &str,
    bytes: Vec<u8>,
    content_type: &str,
    extra_headers: &HashMap<String, String>,
    allow_loopback: bool,
) -> Result<()> {
    let (parsed_url, host, pinned_addr) =
        resolve_and_validate_http_url(put_url, allow_loopback).await?;

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none())
        .resolve(&host, pinned_addr);

    if let Some(cert_file) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
        if let Ok(pem_text) = std::fs::read_to_string(&cert_file) {
            const END_MARKER: &str = "-----END CERTIFICATE-----";
            let mut cursor = pem_text.as_str();
            while let Some(end_idx) = cursor.find(END_MARKER) {
                let block_end = end_idx + END_MARKER.len();
                let block = &cursor[..block_end];
                if let Some(start_idx) = block.find("-----BEGIN CERTIFICATE-----") {
                    if let Ok(cert) =
                        reqwest::Certificate::from_pem(&block.as_bytes()[start_idx..])
                    {
                        builder = builder.add_root_certificate(cert);
                    }
                }
                cursor = &cursor[block_end..];
            }
        }
    }

    let client = builder
        .build()
        .map_err(|e| XmppError::Transport(format!("HTTP client build failed: {e}")))?;

    let mut req = client
        .put(parsed_url)
        .header(reqwest::header::CONTENT_TYPE, content_type);

    for (name, value) in extra_headers {
        // XEP-0363 §5: allowlist strictly Authorization, Cookie, and Expires, and reject CR/LF.
        let allowed = name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("cookie")
            || name.eq_ignore_ascii_case("expires");
        if !allowed {
            tracing::warn!("ignoring disallowed XEP-0363 upload header '{name}'");
            continue;
        }
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            return Err(XmppError::Protocol(
                "XEP-0363 upload header contains illegal CR/LF characters".into(),
            ));
        }
        req = req.header(name.as_str(), value.as_str());
    }

    let resp = req
        .body(bytes)
        .send()
        .await
        .map_err(|e| XmppError::Transport(format!("HTTP PUT upload failed: {e}")))?;

    if !resp.status().is_success() {
        return Err(XmppError::Transport(format!(
            "HTTP PUT upload rejected with status {}",
            resp.status()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod upload_url_tests {
    use super::{resolve_and_validate_http_url, validate_upload_put_url};

    #[test]
    fn remote_upload_rejects_http_credentials_loopback_and_private_ips() {
        assert!(validate_upload_put_url("https://upload.example.com/file.bin", false).is_ok());
        assert!(validate_upload_put_url("http://upload.example.com/file.bin", false).is_err());
        assert!(validate_upload_put_url("https://user:pass@upload.example.com/file.bin", false).is_err());
        assert!(validate_upload_put_url("http://127.0.0.1:8080/put", false).is_err());
        assert!(validate_upload_put_url("https://127.0.0.1:15281/put", false).is_err());
        assert!(validate_upload_put_url("https://localhost/put", false).is_err());
        assert!(validate_upload_put_url("https://localhost./put", false).is_err());
        assert!(validate_upload_put_url("https://sub.localhost./put", false).is_err());
        assert!(validate_upload_put_url("https://0.0.0.0/put", false).is_err());
        assert!(validate_upload_put_url("https://0.1.2.3/put", false).is_err());
        assert!(validate_upload_put_url("https://100.64.0.1/put", false).is_err());
        assert!(validate_upload_put_url("https://169.254.169.254/latest/meta-data", false).is_err());
        assert!(validate_upload_put_url("https://10.0.0.1/put", false).is_err());
        assert!(validate_upload_put_url("https://192.168.1.5/put", false).is_err());
        assert!(validate_upload_put_url("https://[::1]:15281/put", false).is_err());
        assert!(validate_upload_put_url("https://[::10.0.0.1]/put", false).is_err());
        assert!(validate_upload_put_url("https://[64:ff9b::10.0.0.1]/put", false).is_err());

        // Loopback mode allows ONLY loopback (localhost/127.0.0.1/::1), still blocking credentials AND private/metadata IPs!
        assert!(validate_upload_put_url("https://127.0.0.1:15281/put", true).is_ok());
        assert!(validate_upload_put_url("http://127.0.0.1:15280/put", true).is_ok());
        assert!(validate_upload_put_url("http://upload.example.com/put", true).is_err());
        assert!(validate_upload_put_url("https://u:p@127.0.0.1:15281/put", true).is_err());
        assert!(validate_upload_put_url("https://169.254.169.254/latest/meta-data", true).is_err());
        assert!(validate_upload_put_url("https://10.0.0.1/put", true).is_err());
        assert!(validate_upload_put_url("https://192.168.1.5/put", true).is_err());
    }

    #[tokio::test]
    async fn resolve_and_validate_blocks_localhost_when_loopback_disabled() {
        assert!(resolve_and_validate_http_url("https://localhost:15281/put", false)
            .await
            .is_err());
        let ok = resolve_and_validate_http_url("https://127.0.0.1:15281/put", true)
            .await
            .expect("loopback IP allowed when allow_loopback=true");
        assert!(ok.2.ip().is_loopback());
        assert!(resolve_and_validate_http_url("https://169.254.169.254/put", true)
            .await
            .is_err());
    }
}

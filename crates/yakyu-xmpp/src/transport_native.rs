// @scope.file yakyu_xmpp.transport_native
// @hash sha256:d36576d6a41edeee
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// @ref default yakyu_xmpp.trust sha256:3e6bd00ed7f66e06
// Implement native Tokio + rustls XMPP TCP transport with RFC 6120 / XEP-0368 DNS SRV discovery (`_xmpps-client._tcp` Direct TLS and `_xmpp-client._tcp` STARTTLS), system + webpki root certs, and XEP-0363 HTTP PUT upload helper.
// Compiled exclusively on non-wasm32 targets so core protocol crates remain 100% portable to browsers.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tls_trust_policy::{classify, Evidence, Identity, Level, Minimum, Obsolete, Status, HYBRID_GROUPS};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::error::{Result, XmppError};
use crate::transport::{
    ConnectionSecurityReport, TlsAlgorithmInfo, TlsObsoleteWarning, TransportFrame, TransportMode,
    XmlStreamFramer, XmppTransport,
};
use crate::trust::{to_ascii_host, NativeTlsTrustContext, Route, TrustPlan};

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
    /// Optional per-account minimum TLS security level (`0` = no minimum, `1` = TLS 1.2+, `2` = TLS 1.3, `3` = Hybrid PQ TLS 1.3).
    pub min_security_level: u8,
    /// Optional native SPKI certificate-pinning & interactive review context.
    pub trust_context: Option<NativeTlsTrustContext>,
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
            min_security_level: 0,
            trust_context: None,
        }
    }
}

/// Parse a numeric per-account minimum TLS security level (`0..=3`) into [`tls_trust_policy::Minimum`].
pub fn parse_min_security_level(level: u8) -> Result<Minimum> {
    Minimum::from_level(level).ok_or_else(|| {
        XmppError::ConnectionPolicy(
            "Minimum connection level is invalid; choose a supported minimum explicitly".into(),
        )
    })
}

/// Classify a TLS/transport error detail string into a stable `tls-error` class token matching
/// the frontend `transportErrors.ts` classifier (`certificate-untrusted`, `certificate-changed`,
/// `certificate-retry-leaf`, `certificate-expired`, `certificate-name-mismatch`, `certificate`,
/// `timeout`, `refused`, `other`).
pub fn classify_tls_error(error_detail: &str) -> &'static str {
    let lower = error_detail.to_lowercase();
    if lower.contains("certificate") || lower.contains("cert ") {
        if lower.contains(tls_trust_policy::certificate_pin::CHANGED_MARKER) {
            "certificate-changed"
        } else if lower.contains("expired")
            || lower.contains("notvalidyet")
            || lower.contains("not valid yet")
        {
            "certificate-expired"
        } else if lower.contains("notvalidforname") || lower.contains("not valid for") {
            "certificate-name-mismatch"
        } else if lower.contains("unknownissuer")
            || lower.contains("unknown issuer")
            || lower.contains("causedasendentity")
            || lower.contains("self-signed")
            || lower.contains("self signed")
        {
            "certificate-untrusted"
        } else {
            "certificate"
        }
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "timeout"
    } else if lower.contains("refused") || lower.contains("reset") {
        "refused"
    } else {
        "other"
    }
}

fn classify_tls_io_error(error: &std::io::Error, minimum: Minimum) -> &'static str {
    if is_minimum_level_handshake_error(error, minimum) {
        return "minimum-level";
    }
    if let Some(tls_err) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        match tls_err {
            rustls::Error::General(msg)
                if msg
                    .to_lowercase()
                    .contains(tls_trust_policy::certificate_pin::CHANGED_MARKER) =>
            {
                return "certificate-changed";
            }
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired)
            | rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet) => {
                return "certificate-expired";
            }
            rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName)
            | rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForNameContext { .. },
            ) => {
                return "certificate-name-mismatch";
            }
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer) => {
                return "certificate-untrusted";
            }
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))
                if format!("{other:?}").contains("CaUsedAsEndEntity") =>
            {
                return "certificate-untrusted";
            }
            rustls::Error::InvalidCertificate(_) => {
                return "certificate";
            }
            _ => {}
        }
    }
    classify_tls_error(&error.to_string())
}

fn is_fatal_tls_decision_class(class: &str) -> bool {
    matches!(
        class,
        "certificate-changed"
            | "certificate-retry-leaf"
            | "certificate-untrusted"
            | "minimum-level"
    )
}

fn is_minimum_level_handshake_error(error: &std::io::Error, minimum: Minimum) -> bool {
    if minimum == Minimum::None {
        return false;
    }
    let tls_error = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    matches!(
        tls_error,
        Some(rustls::Error::PeerIncompatible(_))
            | Some(rustls::Error::AlertReceived(
                rustls::AlertDescription::HandshakeFailure
                    | rustls::AlertDescription::ProtocolVersion
                    | rustls::AlertDescription::InsufficientSecurity
            ))
    )
}

fn classify_tls_connection(
    connection: &rustls::ClientConnection,
    route: &'static str,
    tls_insecure: bool,
    pinned: bool,
) -> (tls_trust_policy::Classification, ConnectionSecurityReport) {
    let version = connection.protocol_version();
    let group = connection.negotiated_key_exchange_group().map(|g| g.name());
    let suite = connection.negotiated_cipher_suite().map(|s| s.suite());
    let identity = if tls_insecure {
        Identity::Bypassed
    } else if pinned {
        Identity::Pinned
    } else {
        Identity::Verified
    };
    let classification = classify(Evidence {
        encrypted: true,
        identity,
        version: version.map(u16::from),
        group: group.map(u16::from),
        suite: suite.map(u16::from),
    });
    let status = match classification.status {
        Status::Ranked(Level::ClassicalTls12) => "level1",
        Status::Ranked(Level::ClassicalTls13) => "level2",
        Status::Ranked(Level::HybridTls13) => "level3",
        Status::Obsolete => "level0",
        Status::Unknown => "unknown",
        Status::OutsideDefinedLevels => "outside-defined-levels",
        Status::Plaintext => "plaintext",
        Status::IdentityUnverified => "identity-unverified",
    };
    let report = ConnectionSecurityReport {
        status: status.to_owned(),
        route: Some(route.to_owned()),
        identity: Some(match identity {
            Identity::Verified => "verified".to_owned(),
            Identity::Pinned => "pinned".to_owned(),
            Identity::Bypassed => "bypassed".to_owned(),
            Identity::Unknown => "unknown".to_owned(),
        }),
        version: version.map(|v| TlsAlgorithmInfo {
            id: v.into(),
            name: format!("{v:?}"),
        }),
        group: group.map(|g| TlsAlgorithmInfo {
            id: g.into(),
            name: format!("{g:?}"),
        }),
        suite: suite.map(|s| TlsAlgorithmInfo {
            id: s.into(),
            name: format!("{s:?}"),
        }),
        obsolete: classification
            .obsolete
            .iter()
            .map(|warning| match *warning {
                Obsolete::RetiredGroup(id) => TlsObsoleteWarning {
                    id,
                    kind: "group".to_owned(),
                    reason: "retired-draft".to_owned(),
                },
                Obsolete::ProhibitedRc4Suite(id) => TlsObsoleteWarning {
                    id,
                    kind: "suite".to_owned(),
                    reason: "prohibited-rc4".to_owned(),
                },
            })
            .collect(),
    };
    (classification, report)
}

fn build_dns_resolver() -> TokioAsyncResolver {
    match TokioAsyncResolver::tokio_from_system_conf() {
        Ok(resolver) => resolver,
        Err(err) => {
            tracing::warn!(
                "failed to load system DNS resolver config ({err}); falling back to default resolver"
            );
            TokioAsyncResolver::tokio(ResolverConfig::default(), ResolverOpts::default())
        }
    }
}

fn direct_fallback_endpoints(
    domain: &str,
    xmpps_refused: bool,
    xmpp_refused: bool,
) -> Vec<SrvEndpoint> {
    let mut endpoints = Vec::new();
    if !(xmpps_refused && xmpp_refused) {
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

/// Resolve XMPP endpoints for `domain` using XEP-0368 (`_xmpps-client._tcp`) and RFC 6120 (`_xmpp-client._tcp`) SRV records,
/// falling back to `(domain, 5222)` STARTTLS / `(domain, 5223)` Direct TLS when SRV records are absent or DNS lookup fails.
pub async fn resolve_xmpp_endpoints(domain: &str) -> Vec<SrvEndpoint> {
    resolve_xmpp_endpoints_with_timeout(domain, Duration::from_secs(15)).await
}

/// Like [`resolve_xmpp_endpoints`], bounding the SRV DNS lookups by `timeout` and falling back
/// directly to `(domain, 5222/5223)` on timeout or resolver unavailability.
pub async fn resolve_xmpp_endpoints_with_timeout(
    domain: &str,
    timeout: Duration,
) -> Vec<SrvEndpoint> {
    let domain = domain.trim().trim_end_matches('.');
    // Construct a fresh resolver per connect/reconnect so `/etc/resolv.conf` / OS DNS
    // changes (Wi-Fi/VPN/cellular switches) take effect immediately and no resolver pool
    // stays pinned to a shut-down Tokio runtime.
    let resolver = build_dns_resolver();

    let mut endpoints = Vec::new();
    let mut xmpps_refused = false;
    let mut xmpp_refused = false;

    // Query Direct TLS (XEP-0368) and STARTTLS (RFC 6120) SRV records concurrently (1 DNS RTT),
    // bounded by `timeout` so a stalled DNS server cannot hang connection setup indefinitely.
    let xmpps_query = format!("_xmpps-client._tcp.{domain}.");
    let xmpp_query = format!("_xmpp-client._tcp.{domain}.");
    let (xmpps_res, xmpp_res) = match tokio::time::timeout(timeout, async {
        tokio::join!(
            resolver.srv_lookup(xmpps_query),
            resolver.srv_lookup(xmpp_query),
        )
    })
    .await
    {
        Ok(results) => results,
        Err(_) => {
            tracing::warn!(
                "DNS SRV lookup for '{domain}' timed out after {:?}; falling back to direct endpoints",
                timeout
            );
            return direct_fallback_endpoints(domain, false, false);
        }
    };

    // Prefer Direct TLS (XEP-0368) endpoints first.
    if let Ok(lookup) = xmpps_res {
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
    if let Ok(lookup) = xmpp_res {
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

    if endpoints.is_empty() {
        return direct_fallback_endpoints(domain, xmpps_refused, xmpp_refused);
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

static DEFAULT_ROOT_CERTS: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();

fn default_root_certs() -> &'static Arc<rustls::RootCertStore> {
    DEFAULT_ROOT_CERTS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        if !native.errors.is_empty() {
            tracing::warn!(
                "encountered {} error(s) loading OS native root certificates: {:?}",
                native.errors.len(),
                native.errors
            );
        }
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    })
}

/// Pre-load OS native root certificates + bundled Mozilla roots once per process (intended to be
/// called on a background blocking thread at app startup so the first TLS connect pays 0ms).
pub fn prewarm_native_root_certs() {
    let _ = default_root_certs();
}

/// Interleave IPv6 and IPv4 socket addresses per RFC 8305 §5 (Happy Eyeballs v2) and start the next
/// address immediately when EITHER the 250ms stagger timer expires OR an active attempt fails,
/// so an unreachable IPv6 route (`ENETUNREACH`) starts IPv4 in <1ms.
async fn connect_tcp_happy_eyeballs(
    host: &str,
    port: u16,
    connect_timeout: Duration,
) -> std::io::Result<TcpStream> {
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if resolved.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {host}:{port}"),
        ));
    }
    if resolved.len() == 1 {
        return TcpStream::connect(resolved[0]).await;
    }

    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for addr in resolved {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let max_len = v6.len().max(v4.len());
    for idx in 0..max_len {
        if let Some(&a) = v6.get(idx) {
            ordered.push(a);
        }
        if let Some(&a) = v4.get(idx) {
            ordered.push(a);
        }
    }

    const STAGGER: Duration = Duration::from_millis(250);
    let stagger = STAGGER.min(connect_timeout / 2);
    let mut pending = ordered.into_iter();
    let mut join_set = tokio::task::JoinSet::new();
    let mut last_err: Option<std::io::Error> = None;

    if let Some(first) = pending.next() {
        join_set.spawn(async move { TcpStream::connect(first).await });
    }

    while pending.len() > 0 {
        if join_set.is_empty() {
            if let Some(addr) = pending.next() {
                join_set.spawn(async move { TcpStream::connect(addr).await });
            }
            continue;
        }
        tokio::select! {
            res = join_set.join_next() => {
                match res {
                    Some(Ok(Ok(stream))) => {
                        join_set.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(err))) => {
                        last_err = Some(err);
                        if let Some(addr) = pending.next() {
                            join_set.spawn(async move { TcpStream::connect(addr).await });
                        }
                    }
                    Some(Err(_)) => {
                        if let Some(addr) = pending.next() {
                            join_set.spawn(async move { TcpStream::connect(addr).await });
                        }
                    }
                    None => {}
                }
            }
            _ = tokio::time::sleep(stagger) => {
                if let Some(addr) = pending.next() {
                    join_set.spawn(async move { TcpStream::connect(addr).await });
                }
            }
        }
    }

    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(stream)) => {
                join_set.abort_all();
                return Ok(stream);
            }
            Ok(Err(err)) => {
                last_err = Some(err);
            }
            Err(_) => {}
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("all addresses failed for {host}:{port}"),
        )
    }))
}

/// Build a `rustls::ClientConfig` trusting OS native root certs, bundled Mozilla `webpki-roots`, and optional custom DER roots.
pub fn build_tls_config(extra_root_certs_der: &[Vec<u8>]) -> Result<Arc<rustls::ClientConfig>> {
    build_tls_config_with_policy(extra_root_certs_der, false, 0)
}

/// Build a `rustls::ClientConfig` with optional `tls_insecure` override accepting self-signed/untrusted certificates.
pub fn build_tls_config_with_options(
    extra_root_certs_der: &[Vec<u8>],
    tls_insecure: bool,
) -> Result<Arc<rustls::ClientConfig>> {
    build_tls_config_with_policy(extra_root_certs_der, tls_insecure, 0)
}

/// Build a `rustls::ClientConfig` enforcing optional `tls_insecure` and `min_security_level` (`0..=3`) policy.
pub fn build_tls_config_with_policy(
    extra_root_certs_der: &[Vec<u8>],
    tls_insecure: bool,
    min_security_level: u8,
) -> Result<Arc<rustls::ClientConfig>> {
    build_tls_config_for_plan(extra_root_certs_der, tls_insecure, min_security_level, None)
}

fn build_tls_config_for_plan(
    extra_root_certs_der: &[Vec<u8>],
    tls_insecure: bool,
    min_security_level: u8,
    plan: Option<&TrustPlan>,
) -> Result<Arc<rustls::ClientConfig>> {
    let minimum = parse_min_security_level(min_security_level)?;
    if minimum != Minimum::None && tls_insecure {
        return Err(XmppError::ConnectionPolicy(
            "Minimum connection level requires server identity verification".into(),
        ));
    }

    // Prefer the process-wide CryptoProvider when installed (e.g. Tauri's PQC aws-lc-rs provider),
    // falling back to the pure-Rust `ring` provider for standalone native/CLI builds.
    let base_provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        });

    let (provider, builder) = if minimum == Minimum::None {
        let builder = rustls::ClientConfig::builder_with_provider(base_provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| XmppError::Tls(format!("TLS protocol configuration failed: {e}")))?;
        (base_provider, builder)
    } else {
        let mut custom_provider = (*base_provider).clone();
        let versions: Vec<_> = rustls::ALL_VERSIONS
            .iter()
            .copied()
            .filter(|v| minimum.allows_version(v.version.into()))
            .collect();
        custom_provider.cipher_suites.retain(|suite| {
            versions
                .iter()
                .any(|v| minimum.allows_suite(v.version.into(), suite.suite().into()))
        });
        custom_provider.kx_groups.retain(|group| {
            versions
                .iter()
                .any(|v| minimum.allows_group(v.version.into(), group.name().into()))
        });
        custom_provider.kx_groups.sort_by_key(|group| {
            HYBRID_GROUPS
                .iter()
                .position(|id| *id == u16::from(group.name()))
                .unwrap_or(usize::MAX)
        });
        if versions.is_empty()
            || custom_provider.kx_groups.is_empty()
            || custom_provider.cipher_suites.is_empty()
        {
            return Err(XmppError::ConnectionPolicy(
                "Minimum connection level is unsupported by this TLS provider".into(),
            ));
        }
        let provider = Arc::new(custom_provider);
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&versions)
            .map_err(|e| {
                XmppError::ConnectionPolicy(format!(
                    "Minimum connection level cannot be configured: {e}"
                ))
            })?;
        (provider, builder)
    };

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

    if let Some(verifier) = plan.and_then(|p| p.pinned_verifier(provider.clone())) {
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        return Ok(Arc::new(config));
    }

    let roots: Arc<rustls::RootCertStore> = if extra_root_certs_der.is_empty() {
        Arc::clone(default_root_certs())
    } else {
        let mut custom = (**default_root_certs()).clone();
        for der in extra_root_certs_der {
            custom
                .add(CertificateDer::from(der.clone()))
                .map_err(|e| XmppError::Tls(format!("invalid custom root certificate: {e}")))?;
        }
        Arc::new(custom)
    };

    if let Some(plan) = plan {
        if plan.is_active() {
            let inner =
                rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider)
                    .build()
                    .map_err(|e| {
                        XmppError::Tls(format!("TLS WebPKI verifier configuration failed: {e}"))
                    })?;
            let verifier: Arc<dyn ServerCertVerifier> =
                plan.capturing(inner.clone()).unwrap_or(inner);
            let config = builder
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            return Ok(Arc::new(config));
        }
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
    trust_plan: TrustPlan,
    connect_timeout: Duration,
    tls_insecure: bool,
    min_security_level: u8,
    security_report: Option<ConnectionSecurityReport>,
    read_buf: [u8; 8192],
}

impl NativeTcpTransport {
    /// Connect using DNS SRV discovery (or explicit host/port overrides in `config`).
    pub async fn connect(config: &NativeTransportConfig) -> Result<Self> {
        let minimum = parse_min_security_level(config.min_security_level)?;
        if minimum != Minimum::None && config.tls_insecure {
            return Err(XmppError::ConnectionPolicy(
                "Minimum connection level requires server identity verification".into(),
            ));
        }

        // Claim any explicit single-use certificate approval ONCE per connect attempt before
        // dialing so expired, invalid, or wrong-window challenges fail closed immediately.
        let claimed_approval = match (&config.trust_context, config.tls_insecure) {
            (Some(ctx), false) => match ctx.approval_challenge.as_deref() {
                Some(challenge) => Some(
                    ctx.reviews
                        .claim_approval(&ctx.account_jid, &ctx.window_label, challenge)
                        .map_err(XmppError::ConnectionPolicy)?,
                ),
                None => None,
            },
            _ => None,
        };

        let mut endpoints = if let Some(host) = &config.host_override {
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
            let mut eps =
                resolve_xmpp_endpoints_with_timeout(&config.domain, config.connect_timeout).await;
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

        // When retrying with an explicit endpoint-bound approval over auto-discovered SRV records,
        // narrow candidates to the exact approved endpoint if present so another SRV target is not
        // dialed first and rejected before reaching the reviewed endpoint.
        if let Some(ref approval) = claimed_approval {
            if config.host_override.is_none() {
                let matching: Vec<SrvEndpoint> = endpoints
                    .iter()
                    .filter(|ep| {
                        let route = if ep.direct_tls {
                            Route::DirectTls
                        } else {
                            Route::Starttls
                        };
                        approval.names_endpoint(&config.domain, &ep.host, ep.port, route)
                    })
                    .cloned()
                    .collect();
                if !matching.is_empty() {
                    endpoints = matching;
                }
            }
        }

        let mut last_err: Option<XmppError> = None;
        for ep in endpoints {
            let addr_display = format!("{}:{}", ep.host, ep.port);
            let route = if ep.direct_tls {
                Route::DirectTls
            } else {
                Route::Starttls
            };
            let plan = match &config.trust_context {
                Some(ctx) => TrustPlan::for_endpoint(
                    ctx,
                    claimed_approval.as_ref(),
                    &config.domain,
                    &ep.host,
                    ep.port,
                    route,
                    config.tls_insecure,
                )
                .map_err(XmppError::ConnectionPolicy)?,
                None => TrustPlan::disabled(),
            };
            let ep_tls_config = build_tls_config_for_plan(
                &config.extra_root_certs_der,
                config.tls_insecure,
                config.min_security_level,
                Some(&plan),
            )?;

            let tcp = match tokio::time::timeout(
                config.connect_timeout,
                connect_tcp_happy_eyeballs(ep.host.as_str(), ep.port, config.connect_timeout),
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
                let ascii_domain = to_ascii_host(&config.domain).map_err(|e| {
                    XmppError::Tls(format!("invalid SNI domain '{}': {e}", config.domain))
                })?;
                let server_name = ServerName::try_from(ascii_domain).map_err(|e| {
                    XmppError::Tls(format!("invalid SNI domain '{}': {e}", config.domain))
                })?;
                // XEP-0368 §3: advertise ALPN `xmpp-client` on Direct TLS connections.
                let mut direct_cfg = (*ep_tls_config).clone();
                direct_cfg.alpn_protocols = vec![b"xmpp-client".to_vec()];
                let connector = TlsConnector::from(Arc::new(direct_cfg));
                match tokio::time::timeout(
                    config.connect_timeout,
                    connector.connect(server_name, tcp),
                )
                .await
                {
                    Ok(Ok(tls_stream)) => {
                        let (classification, report) = classify_tls_connection(
                            tls_stream.get_ref().1,
                            "direct-tls",
                            config.tls_insecure,
                            plan.pinned(),
                        );
                        if minimum != Minimum::None && !minimum.accepts(classification.status) {
                            return Err(XmppError::ConnectionPolicy(
                                "Connection refused before sign-in: minimum connection level was not met (tls-error: minimum-level)".into(),
                            ));
                        }
                        let leaf = tls_stream
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|certs| certs.first());
                        plan.succeeded(leaf).map_err(XmppError::ConnectionPolicy)?;
                        return Ok(Self {
                            stream: NativeStream::Tls(Box::new(tls_stream)),
                            framer: XmlStreamFramer::new(),
                            tls_config: ep_tls_config,
                            trust_plan: plan,
                            connect_timeout: config.connect_timeout,
                            tls_insecure: config.tls_insecure,
                            min_security_level: config.min_security_level,
                            security_report: Some(report),
                            read_buf: [0u8; 8192],
                        });
                    }
                    Ok(Err(e)) => {
                        let override_class = plan.refused();
                        let class = override_class
                            .unwrap_or_else(|| classify_tls_io_error(&e, minimum));
                        if class == "minimum-level" {
                            return Err(XmppError::ConnectionPolicy(format!(
                                "Direct TLS handshake {addr_display} failed minimum connection level (tls-error: minimum-level): {e}"
                            )));
                        }
                        let err = XmppError::Tls(format!(
                            "Direct TLS handshake {addr_display} (tls-error: {class}): {e}"
                        ));
                        if is_fatal_tls_decision_class(class) {
                            return Err(err);
                        }
                        last_err = Some(err);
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
                    tls_config: ep_tls_config,
                    trust_plan: plan,
                    connect_timeout: config.connect_timeout,
                    tls_insecure: config.tls_insecure,
                    min_security_level: config.min_security_level,
                    security_report: None,
                    read_buf: [0u8; 8192],
                });
            }
        }

        Err(last_err
            .unwrap_or_else(|| XmppError::Transport("no XMPP endpoints reachable".into())))
    }

    /// Wrap an already-connected plaintext `TcpStream` (useful for tests or custom dialers).
    pub fn from_tcp(stream: TcpStream, tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            stream: NativeStream::Plain(stream),
            framer: XmlStreamFramer::new(),
            tls_config,
            trust_plan: TrustPlan::disabled(),
            connect_timeout: Duration::from_secs(15),
            tls_insecure: false,
            min_security_level: 0,
            security_report: None,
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
            Ok(Ok(())) => Ok(()),
            Ok(Err(io_err)) => {
                // Drop the broken/half-written stream so a partial write can never corrupt
                // subsequent XML/TLS framing.
                self.stream = NativeStream::Closed;
                Err(io_err)
            }
            Err(timeout_err) => {
                self.stream = NativeStream::Closed;
                Err(timeout_err)
            }
        }
    }

    async fn next_frame(&mut self) -> Result<Option<TransportFrame>> {
        loop {
            if let Some(frame) = self.framer.try_next_frame()? {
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
        let minimum = parse_min_security_level(self.min_security_level)?;
        if self.trust_plan.is_active()
            && !crate::trust::same_domain(self.trust_plan.domain(), domain)
        {
            return Err(XmppError::ConnectionPolicy(
                "STARTTLS domain does not match the planned XMPP trust domain".into(),
            ));
        }
        let ascii_domain = to_ascii_host(domain)
            .map_err(|e| XmppError::Tls(format!("invalid TLS domain '{domain}': {e}")))?;
        let server_name = ServerName::try_from(ascii_domain)
            .map_err(|e| XmppError::Tls(format!("invalid TLS domain '{domain}': {e}")))?;
        let connector = TlsConnector::from(self.tls_config.clone());
        let tls_stream = tokio::time::timeout(
            self.connect_timeout,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| XmppError::Timeout(format!("STARTTLS handshake to '{domain}' timed out")))?
        .map_err(|e| {
            let override_class = self.trust_plan.refused();
            let class = override_class.unwrap_or_else(|| classify_tls_io_error(&e, minimum));
            if class == "minimum-level" {
                XmppError::ConnectionPolicy(format!(
                    "STARTTLS handshake failed minimum connection level (tls-error: minimum-level): {e}"
                ))
            } else {
                XmppError::Tls(format!(
                    "STARTTLS handshake failed (tls-error: {class}): {e}"
                ))
            }
        })?;
        let (classification, report) = classify_tls_connection(
            tls_stream.get_ref().1,
            "starttls",
            self.tls_insecure,
            self.trust_plan.pinned(),
        );
        if minimum != Minimum::None && !minimum.accepts(classification.status) {
            self.security_report = None;
            return Err(XmppError::ConnectionPolicy(
                "Connection refused before sign-in: minimum connection level was not met (tls-error: minimum-level)".into(),
            ));
        }
        let leaf = tls_stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first());
        self.trust_plan
            .succeeded(leaf)
            .map_err(XmppError::ConnectionPolicy)?;
        self.framer.reset();
        self.security_report = Some(report);
        self.stream = NativeStream::Tls(Box::new(tls_stream));
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
        self.security_report = None;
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

    fn connection_security(&self) -> Option<ConnectionSecurityReport> {
        self.security_report.clone()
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
/// EVERY resolved IP against SSRF rules (preventing DNS rebinding), and return
/// `(url, host, validated_addrs)`.
pub async fn resolve_and_validate_http_url_addrs(
    url_str: &str,
    allow_loopback: bool,
) -> Result<(reqwest::Url, String, Vec<std::net::SocketAddr>)> {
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
    Ok((parsed_url, host, addrs))
}

/// Validate an HTTP(S) URL, resolve its DNS addresses via `tokio::net::lookup_host`, verify
/// EVERY resolved IP against SSRF rules (preventing DNS rebinding), and return `(url, host, pinned_addr)`.
pub async fn resolve_and_validate_http_url(
    url_str: &str,
    allow_loopback: bool,
) -> Result<(reqwest::Url, String, std::net::SocketAddr)> {
    let (parsed_url, host, addrs) =
        resolve_and_validate_http_url_addrs(url_str, allow_loopback).await?;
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
    let (parsed_url, host, pinned_addrs) =
        resolve_and_validate_http_url_addrs(put_url, allow_loopback).await?;

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&host, &pinned_addrs);

    if let Some(cert_file) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
        let pem_res = tokio::task::spawn_blocking(move || std::fs::read_to_string(&cert_file))
            .await
            .ok()
            .and_then(|r| r.ok());
        if let Some(pem_text) = pem_res {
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

    #[test]
    fn resolve_xmpp_endpoints_uses_fresh_resolver_across_independent_runtimes() {
        for _ in 0..2 {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let endpoints = rt.block_on(super::resolve_xmpp_endpoints_with_timeout(
                "example.invalid",
                std::time::Duration::from_millis(50),
            ));
            assert_eq!(endpoints.len(), 2);
            assert_eq!(endpoints[0].host, "example.invalid");
            assert_eq!(endpoints[0].port, 5222);
            assert!(!endpoints[0].direct_tls);
            assert_eq!(endpoints[1].host, "example.invalid");
            assert_eq!(endpoints[1].port, 5223);
            assert!(endpoints[1].direct_tls);
        }
    }
}

#[cfg(test)]
mod tls_policy_tests {
    use super::{build_tls_config_with_policy, parse_min_security_level};
    use crate::error::XmppError;
    use crate::transport::{ConnectionSecurityReport, TlsAlgorithmInfo, TlsObsoleteWarning};
    use tls_trust_policy::Minimum;

    #[test]
    fn min_security_level_parsing_accepts_0_to_3_and_rejects_4_plus() {
        assert_eq!(parse_min_security_level(0).unwrap(), Minimum::None);
        assert_eq!(parse_min_security_level(1).unwrap(), Minimum::Level1);
        assert_eq!(parse_min_security_level(2).unwrap(), Minimum::Level2);
        assert_eq!(parse_min_security_level(3).unwrap(), Minimum::Level3);
        for invalid in [4u8, 5, 42, u8::MAX] {
            let err = parse_min_security_level(invalid).unwrap_err();
            assert!(
                matches!(err, XmppError::ConnectionPolicy(_)),
                "expected ConnectionPolicy for level {invalid}, got {err:?}"
            );
        }
    }

    #[test]
    fn min_security_level_above_zero_rejects_tls_insecure() {
        assert!(build_tls_config_with_policy(&[], true, 0).is_ok());
        for level in [1u8, 2, 3] {
            let err = build_tls_config_with_policy(&[], true, level).unwrap_err();
            assert!(
                matches!(err, XmppError::ConnectionPolicy(ref msg) if msg.contains("identity verification")),
                "expected ConnectionPolicy rejecting tls_insecure for level {level}, got {err:?}"
            );
        }
    }

    #[test]
    fn connection_security_report_json_shape_matches_sdk_contract() {
        let disc = serde_json::to_value(ConnectionSecurityReport::disconnected()).unwrap();
        assert_eq!(disc["status"], "disconnected");
        assert!(disc.get("route").is_none());
        assert!(disc.get("identity").is_none());
        assert!(disc["version"].is_null());
        assert!(disc["group"].is_null());
        assert!(disc["suite"].is_null());
        assert_eq!(disc["obsolete"], serde_json::json!([]));

        let wss = serde_json::to_value(ConnectionSecurityReport::for_websocket(true)).unwrap();
        assert_eq!(
            wss,
            serde_json::json!({
                "status": "unknown",
                "route": "websocket",
                "identity": "browser",
                "version": null,
                "group": null,
                "suite": null,
                "obsolete": []
            })
        );

        let ws = serde_json::to_value(ConnectionSecurityReport::for_websocket(false)).unwrap();
        assert_eq!(
            ws,
            serde_json::json!({
                "status": "plaintext",
                "route": "websocket",
                "identity": "unknown",
                "version": null,
                "group": null,
                "suite": null,
                "obsolete": []
            })
        );

        let measured = ConnectionSecurityReport {
            status: "level3".to_owned(),
            route: Some("direct-tls".to_owned()),
            identity: Some("verified".to_owned()),
            version: Some(TlsAlgorithmInfo {
                id: 0x0304,
                name: "TLSv1_3".to_owned(),
            }),
            group: Some(TlsAlgorithmInfo {
                id: 0x11ec,
                name: "X25519MLKEM768".to_owned(),
            }),
            suite: Some(TlsAlgorithmInfo {
                id: 0x1301,
                name: "TLS13_AES_128_GCM_SHA256".to_owned(),
            }),
            obsolete: vec![TlsObsoleteWarning {
                id: 0x6399,
                kind: "group".to_owned(),
                reason: "retired-draft".to_owned(),
            }],
        };
        let measured_json = serde_json::to_value(&measured).unwrap();
        assert_eq!(
            measured_json,
            serde_json::json!({
                "status": "level3",
                "route": "direct-tls",
                "identity": "verified",
                "version": { "id": 772, "name": "TLSv1_3" },
                "group": { "id": 4588, "name": "X25519MLKEM768" },
                "suite": { "id": 4865, "name": "TLS13_AES_128_GCM_SHA256" },
                "obsolete": [{ "id": 25497, "kind": "group", "reason": "retired-draft" }]
            })
        );
        let roundtrip: ConnectionSecurityReport = serde_json::from_value(measured_json).unwrap();
        assert_eq!(roundtrip, measured);
    }
}

// @scope.file yakyu_xmpp.client
// @hash sha256:4a6f121e9f3b730b
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:4de8c8309a9419ae
// @ref default yakyu_xmpp.sasl sha256:8ddf995c0e0688d5
// @ref default yakyu_xmpp.sm sha256:3b10852f7f41893c
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.stanza.iq sha256:b501f0e2eb86c04d
// @ref default yakyu_xmpp.stanza.mam sha256:b710b2a06cfdcec6
// @ref default yakyu_xmpp.stanza.message sha256:094a1e946b4b13e3
// @ref default yakyu_xmpp.stanza.muc sha256:3e589319cf9021b9
// @ref default yakyu_xmpp.stanza.pep sha256:09facb4ad63a842f
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// @ref.ignore yakyu_xmpp.mock : test-only MockXmppServer used in #[cfg(test)] FAST proof tests
// Drive an asynchronous XMPP client session over any `XmppTransport`: stream negotiation, STARTTLS upgrade, SASL2/FAST and legacy SCRAM/PLAIN authentication, Resource Bind, XEP-0198 Stream Management enable/resume with unacked replay, correlated IQ round-trips, and automatic `<r/>` ack and XEP-0199 ping replies.
// Buffers unrelated stanzas arriving during an IQ wait so no messages, MAM results, or PEP events are ever dropped, and stays fully compatible with both native Tokio and single-threaded WASM executors.

use std::collections::VecDeque;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use minidom::Element;

use crate::error::{Result, StanzaErrorInfo, XmppError};
use crate::ns;
use crate::sasl::{
    build_fast_response, build_plain_response, build_sasl2_authenticate, build_sasl2_response,
    build_sasl_auth_element, build_sasl_response_element, parse_sasl2_capabilities,
    parse_sasl2_reply, parse_sasl_mechanisms, select_best_mechanism, verify_fast_server_proof,
    FastToken, Sasl2AuthenticateOptions, Sasl2Reply, SaslMechanism, ScramClient,
    FAST_MECHANISM_SHA256_NONE,
};
use crate::sm::{SmConfig, SmEvent, SmResumeToken, SmState};
use crate::stanza::iq::{
    build_bind_iq, build_csi_active, build_csi_inactive, build_ping_iq, build_ping_pong_iq,
    is_ping_iq, parse_bind_result, parse_blocking_push, parse_presence, parse_roster_iq,
    BlockingPush, PresenceStanza, RosterItem,
};
use crate::stanza::mam::{parse_mam_result, MamResult};
use crate::stanza::message::{parse_message, ChatMessage};
use crate::stanza::muc::{parse_muc_presence, MucPresence};
use crate::stanza::pep::{parse_pep_event, PepEvent};
use crate::stanza::{
    bare_jid, jid_domain, jid_localpart, next_id, parse_stanza_error, parse_stream_error, IqType,
};
use crate::transport::{
    build_stream_close_xml, build_stream_open_xml, ConnectionSecurityReport, TransportFrame,
    TransportMode, XmppTransport,
};

/// Configuration for an [`XmppClient`] session.
#[derive(Clone)]
pub struct XmppClientConfig {
    /// Bare account JID (e.g. `alice@example.com`).
    pub jid: String,
    /// Account password (may be empty if authenticating purely with a FAST token).
    pub password: String,
    /// Optional preferred XMPP resource name.
    pub resource: Option<String>,
    /// Optional XEP-0484 FAST token for passwordless SASL2 authentication.
    pub fast_token: Option<FastToken>,
    /// Optional XEP-0388 user-agent UUID (required to negotiate SASL2).
    pub user_agent_id: Option<String>,
    /// Client software label advertised in SASL2 `<user-agent>`.
    pub software_name: String,
    /// XEP-0198 Stream Management preferences.
    pub sm_config: SmConfig,
    /// Optional persisted XEP-0198 resume token to attempt stream resumption on connect.
    pub sm_resume_token: Option<SmResumeToken>,
    /// Timeout in milliseconds for correlated IQ requests (enforced on native targets).
    pub iq_timeout_ms: u64,
    /// Overall timeout in milliseconds for the full XMPP connect handshake (stream open,
    /// STARTTLS, SASL/SASL2, resource bind, and SM enable/resume).
    pub handshake_timeout_ms: u64,
    /// Prefer XEP-0388 SASL2 when advertised by the server.
    pub prefer_sasl2: bool,
    /// Explicitly allow cleartext authentication on STARTTLS-capable transports when
    /// the server omits `<starttls/>`. MUST stay `false` in production; only for mock/unit tests.
    pub allow_plaintext_for_tests: bool,
}

impl std::fmt::Debug for XmppClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XmppClientConfig")
            .field("jid", &self.jid)
            .field("password", &"[REDACTED]")
            .field("resource", &self.resource)
            .field(
                "fast_token",
                &self.fast_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_agent_id", &self.user_agent_id)
            .field("software_name", &self.software_name)
            .field("sm_config", &self.sm_config)
            .field("sm_resume_token", &self.sm_resume_token)
            .field("iq_timeout_ms", &self.iq_timeout_ms)
            .field("handshake_timeout_ms", &self.handshake_timeout_ms)
            .field("prefer_sasl2", &self.prefer_sasl2)
            .field("allow_plaintext_for_tests", &self.allow_plaintext_for_tests)
            .finish()
    }
}

impl XmppClientConfig {
    pub fn new(jid: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            jid: jid.into(),
            password: password.into(),
            resource: None,
            fast_token: None,
            user_agent_id: None,
            software_name: "Yakyu".into(),
            sm_config: SmConfig::default(),
            sm_resume_token: None,
            iq_timeout_ms: 15_000,
            handshake_timeout_ms: 20_000,
            prefer_sasl2: true,
            allow_plaintext_for_tests: false,
        }
    }
}

/// High-level events emitted by [`XmppClient`].
#[derive(Debug, Clone)]
pub enum XmppEvent {
    Connected {
        bound_jid: String,
        sm_enabled: bool,
        sm_resume_token: Option<SmResumeToken>,
        fast_token: Option<FastToken>,
    },
    Resumed {
        bound_jid: String,
        sm_resume_token: SmResumeToken,
        replayed: usize,
    },
    Disconnected {
        reason: String,
    },
    Message {
        message: ChatMessage,
        raw: Element,
    },
    Presence {
        presence: PresenceStanza,
        muc: Option<MucPresence>,
        raw: Element,
    },
    Iq {
        id: String,
        iq_type: IqType,
        from: Option<String>,
        raw: Element,
    },
    PepEvent(PepEvent),
    MamResult(MamResult),
    RosterPush {
        id: String,
        items: Vec<RosterItem>,
    },
    BlockingPush {
        id: String,
        push: BlockingPush,
    },
    SmAcked {
        h: u32,
        acked_count: usize,
    },
    /// Raw XML element read by strictly cancel-safe [`XmppClient::poll_next_raw_event`],
    /// awaiting uncancellable SM counting, auto-ack/pong writes, and parsing via
    /// [`XmppClient::dispatch_polled_event`].
    RawElement(Element),
}

/// Zero-cost wrapper making a `Send` `Box<dyn XmppTransport>` `Sync` by permitting
/// exclusive (`&mut self`) access only.
struct SyncTransport(Box<dyn XmppTransport>);

impl SyncTransport {
    fn get_mut(&mut self) -> &mut dyn XmppTransport {
        self.0.as_mut()
    }
}

// SAFETY: `XmppTransport` is `Send` on native targets (`MaybeSend`), and `SyncTransport`
// exposes zero shared (`&self`) methods to read or alias the inner transport.
#[cfg(not(target_arch = "wasm32"))]
unsafe impl Sync for SyncTransport {}

/// Asynchronous XMPP session driver operating over any [`XmppTransport`].
pub struct XmppClient {
    config: XmppClientConfig,
    transport: SyncTransport,
    transport_mode: TransportMode,
    connection_security: Option<ConnectionSecurityReport>,
    sm: SmState,
    bound_jid: Option<String>,
    fast_token: Option<FastToken>,
    buffered_events: VecDeque<XmppEvent>,
    connected: bool,
    csi_supported: bool,
    inbound_frame_count: u64,
}

impl XmppClient {
    pub fn new(config: XmppClientConfig, transport: Box<dyn XmppTransport>) -> Self {
        let sm = SmState::new(config.sm_config.clone());
        let fast_token = config.fast_token.clone();
        let transport_mode = transport.mode();
        let connection_security = transport.connection_security();
        Self {
            config,
            transport: SyncTransport(transport),
            transport_mode,
            connection_security,
            sm,
            bound_jid: None,
            fast_token,
            buffered_events: VecDeque::new(),
            connected: false,
            csi_supported: false,
            inbound_frame_count: 0,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// Monotonic counter incremented every time an inbound [`TransportFrame`] is received
    /// from the server across live polling, IQ round-trips, and stream handshake reads.
    pub fn inbound_frame_count(&self) -> u64 {
        self.inbound_frame_count
    }

    pub fn bound_jid(&self) -> Option<&str> {
        self.bound_jid.as_deref()
    }

    pub fn fast_token(&self) -> Option<&FastToken> {
        self.fast_token.as_ref()
    }

    pub fn sm_state(&self) -> &SmState {
        &self.sm
    }

    pub fn sm_resume_token(&self) -> Option<SmResumeToken> {
        self.sm.resume_token()
    }

    pub fn transport_mode(&self) -> TransportMode {
        self.transport_mode
    }

    pub fn connection_security(&self) -> Option<ConnectionSecurityReport> {
        self.connection_security.clone()
    }

    /// Perform full XMPP connection negotiation: stream open, STARTTLS (if plaintext),
    /// SASL2/FAST or legacy SCRAM/PLAIN authentication, Resource Binding, and XEP-0198 SM resume/enable.
    ///
    /// Bounded end-to-end by `self.config.handshake_timeout_ms` on both native and WASM targets;
    /// on timeout, marks the client disconnected, closes the transport best-effort, and returns
    /// [`XmppError::Timeout`].
    pub async fn connect(&mut self) -> Result<XmppEvent> {
        self.connected = false;
        self.csi_supported = false;
        let timeout_ms = self.config.handshake_timeout_ms;

        #[cfg(not(target_arch = "wasm32"))]
        let outcome = match tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            self.connect_inner(),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(XmppError::Timeout(format!(
                "XMPP handshake timed out after {timeout_ms}ms"
            ))),
        };
        #[cfg(target_arch = "wasm32")]
        let outcome = wasm_iq_timeout(timeout_ms, "xmpp-handshake", self.connect_inner()).await;

        if matches!(outcome, Err(XmppError::Timeout(_))) {
            self.connected = false;
            let _ = self.transport.get_mut().close().await;
        } else if outcome.is_err() {
            self.connected = false;
        }
        outcome
    }

    async fn connect_inner(&mut self) -> Result<XmppEvent> {
        let bare = bare_jid(&self.config.jid).to_owned();
        let domain = jid_domain(&bare).to_owned();
        let username = jid_localpart(&bare)
            .ok_or_else(|| XmppError::InvalidJid(format!("missing localpart in '{}'", self.config.jid)))?
            .to_owned();

        // 1. Initial stream open + features.
        let initial_from = if self.transport.get_mut().supports_starttls() {
            None
        } else {
            Some(bare.as_str())
        };
        let mut features = self
            .open_stream_and_read_features(&domain, initial_from)
            .await?;

        // 2. STARTTLS upgrade if plaintext TCP; fail closed unless explicitly allowed for tests.
        if self.transport.get_mut().supports_starttls() {
            if features.get_child("starttls", ns::TLS).is_some() {
                let starttls = Element::builder("starttls", ns::TLS).build();
                self.transport.get_mut().send_element(&starttls).await?;
                let reply = self.read_required_element("STARTTLS reply").await?;
                if reply.is("proceed", ns::TLS) {
                    self.transport.get_mut().upgrade_tls(&domain).await?;
                    self.connection_security = self.transport.get_mut().connection_security();
                    features = self
                        .open_stream_and_read_features(&domain, Some(&bare))
                        .await?;
                } else {
                    return Err(XmppError::Tls(format!(
                        "server rejected STARTTLS with <{}/>",
                        reply.name()
                    )));
                }
            } else if !self.config.allow_plaintext_for_tests {
                return Err(XmppError::Tls(
                    "server did not advertise STARTTLS; refusing cleartext authentication".into(),
                ));
            }
        }

        // 3. Authentication: SASL2 (if advertised + configured) or legacy RFC 6120 SASL.
        let mut authenticated = false;
        let mut already_bound = false;
        let mut sasl2_supports_sm = false;
        let mut sasl2_attempted_resume = false;
        let mut resumed_event: Option<XmppEvent> = None;

        if self.config.prefer_sasl2 {
            if let (Some(caps), Some(ua_id)) = (
                parse_sasl2_capabilities(&features),
                self.config.user_agent_id.clone(),
            ) {
                let supports_fast = caps
                    .fast_mechanisms
                    .iter()
                    .any(|m| m == FAST_MECHANISM_SHA256_NONE);
                if caps.supports_bind2
                    || (caps.supports_sm && self.config.sm_resume_token.is_some())
                    || supports_fast
                {
                    let outcome = self
                        .authenticate_sasl2(&username, &caps, &ua_id)
                        .await?;
                    authenticated = true;
                    sasl2_supports_sm = caps.supports_sm;
                    sasl2_attempted_resume = outcome.attempted_resume;
                    self.bound_jid = Some(outcome.authzid.clone());
                    self.sm.set_bound_jid(outcome.authzid.clone());
                    already_bound = outcome.bound;

                    if let Some((server_h, resumed_previd)) = outcome.inline_resumed {
                        let resumed_bound_jid = if crate::stanza::jid_resource(&outcome.authzid).is_some() {
                            outcome.authzid
                        } else {
                            self.config
                                .sm_resume_token
                                .as_ref()
                                .and_then(|t| t.bound_jid.clone())
                                .filter(|s| !s.is_empty())
                                .unwrap_or(outcome.authzid)
                        };
                        self.bound_jid = Some(resumed_bound_jid.clone());
                        self.sm.set_bound_jid(resumed_bound_jid.clone());
                        let mut resumed_builder = Element::builder("resumed", ns::SM)
                            .attr(crate::nc("h"), server_h.to_string());
                        if let Some(previd) = resumed_previd {
                            resumed_builder = resumed_builder.attr(crate::nc("previd"), previd);
                        }
                        let resumed_el = resumed_builder.build();
                        if let SmEvent::Resumed { replay, .. } = self.sm.handle_resumed(&resumed_el)? {
                            let replayed = replay.len();
                            for stanza in replay {
                                self.transport.get_mut().send_element(&stanza).await?;
                            }
                            self.csi_supported = features_advertise_csi(&features);
                            self.connected = true;
                            let token = self.sm.resume_token().ok_or_else(|| {
                                XmppError::Protocol("resumed SM session missing token".into())
                            })?;
                            resumed_event = Some(XmppEvent::Resumed {
                                bound_jid: resumed_bound_jid,
                                sm_resume_token: token,
                                replayed,
                            });
                        }
                    } else if sasl2_attempted_resume {
                        // SASL2 inline SM resume failed (expired/unknown previd): clear stale SM state
                        // so we proceed cleanly with Bind 2 or legacy bind + fresh `<enable/>`.
                        self.sm.reset();
                        self.config.sm_resume_token = None;
                    }
                }
            }
        }

        if let Some(ev) = resumed_event {
            return Ok(ev);
        }

        let post_auth_features = if !authenticated {
            self.authenticate_legacy(&username, &features).await?;
            self.open_stream_and_read_features(&domain, Some(&bare))
                .await?
        } else if !already_bound {
            // XEP-0388 SASL2 forbids stream restarts: server sends updated `<stream:features>` directly.
            let el = self
                .read_required_element("post-SASL2 stream:features")
                .await?;
            if el.is("error", ns::STREAM) {
                return Err(parse_stream_error(&el));
            }
            if !el.is("features", ns::STREAM) {
                return Err(XmppError::Protocol(format!(
                    "expected post-SASL2 <stream:features>, got <{}>",
                    el.name()
                )));
            }
            el
        } else {
            features
        };

        self.csi_supported = features_advertise_csi(&post_auth_features);

        let server_supports_sm = post_auth_features.get_child("sm", ns::SM).is_some()
            || (authenticated && sasl2_supports_sm);

        // 4. Attempt XEP-0198 Stream Resumption if we have a persisted resume token
        //    (skipped when SASL2 already attempted inline `<resume/>` and it failed).
        if !already_bound && server_supports_sm && !sasl2_attempted_resume {
            if let Some(token) = self.config.sm_resume_token.clone() {
                let saved_bound_jid = token.bound_jid.clone();
                self.sm.restore_from_token(token);
                let resume_el = self.sm.build_resume()?;
                self.transport.get_mut().send_element(&resume_el).await?;
                let reply = self.read_required_element("SM resume reply").await?;
                if reply.is("resumed", ns::SM) {
                    if let SmEvent::Resumed { replay, .. } = self.sm.handle_resumed(&reply)? {
                        let replayed = replay.len();
                        for stanza in replay {
                            self.transport.get_mut().send_element(&stanza).await?;
                        }
                        let bound = saved_bound_jid
                            .or_else(|| self.sm.bound_jid().map(str::to_owned))
                            .unwrap_or_else(|| bare.clone());
                        self.bound_jid = Some(bound.clone());
                        self.sm.set_bound_jid(bound.clone());
                        self.connected = true;
                        let new_token = self.sm.resume_token().ok_or_else(|| {
                            XmppError::Protocol("resumed SM session missing token".into())
                        })?;
                        return Ok(XmppEvent::Resumed {
                            bound_jid: bound,
                            sm_resume_token: new_token,
                            replayed,
                        });
                    }
                } else if reply.is("failed", ns::SM) {
                    let _ = self.sm.handle_failed(&reply);
                    self.sm.reset();
                } else {
                    return Err(XmppError::Protocol(format!(
                        "unexpected element <{}> during SM resume",
                        reply.name()
                    )));
                }
            }
        }

        // 5. RFC 6120 Resource Binding (unless SASL2 Bind 2 already bound a resource).
        if !already_bound {
            let bind_id = next_id("bind");
            let bind_iq = build_bind_iq(self.config.resource.as_deref(), Some(&bind_id));
            self.transport.get_mut().send_element(&bind_iq).await?;
            let reply = self.wait_for_iq_raw(&bind_id).await?;
            let bound = parse_bind_result(&reply)?;
            self.bound_jid = Some(bound.clone());
            self.sm.set_bound_jid(bound);

            // Legacy RFC 3921 <session> establishment if required (no <optional/> child).
            if let Some(sess) = post_auth_features.get_child("session", ns::SESSION) {
                if sess.get_child("optional", ns::SESSION).is_none() {
                    let sess_id = next_id("sess");
                    let sess_iq = Element::builder("iq", ns::JABBER_CLIENT)
                        .attr(crate::nc("type"), "set")
                        .attr(crate::nc("id"), sess_id.as_str())
                        .append(Element::builder("session", ns::SESSION).build())
                        .build();
                    self.transport.get_mut().send_element(&sess_iq).await?;
                    let _ = self.wait_for_iq_raw(&sess_id).await?;
                }
            }
        }

        // 6. XEP-0198 Stream Management Enable (bounded by handshake_timeout_ms and a 4096-frame
        //    interleaved stanza ceiling, buffering interleaved stanzas).
        if server_supports_sm && !self.sm.is_enabled() {
            const MAX_SM_ENABLE_INTERLEAVED_FRAMES: usize = 4096;
            let enable = self.sm.build_enable();
            self.transport.get_mut().send_element(&enable).await?;
            let mut sm_negotiated = false;
            for _ in 0..MAX_SM_ENABLE_INTERLEAVED_FRAMES {
                let reply = self.read_required_element("SM enable reply").await?;
                if reply.is("enabled", ns::SM) {
                    let _ = self.sm.handle_enabled(&reply)?;
                    sm_negotiated = true;
                    break;
                } else if reply.is("failed", ns::SM) {
                    let _ = self.sm.handle_failed(&reply);
                    sm_negotiated = true;
                    break;
                } else if let Some(ev) = self.dispatch_incoming_element(reply).await? {
                    self.buffered_events.push_back(ev);
                }
            }
            if !sm_negotiated {
                return Err(XmppError::Protocol(format!(
                    "exceeded {MAX_SM_ENABLE_INTERLEAVED_FRAMES} interleaved frames waiting for SM <enabled/> or <failed/>"
                )));
            }
        }

        self.connected = true;
        Ok(XmppEvent::Connected {
            bound_jid: self.bound_jid.clone().unwrap_or(bare),
            sm_enabled: self.sm.is_enabled(),
            sm_resume_token: self.sm.resume_token(),
            fast_token: self.fast_token.clone(),
        })
    }

    /// Send an XMPP stanza (`<message>`, `<presence>`, `<iq>`), tracking it in XEP-0198 SM if active.
    pub async fn send_stanza(&mut self, stanza: Element) -> Result<()> {
        let should_req_ack = if SmState::is_stanza(&stanza) {
            self.sm.on_outbound_stanza(stanza.clone())
        } else {
            false
        };
        if let Err(err) = self.transport.get_mut().send_element(&stanza).await {
            self.connected = false;
            return Err(err);
        }
        if should_req_ack {
            if let Err(err) = self
                .transport
                .get_mut()
                .send_element(&SmState::build_request_ack())
                .await
            {
                self.connected = false;
                return Err(err);
            }
        }
        Ok(())
    }

    /// Send an IQ stanza and await its correlated `<iq type='result'|'error'>` reply.
    /// Any unrelated events arriving in the meantime are processed and buffered for `next_event()`.
    pub async fn send_iq(&mut self, iq: Element) -> Result<Element> {
        self.send_iq_with_timeout(iq, self.config.iq_timeout_ms).await
    }

    /// Send an IQ stanza and await its correlated reply with an explicit cancel-safe timeout
    /// (in milliseconds). `send_stanza` and post-read SM/event dispatch always run uncancellably
    /// so timeouts can never corrupt TLS framing or XEP-0198 `inbound_h`.
    pub async fn send_iq_with_timeout(&mut self, iq: Element, timeout_ms: u64) -> Result<Element> {
        let iq_id = iq
            .attr("id")
            .filter(|s| !s.is_empty())
            .ok_or_else(|| XmppError::InvalidInput("IQ stanza must carry an 'id' attribute".into()))?
            .to_owned();
        let expected_to = iq
            .attr("to")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        self.send_stanza(iq).await?;
        self.await_iq_response_with_timeout(&iq_id, expected_to.as_deref(), timeout_ms)
            .await
    }

    /// Pipeline multiple IQ stanzas back-to-back over the XMPP stream and await all correlated
    /// replies within one shared cancel-safe timeout window (`timeout_ms`).
    ///
    /// Returns one `Result<Element>` per input IQ in the same order as `iqs`. Individual IQs
    /// that receive stanza errors or do not reply before `timeout_ms` yield `Err(...)` in their
    /// respective slot without aborting sibling replies; fatal stream disconnects return `Err(...)`.
    pub async fn send_iqs_pipelined(
        &mut self,
        iqs: Vec<Element>,
        timeout_ms: Option<u64>,
    ) -> Result<Vec<Result<Element>>> {
        if iqs.is_empty() {
            return Ok(Vec::new());
        }
        let mut pending: std::collections::HashMap<String, (usize, Option<String>)> =
            std::collections::HashMap::with_capacity(iqs.len());
        let mut ids: Vec<String> = Vec::with_capacity(iqs.len());
        for (idx, iq) in iqs.iter().enumerate() {
            let iq_id = iq
                .attr("id")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    XmppError::InvalidInput("IQ stanza must carry an 'id' attribute".into())
                })?
                .to_owned();
            let expected_to = iq
                .attr("to")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            if pending.insert(iq_id.clone(), (idx, expected_to)).is_some() {
                return Err(XmppError::InvalidInput(format!(
                    "duplicate IQ id '{iq_id}' in pipelined batch"
                )));
            }
            ids.push(iq_id);
        }

        // Send every IQ uncancellably before awaiting replies.
        for iq in iqs {
            self.send_stanza(iq).await?;
        }

        let total_timeout_ms = timeout_ms.unwrap_or(self.config.iq_timeout_ms);
        let mut results: Vec<Option<Result<Element>>> = (0..ids.len()).map(|_| None).collect();

        #[cfg(not(target_arch = "wasm32"))]
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_millis(total_timeout_ms);
        #[cfg(target_arch = "wasm32")]
        let wasm_deadline = WasmDeadline::new(total_timeout_ms);

        while !pending.is_empty() {
            let frame_opt = {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    match tokio::time::timeout_at(deadline, self.next_transport_frame()).await {
                        Ok(res) => res,
                        Err(_) => break,
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    if wasm_deadline.is_expired() {
                        break;
                    }
                    match wasm_deadline
                        .race("pipelined-iqs", self.next_transport_frame())
                        .await
                    {
                        Ok(f) => Ok(f),
                        Err(XmppError::Timeout(_)) => break,
                        Err(err) => Err(err),
                    }
                }
            };

            let frame = match frame_opt {
                Ok(frame) => frame,
                Err(err) => {
                    if is_fatal_stream_error(&err) {
                        self.connected = false;
                    }
                    return Err(err);
                }
            };

            match frame {
                None | Some(TransportFrame::StreamClose) => {
                    self.connected = false;
                    return Err(XmppError::Disconnected(
                        "stream closed while awaiting pipelined IQ replies".into(),
                    ));
                }
                Some(TransportFrame::StreamOpen(_)) => continue,
                Some(TransportFrame::Element(el)) => {
                    if el.is("error", ns::STREAM) {
                        self.connected = false;
                        return Err(parse_stream_error(&el));
                    }
                    if SmState::is_stanza(&el) {
                        self.sm.on_inbound_stanza();
                    }
                    if el.name() == "iq" {
                        if let Some(id) = el.attr("id") {
                            if let Some((slot, expected_to)) = pending.get(id).cloned() {
                                if matches!(el.attr("type"), Some("result" | "error")) {
                                    if !self.iq_reply_from_matches(
                                        expected_to.as_deref(),
                                        el.attr("from"),
                                    ) {
                                        tracing::warn!(
                                            "ignoring spoofed IQ reply for id='{id}' from={:?} (expected to={:?})",
                                            el.attr("from"),
                                            expected_to
                                        );
                                        continue;
                                    }
                                    match el.attr("type") {
                                        Some("result") => {
                                            pending.remove(id);
                                            results[slot] = Some(Ok(el));
                                            continue;
                                        }
                                        Some("error") => {
                                            pending.remove(id);
                                            let info =
                                                parse_stanza_error(&el).unwrap_or(StanzaErrorInfo {
                                                    error_type: "cancel".into(),
                                                    condition: "undefined-condition".into(),
                                                    text: None,
                                                });
                                            results[slot] = Some(Err(XmppError::StanzaError(info)));
                                            continue;
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    match self.dispatch_already_counted_element(el).await {
                        Ok(Some(ev)) => self.buffered_events.push_back(ev),
                        Ok(None) => {}
                        Err(err) => {
                            if is_fatal_stream_error(&err) {
                                self.connected = false;
                            }
                            return Err(err);
                        }
                    }
                }
            }
        }

        Ok(results
            .into_iter()
            .enumerate()
            .map(|(idx, slot)| {
                slot.unwrap_or_else(|| {
                    Err(XmppError::Timeout(format!("IQ '{}' timed out", ids[idx])))
                })
            })
            .collect())
    }

    /// Returns `true` if unrelated [`XmppEvent`]s arrived during an IQ wait or handshake
    /// and are buffered waiting to be drained.
    pub fn has_buffered_events(&self) -> bool {
        !self.buffered_events.is_empty()
    }

    /// Pop an already-buffered [`XmppEvent`] received while awaiting an IQ response or handshake,
    /// without blocking on the underlying transport.
    pub fn pop_buffered_event(&mut self) -> Option<XmppEvent> {
        self.buffered_events.pop_front()
    }

    /// Strictly cancel-safe read of the next buffered [`XmppEvent`] or raw XML element.
    ///
    /// Performs ZERO XEP-0198 counter mutations and ZERO outbound transport writes, making it
    /// safe to cancel inside `tokio::select!` / `futures::select!`. Callers MUST pass any
    /// returned event to [`Self::dispatch_polled_event`] outside `select!`.
    pub async fn poll_next_raw_event(&mut self) -> Result<Option<XmppEvent>> {
        loop {
            if let Some(ev) = self.buffered_events.pop_front() {
                return Ok(Some(ev));
            }
            let frame = match self.next_transport_frame().await {
                Ok(frame) => frame,
                Err(err) => {
                    if is_fatal_stream_error(&err) {
                        self.connected = false;
                    }
                    return Err(err);
                }
            };
            match frame {
                None => {
                    self.connected = false;
                    return Ok(None);
                }
                Some(TransportFrame::StreamClose) => {
                    self.connected = false;
                    return Ok(Some(XmppEvent::Disconnected {
                        reason: "server closed stream".into(),
                    }));
                }
                Some(TransportFrame::StreamOpen(_)) => continue,
                Some(TransportFrame::Element(el)) => return Ok(Some(XmppEvent::RawElement(el))),
            }
        }
    }

    /// Uncancellably count, auto-reply (SM `<a/>`, XEP-0199 pong, push acks), and parse an
    /// event returned by [`Self::poll_next_raw_event`].
    pub async fn dispatch_polled_event(&mut self, event: XmppEvent) -> Result<Option<XmppEvent>> {
        match event {
            XmppEvent::RawElement(el) => match self.dispatch_incoming_element(el).await {
                Ok(ev) => Ok(ev),
                Err(err) => {
                    if is_fatal_stream_error(&err) {
                        self.connected = false;
                    }
                    Err(err)
                }
            },
            other => Ok(Some(other)),
        }
    }

    /// Receive the next [`XmppEvent`], automatically handling SM `<r/>` acks, XEP-0199 pings, and push acks.
    pub async fn next_event(&mut self) -> Result<Option<XmppEvent>> {
        loop {
            let Some(raw_ev) = self.poll_next_raw_event().await? else {
                return Ok(None);
            };
            if let Some(ev) = self.dispatch_polled_event(raw_ev).await? {
                return Ok(Some(ev));
            }
        }
    }

    /// Send an explicit XEP-0198 `<r/>` ack request.
    pub async fn request_sm_ack(&mut self) -> Result<()> {
        if self.sm.is_enabled() {
            if let Err(err) = self
                .transport
                .get_mut()
                .send_element(&SmState::build_request_ack())
                .await
            {
                self.connected = false;
                return Err(err);
            }
        }
        Ok(())
    }

    /// Send an XEP-0199 server ping IQ and wait for the pong result.
    pub async fn ping(&mut self) -> Result<()> {
        let domain = jid_domain(&self.config.jid).to_owned();
        let iq = build_ping_iq(Some(&domain), None);
        let _ = self.send_iq(iq).await?;
        Ok(())
    }

    /// Send an XEP-0352 Client State Indication `<active/>` or `<inactive/>` nonza
    /// when the server advertised `<csi xmlns='urn:xmpp:csi:0'/>` in `<stream:features>`.
    /// Per XEP-0352 §4.1, silently no-ops when the server did not advertise CSI support.
    pub async fn set_csi(&mut self, active: bool) -> Result<()> {
        if !self.csi_supported {
            return Ok(());
        }
        let el = if active {
            build_csi_active()
        } else {
            build_csi_inactive()
        };
        if let Err(err) = self.transport.get_mut().send_element(&el).await {
            self.connected = false;
            return Err(err);
        }
        Ok(())
    }

    /// Gracefully close the XMPP stream and underlying transport.
    pub async fn disconnect(&mut self) -> Result<()> {
        self.connected = false;
        let _ = self
            .transport
            .get_mut()
            .send_raw(build_stream_close_xml(self.transport_mode))
            .await;
        self.transport.get_mut().close().await
    }

    /// Perform an XEP-0484 §6 server-side FAST token invalidation over this client's transport.
    ///
    /// Opens a short-lived XMPP stream (upgrading via STARTTLS when required), authenticates with
    /// the stored FAST token carrying `<fast xmlns='urn:xmpp:fast:0' invalidate='true'/>` without
    /// requesting a replacement token, and closes the stream immediately after the server reply or
    /// timeout (`timeout_ms`).
    pub async fn invalidate_fast_token(&mut self, timeout_ms: u64) -> Result<()> {
        let bare = bare_jid(&self.config.jid).to_owned();
        let domain = jid_domain(&bare).to_owned();
        let username = jid_localpart(&bare)
            .filter(|u| !u.is_empty())
            .ok_or_else(|| {
                XmppError::InvalidJid(format!("missing localpart in '{}'", self.config.jid))
            })?
            .to_lowercase();
        let token = self
            .fast_token
            .clone()
            .filter(|t| !t.token.is_empty())
            .ok_or_else(|| XmppError::Auth("no FAST token configured for invalidation".into()))?;
        let ua_id = self
            .config
            .user_agent_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                XmppError::Auth("missing user-agent id for XEP-0484 FAST invalidation".into())
            })?;

        #[cfg(not(target_arch = "wasm32"))]
        let outcome = match tokio::time::timeout(
            std::time::Duration::from_millis(timeout_ms),
            self.invalidate_fast_token_inner(&bare, &domain, &username, &token, &ua_id),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(XmppError::Timeout(format!(
                "XEP-0484 FAST invalidation timed out after {timeout_ms}ms"
            ))),
        };
        #[cfg(target_arch = "wasm32")]
        let outcome = wasm_iq_timeout(
            timeout_ms,
            "fast-invalidation",
            self.invalidate_fast_token_inner(&bare, &domain, &username, &token, &ua_id),
        )
        .await;

        let _ = self.disconnect().await;
        outcome
    }

    async fn invalidate_fast_token_inner(
        &mut self,
        bare: &str,
        domain: &str,
        username: &str,
        token: &FastToken,
        ua_id: &str,
    ) -> Result<()> {
        let initial_from = if self.transport.get_mut().supports_starttls() {
            None
        } else {
            Some(bare)
        };
        let mut features = self
            .open_stream_and_read_features(domain, initial_from)
            .await?;

        if self.transport.get_mut().supports_starttls() {
            if features.get_child("starttls", ns::TLS).is_some() {
                let starttls = Element::builder("starttls", ns::TLS).build();
                self.transport.get_mut().send_element(&starttls).await?;
                let reply = self.read_required_element("STARTTLS reply").await?;
                if reply.is("proceed", ns::TLS) {
                    self.transport.get_mut().upgrade_tls(domain).await?;
                    features = self
                        .open_stream_and_read_features(domain, Some(bare))
                        .await?;
                } else {
                    return Err(XmppError::Tls(format!(
                        "server rejected STARTTLS with <{}/>",
                        reply.name()
                    )));
                }
            } else if !self.config.allow_plaintext_for_tests {
                return Err(XmppError::Tls(
                    "server did not advertise STARTTLS; refusing cleartext FAST invalidation".into(),
                ));
            }
        }

        let caps = parse_sasl2_capabilities(&features)
            .ok_or_else(|| XmppError::Auth("server does not advertise SASL2".into()))?;
        if !caps
            .fast_mechanisms
            .iter()
            .any(|m| m == FAST_MECHANISM_SHA256_NONE)
        {
            return Err(XmppError::Auth(
                "server does not advertise XEP-0484 HT-SHA-256-NONE".into(),
            ));
        }

        let opts = Sasl2AuthenticateOptions {
            mechanism: FAST_MECHANISM_SHA256_NONE.into(),
            initial_response: build_fast_response(username, &token.token),
            user_agent_id: Some(ua_id.to_owned()),
            software: Some(self.config.software_name.clone()),
            device: None,
            bind_tag: None,
            use_fast: true,
            invalidate_fast: true,
            request_fast_token: false,
            resume_sm: None,
        };
        self.transport
            .get_mut()
            .send_element(&build_sasl2_authenticate(&opts))
            .await?;

        let reply_el = self
            .read_required_element("SASL2 FAST invalidation reply")
            .await?;
        match parse_sasl2_reply(&reply_el)? {
            Sasl2Reply::Success {
                additional_data, ..
            } => {
                verify_fast_server_proof(&token.token, additional_data.as_deref())?;
                self.fast_token = None;
                Ok(())
            }
            Sasl2Reply::Failure { condition, .. } => Err(XmppError::AuthRefused(condition)),
            Sasl2Reply::Challenge(_) => Err(XmppError::Auth(
                "unexpected challenge in FAST invalidation".into(),
            )),
        }
    }

    // --- Internal Helpers ---

    async fn open_stream_and_read_features(
        &mut self,
        domain: &str,
        from: Option<&str>,
    ) -> Result<Element> {
        let open_xml = build_stream_open_xml(self.transport_mode, domain, from);
        self.transport.get_mut().send_raw(&open_xml).await?;

        // Expect StreamOpen
        match self.next_transport_frame().await? {
            Some(TransportFrame::StreamOpen(_)) => {}
            Some(TransportFrame::StreamClose) | None => {
                return Err(XmppError::Disconnected(
                    "stream closed before server stream open".into(),
                ));
            }
            Some(TransportFrame::Element(el)) if el.is("error", ns::STREAM) => {
                return Err(parse_stream_error(&el));
            }
            Some(TransportFrame::Element(el)) => {
                return Err(XmppError::Protocol(format!(
                    "expected stream open, got <{}>",
                    el.name()
                )));
            }
        }

        // Expect <stream:features>
        let features = self.read_required_element("stream:features").await?;
        if features.is("features", ns::STREAM) {
            Ok(features)
        } else if features.is("error", ns::STREAM) {
            Err(parse_stream_error(&features))
        } else {
            Err(XmppError::Protocol(format!(
                "expected <stream:features>, got <{}>",
                features.name()
            )))
        }
    }

    async fn next_transport_frame(&mut self) -> Result<Option<TransportFrame>> {
        let frame = self.transport.get_mut().next_frame().await?;
        if frame.is_some() {
            self.inbound_frame_count = self.inbound_frame_count.saturating_add(1);
        }
        Ok(frame)
    }

    async fn read_required_element(&mut self, context: &str) -> Result<Element> {
        match self.next_transport_frame().await? {
            Some(TransportFrame::Element(el)) => {
                if el.is("error", ns::STREAM) {
                    return Err(parse_stream_error(&el));
                }
                Ok(el)
            }
            Some(TransportFrame::StreamClose) | None => Err(XmppError::Disconnected(format!(
                "stream closed while waiting for {context}"
            ))),
            Some(TransportFrame::StreamOpen(_)) => Err(XmppError::Protocol(format!(
                "unexpected stream open while waiting for {context}"
            ))),
        }
    }

    async fn authenticate_legacy(&mut self, username: &str, features: &Element) -> Result<()> {
        let advertised = parse_sasl_mechanisms(features);
        let mech = select_best_mechanism(&advertised).ok_or_else(|| {
            XmppError::Auth(format!(
                "no mutually supported SASL mechanism (server offered: {advertised:?})"
            ))
        })?;

        match mech {
            SaslMechanism::Plain => {
                let resp = build_plain_response(username, &self.config.password);
                let auth = build_sasl_auth_element("PLAIN", Some(&resp));
                self.transport.get_mut().send_element(&auth).await?;
                let reply = self.read_required_element("SASL PLAIN reply").await?;
                if reply.is("success", ns::SASL) {
                    Ok(())
                } else if reply.is("failure", ns::SASL) {
                    Err(XmppError::AuthRefused(extract_sasl_failure(&reply)))
                } else {
                    Err(XmppError::Auth(format!(
                        "unexpected SASL reply <{}>",
                        reply.name()
                    )))
                }
            }
            SaslMechanism::Scram(scram_mech) => {
                let scram = ScramClient::new(scram_mech, username, &self.config.password);
                let first = scram.client_first_message();
                let auth = build_sasl_auth_element(scram_mech.as_str(), Some(first.as_bytes()));
                self.transport.get_mut().send_element(&auth).await?;

                let challenge_el = self.read_required_element("SASL SCRAM challenge").await?;
                if challenge_el.is("failure", ns::SASL) {
                    return Err(XmppError::AuthRefused(extract_sasl_failure(&challenge_el)));
                }
                if !challenge_el.is("challenge", ns::SASL) {
                    return Err(XmppError::Auth(format!(
                        "expected SASL <challenge>, got <{}>",
                        challenge_el.name()
                    )));
                }
                let challenge_bytes = B64
                    .decode(challenge_el.text().trim())
                    .map_err(|e| XmppError::Auth(format!("invalid SCRAM challenge base64: {e}")))?;
                let server_first = String::from_utf8(challenge_bytes)
                    .map_err(|e| XmppError::Auth(format!("non-UTF8 SCRAM server-first: {e}")))?;

                let (scram, client_final) = run_scram_server_first(scram, server_first).await?;
                let resp_el = build_sasl_response_element(client_final.as_bytes());
                self.transport.get_mut().send_element(&resp_el).await?;

                let verdict = self.read_required_element("SASL SCRAM verdict").await?;
                if verdict.is("failure", ns::SASL) {
                    return Err(XmppError::AuthRefused(extract_sasl_failure(&verdict)));
                }
                if !verdict.is("success", ns::SASL) {
                    return Err(XmppError::Auth(format!(
                        "expected SASL <success>, got <{}>",
                        verdict.name()
                    )));
                }
                let final_b64 = verdict.text();
                let final_b64 = final_b64.trim();
                if final_b64.is_empty() {
                    return Err(XmppError::Auth(
                        "SCRAM <success/> missing required server signature".into(),
                    ));
                }
                let final_bytes = B64.decode(final_b64).map_err(|e| {
                    XmppError::Auth(format!("invalid SCRAM success base64: {e}"))
                })?;
                let server_final = String::from_utf8(final_bytes)
                    .map_err(|e| XmppError::Auth(format!("non-UTF8 SCRAM server-final: {e}")))?;
                scram.verify_server_final(&server_final)?;
                Ok(())
            }
        }
    }

    async fn authenticate_sasl2(
        &mut self,
        username: &str,
        caps: &crate::sasl::Sasl2Capabilities,
        ua_id: &str,
    ) -> Result<Sasl2AuthOutcome> {
        let supports_fast = caps
            .fast_mechanisms
            .iter()
            .any(|m| m == FAST_MECHANISM_SHA256_NONE);

        let resume_pair = if caps.supports_sm {
            self.config.sm_resume_token.as_ref().map(|t| {
                self.sm.restore_from_token(t.clone());
                (t.resume_id.clone(), t.inbound_h)
            })
        } else {
            None
        };
        let attempted_resume = resume_pair.is_some();
        let bind_tag = if caps.supports_bind2 {
            self.config.resource.clone().or_else(|| Some("yakyu".into()))
        } else {
            None
        };

        // Try FAST token first if available.
        if supports_fast {
            if let Some(tok) = self.fast_token.clone() {
                let opts = Sasl2AuthenticateOptions {
                    mechanism: FAST_MECHANISM_SHA256_NONE.into(),
                    initial_response: build_fast_response(username, &tok.token),
                    user_agent_id: Some(ua_id.to_owned()),
                    software: Some(self.config.software_name.clone()),
                    device: None,
                    bind_tag: bind_tag.clone(),
                    use_fast: true,
                    invalidate_fast: false,
                    request_fast_token: true,
                    resume_sm: resume_pair.clone(),
                };
                self.transport.get_mut()
                    .send_element(&build_sasl2_authenticate(&opts))
                    .await?;
                let reply_el = self.read_required_element("SASL2 FAST reply").await?;
                match parse_sasl2_reply(&reply_el)? {
                    Sasl2Reply::Success {
                        authorization_identifier,
                        additional_data,
                        fast_token,
                        bound,
                        resumed_h,
                        resumed_previd,
                    } => {
                        if let Err(err) =
                            verify_fast_server_proof(&tok.token, additional_data.as_deref())
                        {
                            self.fast_token = None;
                            return Err(err);
                        }
                        if let Some(rotated) = fast_token {
                            self.fast_token = Some(rotated);
                        }
                        return Ok(Sasl2AuthOutcome {
                            authzid: authorization_identifier,
                            bound,
                            inline_resumed: resumed_h.map(|h| (h, resumed_previd)),
                            attempted_resume,
                        });
                    }
                    Sasl2Reply::Failure { condition, .. } => {
                        let is_transient = condition == "temporary-auth-failure"
                            || condition == "system-shutdown";
                        if !is_transient {
                            self.fast_token = None;
                        }
                        if self.config.password.is_empty() {
                            return Err(XmppError::AuthRefused(condition));
                        }
                        // Fall back to password below.
                    }
                    Sasl2Reply::Challenge(_) => {
                        return Err(XmppError::Auth("unexpected challenge in FAST".into()));
                    }
                }
            }
        }

        // Password-based SASL2 (SCRAM or PLAIN).
        let mech = select_best_mechanism(&caps.mechanisms)
            .ok_or_else(|| XmppError::Auth("no mutually supported SASL2 mechanism".into()))?;

        match mech {
            SaslMechanism::Plain => {
                let opts = Sasl2AuthenticateOptions {
                    mechanism: "PLAIN".into(),
                    initial_response: build_plain_response(username, &self.config.password),
                    user_agent_id: Some(ua_id.to_owned()),
                    software: Some(self.config.software_name.clone()),
                    device: None,
                    bind_tag,
                    use_fast: false,
                    invalidate_fast: false,
                    request_fast_token: supports_fast,
                    resume_sm: resume_pair,
                };
                self.transport.get_mut()
                    .send_element(&build_sasl2_authenticate(&opts))
                    .await?;
                let reply_el = self.read_required_element("SASL2 PLAIN reply").await?;
                match parse_sasl2_reply(&reply_el)? {
                    Sasl2Reply::Success {
                        authorization_identifier,
                        fast_token,
                        bound,
                        resumed_h,
                        resumed_previd,
                        ..
                    } => {
                        if let Some(t) = fast_token {
                            self.fast_token = Some(t);
                        }
                        Ok(Sasl2AuthOutcome {
                            authzid: authorization_identifier,
                            bound,
                            inline_resumed: resumed_h.map(|h| (h, resumed_previd)),
                            attempted_resume,
                        })
                    }
                    Sasl2Reply::Failure { condition, .. } => Err(XmppError::AuthRefused(condition)),
                    Sasl2Reply::Challenge(_) => {
                        Err(XmppError::Auth("unexpected challenge in SASL2 PLAIN".into()))
                    }
                }
            }
            SaslMechanism::Scram(scram_mech) => {
                let scram = ScramClient::new(scram_mech, username, &self.config.password);
                let opts = Sasl2AuthenticateOptions {
                    mechanism: scram_mech.as_str().into(),
                    initial_response: scram.client_first_message().into_bytes(),
                    user_agent_id: Some(ua_id.to_owned()),
                    software: Some(self.config.software_name.clone()),
                    device: None,
                    bind_tag,
                    use_fast: false,
                    invalidate_fast: false,
                    request_fast_token: supports_fast,
                    resume_sm: resume_pair,
                };
                self.transport.get_mut()
                    .send_element(&build_sasl2_authenticate(&opts))
                    .await?;

                let ch_el = self.read_required_element("SASL2 SCRAM challenge").await?;
                let challenge = match parse_sasl2_reply(&ch_el)? {
                    Sasl2Reply::Challenge(b) => String::from_utf8(b)
                        .map_err(|e| XmppError::Auth(format!("non-UTF8 SASL2 challenge: {e}")))?,
                    Sasl2Reply::Failure { condition, .. } => {
                        return Err(XmppError::AuthRefused(condition))
                    }
                    Sasl2Reply::Success { .. } => {
                        return Err(XmppError::Auth("premature SASL2 SCRAM success".into()))
                    }
                };
                let (scram, client_final) = run_scram_server_first(scram, challenge).await?;
                self.transport.get_mut()
                    .send_element(&build_sasl2_response(client_final.as_bytes()))
                    .await?;

                let verdict_el = self.read_required_element("SASL2 SCRAM verdict").await?;
                match parse_sasl2_reply(&verdict_el)? {
                    Sasl2Reply::Success {
                        authorization_identifier,
                        additional_data,
                        fast_token,
                        bound,
                        resumed_h,
                        resumed_previd,
                    } => {
                        let ad = additional_data
                            .filter(|b| !b.is_empty())
                            .ok_or_else(|| {
                                XmppError::Auth(
                                    "SASL2 SCRAM <success/> missing required <additional-data> server signature".into(),
                                )
                            })?;
                        let sf = String::from_utf8(ad).map_err(|e| {
                            XmppError::Auth(format!("non-UTF8 SASL2 additional-data: {e}"))
                        })?;
                        scram.verify_server_final(&sf)?;
                        if let Some(t) = fast_token {
                            self.fast_token = Some(t);
                        }
                        Ok(Sasl2AuthOutcome {
                            authzid: authorization_identifier,
                            bound,
                            inline_resumed: resumed_h.map(|h| (h, resumed_previd)),
                            attempted_resume,
                        })
                    }
                    Sasl2Reply::Failure { condition, .. } => Err(XmppError::AuthRefused(condition)),
                    Sasl2Reply::Challenge(_) => {
                        Err(XmppError::Auth("unexpected second SASL2 SCRAM challenge".into()))
                    }
                }
            }
        }
    }

    async fn wait_for_iq_raw(&mut self, iq_id: &str) -> Result<Element> {
        loop {
            let el = self.read_required_element("IQ reply").await?;
            if el.name() == "iq" && el.attr("id") == Some(iq_id) {
                if el.attr("type") == Some("error") {
                    let info = parse_stanza_error(&el).unwrap_or(StanzaErrorInfo {
                        error_type: "cancel".into(),
                        condition: "undefined-condition".into(),
                        text: None,
                    });
                    return Err(XmppError::StanzaError(info));
                }
                return Ok(el);
            }
            if let Some(ev) = self.dispatch_incoming_element(el).await? {
                self.buffered_events.push_back(ev);
            }
        }
    }

    /// Validate an incoming `<iq type='result'|'error'>` `from` attribute against the outgoing
    /// IQ's `to` attribute per RFC 6120 §8.1.2.1 (preventing cross-entity IQ reply spoofing).
    fn iq_reply_from_matches(&self, expected_to: Option<&str>, reply_from: Option<&str>) -> bool {
        let own_bare = bare_jid(&self.config.jid);
        let own_domain = jid_domain(&self.config.jid);
        let reply_from = reply_from.map(str::trim).filter(|s| !s.is_empty());
        let expected_to = expected_to.map(str::trim).filter(|s| !s.is_empty());

        match (expected_to, reply_from) {
            (Some(exp), Some(act)) => {
                if !bare_jid(act).eq_ignore_ascii_case(bare_jid(exp)) {
                    return false;
                }
                crate::stanza::jid_resource(act) == crate::stanza::jid_resource(exp)
            }
            (Some(exp), None) => {
                // Servers commonly omit `from` on IQ replies addressed to own bare JID or own domain.
                crate::stanza::jid_resource(exp).is_none()
                    && (bare_jid(exp).eq_ignore_ascii_case(own_bare)
                        || bare_jid(exp).eq_ignore_ascii_case(own_domain))
            }
            (None, None) => true,
            (None, Some(act)) => {
                crate::stanza::jid_resource(act).is_none()
                    && (bare_jid(act).eq_ignore_ascii_case(own_bare)
                        || bare_jid(act).eq_ignore_ascii_case(own_domain))
            }
        }
    }

    async fn await_iq_response_with_timeout(
        &mut self,
        iq_id: &str,
        expected_to: Option<&str>,
        timeout_ms: u64,
    ) -> Result<Element> {
        #[cfg(not(target_arch = "wasm32"))]
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        #[cfg(target_arch = "wasm32")]
        let wasm_deadline = WasmDeadline::new(timeout_ms);

        loop {
            let frame_res = {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Err(XmppError::Timeout(format!("IQ '{iq_id}' timed out")));
                    }
                    match tokio::time::timeout_at(deadline, self.next_transport_frame()).await {
                        Ok(res) => res,
                        Err(_) => {
                            return Err(XmppError::Timeout(format!("IQ '{iq_id}' timed out")));
                        }
                    }
                }
                #[cfg(target_arch = "wasm32")]
                {
                    if wasm_deadline.is_expired() {
                        return Err(XmppError::Timeout(format!("IQ '{iq_id}' timed out")));
                    }
                    wasm_deadline
                        .race(iq_id, self.next_transport_frame())
                        .await
                }
            };
            let frame = match frame_res {
                Ok(frame) => frame,
                Err(err) => {
                    if is_fatal_stream_error(&err) {
                        self.connected = false;
                    }
                    return Err(err);
                }
            };
            match frame {
                None | Some(TransportFrame::StreamClose) => {
                    self.connected = false;
                    return Err(XmppError::Disconnected(format!(
                        "stream closed while awaiting IQ '{iq_id}'"
                    )));
                }
                Some(TransportFrame::StreamOpen(_)) => continue,
                Some(TransportFrame::Element(el)) => {
                    if el.is("error", ns::STREAM) {
                        self.connected = false;
                        return Err(parse_stream_error(&el));
                    }
                    if SmState::is_stanza(&el) {
                        self.sm.on_inbound_stanza();
                    }
                    if el.name() == "iq"
                        && el.attr("id") == Some(iq_id)
                        && matches!(el.attr("type"), Some("result" | "error"))
                    {
                        if !self.iq_reply_from_matches(expected_to, el.attr("from")) {
                            tracing::warn!(
                                "ignoring spoofed IQ reply for id='{iq_id}' from={:?} (expected to={:?})",
                                el.attr("from"),
                                expected_to
                            );
                            continue;
                        }
                        match el.attr("type") {
                            Some("result") => return Ok(el),
                            Some("error") => {
                                let info = parse_stanza_error(&el).unwrap_or(StanzaErrorInfo {
                                    error_type: "cancel".into(),
                                    condition: "undefined-condition".into(),
                                    text: None,
                                });
                                return Err(XmppError::StanzaError(info));
                            }
                            _ => {}
                        }
                    }
                    match self.dispatch_already_counted_element(el).await {
                        Ok(Some(ev)) => self.buffered_events.push_back(ev),
                        Ok(None) => {}
                        Err(err) => {
                            if is_fatal_stream_error(&err) {
                                self.connected = false;
                            }
                            return Err(err);
                        }
                    }
                }
            }
        }
    }

    async fn dispatch_incoming_element(&mut self, el: Element) -> Result<Option<XmppEvent>> {
        if el.is("error", ns::STREAM) {
            return Err(parse_stream_error(&el));
        }
        if SmState::is_stanza(&el) {
            self.sm.on_inbound_stanza();
        }
        self.dispatch_already_counted_element(el).await
    }

    async fn dispatch_already_counted_element(
        &mut self,
        el: Element,
    ) -> Result<Option<XmppEvent>> {
        // XEP-0198 Stream Management nonzas
        if SmState::is_sm_element(&el) {
            if self.connected && matches!(el.name(), "enabled" | "resumed") {
                tracing::warn!(
                    "ignoring unexpected SM <{}/> on already-connected stream",
                    el.name()
                );
                return Ok(None);
            }
            match self.sm.handle_element(&el)? {
                SmEvent::AckRequested { reply } => {
                    if let Err(err) = self.transport.get_mut().send_element(&reply).await {
                        self.connected = false;
                        return Err(err);
                    }
                    return Ok(None);
                }
                SmEvent::Acked {
                    server_h,
                    acked_count,
                } => {
                    return Ok(Some(XmppEvent::SmAcked {
                        h: server_h,
                        acked_count,
                    }));
                }
                _ => return Ok(None),
            }
        }

        // Auto-reply to XEP-0199 incoming pings
        if is_ping_iq(&el) {
            if let Some(id) = el.attr("id") {
                let pong = build_ping_pong_iq(el.attr("from"), id);
                self.send_stanza(pong).await?;
            }
            return Ok(None);
        }

        match el.name() {
            "message" => {
                match parse_mam_result(&el) {
                    Ok(Some(mam)) => return Ok(Some(XmppEvent::MamResult(mam))),
                    Ok(None) => {}
                    Err(err) => {
                        tracing::warn!(
                            "dropping malformed MAM result stanza from={:?} id={:?}: {err}",
                            el.attr("from"),
                            el.attr("id")
                        );
                        return Ok(None);
                    }
                }
                if let Some(pep) = parse_pep_event(&el) {
                    return Ok(Some(XmppEvent::PepEvent(pep)));
                }
                match parse_message(&el) {
                    Ok(message) => Ok(Some(XmppEvent::Message { message, raw: el })),
                    Err(err) => {
                        tracing::warn!(
                            "dropping malformed <message> stanza from={:?} id={:?}: {err}",
                            el.attr("from"),
                            el.attr("id")
                        );
                        Ok(None)
                    }
                }
            }
            "presence" => match parse_presence(&el) {
                Ok(presence) => {
                    let muc = parse_muc_presence(&el);
                    Ok(Some(XmppEvent::Presence {
                        presence,
                        muc,
                        raw: el,
                    }))
                }
                Err(err) => {
                    tracing::warn!(
                        "dropping malformed <presence> stanza from={:?} id={:?}: {err}",
                        el.attr("from"),
                        el.attr("id")
                    );
                    Ok(None)
                }
            },
            "iq" => {
                let id = el.attr("id").unwrap_or_default().to_owned();
                let iq_type = IqType::parse(el.attr("type").unwrap_or("get")).unwrap_or(IqType::Get);
                let from = el.attr("from").map(str::to_owned);

                // Roster push (RFC 6121 §2.1.6) & Blocking push (XEP-0191) with strict `from` validation.
                if iq_type == IqType::Set {
                    let own_bare = bare_jid(&self.config.jid);
                    let own_domain = jid_domain(&self.config.jid);
                    let valid_roster_sender = match from.as_deref() {
                        None => true,
                        Some(f) => {
                            crate::stanza::jid_resource(f).is_none()
                                && bare_jid(f).eq_ignore_ascii_case(own_bare)
                        }
                    };
                    let valid_blocking_sender = match from.as_deref() {
                        None => true,
                        Some(f) => {
                            if crate::stanza::jid_resource(f).is_some() {
                                false
                            } else {
                                let fb = bare_jid(f);
                                fb.eq_ignore_ascii_case(own_bare)
                                    || fb.eq_ignore_ascii_case(own_domain)
                            }
                        }
                    };

                    if let Some(items) = parse_roster_iq(&el) {
                        if !valid_roster_sender {
                            tracing::warn!(
                                "dropping spoofed RFC 6121 roster push from unauthorized sender {:?}",
                                from
                            );
                            let err_iq = crate::stanza::iq::build_iq_error(
                                from.as_deref(),
                                &id,
                                "cancel",
                                "forbidden",
                                None,
                            );
                            let _ = self.send_stanza(err_iq).await;
                            return Ok(None);
                        }
                        let mut ack = Element::builder("iq", ns::JABBER_CLIENT)
                            .attr(crate::nc("type"), "result")
                            .attr(crate::nc("id"), id.as_str());
                        if let Some(sender) = from.as_deref().filter(|s| !s.is_empty()) {
                            ack = ack.attr(crate::nc("to"), sender);
                        }
                        self.send_stanza(ack.build()).await?;
                        return Ok(Some(XmppEvent::RosterPush { id, items }));
                    }
                    if let Some(push) = parse_blocking_push(&el) {
                        if !valid_blocking_sender {
                            tracing::warn!(
                                "dropping spoofed XEP-0191 blocking push from unauthorized sender {:?}",
                                from
                            );
                            let err_iq = crate::stanza::iq::build_iq_error(
                                from.as_deref(),
                                &id,
                                "cancel",
                                "forbidden",
                                None,
                            );
                            let _ = self.send_stanza(err_iq).await;
                            return Ok(None);
                        }
                        let mut ack = Element::builder("iq", ns::JABBER_CLIENT)
                            .attr(crate::nc("type"), "result")
                            .attr(crate::nc("id"), id.as_str());
                        if let Some(sender) = from.as_deref().filter(|s| !s.is_empty()) {
                            ack = ack.attr(crate::nc("to"), sender);
                        }
                        self.send_stanza(ack.build()).await?;
                        return Ok(Some(XmppEvent::BlockingPush { id, push }));
                    }
                }

                Ok(Some(XmppEvent::Iq {
                    id,
                    iq_type,
                    from,
                    raw: el,
                }))
            }
            _ => Ok(None),
        }
    }
}

struct Sasl2AuthOutcome {
    authzid: String,
    bound: bool,
    inline_resumed: Option<(u32, Option<String>)>,
    attempted_resume: bool,
}

fn features_advertise_csi(features: &Element) -> bool {
    if features.get_child("csi", ns::CSI).is_some() {
        return true;
    }
    // Also detect XEP-0352 advertised inline inside XEP-0388 SASL2 / XEP-0386 Bind 2.
    if let Some(auth) = features.get_child("authentication", ns::SASL2) {
        if let Some(inline) = auth.get_child("inline", ns::SASL2) {
            if inline.get_child("csi", ns::CSI).is_some() {
                return true;
            }
            if let Some(bind) = inline.get_child("bind", ns::BIND2) {
                if let Some(bind_inline) = bind.get_child("inline", ns::BIND2) {
                    if bind_inline
                        .children()
                        .any(|c| c.is("feature", ns::BIND2) && c.attr("var") == Some(ns::CSI))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_fatal_stream_error(err: &XmppError) -> bool {
    matches!(
        err,
        XmppError::Transport(_)
            | XmppError::Disconnected(_)
            | XmppError::Tls(_)
            | XmppError::StreamError { .. }
            | XmppError::Xml(_)
    )
}

async fn run_scram_server_first(
    mut scram: ScramClient,
    server_first: String,
) -> Result<(ScramClient, String)> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let (scram, res) = tokio::task::spawn_blocking(move || {
            let out = scram.process_server_first(&server_first);
            (scram, out)
        })
        .await
        .map_err(|e| XmppError::Auth(format!("SCRAM computation task failed: {e}")))?;
        Ok((scram, res?))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let client_final = scram.process_server_first(&server_first)?;
        Ok((scram, client_final))
    }
}

fn extract_sasl_failure(el: &Element) -> String {
    el.children()
        .find(|c| c.ns() == ns::SASL && c.name() != "text")
        .map(|c| c.name().to_owned())
        .unwrap_or_else(|| "not-authorized".to_owned())
}

#[cfg(target_arch = "wasm32")]
struct ClearTimeoutGuard {
    timer_id: Option<wasm_bindgen::JsValue>,
    _closure: wasm_bindgen::closure::Closure<dyn FnMut()>,
}

#[cfg(target_arch = "wasm32")]
impl Drop for ClearTimeoutGuard {
    fn drop(&mut self) {
        use wasm_bindgen::{JsCast, JsValue};
        if let Some(id) = self.timer_id.take() {
            let global = js_sys::global();
            if let Ok(clear_fn) =
                js_sys::Reflect::get(&global, &JsValue::from_str("clearTimeout"))
            {
                if let Ok(func) = clear_fn.dyn_into::<js_sys::Function>() {
                    let _ = func.call1(&global, &id);
                }
            }
        }
    }
}

/// Reusable single-allocation JS `setTimeout` deadline shared across all frame reads of
/// one IQ or pipelined IQ batch while keeping post-read SM/event dispatch uncancellable.
#[cfg(target_arch = "wasm32")]
struct WasmDeadline {
    timed_out: std::rc::Rc<std::cell::Cell<bool>>,
    waker_slot: std::rc::Rc<std::cell::RefCell<Option<std::task::Waker>>>,
    _timer_guard: Option<ClearTimeoutGuard>,
}

#[cfg(target_arch = "wasm32")]
impl WasmDeadline {
    fn new(timeout_ms: u64) -> Self {
        use std::cell::{Cell, RefCell};
        use std::rc::Rc;
        use std::task::Waker;
        use wasm_bindgen::closure::Closure;
        use wasm_bindgen::{JsCast, JsValue};

        let timed_out = Rc::new(Cell::new(false));
        let waker_slot: Rc<RefCell<Option<Waker>>> = Rc::new(RefCell::new(None));
        let delay_ms = (timeout_ms.min(i32::MAX as u64)) as f64;
        let timer_guard = {
            let global = js_sys::global();
            let timed_out_cb = Rc::clone(&timed_out);
            let waker_cb = Rc::clone(&waker_slot);
            let closure = Closure::wrap(Box::new(move || {
                timed_out_cb.set(true);
                let w = waker_cb.borrow_mut().take();
                if let Some(w) = w {
                    w.wake();
                }
            }) as Box<dyn FnMut()>);
            js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
                .ok()
                .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
                .and_then(|set_fn| {
                    set_fn
                        .call2(&global, closure.as_ref(), &JsValue::from_f64(delay_ms))
                        .ok()
                })
                .map(|timer_id| ClearTimeoutGuard {
                    timer_id: Some(timer_id),
                    _closure: closure,
                })
        };
        Self {
            timed_out,
            waker_slot,
            _timer_guard: timer_guard,
        }
    }

    fn is_expired(&self) -> bool {
        self.timed_out.get()
    }

    async fn race<F, T>(&self, iq_id: &str, fut: F) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        use std::pin::pin;
        use std::task::Poll;

        let mut pinned = pin!(fut);
        let iq_id_owned = iq_id.to_owned();
        futures::future::poll_fn(|cx| {
            if let Poll::Ready(res) = pinned.as_mut().poll(cx) {
                *self.waker_slot.borrow_mut() = None;
                return Poll::Ready(res);
            }
            if self.timed_out.get() {
                *self.waker_slot.borrow_mut() = None;
                return Poll::Ready(Err(XmppError::Timeout(format!(
                    "IQ '{iq_id_owned}' timed out"
                ))));
            }
            *self.waker_slot.borrow_mut() = Some(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

#[cfg(target_arch = "wasm32")]
async fn wasm_iq_timeout<F, T>(timeout_ms: u64, iq_id: &str, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let deadline = WasmDeadline::new(timeout_ms);
    deadline.race(iq_id, fut).await
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod fast_invalidation_tests {
    use super::*;
    use crate::mock::MockXmppServer;
    use crate::sasl::compute_fast_server_proof;

    fn sasl2_fast_features() -> String {
        format!(
            "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
               <authentication xmlns='{}'>\
                 <mechanism>SCRAM-SHA-256</mechanism>\
                 <inline>\
                   <fast xmlns='{}'><mechanism>{}</mechanism></fast>\
                 </inline>\
               </authentication>\
             </stream:features>",
            ns::SASL2,
            ns::FAST,
            FAST_MECHANISM_SHA256_NONE
        )
    }

    async fn run_invalidation_case(additional_data_xml: Option<String>) -> Result<()> {
        let (transport, mut server) = MockXmppServer::pair();
        let token = "fast-invalidation-secret-484";
        let srv = tokio::spawn(async move {
            let _ = server.next_client_frame().await.unwrap();
            server
                .send_raw(
                    "<?xml version='1.0'?><stream:stream from='example.com' id='inv-1' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>",
                )
                .unwrap();
            server.send_raw(&sasl2_fast_features()).unwrap();
            let auth = server.expect_client_element().await.unwrap();
            assert!(auth.is("authenticate", ns::SASL2));
            assert_eq!(
                auth.get_child("fast", ns::FAST)
                    .and_then(|el| el.attr("invalidate")),
                Some("true")
            );
            let extra = additional_data_xml.unwrap_or_default();
            server
                .send_raw(&format!(
                    "<success xmlns='{}'><authorization-identifier>alice@example.com</authorization-identifier>{extra}</success>",
                    ns::SASL2
                ))
                .unwrap();
        });

        let mut cfg = XmppClientConfig::new("alice@example.com", String::new());
        cfg.fast_token = Some(FastToken {
            token: token.into(),
            expiry: None,
        });
        cfg.user_agent_id = Some("ua-test-inval".into());
        cfg.prefer_sasl2 = true;
        let mut client = XmppClient::new(cfg, Box::new(transport));
        let res = client.invalidate_fast_token(5_000).await;
        srv.await.unwrap();
        if res.is_ok() {
            assert!(client.fast_token().is_none());
        } else {
            assert!(client.fast_token().is_some());
        }
        res
    }

    #[tokio::test]
    async fn invalidate_fast_token_accepts_valid_responder_proof() {
        let proof = compute_fast_server_proof("fast-invalidation-secret-484");
        let xml = format!("<additional-data>{}</additional-data>", B64.encode(proof));
        run_invalidation_case(Some(xml))
            .await
            .expect("valid FAST responder proof must succeed");
    }

    #[tokio::test]
    async fn invalidate_fast_token_rejects_missing_responder_proof() {
        let err = run_invalidation_case(None)
            .await
            .expect_err("missing <additional-data> must be rejected");
        assert!(
            matches!(err, XmppError::FastServerProofFailed(_)),
            "expected FastServerProofFailed, got {err:?}"
        );
    }

    #[tokio::test]
    async fn invalidate_fast_token_rejects_tampered_responder_proof() {
        let mut proof = compute_fast_server_proof("fast-invalidation-secret-484");
        proof[0] ^= 0xff;
        let xml = format!("<additional-data>{}</additional-data>", B64.encode(proof));
        let err = run_invalidation_case(Some(xml))
            .await
            .expect_err("tampered <additional-data> must be rejected");
        assert!(
            matches!(err, XmppError::FastServerProofFailed(_)),
            "expected FastServerProofFailed, got {err:?}"
        );
    }
}

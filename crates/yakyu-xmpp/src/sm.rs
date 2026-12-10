// @scope.file yakyu_xmpp.sm
// @hash sha256:3b10852f7f41893c
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// Implement the Sans-I/O XEP-0198 Stream Management state machine with wrapping mod-2^32 inbound/outbound counters, bounded unacked stanza queue, resume token persistence, and safe replay after resumption.
// Reconciles server `h` counts ahead of local state without underflowing (avoiding xmpp.js ackQueue crashes) and only replays stanzas left unacknowledged by `<resumed/>`.

use std::collections::VecDeque;
use std::str::FromStr;

use minidom::Element;
use serde::{Deserialize, Serialize};

use crate::error::{Result, XmppError};
use crate::ns;

/// Configuration for XEP-0198 Stream Management negotiation and queue bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmConfig {
    /// Request stream resumption (`resume='true'`) in `<enable/>`.
    pub resume: bool,
    /// Optional requested resumption timeout (`max` attribute, seconds).
    pub max_resumption_time: Option<u32>,
    /// Number of outbound stanzas after which the client should request an ack (`<r/>`).
    pub request_ack_every: u32,
    /// Maximum unacknowledged stanzas retained in memory before evicting oldest entries.
    pub max_unacked_queue: usize,
}

impl Default for SmConfig {
    fn default() -> Self {
        Self {
            resume: true,
            max_resumption_time: Some(300),
            request_ack_every: 5,
            max_unacked_queue: 512,
        }
    }
}

/// Serializable snapshot of an active XEP-0198 session used to resume across reconnects or restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmResumeToken {
    pub resume_id: String,
    pub resume_location: Option<String>,
    pub bound_jid: Option<String>,
    pub inbound_h: u32,
    pub outbound_h: u32,
    pub acked_outbound_h: u32,
    pub max_resumption_time: Option<u32>,
    /// Serialized `(seq, xml)` pairs for unacknowledged outbound stanzas (typically `<message>`).
    #[serde(default)]
    pub unacked_xml: Vec<(u32, String)>,
}

/// Outcome of processing an incoming `<enabled>`, `<resumed>`, `<failed>`, `<r>`, or `<a>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmEvent {
    Enabled {
        resume_id: Option<String>,
        location: Option<String>,
        max: Option<u32>,
    },
    Resumed {
        previd: String,
        server_h: u32,
        replay: Vec<Element>,
    },
    Failed {
        condition: String,
        handled_h: Option<u32>,
    },
    AckRequested {
        reply: Element,
    },
    Acked {
        server_h: u32,
        acked_count: usize,
    },
}

/// XEP-0198 Stream Management state machine.
#[derive(Debug, Clone)]
pub struct SmState {
    config: SmConfig,
    enabled: bool,
    resumed: bool,
    inbound_h: u32,
    outbound_h: u32,
    acked_outbound_h: u32,
    since_last_ack_request: u32,
    unacked: VecDeque<(u32, Element)>,
    resume_id: Option<String>,
    resume_location: Option<String>,
    max_resumption_time: Option<u32>,
    bound_jid: Option<String>,
}

impl Default for SmState {
    fn default() -> Self {
        Self::new(SmConfig::default())
    }
}

impl SmState {
    pub fn new(config: SmConfig) -> Self {
        Self {
            config,
            enabled: false,
            resumed: false,
            inbound_h: 0,
            outbound_h: 0,
            acked_outbound_h: 0,
            since_last_ack_request: 0,
            unacked: VecDeque::new(),
            resume_id: None,
            resume_location: None,
            max_resumption_time: None,
            bound_jid: None,
        }
    }

    pub fn config(&self) -> &SmConfig {
        &self.config
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn is_resumed(&self) -> bool {
        self.resumed
    }

    pub fn inbound_h(&self) -> u32 {
        self.inbound_h
    }

    pub fn outbound_h(&self) -> u32 {
        self.outbound_h
    }

    pub fn acked_outbound_h(&self) -> u32 {
        self.acked_outbound_h
    }

    pub fn unacked_len(&self) -> usize {
        self.unacked.len()
    }

    pub fn unacked(&self) -> &VecDeque<(u32, Element)> {
        &self.unacked
    }

    pub fn resume_id(&self) -> Option<&str> {
        self.resume_id.as_deref()
    }

    pub fn resume_location(&self) -> Option<&str> {
        self.resume_location.as_deref()
    }

    pub fn set_bound_jid(&mut self, jid: impl Into<String>) {
        self.bound_jid = Some(jid.into());
    }

    pub fn bound_jid(&self) -> Option<&str> {
        self.bound_jid.as_deref()
    }

    /// Reset all counters and queue when starting a brand-new stream (e.g. after resume failure).
    pub fn reset(&mut self) {
        self.enabled = false;
        self.resumed = false;
        self.inbound_h = 0;
        self.outbound_h = 0;
        self.acked_outbound_h = 0;
        self.since_last_ack_request = 0;
        self.unacked.clear();
        self.resume_id = None;
        self.resume_location = None;
        self.max_resumption_time = None;
    }

    /// Hydrate state from a persisted [`SmResumeToken`] before sending `<resume/>`.
    pub fn restore_from_token(&mut self, token: SmResumeToken) {
        self.enabled = false;
        self.resumed = false;
        self.inbound_h = token.inbound_h;
        self.outbound_h = token.outbound_h;
        self.acked_outbound_h = token.acked_outbound_h;
        self.since_last_ack_request = 0;
        self.resume_id = Some(token.resume_id);
        self.resume_location = token.resume_location;
        self.max_resumption_time = token.max_resumption_time;
        self.bound_jid = token.bound_jid;
        self.unacked.clear();
        for (seq, xml) in token.unacked_xml {
            if let Ok(el) = Element::from_str(&xml) {
                self.unacked.push_back((seq, el));
            }
        }
    }

    /// Export a [`SmResumeToken`] if resumption was granted by the server (`id` present).
    pub fn resume_token(&self) -> Option<SmResumeToken> {
        let resume_id = self.resume_id.clone()?;
        let unacked_xml = self
            .unacked
            .iter()
            .filter(|(_, el)| el.name() == "message")
            .filter_map(|(seq, el)| {
                let mut buf = Vec::new();
                el.write_to(&mut buf).ok()?;
                let s = String::from_utf8(buf).ok()?;
                Some((*seq, s))
            })
            .collect();
        Some(SmResumeToken {
            resume_id,
            resume_location: self.resume_location.clone(),
            bound_jid: self.bound_jid.clone(),
            inbound_h: self.inbound_h,
            outbound_h: self.outbound_h,
            acked_outbound_h: self.acked_outbound_h,
            max_resumption_time: self.max_resumption_time,
            unacked_xml,
        })
    }

    /// Returns true if the element is a countable XMPP stanza (`message`, `presence`, `iq`).
    pub fn is_stanza(el: &Element) -> bool {
        matches!(el.name(), "message" | "presence" | "iq") && el.ns() == ns::JABBER_CLIENT
    }

    /// Returns true if the element belongs to `urn:xmpp:sm:3`.
    pub fn is_sm_element(el: &Element) -> bool {
        el.ns() == ns::SM
    }

    /// Build `<enable xmlns='urn:xmpp:sm:3' resume='true' [max='...']/>`.
    pub fn build_enable(&self) -> Element {
        let mut builder = Element::builder("enable", ns::SM);
        if self.config.resume {
            builder = builder.attr(crate::nc("resume"), "true");
            if let Some(max) = self.config.max_resumption_time {
                builder = builder.attr(crate::nc("max"), max.to_string());
            }
        }
        builder.build()
    }

    /// Build `<resume xmlns='urn:xmpp:sm:3' h='...' previd='...'/>` using current resume state.
    pub fn build_resume(&self) -> Result<Element> {
        let previd = self
            .resume_id
            .as_deref()
            .ok_or_else(|| XmppError::Protocol("cannot build SM <resume/> without resume_id".into()))?;
        Ok(Element::builder("resume", ns::SM)
            .attr(crate::nc("h"), self.inbound_h.to_string())
            .attr(crate::nc("previd"), previd)
            .build())
    }

    /// Build `<r xmlns='urn:xmpp:sm:3'/>`.
    pub fn build_request_ack() -> Element {
        Element::builder("r", ns::SM).build()
    }

    /// Build `<a xmlns='urn:xmpp:sm:3' h='<inbound_h>'/>`.
    pub fn build_ack(&self) -> Element {
        Element::builder("a", ns::SM)
            .attr(crate::nc("h"), self.inbound_h.to_string())
            .build()
    }

    /// Record a freshly sent outbound stanza. Returns `true` when `request_ack_every` threshold is reached.
    pub fn on_outbound_stanza(&mut self, stanza: Element) -> bool {
        if !self.enabled {
            return false;
        }
        self.outbound_h = self.outbound_h.wrapping_add(1);
        if self.unacked.len() >= self.config.max_unacked_queue {
            self.unacked.pop_front();
        }
        self.unacked.push_back((self.outbound_h, stanza));
        self.since_last_ack_request = self.since_last_ack_request.saturating_add(1);
        if self.config.request_ack_every > 0
            && self.since_last_ack_request >= self.config.request_ack_every
        {
            self.since_last_ack_request = 0;
            true
        } else {
            false
        }
    }

    /// Increment the inbound handled stanza counter (wrapping mod 2^32).
    pub fn on_inbound_stanza(&mut self) {
        if self.enabled {
            self.inbound_h = self.inbound_h.wrapping_add(1);
        }
    }

    /// Process an incoming `<enabled>`, `<resumed>`, `<failed>`, `<r>`, or `<a>` element in `urn:xmpp:sm:3`.
    pub fn handle_element(&mut self, el: &Element) -> Result<SmEvent> {
        if el.ns() != ns::SM {
            return Err(XmppError::Protocol(format!(
                "expected {} namespace, got {}",
                ns::SM,
                el.ns()
            )));
        }
        match el.name() {
            "enabled" => self.handle_enabled(el),
            "resumed" => self.handle_resumed(el),
            "failed" => self.handle_failed(el),
            "r" => Ok(SmEvent::AckRequested {
                reply: self.build_ack(),
            }),
            "a" => self.handle_ack(el),
            other => Err(XmppError::Protocol(format!(
                "unexpected SM element <{other}/>"
            ))),
        }
    }

    pub fn handle_enabled(&mut self, el: &Element) -> Result<SmEvent> {
        let resume_allowed = matches!(el.attr("resume"), Some("true" | "1"));
        let resume_id = if resume_allowed {
            el.attr("id").filter(|s| !s.is_empty()).map(str::to_owned)
        } else {
            None
        };
        let location = el
            .attr("location")
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let max = el.attr("max").and_then(|v| v.parse::<u32>().ok());

        self.enabled = true;
        self.resumed = false;
        self.inbound_h = 0;
        self.outbound_h = 0;
        self.acked_outbound_h = 0;
        self.since_last_ack_request = 0;
        self.unacked.clear();
        self.resume_id = resume_id.clone();
        self.resume_location = location.clone();
        self.max_resumption_time = max;

        Ok(SmEvent::Enabled {
            resume_id,
            location,
            max,
        })
    }

    pub fn handle_resumed(&mut self, el: &Element) -> Result<SmEvent> {
        let server_h = el
            .attr("h")
            .ok_or_else(|| XmppError::Protocol("SM <resumed/> missing 'h' attribute".into()))?
            .parse::<u32>()
            .map_err(|e| XmppError::Protocol(format!("invalid 'h' in SM <resumed/>: {e}")))?;
        let wire_previd = el
            .attr("previd")
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let (Some(expected), Some(actual)) = (
            self.resume_id.as_deref().filter(|s| !s.is_empty()),
            wire_previd,
        ) {
            if actual != expected {
                return Err(XmppError::Protocol(format!(
                    "SM <resumed/> previd mismatch: expected '{expected}', got '{actual}'"
                )));
            }
        }
        let previd = wire_previd
            .map(str::to_owned)
            .or_else(|| self.resume_id.clone())
            .unwrap_or_default();

        self.enabled = true;
        self.resumed = true;
        self.resume_id = if previd.is_empty() {
            self.resume_id.clone()
        } else {
            Some(previd.clone())
        };

        let _ = self.prune_acked(server_h);
        // Only replay unacknowledged `<message>` stanzas on SM resume; stale IQs and presences
        // from the pre-disconnect session must not be blindly replayed.
        let replay: Vec<Element> = self
            .unacked
            .iter()
            .filter(|(_, e)| e.name() == "message")
            .map(|(_, e)| e.clone())
            .collect();

        // Resynchronize outbound sequence counters to the server's authoritative `server_h`
        // plus the exact `<message>` stanzas we are actually replaying over the resumed stream,
        // so skipped unacked `<iq>`/`<presence>` stanzas never skew `outbound_h` ahead of the server.
        self.unacked.clear();
        self.acked_outbound_h = server_h;
        self.outbound_h = server_h;
        self.since_last_ack_request = 0;
        for stanza in &replay {
            self.outbound_h = self.outbound_h.wrapping_add(1);
            self.unacked.push_back((self.outbound_h, stanza.clone()));
        }

        Ok(SmEvent::Resumed {
            previd,
            server_h,
            replay,
        })
    }

    pub fn handle_failed(&mut self, el: &Element) -> Result<SmEvent> {
        let condition = el
            .children()
            .find(|c| c.ns() == ns::XMPP_STANZAS)
            .map(|c| c.name().to_owned())
            .unwrap_or_else(|| "unexpected-request".to_owned());
        let handled_h = el.attr("h").and_then(|v| v.parse::<u32>().ok());
        if let Some(h) = handled_h {
            let _ = self.prune_acked(h);
        }
        self.enabled = false;
        self.resumed = false;
        self.resume_id = None;
        self.resume_location = None;

        Ok(SmEvent::Failed {
            condition,
            handled_h,
        })
    }

    pub fn handle_ack(&mut self, el: &Element) -> Result<SmEvent> {
        let server_h = el
            .attr("h")
            .ok_or_else(|| XmppError::Protocol("SM <a/> missing 'h' attribute".into()))?
            .parse::<u32>()
            .map_err(|e| XmppError::Protocol(format!("invalid 'h' in SM <a/>: {e}")))?;
        let acked_count = self.prune_acked(server_h);
        Ok(SmEvent::Acked {
            server_h,
            acked_count,
        })
    }

    /// Prune all queued stanzas with sequence number `<= server_h` in wrapping mod-2^32 space.
    fn prune_acked(&mut self, server_h: u32) -> usize {
        let inflight = self.outbound_h.wrapping_sub(self.acked_outbound_h);
        let delta = server_h.wrapping_sub(self.acked_outbound_h);

        if delta == 0 || delta >= 0x8000_0000 {
            return 0;
        }

        // If server reports a count ahead of our local outbound_h (e.g. persisted count trailed after crash),
        // clear the entire queue safely and synchronize counters instead of panicking or stalling.
        if delta > inflight {
            let count = self.unacked.len();
            self.unacked.clear();
            self.acked_outbound_h = server_h;
            self.outbound_h = server_h;
            return count;
        }

        self.acked_outbound_h = server_h;
        let mut removed = 0usize;
        while let Some((seq, _)) = self.unacked.front() {
            // In mod-2^32 space, `seq <= server_h` iff `server_h.wrapping_sub(seq) < 2^31`.
            if server_h.wrapping_sub(*seq) < 0x8000_0000 {
                self.unacked.pop_front();
                removed += 1;
            } else {
                break;
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: &str) -> Element {
        Element::builder("message", ns::JABBER_CLIENT)
            .attr(crate::nc("id"), id)
            .attr(crate::nc("to"), "bob@example.com")
            .append(
                Element::builder("body", ns::JABBER_CLIENT)
                    .append(format!("hello {id}"))
                    .build(),
            )
            .build()
    }

    #[test]
    fn enable_track_ack_and_request_threshold() {
        let mut sm = SmState::new(SmConfig {
            request_ack_every: 2,
            ..SmConfig::default()
        });
        let enable = sm.build_enable();
        assert!(enable.is("enable", ns::SM));
        assert_eq!(enable.attr("resume"), Some("true"));

        let enabled = Element::builder("enabled", ns::SM)
            .attr(crate::nc("id"), "sm-sess-1")
            .attr(crate::nc("resume"), "true")
            .attr(crate::nc("max"), "300")
            .build();
        let ev = sm.handle_element(&enabled).unwrap();
        assert_eq!(
            ev,
            SmEvent::Enabled {
                resume_id: Some("sm-sess-1".into()),
                location: None,
                max: Some(300),
            }
        );
        assert!(sm.is_enabled());

        assert!(!sm.on_outbound_stanza(msg("m1")));
        assert!(sm.on_outbound_stanza(msg("m2")));
        assert!(!sm.on_outbound_stanza(msg("m3")));
        assert_eq!(sm.outbound_h(), 3);
        assert_eq!(sm.unacked_len(), 3);

        // Inbound stanzas and <r/>
        sm.on_inbound_stanza();
        sm.on_inbound_stanza();
        let r_ev = sm.handle_element(&SmState::build_request_ack()).unwrap();
        match r_ev {
            SmEvent::AckRequested { reply } => {
                assert!(reply.is("a", ns::SM));
                assert_eq!(reply.attr("h"), Some("2"));
            }
            _ => panic!("expected AckRequested"),
        }

        // Server acks up to 2 -> only m3 remains unacked
        let ack = Element::builder("a", ns::SM).attr(crate::nc("h"), "2").build();
        let ack_ev = sm.handle_element(&ack).unwrap();
        assert_eq!(
            ack_ev,
            SmEvent::Acked {
                server_h: 2,
                acked_count: 2,
            }
        );
        assert_eq!(sm.unacked_len(), 1);
        assert_eq!(sm.unacked().front().unwrap().1.attr("id"), Some("m3"));
    }

    #[test]
    fn wrapping_u32_counters_and_resume_replay() {
        let mut sm = SmState::default();
        let token = SmResumeToken {
            resume_id: "wrap-id".into(),
            resume_location: Some("xmpp.example.com:5222".into()),
            bound_jid: Some("alice@example.com/dev1".into()),
            inbound_h: u32::MAX,
            outbound_h: u32::MAX - 1,
            acked_outbound_h: u32::MAX - 1,
            max_resumption_time: Some(300),
            unacked_xml: Vec::new(),
        };
        sm.restore_from_token(token);
        sm.enabled = true;

        // Inbound wraps u32::MAX -> 0
        sm.on_inbound_stanza();
        assert_eq!(sm.inbound_h(), 0);

        // Outbound wraps across u32::MAX: seqs u32::MAX, 0, 1
        sm.on_outbound_stanza(msg("wrap-1"));
        sm.on_outbound_stanza(msg("wrap-2"));
        sm.on_outbound_stanza(msg("wrap-3"));
        assert_eq!(sm.outbound_h(), 1);
        assert_eq!(sm.unacked_len(), 3);

        // Persist token and restore into a new SmState
        let exported = sm.resume_token().unwrap();
        let mut sm2 = SmState::default();
        sm2.restore_from_token(exported);

        let resume_el = sm2.build_resume().unwrap();
        assert_eq!(resume_el.attr("previd"), Some("wrap-id"));
        assert_eq!(resume_el.attr("h"), Some("0"));

        // Server says it handled up to h=0 (wrap-1 and wrap-2), so wrap-3 must be replayed!
        let resumed = Element::builder("resumed", ns::SM)
            .attr(crate::nc("previd"), "wrap-id")
            .attr(crate::nc("h"), "0")
            .build();
        let ev = sm2.handle_element(&resumed).unwrap();
        match ev {
            SmEvent::Resumed {
                previd,
                server_h,
                replay,
            } => {
                assert_eq!(previd, "wrap-id");
                assert_eq!(server_h, 0);
                assert_eq!(replay.len(), 1);
                assert_eq!(replay[0].attr("id"), Some("wrap-3"));
            }
            _ => panic!("expected Resumed"),
        }
        assert_eq!(sm2.unacked_len(), 1);
    }

    #[test]
    fn server_ahead_of_local_outbound_h_does_not_underflow() {
        let mut sm = SmState::default();
        let enabled = Element::builder("enabled", ns::SM)
            .attr(crate::nc("id"), "id-1")
            .attr(crate::nc("resume"), "true")
            .build();
        sm.handle_element(&enabled).unwrap();
        sm.on_outbound_stanza(msg("m1"));

        let ack = Element::builder("a", ns::SM).attr(crate::nc("h"), "5").build();
        let ev = sm.handle_element(&ack).unwrap();
        assert_eq!(
            ev,
            SmEvent::Acked {
                server_h: 5,
                acked_count: 1,
            }
        );
        assert_eq!(sm.unacked_len(), 0);
        assert_eq!(sm.outbound_h(), 5);
        assert_eq!(sm.acked_outbound_h(), 5);
    }

    #[test]
    fn resumed_resynchronizes_outbound_h_when_unacked_iq_or_presence_is_skipped() {
        let mut sm = SmState::default();
        let enabled = Element::builder("enabled", ns::SM)
            .attr(crate::nc("id"), "skew-id")
            .attr(crate::nc("resume"), "true")
            .build();
        sm.handle_element(&enabled).unwrap();

        // Send 2 acked messages -> server_h = 2, outbound_h = 2.
        sm.on_outbound_stanza(msg("m1"));
        sm.on_outbound_stanza(msg("m2"));
        let ack2 = Element::builder("a", ns::SM).attr(crate::nc("h"), "2").build();
        sm.handle_element(&ack2).unwrap();
        assert_eq!(sm.outbound_h(), 2);
        assert_eq!(sm.acked_outbound_h(), 2);

        // Case A: Unacked keepalive ping IQ is dropped across disconnect + SM resume (`<resumed h="2"/>`).
        let ping_iq = Element::builder("iq", ns::JABBER_CLIENT)
            .attr(crate::nc("type"), "get")
            .attr(crate::nc("id"), "ka-1")
            .build();
        sm.on_outbound_stanza(ping_iq);
        assert_eq!(sm.outbound_h(), 3);

        let token = sm.resume_token().unwrap();
        let mut sm_a = SmState::default();
        sm_a.restore_from_token(token);
        let resumed2 = Element::builder("resumed", ns::SM)
            .attr(crate::nc("previd"), "skew-id")
            .attr(crate::nc("h"), "2")
            .build();
        match sm_a.handle_element(&resumed2).unwrap() {
            SmEvent::Resumed { replay, .. } => assert!(replay.is_empty()),
            _ => panic!("expected Resumed"),
        }
        assert_eq!(sm_a.outbound_h(), 2);
        assert_eq!(sm_a.acked_outbound_h(), 2);
        assert_eq!(sm_a.unacked_len(), 0);

        // Next message gets seq=3 (not 4!) and clears cleanly on server `<a h="3"/>`.
        sm_a.on_outbound_stanza(msg("m3"));
        assert_eq!(sm_a.outbound_h(), 3);
        let ack3 = Element::builder("a", ns::SM).attr(crate::nc("h"), "3").build();
        sm_a.handle_element(&ack3).unwrap();
        assert_eq!(sm_a.unacked_len(), 0);

        // Case B: Unacked IQ followed by unacked message across SM resume (`<resumed h="3"/>`).
        let iq2 = Element::builder("iq", ns::JABBER_CLIENT)
            .attr(crate::nc("type"), "get")
            .attr(crate::nc("id"), "iq-2")
            .build();
        sm_a.on_outbound_stanza(iq2); // seq 4 (skipped on resume)
        sm_a.on_outbound_stanza(msg("m4")); // seq 5 -> renumbered to 4 on resume
        let token_b = sm_a.resume_token().unwrap();
        let mut sm_b = SmState::default();
        sm_b.restore_from_token(token_b);
        let resumed3 = Element::builder("resumed", ns::SM)
            .attr(crate::nc("previd"), "skew-id")
            .attr(crate::nc("h"), "3")
            .build();
        match sm_b.handle_element(&resumed3).unwrap() {
            SmEvent::Resumed { replay, .. } => {
                assert_eq!(replay.len(), 1);
                assert_eq!(replay[0].attr("id"), Some("m4"));
            }
            _ => panic!("expected Resumed"),
        }
        assert_eq!(sm_b.outbound_h(), 4);
        assert_eq!(sm_b.acked_outbound_h(), 3);
        assert_eq!(sm_b.unacked_len(), 1);

        let ack4 = Element::builder("a", ns::SM).attr(crate::nc("h"), "4").build();
        sm_b.handle_element(&ack4).unwrap();
        assert_eq!(sm_b.unacked_len(), 0);
        assert_eq!(sm_b.outbound_h(), 4);
        assert_eq!(sm_b.acked_outbound_h(), 4);
    }

    #[test]
    fn prune_acked_ignores_backward_or_stale_server_h_and_resumed_rejects_previd_mismatch() {
        let mut sm = SmState::default();
        let enabled = Element::builder("enabled", ns::SM)
            .attr(crate::nc("id"), "expected-sm-id")
            .attr(crate::nc("resume"), "true")
            .build();
        sm.handle_element(&enabled).unwrap();

        for i in 1..=5 {
            sm.on_outbound_stanza(msg(&format!("m{i}")));
        }
        // Server acks up to 3 -> 2 unacked remain (m4, m5).
        let ack3 = Element::builder("a", ns::SM).attr(crate::nc("h"), "3").build();
        assert_eq!(
            sm.handle_element(&ack3).unwrap(),
            SmEvent::Acked {
                server_h: 3,
                acked_count: 3,
            }
        );
        assert_eq!(sm.acked_outbound_h(), 3);
        assert_eq!(sm.outbound_h(), 5);
        assert_eq!(sm.unacked_len(), 2);

        // Stale / backward server_h=2 (and server_h=0) must NOT wipe unacked queue or rewind outbound_h.
        for stale in ["2", "1", "0"] {
            let stale_ack = Element::builder("a", ns::SM)
                .attr(crate::nc("h"), stale)
                .build();
            let ev = sm.handle_element(&stale_ack).unwrap();
            assert_eq!(
                ev,
                SmEvent::Acked {
                    server_h: stale.parse().unwrap(),
                    acked_count: 0,
                }
            );
            assert_eq!(sm.acked_outbound_h(), 3);
            assert_eq!(sm.outbound_h(), 5);
            assert_eq!(sm.unacked_len(), 2);
        }

        // Resuming with a mismatched previd must fail with Protocol error.
        let token = sm.resume_token().unwrap();
        let mut sm_res = SmState::default();
        sm_res.restore_from_token(token);
        let bad_resumed = Element::builder("resumed", ns::SM)
            .attr(crate::nc("previd"), "different-sm-id")
            .attr(crate::nc("h"), "3")
            .build();
        let err = sm_res
            .handle_resumed(&bad_resumed)
            .expect_err("mismatched previd must be rejected");
        assert!(matches!(err, XmppError::Protocol(ref msg) if msg.contains("previd mismatch")));
    }
}

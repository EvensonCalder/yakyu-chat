// @scope.file yakyu_xmpp.stanza.message
// @hash sha256:094a1e946b4b13e3
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// Build and parse rich XMPP message stanzas covering 1:1/groupchat messaging, OX (XEP-0373/0374), edits (XEP-0308), retractions (XEP-0424), reactions (XEP-0444), replies (XEP-0461), fallbacks (XEP-0428), receipts (XEP-0184), chat states (XEP-0085), chat markers (XEP-0333), stanza/origin IDs (XEP-0359), delays (XEP-0203), carbons (XEP-0280), SFS/ESFS (XEP-0447/0448), OOB (XEP-0066), forwarded copies (XEP-0297), Fluux polls, and saved messages.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use minidom::Element;
use serde::{Deserialize, Serialize};

use crate::error::{Result, XmppError};
use crate::ns;
use crate::stanza::{next_id, MessageType};

/// XEP-0085 Chat State Notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatState {
    Active,
    Composing,
    Paused,
    Inactive,
    Gone,
}

impl ChatState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Composing => "composing",
            Self::Paused => "paused",
            Self::Inactive => "inactive",
            Self::Gone => "gone",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "active" => Some(Self::Active),
            "composing" => Some(Self::Composing),
            "paused" => Some(Self::Paused),
            "inactive" => Some(Self::Inactive),
            "gone" => Some(Self::Gone),
            _ => None,
        }
    }
}

/// XEP-0333 Chat Marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChatMarker {
    Markable,
    Received(String),
    Displayed(String),
    Acknowledged(String),
}

/// XEP-0184 Message Delivery Receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Receipt {
    Request,
    Received(String),
}

/// XEP-0461 Message Reply reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyTo {
    pub to: Option<String>,
    pub id: String,
}

/// XEP-0428 Fallback indication (`<fallback for='...'><body start='..' end='..'/></fallback>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackIndication {
    pub for_ns: String,
    pub body_start: Option<usize>,
    pub body_end: Option<usize>,
}

/// XEP-0359 Unique and Stable Stanza ID (`<stanza-id id='...' by='...'/>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StanzaId {
    pub id: String,
    pub by: String,
}

/// XEP-0280 Message Carbons wrapper direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CarbonDirection {
    Sent,
    Received,
}

/// XEP-0448 Encrypted SFS parameters (AES-256-GCM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEncryption {
    pub cipher: String,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
}

/// XEP-0264 Thumbnail metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThumbnailInfo {
    pub uri: String,
    pub media_type: String,
    pub width: u32,
    pub height: u32,
}

/// XEP-0447 Stateless File Sharing / XEP-0066 OOB attachment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttachment {
    pub url: String,
    pub name: Option<String>,
    pub media_type: Option<String>,
    pub size: Option<u64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub thumbnail: Option<ThumbnailInfo>,
    pub encryption: Option<FileEncryption>,
    pub desc: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

/// XEP-0372 message reference (mention, room link, or data range).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReference {
    pub ref_type: String,
    pub uri: Option<String>,
    pub begin: Option<usize>,
    pub end: Option<usize>,
    pub anchor: Option<String>,
}

/// XEP-0422 / OpenGraph link preview parsed from `<apply-to xmlns='urn:xmpp:fasten:0'>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkPreviewFastening {
    pub target_id: String,
    pub url: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub image: Option<String>,
    pub site_name: Option<String>,
}

/// XEP-0297 Forwarded copy embedded in a message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardedCopy {
    pub from: Option<String>,
    pub to: Option<String>,
    pub id: Option<String>,
    pub body: Option<String>,
    pub delay_stamp: Option<String>,
    #[serde(default)]
    pub msg_type: Option<String>,
    #[serde(default)]
    pub stanza_id: Option<String>,
    #[serde(default)]
    pub stanza_id_by: Option<String>,
    #[serde(default)]
    pub origin_id: Option<String>,
    #[serde(default)]
    pub occupant_id: Option<String>,
}

/// Fluux Poll option (`urn:fluux:poll:0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollOption {
    pub emoji: String,
    pub label: String,
}

/// Fluux Poll payload (`<poll xmlns='urn:fluux:poll:0'>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollDefinition {
    pub title: String,
    pub description: Option<String>,
    pub options: Vec<PollOption>,
    pub allow_multiple: bool,
    pub hide_results: bool,
    pub deadline: Option<String>,
}

/// Fluux Poll tally entry inside `<poll-closed>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollTally {
    pub emoji: String,
    pub label: String,
    pub count: u32,
    pub voters: Vec<String>,
}

/// Fluux Poll closed announcement (`<poll-closed xmlns='urn:fluux:poll:0'>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollClosed {
    pub message_id: String,
    pub title: String,
    pub description: Option<String>,
    pub tallies: Vec<PollTally>,
}

/// Message mutation / signal payloads carried on a `<message>` stanza.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageUpdate {
    /// XEP-0308 Last Message Correction (`<replace id='...'/>`).
    Edit { target_id: String },
    /// XEP-0424 Message Retraction (`<retract id='...'/>`).
    Retract { target_id: String },
    /// XEP-0424 Retraction Tombstone (`<retracted stamp='...'/>`).
    RetractedTombstone { stamp: Option<String> },
    /// XEP-0444 Message Reactions (`<reactions id='...'><reaction>...</reaction></reactions>`).
    Reactions {
        target_id: String,
        emojis: Vec<String>,
    },
}

/// Parsed representation of an XMPP `<message>` stanza (unwrapping XEP-0280 Carbons when present).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub msg_type: MessageType,
    pub body: Option<String>,
    pub subject: Option<String>,
    pub thread: Option<String>,
    /// XEP-0359 `<origin-id id='...'/>`.
    pub origin_id: Option<String>,
    /// XEP-0359 `<stanza-id id='...' by='...'/>` entries.
    pub stanza_ids: Vec<StanzaId>,
    /// XEP-0421 MUC `<occupant-id id='...'/>`.
    pub occupant_id: Option<String>,
    /// Real sender JID extracted from XEP-0045 `<x xmlns='http://jabber.org/protocol/muc#user'><item jid='...'/></x>`
    /// (present on non-anonymous MUC live messages and MAM archives).
    pub muc_sender_jid: Option<String>,
    /// True when `<x xmlns='http://jabber.org/protocol/muc#user'/>` is present (XEP-0045 MUC whispers).
    pub has_muc_user: bool,
    /// XEP-0203 / XEP-0091 delay stamp (RFC 3339).
    pub delay_stamp: Option<String>,
    /// XEP-0280 Carbon wrapper direction if this message arrived as a carbon copy.
    pub carbon: Option<CarbonDirection>,
    /// Outer `<message from='...'>` attribute of the XEP-0280 Carbon wrapper, preserved
    /// for XEP-0280 §9 sender verification (`from` MUST be absent or our own bare JID).
    pub carbon_outer_from: Option<String>,
    /// XEP-0373/0374 raw decoded OpenPGP `<openpgp xmlns='urn:xmpp:openpgp:0'>` binary payload.
    pub openpgp_payload: Option<Vec<u8>>,
    /// XEP-0380 Explicit Message Encryption namespace if present.
    pub eme_namespace: Option<String>,
    /// XEP-0308 / XEP-0424 / XEP-0444 mutation or signal, if any.
    pub update: Option<MessageUpdate>,
    /// XEP-0461 Reply reference.
    pub reply: Option<ReplyTo>,
    /// XEP-0428 Fallback indications.
    pub fallbacks: Vec<FallbackIndication>,
    /// XEP-0184 Receipt request or acknowledgement.
    pub receipt: Option<Receipt>,
    /// XEP-0085 Chat State Notification.
    pub chat_state: Option<ChatState>,
    /// XEP-0333 Chat Marker.
    pub chat_marker: Option<ChatMarker>,
    /// XEP-0447/0448 SFS or XEP-0066 OOB attachment.
    pub attachment: Option<FileAttachment>,
    /// XEP-0297 embedded forwarded copy.
    pub forwarded_copy: Option<ForwardedCopy>,
    /// Fluux poll definition.
    pub poll: Option<PollDefinition>,
    /// Fluux poll closed announcement.
    pub poll_closed: Option<PollClosed>,
    /// XEP-0372 `<reference>` elements (mentions, room links, forward fallbacks).
    #[serde(default)]
    pub references: Vec<MessageReference>,
    /// `<mention-all>` flag (`urn:xmpp:mention-all:0` or `urn:fluux:mentions:0`).
    #[serde(default)]
    pub mention_all: bool,
    /// XEP-0393 `<no-styling xmlns='urn:xmpp:styling:0'/>`.
    #[serde(default)]
    pub no_styling: bool,
    /// XEP-0422 OGP link preview fastening (`<apply-to xmlns='urn:xmpp:fasten:0'>`).
    #[serde(default)]
    pub link_preview: Option<LinkPreviewFastening>,
    /// Explicit XEP-0334 `<store/>` hint.
    #[serde(default)]
    pub hint_store: bool,
    /// Explicit XEP-0334 `<no-store/>` hint.
    #[serde(default)]
    pub hint_no_store: bool,
}

impl Default for ChatMessage {
    fn default() -> Self {
        Self {
            id: None,
            from: None,
            to: None,
            msg_type: MessageType::Chat,
            body: None,
            subject: None,
            thread: None,
            origin_id: None,
            stanza_ids: Vec::new(),
            occupant_id: None,
            muc_sender_jid: None,
            has_muc_user: false,
            delay_stamp: None,
            carbon: None,
            carbon_outer_from: None,
            openpgp_payload: None,
            eme_namespace: None,
            update: None,
            reply: None,
            fallbacks: Vec::new(),
            receipt: None,
            chat_state: None,
            chat_marker: None,
            attachment: None,
            forwarded_copy: None,
            poll: None,
            poll_closed: None,
            references: Vec::new(),
            mention_all: false,
            no_styling: false,
            link_preview: None,
            hint_store: false,
            hint_no_store: false,
        }
    }
}

/// Build a `<message>` stanza from a [`ChatMessage`] descriptor.
pub fn build_message(msg: &ChatMessage) -> Element {
    let mut b = Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), msg.msg_type.as_str());
    if let Some(id) = &msg.id {
        b = b.attr(crate::nc("id"), id.as_str());
    }
    if let Some(to) = &msg.to {
        b = b.attr(crate::nc("to"), to.as_str());
    }
    if let Some(from) = &msg.from {
        b = b.attr(crate::nc("from"), from.as_str());
    }
    if let Some(body) = &msg.body {
        b = b.append(
            Element::builder("body", ns::JABBER_CLIENT)
                .append(body.as_str())
                .build(),
        );
    }
    if let Some(subject) = &msg.subject {
        b = b.append(
            Element::builder("subject", ns::JABBER_CLIENT)
                .append(subject.as_str())
                .build(),
        );
    }
    if let Some(thread) = &msg.thread {
        b = b.append(
            Element::builder("thread", ns::JABBER_CLIENT)
                .append(thread.as_str())
                .build(),
        );
    }
    if let Some(oid) = &msg.origin_id {
        b = b.append(
            Element::builder("origin-id", ns::SID)
                .attr(crate::nc("id"), oid.as_str())
                .build(),
        );
    }
    for sid in &msg.stanza_ids {
        b = b.append(
            Element::builder("stanza-id", ns::SID)
                .attr(crate::nc("id"), sid.id.as_str())
                .attr(crate::nc("by"), sid.by.as_str())
                .build(),
        );
    }
    if let Some(occ) = &msg.occupant_id {
        b = b.append(
            Element::builder("occupant-id", ns::OCCUPANT_ID)
                .attr(crate::nc("id"), occ.as_str())
                .build(),
        );
    }
    if let Some(ox_bytes) = &msg.openpgp_payload {
        b = b.append(
            Element::builder("openpgp", ns::OPENPGP)
                .append(B64.encode(ox_bytes))
                .build(),
        );
        b = b.append(
            Element::builder("encryption", ns::EME)
                .attr(crate::nc("namespace"), ns::OPENPGP)
                .attr(crate::nc("name"), "OpenPGP for XMPP")
                .build(),
        );
    } else if let Some(eme) = &msg.eme_namespace {
        b = b.append(
            Element::builder("encryption", ns::EME)
                .attr(crate::nc("namespace"), eme.as_str())
                .build(),
        );
    }
    if let Some(update) = &msg.update {
        match update {
            MessageUpdate::Edit { target_id } => {
                b = b.append(
                    Element::builder("replace", ns::MESSAGE_CORRECT)
                        .attr(crate::nc("id"), target_id.as_str())
                        .build(),
                );
            }
            MessageUpdate::Retract { target_id } => {
                b = b.append(
                    Element::builder("retract", ns::MESSAGE_RETRACT)
                        .attr(crate::nc("id"), target_id.as_str())
                        .build(),
                );
            }
            MessageUpdate::RetractedTombstone { stamp } => {
                let mut r = Element::builder("retracted", ns::MESSAGE_RETRACT);
                if let Some(s) = stamp {
                    r = r.attr(crate::nc("stamp"), s.as_str());
                }
                b = b.append(r.build());
            }
            MessageUpdate::Reactions { target_id, emojis } => {
                let mut rx = Element::builder("reactions", ns::REACTIONS)
                    .attr(crate::nc("id"), target_id.as_str());
                for emoji in emojis {
                    rx = rx.append(
                        Element::builder("reaction", ns::REACTIONS)
                            .append(emoji.as_str())
                            .build(),
                    );
                }
                b = b.append(rx.build());
            }
        }
    }
    if let Some(reply) = &msg.reply {
        let mut r = Element::builder("reply", ns::REPLY).attr(crate::nc("id"), reply.id.as_str());
        if let Some(to) = &reply.to {
            r = r.attr(crate::nc("to"), to.as_str());
        }
        b = b.append(r.build());
    }
    for fb in &msg.fallbacks {
        let mut f = Element::builder("fallback", ns::FALLBACK).attr(crate::nc("for"), fb.for_ns.as_str());
        if fb.body_start.is_some() || fb.body_end.is_some() {
            let mut body_fb = Element::builder("body", ns::FALLBACK);
            if let Some(s) = fb.body_start {
                body_fb = body_fb.attr(crate::nc("start"), s.to_string());
            }
            if let Some(e) = fb.body_end {
                body_fb = body_fb.attr(crate::nc("end"), e.to_string());
            }
            f = f.append(body_fb.build());
        } else {
            f = f.append(Element::builder("body", ns::FALLBACK).build());
        }
        b = b.append(f.build());
    }
    if let Some(receipt) = &msg.receipt {
        match receipt {
            Receipt::Request => {
                b = b.append(Element::builder("request", ns::RECEIPTS).build());
            }
            Receipt::Received(id) => {
                b = b.append(
                    Element::builder("received", ns::RECEIPTS)
                        .attr(crate::nc("id"), id.as_str())
                        .build(),
                );
            }
        }
    }
    if let Some(state) = msg.chat_state {
        b = b.append(Element::builder(state.as_str(), ns::CHATSTATES).build());
    }
    if let Some(marker) = &msg.chat_marker {
        match marker {
            ChatMarker::Markable => {
                b = b.append(Element::builder("markable", ns::CHAT_MARKERS).build());
            }
            ChatMarker::Received(id) => {
                b = b.append(
                    Element::builder("received", ns::CHAT_MARKERS)
                        .attr(crate::nc("id"), id.as_str())
                        .build(),
                );
            }
            ChatMarker::Displayed(id) => {
                b = b.append(
                    Element::builder("displayed", ns::CHAT_MARKERS)
                        .attr(crate::nc("id"), id.as_str())
                        .build(),
                );
            }
            ChatMarker::Acknowledged(id) => {
                b = b.append(
                    Element::builder("acknowledged", ns::CHAT_MARKERS)
                        .attr(crate::nc("id"), id.as_str())
                        .build(),
                );
            }
        }
    }
    if let Some(att) = &msg.attachment {
        b = b.append(build_sfs_element(att));
        if att.encryption.is_none() {
            b = b.append(build_oob_element(att));
        }
    }
    if let Some(fwd) = &msg.forwarded_copy {
        b = b.append(build_forwarded_copy(fwd));
    }
    for r in &msg.references {
        b = b.append(build_reference_element(r));
    }
    if msg.mention_all {
        b = b.append(Element::builder("mention-all", ns::MENTION_ALL).build());
    }
    if msg.no_styling {
        b = b.append(Element::builder("no-styling", ns::STYLING).build());
    }
    if let Some(poll) = &msg.poll {
        b = b.append(build_poll_element(poll));
    }
    if let Some(closed) = &msg.poll_closed {
        b = b.append(build_poll_closed_element(closed));
    }
    if let Some(stamp) = &msg.delay_stamp {
        b = b.append(
            Element::builder("delay", ns::DELAY)
                .attr(crate::nc("stamp"), stamp.as_str())
                .build(),
        );
    }
    if msg.has_muc_user {
        b = b.append(Element::builder("x", ns::MUC_USER).build());
    }
    if msg.hint_store {
        b = b.append(Element::builder("store", ns::HINTS).build());
    } else if msg.hint_no_store {
        b = b.append(Element::builder("no-store", ns::HINTS).build());
    }
    b.build()
}

/// Build an OX (XEP-0373 / XEP-0374) encrypted 1:1 chat message carrying raw `<openpgp>` bytes + EME + fallback body + `<store/>`.
pub fn build_ox_message(to: &str, id: &str, signcrypt_bytes: &[u8]) -> Element {
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), to)
        .attr(crate::nc("type"), "chat")
        .attr(crate::nc("id"), id)
        .append(
            Element::builder("openpgp", ns::OPENPGP)
                .append(B64.encode(signcrypt_bytes))
                .build(),
        )
        .append(
            Element::builder("encryption", ns::EME)
                .attr(crate::nc("namespace"), ns::OPENPGP)
                .attr(crate::nc("name"), "OpenPGP for XMPP")
                .build(),
        )
        .append(
            Element::builder("body", ns::JABBER_CLIENT)
                .append("This message is encrypted with OpenPGP for XMPP (XEP-0373).")
                .build(),
        )
        .append(
            Element::builder("fallback", ns::FALLBACK)
                .attr(crate::nc("for"), ns::OPENPGP)
                .append(Element::builder("body", ns::FALLBACK).build())
                .build(),
        )
        .append(
            Element::builder("origin-id", ns::SID)
                .attr(crate::nc("id"), id)
                .build(),
        )
        .append(Element::builder("request", ns::RECEIPTS).build())
        .append(Element::builder("markable", ns::CHAT_MARKERS).build())
        .append(Element::builder("store", ns::HINTS).build())
        .build()
}

/// Build a XEP-0373 encrypted signal stanza (reactions, retractions) with NO outer `<body>`,
/// NO `<request/>`, NO `<markable/>`, and with `<origin-id/>` + `<store/>` so servers archive
/// the mutation cleanly without displaying bogus "[Encrypted message]" bubbles in legacy clients.
pub fn build_ox_signal_message(
    to: &str,
    id: &str,
    signcrypt_bytes: &[u8],
    is_groupchat: bool,
) -> Element {
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), to)
        .attr(
            crate::nc("type"),
            if is_groupchat { "groupchat" } else { "chat" },
        )
        .attr(crate::nc("id"), id)
        .append(
            Element::builder("openpgp", ns::OPENPGP)
                .append(B64.encode(signcrypt_bytes))
                .build(),
        )
        .append(
            Element::builder("encryption", ns::EME)
                .attr(crate::nc("namespace"), ns::OPENPGP)
                .attr(crate::nc("name"), "OpenPGP for XMPP")
                .build(),
        )
        .append(
            Element::builder("origin-id", ns::SID)
                .attr(crate::nc("id"), id)
                .build(),
        )
        .append(Element::builder("store", ns::HINTS).build())
        .build()
}

/// Build an XEP-0372 `<reference xmlns='urn:xmpp:reference:0'>` element.
pub fn build_reference_element(r: &MessageReference) -> Element {
    let mut el = Element::builder("reference", ns::REFERENCE)
        .attr(crate::nc("type"), r.ref_type.as_str());
    if let Some(uri) = &r.uri {
        el = el.attr(crate::nc("uri"), uri.as_str());
    }
    if let Some(begin) = r.begin {
        el = el.attr(crate::nc("begin"), begin.to_string());
    }
    if let Some(end) = r.end {
        el = el.attr(crate::nc("end"), end.to_string());
    }
    if let Some(anchor) = &r.anchor {
        el = el.attr(crate::nc("anchor"), anchor.as_str());
    }
    el.build()
}

/// Build a XEP-0373 encrypted fastening stanza (e.g., OGP link preview) with no outer `<body>`
/// and `<no-store/>` hint, matching Fluux SDK `Chat.sendLinkPreview`.
pub fn build_ox_fastening_message(
    to: &str,
    id: &str,
    signcrypt_bytes: &[u8],
    is_groupchat: bool,
) -> Element {
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), to)
        .attr(
            crate::nc("type"),
            if is_groupchat { "groupchat" } else { "chat" },
        )
        .attr(crate::nc("id"), id)
        .append(
            Element::builder("openpgp", ns::OPENPGP)
                .append(B64.encode(signcrypt_bytes))
                .build(),
        )
        .append(
            Element::builder("encryption", ns::EME)
                .attr(crate::nc("namespace"), ns::OPENPGP)
                .attr(crate::nc("name"), "OpenPGP for XMPP")
                .build(),
        )
        .append(Element::builder("no-store", ns::HINTS).build())
        .build()
}

/// Build a XEP-0280 Message Carbons `<enable/>` IQ.
pub fn build_carbons_enable_iq(id: Option<&str>) -> Element {
    let iq_id = id.map(str::to_owned).unwrap_or_else(|| next_id("carbons"));
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"), iq_id)
        .append(Element::builder("enable", ns::CARBONS).build())
        .build()
}

/// Build a XEP-0280 Message Carbons `<disable/>` IQ.
pub fn build_carbons_disable_iq(id: Option<&str>) -> Element {
    let iq_id = id.map(str::to_owned).unwrap_or_else(|| next_id("carbons"));
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"), iq_id)
        .append(Element::builder("disable", ns::CARBONS).build())
        .build()
}

/// Build a XEP-0447 Stateless File Sharing `<file-sharing xmlns='urn:xmpp:sfs:0'>` element (with optional XEP-0448 ESFS).
pub fn build_sfs_element(att: &FileAttachment) -> Element {
    let disposition = att
        .media_type
        .as_deref()
        .map(|m| {
            let l = m.to_ascii_lowercase();
            if l.starts_with("image/") || l.starts_with("video/") || l.starts_with("audio/") {
                "inline"
            } else {
                "attachment"
            }
        })
        .unwrap_or("attachment");

    let mut file = Element::builder("file", ns::FILE_METADATA);
    if let Some(mt) = &att.media_type {
        file = file.append(
            Element::builder("media-type", ns::FILE_METADATA)
                .append(mt.as_str())
                .build(),
        );
    }
    if let Some(name) = &att.name {
        file = file.append(
            Element::builder("name", ns::FILE_METADATA)
                .append(name.as_str())
                .build(),
        );
    }
    if let Some(desc) = &att.desc {
        file = file.append(
            Element::builder("desc", ns::FILE_METADATA)
                .append(desc.as_str())
                .build(),
        );
    }
    if let Some(sz) = att.size {
        file = file.append(
            Element::builder("size", ns::FILE_METADATA)
                .append(sz.to_string())
                .build(),
        );
    }
    if let Some(w) = att.width {
        file = file.append(
            Element::builder("width", ns::FILE_METADATA)
                .append(w.to_string())
                .build(),
        );
    }
    if let Some(h) = att.height {
        file = file.append(
            Element::builder("height", ns::FILE_METADATA)
                .append(h.to_string())
                .build(),
        );
    }
    if let Some(dur) = att.duration_ms {
        file = file.append(
            Element::builder("length", ns::FILE_METADATA)
                .append(dur.to_string())
                .build(),
        );
    }
    if let Some(thumb) = &att.thumbnail {
        // Include thumbnail inside SFS `<file>` for both plaintext thumbnails AND encrypted SFS
        // attachments (which ride inside OX `<signcrypt>`), so `build_message` never drops an
        // encrypted `aesgcm://` thumbnail when OOB is omitted.
        let is_aesgcm_thumb = thumb.uri.trim().to_ascii_lowercase().starts_with("aesgcm://");
        if !is_aesgcm_thumb || att.encryption.is_some() {
            file = file.append(
                Element::builder("thumbnail", ns::THUMBS)
                    .attr(crate::nc("uri"), thumb.uri.as_str())
                    .attr(crate::nc("media-type"), thumb.media_type.as_str())
                    .attr(crate::nc("width"), thumb.width.to_string())
                    .attr(crate::nc("height"), thumb.height.to_string())
                    .build(),
            );
        }
    }

    let url_data = Element::builder("url-data", ns::URL_DATA)
        .attr(crate::nc("target"), att.url.as_str())
        .build();

    let source_child = if let Some(enc) = &att.encryption {
        Element::builder("encrypted", ns::ESFS)
            .attr(crate::nc("cipher"), enc.cipher.as_str())
            .append(
                Element::builder("key", ns::ESFS)
                    .append(B64.encode(&enc.key))
                    .build(),
            )
            .append(
                Element::builder("iv", ns::ESFS)
                    .append(B64.encode(&enc.iv))
                    .build(),
            )
            .append(
                Element::builder("sources", ns::SFS)
                    .append(url_data)
                    .build(),
            )
            .build()
    } else {
        url_data
    };

    Element::builder("file-sharing", ns::SFS)
        .attr(crate::nc("disposition"), disposition)
        .append(file.build())
        .append(
            Element::builder("sources", ns::SFS)
                .append(source_child)
                .build(),
        )
        .build()
}

/// Build a XEP-0066 `<x xmlns='jabber:x:oob'>` element (including encrypted `aesgcm://` thumbnail if present).
pub fn build_oob_element(att: &FileAttachment) -> Element {
    let mut oob = Element::builder("x", ns::OOB).append(
        Element::builder("url", ns::OOB)
            .append(att.url.as_str())
            .build(),
    );
    if let Some(desc) = att.desc.as_deref().or(att.name.as_deref()) {
        oob = oob.append(Element::builder("desc", ns::OOB).append(desc).build());
    }
    if let Some(thumb) = &att.thumbnail {
        oob = oob.append(
            Element::builder("thumbnail", ns::THUMBS)
                .attr(crate::nc("uri"), thumb.uri.as_str())
                .attr(crate::nc("media-type"), thumb.media_type.as_str())
                .attr(crate::nc("width"), thumb.width.to_string())
                .attr(crate::nc("height"), thumb.height.to_string())
                .build(),
        );
    }
    oob.build()
}

/// Build a standalone XEP-0446 `<file xmlns='urn:xmpp:file:metadata:0'>` element.
pub fn build_file_metadata_element(att: &FileAttachment) -> Element {
    let mut file = Element::builder("file", ns::FILE_METADATA);
    if let Some(mt) = &att.media_type {
        file = file.append(Element::builder("media-type", ns::FILE_METADATA).append(mt.as_str()).build());
    }
    if let Some(name) = &att.name {
        file = file.append(Element::builder("name", ns::FILE_METADATA).append(name.as_str()).build());
    }
    if let Some(sz) = att.size {
        file = file.append(Element::builder("size", ns::FILE_METADATA).append(sz.to_string()).build());
    }
    if let Some(w) = att.width {
        file = file.append(Element::builder("width", ns::FILE_METADATA).append(w.to_string()).build());
    }
    if let Some(h) = att.height {
        file = file.append(Element::builder("height", ns::FILE_METADATA).append(h.to_string()).build());
    }
    if let Some(dur) = att.duration_ms {
        file = file.append(Element::builder("length", ns::FILE_METADATA).append(dur.to_string()).build());
    }
    file.build()
}

/// Build a XEP-0297 `<forwarded xmlns='urn:xmpp:forward:0'>` wrapper.
pub fn build_forwarded_copy(fwd: &ForwardedCopy) -> Element {
    let mut f = Element::builder("forwarded", ns::FORWARD);
    if let Some(stamp) = &fwd.delay_stamp {
        f = f.append(
            Element::builder("delay", ns::DELAY)
                .attr(crate::nc("stamp"), stamp.as_str())
                .build(),
        );
    }
    let mut m = Element::builder("message", ns::JABBER_CLIENT);
    if let Some(ty) = &fwd.msg_type {
        m = m.attr(crate::nc("type"), ty.as_str());
    }
    if let Some(from) = &fwd.from {
        m = m.attr(crate::nc("from"), from.as_str());
    }
    if let Some(to) = &fwd.to {
        m = m.attr(crate::nc("to"), to.as_str());
    }
    if let Some(id) = &fwd.id {
        m = m.attr(crate::nc("id"), id.as_str());
    }
    if let Some(oid) = &fwd.origin_id {
        m = m.append(
            Element::builder("origin-id", ns::SID)
                .attr(crate::nc("id"), oid.as_str())
                .build(),
        );
    }
    if let (Some(sid), Some(by)) = (&fwd.stanza_id, &fwd.stanza_id_by) {
        m = m.append(
            Element::builder("stanza-id", ns::SID)
                .attr(crate::nc("id"), sid.as_str())
                .attr(crate::nc("by"), by.as_str())
                .build(),
        );
    }
    if let Some(occ) = &fwd.occupant_id {
        m = m.append(
            Element::builder("occupant-id", ns::OCCUPANT_ID)
                .attr(crate::nc("id"), occ.as_str())
                .build(),
        );
    }
    if let Some(body) = &fwd.body {
        m = m.append(
            Element::builder("body", ns::JABBER_CLIENT)
                .append(body.as_str())
                .build(),
        );
    }
    f.append(m.build()).build()
}

/// Build a Fluux `<poll xmlns='urn:fluux:poll:0'>` element.
pub fn build_poll_element(poll: &PollDefinition) -> Element {
    let mut p = Element::builder("poll", ns::FLUUX_POLL);
    if poll.allow_multiple {
        p = p.attr(crate::nc("allow-multiple"), "true");
    }
    if poll.hide_results {
        p = p.attr(crate::nc("hide-results"), "true");
    }
    if let Some(dl) = &poll.deadline {
        p = p.attr(crate::nc("deadline"), dl.as_str());
    }
    p = p.append(
        Element::builder("title", ns::FLUUX_POLL)
            .append(poll.title.as_str())
            .build(),
    );
    if let Some(desc) = &poll.description {
        p = p.append(
            Element::builder("description", ns::FLUUX_POLL)
                .append(desc.as_str())
                .build(),
        );
    }
    for opt in &poll.options {
        p = p.append(
            Element::builder("option", ns::FLUUX_POLL)
                .attr(crate::nc("emoji"), opt.emoji.as_str())
                .append(opt.label.as_str())
                .build(),
        );
    }
    p.build()
}

/// Build a Fluux `<poll-closed xmlns='urn:fluux:poll:0'>` element.
pub fn build_poll_closed_element(closed: &PollClosed) -> Element {
    let mut p = Element::builder("poll-closed", ns::FLUUX_POLL)
        .attr(crate::nc("message-id"), closed.message_id.as_str())
        .append(
            Element::builder("title", ns::FLUUX_POLL)
                .append(closed.title.as_str())
                .build(),
        );
    if let Some(desc) = &closed.description {
        p = p.append(
            Element::builder("description", ns::FLUUX_POLL)
                .append(desc.as_str())
                .build(),
        );
    }
    for t in &closed.tallies {
        let mut te = Element::builder("tally", ns::FLUUX_POLL)
            .attr(crate::nc("emoji"), t.emoji.as_str())
            .attr(crate::nc("label"), t.label.as_str())
            .attr(crate::nc("count"), t.count.to_string());
        if !t.voters.is_empty() {
            te = te.attr(crate::nc("voters"), t.voters.join(","));
        }
        p = p.append(te.build());
    }
    p.build()
}

/// Build an XEP-0422 `<apply-to xmlns='urn:xmpp:fasten:0' id='{target_id}'>` element carrying
/// interop-compatible OGP `<meta xmlns='http://www.w3.org/1999/xhtml' property='og:...' content='...'/>` children.
pub fn build_link_preview_fastening(
    target_id: &str,
    url: &str,
    title: Option<&str>,
    description: Option<&str>,
    image_url: Option<&str>,
    site_name: Option<&str>,
) -> Element {
    let meta = |prop: &str, content: &str| {
        Element::builder("meta", ns::XHTML)
            .attr(crate::nc("property"), prop)
            .attr(crate::nc("content"), content)
            .build()
    };
    let mut apply = Element::builder("apply-to", ns::FASTEN)
        .attr(crate::nc("id"), target_id)
        .append(meta("og:url", url));
    if let Some(t) = title.filter(|s| !s.is_empty()) {
        apply = apply.append(meta("og:title", t));
    }
    if let Some(d) = description.filter(|s| !s.is_empty()) {
        apply = apply.append(meta("og:description", d));
    }
    if let Some(img) = image_url.filter(|s| !s.is_empty()) {
        apply = apply.append(meta("og:image", img));
    }
    if let Some(sn) = site_name.filter(|s| !s.is_empty()) {
        apply = apply.append(meta("og:site_name", sn));
    }
    apply.build()
}

/// Build a `<message>` stanza fastening an OGP link preview to `target_id` (with `<no-store/>`).
#[allow(clippy::too_many_arguments)]
pub fn build_link_preview_message(
    to: &str,
    target_id: &str,
    url: &str,
    title: Option<&str>,
    description: Option<&str>,
    image_url: Option<&str>,
    site_name: Option<&str>,
    is_groupchat: bool,
) -> Element {
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("id"), next_id("preview"))
        .attr(crate::nc("to"), to)
        .attr(
            crate::nc("type"),
            if is_groupchat { "groupchat" } else { "chat" },
        )
        .append(build_link_preview_fastening(
            target_id,
            url,
            title,
            description,
            image_url,
            site_name,
        ))
        .append(Element::builder("no-store", ns::HINTS).build())
        .build()
}

/// Parse an incoming `<message>` stanza into a [`ChatMessage`], unwrapping XEP-0280 Carbons if present.
pub fn parse_message(el: &Element) -> Result<ChatMessage> {
    if el.name() != "message" {
        return Err(XmppError::Protocol(format!(
            "expected <message>, got <{}>",
            el.name()
        )));
    }

    // Check for XEP-0280 Message Carbons wrapper (`<sent>` or `<received>`).
    // Never unwrap Carbons on `type='error'` bounces (which echo original payloads) or
    // `type='groupchat'` (MUC messages are never Carbons).
    // Reject nested `<sent>` / `<received>` wrappers inside the forwarded message (XEP-0280 §9).
    if !matches!(el.attr("type"), Some("error" | "groupchat")) {
        let outer_from = el.attr("from").map(str::to_owned);
        if let Some(sent) = el.get_child("sent", ns::CARBONS) {
            if let Some(fwd) = sent.get_child("forwarded", ns::FORWARD) {
                if let Some(inner) = fwd.get_child("message", ns::JABBER_CLIENT) {
                    if inner.get_child("sent", ns::CARBONS).is_some()
                        || inner.get_child("received", ns::CARBONS).is_some()
                    {
                        return Err(XmppError::Protocol(
                            "rejected nested XEP-0280 Carbons wrapper".into(),
                        ));
                    }
                    let mut msg = parse_inner_message(inner)?;
                    msg.carbon = Some(CarbonDirection::Sent);
                    msg.carbon_outer_from = outer_from;
                    if msg.delay_stamp.is_none() {
                        msg.delay_stamp = extract_delay_stamp(fwd);
                    }
                    return Ok(msg);
                }
            }
        }
        if let Some(recv) = el.get_child("received", ns::CARBONS) {
            if let Some(fwd) = recv.get_child("forwarded", ns::FORWARD) {
                if let Some(inner) = fwd.get_child("message", ns::JABBER_CLIENT) {
                    if inner.get_child("sent", ns::CARBONS).is_some()
                        || inner.get_child("received", ns::CARBONS).is_some()
                    {
                        return Err(XmppError::Protocol(
                            "rejected nested XEP-0280 Carbons wrapper".into(),
                        ));
                    }
                    let mut msg = parse_inner_message(inner)?;
                    msg.carbon = Some(CarbonDirection::Received);
                    msg.carbon_outer_from = outer_from;
                    if msg.delay_stamp.is_none() {
                        msg.delay_stamp = extract_delay_stamp(fwd);
                    }
                    return Ok(msg);
                }
            }
        }
    }

    parse_inner_message(el)
}

fn extract_delay_stamp(parent: &Element) -> Option<String> {
    parent
        .get_child("delay", ns::DELAY)
        .and_then(|d| d.attr("stamp"))
        .or_else(|| {
            parent
                .get_child("x", ns::DELAY_LEGACY)
                .and_then(|d| d.attr("stamp"))
        })
        .map(str::to_owned)
}

fn parse_inner_message(el: &Element) -> Result<ChatMessage> {
    let mut msg = ChatMessage {
        id: el.attr("id").map(str::to_owned),
        from: el.attr("from").map(str::to_owned),
        to: el.attr("to").map(str::to_owned),
        msg_type: MessageType::parse(el.attr("type")),
        body: el
            .get_child("body", ns::JABBER_CLIENT)
            .map(|b| b.text()),
        subject: el
            .get_child("subject", ns::JABBER_CLIENT)
            .map(|s| s.text()),
        thread: el
            .get_child("thread", ns::JABBER_CLIENT)
            .map(|t| t.text()),
        origin_id: el
            .get_child("origin-id", ns::SID)
            .and_then(|o| o.attr("id"))
            .map(str::to_owned),
        stanza_ids: el
            .children()
            .filter(|c| c.is("stanza-id", ns::SID))
            .filter_map(|s| {
                Some(StanzaId {
                    id: s.attr("id")?.to_owned(),
                    by: s.attr("by")?.to_owned(),
                })
            })
            .collect(),
        occupant_id: el
            .get_child("occupant-id", ns::OCCUPANT_ID)
            .and_then(|o| o.attr("id"))
            .map(str::to_owned),
        muc_sender_jid: el
            .get_child("x", ns::MUC_USER)
            .and_then(|x| x.get_child("item", ns::MUC_USER))
            .and_then(|item| item.attr("jid"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        has_muc_user: el.get_child("x", ns::MUC_USER).is_some(),
        delay_stamp: extract_delay_stamp(el),
        eme_namespace: el
            .get_child("encryption", ns::EME)
            .and_then(|e| e.attr("namespace"))
            .map(str::to_owned),
        ..ChatMessage::default()
    };

    // OX payload (XEP-0373 / XEP-0374)
    if let Some(ox) = el.get_child("openpgp", ns::OPENPGP) {
        let cleaned: String = ox.text().chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = B64
            .decode(&cleaned)
            .map_err(|e| XmppError::Protocol(format!("invalid base64 in <openpgp>: {e}")))?;
        msg.openpgp_payload = Some(bytes);
    }

    // Message updates (Edit / Retract / Tombstone / Reactions)
    if let Some(replace) = el.get_child("replace", ns::MESSAGE_CORRECT) {
        if let Some(tid) = replace.attr("id") {
            msg.update = Some(MessageUpdate::Edit {
                target_id: tid.to_owned(),
            });
        }
    } else if let Some(retract) = el
        .get_child("retract", ns::MESSAGE_RETRACT)
        .or_else(|| el.get_child("retract", ns::MESSAGE_RETRACT_V0))
    {
        if let Some(tid) = retract.attr("id") {
            msg.update = Some(MessageUpdate::Retract {
                target_id: tid.to_owned(),
            });
        }
    } else if let Some(tid) = el
        .children()
        .filter(|c| c.is("apply-to", ns::FASTEN))
        .find_map(|a| {
            let has_retract = a.get_child("retract", ns::MESSAGE_RETRACT_V0).is_some()
                || a.get_child("retract", ns::MESSAGE_RETRACT).is_some();
            if has_retract {
                a.attr("id").filter(|s| !s.is_empty())
            } else {
                None
            }
        })
    {
        msg.update = Some(MessageUpdate::Retract {
            target_id: tid.to_owned(),
        });
    } else if let Some(retracted) = el
        .get_child("retracted", ns::MESSAGE_RETRACT)
        .or_else(|| el.get_child("retracted", ns::MESSAGE_RETRACT_V0))
    {
        msg.update = Some(MessageUpdate::RetractedTombstone {
            stamp: retracted.attr("stamp").map(str::to_owned),
        });
    } else if let Some(rx) = el.get_child("reactions", ns::REACTIONS) {
        if let Some(tid) = rx.attr("id") {
            let emojis = rx
                .children()
                .filter(|c| c.is("reaction", ns::REACTIONS))
                .map(|r| r.text())
                .filter(|s| !s.is_empty())
                .collect();
            msg.update = Some(MessageUpdate::Reactions {
                target_id: tid.to_owned(),
                emojis,
            });
        }
    }

    // Reply (XEP-0461)
    if let Some(reply) = el.get_child("reply", ns::REPLY) {
        if let Some(id) = reply.attr("id") {
            msg.reply = Some(ReplyTo {
                to: reply.attr("to").map(str::to_owned),
                id: id.to_owned(),
            });
        }
    }

    // Fallbacks (XEP-0428): prefer standard `urn:xmpp:fallback:0`, falling back to legacy
    // `urn:xmpp:feature-fallback:0` only when no standard elements are present.
    // Accept both childless `<fallback for='...'/>` (whole-body fallback per XEP-0428 §3)
    // and multiple `<body start='...' end='...'/>` children; downstream `session.rs` still
    // protects `ns::REPLY` against `(None, None)` full-body wipes.
    let std_fallbacks: Vec<&Element> = el
        .children()
        .filter(|c| c.is("fallback", ns::FALLBACK))
        .collect();
    let active_fallbacks: Vec<&Element> = if !std_fallbacks.is_empty() {
        std_fallbacks
    } else {
        el.children()
            .filter(|c| c.is("fallback", ns::FALLBACK_LEGACY))
            .collect()
    };
    for fb in active_fallbacks {
        if let Some(for_ns) = fb.attr("for") {
            let body_children: Vec<&Element> =
                fb.children().filter(|c| c.name() == "body").collect();
            if body_children.is_empty() {
                if fb.children().next().is_none() {
                    msg.fallbacks.push(FallbackIndication {
                        for_ns: for_ns.to_owned(),
                        body_start: None,
                        body_end: None,
                    });
                }
            } else {
                for body_el in body_children {
                    msg.fallbacks.push(FallbackIndication {
                        for_ns: for_ns.to_owned(),
                        body_start: body_el.attr("start").and_then(|v| v.parse().ok()),
                        body_end: body_el.attr("end").and_then(|v| v.parse().ok()),
                    });
                }
            }
        }
    }

    // Receipts (XEP-0184)
    if el.get_child("request", ns::RECEIPTS).is_some() {
        msg.receipt = Some(Receipt::Request);
    } else if let Some(rec) = el.get_child("received", ns::RECEIPTS) {
        if let Some(id) = rec.attr("id") {
            msg.receipt = Some(Receipt::Received(id.to_owned()));
        }
    }

    // Chat states (XEP-0085)
    for child in el.children().filter(|c| c.ns() == ns::CHATSTATES) {
        if let Some(cs) = ChatState::parse(child.name()) {
            msg.chat_state = Some(cs);
            break;
        }
    }

    // Chat markers (XEP-0333)
    if el.get_child("markable", ns::CHAT_MARKERS).is_some() {
        msg.chat_marker = Some(ChatMarker::Markable);
    } else if let Some(r) = el.get_child("received", ns::CHAT_MARKERS) {
        if let Some(id) = r.attr("id") {
            msg.chat_marker = Some(ChatMarker::Received(id.to_owned()));
        }
    } else if let Some(d) = el.get_child("displayed", ns::CHAT_MARKERS) {
        if let Some(id) = d.attr("id") {
            msg.chat_marker = Some(ChatMarker::Displayed(id.to_owned()));
        }
    } else if let Some(a) = el.get_child("acknowledged", ns::CHAT_MARKERS) {
        if let Some(id) = a.attr("id") {
            msg.chat_marker = Some(ChatMarker::Acknowledged(id.to_owned()));
        }
    }

    // Attachments: prefer SFS (XEP-0447/0448), fall back to OOB (XEP-0066),
    // merging OOB `<thumbnail>` and standalone XEP-0446 `<file>` metadata when present.
    let sfs_att = parse_sfs_element(el);
    let oob_att = parse_oob_element(el);
    msg.attachment = match (sfs_att, oob_att) {
        (Some(mut sfs), Some(oob)) => {
            if sfs.thumbnail.is_none() {
                sfs.thumbnail = oob.thumbnail;
            }
            if sfs.desc.is_none() {
                sfs.desc = oob.desc;
            }
            if sfs.name.is_none() {
                sfs.name = oob.name;
            }
            if sfs.media_type.is_none() {
                sfs.media_type = oob.media_type;
            }
            Some(sfs)
        }
        (Some(sfs), None) => Some(sfs),
        (None, Some(oob)) => Some(oob),
        (None, None) => None,
    };

    // XEP-0372 References & `<mention-all>` & XEP-0393 `<no-styling>`
    for r in el.children().filter(|c| c.is("reference", ns::REFERENCE)) {
        if let Some(ref_type) = r.attr("type").filter(|s| !s.is_empty()) {
            let uri = match r.attr("uri").map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw_uri) => {
                    if is_safe_reference_uri(raw_uri) {
                        Some(raw_uri.to_owned())
                    } else {
                        continue;
                    }
                }
                None => None,
            };
            msg.references.push(MessageReference {
                ref_type: ref_type.to_owned(),
                uri,
                begin: r.attr("begin").and_then(|v| v.parse().ok()),
                end: r.attr("end").and_then(|v| v.parse().ok()),
                anchor: r.attr("anchor").map(str::to_owned),
            });
        }
    }
    msg.mention_all = el.get_child("mention-all", ns::MENTION_ALL).is_some()
        || el.get_child("mention-all", ns::FLUUX_MENTION_ALL).is_some();
    msg.no_styling = el.get_child("no-styling", ns::STYLING).is_some();

    // XEP-0422 Link preview fastening (`<apply-to xmlns='urn:xmpp:fasten:0'>`)
    if let Some(apply) = el.get_child("apply-to", ns::FASTEN) {
        if let Some(target_id) = apply.attr("id").filter(|s| !s.is_empty()) {
            let mut url = None;
            let mut title = None;
            let mut description = None;
            let mut image = None;
            let mut site_name = None;
            for meta in apply.children().filter(|c| c.name() == "meta") {
                let prop = meta.attr("property").unwrap_or("");
                let content = meta.attr("content").unwrap_or("").trim();
                if content.is_empty() {
                    continue;
                }
                match prop {
                    "og:url" => {
                        if is_safe_http_url(content) {
                            url = Some(content.to_owned());
                        }
                    }
                    "og:title" => title = Some(content.to_owned()),
                    "og:description" => description = Some(content.to_owned()),
                    "og:image" => {
                        if is_safe_thumbnail_uri(content) || is_safe_http_url(content) {
                            image = Some(content.to_owned());
                        }
                    }
                    "og:site_name" => site_name = Some(content.to_owned()),
                    _ => {}
                }
            }
            if let Some(u) = url {
                msg.link_preview = Some(LinkPreviewFastening {
                    target_id: target_id.to_owned(),
                    url: u,
                    title,
                    description,
                    image,
                    site_name,
                });
            }
        }
    }

    // Forwarded copy (XEP-0297): strip bidi overrides/isolates & control characters
    // and ignore any nested `<forwarded>` inside the inner `<message>`.
    if let Some(fwd) = el.get_child("forwarded", ns::FORWARD) {
        if let Some(inner) = fwd.get_child("message", ns::JABBER_CLIENT) {
            let sid = inner.get_child("stanza-id", ns::SID);
            msg.forwarded_copy = Some(ForwardedCopy {
                from: inner.attr("from").map(|s| sanitize_forwarded_text(s, false)),
                to: inner.attr("to").map(|s| sanitize_forwarded_text(s, false)),
                id: inner.attr("id").map(str::to_owned),
                body: inner
                    .get_child("body", ns::JABBER_CLIENT)
                    .map(|b| sanitize_forwarded_text(&b.text(), true)),
                delay_stamp: extract_delay_stamp(fwd),
                msg_type: inner.attr("type").map(str::to_owned),
                stanza_id: sid.and_then(|s| s.attr("id")).map(str::to_owned),
                stanza_id_by: sid.and_then(|s| s.attr("by")).map(str::to_owned),
                origin_id: inner
                    .get_child("origin-id", ns::SID)
                    .and_then(|o| o.attr("id"))
                    .map(str::to_owned),
                occupant_id: inner
                    .get_child("occupant-id", ns::OCCUPANT_ID)
                    .and_then(|o| o.attr("id"))
                    .map(str::to_owned),
            });
        }
    }

    // Fluux polls
    if let Some(poll) = el.get_child("poll", ns::FLUUX_POLL) {
        let title = poll
            .get_child("title", ns::FLUUX_POLL)
            .map(|t| t.text())
            .unwrap_or_default();
        let description = poll
            .get_child("description", ns::FLUUX_POLL)
            .map(|d| d.text())
            .filter(|s| !s.is_empty());
        let options: Vec<PollOption> = poll
            .children()
            .filter(|c| c.is("option", ns::FLUUX_POLL))
            .filter_map(|o| {
                let emoji = o.attr("emoji")?.trim();
                let label = o.text().trim().to_owned();
                if emoji.is_empty() || label.is_empty() {
                    return None;
                }
                Some(PollOption {
                    emoji: emoji.to_owned(),
                    label,
                })
            })
            .collect();
        if options.len() >= 2 {
            msg.poll = Some(PollDefinition {
                title,
                description,
                options,
                allow_multiple: matches!(poll.attr("allow-multiple"), Some("true" | "1")),
                hide_results: matches!(poll.attr("hide-results"), Some("true" | "1")),
                deadline: poll.attr("deadline").map(str::to_owned),
            });
        }
    }
    if let Some(closed) = el.get_child("poll-closed", ns::FLUUX_POLL) {
        if let Some(message_id) = closed.attr("message-id") {
            let title = closed
                .get_child("title", ns::FLUUX_POLL)
                .map(|t| t.text())
                .unwrap_or_default();
            let description = closed
                .get_child("description", ns::FLUUX_POLL)
                .map(|d| d.text())
                .filter(|s| !s.is_empty());
            let tallies = closed
                .children()
                .filter(|c| c.is("tally", ns::FLUUX_POLL))
                .filter_map(|t| {
                    let voters = t
                        .attr("voters")
                        .map(|v| {
                            v.split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    let raw_count = t.attr("count")?.trim();
                    if raw_count.is_empty() || !raw_count.bytes().all(|b| b.is_ascii_digit()) {
                        return None;
                    }
                    Some(PollTally {
                        emoji: t.attr("emoji")?.to_owned(),
                        label: t.attr("label")?.to_owned(),
                        count: raw_count.parse().ok()?,
                        voters,
                    })
                })
                .collect();
            msg.poll_closed = Some(PollClosed {
                message_id: message_id.to_owned(),
                title,
                description,
                tallies,
            });
        }
    }

    Ok(msg)
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
    )
}

fn sanitize_forwarded_text(s: &str, preserve_multiline_ws: bool) -> String {
    s.chars()
        .filter(|&c| {
            if is_bidi_control(c) {
                return false;
            }
            if c.is_control() {
                return preserve_multiline_ws && matches!(c, '\n' | '\t');
            }
            true
        })
        .collect()
}

/// Parse XEP-0447 `<file-sharing>` (with optional XEP-0448 `<encrypted>`) from a `<message>`.
pub fn parse_sfs_element(stanza: &Element) -> Option<FileAttachment> {
    let sfs = stanza.get_child("file-sharing", ns::SFS)?;
    let sources = sfs
        .get_child("sources", ns::SFS)
        .or_else(|| sfs.children().find(|c| c.name() == "sources"))?;

    let (url, encryption) = if let Some(enc) = sources.get_child("encrypted", ns::ESFS) {
        let cipher = enc.attr("cipher")?.to_owned();
        let key_b64 = enc.get_child("key", ns::ESFS)?.text();
        let iv_b64 = enc.get_child("iv", ns::ESFS)?.text();
        let key = B64.decode(key_b64.trim()).ok()?;
        let iv = B64.decode(iv_b64.trim()).ok()?;
        let inner_sources = enc
            .get_child("sources", ns::SFS)
            .or_else(|| enc.children().find(|c| c.name() == "sources"))
            .unwrap_or(enc);
        let target = inner_sources
            .get_child("url-data", ns::URL_DATA)?
            .attr("target")?
            .trim()
            .to_owned();
        if !is_safe_attachment_url(&target) {
            return None;
        }
        (target, Some(FileEncryption { cipher, key, iv }))
    } else {
        let target = sources
            .get_child("url-data", ns::URL_DATA)?
            .attr("target")?
            .trim()
            .to_owned();
        if !is_safe_attachment_url(&target) {
            return None;
        }
        (target, None)
    };

    let file = sfs
        .get_child("file", ns::FILE_METADATA)
        .or_else(|| sfs.get_child("file", ns::FILE_METADATA_ALT));

    let child_text = |parent: &Element, name: &str| -> Option<String> {
        parent
            .children()
            .find(|c| c.name() == name)
            .map(|c| c.text().trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    let (name, desc, media_type, size, width, height, duration_ms, thumbnail) = if let Some(f) = file {
        let thumb = f
            .get_child("thumbnail", ns::THUMBS)
            .and_then(parse_thumbnail_element);
        (
            child_text(f, "name"),
            child_text(f, "desc"),
            child_text(f, "media-type"),
            child_text(f, "size").and_then(|v| v.parse().ok()),
            child_text(f, "width").and_then(|v| v.parse().ok()),
            child_text(f, "height").and_then(|v| v.parse().ok()),
            child_text(f, "length").and_then(|v| v.parse().ok()),
            thumb,
        )
    } else {
        (None, None, None, None, None, None, None, None)
    };

    let resolved_name = name.or_else(|| extract_filename_from_url(&url));
    let resolved_media_type = media_type.or_else(|| {
        resolved_name
            .as_deref()
            .and_then(infer_media_type_from_filename)
            .or_else(|| infer_media_type_from_filename(&url))
            .map(str::to_owned)
    });

    Some(FileAttachment {
        url,
        name: resolved_name,
        media_type: resolved_media_type,
        size,
        width,
        height,
        thumbnail,
        encryption,
        desc,
        duration_ms,
    })
}

/// Extract the final path filename from an HTTP/HTTPS/AESGCM URL (stripping `#fragment` and `?query`).
pub fn extract_filename_from_url(url: &str) -> Option<String> {
    let without_frag = url.split('#').next().unwrap_or(url);
    let without_query = without_frag.split('?').next().unwrap_or(without_frag);
    let seg = without_query.rsplit('/').next()?.trim();
    if seg.is_empty() || seg.eq_ignore_ascii_case("https:") || seg.eq_ignore_ascii_case("http:") {
        None
    } else {
        Some(seg.to_owned())
    }
}

/// Infer a canonical MIME type from a filename or URL path extension for OOB-only interop.
pub fn infer_media_type_from_filename(name_or_url: &str) -> Option<&'static str> {
    let clean = name_or_url
        .split('#')
        .next()
        .unwrap_or(name_or_url)
        .split('?')
        .next()
        .unwrap_or(name_or_url);
    let path_part = if let Some((_, after_scheme)) = clean.split_once("://") {
        after_scheme.split_once('/')?.1
    } else {
        clean
    };
    let basename = path_part.rsplit('/').next().unwrap_or(path_part);
    let (_, ext_raw) = basename.rsplit_once('.')?;
    if ext_raw.is_empty() {
        return None;
    }
    let ext = ext_raw.to_ascii_lowercase();
    match ext.as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "avif" => Some("image/avif"),
        "svg" => Some("image/svg+xml"),
        "heic" => Some("image/heic"),
        "mp4" | "m4v" => Some("video/mp4"),
        "webm" => Some("video/webm"),
        "mov" => Some("video/quicktime"),
        "mp3" => Some("audio/mpeg"),
        "ogg" | "oga" => Some("audio/ogg"),
        "opus" => Some("audio/opus"),
        "m4a" => Some("audio/mp4"),
        "wav" => Some("audio/wav"),
        "flac" => Some("audio/flac"),
        "pdf" => Some("application/pdf"),
        "txt" | "md" => Some("text/plain"),
        _ => None,
    }
}

fn is_aesgcm_scheme(raw: &str) -> bool {
    raw.as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"aesgcm://"))
}

fn is_valid_aesgcm_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority.contains(['\\', '@', '/', '?', '#'])
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        return true;
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (authority, None),
    };
    if host.is_empty() || host.contains(':') {
        return false;
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty() || port_str.parse::<u16>().is_err() {
            return false;
        }
    }
    true
}

fn parse_aesgcm_oob_url(raw: &str) -> Option<(String, FileEncryption)> {
    if !is_aesgcm_scheme(raw) {
        return None;
    }
    let rest = &raw[9..];
    let (base, frag) = rest.split_once('#')?;
    if base.is_empty()
        || base.contains('\\')
        || base.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let authority = match base.find(['/', '?']) {
        Some(idx) => &base[..idx],
        None => base,
    };
    if !is_valid_aesgcm_authority(authority) {
        return None;
    }
    if (frag.len() != 88 && frag.len() != 96) || !frag.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let decode_hex = |h: &str| -> Option<Vec<u8>> {
        if !h.len().is_multiple_of(2) {
            return None;
        }
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok())
            .collect()
    };
    let iv_hex_len = frag.len() - 64;
    let iv = decode_hex(&frag[..iv_hex_len])?;
    let key = decode_hex(&frag[iv_hex_len..])?;
    Some((
        format!("https://{base}"),
        FileEncryption {
            cipher: ns::ESFS_CIPHER_AES_256_GCM.to_owned(),
            key,
            iv,
        },
    ))
}

fn is_safe_http_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    let bytes = trimmed.as_bytes();
    bytes
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
        || bytes
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
}

fn is_safe_reference_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    const FORBIDDEN_SCHEMES: &[&str] = &["javascript:", "data:", "file:", "vbscript:"];
    !FORBIDDEN_SCHEMES.iter().any(|s| lower.starts_with(s))
}

fn is_safe_attachment_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    is_safe_http_url(trimmed) || is_aesgcm_scheme(trimmed)
}

fn is_safe_thumbnail_uri(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("aesgcm://")
    {
        return true;
    }
    const SAFE_DATA_PREFIXES: &[&str] = &[
        "data:image/png;base64,",
        "data:image/jpeg;base64,",
        "data:image/jpg;base64,",
        "data:image/gif;base64,",
        "data:image/webp;base64,",
        "data:image/avif;base64,",
    ];
    SAFE_DATA_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn parse_thumbnail_element(t: &Element) -> Option<ThumbnailInfo> {
    let uri = t.attr("uri")?.trim();
    if !is_safe_thumbnail_uri(uri) {
        return None;
    }
    Some(ThumbnailInfo {
        uri: uri.to_owned(),
        media_type: t
            .attr("media-type")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("image/jpeg")
            .to_owned(),
        width: t.attr("width").and_then(|v| v.parse().ok()).unwrap_or(0),
        height: t.attr("height").and_then(|v| v.parse().ok()).unwrap_or(0),
    })
}

/// Parse XEP-0066 `<x xmlns='jabber:x:oob'>` from a `<message>`, merging standalone XEP-0446 `<file>` metadata
/// and decoding XEP-0454 `aesgcm://` fragments when present.
pub fn parse_oob_element(stanza: &Element) -> Option<FileAttachment> {
    let oob = stanza.get_child("x", ns::OOB)?;
    let raw_url = oob.get_child("url", ns::OOB)?.text().trim().to_owned();
    if !is_safe_attachment_url(&raw_url) {
        return None;
    }
    let (url, encryption) = if is_aesgcm_scheme(&raw_url) {
        let (https_url, enc) = parse_aesgcm_oob_url(&raw_url)?;
        (https_url, Some(enc))
    } else {
        (raw_url.clone(), None)
    };
    let desc = oob
        .get_child("desc", ns::OOB)
        .map(|d| d.text().trim().to_owned())
        .filter(|s| !s.is_empty());
    let thumbnail = oob
        .get_child("thumbnail", ns::THUMBS)
        .and_then(parse_thumbnail_element);

    // Optional standalone XEP-0446 `<file xmlns='urn:xmpp:file:metadata:0'>` sibling.
    let child_text = |parent: &Element, name: &str| -> Option<String> {
        parent
            .children()
            .find(|c| c.name() == name)
            .map(|c| c.text().trim().to_owned())
            .filter(|s| !s.is_empty())
    };
    let sibling_file = stanza
        .get_child("file", ns::FILE_METADATA)
        .or_else(|| stanza.get_child("file", ns::FILE_METADATA_ALT));
    let (meta_name, meta_mt, size, width, height, duration_ms, meta_thumb) =
        if let Some(f) = sibling_file {
            let thumb = f
                .get_child("thumbnail", ns::THUMBS)
                .and_then(parse_thumbnail_element);
            (
                child_text(f, "name"),
                child_text(f, "media-type"),
                child_text(f, "size").and_then(|v| v.parse().ok()),
                child_text(f, "width").and_then(|v| v.parse().ok()),
                child_text(f, "height").and_then(|v| v.parse().ok()),
                child_text(f, "length").and_then(|v| v.parse().ok()),
                thumb,
            )
        } else {
            (None, None, None, None, None, None, None)
        };

    let resolved_name = meta_name
        .or_else(|| extract_filename_from_url(&url))
        .or_else(|| desc.clone());
    let resolved_media_type = meta_mt.or_else(|| {
        resolved_name
            .as_deref()
            .and_then(infer_media_type_from_filename)
            .or_else(|| infer_media_type_from_filename(&url))
            .map(str::to_owned)
    });

    Some(FileAttachment {
        url,
        name: resolved_name,
        media_type: resolved_media_type,
        size,
        width,
        height,
        thumbnail: thumbnail.or(meta_thumb),
        encryption,
        desc,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::parse_xml;

    #[test]
    fn round_trip_ox_message() {
        let el = build_ox_message("bob@example.com", "ox-1", b"openpgp-binary-payload");
        let parsed = parse_message(&el).unwrap();
        assert_eq!(parsed.id.as_deref(), Some("ox-1"));
        assert_eq!(parsed.to.as_deref(), Some("bob@example.com"));
        assert_eq!(
            parsed.openpgp_payload.as_deref(),
            Some(b"openpgp-binary-payload".as_slice())
        );
        assert_eq!(parsed.eme_namespace.as_deref(), Some(ns::OPENPGP));
        assert_eq!(parsed.origin_id.as_deref(), Some("ox-1"));
        assert_eq!(parsed.receipt, Some(Receipt::Request));
        assert_eq!(parsed.chat_marker, Some(ChatMarker::Markable));
    }

    #[test]
    fn round_trip_edit_retract_reaction_reply_and_sfs() {
        let msg = ChatMessage {
            id: Some("m-edit".into()),
            to: Some("bob@example.com".into()),
            body: Some("> old\nupdated text".into()),
            update: Some(MessageUpdate::Edit {
                target_id: "m-orig".into(),
            }),
            reply: Some(ReplyTo {
                to: Some("bob@example.com".into()),
                id: "m-reply-target".into(),
            }),
            fallbacks: vec![FallbackIndication {
                for_ns: ns::REPLY.into(),
                body_start: Some(0),
                body_end: Some(6),
            }],
            attachment: Some(FileAttachment {
                url: "https://upload.example.com/file.enc".into(),
                name: Some("photo.jpg".into()),
                media_type: Some("image/jpeg".into()),
                size: Some(12345),
                width: Some(800),
                height: Some(600),
                duration_ms: None,
                thumbnail: None,
                encryption: Some(FileEncryption {
                    cipher: ns::ESFS_CIPHER_AES_256_GCM.into(),
                    key: vec![0x11; 32],
                    iv: vec![0x22; 12],
                }),
                desc: None,
            }),
            ..ChatMessage::default()
        };
        let el = build_message(&msg);
        let parsed = parse_message(&el).unwrap();
        assert_eq!(parsed.update, msg.update);
        assert_eq!(parsed.reply, msg.reply);
        assert_eq!(parsed.fallbacks, msg.fallbacks);
        assert_eq!(parsed.attachment, msg.attachment);

        // Reactions round-trip
        let rx_msg = ChatMessage {
            id: Some("m-rx".into()),
            to: Some("room@conference.example.com".into()),
            msg_type: MessageType::Groupchat,
            update: Some(MessageUpdate::Reactions {
                target_id: "m-orig".into(),
                emojis: vec!["👍".into(), "⚾".into()],
            }),
            ..ChatMessage::default()
        };
        let rx_parsed = parse_message(&build_message(&rx_msg)).unwrap();
        assert_eq!(rx_parsed.update, rx_msg.update);

        // Retract round-trip
        let ret_msg = ChatMessage {
            id: Some("m-ret".into()),
            to: Some("bob@example.com".into()),
            update: Some(MessageUpdate::Retract {
                target_id: "m-orig".into(),
            }),
            ..ChatMessage::default()
        };
        let ret_parsed = parse_message(&build_message(&ret_msg)).unwrap();
        assert_eq!(ret_parsed.update, ret_msg.update);
    }

    #[test]
    fn parses_carbons_wrapper() {
        let xml = format!(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/dev2' type='chat'>\
                <sent xmlns='{}'>\
                    <forwarded xmlns='{}'>\
                        <delay xmlns='{}' stamp='2026-12-07T10:00:00Z'/>\
                        <message xmlns='jabber:client' from='alice@example.com/dev1' to='bob@example.com' type='chat' id='c1'>\
                            <body>from other device</body>\
                        </message>\
                    </forwarded>\
                </sent>\
            </message>",
            ns::CARBONS,
            ns::FORWARD,
            ns::DELAY
        );
        let parsed = parse_message(&parse_xml(&xml).unwrap()).unwrap();
        assert_eq!(parsed.carbon, Some(CarbonDirection::Sent));
        assert_eq!(parsed.body.as_deref(), Some("from other device"));
        assert_eq!(parsed.id.as_deref(), Some("c1"));
        assert_eq!(parsed.delay_stamp.as_deref(), Some("2026-12-07T10:00:00Z"));
    }

    #[test]
    fn parses_childless_and_multi_body_fallbacks_and_optional_thumb_attrs() {
        let xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com' to='alice@example.com' id='fb1'>\
            <body>hello</body>\
            <fallback xmlns='urn:xmpp:fallback:0' for='jabber:x:oob'/>\
            <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'>\
                <body start='0' end='2'/>\
                <body start='3' end='5'/>\
            </fallback>\
            <x xmlns='jabber:x:oob'>\
                <url>https://upload.example.com/pic.png</url>\
                <desc>My Caption</desc>\
                <thumbnail xmlns='urn:xmpp:thumbs:1' uri='data:image/jpeg;base64,AAAA'/>\
            </x>\
        </message>";
        let parsed = parse_message(&parse_xml(xml).unwrap()).unwrap();
        assert_eq!(parsed.fallbacks.len(), 3);
        assert_eq!(parsed.fallbacks[0].for_ns, ns::OOB);
        assert_eq!(parsed.fallbacks[0].body_start, None);
        assert_eq!(parsed.fallbacks[1].body_start, Some(0));
        assert_eq!(parsed.fallbacks[2].body_start, Some(3));
        let att = parsed.attachment.expect("oob attachment");
        assert_eq!(att.name.as_deref(), Some("pic.png"));
        let thumb = att.thumbnail.expect("optional-attr thumbnail must not be dropped");
        assert_eq!(thumb.media_type, "image/jpeg");
        assert_eq!(thumb.width, 0);
        assert_eq!(thumb.height, 0);

        // XEP-0428 §3.1: `<fallback for='...'><subject/></fallback>` targets ONLY subject, NOT body!
        let subject_only_xml = "<message xmlns='jabber:client' type='chat' id='fb-subj' from='bob@example.com'>\
            <body>Keep this body intact</body>\
            <fallback xmlns='urn:xmpp:fallback:0' for='jabber:x:oob'><subject/></fallback>\
        </message>";
        let parsed_subj = parse_message(&parse_xml(subject_only_xml).unwrap()).unwrap();
        assert!(
            parsed_subj.fallbacks.is_empty(),
            "subject-only <fallback><subject/></fallback> must NOT emit whole-body fallback"
        );
    }

    #[test]
    fn encrypted_sfs_attachment_preserves_aesgcm_thumbnail_in_build_message() {
        let msg = ChatMessage {
            id: Some("enc-thumb".into()),
            to: Some("bob@example.com".into()),
            attachment: Some(FileAttachment {
                url: "https://upload.example.com/file.bin".into(),
                name: Some("pic.png".into()),
                media_type: Some("image/png".into()),
                size: Some(42),
                width: Some(10),
                height: Some(10),
                duration_ms: None,
                thumbnail: Some(ThumbnailInfo {
                    uri: "aesgcm://upload.example.com/thumb.bin#00112233".into(),
                    media_type: "image/jpeg".into(),
                    width: 4,
                    height: 4,
                }),
                encryption: Some(FileEncryption {
                    cipher: ns::ESFS_CIPHER_AES_256_GCM.into(),
                    key: vec![0x11; 32],
                    iv: vec![0x22; 12],
                }),
                desc: None,
            }),
            ..ChatMessage::default()
        };
        let parsed = parse_message(&build_message(&msg)).unwrap();
        let thumb = parsed.attachment.unwrap().thumbnail.expect("aesgcm thumbnail preserved");
        assert_eq!(thumb.uri, "aesgcm://upload.example.com/thumb.bin#00112233");
    }

    #[test]
    fn rejects_unsafe_attachment_and_thumbnail_url_schemes() {
        for bad in [
            "javascript:alert(1)",
            "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
            "file:///etc/passwd",
            "smb://evil.example/share/x.png",
        ] {
            let oob_xml = format!(
                "<message xmlns='jabber:client' type='chat' from='bob@example.com' to='alice@example.com'>\
                    <x xmlns='jabber:x:oob'><url>{bad}</url></x>\
                </message>"
            );
            assert!(
                parse_oob_element(&parse_xml(&oob_xml).unwrap()).is_none(),
                "OOB must drop unsafe URL {bad}"
            );

            let sfs_xml = format!(
                "<message xmlns='jabber:client' type='chat' from='bob@example.com' to='alice@example.com'>\
                    <file-sharing xmlns='urn:xmpp:sfs:0'>\
                        <file xmlns='urn:xmpp:file:metadata:0'><name>x.png</name></file>\
                        <sources><url-data xmlns='http://jabber.org/protocol/url-data' target='{bad}'/></sources>\
                    </file-sharing>\
                </message>"
            );
            assert!(
                parse_sfs_element(&parse_xml(&sfs_xml).unwrap()).is_none(),
                "SFS must drop unsafe URL {bad}"
            );

            let thumb_xml = format!(
                "<message xmlns='jabber:client' type='chat' from='bob@example.com' to='alice@example.com'>\
                    <x xmlns='jabber:x:oob'>\
                        <url>https://upload.example.com/ok.png</url>\
                        <thumbnail xmlns='urn:xmpp:thumbs:1' uri='{bad}' media-type='image/png' width='10' height='10'/>\
                    </x>\
                </message>"
            );
            let att = parse_oob_element(&parse_xml(&thumb_xml).unwrap()).unwrap();
            assert!(
                att.thumbnail.is_none(),
                "thumbnail must drop unsafe URI {bad}"
            );
        }
        // SVG data: URI must also be rejected as thumbnail!
        let svg_thumb_xml = "<message xmlns='jabber:client' type='chat'>\
            <x xmlns='jabber:x:oob'>\
                <url>https://upload.example.com/ok.png</url>\
                <thumbnail xmlns='urn:xmpp:thumbs:1' uri='data:image/svg+xml;base64,PHN2Zy8+'/>\
            </x>\
        </message>";
        assert!(parse_oob_element(&parse_xml(svg_thumb_xml).unwrap())
            .unwrap()
            .thumbnail
            .is_none());
    }

    #[test]
    fn carbons_skips_error_bounces_and_groupchat() {
        for msg_type in ["error", "groupchat"] {
            let xml = format!(
                "<message xmlns='jabber:client' type='{msg_type}' from='alice@example.com' to='alice@example.com/res'>\
                    <sent xmlns='{}'>\
                        <forwarded xmlns='{}'>\
                            <message xmlns='jabber:client' type='chat' from='alice@example.com/other' to='bob@example.com' id='inner-1'>\
                                <body>echoed payload</body>\
                            </message>\
                        </forwarded>\
                    </sent>\
                </message>",
                ns::CARBONS,
                ns::FORWARD
            );
            let parsed = parse_message(&parse_xml(&xml).unwrap()).unwrap();
            assert!(
                parsed.carbon.is_none(),
                "type='{msg_type}' must not be unwrapped as a Carbon"
            );
            assert!(parsed.body.is_none());
        }
    }

    #[test]
    fn validates_link_preview_and_reference_uris_and_oob_aesgcm_and_extension_inference() {
        // Unsafe og:url drops link_preview; unsafe og:image strips only og:image.
        let bad_lp_url = format!(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com'>\
                <apply-to xmlns='{}' id='t-1'>\
                    <meta property='og:url' content='javascript:alert(1)'/>\
                    <meta property='og:title' content='Evil'/>\
                </apply-to>\
            </message>",
            ns::FASTEN
        );
        assert!(parse_message(&parse_xml(&bad_lp_url).unwrap())
            .unwrap()
            .link_preview
            .is_none());

        let bad_lp_img = format!(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com'>\
                <apply-to xmlns='{}' id='t-2'>\
                    <meta property='og:url' content='https://yakyu.chat'/>\
                    <meta property='og:image' content='data:image/svg+xml;base64,PHN2Zy8+'/>\
                </apply-to>\
            </message>",
            ns::FASTEN
        );
        let parsed = parse_message(&parse_xml(&bad_lp_img).unwrap()).unwrap();
        let lp = parsed.link_preview.expect("valid https og:url kept");
        assert_eq!(lp.url, "https://yakyu.chat");
        assert!(lp.image.is_none(), "unsafe og:image must be stripped");

        // Unsafe MessageReference URIs dropped; xmpp: and https: kept.
        let refs_xml = format!(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com'>\
                <reference xmlns='{}' type='data' uri='javascript:alert(1)'/>\
                <reference xmlns='{}' type='data' uri='data:text/html,hi'/>\
                <reference xmlns='{}' type='data' uri='file:///etc/passwd'/>\
                <reference xmlns='{}' type='data' uri='vbscript:msgbox(1)'/>\
                <reference xmlns='{}' type='mention' uri='xmpp:alice@example.com' begin='0' end='5'/>\
                <reference xmlns='{}' type='data' uri='https://yakyu.chat'/>\
            </message>",
            ns::REFERENCE,
            ns::REFERENCE,
            ns::REFERENCE,
            ns::REFERENCE,
            ns::REFERENCE,
            ns::REFERENCE
        );
        let parsed_refs = parse_message(&parse_xml(&refs_xml).unwrap()).unwrap();
        assert_eq!(parsed_refs.references.len(), 2);
        assert_eq!(
            parsed_refs.references[0].uri.as_deref(),
            Some("xmpp:alice@example.com")
        );
        assert_eq!(
            parsed_refs.references[1].uri.as_deref(),
            Some("https://yakyu.chat")
        );

        // Mixed-case AeSgCm:// works, and malformed aesgcm:// fragment returns None.
        let good_hex = "a".repeat(88);
        let mixed_oob = format!(
            "<message xmlns='jabber:client' type='chat'>\
                <x xmlns='jabber:x:oob'><url>AeSgCm://upload.example.org/pic.png#{good_hex}</url></x>\
            </message>"
        );
        let att = parse_oob_element(&parse_xml(&mixed_oob).unwrap()).unwrap();
        assert_eq!(att.url, "https://upload.example.org/pic.png");
        assert!(att.encryption.is_some());

        let bad_frag_oob = "<message xmlns='jabber:client' type='chat'>\
            <x xmlns='jabber:x:oob'><url>aesgcm://upload.example.org/pic.png#nothex</url></x>\
        </message>";
        assert!(
            parse_oob_element(&parse_xml(bad_frag_oob).unwrap()).is_none(),
            "aesgcm:// URL with invalid fragment must return None"
        );

        // infer_media_type_from_filename isolates basename and requires '.'
        assert_eq!(infer_media_type_from_filename("png"), None);
        assert_eq!(infer_media_type_from_filename("https://example.mov"), None);
        assert_eq!(
            infer_media_type_from_filename("https://example.mov/upload/12345"),
            None
        );
        assert_eq!(
            infer_media_type_from_filename("https://example.org/dir.png/file"),
            None
        );
        assert_eq!(
            infer_media_type_from_filename("https://example.org/a/photo.PNG?sig=1#frag"),
            Some("image/png")
        );
        assert_eq!(infer_media_type_from_filename("clip.mp4"), Some("video/mp4"));
    }

    #[test]
    fn parse_aesgcm_oob_url_rejects_multibyte_utf8_plus_hex_userinfo_and_backslash() {
        // Multi-byte UTF-8 fragments with byte length 88 / 96 must never panic on char boundaries.
        let accented_88 = format!("a{}b", "é".repeat(43));
        assert_eq!(accented_88.len(), 88);
        assert!(parse_aesgcm_oob_url(&format!(
            "aesgcm://upload.example.org/pic.png#{accented_88}"
        ))
        .is_none());

        let emoji_88 = "🎉".repeat(22);
        assert_eq!(emoji_88.len(), 88);
        assert!(parse_aesgcm_oob_url(&format!(
            "aesgcm://upload.example.org/pic.png#{emoji_88}"
        ))
        .is_none());

        let emoji_96 = "🎉".repeat(24);
        assert_eq!(emoji_96.len(), 96);
        assert!(parse_aesgcm_oob_url(&format!(
            "aesgcm://upload.example.org/pic.png#{emoji_96}"
        ))
        .is_none());

        // `u8::from_str_radix("+1", 16)` accepts leading `+`, so ASCII hex validation must reject it.
        let plus_hex = "+1".repeat(44);
        assert_eq!(plus_hex.len(), 88);
        assert!(parse_aesgcm_oob_url(&format!(
            "aesgcm://upload.example.org/pic.png#{plus_hex}"
        ))
        .is_none());

        // Reject userinfo (`@` in authority), backslash (`\`), empty base/authority, and whitespace/control chars.
        let valid_frag = "a".repeat(88);
        for bad_url in [
            format!("aesgcm://user:pass@upload.example.org/pic.png#{valid_frag}"),
            format!("aesgcm://evil.example@upload.example.org/pic.png#{valid_frag}"),
            format!("aesgcm://upload.example.org\\evil.example/pic.png#{valid_frag}"),
            format!("aesgcm://upload.example.org/dir\\pic.png#{valid_frag}"),
            format!("aesgcm://#{valid_frag}"),
            format!("aesgcm:///pic.png#{valid_frag}"),
            format!("aesgcm://upload.example.org/my pic.png#{valid_frag}"),
            format!("aesgcm://upload.example.org/pic\t.png#{valid_frag}"),
        ] {
            assert!(
                parse_aesgcm_oob_url(&bad_url).is_none(),
                "must reject malformed aesgcm URL: {bad_url}"
            );
        }

        // Valid 88-char and 96-char fragments with clean authority succeed.
        let (url, enc) = parse_aesgcm_oob_url(&format!(
            "aesgcm://upload.example.org:8443/slot/pic.png#{valid_frag}"
        ))
        .expect("valid aesgcm URL must parse");
        assert_eq!(url, "https://upload.example.org:8443/slot/pic.png");
        assert_eq!(enc.iv.len(), 12);
        assert_eq!(enc.key.len(), 32);
    }
}

// @scope.file yakyu_xmpp.stanza.iq
// @hash sha256:b501f0e2eb86c04d
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// Build and parse core IQ and Presence XEPs: RFC 6121 Roster & Presence, XEP-0030/0115 Disco & Caps SHA-1 hashing, XEP-0199 Ping, XEP-0191 Blocking, XEP-0363 HTTP File Upload, XEP-0292 vCard4, XEP-0012 Last Activity, XEP-0202 Entity Time, and XEP-0352 CSI.

use std::collections::{BTreeSet, HashMap};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use minidom::Element;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};

use crate::error::{Result, XmppError};
use crate::ns;
use crate::stanza::{next_id, DataForm};

// --- RFC 6121 Roster ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubscriptionState {
    None,
    To,
    From,
    Both,
    Remove,
}

impl SubscriptionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::To => "to",
            Self::From => "from",
            Self::Both => "both",
            Self::Remove => "remove",
        }
    }

    pub fn parse(s: Option<&str>) -> Self {
        match s {
            Some("to") => Self::To,
            Some("from") => Self::From,
            Some("both") => Self::Both,
            Some("remove") => Self::Remove,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterItem {
    pub jid: String,
    pub name: Option<String>,
    pub subscription: SubscriptionState,
    pub ask: Option<String>,
    pub approved: bool,
    pub groups: Vec<String>,
}

pub fn build_roster_get_iq(iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("roster_get")),
        )
        .append(Element::builder("query", ns::ROSTER).build())
        .build()
}

pub fn build_roster_set_iq(
    jid: &str,
    name: Option<&str>,
    groups: &[String],
    iq_id: Option<&str>,
) -> Element {
    let mut item = Element::builder("item", ns::ROSTER).attr(crate::nc("jid"), jid);
    if let Some(n) = name.filter(|s| !s.is_empty()) {
        item = item.attr(crate::nc("name"), n);
    }
    for g in groups {
        item = item.append(Element::builder("group", ns::ROSTER).append(g.as_str()).build());
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("roster_set")),
        )
        .append(
            Element::builder("query", ns::ROSTER)
                .append(item.build())
                .build(),
        )
        .build()
}

pub fn build_roster_remove_iq(jid: &str, iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("roster_rm")),
        )
        .append(
            Element::builder("query", ns::ROSTER)
                .append(
                    Element::builder("item", ns::ROSTER)
                        .attr(crate::nc("jid"), jid)
                        .attr(crate::nc("subscription"), "remove")
                        .build(),
                )
                .build(),
        )
        .build()
}

/// Parse `<query xmlns='jabber:iq:roster'>` from a roster GET result or SET push IQ.
pub fn parse_roster_iq(iq: &Element) -> Option<Vec<RosterItem>> {
    let query = iq.get_child("query", ns::ROSTER)?;
    let items = query
        .children()
        .filter(|c| c.is("item", ns::ROSTER))
        .filter_map(|i| {
            let jid = i.attr("jid")?.to_owned();
            let name = i.attr("name").filter(|s| !s.is_empty()).map(str::to_owned);
            let subscription = SubscriptionState::parse(i.attr("subscription"));
            let ask = i.attr("ask").map(str::to_owned);
            let approved = matches!(i.attr("approved"), Some("true" | "1"));
            let groups = i
                .children()
                .filter(|c| c.is("group", ns::ROSTER))
                .map(|g| g.text())
                .collect();
            Some(RosterItem {
                jid,
                name,
                subscription,
                ask,
                approved,
                groups,
            })
        })
        .collect();
    Some(items)
}

// --- RFC 6121 Presence ---

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresenceShow {
    Chat,
    Away,
    Xa,
    Dnd,
}

impl PresenceShow {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Away => "away",
            Self::Xa => "xa",
            Self::Dnd => "dnd",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "chat" => Some(Self::Chat),
            "away" => Some(Self::Away),
            "xa" => Some(Self::Xa),
            "dnd" => Some(Self::Dnd),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PresenceType {
    Available,
    Unavailable,
    Subscribe,
    Subscribed,
    Unsubscribe,
    Unsubscribed,
    Probe,
    Error,
}

impl PresenceType {
    pub fn parse(s: Option<&str>) -> Self {
        match s {
            None | Some("") => Self::Available,
            Some("unavailable") => Self::Unavailable,
            Some("subscribe") => Self::Subscribe,
            Some("subscribed") => Self::Subscribed,
            Some("unsubscribe") => Self::Unsubscribe,
            Some("unsubscribed") => Self::Unsubscribed,
            Some("probe") => Self::Probe,
            Some("error") => Self::Error,
            _ => Self::Available,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceStanza {
    pub from: Option<String>,
    pub to: Option<String>,
    pub id: Option<String>,
    pub presence_type: PresenceType,
    pub show: Option<PresenceShow>,
    pub status: Option<String>,
    pub priority: Option<i8>,
    pub caps_node: Option<String>,
    pub caps_ver: Option<String>,
    pub idle_since: Option<String>,
    pub vcard_photo_hash: Option<String>,
}

pub fn build_presence(
    show: Option<PresenceShow>,
    status: Option<&str>,
    priority: Option<i8>,
    caps: Option<(&str, &str)>,
    idle_since: Option<&str>,
) -> Element {
    let mut b = Element::builder("presence", ns::JABBER_CLIENT);
    if let Some(sh) = show {
        b = b.append(
            Element::builder("show", ns::JABBER_CLIENT)
                .append(sh.as_str())
                .build(),
        );
    }
    if let Some(st) = status.filter(|s| !s.is_empty()) {
        b = b.append(Element::builder("status", ns::JABBER_CLIENT).append(st).build());
    }
    if let Some(p) = priority {
        b = b.append(
            Element::builder("priority", ns::JABBER_CLIENT)
                .append(p.to_string())
                .build(),
        );
    }
    if let Some((node, ver)) = caps {
        b = b.append(build_caps_element(node, ver));
    }
    if let Some(since) = idle_since {
        b = b.append(Element::builder("idle", ns::IDLE).attr(crate::nc("since"), since).build());
    }
    b.build()
}

pub fn build_unavailable_presence(status: Option<&str>) -> Element {
    let mut b = Element::builder("presence", ns::JABBER_CLIENT).attr(crate::nc("type"), "unavailable");
    if let Some(st) = status.filter(|s| !s.is_empty()) {
        b = b.append(Element::builder("status", ns::JABBER_CLIENT).append(st).build());
    }
    b.build()
}

pub fn build_subscription_presence(to: &str, presence_type: PresenceType) -> Element {
    let ty = match presence_type {
        PresenceType::Subscribe => "subscribe",
        PresenceType::Subscribed => "subscribed",
        PresenceType::Unsubscribe => "unsubscribe",
        PresenceType::Unsubscribed => "unsubscribed",
        PresenceType::Probe => "probe",
        _ => "subscribe",
    };
    Element::builder("presence", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), to)
        .attr(crate::nc("type"), ty)
        .build()
}

pub fn parse_presence(el: &Element) -> Result<PresenceStanza> {
    if el.name() != "presence" {
        return Err(XmppError::Protocol(format!(
            "expected <presence>, got <{}>",
            el.name()
        )));
    }
    let caps = el.get_child("c", ns::CAPS);
    let vcard_photo_hash = el
        .get_child("x", ns::VCARD_UPDATE)
        .and_then(|x| x.get_child("photo", ns::VCARD_UPDATE))
        .map(|p| p.text())
        .filter(|s| !s.is_empty());

    Ok(PresenceStanza {
        from: el.attr("from").map(str::to_owned),
        to: el.attr("to").map(str::to_owned),
        id: el.attr("id").map(str::to_owned),
        presence_type: PresenceType::parse(el.attr("type")),
        show: el
            .get_child("show", ns::JABBER_CLIENT)
            .and_then(|s| PresenceShow::parse(s.text().trim())),
        status: el
            .get_child("status", ns::JABBER_CLIENT)
            .map(|s| s.text())
            .filter(|s| !s.is_empty()),
        priority: el
            .get_child("priority", ns::JABBER_CLIENT)
            .and_then(|p| p.text().trim().parse::<i8>().ok()),
        caps_node: caps.and_then(|c| c.attr("node")).map(str::to_owned),
        caps_ver: caps.and_then(|c| c.attr("ver")).map(str::to_owned),
        idle_since: el
            .get_child("idle", ns::IDLE)
            .and_then(|i| i.attr("since"))
            .map(str::to_owned),
        vcard_photo_hash,
    })
}

// --- XEP-0030 Service Discovery & XEP-0115 Entity Capabilities ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoIdentity {
    pub category: String,
    pub identity_type: String,
    pub name: Option<String>,
    pub lang: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoInfo {
    pub identities: Vec<DiscoIdentity>,
    pub features: Vec<String>,
    pub extensions: Vec<DataForm>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoItem {
    pub jid: String,
    pub name: Option<String>,
    pub node: Option<String>,
}

pub fn build_disco_info_get_iq(to: &str, node: Option<&str>, iq_id: Option<&str>) -> Element {
    let mut q = Element::builder("query", ns::DISCO_INFO);
    if let Some(n) = node {
        q = q.attr(crate::nc("node"), n);
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("to"), to)
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("disco_info")),
        )
        .append(q.build())
        .build()
}

pub fn build_disco_info_result_iq(
    to: &str,
    iq_id: &str,
    node: Option<&str>,
    info: &DiscoInfo,
) -> Element {
    let mut q = Element::builder("query", ns::DISCO_INFO);
    if let Some(n) = node {
        q = q.attr(crate::nc("node"), n);
    }
    for id in &info.identities {
        let mut el = Element::builder("identity", ns::DISCO_INFO)
            .attr(crate::nc("category"), id.category.as_str())
            .attr(crate::nc("type"), id.identity_type.as_str());
        if let Some(name) = &id.name {
            el = el.attr(crate::nc("name"), name.as_str());
        }
        if let Some(lang) = &id.lang {
            el = el.attr_ns(
                minidom::rxml::Namespace::XML,
                crate::nc("lang"),
                lang.as_str(),
            );
        }
        q = q.append(el.build());
    }
    for feat in &info.features {
        q = q.append(
            Element::builder("feature", ns::DISCO_INFO)
                .attr(crate::nc("var"), feat.as_str())
                .build(),
        );
    }
    for form in &info.extensions {
        q = q.append(form.to_element());
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "result")
        .attr(crate::nc("to"), to)
        .attr(crate::nc("id"), iq_id)
        .append(q.build())
        .build()
}

pub fn parse_disco_info(iq: &Element) -> Result<DiscoInfo> {
    let q = iq
        .get_child("query", ns::DISCO_INFO)
        .ok_or_else(|| XmppError::Protocol("disco#info IQ missing <query>".into()))?;
    let identities = q
        .children()
        .filter(|c| c.is("identity", ns::DISCO_INFO))
        .map(|i| DiscoIdentity {
            category: i.attr("category").unwrap_or_default().to_owned(),
            identity_type: i.attr("type").unwrap_or_default().to_owned(),
            name: i.attr("name").map(str::to_owned),
            lang: i
                .attrs()
                .into_iter()
                .find(|((ns, name), _)| {
                    **ns == minidom::rxml::Namespace::XML && name.as_str() == "lang"
                })
                .map(|(_, v)| v.to_owned()),
        })
        .collect();
    let features = q
        .children()
        .filter(|c| c.is("feature", ns::DISCO_INFO))
        .filter_map(|f| f.attr("var").map(str::to_owned))
        .collect();
    let extensions = q
        .children()
        .filter(|c| c.is("x", ns::DATA_FORMS))
        .filter_map(DataForm::from_element)
        .collect();
    Ok(DiscoInfo {
        identities,
        features,
        extensions,
    })
}

pub fn build_disco_items_get_iq(to: &str, node: Option<&str>, iq_id: Option<&str>) -> Element {
    let mut q = Element::builder("query", ns::DISCO_ITEMS);
    if let Some(n) = node {
        q = q.attr(crate::nc("node"), n);
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("to"), to)
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("disco_items")),
        )
        .append(q.build())
        .build()
}

pub fn parse_disco_items(iq: &Element) -> Result<Vec<DiscoItem>> {
    let q = iq
        .get_child("query", ns::DISCO_ITEMS)
        .ok_or_else(|| XmppError::Protocol("disco#items IQ missing <query>".into()))?;
    let items = q
        .children()
        .filter(|c| c.is("item", ns::DISCO_ITEMS))
        .filter_map(|i| {
            Some(DiscoItem {
                jid: i.attr("jid")?.to_owned(),
                name: i.attr("name").map(str::to_owned),
                node: i.attr("node").map(str::to_owned),
            })
        })
        .collect();
    Ok(items)
}

/// Compute the XEP-0115 §5.1 SHA-1 Entity Capabilities verification hash (`ver`).
pub fn calculate_caps_hash(identities: &[DiscoIdentity], features: &[String]) -> String {
    let mut sorted_ids: Vec<(&str, &str, &str, &str)> = identities
        .iter()
        .map(|id| {
            (
                id.category.as_str(),
                id.identity_type.as_str(),
                id.lang.as_deref().unwrap_or(""),
                id.name.as_deref().unwrap_or(""),
            )
        })
        .collect();
    sorted_ids.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
            .then_with(|| a.2.as_bytes().cmp(b.2.as_bytes()))
            .then_with(|| a.3.as_bytes().cmp(b.3.as_bytes()))
    });
    sorted_ids.dedup();

    let sorted_features: BTreeSet<&str> = features.iter().map(String::as_str).collect();
    let mut s = String::new();
    for (cat, ty, lang, name) in sorted_ids {
        s.push_str(cat);
        s.push('/');
        s.push_str(ty);
        s.push('/');
        s.push_str(lang);
        s.push('/');
        s.push_str(name);
        s.push('<');
    }
    for f in sorted_features {
        s.push_str(f);
        s.push('<');
    }

    let digest = Sha1::digest(s.as_bytes());
    B64.encode(digest)
}

/// Build an XEP-0115 `<c xmlns='http://jabber.org/protocol/caps' hash='sha-1' node='...' ver='...'/>` element.
pub fn build_caps_element(node: &str, ver: &str) -> Element {
    Element::builder("c", ns::CAPS)
        .attr(crate::nc("hash"), "sha-1")
        .attr(crate::nc("node"), node)
        .attr(crate::nc("ver"), ver)
        .build()
}

/// Build an RFC 6120 `<iq type='error'>` response with the given stanza error `error_type` and `condition`.
pub fn build_iq_error(
    to: Option<&str>,
    iq_id: &str,
    error_type: &str,
    condition: &str,
    text: Option<&str>,
) -> Element {
    let mut err_el = Element::builder("error", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), error_type)
        .append(Element::builder(condition, ns::XMPP_STANZAS).build());
    if let Some(t) = text.filter(|s| !s.is_empty()) {
        err_el = err_el.append(Element::builder("text", ns::XMPP_STANZAS).append(t).build());
    }
    let mut iq = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "error")
        .attr(crate::nc("id"), iq_id);
    if let Some(target) = to.filter(|s| !s.is_empty()) {
        iq = iq.attr(crate::nc("to"), target);
    }
    iq.append(err_el.build()).build()
}

/// Build a standard RFC 6120 `<service-unavailable/>` IQ error stanza for unhandled IQ `get`/`set` queries.
pub fn build_service_unavailable_iq_error(to: Option<&str>, iq_id: &str) -> Element {
    build_iq_error(to, iq_id, "cancel", "service-unavailable", None)
}

// --- XEP-0199 Ping ---

pub fn build_ping_iq(to: Option<&str>, iq_id: Option<&str>) -> Element {
    let mut iq = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("id"),
            iq_id.map(str::to_owned).unwrap_or_else(|| next_id("ping")),
        );
    if let Some(t) = to {
        iq = iq.attr(crate::nc("to"), t);
    }
    iq.append(Element::builder("ping", ns::PING).build())
        .build()
}

pub fn build_ping_pong_iq(to: Option<&str>, iq_id: &str) -> Element {
    let mut iq = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "result")
        .attr(crate::nc("id"), iq_id);
    if let Some(t) = to {
        iq = iq.attr(crate::nc("to"), t);
    }
    iq.build()
}

pub fn is_ping_iq(iq: &Element) -> bool {
    iq.name() == "iq" && iq.attr("type") == Some("get") && iq.get_child("ping", ns::PING).is_some()
}

// --- XEP-0191 Blocking Command ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockingPush {
    Block(Vec<String>),
    Unblock(Vec<String>),
    UnblockAll,
}

pub fn build_blocklist_get_iq(iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("blocklist")),
        )
        .append(Element::builder("blocklist", ns::BLOCKING).build())
        .build()
}

pub fn parse_blocklist_iq(iq: &Element) -> Result<Vec<String>> {
    let list = iq
        .get_child("blocklist", ns::BLOCKING)
        .ok_or_else(|| XmppError::Protocol("blocking IQ result missing <blocklist>".into()))?;
    Ok(list
        .children()
        .filter(|c| c.is("item", ns::BLOCKING))
        .filter_map(|i| i.attr("jid").map(str::to_owned))
        .collect())
}

/// Build an XEP-0191 §3.3 `<block xmlns='urn:xmpp:blocking'>` IQ set stanza.
///
/// # Panics
/// Panics if `jids` contains no non-empty JIDs, because XEP-0191 §3.3 forbids
/// emitting an empty `<block/>` element without `<item/>` children.
pub fn build_block_iq(jids: &[String], iq_id: Option<&str>) -> Element {
    let valid_jids: Vec<&str> = jids
        .iter()
        .map(|j| j.trim())
        .filter(|j| !j.is_empty())
        .collect();
    assert!(
        !valid_jids.is_empty(),
        "XEP-0191 §3.3: build_block_iq requires at least one non-empty JID item"
    );
    let mut blk = Element::builder("block", ns::BLOCKING);
    for j in valid_jids {
        blk = blk.append(Element::builder("item", ns::BLOCKING).attr(crate::nc("jid"), j).build());
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id.map(str::to_owned).unwrap_or_else(|| next_id("block")),
        )
        .append(blk.build())
        .build()
}

pub fn build_unblock_iq(jids: &[String], iq_id: Option<&str>) -> Element {
    let mut unblk = Element::builder("unblock", ns::BLOCKING);
    for j in jids {
        unblk = unblk.append(
            Element::builder("item", ns::BLOCKING)
                .attr(crate::nc("jid"), j.as_str())
                .build(),
        );
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("unblock")),
        )
        .append(unblk.build())
        .build()
}

pub fn parse_blocking_push(iq: &Element) -> Option<BlockingPush> {
    if iq.name() != "iq" || iq.attr("type") != Some("set") {
        return None;
    }
    if let Some(blk) = iq.get_child("block", ns::BLOCKING) {
        let jids = blk
            .children()
            .filter(|c| c.is("item", ns::BLOCKING))
            .filter_map(|i| i.attr("jid").map(str::to_owned))
            .collect();
        return Some(BlockingPush::Block(jids));
    }
    if let Some(unblk) = iq.get_child("unblock", ns::BLOCKING) {
        let jids: Vec<String> = unblk
            .children()
            .filter(|c| c.is("item", ns::BLOCKING))
            .filter_map(|i| i.attr("jid").map(str::to_owned))
            .collect();
        return Some(if jids.is_empty() {
            BlockingPush::UnblockAll
        } else {
            BlockingPush::Unblock(jids)
        });
    }
    None
}

// --- XEP-0363 HTTP File Upload ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSlot {
    pub put_url: String,
    pub get_url: String,
    pub put_headers: HashMap<String, String>,
    pub applied_retention_seconds: Option<u64>,
}

pub fn build_upload_slot_request_iq(
    service_jid: &str,
    filename: &str,
    size: u64,
    content_type: &str,
    suggested_retention_seconds: Option<u64>,
    iq_id: Option<&str>,
) -> Element {
    let mut req = Element::builder("request", ns::HTTP_UPLOAD)
        .attr(crate::nc("filename"), filename)
        .attr(crate::nc("size"), size.to_string());
    // XEP-0363 §4: `content-type` is optional and MUST be omitted when empty.
    let trimmed_content_type = content_type.trim();
    if !trimmed_content_type.is_empty() {
        req = req.attr(crate::nc("content-type"), trimmed_content_type);
    }
    if let Some(sec) = suggested_retention_seconds {
        req = req.append(
            Element::builder("retention", ns::HTTP_UPLOAD_RETENTION)
                .attr(crate::nc("suggested"), sec.to_string())
                .build(),
        );
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("to"), service_jid)
        .attr(crate::nc("id"),
            iq_id.map(str::to_owned).unwrap_or_else(|| next_id("slot")),
        )
        .append(req.build())
        .build()
}

pub fn parse_upload_slot_response(iq: &Element) -> Result<UploadSlot> {
    let slot = iq
        .get_child("slot", ns::HTTP_UPLOAD)
        .ok_or_else(|| XmppError::Protocol("HTTP Upload IQ result missing <slot>".into()))?;
    let put = slot
        .get_child("put", ns::HTTP_UPLOAD)
        .ok_or_else(|| XmppError::Protocol("HTTP Upload <slot> missing <put>".into()))?;
    let get = slot
        .get_child("get", ns::HTTP_UPLOAD)
        .ok_or_else(|| XmppError::Protocol("HTTP Upload <slot> missing <get>".into()))?;
    let put_url = put
        .attr("url")
        .ok_or_else(|| XmppError::Protocol("HTTP Upload <put> missing 'url'".into()))?
        .to_owned();
    let get_url = get
        .attr("url")
        .ok_or_else(|| XmppError::Protocol("HTTP Upload <get> missing 'url'".into()))?
        .to_owned();
    let mut put_headers = HashMap::new();
    for h in put.children().filter(|c| c.is("header", ns::HTTP_UPLOAD)) {
        if let Some(name) = h.attr("name") {
            put_headers.insert(name.to_owned(), h.text());
        }
    }
    let applied_retention_seconds = slot
        .get_child("retention", ns::HTTP_UPLOAD_RETENTION)
        .and_then(|r| r.attr("applied"))
        .and_then(|v| v.parse::<u64>().ok());

    Ok(UploadSlot {
        put_url,
        get_url,
        put_headers,
        applied_retention_seconds,
    })
}

// --- XEP-0292 vCard4 & XEP-0054 vcard-temp ---

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VCard4 {
    pub full_name: Option<String>,
    pub nickname: Option<String>,
    pub email: Option<String>,
    pub note: Option<String>,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
}

pub fn build_vcard4_element(vcard: &VCard4) -> Element {
    let mut v = Element::builder("vcard", ns::VCARD4);
    if let Some(fn_text) = vcard.full_name.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("fn", ns::VCARD4)
                .append(Element::builder("text", ns::VCARD4).append(fn_text).build())
                .build(),
        );
    }
    if let Some(nick) = vcard.nickname.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("nickname", ns::VCARD4)
                .append(Element::builder("text", ns::VCARD4).append(nick).build())
                .build(),
        );
    }
    if let Some(org) = vcard.org.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("org", ns::VCARD4)
                .append(Element::builder("text", ns::VCARD4).append(org).build())
                .build(),
        );
    }
    if let Some(email) = vcard.email.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("email", ns::VCARD4)
                .append(Element::builder("text", ns::VCARD4).append(email).build())
                .build(),
        );
    }
    if let Some(country) = vcard.country.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("adr", ns::VCARD4)
                .append(
                    Element::builder("country", ns::VCARD4)
                        .append(country)
                        .build(),
                )
                .build(),
        );
    }
    if let Some(note) = vcard.note.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("note", ns::VCARD4)
                .append(Element::builder("text", ns::VCARD4).append(note).build())
                .build(),
        );
    }
    v.build()
}

pub fn parse_vcard4_element(el: &Element) -> Option<VCard4> {
    if !el.is("vcard", ns::VCARD4) {
        return None;
    }
    let read_text = |prop: &str| -> Option<String> {
        el.get_child(prop, ns::VCARD4)
            .and_then(|p| p.get_child("text", ns::VCARD4))
            .map(|t| t.text())
            .filter(|s| !s.is_empty())
    };
    let country = el
        .get_child("adr", ns::VCARD4)
        .and_then(|a| a.get_child("country", ns::VCARD4))
        .map(|c| c.text())
        .filter(|s| !s.is_empty());
    let parsed = VCard4 {
        full_name: read_text("fn"),
        nickname: read_text("nickname"),
        email: read_text("email"),
        note: read_text("note"),
        org: read_text("org"),
        country,
    };
    if parsed.full_name.is_none()
        && parsed.nickname.is_none()
        && parsed.email.is_none()
        && parsed.note.is_none()
        && parsed.org.is_none()
        && parsed.country.is_none()
    {
        return None;
    }
    Some(parsed)
}

/// Build an XEP-0054 `<iq type='get'><vCard xmlns='vcard-temp'/></iq>` query.
pub fn build_vcard_temp_get_iq(to: Option<&str>, iq_id: Option<&str>) -> Element {
    let mut iq = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(
            crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("vcard_get")),
        );
    if let Some(target) = to {
        iq = iq.attr(crate::nc("to"), target);
    }
    iq.append(Element::builder("vCard", ns::VCARD_TEMP).build())
        .build()
}

/// Build an XEP-0054 `<iq type='set'><vCard xmlns='vcard-temp'>...</vCard></iq>` preserving
/// unmanaged children (such as `<PHOTO>`) from `existing_vcard`.
pub fn build_vcard_temp_set_iq(
    vcard: &VCard4,
    existing_vcard: Option<&Element>,
    iq_id: Option<&str>,
) -> Element {
    let mut v = Element::builder("vCard", ns::VCARD_TEMP);

    if let Some(existing) = existing_vcard {
        for child in existing.children() {
            let name = child.name();
            let is_replaced = matches!(name, "FN" | "ORG" | "EMAIL" | "ADR")
                || (name == "NICKNAME" && vcard.nickname.is_some())
                || (name == "DESC" && vcard.note.is_some());
            if !is_replaced {
                v = v.append(child.clone());
            }
        }
    }

    if let Some(fn_text) = vcard.full_name.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(Element::builder("FN", ns::VCARD_TEMP).append(fn_text).build());
    }
    if let Some(nick) = vcard.nickname.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("NICKNAME", ns::VCARD_TEMP)
                .append(nick)
                .build(),
        );
    }
    if let Some(org) = vcard.org.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("ORG", ns::VCARD_TEMP)
                .append(
                    Element::builder("ORGNAME", ns::VCARD_TEMP)
                        .append(org)
                        .build(),
                )
                .build(),
        );
    }
    if let Some(email) = vcard.email.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("EMAIL", ns::VCARD_TEMP)
                .append(
                    Element::builder("USERID", ns::VCARD_TEMP)
                        .append(email)
                        .build(),
                )
                .build(),
        );
    }
    if let Some(country) = vcard.country.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(
            Element::builder("ADR", ns::VCARD_TEMP)
                .append(
                    Element::builder("CTRY", ns::VCARD_TEMP)
                        .append(country)
                        .build(),
                )
                .build(),
        );
    }
    if let Some(note) = vcard.note.as_deref().filter(|s| !s.is_empty()) {
        v = v.append(Element::builder("DESC", ns::VCARD_TEMP).append(note).build());
    }

    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(
            crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("vcard_set")),
        )
        .append(v.build())
        .build()
}

/// Parse profile fields from an XEP-0054 `<vCard xmlns='vcard-temp'>` element.
pub fn parse_vcard_temp_element(el: &Element) -> Option<VCard4> {
    if !el.is("vCard", ns::VCARD_TEMP) {
        return None;
    }
    let full_name = el
        .get_child("FN", ns::VCARD_TEMP)
        .map(|c| c.text())
        .filter(|s| !s.is_empty());
    let nickname = el
        .get_child("NICKNAME", ns::VCARD_TEMP)
        .map(|c| c.text())
        .filter(|s| !s.is_empty());
    let org = el
        .get_child("ORG", ns::VCARD_TEMP)
        .and_then(|o| o.get_child("ORGNAME", ns::VCARD_TEMP))
        .map(|c| c.text())
        .filter(|s| !s.is_empty());
    let email = el
        .get_child("EMAIL", ns::VCARD_TEMP)
        .and_then(|e| e.get_child("USERID", ns::VCARD_TEMP))
        .map(|c| c.text())
        .filter(|s| !s.is_empty());
    let country = el
        .get_child("ADR", ns::VCARD_TEMP)
        .and_then(|a| a.get_child("CTRY", ns::VCARD_TEMP))
        .map(|c| c.text())
        .filter(|s| !s.is_empty());
    let note = el
        .get_child("DESC", ns::VCARD_TEMP)
        .or_else(|| el.get_child("NOTE", ns::VCARD_TEMP))
        .map(|c| c.text())
        .filter(|s| !s.is_empty());

    if full_name.is_none()
        && nickname.is_none()
        && org.is_none()
        && email.is_none()
        && country.is_none()
        && note.is_none()
    {
        return None;
    }

    Some(VCard4 {
        full_name,
        nickname,
        email,
        note,
        org,
        country,
    })
}

// --- XEP-0012 Last Activity ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastActivity {
    pub seconds: u64,
    pub status: Option<String>,
}

pub fn build_last_activity_iq(to: &str, iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("to"), to)
        .attr(crate::nc("id"),
            iq_id.map(str::to_owned).unwrap_or_else(|| next_id("last")),
        )
        .append(Element::builder("query", ns::LAST).build())
        .build()
}

pub fn parse_last_activity(iq: &Element) -> Result<LastActivity> {
    let q = iq
        .get_child("query", ns::LAST)
        .ok_or_else(|| XmppError::Protocol("Last Activity IQ missing <query>".into()))?;
    let seconds = q
        .attr("seconds")
        .ok_or_else(|| XmppError::Protocol("Last Activity <query> missing 'seconds'".into()))?
        .parse::<u64>()
        .map_err(|e| XmppError::Protocol(format!("invalid 'seconds': {e}")))?;
    let txt = q.text();
    Ok(LastActivity {
        seconds,
        status: if txt.is_empty() { None } else { Some(txt) },
    })
}

// --- XEP-0202 Entity Time ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityTime {
    pub tzo: String,
    pub utc: String,
}

pub fn build_entity_time_get_iq(to: &str, iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("to"), to)
        .attr(crate::nc("id"),
            iq_id.map(str::to_owned).unwrap_or_else(|| next_id("time")),
        )
        .append(Element::builder("time", ns::TIME).build())
        .build()
}

pub fn build_entity_time_result_iq(to: &str, iq_id: &str, time: &EntityTime) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "result")
        .attr(crate::nc("to"), to)
        .attr(crate::nc("id"), iq_id)
        .append(
            Element::builder("time", ns::TIME)
                .append(
                    Element::builder("tzo", ns::TIME)
                        .append(time.tzo.as_str())
                        .build(),
                )
                .append(
                    Element::builder("utc", ns::TIME)
                        .append(time.utc.as_str())
                        .build(),
                )
                .build(),
        )
        .build()
}

pub fn parse_entity_time(iq: &Element) -> Result<EntityTime> {
    let t = iq
        .get_child("time", ns::TIME)
        .ok_or_else(|| XmppError::Protocol("Entity Time IQ missing <time>".into()))?;
    let tzo = t
        .get_child("tzo", ns::TIME)
        .map(|e| e.text())
        .ok_or_else(|| XmppError::Protocol("Entity Time missing <tzo>".into()))?;
    let utc = t
        .get_child("utc", ns::TIME)
        .map(|e| e.text())
        .ok_or_else(|| XmppError::Protocol("Entity Time missing <utc>".into()))?;
    Ok(EntityTime { tzo, utc })
}

// --- XEP-0352 Client State Indication (CSI) ---

pub fn build_csi_active() -> Element {
    Element::builder("active", ns::CSI).build()
}

pub fn build_csi_inactive() -> Element {
    Element::builder("inactive", ns::CSI).build()
}

// --- RFC 6120 Resource Bind ---

pub fn build_bind_iq(resource: Option<&str>, iq_id: Option<&str>) -> Element {
    let mut bind = Element::builder("bind", ns::BIND);
    if let Some(res) = resource.filter(|s| !s.is_empty()) {
        bind = bind.append(Element::builder("resource", ns::BIND).append(res).build());
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id.map(str::to_owned).unwrap_or_else(|| next_id("bind")),
        )
        .append(bind.build())
        .build()
}

pub fn parse_bind_result(iq: &Element) -> Result<String> {
    iq.get_child("bind", ns::BIND)
        .and_then(|b| b.get_child("jid", ns::BIND))
        .map(|j| j.text().trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| XmppError::Protocol("bind IQ result missing <jid>".into()))
}

// --- XEP-0077 In-Band Registration (Password Change) ---

/// Build an XEP-0077 §3.3 password-change `<iq type='set' to='{domain}'><query xmlns='jabber:iq:register'>` stanza.
pub fn build_change_password_iq(
    username: &str,
    new_password: &str,
    domain: &str,
    iq_id: Option<&str>,
) -> Element {
    let query = Element::builder("query", ns::REGISTER)
        .append(
            Element::builder("username", ns::REGISTER)
                .append(username)
                .build(),
        )
        .append(
            Element::builder("password", ns::REGISTER)
                .append(new_password)
                .build(),
        )
        .build();
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("to"), domain)
        .attr(
            crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("reg_pw")),
        )
        .append(query)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::parse_xml;

    #[test]
    fn http_upload_slot_round_trip() {
        let req = build_upload_slot_request_iq(
            "upload.example.com",
            "pic.png",
            2048,
            "image/png",
            Some(86400),
            Some("slot-1"),
        );
        assert_eq!(req.attr("to"), Some("upload.example.com"));
        let r = req.get_child("request", ns::HTTP_UPLOAD).unwrap();
        assert_eq!(r.attr("filename"), Some("pic.png"));
        assert_eq!(r.attr("size"), Some("2048"));

        let resp_xml = format!(
            "<iq xmlns='jabber:client' type='result' id='slot-1'>\
                <slot xmlns='{}'>\
                    <put url='https://up.example.com/put/1'>\
                        <header name='Authorization'>Bearer abc</header>\
                    </put>\
                    <get url='https://up.example.com/get/1'/>\
                    <retention xmlns='{}' applied='86400'/>\
                </slot>\
            </iq>",
            ns::HTTP_UPLOAD,
            ns::HTTP_UPLOAD_RETENTION
        );
        let slot = parse_upload_slot_response(&parse_xml(&resp_xml).unwrap()).unwrap();
        assert_eq!(slot.put_url, "https://up.example.com/put/1");
        assert_eq!(slot.get_url, "https://up.example.com/get/1");
        assert_eq!(
            slot.put_headers.get("Authorization").map(String::as_str),
            Some("Bearer abc")
        );
        assert_eq!(slot.applied_retention_seconds, Some(86400));
    }

    #[test]
    fn blocking_and_roster_round_trip() {
        let blk = build_block_iq(&["spam@example.com".into()], Some("b1"));
        assert_eq!(
            parse_blocking_push(&blk),
            Some(BlockingPush::Block(vec!["spam@example.com".into()]))
        );
        let unblk_all = build_unblock_iq(&[], Some("u1"));
        assert_eq!(parse_blocking_push(&unblk_all), Some(BlockingPush::UnblockAll));

        let roster = build_roster_set_iq(
            "bob@example.com",
            Some("Bob"),
            &["Friends".into()],
            Some("r1"),
        );
        let items = parse_roster_iq(&roster).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].jid, "bob@example.com");
        assert_eq!(items[0].name.as_deref(), Some("Bob"));
        assert_eq!(items[0].groups, vec!["Friends".to_string()]);
    }

    #[test]
    fn xep0115_caps_hash_matches_spec_vector() {
        // XEP-0115 §5.2 Simple Generation Example
        let identities = vec![DiscoIdentity {
            category: "client".into(),
            identity_type: "pc".into(),
            name: Some("Exodus 0.9.1".into()),
            lang: None,
        }];
        let features = vec![
            "http://jabber.org/protocol/disco#info".into(),
            "http://jabber.org/protocol/disco#items".into(),
            "http://jabber.org/protocol/muc".into(),
            "http://jabber.org/protocol/caps".into(),
        ];
        assert_eq!(
            calculate_caps_hash(&identities, &features),
            "QgayPKawpkPSDYmwT/WM94uAlu0="
        );
    }

    #[test]
    fn vcard_temp_and_vcard4_org_country_round_trip_preserves_photo() {
        let existing = Element::builder("vCard", ns::VCARD_TEMP)
            .append(Element::builder("FN", ns::VCARD_TEMP).append("Old Name").build())
            .append(
                Element::builder("PHOTO", ns::VCARD_TEMP)
                    .append(
                        Element::builder("TYPE", ns::VCARD_TEMP)
                            .append("image/png")
                            .build(),
                    )
                    .append(
                        Element::builder("BINVAL", ns::VCARD_TEMP)
                            .append("QUFB")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let vcard = VCard4 {
            full_name: Some("Alice Example".into()),
            nickname: Some("Alice".into()),
            email: Some("alice@example.com".into()),
            note: Some("Hello".into()),
            org: Some("Acme Corp".into()),
            country: Some("Japan".into()),
        };

        let set_iq = build_vcard_temp_set_iq(&vcard, Some(&existing), Some("vc-1"));
        let vc_el = set_iq.get_child("vCard", ns::VCARD_TEMP).unwrap();
        let photo = vc_el
            .get_child("PHOTO", ns::VCARD_TEMP)
            .expect("PHOTO must be preserved");
        assert_eq!(
            photo.get_child("BINVAL", ns::VCARD_TEMP).map(|e| e.text()),
            Some("QUFB".into())
        );
        assert_eq!(
            vc_el
                .get_child("ORG", ns::VCARD_TEMP)
                .and_then(|o| o.get_child("ORGNAME", ns::VCARD_TEMP))
                .map(|e| e.text()),
            Some("Acme Corp".into())
        );
        assert_eq!(
            vc_el
                .get_child("ADR", ns::VCARD_TEMP)
                .and_then(|a| a.get_child("CTRY", ns::VCARD_TEMP))
                .map(|e| e.text()),
            Some("Japan".into())
        );
        assert_eq!(parse_vcard_temp_element(vc_el), Some(vcard.clone()));

        let v4_el = build_vcard4_element(&vcard);
        assert_eq!(parse_vcard4_element(&v4_el), Some(vcard));
    }
}

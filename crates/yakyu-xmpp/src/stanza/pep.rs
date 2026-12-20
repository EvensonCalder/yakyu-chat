// @scope.file yakyu_xmpp.stanza.pep
// @hash sha256:09facb4ad63a842f
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:4de8c8309a9419ae
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// Build and parse XEP-0060/0163 PubSub/PEP publish/query/retract/delete IQs with `publish-options`, incoming PEP headline events, XEP-0373 OpenPGP public-keys-list/pubkey/secretkey items, XEP-0084 Avatars, XEP-0490 MDS displayed markers, Fluux Saved Messages, Fluux Pinned Conversations, and XEP-0172 Nicknames.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use minidom::Element;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};

use crate::error::{Result, XmppError};
use crate::ns;
use crate::stanza::{bare_jid, next_id, DataForm, DataFormField};

/// XEP-0060 `pubsub#access_model` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessModel {
    Open,
    Whitelist,
    Presence,
    Roster,
    Authorize,
}

impl AccessModel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Whitelist => "whitelist",
            Self::Presence => "presence",
            Self::Roster => "roster",
            Self::Authorize => "authorize",
        }
    }
}

/// XEP-0060 `pubsub#publish_model` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PublishModel {
    Publishers,
    Subscribers,
    Open,
}

impl PublishModel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Publishers => "publishers",
            Self::Subscribers => "subscribers",
            Self::Open => "open",
        }
    }
}

/// XEP-0060 `pubsub#max_items` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MaxItems {
    Count(u32),
    Max,
}

impl MaxItems {
    pub fn to_wire_string(self) -> String {
        match self {
            Self::Count(n) => n.to_string(),
            Self::Max => "max".into(),
        }
    }
}

/// XEP-0060 `pubsub#send_last_published_item` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SendLastPublished {
    Never,
    OnSub,
    OnSubAndPresence,
}

impl SendLastPublished {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::OnSub => "on_sub",
            Self::OnSubAndPresence => "on_sub_and_presence",
        }
    }
}

/// XEP-0060 `publish-options` data form parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishOptions {
    pub persist_items: Option<bool>,
    pub access_model: Option<AccessModel>,
    pub publish_model: Option<PublishModel>,
    pub max_items: Option<MaxItems>,
    pub send_last_published_item: Option<SendLastPublished>,
    pub deliver_payloads: Option<bool>,
}

impl PublishOptions {
    fn collect_fields(&self) -> Vec<DataFormField> {
        let mut fields = Vec::new();
        if let Some(v) = self.persist_items {
            fields.push(DataFormField::single(
                "pubsub#persist_items",
                if v { "true" } else { "false" },
            ));
        }
        if let Some(m) = self.access_model {
            fields.push(DataFormField::single("pubsub#access_model", m.as_str()));
        }
        if let Some(m) = self.publish_model {
            fields.push(DataFormField::single("pubsub#publish_model", m.as_str()));
        }
        if let Some(max) = self.max_items {
            fields.push(DataFormField::single("pubsub#max_items", max.to_wire_string()));
        }
        if let Some(s) = self.send_last_published_item {
            fields.push(DataFormField::single(
                "pubsub#send_last_published_item",
                s.as_str(),
            ));
        }
        if let Some(v) = self.deliver_payloads {
            fields.push(DataFormField::single(
                "pubsub#deliver_payloads",
                if v { "true" } else { "false" },
            ));
        }
        fields
    }

    /// Build a `<publish-options>` element if at least one option is set.
    pub fn to_element(&self) -> Option<Element> {
        let fields = self.collect_fields();
        if fields.is_empty() {
            return None;
        }
        let mut all_fields = Vec::with_capacity(fields.len() + 1);
        all_fields.push(DataFormField::hidden("FORM_TYPE", ns::PUBSUB_PUBLISH_OPTIONS));
        all_fields.extend(fields);
        Some(
            Element::builder("publish-options", ns::PUBSUB)
                .append(DataForm::submit(all_fields).to_element())
                .build(),
        )
    }

    /// Build a `pubsub#node_config` submit `<x xmlns='jabber:x:data' type='submit'>`
    /// form for XEP-0060 §8.2.4 `<pubsub xmlns='...#owner'><configure node='...'/>`.
    pub fn to_node_config_form(&self) -> Option<Element> {
        let fields = self.collect_fields();
        if fields.is_empty() {
            return None;
        }
        let mut all_fields = Vec::with_capacity(fields.len() + 1);
        all_fields.push(DataFormField::hidden("FORM_TYPE", ns::PUBSUB_NODE_CONFIG));
        all_fields.extend(fields);
        Some(DataForm::submit(all_fields).to_element())
    }
}

/// A single PubSub/PEP `<item>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PepItem {
    pub id: String,
    pub payload: Option<Element>,
}

/// Event kind carried inside `<event xmlns='http://jabber.org/protocol/pubsub#event'>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PepEventKind {
    Items {
        items: Vec<PepItem>,
        retracted_ids: Vec<String>,
    },
    Purge,
    Delete,
}

/// Parsed incoming PubSub/PEP headline notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PepEvent {
    pub from: String,
    pub node: String,
    pub kind: PepEventKind,
}

/// Build an XEP-0060/0163 PEP `<publish>` IQ with optional `<publish-options>`.
pub fn build_pep_publish_iq(
    node: &str,
    item_id: Option<&str>,
    payload: Element,
    options: Option<&PublishOptions>,
    iq_id: Option<&str>,
) -> Element {
    let mut item = Element::builder("item", ns::PUBSUB);
    if let Some(id) = item_id {
        item = item.attr(crate::nc("id"), id);
    }
    item = item.append(payload);

    let mut pubsub = Element::builder("pubsub", ns::PUBSUB).append(
        Element::builder("publish", ns::PUBSUB)
            .attr(crate::nc("node"), node)
            .append(item.build())
            .build(),
    );
    if let Some(opts) = options.and_then(PublishOptions::to_element) {
        pubsub = pubsub.append(opts);
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("pep_pub")),
        )
        .append(pubsub.build())
        .build()
}

/// Build an XEP-0060/0163 PEP `<items>` query GET IQ.
pub fn build_pep_query_iq(
    to: Option<&str>,
    node: &str,
    item_id: Option<&str>,
    max_items: Option<u32>,
    iq_id: Option<&str>,
) -> Element {
    let mut items = Element::builder("items", ns::PUBSUB).attr(crate::nc("node"), node);
    // XEP-0060 §6.5.8.2: `<items>` MUST NOT carry both `max_items` and an explicit `<item id='...'/>`.
    if let Some(id) = item_id {
        items = items.append(Element::builder("item", ns::PUBSUB).attr(crate::nc("id"), id).build());
    } else if let Some(max) = max_items {
        items = items.attr(crate::nc("max_items"), max.to_string());
    }
    let mut iq = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("pep_get")),
        );
    if let Some(target) = to {
        iq = iq.attr(crate::nc("to"), target);
    }
    iq.append(
        Element::builder("pubsub", ns::PUBSUB)
            .append(items.build())
            .build(),
    )
    .build()
}

/// Build an XEP-0060/0163 PEP `<retract>` IQ.
pub fn build_pep_retract_iq(
    node: &str,
    item_id: &str,
    notify: bool,
    iq_id: Option<&str>,
) -> Element {
    let mut retract = Element::builder("retract", ns::PUBSUB).attr(crate::nc("node"), node);
    if notify {
        retract = retract.attr(crate::nc("notify"), "true");
    }
    retract = retract.append(
        Element::builder("item", ns::PUBSUB)
            .attr(crate::nc("id"), item_id)
            .build(),
    );
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("pep_ret")),
        )
        .append(
            Element::builder("pubsub", ns::PUBSUB)
                .append(retract.build())
                .build(),
        )
        .build()
}

/// Build an XEP-0060 §8.2.4 `<pubsub xmlns='...#owner'><configure node='...'/></pubsub>` IQ
/// setting the node configuration fields from `options` (used to recover from `conflict` /
/// `precondition-not-met` on `<publish-options>` without downgrading access models).
pub fn build_pep_configure_node_iq(
    node: &str,
    options: &PublishOptions,
    iq_id: Option<&str>,
) -> Element {
    let mut cfg = Element::builder("configure", ns::PUBSUB_OWNER).attr(crate::nc("node"), node);
    if let Some(form) = options.to_node_config_form() {
        cfg = cfg.append(form);
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(
            crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("pep_cfg")),
        )
        .append(
            Element::builder("pubsub", ns::PUBSUB_OWNER)
                .append(cfg.build())
                .build(),
        )
        .build()
}

/// Build an XEP-0060 §8.2 `<pubsub xmlns='...#owner'><delete node='...'/></pubsub>` IQ.
pub fn build_pep_delete_node_iq(node: &str, iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("pep_del")),
        )
        .append(
            Element::builder("pubsub", ns::PUBSUB_OWNER)
                .append(
                    Element::builder("delete", ns::PUBSUB_OWNER)
                        .attr(crate::nc("node"), node)
                        .build(),
                )
                .build(),
        )
        .build()
}

/// Parse `<items>` from a PubSub/PEP IQ result.
pub fn parse_pep_items_iq(iq: &Element) -> Result<Vec<PepItem>> {
    let pubsub = iq
        .get_child("pubsub", ns::PUBSUB)
        .ok_or_else(|| XmppError::Protocol("PEP IQ result missing <pubsub>".into()))?;
    let Some(items_el) = pubsub.get_child("items", ns::PUBSUB) else {
        return Ok(Vec::new());
    };
    Ok(parse_items_children(items_el, ns::PUBSUB))
}

fn parse_items_children(items_el: &Element, expected_ns: &str) -> Vec<PepItem> {
    items_el
        .children()
        .filter(|c| c.is("item", expected_ns) || c.name() == "item")
        .map(|item| PepItem {
            id: item.attr("id").unwrap_or_default().to_owned(),
            payload: item.children().next().cloned(),
        })
        .collect()
}

/// Parse an incoming `<message>` carrying `<event xmlns='http://jabber.org/protocol/pubsub#event'>`.
/// Per XEP-0163 §4.2, PEP notifications MUST come from a bare JID (never a full JID with a
/// resource such as a MUC occupant `room@conf/mallory`) and MUST NOT be `chat`, `groupchat`,
/// or `error` stanzas.
pub fn parse_pep_event(message: &Element) -> Option<PepEvent> {
    if message.name() != "message"
        || matches!(message.attr("type"), Some("chat" | "groupchat" | "error"))
    {
        return None;
    }
    let event = message.get_child("event", ns::PUBSUB_EVENT)?;
    let raw_from = message.attr("from")?;
    if crate::stanza::jid_resource(raw_from).is_some() {
        return None;
    }
    let from = bare_jid(raw_from).to_owned();

    if let Some(purge) = event.get_child("purge", ns::PUBSUB_EVENT) {
        let node = purge.attr("node").filter(|s| !s.is_empty())?.to_owned();
        return Some(PepEvent {
            from,
            node,
            kind: PepEventKind::Purge,
        });
    }
    if let Some(del) = event.get_child("delete", ns::PUBSUB_EVENT) {
        let node = del.attr("node").filter(|s| !s.is_empty())?.to_owned();
        return Some(PepEvent {
            from,
            node,
            kind: PepEventKind::Delete,
        });
    }
    let items_el = event.get_child("items", ns::PUBSUB_EVENT)?;
    let node = items_el.attr("node").filter(|s| !s.is_empty())?.to_owned();
    let items = parse_items_children(items_el, ns::PUBSUB_EVENT);
    let retracted_ids = items_el
        .children()
        .filter(|c| c.is("retract", ns::PUBSUB_EVENT) || c.name() == "retract")
        .filter_map(|r| r.attr("id").map(str::to_owned))
        .collect();

    Some(PepEvent {
        from,
        node,
        kind: PepEventKind::Items {
            items,
            retracted_ids,
        },
    })
}

// --- XEP-0373 OpenPGP for XMPP (OX) PEP Codecs ---

/// Entry inside `<public-keys-list xmlns='urn:xmpp:openpgp:0'>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OxPublicKeyMetadata {
    /// Hex fingerprint (40 chars for v4, 64 chars for v6).
    pub fingerprint: String,
    /// RFC 3339 date string (`date` attribute).
    pub date: String,
    /// Whether this entry uses `v6-fingerprint` (true) or `v4-fingerprint` (false).
    pub is_v6: bool,
}

/// Compute the XEP-0373 §4.1 PEP node name for a specific public key fingerprint.
pub fn ox_public_key_node(fingerprint: &str) -> String {
    format!("{}:{}", ns::OPENPGP_PUBLIC_KEYS, fingerprint.to_uppercase())
}

/// Build `<public-keys-list xmlns='urn:xmpp:openpgp:0'>`.
pub fn build_ox_public_keys_list(entries: &[OxPublicKeyMetadata]) -> Element {
    let mut list = Element::builder("public-keys-list", ns::OPENPGP);
    for e in entries {
        let fp_attr = if e.is_v6 || e.fingerprint.len() == 64 {
            "v6-fingerprint"
        } else {
            "v4-fingerprint"
        };
        list = list.append(
            Element::builder("pubkey-metadata", ns::OPENPGP)
                .attr(crate::nc(fp_attr), e.fingerprint.as_str())
                .attr(crate::nc("date"), e.date.as_str())
                .build(),
        );
    }
    list.build()
}

/// Maximum number of `<pubkey-metadata>` entries accepted from a single peer's
/// `urn:xmpp:openpgp:0:public-keys` PEP list to prevent unbounded sequential IQ DoS.
pub const MAX_OX_PUBLIC_KEYS_PER_PEER: usize = 16;

fn is_valid_ox_fingerprint(fp: &str, is_v6: bool) -> bool {
    let expected_len = if is_v6 { 64 } else { 40 };
    fp.len() == expected_len && fp.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parse `<public-keys-list xmlns='urn:xmpp:openpgp:0'>` into [`OxPublicKeyMetadata`] entries.
pub fn parse_ox_public_keys_list(el: &Element) -> Option<Vec<OxPublicKeyMetadata>> {
    if !el.is("public-keys-list", ns::OPENPGP) {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for m in el.children().filter(|c| c.is("pubkey-metadata", ns::OPENPGP)) {
        let (fp, is_v6) = if let Some(v6) = m.attr("v6-fingerprint").filter(|s| !s.is_empty()) {
            if !is_valid_ox_fingerprint(v6, true) {
                continue;
            }
            (v6.to_owned(), true)
        } else if let Some(v4) = m.attr("v4-fingerprint").filter(|s| !s.is_empty()) {
            if !is_valid_ox_fingerprint(v4, false) {
                continue;
            }
            (v4.to_owned(), false)
        } else {
            continue;
        };
        if !seen.insert(fp.to_ascii_uppercase()) {
            continue;
        }
        let date = m.attr("date").unwrap_or_default().to_owned();
        out.push(OxPublicKeyMetadata {
            fingerprint: fp,
            date,
            is_v6,
        });
        if out.len() >= MAX_OX_PUBLIC_KEYS_PER_PEER {
            break;
        }
    }
    Some(out)
}

/// Build `<pubkey xmlns='urn:xmpp:openpgp:0'><data>base64</data></pubkey>`.
pub fn build_ox_pubkey(raw_public_key_bytes: &[u8]) -> Element {
    Element::builder("pubkey", ns::OPENPGP)
        .append(
            Element::builder("data", ns::OPENPGP)
                .append(B64.encode(raw_public_key_bytes))
                .build(),
        )
        .build()
}

/// Parse `<pubkey xmlns='urn:xmpp:openpgp:0'><data>base64</data></pubkey>` into raw OpenPGP public key bytes.
pub fn parse_ox_pubkey(el: &Element) -> Result<Vec<u8>> {
    if !el.is("pubkey", ns::OPENPGP) {
        return Err(XmppError::Protocol("expected <pubkey> in urn:xmpp:openpgp:0".into()));
    }
    let data = el
        .get_child("data", ns::OPENPGP)
        .ok_or_else(|| XmppError::Protocol("<pubkey> missing <data> child".into()))?;
    let cleaned: String = data.text().chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(XmppError::Protocol("empty OX <pubkey><data> payload".into()));
    }
    let bytes = B64
        .decode(&cleaned)
        .map_err(|e| XmppError::Protocol(format!("invalid base64 in OX <pubkey>: {e}")))?;
    if bytes.is_empty() {
        return Err(XmppError::Protocol("empty decoded OX <pubkey> payload".into()));
    }
    Ok(bytes)
}

/// Build `<secretkey xmlns='urn:xmpp:openpgp:0'>base64</secretkey>` (XEP-0373 §5).
pub fn build_ox_secretkey(encrypted_tsk_bytes: &[u8]) -> Element {
    Element::builder("secretkey", ns::OPENPGP)
        .append(B64.encode(encrypted_tsk_bytes))
        .build()
}

/// Parse `<secretkey xmlns='urn:xmpp:openpgp:0'>base64</secretkey>` into raw encrypted OpenPGP backup bytes.
pub fn parse_ox_secretkey(el: &Element) -> Result<Vec<u8>> {
    if !el.is("secretkey", ns::OPENPGP) {
        return Err(XmppError::Protocol(
            "expected <secretkey> in urn:xmpp:openpgp:0".into(),
        ));
    }
    let cleaned: String = el.text().chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(XmppError::Protocol("empty OX <secretkey> payload".into()));
    }
    let bytes = B64
        .decode(&cleaned)
        .map_err(|e| XmppError::Protocol(format!("invalid base64 in OX <secretkey>: {e}")))?;
    if bytes.is_empty() {
        return Err(XmppError::Protocol(
            "empty decoded OX <secretkey> payload".into(),
        ));
    }
    Ok(bytes)
}

// --- XEP-0084 User Avatar ---

/// XEP-0084 `<info>` entry inside `<metadata xmlns='urn:xmpp:avatar:metadata'>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvatarInfo {
    pub id: String,
    pub media_type: String,
    pub bytes: u64,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// Build XEP-0084 `<metadata xmlns='urn:xmpp:avatar:metadata'>`.
pub fn build_avatar_metadata(info: Option<&AvatarInfo>) -> Element {
    let mut meta = Element::builder("metadata", ns::AVATAR_METADATA);
    if let Some(i) = info {
        let mut el = Element::builder("info", ns::AVATAR_METADATA)
            .attr(crate::nc("id"), i.id.as_str())
            .attr(crate::nc("type"), i.media_type.as_str())
            .attr(crate::nc("bytes"), i.bytes.to_string());
        if let Some(w) = i.width {
            el = el.attr(crate::nc("width"), w.to_string());
        }
        if let Some(h) = i.height {
            el = el.attr(crate::nc("height"), h.to_string());
        }
        meta = meta.append(el.build());
    }
    meta.build()
}

/// Parse XEP-0084 `<metadata xmlns='urn:xmpp:avatar:metadata'>`. Returns `Some(None)` if avatar was cleared.
pub fn parse_avatar_metadata(el: &Element) -> Option<Option<AvatarInfo>> {
    if !el.is("metadata", ns::AVATAR_METADATA) {
        return None;
    }
    let info = el
        .children()
        .filter(|c| c.is("info", ns::AVATAR_METADATA))
        .find_map(|i| {
            Some(AvatarInfo {
                id: i.attr("id").filter(|s| !s.is_empty())?.to_owned(),
                media_type: i.attr("type").filter(|s| !s.is_empty())?.to_owned(),
                bytes: i.attr("bytes")?.parse().ok()?,
                width: i.attr("width").and_then(|v| v.parse().ok()),
                height: i.attr("height").and_then(|v| v.parse().ok()),
            })
        });
    Some(info)
}

/// Build XEP-0084 `<data xmlns='urn:xmpp:avatar:data'>base64</data>`.
pub fn build_avatar_data(bytes: &[u8]) -> Element {
    Element::builder("data", ns::AVATAR_DATA)
        .append(B64.encode(bytes))
        .build()
}

/// Parse XEP-0084 `<data xmlns='urn:xmpp:avatar:data'>` into raw image bytes.
pub fn parse_avatar_data(el: &Element) -> Result<Vec<u8>> {
    if !el.is("data", ns::AVATAR_DATA) {
        return Err(XmppError::Protocol("expected <data> in urn:xmpp:avatar:data".into()));
    }
    let cleaned: String = el.text().chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(&cleaned)
        .map_err(|e| XmppError::Protocol(format!("invalid base64 in avatar <data>: {e}")))
}

/// Compute the lowercase hex SHA-1 digest used as the XEP-0084 avatar item ID and metadata `id`.
pub fn compute_avatar_sha1_hex(bytes: &[u8]) -> String {
    let digest = Sha1::digest(bytes);
    let mut out = String::with_capacity(40);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

// --- XEP-0490 Message Displayed Synchronization (MDS) ---

/// XEP-0490 per-conversation last-displayed stanza-id marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayedMarker {
    pub conversation_jid: String,
    pub stanza_id: String,
    pub stanza_id_by: Option<String>,
    pub legacy: bool,
}

/// Build XEP-0490 `<displayed xmlns='urn:xmpp:mds:displayed:0'><stanza-id xmlns='urn:xmpp:sid:0' id='...' by='...'/></displayed>`.
pub fn build_mds_displayed(stanza_id: &str, stanza_id_by: &str) -> Element {
    Element::builder("displayed", ns::MDS_DISPLAYED)
        .append(
            Element::builder("stanza-id", ns::SID)
                .attr(crate::nc("id"), stanza_id)
                .attr(crate::nc("by"), stanza_id_by)
                .build(),
        )
        .build()
}

/// Parse a PEP item from `urn:xmpp:mds:displayed:0` (supports XEP-0490 spec format and legacy bare XEP-0333 `<displayed/>`).
pub fn parse_mds_item(item: &PepItem) -> Option<DisplayedMarker> {
    if item.id.is_empty() {
        return None;
    }
    let payload = item.payload.as_ref()?;
    if payload.is("displayed", ns::MDS_DISPLAYED) {
        let sid = payload.get_child("stanza-id", ns::SID)?;
        return Some(DisplayedMarker {
            conversation_jid: item.id.clone(),
            stanza_id: sid.attr("id")?.to_owned(),
            stanza_id_by: sid.attr("by").map(str::to_owned),
            legacy: false,
        });
    }
    if payload.is("displayed", ns::CHAT_MARKERS) {
        return Some(DisplayedMarker {
            conversation_jid: item.id.clone(),
            stanza_id: payload.attr("id")?.to_owned(),
            stanza_id_by: None,
            legacy: true,
        });
    }
    None
}

// --- Fluux Saved Messages (`urn:xmpp:fluux:saved-messages:0`) ---

/// Fluux saved-messages PEP item payload (either self-sealed ciphertext or plaintext forwarded copy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum SavedMessagePayload {
    Sealed {
        base64_armored: String,
    },
    Plain {
        stamp: String,
        from: String,
        to: Option<String>,
        body: String,
        message_id: Option<String>,
        encrypted: bool,
        deleted: bool,
        #[serde(default)]
        msg_type: Option<String>,
        #[serde(default)]
        sent_stamp: Option<String>,
        #[serde(default)]
        stanza_id: Option<String>,
        #[serde(default)]
        stanza_id_by: Option<String>,
        #[serde(default)]
        origin_id: Option<String>,
        #[serde(default)]
        occupant_id: Option<String>,
    },
}

/// Build `<saved xmlns='urn:xmpp:fluux:saved-messages:0'>` PEP payload.
pub fn build_saved_message(payload: &SavedMessagePayload) -> Element {
    match payload {
        SavedMessagePayload::Sealed { base64_armored } => {
            Element::builder("saved", ns::FLUUX_SAVED_MESSAGES)
                .append(
                    Element::builder("sealed", ns::FLUUX_SAVED_MESSAGES)
                        .append(base64_armored.as_str())
                        .build(),
                )
                .build()
        }
        SavedMessagePayload::Plain {
            stamp,
            from,
            to,
            body,
            message_id,
            encrypted,
            deleted,
            msg_type,
            sent_stamp,
            stanza_id,
            stanza_id_by,
            origin_id,
            occupant_id,
        } => {
            let mut m = Element::builder("message", ns::JABBER_CLIENT)
                .attr(crate::nc("from"), from.as_str());
            if let Some(ty) = msg_type {
                m = m.attr(crate::nc("type"), ty.as_str());
            }
            if let Some(t) = to {
                m = m.attr(crate::nc("to"), t.as_str());
            }
            if let Some(id) = message_id {
                m = m.attr(crate::nc("id"), id.as_str());
            }
            if let Some(oid) = origin_id {
                m = m.append(
                    Element::builder("origin-id", ns::SID)
                        .attr(crate::nc("id"), oid.as_str())
                        .build(),
                );
            }
            if let (Some(sid), Some(by)) = (stanza_id, stanza_id_by) {
                m = m.append(
                    Element::builder("stanza-id", ns::SID)
                        .attr(crate::nc("id"), sid.as_str())
                        .attr(crate::nc("by"), by.as_str())
                        .build(),
                );
            }
            if let Some(occ) = occupant_id {
                m = m.append(
                    Element::builder("occupant-id", ns::OCCUPANT_ID)
                        .attr(crate::nc("id"), occ.as_str())
                        .build(),
                );
            }
            m = m.append(
                Element::builder("body", ns::JABBER_CLIENT)
                    .append(body.as_str())
                    .build(),
            );
            let mut fwd = Element::builder("forwarded", ns::FORWARD);
            if let Some(sent) = sent_stamp {
                fwd = fwd.append(
                    Element::builder("delay", ns::DELAY)
                        .attr(crate::nc("stamp"), sent.as_str())
                        .build(),
                );
            }
            let fwd = fwd.append(m.build()).build();
            let mut s = Element::builder("saved", ns::FLUUX_SAVED_MESSAGES)
                .attr(crate::nc("stamp"), stamp.as_str());
            if *encrypted {
                s = s.attr(crate::nc("encrypted"), "true");
            }
            if *deleted {
                s = s.attr(crate::nc("deleted"), "true");
            }
            s.append(fwd).build()
        }
    }
}

/// Parse `<saved xmlns='urn:xmpp:fluux:saved-messages:0'>`.
pub fn parse_saved_message(el: &Element) -> Option<SavedMessagePayload> {
    if !el.is("saved", ns::FLUUX_SAVED_MESSAGES) {
        return None;
    }
    if let Some(sealed) = el.get_child("sealed", ns::FLUUX_SAVED_MESSAGES) {
        let b64 = sealed.text().trim().to_owned();
        if !b64.is_empty() {
            return Some(SavedMessagePayload::Sealed {
                base64_armored: b64,
            });
        }
    }
    let fwd = el.get_child("forwarded", ns::FORWARD)?;
    let msg = fwd.get_child("message", ns::JABBER_CLIENT)?;
    let sid = msg.get_child("stanza-id", ns::SID);
    let sent_stamp = fwd
        .get_child("delay", ns::DELAY)
        .and_then(|d| d.attr("stamp"))
        .map(str::to_owned);
    Some(SavedMessagePayload::Plain {
        stamp: el.attr("stamp").unwrap_or_default().to_owned(),
        from: msg.attr("from")?.to_owned(),
        to: msg.attr("to").map(str::to_owned),
        body: msg
            .get_child("body", ns::JABBER_CLIENT)
            .map(|b| b.text())
            .unwrap_or_default(),
        message_id: msg.attr("id").map(str::to_owned),
        encrypted: matches!(el.attr("encrypted"), Some("true" | "1")),
        deleted: matches!(el.attr("deleted"), Some("true" | "1")),
        msg_type: msg.attr("type").map(str::to_owned),
        sent_stamp,
        stanza_id: sid.and_then(|s| s.attr("id")).map(str::to_owned),
        stanza_id_by: sid.and_then(|s| s.attr("by")).map(str::to_owned),
        origin_id: msg
            .get_child("origin-id", ns::SID)
            .and_then(|o| o.attr("id"))
            .map(str::to_owned),
        occupant_id: msg
            .get_child("occupant-id", ns::OCCUPANT_ID)
            .and_then(|o| o.attr("id"))
            .map(str::to_owned),
    })
}

// --- XEP-0172 User Nickname ---

/// Build XEP-0172 `<nick xmlns='http://jabber.org/protocol/nick'>...</nick>`.
pub fn build_nick(nickname: &str) -> Element {
    Element::builder("nick", ns::NICK).append(nickname).build()
}

/// Parse XEP-0172 `<nick xmlns='http://jabber.org/protocol/nick'>`.
pub fn parse_nick(el: &Element) -> Option<String> {
    if !el.is("nick", ns::NICK) {
        return None;
    }
    let txt = el.text();
    if txt.is_empty() {
        None
    } else {
        Some(txt)
    }
}

// --- Fluux Ignored Users (`urn:xmpp:fluux:ignored:0`) ---

/// Build `<ignored xmlns='urn:xmpp:fluux:ignored:0'><item jid='...'/>...</ignored>` PEP payload.
pub fn build_ignored_users_element(jids: &[String]) -> Element {
    let mut root = Element::builder("ignored", ns::FLUUX_IGNORED);
    for jid in jids {
        root = root.append(
            Element::builder("item", ns::FLUUX_IGNORED)
                .attr(crate::nc("jid"), jid.as_str())
                .build(),
        );
    }
    root.build()
}

/// Parse `<ignored xmlns='urn:xmpp:fluux:ignored:0'>` into a list of ignored bare JIDs.
pub fn parse_ignored_users_element(el: &Element) -> Option<Vec<String>> {
    if !el.is("ignored", ns::FLUUX_IGNORED) {
        return None;
    }
    let jids = el
        .children()
        .filter(|c| c.name() == "item" || c.name() == "user")
        .filter_map(|c| c.attr("jid").or_else(|| c.attr("identifier")))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    Some(jids)
}

// --- Fluux Pinned Conversations (`urn:xmpp:fluux:pinned-conversations:0`) ---

/// One entry in `<pinned xmlns='urn:xmpp:fluux:pinned-conversations:0'>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedConversationEntry {
    /// Bare JID of the pinned chat or room.
    pub jid: String,
    /// Conversation kind: `"chat"` or `"room"`.
    pub kind: String,
}

/// Build `<pinned xmlns='urn:xmpp:fluux:pinned-conversations:0'><pin jid='...' type='...'/>...</pinned>`.
///
/// Only known kinds (`"chat"` and `"room"`) are serialized, bare JIDs are normalized,
/// and duplicate JIDs are skipped while preserving first-seen order.
pub fn build_pinned_conversations_element(entries: &[PinnedConversationEntry]) -> Element {
    let mut root = Element::builder("pinned", ns::FLUUX_PINNED_CONVERSATIONS);
    let mut seen = std::collections::HashSet::new();
    for entry in entries {
        let kind = entry.kind.as_str();
        if kind != "chat" && kind != "room" {
            continue;
        }
        let jid = bare_jid(entry.jid.trim()).to_owned();
        if jid.is_empty() || !seen.insert(jid.clone()) {
            continue;
        }
        root = root.append(
            Element::builder("pin", ns::FLUUX_PINNED_CONVERSATIONS)
                .attr(crate::nc("jid"), jid.as_str())
                .attr(crate::nc("type"), kind)
                .build(),
        );
    }
    root.build()
}

/// Parse `<pinned xmlns='urn:xmpp:fluux:pinned-conversations:0'>` into an ordered list of
/// pinned conversations, skipping unknown types and deduplicating bare JIDs while preserving order.
pub fn parse_pinned_conversations_element(el: &Element) -> Option<Vec<PinnedConversationEntry>> {
    if !el.is("pinned", ns::FLUUX_PINNED_CONVERSATIONS) {
        return None;
    }
    let mut entries = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for child in el.children() {
        if child.name() != "pin" {
            continue;
        }
        let Some(raw_jid) = child.attr("jid") else {
            continue;
        };
        let Some(kind) = child.attr("type") else {
            continue;
        };
        if kind != "chat" && kind != "room" {
            continue;
        }
        let jid = bare_jid(raw_jid.trim()).to_owned();
        if jid.is_empty() || !seen.insert(jid.clone()) {
            continue;
        }
        entries.push(PinnedConversationEntry {
            jid,
            kind: kind.to_owned(),
        });
    }
    Some(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::parse_xml;

    #[test]
    fn pep_publish_options_and_ox_public_keys_list_round_trip() {
        let entries = vec![
            OxPublicKeyMetadata {
                fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
                date: "2026-12-07T00:00:00Z".into(),
                is_v6: false,
            },
            OxPublicKeyMetadata {
                fingerprint: "F".repeat(64),
                date: "2026-12-07T01:00:00Z".into(),
                is_v6: true,
            },
        ];
        let payload = build_ox_public_keys_list(&entries);
        let iq = build_pep_publish_iq(
            ns::OPENPGP_PUBLIC_KEYS,
            Some("current"),
            payload,
            Some(&PublishOptions {
                persist_items: Some(true),
                access_model: Some(AccessModel::Open),
                max_items: Some(MaxItems::Count(1)),
                send_last_published_item: Some(SendLastPublished::OnSubAndPresence),
                deliver_payloads: Some(true),
                ..PublishOptions::default()
            }),
            Some("pub-1"),
        );

        let pubsub = iq.get_child("pubsub", ns::PUBSUB).unwrap();
        let pub_opts = pubsub.get_child("publish-options", ns::PUBSUB).unwrap();
        let form = DataForm::from_element(pub_opts.get_child("x", ns::DATA_FORMS).unwrap()).unwrap();
        assert_eq!(form.get_value("pubsub#access_model"), Some("open"));
        assert_eq!(form.get_value("pubsub#max_items"), Some("1"));
        assert_eq!(form.get_value("pubsub#persist_items"), Some("true"));

        let list = pubsub
            .get_child("publish", ns::PUBSUB)
            .unwrap()
            .get_child("item", ns::PUBSUB)
            .unwrap()
            .get_child("public-keys-list", ns::OPENPGP)
            .unwrap();
        let parsed = parse_ox_public_keys_list(list).unwrap();
        assert_eq!(parsed, entries);

        // R25 P1-1: invalid fingerprints rejected, duplicates collapsed, and list capped at MAX_OX_PUBLIC_KEYS_PER_PEER.
        use crate::nc;
        let mut malicious = Element::builder("public-keys-list", ns::OPENPGP);
        // Invalid short / non-hex entries must be dropped.
        malicious = malicious.append(
            Element::builder("pubkey-metadata", ns::OPENPGP)
                .attr(nc("v6-fingerprint"), "not-a-valid-hex-fp")
                .build(),
        );
        malicious = malicious.append(
            Element::builder("pubkey-metadata", ns::OPENPGP)
                .attr(nc("v4-fingerprint"), "1234")
                .build(),
        );
        // Duplicate case-insensitive fingerprint must appear only once.
        let dup_fp = format!("{:064x}", 1u64);
        malicious = malicious.append(
            Element::builder("pubkey-metadata", ns::OPENPGP)
                .attr(nc("v6-fingerprint"), dup_fp.as_str())
                .build(),
        );
        malicious = malicious.append(
            Element::builder("pubkey-metadata", ns::OPENPGP)
                .attr(nc("v6-fingerprint"), dup_fp.to_ascii_uppercase())
                .build(),
        );
        for idx in 2..=40u64 {
            malicious = malicious.append(
                Element::builder("pubkey-metadata", ns::OPENPGP)
                    .attr(nc("v6-fingerprint"), format!("{idx:064x}"))
                    .build(),
            );
        }
        let capped = parse_ox_public_keys_list(&malicious.build()).unwrap();
        assert_eq!(capped.len(), MAX_OX_PUBLIC_KEYS_PER_PEER);
        assert_eq!(capped[0].fingerprint, dup_fp);
        assert_eq!(capped[1].fingerprint, format!("{:064x}", 2u64));
    }

    #[test]
    fn mds_event_and_avatar_round_trip() {
        let displayed = build_mds_displayed("arch-99", "alice@example.com");
        let item = PepItem {
            id: "bob@example.com".into(),
            payload: Some(displayed),
        };
        let marker = parse_mds_item(&item).unwrap();
        assert_eq!(marker.conversation_jid, "bob@example.com");
        assert_eq!(marker.stanza_id, "arch-99");
        assert_eq!(marker.stanza_id_by.as_deref(), Some("alice@example.com"));
        assert!(!marker.legacy);

        let evt_xml = format!(
            "<message xmlns='jabber:client' from='alice@example.com' type='headline'>\
                <event xmlns='{}'>\
                    <items node='{}'>\
                        <item id='bob@example.com'>\
                            <displayed xmlns='{}'><stanza-id xmlns='{}' id='arch-100' by='alice@example.com'/></displayed>\
                        </item>\
                    </items>\
                </event>\
            </message>",
            ns::PUBSUB_EVENT,
            ns::MDS_DISPLAYED,
            ns::MDS_DISPLAYED,
            ns::SID
        );
        let ev = parse_pep_event(&parse_xml(&evt_xml).unwrap()).unwrap();
        assert_eq!(ev.from, "alice@example.com");
        assert_eq!(ev.node, ns::MDS_DISPLAYED);
        match ev.kind {
            PepEventKind::Items { items, .. } => {
                assert_eq!(items.len(), 1);
                let m = parse_mds_item(&items[0]).unwrap();
                assert_eq!(m.stanza_id, "arch-100");
            }
            _ => panic!("expected Items"),
        }
    }

    #[test]
    fn parse_pep_event_rejects_full_jid_and_chat_or_groupchat_spoofs() {
        let make_msg = |from: &str, msg_type: Option<&str>| {
            let type_attr = msg_type.map(|t| format!(" type='{t}'")).unwrap_or_default();
            format!(
                "<message xmlns='jabber:client' from='{from}'{type_attr}>\
                    <event xmlns='{}'>\
                        <items node='{}'>\
                            <item id='current'><public-keys-list xmlns='{}'/></item>\
                        </items>\
                    </event>\
                </message>",
                ns::PUBSUB_EVENT,
                ns::OPENPGP_PUBLIC_KEYS,
                ns::OPENPGP
            )
        };

        // Spoofed MUC occupant groupchat PEP event -> rejected.
        assert!(
            parse_pep_event(
                &parse_xml(&make_msg("room@conference.example.com/mallory", Some("groupchat")))
                    .unwrap()
            )
            .is_none()
        );
        // Spoofed MUC occupant PM chat PEP event -> rejected.
        assert!(
            parse_pep_event(
                &parse_xml(&make_msg("room@conference.example.com/mallory", Some("chat"))).unwrap()
            )
            .is_none()
        );
        // Full JID even with headline type -> rejected.
        assert!(
            parse_pep_event(
                &parse_xml(&make_msg("alice@example.com/evil-device", Some("headline"))).unwrap()
            )
            .is_none()
        );
        // Bare JID with chat type -> rejected.
        assert!(
            parse_pep_event(&parse_xml(&make_msg("alice@example.com", Some("chat"))).unwrap())
                .is_none()
        );
        // Legitimate bare-JID headline PEP event -> accepted!
        let ok =
            parse_pep_event(&parse_xml(&make_msg("alice@example.com", Some("headline"))).unwrap())
                .expect("bare-JID headline PEP event must parse");
        assert_eq!(ok.from, "alice@example.com");
        assert_eq!(ok.node, ns::OPENPGP_PUBLIC_KEYS);
    }

    #[test]
    fn pinned_conversations_round_trip_filters_unknown_types_and_deduplicates() {
        let xml_str = format!(
            "<pinned xmlns='{}'>\
                <pin jid='alice@example.org/phone' type='chat'/>\
                <pin jid='future@example.org' type='channel'/>\
                <pin jid='team@conference.example.org' type='room'/>\
                <pin jid='alice@example.org' type='room'/>\
                <pin jid='' type='chat'/>\
                <other jid='ignored@example.org' type='chat'/>\
            </pinned>",
            ns::FLUUX_PINNED_CONVERSATIONS
        );
        let parsed = parse_pinned_conversations_element(&parse_xml(&xml_str).unwrap())
            .expect("valid pinned element must parse");
        assert_eq!(
            parsed,
            vec![
                PinnedConversationEntry {
                    jid: "alice@example.org".into(),
                    kind: "chat".into(),
                },
                PinnedConversationEntry {
                    jid: "team@conference.example.org".into(),
                    kind: "room".into(),
                },
            ]
        );

        let rebuilt = build_pinned_conversations_element(&[
            PinnedConversationEntry {
                jid: "alice@example.org/desktop".into(),
                kind: "chat".into(),
            },
            PinnedConversationEntry {
                jid: "bad@example.org".into(),
                kind: "unknown".into(),
            },
            PinnedConversationEntry {
                jid: "team@conference.example.org".into(),
                kind: "room".into(),
            },
            PinnedConversationEntry {
                jid: "alice@example.org".into(),
                kind: "chat".into(),
            },
        ]);
        assert_eq!(
            parse_pinned_conversations_element(&rebuilt).unwrap(),
            parsed
        );

        // Wrong element / namespace returns None.
        let wrong = parse_xml("<pinned xmlns='urn:xmpp:other'/>").unwrap();
        assert!(parse_pinned_conversations_element(&wrong).is_none());
    }
}

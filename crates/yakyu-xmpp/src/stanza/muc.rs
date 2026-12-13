// @scope.file yakyu_xmpp.stanza.muc
// @hash sha256:3e589319cf9021b9
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// Build and parse XEP-0045 MUC presence/room management, XEP-0402 Bookmarks 2 (preserving foreign `<extensions>`), XEP-0421 Occupant IDs, XEP-0425 Message Moderation (v1 + legacy v0), XEP-0317 Hats, and MUC private whispers.

use minidom::Element;
use serde::{Deserialize, Serialize};

use crate::error::{Result, XmppError};
use crate::ns;
use crate::stanza::{jid_localpart, jid_resource, next_id, parse_xml, DataForm};
use crate::transport::element_to_xml;

/// XEP-0045 MUC affiliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MucAffiliation {
    Owner,
    Admin,
    Member,
    Outcast,
    None,
}

impl MucAffiliation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
            Self::Outcast => "outcast",
            Self::None => "none",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            "outcast" => Some(Self::Outcast),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// XEP-0045 MUC role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MucRole {
    Moderator,
    Participant,
    Visitor,
    None,
}

impl MucRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Moderator => "moderator",
            Self::Participant => "participant",
            Self::Visitor => "visitor",
            Self::None => "none",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "moderator" => Some(Self::Moderator),
            "participant" => Some(Self::Participant),
            "visitor" => Some(Self::Visitor),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// XEP-0317 MUC Hat badge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MucHat {
    pub uri: String,
    pub title: String,
    pub hue: Option<String>,
}

/// Parsed XEP-0045 `<x xmlns='http://jabber.org/protocol/muc#user'>` payload on presence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MucPresence {
    pub room_jid: String,
    pub nick: String,
    pub unavailable: bool,
    pub affiliation: Option<MucAffiliation>,
    pub role: Option<MucRole>,
    pub real_jid: Option<String>,
    pub new_nick: Option<String>,
    pub status_codes: Vec<u16>,
    pub occupant_id: Option<String>,
    pub hats: Vec<MucHat>,
}

/// Options when joining a MUC room.
#[derive(Debug, Clone, Default)]
pub struct MucJoinOptions {
    pub password: Option<String>,
    pub max_stanzas: Option<u32>,
    pub since: Option<String>,
}

/// Build an XEP-0045 MUC join `<presence>` stanza.
pub fn build_muc_join_presence(room_jid: &str, nick: &str, opts: &MucJoinOptions) -> Element {
    let to = format!("{room_jid}/{nick}");
    let mut x = Element::builder("x", ns::MUC);
    if let Some(pw) = &opts.password {
        x = x.append(Element::builder("password", ns::MUC).append(pw.as_str()).build());
    }
    if opts.max_stanzas.is_some() || opts.since.is_some() {
        let mut h = Element::builder("history", ns::MUC);
        if let Some(max) = opts.max_stanzas {
            h = h.attr(crate::nc("maxstanzas"), max.to_string());
        }
        if let Some(since) = &opts.since {
            h = h.attr(crate::nc("since"), since.as_str());
        }
        x = x.append(h.build());
    }
    Element::builder("presence", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), to)
        .append(x.build())
        .build()
}

/// Build an XEP-0045 MUC leave `<presence type='unavailable'/>` stanza.
pub fn build_muc_leave_presence(room_jid: &str, nick: &str, status: Option<&str>) -> Element {
    let to = format!("{room_jid}/{nick}");
    let mut b = Element::builder("presence", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), to)
        .attr(crate::nc("type"), "unavailable");
    if let Some(s) = status {
        b = b.append(Element::builder("status", ns::JABBER_CLIENT).append(s).build());
    }
    b.build()
}

/// Parse MUC user metadata from an incoming `<presence>` stanza, returning `None` if not MUC presence.
pub fn parse_muc_presence(presence: &Element) -> Option<MucPresence> {
    if presence.name() != "presence" || presence.attr("type") == Some("error") {
        return None;
    }
    let muc_user = presence.get_child("x", ns::MUC_USER)?;
    let from = presence.attr("from")?;
    let (room_jid, nick) = from.split_once('/')?;
    if room_jid.trim().is_empty() || nick.is_empty() {
        return None;
    }
    let unavailable = presence.attr("type") == Some("unavailable");
    let item = muc_user.get_child("item", ns::MUC_USER);
    let affiliation = item.and_then(|i| i.attr("affiliation")).and_then(MucAffiliation::parse);
    let role = item.and_then(|i| i.attr("role")).and_then(MucRole::parse);
    let real_jid = item.and_then(|i| i.attr("jid")).map(str::to_owned);
    let new_nick = item.and_then(|i| i.attr("nick")).map(str::to_owned);
    let status_codes = muc_user
        .children()
        .filter(|c| c.is("status", ns::MUC_USER))
        .filter_map(|s| s.attr("code")?.parse::<u16>().ok())
        .collect();
    let occupant_id = presence
        .get_child("occupant-id", ns::OCCUPANT_ID)
        .and_then(|o| o.attr("id"))
        .map(str::to_owned);
    let hats = presence
        .get_child("hats", ns::HATS)
        .map(|h| {
            h.children()
                .filter(|c| c.is("hat", ns::HATS))
                .filter_map(|hat| {
                    Some(MucHat {
                        uri: hat.attr("uri")?.to_owned(),
                        title: hat.attr("title")?.to_owned(),
                        hue: hat.attr("hue").map(str::to_owned),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    Some(MucPresence {
        room_jid: room_jid.to_owned(),
        nick: nick.to_owned(),
        unavailable,
        affiliation,
        role,
        real_jid,
        new_nick,
        status_codes,
        occupant_id,
        hats,
    })
}

/// Build a room subject update `<message type='groupchat'><subject>...</subject></message>`.
pub fn build_muc_subject_message(room_jid: &str, subject: &str) -> Element {
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("type"), "groupchat")
        .append(
            Element::builder("subject", ns::JABBER_CLIENT)
                .append(subject)
                .build(),
        )
        .build()
}

/// Build an XEP-0045 private MUC whisper `<message type='chat' to='room/nick'>` with `<x xmlns='http://jabber.org/protocol/muc#user'/>` and `<no-store xmlns='urn:xmpp:hints'/>`.
pub fn build_muc_whisper(room_jid: &str, recipient_nick: &str, id: &str, body: &str) -> Element {
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), format!("{room_jid}/{recipient_nick}"))
        .attr(crate::nc("type"), "chat")
        .attr(crate::nc("id"), id)
        .append(
            Element::builder("origin-id", ns::SID)
                .attr(crate::nc("id"), id)
                .build(),
        )
        .append(Element::builder("body", ns::JABBER_CLIENT).append(body).build())
        .append(Element::builder("x", ns::MUC_USER).build())
        .append(Element::builder("no-store", ns::HINTS).build())
        .build()
}

/// XEP-0402 PEP Native Bookmark (`urn:xmpp:bookmarks:1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub jid: String,
    pub name: Option<String>,
    pub nick: Option<String>,
    pub autojoin: bool,
    pub password: Option<String>,
    /// Fluux notification extension (`<notify xmlns='urn:xmpp:fluux:0'>`).
    pub notify_level: Option<String>,
    /// Preserved foreign `<extensions>` XML elements (XEP-0402 §3.4).
    #[serde(default)]
    pub foreign_extensions: Vec<String>,
}

/// Build the `<conference xmlns='urn:xmpp:bookmarks:1'>` payload for an XEP-0402 PEP `<item id='room_jid'>`.
pub fn build_bookmark_conference(bm: &Bookmark) -> Element {
    let mut conf = Element::builder("conference", ns::BOOKMARKS)
        .attr(crate::nc("autojoin"), if bm.autojoin { "true" } else { "false" });
    if let Some(name) = &bm.name {
        conf = conf.attr(crate::nc("name"), name.as_str());
    }
    if let Some(nick) = &bm.nick {
        conf = conf.append(
            Element::builder("nick", ns::BOOKMARKS)
                .append(nick.as_str())
                .build(),
        );
    }
    if let Some(pw) = &bm.password {
        conf = conf.append(
            Element::builder("password", ns::BOOKMARKS)
                .append(pw.as_str())
                .build(),
        );
    }
    if bm.notify_level.is_some() || !bm.foreign_extensions.is_empty() {
        let mut ext = Element::builder("extensions", ns::BOOKMARKS);
        if let Some(level) = &bm.notify_level {
            ext = ext.append(
                Element::builder("notify", ns::FLUUX)
                    .append(level.as_str())
                    .build(),
            );
        }
        for raw_xml in &bm.foreign_extensions {
            if let Ok(el) = parse_xml(raw_xml) {
                ext = ext.append(el);
            }
        }
        conf = conf.append(ext.build());
    }
    conf.build()
}

/// Parse an XEP-0402 bookmark from a PEP `<item id='room_jid'><conference xmlns='urn:xmpp:bookmarks:1'>...</conference></item>`.
pub fn parse_bookmark_item(item: &Element) -> Option<Bookmark> {
    let jid = item.attr("id").filter(|s| !s.trim().is_empty())?.to_owned();
    let conf = item.get_child("conference", ns::BOOKMARKS)?;
    let name = conf
        .attr("name")
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| jid_localpart(&jid).map(str::to_owned));
    let autojoin = matches!(conf.attr("autojoin"), Some("true" | "1"));
    let nick = conf
        .get_child("nick", ns::BOOKMARKS)
        .map(|n| n.text())
        .filter(|s| !s.is_empty());
    let password = conf
        .get_child("password", ns::BOOKMARKS)
        .map(|p| p.text())
        .filter(|s| !s.is_empty());

    let mut notify_level = None;
    let mut foreign_extensions = Vec::new();
    if let Some(ext) = conf.get_child("extensions", ns::BOOKMARKS) {
        for child in ext.children() {
            if child.is("notify", ns::FLUUX) {
                let txt = child.text();
                if !txt.is_empty() {
                    notify_level = Some(txt);
                }
            } else if let Ok(xml) = element_to_xml(child) {
                foreign_extensions.push(xml);
            }
        }
    }

    Some(Bookmark {
        jid,
        name,
        nick,
        autojoin,
        password,
        notify_level,
        foreign_extensions,
    })
}

/// XEP-0425 Message Moderation metadata parsed from a live broadcast or MAM tombstone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModerationInfo {
    pub target_id: Option<String>,
    pub moderated_by: Option<String>,
    pub reason: Option<String>,
    pub retracted_stamp: Option<String>,
}

/// Build an XEP-0425 `<iq type='set' to='room'><moderate xmlns='urn:xmpp:message-moderate:1' id='...'>` stanza.
pub fn build_moderate_iq(
    room_jid: &str,
    stanza_id: &str,
    reason: Option<&str>,
    iq_id: Option<&str>,
) -> Element {
    let mut m = Element::builder("moderate", ns::MESSAGE_MODERATE)
        .attr(crate::nc("id"), stanza_id)
        .append(Element::builder("retract", ns::MESSAGE_RETRACT).build());
    if let Some(r) = reason.filter(|s| !s.is_empty()) {
        m = m.append(
            Element::builder("reason", ns::MESSAGE_MODERATE)
                .append(r)
                .build(),
        );
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("id"),
            iq_id.map(str::to_owned).unwrap_or_else(|| next_id("mod")),
        )
        .append(m.build())
        .build()
}

fn read_moderation(moderated: &Element, wrapper: &Element) -> (Option<String>, Option<String>) {
    let reason = wrapper
        .children()
        .find(|c| c.name() == "reason")
        .or_else(|| moderated.children().find(|c| c.name() == "reason"))
        .map(|r| r.text())
        .filter(|s| !s.is_empty());
    let by = moderated
        .attr("by")
        .map(|b| jid_resource(b).unwrap_or(b).to_owned());
    (by, reason)
}

/// Parse an XEP-0425 moderation broadcast signal (v1 `<retract><moderated/>` or legacy v0 `<apply-to><moderated/>`).
/// Per XEP-0425, moderation broadcasts MUST be `type='groupchat'` messages from the bare room JID
/// (never from a full occupant JID or a non-groupchat stanza).
pub fn parse_moderation_signal(message: &Element) -> Option<ModerationInfo> {
    if message.name() != "message" || message.attr("type") != Some("groupchat") {
        return None;
    }
    let raw_from = message.attr("from")?.trim();
    if raw_from.is_empty() || raw_from.contains('/') {
        return None;
    }
    if let Some(retract) = message.get_child("retract", ns::MESSAGE_RETRACT) {
        if let Some(moderated) = retract.get_child("moderated", ns::MESSAGE_MODERATE) {
            let target_id = retract.attr("id")?.to_owned();
            let (moderated_by, reason) = read_moderation(moderated, retract);
            return Some(ModerationInfo {
                target_id: Some(target_id),
                moderated_by,
                reason,
                retracted_stamp: None,
            });
        }
    }
    if let Some(apply_to) = message.get_child("apply-to", ns::FASTEN) {
        if let Some(moderated) = apply_to.get_child("moderated", ns::MESSAGE_MODERATE_V0) {
            let target_id = apply_to.attr("id")?.to_owned();
            let (moderated_by, reason) = read_moderation(moderated, moderated);
            return Some(ModerationInfo {
                target_id: Some(target_id),
                moderated_by,
                reason,
                retracted_stamp: None,
            });
        }
    }
    None
}

/// Parse an XEP-0425 archive moderation tombstone (`<retracted><moderated/>` or v0 `<moderated><retracted/>`).
pub fn parse_moderation_tombstone(message: &Element) -> Option<ModerationInfo> {
    if let Some(retracted) = message.get_child("retracted", ns::MESSAGE_RETRACT) {
        if let Some(moderated) = retracted.get_child("moderated", ns::MESSAGE_MODERATE) {
            let (moderated_by, reason) = read_moderation(moderated, retracted);
            return Some(ModerationInfo {
                target_id: None,
                moderated_by,
                reason,
                retracted_stamp: retracted.attr("stamp").map(str::to_owned),
            });
        }
    }
    if let Some(moderated) = message.get_child("moderated", ns::MESSAGE_MODERATE_V0) {
        if let Some(retracted) = moderated.get_child("retracted", ns::MESSAGE_RETRACT_V0) {
            let (moderated_by, reason) = read_moderation(moderated, moderated);
            return Some(ModerationInfo {
                target_id: None,
                moderated_by,
                reason,
                retracted_stamp: retracted.attr("stamp").map(str::to_owned),
            });
        }
    }
    None
}

/// Build an XEP-0045 room configuration form GET IQ (`muc#owner`).
pub fn build_muc_config_get_iq(room_jid: &str, iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("muc_cfg_get")),
        )
        .append(Element::builder("query", ns::MUC_OWNER).build())
        .build()
}

/// Build an XEP-0045 room configuration form SET IQ (`muc#owner`) submitting `form`.
pub fn build_muc_config_set_iq(room_jid: &str, form: &DataForm, iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("muc_cfg_set")),
        )
        .append(
            Element::builder("query", ns::MUC_OWNER)
                .append(form.to_element())
                .build(),
        )
        .build()
}

/// Member/affiliation entry in `muc#admin` list responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MucAdminItem {
    pub jid: Option<String>,
    pub nick: Option<String>,
    pub affiliation: Option<MucAffiliation>,
    pub role: Option<MucRole>,
    pub reason: Option<String>,
}

/// Build an XEP-0045 `muc#admin` affiliation list GET IQ (e.g. list members/admins/owners/outcasts).
pub fn build_muc_affiliation_get_iq(
    room_jid: &str,
    affiliation: MucAffiliation,
    iq_id: Option<&str>,
) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("muc_aff_get")),
        )
        .append(
            Element::builder("query", ns::MUC_ADMIN)
                .append(
                    Element::builder("item", ns::MUC_ADMIN)
                        .attr(crate::nc("affiliation"), affiliation.as_str())
                        .build(),
                )
                .build(),
        )
        .build()
}

/// Build an XEP-0045 `muc#admin` affiliation modification SET IQ (ban, grant membership/admin/owner, revoke).
pub fn build_muc_affiliation_set_iq(
    room_jid: &str,
    target_jid: &str,
    affiliation: MucAffiliation,
    reason: Option<&str>,
    iq_id: Option<&str>,
) -> Element {
    let mut item = Element::builder("item", ns::MUC_ADMIN)
        .attr(crate::nc("jid"), target_jid)
        .attr(crate::nc("affiliation"), affiliation.as_str());
    if let Some(r) = reason.filter(|s| !s.is_empty()) {
        item = item.append(Element::builder("reason", ns::MUC_ADMIN).append(r).build());
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("muc_aff_set")),
        )
        .append(
            Element::builder("query", ns::MUC_ADMIN)
                .append(item.build())
                .build(),
        )
        .build()
}

/// Build an XEP-0045 `muc#admin` role modification SET IQ (kick = `MucRole::None`, mute = `MucRole::Visitor`, voice/moderator).
pub fn build_muc_role_set_iq(
    room_jid: &str,
    nick: &str,
    role: MucRole,
    reason: Option<&str>,
    iq_id: Option<&str>,
) -> Element {
    let mut item = Element::builder("item", ns::MUC_ADMIN)
        .attr(crate::nc("nick"), nick)
        .attr(crate::nc("role"), role.as_str());
    if let Some(r) = reason.filter(|s| !s.is_empty()) {
        item = item.append(Element::builder("reason", ns::MUC_ADMIN).append(r).build());
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("muc_role_set")),
        )
        .append(
            Element::builder("query", ns::MUC_ADMIN)
                .append(item.build())
                .build(),
        )
        .build()
}

/// Parse `muc#admin` `<query>` items from an IQ result.
pub fn parse_muc_admin_items(iq: &Element) -> Result<Vec<MucAdminItem>> {
    let query = iq
        .get_child("query", ns::MUC_ADMIN)
        .ok_or_else(|| XmppError::Protocol("muc#admin IQ missing <query>".into()))?;
    let items = query
        .children()
        .filter(|c| c.is("item", ns::MUC_ADMIN))
        .map(|i| MucAdminItem {
            jid: i.attr("jid").map(str::to_owned),
            nick: i.attr("nick").map(str::to_owned),
            affiliation: i.attr("affiliation").and_then(MucAffiliation::parse),
            role: i.attr("role").and_then(MucRole::parse),
            reason: i
                .get_child("reason", ns::MUC_ADMIN)
                .map(|r| r.text())
                .filter(|s| !s.is_empty()),
        })
        .collect();
    Ok(items)
}

/// Build an XEP-0045 §10.9 room destruction `<iq type='set' to='{room}'><query xmlns='...#owner'><destroy/>` stanza.
pub fn build_muc_destroy_iq(room_jid: &str, reason: Option<&str>, iq_id: Option<&str>) -> Element {
    let mut destroy = Element::builder("destroy", ns::MUC_OWNER);
    if let Some(r) = reason.filter(|s| !s.is_empty()) {
        destroy = destroy.append(
            Element::builder("reason", ns::MUC_OWNER)
                .append(r)
                .build(),
        );
    }
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("to"), room_jid)
        .attr(
            crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("muc_destroy")),
        )
        .append(
            Element::builder("query", ns::MUC_OWNER)
                .append(destroy.build())
                .build(),
        )
        .build()
}

/// Build an XEP-0045 §7.6 nickname-change `<presence to='{room}/{new_nick}'/>` stanza.
pub fn build_muc_nick_change_presence(room_jid: &str, new_nick: &str) -> Element {
    Element::builder("presence", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), format!("{room_jid}/{new_nick}"))
        .build()
}

/// Return `true` when `room_jid` follows the Fluux/Yakyu transient Quick Chat naming pattern
/// (`quickchat-*@<muc-service>`).
pub fn is_quick_chat_jid(room_jid: &str) -> bool {
    crate::stanza::jid_localpart(room_jid)
        .is_some_and(|local| local.to_ascii_lowercase().starts_with("quickchat-"))
}

/// Parsed incoming XEP-0045 mediated or XEP-0249 direct MUC invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MucInvitation {
    pub room_jid: String,
    pub from: String,
    pub reason: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub is_quick_chat: bool,
}

/// Build an XEP-0045 §7.8.2 mediated MUC invitation `<message to='{room}'><x xmlns='...#user'><invite to='...'/>`.
pub fn build_muc_mediated_invite_message(
    room_jid: &str,
    invitee_jid: &str,
    reason: Option<&str>,
    password: Option<&str>,
) -> Element {
    build_muc_mediated_invite_message_with_quick_chat(room_jid, invitee_jid, reason, password, false)
}

/// Build an XEP-0045 §7.8.2 mediated MUC invitation, optionally embedding the Fluux Quick Chat
/// marker (`<quickchat xmlns='urn:xmpp:fluux:0'/>`) inside `<invite>` so the MUC server forwards
/// it to the invitee.
pub fn build_muc_mediated_invite_message_with_quick_chat(
    room_jid: &str,
    invitee_jid: &str,
    reason: Option<&str>,
    password: Option<&str>,
    is_quick_chat: bool,
) -> Element {
    let mut invite = Element::builder("invite", ns::MUC_USER).attr(crate::nc("to"), invitee_jid);
    if let Some(r) = reason.filter(|s| !s.is_empty()) {
        invite = invite.append(Element::builder("reason", ns::MUC_USER).append(r).build());
    }
    if is_quick_chat {
        invite = invite.append(Element::builder("quickchat", ns::FLUUX).build());
    }
    let mut x = Element::builder("x", ns::MUC_USER).append(invite.build());
    if let Some(pw) = password.filter(|s| !s.is_empty()) {
        x = x.append(
            Element::builder("password", ns::MUC_USER)
                .append(pw)
                .build(),
        );
    }
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), room_jid)
        .attr(crate::nc("id"), next_id("muc_inv"))
        .append(x.build())
        .build()
}

/// Build an XEP-0249 direct MUC invitation `<message to='{invitee}'><x xmlns='jabber:x:conference' jid='{room}'/>`.
pub fn build_muc_direct_invite_message(
    room_jid: &str,
    invitee_jid: &str,
    reason: Option<&str>,
    password: Option<&str>,
) -> Element {
    let mut x = Element::builder("x", ns::CONFERENCE).attr(crate::nc("jid"), room_jid);
    if let Some(r) = reason.filter(|s| !s.is_empty()) {
        x = x.attr(crate::nc("reason"), r);
    }
    if let Some(pw) = password.filter(|s| !s.is_empty()) {
        x = x.attr(crate::nc("password"), pw);
    }
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(crate::nc("to"), invitee_jid)
        .attr(crate::nc("id"), next_id("muc_dinv"))
        .append(x.build())
        .build()
}

/// Parse an XEP-0045 mediated or XEP-0249 direct MUC invitation from an incoming `<message>`.
pub fn parse_muc_invitation(message: &Element) -> Option<MucInvitation> {
    if message.name() != "message" || matches!(message.attr("type"), Some("error" | "groupchat")) {
        return None;
    }
    // 1. XEP-0045 §7.8.2 mediated invite: <x xmlns='http://jabber.org/protocol/muc#user'><invite from='...'/>
    //    MUST NOT be `type='groupchat'` and MUST come from the bare room JID (never a full occupant JID).
    if let Some(x) = message.get_child("x", ns::MUC_USER) {
        if let Some(invite) = x.get_child("invite", ns::MUC_USER) {
            let raw_from = message.attr("from")?.trim();
            if raw_from.is_empty() || raw_from.contains('/') {
                return None;
            }
            let room_jid = crate::stanza::bare_jid(raw_from).to_owned();
            if room_jid.is_empty() {
                return None;
            }
            let from = invite
                .attr("from")
                .map(|f| crate::stanza::bare_jid(f).to_owned())
                .unwrap_or_else(|| room_jid.clone());
            let reason = invite
                .get_child("reason", ns::MUC_USER)
                .map(|r| r.text())
                .filter(|s| !s.is_empty());
            let password = x
                .get_child("password", ns::MUC_USER)
                .map(|p| p.text())
                .filter(|s| !s.is_empty());
            let is_quick_chat =
                invite.get_child("quickchat", ns::FLUUX).is_some() || is_quick_chat_jid(&room_jid);
            return Some(MucInvitation {
                room_jid,
                from,
                reason,
                password,
                is_quick_chat,
            });
        }
    }
    // 2. XEP-0249 direct invite: <x xmlns='jabber:x:conference' jid='room@conf.example.com'/>
    if let Some(x) = message.get_child("x", ns::CONFERENCE) {
        let room_jid = x.attr("jid").filter(|s| !s.trim().is_empty())?.to_owned();
        let from = message
            .attr("from")
            .map(|f| crate::stanza::bare_jid(f).to_owned())
            .unwrap_or_default();
        let reason = x
            .attr("reason")
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let password = x
            .attr("password")
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let is_quick_chat =
            message.get_child("quickchat", ns::FLUUX).is_some() || is_quick_chat_jid(&room_jid);
        return Some(MucInvitation {
            room_jid,
            from,
            reason,
            password,
            is_quick_chat,
        });
    }
    None
}

/// XEP-0045 §8.6 voice request data-form `FORM_TYPE` value.
pub const MUC_REQUEST_FORM_TYPE: &str = "http://jabber.org/protocol/muc#request";

/// Parsed incoming XEP-0045 §8.6 MUC voice request approval form delivered to room moderators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MucVoiceRequest {
    pub room_jid: String,
    pub request_id: String,
    pub user_jid: String,
    pub user_nick: String,
    pub role: String,
}

/// Parse an incoming XEP-0045 §8.6 MUC voice request `<message>` carrying a
/// `<x xmlns='jabber:x:data' type='form'>` with `FORM_TYPE = http://jabber.org/protocol/muc#request`.
///
/// Rejects messages sent from a full JID (occupant whispers cannot spoof room service forms),
/// error/groupchat/chat/headline messages, and forms with duplicate field `var`s or multi-value
/// fields so ambiguous identities can never become actionable moderator approvals.
pub fn parse_muc_voice_request(message: &Element) -> Option<MucVoiceRequest> {
    if message.name() != "message" {
        return None;
    }
    if let Some(msg_type) = message.attr("type") {
        if msg_type != "normal" {
            return None;
        }
    }
    let from = message.attr("from")?.trim();
    if from.is_empty() || from.contains('/') {
        return None;
    }

    let form = message
        .children()
        .find(|c| c.is("x", ns::DATA_FORMS) && c.attr("type") == Some("form"))?;

    let mut values: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for field in form.children().filter(|c| c.is("field", ns::DATA_FORMS)) {
        let var = field.attr("var")?.trim();
        if var.is_empty() || values.contains_key(var) {
            return None;
        }
        let field_values: Vec<String> = field
            .children()
            .filter(|c| c.is("value", ns::DATA_FORMS))
            .map(|v| v.text())
            .collect();
        if field_values.len() > 1 {
            return None;
        }
        if field_values.is_empty() && var != "muc#request_allow" {
            return None;
        }
        values.insert(var.to_owned(), field_values.into_iter().next().unwrap_or_default());
    }

    if values.get("FORM_TYPE").map(String::as_str) != Some(MUC_REQUEST_FORM_TYPE) {
        return None;
    }

    let user_jid = values.get("muc#jid").map(|s| s.trim()).filter(|s| !s.is_empty())?.to_owned();
    let user_nick = values
        .get("muc#roomnick")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())?
        .to_owned();
    let role = values.get("muc#role").map(|s| s.trim()).filter(|s| !s.is_empty())?.to_owned();

    let request_id = message
        .attr("id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| next_id("vr"));

    Some(MucVoiceRequest {
        room_jid: from.to_owned(),
        request_id,
        user_jid,
        user_nick,
        role,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn muc_presence_occupant_id_and_hats_parse() {
        let xml = format!(
            "<presence xmlns='jabber:client' from='room@conf.example.com/alice' to='bob@example.com/r'>\
                <x xmlns='{}'>\
                    <item affiliation='owner' role='moderator' jid='alice@example.com/dev'/>\
                    <status code='110'/>\
                    <status code='210'/>\
                </x>\
                <occupant-id xmlns='{}' id='occ-abc'/>\
                <hats xmlns='{}'>\
                    <hat uri='urn:example:hat:umpire' title='Umpire' hue='120'/>\
                </hats>\
            </presence>",
            ns::MUC_USER,
            ns::OCCUPANT_ID,
            ns::HATS
        );
        let parsed = parse_muc_presence(&parse_xml(&xml).unwrap()).unwrap();
        assert_eq!(parsed.room_jid, "room@conf.example.com");
        assert_eq!(parsed.nick, "alice");
        assert_eq!(parsed.affiliation, Some(MucAffiliation::Owner));
        assert_eq!(parsed.role, Some(MucRole::Moderator));
        assert_eq!(parsed.occupant_id.as_deref(), Some("occ-abc"));
        assert_eq!(parsed.status_codes, vec![110, 210]);
        assert_eq!(parsed.hats.len(), 1);
        assert_eq!(parsed.hats[0].title, "Umpire");
    }

    #[test]
    fn bookmark2_round_trip_preserves_foreign_extensions() {
        let bm = Bookmark {
            jid: "team@conf.example.com".into(),
            name: Some("Team Room".into()),
            nick: Some("evenson".into()),
            autojoin: true,
            password: Some("pw".into()),
            notify_level: Some("mentions".into()),
            foreign_extensions: vec!["<notify xmlns='urn:xmpp:notification-settings:0' always='false'/>".into()],
        };
        let conf = build_bookmark_conference(&bm);
        let item = Element::builder("item", ns::PUBSUB)
            .attr(crate::nc("id"), bm.jid.as_str())
            .append(conf)
            .build();
        let parsed = parse_bookmark_item(&item).unwrap();
        assert_eq!(parsed.jid, bm.jid);
        assert_eq!(parsed.name, bm.name);
        assert_eq!(parsed.nick, bm.nick);
        assert_eq!(parsed.autojoin, bm.autojoin);
        assert_eq!(parsed.password, bm.password);
        assert_eq!(parsed.notify_level, bm.notify_level);
        assert_eq!(parsed.foreign_extensions.len(), 1);
        assert!(parsed.foreign_extensions[0].contains("urn:xmpp:notification-settings:0"));
    }

    #[test]
    fn moderation_v1_signal_and_tombstone_parse() {
        let sig_xml = format!(
            "<message xmlns='jabber:client' from='room@conf.example.com' type='groupchat'>\
                <retract xmlns='{}' id='stanza-9'>\
                    <moderated xmlns='{}' by='room@conf.example.com/modnick'/>\
                    <reason>spam</reason>\
                </retract>\
            </message>",
            ns::MESSAGE_RETRACT,
            ns::MESSAGE_MODERATE
        );
        let sig = parse_moderation_signal(&parse_xml(&sig_xml).unwrap()).unwrap();
        assert_eq!(sig.target_id.as_deref(), Some("stanza-9"));
        assert_eq!(sig.moderated_by.as_deref(), Some("modnick"));
        assert_eq!(sig.reason.as_deref(), Some("spam"));

        let tomb_xml = format!(
            "<message xmlns='jabber:client' from='room@conf.example.com/alice' type='groupchat'>\
                <retracted xmlns='{}' stamp='2026-12-07T12:00:00Z'>\
                    <moderated xmlns='{}' by='room@conf.example.com/modnick'/>\
                    <reason>off-topic</reason>\
                </retracted>\
            </message>",
            ns::MESSAGE_RETRACT,
            ns::MESSAGE_MODERATE
        );
        let tomb = parse_moderation_tombstone(&parse_xml(&tomb_xml).unwrap()).unwrap();
        assert_eq!(tomb.moderated_by.as_deref(), Some("modnick"));
        assert_eq!(tomb.reason.as_deref(), Some("off-topic"));
        assert_eq!(tomb.retracted_stamp.as_deref(), Some("2026-12-07T12:00:00Z"));
    }

    #[test]
    fn muc_voice_request_parse_and_spoof_rejection() {
        let xml = format!(
            "<message xmlns='jabber:client' from='room@conf.example.com' to='mod@example.com/r' id='vr-42'>\
                <x xmlns='{}' type='form'>\
                    <title>Voice Request</title>\
                    <field var='FORM_TYPE' type='hidden'><value>{}</value></field>\
                    <field var='muc#role' type='text-single'><value>participant</value></field>\
                    <field var='muc#jid' type='jid-single'><value>visitor@example.com/web</value></field>\
                    <field var='muc#roomnick' type='text-single'><value>VisitorNick</value></field>\
                    <field var='muc#request_allow' type='boolean'><value>false</value></field>\
                </x>\
            </message>",
            ns::DATA_FORMS,
            MUC_REQUEST_FORM_TYPE
        );
        let parsed = parse_muc_voice_request(&parse_xml(&xml).unwrap()).unwrap();
        assert_eq!(parsed.room_jid, "room@conf.example.com");
        assert_eq!(parsed.request_id, "vr-42");
        assert_eq!(parsed.user_jid, "visitor@example.com/web");
        assert_eq!(parsed.user_nick, "VisitorNick");
        assert_eq!(parsed.role, "participant");

        // Spoofed whisper from full occupant JID MUST be rejected.
        let spoofed = xml.replace("from='room@conf.example.com'", "from='room@conf.example.com/evil'");
        assert!(parse_muc_voice_request(&parse_xml(&spoofed).unwrap()).is_none());

        // Duplicate field `var` MUST be rejected.
        let dup = xml.replace(
            "<field var='muc#request_allow' type='boolean'><value>false</value></field>",
            "<field var='muc#jid' type='jid-single'><value>other@example.com</value></field>",
        );
        assert!(parse_muc_voice_request(&parse_xml(&dup).unwrap()).is_none());
    }

    #[test]
    fn direct_xep0249_invitation_rejects_groupchat_and_error() {
        let valid = format!(
            "<message xmlns='jabber:client' from='bob@example.com/web' to='alice@example.com'>\
                <x xmlns='{}' jid='room@conf.example.com' reason='Join us'/>\
            </message>",
            ns::CONFERENCE
        );
        let inv = parse_muc_invitation(&parse_xml(&valid).unwrap()).unwrap();
        assert_eq!(inv.room_jid, "room@conf.example.com");
        assert_eq!(inv.from, "bob@example.com");

        let groupchat_spoof = format!(
            "<message xmlns='jabber:client' type='groupchat' from='other@conf.example.com/mallory' to='alice@example.com/res'>\
                <x xmlns='{}' jid='trap@conf.example.com' reason='Click me'/>\
            </message>",
            ns::CONFERENCE
        );
        assert!(
            parse_muc_invitation(&parse_xml(&groupchat_spoof).unwrap()).is_none(),
            "XEP-0249 direct invitation inside type='groupchat' must be rejected"
        );

        let error_bounce = format!(
            "<message xmlns='jabber:client' type='error' from='bob@example.com' to='alice@example.com'>\
                <x xmlns='{}' jid='room@conf.example.com'/>\
            </message>",
            ns::CONFERENCE
        );
        assert!(parse_muc_invitation(&parse_xml(&error_bounce).unwrap()).is_none());
    }
}

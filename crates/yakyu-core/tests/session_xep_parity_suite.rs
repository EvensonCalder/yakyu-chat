//! Strict Prosody-grade XEP wire compliance and session parity test suite for `yakyu-core`.
//!
//! Uses a strict Prosody-grade XEP wire validator (`StrictProsodyMock`) that enforces:
//! - XEP-0060 §6.5.8.2: rejects `<items>` combining `max_items` with `<item id="..."/>` via `<bad-request/>`
//! - XEP-0059 §2.5: rejects RSM `<set>` combining `<before>` and `<after>` via `<bad-request/>`
//! - RFC 6121 §4.3.1: records any c2s `<presence type="probe"/>` sent by the client
//!
//! Covers all 12 session & protocol parity invariants:
//! 1. `fetch_avatar_and_batch_avatar_and_vcard4_comply_with_strict_xep0060_6_5_8_2`
//! 2. `fresh_login_enqueues_muc_mam_catchup_and_canonicalizes_mam_to_bare_jid`
//! 3. `mds_xep0490_fetches_on_fresh_connect_works_for_muc_without_public_receipts_and_retracts_on_delete`
//! 4. `omemo_eme_live_and_mam_flagged_unsupported_encryption_and_empty_key_transport_dropped`
//! 5. `conversation_list_pep_sync_publishes_and_hydrates_archived_state`
//! 6. `muc_autojoin_respects_non_anonymous_privacy_gate_and_presence_propagates_to_joined_rooms`
//! 7. `sm_resume_never_sends_c2s_presence_probe`
//! 8. `disco_info_unknown_node_returns_item_not_found_and_ping_and_entity_time_responders`
//! 9. `bookmarks2_publish_options_include_send_last_published_item_never`
//! 10. `xep0184_delivery_receipt_not_sent_for_carbons_received_or_bare_muc_whispers`
//! 11. `change_password_and_mam_archiving_preferences_and_server_mam_fulltext_search`
//! 12. `roster_ghost_cleanup_blocking_push_and_self_notes_dedup_and_poll_guards`

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use minidom::Element;
use tokio::sync::{mpsc as tokio_mpsc, Notify};
use yakyu_core::{
    AccountConfig, AccountSession, ConnectionStatus, ConversationKind, CoreCommand, CoreError,
    CoreEvent, EventBus, EventSubscription, YakyuRuntime,
};
use yakyu_store::{
    AccountStore, ConversationRecord, DeliveryState, InMemoryAccountStore, MessagePageQuery,
    MessageRecord, MessageTrust, MucBookmarkRecord, RosterEntry, RosterSubscription,
};
use yakyu_xmpp::mock::{MockXmppServer, MockXmppTransport};
use yakyu_xmpp::ns;
use yakyu_xmpp::sasl::ScramMechanism;
use yakyu_xmpp::stanza::iq::{build_vcard4_element, parse_entity_time, PresenceShow, VCard4};
use yakyu_xmpp::stanza::mam::{parse_mam_prefs, MamPrefs};
use yakyu_xmpp::stanza::muc::{build_bookmark_conference, Bookmark};
use yakyu_xmpp::stanza::pep::{
    build_avatar_data, build_avatar_metadata, build_mds_displayed, compute_avatar_sha1_hex,
    AvatarInfo,
};
use yakyu_xmpp::stanza::{bare_jid, parse_stanza_error, parse_xml, DataForm};
use yakyu_xmpp::transport::{element_to_xml, TransportFrame};

const OMEMO_LEGACY_NS: &str = "eu.siacs.conversations.axolotl";
const OMEMO_V2_NS: &str = "urn:xmpp:omemo:2";

fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName")
}

// ============================================================================
// Strict Prosody-Grade XEP Wire Validator & Mock Server Harness
// ============================================================================

#[derive(Debug, Default, Clone)]
struct WireLog {
    stanzas: Vec<Element>,
    xep0060_violations: Vec<String>,
    xep0059_violations: Vec<String>,
    c2s_presence_probes: Vec<Element>,
}

#[derive(Debug, Clone)]
struct RosterSpec {
    jid: String,
    name: Option<String>,
    subscription: String,
    ask: Option<String>,
}

#[derive(Debug, Clone)]
struct MamEntrySpec {
    archive_id: String,
    delay_stamp: String,
    inner_message: Element,
}

#[derive(Debug, Clone)]
struct MockServerState {
    domain: String,
    username: String,
    password: String,
    bound_jid: String,
    sm_id: String,
    resume_previd: Option<String>,
    resume_server_h: u32,
    server_features: Vec<String>,
    disco_items: Vec<(String, Option<String>)>,
    entity_disco_features: BTreeMap<String, Vec<String>>,
    roster: Vec<RosterSpec>,
    bookmarks: Vec<MucBookmarkRecord>,
    /// Keyed by `(bare_owner_jid, node)` -> `Vec<(item_id, payload)>`.
    pep_items: BTreeMap<(String, String), Vec<(String, Element)>>,
    /// Keyed by archive bare JID (e.g. `alice@example.com` or `room@conf.example.com`).
    mam_archive: BTreeMap<String, Vec<MamEntrySpec>>,
    mam_prefs: MamPrefs,
    /// When `Some((error_type, condition))`, XEP-0077 password change returns that error.
    change_password_error: Option<(String, String)>,
    /// JIDs whose `vcard-temp` queries fail with `<item-not-found/>`.
    vcard_temp_missing: BTreeSet<String>,
    auto_ack_muc_joins: bool,
}

impl Default for MockServerState {
    fn default() -> Self {
        Self {
            domain: "example.com".into(),
            username: "alice".into(),
            password: "pw".into(),
            bound_jid: "alice@example.com/test-res".into(),
            sm_id: "sm-res-1".into(),
            resume_previd: None,
            resume_server_h: 0,
            server_features: vec![ns::MAM.to_owned(), ns::CARBONS.to_owned()],
            disco_items: vec![("conf.example.com".into(), Some("MUC".into()))],
            entity_disco_features: BTreeMap::from([(
                "conf.example.com".into(),
                vec![ns::MUC.to_owned()],
            )]),
            roster: Vec::new(),
            bookmarks: Vec::new(),
            pep_items: BTreeMap::new(),
            mam_archive: BTreeMap::new(),
            mam_prefs: MamPrefs {
                default_policy: "roster".into(),
                always: Vec::new(),
                never: Vec::new(),
            },
            change_password_error: None,
            vcard_temp_missing: BTreeSet::new(),
            auto_ack_muc_joins: true,
        }
    }
}

impl MockServerState {
    fn own_bare(&self) -> String {
        format!("{}@{}", self.username, self.domain)
    }

    fn set_pep_item(&mut self, owner_bare: &str, node: &str, item_id: &str, payload: Element) {
        let key = (owner_bare.to_ascii_lowercase(), node.to_owned());
        let list = self.pep_items.entry(key).or_default();
        if let Some(slot) = list.iter_mut().find(|(id, _)| id == item_id) {
            slot.1 = payload;
        } else {
            list.push((item_id.to_owned(), payload));
        }
    }

    fn retract_pep_item(&mut self, owner_bare: &str, node: &str, item_id: &str) {
        let key = (owner_bare.to_ascii_lowercase(), node.to_owned());
        if let Some(list) = self.pep_items.get_mut(&key) {
            list.retain(|(id, _)| id != item_id);
        }
    }
}

enum ServerDirective {
    SendRaw(String),
    Close,
}

struct StrictProsodyHandle {
    cmd_tx: tokio_mpsc::UnboundedSender<ServerDirective>,
    log: Arc<Mutex<WireLog>>,
    state: Arc<Mutex<MockServerState>>,
    notify: Arc<Notify>,
}

impl StrictProsodyHandle {
    fn send_raw(&self, xml: &str) {
        let _ = self.cmd_tx.send(ServerDirective::SendRaw(xml.to_owned()));
    }

    fn close(&self) {
        let _ = self.cmd_tx.send(ServerDirective::Close);
    }

    fn stanzas(&self) -> Vec<Element> {
        self.log.lock().unwrap().stanzas.clone()
    }

    fn clear_stanzas(&self) {
        self.log.lock().unwrap().stanzas.clear();
    }

    fn xep0060_violations(&self) -> Vec<String> {
        self.log.lock().unwrap().xep0060_violations.clone()
    }

    fn xep0059_violations(&self) -> Vec<String> {
        self.log.lock().unwrap().xep0059_violations.clone()
    }

    fn c2s_presence_probes(&self) -> Vec<Element> {
        self.log.lock().unwrap().c2s_presence_probes.clone()
    }

    fn with_state<R>(&self, f: impl FnOnce(&mut MockServerState) -> R) -> R {
        let mut guard = self.state.lock().unwrap();
        f(&mut guard)
    }

    async fn wait_for_stanza<F>(&self, pred: F, timeout_ms: u64) -> Option<Element>
    where
        F: Fn(&Element) -> bool,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            if let Some(found) = self
                .log
                .lock()
                .unwrap()
                .stanzas
                .iter()
                .find(|el| pred(el))
                .cloned()
            {
                return Some(found);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let remaining = deadline - now;
            let _ = tokio::time::timeout(
                remaining.min(Duration::from_millis(20)),
                self.notify.notified(),
            )
            .await;
        }
    }

    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(45)).await;
    }
}

fn iq_reply(req: &Element, iq_type: &str, child: Option<Element>) -> Element {
    let id = req.attr("id").unwrap_or("iq-1");
    let mut b = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), iq_type)
        .attr(nc("id"), id);
    if let Some(to) = req.attr("to").filter(|s| !s.is_empty()) {
        b = b.attr(nc("from"), to);
    }
    if let Some(c) = child {
        b = b.append(c);
    }
    b.build()
}

fn iq_error_reply(req: &Element, error_type: &str, condition: &str) -> Element {
    let err_el = Element::builder("error", ns::JABBER_CLIENT)
        .attr(nc("type"), error_type)
        .append(Element::builder(condition, ns::XMPP_STANZAS).build())
        .build();
    iq_reply(req, "error", Some(err_el))
}

fn has_rsm_before_and_after(el: &Element) -> bool {
    if el.is("set", ns::RSM)
        && el.get_child("before", ns::RSM).is_some()
        && el.get_child("after", ns::RSM).is_some()
    {
        return true;
    }
    el.children().any(has_rsm_before_and_after)
}

/// Strictly validate an incoming client stanza against Prosody-grade XEP rules.
/// Returns `Some(error_iq)` if the stanza violates a strict IQ protocol rule and must be rejected.
fn validate_client_stanza(el: &Element, log: &mut WireLog) -> Option<Element> {
    log.stanzas.push(el.clone());

    // RFC 6121 §4.3.1: clients MUST NOT send `<presence type="probe"/>` over c2s.
    if el.name() == "presence" && el.attr("type") == Some("probe") {
        log.c2s_presence_probes.push(el.clone());
    }

    // XEP-0060 §6.5.8.2: `<items>` MUST NOT combine `max_items` attribute with `<item id="..."/>` children.
    if el.name() == "iq" && el.attr("type") == Some("get") {
        if let Some(pubsub) = el.get_child("pubsub", ns::PUBSUB) {
            if let Some(items) = pubsub.get_child("items", ns::PUBSUB) {
                let has_max_items = items.attr("max_items").is_some();
                let has_item_child = items
                    .children()
                    .any(|c| c.is("item", ns::PUBSUB) && c.attr("id").is_some());
                if has_max_items && has_item_child {
                    let node = items.attr("node").unwrap_or("<unknown>");
                    log.xep0060_violations.push(format!(
                        "XEP-0060 §6.5.8.2 violation on node '{node}': max_items combined with <item id/>: {}",
                        element_to_xml(el).unwrap_or_default()
                    ));
                    return Some(iq_error_reply(el, "modify", "bad-request"));
                }
            }
        }
    }

    // XEP-0059 §2.5: `<set xmlns="http://jabber.org/protocol/rsm">` MUST NOT combine `<before>` and `<after>`.
    if el.name() == "iq" && has_rsm_before_and_after(el) {
        log.xep0059_violations.push(format!(
            "XEP-0059 §2.5 violation: <before> combined with <after>: {}",
            element_to_xml(el).unwrap_or_default()
        ));
        return Some(iq_error_reply(el, "modify", "bad-request"));
    }

    None
}

fn handle_validated_client_stanza(
    el: &Element,
    state: &Arc<Mutex<MockServerState>>,
    server: &MockXmppServer,
) {
    match el.name() {
        "iq" => handle_client_iq(el, state, server),
        "presence" => handle_client_presence(el, state, server),
        _ => {}
    }
}

fn handle_client_presence(
    el: &Element,
    state: &Arc<Mutex<MockServerState>>,
    server: &MockXmppServer,
) {
    let (auto_ack, bound_jid) = {
        let st = state.lock().unwrap();
        (st.auto_ack_muc_joins, st.bound_jid.clone())
    };
    if !auto_ack || el.attr("type").is_some() {
        return;
    }
    if el.get_child("x", ns::MUC).is_some() {
        if let Some(to) = el.attr("to") {
            let reply = Element::builder("presence", ns::JABBER_CLIENT)
                .attr(nc("from"), to)
                .attr(nc("to"), bound_jid.as_str())
                .append(
                    Element::builder("x", ns::MUC_USER)
                        .append(
                            Element::builder("item", ns::MUC_USER)
                                .attr(nc("affiliation"), "member")
                                .attr(nc("role"), "participant")
                                .build(),
                        )
                        .append(
                            Element::builder("status", ns::MUC_USER)
                                .attr(nc("code"), "110")
                                .build(),
                        )
                        .build(),
                )
                .build();
            let _ = server.send_element(&reply);
        }
    }
}

fn handle_client_iq(el: &Element, state: &Arc<Mutex<MockServerState>>, server: &MockXmppServer) {
    let iq_type = el.attr("type").unwrap_or("get");
    if matches!(iq_type, "result" | "error") {
        return;
    }

    // 1. RFC 6121 Roster GET / SET
    if let Some(q) = el.get_child("query", ns::ROSTER) {
        if iq_type == "get" {
            let roster = state.lock().unwrap().roster.clone();
            let mut rq = Element::builder("query", ns::ROSTER);
            for item in roster {
                let mut it = Element::builder("item", ns::ROSTER)
                    .attr(nc("jid"), item.jid.as_str())
                    .attr(nc("subscription"), item.subscription.as_str());
                if let Some(name) = item.name.as_deref() {
                    it = it.attr(nc("name"), name);
                }
                if let Some(ask) = item.ask.as_deref() {
                    it = it.attr(nc("ask"), ask);
                }
                rq = rq.append(it.build());
            }
            let reply = iq_reply(el, "result", Some(rq.build()));
            let _ = server.send_element(&reply);
            return;
        } else if iq_type == "set" {
            let mut st = state.lock().unwrap();
            for item in q.children().filter(|c| c.is("item", ns::ROSTER)) {
                if let Some(jid) = item.attr("jid") {
                    let bare = bare_jid(jid).to_ascii_lowercase();
                    if item.attr("subscription") == Some("remove") {
                        st.roster.retain(|r| r.jid != bare);
                    } else if let Some(existing) = st.roster.iter_mut().find(|r| r.jid == bare) {
                        if let Some(name) = item.attr("name") {
                            existing.name = Some(name.to_owned());
                        }
                    } else {
                        st.roster.push(RosterSpec {
                            jid: bare,
                            name: item.attr("name").map(str::to_owned),
                            subscription: "none".into(),
                            ask: None,
                        });
                    }
                }
            }
            let reply = iq_reply(el, "result", None);
            let _ = server.send_element(&reply);
            return;
        }
    }

    // 2. XEP-0030 disco#info
    if el.get_child("query", ns::DISCO_INFO).is_some() && iq_type == "get" {
        let to = el.attr("to").map(|s| s.to_ascii_lowercase());
        let (domain, server_features, entity_features) = {
            let st = state.lock().unwrap();
            (
                st.domain.to_ascii_lowercase(),
                st.server_features.clone(),
                to.as_deref()
                    .and_then(|t| st.entity_disco_features.get(t))
                    .cloned(),
            )
        };
        let features = if let Some(ef) = entity_features {
            ef
        } else if to.is_none() || to.as_deref() == Some(domain.as_str()) {
            server_features
        } else {
            Vec::new()
        };
        let mut q = Element::builder("query", ns::DISCO_INFO);
        if features.iter().any(|f| f == ns::MUC) {
            q = q.append(
                Element::builder("identity", ns::DISCO_INFO)
                    .attr(nc("category"), "conference")
                    .attr(nc("type"), "text")
                    .build(),
            );
        }
        for feat in features {
            q = q.append(
                Element::builder("feature", ns::DISCO_INFO)
                    .attr(nc("var"), feat.as_str())
                    .build(),
            );
        }
        let reply = iq_reply(el, "result", Some(q.build()));
        let _ = server.send_element(&reply);
        return;
    }

    // 3. XEP-0030 disco#items
    if el.get_child("query", ns::DISCO_ITEMS).is_some() && iq_type == "get" {
        let items = state.lock().unwrap().disco_items.clone();
        let mut q = Element::builder("query", ns::DISCO_ITEMS);
        for (jid, name) in items {
            let mut it = Element::builder("item", ns::DISCO_ITEMS).attr(nc("jid"), jid.as_str());
            if let Some(n) = name.as_deref() {
                it = it.attr(nc("name"), n);
            }
            q = q.append(it.build());
        }
        let reply = iq_reply(el, "result", Some(q.build()));
        let _ = server.send_element(&reply);
        return;
    }

    // 4. XEP-0060/0163 PubSub/PEP GET/SET
    if let Some(pubsub) = el.get_child("pubsub", ns::PUBSUB) {
        let own_bare = state.lock().unwrap().own_bare().to_ascii_lowercase();
        let owner = el
            .attr("to")
            .map(|t| bare_jid(t).to_ascii_lowercase())
            .unwrap_or_else(|| own_bare.clone());

        if iq_type == "get" {
            if let Some(items_req) = pubsub.get_child("items", ns::PUBSUB) {
                let node = items_req.attr("node").unwrap_or_default();
                let requested_ids: Vec<String> = items_req
                    .children()
                    .filter(|c| c.is("item", ns::PUBSUB))
                    .filter_map(|c| c.attr("id").map(str::to_owned))
                    .collect();
                let max_items = items_req
                    .attr("max_items")
                    .and_then(|v| v.parse::<usize>().ok());

                if node == ns::BOOKMARKS && owner == own_bare {
                    let bms = state.lock().unwrap().bookmarks.clone();
                    let mut items_el = Element::builder("items", ns::PUBSUB).attr(nc("node"), node);
                    for bm in bms {
                        let wire_bm = Bookmark {
                            jid: bm.room_jid.clone(),
                            name: bm.name.clone(),
                            nick: bm.nick.clone(),
                            autojoin: bm.autojoin,
                            password: bm.password.clone(),
                            notify_level: bm.notify_level.clone(),
                            foreign_extensions: Vec::new(),
                        };
                        items_el = items_el.append(
                            Element::builder("item", ns::PUBSUB)
                                .attr(nc("id"), bm.room_jid.as_str())
                                .append(build_bookmark_conference(&wire_bm))
                                .build(),
                        );
                    }
                    let reply = iq_reply(
                        el,
                        "result",
                        Some(
                            Element::builder("pubsub", ns::PUBSUB)
                                .append(items_el.build())
                                .build(),
                        ),
                    );
                    let _ = server.send_element(&reply);
                    return;
                }

                let found_opt = {
                    let st = state.lock().unwrap();
                    st.pep_items.get(&(owner.clone(), node.to_owned())).cloned()
                };
                if let Some(all_items) = found_opt {
                    let mut filtered: Vec<(String, Element)> = if !requested_ids.is_empty() {
                        all_items
                            .into_iter()
                            .filter(|(id, _)| requested_ids.contains(id))
                            .collect()
                    } else {
                        all_items
                    };
                    if let Some(max) = max_items {
                        filtered.truncate(max);
                    }
                    let mut items_el = Element::builder("items", ns::PUBSUB).attr(nc("node"), node);
                    for (item_id, payload) in filtered {
                        items_el = items_el.append(
                            Element::builder("item", ns::PUBSUB)
                                .attr(nc("id"), item_id.as_str())
                                .append(payload)
                                .build(),
                        );
                    }
                    let reply = iq_reply(
                        el,
                        "result",
                        Some(
                            Element::builder("pubsub", ns::PUBSUB)
                                .append(items_el.build())
                                .build(),
                        ),
                    );
                    let _ = server.send_element(&reply);
                } else {
                    let _ = server.send_element(&iq_error_reply(el, "cancel", "item-not-found"));
                }
                return;
            }
        } else if iq_type == "set" {
            if let Some(publish) = pubsub.get_child("publish", ns::PUBSUB) {
                let node = publish.attr("node").unwrap_or_default();
                if let Some(item) = publish.get_child("item", ns::PUBSUB) {
                    let item_id = item.attr("id").unwrap_or("current");
                    if let Some(payload) = item.children().next().cloned() {
                        state
                            .lock()
                            .unwrap()
                            .set_pep_item(&owner, node, item_id, payload);
                    }
                }
                let _ = server.send_element(&iq_reply(el, "result", None));
                return;
            }
            if let Some(retract) = pubsub.get_child("retract", ns::PUBSUB) {
                let node = retract.attr("node").unwrap_or_default();
                for item in retract.children().filter(|c| c.is("item", ns::PUBSUB)) {
                    if let Some(id) = item.attr("id") {
                        state.lock().unwrap().retract_pep_item(&owner, node, id);
                    }
                }
                let _ = server.send_element(&iq_reply(el, "result", None));
                return;
            }
        }
    }

    // 5. XEP-0060 pubsub#owner configure/delete
    if el.get_child("pubsub", ns::PUBSUB_OWNER).is_some() {
        let _ = server.send_element(&iq_reply(el, "result", None));
        return;
    }

    // 6. XEP-0054 vCard-temp GET
    if el.get_child("vCard", ns::VCARD_TEMP).is_some() && iq_type == "get" {
        let target = el
            .attr("to")
            .map(|t| bare_jid(t).to_ascii_lowercase())
            .unwrap_or_default();
        let missing = state.lock().unwrap().vcard_temp_missing.contains(&target);
        if missing {
            let _ = server.send_element(&iq_error_reply(el, "cancel", "item-not-found"));
        } else {
            let reply = iq_reply(
                el,
                "result",
                Some(Element::builder("vCard", ns::VCARD_TEMP).build()),
            );
            let _ = server.send_element(&reply);
        }
        return;
    }

    // 7. XEP-0313 MAM Query SET
    if let Some(mam_q) = el.get_child("query", ns::MAM) {
        let query_id = mam_q.attr("queryid").unwrap_or("q-1");
        let (own_bare, bound_jid, entries) = {
            let st = state.lock().unwrap();
            let own = st.own_bare().to_ascii_lowercase();
            let archive_key = el
                .attr("to")
                .map(|t| bare_jid(t).to_ascii_lowercase())
                .unwrap_or_else(|| own.clone());
            (
                own,
                st.bound_jid.clone(),
                st.mam_archive
                    .get(&archive_key)
                    .cloned()
                    .unwrap_or_default(),
            )
        };
        let archive_from = el
            .attr("to")
            .map(|t| bare_jid(t).to_owned())
            .unwrap_or(own_bare);

        let form = mam_q
            .get_child("x", ns::DATA_FORMS)
            .and_then(DataForm::from_element);
        let with_filter = form
            .as_ref()
            .and_then(|f| f.get_value("with"))
            .map(|s| bare_jid(s).to_ascii_lowercase());
        let fulltext_filter = form
            .as_ref()
            .and_then(|f| {
                f.get_value(ns::MAM_FULLTEXT_FIELD)
                    .or_else(|| f.get_value("fulltext"))
            })
            .map(|s| s.to_ascii_lowercase());

        let matched: Vec<MamEntrySpec> = entries
            .into_iter()
            .filter(|e| {
                if let Some(ref wf) = with_filter {
                    let from_m = e
                        .inner_message
                        .attr("from")
                        .map(|s| bare_jid(s).to_ascii_lowercase());
                    let to_m = e
                        .inner_message
                        .attr("to")
                        .map(|s| bare_jid(s).to_ascii_lowercase());
                    if from_m.as_deref() != Some(wf.as_str())
                        && to_m.as_deref() != Some(wf.as_str())
                    {
                        return false;
                    }
                }
                if let Some(ref ft) = fulltext_filter {
                    let body = e
                        .inner_message
                        .get_child("body", ns::JABBER_CLIENT)
                        .map(|b| b.text().to_ascii_lowercase())
                        .unwrap_or_default();
                    if !body.contains(ft.as_str()) {
                        return false;
                    }
                }
                true
            })
            .collect();

        let first_id = matched.first().map(|e| e.archive_id.clone());
        let last_id = matched.last().map(|e| e.archive_id.clone());
        let count = matched.len();

        for item in matched {
            let res_msg = Element::builder("message", ns::JABBER_CLIENT)
                .attr(nc("from"), archive_from.as_str())
                .attr(nc("to"), bound_jid.as_str())
                .append(
                    Element::builder("result", ns::MAM)
                        .attr(nc("queryid"), query_id)
                        .attr(nc("id"), item.archive_id.as_str())
                        .append(
                            Element::builder("forwarded", ns::FORWARD)
                                .append(
                                    Element::builder("delay", ns::DELAY)
                                        .attr(nc("stamp"), item.delay_stamp.as_str())
                                        .build(),
                                )
                                .append(item.inner_message)
                                .build(),
                        )
                        .build(),
                )
                .build();
            let _ = server.send_element(&res_msg);
        }

        let mut set = Element::builder("set", ns::RSM);
        if let Some(ref first) = first_id {
            set = set.append(
                Element::builder("first", ns::RSM)
                    .attr(nc("index"), "0")
                    .append(first.as_str())
                    .build(),
            );
        }
        if let Some(ref last) = last_id {
            set = set.append(Element::builder("last", ns::RSM).append(last.as_str()).build());
        }
        set = set.append(
            Element::builder("count", ns::RSM)
                .append(count.to_string())
                .build(),
        );
        let fin = Element::builder("fin", ns::MAM)
            .attr(nc("complete"), "true")
            .append(set.build())
            .build();
        let reply = iq_reply(el, "result", Some(fin));
        let _ = server.send_element(&reply);
        return;
    }

    // 8. XEP-0313 MAM Archiving Preferences GET / SET
    if el.get_child("prefs", ns::MAM).is_some() {
        let effective = if iq_type == "set" {
            let parsed = parse_mam_prefs(el).unwrap_or_else(|_| state.lock().unwrap().mam_prefs.clone());
            state.lock().unwrap().mam_prefs = parsed.clone();
            parsed
        } else {
            state.lock().unwrap().mam_prefs.clone()
        };
        let mut always_el = Element::builder("always", ns::MAM);
        for j in &effective.always {
            always_el = always_el.append(Element::builder("jid", ns::MAM).append(j.as_str()).build());
        }
        let mut never_el = Element::builder("never", ns::MAM);
        for j in &effective.never {
            never_el = never_el.append(Element::builder("jid", ns::MAM).append(j.as_str()).build());
        }
        let prefs_el = Element::builder("prefs", ns::MAM)
            .attr(nc("default"), effective.default_policy.as_str())
            .append(always_el.build())
            .append(never_el.build())
            .build();
        let reply = iq_reply(el, "result", Some(prefs_el));
        let _ = server.send_element(&reply);
        return;
    }

    // 9. XEP-0077 In-Band Registration password change
    if let Some(reg) = el.get_child("query", ns::REGISTER) {
        if iq_type == "set" {
            let err_opt = state.lock().unwrap().change_password_error.clone();
            if let Some((err_type, cond)) = err_opt {
                let _ = server.send_element(&iq_error_reply(el, &err_type, &cond));
                return;
            }
            if let Some(new_pw) = reg
                .get_child("password", ns::REGISTER)
                .map(|p| p.text())
                .filter(|s| !s.is_empty())
            {
                state.lock().unwrap().password = new_pw;
            }
            let _ = server.send_element(&iq_reply(el, "result", None));
            return;
        }
    }

    // 10. XEP-0191 Blocking List GET
    if el.get_child("blocklist", ns::BLOCKING).is_some() && iq_type == "get" {
        let reply = iq_reply(
            el,
            "result",
            Some(Element::builder("blocklist", ns::BLOCKING).build()),
        );
        let _ = server.send_element(&reply);
        return;
    }

    // Default: empty IQ result (e.g. Carbons enable, block/unblock set, etc.)
    let _ = server.send_element(&iq_reply(el, "result", None));
}

fn spawn_strict_prosody_server(state: MockServerState) -> (MockXmppTransport, StrictProsodyHandle) {
    let (transport, mut server) = MockXmppServer::pair();
    let (cmd_tx, mut cmd_rx) = tokio_mpsc::unbounded_channel::<ServerDirective>();
    let log = Arc::new(Mutex::new(WireLog::default()));
    let state_arc = Arc::new(Mutex::new(state));
    let notify = Arc::new(Notify::new());

    let log_bg = log.clone();
    let state_bg = state_arc.clone();
    let notify_bg = notify.clone();

    tokio::spawn(async move {
        let (domain, username, password, bound_jid, sm_id, resume_previd, resume_h) = {
            let st = state_bg.lock().unwrap();
            (
                st.domain.clone(),
                st.username.clone(),
                st.password.clone(),
                st.bound_jid.clone(),
                st.sm_id.clone(),
                st.resume_previd.clone(),
                st.resume_server_h,
            )
        };

        let handshake_res = if let Some(previd) = resume_previd {
            server
                .accept_sm_resume_session(
                    &domain,
                    &username,
                    &password,
                    ScramMechanism::ScramSha256,
                    &previd,
                    resume_h,
                )
                .await
        } else {
            server
                .accept_scram_session(
                    &domain,
                    &username,
                    &password,
                    ScramMechanism::ScramSha256,
                    &bound_jid,
                    &sm_id,
                )
                .await
        };
        if handshake_res.is_err() {
            return;
        }

        let mut handled_h: u32 = 0;
        loop {
            tokio::select! {
                frame = server.next_client_frame() => {
                    match frame {
                        Ok(Some(TransportFrame::Element(el))) => {
                            if el.is("r", ns::SM) {
                                let ack = Element::builder("a", ns::SM)
                                    .attr(nc("h"), handled_h.to_string())
                                    .build();
                                let _ = server.send_element(&ack);
                                continue;
                            }
                            if el.is("a", ns::SM) {
                                continue;
                            }
                            if matches!(el.name(), "iq" | "message" | "presence") {
                                handled_h = handled_h.wrapping_add(1);
                            }
                            let violation_reply = {
                                let mut lg = log_bg.lock().unwrap();
                                validate_client_stanza(&el, &mut lg)
                            };
                            if let Some(err_iq) = violation_reply {
                                let _ = server.send_element(&err_iq);
                            } else {
                                handle_validated_client_stanza(&el, &state_bg, &server);
                            }
                            notify_bg.notify_waiters();
                        }
                        Ok(Some(TransportFrame::StreamOpen(_))) => continue,
                        Ok(Some(TransportFrame::StreamClose)) | Ok(None) | Err(_) => break,
                    }
                }
                dir = cmd_rx.recv() => {
                    match dir {
                        Some(ServerDirective::SendRaw(xml)) => {
                            let _ = server.send_raw(&xml);
                        }
                        Some(ServerDirective::Close) | None => {
                            server.close();
                            break;
                        }
                    }
                }
            }
        }
    });

    (
        transport,
        StrictProsodyHandle {
            cmd_tx,
            log,
            state: state_arc,
            notify,
        },
    )
}

async fn connect_strict_account(
    jid: &str,
    store: Arc<InMemoryAccountStore>,
    state: MockServerState,
) -> (YakyuRuntime, EventSubscription, StrictProsodyHandle) {
    let mut rt = YakyuRuntime::new();
    let events = rt.subscribe();
    let cfg = AccountConfig::new(jid, Some(state.password.clone()));
    let (transport, handle) = spawn_strict_prosody_server(state);
    rt.add_account_with_transport_and_store(cfg, store, Box::new(transport), true)
        .await
        .unwrap();
    rt.account_mut(jid)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .unwrap();
    handle.settle().await;
    (rt, events, handle)
}

// ============================================================================
// Test 1: Strict XEP-0060 §6.5.8.2 compliance for FetchAvatar, FetchAvatarsBatch,
//         and FetchVcard (PEP VCARD4)
// ============================================================================

#[tokio::test]
async fn fetch_avatar_and_batch_avatar_and_vcard4_comply_with_strict_xep0060_6_5_8_2() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";
    let dave_jid = "dave@example.com";

    let bob_png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let bob_sha1 = compute_avatar_sha1_hex(&bob_png);
    let bob_b64 = B64.encode(&bob_png);

    let carol_png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 9, 8, 7, 6];
    let carol_sha1 = compute_avatar_sha1_hex(&carol_png);
    let carol_b64 = B64.encode(&carol_png);

    let dave_vcard = VCard4 {
        full_name: Some("Dave Slugger".into()),
        nickname: Some("Davey".into()),
        email: Some("dave@example.com".into()),
        note: Some("Cleanup hitter".into()),
        org: Some("Swallows".into()),
        country: Some("Japan".into()),
    };

    let mut state = MockServerState::default();
    // Force PEP paths (disable vcard-temp fallback for all three peers).
    state.vcard_temp_missing.insert(bob_jid.into());
    state.vcard_temp_missing.insert(carol_jid.into());
    state.vcard_temp_missing.insert(dave_jid.into());

    // Bob PEP avatar metadata + data
    state.set_pep_item(
        bob_jid,
        ns::AVATAR_METADATA,
        &bob_sha1,
        build_avatar_metadata(Some(&AvatarInfo {
            id: bob_sha1.clone(),
            media_type: "image/png".into(),
            bytes: bob_png.len() as u64,
            width: Some(64),
            height: Some(64),
        })),
    );
    state.set_pep_item(
        bob_jid,
        ns::AVATAR_DATA,
        &bob_sha1,
        build_avatar_data(&bob_png),
    );

    // Carol PEP avatar metadata + data
    state.set_pep_item(
        carol_jid,
        ns::AVATAR_METADATA,
        &carol_sha1,
        build_avatar_metadata(Some(&AvatarInfo {
            id: carol_sha1.clone(),
            media_type: "image/png".into(),
            bytes: carol_png.len() as u64,
            width: Some(64),
            height: Some(64),
        })),
    );
    state.set_pep_item(
        carol_jid,
        ns::AVATAR_DATA,
        &carol_sha1,
        build_avatar_data(&carol_png),
    );

    // Dave PEP vCard4
    state.set_pep_item(
        dave_jid,
        ns::VCARD4,
        "current",
        build_vcard4_element(&dave_vcard),
    );

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) = connect_strict_account(alice_jid, store, state).await;

    // 1. FetchAvatar (session.rs:2972)
    let bob_res = rt
        .dispatch(CoreCommand::FetchAvatar {
            account_jid: alice_jid.into(),
            jid: bob_jid.into(),
            cache_only: false,
            force: true,
        })
        .await
        .unwrap();

    // 2. FetchAvatarsBatch (session.rs:6295)
    let batch_res = rt
        .dispatch(CoreCommand::FetchAvatarsBatch {
            account_jid: alice_jid.into(),
            jids: vec![carol_jid.into()],
            force: true,
        })
        .await
        .unwrap();

    // 3. FetchVcard PEP vCard4 fallback (session.rs:3146)
    let vcard_res = rt
        .dispatch(CoreCommand::FetchVcard {
            account_jid: alice_jid.into(),
            jid: dave_jid.into(),
        })
        .await
        .unwrap();

    let violations = server.xep0060_violations();
    assert!(
        violations.is_empty(),
        "XEP-0060 §6.5.8.2 forbids combining max_items with <item id/>; observed violations: {violations:#?}"
    );

    assert_eq!(
        bob_res["dataBase64"].as_str(),
        Some(bob_b64.as_str()),
        "FetchAvatar must succeed against strict XEP-0060 server and return Bob's avatar bytes; got {bob_res}"
    );
    assert_eq!(
        bob_res["bytes"].as_u64(),
        Some(bob_png.len() as u64),
        "FetchAvatar byte length mismatch: {bob_res}"
    );

    let carol_entry = &batch_res["avatars"][carol_jid];
    assert!(
        carol_entry["dataUrl"]
            .as_str()
            .is_some_and(|u| u.ends_with(&carol_b64)),
        "FetchAvatarsBatch must succeed against strict XEP-0060 server and return Carol's avatar; got {batch_res}"
    );

    assert_eq!(
        vcard_res["full_name"].as_str(),
        Some("Dave Slugger"),
        "FetchVcard PEP vCard4 must succeed against strict XEP-0060 server; got {vcard_res}"
    );
    assert_eq!(vcard_res["org"].as_str(), Some("Swallows"));
    assert_eq!(vcard_res["country"].as_str(), Some("Japan"));
}

// ============================================================================
// Test 2: Fresh login MUC MAM catch-up, MAM bare-JID canonicalization, and
//         maxstanzas="0" for MAM-capable rooms
// ============================================================================

#[tokio::test]
async fn fresh_login_enqueues_muc_mam_catchup_and_canonicalizes_mam_to_bare_jid() {
    let alice_jid = "alice@example.com";
    let bookmarked_room = "stadium@conf.example.com";
    let mam_room = "dugout@conf.example.com";

    let mut state = MockServerState::default();
    state.bookmarks.push(MucBookmarkRecord {
        room_jid: bookmarked_room.into(),
        name: Some("Stadium".into()),
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    });
    state.entity_disco_features.insert(
        bookmarked_room.into(),
        vec![
            ns::MUC.to_owned(),
            ns::MAM.to_owned(),
            "muc_semianonymous".to_owned(),
        ],
    );
    state.entity_disco_features.insert(
        mam_room.into(),
        vec![
            ns::MUC.to_owned(),
            ns::MAM.to_owned(),
            "muc_semianonymous".to_owned(),
        ],
    );
    state.mam_archive.insert(
        bookmarked_room.into(),
        vec![MamEntrySpec {
            archive_id: "muc-arch-1".into(),
            delay_stamp: "2026-06-01T12:00:00Z".into(),
            inner_message: parse_xml(&format!(
                "<message xmlns='jabber:client' type='groupchat' id='muc-hist-1' from='{bookmarked_room}/bob' to='{alice_jid}'>\
                   <body>Missed while logged out</body>\
                 </message>"
            ))
            .unwrap(),
        }],
    );

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) = connect_strict_account(alice_jid, store.clone(), state).await;

    // (a) Fresh login with autojoined bookmarked room MUST trigger room MAM catch-up!
    let stanzas = server.stanzas();
    let saw_room_mam_catchup = stanzas.iter().any(|el| {
        el.name() == "iq"
            && el.attr("type") == Some("set")
            && el.attr("to") == Some(bookmarked_room)
            && el.get_child("query", ns::MAM).is_some()
    });
    assert!(
        saw_room_mam_catchup,
        "fresh login with autojoined bookmarked MUC room MUST enqueue FetchMucMamCatchup for {bookmarked_room}"
    );
    let missed = store
        .get_message_in_conversation(bookmarked_room, "muc-hist-1")
        .await
        .unwrap();
    assert!(
        missed.is_some(),
        "fresh login MUC MAM catchup must hydrate missed room messages into local store"
    );

    // (b) FetchMam with a full JID (`room@conf.example.com/alice`) MUST canonicalize `to` to bare JID (XEP-0313 §4.1).
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: alice_jid.into(),
            archive_jid: Some(format!("{bookmarked_room}/alice")),
            with: None,
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(25),
        })
        .await
        .unwrap();
    server.settle().await;

    let mam_iq = server
        .stanzas()
        .into_iter()
        .find(|el| {
            el.name() == "iq"
                && el.attr("type") == Some("set")
                && el.get_child("query", ns::MAM).is_some()
        })
        .expect("FetchMam must send a MAM query IQ");
    assert_eq!(
        mam_iq.attr("to"),
        Some(bookmarked_room),
        "XEP-0313 §4.1: FetchMam with full JID must canonicalize IQ `to` attribute to bare JID, got {:?}",
        mam_iq.attr("to")
    );
    assert!(
        server.xep0059_violations().is_empty(),
        "MAM queries must never violate XEP-0059: {:?}",
        server.xep0059_violations()
    );

    // (c) Joining a room known to support MAM (`urn:xmpp:mam:2`) MUST use `maxstanzas="0"` (not hardcoded `50`).
    let _ = rt
        .dispatch(CoreCommand::GetRoomInfo {
            account_jid: alice_jid.into(),
            room_jid: mam_room.into(),
        })
        .await
        .unwrap();
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: alice_jid.into(),
            room_jid: mam_room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    server.settle().await;

    let mam_room_full = format!("{mam_room}/alice");
    let join_presence = server
        .stanzas()
        .into_iter()
        .find(|el| {
            el.name() == "presence"
                && el.attr("to") == Some(mam_room_full.as_str())
                && el.get_child("x", ns::MUC).is_some()
        })
        .expect("JoinMuc must send MUC join <presence>");
    let history_max = join_presence
        .get_child("x", ns::MUC)
        .and_then(|x| x.get_child("history", ns::MUC))
        .and_then(|h| h.attr("maxstanzas"));
    assert_eq!(
        history_max,
        Some("0"),
        "joining a room known to support MAM (urn:xmpp:mam:2) must request maxstanzas='0' to avoid duplicate MUC history, got {history_max:?}"
    );
}

// ============================================================================
// Test 3: XEP-0490 MDS fresh-connect fetch, MUC private MDS without public
//         XEP-0333 receipts, and retract-on-delete (not on disconnect)
// ============================================================================

#[tokio::test]
async fn mds_xep0490_fetches_on_fresh_connect_works_for_muc_without_public_receipts_and_retracts_on_delete(
) {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";
    let room_jid = "bleachers@conf.example.com";

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    // Pre-seed unread conversation with Bob that another device has already read via MDS.
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: alice_jid.into(),
            jid: bob_jid.into(),
            kind: ConversationKind::Chat,
            name: Some("Bob".into()),
            avatar_hash: None,
            last_message_id: Some("bob-m3".into()),
            last_message_preview: Some("See you at 7".into()),
            last_message_at: Some(30_000),
            unread_count: 3,
            mention_count: 0,
            pinned: false,
            muted: false,
            archived: false,
            room_require_openpgp: false,
            draft_text: None,
        })
        .await
        .unwrap();
    store
        .upsert_message(&MessageRecord {
            id: "bob-m3".into(),
            account_jid: alice_jid.into(),
            conversation_jid: bob_jid.into(),
            stanza_id: Some("sid-bob-3".into()),
            origin_id: Some("bob-m3".into()),
            sender_jid: bob_jid.into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "See you at 7".into(),
            timestamp_ms: 30_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let mut state = MockServerState::default();
    state.set_pep_item(
        alice_jid,
        ns::MDS_DISPLAYED,
        bob_jid,
        build_mds_displayed("sid-bob-3", alice_jid),
    );

    let (mut rt, _events, server) = connect_strict_account(alice_jid, store.clone(), state).await;

    // (a) Fresh login MUST query `urn:xmpp:mds:displayed:0` and clear unread count for Bob.
    let fetched_mds = server.stanzas().iter().any(|el| {
        el.name() == "iq"
            && el.attr("type") == Some("get")
            && el
                .get_child("pubsub", ns::PUBSUB)
                .and_then(|p| p.get_child("items", ns::PUBSUB))
                .and_then(|i| i.attr("node"))
                == Some(ns::MDS_DISPLAYED)
    });
    assert!(
        fetched_mds,
        "fresh login must query PEP node urn:xmpp:mds:displayed:0 to hydrate cross-device read state"
    );
    let bob_conv = store.get_conversation(bob_jid).await.unwrap().unwrap();
    assert_eq!(
        bob_conv.unread_count, 0,
        "fresh login MDS fetch must clear unread_count for conversations already read on another device"
    );
    let bob_marker = store
        .get_read_marker(bob_jid)
        .await
        .unwrap()
        .expect("fresh login MDS fetch must persist ReadMarkerRecord");
    assert_eq!(bob_marker.last_read_stanza_id, "sid-bob-3");

    // (b) Marking a MUC room displayed when public room read receipts are disabled MUST publish
    //     private XEP-0490 MDS WITHOUT sending a public XEP-0333 `<displayed/>` message to the room.
    let _ = rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: alice_jid.into(),
            room_jid: room_jid.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    server.settle().await;
    let _ = rt.pump_account(alice_jid).await;
    server.clear_stanzas();

    let _ = rt
        .dispatch(CoreCommand::MarkDisplayed {
            account_jid: alice_jid.into(),
            conversation_jid: room_jid.into(),
            stanza_id: "muc-sid-99".into(),
            is_groupchat: true,
        })
        .await
        .unwrap();
    server.settle().await;

    let muc_stanzas = server.stanzas();
    let published_muc_mds = muc_stanzas.iter().any(|el| {
        el.name() == "iq"
            && el.attr("type") == Some("set")
            && el
                .get_child("pubsub", ns::PUBSUB)
                .and_then(|p| p.get_child("publish", ns::PUBSUB))
                .is_some_and(|pub_el| {
                    pub_el.attr("node") == Some(ns::MDS_DISPLAYED)
                        && pub_el
                            .get_child("item", ns::PUBSUB)
                            .is_some_and(|it| it.attr("id") == Some(room_jid))
                })
    });
    assert!(
        published_muc_mds,
        "MarkDisplayed on MUC room must publish private XEP-0490 MDS item"
    );

    let sent_public_room_displayed = muc_stanzas.iter().any(|el| {
        el.name() == "message"
            && el.attr("type") == Some("groupchat")
            && el.attr("to") == Some(room_jid)
            && el.get_child("displayed", ns::CHAT_MARKERS).is_some()
    });
    assert!(
        !sent_public_room_displayed,
        "MarkDisplayed on MUC room without public room receipts enabled MUST NOT leak public XEP-0333 <displayed/> to the room"
    );

    // (c) Deleting a 1:1 conversation MUST retract its MDS item; disconnecting MUST NOT retract MDS items.
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::DeleteConversation {
            account_jid: alice_jid.into(),
            conversation_jid: bob_jid.into(),
        })
        .await
        .unwrap();
    server.settle().await;

    let retracted_bob_mds = server.stanzas().iter().any(|el| {
        el.name() == "iq"
            && el.attr("type") == Some("set")
            && el
                .get_child("pubsub", ns::PUBSUB)
                .and_then(|p| p.get_child("retract", ns::PUBSUB))
                .is_some_and(|ret| {
                    ret.attr("node") == Some(ns::MDS_DISPLAYED)
                        && ret
                            .get_child("item", ns::PUBSUB)
                            .is_some_and(|it| it.attr("id") == Some(bob_jid))
                })
    });
    assert!(
        retracted_bob_mds,
        "DeleteConversation for a 1:1 chat must retract its XEP-0490 MDS PEP item"
    );

    // Create a second active MDS marker for Carol, then disconnect and assert ZERO MDS retractions.
    let _ = rt
        .dispatch(CoreCommand::MarkDisplayed {
            account_jid: alice_jid.into(),
            conversation_jid: carol_jid.into(),
            stanza_id: "carol-sid-1".into(),
            is_groupchat: false,
        })
        .await
        .unwrap();
    server.settle().await;
    server.clear_stanzas();

    let _ = rt
        .dispatch(CoreCommand::Disconnect {
            account_jid: alice_jid.into(),
            invalidate_fast_token: false,
        })
        .await
        .unwrap();
    server.settle().await;

    let retracted_on_disconnect = server.stanzas().iter().any(|el| {
        el.name() == "iq"
            && el.attr("type") == Some("set")
            && el
                .get_child("pubsub", ns::PUBSUB)
                .and_then(|p| p.get_child("retract", ns::PUBSUB))
                .and_then(|r| r.attr("node"))
                == Some(ns::MDS_DISPLAYED)
    });
    assert!(
        !retracted_on_disconnect,
        "disconnecting/logging out MUST NOT retract XEP-0490 MDS items"
    );
}

// ============================================================================
// Test 4: OMEMO / EME live & MAM flagged unsupported encryption + empty
//         key-transport stanza silently dropped
// ============================================================================

#[tokio::test]
async fn omemo_eme_live_and_mam_flagged_unsupported_encryption_and_empty_key_transport_dropped() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let room_jid = "clubhouse@conf.example.com";

    let mut state = MockServerState::default();
    state.mam_archive.insert(
        alice_jid.into(),
        vec![MamEntrySpec {
            archive_id: "mam-omemo-self-1".into(),
            delay_stamp: "2026-06-01T13:00:00Z".into(),
            // Bodiless self-outgoing OMEMO MAM entry (#135)
            inner_message: parse_xml(&format!(
                "<message xmlns='jabber:client' type='chat' id='omemo-mam-self-1' from='{alice_jid}/phone' to='{bob_jid}'>\
                   <encryption xmlns='urn:xmpp:eme:0' namespace='{OMEMO_LEGACY_NS}' name='OMEMO'/>\
                   <encrypted xmlns='{OMEMO_LEGACY_NS}'>\
                     <header sid='1001'><key rid='2'>QUFB</key><iv>QkJC</iv></header>\
                     <payload>Q0ND</payload>\
                   </encrypted>\
                 </message>"
            ))
            .unwrap(),
        }],
    );
    state.mam_archive.insert(
        room_jid.into(),
        vec![MamEntrySpec {
            archive_id: "mam-omemo-muc-1".into(),
            delay_stamp: "2026-06-01T13:05:00Z".into(),
            // Bodiless MUC OMEMO 2 MAM entry (#135)
            inner_message: parse_xml(&format!(
                "<message xmlns='jabber:client' type='groupchat' id='omemo-mam-muc-1' from='{room_jid}/bob' to='{alice_jid}'>\
                   <encryption xmlns='urn:xmpp:eme:0' namespace='{OMEMO_V2_NS}' name='OMEMO 2'/>\
                   <encrypted xmlns='{OMEMO_V2_NS}'>\
                     <header sid='2002'/>\
                     <payload>RERE</payload>\
                   </encrypted>\
                 </message>"
            ))
            .unwrap(),
        }],
    );

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) = connect_strict_account(alice_jid, store.clone(), state).await;

    // Join MUC room so live MUC messages are accepted.
    let _ = rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: alice_jid.into(),
            room_jid: room_jid.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    server.settle().await;
    let _ = rt.pump_account(alice_jid).await;

    // (a1) Live 1:1 OMEMO legacy message with EME hint body
    let eme_hint = "I sent you an OMEMO encrypted message but your client doesn't seem to support that.";
    server.send_raw(&format!(
        "<message xmlns='jabber:client' type='chat' id='omemo-live-1to1' from='{bob_jid}/phone' to='{alice_jid}/test-res'>\
           <body>{eme_hint}</body>\
           <encryption xmlns='urn:xmpp:eme:0' namespace='{OMEMO_LEGACY_NS}' name='OMEMO'/>\
           <encrypted xmlns='{OMEMO_LEGACY_NS}'>\
             <header sid='42'><key rid='7'>QUFB</key><iv>QkJC</iv></header>\
             <payload>Q0ND</payload>\
           </encrypted>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let live_1to1 = store
        .get_message_in_conversation(bob_jid, "omemo-live-1to1")
        .await
        .unwrap()
        .expect("live 1:1 OMEMO message must be stored as unsupported-encryption placeholder");
    let sec_1to1 = live_1to1
        .security
        .as_ref()
        .expect("live 1:1 OMEMO message MUST be tagged with MessageSecurity (not None/plaintext)");
    assert_ne!(
        sec_1to1.trust,
        MessageTrust::Plaintext,
        "OMEMO message must NOT be treated as normal plaintext: {sec_1to1:?}"
    );
    assert_ne!(
        sec_1to1.protocol_id, "openpgp",
        "OMEMO message must NOT be misclassified as openpgp: {sec_1to1:?}"
    );
    assert_ne!(
        live_1to1.body, eme_hint,
        "live OMEMO message must NOT display raw untrusted EME fallback hint body as normal text"
    );

    // (a2) Live MUC OMEMO 2 message with EME hint body
    server.send_raw(&format!(
        "<message xmlns='jabber:client' type='groupchat' id='omemo-live-muc' from='{room_jid}/bob' to='{alice_jid}/test-res'>\
           <body>{eme_hint}</body>\
           <encryption xmlns='urn:xmpp:eme:0' namespace='{OMEMO_V2_NS}' name='OMEMO 2'/>\
           <encrypted xmlns='{OMEMO_V2_NS}'>\
             <header sid='88'/>\
             <payload>RERE</payload>\
           </encrypted>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let live_muc = store
        .get_message_in_conversation(room_jid, "omemo-live-muc")
        .await
        .unwrap()
        .expect("live MUC OMEMO 2 message must be stored as unsupported-encryption placeholder");
    let sec_muc = live_muc
        .security
        .as_ref()
        .expect("live MUC OMEMO 2 message MUST be tagged with MessageSecurity");
    assert_ne!(sec_muc.trust, MessageTrust::Plaintext);
    assert_ne!(sec_muc.protocol_id, "openpgp");

    // (b) Empty payload-less OMEMO key-transport stanza MUST be silently dropped (no ghost message / unread bump).
    let unread_before_kt = store
        .get_conversation(bob_jid)
        .await
        .unwrap()
        .map(|c| c.unread_count)
        .unwrap_or(0);
    server.send_raw(&format!(
        "<message xmlns='jabber:client' type='chat' id='omemo-kt-1' from='{bob_jid}/phone' to='{alice_jid}/test-res'>\
           <encrypted xmlns='{OMEMO_LEGACY_NS}'>\
             <header sid='42'><key rid='7'>QUFB</key><iv>QkJC</iv></header>\
           </encrypted>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    assert!(
        store
            .get_message_in_conversation(bob_jid, "omemo-kt-1")
            .await
            .unwrap()
            .is_none(),
        "empty payload-less OMEMO key-transport stanza MUST be silently dropped"
    );
    let unread_after_kt = store
        .get_conversation(bob_jid)
        .await
        .unwrap()
        .map(|c| c.unread_count)
        .unwrap_or(0);
    assert_eq!(
        unread_after_kt, unread_before_kt,
        "empty OMEMO key-transport stanza MUST NOT bump unread_count"
    );

    // (c) Bodiless self-outgoing & MUC OMEMO MAM entries (#135) MUST surface unsupported-encryption placeholders.
    let _ = rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: alice_jid.into(),
            archive_jid: Some(room_jid.into()),
            with: None,
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(20),
        })
        .await
        .unwrap();

    let mam_self = store
        .get_message_in_conversation(bob_jid, "omemo-mam-self-1")
        .await
        .unwrap()
        .expect("bodiless self-outgoing OMEMO MAM entry (#135) MUST surface a placeholder record");
    assert!(
        mam_self
            .security
            .as_ref()
            .is_some_and(|s| s.trust != MessageTrust::Plaintext && s.protocol_id != "openpgp"),
        "bodiless self-outgoing OMEMO MAM entry must carry unsupported-encryption security metadata: {mam_self:?}"
    );
    assert!(
        !mam_self.body.is_empty(),
        "bodiless self-outgoing OMEMO MAM placeholder must have non-empty placeholder text"
    );

    let mam_muc = store
        .get_message_in_conversation(room_jid, "omemo-mam-muc-1")
        .await
        .unwrap()
        .expect("bodiless MUC OMEMO 2 MAM entry (#135) MUST surface a placeholder record");
    assert!(
        mam_muc
            .security
            .as_ref()
            .is_some_and(|s| s.trust != MessageTrust::Plaintext && s.protocol_id != "openpgp"),
        "bodiless MUC OMEMO 2 MAM entry must carry unsupported-encryption security metadata: {mam_muc:?}"
    );
    assert!(
        !mam_muc.body.is_empty(),
        "bodiless MUC OMEMO 2 MAM placeholder must have non-empty placeholder text"
    );
}

// ============================================================================
// Test 5: Conversation list PEP sync (`urn:xmpp:fluux:conversations:0`)
// ============================================================================

#[tokio::test]
async fn conversation_list_pep_sync_publishes_and_hydrates_archived_state() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";
    let dave_jid = "dave@example.com";

    let initial_conv_list = parse_xml(&format!(
        "<conversations xmlns='{}'>\
           <conversation jid='{bob_jid}' archived='true'/>\
           <conversation jid='{carol_jid}'/>\
         </conversations>",
        ns::FLUUX_CONVERSATIONS
    ))
    .unwrap();

    let mut state = MockServerState::default();
    state.set_pep_item(
        alice_jid,
        ns::FLUUX_CONVERSATIONS,
        "current",
        initial_conv_list,
    );

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) = connect_strict_account(alice_jid, store.clone(), state).await;

    // 1. Fresh connect MUST fetch `urn:xmpp:fluux:conversations:0` and hydrate archived flags.
    let fetched_conv_pep = server.stanzas().iter().any(|el| {
        el.name() == "iq"
            && el.attr("type") == Some("get")
            && el
                .get_child("pubsub", ns::PUBSUB)
                .and_then(|p| p.get_child("items", ns::PUBSUB))
                .and_then(|i| i.attr("node"))
                == Some(ns::FLUUX_CONVERSATIONS)
    });
    assert!(
        fetched_conv_pep,
        "fresh connect must fetch PEP node urn:xmpp:fluux:conversations:0"
    );
    let bob_conv = store
        .get_conversation(bob_jid)
        .await
        .unwrap()
        .expect("bob@example.com must be hydrated from urn:xmpp:fluux:conversations:0");
    assert!(
        bob_conv.archived,
        "bob@example.com archived=true flag must be preserved on fresh connect"
    );
    let carol_conv = store
        .get_conversation(carol_jid)
        .await
        .unwrap()
        .expect("carol@example.com must be hydrated from urn:xmpp:fluux:conversations:0");
    assert!(!carol_conv.archived);

    // Helper to extract the latest published `<conversations>` payload on `urn:xmpp:fluux:conversations:0`.
    let latest_published_conversations = |stanzas: &[Element]| -> Option<Element> {
        stanzas.iter().rev().find_map(|el| {
            if el.name() != "iq" || el.attr("type") != Some("set") {
                return None;
            }
            let pub_el = el
                .get_child("pubsub", ns::PUBSUB)?
                .get_child("publish", ns::PUBSUB)?;
            if pub_el.attr("node") != Some(ns::FLUUX_CONVERSATIONS) {
                return None;
            }
            pub_el
                .get_child("item", ns::PUBSUB)?
                .get_child("conversations", ns::FLUUX_CONVERSATIONS)
                .cloned()
        })
    };

    // 2. Unarchiving Bob publishes `urn:xmpp:fluux:conversations:0` with Bob active.
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::UpdateConversationPrefs {
            account_jid: alice_jid.into(),
            conversation_jid: bob_jid.into(),
            pinned: None,
            muted: None,
            archived: Some(false),
            notify_level: None,
            room_require_openpgp: None,
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    server.settle().await;
    let pub_after_unarchive = latest_published_conversations(&server.stanzas())
        .expect("unarchiving 1:1 conversation must publish urn:xmpp:fluux:conversations:0");
    let bob_node = pub_after_unarchive
        .children()
        .find(|c| c.is("conversation", ns::FLUUX_CONVERSATIONS) && c.attr("jid") == Some(bob_jid))
        .expect("published list must contain bob@example.com");
    assert_ne!(
        bob_node.attr("archived"),
        Some("true"),
        "bob@example.com must no longer be marked archived='true'"
    );

    // 3. Archiving Carol publishes `urn:xmpp:fluux:conversations:0` with Carol archived="true".
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::UpdateConversationPrefs {
            account_jid: alice_jid.into(),
            conversation_jid: carol_jid.into(),
            pinned: None,
            muted: None,
            archived: Some(true),
            notify_level: None,
            room_require_openpgp: None,
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    server.settle().await;
    let pub_after_archive = latest_published_conversations(&server.stanzas())
        .expect("archiving 1:1 conversation must publish urn:xmpp:fluux:conversations:0");
    let carol_node = pub_after_archive
        .children()
        .find(|c| c.is("conversation", ns::FLUUX_CONVERSATIONS) && c.attr("jid") == Some(carol_jid))
        .expect("published list must contain carol@example.com");
    assert_eq!(carol_node.attr("archived"), Some("true"));

    // 4. Deleting Bob publishes `urn:xmpp:fluux:conversations:0` without Bob.
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::DeleteConversation {
            account_jid: alice_jid.into(),
            conversation_jid: bob_jid.into(),
        })
        .await
        .unwrap();
    server.settle().await;
    let pub_after_delete = latest_published_conversations(&server.stanzas())
        .expect("deleting 1:1 conversation must publish updated urn:xmpp:fluux:conversations:0");
    assert!(
        !pub_after_delete.children().any(|c| {
            c.is("conversation", ns::FLUUX_CONVERSATIONS) && c.attr("jid") == Some(bob_jid)
        }),
        "deleted conversation bob@example.com must be removed from published conversation list"
    );

    // 5. Incoming PEP headline event updates archived state dynamically.
    server.send_raw(&format!(
        "<message xmlns='jabber:client' type='headline' from='{alice_jid}' to='{alice_jid}/test-res'>\
           <event xmlns='{}'>\
             <items node='{}'>\
               <item id='current'>\
                 <conversations xmlns='{}'>\
                   <conversation jid='{carol_jid}'/>\
                   <conversation jid='{dave_jid}' archived='true'/>\
                 </conversations>\
               </item>\
             </items>\
           </event>\
         </message>",
        ns::PUBSUB_EVENT,
        ns::FLUUX_CONVERSATIONS,
        ns::FLUUX_CONVERSATIONS
    ));
    for _ in 0..8 {
        match rt.pump_account(alice_jid).await.unwrap() {
            Some(yakyu_xmpp::client::XmppEvent::PepEvent { .. }) => break,
            Some(_) => continue,
            None => break,
        }
    }

    assert!(
        !store
            .get_conversation(carol_jid)
            .await
            .unwrap()
            .unwrap()
            .archived,
        "incoming PEP event must unarchive carol@example.com"
    );
    assert!(
        store
            .get_conversation(dave_jid)
            .await
            .unwrap()
            .expect("incoming PEP event must create dave@example.com")
            .archived,
        "incoming PEP event must mark dave@example.com archived=true"
    );
}

// ============================================================================
// Test 6: MUC autojoin non-anonymous privacy gate & presence propagation to
//         joined rooms (and new joins while dnd)
// ============================================================================

#[tokio::test]
async fn muc_autojoin_respects_non_anonymous_privacy_gate_and_presence_propagates_to_joined_rooms()
{
    let alice_jid = "alice@example.com";
    let public_nonanon_room = "townsquare@conf.example.com";
    let safe_room = "bullpen@conf.example.com";
    let second_room = "outfield@conf.example.com";

    let mut state = MockServerState::default();
    state.bookmarks.push(MucBookmarkRecord {
        room_jid: public_nonanon_room.into(),
        name: Some("Town Square".into()),
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    });
    state.bookmarks.push(MucBookmarkRecord {
        room_jid: safe_room.into(),
        name: Some("Bullpen".into()),
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    });
    state.entity_disco_features.insert(
        public_nonanon_room.into(),
        vec![
            ns::MUC.to_owned(),
            "muc_nonanonymous".to_owned(),
            "muc_open".to_owned(),
            "muc_public".to_owned(),
        ],
    );
    state.entity_disco_features.insert(
        safe_room.into(),
        vec![ns::MUC.to_owned(), "muc_semianonymous".to_owned()],
    );
    state.entity_disco_features.insert(
        second_room.into(),
        vec![ns::MUC.to_owned(), "muc_semianonymous".to_owned()],
    );

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) = connect_strict_account(alice_jid, store, state).await;

    // Drain any buffered MUC self-presences so `joined_mucs` reflects actual joins.
    while tokio::time::timeout(Duration::from_millis(40), rt.pump_account(alice_jid))
        .await
        .is_ok()
    {}

    // (a) Unacknowledged non-anonymous public bookmarked room MUST NOT be autojoined!
    let autojoin_stanzas = server.stanzas();
    let joined_safe = autojoin_stanzas.iter().any(|el| {
        el.name() == "presence"
            && el
                .attr("to")
                .is_some_and(|t| bare_jid(t) == safe_room)
    });
    assert!(
        joined_safe,
        "semi-anonymous autojoin bookmark {safe_room} must be autojoined"
    );
    let joined_nonanon = autojoin_stanzas.iter().any(|el| {
        el.name() == "presence"
            && el
                .attr("to")
                .is_some_and(|t| bare_jid(t) == public_nonanon_room)
    });
    assert!(
        !joined_nonanon,
        "unacknowledged non-anonymous public bookmarked room {public_nonanon_room} MUST NOT be autojoined without explicit user acknowledgment"
    );

    // (b) `CoreCommand::SetPresence` (dnd + status text) MUST send directed presence to every joined room.
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::SetPresence {
            account_jid: alice_jid.into(),
            show: Some(PresenceShow::Dnd),
            status: Some("Bottom of the 9th".into()),
            priority: None,
        })
        .await
        .unwrap();
    server.settle().await;

    let safe_room_full = format!("{safe_room}/alice");
    let presence_stanzas = server.stanzas();
    let directed_to_safe = presence_stanzas.iter().find(|el| {
        el.name() == "presence" && el.attr("to") == Some(safe_room_full.as_str())
    });
    let directed = directed_to_safe.expect(
        "SetPresence MUST propagate directed <presence to='room@conf/nick'> to every joined MUC room",
    );
    assert_eq!(
        directed
            .get_child("show", ns::JABBER_CLIENT)
            .map(|e| e.text())
            .as_deref(),
        Some("dnd"),
        "directed MUC presence must carry <show>dnd</show>"
    );
    assert_eq!(
        directed
            .get_child("status", ns::JABBER_CLIENT)
            .map(|e| e.text())
            .as_deref(),
        Some("Bottom of the 9th"),
        "directed MUC presence must carry <status> text"
    );

    // Joining a new MUC room while `dnd` MUST include `<show>dnd</show>` on the join stanza.
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: alice_jid.into(),
            room_jid: second_room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    server.settle().await;

    let second_room_full = format!("{second_room}/alice");
    let new_join = server
        .stanzas()
        .into_iter()
        .find(|el| {
            el.name() == "presence"
                && el.attr("to") == Some(second_room_full.as_str())
                && el.get_child("x", ns::MUC).is_some()
        })
        .expect("JoinMuc must send MUC join presence");
    assert_eq!(
        new_join
            .get_child("show", ns::JABBER_CLIENT)
            .map(|e| e.text())
            .as_deref(),
        Some("dnd"),
        "joining a new MUC room while status is dnd MUST include <show>dnd</show>"
    );
}

// ============================================================================
// Test 7: SM resume NEVER sends c2s `<presence type="probe"/>` (RFC 6121 §4.3.1)
// ============================================================================

#[tokio::test]
async fn sm_resume_never_sends_c2s_presence_probe() {
    let alice_jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));

    // Phase 1: Initial connect & bootstrap with offline subscribed contacts in roster.
    let state1 = MockServerState {
        roster: vec![
            RosterSpec {
                jid: "bob@example.com".into(),
                name: Some("Bob".into()),
                subscription: "both".into(),
                ask: None,
            },
            RosterSpec {
                jid: "carol@example.com".into(),
                name: Some("Carol".into()),
                subscription: "to".into(),
                ask: None,
            },
        ],
        ..Default::default()
    };
    let (t1, srv1) = spawn_strict_prosody_server(state1);
    let bus1 = EventBus::new();
    let mut sess1 = AccountSession::new(
        AccountConfig::new(alice_jid, Some("pw".into())),
        store.clone(),
        bus1,
    );
    sess1.initialize().await.unwrap();
    sess1.connect_and_bootstrap(Box::new(t1)).await.unwrap();
    sess1.flush_background_bootstrap().await.unwrap();
    assert_eq!(sess1.status(), &ConnectionStatus::Connected);

    // Drop connection preserving SM token & persisted SM session state in `store`.
    sess1.drop_dead_connection_preserving_sm().await;
    srv1.close();

    // Phase 2: Simulate cold-process SM resume (fresh AccountSession reading persisted SM state
    //          from `store`, triggering the `need_resume_rehydration` branch in `connect_and_bootstrap`).
    let state2 = MockServerState {
        resume_previd: Some("sm-res-1".into()),
        resume_server_h: 0,
        roster: vec![
            RosterSpec {
                jid: "bob@example.com".into(),
                name: Some("Bob".into()),
                subscription: "both".into(),
                ask: None,
            },
            RosterSpec {
                jid: "carol@example.com".into(),
                name: Some("Carol".into()),
                subscription: "to".into(),
                ask: None,
            },
        ],
        ..Default::default()
    };
    let (t2, srv2) = spawn_strict_prosody_server(state2);
    let bus2 = EventBus::new();
    let mut sess2 = AccountSession::new(
        AccountConfig::new(alice_jid, Some("pw".into())),
        store.clone(),
        bus2,
    );
    sess2.initialize().await.unwrap();
    sess2.connect_and_bootstrap(Box::new(t2)).await.unwrap();
    assert!(
        sess2.is_resumed(),
        "reconnect must have resumed XEP-0198 stream"
    );
    sess2.flush_background_bootstrap().await.unwrap();
    srv2.settle().await;

    let probes = srv2.c2s_presence_probes();
    assert!(
        probes.is_empty(),
        "RFC 6121 §4.3.1 forbids clients from sending <presence type='probe'/> over c2s; observed {} probe(s): {probes:?}",
        probes.len()
    );
}

// ============================================================================
// Test 8: disco#info unknown node -> item-not-found, valid own caps node ->
//         result echoing node, plus XEP-0199 ping & XEP-0202 entity time responders
// ============================================================================

#[tokio::test]
async fn disco_info_unknown_node_returns_item_not_found_and_ping_and_entity_time_responders() {
    let alice_jid = "alice@example.com";
    let bob_full = "bob@example.com/phone";
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) =
        connect_strict_account(alice_jid, store, MockServerState::default()).await;

    // Discover the exact XEP-0115 caps `node#ver` advertised by our client's initial presence.
    let caps_el = server
        .stanzas()
        .into_iter()
        .find_map(|el| {
            if el.name() == "presence" && el.attr("to").is_none() {
                el.get_child("c", ns::CAPS).cloned()
            } else {
                None
            }
        })
        .expect("initial presence must advertise XEP-0115 <c xmlns='http://jabber.org/protocol/caps'/>");
    let valid_caps_node = format!(
        "{}#{}",
        caps_el.attr("node").expect("caps missing node"),
        caps_el.attr("ver").expect("caps missing ver")
    );

    server.clear_stanzas();

    // (a) Incoming `disco#info` with unknown node MUST return `<iq type="error"><error type="cancel"><item-not-found .../></error></iq>`.
    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='get' from='{bob_full}' to='{alice_jid}/test-res' id='disco-unk-1'>\
           <query xmlns='{}' node='https://example.com#unknown'/>\
         </iq>",
        ns::DISCO_INFO
    ));
    rt.pump_account(alice_jid).await.unwrap();
    let unk_reply = server
        .wait_for_stanza(|el| el.name() == "iq" && el.attr("id") == Some("disco-unk-1"), 1_000)
        .await
        .expect("client must reply to unknown disco#info node query");
    assert_eq!(
        unk_reply.attr("type"),
        Some("error"),
        "unknown disco#info node MUST return type='error' (not full DiscoInfo result): {unk_reply:?}"
    );
    let err_info = parse_stanza_error(&unk_reply).expect("error IQ must carry <error>");
    assert_eq!(err_info.error_type, "cancel");
    assert_eq!(
        err_info.condition, "item-not-found",
        "unknown disco#info node MUST return <item-not-found/>, got {err_info:?}"
    );

    // (b) Incoming `disco#info` with valid own caps node returns `type="result"` echoing `node`.
    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='get' from='{bob_full}' to='{alice_jid}/test-res' id='disco-ok-1'>\
           <query xmlns='{}' node='{valid_caps_node}'/>\
         </iq>",
        ns::DISCO_INFO
    ));
    rt.pump_account(alice_jid).await.unwrap();
    let ok_reply = server
        .wait_for_stanza(|el| el.name() == "iq" && el.attr("id") == Some("disco-ok-1"), 1_000)
        .await
        .expect("client must reply to valid caps disco#info query");
    assert_eq!(ok_reply.attr("type"), Some("result"));
    let ok_query = ok_reply
        .get_child("query", ns::DISCO_INFO)
        .expect("result missing <query>");
    assert_eq!(
        ok_query.attr("node"),
        Some(valid_caps_node.as_str()),
        "valid caps disco#info result must echo requested node"
    );

    // (c) Incoming XEP-0199 `<ping/>` -> `<iq type="result"/>` AND incoming XEP-0202 `<time/>` -> `<tzo>` + `<utc>`.
    // Queue both back-to-back because XmppClient auto-answers `<ping/>` internally before yielding the next event.
    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='get' from='example.com' to='{alice_jid}/test-res' id='ping-in-1'>\
           <ping xmlns='{}'/>\
         </iq>",
        ns::PING
    ));
    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='get' from='{bob_full}' to='{alice_jid}/test-res' id='time-in-1'>\
           <time xmlns='{}'/>\
         </iq>",
        ns::TIME
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let pong = server
        .wait_for_stanza(|el| el.name() == "iq" && el.attr("id") == Some("ping-in-1"), 1_000)
        .await
        .expect("client must respond to incoming XEP-0199 <ping/>");
    assert_eq!(pong.attr("type"), Some("result"));
    assert_eq!(pong.attr("to"), Some("example.com"));

    let time_reply = server
        .wait_for_stanza(|el| el.name() == "iq" && el.attr("id") == Some("time-in-1"), 1_000)
        .await
        .expect("client must respond to incoming XEP-0202 <time/>");
    assert_eq!(
        time_reply.attr("type"),
        Some("result"),
        "incoming XEP-0202 <time/> MUST receive <iq type='result'> with <tzo> and <utc>, got {time_reply:?}"
    );
    let et = parse_entity_time(&time_reply).expect("XEP-0202 reply must contain <tzo> and <utc>");
    assert!(!et.tzo.is_empty(), "XEP-0202 <tzo> must be non-empty");
    assert!(
        chrono::DateTime::parse_from_rfc3339(&et.utc).is_ok(),
        "XEP-0202 <utc> must be valid RFC 3339 timestamp, got '{}'",
        et.utc
    );
}

// ============================================================================
// Test 9: XEP-0402 Bookmarks 2 publish-options include
//         `pubsub#send_last_published_item=never`
// ============================================================================

#[tokio::test]
async fn bookmarks2_publish_options_include_send_last_published_item_never() {
    let alice_jid = "alice@example.com";
    let room_jid = "ballpark@conf.example.com";
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) =
        connect_strict_account(alice_jid, store, MockServerState::default()).await;

    let assert_bookmark_publish_options = |stanzas: &[Element], label: &str| {
        let pub_iq = stanzas
            .iter()
            .rev()
            .find(|el| {
                el.name() == "iq"
                    && el.attr("type") == Some("set")
                    && el
                        .get_child("pubsub", ns::PUBSUB)
                        .and_then(|p| p.get_child("publish", ns::PUBSUB))
                        .and_then(|p| p.attr("node"))
                        == Some(ns::BOOKMARKS)
            })
            .unwrap_or_else(|| panic!("{label}: expected PEP publish IQ on urn:xmpp:bookmarks:1"));
        let opts_form = pub_iq
            .get_child("pubsub", ns::PUBSUB)
            .and_then(|p| p.get_child("publish-options", ns::PUBSUB))
            .and_then(|po| po.get_child("x", ns::DATA_FORMS))
            .and_then(DataForm::from_element)
            .unwrap_or_else(|| panic!("{label}: missing <publish-options> data form"));
        assert_eq!(
            opts_form.get_value("FORM_TYPE"),
            Some(ns::PUBSUB_PUBLISH_OPTIONS),
            "{label}: wrong FORM_TYPE"
        );
        assert_eq!(
            opts_form.get_value("pubsub#persist_items"),
            Some("true"),
            "{label}: missing pubsub#persist_items=true"
        );
        assert_eq!(
            opts_form.get_value("pubsub#access_model"),
            Some("whitelist"),
            "{label}: missing pubsub#access_model=whitelist"
        );
        assert_eq!(
            opts_form.get_value("pubsub#max_items"),
            Some("max"),
            "{label}: missing pubsub#max_items=max"
        );
        assert_eq!(
            opts_form.get_value("pubsub#send_last_published_item"),
            Some("never"),
            "{label}: XEP-0402 §3.2 requires pubsub#send_last_published_item=never"
        );
    };

    // 1. SaveBookmark
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::SaveBookmark {
            account_jid: alice_jid.into(),
            bookmark: MucBookmarkRecord {
                room_jid: room_jid.into(),
                name: Some("Ballpark".into()),
                nick: Some("alice".into()),
                autojoin: true,
                password: None,
                notify_level: Some("mentions".into()),
            },
        })
        .await
        .unwrap();
    server.settle().await;
    assert_bookmark_publish_options(&server.stanzas(), "SaveBookmark");

    // 2. UpdateConversationPrefs (notifyLevel) re-publishing bookmark
    server.clear_stanzas();
    let _ = rt
        .dispatch(CoreCommand::UpdateConversationPrefs {
            account_jid: alice_jid.into(),
            conversation_jid: room_jid.into(),
            pinned: None,
            muted: None,
            archived: None,
            notify_level: Some("all".into()),
            room_require_openpgp: None,
            is_groupchat: Some(true),
        })
        .await
        .unwrap();
    server.settle().await;
    assert_bookmark_publish_options(&server.stanzas(), "UpdateConversationPrefs(notifyLevel)");
}

// ============================================================================
// Test 10: XEP-0184 delivery receipt MUST NOT be sent for Carbons `<received>`
//          or as a bare non-MUC receipt for MUC whispers
// ============================================================================

#[tokio::test]
async fn xep0184_delivery_receipt_not_sent_for_carbons_received_or_bare_muc_whispers() {
    let alice_jid = "alice@example.com";
    let bob_full = "bob@example.com/phone";
    let room_jid = "dugout@conf.example.com";

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) =
        connect_strict_account(alice_jid, store, MockServerState::default()).await;

    // Join MUC room so incoming MUC whispers from `room/bob` are recognized as whispers.
    let _ = rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: alice_jid.into(),
            room_jid: room_jid.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    server.settle().await;
    let _ = rt.pump_account(alice_jid).await;
    server.clear_stanzas();

    // 1. Incoming XEP-0280 Carbon `<received>` carrying `<request xmlns="urn:xmpp:receipts"/>`
    //    MUST NOT trigger an auto-sent XEP-0184 receipt!
    server.send_raw(&format!(
        "<message xmlns='jabber:client' from='{alice_jid}' to='{alice_jid}/test-res'>\
           <received xmlns='{}'>\
             <forwarded xmlns='{}'>\
               <message xmlns='jabber:client' type='chat' id='carb-rcpt-1' from='{bob_full}' to='{alice_jid}/other-dev'>\
                 <body>Carbon received body</body>\
                 <request xmlns='{}'/>\
               </message>\
             </forwarded>\
           </received>\
         </message>",
        ns::CARBONS,
        ns::FORWARD,
        ns::RECEIPTS
    ));
    rt.pump_account(alice_jid).await.unwrap();
    server.settle().await;

    let carbon_receipts: Vec<Element> = server
        .stanzas()
        .into_iter()
        .filter(|el| {
            el.name() == "message"
                && el
                    .get_child("received", ns::RECEIPTS)
                    .is_some_and(|r| r.attr("id") == Some("carb-rcpt-1"))
        })
        .collect();
    assert!(
        carbon_receipts.is_empty(),
        "incoming Carbon <received> copy MUST NOT trigger an auto-sent XEP-0184 delivery receipt; sent {carbon_receipts:?}"
    );

    // 2. Incoming MUC whisper carrying `<request xmlns="urn:xmpp:receipts"/>` MUST NOT send a bare
    //    non-MUC receipt lacking `<x xmlns="http://jabber.org/protocol/muc#user"/>` and `<no-store/>`.
    server.clear_stanzas();
    server.send_raw(&format!(
        "<message xmlns='jabber:client' type='chat' id='whisper-rcpt-1' from='{room_jid}/bob' to='{alice_jid}/test-res'>\
           <body>Secret pitch sign</body>\
           <x xmlns='{}'/>\
           <request xmlns='{}'/>\
         </message>",
        ns::MUC_USER,
        ns::RECEIPTS
    ));
    rt.pump_account(alice_jid).await.unwrap();
    server.settle().await;

    for el in server.stanzas() {
        if el.name() == "message"
            && el
                .get_child("received", ns::RECEIPTS)
                .is_some_and(|r| r.attr("id") == Some("whisper-rcpt-1"))
        {
            assert!(
                el.get_child("x", ns::MUC_USER).is_some()
                    && el.get_child("no-store", ns::HINTS).is_some(),
                "receipt sent in reply to a MUC whisper MUST include <x xmlns='http://jabber.org/protocol/muc#user'/> and <no-store xmlns='urn:xmpp:hints'/>; got {el:?}"
            );
        }
    }

    // 3. Control: direct live 1:1 incoming message with `<request/>` DOES auto-send a valid receipt.
    server.clear_stanzas();
    server.send_raw(&format!(
        "<message xmlns='jabber:client' type='chat' id='direct-rcpt-1' from='{bob_full}' to='{alice_jid}/test-res'>\
           <body>Direct live message</body>\
           <request xmlns='{}'/>\
         </message>",
        ns::RECEIPTS
    ));
    rt.pump_account(alice_jid).await.unwrap();
    let direct_ack = server
        .wait_for_stanza(
            |el| {
                el.name() == "message"
                    && el
                        .get_child("received", ns::RECEIPTS)
                        .is_some_and(|r| r.attr("id") == Some("direct-rcpt-1"))
            },
            1_000,
        )
        .await;
    assert!(
        direct_ack.is_some(),
        "direct live 1:1 message with <request/> must still send XEP-0184 <received/>"
    );
}

// ============================================================================
// Test 11: ChangePassword (XEP-0077), MAM Archiving Preferences, and
//          Server-Side MAM Fulltext Search (XEP-0431)
// ============================================================================

#[tokio::test]
async fn change_password_and_mam_archiving_preferences_and_server_mam_fulltext_search() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";

    let state = MockServerState {
        password: "old-pw".into(),
        server_features: vec![
            ns::MAM.to_owned(),
            ns::CARBONS.to_owned(),
            ns::FULLTEXT.to_owned(),
        ],
        mam_prefs: MamPrefs {
            default_policy: "roster".into(),
            always: vec![bob_jid.into()],
            never: vec!["spam@example.com".into()],
        },
        change_password_error: Some(("cancel".into(), "forbidden".into())),
        ..Default::default()
    };

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _events, server) = connect_strict_account(alice_jid, store, state).await;

    // (a1) ChangePassword returning `<forbidden/>` MUST fail and preserve old password.
    let err = rt
        .dispatch(CoreCommand::ChangePassword {
            account_jid: alice_jid.into(),
            new_password: "rejected-pw".into(),
        })
        .await
        .expect_err("ChangePassword receiving <forbidden/> must return Err");
    assert!(
        matches!(err, CoreError::Xmpp(_)),
        "expected XMPP stanza error, got {err:?}"
    );
    assert_eq!(
        rt.account(alice_jid).unwrap().config().password.as_deref(),
        Some("old-pw"),
        "failed ChangePassword MUST preserve old password"
    );

    // (a2) ChangePassword succeeding sends valid XEP-0077 IQ and updates reconnect password.
    server.with_state(|st| st.change_password_error = None);
    server.clear_stanzas();
    let ok = rt
        .dispatch(CoreCommand::ChangePassword {
            account_jid: alice_jid.into(),
            new_password: "new-super-pw".into(),
        })
        .await
        .unwrap();
    assert_eq!(ok["ok"], serde_json::json!(true));
    server.settle().await;

    let reg_iq = server
        .stanzas()
        .into_iter()
        .find(|el| el.name() == "iq" && el.get_child("query", ns::REGISTER).is_some())
        .expect("ChangePassword must send XEP-0077 register IQ");
    assert_eq!(reg_iq.attr("type"), Some("set"));
    assert_eq!(reg_iq.attr("to"), Some("example.com"));
    let reg_q = reg_iq.get_child("query", ns::REGISTER).unwrap();
    assert_eq!(
        reg_q
            .get_child("username", ns::REGISTER)
            .map(|e| e.text())
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        reg_q
            .get_child("password", ns::REGISTER)
            .map(|e| e.text())
            .as_deref(),
        Some("new-super-pw")
    );
    assert_eq!(
        rt.account(alice_jid).unwrap().config().password.as_deref(),
        Some("new-super-pw")
    );

    // (b) GetArchivingPreferences & SetArchivingPreferences round-trip.
    let initial_prefs = rt
        .dispatch(CoreCommand::GetArchivingPreferences {
            account_jid: alice_jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(initial_prefs["defaultPolicy"].as_str(), Some("roster"));
    assert_eq!(initial_prefs["always"], serde_json::json!([bob_jid]));
    assert_eq!(
        initial_prefs["never"],
        serde_json::json!(["spam@example.com"])
    );

    let set_always = rt
        .dispatch(CoreCommand::SetArchivingPreferences {
            account_jid: alice_jid.into(),
            default_policy: "always".into(),
            always: vec!["carol@example.com".into()],
            never: vec!["bot@example.com".into()],
        })
        .await
        .unwrap();
    assert_eq!(set_always["defaultPolicy"].as_str(), Some("always"));
    assert_eq!(
        set_always["always"],
        serde_json::json!(["carol@example.com"])
    );
    assert_eq!(set_always["never"], serde_json::json!(["bot@example.com"]));

    let set_never = rt
        .dispatch(CoreCommand::SetArchivingPreferences {
            account_jid: alice_jid.into(),
            default_policy: "never".into(),
            always: vec![],
            never: vec![],
        })
        .await
        .unwrap();
    assert_eq!(set_never["defaultPolicy"].as_str(), Some("never"));

    let invalid_policy = rt
        .dispatch(CoreCommand::SetArchivingPreferences {
            account_jid: alice_jid.into(),
            default_policy: "sometimes".into(),
            always: vec![],
            never: vec![],
        })
        .await;
    assert!(matches!(invalid_policy, Err(CoreError::InvalidArgument(_))));

    // (c) Server-side MAM fulltext search (XEP-0431) when server advertises `urn:xmpp:fulltext:0`.
    // Seed a remote-only archive message AFTER bootstrap so it is NOT in local SQLite/InMemory store.
    server.with_state(|st| {
        st.mam_archive.insert(
            alice_jid.into(),
            vec![MamEntrySpec {
                archive_id: "ft-arch-1".into(),
                delay_stamp: "2026-06-02T10:00:00Z".into(),
                inner_message: parse_xml(&format!(
                    "<message xmlns='jabber:client' type='chat' id='ft-msg-1' from='{bob_jid}/res' to='{alice_jid}'>\
                       <body>Walk-off grand slam in the ninth inning</body>\
                     </message>"
                ))
                .unwrap(),
            }],
        );
    });
    server.clear_stanzas();

    let search_hits = rt
        .dispatch(CoreCommand::SearchMessages {
            account_jid: alice_jid.into(),
            query: "grand slam".into(),
            conversation_jid: Some(bob_jid.into()),
            limit: 20,
        })
        .await
        .unwrap();
    server.settle().await;

    let sent_fulltext_mam = server.stanzas().iter().any(|el| {
        if el.name() != "iq" || el.attr("type") != Some("set") {
            return false;
        }
        let Some(form) = el
            .get_child("query", ns::MAM)
            .and_then(|q| q.get_child("x", ns::DATA_FORMS))
            .and_then(DataForm::from_element)
        else {
            return false;
        };
        form.get_value(ns::MAM_FULLTEXT_FIELD) == Some("grand slam")
            || form.get_value("fulltext") == Some("grand slam")
    });
    assert!(
        sent_fulltext_mam,
        "when server advertises urn:xmpp:fulltext:0, SearchMessages must issue an XEP-0431 MAM fulltext query"
    );
    let hits_arr = search_hits
        .as_array()
        .expect("SearchMessages must return a JSON array");
    assert!(
        hits_arr
            .iter()
            .any(|m| m["body"].as_str().is_some_and(|b| b.contains("grand slam"))),
        "server-side XEP-0431 MAM fulltext search must return matching archive hit; got {search_hits}"
    );

    // Verify reconnect actually authenticates using the new password updated by ChangePassword!
    rt.account_mut(alice_jid)
        .unwrap()
        .disconnect()
        .await
        .unwrap();
    server.close();

    let reconnect_state = MockServerState {
        password: "new-super-pw".into(),
        ..Default::default()
    };
    let (t2, _srv2) = spawn_strict_prosody_server(reconnect_state);
    rt.account_mut(alice_jid)
        .unwrap()
        .connect_with_transport(Box::new(t2))
        .await
        .expect("reconnecting after ChangePassword must authenticate with the updated password");
}

// ============================================================================
// Test 12: Roster ghost cleanup & MUC subscribe ignore, XEP-0191 blocking push,
//          self-notes dedup, and Poll guards + `<poll-results/>` IQ responder
// ============================================================================

#[tokio::test]
async fn roster_ghost_cleanup_blocking_push_and_self_notes_dedup_and_poll_guards() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let room_jid = "diamond@conf.example.com";

    let state = MockServerState {
        roster: vec![
            RosterSpec {
                jid: "ghost1@example.com".into(),
                name: None,
                subscription: "none".into(),
                ask: None,
            },
            RosterSpec {
                jid: "ghost2@example.com".into(),
                name: None,
                subscription: "none".into(),
                ask: Some("subscribe".into()),
            },
            RosterSpec {
                jid: "friend-both@example.com".into(),
                name: Some("Both".into()),
                subscription: "both".into(),
                ask: None,
            },
            RosterSpec {
                jid: "friend-to@example.com".into(),
                name: Some("To".into()),
                subscription: "to".into(),
                ask: None,
            },
            RosterSpec {
                jid: "friend-from@example.com".into(),
                name: Some("From".into()),
                subscription: "from".into(),
                ask: None,
            },
        ],
        ..Default::default()
    };

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, mut events, server) =
        connect_strict_account(alice_jid, store.clone(), state).await;

    // Join known MUC room `diamond@conf.example.com`.
    let _ = rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: alice_jid.into(),
            room_jid: room_jid.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    server.settle().await;
    let _ = rt.pump_account(alice_jid).await;
    while events.try_recv().is_ok() {}

    // ---- (a1) Subscription request from a known MUC room MUST be ignored ----
    server.send_raw(&format!(
        "<presence xmlns='jabber:client' type='subscribe' from='{room_jid}' to='{alice_jid}'/>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let mut saw_muc_sub_event = false;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::SubscriptionRequested { from, .. } = ev {
            if from == room_jid {
                saw_muc_sub_event = true;
            }
        }
    }
    let snap = rt.snapshot(Some(alice_jid), 10).await.unwrap();
    assert!(
        !saw_muc_sub_event
            && !snap.accounts[0]
                .pending_subscriptions
                .iter()
                .any(|j| j == room_jid),
        "presence subscribe request from a known MUC room MUST be ignored"
    );

    // ---- (a2) RejectSubscription / incoming `unsubscribed` removes `subscription="none"` ghosts
    //           WITHOUT removing active `both`/`to`/`from` contacts ----
    let _ = rt
        .dispatch(CoreCommand::RespondSubscription {
            account_jid: alice_jid.into(),
            jid: "ghost1@example.com".into(),
            approve: false,
        })
        .await
        .unwrap();
    server.send_raw(&format!(
        "<presence xmlns='jabber:client' type='unsubscribed' from='ghost2@example.com' to='{alice_jid}'/>"
    ));
    rt.pump_account(alice_jid).await.unwrap();
    server.send_raw(&format!(
        "<presence xmlns='jabber:client' type='unsubscribed' from='friend-from@example.com' to='{alice_jid}'/>"
    ));
    rt.pump_account(alice_jid).await.unwrap();
    server.settle().await;

    let roster_after: Vec<RosterEntry> = store.list_roster().await.unwrap();
    let roster_jids: BTreeSet<String> = roster_after.iter().map(|r| r.jid.clone()).collect();
    assert!(
        !roster_jids.contains("ghost1@example.com"),
        "RejectSubscription (approve=false) must remove subscription='none' ghost contact ghost1@example.com; roster={roster_jids:?}"
    );
    assert!(
        !roster_jids.contains("ghost2@example.com"),
        "incoming <presence type='unsubscribed'/> must remove subscription='none' ghost contact ghost2@example.com; roster={roster_jids:?}"
    );
    assert!(
        roster_jids.contains("friend-both@example.com")
            && roster_jids.contains("friend-to@example.com")
            && roster_jids.contains("friend-from@example.com"),
        "active both/to/from contacts MUST NOT be removed during ghost cleanup; roster={roster_jids:?}"
    );
    assert_eq!(
        roster_after
            .iter()
            .find(|r| r.jid == "friend-both@example.com")
            .map(|r| r.subscription),
        Some(RosterSubscription::Both)
    );

    // ---- (b) Incoming XEP-0191 `<block>` / `<unblock>` / empty `<unblock/>` push ----
    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='set' from='{alice_jid}' to='{alice_jid}/test-res' id='blk-push-1'>\
           <block xmlns='{}'>\
             <item jid='spam1@example.com'/>\
             <item jid='spam2@example.com'/>\
           </block>\
         </iq>",
        ns::BLOCKING
    ));
    for _ in 0..8 {
        match rt.pump_account(alice_jid).await.unwrap() {
            Some(yakyu_xmpp::client::XmppEvent::BlockingPush { .. }) => break,
            Some(_) => continue,
            None => break,
        }
    }
    assert_eq!(
        store.list_blocked_jids().await.unwrap(),
        vec![
            "spam1@example.com".to_string(),
            "spam2@example.com".to_string()
        ]
    );

    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='set' from='{alice_jid}' to='{alice_jid}/test-res' id='unblk-push-1'>\
           <unblock xmlns='{}'>\
             <item jid='spam1@example.com'/>\
           </unblock>\
         </iq>",
        ns::BLOCKING
    ));
    for _ in 0..8 {
        match rt.pump_account(alice_jid).await.unwrap() {
            Some(yakyu_xmpp::client::XmppEvent::BlockingPush { .. }) => break,
            Some(_) => continue,
            None => break,
        }
    }
    assert_eq!(
        store.list_blocked_jids().await.unwrap(),
        vec!["spam2@example.com".to_string()]
    );

    // Empty `<unblock/>` clears ALL blocked JIDs.
    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='set' from='{alice_jid}' to='{alice_jid}/test-res' id='unblk-all-1'>\
           <unblock xmlns='{}'/>\
         </iq>",
        ns::BLOCKING
    ));
    for _ in 0..8 {
        match rt.pump_account(alice_jid).await.unwrap() {
            Some(yakyu_xmpp::client::XmppEvent::BlockingPush { .. }) => break,
            Some(_) => continue,
            None => break,
        }
    }
    assert!(
        store.list_blocked_jids().await.unwrap().is_empty(),
        "empty XEP-0191 <unblock/> push must clear the entire blocklist"
    );

    // ---- (c) Self-notes (messaging own bare JID): live + sent Carbon + MAM coalesce cleanly,
    //          while two distinct sends remain distinct ----
    let note1 = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: alice_jid.into(),
            to: alice_jid.into(),
            body: "Buy baseballs".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .unwrap();
    let note1_id = note1["id"].as_str().unwrap().to_owned();

    // 1) Live self-echo delivery
    server.send_raw(&format!(
        "<message xmlns='jabber:client' type='chat' id='{note1_id}' from='{alice_jid}/test-res' to='{alice_jid}'>\
           <origin-id xmlns='{}' id='{note1_id}'/>\
           <stanza-id xmlns='{}' id='sid-self-1' by='{alice_jid}'/>\
           <body>Buy baseballs</body>\
         </message>",
        ns::SID,
        ns::SID
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // 2) Sent Carbon copy
    server.send_raw(&format!(
        "<message xmlns='jabber:client' from='{alice_jid}' to='{alice_jid}/test-res'>\
           <sent xmlns='{}'>\
             <forwarded xmlns='{}'>\
               <message xmlns='jabber:client' type='chat' id='{note1_id}' from='{alice_jid}/test-res' to='{alice_jid}'>\
                 <origin-id xmlns='{}' id='{note1_id}'/>\
                 <stanza-id xmlns='{}' id='sid-self-1' by='{alice_jid}'/>\
                 <body>Buy baseballs</body>\
               </message>\
             </forwarded>\
           </sent>\
         </message>",
        ns::CARBONS,
        ns::FORWARD,
        ns::SID,
        ns::SID
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // 3) MAM replay copy fetched through real XEP-0313 `FetchMam` query (matching `queryid`)
    server.with_state(|st| {
        st.mam_archive.insert(
            alice_jid.into(),
            vec![MamEntrySpec {
                archive_id: "sid-self-1".into(),
                delay_stamp: "2026-06-01T12:00:00Z".into(),
                inner_message: parse_xml(&format!(
                    "<message xmlns='jabber:client' type='chat' id='{note1_id}' from='{alice_jid}/test-res' to='{alice_jid}'>\
                       <origin-id xmlns='{}' id='{note1_id}'/>\
                       <body>Buy baseballs</body>\
                     </message>",
                    ns::SID
                ))
                .unwrap(),
            }],
        );
    });
    let _ = rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: alice_jid.into(),
            archive_jid: None,
            with: Some(alice_jid.into()),
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(10),
        })
        .await
        .unwrap();

    // Ensure distinct millisecond timestamp so chronological ordering between note1 and note2
    // does not tie-break on random UUIDs on fast CPUs.
    tokio::time::sleep(Duration::from_millis(5)).await;

    // 4) Distinct second self-note send
    let _note2 = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: alice_jid.into(),
            to: alice_jid.into(),
            body: "Buy batting gloves".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .unwrap();

    let self_msgs = store
        .list_messages(&MessagePageQuery {
            conversation_jid: alice_jid.into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(
        self_msgs.len(),
        2,
        "self-notes live + sent Carbon + MAM must coalesce to 1 while distinct 2nd send stays distinct; got {self_msgs:?}"
    );
    assert_eq!(self_msgs[0].stanza_id.as_deref(), Some("sid-self-1"));
    assert_eq!(self_msgs[0].body, "Buy baseballs");
    assert_eq!(self_msgs[1].body, "Buy batting gloves");

    // ---- (d) Poll guards (unknown emoji, expired deadline) + `<poll-results/>` IQ responder ----
    let open_poll = rt
        .dispatch(CoreCommand::SendPoll {
            account_jid: alice_jid.into(),
            to: bob_jid.into(),
            question: "Post-game food?".into(),
            options: vec!["Pizza".into(), "Sushi".into()],
            multiple: false,
            is_groupchat: false,
            description: None,
            deadline: None,
            hide_results: false,
            custom_emojis: vec![],
        })
        .await
        .unwrap();
    let open_poll_id = open_poll["id"].as_str().unwrap().to_owned();

    // Valid vote on option 0 succeeds.
    let _ = rt
        .dispatch(CoreCommand::VotePoll {
            account_jid: alice_jid.into(),
            to: bob_jid.into(),
            poll_id: open_poll_id.clone(),
            option_ids: vec!["0".into()],
            is_groupchat: false,
        })
        .await
        .unwrap();

    // Voting with an unknown emoji MUST be rejected!
    let bad_emoji_vote = rt
        .dispatch(CoreCommand::VotePoll {
            account_jid: alice_jid.into(),
            to: bob_jid.into(),
            poll_id: open_poll_id.clone(),
            option_ids: vec!["🚀".into()],
            is_groupchat: false,
        })
        .await;
    assert!(
        bad_emoji_vote.is_err(),
        "VotePoll with unknown emoji not in poll.options MUST be rejected; got {bad_emoji_vote:?}"
    );

    // Voting on a poll whose deadline has already passed MUST be rejected!
    let expired_poll = rt
        .dispatch(CoreCommand::SendPoll {
            account_jid: alice_jid.into(),
            to: bob_jid.into(),
            question: "Yesterday's lunch?".into(),
            options: vec!["Ramen".into(), "Curry".into()],
            multiple: false,
            is_groupchat: false,
            description: None,
            deadline: Some("2020-01-01T00:00:00Z".into()),
            hide_results: false,
            custom_emojis: vec![],
        })
        .await
        .unwrap();
    let expired_poll_id = expired_poll["id"].as_str().unwrap().to_owned();

    let late_vote = rt
        .dispatch(CoreCommand::VotePoll {
            account_jid: alice_jid.into(),
            to: bob_jid.into(),
            poll_id: expired_poll_id,
            option_ids: vec!["0".into()],
            is_groupchat: false,
        })
        .await;
    assert!(
        late_vote.is_err(),
        "VotePoll after poll deadline MUST be rejected; got {late_vote:?}"
    );

    // Incoming `<iq type="get"><poll-results xmlns="urn:fluux:poll:0" .../></iq>` MUST be answered cleanly.
    server.clear_stanzas();
    server.send_raw(&format!(
        "<iq xmlns='jabber:client' type='get' from='{bob_jid}/phone' to='{alice_jid}/test-res' id='poll-q-1'>\
           <poll-results xmlns='{}' message-id='{open_poll_id}' room='{bob_jid}'/>\
         </iq>",
        ns::FLUUX_POLL
    ));
    for _ in 0..8 {
        match rt.pump_account(alice_jid).await.unwrap() {
            Some(yakyu_xmpp::client::XmppEvent::Iq { .. }) => break,
            Some(_) => continue,
            None => break,
        }
    }

    let poll_reply = server
        .wait_for_stanza(|el| el.name() == "iq" && el.attr("id") == Some("poll-q-1"), 1_000)
        .await
        .expect("client must respond to incoming <poll-results/> IQ query");
    assert_eq!(
        poll_reply.attr("type"),
        Some("result"),
        "incoming <poll-results/> IQ for known poll MUST return type='result'; got {poll_reply:?}"
    );
    let pr = poll_reply
        .get_child("poll-results", ns::FLUUX_POLL)
        .expect("poll-results reply missing <poll-results xmlns='urn:fluux:poll:0'>");
    assert_eq!(pr.attr("message-id"), Some(open_poll_id.as_str()));
    assert_eq!(pr.attr("closed"), Some("false"));
    let tallies: Vec<&Element> = pr
        .children()
        .filter(|c| c.is("tally", ns::FLUUX_POLL))
        .collect();
    assert_eq!(
        tallies.len(),
        2,
        "poll-results reply must contain a <tally> entry per poll option: {pr:?}"
    );
    assert!(
        tallies
            .iter()
            .any(|t| t.attr("label") == Some("Pizza") && t.attr("count") == Some("1")),
        "poll-results tally must reflect Alice's vote for Pizza: {pr:?}"
    );
}

// ============================================================================
// Test 13: XEP-0313 §3 Prosody-model bare-JID disco#info + legacy cache upgrade
//          + CoreEvent::ServerCapabilitiesUpdated + FetchMam receivedCount
// ============================================================================

#[tokio::test]
async fn prosody_model_bare_jid_disco_discovers_mam_and_fetch_mam_reports_received_count() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";

    // Seed a legacy ServerCapsCache (no `accountDiscoProbed` field) with domain-only features
    // (missing `urn:xmpp:mam:2`), simulating an upgrade from v0.19.1-yakyu.2 on Prosody.
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let legacy_cache_json = serde_json::json!({
        "serverFeatures": [ns::CARBONS, ns::BLOCKING],
        "cachedAtMs": chrono::Utc::now().timestamp_millis(),
    });
    store
        .put_kv(
            "xmpp-sync",
            "server-caps-cache",
            &serde_json::to_vec(&legacy_cache_json).unwrap(),
        )
        .await
        .unwrap();

    // Strict Prosody model: domain `example.com` does NOT advertise `urn:xmpp:mam:2`,
    // whereas the user's bare JID `alice@example.com` DOES advertise `urn:xmpp:mam:2` + `urn:xmpp:fulltext:0`.
    let mut entity_disco_features = BTreeMap::new();
    entity_disco_features.insert(
        alice_jid.to_owned(),
        vec![
            ns::MAM.to_owned(),
            ns::FULLTEXT.to_owned(),
            "urn:xmpp:push:0".to_owned(),
        ],
    );
    let state = MockServerState {
        server_features: vec![ns::CARBONS.to_owned(), ns::BLOCKING.to_owned()],
        entity_disco_features,
        ..Default::default()
    };

    let (mut rt, mut events, server) = connect_strict_account(alice_jid, store.clone(), state).await;

    // Legacy cache without `accountDiscoProbed: true` MUST be invalidated and re-probed on bare JID.
    let sent_bare_jid_disco = server.stanzas().iter().any(|el| {
        el.name() == "iq"
            && el.attr("type") == Some("get")
            && el.attr("to") == Some(alice_jid)
            && el.get_child("query", ns::DISCO_INFO).is_some()
    });
    assert!(
        sent_bare_jid_disco,
        "discover_server_capabilities MUST query disco#info on the account bare JID per XEP-0313 §3"
    );

    // CoreEvent::ServerCapabilitiesUpdated MUST be emitted with the merged bare-JID + domain features.
    let mut saw_caps_event = false;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::ServerCapabilitiesUpdated {
            account_jid,
            server_features,
            ..
        } = ev
        {
            if account_jid == alice_jid {
                assert!(
                    server_features.iter().any(|f| f == ns::MAM),
                    "ServerCapabilitiesUpdated must include urn:xmpp:mam:2 from bare-JID disco: {server_features:?}"
                );
                assert!(
                    server_features.iter().any(|f| f == ns::FULLTEXT),
                    "ServerCapabilitiesUpdated must include urn:xmpp:fulltext:0 from bare-JID disco: {server_features:?}"
                );
                assert!(
                    server_features.iter().any(|f| f == ns::CARBONS),
                    "ServerCapabilitiesUpdated must retain domain features like carbons: {server_features:?}"
                );
                saw_caps_event = true;
            }
        }
    }
    assert!(
        saw_caps_event,
        "discover_server_capabilities MUST emit CoreEvent::ServerCapabilitiesUpdated"
    );

    let snap = rt.snapshot(Some(alice_jid), 20).await.unwrap();
    let acc_snap = snap
        .accounts
        .iter()
        .find(|a| a.account_jid == alice_jid)
        .unwrap();
    assert!(
        acc_snap.server_features.iter().any(|f| f == ns::MAM),
        "AccountSnapshot.server_features must include urn:xmpp:mam:2 on Prosody: {:?}",
        acc_snap.server_features
    );

    // Verify persisted cache now carries `accountDiscoProbed: true`.
    let updated_cache_bytes = store
        .get_kv("xmpp-sync", "server-caps-cache")
        .await
        .unwrap()
        .expect("updated server-caps-cache must be persisted");
    let updated_cache: serde_json::Value = serde_json::from_slice(&updated_cache_bytes).unwrap();
    assert_eq!(updated_cache["accountDiscoProbed"], serde_json::json!(true));

    // Verify CoreCommand::FetchMam returns `receivedCount: 0` on a signal-only MAM page
    // (chat marker + receipt, 0 displayable messages) and `receivedCount: 1` when a real
    // message is stored, enabling backward signal-only page walking in CoreBridge.
    server.with_state(|st| {
        st.mam_archive.insert(
            alice_jid.into(),
            vec![
                MamEntrySpec {
                    archive_id: "sig-only-1".into(),
                    delay_stamp: "2026-06-03T10:00:00Z".into(),
                    inner_message: parse_xml(&format!(
                        "<message xmlns='jabber:client' type='chat' id='mk-1' from='{bob_jid}/phone' to='{alice_jid}'>\
                           <displayed xmlns='urn:xmpp:chat-markers:0' id='old-msg-1'/>\
                         </message>"
                    ))
                    .unwrap(),
                },
                MamEntrySpec {
                    archive_id: "sig-only-2".into(),
                    delay_stamp: "2026-06-03T10:01:00Z".into(),
                    inner_message: parse_xml(&format!(
                        "<message xmlns='jabber:client' type='chat' id='rcpt-1' from='{bob_jid}/phone' to='{alice_jid}'>\
                           <received xmlns='urn:xmpp:receipts' id='old-msg-1'/>\
                         </message>"
                    ))
                    .unwrap(),
                },
            ],
        );
    });
    let sig_fin = rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: alice_jid.into(),
            archive_jid: None,
            with: Some(bob_jid.into()),
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(50),
        })
        .await
        .unwrap();
    assert_eq!(
        sig_fin["receivedCount"].as_u64(),
        Some(0),
        "signal-only MAM page must report receivedCount=0, got {sig_fin}"
    );

    server.with_state(|st| {
        st.mam_archive.insert(
            alice_jid.into(),
            vec![MamEntrySpec {
                archive_id: "real-msg-1".into(),
                delay_stamp: "2026-06-03T10:02:00Z".into(),
                inner_message: parse_xml(&format!(
                    "<message xmlns='jabber:client' type='chat' id='chat-msg-1' from='{bob_jid}/phone' to='{alice_jid}'>\
                       <body>Hello from Prosody bare-JID MAM!</body>\
                     </message>"
                ))
                .unwrap(),
            }],
        );
    });
    let msg_fin = rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: alice_jid.into(),
            archive_jid: None,
            with: Some(bob_jid.into()),
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(50),
        })
        .await
        .unwrap();
    assert_eq!(
        msg_fin["receivedCount"].as_u64(),
        Some(1),
        "displayable MAM page must report receivedCount=1, got {msg_fin}"
    );
}

#[tokio::test]
async fn mediated_muc_invite_with_fallback_body_does_not_create_direct_chat_live_or_mam() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let qc_room = "quickchat-a1b2c3d4e5f6@muc.example.com";
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, mut rx, server) = connect_strict_account(
        alice_jid,
        store.clone(),
        MockServerState {
            auto_ack_muc_joins: false,
            ..MockServerState::default()
        },
    )
    .await;
    while rx.try_recv().is_ok() {}

    // 1. Live Prosody-style mediated MUC invitation with legacy fallback <body> and <quickchat/>.
    let invite_xml = format!(
        "<message xmlns='jabber:client' from='{qc_room}' to='{alice_jid}/test-res' id='inv-live-1'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <invite from='{bob_jid}/phone'>\
               <reason>Join quick chat: Sprint</reason>\
               <quickchat xmlns='urn:xmpp:fluux:0'/>\
             </invite>\
           </x>\
           <body>{qc_room}/bob invited you to the room {qc_room} (Join quick chat: Sprint)</body>\
         </message>"
    );
    server.send_raw(&invite_xml);
    rt.pump_account(alice_jid).await.unwrap();

    let mut saw_invite = None;
    while let Ok(ev) = rx.try_recv() {
        if let CoreEvent::MucInvitationReceived { invitation, .. } = ev {
            saw_invite = Some(invitation);
        }
    }
    let inv = saw_invite.expect("live mediated Quick Chat invite MUST emit MucInvitationReceived");
    assert_eq!(inv.room_jid, qc_room);
    assert_eq!(inv.from, bob_jid);
    assert!(inv.is_quick_chat, "Quick Chat invite MUST set is_quick_chat=true");

    // Must NOT leak a 1:1 conversation or store Prosody's fallback <body>!
    assert!(
        store.get_conversation(qc_room).await.unwrap().is_none(),
        "mediated MUC invite MUST NOT create a 1:1 chat conversation for the room JID"
    );
    assert!(
        store
            .list_messages(&MessagePageQuery {
                conversation_jid: qc_room.into(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 20,
            })
            .await
            .unwrap()
            .is_empty(),
        "mediated MUC invite MUST NOT store legacy fallback <body> as a chat message"
    );

    // 2. MAM replay of the same archived mediated MUC invitation MUST also be ignored.
    server.with_state(|st| {
        st.mam_archive.insert(
            alice_jid.into(),
            vec![MamEntrySpec {
                archive_id: "mam-inv-1".into(),
                delay_stamp: "2026-06-03T11:00:00Z".into(),
                inner_message: parse_xml(&invite_xml).unwrap(),
            }],
        );
    });
    let mam_res = rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: alice_jid.into(),
            archive_jid: None,
            with: None,
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(20),
        })
        .await
        .unwrap();
    assert_eq!(mam_res["receivedCount"].as_u64(), Some(0));
    assert!(
        store.get_conversation(qc_room).await.unwrap().is_none(),
        "MAM replay of mediated MUC invite MUST NOT create a 1:1 chat conversation"
    );
}

#[tokio::test]
async fn sibling_device_same_nick_unavailable_without_110_does_not_emit_muc_left() {
    let alice_jid = "alice@example.com";
    let room_jid = "team@muc.example.com";
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, mut rx, server) = connect_strict_account(
        alice_jid,
        store.clone(),
        MockServerState {
            auto_ack_muc_joins: false,
            ..MockServerState::default()
        },
    )
    .await;
    while rx.try_recv().is_ok() {}

    // Join room on desktop (`alice@example.com/test-res`).
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: alice_jid.into(),
        room_jid: room_jid.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    server.send_raw(&format!(
        "<presence xmlns='jabber:client' from='{room_jid}/alice' to='{alice_jid}/test-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item jid='{alice_jid}/test-res' affiliation='owner' role='moderator'/>\
             <status code='110'/>\
           </x>\
         </presence>"
    ));
    rt.pump_account(alice_jid).await.unwrap();
    while rx.try_recv().is_ok() {}

    // 1. Sibling web resource (`alice@example.com/web`) disconnects with the SAME nick (no 110!).
    server.send_raw(&format!(
        "<presence xmlns='jabber:client' type='unavailable' from='{room_jid}/alice' to='{alice_jid}/test-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item jid='{alice_jid}/web' affiliation='owner' role='none'/>\
           </x>\
         </presence>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // 2. Semi-anonymous sibling unavailable (no jid, no 110, no forced-removal status) with SAME nick.
    server.send_raw(&format!(
        "<presence xmlns='jabber:client' type='unavailable' from='{room_jid}/alice' to='{alice_jid}/test-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item affiliation='owner' role='none'/>\
           </x>\
         </presence>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let mut saw_left = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev, CoreEvent::MucLeft { ref room_jid, .. } if room_jid == "team@muc.example.com") {
            saw_left = true;
        }
    }
    assert!(
        !saw_left,
        "sibling device same-nick unavailable without status 110 MUST NOT emit MucLeft"
    );
    let snap = rt.snapshot(Some(alice_jid), 10).await.unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room_jid).map(String::as_str),
        Some("alice"),
        "desktop session must remain joined in room"
    );
    assert!(
        snap.accounts[0]
            .occupants_by_room
            .get(room_jid)
            .is_some_and(|occs| occs.iter().any(|o| o.nick == "alice")),
        "own occupant entry must stay intact after sibling device leaves"
    );

    // 3. Genuine self-leave WITH status 110 DOES emit MucLeft and clears joined_mucs.
    server.send_raw(&format!(
        "<presence xmlns='jabber:client' type='unavailable' from='{room_jid}/alice' to='{alice_jid}/test-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item jid='{alice_jid}/test-res' affiliation='owner' role='none'/>\
             <status code='110'/>\
           </x>\
         </presence>"
    ));
    rt.pump_account(alice_jid).await.unwrap();
    let mut saw_genuine_left = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev, CoreEvent::MucLeft { ref room_jid, .. } if room_jid == "team@muc.example.com") {
            saw_genuine_left = true;
        }
    }
    assert!(saw_genuine_left, "genuine status 110 self-leave MUST emit MucLeft");
    let after_snap = rt.snapshot(Some(alice_jid), 10).await.unwrap();
    assert!(!after_snap.accounts[0].joined_mucs.contains_key(room_jid));
}

#[tokio::test]
async fn create_room_quick_chat_sets_publicroom_allowinvites_emits_muc_joined_and_writes_nonanon_ack() {
    let alice_jid = "alice@example.com";
    let qc_room = "quickchat-opaque123456@muc.example.com";
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, mut rx, _server) =
        connect_strict_account(alice_jid, store.clone(), MockServerState::default()).await;
    while rx.try_recv().is_ok() {}

    let res = rt
        .dispatch(CoreCommand::CreateRoom {
            account_jid: alice_jid.into(),
            room_jid: qc_room.into(),
            nick: "alice".into(),
            name: Some("Quick Sync".into()),
            members_only: false,
            persistent: false,
            is_public: Some(false),
            allow_invites: true,
        })
        .await
        .unwrap();
    assert_eq!(res["created"], true);

    let mut saw_joined = false;
    while let Ok(ev) = rx.try_recv() {
        if matches!(ev, CoreEvent::MucJoined { ref room_jid, ref nick, .. } if room_jid == qc_room && nick == "alice") {
            saw_joined = true;
        }
    }
    assert!(
        saw_joined,
        "CreateRoom MUST ensure CoreEvent::MucJoined is emitted so AccountSnapshotMeta.joined_mucs stays synchronized"
    );
    assert!(
        store
            .get_kv("conversation-prefs", &format!("nonanon-ack:{qc_room}"))
            .await
            .unwrap()
            .is_some(),
        "CreateRoom MUST record nonanon-ack KV so created rooms are never skipped on autojoin"
    );
    let snap = rt.snapshot(Some(alice_jid), 10).await.unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(qc_room).map(String::as_str),
        Some("alice")
    );
}

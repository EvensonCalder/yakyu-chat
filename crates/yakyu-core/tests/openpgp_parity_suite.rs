//! Exhaustive OpenPGP / E2EE / Trust / Verification Sync / Backup / Key Lifecycle
//! parity integration suite for `yakyu-core`.
//!
//! Every XMPP PEP interaction runs through a **strict Prosody-grade XEP-0060 §6.5.8.2
//! wire validator** that rejects any `<items>` GET carrying BOTH `max_items` and
//! `<item id="..."/>` with `<error type="modify"><bad-request/></error>`.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{Duration, SecondsFormat, Utc};
use futures::channel::mpsc;
use futures::StreamExt;
use minidom::Element;
use sequoia_openpgp::{
    cert::{Cert, CertBuilder, CipherSuite},
    parse::Parse,
    serialize::SerializeInto,
    Profile,
};
use serde_json::json;
use tokio::sync::{oneshot, Mutex};
use yakyu_core::e2ee::build_verifications_data_element;
use yakyu_core::{
    AccountConfig, BackupSource, CoreCommand, OpenPgpProvider, TrustAction, YakyuRuntime,
};
use yakyu_openpgp::{
    base64_decode_openpgp_block, base64_encode_openpgp_block, decrypt_all_tsks_with_passphrase,
    decrypt_and_verify, empty_trust_records, encode_verification_sets_payload, encrypt_and_sign,
    encrypt_and_sign_at, encrypt_tsks_with_passphrase, encrypt_unsigned, fingerprints_equal,
    generate_key, legacy_normalize_passphrase, now_system_time, seal_trust_state_armored,
    serialize_trust_records, to_xep0373_fingerprint, wrap_for_signcrypt, KeyBundle, KeyDecision,
    KeyProfile, KeyTrustLevel, OpenPgpBlockKind, SigncryptValidationContext, TrustStateStatus,
    LEGACY_VERIFICATIONS_NODE, TRUST_RECORDS_STORAGE_KEY, TRUST_SEAL_STORAGE_KEY,
    TRUST_SEAL_WRITTEN_STORAGE_KEY, VERIFICATION_SETS_NODE,
};
use yakyu_store::{
    AccountStore, InMemoryAccountStore, MessageTrust, PeerCertCacheRecord, KV_NS_OPENPGP_TRUST,
};
use yakyu_xmpp::ns;
use yakyu_xmpp::stanza::pep::{
    build_ox_pubkey, build_ox_public_keys_list, build_ox_secretkey, ox_public_key_node,
    parse_ox_public_keys_list, parse_ox_secretkey, OxPublicKeyMetadata,
};
use yakyu_xmpp::{MockXmppServer, ScramMechanism, TransportFrame};

// ============================================================================
// Shared XML, Cryptographic, and Strict Prosody-Grade XEP-0060 Mock Harness
// ============================================================================

fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName")
}

fn iq_empty_result(id: &str, from: Option<&str>) -> Element {
    let mut b = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "result")
        .attr(nc("id"), id);
    if let Some(f) = from {
        b = b.attr(nc("from"), f);
    }
    b.build()
}

fn iq_stanza_error(id: &str, from: Option<&str>, error_type: &str, condition: &str) -> Element {
    let mut b = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "error")
        .attr(nc("id"), id);
    if let Some(f) = from {
        b = b.attr(nc("from"), f);
    }
    b.append(
        Element::builder("error", ns::JABBER_CLIENT)
            .attr(nc("type"), error_type)
            .append(Element::builder(condition, ns::XMPP_STANZAS).build())
            .build(),
    )
    .build()
}

fn pep_items_result(
    iq_id: &str,
    from: Option<&str>,
    node: &str,
    item_id: &str,
    payload: Element,
) -> Element {
    let pubsub = Element::builder("pubsub", ns::PUBSUB)
        .append(
            Element::builder("items", ns::PUBSUB)
                .attr(nc("node"), node)
                .append(
                    Element::builder("item", ns::PUBSUB)
                        .attr(nc("id"), item_id)
                        .append(payload)
                        .build(),
                )
                .build(),
        )
        .build();
    let mut iq = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "result")
        .attr(nc("id"), iq_id);
    if let Some(f) = from {
        iq = iq.attr(nc("from"), f);
    }
    iq.append(pubsub).build()
}

/// Strict Prosody-grade XEP-0060 §6.5.8.2 wire validator.
///
/// Rejects any `<iq type='get'><pubsub><items .../></pubsub></iq>` carrying BOTH a
/// `max_items` attribute AND an `<item id='...'/>` child with
/// `<error type='modify'><bad-request xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`.
fn validate_strict_xep0060_items_get(iq: &Element) -> Option<(String, Element)> {
    if iq.name() != "iq" || iq.attr("type") != Some("get") {
        return None;
    }
    let pubsub = iq.get_child("pubsub", ns::PUBSUB)?;
    let items = pubsub.get_child("items", ns::PUBSUB)?;
    let has_max_items = items.attr("max_items").is_some();
    let has_item_child = items
        .children()
        .any(|c| c.name() == "item" && c.attr("id").is_some());
    if has_max_items && has_item_child {
        let iq_id = iq.attr("id").unwrap_or("iq-err");
        let from = iq.attr("to");
        let node = items.attr("node").unwrap_or("<unknown>").to_owned();
        return Some((
            node,
            iq_stanza_error(iq_id, from, "modify", "bad-request"),
        ));
    }
    None
}

#[derive(Clone)]
enum MockPepResponse {
    Item {
        item_id: String,
        payload: Element,
    },
    Error {
        error_type: String,
        condition: String,
    },
}

#[derive(Clone, Default)]
struct MockMucRoomConfig {
    features: Vec<String>,
    owners: Vec<String>,
    admins: Vec<String>,
    members: Vec<String>,
}

#[derive(Default)]
struct StrictServerState {
    /// PEP items keyed by `(target_jid_lowercase, exact_node_name)`.
    /// Own account queries (missing `to` attribute) use `account_jid` as the target key.
    pep_nodes: BTreeMap<(String, String), MockPepResponse>,
    /// Recorded XEP-0060 §6.5.8.2 wire violations (`max_items` + `<item id/>`).
    xep0060_violations: Vec<String>,
    /// Every PEP GET `(target, node)` received (even if rejected by strict validator).
    pep_gets: Vec<(String, String)>,
    /// Every PEP PUBLISH `(node, item_id, payload)` received.
    pep_publishes: Vec<(String, Option<String>, Element)>,
    /// Every PEP OWNER `<delete node='...'/>` received.
    pep_deletes: Vec<String>,
    /// Every outbound `<message>` stanza sent by the client.
    sent_messages: Vec<Element>,
    /// Configured MUC rooms keyed by bare room JID.
    muc_rooms: BTreeMap<String, MockMucRoomConfig>,
}

impl StrictServerState {
    fn set_pep_item(
        &mut self,
        target_jid: &str,
        node: impl Into<String>,
        item_id: impl Into<String>,
        payload: Element,
    ) {
        self.pep_nodes.insert(
            (target_jid.to_ascii_lowercase(), node.into()),
            MockPepResponse::Item {
                item_id: item_id.into(),
                payload,
            },
        );
    }

    fn set_pep_error(
        &mut self,
        target_jid: &str,
        node: impl Into<String>,
        error_type: impl Into<String>,
        condition: impl Into<String>,
    ) {
        self.pep_nodes.insert(
            (target_jid.to_ascii_lowercase(), node.into()),
            MockPepResponse::Error {
                error_type: error_type.into(),
                condition: condition.into(),
            },
        );
    }

    fn remove_pep_node(&mut self, target_jid: &str, node: &str) {
        self.pep_nodes
            .remove(&(target_jid.to_ascii_lowercase(), node.to_owned()));
    }
}

struct StrictServerHandle {
    inject_tx: mpsc::UnboundedSender<String>,
    stop_tx: Option<oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<MockXmppServer>>,
}

impl StrictServerHandle {
    fn inject_raw(&self, xml: &str) {
        self.inject_tx
            .unbounded_send(xml.to_owned())
            .expect("mock server task still alive");
    }

    async fn stop(mut self) -> MockXmppServer {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        self.join
            .take()
            .expect("join handle present")
            .await
            .expect("mock server task panicked")
    }
}

impl Drop for StrictServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Spawn a live Prosody-grade strict XMPP/PEP responder on an already-authenticated `MockXmppServer`.
fn spawn_strict_prosody_server(
    mut server: MockXmppServer,
    account_jid: &str,
    state: Arc<Mutex<StrictServerState>>,
) -> StrictServerHandle {
    let own_bare = account_jid.to_ascii_lowercase();
    let domain = own_bare
        .split('@')
        .nth(1)
        .unwrap_or("example.com")
        .to_owned();
    let (inject_tx, mut inject_rx) = mpsc::unbounded::<String>();
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let state_clone = state.clone();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                injected = inject_rx.next() => {
                    if let Some(xml) = injected {
                        let _ = server.send_raw(&xml);
                    }
                }
                frame = server.next_client_frame() => {
                    match frame {
                        Ok(Some(TransportFrame::Element(el))) => {
                            if el.is("r", ns::SM) || el.is("a", ns::SM) {
                                continue;
                            }
                            if el.name() == "message" {
                                state_clone.lock().await.sent_messages.push(el);
                                continue;
                            }
                            if el.name() != "iq" {
                                continue;
                            }
                            let iq_id = el.attr("id").unwrap_or("iq-1").to_owned();
                            let iq_type = el.attr("type").unwrap_or("");
                            let to_attr = el.attr("to").map(str::to_owned);

                            // Strict Prosody-grade XEP-0060 §6.5.8.2 validator on EVERY PEP GET!
                            if let Some((bad_node, err_iq)) = validate_strict_xep0060_items_get(&el) {
                                let target = to_attr
                                    .as_deref()
                                    .unwrap_or(&own_bare)
                                    .to_ascii_lowercase();
                                let mut st = state_clone.lock().await;
                                st.pep_gets.push((target, bad_node.clone()));
                                st.xep0060_violations.push(bad_node);
                                drop(st);
                                let _ = server.send_element(&err_iq);
                                continue;
                            }

                            if iq_type == "get" {
                                if el.get_child("query", ns::ROSTER).is_some() {
                                    let _ = server.send_raw(&format!(
                                        "<iq xmlns='jabber:client' type='result' id='{iq_id}'><query xmlns='jabber:iq:roster'/></iq>"
                                    ));
                                } else if el.get_child("query", ns::DISCO_INFO).is_some() {
                                    let target = to_attr.as_deref().unwrap_or(&domain);
                                    let room_cfg = state_clone
                                        .lock()
                                        .await
                                        .muc_rooms
                                        .get(&target.to_ascii_lowercase())
                                        .cloned();
                                    if let Some(cfg) = room_cfg {
                                        let feats: String = cfg
                                            .features
                                            .iter()
                                            .map(|f| format!("<feature var='{f}'/>"))
                                            .collect();
                                        let _ = server.send_raw(&format!(
                                            "<iq xmlns='jabber:client' type='result' from='{target}' id='{iq_id}'>\
                                               <query xmlns='http://jabber.org/protocol/disco#info'>\
                                                 <identity category='conference' type='text' name='Private Room'/>\
                                                 {feats}\
                                               </query>\
                                             </iq>"
                                        ));
                                    } else {
                                        let _ = server.send_raw(&format!(
                                            "<iq xmlns='jabber:client' type='result' from='{target}' id='{iq_id}'>\
                                               <query xmlns='http://jabber.org/protocol/disco#info'>\
                                                 <feature var='urn:xmpp:mam:2'/>\
                                                 <feature var='urn:xmpp:carbons:2'/>\
                                               </query>\
                                             </iq>"
                                        ));
                                    }
                                } else if el.get_child("query", ns::DISCO_ITEMS).is_some() {
                                    let target = to_attr.as_deref().unwrap_or(&domain);
                                    let _ = server.send_raw(&format!(
                                        "<iq xmlns='jabber:client' type='result' from='{target}' id='{iq_id}'>\
                                           <query xmlns='http://jabber.org/protocol/disco#items'/>\
                                         </iq>"
                                    ));
                                } else if let Some(q) = el.get_child("query", ns::MUC_ADMIN) {
                                    let target = to_attr
                                        .as_deref()
                                        .unwrap_or("")
                                        .to_ascii_lowercase();
                                    let aff = q
                                        .get_child("item", ns::MUC_ADMIN)
                                        .and_then(|i| i.attr("affiliation"))
                                        .unwrap_or("");
                                    let room_cfg = state_clone
                                        .lock()
                                        .await
                                        .muc_rooms
                                        .get(&target)
                                        .cloned();
                                    if let Some(cfg) = room_cfg {
                                        let list = match aff {
                                            "owner" => &cfg.owners,
                                            "admin" => &cfg.admins,
                                            "member" => &cfg.members,
                                            _ => &cfg.admins,
                                        };
                                        let items_xml: String = list
                                            .iter()
                                            .map(|j| format!("<item affiliation='{aff}' jid='{j}'/>"))
                                            .collect();
                                        let _ = server.send_raw(&format!(
                                            "<iq xmlns='jabber:client' type='result' from='{target}' id='{iq_id}'>\
                                               <query xmlns='http://jabber.org/protocol/muc#admin'>{items_xml}</query>\
                                             </iq>"
                                        ));
                                    } else {
                                        let _ = server.send_element(&iq_stanza_error(
                                            &iq_id,
                                            to_attr.as_deref(),
                                            "cancel",
                                            "item-not-found",
                                        ));
                                    }
                                } else if let Some(pubsub) = el.get_child("pubsub", ns::PUBSUB) {
                                    if let Some(items) = pubsub.get_child("items", ns::PUBSUB) {
                                        let node = items.attr("node").unwrap_or("").to_owned();
                                        let target = to_attr
                                            .as_deref()
                                            .unwrap_or(&own_bare)
                                            .to_ascii_lowercase();
                                        let resp = {
                                            let mut st = state_clone.lock().await;
                                            st.pep_gets.push((target.clone(), node.clone()));
                                            st.pep_nodes.get(&(target.clone(), node.clone())).cloned()
                                        };
                                        match resp {
                                            Some(MockPepResponse::Item { item_id, payload }) => {
                                                let _ = server.send_element(&pep_items_result(
                                                    &iq_id,
                                                    to_attr.as_deref(),
                                                    &node,
                                                    &item_id,
                                                    payload,
                                                ));
                                            }
                                            Some(MockPepResponse::Error {
                                                error_type,
                                                condition,
                                            }) => {
                                                let _ = server.send_element(&iq_stanza_error(
                                                    &iq_id,
                                                    to_attr.as_deref(),
                                                    &error_type,
                                                    &condition,
                                                ));
                                            }
                                            None => {
                                                let _ = server.send_element(&iq_stanza_error(
                                                    &iq_id,
                                                    to_attr.as_deref(),
                                                    "cancel",
                                                    "item-not-found",
                                                ));
                                            }
                                        }
                                    } else {
                                        let _ = server.send_element(&iq_empty_result(
                                            &iq_id,
                                            to_attr.as_deref(),
                                        ));
                                    }
                                } else {
                                    let _ = server.send_element(&iq_empty_result(
                                        &iq_id,
                                        to_attr.as_deref(),
                                    ));
                                }
                            } else if iq_type == "set" {
                                if el.get_child("query", ns::MAM).is_some() {
                                    let _ = server.send_raw(&format!(
                                        "<iq xmlns='jabber:client' type='result' id='{iq_id}'>\
                                           <fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin>\
                                         </iq>"
                                    ));
                                } else if let Some(pubsub) = el.get_child("pubsub", ns::PUBSUB) {
                                    if let Some(publish) = pubsub.get_child("publish", ns::PUBSUB) {
                                        let node = publish.attr("node").unwrap_or("").to_owned();
                                        if let Some(item) = publish.get_child("item", ns::PUBSUB) {
                                            let item_id = item.attr("id").map(str::to_owned);
                                            if let Some(payload) = item.children().next().cloned() {
                                                let mut st = state_clone.lock().await;
                                                st.pep_publishes.push((
                                                    node.clone(),
                                                    item_id.clone(),
                                                    payload.clone(),
                                                ));
                                                st.set_pep_item(
                                                    &own_bare,
                                                    node,
                                                    item_id.unwrap_or_else(|| "current".into()),
                                                    payload,
                                                );
                                            }
                                        }
                                    }
                                    let _ = server.send_element(&iq_empty_result(
                                        &iq_id,
                                        to_attr.as_deref(),
                                    ));
                                } else if let Some(pubsub_owner) =
                                    el.get_child("pubsub", ns::PUBSUB_OWNER)
                                {
                                    if let Some(del) =
                                        pubsub_owner.get_child("delete", ns::PUBSUB_OWNER)
                                    {
                                        if let Some(node) = del.attr("node") {
                                            let mut st = state_clone.lock().await;
                                            st.pep_deletes.push(node.to_owned());
                                            st.remove_pep_node(&own_bare, node);
                                        }
                                    }
                                    let _ = server.send_element(&iq_empty_result(
                                        &iq_id,
                                        to_attr.as_deref(),
                                    ));
                                } else {
                                    let _ = server.send_element(&iq_empty_result(
                                        &iq_id,
                                        to_attr.as_deref(),
                                    ));
                                }
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        server
    });

    StrictServerHandle {
        inject_tx,
        stop_tx: Some(stop_tx),
        join: Some(join),
    }
}

async fn connect_strict_account(
    jid: &str,
    store: Arc<InMemoryAccountStore>,
    state: Arc<Mutex<StrictServerState>>,
    auto_bootstrap: bool,
) -> (YakyuRuntime, yakyu_core::EventSubscription, StrictServerHandle) {
    let mut rt = YakyuRuntime::new();
    let events = rt.subscribe();
    let cfg = AccountConfig::new(jid, Some("pw".into()));

    let (transport, mut server) = MockXmppServer::pair();
    let localpart = jid.split('@').next().unwrap().to_owned();
    let domain = jid.split('@').nth(1).unwrap().to_owned();
    let bound = format!("{jid}/test-res");
    let jid_owned = jid.to_owned();
    let state_for_srv = state.clone();

    let auth_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                &domain,
                &localpart,
                "pw",
                ScramMechanism::ScramSha256,
                &bound,
                "sm-res-1",
            )
            .await
            .unwrap();
        spawn_strict_prosody_server(server, &jid_owned, state_for_srv)
    });

    rt.add_account_with_transport_and_store(cfg, store, Box::new(transport), auto_bootstrap)
        .await
        .unwrap();
    let handle = auth_task.await.unwrap();
    if auto_bootstrap {
        rt.account_mut(jid)
            .unwrap()
            .flush_background_bootstrap()
            .await
            .unwrap();
    }
    (rt, events, handle)
}

fn peer_cert_record(peer_jid: &str, bundle: &KeyBundle, is_active: bool) -> PeerCertCacheRecord {
    PeerCertCacheRecord {
        peer_jid: peer_jid.to_ascii_lowercase(),
        fingerprint: to_xep0373_fingerprint(&bundle.fingerprint),
        public_armored: bundle.public_armored.clone(),
        created_at: Some(bundle.created_at.clone()),
        is_active,
        is_post_quantum: bundle.is_post_quantum,
        version: bundle.version,
        primary_algorithm: bundle.primary_algorithm.clone(),
        encryption_algorithms: bundle.encryption_algorithms.clone(),
        fetched_at_ms: Utc::now().timestamp_millis() - 10_000,
        inactive_at: None,
    }
}

fn pubkey_raw_bytes(public_armored: &str) -> Vec<u8> {
    let b64 = base64_encode_openpgp_block(public_armored).unwrap();
    B64.decode(&b64).unwrap()
}

fn build_ox_b64(
    sender_secret: &str,
    recipient_pubs: &[String],
    to_jids: &[String],
    body: &str,
    signcrypt_time: chrono::DateTime<Utc>,
) -> String {
    let inner = format!("<payload xmlns='jabber:client'><body>{body}</body></payload>");
    let signcrypt = wrap_for_signcrypt(&inner, to_jids, signcrypt_time).unwrap();
    let armored = encrypt_and_sign(sender_secret, recipient_pubs, &signcrypt).unwrap();
    base64_encode_openpgp_block(&armored).unwrap()
}

fn build_v1_verifications_element(
    signer_secret: &str,
    signer_pub: &str,
    verified: &BTreeMap<String, Vec<String>>,
    version: i64,
    held: &BTreeMap<String, Vec<String>>,
    pqc_peers: Option<&BTreeMap<String, String>>,
) -> Element {
    let payload_json = encode_verification_sets_payload(
        verified,
        version,
        Utc::now().timestamp_millis(),
        held,
        pqc_peers,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        signer_secret,
        std::slice::from_ref(&signer_pub.to_owned()),
        &payload_json,
    )
    .unwrap();
    build_verifications_data_element(VERIFICATION_SETS_NODE, &armored)
}

fn build_v0_verifications_element(
    signer_secret: &str,
    signer_pub: &str,
    peer_jid: &str,
    fp: &str,
) -> Element {
    let legacy_json = json!({
        "v": 1,
        "verifications": {
            peer_jid: fp,
        }
    })
    .to_string();
    let armored = encrypt_and_sign(
        signer_secret,
        std::slice::from_ref(&signer_pub.to_owned()),
        &legacy_json,
    )
    .unwrap();
    build_verifications_data_element(LEGACY_VERIFICATIONS_NODE, &armored)
}

async fn join_muc_with_self_presence(
    rt: &mut YakyuRuntime,
    srv: &StrictServerHandle,
    account_jid: &str,
    room: &str,
    nick: &str,
) {
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: account_jid.into(),
        room_jid: room.into(),
        nick: nick.into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();
    srv.inject_raw(&format!(
        "<presence xmlns='jabber:client' from='{room}/{nick}' to='{account_jid}/test-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item affiliation='owner' role='moderator' jid='{account_jid}/test-res'/>\
             <status code='110'/>\
           </x>\
         </presence>"
    ));
    rt.pump_account(account_jid).await.unwrap();
}

// ============================================================================
// Test 1: Bug 1 — MUC join history >7 days old arriving locked, then unlocked
// ============================================================================

#[tokio::test]
async fn muc_join_history_over_7_days_locked_then_unlocked_decrypts_cleanly() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let room = "room@conference.example.com";
    let vault_pw = "muc-history-unlock-pass";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_key, true)])
        .await
        .unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let (mut rt, _ev, srv) = connect_strict_account(alice_jid, store.clone(), state, false).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: Some(vault_pw.into()),
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    // Lock Alice's vault BEFORE joining the MUC and receiving join history.
    let lock_status = rt
        .dispatch(CoreCommand::LockOpenPgp {
            account_jid: alice_jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(lock_status["isLocked"], json!(true));

    join_muc_with_self_presence(&mut rt, &srv, alice_jid, room, "alice").await;

    let ten_days_ago = Utc::now() - Duration::days(10);
    let ten_days_stamp = ten_days_ago.to_rfc3339_opts(SecondsFormat::Secs, true);
    let ox_b64 = build_ox_b64(
        bob_key.secret_armored.as_str(),
        &[alice_pub],
        &[room.to_owned()],
        "10-day-old MUC join history secret",
        ten_days_ago,
    );

    srv.inject_raw(&format!(
        "<message xmlns='jabber:client' type='groupchat' id='muc-hist-10d' from='{room}/bob' to='{alice_jid}/test-res'>\
           <delay xmlns='urn:xmpp:delay' from='{room}' stamp='{ten_days_stamp}'/>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item affiliation='member' role='participant' jid='{bob_jid}/dev'/>\
           </x>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{ox_b64}</openpgp>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let locked_msg = store
        .get_message_in_conversation(room, "muc-hist-10d")
        .await
        .unwrap()
        .expect("locked MUC history placeholder must be persisted");
    assert_eq!(
        locked_msg.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Rejected)
    );
    assert!(
        locked_msg.raw_xml.is_some(),
        "locked MUC history placeholder must keep raw_xml for retry after unlock"
    );

    // Unlock Alice's vault -> triggers `redecrypt_pending_messages`.
    let unlock_status = rt
        .dispatch(CoreCommand::UnlockOpenPgp {
            account_jid: alice_jid.into(),
            passphrase: vault_pw.into(),
        })
        .await
        .unwrap();
    assert_eq!(unlock_status["isLocked"], json!(false));

    let unlocked_msg = store
        .get_message_in_conversation(room, "muc-hist-10d")
        .await
        .unwrap()
        .expect("message must remain in store");
    assert_eq!(
        unlocked_msg.body, "10-day-old MUC join history secret",
        "10-day-old MUC join history must decrypt cleanly after unlock (notes={:?})",
        unlocked_msg.security.as_ref().map(|s| &s.notes)
    );
    assert_eq!(
        unlocked_msg.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Tofu),
        "validly signed 10-day-old MUC join history must not be rejected as stale"
    );
    assert_eq!(
        unlocked_msg
            .security
            .as_ref()
            .and_then(|s| s.fingerprint.as_deref()),
        Some(bob_key.fingerprint.as_str())
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 2: Bug 1b — MAM OX message WITHOUT `<delay/>` >7 days old, locked -> unlock
// ============================================================================

#[tokio::test]
async fn mam_ox_message_without_delay_over_7_days_locked_then_unlocked_decrypts_cleanly() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let vault_pw = "mam-nodelay-unlock-pass";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_key, true)])
        .await
        .unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let (mut rt, _ev, srv) = connect_strict_account(alice_jid, store.clone(), state, false).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: Some(vault_pw.into()),
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: alice_jid.into(),
    })
    .await
    .unwrap();

    let ten_days_ago = Utc::now() - Duration::days(10);
    let ox_b64 = build_ox_b64(
        bob_key.secret_armored.as_str(),
        &[alice_pub],
        &[alice_jid.to_owned()],
        "10-day-old MAM without delay",
        ten_days_ago,
    );

    // MAM `<result>` deliberately omits `<delay/>` inside `<forwarded/>` (securityHardening.test.ts:208).
    srv.inject_raw(&format!(
        "<message xmlns='jabber:client' to='{alice_jid}/test-res'>\
           <result xmlns='urn:xmpp:mam:2' id='mam-nodelay-10d'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
               <message xmlns='jabber:client' type='chat' id='ox-mam-nodelay-10d' from='{bob_jid}/phone' to='{alice_jid}'>\
                 <openpgp xmlns='urn:xmpp:openpgp:0'>{ox_b64}</openpgp>\
               </message>\
             </forwarded>\
           </result>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let locked = store
        .get_message_in_conversation(bob_jid, "ox-mam-nodelay-10d")
        .await
        .unwrap()
        .expect("locked MAM message must be stored");
    assert_eq!(
        locked.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Rejected)
    );

    rt.dispatch(CoreCommand::UnlockOpenPgp {
        account_jid: alice_jid.into(),
        passphrase: vault_pw.into(),
    })
    .await
    .unwrap();

    let decrypted = store
        .get_message_in_conversation(bob_jid, "ox-mam-nodelay-10d")
        .await
        .unwrap()
        .expect("MAM message must remain in store");
    assert_eq!(
        decrypted.body, "10-day-old MAM without delay",
        "MAM OX message without <delay/> must be bounded to [2000-01-01, now+7d], not rejected against now_ms() (notes={:?})",
        decrypted.security.as_ref().map(|s| &s.notes)
    );
    assert_eq!(
        decrypted.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Tofu)
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 3: Locked MUC join history -> MAM dedup with `<delay/>` -> unlock
// ============================================================================

#[tokio::test]
async fn muc_join_history_locked_then_mam_dedup_then_unlock_preserves_archive_timestamp() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let room = "room@conference.example.com";
    let vault_pw = "muc-dedup-unlock-pass";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_key, true)])
        .await
        .unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let (mut rt, _ev, srv) = connect_strict_account(alice_jid, store.clone(), state, false).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: Some(vault_pw.into()),
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: alice_jid.into(),
    })
    .await
    .unwrap();

    join_muc_with_self_presence(&mut rt, &srv, alice_jid, room, "alice").await;

    let ten_days_ago = Utc::now() - Duration::days(10);
    let ten_days_stamp = ten_days_ago.to_rfc3339_opts(SecondsFormat::Secs, true);
    let expected_ts_ms = chrono::DateTime::parse_from_rfc3339(&ten_days_stamp)
        .unwrap()
        .timestamp_millis();

    let ox_b64 = build_ox_b64(
        bob_key.secret_armored.as_str(),
        &[alice_pub],
        &[room.to_owned()],
        "deduped MUC history message",
        ten_days_ago,
    );

    // Step 1: Locked MUC history arrives WITHOUT `<delay/>` (only `<stanza-id>`), recording ~now_ms().
    srv.inject_raw(&format!(
        "<message xmlns='jabber:client' type='groupchat' id='muc-dedup-10d' from='{room}/bob' to='{alice_jid}/test-res'>\
           <stanza-id xmlns='urn:xmpp:sid:0' id='sid-muc-dedup-10d' by='{room}'/>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item affiliation='member' role='participant' jid='{bob_jid}/dev'/>\
           </x>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{ox_b64}</openpgp>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // Step 2: While STILL locked, MAM delivers the same message carrying authoritative `<delay/>`.
    srv.inject_raw(&format!(
        "<message xmlns='jabber:client' from='{room}' to='{alice_jid}/test-res'>\
           <result xmlns='urn:xmpp:mam:2' id='sid-muc-dedup-10d'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
               <delay xmlns='urn:xmpp:delay' stamp='{ten_days_stamp}'/>\
               <message xmlns='jabber:client' type='groupchat' id='muc-dedup-10d' from='{room}/bob' to='{alice_jid}/test-res'>\
                 <x xmlns='http://jabber.org/protocol/muc#user'>\
                   <item affiliation='member' role='participant' jid='{bob_jid}/dev'/>\
                 </x>\
                 <openpgp xmlns='urn:xmpp:openpgp:0'>{ox_b64}</openpgp>\
               </message>\
             </forwarded>\
           </result>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // Step 3: Unlock Alice's key -> redecrypt must use the authoritative MAM archive timestamp.
    rt.dispatch(CoreCommand::UnlockOpenPgp {
        account_jid: alice_jid.into(),
        passphrase: vault_pw.into(),
    })
    .await
    .unwrap();

    let msg = store
        .get_message_in_conversation(room, "muc-dedup-10d")
        .await
        .unwrap()
        .expect("deduped MUC message must exist");
    assert_eq!(
        msg.body, "deduped MUC history message",
        "deduped MUC message must decrypt cleanly after MAM supplies authoritative <delay/> (notes={:?})",
        msg.security.as_ref().map(|s| &s.notes)
    );
    assert_eq!(
        msg.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Tofu)
    );
    assert!(
        (msg.timestamp_ms - expected_ts_ms).abs() <= 1_000,
        "timestamp_ms ({}) must match authoritative MAM archive <delay/> ({expected_ts_ms})",
        msg.timestamp_ms
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 4: Bug 3 — Verification sync pull against strict XEP-0060 §6.5.8.2 server
// ============================================================================

#[tokio::test]
async fn verification_sync_pull_succeeds_against_strict_xep0060_prosody_server() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let recovery_code = "strict-prosody-recovery-2026";

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    let verified = BTreeMap::from([(bob_jid.to_owned(), vec![bob_key.fingerprint.clone()])]);
    let verif_el = build_v1_verifications_element(
        alice_key.secret_armored.as_str(),
        &alice_key.public_armored,
        &verified,
        3,
        &BTreeMap::new(),
        None,
    );

    let backup_armored =
        encrypt_tsks_with_passphrase(&[alice_key.secret_armored.as_str()], recovery_code, true)
            .unwrap();
    let backup_raw = B64
        .decode(base64_encode_openpgp_block(&backup_armored).unwrap())
        .unwrap();
    let secretkey_el = build_ox_secretkey(&backup_raw);

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    {
        let mut st = state.lock().await;
        st.set_pep_item(alice_jid, ns::OPENPGP_SECRET_KEY, "current", secretkey_el);
        st.set_pep_item(alice_jid, VERIFICATION_SETS_NODE, "current", verif_el);
    }

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_key, true)])
        .await
        .unwrap();

    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store.clone(), state.clone(), false).await;

    // 1. RestoreBackup triggers `sync_verifications_pull_internal` against the strict Prosody validator.
    let restored = rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: alice_jid.into(),
            passphrase: recovery_code.into(),
            source: BackupSource::Pep,
        })
        .await
        .unwrap();
    assert_eq!(
        restored["primaryKey"]["fingerprint"],
        json!(alice_key.fingerprint)
    );

    let trust = rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: alice_jid.into(),
            peer_jid: Some(bob_jid.into()),
        })
        .await
        .unwrap();
    assert_eq!(
        trust["peerKeys"][0]["standing"]["trust"],
        json!("verified"),
        "RestoreBackup must pull urn:xmpp:fluux:verifications:1 validly under strict XEP-0060 §6.5.8.2 and mark Bob Verified"
    );

    // 2. Explicit `SyncVerifications { push: false }` must also succeed without any XEP-0060 violation.
    let sync_res = rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: alice_jid.into(),
            push: false,
        })
        .await
        .expect("SyncVerifications pull must succeed against strict XEP-0060 §6.5.8.2 Prosody server");
    assert_eq!(sync_res["applied"], json!(true));

    let violations = state.lock().await.xep0060_violations.clone();
    assert!(
        violations.is_empty(),
        "client sent XEP-0060 §6.5.8.2 invalid <items max_items='...'><item id='...'/> on nodes: {violations:?}"
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 5: Compromised trust state blocks verification sync push AND pull
// ============================================================================

#[tokio::test]
async fn compromised_trust_state_blocks_verification_sync_push_and_pull() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";
    let dave_jid = "dave@example.com";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let carol_key = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();
    let dave_key = generate_key("xmpp:dave@example.com", KeyProfile::V6Pqc).unwrap();

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_key, true)])
        .await
        .unwrap();
    store
        .replace_peer_certs(carol_jid, &[peer_cert_record(carol_jid, &carol_key, true)])
        .await
        .unwrap();
    store
        .replace_peer_certs(dave_jid, &[peer_cert_record(dave_jid, &dave_key, true)])
        .await
        .unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store.clone(), state.clone(), false).await;

    rt.dispatch(CoreCommand::GenerateOrUpgradeKey {
        account_jid: alice_jid.into(),
        profile: KeyProfile::V6Pqc,
        publish: false,
        passphrase: None,
    })
    .await
    .unwrap();

    // Establish a validly sealed trust state verifying Bob.
    rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: alice_jid.into(),
        peer_jid: bob_jid.into(),
        fingerprint: bob_key.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();

    // Tamper out-of-band with persisted trust records JSON so the seal becomes `Compromised`.
    let mut tampered = rt.account(alice_jid).unwrap().openpgp().trust_records().clone();
    tampered
        .peers
        .get_mut(bob_jid)
        .unwrap()
        .get_mut(&bob_key.fingerprint)
        .unwrap()
        .decision = KeyDecision::Tofu;
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&tampered).unwrap(),
        )
        .await
        .unwrap();

    let verdict_json = rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: alice_jid.into(),
            peer_jid: None,
        })
        .await
        .unwrap();
    assert_eq!(
        verdict_json["verdict"]["status"],
        json!("compromised"),
        "tampered trust records must trigger Compromised verdict"
    );

    // Clear recorded PEP publishes before testing Compromised push blocking.
    state.lock().await.pep_publishes.clear();

    // 1. Calling SetKeyTrust while Compromised MUST NOT publish `urn:xmpp:fluux:verifications:1`!
    let _ = rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: alice_jid.into(),
            peer_jid: carol_jid.into(),
            fingerprint: carol_key.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await;

    let pushes_after_set = state
        .lock()
        .await
        .pep_publishes
        .iter()
        .filter(|(node, _, _)| node == VERIFICATION_SETS_NODE)
        .count();
    assert_eq!(
        pushes_after_set, 0,
        "SetKeyTrust MUST NOT publish urn:xmpp:fluux:verifications:1 while trust state is Compromised"
    );

    // 2. Incoming verification sync (higher version verifying Dave) MUST NOT mutate local trust records.
    let alice_bundle = rt
        .account(alice_jid)
        .unwrap()
        .openpgp()
        .primary_key()
        .unwrap()
        .clone();
    let remote_verified =
        BTreeMap::from([(dave_jid.to_owned(), vec![dave_key.fingerprint.clone()])]);
    let remote_el = build_v1_verifications_element(
        alice_bundle.secret_armored.as_str(),
        &alice_bundle.public_armored,
        &remote_verified,
        99,
        &BTreeMap::new(),
        None,
    );

    let pre_sync_version = rt
        .account(alice_jid)
        .unwrap()
        .openpgp()
        .trust_records()
        .sync_version;
    let _ = rt
        .account_mut(alice_jid)
        .unwrap()
        .openpgp_mut()
        .apply_verification_sync_element(&remote_el, store.as_ref())
        .await;

    let dave_decision = rt
        .account(alice_jid)
        .unwrap()
        .openpgp()
        .trust_records()
        .peers
        .get(dave_jid)
        .and_then(|m| m.get(&dave_key.fingerprint))
        .map(|r| r.decision);
    assert_ne!(
        dave_decision,
        Some(KeyDecision::Verified),
        "incoming verification sync MUST NOT mutate local trust records when seal is Compromised"
    );
    assert_eq!(
        rt.account(alice_jid)
            .unwrap()
            .openpgp()
            .trust_records()
            .sync_version,
        pre_sync_version,
        "sync_version must not advance while trust state is Compromised"
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 6: Verifying 1 of 2 active peer keys snapshots the 2nd as Tofu & keeps it in use
// ============================================================================

#[tokio::test]
async fn verifying_one_of_two_active_peer_keys_keeps_second_key_as_tofu_in_use() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";

    let store = InMemoryAccountStore::new(alice_jid);
    let mut alice = OpenPgpProvider::new(alice_jid);
    let alice_key = alice
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap();

    let bob_k1 = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_k2 = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    alice
        .ingest_peer_pubkey(
            bob_jid,
            Some(&bob_k1.fingerprint),
            bob_k1.public_armored.as_bytes(),
            &store,
        )
        .await
        .unwrap();
    alice
        .ingest_peer_pubkey(
            bob_jid,
            Some(&bob_k2.fingerprint),
            bob_k2.public_armored.as_bytes(),
            &store,
        )
        .await
        .unwrap();

    // User verifies K1 while K2 is already an active undecided TOFU key.
    alice
        .set_key_trust(bob_jid, &bob_k1.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let summaries = alice.peer_key_summaries(bob_jid, &store).await.unwrap();
    let s1 = summaries
        .iter()
        .find(|s| fingerprints_equal(&s.fingerprint, &bob_k1.fingerprint))
        .expect("K1 summary");
    let s2 = summaries
        .iter()
        .find(|s| fingerprints_equal(&s.fingerprint, &bob_k2.fingerprint))
        .expect("K2 summary");

    assert_eq!(s1.standing.trust, KeyTrustLevel::Verified);
    assert!(s1.standing.used);
    assert_eq!(
        s2.standing.trust,
        KeyTrustLevel::Tofu,
        "existing active second key K2 must be snapshotted as Tofu when K1 is verified (got {:?})",
        s2.standing
    );
    assert!(
        s2.standing.used,
        "K2 must remain in active encryption fan-out (used == true), not flipped to AwaitingDecision"
    );

    // Verify K2 actually receives a PKESK in outbound encryption fan-out.
    let body = Element::builder("body", ns::JABBER_CLIENT)
        .append("fan-out to both keys")
        .build();
    let enc = alice
        .encrypt_ox_message(&[bob_jid.to_owned()], &[body], false, &store)
        .await
        .unwrap();
    assert!(
        enc.recipient_fingerprints
            .iter()
            .any(|fp| fingerprints_equal(fp, &bob_k1.fingerprint)),
        "K1 must be in recipient_fingerprints"
    );
    assert!(
        enc.recipient_fingerprints
            .iter()
            .any(|fp| fingerprints_equal(fp, &bob_k2.fingerprint)),
        "K2 must remain in active encryption fan-out"
    );
    assert!(
        decrypt_and_verify(
            &enc.raw_bytes,
            &[bob_k2.secret_armored.as_str()],
            std::slice::from_ref(&alice_key.public_armored),
        )
        .is_ok(),
        "K2 must be able to decrypt the message"
    );
}

// ============================================================================
// Test 7: Account holds cleared on verify + never revert to v0 after sets_adopted
// ============================================================================

#[tokio::test]
async fn verification_sync_clears_account_holds_and_never_reverts_to_v0_after_sets_adopted() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";
    let dave_jid = "dave@example.com";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let carol_key = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();
    let dave_key = generate_key("xmpp:dave@example.com", KeyProfile::V6Pqc).unwrap();

    // --- Part (a): account_holds cleared both on local SetKeyTrust and on newer remote sync ---
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let mut provider = OpenPgpProvider::new(alice_jid);
    provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, store.as_ref())
        .await
        .unwrap();
    let alice_bundle = provider.primary_key().unwrap().clone();

    // Seed account_holds containing BOTH Bob and Carol via a valid v1 sync snapshot (version 1).
    let initial_held = BTreeMap::from([
        (bob_jid.to_owned(), vec![bob_key.fingerprint.clone()]),
        (carol_jid.to_owned(), vec![carol_key.fingerprint.clone()]),
    ]);
    let v1_hold_el = build_v1_verifications_element(
        alice_bundle.secret_armored.as_str(),
        &alice_bundle.public_armored,
        &BTreeMap::new(),
        1,
        &initial_held,
        None,
    );
    provider
        .apply_verification_sync_element(&v1_hold_el, store.as_ref())
        .await
        .unwrap();
    assert!(
        provider
            .trust_records()
            .account_holds_map()
            .get(bob_jid)
            .is_some_and(|fps| fps.iter().any(|f| fingerprints_equal(f, &bob_key.fingerprint))),
        "Bob must start in account_holds"
    );
    assert!(
        provider.trust_records().sets_adopted,
        "applying v1 snapshot must set sets_adopted == true"
    );

    // (a1) Verifying Bob locally MUST clear Bob from `account_holds`.
    provider
        .set_key_trust(
            bob_jid,
            &bob_key.fingerprint,
            TrustAction::Verified,
            store.as_ref(),
        )
        .await
        .unwrap();
    assert!(
        !provider
            .trust_records()
            .account_holds_map()
            .get(bob_jid)
            .is_some_and(|fps| fps.iter().any(|f| fingerprints_equal(f, &bob_key.fingerprint))),
        "verifying Bob locally must clear Bob's key from account_holds"
    );

    // (a2) Verifying Carol via newer remote sync (version 5) MUST clear Carol from `account_holds`.
    let v5_verified = BTreeMap::from([
        (bob_jid.to_owned(), vec![bob_key.fingerprint.clone()]),
        (carol_jid.to_owned(), vec![carol_key.fingerprint.clone()]),
    ]);
    let v5_el = build_v1_verifications_element(
        alice_bundle.secret_armored.as_str(),
        &alice_bundle.public_armored,
        &v5_verified,
        5,
        &BTreeMap::new(),
        None,
    );
    provider
        .apply_verification_sync_element(&v5_el, store.as_ref())
        .await
        .unwrap();
    assert!(
        !provider
            .trust_records()
            .account_holds_map()
            .get(carol_jid)
            .is_some_and(|fps| fps.iter().any(|f| fingerprints_equal(f, &carol_key.fingerprint))),
        "verifying Carol via newer remote sync must clear Carol's key from account_holds"
    );

    // --- Part (b): Once `sets_adopted == true`, legacy v0 pull AND PEP events MUST be ignored ---
    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let v0_el = build_v0_verifications_element(
        alice_bundle.secret_armored.as_str(),
        &alice_bundle.public_armored,
        dave_jid,
        &dave_key.fingerprint,
    );
    {
        let mut st = state.lock().await;
        // v1 missing on server; only legacy v0 exists.
        st.set_pep_error(alice_jid, VERIFICATION_SETS_NODE, "cancel", "item-not-found");
        st.set_pep_item(alice_jid, LEGACY_VERIFICATIONS_NODE, "current", v0_el.clone());
    }
    store
        .replace_peer_certs(dave_jid, &[peer_cert_record(dave_jid, &dave_key, true)])
        .await
        .unwrap();

    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store.clone(), state.clone(), false).await;
    assert!(
        rt.account(alice_jid)
            .unwrap()
            .openpgp()
            .trust_records()
            .sets_adopted,
        "hydrated account must retain sets_adopted == true"
    );

    // (b1) `SyncVerifications { push: false }` must NOT fall back to legacy v0 when `sets_adopted == true`.
    let _ = rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: alice_jid.into(),
            push: false,
        })
        .await;
    let queried_v0 = state
        .lock()
        .await
        .pep_gets
        .iter()
        .any(|(_, node)| node == LEGACY_VERIFICATIONS_NODE);
    assert!(
        !queried_v0,
        "sync_verifications_pull MUST NOT query legacy v0 node once sets_adopted == true"
    );

    // (b2) Incoming PEP event on legacy v0 node must be ignored when `sets_adopted == true`.
    let mut v0_xml_buf = Vec::new();
    v0_el.write_to(&mut v0_xml_buf).unwrap();
    let v0_xml = String::from_utf8(v0_xml_buf).unwrap();
    srv.inject_raw(&format!(
        "<message xmlns='jabber:client' from='{alice_jid}' to='{alice_jid}/test-res'>\
           <event xmlns='http://jabber.org/protocol/pubsub#event'>\
             <items node='{LEGACY_VERIFICATIONS_NODE}'>\
               <item id='current'>{v0_xml}</item>\
             </items>\
           </event>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // Also test direct `apply_verification_sync_element` with v0 payload when sets_adopted == true
    // even if remote version were bumped (v2 legacy).
    let v0_v2_json = json!({
        "v": 2,
        "version": 99,
        "verifications": {
            dave_jid: dave_key.fingerprint,
        }
    })
    .to_string();
    let v0_v2_armored = encrypt_and_sign(
        alice_bundle.secret_armored.as_str(),
        std::slice::from_ref(&alice_bundle.public_armored),
        &v0_v2_json,
    )
    .unwrap();
    let v0_v2_el = build_verifications_data_element(LEGACY_VERIFICATIONS_NODE, &v0_v2_armored);
    let _ = rt
        .account_mut(alice_jid)
        .unwrap()
        .openpgp_mut()
        .apply_verification_sync_element(&v0_v2_el, store.as_ref())
        .await;

    let dave_trust = rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: alice_jid.into(),
            peer_jid: Some(dave_jid.into()),
        })
        .await
        .unwrap();
    assert_ne!(
        dave_trust["peerKeys"][0]["standing"]["trust"],
        json!("verified"),
        "legacy v0 verification payload must be ignored once sets_adopted == true"
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 8: `pqcPeers` sync backward compat (omit preserves, equal merges earliest, empty clears)
// ============================================================================

#[tokio::test]
async fn pqc_peers_sync_backward_compat_preserve_merge_and_clear() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";

    let store = InMemoryAccountStore::new(alice_jid);
    let mut provider = OpenPgpProvider::new(alice_jid);
    provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap();
    let alice = provider.primary_key().unwrap().clone();

    // Seed version 2 with local pin bob -> 2026-06-10T00:00:00Z.
    let v2_pqc = BTreeMap::from([(bob_jid.to_owned(), "2026-06-10T00:00:00Z".to_owned())]);
    let v2_el = build_v1_verifications_element(
        alice.secret_armored.as_str(),
        &alice.public_armored,
        &BTreeMap::new(),
        2,
        &BTreeMap::new(),
        Some(&v2_pqc),
    );
    provider
        .apply_verification_sync_element(&v2_el, &store)
        .await
        .unwrap();
    assert_eq!(
        provider.trust_records().pqc_peers_map().get(bob_jid).map(String::as_str),
        Some("2026-06-10T00:00:00Z")
    );

    // 1. Newer version (3) OMITTING `pqcPeers` MUST preserve local PQC pins!
    let v3_omit_el = build_v1_verifications_element(
        alice.secret_armored.as_str(),
        &alice.public_armored,
        &BTreeMap::new(),
        3,
        &BTreeMap::new(),
        None,
    );
    provider
        .apply_verification_sync_element(&v3_omit_el, &store)
        .await
        .unwrap();
    assert_eq!(
        provider.trust_records().pqc_peers_map().get(bob_jid).map(String::as_str),
        Some("2026-06-10T00:00:00Z"),
        "newer snapshot omitting pqcPeers must preserve local PQC pins"
    );

    // 2. Equal version (3) merges earliest timestamp for Bob and adds Carol.
    let v3_merge_pqc = BTreeMap::from([
        (bob_jid.to_owned(), "2026-06-01T00:00:00Z".to_owned()),
        (carol_jid.to_owned(), "2026-06-05T00:00:00Z".to_owned()),
    ]);
    let v3_merge_el = build_v1_verifications_element(
        alice.secret_armored.as_str(),
        &alice.public_armored,
        &BTreeMap::new(),
        3,
        &BTreeMap::new(),
        Some(&v3_merge_pqc),
    );
    provider
        .apply_verification_sync_element(&v3_merge_el, &store)
        .await
        .unwrap();
    assert_eq!(
        provider.trust_records().pqc_peers_map().get(bob_jid).map(String::as_str),
        Some("2026-06-01T00:00:00Z"),
        "equal-version merge must keep earliest timestamp"
    );
    assert_eq!(
        provider.trust_records().pqc_peers_map().get(carol_jid).map(String::as_str),
        Some("2026-06-05T00:00:00Z")
    );

    // 3. Newer version (4) with explicit empty `pqcPeers: {}` clears local pins.
    let empty_pqc: BTreeMap<String, String> = BTreeMap::new();
    let v4_clear_el = build_v1_verifications_element(
        alice.secret_armored.as_str(),
        &alice.public_armored,
        &BTreeMap::new(),
        4,
        &BTreeMap::new(),
        Some(&empty_pqc),
    );
    provider
        .apply_verification_sync_element(&v4_clear_el, &store)
        .await
        .unwrap();
    assert!(
        provider.trust_records().pqc_peers_map().is_empty(),
        "newer snapshot with explicit empty pqcPeers: {{}} must clear local pins"
    );
}

// ============================================================================
// Test 9: Foreign-signed v1 AND v0 verification sync payloads rejected
// ============================================================================

#[tokio::test]
async fn verification_sync_rejects_foreign_signed_v1_and_v0_payloads() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";

    let store = InMemoryAccountStore::new(alice_jid);
    let mut alice = OpenPgpProvider::new(alice_jid);
    let alice_pub = alice
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap()
        .public_armored;

    let mallory = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();
    let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    // v1 encrypted to Alice, but signed by attacker Mallory.
    let forged_v1 = build_v1_verifications_element(
        mallory.secret_armored.as_str(),
        &alice_pub,
        &BTreeMap::from([(bob_jid.to_owned(), vec![bob.fingerprint.clone()])]),
        10,
        &BTreeMap::new(),
        None,
    );
    let err_v1 = alice
        .apply_verification_sync_element(&forged_v1, &store)
        .await
        .expect_err("foreign-signed v1 verification sync MUST be rejected");
    assert!(
        err_v1.to_string().to_lowercase().contains("own primary key")
            || err_v1.to_string().to_lowercase().contains("rejected"),
        "unexpected v1 error: {err_v1}"
    );

    // v0 encrypted to Alice, but signed by attacker Mallory.
    let forged_v0 = build_v0_verifications_element(
        mallory.secret_armored.as_str(),
        &alice_pub,
        bob_jid,
        &bob.fingerprint,
    );
    let err_v0 = alice
        .apply_verification_sync_element(&forged_v0, &store)
        .await
        .expect_err("foreign-signed v0 verification sync MUST be rejected");
    assert!(
        err_v0.to_string().to_lowercase().contains("own primary key")
            || err_v0.to_string().to_lowercase().contains("rejected"),
        "unexpected v0 error: {err_v0}"
    );

    assert!(
        alice.trust_records().verified_sets().is_empty(),
        "no trust decisions may be applied from foreign-signed sync payloads"
    );
}

// ============================================================================
// Test 10: Partial stanza error fails closed + UidMismatch deactivates stale cert
// ============================================================================

#[tokio::test]
async fn discover_peer_keys_fails_closed_on_partial_stanza_error_and_deactivates_uid_mismatch() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";

    // --- Part (a): Bob advertises [K1, K2]; K1 succeeds, K2 returns <internal-server-error/> ---
    let bob_k1 = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_k2 = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    let now_iso = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let list_el = build_ox_public_keys_list(&[
        OxPublicKeyMetadata {
            fingerprint: bob_k1.fingerprint.clone(),
            date: now_iso.clone(),
            is_v6: true,
        },
        OxPublicKeyMetadata {
            fingerprint: bob_k2.fingerprint.clone(),
            date: now_iso,
            is_v6: true,
        },
    ]);

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    {
        let mut st = state.lock().await;
        st.set_pep_item(bob_jid, ns::OPENPGP_PUBLIC_KEYS, "current", list_el);
        st.set_pep_item(
            bob_jid,
            ox_public_key_node(&bob_k1.fingerprint),
            "item-k1",
            build_ox_pubkey(&pubkey_raw_bytes(&bob_k1.public_armored)),
        );
        st.set_pep_error(
            bob_jid,
            ox_public_key_node(&bob_k2.fingerprint),
            "wait",
            "internal-server-error",
        );
    }

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store.clone(), state.clone(), false).await;

    rt.dispatch(CoreCommand::GenerateOrUpgradeKey {
        account_jid: alice_jid.into(),
        profile: KeyProfile::V6Pqc,
        publish: false,
        passphrase: None,
    })
    .await
    .unwrap();

    let _disc = rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: alice_jid.into(),
            peer_jid: bob_jid.into(),
        })
        .await;

    // Attempting to send an encrypted message to Bob MUST refuse to encrypt to partial keyset [K1]!
    let send_res = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: alice_jid.into(),
            to: bob_jid.into(),
            body: "must not encrypt partial keyset".into(),
            is_groupchat: false,
            encrypt: true,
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
        .await;
    assert!(
        send_res.is_err(),
        "encrypted send MUST fail closed when peer key discovery hit <internal-server-error/> on K2"
    );
    assert!(
        state.lock().await.sent_messages.is_empty(),
        "no partial-keyset encrypted <message> may be transmitted over XMPP"
    );

    // --- Part (b): Peer cert refresh returning wrong UID (`UidMismatch`) MUST deactivate stale cached cert ---
    let (carol_dual_cert, _) = CertBuilder::general_purpose(Some("xmpp:carol@example.com"))
        .set_profile(Profile::RFC4880)
        .unwrap()
        .set_cipher_suite(CipherSuite::Cv25519)
        .add_userid("xmpp:other@example.com")
        .generate()
        .unwrap();
    let carol_fp = to_xep0373_fingerprint(&carol_dual_cert.fingerprint().to_hex());
    let carol_valid_armored =
        String::from_utf8(carol_dual_cert.armored().to_vec().unwrap()).unwrap();

    // Strip `xmpp:carol@example.com` so the refreshed cert has the SAME fingerprint but ONLY `xmpp:other@example.com`.
    let carol_stripped_cert =
        carol_dual_cert.retain_userids(|ua| ua.userid().value() != b"xmpp:carol@example.com");
    let carol_wrong_uid_armored =
        String::from_utf8(carol_stripped_cert.armored().to_vec().unwrap()).unwrap();

    let openpgp = rt.account_mut(alice_jid).unwrap().openpgp_mut();
    openpgp
        .ingest_peer_pubkey(
            carol_jid,
            Some(&carol_fp),
            carol_valid_armored.as_bytes(),
            store.as_ref(),
        )
        .await
        .expect("initial valid Carol cert must cache as active");
    assert!(openpgp.has_cached_active_peer_key(carol_jid));

    let refresh_err = openpgp
        .ingest_peer_pubkey(
            carol_jid,
            Some(&carol_fp),
            carol_wrong_uid_armored.as_bytes(),
            store.as_ref(),
        )
        .await
        .expect_err("cert refresh with mismatched UID must fail");
    assert!(
        refresh_err.to_string().contains("UID"),
        "expected UID mismatch error, got: {refresh_err}"
    );
    assert!(
        !openpgp.has_cached_active_peer_key(carol_jid),
        "UidMismatch during peer cert refresh MUST deactivate the stale cached cert"
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 11: Non-resumed reconnect invalidates peer key freshness before next send
// ============================================================================

#[tokio::test]
async fn reconnect_invalidates_peer_key_freshness_before_next_encrypted_send() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";

    let bob_old = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_new = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    let t1_iso = (Utc::now() - Duration::minutes(5)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let old_list = build_ox_public_keys_list(&[OxPublicKeyMetadata {
        fingerprint: bob_old.fingerprint.clone(),
        date: t1_iso,
        is_v6: true,
    }]);

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    {
        let mut st = state.lock().await;
        st.set_pep_item(bob_jid, ns::OPENPGP_PUBLIC_KEYS, "current", old_list);
        st.set_pep_item(
            bob_jid,
            ox_public_key_node(&bob_old.fingerprint),
            "item-old",
            build_ox_pubkey(&pubkey_raw_bytes(&bob_old.public_armored)),
        );
    }

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _ev, srv1) =
        connect_strict_account(alice_jid, store.clone(), state.clone(), true).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    // Initial discovery caches Bob's old key.
    let initial_keys = rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: alice_jid.into(),
            peer_jid: bob_jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(initial_keys[0]["fingerprint"], json!(bob_old.fingerprint));

    // Disconnect cleanly (non-resumed reconnect next).
    rt.account_mut(alice_jid).unwrap().disconnect().await.unwrap();
    let _ = srv1.stop().await;

    // While Alice is disconnected, Bob rotates/revokes `bob_old` and publishes ONLY `bob_new` on PEP!
    let t2_iso = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
    let new_list = build_ox_public_keys_list(&[OxPublicKeyMetadata {
        fingerprint: bob_new.fingerprint.clone(),
        date: t2_iso,
        is_v6: true,
    }]);
    {
        let mut st = state.lock().await;
        st.remove_pep_node(bob_jid, &ox_public_key_node(&bob_old.fingerprint));
        st.set_pep_item(bob_jid, ns::OPENPGP_PUBLIC_KEYS, "current", new_list);
        st.set_pep_item(
            bob_jid,
            ox_public_key_node(&bob_new.fingerprint),
            "item-new",
            build_ox_pubkey(&pubkey_raw_bytes(&bob_new.public_armored)),
        );
        st.sent_messages.clear();
    }

    // Fresh non-resumed reconnect!
    let (t2, mut s2) = MockXmppServer::pair();
    let state_for_s2 = state.clone();
    let auth2 = tokio::spawn(async move {
        s2.accept_scram_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "alice@example.com/res2",
            "sm-res-2",
        )
        .await
        .unwrap();
        spawn_strict_prosody_server(s2, alice_jid, state_for_s2)
    });
    rt.account_mut(alice_jid)
        .unwrap()
        .connect_and_bootstrap(Box::new(t2))
        .await
        .unwrap();
    let srv2 = auth2.await.unwrap();
    rt.account_mut(alice_jid)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .unwrap();

    // Send next encrypted message -> MUST refresh Bob's PEP keys and encrypt to `bob_new` (NOT `bob_old`).
    rt.dispatch(CoreCommand::SendMessage {
        account_jid: alice_jid.into(),
        to: bob_jid.into(),
        body: "encrypted after reconnect".into(),
        is_groupchat: false,
        encrypt: true,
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

    // Wait briefly for mock server loop to record the sent stanza.
    tokio::time::sleep(StdDuration::from_millis(50)).await;
    let sent_msgs = state.lock().await.sent_messages.clone();
    assert_eq!(sent_msgs.len(), 1, "expected 1 encrypted message sent");
    let ox_el = sent_msgs[0]
        .get_child("openpgp", ns::OPENPGP)
        .expect("sent message must carry <openpgp>");
    let ox_bytes = B64
        .decode(ox_el.text().chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .unwrap();

    assert!(
        decrypt_and_verify(
            &ox_bytes,
            &[bob_new.secret_armored.as_str()],
            std::slice::from_ref(&alice_pub),
        )
        .is_ok(),
        "post-reconnect encrypted message MUST encrypt to Bob's rotated NEW key"
    );
    assert!(
        decrypt_and_verify(
            &ox_bytes,
            &[bob_old.secret_armored.as_str()],
            std::slice::from_ref(&alice_pub),
        )
        .is_err(),
        "post-reconnect encrypted message MUST NOT encrypt to Bob's stale/revoked OLD key"
    );
    let _ = srv2.stop().await;
}

// ============================================================================
// Test 12: #528 — Peer key discovery falls back to lowercase data node on item-not-found
// ============================================================================

#[tokio::test]
async fn discover_peer_keys_falls_back_to_lowercase_data_node_528() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let upper_fp = to_xep0373_fingerprint(&bob_key.fingerprint);
    let lower_node = format!("{}:{}", ns::OPENPGP_PUBLIC_KEYS, upper_fp.to_ascii_lowercase());

    let list_el = build_ox_public_keys_list(&[OxPublicKeyMetadata {
        fingerprint: upper_fp.clone(),
        date: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        is_v6: true,
    }]);

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    {
        let mut st = state.lock().await;
        st.set_pep_item(bob_jid, ns::OPENPGP_PUBLIC_KEYS, "current", list_el);
        // Uppercase node returns `<item-not-found/>` (default), lowercase node returns Bob's cert!
        st.set_pep_item(
            bob_jid,
            lower_node,
            "lower-item",
            build_ox_pubkey(&pubkey_raw_bytes(&bob_key.public_armored)),
        );
    }

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store, state.clone(), false).await;

    let keys = rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: alice_jid.into(),
            peer_jid: bob_jid.into(),
        })
        .await
        .expect("DiscoverPeerKeys must fall back to lowercase public-keys:<lower_fp> node on <item-not-found/>");
    let arr = keys.as_array().expect("keys array");
    assert_eq!(arr.len(), 1, "expected Bob's key via lowercase node fallback");
    assert_eq!(arr[0]["fingerprint"], json!(upper_fp));
    assert_eq!(arr[0]["isActive"], json!(true));
    assert!(state.lock().await.xep0060_violations.is_empty());
    let _ = srv.stop().await;
}

// ============================================================================
// Test 13: MUC OpenPGP skips member confirmed without keys, fails closed on incomplete
// ============================================================================

#[tokio::test]
async fn muc_openpgp_skips_affiliated_member_confirmed_without_keys_but_fails_closed_on_incomplete() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";
    let dave_jid = "dave@example.com";
    let room = "private@conference.example.com";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    {
        let mut st = state.lock().await;
        st.muc_rooms.insert(
            room.to_owned(),
            MockMucRoomConfig {
                features: vec!["muc_membersonly".into(), "muc_nonanonymous".into()],
                owners: vec![alice_jid.into()],
                admins: vec![],
                members: vec![bob_jid.into(), carol_jid.into()],
            },
        );
        // Carol is explicitly confirmed WITHOUT OpenPGP keys (`item-not-found`).
        st.set_pep_error(carol_jid, ns::OPENPGP_PUBLIC_KEYS, "cancel", "item-not-found");
    }

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_key, true)])
        .await
        .unwrap();

    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store, state.clone(), false).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    join_muc_with_self_presence(&mut rt, &srv, alice_jid, room, "alice").await;
    srv.inject_raw(&format!(
        "<presence xmlns='jabber:client' from='{room}/bob' to='{alice_jid}/test-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item affiliation='member' role='participant' jid='{bob_jid}/dev'/>\
           </x>\
         </presence>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // Part A: Carol confirmed `<item-not-found/>` -> Alice MUST succeed encrypting to Bob + Alice!
    rt.dispatch(CoreCommand::SendMessage {
        account_jid: alice_jid.into(),
        to: room.into(),
        body: "encrypted MUC skipping keyless Carol".into(),
        is_groupchat: true,
        encrypt: true,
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
    .expect("MUC OpenPGP send must skip affiliated member confirmed without keys (<item-not-found/>)");

    tokio::time::sleep(StdDuration::from_millis(50)).await;
    let sent_a = state.lock().await.sent_messages.clone();
    assert_eq!(sent_a.len(), 1, "expected 1 encrypted MUC stanza");
    let ox_b64 = sent_a[0]
        .get_child("openpgp", ns::OPENPGP)
        .expect("MUC message must carry <openpgp>")
        .text();
    let ox_raw = B64
        .decode(ox_b64.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .unwrap();
    assert!(
        decrypt_and_verify(
            &ox_raw,
            &[bob_key.secret_armored.as_str()],
            std::slice::from_ref(&alice_pub),
        )
        .is_ok(),
        "Bob must be able to decrypt the MUC message"
    );

    // Part B: Add affiliated member Dave whose PEP query returns `<remote-server-timeout/>` -> MUST fail closed!
    {
        let mut st = state.lock().await;
        st.sent_messages.clear();
        st.muc_rooms
            .get_mut(room)
            .unwrap()
            .members
            .push(dave_jid.into());
        st.set_pep_error(
            dave_jid,
            ns::OPENPGP_PUBLIC_KEYS,
            "wait",
            "remote-server-timeout",
        );
    }

    let timeout_res = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: alice_jid.into(),
            to: room.into(),
            body: "must fail closed on Dave timeout".into(),
            is_groupchat: true,
            encrypt: true,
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
        .await;
    assert!(
        timeout_res.is_err(),
        "MUC OpenPGP send MUST fail closed when an affiliated member's key query returns <remote-server-timeout/>"
    );
    assert!(
        state.lock().await.sent_messages.is_empty(),
        "no MUC message may be sent when member key discovery is incomplete"
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 14: Key replacement retracts old primary + Retract protects active local primary
// ============================================================================

#[tokio::test]
async fn key_replacement_retracts_old_primary_and_retract_protects_active_local_primary() {
    let alice_jid = "alice@example.com";
    let sibling_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let foreign_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store, state.clone(), false).await;

    // Generate & publish K1 alongside an existing sibling key on PEP.
    {
        let mut st = state.lock().await;
        st.set_pep_item(
            alice_jid,
            ns::OPENPGP_PUBLIC_KEYS,
            "current",
            build_ox_public_keys_list(&[OxPublicKeyMetadata {
                fingerprint: sibling_key.fingerprint.clone(),
                date: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                is_v6: true,
            }]),
        );
    }
    let k1_info = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: true,
            passphrase: None,
        })
        .await
        .unwrap();
    let k1_fp = k1_info["fingerprint"].as_str().unwrap().to_owned();

    // (a) RetractServerPublishedKey targeting own active local primary FP MUST be rejected!
    state.lock().await.pep_deletes.clear();
    let retract_self_err = rt
        .dispatch(CoreCommand::RetractServerPublishedKey {
            account_jid: alice_jid.into(),
            fingerprint: k1_fp.clone(),
        })
        .await
        .expect_err("RetractServerPublishedKey MUST reject retracting own active local primary key");
    assert!(
        !retract_self_err.to_string().is_empty(),
        "expected non-empty error when retracting active local primary"
    );
    assert!(
        state.lock().await.pep_deletes.is_empty(),
        "rejected RetractServerPublishedKey must not send PEP <delete>"
    );

    // Helper to read the latest published `<public-keys-list>` fingerprints from server state.
    let current_published_fps = |st: &StrictServerState| -> Vec<String> {
        st.pep_publishes
            .iter()
            .rev()
            .find(|(node, _, _)| node == ns::OPENPGP_PUBLIC_KEYS)
            .and_then(|(_, _, el)| parse_ox_public_keys_list(el))
            .unwrap_or_default()
            .into_iter()
            .map(|e| to_xep0373_fingerprint(&e.fingerprint))
            .collect()
    };

    // (b1) RotatePrimaryKey(publish: true) MUST retract replaced K1 from PEP public-keys list.
    let k2_info = rt
        .dispatch(CoreCommand::RotatePrimaryKey {
            account_jid: alice_jid.into(),
            profile: Some(KeyProfile::V6Pqc),
            publish: true,
        })
        .await
        .unwrap();
    let k2_fp = k2_info["fingerprint"].as_str().unwrap().to_owned();
    assert_ne!(k1_fp, k2_fp);
    {
        let st = state.lock().await;
        let fps = current_published_fps(&st);
        assert!(
            fps.iter().any(|f| fingerprints_equal(f, &k2_fp)),
            "RotatePrimaryKey must publish new primary K2"
        );
        assert!(
            !fps.iter().any(|f| fingerprints_equal(f, &k1_fp)),
            "RotatePrimaryKey MUST retract old primary K1 from public-keys list (found {fps:?})"
        );
    }

    // (b2) GenerateOrUpgradeKey(publish: true) MUST retract replaced K2 from PEP public-keys list.
    let k3_info = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: true,
            passphrase: None,
        })
        .await
        .unwrap();
    let k3_fp = k3_info["fingerprint"].as_str().unwrap().to_owned();
    assert_ne!(k2_fp, k3_fp);
    {
        let st = state.lock().await;
        let fps = current_published_fps(&st);
        assert!(
            fps.iter().any(|f| fingerprints_equal(f, &k3_fp)),
            "GenerateOrUpgradeKey must publish new primary K3"
        );
        assert!(
            !fps.iter().any(|f| fingerprints_equal(f, &k2_fp)),
            "GenerateOrUpgradeKey MUST retract old primary K2 from public-keys list (found {fps:?})"
        );
    }

    // (b3) ResolveOwnKeyConflict("overwriteServer") MUST retract the conflicting server key.
    {
        let mut st = state.lock().await;
        st.set_pep_item(
            alice_jid,
            ns::OPENPGP_PUBLIC_KEYS,
            "current",
            build_ox_public_keys_list(&[OxPublicKeyMetadata {
                fingerprint: foreign_key.fingerprint.clone(),
                date: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                is_v6: true,
            }]),
        );
    }
    let probe = rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: alice_jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(probe["ownKeyConflict"]["kind"], json!("primary-mismatch"));

    rt.dispatch(CoreCommand::ResolveOwnKeyConflict {
        account_jid: alice_jid.into(),
        strategy: "overwriteServer".into(),
        passphrase: None,
    })
    .await
    .unwrap();
    {
        let st = state.lock().await;
        let fps = current_published_fps(&st);
        assert!(
            fps.iter().any(|f| fingerprints_equal(f, &k3_fp)),
            "overwriteServer must publish local primary K3"
        );
        assert!(
            !fps.iter()
                .any(|f| fingerprints_equal(f, &foreign_key.fingerprint)),
            "ResolveOwnKeyConflict(overwriteServer) MUST retract conflicting server key (found {fps:?})"
        );
    }
    let _ = srv.stop().await;
}

// ============================================================================
// Test 15: #1021 — Restore legacy NFKD passphrase backup heals server copy verbatim
// ============================================================================

#[tokio::test]
async fn restore_backup_with_legacy_nfkd_passphrase_heals_server_copy_verbatim() {
    let alice_jid = "alice@example.com";
    let verbatim_pass = "My  Legacy  Passphrase  2026";
    let legacy_pass = legacy_normalize_passphrase(verbatim_pass);
    assert_ne!(
        verbatim_pass, legacy_pass,
        "test passphrase must differ between verbatim and legacy NFKD forms"
    );

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let legacy_backup_armored =
        encrypt_tsks_with_passphrase(&[alice_key.secret_armored.as_str()], &legacy_pass, false)
            .unwrap();
    let legacy_raw = B64
        .decode(base64_encode_openpgp_block(&legacy_backup_armored).unwrap())
        .unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    {
        let mut st = state.lock().await;
        st.set_pep_item(
            alice_jid,
            ns::OPENPGP_SECRET_KEY,
            "current",
            build_ox_secretkey(&legacy_raw),
        );
    }

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store, state.clone(), false).await;

    let restored = rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: alice_jid.into(),
            passphrase: verbatim_pass.into(),
            source: BackupSource::Pep,
        })
        .await
        .expect("RestoreBackup must succeed via legacy NFKD fallback");
    assert_eq!(restored["usedLegacyNormalization"], json!(true));
    assert_eq!(
        restored["primaryKey"]["fingerprint"],
        json!(alice_key.fingerprint)
    );

    // Server MUST have received a re-published healed `<secretkey>` encrypted under the VERBATIM passphrase!
    let healed_payload = state
        .lock()
        .await
        .pep_publishes
        .iter()
        .rev()
        .find(|(node, _, _)| node == ns::OPENPGP_SECRET_KEY)
        .map(|(_, _, el)| el.clone())
        .expect("restoring a legacy NFKD server backup MUST heal/re-publish urn:xmpp:openpgp:0:secret-key");

    let healed_raw = parse_ox_secretkey(&healed_payload).unwrap();
    let healed_armored =
        base64_decode_openpgp_block(&B64.encode(&healed_raw), OpenPgpBlockKind::Message).unwrap();
    let healed_tsks = decrypt_all_tsks_with_passphrase(&healed_armored, verbatim_pass)
        .expect("healed server backup MUST decrypt under the verbatim passphrase without legacy fallback");
    assert!(
        !healed_tsks.is_empty(),
        "healed backup must contain recovered TSK"
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 16: ProbeRemoteIdentity rejects empty or corrupt `<secretkey>` payloads
// ============================================================================

#[tokio::test]
async fn probe_remote_identity_rejects_corrupt_or_empty_secretkey() {
    let alice_jid = "alice@example.com";
    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store, state.clone(), false).await;

    // Case A: Empty `<secretkey xmlns='urn:xmpp:openpgp:0'/>` MUST report `hasSecretKeyBackup == false`.
    {
        let mut st = state.lock().await;
        st.set_pep_item(
            alice_jid,
            ns::OPENPGP_SECRET_KEY,
            "current",
            Element::builder("secretkey", ns::OPENPGP).build(),
        );
    }
    let res_empty = rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: alice_jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(
        res_empty["hasSecretKeyBackup"],
        json!(false),
        "empty <secretkey/> must NOT report hasSecretKeyBackup == true"
    );

    // Case B: Non-base64 garbage `<secretkey>not-valid!!!</secretkey>` MUST report `hasSecretKeyBackup == false`.
    {
        let mut st = state.lock().await;
        st.set_pep_item(
            alice_jid,
            ns::OPENPGP_SECRET_KEY,
            "current",
            Element::builder("secretkey", ns::OPENPGP)
                .append("not-valid!!!")
                .build(),
        );
    }
    let res_corrupt = rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: alice_jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(
        res_corrupt["hasSecretKeyBackup"],
        json!(false),
        "corrupt non-base64 <secretkey> must NOT report hasSecretKeyBackup == true"
    );

    // Case C (positive sanity): Real OpenPGP backup bytes report `hasSecretKeyBackup == true`.
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let valid_backup =
        encrypt_tsks_with_passphrase(&[alice_key.secret_armored.as_str()], "valid-pw", true)
            .unwrap();
    let valid_raw = B64
        .decode(base64_encode_openpgp_block(&valid_backup).unwrap())
        .unwrap();
    {
        let mut st = state.lock().await;
        st.set_pep_item(
            alice_jid,
            ns::OPENPGP_SECRET_KEY,
            "current",
            build_ox_secretkey(&valid_raw),
        );
    }
    let res_valid = rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: alice_jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(res_valid["hasSecretKeyBackup"], json!(true));
    let _ = srv.stop().await;
}

// ============================================================================
// Test 17: Clock-skew future signature (>1h) is transient, NOT permanently scrubbed
// ============================================================================

#[tokio::test]
async fn clock_skew_future_signature_is_transient_not_permanent_rejection() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_key, true)])
        .await
        .unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store.clone(), state, false).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    // Sign with creation time 2 hours in the future (exceeds +1h clock skew tolerance).
    let inner = "<payload xmlns='jabber:client'><body>future clock skew message</body></payload>";
    let signcrypt = wrap_for_signcrypt(inner, &[alice_jid.to_owned()], Utc::now()).unwrap();
    let future_sig_time = now_system_time() + StdDuration::from_secs(2 * 3600);
    let armored = encrypt_and_sign_at(
        bob_key.secret_armored.as_str(),
        &[alice_pub],
        &signcrypt,
        future_sig_time,
    )
    .unwrap();
    let ox_b64 = base64_encode_openpgp_block(&armored).unwrap();

    srv.inject_raw(&format!(
        "<message xmlns='jabber:client' type='chat' id='ox-future-sig-1' from='{bob_jid}/phone' to='{alice_jid}'>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{ox_b64}</openpgp>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    let stored = store
        .get_message_in_conversation(bob_jid, "ox-future-sig-1")
        .await
        .unwrap()
        .expect("future-signature OX message must be stored");
    assert_eq!(
        stored.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Rejected)
    );
    assert!(
        stored.raw_xml.is_some(),
        "clock-skew future signature (>1h) is transient and MUST keep raw_xml for retry (not permanently scrubbed)"
    );
    let _ = srv.stop().await;
}

// ============================================================================
// Test 18: Locked key with trust seal OR account holds returns `AwaitingKey`
// ============================================================================

#[tokio::test]
async fn locked_key_with_seal_or_holds_returns_awaiting_key() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let bob_fp = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    // Case A: Primary key locked (`None`), empty decisions & pqcPeers, non-empty `account_holds`.
    let store_holds = InMemoryAccountStore::new(alice_jid);
    let mut records_with_holds = empty_trust_records();
    records_with_holds.account_holds = Some(BTreeMap::from([(
        bob_jid.to_owned(),
        vec![bob_fp.to_owned()],
    )]));
    store_holds
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&records_with_holds).unwrap(),
        )
        .await
        .unwrap();

    let mut provider_a = OpenPgpProvider::new(alice_jid);
    provider_a.load_from_store(&store_holds).await.unwrap();
    assert_eq!(
        provider_a.trust_verdict().status,
        TrustStateStatus::AwaitingKey,
        "locked key with account_holds MUST report AwaitingKey (not Uninitialized)"
    );

    // Case B: Primary key locked (`None`), empty decisions/holds/pqcPeers, but a trust seal exists.
    let store_seal = InMemoryAccountStore::new(alice_jid);
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let empty_recs = empty_trust_records();
    let sealed = seal_trust_state_armored(
        &empty_recs,
        alice_key.secret_armored.as_str(),
        &alice_key.public_armored,
        Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    )
    .unwrap();
    store_seal
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&empty_recs).unwrap(),
        )
        .await
        .unwrap();
    store_seal
        .put_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY, sealed.as_bytes())
        .await
        .unwrap();
    store_seal
        .put_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_WRITTEN_STORAGE_KEY, b"1")
        .await
        .unwrap();

    let mut provider_b = OpenPgpProvider::new(alice_jid);
    provider_b.load_from_store(&store_seal).await.unwrap();
    assert_eq!(
        provider_b.trust_verdict().status,
        TrustStateStatus::AwaitingKey,
        "locked key with an existing trust seal MUST report AwaitingKey (not Uninitialized)"
    );
}

// ============================================================================
// Test 19: Inactive peer key respects `inactive_at` for deferred live AND archived
// ============================================================================

#[tokio::test]
async fn inactive_peer_key_respects_inactive_at_for_archived_and_deferred_live() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let vault_pw = "inactive-at-unlock-pass";

    let bob_k1 = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_k2 = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    store
        .replace_peer_certs(bob_jid, &[peer_cert_record(bob_jid, &bob_k1, true)])
        .await
        .unwrap();

    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store.clone(), state, false).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: Some(vault_pw.into()),
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    // Lock Alice's vault while Bob's K1 is STILL active.
    rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: alice_jid.into(),
    })
    .await
    .unwrap();

    // (a) Deferred live message signed by K1 while K1 was active!
    let live_sent_at = Utc::now();
    let live_b64 = build_ox_b64(
        bob_k1.secret_armored.as_str(),
        std::slice::from_ref(&alice_pub),
        &[alice_jid.to_owned()],
        "deferred live signed while K1 active",
        live_sent_at,
    );
    srv.inject_raw(&format!(
        "<message xmlns='jabber:client' type='chat' id='live-before-retire' from='{bob_jid}/dev' to='{alice_jid}'>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{live_b64}</openpgp>\
         </message>"
    ));
    rt.pump_account(alice_jid).await.unwrap();

    // Sleep briefly so K1's retirement timestamp is strictly AFTER `live_before_retire`'s receipt time.
    tokio::time::sleep(StdDuration::from_millis(50)).await;

    // Bob rotates to K2, retiring K1 (`is_active: true -> false`).
    {
        let openpgp = rt.account_mut(alice_jid).unwrap().openpgp_mut();
        openpgp
            .ingest_peer_pubkey(
                bob_jid,
                Some(&bob_k2.fingerprint),
                bob_k2.public_armored.as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        openpgp
            .ingest_peer_key_list(
                bob_jid,
                &[OxPublicKeyMetadata {
                    fingerprint: bob_k2.fingerprint.clone(),
                    date: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    is_v6: true,
                }],
                store.as_ref(),
            )
            .await
            .unwrap();
    }

    // Unlock Alice -> deferred live message signed while K1 was active MUST still verify!
    rt.dispatch(CoreCommand::UnlockOpenPgp {
        account_jid: alice_jid.into(),
        passphrase: vault_pw.into(),
    })
    .await
    .unwrap();

    let live_msg = store
        .get_message_in_conversation(bob_jid, "live-before-retire")
        .await
        .unwrap()
        .expect("deferred live message must exist");
    assert_eq!(live_msg.body, "deferred live signed while K1 active");
    assert_eq!(
        live_msg.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Tofu),
        "deferred live message signed before K1 was retired MUST verify on retry (got {:?})",
        live_msg.security
    );
    assert_eq!(
        live_msg
            .security
            .as_ref()
            .and_then(|s| s.fingerprint.as_deref()),
        Some(bob_k1.fingerprint.as_str())
    );

    // (b) Archived message with `<time/>` AFTER K1 was retired MUST NOT verify!
    let post_retire_time = Utc::now() + Duration::hours(2);
    let post_retire_b64 = build_ox_b64(
        bob_k1.secret_armored.as_str(),
        &[alice_pub],
        &[alice_jid.to_owned()],
        "archived after K1 retired",
        post_retire_time,
    );
    let post_retire_bytes = B64.decode(&post_retire_b64).unwrap();
    let arch_ctx = SigncryptValidationContext {
        from_retry: false,
        from_archive: true,
        archive_timestamp: Some(post_retire_time),
    };
    let arch_res = rt
        .account_mut(alice_jid)
        .unwrap()
        .openpgp_mut()
        .decrypt_ox_message(
            bob_jid,
            alice_jid,
            &post_retire_bytes,
            &arch_ctx,
            store.as_ref(),
        )
        .await;
    match arch_res {
        Err(_) => {}
        Ok(dec) => {
            assert!(
                !dec.signature_verified && dec.security.trust == MessageTrust::Untrusted,
                "archived message stamped AFTER K1 retirement MUST NOT verify (got verified={}, trust={:?})",
                dec.signature_verified,
                dec.security.trust
            );
        }
    }
    let _ = srv.stop().await;
}

// ============================================================================
// Test 20: Security Hardening Parity Matrix (7 critical invariants)
// ============================================================================

#[tokio::test]
async fn security_hardening_parity_matrix() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let carol_jid = "carol@example.com";

    let bob_pqc = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_classical = generate_key("xmpp:bob@example.com", KeyProfile::V4Cv25519).unwrap();

    let store = Arc::new(InMemoryAccountStore::new(alice_jid));
    let state = Arc::new(Mutex::new(StrictServerState::default()));
    let (mut rt, _ev, srv) =
        connect_strict_account(alice_jid, store.clone(), state, false).await;

    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();
    let alice_bundle = rt
        .account(alice_jid)
        .unwrap()
        .openpgp()
        .primary_key()
        .unwrap()
        .clone();

    // ------------------------------------------------------------------------
    // 20.1: Unsigned / forged OX with malformed inner XML fails closed BEFORE signcrypt parse
    // ------------------------------------------------------------------------
    {
        let unsigned_malformed =
            encrypt_unsigned(std::slice::from_ref(&alice_pub), "<not-signcrypt><broken").unwrap();
        let err = rt
            .account_mut(alice_jid)
            .unwrap()
            .openpgp_mut()
            .decrypt_ox_message(
                bob_jid,
                alice_jid,
                unsigned_malformed.as_bytes(),
                &SigncryptValidationContext::default(),
                store.as_ref(),
            )
            .await
            .expect_err("unsigned malformed XML OX must fail closed before signcrypt parse");
        assert!(
            err.to_string().to_lowercase().contains("unsigned"),
            "unsigned malformed OX must fail on signature check before XML parse, got: {err}"
        );

        // Bad/forged signature (future sig time >1h -> SignatureStatus::Bad) with malformed XML
        // must also fail on signature verification before signcrypt XML parse!
        let openpgp = rt.account_mut(alice_jid).unwrap().openpgp_mut();
        openpgp
            .ingest_peer_pubkey(
                bob_jid,
                Some(&bob_pqc.fingerprint),
                bob_pqc.public_armored.as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        let bad_sig_malformed = encrypt_and_sign_at(
            bob_pqc.secret_armored.as_str(),
            std::slice::from_ref(&alice_pub),
            "<not-signcrypt><broken",
            now_system_time() + StdDuration::from_secs(3 * 3600),
        )
        .unwrap();
        let bad_err = openpgp
            .decrypt_ox_message(
                bob_jid,
                alice_jid,
                bad_sig_malformed.as_bytes(),
                &SigncryptValidationContext::default(),
                store.as_ref(),
            )
            .await
            .expect_err("SignatureStatus::Bad with malformed XML must fail closed before signcrypt parse");
        assert!(
            bad_err.to_string().to_lowercase().contains("signature"),
            "SignatureStatus::Bad malformed OX must fail on signature check before XML parse, got: {bad_err}"
        );
    }

    // ------------------------------------------------------------------------
    // 20.2: `own_key_conflict` active blocks outbound encrypted send
    // ------------------------------------------------------------------------
    {
        let foreign = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
        rt.account_mut(alice_jid)
            .unwrap()
            .openpgp_mut()
            .evaluate_own_key_conflict(
                &[OxPublicKeyMetadata {
                    fingerprint: foreign.fingerprint,
                    date: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
                    is_v6: true,
                }],
                None,
            );
        let conflict_err = rt
            .dispatch(CoreCommand::SendMessage {
                account_jid: alice_jid.into(),
                to: bob_jid.into(),
                body: "blocked by own_key_conflict".into(),
                is_groupchat: false,
                encrypt: true,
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
            .expect_err("active own_key_conflict MUST block outbound encrypted send");
        assert_eq!(conflict_err.code(), "encryption_required");
        // Clear conflict for remaining checks.
        rt.account_mut(alice_jid)
            .unwrap()
            .openpgp_mut()
            .set_own_key_conflict(None);
    }

    // ------------------------------------------------------------------------
    // 20.3: Peer with BOTH active PQC cert and active classical cert:
    //       outbound encryption encrypts ONLY to PQC cert (no classical PKESK leak)
    // ------------------------------------------------------------------------
    {
        let openpgp = rt.account_mut(alice_jid).unwrap().openpgp_mut();
        openpgp
            .ingest_peer_pubkey(
                bob_jid,
                Some(&bob_classical.fingerprint),
                bob_classical.public_armored.as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        let body = Element::builder("body", ns::JABBER_CLIENT)
            .append("pqc only no classical leak")
            .build();
        let enc = openpgp
            .encrypt_ox_message(&[bob_jid.to_owned()], &[body], false, store.as_ref())
            .await
            .unwrap();
        assert!(enc.used_pqc);
        assert!(
            enc.recipient_fingerprints
                .iter()
                .any(|fp| fingerprints_equal(fp, &bob_pqc.fingerprint)),
            "must encrypt to Bob's PQC cert"
        );
        assert!(
            !enc.recipient_fingerprints
                .iter()
                .any(|fp| fingerprints_equal(fp, &bob_classical.fingerprint)),
            "must NOT include Bob's classical cert when PQC cert is active"
        );
        assert!(
            decrypt_and_verify(
                &enc.raw_bytes,
                &[bob_classical.secret_armored.as_str()],
                std::slice::from_ref(&alice_pub),
            )
            .is_err(),
            "classical key MUST NOT be able to decrypt (no classical PKESK leak)"
        );
        assert!(
            decrypt_and_verify(
                &enc.raw_bytes,
                &[bob_pqc.secret_armored.as_str()],
                std::slice::from_ref(&alice_pub),
            )
            .is_ok(),
            "PQC key must decrypt cleanly"
        );
    }

    // ------------------------------------------------------------------------
    // 20.4: Self-outgoing Carbon `<sent>` validates `<to/>` against conversation peer
    //       (NOT own JID) and rejects mismatched `<to/>`
    // ------------------------------------------------------------------------
    {
        // Valid Carbon `<sent>` to Bob with `<signcrypt><to jid='bob@example.com'/>` -> Verified.
        let valid_carbon_b64 = build_ox_b64(
            alice_bundle.secret_armored.as_str(),
            &[bob_pqc.public_armored.clone(), alice_pub.clone()],
            &[bob_jid.to_owned()],
            "valid carbon sent to bob",
            Utc::now(),
        );
        srv.inject_raw(&format!(
            "<message xmlns='jabber:client' from='{alice_jid}' to='{alice_jid}/test-res'>\
               <sent xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' type='chat' id='carbon-sent-ok' from='{alice_jid}/other-dev' to='{bob_jid}'>\
                     <openpgp xmlns='urn:xmpp:openpgp:0'>{valid_carbon_b64}</openpgp>\
                   </message>\
                 </forwarded>\
               </sent>\
             </message>"
        ));
        rt.pump_account(alice_jid).await.unwrap();

        let ok_carbon = store
            .get_message_in_conversation(bob_jid, "carbon-sent-ok")
            .await
            .unwrap()
            .expect("valid Carbon <sent> must be stored");
        assert_eq!(ok_carbon.body, "valid carbon sent to bob");
        assert_eq!(
            ok_carbon.security.as_ref().map(|s| s.trust),
            Some(MessageTrust::Verified)
        );

        // Mismatched Carbon `<sent>` whose outer `to='bob@example.com'` carries `<signcrypt><to jid='alice@example.com'/>` -> REJECTED!
        let bad_carbon_b64 = build_ox_b64(
            alice_bundle.secret_armored.as_str(),
            &[bob_pqc.public_armored.clone(), alice_pub.clone()],
            &[alice_jid.to_owned()],
            "reflected carbon to own jid",
            Utc::now(),
        );
        srv.inject_raw(&format!(
            "<message xmlns='jabber:client' from='{alice_jid}' to='{alice_jid}/test-res'>\
               <sent xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' type='chat' id='carbon-sent-bad' from='{alice_jid}/other-dev' to='{bob_jid}'>\
                     <openpgp xmlns='urn:xmpp:openpgp:0'>{bad_carbon_b64}</openpgp>\
                   </message>\
                 </forwarded>\
               </sent>\
             </message>"
        ));
        rt.pump_account(alice_jid).await.unwrap();

        let bad_carbon = store
            .get_message_in_conversation(bob_jid, "carbon-sent-bad")
            .await
            .unwrap()
            .expect("rejected Carbon <sent> placeholder stored");
        assert_eq!(
            bad_carbon.security.as_ref().map(|s| s.trust),
            Some(MessageTrust::Rejected),
            "Carbon <sent> with <signcrypt><to/> addressing own JID instead of conversation peer MUST be rejected"
        );
        assert_ne!(bad_carbon.body, "reflected carbon to own jid");
    }

    // ------------------------------------------------------------------------
    // 20.5: `import_secret_key` rejects sign-only key with no encryption subkey
    // ------------------------------------------------------------------------
    {
        let (sign_only_cert, _) = CertBuilder::new()
            .set_profile(Profile::RFC4880)
            .unwrap()
            .set_cipher_suite(CipherSuite::Cv25519)
            .add_userid("xmpp:alice@example.com")
            .add_signing_subkey()
            .generate()
            .unwrap();
        let sign_only_tsk =
            String::from_utf8(sign_only_cert.as_tsk().armored().to_vec().unwrap()).unwrap();
        // Sanity check: confirm `Cert::from_bytes` has secret material and no encryption subkey.
        assert!(Cert::from_bytes(sign_only_tsk.as_bytes()).unwrap().is_tsk());

        let sign_only_store = InMemoryAccountStore::new(alice_jid);
        let mut import_provider = OpenPgpProvider::new(alice_jid);
        let import_res = import_provider
            .import_secret_key(&sign_only_tsk, "", false, &sign_only_store)
            .await;
        assert!(
            import_res.is_err(),
            "import_secret_key MUST reject a sign-only key with no encryption subkey"
        );
    }

    // ------------------------------------------------------------------------
    // 20.6: Decoy peer key arrival retains pending `missing-key` message instead of permanently rejecting
    // ------------------------------------------------------------------------
    {
        let carol_real = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();
        let carol_decoy = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();

        let carol_b64 = build_ox_b64(
            carol_real.secret_armored.as_str(),
            std::slice::from_ref(&alice_pub),
            &[alice_jid.to_owned()],
            "carol message awaiting real key",
            Utc::now(),
        );
        srv.inject_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='carol-missing-key-1' from='{carol_jid}/dev' to='{alice_jid}'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{carol_b64}</openpgp>\
             </message>"
        ));
        rt.pump_account(alice_jid).await.unwrap();

        let before_decoy = store
            .get_message_in_conversation(carol_jid, "carol-missing-key-1")
            .await
            .unwrap()
            .expect("missing-key message stored");
        assert_eq!(
            before_decoy.security.as_ref().map(|s| s.trust),
            Some(MessageTrust::Untrusted)
        );
        assert!(before_decoy.raw_xml.is_some());

        // Decoy peer key arrives and redecrypt runs -> MUST retain pending `missing-key` message!
        rt.account_mut(alice_jid)
            .unwrap()
            .openpgp_mut()
            .ingest_peer_pubkey(
                carol_jid,
                Some(&carol_decoy.fingerprint),
                carol_decoy.public_armored.as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        rt.account_mut(alice_jid)
            .unwrap()
            .redecrypt_pending_messages()
            .await
            .unwrap();

        let after_decoy = store
            .get_message_in_conversation(carol_jid, "carol-missing-key-1")
            .await
            .unwrap()
            .expect("pending missing-key message must remain after decoy key");
        assert_eq!(
            after_decoy.security.as_ref().map(|s| s.trust),
            Some(MessageTrust::Untrusted),
            "decoy key arrival must NOT turn missing-key message into permanent Rejected"
        );
        assert!(
            after_decoy.raw_xml.is_some(),
            "decoy key arrival must retain raw_xml so real key can still verify it"
        );

        // Now real key arrives -> upgrades cleanly to Tofu with verified fingerprint!
        rt.account_mut(alice_jid)
            .unwrap()
            .openpgp_mut()
            .ingest_peer_pubkey(
                carol_jid,
                Some(&carol_real.fingerprint),
                carol_real.public_armored.as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        rt.account_mut(alice_jid)
            .unwrap()
            .redecrypt_pending_messages()
            .await
            .unwrap();

        let after_real = store
            .get_message_in_conversation(carol_jid, "carol-missing-key-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_real.body, "carol message awaiting real key");
        assert_eq!(
            after_real.security.as_ref().map(|s| s.trust),
            Some(MessageTrust::Tofu)
        );
        assert_eq!(
            after_real
                .security
                .as_ref()
                .and_then(|s| s.fingerprint.as_deref()),
            Some(carol_real.fingerprint.as_str())
        );
    }

    // ------------------------------------------------------------------------
    // 20.7: `PeerKeySummary` exposes non-empty `public_armored` for active peer keys
    //       (iOS NSE notification verifier contract)
    // ------------------------------------------------------------------------
    {
        let summaries = rt
            .account_mut(alice_jid)
            .unwrap()
            .openpgp_mut()
            .peer_key_summaries(bob_jid, store.as_ref())
            .await
            .unwrap();
        let serialized = serde_json::to_value(&summaries).unwrap();
        let active_items: Vec<&serde_json::Value> = serialized
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["isActive"] == json!(true))
            .collect();
        assert!(!active_items.is_empty(), "Bob must have active peer keys");
        for item in active_items {
            let armored = item["publicArmored"].as_str().unwrap_or("");
            assert!(
                armored.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
                "PeerKeySummary must expose non-empty public_armored (publicArmored) for active peer keys (got {item})"
            );
        }
    }

    let _ = srv.stop().await;
}

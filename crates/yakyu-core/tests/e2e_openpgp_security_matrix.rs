//! Comprehensive End-to-End OpenPGP / XEP-0373 / XEP-0374 / RFC 9980 PQC Security Test Matrix.
//!
//! Every test exercises real Sequoia OpenPGP cryptography (RFC 4880 v4, RFC 9580 v6, RFC 9980
//! ML-DSA + ML-KEM PQC), real `AccountSession` / `OpenPgpProvider`, real `SqliteAccountStore`
//! (strictly inside `tempfile::TempDir`), and real `MockXmppServer` wire stanzas.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use minidom::Element;
use sequoia_openpgp::{
    cert::Cert,
    parse::Parse as _,
    policy::StandardPolicy,
    serialize::stream::{Armorer, Encryptor, LiteralWriter, Message as PgpMessage, Recipient, Signer},
};
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};

use yakyu_core::e2ee::{
    build_ox_body_element, build_verifications_data_element, parse_verifications_data_element,
    PQC_DOWNGRADE_NOTE,
};
use yakyu_core::{
    AccountConfig, BackupDestination, BackupSource, ConversationKind, CoreCommand, CoreError,
    OpenPgpProvider, OwnKeyConflictInfo, TrustAction, YakyuRuntime,
};
use yakyu_openpgp::{
    base64_encode_openpgp_block, build_trust_state_seal_payload, clear_cert_cache,
    decrypt_all_tsks_with_legacy_fallback, decrypt_and_verify, empty_trust_records,
    encode_verification_sets_payload, encrypt_and_sign, encrypt_and_sign_at,
    encrypt_tsks_with_passphrase, encrypt_unsigned, fingerprints_equal, format_aesgcm_url,
    generate_key, is_aesgcm_uri, key_standing, legacy_normalize_passphrase, lock_secret_key,
    now_system_time, parse_aesgcm_url, parse_trust_records, prepare_passphrase,
    rotate_encryption_subkey, seal_trust_state_armored, serialize_trust_records,
    to_xep0373_fingerprint, unwrap_signcrypt, validate_cert, validate_signcrypt_envelope,
    verify_trust_state_seal_armored, verify_trust_state_seal_payload, wrap_for_signcrypt,
    KeyBundle, KeyDecision, KeyProfile, KeyTrustLevel, KeyTrustRecord, NotUsedReason,
    SignatureStatus, SigncryptError, SigncryptValidationContext, TrustStateStatus,
    LEGACY_VERIFICATIONS_NODE, OUTER_SIGNATURE_NOTE, TRUST_RECORDS_STORAGE_KEY,
    TRUST_SEAL_STORAGE_KEY, VERIFICATION_SETS_NODE,
};
use yakyu_store::{
    AccountStore, AttachmentRecord, ConversationRecord, DeliveryState, ForwardedCopyRecord,
    MessageRecord, MessageSecurity, MessageTrust, PeerCertCacheRecord, SqliteAccountStore,
    KV_NS_OPENPGP_KEYS, KV_NS_OPENPGP_TRUST,
};
use yakyu_xmpp::stanza::pep::OxPublicKeyMetadata;
use yakyu_xmpp::{MockXmppServer, ScramMechanism, TransportFrame};

const ALICE: &str = "alice@example.com";
const BOB: &str = "bob@example.com";
const CAROL: &str = "carol@example.com";
const DAVE: &str = "dave@example.com";
const ERIN: &str = "erin@example.com";
const MALLORY: &str = "mallory@example.com";
const ROOM: &str = "vault@conference.example.com";
const KV_NS_ARCHIVED_OX: &str = "archived-ox-messages";

// Valid 64-hex (v6) and 40-hex (v4) synthetic orphaned fingerprints.
const ORPHAN_V6_A: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
const ORPHAN_V6_B: &str = "FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210";
const ORPHAN_V6_C: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ORPHAN_V4_A: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

// ============================================================================
// Shared OnceLock Cryptographic Fixture Bank (Real Sequoia Keys & Backups)
// ============================================================================

struct KeyBank {
    alice_pqc: KeyBundle,
    alice_pqc_2: KeyBundle,
    alice_pqc_high: KeyBundle,
    alice_v6: KeyBundle,
    alice_v4: KeyBundle,
    alice_sibling_pqc: KeyBundle,
    alice_sibling_v4: KeyBundle,
    alice_pqc_locked_pw: String,
    bob_pqc: KeyBundle,
    bob_pqc_2: KeyBundle,
    bob_v6: KeyBundle,
    bob_v4: KeyBundle,
    carol_pqc: KeyBundle,
    dave_pqc: KeyBundle,
    dave_v4: KeyBundle,
    erin_pqc: KeyBundle,
    mallory_pqc: KeyBundle,
    alice_backup_aead: String,
    alice_backup_cfb: String,
    alice_backup_legacy_nfkd: String,
    alice_backup_multi_aead: String,
    alice_backup_multi_cfb: String,
}

const FIXTURE_PASS: &str = "Correct-Horse-Battery-99!";
const LEGACY_RAW_PASS: &str = "Café  Legacy  Pass";

fn bank() -> &'static KeyBank {
    static BANK: OnceLock<KeyBank> = OnceLock::new();
    BANK.get_or_init(|| {
        let alice_pqc = generate_key(&format!("xmpp:{ALICE}"), KeyProfile::V6Pqc).unwrap();
        let alice_pqc_2 = generate_key(&format!("xmpp:{ALICE}"), KeyProfile::V6Pqc).unwrap();
        let alice_pqc_high = generate_key(&format!("xmpp:{ALICE}"), KeyProfile::V6PqcHigh).unwrap();
        let alice_v6 = generate_key(&format!("xmpp:{ALICE}"), KeyProfile::V6Cv25519).unwrap();
        let alice_v4 = generate_key(&format!("xmpp:{ALICE}"), KeyProfile::V4Cv25519).unwrap();
        let alice_sibling_pqc = generate_key(&format!("xmpp:{ALICE}"), KeyProfile::V6Pqc).unwrap();
        let alice_sibling_v4 =
            generate_key(&format!("xmpp:{ALICE}"), KeyProfile::V4Cv25519).unwrap();
        let alice_pqc_locked_pw =
            lock_secret_key(alice_pqc.secret_armored.as_str(), FIXTURE_PASS).unwrap();

        let bob_pqc = generate_key(&format!("xmpp:{BOB}"), KeyProfile::V6Pqc).unwrap();
        let bob_pqc_2 = generate_key(&format!("xmpp:{BOB}"), KeyProfile::V6Pqc).unwrap();
        let bob_v6 = generate_key(&format!("xmpp:{BOB}"), KeyProfile::V6Cv25519).unwrap();
        let bob_v4 = generate_key(&format!("xmpp:{BOB}"), KeyProfile::V4Cv25519).unwrap();
        let carol_pqc = generate_key(&format!("xmpp:{CAROL}"), KeyProfile::V6Pqc).unwrap();
        let dave_pqc = generate_key(&format!("xmpp:{DAVE}"), KeyProfile::V6Pqc).unwrap();
        let dave_v4 = generate_key(&format!("xmpp:{DAVE}"), KeyProfile::V4Cv25519).unwrap();
        let erin_pqc = generate_key(&format!("xmpp:{ERIN}"), KeyProfile::V6Pqc).unwrap();
        let mallory_pqc = generate_key(&format!("xmpp:{MALLORY}"), KeyProfile::V6Pqc).unwrap();

        let alice_backup_aead =
            encrypt_tsks_with_passphrase(&[alice_pqc.secret_armored.as_str()], FIXTURE_PASS, true)
                .unwrap();
        let alice_backup_cfb = encrypt_tsks_with_passphrase(
            &[alice_pqc.secret_armored.as_str()],
            FIXTURE_PASS,
            false,
        )
        .unwrap();
        let legacy_norm = legacy_normalize_passphrase(LEGACY_RAW_PASS);
        let alice_backup_legacy_nfkd = encrypt_tsks_with_passphrase(
            &[alice_pqc.secret_armored.as_str()],
            &legacy_norm,
            false,
        )
        .unwrap();
        let alice_backup_multi_aead = encrypt_tsks_with_passphrase(
            &[
                alice_pqc.secret_armored.as_str(),
                alice_v6.secret_armored.as_str(),
                alice_v4.secret_armored.as_str(),
            ],
            FIXTURE_PASS,
            true,
        )
        .unwrap();
        let alice_backup_multi_cfb = encrypt_tsks_with_passphrase(
            &[
                alice_pqc.secret_armored.as_str(),
                alice_v4.secret_armored.as_str(),
            ],
            FIXTURE_PASS,
            false,
        )
        .unwrap();

        KeyBank {
            alice_pqc,
            alice_pqc_2,
            alice_pqc_high,
            alice_v6,
            alice_v4,
            alice_sibling_pqc,
            alice_sibling_v4,
            alice_pqc_locked_pw,
            bob_pqc,
            bob_pqc_2,
            bob_v6,
            bob_v4,
            carol_pqc,
            dave_pqc,
            dave_v4,
            erin_pqc,
            mallory_pqc,
            alice_backup_aead,
            alice_backup_cfb,
            alice_backup_legacy_nfkd,
            alice_backup_multi_aead,
            alice_backup_multi_cfb,
        }
    })
}

// ============================================================================
// Programmable Mock XMPP Server + SQLite AccountStore E2E Harness
// ============================================================================

#[derive(Clone)]
enum PepResponse {
    ItemsXml(String),
    EmptyItems,
    Error(&'static str, &'static str),
    OneShot(Box<PepResponse>, Box<PepResponse>),
}

#[derive(Clone)]
struct MockRoomConfig {
    features: Vec<String>,
    identity_type: String,
    owners: Vec<String>,
    admins: Vec<String>,
    members: Vec<String>,
}

impl MockRoomConfig {
    fn secure_members_only(owners: &[&str], members: &[&str]) -> Self {
        Self {
            features: vec!["muc_membersonly".into(), "muc_nonanonymous".into()],
            identity_type: "text".into(),
            owners: owners.iter().map(|s| (*s).to_owned()).collect(),
            admins: Vec::new(),
            members: members.iter().map(|s| (*s).to_owned()).collect(),
        }
    }
}

#[derive(Default)]
struct MockServerState {
    /// Keyed by `(target_bare_jid, node_name)`.
    pep: HashMap<(String, String), PepResponse>,
    rooms: HashMap<String, MockRoomConfig>,
    received_iqs: Vec<Element>,
    published_nodes: HashMap<(String, String), Element>,
}

impl MockServerState {
    fn set_pep(&mut self, jid: &str, node: &str, resp: PepResponse) {
        self.pep
            .insert((jid.to_ascii_lowercase(), node.to_owned()), resp);
    }

    fn set_pep_key_list(&mut self, jid: &str, entries: &[(&str, bool, &str)]) {
        let mut inner = String::from("<public-keys-list xmlns='urn:xmpp:openpgp:0'>");
        for (fp, is_v6, date) in entries {
            let attr = if *is_v6 || fp.len() == 64 {
                "v6-fingerprint"
            } else {
                "v4-fingerprint"
            };
            inner.push_str(&format!(
                "<pubkey-metadata {attr}='{fp}' date='{date}'/>"
            ));
        }
        inner.push_str("</public-keys-list>");
        self.set_pep(
            jid,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::ItemsXml(format!("<item id='current'>{inner}</item>")),
        );
    }

    fn set_pep_pubkey(&mut self, jid: &str, fp: &str, key: &KeyBundle, lowercase_node: bool) {
        let b64 = base64_encode_openpgp_block(&key.public_armored).unwrap();
        let node_fp = if lowercase_node {
            fp.to_ascii_lowercase()
        } else {
            fp.to_ascii_uppercase()
        };
        let node = format!("{}:{node_fp}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS);
        self.set_pep(
            jid,
            &node,
            PepResponse::ItemsXml(format!(
                "<item id='2026-01-01T00:00:00Z'><pubkey xmlns='urn:xmpp:openpgp:0'><data>{b64}</data></pubkey></item>"
            )),
        );
    }

    fn set_pep_peer_bundle(&mut self, jid: &str, key: &KeyBundle) {
        self.set_pep_key_list(jid, &[(&key.fingerprint, key.version >= 6, "2026-05-01T00:00:00Z")]);
        self.set_pep_pubkey(jid, &key.fingerprint, key, false);
    }

    fn set_pep_secret_backup(&mut self, jid: &str, backup_armored: &str) {
        let b64 = base64_encode_openpgp_block(backup_armored).unwrap();
        self.set_pep(
            jid,
            yakyu_xmpp::ns::OPENPGP_SECRET_KEY,
            PepResponse::ItemsXml(format!(
                "<item id='current'><secretkey xmlns='urn:xmpp:openpgp:0'>{b64}</secretkey></item>"
            )),
        );
    }

    fn set_pep_verifications(&mut self, jid: &str, node: &str, armored: &str) {
        let encoded = B64.encode(armored.as_bytes());
        self.set_pep(
            jid,
            node,
            PepResponse::ItemsXml(format!(
                "<item id='current'><verifications-data xmlns='{node}'><data>{encoded}</data></verifications-data></item>"
            )),
        );
    }
}

struct MockHarness {
    _tmp: TempDir,
    rt: YakyuRuntime,
    store: Arc<SqliteAccountStore>,
    state: Arc<Mutex<MockServerState>>,
    inject_tx: mpsc::UnboundedSender<(String, oneshot::Sender<()>)>,
    sent_msg_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Element>>,
    _server_task: tokio::task::JoinHandle<()>,
}

impl MockHarness {
    async fn connect(jid: &str) -> Self {
        Self::connect_with_state(jid, MockServerState::default()).await
    }

    async fn connect_with_state(jid: &str, initial_state: MockServerState) -> Self {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(SqliteAccountStore::open_in_dir(tmp.path(), jid).unwrap());
        let state = Arc::new(Mutex::new(initial_state));
        let (transport, mut server) = MockXmppServer::pair();
        let (inject_tx, mut inject_rx) =
            mpsc::unbounded_channel::<(String, oneshot::Sender<()>)>();
        let (sent_msg_tx, sent_msg_rx) = mpsc::unbounded_channel::<Element>();

        let jid_owned = jid.to_owned();
        let localpart = jid.split('@').next().unwrap().to_owned();
        let domain = jid.split('@').nth(1).unwrap().to_owned();
        let bound = format!("{jid_owned}/test-res");
        let state_bg = Arc::clone(&state);

        let server_task = tokio::spawn(async move {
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

            loop {
                tokio::select! {
                    biased;
                    maybe_inj = inject_rx.recv() => {
                        match maybe_inj {
                            Some((xml, ack)) => {
                                let _ = server.send_raw(&xml);
                                let _ = ack.send(());
                            }
                            None => break,
                        }
                    }
                    frame_res = server.next_client_frame() => {
                        match frame_res {
                            Ok(Some(TransportFrame::Element(el))) => {
                                if el.name() == "message" {
                                    let _ = sent_msg_tx.send(el);
                                } else if el.name() == "iq" {
                                    let reply = handle_mock_iq(&state_bg, &jid_owned, &domain, el);
                                    let _ = server.send_raw(&reply);
                                }
                            }
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => break,
                        }
                    }
                }
            }
        });

        let mut rt = YakyuRuntime::new();
        let cfg = AccountConfig::new(jid, Some("pw".into()));
        rt.add_account_with_transport_and_store(
            cfg,
            Arc::clone(&store) as Arc<dyn AccountStore>,
            Box::new(transport),
            true,
        )
        .await
        .unwrap();
        rt.account_mut(jid)
            .unwrap()
            .flush_background_bootstrap()
            .await
            .unwrap();

        Self {
            _tmp: tmp,
            rt,
            store,
            state,
            inject_tx,
            sent_msg_rx: tokio::sync::Mutex::new(sent_msg_rx),
            _server_task: server_task,
        }
    }

    async fn load_key(&mut self, jid: &str, key: &KeyBundle) {
        self.rt
            .dispatch(CoreCommand::ImportSecretKey {
                account_jid: jid.into(),
                armored: key.secret_armored.as_str().to_owned(),
                passphrase: String::new(),
                as_secondary: false,
            })
            .await
            .unwrap();
    }

    async fn load_secondary_key(&mut self, jid: &str, key: &KeyBundle) {
        self.rt
            .dispatch(CoreCommand::ImportSecretKey {
                account_jid: jid.into(),
                armored: key.secret_armored.as_str().to_owned(),
                passphrase: String::new(),
                as_secondary: true,
            })
            .await
            .unwrap();
    }

    async fn inject_and_pump(&mut self, jid: &str, xml: &str) {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.inject_tx.send((xml.to_owned(), ack_tx)).unwrap();
        ack_rx.await.unwrap();
        self.rt.pump_account(jid).await.unwrap();
    }

    async fn next_sent_message(&self) -> Element {
        let mut rx = self.sent_msg_rx.lock().await;
        tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("timed out waiting for client <message>")
            .expect("mock server message channel closed")
    }

    async fn join_room_with_occupants(
        &mut self,
        account_jid: &str,
        room_jid: &str,
        own_nick: &str,
        occupants: &[(&str, &str, Option<&str>, bool)],
    ) {
        self.rt
            .dispatch(CoreCommand::JoinMuc {
                account_jid: account_jid.into(),
                room_jid: room_jid.into(),
                nick: own_nick.into(),
                password: None,
                max_stanzas: None,
            })
            .await
            .unwrap();
        for (nick, affiliation, real_jid, is_self) in occupants {
            let jid_attr = match real_jid {
                Some(rj) => format!(" jid='{rj}'"),
                None => String::new(),
            };
            let status_xml = if *is_self {
                "<status code='110'/>"
            } else {
                ""
            };
            let pres = format!(
                "<presence xmlns='jabber:client' from='{room_jid}/{nick}' to='{account_jid}/test-res'>\
                   <x xmlns='http://jabber.org/protocol/muc#user'>\
                     <item affiliation='{affiliation}' role='participant'{jid_attr}/>\
                     {status_xml}\
                   </x>\
                 </presence>"
            );
            self.inject_and_pump(account_jid, &pres).await;
        }
    }

    fn received_iqs(&self) -> Vec<Element> {
        self.state.lock().unwrap().received_iqs.clone()
    }
}

fn handle_mock_iq(
    state_mtx: &Arc<Mutex<MockServerState>>,
    own_jid: &str,
    domain: &str,
    iq: Element,
) -> String {
    let id = iq.attr("id").unwrap_or("iq-1").to_owned();
    let to_attr = iq.attr("to").map(str::to_owned);
    let from_attr = to_attr
        .as_deref()
        .map(|t| format!(" from='{t}'"))
        .unwrap_or_default();

    let mut st = state_mtx.lock().unwrap();
    st.received_iqs.push(iq.clone());

    if iq.get_child("query", yakyu_xmpp::ns::ROSTER).is_some() {
        return format!(
            "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'><query xmlns='jabber:iq:roster'/></iq>"
        );
    }
    if iq.get_child("query", yakyu_xmpp::ns::MAM).is_some() {
        return format!(
            "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
        );
    }
    if iq.get_child("query", yakyu_xmpp::ns::DISCO_INFO).is_some() {
        if let Some(ref target) = to_attr {
            if let Some(room) = st.rooms.get(&target.to_ascii_lowercase()) {
                let feats: String = room
                    .features
                    .iter()
                    .map(|f| format!("<feature var='{f}'/>"))
                    .collect();
                let id_type = &room.identity_type;
                return format!(
                    "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'>\
                       <query xmlns='http://jabber.org/protocol/disco#info'>\
                         <identity category='conference' type='{id_type}' name='Room'/>\
                         {feats}\
                       </query>\
                     </iq>"
                );
            }
        }
        if to_attr.as_deref() == Some(domain) {
            return format!(
                "<iq xmlns='jabber:client' type='result' from='{domain}' id='{id}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <feature var='urn:xmpp:mam:2'/>\
                     <feature var='urn:xmpp:carbons:2'/>\
                   </query>\
                 </iq>"
            );
        }
        return format!(
            "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>"
        );
    }
    if iq.get_child("query", yakyu_xmpp::ns::DISCO_ITEMS).is_some() {
        return format!(
            "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"
        );
    }
    if let Some(admin_q) = iq.get_child("query", yakyu_xmpp::ns::MUC_ADMIN) {
        if let Some(ref target) = to_attr {
            let aff = admin_q
                .get_child("item", yakyu_xmpp::ns::MUC_ADMIN)
                .and_then(|i| i.attr("affiliation"))
                .unwrap_or("");
            let items_xml = if let Some(room) = st.rooms.get(&target.to_ascii_lowercase()) {
                let list = match aff {
                    "owner" => &room.owners,
                    "admin" => &room.admins,
                    "member" => &room.members,
                    _ => &room.admins,
                };
                list.iter()
                    .map(|j| format!("<item affiliation='{aff}' jid='{j}'/>"))
                    .collect::<String>()
            } else {
                String::new()
            };
            return format!(
                "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'><query xmlns='http://jabber.org/protocol/muc#admin'>{items_xml}</query></iq>"
            );
        }
    }
    if let Some(pubsub) = iq.get_child("pubsub", yakyu_xmpp::ns::PUBSUB) {
        let target_jid = to_attr
            .as_deref()
            .unwrap_or(own_jid)
            .to_ascii_lowercase();
        if let Some(items_req) = pubsub.get_child("items", yakyu_xmpp::ns::PUBSUB) {
            let node = items_req.attr("node").unwrap_or("").to_owned();
            let key = (target_jid, node.clone());
            let resp = match st.pep.get(&key).cloned() {
                Some(PepResponse::OneShot(first, next)) => {
                    st.pep.insert(key, *next);
                    *first
                }
                Some(other) => other,
                None => PepResponse::Error("cancel", "item-not-found"),
            };
            return match resp {
                PepResponse::ItemsXml(inner) => format!(
                    "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='{node}'>{inner}</items></pubsub></iq>"
                ),
                PepResponse::EmptyItems => format!(
                    "<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='{node}'/></pubsub></iq>"
                ),
                PepResponse::Error(err_type, cond) => format!(
                    "<iq xmlns='jabber:client' type='error'{from_attr} id='{id}'><error type='{err_type}'><{cond} xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"
                ),
                PepResponse::OneShot(_, _) => unreachable!(),
            };
        }
        if let Some(pub_el) = pubsub.get_child("publish", yakyu_xmpp::ns::PUBSUB) {
            let node = pub_el.attr("node").unwrap_or("").to_owned();
            st.published_nodes.insert((target_jid, node), iq.clone());
            return format!("<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'/>");
        }
    }
    format!("<iq xmlns='jabber:client' type='result'{from_attr} id='{id}'/>")
}

fn make_send_cmd(to: &str, body: &str, is_groupchat: bool, encrypt: bool) -> CoreCommand {
    CoreCommand::SendMessage {
        account_jid: ALICE.into(),
        to: to.into(),
        body: body.into(),
        is_groupchat,
        encrypt,
        reply_to: None,
        reply_fallback_author: None,
        reply_fallback_body: None,
        reply_from_encrypted: false,
        attachments: Vec::new(),
        forwarded: None,
        references: Vec::new(),
        mention_all: false,
        thread: None,
        allow_pqc_downgrade: false,
        existing_id: None,
    }
}

fn make_peer_cert_record(peer_jid: &str, key: &KeyBundle, is_active: bool) -> PeerCertCacheRecord {
    PeerCertCacheRecord {
        peer_jid: peer_jid.to_owned(),
        fingerprint: key.fingerprint.clone(),
        public_armored: key.public_armored.clone(),
        created_at: Some(key.created_at.clone()),
        is_active,
        inactive_at: if is_active { None } else { Some(1_000) },
        is_post_quantum: key.is_post_quantum,
        version: key.version,
        primary_algorithm: key.primary_algorithm.clone(),
        encryption_algorithms: key.encryption_algorithms.clone(),
        fetched_at_ms: 1_000,
    }
}

fn extract_ox_bytes(msg: &Element) -> Vec<u8> {
    let b64 = msg
        .get_child("openpgp", yakyu_xmpp::ns::OPENPGP)
        .expect("wire message must contain <openpgp xmlns='urn:xmpp:openpgp:0'>")
        .text();
    B64.decode(b64.trim()).expect("valid OX base64")
}

#[allow(clippy::too_many_arguments)]
fn build_ox_wire_stanza(
    id: &str,
    from: &str,
    to: &str,
    msg_type: &str,
    sender_key: &KeyBundle,
    recipient_pubs: &[String],
    inner_payload: &str,
    envelope_to: &[&str],
    stamp: DateTime<Utc>,
) -> String {
    let to_vec: Vec<String> = envelope_to.iter().map(|s| (*s).to_owned()).collect();
    let signcrypt = wrap_for_signcrypt(inner_payload, &to_vec, stamp).unwrap();
    let armored = encrypt_and_sign(sender_key.secret_armored.as_str(), recipient_pubs, &signcrypt)
        .unwrap();
    let b64 = base64_encode_openpgp_block(&armored).unwrap();
    format!(
        "<message xmlns='jabber:client' type='{msg_type}' id='{id}' from='{from}' to='{to}'>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp>\
         </message>"
    )
}

fn build_encrypt_then_sign_armored(
    signer_key: &KeyBundle,
    recipient_key: &KeyBundle,
    plaintext: &str,
) -> String {
    let policy = StandardPolicy::new();
    let now = now_system_time();
    let signer_cert = Cert::from_bytes(signer_key.secret_armored.as_bytes()).unwrap();
    let recip_cert = Cert::from_bytes(recipient_key.public_armored.as_bytes()).unwrap();

    let mut inner_encrypted = Vec::new();
    {
        let recipients: Vec<Recipient> = recip_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .map(Recipient::from)
            .collect();
        let msg = PgpMessage::new(&mut inner_encrypted);
        let msg = Encryptor::for_recipients(msg, recipients).build().unwrap();
        let mut literal = LiteralWriter::new(msg).build().unwrap();
        literal.write_all(plaintext.as_bytes()).unwrap();
        literal.finalize().unwrap();
    }
    let mut outer_signed = Vec::new();
    {
        let signer_kp = signer_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_signing()
            .secret()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()
            .unwrap();
        let msg = PgpMessage::new(&mut outer_signed);
        let msg = Armorer::new(msg).build().unwrap();
        let mut signer = Signer::new(msg, signer_kp)
            .unwrap()
            .creation_time(now)
            .build()
            .unwrap();
        signer.write_all(&inner_encrypted).unwrap();
        signer.finalize().unwrap();
    }
    String::from_utf8(outer_signed).unwrap()
}

fn make_sqlite_provider(jid: &str) -> (TempDir, SqliteAccountStore, OpenPgpProvider) {
    let dir = TempDir::new().unwrap();
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    let provider = OpenPgpProvider::new(jid);
    (dir, store, provider)
}

#[allow(clippy::too_many_arguments)]
fn make_msg_record(
    id: &str,
    account_jid: &str,
    conv_jid: &str,
    sender_jid: &str,
    body: &str,
    timestamp_ms: i64,
    security: Option<MessageSecurity>,
    raw_xml: Option<String>,
) -> MessageRecord {
    MessageRecord {
        id: id.to_owned(),
        account_jid: account_jid.to_owned(),
        conversation_jid: conv_jid.to_owned(),
        stanza_id: Some(format!("sid-{id}")),
        origin_id: Some(id.to_owned()),
        sender_jid: sender_jid.to_owned(),
        sender_nick: None,
        occupant_id: None,
        outgoing: sender_jid == account_jid,
        body: body.to_owned(),
        timestamp_ms,
        edited_at_ms: None,
        retracted: false,
        reply_to_id: None,
        reply_to_sender: None,
        attachments: Vec::new(),
        reactions: Vec::new(),
        security,
        delivery_state: DeliveryState::Delivered,
        raw_xml,
        extras: None,
    }
}

fn make_conv_record(
    account_jid: &str,
    jid: &str,
    kind: ConversationKind,
    room_require_openpgp: bool,
) -> ConversationRecord {
    ConversationRecord {
        account_jid: account_jid.to_owned(),
        jid: jid.to_owned(),
        kind,
        name: None,
        avatar_hash: None,
        last_message_id: None,
        last_message_preview: None,
        last_message_at: None,
        unread_count: 0,
        mention_count: 0,
        pinned: false,
        muted: false,
        archived: false,
        room_require_openpgp,
        draft_text: None,
    }
}

// ============================================================================
// SECTION 1: EXACT BUG 2A / 2B SEND-BLOCKER & PEP DISCOVERY MATRIX (52 TESTS)
// ============================================================================

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_orphaned_404_upper_succeeds_and_encrypts() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("cancel", "item-not-found"),
        );
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                ORPHAN_V6_A.to_ascii_lowercase()
            ),
            PepResponse::Error("cancel", "item-not-found"),
        );
    }

    h.rt.dispatch(make_send_cmd(BOB, "bug2a upper 404 ok", false, true))
        .await
        .expect("1:1 OX send MUST succeed when peer lists valid fp + orphaned 404 fp");
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));

    let wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.decrypted_with_pqc);
    assert!(dec.plaintext.contains("bug2a upper 404 ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_orphaned_404_lower_succeeds_and_encrypts() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let lower_orphan = ORPHAN_V6_B.to_ascii_lowercase();
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (&lower_orphan, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
    }
    let keys = h
        .rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: ALICE.into(),
            peer_jid: BOB.into(),
        })
        .await
        .unwrap();
    assert_eq!(keys.as_array().unwrap().len(), 1);
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));

    h.rt.dispatch(make_send_cmd(BOB, "bug2a lower 404 ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.plaintext.contains("bug2a lower 404 ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_v4_plus_orphaned_404_v4_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_v4.fingerprint, false, "2026-05-01T00:00:00Z"),
                (ORPHAN_V4_A, false, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_v4.fingerprint, &b.bob_v4, false);
    }
    h.rt.dispatch(make_send_cmd(BOB, "v4 orphan ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_v4.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_v4.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.plaintext.contains("v4 orphan ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_empty_node_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::EmptyItems,
        );
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                ORPHAN_V6_A.to_ascii_lowercase()
            ),
            PepResponse::EmptyItems,
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "empty node fp ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.plaintext.contains("empty node fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_empty_data_tag_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::ItemsXml(
                "<item id='1'><pubkey xmlns='urn:xmpp:openpgp:0'><data/></pubkey></item>".into(),
            ),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "empty data tag ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.plaintext.contains("empty data tag ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_forbidden_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("auth", "forbidden"),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "forbidden sibling fp ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.plaintext.contains("forbidden sibling fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_not_authorized_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("auth", "not-authorized"),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "not-authorized fp ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("not-authorized fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_subscription_required_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("auth", "subscription-required"),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "sub-required fp ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("sub-required fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_service_unavailable_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("cancel", "service-unavailable"),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "svc-unavail fp ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("svc-unavail fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_feature_not_implemented_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("cancel", "feature-not-implemented"),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "feat-not-impl fp ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("feat-not-impl fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_bad_request_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("modify", "bad-request"),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "bad-request fp ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("bad-request fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_malformed_xml_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("modify", "malformed-xml"),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "malformed-xml fp ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("malformed-xml fp ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_bad_armor_garbage_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let garbage_b64 = B64.encode(b"definitely-not-a-valid-openpgp-cert-packet");
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::ItemsXml(format!(
                "<item id='bad'><pubkey xmlns='urn:xmpp:openpgp:0'><data>{garbage_b64}</data></pubkey></item>"
            )),
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "bad armor sibling ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("bad armor sibling ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_wrong_uid_cert_fp_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (&b.mallory_pqc.fingerprint, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        // Mallory's cert carries UID xmpp:mallory@example.com, NOT xmpp:bob@example.com.
        st.set_pep_pubkey(BOB, &b.mallory_pqc.fingerprint, &b.mallory_pqc, false);
    }
    h.rt.dispatch(make_send_cmd(BOB, "wrong uid excluded ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    let ox_bytes = extract_ox_bytes(&wire);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("wrong uid excluded ok"));
    assert!(
        decrypt_and_verify(
            &ox_bytes,
            &[b.mallory_pqc.secret_armored.as_str()],
            std::slice::from_ref(&b.alice_pqc.public_armored),
        )
        .is_err(),
        "Mallory's UID-mismatched cert MUST NOT be encrypted to"
    );
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_fp_mismatch_cert_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        // Serve bob_pqc_2 under ORPHAN_V6_A node -> fingerprint mismatch!
        st.set_pep_pubkey(BOB, ORPHAN_V6_A, &b.bob_pqc_2, false);
    }
    h.rt.dispatch(make_send_cmd(BOB, "fp mismatch excluded ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    let ox_bytes = extract_ox_bytes(&wire);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("fp mismatch excluded ok"));
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc_2.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_err());
}

#[tokio::test]
async fn bug2a_dm_peer_list_valid_plus_multiple_orphans_mixed_errors_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (ORPHAN_V6_A, true, "2026-03-01T00:00:00Z"),
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_B, true, "2026-02-01T00:00:00Z"),
                (ORPHAN_V6_C, true, "2026-01-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_A}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("cancel", "item-not-found"),
        );
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_B}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::Error("auth", "forbidden"),
        );
        st.set_pep(
            BOB,
            &format!("{}:{ORPHAN_V6_C}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::EmptyItems,
        );
    }
    h.rt.dispatch(make_send_cmd(BOB, "multi orphan ok", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("multi orphan ok"));
}

#[tokio::test]
async fn bug2a_dm_peer_list_all_orphaned_404_fails_closed_on_send() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (ORPHAN_V6_A, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_B, true, "2026-04-01T00:00:00Z"),
            ],
        );
    }
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "cannot encrypt to zero valid keys", false, true))
        .await
        .expect_err("all-orphaned 1:1 send must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2a_dm_peer_list_empty_marks_confirmed_no_keys_and_blocks_1to1_send() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(BOB, &[]);
    }
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "no keys", false, true))
        .await
        .expect_err("1:1 send to keyless peer must fail closed");
    assert_eq!(err.code(), "encryption_required");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_confirmed_no_keys(BOB));
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
}

#[tokio::test]
async fn bug2a_dm_peer_list_item_not_found_marks_confirmed_no_keys_and_blocks_1to1_send() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "404 list", false, true))
        .await
        .expect_err("1:1 send to 404 list peer must fail closed");
    assert_eq!(err.code(), "encryption_required");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_confirmed_no_keys(BOB));
}

#[tokio::test]
async fn bug2a_dm_transient_remote_server_timeout_on_cached_fp_reuses_cache_and_sends() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    // First populate Bob's key cleanly via live PEP discovery.
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
    })
    .await
    .unwrap();
    // Now simulate a transient remote-server-timeout on Bob's already-cached key node.
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.bob_pqc.fingerprint
            ),
            PepResponse::Error("wait", "remote-server-timeout"),
        );
    }
    let summaries = h
        .rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: ALICE.into(),
            peer_jid: BOB.into(),
        })
        .await
        .expect("transient error on ALREADY-CACHED fp MUST reuse cached cert");
    assert_eq!(summaries.as_array().unwrap().len(), 1);
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));

    h.rt.dispatch(make_send_cmd(BOB, "cached survives timeout", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("cached survives timeout"));
}

#[tokio::test]
async fn bug2a_dm_transient_internal_server_error_on_cached_fp_reuses_cache_and_sends() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
    })
    .await
    .unwrap();
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.bob_pqc.fingerprint
            ),
            PepResponse::Error("wait", "internal-server-error"),
        );
    }
    h.rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
    })
    .await
    .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    h.rt.dispatch(make_send_cmd(BOB, "cached survives 500", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("cached survives 500"));
}

#[tokio::test]
async fn bug2a_dm_transient_resource_constraint_on_cached_fp_reuses_cache_and_sends() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
    })
    .await
    .unwrap();
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.bob_pqc.fingerprint
            ),
            PepResponse::Error("wait", "resource-constraint"),
        );
    }
    h.rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
    })
    .await
    .unwrap();
    h.rt.dispatch(make_send_cmd(BOB, "cached survives constraint", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("cached survives constraint"));
}

#[tokio::test]
async fn bug2a_dm_transient_timeout_on_uncached_fp_marks_incomplete_and_fails_closed() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (&b.bob_pqc_2.fingerprint, true, "2026-05-02T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.bob_pqc_2.fingerprint
            ),
            PepResponse::Error("wait", "remote-server-timeout"),
        );
    }
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "must fail closed on uncached timeout", false, true))
        .await
        .expect_err("transient timeout on brand-new uncached fp MUST fail closed");
    assert_eq!(err.code(), "encryption_required");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
}

#[tokio::test]
async fn bug2a_dm_transient_timeout_on_uncached_fp_recovers_immediately_without_60s_cooldown() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let b64_2 = base64_encode_openpgp_block(&b.bob_pqc_2.public_armored).unwrap();
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (&b.bob_pqc_2.fingerprint, true, "2026-05-02T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.bob_pqc_2.fingerprint
            ),
            PepResponse::OneShot(
                Box::new(PepResponse::Error("wait", "remote-server-timeout")),
                Box::new(PepResponse::ItemsXml(format!(
                    "<item id='2'><pubkey xmlns='urn:xmpp:openpgp:0'><data>{b64_2}</data></pubkey></item>"
                ))),
            ),
        );
    }

    // Attempt 1 fails closed because bob_pqc_2 timed out.
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "attempt 1", false, true))
        .await
        .expect_err("first send must fail closed");
    assert_eq!(err.code(), "encryption_required");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));

    // Attempt 2 IMMEDIATELY (within milliseconds, NO 60s cooldown lockout!) succeeds and encrypts to BOTH keys!
    h.rt.dispatch(make_send_cmd(BOB, "immediate retry recovered", false, true))
        .await
        .expect("immediate retry after transient incomplete failure MUST NOT be blocked by 60s cooldown");
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    let ox_bytes = extract_ox_bytes(&wire);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("immediate retry recovered"));
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc_2.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("immediate retry recovered"));
}

#[tokio::test]
async fn bug2a_dm_transient_internal_error_on_uncached_fp_recovers_immediately_on_next_send() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let b64 = base64_encode_openpgp_block(&b.bob_pqc.public_armored).unwrap();
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(BOB, &[(&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z")]);
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.bob_pqc.fingerprint
            ),
            PepResponse::OneShot(
                Box::new(PepResponse::Error("wait", "internal-server-error")),
                Box::new(PepResponse::ItemsXml(format!(
                    "<item id='1'><pubkey xmlns='urn:xmpp:openpgp:0'><data>{b64}</data></pubkey></item>"
                ))),
            ),
        );
    }
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "first fail", false, true))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
    h.rt.dispatch(make_send_cmd(BOB, "second pass", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("second pass"));
}

#[tokio::test]
async fn bug2a_dm_transient_list_error_marks_incomplete_and_recovers_immediately() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let list_xml = format!(
        "<item id='current'><public-keys-list xmlns='urn:xmpp:openpgp:0'><pubkey-metadata v6-fingerprint='{}' date='2026-05-01T00:00:00Z'/></public-keys-list></item>",
        b.bob_pqc.fingerprint
    );
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep(
            BOB,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::OneShot(
                Box::new(PepResponse::Error("wait", "remote-server-timeout")),
                Box::new(PepResponse::ItemsXml(list_xml)),
            ),
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
    }
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "list blip", false, true))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));

    h.rt.dispatch(make_send_cmd(BOB, "list recovered", false, true))
        .await
        .unwrap();
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(BOB));
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("list recovered"));
}

#[tokio::test]
async fn bug2a_dm_case_insensitive_528_lowercase_node_fallback_v6_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(BOB, &[(&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z")]);
        // Only lowercase node exists; uppercase returns default item-not-found!
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, true);
    }
    h.rt.dispatch(make_send_cmd(BOB, "528 lowercase v6 ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.decrypted_with_pqc);
    assert!(dec.plaintext.contains("528 lowercase v6 ok"));
}

#[tokio::test]
async fn bug2a_dm_case_insensitive_528_lowercase_node_fallback_v4_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(BOB, &[(&b.bob_v4.fingerprint, false, "2026-05-01T00:00:00Z")]);
        st.set_pep_pubkey(BOB, &b.bob_v4.fingerprint, &b.bob_v4, true);
    }
    h.rt.dispatch(make_send_cmd(BOB, "528 lowercase v4 ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_v4.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_v4.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("528 lowercase v4 ok"));
}

#[tokio::test]
async fn bug2a_dm_case_insensitive_528_empty_upper_falls_back_to_lowercase_node() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(BOB, &[(&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z")]);
        st.set_pep(
            BOB,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.bob_pqc.fingerprint.to_ascii_uppercase()
            ),
            PepResponse::EmptyItems,
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, true);
    }
    h.rt.dispatch(make_send_cmd(BOB, "empty upper fallback ok", false, true))
        .await
        .unwrap();
    let wire = h.next_sent_message().await;
    assert!(decrypt_and_verify(
        &extract_ox_bytes(&wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("empty upper fallback ok"));
}

#[tokio::test]
async fn bug2a_dm_valid_plus_528_lowercase_second_device_encrypts_to_both() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (&b.bob_pqc_2.fingerprint, true, "2026-05-02T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep_pubkey(BOB, &b.bob_pqc_2.fingerprint, &b.bob_pqc_2, true);
    }
    h.rt.dispatch(make_send_cmd(BOB, "dual device 528 ok", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("dual device 528 ok"));
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc_2.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("dual device 528 ok"));
}

#[tokio::test]
async fn bug2b_muc_member_forbidden_no_prior_keys_treated_keyless_send_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep(
            CAROL,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::Error("auth", "forbidden"),
        );
    }
    h.join_room_with_occupants(
        ALICE,
        ROOM,
        "alice",
        &[
            ("alice", "owner", Some(ALICE), true),
            ("bob", "member", Some(BOB), false),
        ],
    )
    .await;

    h.rt.dispatch(make_send_cmd(ROOM, "muc forbidden keyless ok", true, true))
        .await
        .expect("MUC send MUST succeed when 1 unsubscribed member returns PEP <forbidden/>");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_confirmed_no_keys(CAROL));
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(CAROL));

    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.plaintext.contains("muc forbidden keyless ok"));
}

#[tokio::test]
async fn bug2b_muc_member_not_authorized_no_prior_keys_treated_keyless_send_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep(
            CAROL,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::Error("auth", "not-authorized"),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "muc not-auth keyless ok", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc not-auth keyless ok"));
}

#[tokio::test]
async fn bug2b_muc_member_subscription_required_no_prior_keys_treated_keyless_send_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep(
            CAROL,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::Error("auth", "subscription-required"),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "muc sub-req keyless ok", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc sub-req keyless ok"));
}

#[tokio::test]
async fn bug2b_muc_member_forbidden_with_cached_keys_preserves_cache_and_encrypts_to_them() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    // Pre-cache Carol's active key, then mark Carol stale/incomplete so pipelined MUC discovery queries Carol's PEP.
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            CAROL,
            Some(&b.carol_pqc.fingerprint),
            b.carol_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .mark_peer_keyset_incomplete(CAROL);
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep(
            CAROL,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::Error("auth", "forbidden"),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;

    h.rt.dispatch(make_send_cmd(ROOM, "muc cached forbidden ok", true, true))
        .await
        .expect("MUC send MUST preserve Carol's cached key across PEP <forbidden/>");
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(CAROL));
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc cached forbidden ok"));
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc cached forbidden ok"));
}

#[tokio::test]
async fn bug2b_muc_member_not_authorized_with_cached_keys_preserves_cache_and_encrypts_to_them() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            CAROL,
            Some(&b.carol_pqc.fingerprint),
            b.carol_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .mark_peer_keyset_incomplete(CAROL);
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep(
            CAROL,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::Error("auth", "not-authorized"),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "muc cached not-auth ok", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc cached not-auth ok"));
}

#[tokio::test]
async fn bug2b_muc_member_subscription_required_with_cached_keys_preserves_cache_and_encrypts() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            CAROL,
            Some(&b.carol_pqc.fingerprint),
            b.carol_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .mark_peer_keyset_incomplete(CAROL);
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep(
            CAROL,
            yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
            PepResponse::Error("auth", "subscription-required"),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "muc cached sub-req ok", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc cached sub-req ok"));
}

#[tokio::test]
async fn bug2b_muc_member_item_not_found_confirmed_keyless_skipped_in_fanout_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL, DAVE]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep_peer_bundle(CAROL, &b.carol_pqc);
        // Dave defaults to item-not-found (confirmed keyless).
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "muc skip keyless dave", true, true))
        .await
        .unwrap();
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_confirmed_no_keys(DAVE));
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc skip keyless dave"));
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc skip keyless dave"));
}

#[tokio::test]
async fn bug2b_muc_member_empty_key_list_confirmed_keyless_skipped_in_fanout_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, DAVE]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep_key_list(DAVE, &[]);
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "muc empty list dave", true, true))
        .await
        .unwrap();
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_confirmed_no_keys(DAVE));
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc empty list dave"));
}

#[tokio::test]
async fn bug2b_muc_multi_peer_pipelined_528_lowercase_fallback_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_key_list(BOB, &[(&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z")]);
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, true);
        st.set_pep_key_list(CAROL, &[(&b.carol_pqc.fingerprint, true, "2026-05-01T00:00:00Z")]);
        st.set_pep_pubkey(CAROL, &b.carol_pqc.fingerprint, &b.carol_pqc, true);
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "pipelined 528 ok", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("pipelined 528 ok"));
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("pipelined 528 ok"));
}

#[tokio::test]
async fn bug2b_muc_multi_peer_pipelined_orphaned_404_and_bad_armor_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let garbage_b64 = B64.encode(b"bad-pgp-garbage");
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_key_list(
            BOB,
            &[
                (&b.bob_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_A, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(BOB, &b.bob_pqc.fingerprint, &b.bob_pqc, false);
        st.set_pep_key_list(
            CAROL,
            &[
                (&b.carol_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (ORPHAN_V6_B, true, "2026-04-01T00:00:00Z"),
            ],
        );
        st.set_pep_pubkey(CAROL, &b.carol_pqc.fingerprint, &b.carol_pqc, false);
        st.set_pep(
            CAROL,
            &format!("{}:{ORPHAN_V6_B}", yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS),
            PepResponse::ItemsXml(format!(
                "<item id='bad'><pubkey xmlns='urn:xmpp:openpgp:0'><data>{garbage_b64}</data></pubkey></item>"
            )),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "pipelined orphans ok", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("pipelined orphans ok"));
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("pipelined orphans ok"));
}

#[tokio::test]
async fn bug2b_muc_multi_peer_pipelined_transient_error_on_cached_member_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            CAROL,
            Some(&b.carol_pqc.fingerprint),
            b.carol_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .mark_peer_keyset_incomplete(CAROL);
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep_key_list(CAROL, &[(&b.carol_pqc.fingerprint, true, "2026-05-01T00:00:00Z")]);
        st.set_pep(
            CAROL,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.carol_pqc.fingerprint
            ),
            PepResponse::Error("wait", "remote-server-timeout"),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "muc cached timeout ok", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc cached timeout ok"));
}

#[tokio::test]
async fn bug2b_muc_multi_peer_pipelined_transient_error_on_uncached_member_fails_closed_then_recovers()
{
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let carol_b64 = base64_encode_openpgp_block(&b.carol_pqc.public_armored).unwrap();
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep_key_list(CAROL, &[(&b.carol_pqc.fingerprint, true, "2026-05-01T00:00:00Z")]);
        st.set_pep(
            CAROL,
            &format!(
                "{}:{}",
                yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS,
                b.carol_pqc.fingerprint
            ),
            PepResponse::OneShot(
                Box::new(PepResponse::Error("wait", "remote-server-timeout")),
                Box::new(PepResponse::ItemsXml(format!(
                    "<item id='1'><pubkey xmlns='urn:xmpp:openpgp:0'><data>{carol_b64}</data></pubkey></item>"
                ))),
            ),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;

    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "muc fail closed first", true, true))
        .await
        .expect_err("transient timeout on uncached MUC member MUST fail closed");
    assert_eq!(err.code(), "encryption_required");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_peer_keyset_incomplete(CAROL));

    // Immediate next send (no 60s lockout) recovers and encrypts to both Bob & Carol!
    h.rt.dispatch(make_send_cmd(ROOM, "muc recovered immediately", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    assert!(decrypt_and_verify(
        &ox_bytes,
        &[b.carol_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("muc recovered immediately"));
}

#[tokio::test]
async fn bug2b_muc_fail_closed_unjoined_room_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "unjoined room", true, true))
        .await
        .expect_err("unjoined MUC room must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_open_room_muc_open_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig {
                features: vec!["muc_open".into(), "muc_nonanonymous".into()],
                identity_type: "text".into(),
                owners: vec![ALICE.into()],
                admins: vec![],
                members: vec![BOB.into()],
            },
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "open room", true, true))
        .await
        .expect_err("muc_open room must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_semi_anonymous_room_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig {
                features: vec!["muc_membersonly".into(), "muc_semianonymous".into()],
                identity_type: "text".into(),
                owners: vec![ALICE.into()],
                admins: vec![],
                members: vec![BOB.into()],
            },
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "semi-anon room", true, true))
        .await
        .expect_err("semi-anonymous room must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_irc_gateway_room_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig {
                features: vec!["muc_membersonly".into(), "muc_nonanonymous".into()],
                identity_type: "irc".into(),
                owners: vec![ALICE.into()],
                admins: vec![],
                members: vec![BOB.into()],
            },
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "irc gateway room", true, true))
        .await
        .expect_err("IRC gateway room must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_anonymous_live_occupant_none_real_jid_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.join_room_with_occupants(
        ALICE,
        ROOM,
        "alice",
        &[
            ("alice", "owner", Some(ALICE), true),
            ("ghost", "member", None, false),
        ],
    )
    .await;
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "anon occupant present", true, true))
        .await
        .expect_err("anonymous live occupant (real_jid: None) must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_live_occupant_missing_from_affiliations_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.join_room_with_occupants(
        ALICE,
        ROOM,
        "alice",
        &[
            ("alice", "owner", Some(ALICE), true),
            ("intruder", "none", Some(MALLORY), false),
        ],
    )
    .await;
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "unaffiliated live occupant", true, true))
        .await
        .expect_err("live occupant missing from affiliations must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_own_jid_missing_from_affiliations_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[BOB], &[CAROL]),
        );
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "member", Some(ALICE), true)])
        .await;
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "own jid missing from aff", true, true))
        .await
        .expect_err("own JID missing from affiliations must fail closed");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_own_key_conflict_primary_mismatch_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .set_own_key_conflict(Some(OwnKeyConflictInfo {
            kind: "primary-mismatch".into(),
            local_fingerprint: b.alice_pqc.fingerprint.clone(),
            published_fingerprint: b.alice_pqc_2.fingerprint.clone(),
            published_date: Some("2026-05-01T00:00:00Z".into()),
        }));
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "own key conflict", true, true))
        .await
        .expect_err("own_key_conflict MUST block encrypted MUC send");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_fail_closed_own_key_conflict_subkey_mismatch_blocked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .set_own_key_conflict(Some(OwnKeyConflictInfo {
            kind: "subkey-mismatch".into(),
            local_fingerprint: b.alice_pqc.fingerprint.clone(),
            published_fingerprint: b.alice_pqc.fingerprint.clone(),
            published_date: None,
        }));
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "subkey conflict", true, true))
        .await
        .expect_err("subkey-mismatch own_key_conflict MUST block encrypted send");
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn bug2b_muc_send_with_offline_affiliated_members_encrypts_to_all_and_sets_room_envelope_to() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB, CAROL, ERIN]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
        st.set_pep_peer_bundle(CAROL, &b.carol_pqc);
        st.set_pep_peer_bundle(ERIN, &b.erin_pqc);
    }
    // Only Alice is online; Bob, Carol, Erin are offline affiliated members.
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(make_send_cmd(ROOM, "offline room secret", true, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    for (name, key) in [
        ("bob", &b.bob_pqc),
        ("carol", &b.carol_pqc),
        ("erin", &b.erin_pqc),
    ] {
        let dec = decrypt_and_verify(
            &ox_bytes,
            &[key.secret_armored.as_str()],
            std::slice::from_ref(&b.alice_pqc.public_armored),
        )
        .unwrap_or_else(|e| panic!("{name} must decrypt offline MUC OX: {e}"));
        let env = unwrap_signcrypt(&dec.plaintext).unwrap();
        assert_eq!(env.addressees, vec![ROOM.to_owned()]);
        assert!(env.payload_xml.contains("offline room secret"));
    }
}

// ============================================================================
// SECTION 2: KEY PROFILES, LIFECYCLE, PERSISTENCE & CERT CACHE MATRIX (44 TESTS)
// ============================================================================

#[tokio::test]
async fn key_profile_generate_v4_cv25519_properties_and_sqlite_persist() {
    let mut h = MockHarness::connect(ALICE).await;
    let info = h
        .rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: ALICE.into(),
            profile: KeyProfile::V4Cv25519,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let fp = info["fingerprint"].as_str().unwrap();
    assert_eq!(fp.len(), 40);
    assert_eq!(info["version"], json!(4));
    assert_eq!(info["isPostQuantum"], json!(false));
    assert_eq!(info["hasEncryptionSubkey"], json!(true));

    let mut fresh = OpenPgpProvider::new(ALICE);
    fresh.load_from_store(h.store.as_ref()).await.unwrap();
    assert_eq!(fresh.primary_key().unwrap().fingerprint, fp);
}

#[tokio::test]
async fn key_profile_generate_v6_cv25519_properties_and_sqlite_persist() {
    let mut h = MockHarness::connect(ALICE).await;
    let info = h
        .rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: ALICE.into(),
            profile: KeyProfile::V6Cv25519,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let fp = info["fingerprint"].as_str().unwrap();
    assert_eq!(fp.len(), 64);
    assert_eq!(info["version"], json!(6));
    assert_eq!(info["isPostQuantum"], json!(false));

    let mut fresh = OpenPgpProvider::new(ALICE);
    fresh.load_from_store(h.store.as_ref()).await.unwrap();
    assert_eq!(fresh.primary_key().unwrap().fingerprint, fp);
}

#[tokio::test]
async fn key_profile_generate_v6_pqc_properties_and_sqlite_persist() {
    let mut h = MockHarness::connect(ALICE).await;
    let info = h
        .rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: ALICE.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let fp = info["fingerprint"].as_str().unwrap();
    assert_eq!(fp.len(), 64);
    assert_eq!(info["version"], json!(6));
    assert_eq!(info["isPostQuantum"], json!(true));
    assert!(info["primaryAlgorithm"].as_str().unwrap().contains("ML-DSA"));

    let mut fresh = OpenPgpProvider::new(ALICE);
    fresh.load_from_store(h.store.as_ref()).await.unwrap();
    assert!(fresh.primary_key().unwrap().is_post_quantum);
}

#[tokio::test]
async fn key_profile_generate_v6_pqc_high_properties_and_sqlite_persist() {
    let mut h = MockHarness::connect(ALICE).await;
    let info = h
        .rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: ALICE.into(),
            profile: KeyProfile::V6PqcHigh,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    assert_eq!(info["fingerprint"].as_str().unwrap().len(), 64);
    assert_eq!(info["version"], json!(6));
    assert_eq!(info["isPostQuantum"], json!(true));
    assert!(info["primaryAlgorithm"].as_str().unwrap().contains("ML-DSA-87"));

    let mut fresh = OpenPgpProvider::new(ALICE);
    fresh.load_from_store(h.store.as_ref()).await.unwrap();
    assert!(fresh.primary_key().unwrap().is_post_quantum);
}

#[tokio::test]
async fn key_profile_e2e_wire_roundtrip_v4_to_v4() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_v4);
    h.rt.dispatch(make_send_cmd(BOB, "v4->v4 hello", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_v4.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_v4.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(!dec.decrypted_with_pqc);
    assert!(dec.plaintext.contains("v4-&gt;v4 hello"));
}

#[tokio::test]
async fn key_profile_e2e_wire_roundtrip_v6_classical_to_v6_classical() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v6).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_v6);
    h.rt.dispatch(make_send_cmd(BOB, "v6->v6 hello", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_v6.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_v6.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(!dec.decrypted_with_pqc);
    assert!(dec.plaintext.contains("v6-&gt;v6 hello"));
}

#[tokio::test]
async fn key_profile_e2e_wire_roundtrip_v6_pqc_to_v6_pqc() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);
    h.rt.dispatch(make_send_cmd(BOB, "pqc->pqc hello", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.decrypted_with_pqc);
    assert!(dec.plaintext.contains("pqc-&gt;pqc hello"));
}

#[tokio::test]
async fn key_profile_e2e_wire_roundtrip_v6_pqc_high_to_v6_pqc_high() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc_high).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);
    h.rt.dispatch(make_send_cmd(BOB, "pqc-high->pqc hello", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc_high.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.decrypted_with_pqc);
    assert!(dec.plaintext.contains("pqc-high-&gt;pqc hello"));
}

#[tokio::test]
async fn key_profile_e2e_wire_roundtrip_v6_pqc_to_v4_mixed() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_v4);
    h.rt.dispatch(make_send_cmd(BOB, "pqc->v4 mixed", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_v4.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.plaintext.contains("pqc-&gt;v4 mixed"));
}

#[tokio::test]
async fn key_profile_e2e_wire_roundtrip_v4_to_v6_pqc_mixed() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);
    h.rt.dispatch(make_send_cmd(BOB, "v4->pqc mixed", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_v4.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.decrypted_with_pqc);
    assert!(dec.plaintext.contains("v4-&gt;pqc mixed"));
}

#[tokio::test]
async fn key_profile_e2e_wire_roundtrip_v6_pqc_to_v6_classical_mixed() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_v6);
    h.rt.dispatch(make_send_cmd(BOB, "pqc->v6class mixed", false, true))
        .await
        .unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_v6.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.plaintext.contains("pqc-&gt;v6class mixed"));
}

#[tokio::test]
async fn key_lifecycle_subkey_rotation_v6_pqc_keeps_old_subkey_for_historical_decryption() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();

    // Encrypt historical message to Alice's pre-rotation public key.
    let pre_pub = h
        .rt
        .account(ALICE)
        .unwrap()
        .openpgp()
        .export_public_key()
        .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>pre-rotation pqc</body></payload>",
        &[ALICE.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let pre_armored =
        encrypt_and_sign(b.bob_pqc.secret_armored.as_str(), &[pre_pub], &signcrypt).unwrap();

    // Rotate encryption subkey via CoreCommand.
    let rot = h
        .rt
        .dispatch(CoreCommand::RotateEncryptionSubkey {
            account_jid: ALICE.into(),
            publish: false,
        })
        .await
        .unwrap();
    assert_eq!(rot["fingerprint"].as_str().unwrap(), b.alice_pqc.fingerprint);
    assert!(rot["componentFingerprints"].as_array().unwrap().len() >= 3);

    // Historical message encrypted to old subkey MUST still decrypt cleanly!
    let dec_old = h
        .rt
        .account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .decrypt_ox_message(
            BOB,
            ALICE,
            pre_armored.as_bytes(),
            &SigncryptValidationContext::default(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    assert!(dec_old.signature_verified);
    assert_eq!(dec_old.children[0].text(), "pre-rotation pqc");

    // New message encrypted to post-rotation public key also decrypts cleanly!
    let post_pub = rot["publicArmored"].as_str().unwrap().to_owned();
    let post_armored =
        encrypt_and_sign(b.bob_pqc.secret_armored.as_str(), &[post_pub], &signcrypt).unwrap();
    let dec_new = h
        .rt
        .account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .decrypt_ox_message(
            BOB,
            ALICE,
            post_armored.as_bytes(),
            &SigncryptValidationContext::default(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    assert!(dec_new.signature_verified);
}

#[tokio::test]
async fn key_lifecycle_subkey_rotation_v4_keeps_old_subkey_for_historical_decryption() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    let pre_pub = b.alice_v4.public_armored.clone();
    let ct_old = encrypt_and_sign(b.bob_v4.secret_armored.as_str(), &[pre_pub], "v4-hist").unwrap();

    h.rt.dispatch(CoreCommand::RotateEncryptionSubkey {
        account_jid: ALICE.into(),
        publish: false,
    })
    .await
    .unwrap();
    let sec = h
        .rt
        .account(ALICE)
        .unwrap()
        .openpgp()
        .primary_key()
        .unwrap()
        .secret_armored
        .as_str()
        .to_owned();
    let dec = decrypt_and_verify(
        ct_old.as_bytes(),
        &[sec.as_str()],
        std::slice::from_ref(&b.bob_v4.public_armored),
    )
    .unwrap();
    assert_eq!(dec.plaintext, "v4-hist");
    assert!(dec.signature_verified);
}

#[tokio::test]
async fn key_lifecycle_subkey_rotation_v6_classical_keeps_old_subkey_for_historical_decryption() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v6).await;
    let ct_old = encrypt_and_sign(
        b.bob_v6.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_v6.public_armored),
        "v6-hist",
    )
    .unwrap();
    h.rt.dispatch(CoreCommand::RotateEncryptionSubkey {
        account_jid: ALICE.into(),
        publish: false,
    })
    .await
    .unwrap();
    let sec = h
        .rt
        .account(ALICE)
        .unwrap()
        .openpgp()
        .primary_key()
        .unwrap()
        .secret_armored
        .as_str()
        .to_owned();
    let dec = decrypt_and_verify(
        ct_old.as_bytes(),
        &[sec.as_str()],
        std::slice::from_ref(&b.bob_v6.public_armored),
    )
    .unwrap();
    assert_eq!(dec.plaintext, "v6-hist");
}

#[tokio::test]
async fn key_lifecycle_subkey_rotation_changes_public_subkey_but_keeps_primary_fp() {
    let b = bank();
    let before = validate_cert(&b.alice_pqc.public_armored).unwrap();
    let rotated = rotate_encryption_subkey(b.alice_pqc.secret_armored.as_str()).unwrap();
    let after = validate_cert(&rotated.public_armored).unwrap();
    assert_eq!(before.fingerprint, after.fingerprint);
    assert_ne!(before.subkey_fingerprints, after.subkey_fingerprints);
}

#[tokio::test]
async fn key_lifecycle_subkey_rotation_twice_decrypts_all_three_epochs() {
    let b = bank();
    let k0 = b.alice_pqc.clone();
    let ct0 = encrypt_and_sign(
        b.bob_pqc.secret_armored.as_str(),
        std::slice::from_ref(&k0.public_armored),
        "epoch-0",
    )
    .unwrap();
    let k1 = rotate_encryption_subkey(k0.secret_armored.as_str()).unwrap();
    let ct1 = encrypt_and_sign(
        b.bob_pqc.secret_armored.as_str(),
        std::slice::from_ref(&k1.public_armored),
        "epoch-1",
    )
    .unwrap();
    let k2 = rotate_encryption_subkey(k1.secret_armored.as_str()).unwrap();
    let ct2 = encrypt_and_sign(
        b.bob_pqc.secret_armored.as_str(),
        std::slice::from_ref(&k2.public_armored),
        "epoch-2",
    )
    .unwrap();

    for (ct, expected) in [(ct0, "epoch-0"), (ct1, "epoch-1"), (ct2, "epoch-2")] {
        let dec = decrypt_and_verify(
            ct.as_bytes(),
            &[k2.secret_armored.as_str()],
            std::slice::from_ref(&b.bob_pqc.public_armored),
        )
        .unwrap();
        assert_eq!(dec.plaintext, expected);
    }
}

#[tokio::test]
async fn key_lifecycle_primary_rotation_v4_to_v6_pqc_demotes_old_to_secondary_and_decrypts_history()
{
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_v4.fingerprint),
            b.bob_v4.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();

    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>old v4 history</body></payload>",
        &[ALICE.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let old_ct = encrypt_and_sign(
        b.bob_v4.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_v4.public_armored),
        &signcrypt,
    )
    .unwrap();

    let new_info = h
        .rt
        .dispatch(CoreCommand::RotatePrimaryKey {
            account_jid: ALICE.into(),
            profile: Some(KeyProfile::V6Pqc),
            publish: false,
        })
        .await
        .unwrap();
    assert_eq!(new_info["isPostQuantum"], json!(true));
    assert_ne!(new_info["fingerprint"].as_str().unwrap(), b.alice_v4.fingerprint);

    let secs = h
        .rt
        .dispatch(CoreCommand::ListSecondaryKeys {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(secs.as_array().unwrap().len(), 1);
    assert_eq!(secs[0]["fingerprint"], json!(b.alice_v4.fingerprint));

    let dec = h
        .rt
        .account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .decrypt_ox_message(
            BOB,
            ALICE,
            old_ct.as_bytes(),
            &SigncryptValidationContext::default(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(dec.children[0].text(), "old v4 history");
}

#[tokio::test]
async fn key_lifecycle_primary_rotation_v6_pqc_to_v6_pqc_demotes_old_and_preserves_trust_seal() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();

    h.rt.dispatch(CoreCommand::RotatePrimaryKey {
        account_jid: ALICE.into(),
        profile: Some(KeyProfile::V6Pqc),
        publish: false,
    })
    .await
    .unwrap();

    let ts = h
        .rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: ALICE.into(),
            peer_jid: None,
        })
        .await
        .unwrap();
    assert_eq!(ts["verdict"]["status"], json!("sealed"));
}

#[tokio::test]
async fn key_lifecycle_promote_secondary_key_swaps_primary_and_reseals_trust() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.load_secondary_key(ALICE, &b.alice_pqc_2).await;
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();

    let promoted = h
        .rt
        .dispatch(CoreCommand::PromoteSecondaryKey {
            account_jid: ALICE.into(),
            fingerprint: b.alice_pqc_2.fingerprint.clone(),
            publish: false,
        })
        .await
        .unwrap();
    assert_eq!(promoted["fingerprint"], json!(b.alice_pqc_2.fingerprint));
    let secs = h
        .rt
        .dispatch(CoreCommand::ListSecondaryKeys {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(secs.as_array().unwrap().len(), 1);
    assert_eq!(secs[0]["fingerprint"], json!(b.alice_pqc.fingerprint));

    let mut fresh = OpenPgpProvider::new(ALICE);
    fresh.load_from_store(h.store.as_ref()).await.unwrap();
    assert_eq!(fresh.primary_key().unwrap().fingerprint, b.alice_pqc_2.fingerprint);
    assert_eq!(fresh.trust_verdict().status, TrustStateStatus::Sealed);
}

#[tokio::test]
async fn key_lifecycle_promote_nonexistent_secondary_key_returns_invalid_argument() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let err = h
        .rt
        .dispatch(CoreCommand::PromoteSecondaryKey {
            account_jid: ALICE.into(),
            fingerprint: ORPHAN_V6_A.into(),
            publish: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
}

#[tokio::test]
async fn key_lifecycle_remove_secondary_key_succeeds_and_persists_in_sqlite() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.load_secondary_key(ALICE, &b.alice_v4).await;
    let res = h
        .rt
        .dispatch(CoreCommand::RemoveSecondaryKey {
            account_jid: ALICE.into(),
            fingerprint: b.alice_v4.fingerprint.clone(),
        })
        .await
        .unwrap();
    assert_eq!(res["removed"], json!(true));

    let mut fresh = OpenPgpProvider::new(ALICE);
    fresh.load_from_store(h.store.as_ref()).await.unwrap();
    assert!(fresh.secondary_keys().is_empty());
}

#[tokio::test]
async fn key_lifecycle_remove_nonexistent_secondary_key_returns_false() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let res = h
        .rt
        .dispatch(CoreCommand::RemoveSecondaryKey {
            account_jid: ALICE.into(),
            fingerprint: ORPHAN_V6_A.into(),
        })
        .await
        .unwrap();
    assert_eq!(res["removed"], json!(false));
}

#[tokio::test]
async fn key_lifecycle_remove_secondary_key_blocks_old_history_decryption() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.load_secondary_key(ALICE, &b.alice_v4).await;
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>v4 msg</body></payload>",
        &[ALICE.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let ct = encrypt_and_sign(
        b.bob_v4.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_v4.public_armored),
        &signcrypt,
    )
    .unwrap();
    h.rt.dispatch(CoreCommand::RemoveSecondaryKey {
        account_jid: ALICE.into(),
        fingerprint: b.alice_v4.fingerprint.clone(),
    })
    .await
    .unwrap();
    let err = h
        .rt
        .account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .decrypt_ox_message(
            BOB,
            ALICE,
            ct.as_bytes(),
            &SigncryptValidationContext::default(),
            h.store.as_ref(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn key_lifecycle_export_public_key_matches_primary_fingerprint() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let res = h
        .rt
        .dispatch(CoreCommand::ExportPublicKey {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    let armored = res["publicArmored"].as_str().unwrap();
    assert!(armored.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    let v = validate_cert(armored).unwrap();
    assert!(fingerprints_equal(&v.fingerprint, &b.alice_pqc.fingerprint));
}

#[tokio::test]
async fn key_lifecycle_export_secret_key_locked_with_passphrase_and_reimport() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let exported = h
        .rt
        .dispatch(CoreCommand::ExportSecretKey {
            account_jid: ALICE.into(),
            fingerprint: None,
            passphrase: "export-pass-42!".into(),
        })
        .await
        .unwrap();
    let sec_armored = exported["secretArmored"].as_str().unwrap().to_owned();
    assert!(sec_armored.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"));

    let mut h2 = MockHarness::connect(ALICE).await;
    let imp = h2
        .rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: ALICE.into(),
            armored: sec_armored,
            passphrase: "export-pass-42!".into(),
            as_secondary: false,
        })
        .await
        .unwrap();
    assert_eq!(imp["fingerprint"], json!(b.alice_pqc.fingerprint));
}

#[tokio::test]
async fn key_lifecycle_export_secret_key_specific_secondary_fingerprint() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.load_secondary_key(ALICE, &b.alice_v4).await;
    let exported = h
        .rt
        .dispatch(CoreCommand::ExportSecretKey {
            account_jid: ALICE.into(),
            fingerprint: Some(b.alice_v4.fingerprint.clone()),
            passphrase: "sec-export-pw".into(),
        })
        .await
        .unwrap();
    let armored = exported["secretArmored"].as_str().unwrap();
    let verified = OpenPgpProvider::verify_backup_armored(armored, "sec-export-pw")
        .await
        .unwrap();
    assert_eq!(verified[0].fingerprint, b.alice_v4.fingerprint);
}

#[tokio::test]
async fn key_lifecycle_export_secret_key_rejects_empty_and_whitespace_passphrase() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    for bad in ["", "   ", "\t\r\n"] {
        let err = h
            .rt
            .dispatch(CoreCommand::ExportSecretKey {
                account_jid: ALICE.into(),
                fingerprint: None,
                passphrase: bad.into(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_argument");
    }
}

#[tokio::test]
async fn key_lifecycle_export_secret_key_unknown_fingerprint_errors() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let err = h
        .rt
        .dispatch(CoreCommand::ExportSecretKey {
            account_jid: ALICE.into(),
            fingerprint: Some(ORPHAN_V6_A.into()),
            passphrase: "valid-pw".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
}

#[tokio::test]
async fn key_lifecycle_import_secret_key_primary_replaces_and_archives_old() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.load_key(ALICE, &b.alice_pqc_2).await;
    let status = h.rt.account(ALICE).unwrap().openpgp().account_status();
    assert_eq!(status.primary_key.unwrap().fingerprint, b.alice_pqc_2.fingerprint);
    assert_eq!(status.secondary_keys.len(), 1);
    assert_eq!(status.secondary_keys[0].fingerprint, b.alice_pqc.fingerprint);
}

#[tokio::test]
async fn key_lifecycle_import_secret_key_as_secondary_preserves_primary() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.load_secondary_key(ALICE, &b.alice_v6).await;
    let status = h.rt.account(ALICE).unwrap().openpgp().account_status();
    assert_eq!(status.primary_key.unwrap().fingerprint, b.alice_pqc.fingerprint);
    assert_eq!(status.secondary_keys.len(), 1);
    assert_eq!(status.secondary_keys[0].fingerprint, b.alice_v6.fingerprint);
}

#[tokio::test]
async fn key_lifecycle_import_passphrase_locked_secret_key_unlocks_and_imports() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    let info = h
        .rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: ALICE.into(),
            armored: b.alice_pqc_locked_pw.clone(),
            passphrase: FIXTURE_PASS.into(),
            as_secondary: false,
        })
        .await
        .unwrap();
    assert_eq!(info["fingerprint"], json!(b.alice_pqc.fingerprint));
}

#[tokio::test]
async fn key_lifecycle_import_secret_key_wrong_passphrase_fails() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    let err = h
        .rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: ALICE.into(),
            armored: b.alice_pqc_locked_pw.clone(),
            passphrase: "definitely-wrong-pass".into(),
            as_secondary: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn key_lifecycle_import_public_only_as_secret_fails() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    let err = h
        .rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: ALICE.into(),
            armored: b.alice_pqc.public_armored.clone(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn key_lifecycle_lock_clears_memory_and_blocks_encrypt_decrypt() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: ALICE.into(),
        armored: b.alice_pqc_locked_pw.clone(),
        passphrase: FIXTURE_PASS.into(),
        as_secondary: false,
    })
    .await
    .unwrap();
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);

    let locked = h
        .rt
        .dispatch(CoreCommand::LockOpenPgp {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(locked["isLocked"], json!(true));
    assert_eq!(locked["hasKey"], json!(false));
    assert_eq!(locked["lockedFingerprint"], json!(b.alice_pqc.fingerprint));

    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "cannot encrypt while locked", false, true))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn key_lifecycle_lock_and_unlock_with_passphrase_restores_primary_and_secondary() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: ALICE.into(),
        armored: b.alice_pqc_locked_pw.clone(),
        passphrase: FIXTURE_PASS.into(),
        as_secondary: false,
    })
    .await
    .unwrap();
    h.load_secondary_key(ALICE, &b.alice_v4).await;

    h.rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: ALICE.into(),
    })
    .await
    .unwrap();
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_locked());

    let unlocked = h
        .rt
        .dispatch(CoreCommand::UnlockOpenPgp {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
        })
        .await
        .unwrap();
    assert_eq!(unlocked["isLocked"], json!(false));
    assert_eq!(unlocked["hasKey"], json!(true));
    assert_eq!(
        unlocked["primaryKey"]["fingerprint"],
        json!(b.alice_pqc.fingerprint)
    );
    assert_eq!(unlocked["secondaryKeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn key_lifecycle_unlock_wrong_passphrase_keeps_vault_locked() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: ALICE.into(),
        armored: b.alice_pqc_locked_pw.clone(),
        passphrase: FIXTURE_PASS.into(),
        as_secondary: false,
    })
    .await
    .unwrap();
    h.rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: ALICE.into(),
    })
    .await
    .unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::UnlockOpenPgp {
            account_jid: ALICE.into(),
            passphrase: "wrong-unlock-passphrase".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
    assert!(h.rt.account(ALICE).unwrap().openpgp().is_locked());
}

#[tokio::test]
async fn key_lifecycle_locked_vault_blocks_generate_rotate_promote_remove_trust() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: ALICE.into(),
        armored: b.alice_pqc_locked_pw.clone(),
        passphrase: FIXTURE_PASS.into(),
        as_secondary: false,
    })
    .await
    .unwrap();
    h.rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: ALICE.into(),
    })
    .await
    .unwrap();

    assert!(h
        .rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: ALICE.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .is_err());
    assert!(h
        .rt
        .dispatch(CoreCommand::RotatePrimaryKey {
            account_jid: ALICE.into(),
            profile: Some(KeyProfile::V6Pqc),
            publish: false,
        })
        .await
        .is_err());
    assert!(h
        .rt
        .dispatch(CoreCommand::PromoteSecondaryKey {
            account_jid: ALICE.into(),
            fingerprint: ORPHAN_V6_A.into(),
            publish: false,
        })
        .await
        .is_err());
    assert!(h
        .rt
        .dispatch(CoreCommand::RemoveSecondaryKey {
            account_jid: ALICE.into(),
            fingerprint: ORPHAN_V6_A.into(),
        })
        .await
        .is_err());
    assert!(h
        .rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: ALICE.into(),
            peer_jid: BOB.into(),
            fingerprint: b.bob_pqc.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .is_err());
}

#[tokio::test]
async fn key_lifecycle_delete_identity_erases_sqlite_kv_and_resets_status() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.load_secondary_key(ALICE, &b.alice_v4).await;
    let status = h
        .rt
        .dispatch(CoreCommand::DeleteOpenPgpIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(status["hasKey"], json!(false));
    assert_eq!(status["isLocked"], json!(false));
    assert!(h
        .store
        .get_kv(KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .is_none());
    assert!(h
        .store
        .get_kv(KV_NS_OPENPGP_KEYS, "secondary-tsks")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn key_lifecycle_publish_public_key_stanzas_include_open_access_model() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::PublishPublicKey {
        account_jid: ALICE.into(),
    })
    .await
    .unwrap();
    let iqs = h.received_iqs();
    let pub_key_iq = iqs
        .iter()
        .find(|iq| {
            iq.get_child("pubsub", yakyu_xmpp::ns::PUBSUB)
                .and_then(|p| p.get_child("publish", yakyu_xmpp::ns::PUBSUB))
                .and_then(|pub_el| pub_el.attr("node"))
                == Some(yakyu_xmpp::ns::OPENPGP_PUBLIC_KEYS)
        })
        .expect("must publish urn:xmpp:openpgp:0:public-keys");
    let xml = format!("{pub_key_iq:?}");
    assert!(xml.contains("open"), "public-keys list MUST use access_model=open");
}

#[tokio::test]
async fn key_lifecycle_retract_server_published_key_blocks_active_primary() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let err = h
        .rt
        .dispatch(CoreCommand::RetractServerPublishedKey {
            account_jid: ALICE.into(),
            fingerprint: b.alice_pqc.fingerprint.clone(),
        })
        .await
        .expect_err("must refuse to retract active local primary key");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn key_lifecycle_retract_server_published_key_removes_stale_sibling() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            ALICE,
            &[
                (&b.alice_pqc.fingerprint, true, "2026-05-01T00:00:00Z"),
                (&b.alice_sibling_v4.fingerprint, false, "2026-04-01T00:00:00Z"),
            ],
        );
    }
    let res = h
        .rt
        .dispatch(CoreCommand::RetractServerPublishedKey {
            account_jid: ALICE.into(),
            fingerprint: b.alice_sibling_v4.fingerprint.clone(),
        })
        .await
        .unwrap();
    assert_eq!(res["retracted"], json!(true));
    assert_eq!(res["remaining"].as_array().unwrap().len(), 1);
    assert_eq!(res["remaining"][0]["fingerprint"], json!(b.alice_pqc.fingerprint));
}

#[tokio::test]
async fn key_lifecycle_resolve_own_key_conflict_overwrite_server_clears_conflict() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_key_list(
            ALICE,
            &[(&b.alice_pqc_2.fingerprint, true, "2026-05-01T00:00:00Z")],
        );
    }
    let probe = h
        .rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(probe["ownKeyConflict"]["kind"], json!("primary-mismatch"));

    let resolved = h
        .rt
        .dispatch(CoreCommand::ResolveOwnKeyConflict {
            account_jid: ALICE.into(),
            strategy: "overwriteServer".into(),
            passphrase: None,
        })
        .await
        .unwrap();
    assert!(resolved["ownKeyConflict"].is_null());
    assert_eq!(resolved["publishedOnServer"], json!(true));
}

#[test]
fn key_lifecycle_cert_cache_clear_and_reparse_correctness_across_rotations() {
    let b = bank();
    clear_cert_cache();
    let v1 = validate_cert(&b.alice_pqc.public_armored).unwrap();
    let rot = rotate_encryption_subkey(b.alice_pqc.secret_armored.as_str()).unwrap();
    let v2 = validate_cert(&rot.public_armored).unwrap();
    assert_eq!(v1.fingerprint, v2.fingerprint);
    assert_ne!(v1.subkey_fingerprints, v2.subkey_fingerprints);

    // Encrypting to pre-rotation vs post-rotation armored pubs must never return stale cached cert!
    let ct_v1 = encrypt_and_sign(
        b.bob_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        "cache-pre",
    )
    .unwrap();
    let ct_v2 = encrypt_and_sign(
        b.bob_pqc.secret_armored.as_str(),
        std::slice::from_ref(&rot.public_armored),
        "cache-post",
    )
    .unwrap();

    // Old secret key (without rotated subkey) can decrypt ct_v1, MUST NOT decrypt ct_v2!
    assert_eq!(
        decrypt_and_verify(
            ct_v1.as_bytes(),
            &[b.alice_pqc.secret_armored.as_str()],
            std::slice::from_ref(&b.bob_pqc.public_armored),
        )
        .unwrap()
        .plaintext,
        "cache-pre"
    );
    assert!(decrypt_and_verify(
        ct_v2.as_bytes(),
        &[b.alice_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.bob_pqc.public_armored),
    )
    .is_err());

    clear_cert_cache();
    let v2_after_clear = validate_cert(&rot.public_armored).unwrap();
    assert_eq!(v2.subkey_fingerprints, v2_after_clear.subkey_fingerprints);
}

#[test]
fn key_lifecycle_cert_cache_distinct_keys_no_collision_after_eviction_pressure() {
    let b = bank();
    clear_cert_cache();
    let certs = [
        &b.alice_pqc,
        &b.alice_pqc_2,
        &b.alice_v6,
        &b.alice_v4,
        &b.bob_pqc,
        &b.bob_pqc_2,
        &b.bob_v6,
        &b.bob_v4,
        &b.carol_pqc,
        &b.dave_pqc,
        &b.erin_pqc,
        &b.mallory_pqc,
    ];
    for round in 0..3 {
        for c in &certs {
            let v = validate_cert(&c.public_armored).unwrap();
            assert!(
                fingerprints_equal(&v.fingerprint, &c.fingerprint),
                "round {round} cert cache mismatch"
            );
        }
        if round == 1 {
            clear_cert_cache();
        }
    }
}

// ============================================================================
// SECTION 3: XEP-0373 §5 BACKUP, RESTORE, VERIFY & PROBE MATRIX (38 TESTS)
// ============================================================================

#[tokio::test]
async fn backup_aead_ocb_v6_pqc_roundtrip_sqlite() {
    let b = bank();
    let (_d1, store1, mut p1) = make_sqlite_provider(ALICE);
    p1.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store1)
        .await
        .unwrap();
    let armored = p1.create_backup_armored_async(FIXTURE_PASS, true).await.unwrap();
    assert!(armored.contains("-----BEGIN PGP MESSAGE-----"));

    let (_d2, store2, mut p2) = make_sqlite_provider(ALICE);
    let res = p2
        .restore_backup_armored(&armored, FIXTURE_PASS, &store2)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_pqc.fingerprint);
    assert!(!res.used_legacy_normalization);
    assert_eq!(res.secondary_keys_restored, 0);
}

#[tokio::test]
async fn backup_aead_ocb_v4_roundtrip_sqlite() {
    let b = bank();
    let (_d1, store1, mut p1) = make_sqlite_provider(ALICE);
    p1.import_secret_key(b.alice_v4.secret_armored.as_str(), "", false, &store1)
        .await
        .unwrap();
    let armored = p1.create_backup_armored_async("v4-aead-pass", true).await.unwrap();

    let (_d2, store2, mut p2) = make_sqlite_provider(ALICE);
    let res = p2
        .restore_backup_armored(&armored, "v4-aead-pass", &store2)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_v4.fingerprint);
    assert_eq!(res.primary_key.version, 4);
}

#[tokio::test]
async fn backup_aead_ocb_v6_classical_roundtrip_sqlite() {
    let b = bank();
    let (_d1, store1, mut p1) = make_sqlite_provider(ALICE);
    p1.import_secret_key(b.alice_v6.secret_armored.as_str(), "", false, &store1)
        .await
        .unwrap();
    let armored = p1.create_backup_armored_async("v6-aead-pass", true).await.unwrap();

    let (_d2, store2, mut p2) = make_sqlite_provider(ALICE);
    let res = p2
        .restore_backup_armored(&armored, "v6-aead-pass", &store2)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_v6.fingerprint);
    assert_eq!(res.primary_key.version, 6);
    assert!(!res.primary_key.is_post_quantum);
}

#[tokio::test]
async fn backup_aead_ocb_v6_pqc_high_roundtrip_sqlite() {
    let b = bank();
    let (_d1, store1, mut p1) = make_sqlite_provider(ALICE);
    p1.import_secret_key(b.alice_pqc_high.secret_armored.as_str(), "", false, &store1)
        .await
        .unwrap();
    let armored = p1.create_backup_armored_async("pqchigh-pass", true).await.unwrap();

    let (_d2, store2, mut p2) = make_sqlite_provider(ALICE);
    let res = p2
        .restore_backup_armored(&armored, "pqchigh-pass", &store2)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_pqc_high.fingerprint);
    assert!(res.primary_key.is_post_quantum);
}

#[tokio::test]
async fn backup_legacy_cfb_v6_pqc_roundtrip_sqlite() {
    let b = bank();
    let (_d2, store2, mut p2) = make_sqlite_provider(ALICE);
    let res = p2
        .restore_backup_armored(&b.alice_backup_cfb, FIXTURE_PASS, &store2)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_pqc.fingerprint);
    assert!(!res.used_legacy_normalization);
}

#[tokio::test]
async fn backup_legacy_cfb_v4_roundtrip_sqlite() {
    let b = bank();
    let armored =
        encrypt_tsks_with_passphrase(&[b.alice_v4.secret_armored.as_str()], "cfb-v4-pw", false)
            .unwrap();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let res = p
        .restore_backup_armored(&armored, "cfb-v4-pw", &store)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_v4.fingerprint);
}

#[tokio::test]
async fn backup_trimmed_verbatim_passphrase_ignores_outer_whitespace() {
    let b = bank();
    assert_eq!(prepare_passphrase("  Secret  Pass \t\n"), "Secret  Pass");
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let padded_pw = format!("  \t {FIXTURE_PASS} \n ");
    let res = p
        .restore_backup_armored(&b.alice_backup_aead, &padded_pw, &store)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_pqc.fingerprint);
    assert!(!res.used_legacy_normalization);
}

#[tokio::test]
async fn backup_verbatim_preserves_case_and_internal_spaces() {
    let b = bank();
    // Verbatim passphrase has uppercase letters; wrong-case fails exact match (unless legacy NFKD matched).
    let wrong_case = FIXTURE_PASS.to_ascii_lowercase();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let err = p
        .restore_backup_armored(&b.alice_backup_aead, &wrong_case, &store)
        .await
        .expect_err("verbatim backup MUST NOT accept wrong case");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn backup_legacy_nfkd_fallback_restores_and_reports_used_legacy_normalization() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let res = p
        .restore_backup_armored(&b.alice_backup_legacy_nfkd, LEGACY_RAW_PASS, &store)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_pqc.fingerprint);
    assert!(
        res.used_legacy_normalization,
        "legacy NFKD backup restore MUST report used_legacy_normalization = true"
    );
}

#[tokio::test]
async fn backup_legacy_nfkd_restore_via_pep_heals_server_backup() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.state
        .lock()
        .unwrap()
        .set_pep_secret_backup(ALICE, &b.alice_backup_legacy_nfkd);

    let res = h
        .rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: ALICE.into(),
            passphrase: LEGACY_RAW_PASS.into(),
            source: BackupSource::Pep,
        })
        .await
        .unwrap();
    assert_eq!(res["usedLegacyNormalization"], json!(true));
    assert_eq!(
        res["primaryKey"]["fingerprint"],
        json!(b.alice_pqc.fingerprint)
    );
    // Restoring a legacy NFKD PEP backup must automatically republish healed backup to PEP!
    let published = h
        .state
        .lock()
        .unwrap()
        .published_nodes
        .contains_key(&(ALICE.to_owned(), yakyu_xmpp::ns::OPENPGP_SECRET_KEY.to_owned()));
    assert!(published, "legacy NFKD PEP restore must auto-heal server backup");
}

#[test]
fn backup_xep0373_24char_code_case_and_dash_normalization() {
    let b = bank();
    let canonical = "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ";
    let armored =
        encrypt_tsks_with_passphrase(&[b.alice_pqc.secret_armored.as_str()], canonical, false)
            .unwrap();
    let (tsks, _used_legacy) =
        decrypt_all_tsks_with_legacy_fallback(&armored, "abcdefghjklmnpqrstuvwxyz").unwrap();
    assert_eq!(tsks.len(), 1);
}

#[tokio::test]
async fn backup_wrong_passphrase_aead_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let err = p
        .restore_backup_armored(&b.alice_backup_aead, "not-the-right-passphrase", &store)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
    assert!(p.primary_key().is_none());
}

#[tokio::test]
async fn backup_wrong_passphrase_cfb_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let err = p
        .restore_backup_armored(&b.alice_backup_cfb, "wrong-cfb-passphrase", &store)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn backup_empty_passphrase_rejected_on_create() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    assert!(p.create_backup_armored("   ", true).is_err());
    assert!(p.create_backup_armored("", false).is_err());
}

#[tokio::test]
async fn backup_tampered_aead_ciphertext_byte_flip_rejected() {
    let b = bank();
    let raw_b64 = base64_encode_openpgp_block(&b.alice_backup_aead).unwrap();
    let mut raw = B64.decode(&raw_b64).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xFF;
    let tampered = yakyu_openpgp::base64_decode_openpgp_block(
        &B64.encode(&raw),
        yakyu_openpgp::OpenPgpBlockKind::Message,
    )
    .unwrap();

    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let err = p
        .restore_backup_armored(&tampered, FIXTURE_PASS, &store)
        .await
        .expect_err("bit-flipped AEAD backup MUST fail authentication");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn backup_tampered_cfb_ciphertext_byte_flip_rejected() {
    let b = bank();
    let raw_b64 = base64_encode_openpgp_block(&b.alice_backup_cfb).unwrap();
    let mut raw = B64.decode(&raw_b64).unwrap();
    let pos = raw.len().saturating_sub(12);
    raw[pos] ^= 0x55;
    let tampered = yakyu_openpgp::base64_decode_openpgp_block(
        &B64.encode(&raw),
        yakyu_openpgp::OpenPgpBlockKind::Message,
    )
    .unwrap();

    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let err = p
        .restore_backup_armored(&tampered, FIXTURE_PASS, &store)
        .await
        .expect_err("bit-flipped CFB/MDC backup MUST fail integrity check");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn backup_truncated_armor_rejected() {
    let b = bank();
    let truncated = &b.alice_backup_aead[..b.alice_backup_aead.len() / 2];
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    assert!(p.restore_backup_armored(truncated, FIXTURE_PASS, &store).await.is_err());
}

#[test]
fn backup_public_key_disguised_as_backup_rejected() {
    let b = bank();
    assert!(encrypt_tsks_with_passphrase(&[&b.alice_pqc.public_armored], "pw", true).is_err());
}

#[tokio::test]
async fn backup_multi_key_primary_plus_two_secondaries_aead_restore_preserves_all() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let res = p
        .restore_backup_armored(&b.alice_backup_multi_aead, FIXTURE_PASS, &store)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_pqc.fingerprint);
    assert_eq!(res.secondary_keys_restored, 2);
    assert_eq!(p.secondary_keys().len(), 2);
}

#[tokio::test]
async fn backup_multi_key_primary_plus_secondaries_cfb_restore_preserves_all() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let res = p
        .restore_backup_armored(&b.alice_backup_multi_cfb, FIXTURE_PASS, &store)
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, b.alice_pqc.fingerprint);
    assert_eq!(res.secondary_keys_restored, 1);
}

#[tokio::test]
async fn backup_multi_key_restored_secondaries_decrypt_historical_messages() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.restore_backup_armored(&b.alice_backup_multi_aead, FIXTURE_PASS, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_v4.fingerprint),
        b.bob_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>ancient v4 archive</body></payload>",
        &[ALICE.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let old_ct = encrypt_and_sign(
        b.bob_v4.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_v4.public_armored),
        &signcrypt,
    )
    .unwrap();
    let dec = p
        .decrypt_ox_message(
            BOB,
            ALICE,
            old_ct.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .unwrap();
    assert_eq!(dec.children[0].text(), "ancient v4 archive");
}

#[tokio::test]
async fn backup_create_pep_destination_publishes_whitelist_access_model() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let res = h
        .rt
        .dispatch(CoreCommand::CreateBackup {
            account_jid: ALICE.into(),
            passphrase: "pep-backup-pw".into(),
            use_aead: false,
            destination: BackupDestination::Pep,
        })
        .await
        .unwrap();
    assert_eq!(res["published"], json!(true));
    let iq = h
        .state
        .lock()
        .unwrap()
        .published_nodes
        .get(&(ALICE.to_owned(), yakyu_xmpp::ns::OPENPGP_SECRET_KEY.to_owned()))
        .cloned()
        .expect("secret-key PEP publish IQ recorded");
    let xml = format!("{iq:?}");
    assert!(
        xml.contains("whitelist"),
        "secret-key backup MUST publish with access_model=whitelist"
    );
}

#[tokio::test]
async fn backup_create_armored_destination_does_not_publish_pep() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let res = h
        .rt
        .dispatch(CoreCommand::CreateBackup {
            account_jid: ALICE.into(),
            passphrase: "armored-only-pw".into(),
            use_aead: false,
            destination: BackupDestination::Armored,
        })
        .await
        .unwrap();
    assert_eq!(res["published"], json!(false));
    assert!(res["armored"]
        .as_str()
        .unwrap()
        .contains("-----BEGIN PGP MESSAGE-----"));
    assert!(!h
        .state
        .lock()
        .unwrap()
        .published_nodes
        .contains_key(&(ALICE.to_owned(), yakyu_xmpp::ns::OPENPGP_SECRET_KEY.to_owned())));
}

#[tokio::test]
async fn backup_restore_from_pep_source_e2e_wire() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.state
        .lock()
        .unwrap()
        .set_pep_secret_backup(ALICE, &b.alice_backup_aead);
    let res = h
        .rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
            source: BackupSource::Pep,
        })
        .await
        .unwrap();
    assert_eq!(
        res["primaryKey"]["fingerprint"],
        json!(b.alice_pqc.fingerprint)
    );
}

#[tokio::test]
async fn backup_restore_from_armored_source_e2e_wire() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    let res = h
        .rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
            source: BackupSource::Armored {
                armored: b.alice_backup_multi_aead.clone(),
            },
        })
        .await
        .unwrap();
    assert_eq!(
        res["primaryKey"]["fingerprint"],
        json!(b.alice_pqc.fingerprint)
    );
    assert_eq!(res["secondaryKeysRestored"], json!(2));
}

#[tokio::test]
async fn backup_restore_when_pep_returns_item_not_found_errors() {
    let mut h = MockHarness::connect(ALICE).await;
    let err = h
        .rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
            source: BackupSource::Pep,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Xmpp(_) | CoreError::OpenPgp(_)));
}

#[tokio::test]
async fn backup_verify_backup_code_armored_read_only_does_not_mutate_local_key() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    // Local key is alice_v4; verify a backup containing alice_pqc without replacing local key!
    h.load_key(ALICE, &b.alice_v4).await;
    let res = h
        .rt
        .dispatch(CoreCommand::VerifyBackupCode {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
            armored: Some(b.alice_backup_multi_aead.clone()),
        })
        .await
        .unwrap();
    assert_eq!(res["primaryFingerprint"], json!(b.alice_pqc.fingerprint));
    assert_eq!(res["fingerprints"].as_array().unwrap().len(), 3);
    assert_eq!(
        h.rt.account(ALICE)
            .unwrap()
            .openpgp()
            .primary_key()
            .unwrap()
            .fingerprint,
        b.alice_v4.fingerprint,
        "VerifyBackupCode MUST be strictly read-only"
    );
}

#[tokio::test]
async fn backup_verify_backup_code_pep_read_only_returns_all_candidate_fingerprints() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.state
        .lock()
        .unwrap()
        .set_pep_secret_backup(ALICE, &b.alice_backup_multi_aead);
    let res = h
        .rt
        .dispatch(CoreCommand::VerifyBackupCode {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
            armored: None,
        })
        .await
        .unwrap();
    assert_eq!(res["primaryFingerprint"], json!(b.alice_pqc.fingerprint));
    assert_eq!(res["candidates"].as_array().unwrap().len(), 3);
    assert!(h.rt.account(ALICE).unwrap().openpgp().primary_key().is_none());
}

#[tokio::test]
async fn backup_verify_backup_code_raw_tsk_armored_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    let res = h
        .rt
        .dispatch(CoreCommand::VerifyBackupCode {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
            armored: Some(b.alice_pqc_locked_pw.clone()),
        })
        .await
        .unwrap();
    assert_eq!(res["primaryFingerprint"], json!(b.alice_pqc.fingerprint));
}

#[tokio::test]
async fn backup_verify_backup_code_wrong_passphrase_errors_without_mutation() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    let err = h
        .rt
        .dispatch(CoreCommand::VerifyBackupCode {
            account_jid: ALICE.into(),
            passphrase: "nope-wrong".into(),
            armored: Some(b.alice_backup_aead.clone()),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
    assert_eq!(
        h.rt.account(ALICE)
            .unwrap()
            .openpgp()
            .primary_key()
            .unwrap()
            .fingerprint,
        b.alice_v4.fingerprint
    );
}

#[tokio::test]
async fn backup_verify_backup_code_missing_pep_node_errors() {
    let mut h = MockHarness::connect(ALICE).await;
    let err = h
        .rt
        .dispatch(CoreCommand::VerifyBackupCode {
            account_jid: ALICE.into(),
            passphrase: FIXTURE_PASS.into(),
            armored: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn backup_probe_remote_identity_reports_keys_and_backup_present() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_peer_bundle(ALICE, &b.alice_pqc);
        st.set_pep_secret_backup(ALICE, &b.alice_backup_aead);
    }
    let res = h
        .rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(res["hasSecretKeyBackup"], json!(true));
    assert_eq!(res["publicKeys"].as_array().unwrap().len(), 1);
    assert_eq!(res["publicKeys"][0]["fingerprint"], json!(b.alice_pqc.fingerprint));
}

#[tokio::test]
async fn backup_probe_remote_identity_reports_no_backup_on_404() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.state
        .lock()
        .unwrap()
        .set_pep_peer_bundle(ALICE, &b.alice_pqc);
    let res = h
        .rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(res["hasSecretKeyBackup"], json!(false));
    assert_eq!(res["publicKeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn backup_probe_remote_identity_detects_primary_mismatch_conflict() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state
        .lock()
        .unwrap()
        .set_pep_peer_bundle(ALICE, &b.alice_pqc_2);
    let res = h
        .rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(res["ownKeyConflict"]["kind"], json!("primary-mismatch"));
    assert_eq!(
        res["ownKeyConflict"]["localFingerprint"],
        json!(b.alice_pqc.fingerprint)
    );
    assert_eq!(
        res["ownKeyConflict"]["publishedFingerprint"],
        json!(b.alice_pqc_2.fingerprint)
    );
}

#[tokio::test]
async fn backup_probe_remote_identity_detects_subkey_mismatch_conflict() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    // Rotate local subkey while server still holds pre-rotation public cert with same primary FP.
    h.rt.dispatch(CoreCommand::RotateEncryptionSubkey {
        account_jid: ALICE.into(),
        publish: false,
    })
    .await
    .unwrap();
    h.state
        .lock()
        .unwrap()
        .set_pep_peer_bundle(ALICE, &b.alice_pqc);

    let res = h
        .rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(res["ownKeyConflict"]["kind"], json!("subkey-mismatch"));
}

#[tokio::test]
async fn backup_probe_remote_identity_no_conflict_when_matching_published() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state
        .lock()
        .unwrap()
        .set_pep_peer_bundle(ALICE, &b.alice_pqc);
    let res = h
        .rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert!(res["ownKeyConflict"].is_null());
    assert!(h.rt.account(ALICE).unwrap().openpgp().account_status().published_on_server);
}

#[tokio::test]
async fn backup_resolve_own_key_conflict_import_from_server_restores_key_and_clears_conflict() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc_2).await;
    {
        let mut st = h.state.lock().unwrap();
        st.set_pep_peer_bundle(ALICE, &b.alice_pqc);
        st.set_pep_secret_backup(ALICE, &b.alice_backup_aead);
    }
    let probe = h
        .rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(probe["ownKeyConflict"]["kind"], json!("primary-mismatch"));

    let resolved = h
        .rt
        .dispatch(CoreCommand::ResolveOwnKeyConflict {
            account_jid: ALICE.into(),
            strategy: "importFromServer".into(),
            passphrase: Some(FIXTURE_PASS.into()),
        })
        .await
        .unwrap();
    assert_eq!(
        resolved["primaryKey"]["fingerprint"],
        json!(b.alice_pqc.fingerprint)
    );
    assert!(h
        .rt
        .account(ALICE)
        .unwrap()
        .openpgp()
        .own_key_conflict()
        .is_none());
}

#[tokio::test]
async fn backup_resolve_own_key_conflict_unknown_strategy_returns_invalid_argument() {
    let mut h = MockHarness::connect(ALICE).await;
    let err = h
        .rt
        .dispatch(CoreCommand::ResolveOwnKeyConflict {
            account_jid: ALICE.into(),
            strategy: "bogusStrategy".into(),
            passphrase: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_argument");
}

// ============================================================================
// SECTION 4: TRUST STATE, TRUSTSTATESEAL v1/v2 & VERIFICATION SYNC (52 TESTS)
// ============================================================================

#[tokio::test]
async fn trust_undecided_peer_key_stands_as_tofu_and_used() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let summaries = p.peer_key_summaries(BOB, &store).await.unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].standing.trust, KeyTrustLevel::Tofu);
    assert!(summaries[0].standing.used);
    assert!(summaries[0].standing.not_used_reason.is_none());
}

#[tokio::test]
async fn trust_transition_tofu_to_verified_seals_and_persists_sqlite() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let verdict = p
        .set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    assert_eq!(verdict.status, TrustStateStatus::Sealed);

    let mut fresh = OpenPgpProvider::new(ALICE);
    fresh.load_from_store(&store).await.unwrap();
    assert_eq!(fresh.trust_verdict().status, TrustStateStatus::Sealed);
    let summaries = fresh.peer_key_summaries(BOB, &store).await.unwrap();
    assert_eq!(summaries[0].standing.trust, KeyTrustLevel::Verified);
    assert!(summaries[0].standing.used);
}

#[tokio::test]
async fn trust_transition_verified_to_distrusted_blocks_encryption_untrusted_peer() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Distrusted, &store)
        .await
        .unwrap();

    let summaries = p.peer_key_summaries(BOB, &store).await.unwrap();
    assert_eq!(summaries[0].standing.trust, KeyTrustLevel::Untrusted);
    assert!(!summaries[0].standing.used);
    assert_eq!(
        summaries[0].standing.not_used_reason,
        Some(NotUsedReason::Distrusted)
    );

    let err = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("blocked")], false, &store)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "untrusted_peer");
}

#[tokio::test]
async fn trust_transition_distrusted_back_to_verified_restores_encryption() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Distrusted, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("restored")], false, &store)
        .await
        .unwrap();
    assert!(enc.used_pqc);
}

#[tokio::test]
async fn trust_transition_verified_to_tofu_drops_verification_safely() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Tofu, &store)
        .await
        .unwrap();
    let summaries = p.peer_key_summaries(BOB, &store).await.unwrap();
    assert_eq!(summaries[0].standing.trust, KeyTrustLevel::Tofu);
    assert!(summaries[0].standing.used);
}

#[tokio::test]
async fn trust_transition_tofu_to_distrusted_blocks_encryption() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Distrusted, &store)
        .await
        .unwrap();
    let err = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("nope")], false, &store)
        .await
        .unwrap_err();
    assert_eq!(err.code(), "untrusted_peer");
}

#[tokio::test]
async fn trust_new_key_introduced_for_verified_peer_becomes_held_awaiting_decision() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    // Now Bob publishes a second key -> MUST automatically become Held / AwaitingDecision!
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc_2.fingerprint),
        b.bob_pqc_2.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let summaries = p.peer_key_summaries(BOB, &store).await.unwrap();
    let s2 = summaries
        .iter()
        .find(|s| s.fingerprint == b.bob_pqc_2.fingerprint)
        .unwrap();
    assert_eq!(s2.standing.trust, KeyTrustLevel::Unknown);
    assert!(!s2.standing.used);
    assert_eq!(
        s2.standing.not_used_reason,
        Some(NotUsedReason::AwaitingDecision)
    );
}

#[tokio::test]
async fn trust_held_key_excluded_from_encryption_while_verified_key_used() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc_2.fingerprint),
        b.bob_pqc_2.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();

    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("only verified")], false, &store)
        .await
        .unwrap();
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_ok());
    assert!(
        decrypt_and_verify(
            &enc.raw_bytes,
            &[b.bob_pqc_2.secret_armored.as_str()],
            std::slice::from_ref(&b.alice_pqc.public_armored),
        )
        .is_err(),
        "Held key MUST NOT receive PKESK encryption"
    );
}

#[tokio::test]
async fn trust_resolving_held_key_to_verified_clears_hold_and_encrypts_to_both() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc_2.fingerprint),
        b.bob_pqc_2.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc_2.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("both verified")], false, &store)
        .await
        .unwrap();
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_ok());
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.bob_pqc_2.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_ok());
}

#[tokio::test]
async fn trust_resolving_held_key_to_distrusted_keeps_excluded() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc_2.fingerprint),
        b.bob_pqc_2.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc_2.fingerprint, TrustAction::Distrusted, &store)
        .await
        .unwrap();

    let summaries = p.peer_key_summaries(BOB, &store).await.unwrap();
    let s2 = summaries
        .iter()
        .find(|s| s.fingerprint == b.bob_pqc_2.fingerprint)
        .unwrap();
    assert_eq!(s2.standing.trust, KeyTrustLevel::Untrusted);
    assert!(!s2.standing.used);
}

#[tokio::test]
async fn trust_verifying_first_key_snapshots_sibling_active_tofu_keys_without_demoting() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    // Both bob_pqc and bob_pqc_2 are active undecided TOFU keys before any verification.
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc_2.fingerprint),
        b.bob_pqc_2.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();

    // Verify ONLY bob_pqc: bob_pqc_2 MUST be snapshotted as explicit Tofu (`used: true`), NOT AwaitingDecision!
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let summaries = p.peer_key_summaries(BOB, &store).await.unwrap();
    let s1 = summaries
        .iter()
        .find(|s| s.fingerprint == b.bob_pqc.fingerprint)
        .unwrap();
    let s2 = summaries
        .iter()
        .find(|s| s.fingerprint == b.bob_pqc_2.fingerprint)
        .unwrap();
    assert_eq!(s1.standing.trust, KeyTrustLevel::Verified);
    assert!(s1.standing.used);
    assert_eq!(s2.standing.trust, KeyTrustLevel::Tofu);
    assert!(
        s2.standing.used,
        "verifying first peer key MUST NOT retroactively demote sibling active TOFU device to AwaitingDecision"
    );

    // Outbound encryption must still encrypt to BOTH active devices!
    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("snapshot tofu ok")], false, &store)
        .await
        .unwrap();
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.bob_pqc_2.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_ok());
}

#[tokio::test]
async fn trust_verifying_first_key_does_not_snapshot_inactive_retired_keys() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    store
        .replace_peer_certs(
            BOB,
            &[
                make_peer_cert_record(BOB, &b.bob_pqc, true),
                make_peer_cert_record(BOB, &b.bob_pqc_2, false),
            ],
        )
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    // Inactive bob_pqc_2 was NOT snapshotted as Tofu -> standing is AwaitingDecision!
    let summaries = p.peer_key_summaries(BOB, &store).await.unwrap();
    let s2 = summaries
        .iter()
        .find(|s| s.fingerprint == b.bob_pqc_2.fingerprint)
        .unwrap();
    assert_eq!(
        s2.standing.not_used_reason,
        Some(NotUsedReason::AwaitingDecision)
    );
}

#[tokio::test]
async fn trust_account_hold_excluded_and_cleared_on_set_key_trust_verified() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();

    // Deliver a verification sync holding Bob's key across devices.
    let mut held_map = BTreeMap::new();
    held_map.insert(BOB.to_owned(), vec![b.bob_pqc.fingerprint.clone()]);
    let sync_json =
        encode_verification_sets_payload(&BTreeMap::new(), 1, 1_700_000_000_000, &held_map, None)
            .unwrap();
    let sync_armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &sync_json,
    )
    .unwrap();
    let el = build_verifications_data_element(VERIFICATION_SETS_NODE, &sync_armored);
    p.apply_verification_sync_element(&el, &store).await.unwrap();
    assert!(p.trust_records().account_holds_map().contains_key(BOB));

    // Held key cannot be encrypted to until resolved.
    assert_eq!(
        p.encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("held")], false, &store)
            .await
            .unwrap_err()
            .code(),
        "untrusted_peer"
    );

    // Resolving via SetKeyTrust(Verified) clears account_hold and allows encryption.
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    assert!(!p.trust_records().account_holds_map().contains_key(BOB));
    assert!(p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("cleared")], false, &store)
        .await
        .is_ok());
}

#[tokio::test]
async fn trust_seal_v2_roundtrip_verifies_sealed_across_sqlite_reload() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let mut p2 = OpenPgpProvider::new(ALICE);
    p2.load_from_store(&store).await.unwrap();
    assert_eq!(p2.trust_verdict().status, TrustStateStatus::Sealed);
}

#[tokio::test]
async fn trust_seal_v2_tampered_peer_decision_in_sqlite_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Distrusted, &store)
        .await
        .unwrap();

    // Attacker modifies SQLite KV directly to flip Distrusted -> Verified!
    let raw = store
        .get_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY)
        .await
        .unwrap()
        .unwrap();
    let mut recs = parse_trust_records(&raw).unwrap();
    recs.peers.get_mut(BOB).unwrap().insert(
        b.bob_pqc.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Verified,
            decided_at: "2026-06-01T00:00:00Z".into(),
        },
    );
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&recs).unwrap(),
        )
        .await
        .unwrap();

    let verdict = p.verify_trust_seal(&store).await.unwrap();
    assert_eq!(verdict.status, TrustStateStatus::Compromised);
    assert!(p.is_trust_state_compromised());
}

#[tokio::test]
async fn trust_seal_v2_tampered_pqc_peers_in_sqlite_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    assert!(p.is_peer_pqc_pinned(BOB));

    // Attacker strips Bob from pqc_peers in SQLite to downgrade PQC silently!
    let raw = store
        .get_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY)
        .await
        .unwrap()
        .unwrap();
    let mut recs = parse_trust_records(&raw).unwrap();
    recs.pqc_peers = None;
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&recs).unwrap(),
        )
        .await
        .unwrap();

    let verdict = p.verify_trust_seal(&store).await.unwrap();
    assert_eq!(verdict.status, TrustStateStatus::Compromised);
}

#[tokio::test]
async fn trust_seal_v2_tampered_account_holds_in_sqlite_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let raw = store
        .get_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY)
        .await
        .unwrap()
        .unwrap();
    let mut recs = parse_trust_records(&raw).unwrap();
    let mut holds = BTreeMap::new();
    holds.insert(CAROL.to_owned(), vec![b.carol_pqc.fingerprint.clone()]);
    recs.account_holds = Some(holds);
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&recs).unwrap(),
        )
        .await
        .unwrap();

    let verdict = p.verify_trust_seal(&store).await.unwrap();
    assert_eq!(verdict.status, TrustStateStatus::Compromised);
}

#[tokio::test]
async fn trust_seal_v2_tampered_sync_version_in_sqlite_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let raw = store
        .get_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY)
        .await
        .unwrap()
        .unwrap();
    let mut recs = parse_trust_records(&raw).unwrap();
    recs.sync_version = 999;
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&recs).unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn trust_seal_v2_tampered_sets_adopted_in_sqlite_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let raw = store
        .get_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY)
        .await
        .unwrap()
        .unwrap();
    let mut recs = parse_trust_records(&raw).unwrap();
    recs.sets_adopted = !recs.sets_adopted;
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serialize_trust_records(&recs).unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn trust_seal_v2_corrupted_records_json_in_sqlite_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            b"{not valid json!!!",
        )
        .await
        .unwrap();
    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn trust_seal_v2_corrupted_seal_armor_in_sqlite_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_SEAL_STORAGE_KEY,
            b"-----BEGIN PGP MESSAGE-----\ncorrupted\n-----END PGP MESSAGE-----",
        )
        .await
        .unwrap();
    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn trust_seal_v2_deleted_seal_after_seal_written_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    store
        .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
        .await
        .unwrap();
    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn trust_seal_v2_signed_by_foreign_key_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    // Mallory forges a seal encrypted to Alice's pubkey but signed with Mallory's secret key!
    let payload = build_trust_state_seal_payload(p.trust_records(), "2026-06-01T00:00:00Z".into());
    let payload_json = serde_json::to_string(&payload).unwrap();
    let forged_seal = encrypt_and_sign(
        b.mallory_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &payload_json,
    )
    .unwrap();
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_SEAL_STORAGE_KEY,
            forged_seal.as_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn trust_seal_v2_unsigned_seal_ciphertext_yields_compromised() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    let payload = build_trust_state_seal_payload(p.trust_records(), "2026-06-01T00:00:00Z".into());
    let payload_json = serde_json::to_string(&payload).unwrap();
    let unsigned_seal = encrypt_unsigned(
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &payload_json,
    )
    .unwrap();
    store
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_SEAL_STORAGE_KEY,
            unsigned_seal.as_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn trust_seal_v2_uninitialized_when_empty_and_no_seal_written() {
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    let v = p.verify_trust_seal(&store).await.unwrap();
    assert_eq!(v.status, TrustStateStatus::Uninitialized);
}

#[tokio::test]
async fn trust_seal_v2_pending_seal_when_decisions_exist_without_seal_written() {
    let b = bank();
    let mut recs = empty_trust_records();
    recs.peers.entry(BOB.into()).or_default().insert(
        b.bob_pqc.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Verified,
            decided_at: "2026-05-01T00:00:00Z".into(),
        },
    );
    let v = verify_trust_state_seal_armored(
        None,
        false,
        &recs,
        &[b.alice_pqc.secret_armored.as_str()],
        &b.alice_pqc.public_armored,
        &b.alice_pqc.fingerprint,
    );
    assert_eq!(v.status, TrustStateStatus::PendingSeal);
}

#[tokio::test]
async fn trust_seal_v2_awaiting_key_when_locked_with_existing_seal() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(
        &b.alice_pqc_locked_pw,
        FIXTURE_PASS,
        false,
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    p.lock(&store).await.unwrap();
    let v = p.verify_trust_seal(&store).await.unwrap();
    assert_eq!(v.status, TrustStateStatus::AwaitingKey);
}

#[test]
fn trust_seal_v2_legacy_seal_without_pqc_peers_upgrades_cleanly_not_compromised() {
    let b = bank();
    let mut recs = empty_trust_records();
    recs.peers.entry(BOB.into()).or_default().insert(
        b.bob_pqc.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Verified,
            decided_at: "2026-05-01T00:00:00Z".into(),
        },
    );
    let mut pqc_map = BTreeMap::new();
    pqc_map.insert(BOB.to_owned(), "2026-05-01T00:00:00Z".to_owned());
    recs.pqc_peers = Some(pqc_map);

    let legacy_seal_json = json!({
        "v": 2,
        "sealedAt": "2026-05-01T00:00:00Z",
        "decisions": recs.decisions(),
        "syncVersion": recs.sync_version,
        "setsAdopted": recs.sets_adopted,
        "accountHolds": {}
    })
    .to_string();
    let v = verify_trust_state_seal_payload(&legacy_seal_json, &recs);
    assert_eq!(v.status, TrustStateStatus::PendingSeal);
}

#[test]
fn trust_seal_v2_holds_added_since_seal_yield_pending_seal_not_compromised() {
    let b = bank();
    let mut sealed_recs = empty_trust_records();
    sealed_recs.peers.entry(BOB.into()).or_default().insert(
        b.bob_pqc.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Verified,
            decided_at: "2026-05-01T00:00:00Z".into(),
        },
    );
    let payload = build_trust_state_seal_payload(&sealed_recs, "2026-05-01T00:00:00Z".into());
    let payload_json = serde_json::to_string(&payload).unwrap();

    // New key added as Held since seal -> PendingSeal (not Compromised).
    let mut current_recs = sealed_recs.clone();
    current_recs.peers.entry(BOB.into()).or_default().insert(
        b.bob_pqc_2.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Held,
            decided_at: "2026-05-02T00:00:00Z".into(),
        },
    );
    let v = verify_trust_state_seal_payload(&payload_json, &current_recs);
    assert_eq!(v.status, TrustStateStatus::PendingSeal);
}

#[tokio::test]
async fn trust_seal_v2_compromised_refuses_verification_sync_push() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    // Delete trust seal -> Compromised.
    h.store
        .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
        .await
        .unwrap();
    let ts = h
        .rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: ALICE.into(),
            peer_jid: None,
        })
        .await
        .unwrap();
    assert_eq!(ts["verdict"]["status"], json!("compromised"));

    let err = h
        .rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: ALICE.into(),
            push: true,
        })
        .await
        .expect_err("Compromised trust state MUST refuse to publish verification sync");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn trust_seal_v2_compromised_refuses_verification_sync_pull() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    h.store
        .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
        .await
        .unwrap();
    let _ = h
        .rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: ALICE.into(),
            peer_jid: None,
        })
        .await
        .unwrap();

    let sync_json =
        encode_verification_sets_payload(&BTreeMap::new(), 5, 1_700_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &sync_json,
    )
    .unwrap();
    h.state
        .lock()
        .unwrap()
        .set_pep_verifications(ALICE, VERIFICATION_SETS_NODE, &armored);

    let err = h
        .rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: ALICE.into(),
            push: false,
        })
        .await
        .expect_err("Compromised trust state MUST refuse applying verification sync");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn trust_seal_v2_compromised_not_silently_cleared_by_save_or_key_rotation() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();
    store
        .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
        .await
        .unwrap();
    assert_eq!(
        p.verify_trust_seal(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );

    // save_and_seal_trust_state and rotate_primary_key must NOT silently clear Compromised!
    assert_eq!(
        p.save_and_seal_trust_state(&store).await.unwrap().status,
        TrustStateStatus::Compromised
    );
    p.rotate_primary_key(KeyProfile::V6Pqc, &store).await.unwrap();
    assert_eq!(p.trust_verdict().status, TrustStateStatus::Compromised);
}

#[tokio::test]
async fn trust_seal_v2_reseal_trust_state_explicitly_recovers_from_compromised() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    h.store
        .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
        .await
        .unwrap();
    assert_eq!(
        h.rt.dispatch(CoreCommand::GetTrustState {
            account_jid: ALICE.into(),
            peer_jid: None,
        })
        .await
        .unwrap()["verdict"]["status"],
        json!("compromised")
    );

    let resealed = h
        .rt
        .dispatch(CoreCommand::ResealTrustState {
            account_jid: ALICE.into(),
        })
        .await
        .unwrap();
    assert_eq!(resealed["status"], json!("sealed"));
    assert!(!h.rt.account(ALICE).unwrap().openpgp().is_trust_state_compromised());
}

#[tokio::test]
async fn trust_seal_v2_reseal_trust_state_allows_subsequent_verification_sync_push() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    h.store
        .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
        .await
        .unwrap();
    let _ = h
        .rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: ALICE.into(),
            peer_jid: None,
        })
        .await
        .unwrap();
    h.rt.dispatch(CoreCommand::ResealTrustState {
        account_jid: ALICE.into(),
    })
    .await
    .unwrap();

    let pushed = h
        .rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: ALICE.into(),
            push: true,
        })
        .await
        .unwrap();
    assert_eq!(pushed["pushed"], json!(true));
}

#[tokio::test]
async fn trust_legacy_import_v1_records_and_valid_seal_succeeds() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let mut legacy = empty_trust_records();
    legacy.peers.entry(BOB.into()).or_default().insert(
        b.bob_pqc.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Verified,
            decided_at: "2026-06-01T00:00:00Z".into(),
        },
    );
    let seal = seal_trust_state_armored(
        &legacy,
        b.alice_pqc.secret_armored.as_str(),
        &b.alice_pqc.public_armored,
        "2026-06-01T00:00:00Z".into(),
    )
    .unwrap();
    let res = h
        .rt
        .dispatch(CoreCommand::ImportLegacyTrustState {
            account_jid: ALICE.into(),
            trust_records_json: Some(serde_json::to_string(&legacy).unwrap()),
            trust_seal_json: Some(seal),
            trust_seal_written: true,
        })
        .await
        .unwrap();
    assert_eq!(res["verdict"]["status"], json!("sealed"));
}

#[tokio::test]
async fn trust_legacy_import_missing_seal_when_seal_written_true_fails_closed_compromised() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let legacy = empty_trust_records();
    let res = h
        .rt
        .dispatch(CoreCommand::ImportLegacyTrustState {
            account_jid: ALICE.into(),
            trust_records_json: Some(serde_json::to_string(&legacy).unwrap()),
            trust_seal_json: None,
            trust_seal_written: true,
        })
        .await
        .unwrap();
    assert_eq!(res["verdict"]["status"], json!("compromised"));
}

#[tokio::test]
async fn trust_legacy_import_tampered_seal_fails_closed_compromised() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let mut legacy = empty_trust_records();
    legacy.peers.entry(BOB.into()).or_default().insert(
        b.bob_pqc.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Verified,
            decided_at: "2026-06-01T00:00:00Z".into(),
        },
    );
    // Seal empty records, but claim Verified in JSON!
    let mismatched_seal = seal_trust_state_armored(
        &empty_trust_records(),
        b.alice_pqc.secret_armored.as_str(),
        &b.alice_pqc.public_armored,
        "2026-06-01T00:00:00Z".into(),
    )
    .unwrap();
    let res = h
        .rt
        .dispatch(CoreCommand::ImportLegacyTrustState {
            account_jid: ALICE.into(),
            trust_records_json: Some(serde_json::to_string(&legacy).unwrap()),
            trust_seal_json: Some(mismatched_seal),
            trust_seal_written: true,
        })
        .await
        .unwrap();
    assert_eq!(res["verdict"]["status"], json!("compromised"));
}

#[tokio::test]
async fn trust_legacy_import_foreign_signed_seal_fails_closed_compromised() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    let legacy = empty_trust_records();
    let foreign_seal = seal_trust_state_armored(
        &legacy,
        b.mallory_pqc.secret_armored.as_str(),
        &b.alice_pqc.public_armored,
        "2026-06-01T00:00:00Z".into(),
    )
    .unwrap();
    let res = h
        .rt
        .dispatch(CoreCommand::ImportLegacyTrustState {
            account_jid: ALICE.into(),
            trust_records_json: Some(serde_json::to_string(&legacy).unwrap()),
            trust_seal_json: Some(foreign_seal),
            trust_seal_written: false,
        })
        .await
        .unwrap();
    assert_eq!(res["verdict"]["status"], json!("compromised"));
}

#[tokio::test]
async fn trust_legacy_import_timestamp_precedence_keeps_newer_local_decision() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    // Set local decision NOW (newer than 2025 legacy record).
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Distrusted,
    })
    .await
    .unwrap();

    let mut older = empty_trust_records();
    older.peers.entry(BOB.into()).or_default().insert(
        b.bob_pqc.fingerprint.clone(),
        KeyTrustRecord {
            decision: KeyDecision::Verified,
            decided_at: "2024-01-01T00:00:00Z".into(),
        },
    );
    h.rt.dispatch(CoreCommand::ImportLegacyTrustState {
        account_jid: ALICE.into(),
        trust_records_json: Some(serde_json::to_string(&older).unwrap()),
        trust_seal_json: None,
        trust_seal_written: false,
    })
    .await
    .unwrap();

    assert_eq!(
        h.rt.account(ALICE)
            .unwrap()
            .openpgp()
            .trust_records()
            .peers[BOB][&b.bob_pqc.fingerprint]
            .decision,
        KeyDecision::Untrusted,
        "older legacy record MUST NOT clobber newer local decision"
    );
}

#[tokio::test]
async fn trust_legacy_import_merges_pqc_peers_keeping_earliest_timestamp() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();

    let mut legacy = empty_trust_records();
    let mut pqc_map = BTreeMap::new();
    pqc_map.insert(BOB.to_owned(), "2025-01-01T00:00:00Z".to_owned());
    pqc_map.insert(CAROL.to_owned(), "2025-02-02T00:00:00Z".to_owned());
    legacy.pqc_peers = Some(pqc_map);

    p.import_legacy_trust_state(
        Some(&serde_json::to_string(&legacy).unwrap()),
        None,
        false,
        &store,
    )
    .await
    .unwrap();
    let pins = p.trust_records().pqc_peers_map();
    assert_eq!(pins[BOB], "2025-01-01T00:00:00Z");
    assert_eq!(pins[CAROL], "2025-02-02T00:00:00Z");
}

#[tokio::test]
async fn trust_legacy_import_merges_account_holds_union() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    let mut legacy = empty_trust_records();
    let mut holds = BTreeMap::new();
    holds.insert(BOB.to_owned(), vec![b.bob_pqc.fingerprint.clone()]);
    legacy.account_holds = Some(holds);

    p.import_legacy_trust_state(
        Some(&serde_json::to_string(&legacy).unwrap()),
        None,
        false,
        &store,
    )
    .await
    .unwrap();
    assert_eq!(
        p.trust_records().account_holds_map()[BOB],
        vec![b.bob_pqc.fingerprint.clone()]
    );
}

#[tokio::test]
async fn trust_sync_push_publishes_encrypted_whitelist_v1_payload() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: ALICE.into(),
        peer_jid: BOB.into(),
        fingerprint: b.bob_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    let res = h
        .rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: ALICE.into(),
            push: true,
        })
        .await
        .unwrap();
    assert_eq!(res["pushed"], json!(true));
    assert!(res["syncVersion"].as_i64().unwrap() >= 1);

    let iq = h
        .state
        .lock()
        .unwrap()
        .published_nodes
        .get(&(ALICE.to_owned(), VERIFICATION_SETS_NODE.to_owned()))
        .cloned()
        .expect("verification sync IQ published");
    let xml = format!("{iq:?}");
    assert!(xml.contains("whitelist"));
    assert!(!xml.contains(&b.bob_pqc.fingerprint), "sync payload must be OpenPGP-encrypted");
}

#[tokio::test]
async fn trust_sync_pull_applies_newer_verified_sets_and_updates_trust() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();

    let mut verified = BTreeMap::new();
    verified.insert(BOB.to_owned(), vec![b.bob_pqc.fingerprint.clone()]);
    let payload_json =
        encode_verification_sets_payload(&verified, 3, 1_700_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &payload_json,
    )
    .unwrap();
    h.state
        .lock()
        .unwrap()
        .set_pep_verifications(ALICE, VERIFICATION_SETS_NODE, &armored);

    let res = h
        .rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: ALICE.into(),
            push: false,
        })
        .await
        .unwrap();
    assert_eq!(res["applied"], json!(true));
    assert_eq!(res["syncVersion"], json!(3));
    assert_eq!(res["changedDecisions"], json!(1));
    assert!(h.rt.account(ALICE).unwrap().openpgp().trust_records().has_verified(BOB));
}

#[tokio::test]
async fn trust_sync_pull_rejects_stale_lower_version_replay() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();

    let mut v5_sets = BTreeMap::new();
    v5_sets.insert(BOB.to_owned(), vec![b.bob_pqc.fingerprint.clone()]);
    let json_v5 =
        encode_verification_sets_payload(&v5_sets, 5, 1_700_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let arm_v5 = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json_v5,
    )
    .unwrap();
    p.apply_verification_sync_element(
        &build_verifications_data_element(VERIFICATION_SETS_NODE, &arm_v5),
        &store,
    )
    .await
    .unwrap();

    // Replay older version 2 (trying to wipe Bob's verification) -> MUST be rejected!
    let json_v2 =
        encode_verification_sets_payload(&BTreeMap::new(), 2, 1_699_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let arm_v2 = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json_v2,
    )
    .unwrap();
    let outcome = p
        .apply_verification_sync_element(
            &build_verifications_data_element(VERIFICATION_SETS_NODE, &arm_v2),
            &store,
        )
        .await
        .unwrap();
    assert!(!outcome.applied);
    assert_eq!(outcome.sync_version, 5);
    assert!(p.trust_records().has_verified(BOB));
}

#[tokio::test]
async fn trust_sync_pull_equal_version_merges_holds_and_earliest_pqc_pins() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    let mut pqc1 = BTreeMap::new();
    pqc1.insert(BOB.to_owned(), "2026-05-10T00:00:00Z".to_owned());
    let json1 = encode_verification_sets_payload(
        &BTreeMap::new(),
        2,
        1_700_000_000_000,
        &BTreeMap::new(),
        Some(&pqc1),
    )
    .unwrap();
    let arm1 = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json1,
    )
    .unwrap();
    p.apply_verification_sync_element(
        &build_verifications_data_element(VERIFICATION_SETS_NODE, &arm1),
        &store,
    )
    .await
    .unwrap();

    // Equal version 2 with earlier Bob PQC timestamp + Carol hold -> merges both!
    let mut holds2 = BTreeMap::new();
    holds2.insert(CAROL.to_owned(), vec![b.carol_pqc.fingerprint.clone()]);
    let mut pqc2 = BTreeMap::new();
    pqc2.insert(BOB.to_owned(), "2026-01-01T00:00:00Z".to_owned());
    let json2 =
        encode_verification_sets_payload(&BTreeMap::new(), 2, 1_700_000_001_000, &holds2, Some(&pqc2))
            .unwrap();
    let arm2 = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json2,
    )
    .unwrap();
    let outcome = p
        .apply_verification_sync_element(
            &build_verifications_data_element(VERIFICATION_SETS_NODE, &arm2),
            &store,
        )
        .await
        .unwrap();
    assert!(outcome.applied);
    assert_eq!(p.trust_records().pqc_peers_map()[BOB], "2026-01-01T00:00:00Z");
    assert!(p.trust_records().account_holds_map().contains_key(CAROL));
}

#[tokio::test]
async fn trust_sync_pull_newer_version_propagates_unverification_back_to_tofu() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.set_key_trust(BOB, &b.bob_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    // Remote newer version 4 removes Bob from verified sets -> Bob drops back to Tofu.
    let json_v4 =
        encode_verification_sets_payload(&BTreeMap::new(), 4, 1_700_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let arm_v4 = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json_v4,
    )
    .unwrap();
    p.apply_verification_sync_element(
        &build_verifications_data_element(VERIFICATION_SETS_NODE, &arm_v4),
        &store,
    )
    .await
    .unwrap();
    assert!(!p.trust_records().has_verified(BOB));
    assert_eq!(
        p.trust_records().peers[BOB][&b.bob_pqc.fingerprint].decision,
        KeyDecision::Tofu
    );
}

#[tokio::test]
async fn trust_sync_pull_newer_version_propagates_pqc_unpin() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    assert!(p.is_peer_pqc_pinned(BOB));

    let empty_pqc = BTreeMap::new();
    let json_v2 = encode_verification_sets_payload(
        &BTreeMap::new(),
        2,
        1_700_000_000_000,
        &BTreeMap::new(),
        Some(&empty_pqc),
    )
    .unwrap();
    let arm_v2 = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json_v2,
    )
    .unwrap();
    p.apply_verification_sync_element(
        &build_verifications_data_element(VERIFICATION_SETS_NODE, &arm_v2),
        &store,
    )
    .await
    .unwrap();
    assert!(!p.is_peer_pqc_pinned(BOB));
}

#[tokio::test]
async fn trust_sync_pull_rejects_foreign_signed_sync_payload() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    let json_payload =
        encode_verification_sets_payload(&BTreeMap::new(), 10, 1_700_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let forged = encrypt_and_sign(
        b.mallory_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json_payload,
    )
    .unwrap();
    let err = p
        .apply_verification_sync_element(
            &build_verifications_data_element(VERIFICATION_SETS_NODE, &forged),
            &store,
        )
        .await
        .expect_err("verification sync signed by Mallory MUST be rejected");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn trust_sync_pull_rejects_unsigned_sync_payload() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    let json_payload =
        encode_verification_sets_payload(&BTreeMap::new(), 10, 1_700_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let unsigned = encrypt_unsigned(
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &json_payload,
    )
    .unwrap();
    let err = p
        .apply_verification_sync_element(
            &build_verifications_data_element(VERIFICATION_SETS_NODE, &unsigned),
            &store,
        )
        .await
        .expect_err("unsigned verification sync MUST be rejected");
    assert_eq!(err.code(), "openpgp_error");
}

#[tokio::test]
async fn trust_sync_pull_legacy_v0_migrates_when_sets_not_yet_adopted() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    let legacy_v0 = json!({
        "v": 1,
        "ts": 1_700_000_000_000i64,
        "verifications": { BOB: b.bob_pqc.fingerprint }
    })
    .to_string();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &legacy_v0,
    )
    .unwrap();
    let el = build_verifications_data_element(LEGACY_VERIFICATIONS_NODE, &armored);
    let outcome = p.apply_verification_sync_element(&el, &store).await.unwrap();
    assert!(outcome.applied);
    assert!(p.trust_records().has_verified(BOB));
}

#[tokio::test]
async fn trust_sync_pull_ignores_legacy_v0_after_sets_adopted() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    // Adopt v1 sets first.
    let _ = p.build_verification_sync_pep_item(&store).await.unwrap();
    assert!(p.is_sets_adopted());

    let legacy_v0 = json!({
        "v": 1,
        "ts": 1_700_000_000_000i64,
        "version": 99,
        "verified": { BOB: b.bob_pqc.fingerprint }
    })
    .to_string();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &legacy_v0,
    )
    .unwrap();
    let el = build_verifications_data_element(LEGACY_VERIFICATIONS_NODE, &armored);
    let outcome = p.apply_verification_sync_element(&el, &store).await.unwrap();
    assert!(!outcome.applied, "legacy v0 MUST be ignored once v1 sets are adopted");
    assert!(!p.trust_records().has_verified(BOB));
}

#[tokio::test]
async fn trust_sync_cross_device_push_device_a_pull_device_b_full_e2e_wire() {
    let b = bank();
    // Device A verifies Bob (PQC) and pushes verification sync over PEP wire.
    let mut dev_a = MockHarness::connect(ALICE).await;
    dev_a.load_key(ALICE, &b.alice_pqc).await;
    dev_a
        .rt
        .account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            dev_a.store.as_ref(),
        )
        .await
        .unwrap();
    dev_a
        .rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: ALICE.into(),
            peer_jid: BOB.into(),
            fingerprint: b.bob_pqc.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    // Extract the exact wire <verifications-data> element published by Device A.
    let pub_iq = dev_a
        .state
        .lock()
        .unwrap()
        .published_nodes
        .get(&(ALICE.to_owned(), VERIFICATION_SETS_NODE.to_owned()))
        .cloned()
        .expect("Device A pushed verification sync");
    let vdata_el = pub_iq
        .get_child("pubsub", yakyu_xmpp::ns::PUBSUB)
        .unwrap()
        .get_child("publish", yakyu_xmpp::ns::PUBSUB)
        .unwrap()
        .get_child("item", yakyu_xmpp::ns::PUBSUB)
        .unwrap()
        .children()
        .next()
        .unwrap();
    let (armored_sync, is_legacy) = parse_verifications_data_element(vdata_el).unwrap();
    assert!(!is_legacy);

    // Device B shares Alice's identity key and pulls from PEP!
    let mut dev_b = MockHarness::connect(ALICE).await;
    dev_b.load_key(ALICE, &b.alice_pqc).await;
    dev_b
        .state
        .lock()
        .unwrap()
        .set_pep_verifications(ALICE, VERIFICATION_SETS_NODE, &armored_sync);
    let outcome = dev_b
        .rt
        .dispatch(CoreCommand::SyncVerifications {
            account_jid: ALICE.into(),
            push: false,
        })
        .await
        .unwrap();
    assert_eq!(outcome["applied"], json!(true));
    assert!(dev_b
        .rt
        .account(ALICE)
        .unwrap()
        .openpgp()
        .trust_records()
        .has_verified(BOB));
    assert!(dev_b.rt.account(ALICE).unwrap().openpgp().is_peer_pqc_pinned(BOB));
}

// ============================================================================
// SECTION 5: SIGNCRYPT, ANTI-SPOOFING, PQC PINNING & DOWNGRADE GUARDS (69 TESTS)
// ============================================================================

fn build_tampered_inner_signature_armored(
    signer_key: &KeyBundle,
    recipient_key: &KeyBundle,
    signcrypt_xml: &str,
) -> String {
    let policy = StandardPolicy::new();
    let now = now_system_time();
    let signer_cert = Cert::from_bytes(signer_key.secret_armored.as_bytes()).unwrap();
    let recip_cert = Cert::from_bytes(recipient_key.public_armored.as_bytes()).unwrap();

    // 1. Produce binary OpenPGP signed packet stream (OnePassSig + Literal + Signature).
    let mut signed_packets = Vec::new();
    {
        let signer_kp = signer_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_signing()
            .secret()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()
            .unwrap();
        let msg = PgpMessage::new(&mut signed_packets);
        let msg = Signer::new(msg, signer_kp)
            .unwrap()
            .creation_time(now)
            .build()
            .unwrap();
        let mut lit = LiteralWriter::new(msg).build().unwrap();
        lit.write_all(signcrypt_xml.as_bytes()).unwrap();
        lit.finalize().unwrap();
    }

    // 2. Tamper one byte inside the Literal body (preserving exact packet length!).
    let needle = b"authentic-body";
    let pos = signed_packets
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle in literal packet");
    signed_packets[pos] = b'X';

    // 3. Encrypt the tampered signed packet stream to recipient.
    let mut encrypted = Vec::new();
    {
        let recipients: Vec<Recipient> = recip_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .map(Recipient::from)
            .collect();
        let msg = PgpMessage::new(&mut encrypted);
        let msg = Armorer::new(msg).build().unwrap();
        let mut enc = Encryptor::for_recipients(msg, recipients).build().unwrap();
        enc.write_all(&signed_packets).unwrap();
        enc.finalize().unwrap();
    }
    String::from_utf8(encrypted).unwrap()
}

#[tokio::test]
async fn signcrypt_reflection_attack_wrong_to_jid_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    // Alice signed envelope addressed to CAROL, Mallory replayed it to BOB!
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>reflected</body></payload>",
        &[CAROL.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let err = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            armored.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .expect_err("reflection attack (<to/> mismatch) MUST fail closed");
    assert!(err.to_string().contains("signcrypt <to/> does not address"));
}

#[test]
fn signcrypt_reflection_attack_empty_to_rejected() {
    let err = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>x</body></payload>",
        &[],
        Utc::now(),
    )
    .unwrap_err();
    assert_eq!(err, SigncryptError::EmptyRecipients);
}

#[tokio::test]
async fn signcrypt_reflection_attack_muc_wrong_room_to_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>wrong room</body></payload>",
        &["other-room@conference.example.com".to_owned()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let err = p
        .decrypt_ox_message_with_addressees(
            ALICE,
            &[ROOM],
            armored.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .expect_err("cross-room reflection MUST fail closed");
    assert!(err.to_string().contains("signcrypt <to/> does not address"));
}

#[tokio::test]
async fn signcrypt_time_future_beyond_7d_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let future = Utc::now() + ChronoDuration::days(8);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>future</body></payload>",
        &[BOB.to_owned()],
        future,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let err = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            armored.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .expect_err("future <time/> beyond +7d MUST fail closed");
    assert!(err.to_string().contains("outside acceptable bounds"));
}

#[tokio::test]
async fn signcrypt_time_past_beyond_7d_live_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let past = Utc::now() - ChronoDuration::days(8);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>stale replay</body></payload>",
        &[BOB.to_owned()],
        past,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let err = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            armored.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .expect_err("past <time/> beyond -7d MUST fail closed on live message");
    assert!(err.to_string().contains("outside acceptable bounds"));
}

#[tokio::test]
async fn signcrypt_time_within_6d_live_accepted() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let within = Utc::now() - ChronoDuration::days(6);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>within skew</body></payload>",
        &[BOB.to_owned()],
        within,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let dec = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            armored.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .unwrap();
    assert_eq!(dec.children[0].text(), "within skew");
}

#[tokio::test]
async fn signcrypt_time_archive_pre_2000_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let pre2000 = DateTime::parse_from_rfc3339("1999-12-31T23:59:59Z")
        .unwrap()
        .with_timezone(&Utc);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>y2k bug</body></payload>",
        &[BOB.to_owned()],
        pre2000,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let ctx = SigncryptValidationContext {
        from_archive: true,
        from_retry: false,
        archive_timestamp: None,
    };
    let err = p
        .decrypt_ox_message(ALICE, BOB, armored.as_bytes(), &ctx, &store)
        .await
        .expect_err("pre-2000 archive timestamp MUST fail closed");
    assert!(err.to_string().contains("outside acceptable bounds"));
}

#[tokio::test]
async fn signcrypt_time_archive_with_delay_within_7d_accepted() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let hist = DateTime::parse_from_rfc3339("2024-03-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>mam archive ok</body></payload>",
        &[BOB.to_owned()],
        hist,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let ctx = SigncryptValidationContext {
        from_archive: true,
        from_retry: false,
        archive_timestamp: Some(hist + ChronoDuration::hours(2)),
    };
    let dec = p
        .decrypt_ox_message(ALICE, BOB, armored.as_bytes(), &ctx, &store)
        .await
        .unwrap();
    assert_eq!(dec.children[0].text(), "mam archive ok");
}

#[tokio::test]
async fn signcrypt_time_archive_with_delay_skew_beyond_7d_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let hist = DateTime::parse_from_rfc3339("2024-03-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>mam skewed</body></payload>",
        &[BOB.to_owned()],
        hist,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let ctx = SigncryptValidationContext {
        from_archive: true,
        from_retry: false,
        archive_timestamp: Some(hist + ChronoDuration::days(10)),
    };
    assert!(p
        .decrypt_ox_message(ALICE, BOB, armored.as_bytes(), &ctx, &store)
        .await
        .is_err());
}

#[tokio::test]
async fn signcrypt_time_archive_without_delay_post_2000_accepted() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let hist = DateTime::parse_from_rfc3339("2022-07-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>mam no delay ok</body></payload>",
        &[BOB.to_owned()],
        hist,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let ctx = SigncryptValidationContext {
        from_archive: true,
        from_retry: false,
        archive_timestamp: None,
    };
    let dec = p
        .decrypt_ox_message(ALICE, BOB, armored.as_bytes(), &ctx, &store)
        .await
        .unwrap();
    assert_eq!(dec.children[0].text(), "mam no delay ok");
}

#[test]
fn signcrypt_time_malformed_rfc3339_rejected() {
    let xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'><to jid='bob@example.com'/><time stamp='not-a-date'/><payload><body xmlns='jabber:client'>hi</body></payload></signcrypt>";
    assert!(matches!(unwrap_signcrypt(xml), Err(SigncryptError::MalformedTime(_))));
}

#[test]
fn signcrypt_missing_time_element_rejected() {
    let xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'><to jid='bob@example.com'/><payload><body xmlns='jabber:client'>hi</body></payload></signcrypt>";
    assert_eq!(unwrap_signcrypt(xml), Err(SigncryptError::MissingTime));
}

#[test]
fn signcrypt_duplicate_time_element_rejected() {
    let xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'><to jid='bob@example.com'/><time stamp='2026-01-01T00:00:00Z'/><time stamp='2026-01-02T00:00:00Z'/><payload><body xmlns='jabber:client'>hi</body></payload></signcrypt>";
    assert!(matches!(unwrap_signcrypt(xml), Err(SigncryptError::MalformedXml(_))));
}

#[test]
fn signcrypt_missing_payload_element_rejected() {
    let xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'><to jid='bob@example.com'/><time stamp='2026-01-01T00:00:00Z'/></signcrypt>";
    assert_eq!(unwrap_signcrypt(xml), Err(SigncryptError::MissingPayload));
}

#[test]
fn signcrypt_duplicate_payload_element_rejected() {
    let xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'><to jid='bob@example.com'/><time stamp='2026-01-01T00:00:00Z'/><payload><body xmlns='jabber:client'>a</body></payload><payload><body xmlns='jabber:client'>b</body></payload></signcrypt>";
    assert!(matches!(unwrap_signcrypt(xml), Err(SigncryptError::MalformedXml(_))));
}

#[test]
fn signcrypt_wrong_root_element_rejected() {
    let xml = "<crypt xmlns='urn:xmpp:openpgp:0'><to jid='bob@example.com'/><time stamp='2026-01-01T00:00:00Z'/><payload><body xmlns='jabber:client'>hi</body></payload></crypt>";
    assert!(matches!(unwrap_signcrypt(xml), Err(SigncryptError::WrongRoot(_))));
}

#[test]
fn signcrypt_xml_prolog_and_bom_stripped_and_accepted() {
    let now = Utc::now();
    let stamp = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let xml = format!(
        "\u{feff}<?xml version='1.0' encoding='UTF-8'?><signcrypt xmlns='urn:xmpp:openpgp:0'><to jid='{BOB}'/><time stamp='{stamp}'/><payload><body xmlns='jabber:client'>prolog ok</body></payload></signcrypt>"
    );
    let env = unwrap_signcrypt(&xml).unwrap();
    validate_signcrypt_envelope(&env, BOB, now, &SigncryptValidationContext::default()).unwrap();
    assert!(env.payload_xml.contains("prolog ok"));
}

#[tokio::test]
async fn signcrypt_outer_signature_only_classified_untrusted_with_outer_note_never_verified() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(ALICE, &b.alice_pqc.fingerprint, TrustAction::Verified, &store)
        .await
        .unwrap();

    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>outer-only</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let outer_armored = build_encrypt_then_sign_armored(&b.alice_pqc, &b.bob_pqc, &signcrypt);
    let dec = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            outer_armored.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .unwrap();
    assert_eq!(dec.signature_status, SignatureStatus::OuterSignature);
    assert!(!dec.signature_verified);
    assert_eq!(dec.security.trust, MessageTrust::Untrusted);
    assert!(dec
        .security
        .notes
        .iter()
        .any(|n| n == OUTER_SIGNATURE_NOTE));
}

#[tokio::test]
async fn signcrypt_outer_signature_only_wire_stanza_persisted_as_untrusted_with_note() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>wire outer sig</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let outer_armored = build_encrypt_then_sign_armored(&b.alice_pqc, &b.bob_pqc, &signcrypt);
    let b64 = base64_encode_openpgp_block(&outer_armored).unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='outer-wire-1' from='{ALICE}/dev' to='{BOB}'><openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp></message>"
    );
    h.inject_and_pump(BOB, &xml).await;

    let msg = h
        .store
        .get_message_in_conversation(ALICE, "outer-wire-1")
        .await
        .unwrap()
        .unwrap();
    let sec = msg.security.unwrap();
    assert_eq!(sec.trust, MessageTrust::Untrusted);
    assert!(sec.notes.iter().any(|n| n == OUTER_SIGNATURE_NOTE));
}

#[tokio::test]
async fn signcrypt_unsigned_openpgp_message_fails_closed_at_provider() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>unsigned</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let unsigned = encrypt_unsigned(
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let err = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            unsigned.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .expect_err("unsigned OX MUST fail closed");
    assert!(err.to_string().contains("rejected unsigned OpenPGP message"));
}

#[tokio::test]
async fn signcrypt_unsigned_openpgp_wire_stanza_fails_closed_as_rejected() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>spoof unsigned wire</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let unsigned = encrypt_unsigned(
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let b64 = base64_encode_openpgp_block(&unsigned).unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='unsigned-wire-1' from='{ALICE}/dev' to='{BOB}'><openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp></message>"
    );
    h.inject_and_pump(BOB, &xml).await;
    let msg = h
        .store
        .get_message_in_conversation(ALICE, "unsigned-wire-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(msg.security.unwrap().trust, MessageTrust::Rejected);
    assert!(!msg.body.contains("spoof unsigned wire"));
}

#[tokio::test]
async fn signcrypt_forged_inner_signature_wrong_sender_classified_untrusted_missing_key() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>mallory claiming alice</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let forged = encrypt_and_sign(
        b.mallory_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let dec = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            forged.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .unwrap();
    assert_eq!(dec.signature_status, SignatureStatus::MissingKey);
    assert!(!dec.signature_verified);
    assert_eq!(dec.security.trust, MessageTrust::Untrusted);
}

#[tokio::test]
async fn signcrypt_corrupted_inner_signature_packet_fails_closed_bad_signature() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>authentic-body</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let tampered = build_tampered_inner_signature_armored(&b.alice_pqc, &b.bob_pqc, &signcrypt);
    let err = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            tampered.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .expect_err("cryptographically forged inner signature MUST fail closed");
    assert!(err
        .to_string()
        .contains("inner signature failed cryptographic verification"));
}

#[tokio::test]
async fn signcrypt_future_signature_creation_time_beyond_1h_skew_rejected() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>future sig</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let far_future = now_system_time() + Duration::from_secs(7200);
    let future_signed = encrypt_and_sign_at(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
        far_future,
    )
    .unwrap();
    let err = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            future_signed.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .expect_err("signature >1h in the future MUST fail closed");
    assert!(err.to_string().contains("future"));
}

#[tokio::test]
async fn signcrypt_outer_cleartext_body_and_replace_stripped_on_valid_ox() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.store
        .upsert_message(&make_msg_record(
            "orig-target",
            BOB,
            ALICE,
            ALICE,
            "untouched",
            5_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.alice_pqc.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            None,
        ))
        .await
        .unwrap();

    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>inner authentic</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let b64 = base64_encode_openpgp_block(&armored).unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='ox-strip-1' from='{ALICE}/dev' to='{BOB}'>\
           <body>OUTER CLEARTEXT SPOOF</body>\
           <replace xmlns='urn:xmpp:message-correct:0' id='orig-target'/>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp>\
         </message>"
    );
    h.inject_and_pump(BOB, &xml).await;

    let m = h
        .store
        .get_message_in_conversation(ALICE, "ox-strip-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.body, "inner authentic");
    let orig = h
        .store
        .get_message_in_conversation(ALICE, "orig-target")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig.body, "untouched");
}

#[tokio::test]
async fn signcrypt_outer_cleartext_retract_stripped_on_failed_ox() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.store
        .upsert_message(&make_msg_record(
            "keep-me",
            BOB,
            ALICE,
            ALICE,
            "must stay",
            5_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.alice_pqc.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            None,
        ))
        .await
        .unwrap();

    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='ox-bad-ret' from='{ALICE}/dev' to='{BOB}'>\
           <retract xmlns='urn:xmpp:message-retract:1' id='keep-me'/>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>bm90LWEtcGdwLW1lc3NhZ2U=</openpgp>\
         </message>"
    );
    h.inject_and_pump(BOB, &xml).await;
    let orig = h
        .store
        .get_message_in_conversation(ALICE, "keep-me")
        .await
        .unwrap()
        .unwrap();
    assert!(!orig.retracted);
    assert_eq!(orig.body, "must stay");
}

#[tokio::test]
async fn signcrypt_forged_inner_delay_stanza_id_origin_id_muc_user_dropped() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let inner = "<payload xmlns='jabber:client'>\
        <body>clean text</body>\
        <delay xmlns='urn:xmpp:delay' stamp='2002-01-01T00:00:00Z'/>\
        <stanza-id xmlns='urn:xmpp:sid:0' id='forged-sid' by='bob@example.com'/>\
        <origin-id xmlns='urn:xmpp:sid:0' id='forged-oid'/>\
        <x xmlns='http://jabber.org/protocol/muc#user'><item jid='admin@example.com'/></x>\
        </payload>";
    let xml = build_ox_wire_stanza(
        "ox-drop-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        inner,
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    let m = h
        .store
        .get_message_in_conversation(ALICE, "ox-drop-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.body, "clean text");
    assert_ne!(m.stanza_id.as_deref(), Some("forged-sid"));
    assert_ne!(m.origin_id.as_deref(), Some("forged-oid"));
    assert!(m.timestamp_ms > 1_500_000_000_000);
}

#[tokio::test]
async fn signcrypt_retired_peer_cert_verifies_historical_archive_before_cutoff() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    let retired_at_ms = Utc::now().timestamp_millis();
    let mut cert = make_peer_cert_record(ALICE, &b.alice_pqc, false);
    cert.inactive_at = Some(retired_at_ms);
    store.replace_peer_certs(ALICE, &[cert]).await.unwrap();
    p.load_from_store(&store).await.unwrap();

    let before_retire = Utc::now() - ChronoDuration::hours(2);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>pre-retirement archive</body></payload>",
        &[BOB.to_owned()],
        before_retire,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let ctx = SigncryptValidationContext {
        from_archive: true,
        from_retry: false,
        archive_timestamp: Some(before_retire),
    };
    let dec = p
        .decrypt_ox_message(ALICE, BOB, armored.as_bytes(), &ctx, &store)
        .await
        .unwrap();
    assert!(dec.signature_verified);
}

#[tokio::test]
async fn signcrypt_retired_peer_cert_rejects_message_after_inactive_at_cutoff() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    // Retired 2 hours ago.
    let retired_at_ms = (Utc::now() - ChronoDuration::hours(2)).timestamp_millis();
    let mut cert = make_peer_cert_record(ALICE, &b.alice_pqc, false);
    cert.inactive_at = Some(retired_at_ms);
    store.replace_peer_certs(ALICE, &[cert]).await.unwrap();
    p.load_from_store(&store).await.unwrap();

    // Message stamped NOW (well after inactive_at + 60s grace) -> MUST NOT verify!
    let now = Utc::now();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>post-retirement spoof</body></payload>",
        &[BOB.to_owned()],
        now,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let ctx = SigncryptValidationContext {
        from_archive: true,
        from_retry: false,
        archive_timestamp: None,
    };
    let dec = p
        .decrypt_ox_message(ALICE, BOB, armored.as_bytes(), &ctx, &store)
        .await
        .unwrap();
    assert!(!dec.signature_verified);
    assert_eq!(dec.security.trust, MessageTrust::Untrusted);
}

#[tokio::test]
async fn pqc_pin_auto_pinned_on_ingesting_pqc_peer_key() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    assert!(!p.is_peer_pqc_pinned(BOB));
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    assert!(p.is_peer_pqc_pinned(BOB));
}

#[tokio::test]
async fn pqc_pin_auto_pinned_on_receiving_verified_pqc_message() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    // Seed Alice's PQC cert directly in store without pqc_peers pin.
    store
        .replace_peer_certs(ALICE, &[make_peer_cert_record(ALICE, &b.alice_pqc, true)])
        .await
        .unwrap();
    p.load_from_store(&store).await.unwrap();
    assert!(!p.is_peer_pqc_pinned(ALICE));

    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>pqc pin trigger</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    p.decrypt_ox_message(
        ALICE,
        BOB,
        armored.as_bytes(),
        &SigncryptValidationContext::default(),
        &store,
    )
    .await
    .unwrap();
    assert!(p.is_peer_pqc_pinned(ALICE));
}

#[tokio::test]
async fn pqc_pin_blocks_plaintext_send_when_allow_pqc_downgrade_false() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let err = h
        .rt
        .dispatch(make_send_cmd(BOB, "downgrade plaintext", false, false))
        .await
        .expect_err("PQC-pinned peer MUST block plaintext send when allow_pqc_downgrade=false");
    assert_eq!(err.code(), "pqc_downgrade_blocked");
}

#[tokio::test]
async fn pqc_pin_permits_plaintext_send_when_allow_pqc_downgrade_true() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let mut cmd = make_send_cmd(BOB, "explicit override plaintext", false, false);
    if let CoreCommand::SendMessage {
        ref mut allow_pqc_downgrade,
        ..
    } = cmd
    {
        *allow_pqc_downgrade = true;
    }
    h.rt.dispatch(cmd).await.unwrap();
    let wire = h.next_sent_message().await;
    assert_eq!(
        wire.get_child("body", yakyu_xmpp::ns::JABBER_CLIENT)
            .unwrap()
            .text(),
        "explicit override plaintext"
    );
}

#[tokio::test]
async fn pqc_pin_blocks_classical_only_encryption_when_allow_pqc_downgrade_false() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    // Pin Bob with PQC, then Bob's key list drops PQC and only advertises classical v4!
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_v4.fingerprint),
        b.bob_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_key_list(
        BOB,
        &[OxPublicKeyMetadata {
            fingerprint: b.bob_v4.fingerprint.clone(),
            date: "2026-06-01T00:00:00Z".into(),
            is_v6: false,
        }],
        &store,
    )
    .await
    .unwrap();

    let err = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("blocked")], false, &store)
        .await
        .expect_err("silent classical downgrade for PQC-pinned peer MUST fail closed");
    assert_eq!(err.code(), "pqc_downgrade_blocked");
}

#[tokio::test]
async fn pqc_pin_permits_classical_only_encryption_when_allow_pqc_downgrade_true() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_v4.fingerprint),
        b.bob_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_key_list(
        BOB,
        &[OxPublicKeyMetadata {
            fingerprint: b.bob_v4.fingerprint.clone(),
            date: "2026-06-01T00:00:00Z".into(),
            is_v6: false,
        }],
        &store,
    )
    .await
    .unwrap();

    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("override classical")], true, &store)
        .await
        .unwrap();
    assert!(!enc.used_pqc);
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.bob_v4.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("override classical"));
}

#[tokio::test]
async fn pqc_pin_prefers_pqc_cert_when_peer_has_both_pqc_and_classical_keys() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_v4.fingerprint),
        b.bob_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("prefer pqc")], false, &store)
        .await
        .unwrap();
    assert!(enc.used_pqc);
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_ok());
    assert!(
        decrypt_and_verify(
            &enc.raw_bytes,
            &[b.bob_v4.secret_armored.as_str()],
            std::slice::from_ref(&b.alice_pqc.public_armored),
        )
        .is_err(),
        "must prefer PQC key exclusively over classical sibling when PQC key is usable"
    );
}

#[tokio::test]
async fn pqc_pin_blocks_plaintext_edit_to_pqc_pinned_peer() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: ALICE.into(),
            to: BOB.into(),
            target_id: "m1".into(),
            new_body: "plain edit".into(),
            is_groupchat: false,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn pqc_pin_blocks_plaintext_retract_to_pqc_pinned_peer() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::RetractMessage {
            account_jid: ALICE.into(),
            to: BOB.into(),
            target_id: "m1".into(),
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn pqc_pin_blocks_plaintext_reaction_to_pqc_pinned_peer() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::SendReaction {
            account_jid: ALICE.into(),
            to: BOB.into(),
            target_id: "m1".into(),
            emojis: vec!["👍".into()],
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn pqc_pin_flags_incoming_live_classical_message_as_untrusted_with_downgrade_note() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_v4.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_v4.fingerprint),
        b.alice_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    assert!(p.is_peer_pqc_pinned(ALICE));

    // Alice sends a live classical v4-to-v4 message -> MUST be flagged Untrusted + PQC_DOWNGRADE_NOTE!
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>live downgrade</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_v4.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_v4.public_armored),
        &signcrypt,
    )
    .unwrap();
    let dec = p
        .decrypt_ox_message(
            ALICE,
            BOB,
            armored.as_bytes(),
            &SigncryptValidationContext::default(),
            &store,
        )
        .await
        .unwrap();
    assert_eq!(dec.security.trust, MessageTrust::Untrusted);
    assert!(dec.security.notes.iter().any(|n| n == PQC_DOWNGRADE_NOTE));
}

#[tokio::test]
async fn pqc_pin_allows_historical_archive_classical_message_without_downgrade_flag() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(BOB);
    p.import_secret_key(b.bob_v4.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_pqc.fingerprint),
        b.alice_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_v4.fingerprint),
        b.alice_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    let hist = DateTime::parse_from_rfc3339("2024-01-10T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>old v4 archive</body></payload>",
        &[BOB.to_owned()],
        hist,
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_v4.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_v4.public_armored),
        &signcrypt,
    )
    .unwrap();
    let ctx = SigncryptValidationContext {
        from_archive: true,
        from_retry: false,
        archive_timestamp: Some(hist),
    };
    let dec = p
        .decrypt_ox_message(ALICE, BOB, armored.as_bytes(), &ctx, &store)
        .await
        .unwrap();
    assert_ne!(dec.security.trust, MessageTrust::Untrusted);
    assert!(!dec.security.notes.iter().any(|n| n == PQC_DOWNGRADE_NOTE));
}

#[tokio::test]
async fn sibling_fanout_encrypts_to_active_approved_own_pqc_sibling_key() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_sibling_pqc.fingerprint),
        b.alice_sibling_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();

    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("sibling ok")], false, &store)
        .await
        .unwrap();
    assert!(enc.used_pqc);
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.alice_sibling_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap()
    .plaintext
    .contains("sibling ok"));
}

#[tokio::test]
async fn sibling_fanout_excludes_held_own_sibling_key() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_sibling_pqc.fingerprint),
        b.alice_sibling_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    // Place own sibling key into Held via verification sync!
    let mut held = BTreeMap::new();
    held.insert(ALICE.to_owned(), vec![b.alice_sibling_pqc.fingerprint.clone()]);
    let sync_json =
        encode_verification_sets_payload(&BTreeMap::new(), 1, 1_700_000_000_000, &held, None)
            .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.alice_pqc.public_armored),
        &sync_json,
    )
    .unwrap();
    p.apply_verification_sync_element(
        &build_verifications_data_element(VERIFICATION_SETS_NODE, &armored),
        &store,
    )
    .await
    .unwrap();

    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("no held sibling")], false, &store)
        .await
        .unwrap();
    assert!(
        decrypt_and_verify(
            &enc.raw_bytes,
            &[b.alice_sibling_pqc.secret_armored.as_str()],
            std::slice::from_ref(&b.alice_pqc.public_armored),
        )
        .is_err(),
        "Held own sibling key MUST be excluded from PKESK fanout"
    );
}

#[tokio::test]
async fn sibling_fanout_excludes_untrusted_own_sibling_key() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_sibling_pqc.fingerprint),
        b.alice_sibling_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.set_key_trust(
        ALICE,
        &b.alice_sibling_pqc.fingerprint,
        TrustAction::Distrusted,
        &store,
    )
    .await
    .unwrap();

    let enc = p
        .encrypt_ox_message(
            &[BOB.into()],
            &[build_ox_body_element("no distrusted sibling")],
            false,
            &store,
        )
        .await
        .unwrap();
    assert!(
        decrypt_and_verify(
            &enc.raw_bytes,
            &[b.alice_sibling_pqc.secret_armored.as_str()],
            std::slice::from_ref(&b.alice_pqc.public_armored),
        )
        .is_err(),
        "Untrusted own sibling key MUST be excluded from PKESK fanout"
    );
}

#[tokio::test]
async fn sibling_fanout_excludes_inactive_own_sibling_key() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    store
        .replace_peer_certs(
            ALICE,
            &[make_peer_cert_record(ALICE, &b.alice_sibling_pqc, false)],
        )
        .await
        .unwrap();
    p.load_from_store(&store).await.unwrap();

    let enc = p
        .encrypt_ox_message(&[BOB.into()], &[build_ox_body_element("no inactive")], false, &store)
        .await
        .unwrap();
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.alice_sibling_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_err());
}

#[tokio::test]
async fn sibling_fanout_excludes_classical_own_sibling_for_pqc_pinned_peer_without_downgrade() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_sibling_v4.fingerprint),
        b.alice_sibling_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    assert!(p.is_peer_pqc_pinned(BOB));

    let enc = p
        .encrypt_ox_message(
            &[BOB.into()],
            &[build_ox_body_element("pqc only no classical sibling")],
            false,
            &store,
        )
        .await
        .unwrap();
    assert!(enc.used_pqc);
    assert!(
        decrypt_and_verify(
            &enc.raw_bytes,
            &[b.alice_sibling_v4.secret_armored.as_str()],
            std::slice::from_ref(&b.alice_pqc.public_armored),
        )
        .is_err(),
        "classical own sibling MUST be excluded when encrypting to PQC-pinned peer without downgrade"
    );
}

#[tokio::test]
async fn sibling_fanout_includes_classical_own_sibling_when_allow_pqc_downgrade_true() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_sibling_v4.fingerprint),
        b.alice_sibling_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();

    let enc = p
        .encrypt_ox_message(
            &[BOB.into()],
            &[build_ox_body_element("downgrade permits classical sibling")],
            true,
            &store,
        )
        .await
        .unwrap();
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.alice_sibling_v4.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_ok());
}

#[tokio::test]
async fn sibling_fanout_includes_classical_own_sibling_for_classical_unpinned_peer() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        DAVE,
        Some(&b.dave_v4.fingerprint),
        b.dave_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    p.ingest_peer_pubkey(
        ALICE,
        Some(&b.alice_sibling_v4.fingerprint),
        b.alice_sibling_v4.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();
    assert!(!p.is_peer_pqc_pinned(DAVE));

    let enc = p
        .encrypt_ox_message(
            &[DAVE.into()],
            &[build_ox_body_element("classical peer includes sibling")],
            false,
            &store,
        )
        .await
        .unwrap();
    assert!(decrypt_and_verify(
        &enc.raw_bytes,
        &[b.alice_sibling_v4.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .is_ok());
}

#[tokio::test]
async fn downgrade_guard_plaintext_edit_of_encrypted_dm_fails_closed() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    h.store
        .upsert_message(&make_msg_record(
            "enc-1",
            ALICE,
            DAVE,
            ALICE,
            "encrypted original",
            1_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.alice_v4.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: false,
            }),
            None,
        ))
        .await
        .unwrap();

    let err = h
        .rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: ALICE.into(),
            to: DAVE.into(),
            target_id: "enc-1".into(),
            new_body: "downgraded edit".into(),
            is_groupchat: false,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_plaintext_retract_of_encrypted_dm_fails_closed() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    h.store
        .upsert_message(&make_msg_record(
            "enc-ret-1",
            ALICE,
            DAVE,
            ALICE,
            "encrypted original",
            1_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.alice_v4.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: false,
            }),
            None,
        ))
        .await
        .unwrap();

    let err = h
        .rt
        .dispatch(CoreCommand::RetractMessage {
            account_jid: ALICE.into(),
            to: DAVE.into(),
            target_id: "enc-ret-1".into(),
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_plaintext_reaction_of_encrypted_dm_fails_closed() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_v4).await;
    h.store
        .upsert_message(&make_msg_record(
            "enc-rx-1",
            ALICE,
            DAVE,
            ALICE,
            "encrypted original",
            1_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.alice_v4.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: false,
            }),
            None,
        ))
        .await
        .unwrap();

    let err = h
        .rt
        .dispatch(CoreCommand::SendReaction {
            account_jid: ALICE.into(),
            to: DAVE.into(),
            target_id: "enc-rx-1".into(),
            emojis: vec!["🔥".into()],
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_plaintext_forward_of_encrypted_message_fails_closed() {
    let mut h = MockHarness::connect(ALICE).await;
    let mut cmd = make_send_cmd(DAVE, "look at this", false, false);
    if let CoreCommand::SendMessage {
        ref mut forwarded, ..
    } = cmd
    {
        *forwarded = Some(ForwardedCopyRecord {
            text: "secret forwarded".into(),
            from_encrypted: true,
            ..ForwardedCopyRecord::default()
        });
    }
    let err = h.rt.dispatch(cmd).await.unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_plaintext_edit_forwarding_encrypted_message_fails_closed() {
    let mut h = MockHarness::connect(ALICE).await;
    let err = h
        .rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: ALICE.into(),
            to: DAVE.into(),
            target_id: "plain-1".into(),
            new_body: "edited with fwd".into(),
            is_groupchat: false,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: Some(ForwardedCopyRecord {
                text: "secret fwd".into(),
                from_encrypted: true,
                ..ForwardedCopyRecord::default()
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_plaintext_reply_to_encrypted_msg_suppresses_quote_flag_true() {
    let mut h = MockHarness::connect(ALICE).await;
    let mut cmd = make_send_cmd(DAVE, "public answer", false, false);
    if let CoreCommand::SendMessage {
        ref mut reply_to,
        ref mut reply_fallback_author,
        ref mut reply_fallback_body,
        ref mut reply_from_encrypted,
        ..
    } = cmd
    {
        *reply_to = Some(yakyu_xmpp::stanza::message::ReplyTo {
            id: "enc-msg-1".into(),
            to: Some(DAVE.into()),
        });
        *reply_fallback_author = Some("Dave".into());
        *reply_fallback_body = Some("TOP SECRET QUOTE".into());
        *reply_from_encrypted = true;
    }
    h.rt.dispatch(cmd).await.unwrap();
    let wire = h.next_sent_message().await;
    let body = wire
        .get_child("body", yakyu_xmpp::ns::JABBER_CLIENT)
        .unwrap()
        .text();
    assert_eq!(body, "public answer");
    assert!(!body.contains("TOP SECRET QUOTE"));
}

#[tokio::test]
async fn downgrade_guard_plaintext_reply_to_encrypted_msg_suppresses_quote_flag_false() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.store
        .upsert_message(&make_msg_record(
            "enc-q-2",
            ALICE,
            DAVE,
            DAVE,
            "CLASSIFIED TEXT",
            2_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Tofu,
                fingerprint: Some(b.dave_v4.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: false,
            }),
            None,
        ))
        .await
        .unwrap();

    let mut cmd = make_send_cmd(DAVE, "plain reply", false, false);
    if let CoreCommand::SendMessage {
        ref mut reply_to,
        ref mut reply_fallback_author,
        ref mut reply_fallback_body,
        ref mut reply_from_encrypted,
        ..
    } = cmd
    {
        *reply_to = Some(yakyu_xmpp::stanza::message::ReplyTo {
            id: "enc-q-2".into(),
            to: Some(DAVE.into()),
        });
        *reply_fallback_author = Some("Dave".into());
        *reply_fallback_body = Some("CLASSIFIED TEXT".into());
        *reply_from_encrypted = false;
    }
    h.rt.dispatch(cmd).await.unwrap();
    let wire = h.next_sent_message().await;
    assert_eq!(
        wire.get_child("body", yakyu_xmpp::ns::JABBER_CLIENT)
            .unwrap()
            .text(),
        "plain reply"
    );
}

#[tokio::test]
async fn downgrade_guard_encrypted_reply_to_encrypted_msg_preserves_quote_inside_ox() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);
    let mut cmd = make_send_cmd(BOB, "encrypted answer", false, true);
    if let CoreCommand::SendMessage {
        ref mut reply_to,
        ref mut reply_fallback_author,
        ref mut reply_fallback_body,
        ref mut reply_from_encrypted,
        ..
    } = cmd
    {
        *reply_to = Some(yakyu_xmpp::stanza::message::ReplyTo {
            id: "enc-orig".into(),
            to: Some(BOB.into()),
        });
        *reply_fallback_author = Some("Bob".into());
        *reply_fallback_body = Some("encrypted secret quote".into());
        *reply_from_encrypted = true;
    }
    h.rt.dispatch(cmd).await.unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.plaintext.contains("encrypted secret quote"));
    assert!(dec.plaintext.contains("encrypted answer"));
}

#[tokio::test]
async fn downgrade_guard_plaintext_send_with_aesgcm_attachment_fails_closed() {
    let mut h = MockHarness::connect(ALICE).await;
    let (_ct, frag) = OpenPgpProvider::encrypt_media(b"secret bytes").unwrap();
    let aes_url = format_aesgcm_url("https://upload.example.com/a.bin", &frag).unwrap();
    let mut cmd = make_send_cmd(DAVE, "caption", false, false);
    if let CoreCommand::SendMessage {
        ref mut attachments,
        ..
    } = cmd
    {
        attachments.push(AttachmentRecord {
            url: aes_url.clone(),
            aesgcm_url: Some(aes_url),
            ..AttachmentRecord::default()
        });
    }
    let err = h.rt.dispatch(cmd).await.unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_plaintext_send_with_aesgcm_thumbnail_fails_closed() {
    let mut h = MockHarness::connect(ALICE).await;
    let (_ct, frag) = OpenPgpProvider::encrypt_media(b"thumb bytes").unwrap();
    let thumb_url = format_aesgcm_url("https://upload.example.com/t.bin", &frag).unwrap();
    let mut cmd = make_send_cmd(DAVE, "caption", false, false);
    if let CoreCommand::SendMessage {
        ref mut attachments,
        ..
    } = cmd
    {
        attachments.push(AttachmentRecord {
            url: "https://upload.example.com/plain.jpg".into(),
            thumbnail_url: Some(thumb_url),
            ..AttachmentRecord::default()
        });
    }
    let err = h.rt.dispatch(cmd).await.unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_plaintext_edit_with_aesgcm_attachment_fails_closed() {
    let mut h = MockHarness::connect(ALICE).await;
    let (_ct, frag) = OpenPgpProvider::encrypt_media(b"secret").unwrap();
    let aes_url = format_aesgcm_url("https://upload.example.com/e.bin", &frag).unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: ALICE.into(),
            to: DAVE.into(),
            target_id: "plain-edit-1".into(),
            new_body: "edited".into(),
            is_groupchat: false,
            encrypt: false,
            attachments: vec![AttachmentRecord {
                url: aes_url.clone(),
                aesgcm_url: Some(aes_url),
                ..AttachmentRecord::default()
            }],
            references: vec![],
            forwarded: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_openpgp_required_room_blocks_plaintext_send() {
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: ALICE.into(),
        conversation_jid: ROOM.into(),
        pinned: None,
        muted: None,
        archived: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();
    let err = h
        .rt
        .dispatch(make_send_cmd(ROOM, "plain in ox room", true, false))
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_openpgp_required_room_blocks_plaintext_edit() {
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: ALICE.into(),
        conversation_jid: ROOM.into(),
        pinned: None,
        muted: None,
        archived: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: ALICE.into(),
            to: ROOM.into(),
            target_id: "rm-1".into(),
            new_body: "plain edit".into(),
            is_groupchat: true,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_openpgp_required_room_blocks_plaintext_retract() {
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: ALICE.into(),
        conversation_jid: ROOM.into(),
        pinned: None,
        muted: None,
        archived: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::RetractMessage {
            account_jid: ALICE.into(),
            to: ROOM.into(),
            target_id: "rm-1".into(),
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_openpgp_required_room_blocks_plaintext_reaction() {
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: ALICE.into(),
        conversation_jid: ROOM.into(),
        pinned: None,
        muted: None,
        archived: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();
    let err = h
        .rt
        .dispatch(CoreCommand::SendReaction {
            account_jid: ALICE.into(),
            to: ROOM.into(),
            target_id: "rm-1".into(),
            emojis: vec!["🚀".into()],
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), "encryption_required");
}

#[tokio::test]
async fn downgrade_guard_openpgp_required_room_blocks_https_unencrypted_attachment() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: ALICE.into(),
        conversation_jid: ROOM.into(),
        pinned: None,
        muted: None,
        archived: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();
    let mut cmd = make_send_cmd(ROOM, "file", true, true);
    if let CoreCommand::SendMessage {
        ref mut attachments,
        ..
    } = cmd
    {
        attachments.push(AttachmentRecord {
            url: "https://upload.example.com/plaintext.png".into(),
            ..AttachmentRecord::default()
        });
    }
    let err = h.rt.dispatch(cmd).await.unwrap_err();
    assert_eq!(err.code(), "encryption_required");
    assert!(err.to_string().contains("aesgcm://"));
}

#[tokio::test]
async fn downgrade_guard_openpgp_required_room_blocks_https_unencrypted_thumbnail() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: ALICE.into(),
        conversation_jid: ROOM.into(),
        pinned: None,
        muted: None,
        archived: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();
    let (_ct, frag) = OpenPgpProvider::encrypt_media(b"img").unwrap();
    let aes_url = format_aesgcm_url("https://upload.example.com/img.bin", &frag).unwrap();
    let mut cmd = make_send_cmd(ROOM, "photo", true, true);
    if let CoreCommand::SendMessage {
        ref mut attachments,
        ..
    } = cmd
    {
        attachments.push(AttachmentRecord {
            url: aes_url.clone(),
            aesgcm_url: Some(aes_url),
            thumbnail_url: Some("https://upload.example.com/plaintext-thumb.jpg".into()),
            ..AttachmentRecord::default()
        });
    }
    let err = h.rt.dispatch(cmd).await.unwrap_err();
    assert_eq!(err.code(), "encryption_required");
    assert!(err.to_string().contains("aesgcm://"));
}

#[tokio::test]
async fn downgrade_guard_openpgp_required_room_accepts_aesgcm_attachment_and_thumbnail() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;
    h.rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: ALICE.into(),
        conversation_jid: ROOM.into(),
        pinned: None,
        muted: None,
        archived: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();

    let (_ct1, frag1) = OpenPgpProvider::encrypt_media(b"photo-bytes").unwrap();
    let (_ct2, frag2) = OpenPgpProvider::encrypt_media(b"thumb-bytes").unwrap();
    let aes_url = format_aesgcm_url("https://upload.example.com/img.bin", &frag1).unwrap();
    let thumb_url = format_aesgcm_url("https://upload.example.com/th.bin", &frag2).unwrap();
    let mut cmd = make_send_cmd(ROOM, "secure photo", true, true);
    if let CoreCommand::SendMessage {
        ref mut attachments,
        ..
    } = cmd
    {
        attachments.push(AttachmentRecord {
            url: aes_url.clone(),
            aesgcm_url: Some(aes_url.clone()),
            thumbnail_url: Some(thumb_url),
            name: Some("photo.jpg".into()),
            media_type: Some("image/jpeg".into()),
            ..AttachmentRecord::default()
        });
    }
    h.rt.dispatch(cmd).await.unwrap();
    let ox_bytes = extract_ox_bytes(&h.next_sent_message().await);
    let dec = decrypt_and_verify(
        &ox_bytes,
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.plaintext.contains("aesgcm://"));
    assert!(dec.plaintext.contains("secure photo"));
}

#[tokio::test]
async fn downgrade_guard_incoming_plaintext_replace_cannot_mutate_encrypted_msg() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.store
        .upsert_message(&make_msg_record(
            "enc-m1",
            BOB,
            ALICE,
            ALICE,
            "encrypted original",
            10_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.alice_pqc.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            None,
        ))
        .await
        .unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='bad-edit' from='{ALICE}/dev' to='{BOB}'>\
           <body>forged plaintext edit</body>\
           <replace xmlns='urn:xmpp:message-correct:0' id='enc-m1'/>\
         </message>"
    );
    h.inject_and_pump(BOB, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "enc-m1")
            .await
            .unwrap()
            .unwrap()
            .body,
        "encrypted original"
    );
}

#[tokio::test]
async fn downgrade_guard_incoming_plaintext_retract_cannot_delete_encrypted_msg() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.store
        .upsert_message(&make_msg_record(
            "enc-r1",
            BOB,
            ALICE,
            ALICE,
            "encrypted intact",
            10_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.alice_pqc.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            None,
        ))
        .await
        .unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='bad-ret' from='{ALICE}/dev' to='{BOB}'>\
           <retract xmlns='urn:xmpp:message-retract:1' id='enc-r1'/>\
         </message>"
    );
    h.inject_and_pump(BOB, &xml).await;
    let m = h
        .store
        .get_message_in_conversation(ALICE, "enc-r1")
        .await
        .unwrap()
        .unwrap();
    assert!(!m.retracted);
    assert_eq!(m.body, "encrypted intact");
}

#[test]
fn downgrade_guard_aesgcm_media_encrypt_decrypt_roundtrip_and_tamper_rejection() {
    let plaintext = b"high-resolution confidential attachment payload";
    let (mut ct, frag) = OpenPgpProvider::encrypt_media(plaintext).unwrap();
    let uri = format_aesgcm_url("https://upload.example.com/secret.bin", &frag).unwrap();
    assert!(is_aesgcm_uri(&uri));
    let parsed = parse_aesgcm_url(&uri).unwrap();
    assert_eq!(parsed.https_url, "https://upload.example.com/secret.bin");
    let dec = OpenPgpProvider::decrypt_media(&ct, &parsed.fragment).unwrap();
    assert_eq!(dec, plaintext);

    // Non-HTTPS URL rejected by format_aesgcm_url.
    assert!(format_aesgcm_url("http://insecure.example.com/a.bin", &frag).is_err());

    // Tampered ciphertext rejected by AES-256-GCM tag verification.
    ct[0] ^= 0x01;
    assert!(OpenPgpProvider::decrypt_media(&ct, &parsed.fragment).is_err());
}

// ============================================================================
// SECTION 6: AUTOMATIC POST-UNLOCK, POST-RESTORE & RE-DECRYPTION MATRIX (36 TESTS)
// ============================================================================

#[tokio::test]
async fn redecrypt_rejected_placeholder_upgraded_after_import_secret_key() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();

    // Deliver OX stanza BEFORE Bob has imported his secret key -> persisted as Rejected!
    let xml = build_ox_wire_stanza(
        "redec-imp-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>revealed after import</body></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    let before = h
        .store
        .get_message_in_conversation(ALICE, "redec-imp-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before.security.unwrap().trust, MessageTrust::Rejected);

    // Import secret key -> automatically re-decrypts pending placeholder!
    h.load_key(BOB, &b.bob_pqc).await;
    let after = h
        .store
        .get_message_in_conversation(ALICE, "redec-imp-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "revealed after import");
    assert_eq!(after.security.unwrap().trust, MessageTrust::Tofu);
}

#[tokio::test]
async fn redecrypt_rejected_placeholder_upgraded_after_unlock_openpgp() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: ALICE.into(),
        armored: b.alice_pqc_locked_pw.clone(),
        passphrase: FIXTURE_PASS.into(),
        as_secondary: false,
    })
    .await
    .unwrap();
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: ALICE.into(),
    })
    .await
    .unwrap();

    // Message arrives while vault is LOCKED -> persisted as Rejected.
    let xml = build_ox_wire_stanza(
        "redec-unlock-1",
        &format!("{BOB}/dev"),
        ALICE,
        "chat",
        &b.bob_pqc,
        std::slice::from_ref(&b.alice_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>revealed after unlock</body></payload>",
        &[ALICE],
        Utc::now(),
    );
    h.inject_and_pump(ALICE, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(BOB, "redec-unlock-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );

    // Unlock vault -> automatic re-decryption upgrades placeholder!
    h.rt.dispatch(CoreCommand::UnlockOpenPgp {
        account_jid: ALICE.into(),
        passphrase: FIXTURE_PASS.into(),
    })
    .await
    .unwrap();
    let after = h
        .store
        .get_message_in_conversation(BOB, "redec-unlock-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "revealed after unlock");
    assert_eq!(after.security.unwrap().trust, MessageTrust::Tofu);
}

#[tokio::test]
async fn redecrypt_rejected_placeholder_upgraded_after_restore_backup_armored() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let xml = build_ox_wire_stanza(
        "redec-rest-1",
        &format!("{BOB}/dev"),
        ALICE,
        "chat",
        &b.bob_pqc,
        std::slice::from_ref(&b.alice_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>revealed after armored restore</body></payload>",
        &[ALICE],
        Utc::now(),
    );
    h.inject_and_pump(ALICE, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(BOB, "redec-rest-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );

    h.rt.dispatch(CoreCommand::RestoreBackup {
        account_jid: ALICE.into(),
        passphrase: FIXTURE_PASS.into(),
        source: BackupSource::Armored {
            armored: b.alice_backup_aead.clone(),
        },
    })
    .await
    .unwrap();
    let after = h
        .store
        .get_message_in_conversation(BOB, "redec-rest-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "revealed after armored restore");
    assert_eq!(after.security.unwrap().trust, MessageTrust::Tofu);
}

#[tokio::test]
async fn redecrypt_rejected_placeholder_upgraded_after_restore_backup_pep() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.state
        .lock()
        .unwrap()
        .set_pep_secret_backup(ALICE, &b.alice_backup_aead);
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_pqc.fingerprint),
            b.bob_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let xml = build_ox_wire_stanza(
        "redec-pep-1",
        &format!("{BOB}/dev"),
        ALICE,
        "chat",
        &b.bob_pqc,
        std::slice::from_ref(&b.alice_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>revealed after pep restore</body></payload>",
        &[ALICE],
        Utc::now(),
    );
    h.inject_and_pump(ALICE, &xml).await;

    h.rt.dispatch(CoreCommand::RestoreBackup {
        account_jid: ALICE.into(),
        passphrase: FIXTURE_PASS.into(),
        source: BackupSource::Pep,
    })
    .await
    .unwrap();
    let after = h
        .store
        .get_message_in_conversation(BOB, "redec-pep-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "revealed after pep restore");
}

#[tokio::test]
async fn redecrypt_untrusted_missing_key_upgraded_after_discover_peer_keys() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    // Alice's PEP returns 404 initially so live delivery cannot verify signature -> Untrusted (fingerprint: None).
    let xml = build_ox_wire_stanza(
        "redec-disc-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>verify after discovery</body></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    let before = h
        .store
        .get_message_in_conversation(ALICE, "redec-disc-1")
        .await
        .unwrap()
        .unwrap();
    let sec_before = before.security.unwrap();
    assert_eq!(sec_before.trust, MessageTrust::Untrusted);
    assert!(sec_before.fingerprint.is_none());

    // Now Alice publishes her key on PEP and Bob runs DiscoverPeerKeys -> upgraded to Tofu with signer fp!
    h.state
        .lock()
        .unwrap()
        .set_pep_peer_bundle(ALICE, &b.alice_pqc);
    h.rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: BOB.into(),
        peer_jid: ALICE.into(),
    })
    .await
    .unwrap();
    let after = h
        .store
        .get_message_in_conversation(ALICE, "redec-disc-1")
        .await
        .unwrap()
        .unwrap();
    let sec_after = after.security.unwrap();
    assert_eq!(sec_after.trust, MessageTrust::Tofu);
    assert_eq!(
        sec_after.fingerprint.as_deref(),
        Some(b.alice_pqc.fingerprint.as_str())
    );
}

#[tokio::test]
async fn redecrypt_tofu_upgraded_to_verified_after_set_key_trust_verified() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let xml = build_ox_wire_stanza(
        "redec-ver-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>tofu then verified</body></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "redec-ver-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Tofu
    );

    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: BOB.into(),
        peer_jid: ALICE.into(),
        fingerprint: b.alice_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "redec-ver-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Verified
    );
}

#[tokio::test]
async fn redecrypt_verified_downgraded_to_untrusted_after_set_key_trust_distrusted() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: BOB.into(),
        peer_jid: ALICE.into(),
        fingerprint: b.alice_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    let xml = build_ox_wire_stanza(
        "redec-dist-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>verified then distrusted</body></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "redec-dist-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Verified
    );

    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: BOB.into(),
        peer_jid: ALICE.into(),
        fingerprint: b.alice_pqc.fingerprint.clone(),
        trust: TrustAction::Distrusted,
    })
    .await
    .unwrap();
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "redec-dist-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Untrusted
    );
}

#[tokio::test]
async fn redecrypt_tofu_upgraded_to_verified_after_verification_sync_pull() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let xml = build_ox_wire_stanza(
        "redec-sync-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>sync upgrade</body></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "redec-sync-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Tofu
    );

    let mut verified = BTreeMap::new();
    verified.insert(ALICE.to_owned(), vec![b.alice_pqc.fingerprint.clone()]);
    let sync_json =
        encode_verification_sets_payload(&verified, 2, 1_700_000_000_000, &BTreeMap::new(), None)
            .unwrap();
    let sync_armored = encrypt_and_sign(
        b.bob_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &sync_json,
    )
    .unwrap();
    h.state
        .lock()
        .unwrap()
        .set_pep_verifications(BOB, VERIFICATION_SETS_NODE, &sync_armored);

    h.rt.dispatch(CoreCommand::SyncVerifications {
        account_jid: BOB.into(),
        push: false,
    })
    .await
    .unwrap();
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "redec-sync-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Verified
    );
}

#[tokio::test]
async fn redecrypt_encrypted_edit_placeholder_applied_and_deleted() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.store
        .upsert_conversation(&make_conv_record(BOB, ALICE, ConversationKind::Chat, false))
        .await
        .unwrap();
    h.store
        .upsert_message(&make_msg_record(
            "edit-orig-1",
            BOB,
            ALICE,
            ALICE,
            "before edit",
            50_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Tofu,
                fingerprint: Some(b.alice_pqc.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            None,
        ))
        .await
        .unwrap();

    // Encrypted edit arrives BEFORE Bob has his key -> stored as Rejected placeholder!
    let edit_xml = build_ox_wire_stanza(
        "edit-ph-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>after encrypted edit</body><replace xmlns='urn:xmpp:message-correct:0' id='edit-orig-1'/></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &edit_xml).await;
    assert!(h
        .store
        .get_message_in_conversation(ALICE, "edit-ph-1")
        .await
        .unwrap()
        .is_some());

    // Importing Bob's key applies the encrypted edit AND deletes the placeholder row!
    h.load_key(BOB, &b.bob_pqc).await;
    let orig = h
        .store
        .get_message_in_conversation(ALICE, "edit-orig-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig.body, "after encrypted edit");
    assert!(orig.edited_at_ms.is_some());
    assert!(
        h.store
            .get_message_in_conversation(ALICE, "edit-ph-1")
            .await
            .unwrap()
            .is_none(),
        "edit placeholder MUST be deleted once applied"
    );
}

#[tokio::test]
async fn redecrypt_encrypted_retract_placeholder_applied_and_deleted() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.store
        .upsert_conversation(&make_conv_record(BOB, ALICE, ConversationKind::Chat, false))
        .await
        .unwrap();
    h.store
        .upsert_message(&make_msg_record(
            "ret-orig-1",
            BOB,
            ALICE,
            ALICE,
            "to be retracted",
            50_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Tofu,
                fingerprint: Some(b.alice_pqc.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            None,
        ))
        .await
        .unwrap();

    let ret_xml = build_ox_wire_stanza(
        "ret-ph-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><retract xmlns='urn:xmpp:message-retract:1' id='ret-orig-1'/></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &ret_xml).await;

    h.load_key(BOB, &b.bob_pqc).await;
    let orig = h
        .store
        .get_message_in_conversation(ALICE, "ret-orig-1")
        .await
        .unwrap()
        .unwrap();
    assert!(orig.retracted, "target message MUST be retracted");
    assert!(orig.body.is_empty());
    assert!(
        h.store
            .get_message_in_conversation(ALICE, "ret-ph-1")
            .await
            .unwrap()
            .is_none(),
        "retract placeholder MUST be deleted once applied"
    );
}

#[tokio::test]
async fn redecrypt_encrypted_reactions_placeholder_applied_and_deleted() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.store
        .upsert_conversation(&make_conv_record(BOB, ALICE, ConversationKind::Chat, false))
        .await
        .unwrap();
    h.store
        .upsert_message(&make_msg_record(
            "rx-orig-1",
            BOB,
            ALICE,
            BOB,
            "react to me",
            50_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(b.bob_pqc.fingerprint.clone()),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            None,
        ))
        .await
        .unwrap();

    let rx_xml = build_ox_wire_stanza(
        "rx-ph-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><reactions xmlns='urn:xmpp:reactions:0' id='rx-orig-1'><reaction>🎉</reaction></reactions></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &rx_xml).await;

    h.load_key(BOB, &b.bob_pqc).await;
    let orig = h
        .store
        .get_message_in_conversation(ALICE, "rx-orig-1")
        .await
        .unwrap()
        .unwrap();
    assert!(orig.reactions.iter().any(|r| r.emoji == "🎉"));
    assert!(
        h.store
            .get_message_in_conversation(ALICE, "rx-ph-1")
            .await
            .unwrap()
            .is_none(),
        "reaction placeholder MUST be deleted once applied"
    );
}

#[tokio::test]
async fn redecrypt_retracted_message_never_resurrected_on_redecrypt() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let raw_xml = build_ox_wire_stanza(
        "dead-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>secret that was retracted</body></payload>",
        &[BOB],
        Utc::now(),
    );
    let mut rec = make_msg_record(
        "dead-1",
        BOB,
        ALICE,
        ALICE,
        "",
        50_000,
        Some(MessageSecurity {
            protocol_id: "openpgp".into(),
            trust: MessageTrust::Rejected,
            fingerprint: None,
            notes: vec!["no key".into()],
            decrypted_with_pqc: false,
        }),
        Some(raw_xml),
    );
    rec.retracted = true;
    h.store
        .upsert_conversation(&make_conv_record(BOB, ALICE, ConversationKind::Chat, false))
        .await
        .unwrap();
    h.store.upsert_message(&rec).await.unwrap();

    let upgraded = h
        .rt
        .account_mut(BOB)
        .unwrap()
        .redecrypt_pending_messages()
        .await
        .unwrap();
    assert_eq!(upgraded, 0);
    let after = h
        .store
        .get_message_in_conversation(ALICE, "dead-1")
        .await
        .unwrap()
        .unwrap();
    assert!(after.retracted);
    assert!(after.body.is_empty());
}

#[tokio::test]
async fn redecrypt_permanent_rejection_unsigned_never_spuriously_upgraded() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>unsigned body</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let unsigned = encrypt_unsigned(
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let b64 = base64_encode_openpgp_block(&unsigned).unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='perm-unsig' from='{ALICE}/dev' to='{BOB}'><openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp></message>"
    );
    h.inject_and_pump(BOB, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "perm-unsig")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );

    let upgraded = h
        .rt
        .account_mut(BOB)
        .unwrap()
        .redecrypt_pending_messages()
        .await
        .unwrap();
    assert_eq!(upgraded, 0);
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "perm-unsig")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );
}

#[tokio::test]
async fn redecrypt_permanent_rejection_bad_signature_never_spuriously_upgraded() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>authentic-body</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let tampered = build_tampered_inner_signature_armored(&b.alice_pqc, &b.bob_pqc, &signcrypt);
    let b64 = base64_encode_openpgp_block(&tampered).unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='perm-badsig' from='{ALICE}/dev' to='{BOB}'><openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp></message>"
    );
    h.inject_and_pump(BOB, &xml).await;
    let upgraded = h
        .rt
        .account_mut(BOB)
        .unwrap()
        .redecrypt_pending_messages()
        .await
        .unwrap();
    assert_eq!(upgraded, 0);
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "perm-badsig")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );
}

#[tokio::test]
async fn redecrypt_permanent_rejection_to_reflection_never_spuriously_upgraded() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let xml = build_ox_wire_stanza(
        "perm-refl",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>reflected</body></payload>",
        &[CAROL],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    let upgraded = h
        .rt
        .account_mut(BOB)
        .unwrap()
        .redecrypt_pending_messages()
        .await
        .unwrap();
    assert_eq!(upgraded, 0);
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "perm-refl")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );
}

#[tokio::test]
async fn redecrypt_permanent_rejection_time_skew_never_spuriously_upgraded() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let xml = build_ox_wire_stanza(
        "perm-skew",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>skewed time</body></payload>",
        &[BOB],
        Utc::now() + ChronoDuration::days(14),
    );
    h.inject_and_pump(BOB, &xml).await;
    let upgraded = h
        .rt
        .account_mut(BOB)
        .unwrap()
        .redecrypt_pending_messages()
        .await
        .unwrap();
    assert_eq!(upgraded, 0);
    assert_eq!(
        h.store
            .get_message_in_conversation(ALICE, "perm-skew")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );
}

#[tokio::test]
async fn redecrypt_outer_signature_warning_never_cleared_by_set_key_trust() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>outer sig warn</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let outer = build_encrypt_then_sign_armored(&b.alice_pqc, &b.bob_pqc, &signcrypt);
    let b64 = base64_encode_openpgp_block(&outer).unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='chat' id='outer-keep' from='{ALICE}/dev' to='{BOB}'><openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp></message>"
    );
    h.inject_and_pump(BOB, &xml).await;

    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: BOB.into(),
        peer_jid: ALICE.into(),
        fingerprint: b.alice_pqc.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    let sec = h
        .store
        .get_message_in_conversation(ALICE, "outer-keep")
        .await
        .unwrap()
        .unwrap()
        .security
        .unwrap();
    assert_eq!(sec.trust, MessageTrust::Untrusted);
    assert!(sec.notes.iter().any(|n| n == OUTER_SIGNATURE_NOTE));
}

#[tokio::test]
async fn redecrypt_pqc_downgrade_warning_never_cleared_by_set_key_trust() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_v4).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_v4.fingerprint),
            b.alice_v4.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();

    let xml = build_ox_wire_stanza(
        "pqc-dg-keep",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_v4,
        std::slice::from_ref(&b.bob_v4.public_armored),
        "<payload xmlns='jabber:client'><body>live v4 downgrade</body></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;

    h.rt.dispatch(CoreCommand::SetKeyTrust {
        account_jid: BOB.into(),
        peer_jid: ALICE.into(),
        fingerprint: b.alice_v4.fingerprint.clone(),
        trust: TrustAction::Verified,
    })
    .await
    .unwrap();
    let sec = h
        .store
        .get_message_in_conversation(ALICE, "pqc-dg-keep")
        .await
        .unwrap()
        .unwrap()
        .security
        .unwrap();
    assert_eq!(sec.trust, MessageTrust::Untrusted);
    assert!(sec.notes.iter().any(|n| n == PQC_DOWNGRADE_NOTE));
}

#[tokio::test]
async fn redecrypt_locked_vault_returns_zero_without_modifying_placeholders() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: ALICE.into(),
        armored: b.alice_pqc_locked_pw.clone(),
        passphrase: FIXTURE_PASS.into(),
        as_secondary: false,
    })
    .await
    .unwrap();
    h.rt.dispatch(CoreCommand::LockOpenPgp {
        account_jid: ALICE.into(),
    })
    .await
    .unwrap();
    let xml = build_ox_wire_stanza(
        "locked-ph",
        &format!("{BOB}/dev"),
        ALICE,
        "chat",
        &b.bob_pqc,
        std::slice::from_ref(&b.alice_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>locked</body></payload>",
        &[ALICE],
        Utc::now(),
    );
    h.inject_and_pump(ALICE, &xml).await;
    assert_eq!(
        h.rt.account_mut(ALICE)
            .unwrap()
            .redecrypt_pending_messages()
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn redecrypt_preserves_original_mam_delay_timestamp_on_upgrade() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();

    let hist = DateTime::parse_from_rfc3339("2024-06-15T10:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let hist_ms = hist.timestamp_millis();
    let raw_xml = build_ox_wire_stanza(
        "mam-ts-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>historical mam</body></payload>",
        &[BOB],
        hist,
    );
    h.store
        .upsert_conversation(&make_conv_record(BOB, ALICE, ConversationKind::Chat, false))
        .await
        .unwrap();
    h.store
        .put_kv(
            KV_NS_ARCHIVED_OX,
            &format!("{ALICE}\0mam-ts-1"),
            hist_ms.to_string().as_bytes(),
        )
        .await
        .unwrap();
    h.store
        .upsert_message(&make_msg_record(
            "mam-ts-1",
            BOB,
            ALICE,
            ALICE,
            "[Unable to decrypt]",
            hist_ms,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Rejected,
                fingerprint: None,
                notes: vec!["no key".into()],
                decrypted_with_pqc: false,
            }),
            Some(raw_xml),
        ))
        .await
        .unwrap();

    h.load_key(BOB, &b.bob_pqc).await;
    let after = h
        .store
        .get_message_in_conversation(ALICE, "mam-ts-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "historical mam");
    assert_eq!(after.timestamp_ms, hist_ms);
}

#[tokio::test]
async fn redecrypt_updates_conversation_last_message_preview_when_latest() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let xml = build_ox_wire_stanza(
        "prev-latest-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>fresh decrypted preview</body></payload>",
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;

    h.load_key(BOB, &b.bob_pqc).await;
    let conv = h.store.get_conversation(ALICE).await.unwrap().unwrap();
    assert_eq!(
        conv.last_message_preview.as_deref(),
        Some("fresh decrypted preview")
    );
}

#[tokio::test]
async fn redecrypt_does_not_clobber_newer_conversation_preview_when_older() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let raw_xml = build_ox_wire_stanza(
        "old-ph-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        "<payload xmlns='jabber:client'><body>older secret</body></payload>",
        &[BOB],
        Utc::now(),
    );
    let mut conv = make_conv_record(BOB, ALICE, ConversationKind::Chat, false);
    conv.last_message_id = Some("newer-msg".into());
    conv.last_message_preview = Some("newer preview stays".into());
    conv.last_message_at = Some(999_999_999_999);
    h.store.upsert_conversation(&conv).await.unwrap();
    h.store
        .upsert_message(&make_msg_record(
            "old-ph-1",
            BOB,
            ALICE,
            ALICE,
            "[Unable to decrypt]",
            10_000,
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Rejected,
                fingerprint: None,
                notes: vec!["no key".into()],
                decrypted_with_pqc: false,
            }),
            Some(raw_xml),
        ))
        .await
        .unwrap();

    h.load_key(BOB, &b.bob_pqc).await;
    let after_conv = h.store.get_conversation(ALICE).await.unwrap().unwrap();
    assert_eq!(
        after_conv.last_message_preview.as_deref(),
        Some("newer preview stays")
    );
}

#[tokio::test]
async fn redecrypt_last_message_preview_redacts_aesgcm_url_body() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let (_ct, frag) = OpenPgpProvider::encrypt_media(b"secret img").unwrap();
    let aes_url = format_aesgcm_url("https://upload.example.com/secret.bin", &frag).unwrap();
    let inner = format!("<payload xmlns='jabber:client'><body>{aes_url}</body></payload>");
    let xml = build_ox_wire_stanza(
        "aes-prev-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &inner,
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;

    h.load_key(BOB, &b.bob_pqc).await;
    let conv = h.store.get_conversation(ALICE).await.unwrap().unwrap();
    let preview = conv.last_message_preview.unwrap_or_default();
    assert!(
        !preview.to_ascii_lowercase().contains("aesgcm://"),
        "last_message_preview MUST redact aesgcm:// key material! got: {preview}"
    );
    assert!(preview.contains("Attachment"));
}

#[tokio::test]
async fn redecrypt_last_message_preview_redacts_aesgcm_url_with_attachment_name() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let (_ct, frag) = OpenPgpProvider::encrypt_media(b"pdf").unwrap();
    let aes_url = format_aesgcm_url("https://upload.example.com/doc.bin", &frag).unwrap();
    let inner = format!(
        "<payload xmlns='jabber:client'>\
           <body>{aes_url}</body>\
           <x xmlns='jabber:x:oob'><url>{aes_url}</url></x>\
           <file xmlns='urn:xmpp:file:metadata:0'><name>contract.pdf</name><media-type>application/pdf</media-type></file>\
         </payload>"
    );
    let xml = build_ox_wire_stanza(
        "aes-prev-2",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &inner,
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    h.load_key(BOB, &b.bob_pqc).await;
    let conv = h.store.get_conversation(ALICE).await.unwrap().unwrap();
    let preview = conv.last_message_preview.unwrap_or_default();
    assert!(!preview.to_ascii_lowercase().contains("aesgcm://"));
    assert!(preview.contains("contract.pdf") || preview.contains("Attachment"));
}

#[tokio::test]
async fn redecrypt_muc_rejected_placeholder_upgraded_after_unlock_with_muc_sender_jid() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    h.join_room_with_occupants(
        BOB,
        ROOM,
        "bob",
        &[
            ("bob", "member", Some(BOB), true),
            ("alice", "owner", Some(ALICE), false),
        ],
    )
    .await;

    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>muc secret after import</body></payload>",
        &[ROOM.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &signcrypt,
    )
    .unwrap();
    let b64 = base64_encode_openpgp_block(&armored).unwrap();
    let xml = format!(
        "<message xmlns='jabber:client' type='groupchat' id='muc-redec-1' from='{ROOM}/alice' to='{BOB}/test-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'><item jid='{ALICE}'/></x>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp>\
         </message>"
    );
    h.inject_and_pump(BOB, &xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(ROOM, "muc-redec-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );

    h.load_key(BOB, &b.bob_pqc).await;
    let after = h
        .store
        .get_message_in_conversation(ROOM, "muc-redec-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "muc secret after import");
    assert_eq!(after.security.unwrap().trust, MessageTrust::Tofu);
}

#[tokio::test]
async fn redecrypt_carbon_sent_rejected_placeholder_upgraded_after_secondary_import() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    // Alice currently has alice_pqc_2 loaded; Carbon was encrypted to alice_pqc (her other device).
    h.load_key(ALICE, &b.alice_pqc_2).await;
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>sent from sibling device</body></payload>",
        &[BOB.to_owned()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        b.alice_pqc.secret_armored.as_str(),
        &[b.bob_pqc.public_armored.clone(), b.alice_pqc.public_armored.clone()],
        &signcrypt,
    )
    .unwrap();
    let b64 = base64_encode_openpgp_block(&armored).unwrap();
    let carbon_xml = format!(
        "<message xmlns='jabber:client' from='{ALICE}' to='{ALICE}/test-res'>\
           <sent xmlns='urn:xmpp:carbons:2'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
               <message xmlns='jabber:client' type='chat' id='carb-redec-1' from='{ALICE}/other' to='{BOB}'>\
                 <openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp>\
               </message>\
             </forwarded>\
           </sent>\
         </message>"
    );
    h.inject_and_pump(ALICE, &carbon_xml).await;
    assert_eq!(
        h.store
            .get_message_in_conversation(BOB, "carb-redec-1")
            .await
            .unwrap()
            .unwrap()
            .security
            .unwrap()
            .trust,
        MessageTrust::Rejected
    );

    h.load_secondary_key(ALICE, &b.alice_pqc).await;
    let after = h
        .store
        .get_message_in_conversation(BOB, "carb-redec-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "sent from sibling device");
}

#[tokio::test]
async fn redecrypt_archived_historical_message_decrypted_with_secondary_key() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.rt.account_mut(ALICE)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            BOB,
            Some(&b.bob_v4.fingerprint),
            b.bob_v4.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();

    let hist = DateTime::parse_from_rfc3339("2023-08-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let raw_xml = build_ox_wire_stanza(
        "sec-hist-1",
        &format!("{BOB}/dev"),
        ALICE,
        "chat",
        &b.bob_v4,
        std::slice::from_ref(&b.alice_v4.public_armored),
        "<payload xmlns='jabber:client'><body>secondary v4 history</body></payload>",
        &[ALICE],
        hist,
    );
    h.store
        .upsert_conversation(&make_conv_record(ALICE, BOB, ConversationKind::Chat, false))
        .await
        .unwrap();
    h.store
        .put_kv(
            KV_NS_ARCHIVED_OX,
            &format!("{BOB}\0sec-hist-1"),
            hist.timestamp_millis().to_string().as_bytes(),
        )
        .await
        .unwrap();
    h.store
        .upsert_message(&make_msg_record(
            "sec-hist-1",
            ALICE,
            BOB,
            BOB,
            "[Unable to decrypt]",
            hist.timestamp_millis(),
            Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Rejected,
                fingerprint: None,
                notes: vec!["missing secondary".into()],
                decrypted_with_pqc: false,
            }),
            Some(raw_xml),
        ))
        .await
        .unwrap();

    h.load_secondary_key(ALICE, &b.alice_v4).await;
    let after = h
        .store
        .get_message_in_conversation(BOB, "sec-hist-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.body, "secondary v4 history");
}

#[tokio::test]
async fn redecrypt_incoming_live_ox_aesgcm_body_redacts_conversation_preview() {
    let b = bank();
    let mut h = MockHarness::connect(BOB).await;
    h.load_key(BOB, &b.bob_pqc).await;
    h.rt.account_mut(BOB)
        .unwrap()
        .openpgp_mut()
        .ingest_peer_pubkey(
            ALICE,
            Some(&b.alice_pqc.fingerprint),
            b.alice_pqc.public_armored.as_bytes(),
            h.store.as_ref(),
        )
        .await
        .unwrap();
    let (_ct, frag) = OpenPgpProvider::encrypt_media(b"live photo").unwrap();
    let aes_url = format_aesgcm_url("https://upload.example.com/live.bin", &frag).unwrap();
    let inner = format!("<payload xmlns='jabber:client'><body>{aes_url}</body></payload>");
    let xml = build_ox_wire_stanza(
        "live-aes-1",
        &format!("{ALICE}/dev"),
        BOB,
        "chat",
        &b.alice_pqc,
        std::slice::from_ref(&b.bob_pqc.public_armored),
        &inner,
        &[BOB],
        Utc::now(),
    );
    h.inject_and_pump(BOB, &xml).await;
    let conv = h.store.get_conversation(ALICE).await.unwrap().unwrap();
    let preview = conv.last_message_preview.unwrap_or_default();
    assert!(
        !preview.to_ascii_lowercase().contains("aesgcm://"),
        "live OX aesgcm:// body must be redacted in conversation preview, got: {preview}"
    );
}

#[tokio::test]
async fn e2e_encrypted_edit_wire_roundtrip_decrypted_by_peer() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);

    let sent = h
        .rt
        .dispatch(make_send_cmd(BOB, "first draft", false, true))
        .await
        .unwrap();
    let orig_id = sent["id"].as_str().unwrap().to_owned();
    let _ = h.next_sent_message().await;

    h.rt.dispatch(CoreCommand::EditMessage {
        account_jid: ALICE.into(),
        to: BOB.into(),
        target_id: orig_id.clone(),
        new_body: "edited secret draft".into(),
        is_groupchat: false,
        encrypt: true,
        attachments: vec![],
        references: vec![],
        forwarded: None,
    })
    .await
    .unwrap();
    let edit_wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&edit_wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.plaintext.contains("edited secret draft"));
    assert!(dec.plaintext.contains(&orig_id));
}

#[tokio::test]
async fn e2e_encrypted_retract_wire_roundtrip_decrypted_by_peer() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);

    let sent = h
        .rt
        .dispatch(make_send_cmd(BOB, "retract me", false, true))
        .await
        .unwrap();
    let orig_id = sent["id"].as_str().unwrap().to_owned();
    let _ = h.next_sent_message().await;

    h.rt.dispatch(CoreCommand::RetractMessage {
        account_jid: ALICE.into(),
        to: BOB.into(),
        target_id: orig_id.clone(),
        is_groupchat: false,
        encrypt: true,
    })
    .await
    .unwrap();
    let ret_wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&ret_wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.plaintext.contains("retract"));
    assert!(dec.plaintext.contains(&orig_id));
}

#[tokio::test]
async fn e2e_encrypted_reaction_wire_roundtrip_decrypted_by_peer() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    h.state.lock().unwrap().set_pep_peer_bundle(BOB, &b.bob_pqc);

    let sent = h
        .rt
        .dispatch(make_send_cmd(BOB, "nice shot", false, true))
        .await
        .unwrap();
    let orig_id = sent["id"].as_str().unwrap().to_owned();
    let _ = h.next_sent_message().await;

    h.rt.dispatch(CoreCommand::SendReaction {
        account_jid: ALICE.into(),
        to: BOB.into(),
        target_id: orig_id.clone(),
        emojis: vec!["⚾".into(), "🔥".into()],
        is_groupchat: false,
        encrypt: true,
    })
    .await
    .unwrap();
    let rx_wire = h.next_sent_message().await;
    let dec = decrypt_and_verify(
        &extract_ox_bytes(&rx_wire),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec.signature_verified);
    assert!(dec.plaintext.contains("⚾"));
    assert!(dec.plaintext.contains("🔥"));
}

#[tokio::test]
async fn e2e_encrypted_muc_edit_retract_reaction_wire_roundtrip() {
    let b = bank();
    let mut h = MockHarness::connect(ALICE).await;
    h.load_key(ALICE, &b.alice_pqc).await;
    {
        let mut st = h.state.lock().unwrap();
        st.rooms.insert(
            ROOM.into(),
            MockRoomConfig::secure_members_only(&[ALICE], &[BOB]),
        );
        st.set_pep_peer_bundle(BOB, &b.bob_pqc);
    }
    h.join_room_with_occupants(ALICE, ROOM, "alice", &[("alice", "owner", Some(ALICE), true)])
        .await;

    let sent = h
        .rt
        .dispatch(make_send_cmd(ROOM, "muc original", true, true))
        .await
        .unwrap();
    let orig_id = sent["id"].as_str().unwrap().to_owned();
    let _ = h.next_sent_message().await;

    // Encrypted MUC Edit
    h.rt.dispatch(CoreCommand::EditMessage {
        account_jid: ALICE.into(),
        to: ROOM.into(),
        target_id: orig_id.clone(),
        new_body: "muc edited".into(),
        is_groupchat: true,
        encrypt: true,
        attachments: vec![],
        references: vec![],
        forwarded: None,
    })
    .await
    .unwrap();
    let dec_edit = decrypt_and_verify(
        &extract_ox_bytes(&h.next_sent_message().await),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec_edit.plaintext.contains("muc edited"));

    // Encrypted MUC Reaction
    h.rt.dispatch(CoreCommand::SendReaction {
        account_jid: ALICE.into(),
        to: ROOM.into(),
        target_id: orig_id.clone(),
        emojis: vec!["✅".into()],
        is_groupchat: true,
        encrypt: true,
    })
    .await
    .unwrap();
    let dec_rx = decrypt_and_verify(
        &extract_ox_bytes(&h.next_sent_message().await),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec_rx.plaintext.contains("✅"));

    // Encrypted MUC Retract
    h.rt.dispatch(CoreCommand::RetractMessage {
        account_jid: ALICE.into(),
        to: ROOM.into(),
        target_id: orig_id.clone(),
        is_groupchat: true,
        encrypt: true,
    })
    .await
    .unwrap();
    let dec_ret = decrypt_and_verify(
        &extract_ox_bytes(&h.next_sent_message().await),
        &[b.bob_pqc.secret_armored.as_str()],
        std::slice::from_ref(&b.alice_pqc.public_armored),
    )
    .unwrap();
    assert!(dec_ret.plaintext.contains("retract"));
}

#[test]
fn trust_key_standing_exhaustive_state_table() {
    let s_none_tofu = key_standing(None, false, false);
    assert_eq!(s_none_tofu.trust, KeyTrustLevel::Tofu);
    assert!(s_none_tofu.used);

    let s_none_held = key_standing(None, true, false);
    assert_eq!(s_none_held.trust, KeyTrustLevel::Unknown);
    assert!(!s_none_held.used);
    assert_eq!(
        s_none_held.not_used_reason,
        Some(NotUsedReason::AwaitingDecision)
    );

    let s_none_pending = key_standing(None, false, true);
    assert!(!s_none_pending.used);
    assert_eq!(
        s_none_pending.not_used_reason,
        Some(NotUsedReason::TrustPending)
    );

    let s_ver = key_standing(Some(KeyDecision::Verified), true, true);
    assert_eq!(s_ver.trust, KeyTrustLevel::Verified);
    assert!(s_ver.used);

    let s_tofu = key_standing(Some(KeyDecision::Tofu), true, true);
    assert_eq!(s_tofu.trust, KeyTrustLevel::Tofu);
    assert!(s_tofu.used);

    let s_untrusted = key_standing(Some(KeyDecision::Untrusted), false, false);
    assert_eq!(s_untrusted.trust, KeyTrustLevel::Untrusted);
    assert!(!s_untrusted.used);
    assert_eq!(
        s_untrusted.not_used_reason,
        Some(NotUsedReason::Distrusted)
    );

    let s_held = key_standing(Some(KeyDecision::Held), false, false);
    assert!(!s_held.used);
    assert_eq!(s_held.not_used_reason, Some(NotUsedReason::AwaitingDecision));

    let s_held_pending = key_standing(Some(KeyDecision::Held), false, true);
    assert!(!s_held_pending.used);
    assert_eq!(
        s_held_pending.not_used_reason,
        Some(NotUsedReason::TrustPending)
    );
}

#[tokio::test]
async fn e2e_multi_account_sqlite_isolation_keys_and_trust_never_leak() {
    let b = bank();
    let dir = TempDir::new().unwrap();
    let alice_store = SqliteAccountStore::open_in_dir(dir.path(), ALICE).unwrap();
    let bob_store = SqliteAccountStore::open_in_dir(dir.path(), BOB).unwrap();

    let mut alice_p = OpenPgpProvider::new(ALICE);
    alice_p
        .import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &alice_store)
        .await
        .unwrap();
    alice_p
        .set_key_trust(CAROL, &b.carol_pqc.fingerprint, TrustAction::Verified, &alice_store)
        .await
        .unwrap();

    let mut bob_p = OpenPgpProvider::new(BOB);
    bob_p.load_from_store(&bob_store).await.unwrap();
    assert!(bob_p.primary_key().is_none());
    assert!(!bob_p.trust_records().has_verified(CAROL));
}

#[tokio::test]
async fn e2e_fingerprint_belongs_to_jid_matches_primary_secondary_and_peer_certs() {
    let b = bank();
    let (_d, store, mut p) = make_sqlite_provider(ALICE);
    p.import_secret_key(b.alice_pqc.secret_armored.as_str(), "", false, &store)
        .await
        .unwrap();
    p.import_secret_key(b.alice_v4.secret_armored.as_str(), "", true, &store)
        .await
        .unwrap();
    p.ingest_peer_pubkey(
        BOB,
        Some(&b.bob_pqc.fingerprint),
        b.bob_pqc.public_armored.as_bytes(),
        &store,
    )
    .await
    .unwrap();

    assert!(p.fingerprint_belongs_to_jid(ALICE, &b.alice_pqc.fingerprint));
    assert!(p.fingerprint_belongs_to_jid(ALICE, &b.alice_v4.fingerprint.to_ascii_lowercase()));
    assert!(p.fingerprint_belongs_to_jid(BOB, &b.bob_pqc.fingerprint));
    assert!(!p.fingerprint_belongs_to_jid(BOB, &b.mallory_pqc.fingerprint));
    assert!(!p.fingerprint_belongs_to_jid(ALICE, ""));
}

#[tokio::test]
async fn e2e_canonical_fingerprint_and_xep0373_uppercase_normalization() {
    let b = bank();
    let lower_v6 = b.alice_pqc.fingerprint.to_ascii_lowercase();
    let spaced = format!("  {}  ", lower_v6);
    assert_eq!(to_xep0373_fingerprint(&spaced), b.alice_pqc.fingerprint);
    assert!(fingerprints_equal(&spaced, &b.alice_pqc.fingerprint));
    assert!(!fingerprints_equal(&b.alice_pqc.fingerprint, &b.bob_pqc.fingerprint));
}

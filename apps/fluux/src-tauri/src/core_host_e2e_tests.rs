// @scope.ignore-file
//! Comprehensive Desktop Host E2E test suite for [`YakyuCoreHost`], covering:
//! 1. Bug 1A regression matrix (`MucJoined` / `110` self-presence + `fast_handles` immediate sync
//!    before lock release under contention, multi-room joins, nick-conflict retries, SM-resume
//!    missing-`110` fallback, kick/ban/leave, disconnect/EOF, Phase-B lock contention).
//! 2. Multi-account concurrency & isolation (2, 3, and 4 simultaneous connected accounts).
//! 3. Per-account burst draining (50-200 stanzas across 1-4 accounts, mixed stanzas) & MUC join
//!    priority window deferring Phase-B bootstrap until `110` arrives or grace deadline expires.
//! 4. `TauriKeyVaultBackend` & startup prewarm (`prewarm_startup_caches`, invalidation,
//!    multi-account keychain backing isolation, public-only cert rejection, secondary keys).
//! 5. Lifecycle, reconnect, keepalive & cancel safety (`AddAccount`, `Disconnect`, `RemoveAccount`,
//!    `disconnect_generation`, `begin_in_flight_dial`, `ReconnectBackoff`, keepalive ping
//!    arm/expire/record_activity/50ms-grace/buffered-event rescue, `nudge_reconnect`).
//! 6. Desktop Idle WebView & Unread Badge state machines (`IdleWebViewController`,
//!    `should_destroy_on_idle`, `begin_shutdown`, exhaustive 32-row truth table for
//!    `should_post_native_notification`, `UnreadTracker` multi-account reconciliation).
//! 7. Local fast-path SQLite reads & `AccountFastHandles` event sync across every handled
//!    `CoreEvent` variant with `synced_seq` stale-vs-fresh boundary checks.

use super::*;
use yakyu_openpgp::{
    key_standing, KeyDecision, KeyProfile, TrustStateStatus, TrustStateVerdict,
};
use yakyu_store::{
    ConversationKind, ConversationRecord, DeliveryState, InMemoryAccountStore, MessageRecord,
    MucBookmarkRecord,
};

// =============================================================================
// Shared Test Fixtures & Helpers
// =============================================================================

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("yakyu-e2e-host-{label}-{pid}-{n}"));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct MemorySecretStore {
    items: StdMutex<HashMap<String, String>>,
}

impl MemorySecretStore {
    fn new() -> Self {
        Self {
            items: StdMutex::new(HashMap::new()),
        }
    }
}

impl crate::credentials::SecretStore for MemorySecretStore {
    fn get(&self, account: &str) -> Result<Option<String>, String> {
        Ok(self.items.lock().unwrap().get(account).cloned())
    }

    fn set(&self, account: &str, secret: &str) -> Result<(), String> {
        self.items
            .lock()
            .unwrap()
            .insert(account.to_string(), secret.to_string());
        Ok(())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        self.items.lock().unwrap().remove(account);
        Ok(())
    }
}

fn make_host(
    label: &str,
) -> (
    TempDirGuard,
    Arc<YakyuCoreHost>,
    Arc<TauriKeyVaultBackend>,
    Arc<LegacyKeyStorage>,
) {
    let dir = TempDirGuard::new(label);
    let legacy = Arc::new(LegacyKeyStorage::for_testing(dir.path().to_path_buf()));
    let vault = Arc::new(TauriKeyVaultBackend::from_storage(
        Arc::clone(&legacy),
        dir.path().join("openpgp"),
    ));
    let host = Arc::new(YakyuCoreHost::new_for_tests(
        dir.path().join("yakyu-core"),
        Arc::clone(&vault),
    ));
    (dir, host, vault, legacy)
}

fn make_keychain_host(
    label: &str,
) -> (
    TempDirGuard,
    Arc<YakyuCoreHost>,
    Arc<TauriKeyVaultBackend>,
    Arc<LegacyKeyStorage>,
    Arc<MemorySecretStore>,
) {
    let dir = TempDirGuard::new(label);
    let store = Arc::new(MemorySecretStore::new());
    let legacy = Arc::new(LegacyKeyStorage::for_testing_with_store(
        dir.path().to_path_buf(),
        Arc::clone(&store) as Arc<dyn crate::credentials::SecretStore + Send + Sync>,
    ));
    let vault = Arc::new(TauriKeyVaultBackend::from_storage(
        Arc::clone(&legacy),
        dir.path().join("openpgp"),
    ));
    let host = Arc::new(YakyuCoreHost::new_for_tests(
        dir.path().join("yakyu-core"),
        Arc::clone(&vault),
    ));
    (dir, host, vault, legacy, store)
}

fn cached_pqc_key_alice() -> &'static KeyBundle {
    static KEY: OnceLock<KeyBundle> = OnceLock::new();
    KEY.get_or_init(|| {
        yakyu_openpgp::generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc)
            .expect("generate cached alice V6Pqc key")
    })
}

fn cached_pqc_key_bob() -> &'static KeyBundle {
    static KEY: OnceLock<KeyBundle> = OnceLock::new();
    KEY.get_or_init(|| {
        yakyu_openpgp::generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc)
            .expect("generate cached bob V6Pqc key")
    })
}

fn cached_v4_key_alice() -> &'static KeyBundle {
    static KEY: OnceLock<KeyBundle> = OnceLock::new();
    KEY.get_or_init(|| {
        yakyu_openpgp::generate_key("xmpp:alice@example.com", KeyProfile::V4Cv25519)
            .expect("generate cached alice V4 key")
    })
}

fn cached_v4_key_bob() -> &'static KeyBundle {
    static KEY: OnceLock<KeyBundle> = OnceLock::new();
    KEY.get_or_init(|| {
        yakyu_openpgp::generate_key("xmpp:bob@example.com", KeyProfile::V4Cv25519)
            .expect("generate cached bob V4 key")
    })
}

#[derive(Debug, Clone)]
struct ClientStanzaInfo {
    name: String,
    id: Option<String>,
    to: Option<String>,
    stanza_type: Option<String>,
    child_names: Vec<String>,
}

async fn next_non_sm_stanza(
    server: &mut yakyu_core::runtime::MockXmppServer,
    timeout: Duration,
) -> Option<ClientStanzaInfo> {
    tokio::time::timeout(timeout, async {
        loop {
            let el = server.expect_client_element().await.ok()?;
            if el.name() == "r" || el.name() == "a" {
                continue;
            }
            let child_names = el.children().map(|c| c.name().to_string()).collect();
            return Some(ClientStanzaInfo {
                name: el.name().to_string(),
                id: el.attr("id").map(str::to_string),
                to: el.attr("to").map(str::to_string),
                stanza_type: el.attr("type").map(str::to_string),
                child_names,
            });
        }
    })
    .await
    .ok()
    .flatten()
}

async fn connect_mock_account_e2e(
    host: &Arc<YakyuCoreHost>,
    jid: &str,
    resource: &str,
) -> (
    yakyu_core::runtime::MockXmppServer,
    Arc<InMemoryAccountStore>,
) {
    let localpart = jid.split('@').next().unwrap();
    let domain = jid.split('@').nth(1).unwrap();
    let bound = format!("{jid}/{resource}");
    let sm_id = format!("sm-{localpart}-{resource}");
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let cfg = yakyu_core::AccountConfig::new(jid, Some("pw".into()));
    let (transport, mut server) = yakyu_core::runtime::MockXmppServer::pair();

    let client_fut = async {
        let mut session = AccountSession::new(
            cfg,
            Arc::clone(&store) as Arc<dyn AccountStore>,
            host.event_bus.clone(),
        );
        session.initialize().await.expect("init session");
        session
            .connect_with_transport(Box::new(transport))
            .await
            .expect("connect mock transport");
        host.insert_slot(canonical_bare_jid(jid), session);
    };
    let server_fut = async {
        server
            .accept_scram_session(
                domain,
                localpart,
                "pw",
                yakyu_core::runtime::ScramMechanism::ScramSha256,
                &bound,
                &sm_id,
            )
            .await
            .expect("accept SCRAM session");
    };
    futures_util::join!(client_fut, server_fut);
    host.register_connected_account(jid);
    (server, store)
}

async fn connect_mock_account_with_bootstrap(
    host: &Arc<YakyuCoreHost>,
    jid: &str,
    resource: &str,
    bookmarks: Vec<MucBookmarkRecord>,
) -> (
    yakyu_core::runtime::MockXmppServer,
    Arc<InMemoryAccountStore>,
) {
    let localpart = jid.split('@').next().unwrap();
    let domain = jid.split('@').nth(1).unwrap();
    let bound = format!("{jid}/{resource}");
    let sm_id = format!("sm-boot-{localpart}-{resource}");
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let autojoin_rooms: Vec<String> = bookmarks
        .iter()
        .filter(|b| b.autojoin)
        .map(|b| canonical_bare_jid(&b.room_jid))
        .collect();
    for bm in &bookmarks {
        store.upsert_bookmark(bm).await.expect("upsert bookmark");
    }

    let cfg = yakyu_core::AccountConfig::new(jid, Some("pw".into()));
    let (transport, mut server) = yakyu_core::runtime::MockXmppServer::pair();

    let client_fut = async {
        let mut session = AccountSession::new(
            cfg,
            Arc::clone(&store) as Arc<dyn AccountStore>,
            host.event_bus.clone(),
        );
        session.initialize().await.expect("init session");
        session
            .connect_and_bootstrap(Box::new(transport))
            .await
            .expect("connect_and_bootstrap");
        host.insert_slot(canonical_bare_jid(jid), session);
    };

    let expected_joins = autojoin_rooms.len();
    let rooms_ref = &autojoin_rooms;
    let server_fut = async {
        server
            .accept_scram_session(
                domain,
                localpart,
                "pw",
                yakyu_core::runtime::ScramMechanism::ScramSha256,
                &bound,
                &sm_id,
            )
            .await
            .expect("accept SCRAM");

        let mut seen_joins = 0usize;
        loop {
            let el = server
                .expect_client_element()
                .await
                .expect("Phase-A stanza");
            if el.name() == "r" || el.name() == "a" {
                continue;
            }
            if el.name() == "iq" {
                let id = el.attr("id").unwrap_or("iq");
                let to = el.attr("to").unwrap_or("");
                if rooms_ref.iter().any(|r| r == to) {
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' id='{id}' from='{to}'>\
                                <query xmlns='http://jabber.org/protocol/disco#info'>\
                                    <feature var='muc_semianonymous'/>\
                                </query>\
                            </iq>"
                        ))
                        .unwrap();
                } else if el.children().any(|c| c.name() == "pubsub") {
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='error' id='{id}'>\
                                <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                            </iq>"
                        ))
                        .unwrap();
                } else {
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' id='{id}'/>"
                        ))
                        .unwrap();
                }
            } else if el.name() == "presence" {
                if let Some(to) = el.attr("to") {
                    if rooms_ref.iter().any(|r| to.starts_with(r.as_str())) {
                        seen_joins += 1;
                        if seen_joins >= expected_joins {
                            break;
                        }
                    }
                } else if expected_joins == 0 {
                    break;
                }
            }
        }
    };
    futures_util::join!(client_fut, server_fut);
    (server, store)
}

fn send_muc_110(
    server: &yakyu_core::runtime::MockXmppServer,
    room: &str,
    nick: &str,
    to_full: &str,
) {
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/{nick}' to='{to_full}'>\
                <x xmlns='http://jabber.org/protocol/muc#user'>\
                    <item affiliation='member' role='participant'/>\
                    <status code='110'/>\
                </x>\
            </presence>"
        ))
        .expect("send MUC 110 presence");
}

fn send_muc_occupant(
    server: &yakyu_core::runtime::MockXmppServer,
    room: &str,
    nick: &str,
    to_full: &str,
    real_jid: Option<&str>,
) {
    let jid_attr = real_jid
        .map(|j| format!(" jid='{j}'"))
        .unwrap_or_default();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/{nick}' to='{to_full}'>\
                <x xmlns='http://jabber.org/protocol/muc#user'>\
                    <item affiliation='member' role='participant'{jid_attr}/>\
                </x>\
            </presence>"
        ))
        .expect("send MUC occupant presence");
}

fn send_muc_unavailable(
    server: &yakyu_core::runtime::MockXmppServer,
    room: &str,
    nick: &str,
    to_full: &str,
    status_codes: &[u16],
    new_nick: Option<&str>,
) {
    let nick_attr = new_nick
        .map(|n| format!(" nick='{n}'"))
        .unwrap_or_default();
    let codes: String = status_codes
        .iter()
        .map(|c| format!("<status code='{c}'/>"))
        .collect();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/{nick}' to='{to_full}'>\
                <x xmlns='http://jabber.org/protocol/muc#user'>\
                    <item affiliation='none' role='none'{nick_attr}/>\
                    {codes}\
                </x>\
            </presence>"
        ))
        .expect("send MUC unavailable presence");
}

fn send_muc_error(
    server: &yakyu_core::runtime::MockXmppServer,
    room: &str,
    nick: &str,
    to_full: &str,
    condition: &str,
) {
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='error' from='{room}/{nick}' to='{to_full}'>\
                <x xmlns='http://jabber.org/protocol/muc'/>\
                <error type='cancel'>\
                    <{condition} xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>\
                </error>\
            </presence>"
        ))
        .expect("send MUC error presence");
}

fn send_chat_msg(
    server: &yakyu_core::runtime::MockXmppServer,
    id: &str,
    from_full: &str,
    to_full: &str,
    body: &str,
) {
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='{id}' from='{from_full}' to='{to_full}'>\
                <body>{body}</body>\
            </message>"
        ))
        .expect("send chat message");
}

async fn wait_for_muc_joined(
    sub: &mut yakyu_core::EventSubscription,
    expected_account: &str,
    expected_room: &str,
    timeout: Duration,
) -> Option<String> {
    tokio::time::timeout(timeout, async {
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MucJoined {
                account_jid,
                room_jid,
                nick,
            } = ev
            {
                if account_jid == expected_account && room_jid == expected_room {
                    return Some(nick);
                }
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

async fn wait_for_muc_left(
    sub: &mut yakyu_core::EventSubscription,
    expected_account: &str,
    expected_room: &str,
    timeout: Duration,
) -> bool {
    tokio::time::timeout(timeout, async {
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MucLeft {
                account_jid,
                room_jid,
            } = ev
            {
                if account_jid == expected_account && room_jid == expected_room {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

fn make_send_message_cmd(
    account_jid: &str,
    to: &str,
    body: &str,
    is_groupchat: bool,
) -> CoreCommand {
    CoreCommand::SendMessage {
        account_jid: account_jid.to_string(),
        to: to.to_string(),
        body: body.to_string(),
        is_groupchat,
        encrypt: false,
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

fn make_set_presence_cmd(
    account_jid: &str,
    show: Option<&str>,
    status: Option<&str>,
    priority: Option<i8>,
) -> CoreCommand {
    serde_json::from_value(json!({
        "type": "setPresence",
        "account_jid": account_jid,
        "show": show,
        "status": status,
        "priority": priority,
    }))
    .expect("deserialize SetPresence command")
}

fn make_send_chat_state_cmd(
    account_jid: &str,
    to: &str,
    state: &str,
    is_groupchat: bool,
) -> CoreCommand {
    serde_json::from_value(json!({
        "type": "sendChatState",
        "account_jid": account_jid,
        "to": to,
        "state": state,
        "is_groupchat": is_groupchat,
    }))
    .expect("deserialize SendChatState command")
}

fn make_presence_updated_event(
    account_jid: &str,
    from: &str,
    presence_type: &str,
    show: Option<&str>,
    status: Option<&str>,
    priority: Option<i8>,
) -> CoreEvent {
    serde_json::from_value(json!({
        "type": "presenceUpdated",
        "account_jid": account_jid,
        "from": from,
        "presence_type": presence_type,
        "show": show,
        "status": status,
        "priority": priority,
    }))
    .expect("deserialize PresenceUpdated event")
}

fn make_conv_record(
    account_jid: &str,
    jid: &str,
    kind: ConversationKind,
    unread_count: u32,
) -> ConversationRecord {
    ConversationRecord {
        account_jid: account_jid.to_string(),
        jid: jid.to_string(),
        kind,
        name: None,
        avatar_hash: None,
        last_message_id: None,
        last_message_preview: None,
        last_message_at: None,
        unread_count,
        mention_count: 0,
        pinned: false,
        muted: false,
        archived: false,
        room_require_openpgp: false,
        draft_text: None,
    }
}

fn make_msg_record(
    account_jid: &str,
    conv_jid: &str,
    id: &str,
    sender_jid: &str,
    body: &str,
    timestamp_ms: i64,
) -> MessageRecord {
    MessageRecord {
        id: id.to_string(),
        account_jid: account_jid.to_string(),
        conversation_jid: conv_jid.to_string(),
        stanza_id: Some(format!("stz-{id}")),
        origin_id: Some(format!("orig-{id}")),
        sender_jid: sender_jid.to_string(),
        sender_nick: None,
        occupant_id: None,
        outgoing: false,
        body: body.to_string(),
        timestamp_ms,
        edited_at_ms: None,
        retracted: false,
        reply_to_id: None,
        reply_to_sender: None,
        attachments: Vec::new(),
        reactions: Vec::new(),
        security: None,
        delivery_state: DeliveryState::Delivered,
        raw_xml: None,
        extras: None,
    }
}

fn make_occupant(room_jid: &str, nick: &str, online: bool) -> yakyu_core::MucOccupant {
    yakyu_core::MucOccupant {
        room_jid: room_jid.to_string(),
        nick: nick.to_string(),
        affiliation: None,
        role: None,
        real_jid: Some(format!("{nick}@example.com")),
        occupant_id: Some(format!("occ-{nick}")),
        hats: Vec::new(),
        online,
        show: None,
        status: None,
        avatar_hash: None,
    }
}

fn make_openpgp_status(has_key: bool, trust_status: TrustStateStatus) -> OpenPgpAccountStatus {
    OpenPgpAccountStatus {
        has_key,
        primary_key: has_key.then(|| yakyu_openpgp::PublicKeyInfo::from(cached_pqc_key_alice())),
        secondary_keys: Vec::new(),
        trust_verdict: TrustStateVerdict {
            status: trust_status,
            details: None,
        },
        published_on_server: has_key,
        pqc_pinned_peers: Vec::new(),
        is_locked: false,
        locked_fingerprint: None,
        own_key_conflict: None,
        keychain_backed: false,
        recovery_needed: false,
    }
}

// =============================================================================
// SECTION 1: Bug 1A Regression Matrix (28 tests)
// =============================================================================

#[tokio::test]
async fn bug1a_single_room_110_updates_fast_handles_before_lock_release() {
    let (_dir, host, _, _) = make_host("b1a-single");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "lobby@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .expect("JoinMuc");
    let stz = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("join presence sent");
    assert_eq!(stz.name, "presence");

    // Before 110: room is in joining_mucs and NOT in joined_mucs.
    let pre = host.fast_handles_for(alice).expect("fast handles");
    assert!(pre.snapshot_meta.joining_mucs.iter().any(|r| r == room));
    assert!(!pre.snapshot_meta.joined_mucs.contains_key(room));

    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    let nick = wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .expect("MucJoined event");
    assert_eq!(nick, "alice");

    // Immediately after MucJoined, BOTH fast_handles and live snapshot MUST be synchronized.
    let fh = host
        .build_snapshot_from_fast_handles(Some(alice), 20)
        .await
        .expect("fast snapshot");
    assert_eq!(
        fh.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
    assert!(fh.accounts[0].joining_mucs.is_empty());

    let live = host
        .build_snapshot_preferring_live(Some(alice), 20)
        .await
        .expect("live snapshot");
    assert_eq!(
        live.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
    assert!(live.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_single_room_110_with_concurrent_snapshot_reader_never_sees_stale_joining() {
    let (_dir, host, _, _) = make_host("b1a-concurrent-snap");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "sync@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    let joined_flag = Arc::new(AtomicBool::new(false));
    let host_reader = Arc::clone(&host);
    let flag_reader = Arc::clone(&joined_flag);
    let reader_task = tokio::spawn(async move {
        let mut checks_after_join = 0usize;
        for _ in 0..40 {
            let snap = host_reader
                .build_snapshot_preferring_live(Some(alice), 10)
                .await
                .expect("snapshot");
            let acc = &snap.accounts[0];
            // Invariant: room can NEVER be in both joining_mucs and joined_mucs simultaneously.
            assert!(
                !(acc.joining_mucs.iter().any(|r| r == room)
                    && acc.joined_mucs.contains_key(room)),
                "room must never appear in both joining_mucs and joined_mucs"
            );
            if flag_reader.load(Ordering::Acquire) {
                assert_eq!(acc.joined_mucs.get(room).map(String::as_str), Some("alice"));
                assert!(acc.joining_mucs.is_empty());
                checks_after_join += 1;
            }
            tokio::task::yield_now().await;
        }
        checks_after_join
    });

    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );
    // Once pump has released slot lock after refreshing fast_handles, every snapshot must be fresh.
    let _slot_guard_1 = host.require_slot(alice).unwrap();
    let _lock_barrier = _slot_guard_1.session.lock().await;
    drop(_lock_barrier);
    joined_flag.store(true, Ordering::Release);

    let _ = reader_task.await.expect("reader task");
    let final_fh = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        final_fh.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
    assert!(final_fh.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_single_room_110_while_session_lock_subsequently_held_fast_fallback_has_joined_room()
{
    let (_dir, host, _, _) = make_host("b1a-lock-fallback");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "locked@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );

    // Immediately lock the session so `build_snapshot_preferring_live` MUST time out at 25ms
    // and fall back to `fast_handles` (simulating Phase-B IQ holding the lock).
    let slot = host.require_slot(alice).unwrap();
    let _held = slot.session.lock().await;

    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .expect("fallback snapshot");
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice"),
        "fast_handles fallback MUST already contain joined_mucs[room] refreshed BEFORE lock release"
    );
    assert!(
        snap.accounts[0].joining_mucs.is_empty(),
        "fast_handles fallback MUST NOT contain stale joining_mucs"
    );
    drop(_held);
}

#[tokio::test]
async fn bug1a_three_rooms_sequential_110_fast_handles_converge_monotonically() {
    let (_dir, host, _, _) = make_host("b1a-3rooms-seq");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let rooms = [
        "r1@conference.example.com",
        "r2@conference.example.com",
        "r3@conference.example.com",
    ];
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for room in rooms {
        host.dispatch_command(CoreCommand::JoinMuc {
            account_jid: alice.into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
        let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    }

    let fh0 = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(fh0.accounts[0].joining_mucs.len(), 3);
    assert!(fh0.accounts[0].joined_mucs.is_empty());

    for (idx, room) in rooms.iter().enumerate() {
        send_muc_110(&server, room, "alice", "alice@example.com/desk");
        assert_eq!(
            wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
            Some("alice".to_string())
        );
        // Acquire & drop lock to guarantee process_polled_event finished its refresh_fast_handles.
        let _slot_guard_2 = host.require_slot(alice).unwrap();
        let _g = _slot_guard_2.session.lock().await;
        let fh = host
            .build_snapshot_from_fast_handles(Some(alice), 10)
            .await
            .unwrap();
        assert_eq!(fh.accounts[0].joined_mucs.len(), idx + 1);
        assert_eq!(fh.accounts[0].joining_mucs.len(), 3 - (idx + 1));
        assert_eq!(
            fh.accounts[0].joined_mucs.get(*room).map(String::as_str),
            Some("alice")
        );
        drop(_g);
    }
}

#[tokio::test]
async fn bug1a_three_rooms_burst_110_all_present_in_fast_handles_and_live_snapshot() {
    let (_dir, host, _, _) = make_host("b1a-3rooms-burst");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let rooms = [
        ("alpha@conference.example.com", "nick_a"),
        ("beta@conference.example.com", "nick_b"),
        ("gamma@conference.example.com", "nick_c"),
    ];
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for (room, nick) in rooms {
        host.dispatch_command(CoreCommand::JoinMuc {
            account_jid: alice.into(),
            room_jid: room.into(),
            nick: nick.into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
        let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    }

    // Deliver all 3 `110` stanzas in a single burst.
    for (room, nick) in rooms {
        send_muc_110(&server, room, nick, "alice@example.com/desk");
    }

    let mut seen = 0usize;
    let _ = tokio::time::timeout(Duration::from_millis(300), async {
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MucJoined { ref account_jid, .. } if account_jid == alice) {
                seen += 1;
                if seen == 3 {
                    break;
                }
            }
        }
    })
    .await;
    assert_eq!(seen, 3);

    // Hold session lock and verify fallback snapshot has all 3 joined rooms and 0 joining.
    let _slot_guard_3 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_3.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert!(snap.accounts[0].joining_mucs.is_empty());
    for (room, nick) in rooms {
        assert_eq!(
            snap.accounts[0].joined_mucs.get(room).map(String::as_str),
            Some(nick)
        );
    }
}

#[tokio::test]
async fn bug1a_three_rooms_out_of_order_110_preserves_remaining_joining_rooms() {
    let (_dir, host, _, _) = make_host("b1a-3rooms-ooo");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let (r1, r2, r3) = (
        "one@conference.example.com",
        "two@conference.example.com",
        "three@conference.example.com",
    );
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for room in [r1, r2, r3] {
        host.dispatch_command(CoreCommand::JoinMuc {
            account_jid: alice.into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
        let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    }

    // Complete r3 first.
    send_muc_110(&server, r3, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, r3, Duration::from_millis(250))
        .await
        .is_some());
    let _slot_guard_4 = host.require_slot(alice).unwrap();
    let _g = _slot_guard_4.session.lock().await;
    let fh = host.fast_handles_for(alice).unwrap();
    assert!(fh.snapshot_meta.joined_mucs.contains_key(r3));
    assert!(fh.snapshot_meta.joining_mucs.iter().any(|r| r == r1));
    assert!(fh.snapshot_meta.joining_mucs.iter().any(|r| r == r2));
    assert!(!fh.snapshot_meta.joining_mucs.iter().any(|r| r == r3));
    drop(_g);

    // Complete r1, then r2.
    send_muc_110(&server, r1, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, r1, Duration::from_millis(250))
        .await
        .is_some());
    send_muc_110(&server, r2, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, r2, Duration::from_millis(250))
        .await
        .is_some());

    let live = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(live.accounts[0].joined_mucs.len(), 3);
    assert!(live.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_three_rooms_with_other_occupants_before_110_fast_handles_keeps_all_occupants() {
    let (_dir, host, _, _) = make_host("b1a-3rooms-occ");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let rooms = [
        "occ1@conference.example.com",
        "occ2@conference.example.com",
        "occ3@conference.example.com",
    ];
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for room in rooms {
        host.dispatch_command(CoreCommand::JoinMuc {
            account_jid: alice.into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
        let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    }

    for room in rooms {
        for peer in ["bob", "carol", "dave"] {
            send_muc_occupant(&server, room, peer, "alice@example.com/desk", None);
        }
        send_muc_110(&server, room, "alice", "alice@example.com/desk");
        assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
            .await
            .is_some());
    }

    let _slot_guard_5 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_5.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    for room in rooms {
        let occs = snap.accounts[0]
            .occupants_by_room
            .get(room)
            .expect("room occupants");
        assert_eq!(occs.len(), 4, "room {room} must have 3 peers + self");
        for nick in ["alice", "bob", "carol", "dave"] {
            assert!(occs.iter().any(|o| o.nick == nick && o.online));
        }
    }
}

#[tokio::test]
async fn bug1a_nick_conflict_409_retry_then_110_updates_fast_handles_with_suffixed_nick() {
    let (_dir, host, _, _) = make_host("b1a-409-retry");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "busy@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let first = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("initial join presence");
    assert_eq!(first.to.as_deref(), Some("busy@conference.example.com/alice"));

    // Bounce with <conflict/> -> session must automatically retry with `alice_1`.
    send_muc_error(&server, room, "alice", "alice@example.com/desk", "conflict");
    let retry = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("retry join presence");
    assert_eq!(retry.name, "presence");
    assert_eq!(
        retry.to.as_deref(),
        Some("busy@conference.example.com/alice_1")
    );

    // Confirm with 110 for `alice_1`.
    send_muc_110(&server, room, "alice_1", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice_1".to_string())
    );

    let _slot_guard_6 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_6.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice_1")
    );
    assert!(snap.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_nick_conflict_double_retry_then_110_updates_fast_handles_with_nick_2() {
    let (_dir, host, _, _) = make_host("b1a-409-double");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "crowded@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    send_muc_error(&server, room, "alice", "alice@example.com/desk", "conflict");
    let r1 = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("retry 1");
    assert_eq!(r1.to.as_deref(), Some("crowded@conference.example.com/alice_1"));

    send_muc_error(&server, room, "alice_1", "alice@example.com/desk", "conflict");
    let r2 = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("retry 2");
    assert_eq!(r2.to.as_deref(), Some("crowded@conference.example.com/alice_2"));

    send_muc_110(&server, room, "alice_2", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice_2".to_string())
    );

    let _slot_guard_7 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_7.session.lock().await;
    let fh = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        fh.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice_2")
    );
    assert!(fh.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_nick_conflict_non_conflict_error_403_clears_joining_mucs_in_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-403-err");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "banned@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    send_muc_error(&server, room, "alice", "alice@example.com/desk", "forbidden");
    assert!(wait_for_muc_left(&mut sub, alice, room, Duration::from_millis(250)).await);

    let _slot_guard_8 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_8.session.lock().await;
    let fh = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert!(fh.accounts[0].joining_mucs.is_empty());
    assert!(!fh.accounts[0].joined_mucs.contains_key(room));
}

#[tokio::test]
async fn bug1a_nick_conflict_retry_under_session_lock_contention_fallback_reflects_new_nick() {
    let (_dir, host, _, _) = make_host("b1a-409-contention");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "contend@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    send_muc_error(&server, room, "alice", "alice@example.com/desk", "conflict");
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("retry stanza");

    // During retry before 110, room is still in joining_mucs.
    {
        let _slot_guard_9 = host.require_slot(alice).unwrap();
        let _held = _slot_guard_9.session.lock().await;
        let mid = host
            .build_snapshot_preferring_live(Some(alice), 10)
            .await
            .unwrap();
        assert!(mid.accounts[0].joining_mucs.iter().any(|r| r == room));
    }

    send_muc_110(&server, room, "alice_1", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice_1".to_string())
    );

    let _slot_guard_10 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_10.session.lock().await;
    let after = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        after.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice_1")
    );
    assert!(after.accounts[0].joining_mucs.is_empty());
}

async fn setup_sm_resume_session(
    host: &Arc<YakyuCoreHost>,
    jid: &str,
    resource: &str,
    rooms: &[(&str, &str)],
) -> yakyu_core::runtime::MockXmppServer {
    let localpart = jid.split('@').next().unwrap();
    let domain = jid.split('@').nth(1).unwrap();
    let bound = format!("{jid}/{resource}");
    let sm_id = format!("sm-resume-{localpart}");
    let store = Arc::new(InMemoryAccountStore::new(jid));

    // Phase 1: Initial connection with full Phase-A bootstrap so `has_bootstrapped_in_process`
    // is `true` (required for `persist_sm_state` to write `joined_mucs` / `muc_nicks` into
    // `KV_SM_SESSION_STATE_JSON`), join rooms, then drop preserving SM state.
    let (t1, mut s1) = yakyu_core::runtime::MockXmppServer::pair();
    let mut session = AccountSession::new(
        yakyu_core::AccountConfig::new(jid, Some("pw".into())),
        Arc::clone(&store) as Arc<dyn AccountStore>,
        host.event_bus.clone(),
    );
    session.initialize().await.unwrap();
    let c1 = session.connect_and_bootstrap(Box::new(t1));
    let sv1 = async {
        s1.accept_scram_session(
            domain,
            localpart,
            "pw",
            yakyu_core::runtime::ScramMechanism::ScramSha256,
            &bound,
            &sm_id,
        )
        .await
        .expect("accept initial SCRAM");
        let mut handled_h: u32 = 0;
        loop {
            let el = tokio::time::timeout(Duration::from_secs(2), s1.expect_client_element())
                .await
                .expect("Phase-1 bootstrap stanza timeout")
                .expect("Phase-1 stanza");
            if el.name() == "r" || el.name() == "a" {
                continue;
            }
            handled_h += 1;
            if el.name() == "iq" {
                let id = el.attr("id").unwrap_or("iq");
                if el.children().any(|c| c.name() == "pubsub") {
                    s1.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='error' id='{id}'>\
                            <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                        </iq>"
                    ))
                    .unwrap();
                } else {
                    s1.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}'/>"
                    ))
                    .unwrap();
                }
            } else if el.name() == "presence" && el.attr("to").is_none() {
                break;
            }
        }
        handled_h
    };
    let (r_c1, mut handled_h) = futures_util::join!(c1, sv1);
    r_c1.expect("Phase-1 connect_and_bootstrap");

    for (room, nick) in rooms {
        session
            .execute_command(CoreCommand::JoinMuc {
                account_jid: jid.into(),
                room_jid: (*room).into(),
                nick: (*nick).into(),
                password: None,
                max_stanzas: Some(0),
            })
            .await
            .unwrap();
        let _ = next_non_sm_stanza(&mut s1, Duration::from_millis(250))
            .await
            .expect("Phase-1 MUC join presence");
        handled_h += 1;
        send_muc_110(&s1, room, nick, &bound);
        let ev = tokio::time::timeout(Duration::from_millis(250), session.poll_next_xmpp_event())
            .await
            .expect("Phase-1 110 poll timeout")
            .unwrap()
            .unwrap();
        session.process_xmpp_event(ev).await.unwrap();
    }
    session.drop_dead_connection_preserving_sm().await;
    drop(s1);

    // Phase 2: Fresh session over same store -> SM resume rehydrates `persisted_joined`
    // into `sm_resumed_mucs` and sends MUC rejoin presences without requiring `110`.
    let (t2, mut s2) = yakyu_core::runtime::MockXmppServer::pair();
    let mut resumed_session = AccountSession::new(
        yakyu_core::AccountConfig::new(jid, Some("pw".into())),
        Arc::clone(&store) as Arc<dyn AccountStore>,
        host.event_bus.clone(),
    );
    resumed_session.initialize().await.unwrap();
    let c2 = resumed_session.connect_and_bootstrap(Box::new(t2));
    let expected_joins = rooms.len();
    let sv2 = async {
        s2.accept_sm_resume_session(
            domain,
            localpart,
            "pw",
            yakyu_core::runtime::ScramMechanism::ScramSha256,
            &sm_id,
            handled_h,
        )
        .await
        .expect("accept SM resume");
        let mut joins = 0usize;
        while joins < expected_joins {
            let el = tokio::time::timeout(Duration::from_secs(2), s2.expect_client_element())
                .await
                .expect("SM resume rejoin presence timeout")
                .expect("resume stanza");
            if el.name() == "presence"
                && el
                    .attr("to")
                    .is_some_and(|to| rooms.iter().any(|(r, _)| to.starts_with(*r)))
            {
                joins += 1;
            }
        }
    };
    let (r_c2, ()) = futures_util::join!(c2, sv2);
    r_c2.expect("SM resume connect_and_bootstrap");
    assert!(
        resumed_session.is_resumed(),
        "Phase-2 session must have resumed via XEP-0198 SM"
    );
    assert!(
        resumed_session.has_fresh_joining_mucs(),
        "Phase-2 SM resume must re-enter joining_mucs for persisted rooms"
    );

    host.insert_slot(canonical_bare_jid(jid), resumed_session);
    host.register_connected_account(jid);
    s2
}

#[tokio::test]
async fn bug1a_sm_resume_missing_110_fallback_updates_fast_handles_on_resumed_nick_presence() {
    let (_dir, host, _, _) = make_host("b1a-sm-no110");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "resumed@conference.example.com";
    let mut server = setup_sm_resume_session(&host, alice, "desk", &[(room, "alice")]).await;
    let mut sub = host.event_bus.subscribe();

    // Send own nick presence WITHOUT <status code='110'/>.
    send_muc_occupant(&server, room, "alice", "alice@example.com/desk", None);
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );
    // Wait for Phase-B's first IQ (proving `process_polled_event` refreshed `fast_handles` and released the lock).
    let phase_b_iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B IQ must start once resumed room clears joining_mucs");
    assert_eq!(phase_b_iq.name, "iq");

    let fh = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        fh.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
    assert!(fh.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_sm_resume_missing_110_fallback_with_lock_contention_never_returns_stale_joining() {
    let (_dir, host, _, _) = make_host("b1a-sm-no110-lock");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "resumed-lock@conference.example.com";
    let mut server = setup_sm_resume_session(&host, alice, "desk", &[(room, "alice")]).await;
    let mut sub = host.event_bus.subscribe();

    send_muc_occupant(&server, room, "alice", "alice@example.com/desk", None);
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );
    // Let Phase-B grab `slot.session.lock()` and block awaiting our IQ reply (real lock contention!).
    let phase_b_iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B IQ must hold slot.session.lock()");
    assert_eq!(phase_b_iq.name, "iq");

    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
    assert!(snap.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_sm_resume_missing_110_three_rooms_all_promote_to_joined_in_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-sm-no110-3");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let rooms = [
        ("sm1@conference.example.com", "a1"),
        ("sm2@conference.example.com", "a2"),
        ("sm3@conference.example.com", "a3"),
    ];
    let mut server = setup_sm_resume_session(&host, alice, "desk", &rooms).await;
    let mut sub = host.event_bus.subscribe();

    for (room, nick) in rooms {
        send_muc_occupant(&server, room, nick, "alice@example.com/desk", None);
    }

    let mut count = 0usize;
    let _ = tokio::time::timeout(Duration::from_millis(300), async {
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MucJoined { ref account_jid, .. } if account_jid == alice) {
                count += 1;
                if count == 3 {
                    break;
                }
            }
        }
    })
    .await;
    assert_eq!(count, 3);

    // Wait for Phase-B IQ (holds slot.session.lock(), exercising fast_handles fallback for all 3 rooms).
    let phase_b_iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B IQ after all 3 resumed rooms promoted");
    assert_eq!(phase_b_iq.name, "iq");

    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert!(snap.accounts[0].joining_mucs.is_empty());
    for (room, nick) in rooms {
        assert_eq!(
            snap.accounts[0].joined_mucs.get(room).map(String::as_str),
            Some(nick)
        );
    }
}

#[tokio::test]
async fn bug1a_sm_resume_other_occupant_presence_without_110_does_not_falsely_promote_room() {
    let (_dir, host, _, _) = make_host("b1a-sm-other-occ");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "partial@conference.example.com";
    let server = setup_sm_resume_session(&host, alice, "desk", &[(room, "alice")]).await;
    let mut sub = host.event_bus.subscribe();

    // Send another occupant's presence without 110 -> room must stay in joining_mucs.
    send_muc_occupant(&server, room, "stranger", "alice@example.com/desk", None);
    let saw_occ = tokio::time::timeout(Duration::from_millis(200), async {
        while let Some(ev) = sub.next().await {
            if matches!(
                ev,
                CoreEvent::MucOccupantUpdated { ref occupant, .. } if occupant.nick == "stranger"
            ) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(saw_occ);

    let _slot_guard_13 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_13.session.lock().await;
    let mid = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert!(mid.accounts[0].joining_mucs.iter().any(|r| r == room));
    assert!(!mid.accounts[0].joined_mucs.contains_key(room));
    drop(_held);

    // Now own resumed nick arrives -> promotes!
    send_muc_occupant(&server, room, "alice", "alice@example.com/desk", None);
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );
}

#[tokio::test]
async fn bug1a_self_join_by_real_jid_without_110_updates_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-real-jid");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "nonanon@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    // Non-anonymous room reports matching full bound JID without <status code='110'/>.
    send_muc_occupant(
        &server,
        room,
        "alice",
        "alice@example.com/desk",
        Some("alice@example.com/desk"),
    );
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );

    let _slot_guard_14 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_14.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
    assert!(snap.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_kick_307_after_join_removes_room_from_fast_handles_and_occupants() {
    let (_dir, host, _, _) = make_host("b1a-kick-307");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "kick@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_occupant(&server, room, "bob", "alice@example.com/desk", None);
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    send_muc_unavailable(&server, room, "alice", "alice@example.com/desk", &[110, 307], None);
    assert!(wait_for_muc_left(&mut sub, alice, room, Duration::from_millis(250)).await);

    let _slot_guard_15 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_15.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert!(!snap.accounts[0].joined_mucs.contains_key(room));
    assert!(!snap.accounts[0].occupants_by_room.contains_key(room));
    assert!(snap.accounts[0].joining_mucs.is_empty());
}

#[tokio::test]
async fn bug1a_ban_301_after_join_removes_room_from_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-ban-301");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "ban@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    send_muc_unavailable(&server, room, "alice", "alice@example.com/desk", &[110, 301], None);
    assert!(wait_for_muc_left(&mut sub, alice, room, Duration::from_millis(250)).await);

    let fh = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert!(!fh.accounts[0].joined_mucs.contains_key(room));
}

#[tokio::test]
async fn bug1a_affiliation_removal_321_after_join_removes_room_from_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-aff-321");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "membersonly@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    send_muc_unavailable(&server, room, "alice", "alice@example.com/desk", &[110, 321], None);
    assert!(wait_for_muc_left(&mut sub, alice, room, Duration::from_millis(250)).await);

    let fh = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert!(!fh.accounts[0].joined_mucs.contains_key(room));
}

#[tokio::test]
async fn bug1a_explicit_leave_muc_command_after_join_clears_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-leave-cmd");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "leave@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    host.dispatch_command(CoreCommand::LeaveMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        status: Some("bye".into()),
    })
    .await
    .unwrap();
    let leave_stz = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("leave presence");
    assert_eq!(leave_stz.stanza_type.as_deref(), Some("unavailable"));

    let _slot_guard_16 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_16.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert!(!snap.accounts[0].joined_mucs.contains_key(room));
    assert!(!snap.accounts[0].occupants_by_room.contains_key(room));
}

#[tokio::test]
async fn bug1a_leave_one_of_three_rooms_preserves_other_two_in_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-leave-1of3");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let (r1, r2, r3) = (
        "k1@conference.example.com",
        "k2@conference.example.com",
        "k3@conference.example.com",
    );
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for room in [r1, r2, r3] {
        host.dispatch_command(CoreCommand::JoinMuc {
            account_jid: alice.into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
        let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
        send_muc_110(&server, room, "alice", "alice@example.com/desk");
        assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
            .await
            .is_some());
    }

    host.dispatch_command(CoreCommand::LeaveMuc {
        account_jid: alice.into(),
        room_jid: r2.into(),
        status: None,
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    let _slot_guard_17 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_17.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(snap.accounts[0].joined_mucs.len(), 2);
    assert!(snap.accounts[0].joined_mucs.contains_key(r1));
    assert!(!snap.accounts[0].joined_mucs.contains_key(r2));
    assert!(snap.accounts[0].joined_mucs.contains_key(r3));
}

#[tokio::test]
async fn bug1a_rejoin_after_kick_restores_room_in_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-rejoin-kick");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "rejoin@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    send_muc_unavailable(&server, room, "alice", "alice@example.com/desk", &[110, 307], None);
    assert!(wait_for_muc_left(&mut sub, alice, room, Duration::from_millis(250)).await);

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice_back".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice_back", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice_back".to_string())
    );

    let _slot_guard_18 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_18.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice_back")
    );
}

#[tokio::test]
async fn bug1a_disconnect_command_after_join_clears_fast_handles_mucs() {
    let (_dir, host, _, _) = make_host("b1a-disc-after-join");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "disc@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: alice.into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    let fh = host
        .build_snapshot_from_fast_handles(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(fh.accounts[0].status, ConnectionStatus::Disconnected);
    assert!(fh.accounts[0].joined_mucs.is_empty());
    assert!(fh.accounts[0].joining_mucs.is_empty());
    assert!(fh.accounts[0].occupants_by_room.is_empty());
}

#[tokio::test]
async fn bug1a_unexpected_eof_after_join_schedules_reconnect_and_drops_live_state() {
    let (_dir, host, _, _) = make_host("b1a-eof-after-join");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "eof@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    // Abrupt server stream EOF.
    server.close();
    let saw_reconnecting = tokio::time::timeout(Duration::from_millis(400), async {
        while let Some(ev) = sub.next().await {
            if matches!(
                ev,
                CoreEvent::ConnectionChanged {
                    ref account_jid,
                    status: ConnectionStatus::Reconnecting,
                    ..
                } if account_jid == alice
            ) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(saw_reconnecting);

    let state = host
        .snapshot_single_account_state(alice)
        .expect("pump state exists");
    assert!(!state.live_connected);
    assert!(state.backoff.should_reconnect());
    assert!(state.next_retry_at.is_some());
}

#[tokio::test]
async fn bug1a_phase_b_bootstrap_lock_contention_with_110_never_shows_stale_joining() {
    let (_dir, host, _, _) = make_host("b1a-phaseb-contention");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "bootroom@conference.example.com";
    let bm = MucBookmarkRecord {
        room_jid: room.to_string(),
        name: Some("Boot Room".into()),
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };

    let (mut server, _) = connect_mock_account_with_bootstrap(&host, alice, "desk", vec![bm]).await;
    let mut sub = host.event_bus.subscribe();
    host.register_connected_account(alice);

    // Deliver 110 so pump immediately transitions room -> joined, refreshes fast_handles,
    // and then immediately starts Phase-B IQ (holding session lock during Phase-B!).
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );

    // Wait until Phase-B actually sends its first IQ (proving Phase-B is holding the session lock
    // waiting for our reply — the EXACT Bug 1A failure scenario!).
    let phase_b_iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B IQ must start while we hold the reply");
    assert_eq!(phase_b_iq.name, "iq");

    // While Phase-B IQ is actively stalling slot.session.lock(), call build_snapshot_preferring_live!
    // It hits the 25ms fallback to fast_handles and MUST return `joined_mucs[room] == "alice"`!
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 20)
        .await
        .expect("snapshot during Phase-B lock hold");
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice"),
        "Bug 1A regression: snapshot during Phase-B lock contention must show joined room"
    );
    assert!(
        snap.accounts[0].joining_mucs.is_empty(),
        "Bug 1A regression: joining_mucs must be empty during Phase-B lock contention"
    );
}

#[tokio::test]
async fn bug1a_muc_nick_change_303_updates_fast_handles_joined_nick() {
    let (_dir, host, _, _) = make_host("b1a-nick-303");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "rename@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    send_muc_unavailable(
        &server,
        room,
        "alice",
        "alice@example.com/desk",
        &[110, 303],
        Some("alice_v2"),
    );
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice_v2".to_string())
    );

    let _slot_guard_19 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_19.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice_v2")
    );
}

#[tokio::test]
async fn bug1a_muc_201_instant_room_unlocks_and_updates_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-201-instant");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "newroom@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;

    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/alice' to='{alice}/desk'>\
                <x xmlns='http://jabber.org/protocol/muc#user'>\
                    <item affiliation='owner' role='moderator'/>\
                    <status code='110'/>\
                    <status code='201'/>\
                </x>\
            </presence>"
        ))
        .unwrap();
    assert_eq!(
        wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250)).await,
        Some("alice".to_string())
    );

    let unlock_iq = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("instant room unlock IQ");
    assert_eq!(unlock_iq.name, "iq");
    assert_eq!(unlock_iq.stanza_type.as_deref(), Some("set"));
    assert_eq!(unlock_iq.to.as_deref(), Some(room));

    let _slot_guard_20 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_20.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
}

#[tokio::test]
async fn bug1a_muc_110_clears_pending_invitation_in_fast_handles() {
    let (_dir, host, _, _) = make_host("b1a-clear-invite");
    host.enable_pumps_for_tests();
    let alice = "alice@example.com";
    let room = "invited@conference.example.com";
    let (mut server, _) = connect_mock_account_e2e(&host, alice, "desk").await;
    let mut sub = host.event_bus.subscribe();

    // Deliver direct XEP-0249 invitation first.
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' from='bob@example.com/desk' to='{alice}/desk'>\
                <x xmlns='jabber:x:conference' jid='{room}' reason='Come join!'/>\
            </message>"
        ))
        .unwrap();
    let saw_inv = tokio::time::timeout(Duration::from_millis(250), async {
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MucInvitationReceived { ref invitation, .. } if invitation.room_jid == room)
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(saw_inv);

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: alice.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut server, Duration::from_millis(250)).await;
    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, alice, room, Duration::from_millis(250))
        .await
        .is_some());

    let _slot_guard_21 = host.require_slot(alice).unwrap();
    let _held = _slot_guard_21.session.lock().await;
    let snap = host
        .build_snapshot_preferring_live(Some(alice), 10)
        .await
        .unwrap();
    assert!(snap.accounts[0]
        .pending_invitations
        .iter()
        .all(|i| i.room_jid != room));
    assert_eq!(
        snap.accounts[0].joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
}

// =============================================================================
// SECTION 2: Multi-Account Concurrency & Isolation (36 tests)
// =============================================================================

#[tokio::test]
async fn isolation_2_accounts_send_message_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-sendmsg");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_22 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_22.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(make_send_message_cmd(b, "peer@example.com", "hello b", false)),
    )
    .await
    .expect("SendMessage on B must not stall behind A")
    .expect("SendMessage succeeded");
    assert_eq!(res["body"], "hello b");

    let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
        .await
        .expect("server B received message");
    assert_eq!(stz.name, "message");
    assert_eq!(stz.to.as_deref(), Some("peer@example.com"));
}

#[tokio::test]
async fn isolation_2_accounts_send_groupchat_message_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-sendgc");
    host.enable_pumps_for_tests();
    let (a, b, room) = (
        "alice@example.com",
        "bob@example.com",
        "ops@conference.example.com",
    );
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: b.into(),
        room_jid: room.into(),
        nick: "bob".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut sb, Duration::from_millis(250)).await;
    send_muc_110(&sb, room, "bob", "bob@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, b, room, Duration::from_millis(250))
        .await
        .is_some());

    let _slot_guard_23 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_23.session.lock().await;
    tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(make_send_message_cmd(b, room, "hi room", true)),
    )
    .await
    .expect("groupchat SendMessage on B must not stall behind A")
    .expect("groupchat SendMessage succeeded");

    let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
        .await
        .expect("server B received groupchat message");
    assert_eq!(stz.name, "message");
    assert_eq!(stz.stanza_type.as_deref(), Some("groupchat"));
    assert_eq!(stz.to.as_deref(), Some(room));
}

#[tokio::test]
async fn isolation_2_accounts_join_muc_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-joinmuc");
    host.enable_pumps_for_tests();
    let (a, b, room) = (
        "alice@example.com",
        "bob@example.com",
        "eng@conference.example.com",
    );
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_24 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_24.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(CoreCommand::JoinMuc {
            account_jid: b.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            password: None,
            max_stanzas: Some(10),
        }),
    )
    .await
    .expect("JoinMuc on B must not stall behind A")
    .expect("JoinMuc succeeded");
    assert_eq!(res["roomJid"], room);
    assert_eq!(res["nick"], "bob");

    let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
        .await
        .expect("join presence");
    assert_eq!(stz.name, "presence");
    assert_eq!(stz.to.as_deref(), Some("eng@conference.example.com/bob"));
}

#[tokio::test]
async fn isolation_2_accounts_leave_muc_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-leavemuc");
    host.enable_pumps_for_tests();
    let (a, b, room) = (
        "alice@example.com",
        "bob@example.com",
        "leave@conference.example.com",
    );
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: b.into(),
        room_jid: room.into(),
        nick: "bob".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut sb, Duration::from_millis(250)).await;
    send_muc_110(&sb, room, "bob", "bob@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, b, room, Duration::from_millis(250))
        .await
        .is_some());

    let _slot_guard_25 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_25.session.lock().await;
    tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(CoreCommand::LeaveMuc {
            account_jid: b.into(),
            room_jid: room.into(),
            status: Some("leaving".into()),
        }),
    )
    .await
    .expect("LeaveMuc on B must not stall behind A")
    .expect("LeaveMuc succeeded");

    let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
        .await
        .expect("leave presence");
    assert_eq!(stz.name, "presence");
    assert_eq!(stz.stanza_type.as_deref(), Some("unavailable"));
}

#[tokio::test]
async fn isolation_2_accounts_send_chat_state_composing_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-chatstate-comp");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_26 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_26.session.lock().await;
    tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(make_send_chat_state_cmd(
            b,
            "peer@example.com",
            "composing",
            false,
        )),
    )
    .await
    .expect("SendChatState on B must not stall behind A")
    .expect("SendChatState succeeded");

    let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
        .await
        .expect("chat state stanza");
    assert_eq!(stz.name, "message");
    assert!(stz.child_names.iter().any(|c| c == "composing"));
}

#[tokio::test]
async fn isolation_2_accounts_send_chat_state_active_and_paused_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-chatstate-multi");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_27 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_27.session.lock().await;
    for state in ["active", "paused", "inactive"] {
        tokio::time::timeout(
            Duration::from_millis(250),
            host.dispatch_command(make_send_chat_state_cmd(
                b,
                "peer@example.com",
                state,
                false,
            )),
        )
        .await
        .expect("SendChatState must not stall")
        .expect("SendChatState ok");

        let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
            .await
            .expect("chat state stanza");
        assert!(stz.child_names.iter().any(|c| c == state));
    }
}

#[tokio::test]
async fn isolation_2_accounts_mark_displayed_1to1_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-markdisp-1to1");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_28 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_28.session.lock().await;

    let cmd_fut = host.dispatch_command(CoreCommand::MarkDisplayed {
        account_jid: b.into(),
        conversation_jid: "peer@example.com".into(),
        stanza_id: "stz-42".into(),
        is_groupchat: false,
    });
    let srv_fut = async {
        let mut saw_marker_msg = false;
        let mut saw_mds_iq = false;
        for _ in 0..4 {
            let Some(stz) = next_non_sm_stanza(&mut sb, Duration::from_millis(250)).await else {
                break;
            };
            if stz.name == "message" && stz.child_names.iter().any(|c| c == "displayed") {
                saw_marker_msg = true;
            } else if stz.name == "iq" {
                let id = stz.id.unwrap_or_else(|| "iq".into());
                sb.send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{id}'/>"
                ))
                .unwrap();
                saw_mds_iq = true;
                break;
            }
        }
        (saw_marker_msg, saw_mds_iq)
    };
    let (res, (saw_msg, saw_iq)) =
        tokio::time::timeout(Duration::from_millis(400), futures_util::future::join(cmd_fut, srv_fut))
            .await
            .expect("MarkDisplayed on B must not stall behind A");
    let marker_val = res.expect("MarkDisplayed succeeded");
    assert_eq!(marker_val["last_read_stanza_id"], "stz-42");
    assert!(saw_msg, "1:1 MarkDisplayed must send XEP-0333 displayed message");
    assert!(saw_iq, "MarkDisplayed must publish XEP-0490 MDS IQ");
}

#[tokio::test]
async fn isolation_2_accounts_mark_displayed_groupchat_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-markdisp-gc");
    host.enable_pumps_for_tests();
    let (a, b, room) = (
        "alice@example.com",
        "bob@example.com",
        "chat@conference.example.com",
    );
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_29 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_29.session.lock().await;

    let cmd_fut = host.dispatch_command(CoreCommand::MarkDisplayed {
        account_jid: b.into(),
        conversation_jid: room.into(),
        stanza_id: "muc-stz-99".into(),
        is_groupchat: true,
    });
    let srv_fut = async {
        let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
            .await
            .expect("MDS PEP IQ");
        assert_eq!(stz.name, "iq");
        let id = stz.id.unwrap_or_else(|| "iq".into());
        sb.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{id}'/>"
        ))
        .unwrap();
    };
    let (res, ()) =
        tokio::time::timeout(Duration::from_millis(400), futures_util::future::join(cmd_fut, srv_fut))
            .await
            .expect("groupchat MarkDisplayed on B must not stall behind A");
    let marker_val = res.expect("MarkDisplayed succeeded");
    assert_eq!(marker_val["conversation_jid"], room);
    assert_eq!(marker_val["last_read_stanza_id"], "muc-stz-99");
}

#[tokio::test]
async fn isolation_2_accounts_set_presence_away_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-pres-away");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_30 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_30.session.lock().await;
    tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(make_set_presence_cmd(b, Some("away"), Some("Lunch"), None)),
    )
    .await
    .expect("SetPresence on B must not stall behind A")
    .expect("SetPresence succeeded");

    let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
        .await
        .expect("presence stanza");
    assert_eq!(stz.name, "presence");
    assert!(stz.child_names.iter().any(|c| c == "show"));
    assert!(stz.child_names.iter().any(|c| c == "status"));
    let fh = host.fast_handles_for(b).unwrap();
    assert_eq!(fh.snapshot_meta.own_presence_show.as_deref(), Some("away"));
    assert_eq!(
        fh.snapshot_meta.own_presence_status.as_deref(),
        Some("Lunch")
    );
}

#[tokio::test]
async fn isolation_2_accounts_set_presence_dnd_with_priority_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-pres-dnd");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_31 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_31.session.lock().await;
    tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(make_set_presence_cmd(b, Some("dnd"), Some("Focus"), Some(5))),
    )
    .await
    .expect("SetPresence dnd must not stall")
    .expect("SetPresence dnd ok");

    let stz = next_non_sm_stanza(&mut sb, Duration::from_millis(250))
        .await
        .expect("presence stanza");
    assert!(stz.child_names.iter().any(|c| c == "priority"));
    let fh = host.fast_handles_for(b).unwrap();
    assert_eq!(fh.snapshot_meta.own_presence_show.as_deref(), Some("dnd"));
}

#[tokio::test]
async fn isolation_2_accounts_set_csi_inactive_and_active_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-csi");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_32 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_32.session.lock().await;
    let r1 = tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(CoreCommand::SetCsi {
            account_jid: b.into(),
            active: false,
        }),
    )
    .await
    .expect("SetCsi(false) on B must not stall behind A")
    .expect("SetCsi(false) ok");
    assert_eq!(r1["active"], false);

    let r2 = tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(CoreCommand::SetCsi {
            account_jid: b.into(),
            active: true,
        }),
    )
    .await
    .expect("SetCsi(true) on B must not stall behind A")
    .expect("SetCsi(true) ok");
    assert_eq!(r2["active"], true);
}

#[tokio::test]
async fn isolation_2_accounts_load_messages_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-loadmsg");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    store_b
        .upsert_message(&make_msg_record(b, "peer@example.com", "m1", "peer@example.com", "one", 1000))
        .await
        .unwrap();
    store_b
        .upsert_message(&make_msg_record(b, "peer@example.com", "m2", "peer@example.com", "two", 2000))
        .await
        .unwrap();

    let _slot_guard_33 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_33.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::LoadMessages {
            account_jid: b.into(),
            conversation_jid: "peer@example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 10,
        }),
    )
    .await
    .expect("LoadMessages must not stall")
    .expect("LoadMessages ok");
    let arr = res.as_array().expect("array");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["body"], "one");
    assert_eq!(arr[1]["body"], "two");
}

#[tokio::test]
async fn isolation_2_accounts_load_messages_paginated_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-loadmsg-page");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    for i in 1..=5 {
        store_b
            .upsert_message(&make_msg_record(
                b,
                "peer@example.com",
                &format!("m{i}"),
                "peer@example.com",
                &format!("msg-{i}"),
                i * 1000,
            ))
            .await
            .unwrap();
    }

    let _slot_guard_34 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_34.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::LoadMessages {
            account_jid: b.into(),
            conversation_jid: "peer@example.com".into(),
            before_timestamp_ms: Some(4000),
            before_id: None,
            limit: 2,
        }),
    )
    .await
    .expect("LoadMessages paginated must not stall")
    .expect("LoadMessages ok");
    let arr = res.as_array().expect("array");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["id"], "m2");
    assert_eq!(arr[1]["id"], "m3");
}

#[tokio::test]
async fn isolation_2_accounts_search_messages_global_and_scoped_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-search");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    store_b
        .upsert_message(&make_msg_record(b, "c1@example.com", "s1", "c1@example.com", "quantum rocket", 1000))
        .await
        .unwrap();
    store_b
        .upsert_message(&make_msg_record(b, "c2@example.com", "s2", "c2@example.com", "quantum tea", 2000))
        .await
        .unwrap();

    let _slot_guard_35 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_35.session.lock().await;
    let all = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::SearchMessages {
            account_jid: b.into(),
            query: "quantum".into(),
            conversation_jid: None,
            limit: 10,
        }),
    )
    .await
    .expect("SearchMessages global must not stall")
    .expect("SearchMessages ok");
    assert_eq!(all.as_array().unwrap().len(), 2);

    let scoped = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::SearchMessages {
            account_jid: b.into(),
            query: "quantum".into(),
            conversation_jid: Some("c1@example.com".into()),
            limit: 10,
        }),
    )
    .await
    .expect("SearchMessages scoped must not stall")
    .expect("SearchMessages scoped ok");
    let hits = scoped.as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["id"], "s1");
}

#[tokio::test]
async fn isolation_2_accounts_list_bookmarks_cache_only_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-bookmarks");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    store_b
        .upsert_bookmark(&MucBookmarkRecord {
            room_jid: "rust@conference.example.com".into(),
            name: Some("Rust".into()),
            nick: Some("bob".into()),
            autojoin: true,
            password: None,
            notify_level: None,
        })
        .await
        .unwrap();

    let _slot_guard_36 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_36.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::ListBookmarks {
            account_jid: b.into(),
            cache_only: true,
        }),
    )
    .await
    .expect("ListBookmarks cache_only must not stall")
    .expect("ListBookmarks ok");
    let arr = res.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["room_jid"], "rust@conference.example.com");
}

#[tokio::test]
async fn isolation_2_accounts_set_draft_existing_conversation_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-draft-exist");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    store_b
        .upsert_conversation(&make_conv_record(b, "peer@example.com", ConversationKind::Chat, 0))
        .await
        .unwrap();

    let _slot_guard_37 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_37.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::SetDraft {
            account_jid: b.into(),
            conversation_jid: "peer@example.com".into(),
            draft_text: Some("work in progress".into()),
            is_groupchat: Some(false),
        }),
    )
    .await
    .expect("SetDraft must not stall")
    .expect("SetDraft ok");
    assert_eq!(res["draftText"], "work in progress");
    let conv = store_b.get_conversation("peer@example.com").await.unwrap().unwrap();
    assert_eq!(conv.draft_text.as_deref(), Some("work in progress"));
}

#[tokio::test]
async fn isolation_2_accounts_set_draft_clear_existing_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-draft-clear");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    let mut rec = make_conv_record(b, "peer@example.com", ConversationKind::Chat, 0);
    rec.draft_text = Some("old draft".into());
    store_b.upsert_conversation(&rec).await.unwrap();

    let _slot_guard_38 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_38.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::SetDraft {
            account_jid: b.into(),
            conversation_jid: "peer@example.com".into(),
            draft_text: Some(String::new()),
            is_groupchat: None,
        }),
    )
    .await
    .expect("SetDraft clear must not stall")
    .expect("SetDraft clear ok");
    assert!(res["draftText"].is_null());
    let conv = store_b.get_conversation("peer@example.com").await.unwrap().unwrap();
    assert!(conv.draft_text.is_none());
}

#[tokio::test]
async fn isolation_2_accounts_set_draft_new_conversation_fallback_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-draft-new");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_39 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_39.session.lock().await;
    // Conversation doesn't exist yet -> fast path returns None -> falls through to Account B's session.
    tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(CoreCommand::SetDraft {
            account_jid: b.into(),
            conversation_jid: "newroom@conference.example.com".into(),
            draft_text: Some("first draft".into()),
            is_groupchat: Some(true),
        }),
    )
    .await
    .expect("SetDraft new conv on B must not stall behind A")
    .expect("SetDraft new conv ok");
    let conv = store_b
        .get_conversation("newroom@conference.example.com")
        .await
        .unwrap()
        .expect("new conversation row created");
    assert_eq!(conv.kind, ConversationKind::Groupchat);
    assert_eq!(conv.draft_text.as_deref(), Some("first draft"));
}

#[tokio::test]
async fn isolation_2_accounts_get_cached_avatars_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-cached-av");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    let av = json!({
        "jid": "peer@example.com",
        "hash": "h123",
        "mediaType": "image/png",
        "dataBase64": "QUFB",
        "dataUrl": "data:image/png;base64,QUFB",
    });
    store_b
        .put_kv(KV_NS_AVATAR_CACHE, "peer@example.com", &serde_json::to_vec(&av).unwrap())
        .await
        .unwrap();

    let _slot_guard_40 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_40.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::GetCachedAvatars {
            account_jid: b.into(),
            jids: vec!["peer@example.com".into(), "absent@example.com".into()],
        }),
    )
    .await
    .expect("GetCachedAvatars must not stall")
    .expect("GetCachedAvatars ok");
    let s = res.to_string();
    assert!(s.contains("h123"));
}

#[tokio::test]
async fn isolation_2_accounts_fetch_avatar_cache_only_hit_and_miss_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-fetch-av");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    let av = json!({
        "jid": "peer@example.com",
        "hash": "sha1-hit",
        "dataUrl": "data:image/png;base64,SElU",
    });
    let miss = json!({
        "jid": "miss@example.com",
        "avatar": null,
        "cachedMissAtMs": 1_700_000_000_000i64,
    });
    store_b
        .put_kv(KV_NS_AVATAR_CACHE, "peer@example.com", &serde_json::to_vec(&av).unwrap())
        .await
        .unwrap();
    store_b
        .put_kv(KV_NS_AVATAR_CACHE, "miss@example.com", &serde_json::to_vec(&miss).unwrap())
        .await
        .unwrap();

    let _slot_guard_41 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_41.session.lock().await;
    let hit_res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::FetchAvatar {
            account_jid: b.into(),
            jid: "peer@example.com".into(),
            cache_only: true,
            force: false,
        }),
    )
    .await
    .expect("FetchAvatar hit must not stall")
    .expect("FetchAvatar hit ok");
    assert_eq!(hit_res["hash"], "sha1-hit");

    let miss_res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::FetchAvatar {
            account_jid: b.into(),
            jid: "miss@example.com".into(),
            cache_only: true,
            force: false,
        }),
    )
    .await
    .expect("FetchAvatar miss must not stall")
    .expect("FetchAvatar miss ok");
    assert!(miss_res["avatar"].is_null());
}

#[tokio::test]
async fn isolation_2_accounts_get_openpgp_status_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-pgp-status");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_42 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_42.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::GetOpenPgpStatus {
            account_jid: b.into(),
        }),
    )
    .await
    .expect("GetOpenPgpStatus must not stall")
    .expect("GetOpenPgpStatus ok");
    assert_eq!(res["hasKey"], false);
}

#[tokio::test]
async fn isolation_2_accounts_list_secondary_keys_on_b_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-sec-keys");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_43 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_43.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::ListSecondaryKeys {
            account_jid: b.into(),
        }),
    )
    .await
    .expect("ListSecondaryKeys must not stall")
    .expect("ListSecondaryKeys ok");
    assert!(res.is_array());
}

#[tokio::test]
async fn isolation_2_accounts_list_accounts_falls_back_to_fast_handles_for_locked_a_and_live_for_b()
{
    let (_dir, host, _, _) = make_host("iso-2a-list-accts");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_44 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_44.session.lock().await;
    let res = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::ListAccounts),
    )
    .await
    .expect("ListAccounts must not stall behind locked A")
    .expect("ListAccounts ok");
    let arr = res.as_array().expect("accounts array");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["accountJid"], a);
    assert_eq!(arr[1]["accountJid"], b);
    assert_eq!(arr[0]["status"]["state"], "connected");
    assert_eq!(arr[1]["status"]["state"], "connected");
}

#[tokio::test]
async fn isolation_2_accounts_verify_connection_force_ping_true_and_false_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-verify-conn");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_45 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_45.session.lock().await;
    let r_false = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::VerifyConnection {
            account_jid: b.into(),
            force_ping: false,
        }),
    )
    .await
    .expect("VerifyConnection(false) must not stall")
    .expect("ok");
    assert_eq!(r_false["ok"], true);
    assert!(!host.snapshot_single_account_state(b).unwrap().ping_due_now);

    let r_true = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::VerifyConnection {
            account_jid: b.into(),
            force_ping: true,
        }),
    )
    .await
    .expect("VerifyConnection(true) must not stall")
    .expect("ok");
    assert_eq!(r_true["ok"], true);
    assert!(host.snapshot_single_account_state(b).unwrap().ping_due_now);
}

#[tokio::test]
async fn isolation_2_accounts_get_snapshot_for_b_only_live_while_a_locked() {
    let (_dir, host, _, _) = make_host("iso-2a-snap-b");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_46 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_46.session.lock().await;
    let started = Instant::now();
    let val = tokio::time::timeout(
        Duration::from_millis(200),
        host.dispatch_command(CoreCommand::GetSnapshot {
            account_jid: Some(b.into()),
            recent_messages_limit: Some(10),
        }),
    )
    .await
    .expect("GetSnapshot(B) must not stall behind A")
    .expect("GetSnapshot(B) ok");
    assert_eq!(val["accounts"].as_array().unwrap().len(), 1);
    assert_eq!(val["accounts"][0]["accountJid"], b);
    assert!(started.elapsed() < Duration::from_millis(200));
}

#[tokio::test]
async fn isolation_2_accounts_get_snapshot_all_uses_fallback_for_a_and_live_for_b() {
    let (_dir, host, _, _) = make_host("iso-2a-snap-all");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;

    let _slot_guard_47 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_47.session.lock().await;
    let snap = tokio::time::timeout(
        Duration::from_millis(250),
        host.build_snapshot_preferring_live(None, 20),
    )
    .await
    .expect("GetSnapshot(all) must fall back for A at 25ms and finish promptly")
    .expect("snapshot ok");
    assert_eq!(snap.accounts.len(), 2);
    assert_eq!(snap.accounts[0].account_jid, a);
    assert_eq!(snap.accounts[1].account_jid, b);
}

#[tokio::test]
async fn isolation_3_accounts_a_locked_b_and_c_dispatch_commands_concurrently() {
    let (_dir, host, _, _) = make_host("iso-3a-cmd");
    host.enable_pumps_for_tests();
    let (a, b, c) = ("a@example.com", "b@example.com", "c@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let (mut sc, _) = connect_mock_account_e2e(&host, c, "desk").await;

    let _slot_guard_48 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_48.session.lock().await;
    let (rb, rc) = tokio::time::timeout(
        Duration::from_millis(300),
        futures_util::future::join(
            host.dispatch_command(make_send_message_cmd(b, "p1@example.com", "from b", false)),
            host.dispatch_command(make_send_message_cmd(c, "p2@example.com", "from c", false)),
        ),
    )
    .await
    .expect("B and C commands must not stall behind A");
    rb.expect("B ok");
    rc.expect("C ok");

    assert_eq!(
        next_non_sm_stanza(&mut sb, Duration::from_millis(250))
            .await
            .unwrap()
            .name,
        "message"
    );
    assert_eq!(
        next_non_sm_stanza(&mut sc, Duration::from_millis(250))
            .await
            .unwrap()
            .name,
        "message"
    );
}

#[tokio::test]
async fn isolation_3_accounts_a_locked_b_and_c_receive_inbound_messages_via_pumps() {
    let (_dir, host, _, _) = make_host("iso-3a-rx");
    host.enable_pumps_for_tests();
    let (a, b, c) = ("a@example.com", "b@example.com", "c@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let (sc, _) = connect_mock_account_e2e(&host, c, "desk").await;
    let mut sub = host.event_bus.subscribe();

    let _slot_guard_49 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_49.session.lock().await;
    send_chat_msg(&sb, "rx-b", "p@example.com/r", "b@example.com/desk", "hi b");
    send_chat_msg(&sc, "rx-c", "p@example.com/r", "c@example.com/desk", "hi c");

    let (mut got_b, mut got_c) = (false, false);
    let _ = tokio::time::timeout(Duration::from_millis(300), async {
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MessageReceived {
                account_jid,
                message,
                ..
            } = ev
            {
                if account_jid == b && message.body == "hi b" {
                    got_b = true;
                }
                if account_jid == c && message.body == "hi c" {
                    got_c = true;
                }
                if got_b && got_c {
                    break;
                }
            }
        }
    })
    .await;
    assert!(got_b && got_c);
}

#[tokio::test]
async fn isolation_3_accounts_a_and_b_locked_c_stays_responsive_for_muc_and_messaging() {
    let (_dir, host, _, _) = make_host("iso-3a-ab-locked");
    host.enable_pumps_for_tests();
    let (a, b, c) = ("a@example.com", "b@example.com", "c@example.com");
    let room = "solo@conference.example.com";
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let (mut sc, _) = connect_mock_account_e2e(&host, c, "desk").await;
    let mut sub = host.event_bus.subscribe();

    let _slot_guard_50 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_50.session.lock().await;
    let _slot_guard_51 = host.require_slot(b).unwrap();
    let _lock_b = _slot_guard_51.session.lock().await;

    tokio::time::timeout(
        Duration::from_millis(250),
        host.dispatch_command(CoreCommand::JoinMuc {
            account_jid: c.into(),
            room_jid: room.into(),
            nick: "charlie".into(),
            password: None,
            max_stanzas: Some(0),
        }),
    )
    .await
    .expect("C JoinMuc must not stall")
    .expect("C JoinMuc ok");
    let _ = next_non_sm_stanza(&mut sc, Duration::from_millis(250)).await;
    send_muc_110(&sc, room, "charlie", "c@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, c, room, Duration::from_millis(250)).await,
        Some("charlie".to_string())
    );
}

#[tokio::test]
async fn isolation_4_accounts_a_locked_b_c_d_parallel_send_and_receive() {
    let (_dir, host, _, _) = make_host("iso-4a-par");
    host.enable_pumps_for_tests();
    let accts = [
        "a@example.com",
        "b@example.com",
        "c@example.com",
        "d@example.com",
    ];
    let (_sa, _) = connect_mock_account_e2e(&host, accts[0], "desk").await;
    let (mut sb, _) = connect_mock_account_e2e(&host, accts[1], "desk").await;
    let (mut sc, _) = connect_mock_account_e2e(&host, accts[2], "desk").await;
    let (mut sd, _) = connect_mock_account_e2e(&host, accts[3], "desk").await;
    let mut sub = host.event_bus.subscribe();

    let _slot_guard_52 = host.require_slot(accts[0]).unwrap();
    let _lock_a = _slot_guard_52.session.lock().await;

    let (rb, rc, rd) = tokio::time::timeout(Duration::from_millis(350), async {
        tokio::join!(
            host.dispatch_command(make_send_message_cmd(accts[1], "p@example.com", "b-out", false)),
            host.dispatch_command(make_send_message_cmd(accts[2], "p@example.com", "c-out", false)),
            host.dispatch_command(make_send_message_cmd(accts[3], "p@example.com", "d-out", false)),
        )
    })
    .await
    .expect("B/C/D parallel sends must not stall behind A");
    rb.unwrap();
    rc.unwrap();
    rd.unwrap();

    for (srv, id, to_acct) in [
        (&mut sb, "in-b", accts[1]),
        (&mut sc, "in-c", accts[2]),
        (&mut sd, "in-d", accts[3]),
    ] {
        assert_eq!(
            next_non_sm_stanza(srv, Duration::from_millis(250))
                .await
                .unwrap()
                .name,
            "message"
        );
        send_chat_msg(srv, id, "p@example.com/r", &format!("{to_acct}/desk"), id);
    }

    let mut received = std::collections::HashSet::new();
    let _ = tokio::time::timeout(Duration::from_millis(350), async {
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MessageReceived {
                account_jid,
                message,
                ..
            } = ev
            {
                received.insert((account_jid, message.body));
                if received.len() == 3 {
                    break;
                }
            }
        }
    })
    .await;
    assert_eq!(received.len(), 3);
}

#[tokio::test]
async fn isolation_4_accounts_a_locked_b_c_d_parallel_fast_path_reads() {
    let (_dir, host, _, _) = make_host("iso-4a-fast");
    let accts = [
        "a@example.com",
        "b@example.com",
        "c@example.com",
        "d@example.com",
    ];
    for acct in accts {
        let (_s, store) = connect_mock_account_e2e(&host, acct, "desk").await;
        store
            .upsert_message(&make_msg_record(
                acct,
                "peer@example.com",
                &format!("msg-{acct}"),
                "peer@example.com",
                &format!("payload-{acct}"),
                1000,
            ))
            .await
            .unwrap();
    }

    let _slot_guard_53 = host.require_slot(accts[0]).unwrap();
    let _lock_a = _slot_guard_53.session.lock().await;
    let (ra, rb, rc, rd) = tokio::time::timeout(Duration::from_millis(250), async {
        tokio::join!(
            host.dispatch_command(CoreCommand::LoadMessages {
                account_jid: accts[0].into(),
                conversation_jid: "peer@example.com".into(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 10,
            }),
            host.dispatch_command(CoreCommand::LoadMessages {
                account_jid: accts[1].into(),
                conversation_jid: "peer@example.com".into(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 10,
            }),
            host.dispatch_command(CoreCommand::LoadMessages {
                account_jid: accts[2].into(),
                conversation_jid: "peer@example.com".into(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 10,
            }),
            host.dispatch_command(CoreCommand::LoadMessages {
                account_jid: accts[3].into(),
                conversation_jid: "peer@example.com".into(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 10,
            }),
        )
    })
    .await
    .expect("all 4 fast-path reads must succeed immediately");
    for (idx, res) in [ra, rb, rc, rd].into_iter().enumerate() {
        let arr = res.unwrap();
        assert_eq!(arr[0]["body"], format!("payload-{}", accts[idx]));
    }
}

#[tokio::test]
async fn isolation_4_accounts_disconnect_one_account_leaves_three_unaffected() {
    let (_dir, host, _, _) = make_host("iso-4a-disc1");
    host.enable_pumps_for_tests();
    let accts = [
        "a@example.com",
        "b@example.com",
        "c@example.com",
        "d@example.com",
    ];
    let (_sa, _) = connect_mock_account_e2e(&host, accts[0], "desk").await;
    let (sb, _) = connect_mock_account_e2e(&host, accts[1], "desk").await;
    let (sc, _) = connect_mock_account_e2e(&host, accts[2], "desk").await;
    let (sd, _) = connect_mock_account_e2e(&host, accts[3], "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: accts[0].into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();
    assert!(!host.is_desired_connected(accts[0]));
    for acct in &accts[1..] {
        assert!(host.is_desired_connected(acct));
    }

    send_chat_msg(&sb, "m-b", "p@example.com/r", "b@example.com/desk", "still-b");
    send_chat_msg(&sc, "m-c", "p@example.com/r", "c@example.com/desk", "still-c");
    send_chat_msg(&sd, "m-d", "p@example.com/r", "d@example.com/desk", "still-d");

    let mut count = 0usize;
    let _ = tokio::time::timeout(Duration::from_millis(300), async {
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MessageReceived { .. }) {
                count += 1;
                if count == 3 {
                    break;
                }
            }
        }
    })
    .await;
    assert_eq!(count, 3);
}

#[tokio::test]
async fn isolation_4_accounts_remove_one_account_leaves_three_pumps_and_stores_intact() {
    let (_dir, host, _, _) = make_host("iso-4a-rem1");
    host.enable_pumps_for_tests();
    let accts = [
        "a@example.com",
        "b@example.com",
        "c@example.com",
        "d@example.com",
    ];
    let (_sa, _) = connect_mock_account_e2e(&host, accts[0], "desk").await;
    let (sb, _) = connect_mock_account_e2e(&host, accts[1], "desk").await;
    let (sc, _) = connect_mock_account_e2e(&host, accts[2], "desk").await;
    let (sd, _) = connect_mock_account_e2e(&host, accts[3], "desk").await;

    host.dispatch_command(CoreCommand::RemoveAccount {
        account_jid: accts[0].into(),
        purge_data: false,
        preserve_openpgp_keys: true,
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    assert_eq!(host.idle_status().resident_accounts, 3);
    assert!(host.get_slot(accts[0]).is_none());
    assert!(host.fast_handles_for(accts[0]).is_none());

    let mut sub = host.event_bus.subscribe();
    send_chat_msg(&sb, "r-b", "p@example.com/r", "b@example.com/desk", "ok-b");
    send_chat_msg(&sc, "r-c", "p@example.com/r", "c@example.com/desk", "ok-c");
    send_chat_msg(&sd, "r-d", "p@example.com/r", "d@example.com/desk", "ok-d");

    let mut count = 0usize;
    let _ = tokio::time::timeout(Duration::from_millis(300), async {
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MessageReceived { .. }) {
                count += 1;
                if count == 3 {
                    break;
                }
            }
        }
    })
    .await;
    assert_eq!(count, 3);
}

#[tokio::test]
async fn isolation_cross_account_store_data_never_leaks_between_accounts() {
    let (_dir, host, _, _) = make_host("iso-noleak");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, store_a) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    store_a
        .upsert_message(&make_msg_record(a, "peer@example.com", "secret-a", "peer@example.com", "alice-only-token", 1000))
        .await
        .unwrap();
    store_b
        .upsert_message(&make_msg_record(b, "peer@example.com", "secret-b", "peer@example.com", "bob-only-token", 1000))
        .await
        .unwrap();

    let search_b = host
        .dispatch_command(CoreCommand::SearchMessages {
            account_jid: b.into(),
            query: "alice-only-token".into(),
            conversation_jid: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert!(search_b.as_array().unwrap().is_empty());

    let search_a = host
        .dispatch_command(CoreCommand::SearchMessages {
            account_jid: a.into(),
            query: "bob-only-token".into(),
            conversation_jid: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert!(search_a.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn isolation_same_account_local_fast_paths_bypass_own_locked_session() {
    let (_dir, host, _, _) = make_host("iso-own-fast");
    let a = "alice@example.com";
    let (_sa, store_a) = connect_mock_account_e2e(&host, a, "desk").await;

    store_a
        .upsert_conversation(&make_conv_record(a, "peer@example.com", ConversationKind::Chat, 0))
        .await
        .unwrap();
    store_a
        .upsert_message(&make_msg_record(a, "peer@example.com", "id1", "peer@example.com", "needle", 1000))
        .await
        .unwrap();
    store_a
        .upsert_bookmark(&MucBookmarkRecord {
            room_jid: "room@conference.example.com".into(),
            name: None,
            nick: None,
            autojoin: false,
            password: None,
            notify_level: None,
        })
        .await
        .unwrap();

    // Hold Account A's OWN session lock.
    let _slot_guard_54 = host.require_slot(a).unwrap();
    let _lock_a = _slot_guard_54.session.lock().await;
    let started = Instant::now();

    assert!(host
        .dispatch_command(CoreCommand::GetOpenPgpStatus { account_jid: a.into() })
        .await
        .is_ok());
    assert!(host
        .dispatch_command(CoreCommand::ListSecondaryKeys { account_jid: a.into() })
        .await
        .is_ok());
    assert_eq!(
        host.dispatch_command(CoreCommand::LoadMessages {
            account_jid: a.into(),
            conversation_jid: "peer@example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 10,
        })
        .await
        .unwrap()
        .as_array()
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        host.dispatch_command(CoreCommand::SearchMessages {
            account_jid: a.into(),
            query: "needle".into(),
            conversation_jid: None,
            limit: 10,
        })
        .await
        .unwrap()
        .as_array()
        .unwrap()
        .len(),
        1
    );
    assert_eq!(
        host.dispatch_command(CoreCommand::ListBookmarks {
            account_jid: a.into(),
            cache_only: true,
        })
        .await
        .unwrap()
        .as_array()
        .unwrap()
        .len(),
        1
    );
    assert!(host
        .dispatch_command(CoreCommand::SetDraft {
            account_jid: a.into(),
            conversation_jid: "peer@example.com".into(),
            draft_text: Some("fast draft".into()),
            is_groupchat: None,
        })
        .await
        .is_ok());
    assert!(host
        .dispatch_command(CoreCommand::GetCachedAvatars {
            account_jid: a.into(),
            jids: vec!["peer@example.com".into()],
        })
        .await
        .is_ok());
    assert!(host
        .dispatch_command(CoreCommand::FetchAvatar {
            account_jid: a.into(),
            jid: "peer@example.com".into(),
            cache_only: true,
            force: false,
        })
        .await
        .is_ok());
    assert!(started.elapsed() < Duration::from_millis(200));
}

#[tokio::test]
async fn isolation_command_priority_guard_wakes_idle_pump_without_blocking_sibling_pump() {
    let (_dir, host, _, _) = make_host("iso-prio-guard");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let mut sub = host.event_bus.subscribe();

    // Give both pumps time to enter their idle `tokio::select!`.
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Enter command priority guard on A (pausing ONLY A's pump).
    let slot_a = host.require_slot(a).unwrap();
    let _cmd_guard_a = slot_a.enter_command();
    assert_eq!(slot_a.pending_commands.load(Ordering::SeqCst), 1);

    // B's pump must still receive inbound stanzas immediately!
    send_chat_msg(&sb, "b-while-a-cmd", "p@example.com/r", "bob@example.com/desk", "live");
    let got_b = tokio::time::timeout(Duration::from_millis(250), async {
        while let Some(ev) = sub.next().await {
            if matches!(
                ev,
                CoreEvent::MessageReceived { ref account_jid, ref message, .. }
                if account_jid == b && message.id == "b-while-a-cmd"
            ) {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(got_b);

    drop(_cmd_guard_a);
    assert_eq!(slot_a.pending_commands.load(Ordering::SeqCst), 0);
}

// =============================================================================
// SECTION 3: Per-Account Burst Draining & MUC Priority Window (24 tests)
// =============================================================================

#[tokio::test]
async fn burst_2_accounts_50_messages_on_a_while_b_idle_drains_fast() {
    let (_dir, host, _, _) = make_host("burst-2a-50");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let mut sub = host.event_bus.subscribe();

    let started = Instant::now();
    for i in 0..50usize {
        send_chat_msg(
            &sa,
            &format!("b2-{i}"),
            "peer@example.com/r",
            "alice@example.com/desk",
            &format!("msg {i}"),
        );
    }

    let count = tokio::time::timeout(Duration::from_millis(500), async {
        let mut n = 0usize;
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MessageReceived { ref account_jid, .. } if account_jid == a)
            {
                n += 1;
                if n == 50 {
                    break;
                }
            }
        }
        n
    })
    .await
    .expect("50 messages must drain fast");
    assert_eq!(count, 50);
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[tokio::test]
async fn burst_2_accounts_50_messages_simultaneous_on_both_a_and_b() {
    let (_dir, host, _, _) = make_host("burst-2a-100");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..50usize {
        send_chat_msg(&sa, &format!("a-{i}"), "p@example.com/r", "alice@example.com/desk", &format!("a{i}"));
        send_chat_msg(&sb, &format!("b-{i}"), "p@example.com/r", "bob@example.com/desk", &format!("b{i}"));
    }

    let (ca, cb) = tokio::time::timeout(Duration::from_millis(800), async {
        let (mut na, mut nb) = (0usize, 0usize);
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MessageReceived { account_jid, .. } = ev {
                if account_jid == a {
                    na += 1;
                } else if account_jid == b {
                    nb += 1;
                }
                if na == 50 && nb == 50 {
                    break;
                }
            }
        }
        (na, nb)
    })
    .await
    .expect("100 simultaneous burst messages across 2 accounts must drain");
    assert_eq!((ca, cb), (50, 50));
}

#[tokio::test]
async fn burst_3_accounts_50_messages_each_150_total_drains_fast() {
    let (_dir, host, _, _) = make_host("burst-3a-150");
    host.enable_pumps_for_tests();
    let accts = ["a@example.com", "b@example.com", "c@example.com"];
    let mut servers = Vec::new();
    for acct in accts {
        let (s, _) = connect_mock_account_e2e(&host, acct, "desk").await;
        servers.push(s);
    }
    let mut sub = host.event_bus.subscribe();

    for i in 0..50usize {
        for (idx, acct) in accts.iter().enumerate() {
            send_chat_msg(
                &servers[idx],
                &format!("a{idx}-{i}"),
                "peer@example.com/r",
                &format!("{acct}/desk"),
                &format!("body-{idx}-{i}"),
            );
        }
    }

    let counts = tokio::time::timeout(Duration::from_millis(1200), async {
        let mut map: HashMap<String, usize> = HashMap::new();
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MessageReceived { account_jid, .. } = ev {
                *map.entry(account_jid).or_insert(0) += 1;
                if accts.iter().all(|a| map.get(*a).copied().unwrap_or(0) == 50) {
                    break;
                }
            }
        }
        map
    })
    .await
    .expect("150 messages across 3 accounts must drain");
    for acct in accts {
        assert_eq!(counts.get(acct).copied(), Some(50));
    }
}

#[tokio::test]
async fn burst_4_accounts_50_messages_each_200_total_drains_fast() {
    let (_dir, host, _, _) = make_host("burst-4a-200");
    host.enable_pumps_for_tests();
    let accts = [
        "a@example.com",
        "b@example.com",
        "c@example.com",
        "d@example.com",
    ];
    let mut servers = Vec::new();
    for acct in accts {
        let (s, _) = connect_mock_account_e2e(&host, acct, "desk").await;
        servers.push(s);
    }
    let mut sub = host.event_bus.subscribe();

    for i in 0..50usize {
        for (idx, acct) in accts.iter().enumerate() {
            send_chat_msg(
                &servers[idx],
                &format!("q{idx}-{i}"),
                "peer@example.com/r",
                &format!("{acct}/desk"),
                &format!("q-{idx}-{i}"),
            );
        }
    }

    let counts = tokio::time::timeout(Duration::from_millis(1500), async {
        let mut map: HashMap<String, usize> = HashMap::new();
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MessageReceived { account_jid, .. } = ev {
                *map.entry(account_jid).or_insert(0) += 1;
                if accts.iter().all(|a| map.get(*a).copied().unwrap_or(0) == 50) {
                    break;
                }
            }
        }
        map
    })
    .await
    .expect("200 messages across 4 accounts must drain");
    for acct in accts {
        assert_eq!(counts.get(acct).copied(), Some(50));
    }
}

#[tokio::test]
async fn burst_single_account_100_messages_preserves_exact_order_and_count() {
    let (_dir, host, _, _) = make_host("burst-1a-100-ord");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..100usize {
        send_chat_msg(
            &sa,
            &format!("ord-{i:03}"),
            "peer@example.com/r",
            "alice@example.com/desk",
            &format!("seq-{i}"),
        );
    }

    let ids = tokio::time::timeout(Duration::from_millis(800), async {
        let mut out = Vec::with_capacity(100);
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MessageReceived {
                account_jid,
                message,
                ..
            } = ev
            {
                if account_jid == a {
                    out.push(message.id);
                    if out.len() == 100 {
                        break;
                    }
                }
            }
        }
        out
    })
    .await
    .expect("100 ordered messages must drain");
    assert_eq!(ids.len(), 100);
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(id, &format!("ord-{i:03}"));
    }
}

#[tokio::test]
async fn burst_mixed_presence_and_message_stanzas_updates_both_store_and_fast_handles() {
    let (_dir, host, _, _) = make_host("burst-mixed-pm");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (sa, store) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..15usize {
        sa.send_raw(&format!(
            "<presence xmlns='jabber:client' from='c{i}@example.com/desk' to='{a}/desk'>\
                <show>chat</show><status>hi {i}</status>\
            </presence>"
        ))
        .unwrap();
        send_chat_msg(
            &sa,
            &format!("mix-{i}"),
            &format!("c{i}@example.com/desk"),
            &format!("{a}/desk"),
            &format!("hello {i}"),
        );
    }

    let (msgs, pres) = tokio::time::timeout(Duration::from_millis(600), async {
        let (mut m, mut p) = (0usize, 0usize);
        while let Some(ev) = sub.next().await {
            match ev {
                CoreEvent::MessageReceived { ref account_jid, .. } if account_jid == a => m += 1,
                CoreEvent::PresenceUpdated { ref account_jid, .. } if account_jid == a => p += 1,
                _ => {}
            }
            if m == 15 && p == 15 {
                break;
            }
        }
        (m, p)
    })
    .await
    .expect("mixed presence + message burst must complete");
    assert_eq!((msgs, pres), (15, 15));

    let _slot_guard_55 = host.require_slot(a).unwrap();
    let _g = _slot_guard_55.session.lock().await;
    let fh = host.fast_handles_for(a).unwrap();
    assert_eq!(fh.snapshot_meta.contact_presences.len(), 15);
    drop(_g);
    let loaded = store
        .list_messages(&MessagePageQuery {
            conversation_jid: "c0@example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(loaded.len(), 1);
}

#[tokio::test]
async fn burst_mixed_presence_message_and_iq_ping_stanzas_handled_in_one_burst() {
    let (_dir, host, _, _) = make_host("burst-mixed-pmi");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (mut sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..5usize {
        sa.send_raw(&format!(
            "<presence xmlns='jabber:client' from='p{i}@example.com/r' to='{a}/desk'/>"
        ))
        .unwrap();
        sa.send_raw(&format!(
            "<iq xmlns='jabber:client' type='get' id='srv-ping-{i}' from='example.com' to='{a}/desk'>\
                <ping xmlns='urn:xmpp:ping'/>\
            </iq>"
        ))
        .unwrap();
        send_chat_msg(
            &sa,
            &format!("pmi-{i}"),
            "peer@example.com/r",
            &format!("{a}/desk"),
            &format!("body {i}"),
        );
    }

    // All 5 server ping IQs must receive `<iq type='result'/>` pongs back.
    let mut pongs = 0usize;
    for _ in 0..5 {
        let stz = next_non_sm_stanza(&mut sa, Duration::from_millis(400))
            .await
            .expect("pong IQ reply");
        assert_eq!(stz.name, "iq");
        assert_eq!(stz.stanza_type.as_deref(), Some("result"));
        pongs += 1;
    }
    assert_eq!(pongs, 5);

    let msg_count = tokio::time::timeout(Duration::from_millis(400), async {
        let mut n = 0usize;
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MessageReceived { ref account_jid, .. } if account_jid == a)
            {
                n += 1;
                if n == 5 {
                    break;
                }
            }
        }
        n
    })
    .await
    .expect("5 messages drained alongside pings");
    assert_eq!(msg_count, 5);
}

#[tokio::test]
async fn burst_muc_occupants_plus_110_plus_groupchat_messages_in_single_burst() {
    let (_dir, host, _, _) = make_host("burst-muc-full");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let room = "allhands@conference.example.com";
    let (mut sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: a.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(20),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut sa, Duration::from_millis(250)).await;

    for i in 0..10usize {
        send_muc_occupant(&sa, room, &format!("user{i}"), "alice@example.com/desk", None);
    }
    send_muc_110(&sa, room, "alice", "alice@example.com/desk");
    for i in 0..10usize {
        sa.send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='gc-{i}' \
                from='{room}/user{i}' to='{a}/desk'><body>room msg {i}</body></message>"
        ))
        .unwrap();
    }

    let (joined, gc_msgs) = tokio::time::timeout(Duration::from_millis(600), async {
        let (mut j, mut m) = (false, 0usize);
        while let Some(ev) = sub.next().await {
            match ev {
                CoreEvent::MucJoined { ref room_jid, .. } if room_jid == room => j = true,
                CoreEvent::MessageReceived { ref message, .. }
                    if message.conversation_jid == room =>
                {
                    m += 1
                }
                _ => {}
            }
            if j && m == 10 {
                break;
            }
        }
        (j, m)
    })
    .await
    .expect("MUC burst must drain");
    assert!(joined);
    assert_eq!(gc_msgs, 10);

    let _slot_guard_56 = host.require_slot(a).unwrap();
    let _g = _slot_guard_56.session.lock().await;
    let fh = host.fast_handles_for(a).unwrap();
    assert_eq!(fh.snapshot_meta.occupants_by_room[room].len(), 11);
    assert_eq!(
        fh.snapshot_meta.joined_mucs.get(room).map(String::as_str),
        Some("alice")
    );
}

#[tokio::test]
async fn burst_presences_for_20_contacts_multi_resource_all_reflected_in_fast_handles() {
    let (_dir, host, _, _) = make_host("burst-20-pres");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..20usize {
        for res in ["phone", "laptop"] {
            sa.send_raw(&format!(
                "<presence xmlns='jabber:client' from='friend{i}@example.com/{res}' to='{a}/desk'/>"
            ))
            .unwrap();
        }
    }

    let seen = tokio::time::timeout(Duration::from_millis(600), async {
        let mut n = 0usize;
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::PresenceUpdated { ref account_jid, .. } if account_jid == a)
            {
                n += 1;
                if n == 40 {
                    break;
                }
            }
        }
        n
    })
    .await
    .expect("40 multi-resource presences must drain");
    assert_eq!(seen, 40);

    let _slot_guard_57 = host.require_slot(a).unwrap();
    let _g = _slot_guard_57.session.lock().await;
    let fh = host.fast_handles_for(a).unwrap();
    assert_eq!(fh.snapshot_meta.contact_presences.len(), 20);
    for i in 0..20usize {
        assert_eq!(
            fh.snapshot_meta.contact_presences[&format!("friend{i}@example.com")].len(),
            2
        );
    }
}

#[tokio::test]
async fn burst_exceeding_max_burst_events_16_yields_to_pending_command_mid_burst() {
    let (_dir, host, _, _) = make_host("burst-preempt-16");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (mut sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..40usize {
        send_chat_msg(
            &sa,
            &format!("pre-{i}"),
            "peer@example.com/r",
            "alice@example.com/desk",
            &format!("burst {i}"),
        );
    }

    // Dispatch an interactive command concurrently with the 40-stanza burst!
    let send_res = tokio::time::timeout(
        Duration::from_millis(400),
        host.dispatch_command(make_send_message_cmd(a, "peer@example.com", "urgent", false)),
    )
    .await
    .expect("SendMessage must preempt cleanly mid-burst")
    .expect("SendMessage ok");
    assert_eq!(send_res["body"], "urgent");

    let out_stz = next_non_sm_stanza(&mut sa, Duration::from_millis(250))
        .await
        .expect("outgoing message reached server");
    assert_eq!(out_stz.name, "message");

    // All 40 inbound messages must also finish draining with zero loss.
    let rx = tokio::time::timeout(Duration::from_millis(600), async {
        let mut n = 0usize;
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MessageReceived { ref account_jid, .. } if account_jid == a)
            {
                n += 1;
                if n == 40 {
                    break;
                }
            }
        }
        n
    })
    .await
    .expect("all 40 messages must still drain");
    assert_eq!(rx, 40);
}

#[tokio::test]
async fn burst_chat_states_and_messages_interleaved_delivers_all_events() {
    let (_dir, host, _, _) = make_host("burst-chatstates");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..10usize {
        sa.send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='peer@example.com/r' to='{a}/desk'>\
                <composing xmlns='http://jabber.org/protocol/chatstates'/>\
            </message>"
        ))
        .unwrap();
        send_chat_msg(
            &sa,
            &format!("cs-{i}"),
            "peer@example.com/r",
            &format!("{a}/desk"),
            &format!("typed {i}"),
        );
    }

    let (cs, msgs) = tokio::time::timeout(Duration::from_millis(500), async {
        let (mut c, mut m) = (0usize, 0usize);
        while let Some(ev) = sub.next().await {
            match ev {
                CoreEvent::ChatStateReceived { .. } => c += 1,
                CoreEvent::MessageReceived { .. } => m += 1,
                _ => {}
            }
            if c == 10 && m == 10 {
                break;
            }
        }
        (c, m)
    })
    .await
    .expect("10 chat states + 10 messages must arrive");
    assert_eq!((cs, msgs), (10, 10));
}

#[tokio::test]
async fn burst_receipts_and_messages_interleaved_updates_delivery_states() {
    let (_dir, host, _, _) = make_host("burst-receipts");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (sa, store) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    for i in 0..8usize {
        let mut rec = make_msg_record(
            a,
            "peer@example.com",
            &format!("out-{i}"),
            a,
            &format!("sent {i}"),
            1000 + i as i64,
        );
        rec.outgoing = true;
        rec.delivery_state = DeliveryState::Sent;
        store.upsert_message(&rec).await.unwrap();
    }

    for i in 0..8usize {
        sa.send_raw(&format!(
            "<message xmlns='jabber:client' from='peer@example.com/r' to='{a}/desk'>\
                <received xmlns='urn:xmpp:receipts' id='out-{i}'/>\
            </message>"
        ))
        .unwrap();
    }

    let receipts = tokio::time::timeout(Duration::from_millis(500), async {
        let mut n = 0usize;
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::ReceiptReceived { ref account_jid, .. } if account_jid == a)
            {
                n += 1;
                if n == 8 {
                    break;
                }
            }
        }
        n
    })
    .await
    .expect("8 receipts must arrive");
    assert_eq!(receipts, 8);
}

#[tokio::test]
async fn burst_across_3_accounts_with_eof_on_one_does_not_drop_stanzas_on_others() {
    let (_dir, host, _, _) = make_host("burst-3a-eof1");
    host.enable_pumps_for_tests();
    let (a, b, c) = ("a@example.com", "b@example.com", "c@example.com");
    let (mut sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let (sb, _) = connect_mock_account_e2e(&host, b, "desk").await;
    let (sc, _) = connect_mock_account_e2e(&host, c, "desk").await;
    let mut sub = host.event_bus.subscribe();

    sa.close();
    for i in 0..25usize {
        send_chat_msg(&sb, &format!("eb-{i}"), "p@example.com/r", "b@example.com/desk", "ok");
        send_chat_msg(&sc, &format!("ec-{i}"), "p@example.com/r", "c@example.com/desk", "ok");
    }

    let (cb, cc) = tokio::time::timeout(Duration::from_millis(600), async {
        let (mut nb, mut nc) = (0usize, 0usize);
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MessageReceived { account_jid, .. } = ev {
                if account_jid == b {
                    nb += 1;
                } else if account_jid == c {
                    nc += 1;
                }
                if nb == 25 && nc == 25 {
                    break;
                }
            }
        }
        (nb, nc)
    })
    .await
    .expect("B and C bursts must complete despite A EOF");
    assert_eq!((cb, cc), (25, 25));
}

#[tokio::test]
async fn burst_muc_subject_and_messages_updates_subject_in_fast_handles() {
    let (_dir, host, _, _) = make_host("burst-muc-subj");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let room = "topic@conference.example.com";
    let (mut sa, _) = connect_mock_account_e2e(&host, a, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.dispatch_command(CoreCommand::JoinMuc {
        account_jid: a.into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let _ = next_non_sm_stanza(&mut sa, Duration::from_millis(250)).await;
    send_muc_110(&sa, room, "alice", "alice@example.com/desk");
    sa.send_raw(&format!(
        "<message xmlns='jabber:client' type='groupchat' from='{room}/mod' to='{a}/desk'>\
            <subject>Release v2.0</subject>\
        </message>"
    ))
    .unwrap();

    let saw_subj = tokio::time::timeout(Duration::from_millis(300), async {
        while let Some(ev) = sub.next().await {
            if let CoreEvent::MucSubjectChanged {
                room_jid, subject, ..
            } = ev
            {
                if room_jid == room && subject == "Release v2.0" {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(saw_subj);

    // Apply via fast handles event sync and verify subject persists.
    let seq = host.event_bus.current_seq() + 1;
    host.apply_event_to_fast_handles(
        seq,
        &CoreEvent::MucSubjectChanged {
            account_jid: a.into(),
            room_jid: room.into(),
            subject: "Release v2.0".into(),
            from: Some(format!("{room}/mod")),
        },
    );
    let fh = host.fast_handles_for(a).unwrap();
    assert_eq!(
        fh.snapshot_meta.muc_subjects.get(room).map(String::as_str),
        Some("Release v2.0")
    );
}

#[tokio::test]
async fn muc_priority_window_defers_phase_b_until_110_single_room() {
    let (_dir, host, _, _) = make_host("prio-1room");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let room = "prio1@conference.example.com";
    let bm = MucBookmarkRecord {
        room_jid: room.into(),
        name: Some("P1".into()),
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![bm]).await;
    let mut sub = host.event_bus.subscribe();
    host.register_connected_account(a);

    assert!(
        next_non_sm_stanza(&mut server, Duration::from_millis(120))
            .await
            .is_none(),
        "Phase-B must stay deferred while awaiting MUC 110"
    );

    send_muc_110(&server, room, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, a, room, Duration::from_millis(250))
        .await
        .is_some());

    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B must resume immediately after 110");
    assert_eq!(iq.name, "iq");
}

#[tokio::test]
async fn muc_priority_window_defers_phase_b_across_two_rooms_until_both_110_arrive() {
    let (_dir, host, _, _) = make_host("prio-2rooms");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let r1 = "p2-one@conference.example.com";
    let r2 = "p2-two@conference.example.com";
    let bms = vec![
        MucBookmarkRecord {
            room_jid: r1.into(),
            name: None,
            nick: Some("alice".into()),
            autojoin: true,
            password: None,
            notify_level: None,
        },
        MucBookmarkRecord {
            room_jid: r2.into(),
            name: None,
            nick: Some("alice".into()),
            autojoin: true,
            password: None,
            notify_level: None,
        },
    ];
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", bms).await;
    let mut sub = host.event_bus.subscribe();
    host.register_connected_account(a);

    // Room 1 receives 110, but room 2 is still fresh-joining -> Phase-B MUST remain deferred!
    send_muc_110(&server, r1, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, a, r1, Duration::from_millis(250))
        .await
        .is_some());
    assert!(
        next_non_sm_stanza(&mut server, Duration::from_millis(120))
            .await
            .is_none(),
        "Phase-B must stay deferred while room 2 still awaits 110"
    );

    // Room 2 receives 110 -> Phase-B immediately resumes!
    send_muc_110(&server, r2, "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, a, r2, Duration::from_millis(250))
        .await
        .is_some());
    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B resumes once all rooms have 110");
    assert_eq!(iq.name, "iq");
}

#[tokio::test]
async fn muc_priority_window_defers_phase_b_across_three_rooms_until_all_110_arrive() {
    let (_dir, host, _, _) = make_host("prio-3rooms");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let rooms = [
        "p3-a@conference.example.com",
        "p3-b@conference.example.com",
        "p3-c@conference.example.com",
    ];
    let bms: Vec<MucBookmarkRecord> = rooms
        .iter()
        .map(|r| MucBookmarkRecord {
            room_jid: (*r).into(),
            name: None,
            nick: Some("alice".into()),
            autojoin: true,
            password: None,
            notify_level: None,
        })
        .collect();
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", bms).await;
    let mut sub = host.event_bus.subscribe();
    host.register_connected_account(a);

    send_muc_110(&server, rooms[0], "alice", "alice@example.com/desk");
    send_muc_110(&server, rooms[1], "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, a, rooms[0], Duration::from_millis(250))
        .await
        .is_some());
    assert!(
        next_non_sm_stanza(&mut server, Duration::from_millis(100))
            .await
            .is_none(),
        "Phase-B must wait for room 3's 110"
    );

    send_muc_110(&server, rooms[2], "alice", "alice@example.com/desk");
    assert!(wait_for_muc_joined(&mut sub, a, rooms[2], Duration::from_millis(250))
        .await
        .is_some());
    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B resumes after 3rd 110");
    assert_eq!(iq.name, "iq");
}

#[tokio::test]
async fn muc_priority_window_resumes_phase_b_if_room_join_errors_out_403() {
    let (_dir, host, _, _) = make_host("prio-403-resume");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let room = "denied@conference.example.com";
    let bm = MucBookmarkRecord {
        room_jid: room.into(),
        name: None,
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![bm]).await;
    let mut sub = host.event_bus.subscribe();
    host.register_connected_account(a);

    send_muc_error(&server, room, "alice", "alice@example.com/desk", "forbidden");
    assert!(wait_for_muc_left(&mut sub, a, room, Duration::from_millis(250)).await);

    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B must resume immediately when joining room errors out");
    assert_eq!(iq.name, "iq");
}

#[tokio::test]
async fn muc_priority_window_resumes_phase_b_if_user_leaves_joining_room() {
    let (_dir, host, _, _) = make_host("prio-leave-resume");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let room = "cancel@conference.example.com";
    let bm = MucBookmarkRecord {
        room_jid: room.into(),
        name: None,
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![bm]).await;
    host.register_connected_account(a);

    host.dispatch_command(CoreCommand::LeaveMuc {
        account_jid: a.into(),
        room_jid: room.into(),
        status: None,
    })
    .await
    .unwrap();
    let leave = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("leave presence");
    assert_eq!(leave.name, "presence");

    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B must resume after LeaveMuc clears joining_mucs");
    assert_eq!(iq.name, "iq");
}

#[tokio::test]
async fn muc_priority_window_resumes_phase_b_after_grace_deadline_expires() {
    let (_dir, host, _, _) = make_host("prio-grace-expire");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let room = "silent@conference.example.com";
    let bm = MucBookmarkRecord {
        room_jid: room.into(),
        name: None,
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![bm]).await;

    // Verify grace deadline is strictly within ~2.5s window.
    {
        let slot = host.require_slot(a).unwrap();
        let guard = slot.session.lock().await;
        let sess = guard.as_ref().unwrap();
        assert!(sess.has_fresh_joining_mucs());
        let dl = sess
            .next_joining_muc_grace_deadline_ms()
            .expect("grace deadline set");
        let remaining = dl - yakyu_core::runtime::current_timestamp_ms();
        assert!(remaining > 0 && remaining <= 2_600);
    }

    host.register_connected_account(a);
    // Still deferred during initial 150ms.
    assert!(
        next_non_sm_stanza(&mut server, Duration::from_millis(150))
            .await
            .is_none(),
        "Phase-B must remain deferred before grace deadline"
    );

    // Without ever sending 110, once the 2.5s grace window expires, Phase-B MUST resume!
    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(3_200))
        .await
        .expect("Phase-B must wake and send IQ once 2.5s MUC grace window expires");
    assert_eq!(iq.name, "iq");
}

#[tokio::test]
async fn muc_priority_window_on_account_a_does_not_defer_phase_b_on_account_b() {
    let (_dir, host, _, _) = make_host("prio-cross-acct");
    host.enable_pumps_for_tests();
    let (a, b) = ("alice@example.com", "bob@example.com");
    let bm_a = MucBookmarkRecord {
        room_jid: "slow@conference.example.com".into(),
        name: None,
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };
    let (mut sa, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![bm_a]).await;
    let (mut sb, _) = connect_mock_account_with_bootstrap(&host, b, "desk", vec![]).await;

    host.register_connected_account(a);
    host.register_connected_account(b);

    // Account B has no joining MUCs -> Phase-B IQ fires immediately!
    let iq_b = next_non_sm_stanza(&mut sb, Duration::from_millis(300))
        .await
        .expect("Account B Phase-B must not be deferred by Account A's joining MUC");
    assert_eq!(iq_b.name, "iq");

    // Account A is still deferred waiting for its MUC 110.
    assert!(
        next_non_sm_stanza(&mut sa, Duration::from_millis(120))
            .await
            .is_none(),
        "Account A Phase-B must stay deferred independently"
    );
}

#[tokio::test]
async fn muc_priority_window_inbound_chat_messages_still_drain_during_deferral() {
    let (_dir, host, _, _) = make_host("prio-chat-drain");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let bm = MucBookmarkRecord {
        room_jid: "wait@conference.example.com".into(),
        name: None,
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![bm]).await;
    let mut sub = host.event_bus.subscribe();
    host.register_connected_account(a);

    send_chat_msg(&server, "during-defer", "peer@example.com/r", "alice@example.com/desk", "hi");
    let got_msg = tokio::time::timeout(Duration::from_millis(250), async {
        while let Some(ev) = sub.next().await {
            if matches!(ev, CoreEvent::MessageReceived { ref message, .. } if message.id == "during-defer")
            {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    assert!(got_msg);

    // Phase-B is STILL deferred after draining the chat message.
    assert!(next_non_sm_stanza(&mut server, Duration::from_millis(100))
        .await
        .is_none());
}

#[tokio::test]
async fn muc_priority_window_nick_conflict_409_refreshes_grace_and_defers_until_retry_110() {
    let (_dir, host, _, _) = make_host("prio-409-defer");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let room = "conflict-prio@conference.example.com";
    let bm = MucBookmarkRecord {
        room_jid: room.into(),
        name: None,
        nick: Some("alice".into()),
        autojoin: true,
        password: None,
        notify_level: None,
    };
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![bm]).await;
    let mut sub = host.event_bus.subscribe();
    host.register_connected_account(a);

    // Bounce with 409 conflict -> client sends retry join presence (`alice_1`), NOT Phase-B IQ.
    send_muc_error(&server, room, "alice", "alice@example.com/desk", "conflict");
    let retry = next_non_sm_stanza(&mut server, Duration::from_millis(250))
        .await
        .expect("retry join presence");
    assert_eq!(retry.name, "presence");
    assert_eq!(
        retry.to.as_deref(),
        Some("conflict-prio@conference.example.com/alice_1")
    );

    // Phase-B still deferred while `alice_1` awaits 110.
    assert!(next_non_sm_stanza(&mut server, Duration::from_millis(100))
        .await
        .is_none());

    send_muc_110(&server, room, "alice_1", "alice@example.com/desk");
    assert_eq!(
        wait_for_muc_joined(&mut sub, a, room, Duration::from_millis(250)).await,
        Some("alice_1".to_string())
    );
    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B resumes after retry 110");
    assert_eq!(iq.name, "iq");
}

#[tokio::test]
async fn muc_priority_window_zero_autojoin_bookmarks_starts_phase_b_immediately() {
    let (_dir, host, _, _) = make_host("prio-zero-bm");
    host.enable_pumps_for_tests();
    let a = "alice@example.com";
    let (mut server, _) = connect_mock_account_with_bootstrap(&host, a, "desk", vec![]).await;
    host.register_connected_account(a);

    let iq = next_non_sm_stanza(&mut server, Duration::from_millis(300))
        .await
        .expect("Phase-B starts immediately with zero joining MUCs");
    assert_eq!(iq.name, "iq");
}

// =============================================================================
// SECTION 4: TauriKeyVaultBackend & Startup Prewarm (30 tests)
// =============================================================================

#[test]
fn vault_prewarm_startup_caches_populates_primary_and_hits_cache_once() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-hit");
    let jid = "alice@example.com";
    let key = cached_pqc_key_alice();
    vault.save_primary(jid, key.secret_armored.as_str()).unwrap();
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));

    host.prewarm_startup_caches(Some(jid));
    assert!(
        vault.prewarm_cache.lock().unwrap().entries.contains_key(jid),
        "prewarm_startup_caches must populate prewarm_cache"
    );

    // Delete on-disk file temporarily to prove first `load_primary` is a 100% cache hit!
    let disk_path = vault.vault_dir().join("alice@example.com.tsk.asc");
    assert!(disk_path.exists());
    let backup_bytes = std::fs::read(&disk_path).unwrap();
    std::fs::remove_file(&disk_path).unwrap();

    let hit = vault
        .load_primary(jid)
        .unwrap()
        .expect("cache hit must succeed without disk");
    assert_eq!(hit.fingerprint, key.fingerprint);

    // Second load after cache consumed must hit disk (now missing -> None).
    assert!(vault.load_primary(jid).unwrap().is_none());

    // Restore file and confirm disk load works again.
    std::fs::write(&disk_path, backup_bytes).unwrap();
    let reloaded = vault.load_primary(jid).unwrap().expect("disk reload");
    assert_eq!(reloaded.fingerprint, key.fingerprint);
}

#[test]
fn vault_prewarm_startup_caches_with_none_jid_succeeds_without_panicking() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-none");
    host.prewarm_startup_caches(None);
    assert!(vault.prewarm_cache.lock().unwrap().entries.is_empty());
}

#[test]
fn vault_prewarm_startup_caches_empty_jid_is_noop() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-empty");
    host.prewarm_startup_caches(Some("   "));
    assert!(vault.prewarm_cache.lock().unwrap().entries.is_empty());
}

#[test]
fn vault_prewarm_startup_caches_missing_account_leaves_cache_empty() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-missing");
    host.prewarm_startup_caches(Some("nobody@example.com"));
    assert!(vault.prewarm_cache.lock().unwrap().entries.is_empty());
}

#[test]
fn vault_prewarm_loads_both_primary_and_secondary_keys_into_cache() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-both");
    let jid = "alice@example.com";
    let pqc = cached_pqc_key_alice();
    let v4 = cached_v4_key_alice();
    vault.save_primary(jid, pqc.secret_armored.as_str()).unwrap();
    vault
        .save_secondary(jid, &[v4.secret_armored.as_str()])
        .unwrap();

    host.prewarm_startup_caches(Some(jid));
    {
        let map = vault.prewarm_cache.lock().unwrap();
        let entry = map.entries.get(jid).expect("prewarm entry present");
        assert!(entry.primary.is_some());
        assert_eq!(entry.secondary.as_ref().map(Vec::len), Some(1));
    }

    let p = vault.load_primary(jid).unwrap().unwrap();
    let s = vault.load_secondary(jid).unwrap();
    assert_eq!(p.fingerprint, pqc.fingerprint);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].fingerprint, v4.fingerprint);
}

#[test]
fn vault_prewarm_consuming_primary_preserves_secondary_in_cache_until_consumed() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-p-then-s");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();
    vault
        .save_secondary(jid, &[cached_v4_key_alice().secret_armored.as_str()])
        .unwrap();

    host.prewarm_startup_caches(Some(jid));
    let _ = vault.load_primary(jid).unwrap().unwrap();
    {
        let map = vault.prewarm_cache.lock().unwrap();
        let entry = map.entries.get(jid).expect("secondary must still reside in cache");
        assert!(entry.primary.is_none());
        assert!(entry.secondary.is_some());
    }
    let secs = vault.load_secondary(jid).unwrap();
    assert_eq!(secs.len(), 1);
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));
}

#[test]
fn vault_prewarm_consuming_secondary_first_preserves_primary_in_cache_until_consumed() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-s-then-p");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();
    vault
        .save_secondary(jid, &[cached_v4_key_alice().secret_armored.as_str()])
        .unwrap();

    host.prewarm_startup_caches(Some(jid));
    let secs = vault.load_secondary(jid).unwrap();
    assert_eq!(secs.len(), 1);
    {
        let map = vault.prewarm_cache.lock().unwrap();
        let entry = map.entries.get(jid).expect("primary must still reside in cache");
        assert!(entry.primary.is_some());
        assert!(entry.secondary.is_none());
    }
    let p = vault.load_primary(jid).unwrap().unwrap();
    assert_eq!(p.fingerprint, cached_pqc_key_alice().fingerprint);
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));
}

#[test]
fn vault_prewarm_consuming_both_removes_cache_entry_cleanly() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-evict");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();
    host.prewarm_startup_caches(Some(jid));
    let _ = vault.load_primary(jid).unwrap().unwrap();
    let _ = vault.load_secondary(jid).unwrap();
    assert!(vault.prewarm_cache.lock().unwrap().entries.is_empty());
}

#[test]
fn vault_prewarm_canonicalizes_mixed_case_and_full_resource_jid() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-canon");
    let key = cached_pqc_key_alice();
    vault
        .save_primary("alice@example.com", key.secret_armored.as_str())
        .unwrap();
    host.prewarm_startup_caches(Some("  ALICE@Example.COM/MacBook  "));
    assert!(vault
        .prewarm_cache
        .lock()
        .unwrap()
        .entries
        .contains_key("alice@example.com"));
    let loaded = vault
        .load_primary("Alice@EXAMPLE.com/iPhone")
        .unwrap()
        .expect("canonical cache hit");
    assert_eq!(loaded.fingerprint, key.fingerprint);
}

#[test]
fn vault_prewarm_invalidated_by_save_primary() {
    let (_dir, host, vault, _) = make_host("vault-inval-save-p");
    let jid = "alice@example.com";
    let k1 = cached_pqc_key_alice();
    let k2 = cached_v4_key_alice();

    vault.save_primary(jid, k1.secret_armored.as_str()).unwrap();
    host.prewarm_startup_caches(Some(jid));
    assert!(vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));

    // Overwrite primary -> must invalidate prewarm cache so load returns k2!
    vault.save_primary(jid, k2.secret_armored.as_str()).unwrap();
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));
    let loaded = vault.load_primary(jid).unwrap().unwrap();
    assert_eq!(loaded.fingerprint, k2.fingerprint);
}

#[test]
fn vault_prewarm_invalidated_by_save_secondary() {
    let (_dir, host, vault, _) = make_host("vault-inval-save-s");
    let jid = "alice@example.com";
    let pqc = cached_pqc_key_alice();
    let s1 = cached_v4_key_alice();
    let s2 = cached_v4_key_bob();

    vault.save_primary(jid, pqc.secret_armored.as_str()).unwrap();
    vault
        .save_secondary(jid, &[s1.secret_armored.as_str()])
        .unwrap();
    host.prewarm_startup_caches(Some(jid));
    assert!(vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));

    vault
        .save_secondary(jid, &[s2.secret_armored.as_str()])
        .unwrap();
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));
    let loaded = vault.load_secondary(jid).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].fingerprint, s2.fingerprint);
}

#[test]
fn vault_prewarm_invalidated_by_forget() {
    let (_dir, host, vault, _) = make_host("vault-inval-forget");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();
    vault
        .save_secondary(jid, &[cached_v4_key_alice().secret_armored.as_str()])
        .unwrap();
    host.prewarm_startup_caches(Some(jid));
    assert!(vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));

    vault.forget(jid).unwrap();
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));
    assert!(vault.load_primary(jid).unwrap().is_none());
    assert!(vault.load_secondary(jid).unwrap().is_empty());
}

#[tokio::test]
async fn vault_prewarm_accelerates_add_account_openpgp_load() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-addacct");
    let jid = "alice@example.com";
    let pqc = cached_pqc_key_alice();
    let v4 = cached_v4_key_alice();
    vault.save_primary(jid, pqc.secret_armored.as_str()).unwrap();
    vault
        .save_secondary(jid, &[v4.secret_armored.as_str()])
        .unwrap();

    host.prewarm_startup_caches(Some(jid));
    assert!(vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));

    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .expect("AddAccount with prewarmed vault");

    // Prewarm cache entry must have been consumed by AddAccount's OpenPGP load!
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));

    let status = host
        .dispatch_command(CoreCommand::GetOpenPgpStatus {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(status["hasKey"], true);
    assert_eq!(status["primaryKey"]["fingerprint"], pqc.fingerprint);
    assert_eq!(status["secondaryKeys"].as_array().unwrap().len(), 1);
    assert_eq!(status["secondaryKeys"][0]["fingerprint"], v4.fingerprint);
}

#[test]
fn vault_prewarm_multi_account_independent_cache_entries() {
    let (_dir, host, vault, _) = make_host("vault-prewarm-multi");
    let a = "alice@example.com";
    let b = "bob@example.com";
    vault
        .save_primary(a, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();
    vault
        .save_primary(b, cached_pqc_key_bob().secret_armored.as_str())
        .unwrap();

    host.prewarm_startup_caches(Some(a));
    host.prewarm_startup_caches(Some(b));
    assert_eq!(vault.prewarm_cache.lock().unwrap().entries.len(), 2);

    // Invalidating Alice must leave Bob's cache entry untouched.
    vault.invalidate_prewarm(a);
    assert!(!vault.prewarm_cache.lock().unwrap().entries.contains_key(a));
    assert!(vault.prewarm_cache.lock().unwrap().entries.contains_key(b));

    let loaded_b = vault.load_primary(b).unwrap().unwrap();
    assert_eq!(loaded_b.fingerprint, cached_pqc_key_bob().fingerprint);
}

#[test]
fn vault_save_primary_rejects_public_only_certificate() {
    let (_dir, _host, vault, _) = make_host("vault-reject-pub-p");
    let jid = "alice@example.com";
    let pub_only = cached_pqc_key_alice().public_armored.as_str();
    let err = vault
        .save_primary(jid, pub_only)
        .expect_err("public-only cert must be rejected as primary");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("public-only"),
        "error should mention public-only cert, got: {msg}"
    );
    assert!(vault.load_primary(jid).unwrap().is_none());
}

#[test]
fn vault_save_primary_rejects_malformed_armor() {
    let (_dir, _host, vault, _) = make_host("vault-reject-bad-p");
    let err = vault
        .save_primary("alice@example.com", "not-a-valid-pgp-certificate")
        .expect_err("malformed armor must fail");
    assert!(!format!("{err:#}").is_empty());
}

#[test]
fn vault_save_primary_rejects_empty_string() {
    let (_dir, _host, vault, _) = make_host("vault-reject-empty-p");
    assert!(vault.save_primary("alice@example.com", "").is_err());
}

#[test]
fn vault_save_secondary_rejects_public_only_certificate_in_list() {
    let (_dir, _host, vault, _) = make_host("vault-reject-pub-s");
    let jid = "alice@example.com";
    let valid_sec = cached_v4_key_alice().secret_armored.as_str();
    let pub_only = cached_pqc_key_bob().public_armored.as_str();

    // Pre-populate a valid secondary key to confirm failed save does not corrupt it.
    vault.save_secondary(jid, &[valid_sec]).unwrap();

    let err = vault
        .save_secondary(jid, &[valid_sec, pub_only])
        .expect_err("public-only cert in secondary list must be rejected");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("no secret material"),
        "expected secret-material rejection, got: {msg}"
    );

    let persisted = vault.load_secondary(jid).unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].fingerprint, cached_v4_key_alice().fingerprint);
}

#[test]
fn vault_save_secondary_rejects_malformed_armor_at_second_index() {
    let (_dir, _host, vault, _) = make_host("vault-reject-bad-s");
    let jid = "alice@example.com";
    let err = vault
        .save_secondary(jid, &[cached_v4_key_alice().secret_armored.as_str(), "corrupt"])
        .expect_err("malformed secondary cert #1 must fail");
    assert!(format!("{err:#}").contains("#1"));
}

#[test]
fn vault_save_secondary_empty_slice_clears_persisted_secondary_keys() {
    let (_dir, _host, vault, _) = make_host("vault-clear-s");
    let jid = "alice@example.com";
    vault
        .save_secondary(jid, &[cached_v4_key_alice().secret_armored.as_str()])
        .unwrap();
    assert_eq!(vault.load_secondary(jid).unwrap().len(), 1);

    vault.save_secondary(jid, &[]).unwrap();
    assert!(vault.load_secondary(jid).unwrap().is_empty());
}

#[test]
fn vault_save_secondary_multiple_keys_round_trip_preserves_all_fingerprints() {
    let (_dir, _host, vault, _) = make_host("vault-multi-s");
    let jid = "alice@example.com";
    let s1 = cached_v4_key_alice();
    let s2 = cached_v4_key_bob();
    vault
        .save_secondary(jid, &[s1.secret_armored.as_str(), s2.secret_armored.as_str()])
        .unwrap();

    let loaded = vault.load_secondary(jid).unwrap();
    assert_eq!(loaded.len(), 2);
    let fps: Vec<&str> = loaded.iter().map(|b| b.fingerprint.as_str()).collect();
    assert!(fps.contains(&s1.fingerprint.as_str()));
    assert!(fps.contains(&s2.fingerprint.as_str()));
}

#[test]
fn vault_save_and_load_primary_v6_pqc_round_trip() {
    let (_dir, _host, vault, _) = make_host("vault-rt-v6");
    let jid = "alice@example.com";
    let key = cached_pqc_key_alice();
    let backed = vault.save_primary(jid, key.secret_armored.as_str()).unwrap();
    assert!(!backed);
    let loaded = vault.load_primary(jid).unwrap().expect("v6 loaded");
    assert_eq!(loaded.fingerprint, key.fingerprint);
    assert_eq!(loaded.version, 6);
    assert!(loaded.is_post_quantum);
}

#[test]
fn vault_save_and_load_primary_v4_cv25519_round_trip() {
    let (_dir, _host, vault, _) = make_host("vault-rt-v4");
    let jid = "alice@example.com";
    let key = cached_v4_key_alice();
    vault.save_primary(jid, key.secret_armored.as_str()).unwrap();
    let loaded = vault.load_primary(jid).unwrap().expect("v4 loaded");
    assert_eq!(loaded.fingerprint, key.fingerprint);
    assert_eq!(loaded.version, 4);
    assert!(!loaded.is_post_quantum);
}

#[test]
fn vault_overwrite_primary_replaces_persisted_key_cleanly() {
    let (_dir, _host, vault, _) = make_host("vault-overwrite-p");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_v4_key_alice().secret_armored.as_str())
        .unwrap();
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();
    let loaded = vault.load_primary(jid).unwrap().unwrap();
    assert_eq!(loaded.fingerprint, cached_pqc_key_alice().fingerprint);
    assert!(loaded.is_post_quantum);
}

#[test]
fn vault_load_primary_missing_account_returns_none() {
    let (_dir, _host, vault, _) = make_host("vault-miss-p");
    assert!(vault.load_primary("ghost@example.com").unwrap().is_none());
}

#[test]
fn vault_load_secondary_missing_account_returns_empty_vec() {
    let (_dir, _host, vault, _) = make_host("vault-miss-s");
    assert!(vault.load_secondary("ghost@example.com").unwrap().is_empty());
}

#[test]
fn vault_forget_missing_account_is_idempotent_ok() {
    let (_dir, _host, vault, _) = make_host("vault-forget-miss");
    vault.forget("never-existed@example.com").unwrap();
    vault.forget("never-existed@example.com").unwrap();
}

#[test]
fn vault_multi_account_keychain_backing_isolation_three_accounts() {
    let (_dir, _host, vault, _) = make_host("vault-kc-3acct");
    vault.record_account_keychain_backed("alice@example.com", true);
    vault.record_account_keychain_backed("bob@example.com", false);
    vault.record_account_keychain_backed("carol@example.com", true);

    assert!(vault.is_account_keychain_backed("ALICE@Example.com/desk"));
    assert!(!vault.is_account_keychain_backed("bob@example.com/phone"));
    assert!(vault.is_account_keychain_backed("carol@example.com"));
    assert!(vault.is_keychain_backed());

    vault.forget("alice@example.com").unwrap();
    assert!(!vault.is_account_keychain_backed("alice@example.com"));
    assert!(!vault.is_account_keychain_backed("bob@example.com"));
    assert!(vault.is_account_keychain_backed("carol@example.com"));
    assert!(vault.is_keychain_backed());

    vault.forget("carol@example.com").unwrap();
    assert!(!vault.is_keychain_backed());
}

#[test]
fn vault_secret_store_backing_sets_keychain_backed_true_on_save_and_prewarm() {
    let (dir, _host, vault, legacy, _store) = make_keychain_host("vault-kc-prewarm");
    let jid = "bob@example.com";
    let key = cached_pqc_key_bob();

    let saved_kc = vault.save_primary(jid, key.secret_armored.as_str()).unwrap();
    assert!(saved_kc);
    assert!(vault.is_account_keychain_backed(jid));

    // Fresh vault wrapper over the same keychain-backed storage -> prewarm must restore `keychain_backed == true`.
    let fresh_vault = TauriKeyVaultBackend::from_storage(legacy, dir.path().join("openpgp"));
    assert!(!fresh_vault.is_account_keychain_backed(jid));
    fresh_vault.prewarm_account_if_persisted(jid);
    assert!(fresh_vault.is_account_keychain_backed(jid));
    let loaded = fresh_vault.load_primary(jid).unwrap().unwrap();
    assert!(loaded.keychain_backed);
    assert_eq!(loaded.fingerprint, key.fingerprint);
}

#[test]
fn vault_vault_dir_matches_app_data_openpgp_subdir() {
    let (dir, host, vault, _) = make_host("vault-dir-path");
    let expected = dir.path().join("openpgp");
    assert_eq!(vault.vault_dir(), expected.as_path());
    assert_eq!(
        host.idle_status().key_vault_path,
        expected.to_string_lossy().as_ref()
    );
}

// =============================================================================
// SECTION 5: Lifecycle, Reconnect, Keepalive & Cancel Safety (42 tests)
// =============================================================================

#[tokio::test]
async fn lifecycle_add_account_auto_connect_false_registers_disconnected_slot_and_fast_handles() {
    let (_dir, host, _, _) = make_host("lc-add-noconn");
    let jid = "alice@example.com";
    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;

    let res = host
        .dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .expect("AddAccount ok");
    assert_eq!(res["accountJid"], jid);
    assert_eq!(host.idle_status().resident_accounts, 1);
    assert!(host.get_slot(jid).is_some());
    let fh = host.fast_handles_for(jid).expect("fast handles created");
    assert_eq!(fh.snapshot_meta.status, ConnectionStatus::Disconnected);
    assert!(!host.is_desired_connected(jid));
}

#[tokio::test]
async fn lifecycle_add_account_invalid_jid_missing_at_returns_invalid_argument() {
    let (_dir, host, _, _) = make_host("lc-add-badjid");
    let mut cfg = yakyu_core::AccountConfig::new("not-a-jid", None);
    cfg.auto_connect = false;
    let err = host
        .dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .expect_err("invalid JID must fail");
    assert!(matches!(err, CoreError::InvalidArgument(_)));
    assert_eq!(host.idle_status().resident_accounts, 0);
}

#[tokio::test]
async fn lifecycle_add_account_empty_jid_returns_invalid_argument() {
    let (_dir, host, _, _) = make_host("lc-add-emptyjid");
    let mut cfg = yakyu_core::AccountConfig::new("   ", None);
    cfg.auto_connect = false;
    let err = host
        .dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .expect_err("empty JID must fail");
    assert!(matches!(err, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn lifecycle_add_account_canonicalizes_uppercase_and_resource_jid() {
    let (_dir, host, _, _) = make_host("lc-add-canon");
    let mut cfg = yakyu_core::AccountConfig::new("  ALICE@Example.COM/Desk  ", None);
    cfg.auto_connect = false;
    let res = host
        .dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();
    assert_eq!(res["accountJid"], "alice@example.com");
    assert!(host.get_slot("alice@example.com").is_some());
    assert!(host.fast_handles_for("ALICE@EXAMPLE.COM").is_some());
}

#[tokio::test]
async fn lifecycle_add_account_multiple_accounts_updates_resident_accounts_and_epoch() {
    let (_dir, host, _, _) = make_host("lc-add-multi");
    let e0 = host.account_registry_epoch.load(Ordering::SeqCst);
    for (i, jid) in ["a@example.com", "b@example.com", "c@example.com"]
        .iter()
        .enumerate()
    {
        let mut cfg = yakyu_core::AccountConfig::new(*jid, None);
        cfg.auto_connect = false;
        host.dispatch_command(CoreCommand::AddAccount { config: cfg })
            .await
            .unwrap();
        assert_eq!(host.idle_status().resident_accounts, i + 1);
        assert_eq!(
            host.account_registry_epoch.load(Ordering::SeqCst),
            e0 + (i as u64) + 1
        );
    }
}

#[tokio::test]
async fn lifecycle_disconnect_command_marks_user_disconnected_and_suppresses_reconnect() {
    let (_dir, host, _, _) = make_host("lc-disc-suppress");
    host.enable_pumps_for_tests();
    let jid = "alice@example.com";
    let (_server, _) = connect_mock_account_e2e(&host, jid, "desk").await;
    assert!(host.is_desired_connected(jid));

    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: jid.into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    assert!(!host.is_desired_connected(jid));
    let state = host.snapshot_single_account_state(jid).unwrap();
    assert!(!state.live_connected);
    assert!(!state.backoff.should_reconnect());
    assert!(state.next_retry_at.is_none());
    assert!(host.schedule_reconnect_if_desired(jid).is_none());
}

#[tokio::test]
async fn lifecycle_disconnect_command_bumps_disconnect_generation() {
    let (_dir, host, _, _) = make_host("lc-disc-gen");
    let jid = "alice@example.com";
    let (_server, _) = connect_mock_account_e2e(&host, jid, "desk").await;
    let g0 = host.disconnect_generation(jid);

    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: jid.into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    let g1 = host.disconnect_generation(jid);
    assert!(
        g1 > g0,
        "Disconnect command must increment disconnect_generation"
    );
}

#[tokio::test]
async fn lifecycle_disconnect_command_on_unknown_account_returns_account_not_found() {
    let (_dir, host, _, _) = make_host("lc-disc-unknown");
    let err = host
        .dispatch_command(CoreCommand::Disconnect {
            account_jid: "missing@example.com".into(),
            invalidate_fast_token: false,
        })
        .await
        .expect_err("unknown account disconnect must fail");
    assert!(matches!(err, CoreError::AccountNotFound(_)));
}

#[tokio::test]
async fn lifecycle_disconnect_cancels_pump_and_ignores_subsequent_nudge_reconnect() {
    let (_dir, host, _, _) = make_host("lc-disc-nudge");
    host.enable_pumps_for_tests();
    let jid = "alice@example.com";
    let (_server, _) = connect_mock_account_e2e(&host, jid, "desk").await;

    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: jid.into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    host.nudge_reconnect("wake-after-user-disconnect");
    let (due, earliest, _, live, any_desired) = host.snapshot_pump_schedule(Instant::now());
    assert!(!any_desired);
    assert!(due.is_empty());
    assert!(earliest.is_none());
    assert!(live.is_empty());
}

#[tokio::test]
async fn lifecycle_remove_account_purge_false_preserve_keys_true_keeps_db_and_keys() {
    let (dir, host, vault, _) = make_host("lc-rem-p0-k1");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();

    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();

    let stem = yakyu_store::sanitize_jid_filename(jid).unwrap();
    let db_path = dir
        .path()
        .join("yakyu-core")
        .join("accounts")
        .join(format!("{stem}.db"));
    assert!(db_path.exists());

    host.dispatch_command(CoreCommand::RemoveAccount {
        account_jid: jid.into(),
        purge_data: false,
        preserve_openpgp_keys: true,
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    assert!(db_path.exists(), "purge_data=false must keep SQLite DB");
    assert!(
        vault.load_primary(jid).unwrap().is_some(),
        "preserve_openpgp_keys=true must keep OpenPGP key"
    );
    assert_eq!(host.idle_status().resident_accounts, 0);
}

#[tokio::test]
async fn lifecycle_remove_account_purge_true_preserve_keys_true_deletes_db_keeps_keys() {
    let (dir, host, vault, _) = make_host("lc-rem-p1-k1");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();

    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();

    let stem = yakyu_store::sanitize_jid_filename(jid).unwrap();
    let db_path = dir
        .path()
        .join("yakyu-core")
        .join("accounts")
        .join(format!("{stem}.db"));
    assert!(db_path.exists());

    host.dispatch_command(CoreCommand::RemoveAccount {
        account_jid: jid.into(),
        purge_data: true,
        preserve_openpgp_keys: true,
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    assert!(
        db_path.exists(),
        "purge_data=true with preserve_openpgp_keys=true retains the SQLite container for preserved OpenPGP KV rows while purging chat data"
    );
    assert!(
        vault.load_primary(jid).unwrap().is_some(),
        "preserve_openpgp_keys=true must keep persisted TSK in vault"
    );
}

#[tokio::test]
async fn lifecycle_remove_account_purge_true_preserve_keys_false_deletes_db_and_forgets_keys() {
    let (dir, host, vault, _) = make_host("lc-rem-p1-k0");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();
    vault
        .save_secondary(jid, &[cached_v4_key_alice().secret_armored.as_str()])
        .unwrap();

    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();

    let stem = yakyu_store::sanitize_jid_filename(jid).unwrap();
    let db_path = dir
        .path()
        .join("yakyu-core")
        .join("accounts")
        .join(format!("{stem}.db"));
    assert!(db_path.exists());

    host.dispatch_command(CoreCommand::RemoveAccount {
        account_jid: jid.into(),
        purge_data: true,
        preserve_openpgp_keys: false,
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    assert!(!db_path.exists(), "purge_data=true must delete SQLite DB");
    assert!(
        vault.load_primary(jid).unwrap().is_none(),
        "purge_data=true & preserve_openpgp_keys=false must forget primary key"
    );
    assert!(vault.load_secondary(jid).unwrap().is_empty());
}

#[tokio::test]
async fn lifecycle_remove_account_purge_false_preserve_keys_false_keeps_keys_when_not_purging() {
    let (dir, host, vault, _) = make_host("lc-rem-p0-k0");
    let jid = "alice@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();

    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();

    let stem = yakyu_store::sanitize_jid_filename(jid).unwrap();
    let db_path = dir
        .path()
        .join("yakyu-core")
        .join("accounts")
        .join(format!("{stem}.db"));

    host.dispatch_command(CoreCommand::RemoveAccount {
        account_jid: jid.into(),
        purge_data: false,
        preserve_openpgp_keys: false,
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    assert!(db_path.exists());
    assert!(
        vault.load_primary(jid).unwrap().is_some(),
        "vault.forget only runs when purge_data && !preserve_openpgp_keys"
    );
}

#[tokio::test]
async fn lifecycle_remove_account_missing_account_purge_false_returns_account_not_found() {
    let (_dir, host, _, _) = make_host("lc-rem-miss-p0");
    let err = host
        .dispatch_command(CoreCommand::RemoveAccount {
            account_jid: "ghost@example.com".into(),
            purge_data: false,
            preserve_openpgp_keys: true,
            invalidate_fast_token: false,
        })
        .await
        .expect_err("missing account with purge_data=false must return AccountNotFound");
    assert!(matches!(err, CoreError::AccountNotFound(_)));
}

#[tokio::test]
async fn lifecycle_remove_account_missing_account_purge_true_purges_orphaned_data_ok() {
    let (_dir, host, vault, _) = make_host("lc-rem-miss-p1");
    let jid = "orphan@example.com";
    vault
        .save_primary(jid, cached_pqc_key_alice().secret_armored.as_str())
        .unwrap();

    host.dispatch_command(CoreCommand::RemoveAccount {
        account_jid: jid.into(),
        purge_data: true,
        preserve_openpgp_keys: false,
        invalidate_fast_token: false,
    })
    .await
    .expect("purge_data=true on non-resident account purges orphaned files cleanly");
    assert!(vault.load_primary(jid).unwrap().is_none());
}

#[tokio::test]
async fn lifecycle_remove_account_clears_fast_handles_pump_state_and_unread_tracker() {
    let (_dir, host, _, _) = make_host("lc-rem-cleanup");
    let jid = "alice@example.com";
    let (_s, _) = connect_mock_account_e2e(&host, jid, "desk").await;
    {
        let mut tracker = host.unread_tracker.lock().unwrap();
        let total = tracker.apply_account_snapshot(jid, [("bob@example.com", 5)], 5);
        host.unread_total.store(total, Ordering::Relaxed);
    }
    assert_eq!(host.idle_status().unread_total, 5);

    host.dispatch_command(CoreCommand::RemoveAccount {
        account_jid: jid.into(),
        purge_data: false,
        preserve_openpgp_keys: true,
        invalidate_fast_token: false,
    })
    .await
    .unwrap();

    assert!(host.fast_handles_for(jid).is_none());
    assert!(host.snapshot_single_account_state(jid).is_none());
    assert_eq!(host.idle_status().unread_total, 0);
    assert_eq!(host.idle_status().resident_accounts, 0);
}

#[test]
fn lifecycle_disconnect_generation_starts_at_zero_and_increments_per_account_independently() {
    let (_dir, host, _, _) = make_host("lc-discgen-indep");
    assert_eq!(host.disconnect_generation("a@example.com"), 0);
    assert_eq!(host.disconnect_generation("b@example.com"), 0);

    host.mark_user_disconnected("a@example.com");
    assert_eq!(host.disconnect_generation("a@example.com"), 1);
    assert_eq!(host.disconnect_generation("b@example.com"), 0);

    host.mark_user_disconnected("a@example.com");
    host.mark_user_disconnected("b@example.com");
    assert_eq!(host.disconnect_generation("a@example.com"), 2);
    assert_eq!(host.disconnect_generation("b@example.com"), 1);
}

#[test]
fn lifecycle_disconnect_generation_canonicalizes_jid_case_and_resource() {
    let (_dir, host, _, _) = make_host("lc-discgen-canon");
    host.mark_user_disconnected("ALICE@Example.COM/Desk");
    assert_eq!(host.disconnect_generation("alice@example.com"), 1);
    assert_eq!(host.disconnect_generation("alice@example.com/Mobile"), 1);
}

#[tokio::test]
async fn lifecycle_disconnect_generation_rejects_stale_finish_background_dial_timeout() {
    let (_dir, host, _, _) = make_host("lc-stale-dial-to");
    let jid = "alice@example.com";
    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);
    let old_disc_gen = host.disconnect_generation(jid);
    let dial_gen = host.begin_in_flight_dial(jid).expect("dial_gen");

    // Simulate user disconnect & reconnect bumping disconnect_generation before stale dial finishes.
    host.mark_user_disconnected(jid);
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);
    // Re-arm same dial_gen manually? No, stale disconnect_gen check fires right after dial_gen match:
    let next_dial_gen = host.begin_in_flight_dial(jid).expect("next dial gen");
    assert_ne!(dial_gen, next_dial_gen);

    let attempts_before = host
        .snapshot_single_account_state(jid)
        .unwrap()
        .backoff
        .attempts();
    let slot = host.require_slot(jid).unwrap();
    host.finish_background_dial_for_slot(
        &slot,
        DialResult {
            account_jid: jid.into(),
            dial_gen: next_dial_gen,
            disconnect_gen: old_disc_gen,
            outcome: BackgroundDialOutcome::TimedOut,
        },
    )
    .await;

    let attempts_after = host
        .snapshot_single_account_state(jid)
        .unwrap()
        .backoff
        .attempts();
    assert_eq!(
        attempts_after, attempts_before,
        "stale disconnect_gen must discard dial timeout without advancing backoff"
    );
}

#[tokio::test]
async fn lifecycle_disconnect_generation_rejects_stale_finish_background_dial_failed() {
    let (_dir, host, _, _) = make_host("lc-stale-dial-fail");
    let jid = "alice@example.com";
    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);
    let old_disc_gen = host.disconnect_generation(jid);

    host.mark_user_disconnected(jid);
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);
    let dial_gen = host.begin_in_flight_dial(jid).expect("dial gen");
    let attempts_before = host
        .snapshot_single_account_state(jid)
        .unwrap()
        .backoff
        .attempts();

    let slot = host.require_slot(jid).unwrap();
    host.finish_background_dial_for_slot(
        &slot,
        DialResult {
            account_jid: jid.into(),
            dial_gen,
            disconnect_gen: old_disc_gen,
            outcome: BackgroundDialOutcome::Failed(CoreError::Internal("connection refused".into())),
        },
    )
    .await;

    assert_eq!(
        host.snapshot_single_account_state(jid)
            .unwrap()
            .backoff
            .attempts(),
        attempts_before
    );
}

#[test]
fn lifecycle_begin_in_flight_dial_requires_desired_connected_and_not_live() {
    let (_dir, host, _, _) = make_host("lc-dial-precond");
    let jid = "alice@example.com";

    // Unknown account -> None.
    assert!(host.begin_in_flight_dial(jid).is_none());

    // Live connected account -> None.
    host.register_connected_account(jid);
    assert!(host.begin_in_flight_dial(jid).is_none());

    // Explicitly user-disconnected -> None.
    host.mark_user_disconnected(jid);
    assert!(host.begin_in_flight_dial(jid).is_none());

    // Desired-connected AND not live -> acquires generation!
    host.register_connected_account(jid);
    assert!(host.schedule_reconnect_if_desired(jid).is_some());
    assert!(host.begin_in_flight_dial(jid).is_some());
}

#[test]
fn lifecycle_begin_in_flight_dial_deduplicates_concurrent_dials_and_monotonic_gen() {
    let (_dir, host, _, _) = make_host("lc-dial-dedup");
    let jid = "alice@example.com";
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);

    let g1 = host.begin_in_flight_dial(jid).expect("first dial");
    assert!(host.begin_in_flight_dial(jid).is_none());
    assert!(host.take_matching_in_flight_dial(jid, g1));

    let g2 = host.begin_in_flight_dial(jid).expect("second dial");
    assert!(g2 > g1, "dial generation must increase monotonically");
}

#[test]
fn lifecycle_take_matching_in_flight_dial_rejects_wrong_gen_and_consumes_exact_gen() {
    let (_dir, host, _, _) = make_host("lc-dial-take");
    let jid = "alice@example.com";
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);

    let g = host.begin_in_flight_dial(jid).expect("dial");
    assert!(!host.take_matching_in_flight_dial(jid, 0));
    assert!(!host.take_matching_in_flight_dial(jid, g.wrapping_add(1)));
    // Still held after wrong-gen checks:
    assert!(host.begin_in_flight_dial(jid).is_none());
    // Exact gen consumes it once:
    assert!(host.take_matching_in_flight_dial(jid, g));
    assert!(!host.take_matching_in_flight_dial(jid, g));
}

#[test]
fn lifecycle_take_matching_in_flight_dial_unknown_account_returns_false() {
    let (_dir, host, _, _) = make_host("lc-dial-unknown");
    assert!(!host.take_matching_in_flight_dial("nobody@example.com", 1));
}

#[tokio::test]
async fn lifecycle_finish_background_dial_timed_out_schedules_backoff_and_emits_reconnecting() {
    let (_dir, host, _, _) = make_host("lc-dial-fin-to");
    let jid = "alice@example.com";
    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);
    let disc_gen = host.disconnect_generation(jid);
    let dial_gen = host.begin_in_flight_dial(jid).unwrap();
    let mut sub = host.event_bus.subscribe();

    let slot = host.require_slot(jid).unwrap();
    host.finish_background_dial_for_slot(
        &slot,
        DialResult {
            account_jid: jid.into(),
            dial_gen,
            disconnect_gen: disc_gen,
            outcome: BackgroundDialOutcome::TimedOut,
        },
    )
    .await;

    let st = host.snapshot_single_account_state(jid).unwrap();
    assert_eq!(st.backoff.attempts(), 2);
    assert!(st.in_flight_dial_gen.is_none());
    assert!(st.next_retry_at.is_some());

    let ev = tokio::time::timeout(Duration::from_millis(50), sub.next())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        CoreEvent::ConnectionChanged {
            status: ConnectionStatus::Reconnecting,
            ..
        }
    ));
}

#[tokio::test]
async fn lifecycle_finish_background_dial_failed_schedules_backoff_and_emits_reconnecting() {
    let (_dir, host, _, _) = make_host("lc-dial-fin-fail");
    let jid = "alice@example.com";
    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);
    let disc_gen = host.disconnect_generation(jid);
    let dial_gen = host.begin_in_flight_dial(jid).unwrap();
    let mut sub = host.event_bus.subscribe();

    let slot = host.require_slot(jid).unwrap();
    host.finish_background_dial_for_slot(
        &slot,
        DialResult {
            account_jid: jid.into(),
            dial_gen,
            disconnect_gen: disc_gen,
            outcome: BackgroundDialOutcome::Failed(CoreError::Internal("DNS failure".into())),
        },
    )
    .await;

    let st = host.snapshot_single_account_state(jid).unwrap();
    assert_eq!(st.backoff.attempts(), 2);
    let ev = tokio::time::timeout(Duration::from_millis(50), sub.next())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        CoreEvent::ConnectionChanged {
            status: ConnectionStatus::Reconnecting,
            ..
        }
    ));
}

#[tokio::test]
async fn lifecycle_finish_background_dial_when_session_already_connected_marks_reconnected() {
    let (_dir, host, _, _) = make_host("lc-dial-already-conn");
    let jid = "alice@example.com";
    let (_s, _) = connect_mock_account_e2e(&host, jid, "desk").await;
    // Simulate stale pump state thinking it's disconnected while session is already live.
    host.schedule_reconnect_if_desired(jid);
    let disc_gen = host.disconnect_generation(jid);
    let dial_gen = host.begin_in_flight_dial(jid).unwrap();
    let mut sub = host.event_bus.subscribe();

    let slot = host.require_slot(jid).unwrap();
    host.finish_background_dial_for_slot(
        &slot,
        DialResult {
            account_jid: jid.into(),
            dial_gen,
            disconnect_gen: disc_gen,
            outcome: BackgroundDialOutcome::TimedOut,
        },
    )
    .await;

    let st = host.snapshot_single_account_state(jid).unwrap();
    assert!(st.live_connected);
    assert_eq!(st.backoff.attempts(), 0);
    let ev = tokio::time::timeout(Duration::from_millis(50), sub.next())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        ev,
        CoreEvent::ConnectionChanged {
            status: ConnectionStatus::Connected,
            ..
        }
    ));
}

#[tokio::test]
async fn lifecycle_finish_background_dial_stale_dial_gen_is_ignored() {
    let (_dir, host, _, _) = make_host("lc-dial-stale-gen");
    let jid = "alice@example.com";
    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);
    let disc_gen = host.disconnect_generation(jid);
    let active_gen = host.begin_in_flight_dial(jid).unwrap();

    let slot = host.require_slot(jid).unwrap();
    host.finish_background_dial_for_slot(
        &slot,
        DialResult {
            account_jid: jid.into(),
            dial_gen: active_gen + 77,
            disconnect_gen: disc_gen,
            outcome: BackgroundDialOutcome::Failed(CoreError::Internal("stale".into())),
        },
    )
    .await;

    let st = host.snapshot_single_account_state(jid).unwrap();
    assert_eq!(st.in_flight_dial_gen, Some(active_gen));
    assert_eq!(st.backoff.attempts(), 1);
}

#[tokio::test]
async fn lifecycle_connect_command_on_already_connected_account_returns_connected_true_immediately() {
    let (_dir, host, _, _) = make_host("lc-conn-already");
    let jid = "alice@example.com";
    let (_s, _) = connect_mock_account_e2e(&host, jid, "desk").await;

    let res = host
        .dispatch_command(CoreCommand::Connect {
            account_jid: jid.into(),
            certificate_approval: None,
        })
        .await
        .expect("Connect on live account returns ok");
    assert_eq!(res["connected"], true);
    assert_eq!(res["accountJid"], jid);
    assert_eq!(res["boundJid"], "alice@example.com/desk");
}

#[tokio::test]
async fn lifecycle_connect_command_on_unknown_account_returns_account_not_found() {
    let (_dir, host, _, _) = make_host("lc-conn-unknown");
    let err = host
        .dispatch_command(CoreCommand::Connect {
            account_jid: "unknown@example.com".into(),
            certificate_approval: None,
        })
        .await
        .expect_err("Connect on unknown account must fail");
    assert!(matches!(err, CoreError::AccountNotFound(_)));
}

#[test]
fn lifecycle_reconnect_backoff_exact_exponential_sequence_up_to_cap() {
    let mut b = ReconnectBackoff::new();
    b.mark_connected();
    let expected_secs = [1u64, 2, 4, 8, 16, 32, 60, 60, 60, 60];
    for (idx, secs) in expected_secs.iter().enumerate() {
        assert_eq!(b.next_base_delay(), Some(Duration::from_secs(*secs)));
        assert_eq!(b.attempts(), (idx + 1) as u32);
    }
}

#[test]
fn lifecycle_reconnect_backoff_attempt_overflow_saturation_stays_at_60s_cap() {
    let mut b = ReconnectBackoff::new();
    b.mark_connected();
    for _ in 0..50 {
        let d = b.next_base_delay().unwrap();
        assert!(d <= RECONNECT_MAX_DELAY);
    }
    assert_eq!(b.next_base_delay(), Some(RECONNECT_MAX_DELAY));
    assert_eq!(b.attempts(), 51);
}

#[test]
fn lifecycle_reconnect_backoff_jitter_bounds_across_all_steps_and_seeds() {
    let steps = [
        (Duration::from_secs(1), Duration::from_millis(200)),
        (Duration::from_secs(2), Duration::from_millis(400)),
        (Duration::from_secs(4), Duration::from_millis(800)),
        (Duration::from_secs(8), Duration::from_millis(1_600)),
        (Duration::from_secs(16), Duration::from_millis(2_000)),
        (Duration::from_secs(32), Duration::from_millis(2_000)),
        (Duration::from_secs(60), Duration::from_millis(0)),
    ];
    for (base, max_add) in steps {
        let mut distinct = std::collections::HashSet::new();
        for seed in 0..100u64 {
            let jittered = apply_reconnect_jitter(base, RECONNECT_MAX_DELAY, seed * 37);
            assert!(jittered >= base, "jittered {jittered:?} < base {base:?}");
            assert!(
                jittered <= (base + max_add).min(RECONNECT_MAX_DELAY),
                "jittered {jittered:?} exceeded bound for base {base:?}"
            );
            distinct.insert(jittered);
        }
        if max_add > Duration::ZERO {
            assert!(
                distinct.len() > 1,
                "jitter must spread delays for base {base:?}"
            );
        }
    }
}

#[test]
fn lifecycle_reconnect_backoff_jitter_zero_base_returns_zero() {
    assert_eq!(
        apply_reconnect_jitter(Duration::ZERO, RECONNECT_MAX_DELAY, 999),
        Duration::ZERO
    );
}

#[test]
fn lifecycle_reconnect_backoff_reset_on_success_and_resuppression_on_user_disconnect() {
    let mut b = ReconnectBackoff::new();
    b.mark_connected();
    assert_eq!(b.next_base_delay(), Some(Duration::from_secs(1)));
    assert_eq!(b.next_base_delay(), Some(Duration::from_secs(2)));
    assert_eq!(b.next_base_delay(), Some(Duration::from_secs(4)));
    b.on_reconnect_success();
    assert_eq!(b.attempts(), 0);
    assert_eq!(b.next_base_delay(), Some(Duration::from_secs(1)));

    b.mark_user_disconnected();
    assert!(!b.should_reconnect());
    assert_eq!(b.attempts(), 0);
    assert_eq!(b.next_base_delay(), None);
}

#[test]
fn lifecycle_keepalive_arm_expire_and_record_activity_clears_deadline_and_ping_due() {
    let (_dir, host, _, _) = make_host("lc-ka-arm");
    let jid = "alice@example.com";
    host.register_connected_account(jid);

    host.nudge_reconnect("force-ping");
    assert!(host.snapshot_single_account_state(jid).unwrap().ping_due_now);

    let dl = Instant::now() + Duration::from_secs(5);
    host.arm_pending_ping_deadline(jid, dl);
    let st = host.snapshot_single_account_state(jid).unwrap();
    assert!(!st.ping_due_now, "arming deadline clears ping_due_now");
    assert_eq!(st.pending_ping_deadline, Some(dl));
    assert!(!host.is_ping_deadline_expired(jid, dl - Duration::from_millis(1)));
    assert!(host.is_ping_deadline_expired(jid, dl));

    host.record_keepalive_activity(jid);
    let st2 = host.snapshot_single_account_state(jid).unwrap();
    assert!(st2.pending_ping_deadline.is_none());
    assert!(!st2.ping_due_now);
    assert!(!host.is_ping_deadline_expired(jid, dl + Duration::from_secs(10)));
}

#[test]
fn lifecycle_keepalive_arm_ignored_when_not_live_or_not_desired_connected() {
    let (_dir, host, _, _) = make_host("lc-ka-arm-ignore");
    let jid = "alice@example.com";
    host.register_connected_account(jid);
    host.schedule_reconnect_if_desired(jid);

    // Not live -> arm must be ignored.
    host.arm_pending_ping_deadline(jid, Instant::now() + Duration::from_secs(5));
    assert!(host
        .snapshot_single_account_state(jid)
        .unwrap()
        .pending_ping_deadline
        .is_none());

    // User-disconnected -> arm must be ignored.
    host.mark_user_disconnected(jid);
    host.arm_pending_ping_deadline(jid, Instant::now() + Duration::from_secs(5));
    assert!(host
        .snapshot_single_account_state(jid)
        .unwrap()
        .pending_ping_deadline
        .is_none());
}

#[tokio::test]
async fn lifecycle_keepalive_timeout_rescued_by_buffered_event_keeps_socket_alive() {
    let (_dir, host, _, _) = make_host("lc-ka-rescue-buf");
    // Deliberately do NOT enable pumps so we drive handle_keepalive_ping_timeout deterministically.
    let jid = "alice@example.com";
    let (server, _) = connect_mock_account_e2e(&host, jid, "desk").await;

    // Queue an inbound stanza before timeout triggers.
    server
        .send_raw("<presence xmlns='jabber:client' from='bob@example.com/desk' to='alice@example.com/desk'/>")
        .unwrap();

    host.arm_pending_ping_deadline(jid, Instant::now() - Duration::from_millis(1));
    host.handle_keepalive_ping_timeout(jid).await;

    let st = host.snapshot_single_account_state(jid).unwrap();
    assert!(st.live_connected, "buffered/queued event must rescue keepalive timeout");
    assert!(st.pending_ping_deadline.is_none());
    assert!(st.next_retry_at.is_none());
    let slot = host.require_slot(jid).unwrap();
    assert!(slot.session.lock().await.as_ref().unwrap().is_connected());
}

#[tokio::test]
async fn lifecycle_keepalive_timeout_rescued_within_50ms_grace_window_keeps_socket_alive() {
    let (_dir, host, _, _) = make_host("lc-ka-rescue-50ms");
    let jid = "alice@example.com";
    let (server, _) = connect_mock_account_e2e(&host, jid, "desk").await;

    // Deliver inbound pong 15ms later (well within the 50ms KEEPALIVE_TIMEOUT_GRACE window).
    let sender = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        server
            .send_raw("<iq xmlns='jabber:client' type='result' id='ka-1' from='example.com' to='alice@example.com/desk'/>")
            .unwrap();
        server
    });

    host.arm_pending_ping_deadline(jid, Instant::now() - Duration::from_millis(1));
    host.handle_keepalive_ping_timeout(jid).await;
    let _server = sender.await.unwrap();

    let st = host.snapshot_single_account_state(jid).unwrap();
    assert!(st.live_connected, "50ms grace window must rescue delayed pong");
    assert!(st.pending_ping_deadline.is_none());
    let slot = host.require_slot(jid).unwrap();
    assert!(slot.session.lock().await.as_ref().unwrap().is_connected());
}

#[tokio::test]
async fn lifecycle_keepalive_timeout_with_no_traffic_after_50ms_grace_drops_socket_and_schedules_reconnect(
) {
    let (_dir, host, _, _) = make_host("lc-ka-timeout-drop");
    let jid = "alice@example.com";
    let (_server, _) = connect_mock_account_e2e(&host, jid, "desk").await;
    let mut sub = host.event_bus.subscribe();

    host.arm_pending_ping_deadline(jid, Instant::now() - Duration::from_millis(1));
    let started = Instant::now();
    host.handle_keepalive_ping_timeout(jid).await;
    assert!(
        started.elapsed() >= Duration::from_millis(45),
        "must wait the 50ms grace window before declaring socket dead"
    );

    let st = host.snapshot_single_account_state(jid).unwrap();
    assert!(!st.live_connected);
    assert!(st.backoff.should_reconnect());
    assert!(st.next_retry_at.is_some());

    let slot = host.require_slot(jid).unwrap();
    assert!(!slot.session.lock().await.as_ref().unwrap().is_connected());

    let mut saw_reconnecting = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_millis(30), sub.next()).await {
        if matches!(
            ev,
            CoreEvent::ConnectionChanged {
                status: ConnectionStatus::Reconnecting,
                ..
            }
        ) {
            saw_reconnecting = true;
            break;
        }
    }
    assert!(saw_reconnecting);
}

#[tokio::test]
async fn lifecycle_keepalive_timeout_noop_when_user_disconnected_or_deadline_not_expired() {
    let (_dir, host, _, _) = make_host("lc-ka-timeout-noop");
    let jid = "alice@example.com";
    let (_server, _) = connect_mock_account_e2e(&host, jid, "desk").await;

    // Case 1: future deadline (not expired) -> no-op, stays connected.
    host.arm_pending_ping_deadline(jid, Instant::now() + Duration::from_secs(30));
    host.handle_keepalive_ping_timeout(jid).await;
    assert!(host.snapshot_single_account_state(jid).unwrap().live_connected);
    assert!(host
        .require_slot(jid)
        .unwrap()
        .session
        .lock()
        .await
        .as_ref()
        .unwrap()
        .is_connected());

    // Case 2: user-disconnected -> no-op, stays not desired-connected.
    host.mark_user_disconnected(jid);
    host.handle_keepalive_ping_timeout(jid).await;
    assert!(!host.is_desired_connected(jid));
}

#[test]
fn lifecycle_nudge_reconnect_force_ping_true_vs_false_behavior() {
    let (_dir, host, _, _) = make_host("lc-nudge-forceping");
    let live = "live@example.com";
    let reconn = "reconn@example.com";
    let disc = "disc@example.com";

    host.register_connected_account(live);
    host.register_connected_account(reconn);
    host.register_connected_account(disc);
    host.mark_user_disconnected(disc);

    // Push reconn deep into backoff and arm an in-flight dial.
    for _ in 0..4 {
        host.schedule_reconnect_if_desired(reconn);
    }
    let old_gen = host.begin_in_flight_dial(reconn).unwrap();
    assert!(old_gen > 0);

    // force_ping = false -> wakes reconn & clears stale in_flight_dial_gen, does NOT set ping_due_now on live!
    host.nudge_reconnect_inner("net-change", false);
    assert!(!host.snapshot_single_account_state(live).unwrap().ping_due_now);
    let reconn_st = host.snapshot_single_account_state(reconn).unwrap();
    assert!(reconn_st.in_flight_dial_gen.is_none());
    let (due, _, _, _, _) = host.snapshot_pump_schedule(Instant::now());
    assert_eq!(due, vec![reconn.to_string()]);
    assert!(!host.is_desired_connected(disc));

    // force_ping = true -> ALSO marks live account for immediate keepalive probe!
    host.nudge_reconnect_inner("wake", true);
    assert!(host.snapshot_single_account_state(live).unwrap().ping_due_now);
    assert!(!host.is_desired_connected(disc));
}

// =============================================================================
// SECTION 6: Desktop Idle WebView & Unread Badge State Machines (62 tests)
// =============================================================================

#[test]
fn idle_ctrl_initial_state_alive_gen_zero() {
    let ctrl = IdleWebViewController::new();
    assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
    assert_eq!(ctrl.current_generation(), 0);
    assert!(ctrl.is_alive());
    assert!(!ctrl.is_destroyed());
    assert!(!ctrl.is_hidden_pending_destroy());
}

#[test]
fn idle_ctrl_on_hidden_transitions_alive_to_hidden_pending_and_increments_gen() {
    let mut ctrl = IdleWebViewController::new();
    let gen = ctrl.on_hidden();
    assert_eq!(gen, 1);
    assert_eq!(ctrl.current_generation(), 1);
    assert_eq!(
        ctrl.state(),
        WebViewLifecycleState::HiddenPendingDestroy { generation: 1 }
    );
    assert!(ctrl.is_alive());
    assert!(ctrl.is_hidden_pending_destroy());
    assert!(!ctrl.is_destroyed());
}

#[test]
fn idle_ctrl_repeated_on_hidden_advances_generation_invalidating_older_timers() {
    let mut ctrl = IdleWebViewController::new();
    let g1 = ctrl.on_hidden();
    let g2 = ctrl.on_hidden();
    let g3 = ctrl.on_hidden();
    assert_eq!((g1, g2, g3), (1, 2, 3));
    assert!(!ctrl.try_begin_destroy(g1));
    assert!(!ctrl.try_begin_destroy(g2));
    assert!(ctrl.try_begin_destroy(g3));
}

#[test]
fn idle_ctrl_try_begin_destroy_exact_gen_transitions_to_destroying() {
    let mut ctrl = IdleWebViewController::new();
    let g = ctrl.on_hidden();
    assert!(ctrl.try_begin_destroy(g));
    assert_eq!(
        ctrl.state(),
        WebViewLifecycleState::Destroying {
            reopen_requested: false
        }
    );
    assert!(!ctrl.is_alive());
    assert!(ctrl.is_destroyed());
    assert!(!ctrl.is_hidden_pending_destroy());
}

#[test]
fn idle_ctrl_try_begin_destroy_stale_gen_rejected() {
    let mut ctrl = IdleWebViewController::new();
    let g1 = ctrl.on_hidden();
    assert!(ctrl.cancel_pending_destroy());
    assert!(!ctrl.try_begin_destroy(g1));
    assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
}

#[test]
fn idle_ctrl_try_begin_destroy_rejected_from_alive_destroying_destroyed_recreating() {
    let mut ctrl = IdleWebViewController::new();
    // Alive
    assert!(!ctrl.try_begin_destroy(0));
    // Destroying
    let g = ctrl.on_hidden();
    assert!(ctrl.try_begin_destroy(g));
    assert!(!ctrl.try_begin_destroy(g));
    // Destroyed
    assert!(!ctrl.on_window_destroyed());
    assert!(!ctrl.try_begin_destroy(g));
    assert!(!ctrl.try_begin_destroy(ctrl.current_generation()));
    // Recreating
    assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
    assert!(!ctrl.try_begin_destroy(ctrl.current_generation()));
}

#[test]
fn idle_ctrl_begin_reopen_from_alive_existing_vs_missing_window() {
    let mut c1 = IdleWebViewController::new();
    assert_eq!(c1.begin_reopen(true), ReopenAction::ShowExisting);
    assert_eq!(c1.state(), WebViewLifecycleState::Alive);
    assert_eq!(c1.current_generation(), 1);

    let mut c2 = IdleWebViewController::new();
    assert_eq!(c2.begin_reopen(false), ReopenAction::RecreateNow);
    assert_eq!(c2.state(), WebViewLifecycleState::Recreating);
    assert_eq!(c2.current_generation(), 1);
}

#[test]
fn idle_ctrl_begin_reopen_from_hidden_pending_existing_vs_missing_window() {
    let mut c1 = IdleWebViewController::new();
    let g1 = c1.on_hidden();
    assert_eq!(c1.begin_reopen(true), ReopenAction::ShowExisting);
    assert_eq!(c1.state(), WebViewLifecycleState::Alive);
    assert!(!c1.try_begin_destroy(g1));

    let mut c2 = IdleWebViewController::new();
    let g2 = c2.on_hidden();
    assert_eq!(c2.begin_reopen(false), ReopenAction::RecreateNow);
    assert_eq!(c2.state(), WebViewLifecycleState::Recreating);
    assert!(!c2.try_begin_destroy(g2));
}

#[test]
fn idle_ctrl_begin_reopen_from_destroying_latches_reopen_requested_idempotently() {
    let mut ctrl = IdleWebViewController::new();
    let g = ctrl.on_hidden();
    assert!(ctrl.try_begin_destroy(g));
    assert_eq!(ctrl.begin_reopen(true), ReopenAction::QueuedBehindDestroy);
    assert_eq!(ctrl.begin_reopen(false), ReopenAction::QueuedBehindDestroy);
    assert_eq!(
        ctrl.state(),
        WebViewLifecycleState::Destroying {
            reopen_requested: true
        }
    );
}

#[test]
fn idle_ctrl_begin_reopen_from_destroyed_existing_vs_missing_window() {
    let mut c1 = IdleWebViewController::new();
    let g1 = c1.on_hidden();
    assert!(c1.try_begin_destroy(g1));
    assert!(!c1.on_window_destroyed());
    assert_eq!(c1.begin_reopen(false), ReopenAction::RecreateNow);
    assert_eq!(c1.state(), WebViewLifecycleState::Recreating);

    let mut c2 = IdleWebViewController::new();
    let g2 = c2.on_hidden();
    assert!(c2.try_begin_destroy(g2));
    assert!(!c2.on_window_destroyed());
    assert_eq!(c2.begin_reopen(true), ReopenAction::ShowExisting);
    assert_eq!(c2.state(), WebViewLifecycleState::Alive);
}

#[test]
fn idle_ctrl_begin_reopen_from_recreating_existing_vs_missing_window() {
    let mut ctrl = IdleWebViewController::new();
    assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
    assert_eq!(ctrl.begin_reopen(false), ReopenAction::AlreadyRecreating);
    assert_eq!(ctrl.state(), WebViewLifecycleState::Recreating);
    // If OS already made the window visible mid-recreate, ShowExisting is returned.
    assert_eq!(ctrl.begin_reopen(true), ReopenAction::ShowExisting);
    assert_eq!(ctrl.state(), WebViewLifecycleState::Recreating);
}

#[test]
fn idle_ctrl_finish_recreate_success_and_failure_and_noop_when_not_recreating() {
    let mut ctrl = IdleWebViewController::new();
    // Failure when Alive is a no-op.
    ctrl.finish_recreate(false);
    assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);

    // Recreating -> failure rolls back to Destroyed.
    assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
    ctrl.finish_recreate(false);
    assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);

    // Recreating -> success moves to Alive and bumps generation.
    assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
    let gen_before = ctrl.current_generation();
    ctrl.finish_recreate(true);
    assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
    assert_eq!(ctrl.current_generation(), gen_before + 1);
}

#[test]
fn idle_ctrl_rollback_destroy_failure_preserves_reopen_requested_flag() {
    let mut ctrl = IdleWebViewController::new();
    let g = ctrl.on_hidden();
    assert!(ctrl.try_begin_destroy(g));
    assert_eq!(ctrl.begin_reopen(true), ReopenAction::QueuedBehindDestroy);

    assert!(
        ctrl.rollback_destroy_failure(),
        "rollback must report reopen_requested=true"
    );
    assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
    assert!(ctrl.is_alive());
}

#[test]
fn idle_ctrl_rollback_destroy_failure_from_destroyed_returns_false_and_restores_alive() {
    let mut ctrl = IdleWebViewController::new();
    let g = ctrl.on_hidden();
    assert!(ctrl.try_begin_destroy(g));
    assert!(!ctrl.on_window_destroyed());
    assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);

    assert!(!ctrl.rollback_destroy_failure());
    assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
}

#[test]
fn idle_ctrl_rollback_destroy_failure_from_alive_or_recreating_is_noop() {
    let mut ctrl = IdleWebViewController::new();
    let gen0 = ctrl.current_generation();
    assert!(!ctrl.rollback_destroy_failure());
    assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
    assert_eq!(ctrl.current_generation(), gen0);

    assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
    let gen1 = ctrl.current_generation();
    assert!(!ctrl.rollback_destroy_failure());
    assert_eq!(ctrl.state(), WebViewLifecycleState::Recreating);
    assert_eq!(ctrl.current_generation(), gen1);
}

#[test]
fn idle_ctrl_on_window_destroyed_returns_true_only_when_reopen_latched() {
    let mut c1 = IdleWebViewController::new();
    let g1 = c1.on_hidden();
    assert!(c1.try_begin_destroy(g1));
    assert!(!c1.on_window_destroyed());
    assert_eq!(c1.state(), WebViewLifecycleState::Destroyed);

    let mut c2 = IdleWebViewController::new();
    let g2 = c2.on_hidden();
    assert!(c2.try_begin_destroy(g2));
    assert_eq!(c2.begin_reopen(true), ReopenAction::QueuedBehindDestroy);
    assert!(c2.on_window_destroyed());
    assert_eq!(c2.state(), WebViewLifecycleState::Destroyed);

    // Unexpected OS destroy while Alive -> Destroyed, returns false.
    let mut c3 = IdleWebViewController::new();
    assert!(!c3.on_window_destroyed());
    assert_eq!(c3.state(), WebViewLifecycleState::Destroyed);
}

#[test]
fn idle_ctrl_on_webview_ready_cancels_hidden_pending_and_recreating_but_not_destroying_or_destroyed()
{
    // Cancels HiddenPendingDestroy:
    let mut c1 = IdleWebViewController::new();
    let g1 = c1.on_hidden();
    c1.on_webview_ready();
    assert_eq!(c1.state(), WebViewLifecycleState::Alive);
    assert!(!c1.try_begin_destroy(g1));

    // Completes Recreating -> Alive:
    let mut c2 = IdleWebViewController::new();
    assert_eq!(c2.begin_reopen(false), ReopenAction::RecreateNow);
    c2.on_webview_ready();
    assert_eq!(c2.state(), WebViewLifecycleState::Alive);

    // Does NOT clobber Destroying:
    let mut c3 = IdleWebViewController::new();
    let g3 = c3.on_hidden();
    assert!(c3.try_begin_destroy(g3));
    c3.on_webview_ready();
    assert_eq!(
        c3.state(),
        WebViewLifecycleState::Destroying {
            reopen_requested: false
        }
    );

    // Does NOT clobber Destroyed:
    assert!(!c3.on_window_destroyed());
    c3.on_webview_ready();
    assert_eq!(c3.state(), WebViewLifecycleState::Destroyed);
}

#[tokio::test]
async fn idle_ctrl_should_destroy_on_idle_matrix_resident_0_to_3_and_opt_in() {
    for resident in 0..=3usize {
        assert_eq!(should_destroy_idle_webview(resident, false), resident > 0);
        assert!(should_destroy_idle_webview(resident, true));
    }

    let (_dir, host, _, _) = make_host("idle-matrix");
    assert!(!host.should_destroy_on_idle());
    host.set_idle_destroy_opt_in(true);
    assert!(host.should_destroy_on_idle());
    host.set_idle_destroy_opt_in(false);
    assert!(!host.should_destroy_on_idle());

    for (idx, jid) in ["u1@example.com", "u2@example.com", "u3@example.com"]
        .iter()
        .enumerate()
    {
        let mut cfg = yakyu_core::AccountConfig::new(*jid, None);
        cfg.auto_connect = false;
        host.dispatch_command(CoreCommand::AddAccount { config: cfg })
            .await
            .unwrap();
        assert_eq!(host.idle_status().resident_accounts, idx + 1);
        assert!(host.should_destroy_on_idle());
    }

    for jid in ["u1@example.com", "u2@example.com", "u3@example.com"] {
        host.dispatch_command(CoreCommand::RemoveAccount {
            account_jid: jid.into(),
            purge_data: false,
            preserve_openpgp_keys: true,
            invalidate_fast_token: false,
        })
        .await
        .unwrap();
    }
    assert_eq!(host.idle_status().resident_accounts, 0);
    assert!(!host.should_destroy_on_idle());
}

#[tokio::test]
async fn idle_ctrl_begin_shutdown_blocks_should_destroy_on_idle_even_with_resident_accounts_and_opt_in(
) {
    let (_dir, host, _, _) = make_host("idle-shutdown-block");
    let mut cfg = yakyu_core::AccountConfig::new("alice@example.com", None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();
    host.set_idle_destroy_opt_in(true);
    assert!(host.should_destroy_on_idle());

    host.begin_shutdown();
    assert!(host.is_shutting_down());
    assert!(!host.should_destroy_on_idle());
}

#[test]
fn idle_ctrl_consume_idle_destroy_exit_is_one_shot_and_cleared_by_begin_shutdown() {
    let (_dir, host, _, _) = make_host("idle-exit-oneshot");
    assert!(!host.consume_idle_destroy_exit());

    host.idle_destroy_exit_pending.store(true, Ordering::SeqCst);
    assert!(host.consume_idle_destroy_exit());
    assert!(
        !host.consume_idle_destroy_exit(),
        "second consume must return false"
    );

    host.idle_destroy_exit_pending.store(true, Ordering::SeqCst);
    host.begin_shutdown();
    assert!(!host.consume_idle_destroy_exit());
}

// --- Exhaustive 32-combination truth table for `should_post_native_notification` ---
// Tuple order: (window_exists, idle_hidden_or_destroyed, is_visible, is_minimized, is_focused).
// ONLY (true, false, true, false, true) suppresses native notification (returns `false`).

#[test]
fn notif_policy_tt_00_no_win_not_idle_invis_unmin_unfoc() {
    assert!(should_post_native_notification(false, false, false, false, false));
}
#[test]
fn notif_policy_tt_01_no_win_not_idle_invis_unmin_foc() {
    assert!(should_post_native_notification(false, false, false, false, true));
}
#[test]
fn notif_policy_tt_02_no_win_not_idle_invis_min_unfoc() {
    assert!(should_post_native_notification(false, false, false, true, false));
}
#[test]
fn notif_policy_tt_03_no_win_not_idle_invis_min_foc() {
    assert!(should_post_native_notification(false, false, false, true, true));
}
#[test]
fn notif_policy_tt_04_no_win_not_idle_vis_unmin_unfoc() {
    assert!(should_post_native_notification(false, false, true, false, false));
}
#[test]
fn notif_policy_tt_05_no_win_not_idle_vis_unmin_foc() {
    assert!(should_post_native_notification(false, false, true, false, true));
}
#[test]
fn notif_policy_tt_06_no_win_not_idle_vis_min_unfoc() {
    assert!(should_post_native_notification(false, false, true, true, false));
}
#[test]
fn notif_policy_tt_07_no_win_not_idle_vis_min_foc() {
    assert!(should_post_native_notification(false, false, true, true, true));
}
#[test]
fn notif_policy_tt_08_no_win_idle_invis_unmin_unfoc() {
    assert!(should_post_native_notification(false, true, false, false, false));
}
#[test]
fn notif_policy_tt_09_no_win_idle_invis_unmin_foc() {
    assert!(should_post_native_notification(false, true, false, false, true));
}
#[test]
fn notif_policy_tt_10_no_win_idle_invis_min_unfoc() {
    assert!(should_post_native_notification(false, true, false, true, false));
}
#[test]
fn notif_policy_tt_11_no_win_idle_invis_min_foc() {
    assert!(should_post_native_notification(false, true, false, true, true));
}
#[test]
fn notif_policy_tt_12_no_win_idle_vis_unmin_unfoc() {
    assert!(should_post_native_notification(false, true, true, false, false));
}
#[test]
fn notif_policy_tt_13_no_win_idle_vis_unmin_foc() {
    assert!(should_post_native_notification(false, true, true, false, true));
}
#[test]
fn notif_policy_tt_14_no_win_idle_vis_min_unfoc() {
    assert!(should_post_native_notification(false, true, true, true, false));
}
#[test]
fn notif_policy_tt_15_no_win_idle_vis_min_foc() {
    assert!(should_post_native_notification(false, true, true, true, true));
}
#[test]
fn notif_policy_tt_16_win_not_idle_invis_unmin_unfoc() {
    assert!(should_post_native_notification(true, false, false, false, false));
}
#[test]
fn notif_policy_tt_17_win_not_idle_invis_unmin_foc() {
    assert!(should_post_native_notification(true, false, false, false, true));
}
#[test]
fn notif_policy_tt_18_win_not_idle_invis_min_unfoc() {
    assert!(should_post_native_notification(true, false, false, true, false));
}
#[test]
fn notif_policy_tt_19_win_not_idle_invis_min_foc() {
    assert!(should_post_native_notification(true, false, false, true, true));
}
#[test]
fn notif_policy_tt_20_win_not_idle_vis_unmin_unfoc() {
    assert!(should_post_native_notification(true, false, true, false, false));
}
#[test]
fn notif_policy_tt_21_win_not_idle_vis_unmin_foc_suppresses_native() {
    assert!(!should_post_native_notification(true, false, true, false, true));
}
#[test]
fn notif_policy_tt_22_win_not_idle_vis_min_unfoc() {
    assert!(should_post_native_notification(true, false, true, true, false));
}
#[test]
fn notif_policy_tt_23_win_not_idle_vis_min_foc() {
    assert!(should_post_native_notification(true, false, true, true, true));
}
#[test]
fn notif_policy_tt_24_win_idle_invis_unmin_unfoc() {
    assert!(should_post_native_notification(true, true, false, false, false));
}
#[test]
fn notif_policy_tt_25_win_idle_invis_unmin_foc() {
    assert!(should_post_native_notification(true, true, false, false, true));
}
#[test]
fn notif_policy_tt_26_win_idle_invis_min_unfoc() {
    assert!(should_post_native_notification(true, true, false, true, false));
}
#[test]
fn notif_policy_tt_27_win_idle_invis_min_foc() {
    assert!(should_post_native_notification(true, true, false, true, true));
}
#[test]
fn notif_policy_tt_28_win_idle_vis_unmin_unfoc() {
    assert!(should_post_native_notification(true, true, true, false, false));
}
#[test]
fn notif_policy_tt_29_win_idle_vis_unmin_foc() {
    assert!(should_post_native_notification(true, true, true, false, true));
}
#[test]
fn notif_policy_tt_30_win_idle_vis_min_unfoc() {
    assert!(should_post_native_notification(true, true, true, true, false));
}
#[test]
fn notif_policy_tt_31_win_idle_vis_min_foc() {
    assert!(should_post_native_notification(true, true, true, true, true));
}

// --- UnreadTracker & Badge Formatting (10 tests) ---

#[tokio::test]
async fn unread_tracker_apply_full_snapshot_replaces_all_accounts_and_drops_removed() {
    let (_dir, host, _, _) = make_host("unread-full-snap");
    let (a, b) = ("alice@example.com", "bob@example.com");
    let (_sa, store_a) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    store_a
        .upsert_conversation(&make_conv_record(a, "p1@example.com", ConversationKind::Chat, 3))
        .await
        .unwrap();
    store_b
        .upsert_conversation(&make_conv_record(b, "p2@example.com", ConversationKind::Chat, 4))
        .await
        .unwrap();

    let mut tracker = UnreadTracker::new();
    tracker.apply_account_snapshot("stale@example.com", [("x@example.com", 99)], 99);
    assert_eq!(tracker.total(), 99);

    let full = host.build_snapshot_preferring_live(None, 10).await.unwrap();
    let total = tracker.apply_full_snapshot(&full);
    assert_eq!(total, 7, "apply_full_snapshot must drop stale@example.com and sum 3+4");
    assert_eq!(tracker.total(), 7);
}

#[test]
fn unread_tracker_apply_account_snapshot_isolates_sibling_accounts() {
    let mut tracker = UnreadTracker::new();
    assert_eq!(
        tracker.apply_account_snapshot("a@example.com", [("p1@example.com", 2)], 2),
        2
    );
    assert_eq!(
        tracker.apply_account_snapshot("b@example.com", [("p2@example.com", 5)], 5),
        7
    );
    assert_eq!(
        tracker.apply_account_snapshot("a@example.com", [("p1@example.com", 1)], 1),
        6
    );
}

#[test]
fn unread_tracker_update_conversation_recomputes_account_sum_with_canonical_jids() {
    let mut tracker = UnreadTracker::new();
    assert_eq!(
        tracker.update_conversation("ALICE@Example.com/Desk", "BOB@example.com/Phone", 4),
        4
    );
    assert_eq!(
        tracker.update_conversation("alice@example.com", "carol@example.com", 3),
        7
    );
    assert_eq!(
        tracker.update_conversation("alice@example.com", "bob@example.com", 1),
        4
    );
}

#[test]
fn unread_tracker_update_conversation_saturation_at_u32_max() {
    let mut tracker = UnreadTracker::new();
    tracker.update_conversation("a@example.com", "c1@example.com", u32::MAX - 5);
    assert_eq!(
        tracker.update_conversation("a@example.com", "c2@example.com", 20),
        u32::MAX
    );
    assert_eq!(
        tracker.update_account_notification("b@example.com", 10),
        u32::MAX
    );
}

#[test]
fn unread_tracker_update_account_notification_overrides_account_total() {
    let mut tracker = UnreadTracker::new();
    tracker.apply_account_snapshot("a@example.com", [("p@example.com", 2)], 2);
    tracker.apply_account_snapshot("b@example.com", [("q@example.com", 3)], 3);
    assert_eq!(tracker.update_account_notification("A@EXAMPLE.COM/res", 10), 13);
    assert_eq!(tracker.total(), 13);
}

#[test]
fn unread_tracker_remove_conversation_updates_account_sum_and_missing_is_noop() {
    let mut tracker = UnreadTracker::new();
    tracker.apply_account_snapshot(
        "a@example.com",
        [("c1@example.com", 4), ("c2@example.com", 6)],
        10,
    );
    assert_eq!(tracker.remove_conversation("a@example.com", "absent@example.com"), 10);
    assert_eq!(tracker.remove_conversation("missing@example.com", "c1@example.com"), 10);
    assert_eq!(tracker.remove_conversation("ALICE@x", "c1@example.com"), 10);
    assert_eq!(tracker.remove_conversation("A@EXAMPLE.COM/r", "C1@example.com"), 6);
    assert_eq!(tracker.remove_conversation("a@example.com", "c2@example.com"), 0);
}

#[test]
fn unread_tracker_remove_account_drops_account_and_conversations() {
    let mut tracker = UnreadTracker::new();
    tracker.apply_account_snapshot("a@example.com", [("c1@example.com", 3)], 3);
    tracker.apply_account_snapshot("b@example.com", [("c2@example.com", 5)], 5);
    assert_eq!(tracker.remove_account("A@Example.com/Desk"), 5);
    assert_eq!(tracker.remove_account("a@example.com"), 5);
    // Updating a conversation after account removal starts fresh for that account.
    assert_eq!(tracker.update_conversation("a@example.com", "c3@example.com", 2), 7);
}

#[test]
fn unread_tracker_three_accounts_interleaved_snapshots_notifications_deletes() {
    let mut tracker = UnreadTracker::new();
    assert_eq!(
        tracker.apply_account_snapshot("a@ex.com", [("x@ex.com", 2), ("y@ex.com", 3)], 5),
        5
    );
    assert_eq!(
        tracker.apply_account_snapshot("b@ex.com", [("z@ex.com", 4)], 4),
        9
    );
    assert_eq!(
        tracker.apply_account_snapshot("c@ex.com", [("w@ex.com", 1)], 1),
        10
    );
    assert_eq!(tracker.update_account_notification("c@ex.com", 6), 15);
    assert_eq!(tracker.remove_conversation("a@ex.com", "x@ex.com"), 13);
    assert_eq!(tracker.update_conversation("b@ex.com", "z@ex.com", 0), 9);
    assert_eq!(tracker.remove_account("c@ex.com"), 3);
    assert_eq!(tracker.total(), 3);
}

#[test]
fn unread_badge_dock_and_tray_formatting_boundaries() {
    assert_eq!(format_dock_badge_label(0), None);
    assert_eq!(format_dock_badge_label(1).as_deref(), Some("1"));
    assert_eq!(format_dock_badge_label(9).as_deref(), Some("9"));
    assert_eq!(format_dock_badge_label(99).as_deref(), Some("99"));
    assert_eq!(format_dock_badge_label(1000).as_deref(), Some("1000"));
    assert_eq!(
        format_dock_badge_label(u32::MAX).as_deref(),
        Some("4294967295")
    );

    assert_eq!(format_tray_tooltip(0), "Yakyu Chat");
    assert_eq!(format_tray_tooltip(1), "Yakyu Chat (1 unread)");
    assert_eq!(format_tray_tooltip(99), "Yakyu Chat (99 unread)");
}

#[tokio::test]
async fn unread_snapshot_metrics_epoch_guard_single_account_and_full_snapshot_cases() {
    let (_dir, host, _, _) = make_host("unread-epoch-guard");
    let (a, b) = ("a@example.com", "b@example.com");
    let (_sa, store_a) = connect_mock_account_e2e(&host, a, "desk").await;
    let (_sb, store_b) = connect_mock_account_e2e(&host, b, "desk").await;

    store_a
        .upsert_conversation(&make_conv_record(a, "p@example.com", ConversationKind::Chat, 3))
        .await
        .unwrap();
    store_b
        .upsert_conversation(&make_conv_record(b, "q@example.com", ConversationKind::Chat, 4))
        .await
        .unwrap();

    // Matching epoch full snapshot applies 3 + 4 = 7.
    let epoch = host.account_registry_epoch.load(Ordering::SeqCst);
    let full = host.build_snapshot_preferring_live(None, 10).await.unwrap();
    assert_eq!(host.apply_snapshot_metrics_if_current(epoch, None, &full), Some(7));
    assert_eq!(host.idle_status().unread_total, 7);

    // Matching epoch single-account snapshot updates only A without clobbering B.
    store_a
        .upsert_conversation(&make_conv_record(a, "p@example.com", ConversationKind::Chat, 1))
        .await
        .unwrap();
    let snap_a = host.build_snapshot_preferring_live(Some(a), 10).await.unwrap();
    assert_eq!(
        host.apply_snapshot_metrics_if_current(epoch, Some(a), &snap_a),
        Some(5)
    );
    assert_eq!(host.idle_status().unread_total, 5);

    // Mismatched epoch (stale) is rejected -> returns None and preserves unread_total == 5.
    assert!(host
        .apply_snapshot_metrics_if_current(epoch.wrapping_sub(1), None, &full)
        .is_none());
    assert_eq!(host.idle_status().unread_total, 5);

    // Full snapshot with wrong account count (e.g. single-account snap passed as full) is rejected.
    assert!(host
        .apply_snapshot_metrics_if_current(epoch, None, &snap_a)
        .is_none());
}

// =============================================================================
// SECTION 7: Local Fast-Path SQLite Reads & AccountFastHandles Event Sync (30 tests)
// =============================================================================

async fn setup_sqlite_account_for_fast_path(
    label: &str,
    jid: &str,
) -> (TempDirGuard, Arc<YakyuCoreHost>, Arc<dyn AccountStore>) {
    let (dir, host, _, _) = make_host(label);
    let mut cfg = yakyu_core::AccountConfig::new(jid, None);
    cfg.auto_connect = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .expect("AddAccount sqlite");
    let store = host.store_for(jid).expect("sqlite store handle");
    (dir, host, store)
}

#[tokio::test]
async fn fast_handles_sync_connection_changed_connected_reconnecting_error_disconnected() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-conn", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    // Stale Connected (seq <= synced_seq) is rejected!
    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::ConnectionChanged {
            account_jid: jid.into(),
            status: ConnectionStatus::Connected,
            bound_jid: Some("alice@example.com/stale".into()),
            fast_token: None,
            connection_security: None,
        },
    );
    assert_eq!(
        host.fast_handles_for(jid).unwrap().snapshot_meta.status,
        ConnectionStatus::Disconnected
    );

    // Fresh Connected sets status & bound_jid.
    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::ConnectionChanged {
            account_jid: jid.into(),
            status: ConnectionStatus::Connected,
            bound_jid: Some("alice@example.com/desk".into()),
            fast_token: None,
            connection_security: None,
        },
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::MucJoined {
            account_jid: jid.into(),
            room_jid: "dev@conference.example.com".into(),
            nick: "alice".into(),
        },
    );

    // Transient Reconnecting preserves joined_mucs and bound_jid!
    host.apply_event_to_fast_handles(
        base + 3,
        &CoreEvent::ConnectionChanged {
            account_jid: jid.into(),
            status: ConnectionStatus::Reconnecting,
            bound_jid: None,
            fast_token: None,
            connection_security: None,
        },
    );
    let h_rec = host.fast_handles_for(jid).unwrap();
    assert_eq!(h_rec.snapshot_meta.status, ConnectionStatus::Reconnecting);
    assert_eq!(
        h_rec.snapshot_meta.joined_mucs.get("dev@conference.example.com").map(String::as_str),
        Some("alice")
    );

    // Error sets disconnected security report without clearing MUC map until Disconnected.
    host.apply_event_to_fast_handles(
        base + 4,
        &CoreEvent::ConnectionChanged {
            account_jid: jid.into(),
            status: ConnectionStatus::Error("tls error".into()),
            bound_jid: None,
            fast_token: None,
            connection_security: None,
        },
    );
    let h_err = host.fast_handles_for(jid).unwrap();
    assert!(matches!(h_err.snapshot_meta.status, ConnectionStatus::Error(_)));
    assert!(h_err.snapshot_meta.connection_security.is_some());

    // Disconnected wipes bound_jid, joined_mucs, joining_mucs, occupants, contact_presences, own_resources!
    host.apply_event_to_fast_handles(
        base + 5,
        &CoreEvent::ConnectionChanged {
            account_jid: jid.into(),
            status: ConnectionStatus::Disconnected,
            bound_jid: None,
            fast_token: None,
            connection_security: None,
        },
    );
    let h_disc = host.fast_handles_for(jid).unwrap();
    assert_eq!(h_disc.snapshot_meta.status, ConnectionStatus::Disconnected);
    assert!(h_disc.snapshot_meta.bound_jid.is_none());
    assert!(h_disc.snapshot_meta.joined_mucs.is_empty());
}

#[tokio::test]
async fn fast_handles_sync_openpgp_status_changed_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-pgp", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;
    let next_status = make_openpgp_status(true, TrustStateStatus::Sealed);

    // Stale rejected.
    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::OpenPgpStatusChanged {
            account_jid: jid.into(),
            status: next_status.clone(),
        },
    );
    assert!(!host.openpgp_status_for(jid).unwrap().has_key);

    // Fresh applied to BOTH openpgp_status and snapshot_meta.openpgp.
    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::OpenPgpStatusChanged {
            account_jid: jid.into(),
            status: next_status.clone(),
        },
    );
    let h = host.fast_handles_for(jid).unwrap();
    assert!(h.openpgp_status.as_ref().unwrap().has_key);
    assert!(h.snapshot_meta.openpgp.has_key);
    assert_eq!(
        h.snapshot_meta.openpgp.trust_verdict.status,
        TrustStateStatus::Sealed
    );
}

#[tokio::test]
async fn fast_handles_sync_trust_state_changed_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-trust", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;
    let verdict = TrustStateVerdict {
        status: TrustStateStatus::Compromised,
        details: Some(vec!["seal mismatch".into()]),
    };

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::TrustStateChanged {
            account_jid: jid.into(),
            verdict: verdict.clone(),
            peer_jid: Some("bob@example.com".into()),
        },
    );
    assert_ne!(
        host.openpgp_status_for(jid).unwrap().trust_verdict.status,
        TrustStateStatus::Compromised
    );

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::TrustStateChanged {
            account_jid: jid.into(),
            verdict: verdict.clone(),
            peer_jid: Some("bob@example.com".into()),
        },
    );
    let h = host.fast_handles_for(jid).unwrap();
    assert_eq!(
        h.openpgp_status.unwrap().trust_verdict.status,
        TrustStateStatus::Compromised
    );
    assert_eq!(
        h.snapshot_meta.openpgp.trust_verdict.status,
        TrustStateStatus::Compromised
    );
}

#[tokio::test]
async fn fast_handles_sync_peer_keys_updated_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-peerkeys", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;
    let peer_key = yakyu_core::PeerKeySummary {
        peer_jid: "bob@example.com".into(),
        fingerprint: "AABBCCDD".into(),
        is_active: true,
        is_post_quantum: true,
        version: 6,
        primary_algorithm: "ML-DSA-87+Ed448".into(),
        encryption_algorithms: vec!["ML-KEM-1024+X448".into()],
        standing: key_standing(Some(KeyDecision::Verified), false, false),
        created_at: None,
        public_armored: None,
    };

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::PeerKeysUpdated {
            account_jid: jid.into(),
            peer_jid: "BOB@Example.com/Desk".into(),
            keys: vec![peer_key.clone()],
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .peer_keys
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::PeerKeysUpdated {
            account_jid: jid.into(),
            peer_jid: "BOB@Example.com/Desk".into(),
            keys: vec![peer_key],
        },
    );
    let pk = &host.fast_handles_for(jid).unwrap().snapshot_meta.peer_keys;
    assert_eq!(pk["bob@example.com"].len(), 1);
    assert_eq!(pk["bob@example.com"][0].fingerprint, "AABBCCDD");
}

#[tokio::test]
async fn fast_handles_sync_presence_updated_contact_multi_resource_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-pres-c", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    // Stale ignored.
    host.apply_event_to_fast_handles(
        base,
        &make_presence_updated_event(jid, "bob@example.com/a", "available", None, None, None),
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .contact_presences
        .is_empty());

    // Two resources available, then one goes unavailable.
    host.apply_event_to_fast_handles(
        base + 1,
        &make_presence_updated_event(
            jid,
            "bob@example.com/phone",
            "available",
            Some("away"),
            Some("Walking"),
            Some(1),
        ),
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &make_presence_updated_event(
            jid,
            "bob@example.com/desk",
            "available",
            Some("chat"),
            Some("Ready"),
            Some(5),
        ),
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .contact_presences["bob@example.com"]
            .len(),
        2
    );

    host.apply_event_to_fast_handles(
        base + 3,
        &make_presence_updated_event(jid, "bob@example.com/phone", "unavailable", None, None, None),
    );
    let pres = &host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .contact_presences["bob@example.com"];
    assert_eq!(pres.len(), 1);
    assert_eq!(pres[0].resource, "desk");
    assert_eq!(pres[0].priority, Some(5));
}

#[tokio::test]
async fn fast_handles_sync_presence_updated_own_resources_available_and_unavailable() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-pres-own", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base + 1,
        &make_presence_updated_event(jid, "alice@example.com/phone", "available", None, None, None),
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &make_presence_updated_event(jid, "alice@example.com/laptop", "available", None, None, None),
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .own_resources
            .len(),
        2
    );

    host.apply_event_to_fast_handles(
        base + 3,
        &make_presence_updated_event(jid, "alice@example.com/phone", "unavailable", None, None, None),
    );
    let own = &host.fast_handles_for(jid).unwrap().snapshot_meta.own_resources;
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].resource, "laptop");

    // Bare unavailable clears all own resources.
    host.apply_event_to_fast_handles(
        base + 4,
        &make_presence_updated_event(jid, "alice@example.com", "unavailable", None, None, None),
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .own_resources
        .is_empty());
}

#[tokio::test]
async fn fast_handles_sync_presence_updated_bare_unavailable_clears_all_resources() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-pres-bare", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base + 1,
        &make_presence_updated_event(jid, "bob@example.com/r1", "available", None, None, None),
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &make_presence_updated_event(jid, "bob@example.com/r2", "available", None, None, None),
    );
    host.apply_event_to_fast_handles(
        base + 3,
        &make_presence_updated_event(jid, "bob@example.com", "unavailable", None, None, None),
    );
    assert!(!host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .contact_presences
        .contains_key("bob@example.com"));
}

#[tokio::test]
async fn fast_handles_sync_muc_joining_deduplicates_and_rejects_stale() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-muc-joining", "alice@example.com").await;
    let jid = "alice@example.com";
    let room = "r@conference.example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::MucJoining {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "a".into(),
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .joining_mucs
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::MucJoining {
            account_jid: jid.into(),
            room_jid: "R@Conference.Example.com".into(),
            nick: "a".into(),
        },
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::MucJoining {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "a".into(),
        },
    );
    assert_eq!(
        host.fast_handles_for(jid).unwrap().snapshot_meta.joining_mucs,
        vec![room.to_string()]
    );
}

#[tokio::test]
async fn fast_handles_sync_muc_joined_moves_from_joining_clears_invitation_and_rejects_stale() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-muc-joined", "alice@example.com").await;
    let jid = "alice@example.com";
    let room = "r@conference.example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::MucInvitationReceived {
            account_jid: jid.into(),
            invitation: yakyu_core::MucInvitationRecord {
                room_jid: room.into(),
                from: "bob@example.com".into(),
                reason: None,
                password: None,
                is_quick_chat: false,
            },
        },
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::MucJoining {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "alice".into(),
        },
    );
    // Stale MucJoined rejected.
    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::MucJoined {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "stale".into(),
        },
    );
    assert!(!host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .joined_mucs
        .contains_key(room));

    // Fresh MucJoined applies cleanly.
    host.apply_event_to_fast_handles(
        base + 3,
        &CoreEvent::MucJoined {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "alice".into(),
        },
    );
    let meta = host.fast_handles_for(jid).unwrap().snapshot_meta;
    assert!(meta.joining_mucs.is_empty());
    assert_eq!(meta.joined_mucs.get(room).map(String::as_str), Some("alice"));
    assert!(meta.pending_invitations.is_empty());
}

#[tokio::test]
async fn fast_handles_sync_muc_occupant_updated_online_update_and_offline_removal_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-muc-occ", "alice@example.com").await;
    let jid = "alice@example.com";
    let room = "r@conference.example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::MucOccupantUpdated {
            account_jid: jid.into(),
            occupant: make_occupant(room, "ghost", true),
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .occupants_by_room
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::MucOccupantUpdated {
            account_jid: jid.into(),
            occupant: make_occupant(room, "bob", true),
        },
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .occupants_by_room[room]
            .len(),
        1
    );

    // Updating same nick replaces without duplicating.
    let mut bob_v2 = make_occupant(room, "bob", true);
    bob_v2.status = Some("busy".into());
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::MucOccupantUpdated {
            account_jid: jid.into(),
            occupant: bob_v2,
        },
    );
    let occs = &host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .occupants_by_room[room];
    assert_eq!(occs.len(), 1);
    assert_eq!(occs[0].status.as_deref(), Some("busy"));

    // Offline removes occupant.
    host.apply_event_to_fast_handles(
        base + 3,
        &CoreEvent::MucOccupantUpdated {
            account_jid: jid.into(),
            occupant: make_occupant(room, "bob", false),
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .occupants_by_room[room]
        .is_empty());
}

#[tokio::test]
async fn fast_handles_sync_muc_left_clears_joining_joined_and_occupants_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-muc-left", "alice@example.com").await;
    let jid = "alice@example.com";
    let room = "r@conference.example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::MucJoined {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "alice".into(),
        },
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::MucOccupantUpdated {
            account_jid: jid.into(),
            occupant: make_occupant(room, "bob", true),
        },
    );
    // Stale MucLeft ignored.
    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::MucLeft {
            account_jid: jid.into(),
            room_jid: room.into(),
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .joined_mucs
        .contains_key(room));

    // Fresh MucLeft clears everything for that room.
    host.apply_event_to_fast_handles(
        base + 3,
        &CoreEvent::MucLeft {
            account_jid: jid.into(),
            room_jid: room.into(),
        },
    );
    let meta = host.fast_handles_for(jid).unwrap().snapshot_meta;
    assert!(!meta.joined_mucs.contains_key(room));
    assert!(!meta.occupants_by_room.contains_key(room));
}

#[tokio::test]
async fn fast_handles_sync_muc_subject_changed_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-muc-subj", "alice@example.com").await;
    let jid = "alice@example.com";
    let room = "r@conference.example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::MucSubjectChanged {
            account_jid: jid.into(),
            room_jid: room.into(),
            subject: "stale".into(),
            from: None,
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .muc_subjects
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::MucSubjectChanged {
            account_jid: jid.into(),
            room_jid: room.into(),
            subject: "New Topic".into(),
            from: Some("r@conference.example.com/mod".into()),
        },
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .muc_subjects
            .get(room)
            .map(String::as_str),
        Some("New Topic")
    );
}

#[tokio::test]
async fn fast_handles_sync_subscription_requested_deduplicates_and_rejects_stale() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-sub-req", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::SubscriptionRequested {
            account_jid: jid.into(),
            from: "stale@example.com".into(),
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .pending_subscriptions
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::SubscriptionRequested {
            account_jid: jid.into(),
            from: "NEW@Example.com/Phone".into(),
        },
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::SubscriptionRequested {
            account_jid: jid.into(),
            from: "new@example.com".into(),
        },
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .pending_subscriptions,
        vec!["new@example.com".to_string()]
    );
}

#[tokio::test]
async fn fast_handles_sync_muc_invitation_received_deduplicates_and_rejects_stale() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-muc-inv", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;
    let inv = yakyu_core::MucInvitationRecord {
        room_jid: "club@conference.example.com".into(),
        from: "bob@example.com".into(),
        reason: Some("join us".into()),
        password: None,
        is_quick_chat: false,
    };

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::MucInvitationReceived {
            account_jid: jid.into(),
            invitation: inv.clone(),
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .pending_invitations
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::MucInvitationReceived {
            account_jid: jid.into(),
            invitation: inv.clone(),
        },
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::MucInvitationReceived {
            account_jid: jid.into(),
            invitation: inv,
        },
    );
    let invs = &host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .pending_invitations;
    assert_eq!(invs.len(), 1);
    assert_eq!(invs[0].room_jid, "club@conference.example.com");
}

#[tokio::test]
async fn fast_handles_sync_ignored_users_updated_replaces_list_and_rejects_stale() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-ignored", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::IgnoredUsersUpdated {
            account_jid: jid.into(),
            jids: vec!["spam@example.com".into()],
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .ignored_users
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::IgnoredUsersUpdated {
            account_jid: jid.into(),
            jids: vec!["troll1@example.com".into(), "troll2@example.com".into()],
        },
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .ignored_users
            .len(),
        2
    );

    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::IgnoredUsersUpdated {
            account_jid: jid.into(),
            jids: vec!["troll2@example.com".into()],
        },
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .ignored_users,
        vec!["troll2@example.com".to_string()]
    );
}

#[tokio::test]
async fn fast_handles_sync_conversation_updated_notify_level_and_forced_plaintext_stale_vs_fresh() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-conv-upd", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;
    let summary = yakyu_core::ConversationSummary {
        record: make_conv_record(jid, "room@conference.example.com", ConversationKind::Groupchat, 0),
        is_pqc_pinned: false,
        peer_has_pqc: false,
        subject: None,
        occupant_count: 0,
        notify_level: Some("mentions".into()),
        forced_plaintext: true,
    };

    host.apply_event_to_fast_handles(
        base,
        &CoreEvent::ConversationUpdated {
            account_jid: jid.into(),
            conversation: summary.clone(),
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .conv_notify_levels
        .is_empty());

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::ConversationUpdated {
            account_jid: jid.into(),
            conversation: summary,
        },
    );
    let meta = host.fast_handles_for(jid).unwrap().snapshot_meta;
    assert_eq!(
        meta.conv_notify_levels
            .get("room@conference.example.com")
            .map(String::as_str),
        Some("mentions")
    );
    assert!(meta
        .conv_forced_plaintext
        .contains("room@conference.example.com"));
}

#[tokio::test]
async fn fast_handles_sync_equal_synced_seq_boundary_is_rejected_and_plus_one_applied() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-seq-bound", "alice@example.com").await;
    let jid = "alice@example.com";
    // Emit a few events so synced_seq is non-zero after refresh.
    host.event_bus.emit(CoreEvent::Error {
        account_jid: Some(jid.into()),
        code: "e".into(),
        message: "m".into(),
    });
    host.refresh_fast_handles_for_account(jid).await;
    let synced = host.fast_handles_for(jid).unwrap().synced_seq;
    assert!(synced > 0);

    // synced - 1 and synced must BOTH be rejected.
    host.apply_event_to_fast_handles(
        synced - 1,
        &CoreEvent::MucSubjectChanged {
            account_jid: jid.into(),
            room_jid: "r@conf".into(),
            subject: "too-old".into(),
            from: None,
        },
    );
    host.apply_event_to_fast_handles(
        synced,
        &CoreEvent::MucSubjectChanged {
            account_jid: jid.into(),
            room_jid: "r@conf".into(),
            subject: "equal-old".into(),
            from: None,
        },
    );
    assert!(host
        .fast_handles_for(jid)
        .unwrap()
        .snapshot_meta
        .muc_subjects
        .is_empty());

    // synced + 1 must be applied.
    host.apply_event_to_fast_handles(
        synced + 1,
        &CoreEvent::MucSubjectChanged {
            account_jid: jid.into(),
            room_jid: "r@conf".into(),
            subject: "fresh".into(),
            from: None,
        },
    );
    assert_eq!(
        host.fast_handles_for(jid)
            .unwrap()
            .snapshot_meta
            .muc_subjects
            .get("r@conf")
            .map(String::as_str),
        Some("fresh")
    );
}

#[tokio::test]
async fn fast_handles_sync_unknown_account_event_is_ignored_cleanly() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-unknown", "alice@example.com").await;
    host.apply_event_to_fast_handles(
        999,
        &CoreEvent::MucJoined {
            account_jid: "nobody@example.com".into(),
            room_jid: "r@conf".into(),
            nick: "n".into(),
        },
    );
    assert!(host.fast_handles_for("nobody@example.com").is_none());
    assert!(host
        .fast_handles_for("alice@example.com")
        .unwrap()
        .snapshot_meta
        .joined_mucs
        .is_empty());
}

#[tokio::test]
async fn fast_handles_sync_unhandled_event_variant_does_not_corrupt_metadata() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fh-unhandled", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::Error {
            account_jid: Some(jid.into()),
            code: "test".into(),
            message: "benign".into(),
        },
    );
    host.apply_event_to_fast_handles(
        base + 2,
        &CoreEvent::ReceiptReceived {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            message_id: "m1".into(),
        },
    );
    assert_eq!(
        host.fast_handles_for(jid).unwrap().snapshot_meta.status,
        ConnectionStatus::Disconnected
    );
}

#[tokio::test]
async fn fast_path_sqlite_load_messages_pagination_before_timestamp_and_before_id() {
    let (_dir, host, store) = setup_sqlite_account_for_fast_path("fp-sql-load", "alice@example.com").await;
    let jid = "alice@example.com";
    let peer = "bob@example.com";

    // Two messages at the exact same timestamp 2000ms to test `before_id` tie-breaking!
    for (id, ts) in [("m1", 1000), ("m2", 2000), ("m3", 2000), ("m4", 3000)] {
        store
            .upsert_message(&make_msg_record(jid, peer, id, peer, &format!("body-{id}"), ts))
            .await
            .unwrap();
    }

    // Hold session lock to guarantee SQLite fast path serves the query lock-free.
    let _slot_guard_58 = host.require_slot(jid).unwrap();
    let _held = _slot_guard_58.session.lock().await;

    let page = host
        .dispatch_command(CoreCommand::LoadMessages {
            account_jid: jid.into(),
            conversation_jid: peer.into(),
            before_timestamp_ms: Some(2000),
            before_id: Some("m3".into()),
            limit: 10,
        })
        .await
        .expect("sqlite paginated LoadMessages");
    let ids: Vec<&str> = page
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["m1", "m2"]);
}

#[tokio::test]
async fn fast_path_sqlite_search_messages_fts_global_and_per_conversation() {
    let (_dir, host, store) = setup_sqlite_account_for_fast_path("fp-sql-fts", "alice@example.com").await;
    let jid = "alice@example.com";

    store
        .upsert_message(&make_msg_record(jid, "c1@example.com", "f1", "c1@example.com", "crystalline glacier", 1000))
        .await
        .unwrap();
    store
        .upsert_message(&make_msg_record(jid, "c2@example.com", "f2", "c2@example.com", "crystalline aurora", 2000))
        .await
        .unwrap();

    let _slot_guard_59 = host.require_slot(jid).unwrap();
    let _held = _slot_guard_59.session.lock().await;
    let global = host
        .dispatch_command(CoreCommand::SearchMessages {
            account_jid: jid.into(),
            query: "crystalline".into(),
            conversation_jid: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(global.as_array().unwrap().len(), 2);

    let scoped = host
        .dispatch_command(CoreCommand::SearchMessages {
            account_jid: jid.into(),
            query: "crystalline".into(),
            conversation_jid: Some("C2@Example.com".into()),
            limit: 10,
        })
        .await
        .unwrap();
    let arr = scoped.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "f2");
}

#[tokio::test]
async fn fast_path_sqlite_list_bookmarks_cache_only_true_vs_false_gating() {
    let (_dir, host, store) = setup_sqlite_account_for_fast_path("fp-sql-bm", "alice@example.com").await;
    let jid = "alice@example.com";

    store
        .upsert_bookmark(&MucBookmarkRecord {
            room_jid: "sqlroom@conference.example.com".into(),
            name: Some("SQL Room".into()),
            nick: Some("alice".into()),
            autojoin: true,
            password: None,
            notify_level: Some("mentions".into()),
        })
        .await
        .unwrap();

    let _slot_guard_60 = host.require_slot(jid).unwrap();
    let _held = _slot_guard_60.session.lock().await;
    assert!(host
        .try_dispatch_local_fast_path(&CoreCommand::ListBookmarks {
            account_jid: jid.into(),
            cache_only: false,
        })
        .await
        .is_none());

    let fast = host
        .try_dispatch_local_fast_path(&CoreCommand::ListBookmarks {
            account_jid: jid.into(),
            cache_only: true,
        })
        .await
        .expect("served by fast path")
        .expect("ok");
    assert_eq!(fast.as_array().unwrap().len(), 1);
    assert_eq!(fast[0]["room_jid"], "sqlroom@conference.example.com");
}

#[tokio::test]
async fn fast_path_sqlite_set_draft_existing_vs_missing_conversation_and_empty_clears() {
    let (_dir, host, store) = setup_sqlite_account_for_fast_path("fp-sql-draft", "alice@example.com").await;
    let jid = "alice@example.com";

    store
        .upsert_conversation(&make_conv_record(jid, "bob@example.com", ConversationKind::Chat, 2))
        .await
        .unwrap();

    let _slot_guard_61 = host.require_slot(jid).unwrap();
    let _held = _slot_guard_61.session.lock().await;

    // Missing conversation returns None from fast path so session can create row with kind.
    assert!(host
        .try_dispatch_local_fast_path(&CoreCommand::SetDraft {
            account_jid: jid.into(),
            conversation_jid: "new@example.com".into(),
            draft_text: Some("hi".into()),
            is_groupchat: Some(false),
        })
        .await
        .is_none());

    // Existing conversation updates atomically on SQLite without disturbing unread_count!
    let set_res = host
        .try_dispatch_local_fast_path(&CoreCommand::SetDraft {
            account_jid: jid.into(),
            conversation_jid: "BOB@Example.com/res".into(),
            draft_text: Some("sqlite draft".into()),
            is_groupchat: None,
        })
        .await
        .expect("fast path hit")
        .expect("ok");
    assert_eq!(set_res["draftText"], "sqlite draft");
    let conv = store.get_conversation("bob@example.com").await.unwrap().unwrap();
    assert_eq!(conv.draft_text.as_deref(), Some("sqlite draft"));
    assert_eq!(conv.unread_count, 2, "SetDraft must not alter unread_count");

    // Empty string clears draft_text to None.
    let clr_res = host
        .try_dispatch_local_fast_path(&CoreCommand::SetDraft {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            draft_text: Some(String::new()),
            is_groupchat: None,
        })
        .await
        .expect("fast path hit")
        .expect("ok");
    assert!(clr_res["draftText"].is_null());
    assert!(store
        .get_conversation("bob@example.com")
        .await
        .unwrap()
        .unwrap()
        .draft_text
        .is_none());
}

#[tokio::test]
async fn fast_path_sqlite_get_cached_avatars_batch_hits_misses_and_unknowns() {
    let (_dir, host, store) = setup_sqlite_account_for_fast_path("fp-sql-avbatch", "alice@example.com").await;
    let jid = "alice@example.com";

    let av1 = json!({
        "jid": "u1@example.com",
        "hash": "h-u1",
        "mediaType": "image/png",
        "dataBase64": "VTE=",
        "dataUrl": "data:image/png;base64,VTE=",
    });
    let miss = json!({
        "jid": "u2@example.com",
        "avatar": null,
        "cachedMissAtMs": 1_700_000_000_000i64,
    });
    store
        .put_kv(KV_NS_AVATAR_CACHE, "u1@example.com", &serde_json::to_vec(&av1).unwrap())
        .await
        .unwrap();
    store
        .put_kv(KV_NS_AVATAR_CACHE, "u2@example.com", &serde_json::to_vec(&miss).unwrap())
        .await
        .unwrap();

    let _slot_guard_62 = host.require_slot(jid).unwrap();
    let _held = _slot_guard_62.session.lock().await;
    let res = host
        .dispatch_command(CoreCommand::GetCachedAvatars {
            account_jid: jid.into(),
            jids: vec![
                "u1@example.com".into(),
                "u2@example.com".into(),
                "u3@example.com".into(),
            ],
        })
        .await
        .unwrap();
    let s = res.to_string();
    assert!(s.contains("h-u1"));
    assert!(!s.contains("cachedMissAtMs"));
}

#[tokio::test]
async fn fast_path_sqlite_fetch_avatar_cache_only_bare_and_muc_full_jid_and_force_gating() {
    let (_dir, host, store) = setup_sqlite_account_for_fast_path("fp-sql-avone", "alice@example.com").await;
    let jid = "alice@example.com";

    let occ_av = json!({
        "jid": "room@conference.example.com/bob",
        "hash": "sha1-occ-bob",
        "dataUrl": "data:image/png;base64,Qk9C",
    });
    store
        .put_kv(
            KV_NS_AVATAR_CACHE,
            "room@conference.example.com/bob",
            &serde_json::to_vec(&occ_av).unwrap(),
        )
        .await
        .unwrap();

    let _slot_guard_63 = host.require_slot(jid).unwrap();
    let _held = _slot_guard_63.session.lock().await;

    // `force: true` must NOT hit local fast path even when `cache_only: true`.
    assert!(host
        .try_dispatch_local_fast_path(&CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: "room@conference.example.com/bob".into(),
            cache_only: true,
            force: true,
        })
        .await
        .is_none());

    // MUC full occupant JID retains `/nick` in cache lookup key!
    let hit = host
        .dispatch_command(CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: "ROOM@Conference.Example.com/Bob".into(),
            cache_only: true,
            force: false,
        })
        .await
        .unwrap();
    assert_eq!(hit["hash"], "sha1-occ-bob");

    // Uncached JID returns `{ jid, avatar: null }`.
    let miss = host
        .dispatch_command(CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: "nobody@example.com".into(),
            cache_only: true,
            force: false,
        })
        .await
        .unwrap();
    assert_eq!(miss["jid"], "nobody@example.com");
    assert!(miss["avatar"].is_null());
}

#[tokio::test]
async fn fast_path_sqlite_get_openpgp_status_and_list_secondary_keys_reflect_event_updates() {
    let (_dir, host, _) = setup_sqlite_account_for_fast_path("fp-sql-pgp", "alice@example.com").await;
    let jid = "alice@example.com";
    let base = host.fast_handles_for(jid).unwrap().synced_seq;

    let mut updated = make_openpgp_status(true, TrustStateStatus::Sealed);
    updated.secondary_keys = vec![yakyu_openpgp::SecondaryKeyInfo::from(cached_v4_key_alice())];
    host.apply_event_to_fast_handles(
        base + 1,
        &CoreEvent::OpenPgpStatusChanged {
            account_jid: jid.into(),
            status: updated,
        },
    );

    let _slot_guard_64 = host.require_slot(jid).unwrap();
    let _held = _slot_guard_64.session.lock().await;
    let status = host
        .dispatch_command(CoreCommand::GetOpenPgpStatus {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(status["hasKey"], true);
    assert_eq!(status["trustVerdict"]["status"], "sealed");

    let secs = host
        .dispatch_command(CoreCommand::ListSecondaryKeys {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    let arr = secs.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["fingerprint"], cached_v4_key_alice().fingerprint);
}

#[test]
fn fast_path_command_mutates_snapshot_meta_classification_coverage() {
    // Non-mutating commands return false:
    assert!(!command_mutates_snapshot_meta(&make_send_message_cmd(
        "a@ex", "b@ex", "hi", false
    )));
    assert!(!command_mutates_snapshot_meta(&make_send_chat_state_cmd(
        "a@ex", "b@ex", "composing", false
    )));
    assert!(!command_mutates_snapshot_meta(&CoreCommand::MarkDisplayed {
        account_jid: "a@ex".into(),
        conversation_jid: "b@ex".into(),
        stanza_id: "s1".into(),
        is_groupchat: false,
    }));
    assert!(!command_mutates_snapshot_meta(&CoreCommand::SetCsi {
        account_jid: "a@ex".into(),
        active: false,
    }));
    assert!(!command_mutates_snapshot_meta(&CoreCommand::LoadMessages {
        account_jid: "a@ex".into(),
        conversation_jid: "b@ex".into(),
        before_timestamp_ms: None,
        before_id: None,
        limit: 10,
    }));
    assert!(!command_mutates_snapshot_meta(&CoreCommand::VerifyConnection {
        account_jid: "a@ex".into(),
        force_ping: true,
    }));

    // Mutating commands return true:
    assert!(command_mutates_snapshot_meta(&CoreCommand::JoinMuc {
        account_jid: "a@ex".into(),
        room_jid: "r@conf".into(),
        nick: "n".into(),
        password: None,
        max_stanzas: None,
    }));
    assert!(command_mutates_snapshot_meta(&CoreCommand::LeaveMuc {
        account_jid: "a@ex".into(),
        room_jid: "r@conf".into(),
        status: None,
    }));
    assert!(command_mutates_snapshot_meta(&make_set_presence_cmd(
        "a@ex",
        Some("away"),
        None,
        None
    )));
    assert!(command_mutates_snapshot_meta(&CoreCommand::Disconnect {
        account_jid: "a@ex".into(),
        invalidate_fast_token: false,
    }));
    assert!(command_mutates_snapshot_meta(&CoreCommand::SetOwnNickname {
        account_jid: "a@ex".into(),
        nickname: Some("Alice".into()),
    }));
}

#[test]
fn fast_path_canonical_bare_jid_normalization_edge_cases() {
    assert_eq!(canonical_bare_jid("Alice@Example.COM/Desk"), "alice@example.com");
    assert_eq!(
        canonical_bare_jid("  BOB@EXAMPLE.ORG/res/with/slashes  "),
        "bob@example.org"
    );
    assert_eq!(canonical_bare_jid("  EXAMPLE.COM  "), "example.com");
    assert_eq!(canonical_bare_jid("   "), "");
}

#[tokio::test]
async fn fast_path_delete_conversation_updates_unread_tracker_and_total() {
    let (_dir, host, store) = setup_sqlite_account_for_fast_path("fp-del-conv", "alice@example.com").await;
    let jid = "alice@example.com";

    store
        .upsert_conversation(&make_conv_record(jid, "c1@example.com", ConversationKind::Chat, 4))
        .await
        .unwrap();
    store
        .upsert_conversation(&make_conv_record(jid, "c2@example.com", ConversationKind::Chat, 3))
        .await
        .unwrap();

    // Sync unread tracker from full snapshot -> total = 7.
    let epoch = host.account_registry_epoch.load(Ordering::SeqCst);
    let snap = host.build_snapshot_preferring_live(None, 10).await.unwrap();
    assert_eq!(host.apply_snapshot_metrics_if_current(epoch, None, &snap), Some(7));
    assert_eq!(host.idle_status().unread_total, 7);

    // Delete c1 -> unread_total must drop from 7 to 3!
    host.dispatch_command(CoreCommand::DeleteConversation {
        account_jid: jid.into(),
        conversation_jid: "c1@example.com".into(),
    })
    .await
    .unwrap();
    assert_eq!(host.idle_status().unread_total, 3);
    assert!(store.get_conversation("c1@example.com").await.unwrap().is_none());
}

#[tokio::test]
async fn fast_path_build_snapshot_preferring_live_unknown_account_returns_account_not_found() {
    let (_dir, host, _, _) = make_host("fp-snap-unknown");
    let err = host
        .build_snapshot_preferring_live(Some("ghost@example.com"), 10)
        .await
        .expect_err("unknown account snapshot must fail");
    assert!(matches!(err, CoreError::AccountNotFound(_)));

    let err_fh = host
        .build_snapshot_from_fast_handles(Some("ghost@example.com"), 10)
        .await
        .expect_err("unknown account fast_handles snapshot must fail");
    assert!(matches!(err_fh, CoreError::AccountNotFound(_)));
}

// ============================================================================
// Native SPKI SHA-256 Server Certificate Pinning E2E Tests (Direct TLS & STARTTLS)
// ============================================================================

mod cert_pinning_e2e_fixtures {
    pub const ACCOUNT: &str = "alice@chat.fixture.test";
    pub const SELF_SPKI: &str = "17596809a6250e4953dd25deaea73b75714fc09c7fa1e17b3602c61030f2eeb9";
    pub const SELF_LEAF: &str = "5fac0a301a572ee320089b63b405d3ee34fe1e55f9958a8424a44461ccfc5b2a";
    pub const SECOND_SPKI: &str =
        "777b9c94e709e92fd79a380430f95c2ee2166d7dd298ca36b98dc4d13172284a";

    pub const SELF_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBizCCATKgAwIBAgIUaJAPBNK5LE4VnG4RWM9hFYtN72kwCgYIKoZIzj0EAwIw\nHDEaMBgGA1UEAwwRY2hhdC5maXh0dXJlLnRlc3QwIBcNMjAwMTAxMDAwMDAwWhgP\nMjEyMDAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEWNoYXQuZml4dHVyZS50ZXN0MFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQqqvf+u+rYy01aajpoyf0aZLjbnjDXxz\nC74wVwY1dEOl651KEUmpIC23Z+7mMtOkMxniv/PlVMz6LWGKCQ49MaNQME4wHQYD\nVR0OBBYEFE+iSWLs1N3y0g/RiuZSf/zN4rJkMA8GA1UdEwEB/wQFMAMBAf8wHAYD\nVR0RBBUwE4IRY2hhdC5maXh0dXJlLnRlc3QwCgYIKoZIzj0EAwIDRwAwRAIgfW4Z\nojM2ulLebZRAfuVtLaEB9aOt9U1ITigFq3S8mKgCIHAJpg7A0rGpbZSSNPtKqN4y\n7qwwB5qdxv83YHqhxHSJ\n-----END CERTIFICATE-----\n";
    pub const SELF_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgcnpwGkSrBLwkBDW0\nboOyj/MfKVxfOyKqyc3ofkYe5xGhRANCAARCqq9/676tjLTVpqOmjJ/RpkuNueMN\nfHMLvjBXBjV0Q6XrnUoRSakgLbdn7uYy06QzGeK/8+VUzPotYYoJDj0x\n-----END PRIVATE KEY-----\n";

    pub const RENEWED_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBSTCB76ADAgECAgEBMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEWNoYXQuZml4\ndHVyZS50ZXN0MCAXDTIxMDEwMTAwMDAwMFoYDzIxMjEwMTAxMDAwMDAwWjAcMRow\nGAYDVQQDDBFjaGF0LmZpeHR1cmUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEH\nA0IABEKqr3/rvq2MtNWmo6aMn9GmS4254w18cwu+MFcGNXRDpeudShFJqSAtt2fu\n5jLTpDMZ4r/z5VTM+i1higkOPTGjIDAeMBwGA1UdEQQVMBOCEWNoYXQuZml4dHVy\nZS50ZXN0MAoGCCqGSM49BAMCA0kAMEYCIQCtEIeOlSRBw75xT0N6eWUT7MFE+Gyn\nZNul4oV8pTetZAIhAIECsCQQVLMeqatWdPrA1gxgLxItXm71bKu5D30nD5kw\n-----END CERTIFICATE-----\n";

    pub const SECOND_CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBjDCCATKgAwIBAgIUF37rgIKJrbQRcNR+qM2uqgIfWzowCgYIKoZIzj0EAwIw\nHDEaMBgGA1UEAwwRY2hhdC5maXh0dXJlLnRlc3QwIBcNMjAwMTAxMDAwMDAwWhgP\nMjEyMDAxMDEwMDAwMDBaMBwxGjAYBgNVBAMMEWNoYXQuZml4dHVyZS50ZXN0MFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAED3Jom2Gw1TmlIMWApwHs2W3qi7QMlNdL\nxCVzKxL5pPeuyu8AjPOOWkJSl1ShVLa8DhHKn3lIQMqCbh2+zuLNUKNQME4wHQYD\nVR0OBBYEFIVPwiDR4fCSk59nRtXo+aEGrklyMA8GA1UdEwEB/wQFMAMBAf8wHAYD\nVR0RBBUwE4IRY2hhdC5maXh0dXJlLnRlc3QwCgYIKoZIzj0EAwIDSAAwRQIhAJ3T\nYoTiyjfx51nZK8Dtly1Ta79IBRMz+SEYfE+nT8bwAiAj4K78kT9tRkkuvThTTi1a\nGEZY6A2AY4fCn7LVTQQBxA==\n-----END CERTIFICATE-----\n";
    pub const SECOND_KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgneKnqDqIxd/jwf4b\npS+kj6bkfwf3EFs+5uigCtV3eb6hRANCAAQPcmibYbDVOaUgxYCnAezZbeqLtAyU\n10vEJXMrEvmk967K7wCM845aQlKXVKFUtrwOEcqfeUhAyoJuHb7O4s1Q\n-----END PRIVATE KEY-----\n";
}

fn build_test_tls_acceptor(cert_pem: &str, key_pem: &str) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject;
    let cert = rustls::pki_types::CertificateDer::from_pem_slice(cert_pem.as_bytes()).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        });
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    cfg.alpn_protocols = vec![b"xmpp-client".to_vec()];
    tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
}

async fn run_minimal_xmpp_server_over_tls<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf).await;
    let _ = stream
        .write_all(
            b"<?xml version='1.0'?><stream:stream from='chat.fixture.test' id='s1' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
        )
        .await;
    let _ = stream.flush().await;

    // Read <auth mechanism='PLAIN'>
    let n = stream.read(&mut buf).await.unwrap_or(0);
    if n == 0 {
        return;
    }
    let _ = stream
        .write_all(b"<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
        .await;
    let _ = stream.flush().await;

    // Read post-auth stream open
    let n = stream.read(&mut buf).await.unwrap_or(0);
    if n == 0 {
        return;
    }
    let _ = stream
        .write_all(
            b"<?xml version='1.0'?><stream:stream from='chat.fixture.test' id='s2' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></stream:features>",
        )
        .await;
    let _ = stream.flush().await;

    // Read <iq ...><bind .../></iq> and reply with bound JID, then reply to any bootstrap IQs cleanly.
    let mut pending = String::new();
    while let Ok(n) = stream.read(&mut buf).await {
        if n == 0 {
            break;
        }
        pending.push_str(&String::from_utf8_lossy(&buf[..n]));
        if pending.contains("<bind") {
            let id = extract_xml_attr(&pending, "id").unwrap_or_else(|| "bind-1".into());
            let reply = format!(
                "<iq type='result' id='{id}'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@chat.fixture.test/test</jid></bind></iq>"
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.flush().await;
            pending.clear();
            // Keep socket open briefly so client bootstrap/disconnect runs cleanly.
            continue;
        }
        if pending.contains("</stream:stream>") {
            let _ = stream.write_all(b"</stream:stream>").await;
            let _ = stream.flush().await;
            break;
        }
        // Answer any other IQ with service-unavailable so bootstrap doesn't wait.
        while let Some(iq_start) = pending.find("<iq") {
            let Some(iq_end) = pending[iq_start..].find("</iq>") else {
                break;
            };
            let iq_xml = pending[iq_start..iq_start + iq_end + 5].to_owned();
            pending.drain(..iq_start + iq_end + 5);
            if let Some(id) = extract_xml_attr(&iq_xml, "id") {
                let err_reply = format!(
                    "<iq type='error' id='{id}'><error type='cancel'><service-unavailable xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"
                );
                let _ = stream.write_all(err_reply.as_bytes()).await;
                let _ = stream.flush().await;
            }
        }
    }
}

fn extract_xml_attr(xml: &str, name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!("{name}={quote}");
        if let Some(idx) = xml.find(&needle) {
            let rest = &xml[idx + needle.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_owned());
            }
        }
    }
    None
}

#[tokio::test]
async fn e2e_direct_tls_spki_pinning_review_renew_rotate_and_forget() {
    use cert_pinning_e2e_fixtures as fx;
    use yakyu_core::trust::{ReviewKind, Route};

    let (_dir, host, _, _) = make_host("e2e-direct-tls-pin");

    // Listener serving a dynamic acceptor we can swap between SELF -> RENEWED -> SECOND.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let active_acceptor = Arc::new(StdMutex::new(build_test_tls_acceptor(
        fx::SELF_CERT,
        fx::SELF_KEY,
    )));
    let acceptor_for_srv = Arc::clone(&active_acceptor);
    let server_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acceptor_for_srv.lock().unwrap().clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(tcp).await {
                    run_minimal_xmpp_server_over_tls(tls).await;
                }
            });
        }
    });

    let mut cfg = yakyu_core::AccountConfig::new(fx::ACCOUNT, Some("secret".into()));
    cfg.host_override = Some("127.0.0.1".into());
    cfg.port_override = Some(port);
    cfg.transport_mode = yakyu_core::AccountTransportMode::DirectTls;
    cfg.tls_insecure = false;
    cfg.min_security_level = Some(2);
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();

    // 1. Initial Connect fails closed with `certificate-untrusted` (fatal security error).
    let err = host
        .dispatch_command_with_window(
            CoreCommand::Connect {
                account_jid: fx::ACCOUNT.into(),
                certificate_approval: None,
            },
            Some("main"),
        )
        .await
        .expect_err("self-signed server must be refused initially");
    assert!(
        err.to_string().contains("tls-error: certificate-untrusted"),
        "expected certificate-untrusted marker, got: {err}"
    );
    assert!(err.is_fatal_security_error());

    // 2. Review is bound to window "main", carries SPKI + leaf fingerprints, and nothing is saved yet.
    assert!(host
        .get_certificate_review("other", fx::ACCOUNT)
        .unwrap()
        .is_none());
    let review = host
        .get_certificate_review("main", fx::ACCOUNT)
        .unwrap()
        .expect("refused attempt must populate certificate review");
    assert_eq!(review.kind, ReviewKind::UnknownIssuer);
    assert_eq!(review.fingerprint, fx::SELF_SPKI);
    assert_eq!(review.presented_leaf_fingerprint, fx::SELF_LEAF);
    assert_eq!(review.route, Route::DirectTls);
    assert!(review.reviewable);
    assert!(host.get_trusted_certificate(fx::ACCOUNT).unwrap().is_none());

    // 3. Approve in window "main" (still nothing saved until handshake passes).
    host.trust_certificate("main", fx::ACCOUNT, &review.challenge, &review.fingerprint)
        .unwrap();
    assert!(host.get_trusted_certificate(fx::ACCOUNT).unwrap().is_none());

    // 4. Retry Connect with the single-use approval -> succeeds, reports Identity::Pinned, persists SPKI pin.
    host.dispatch_command_with_window(
        CoreCommand::Connect {
            account_jid: fx::ACCOUNT.into(),
            certificate_approval: Some(review.challenge),
        },
        Some("main"),
    )
    .await
    .expect("approved retry handshake must succeed");

    let snap = host
        .build_snapshot_preferring_live(Some(fx::ACCOUNT), 5)
        .await
        .unwrap();
    let sec = snap.accounts[0]
        .connection_security
        .as_ref()
        .expect("connection security report present");
    assert_eq!(sec.identity.as_deref(), Some("pinned"));
    assert_eq!(sec.route.as_deref(), Some("direct-tls"));
    assert!(matches!(sec.status.as_str(), "level2" | "level3"));

    let trusted = host
        .get_trusted_certificate(fx::ACCOUNT)
        .unwrap()
        .expect("SPKI pin must be persisted after qualifying handshake");
    assert_eq!(trusted.pin_kind, "spki-sha256");
    assert_eq!(trusted.fingerprint, fx::SELF_SPKI);
    assert_eq!(trusted.route, Route::DirectTls);

    // 5. Disconnect, renew cert on server (same SPKI key, new leaf), reconnect normally -> succeeds!
    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: fx::ACCOUNT.into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();
    *active_acceptor.lock().unwrap() = build_test_tls_acceptor(fx::RENEWED_CERT, fx::SELF_KEY);
    host.dispatch_command(CoreCommand::Connect {
        account_jid: fx::ACCOUNT.into(),
        certificate_approval: None,
    })
    .await
    .expect("renewed leaf with same SPKI must connect seamlessly");

    // 6. Disconnect, rotate server key (SECOND_CERT), reconnect -> fails with `certificate-changed`!
    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: fx::ACCOUNT.into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();
    *active_acceptor.lock().unwrap() = build_test_tls_acceptor(fx::SECOND_CERT, fx::SECOND_KEY);
    let err_chg = host
        .dispatch_command_with_window(
            CoreCommand::Connect {
                account_jid: fx::ACCOUNT.into(),
                certificate_approval: None,
            },
            Some("main"),
        )
        .await
        .expect_err("rotated server key must fail closed with certificate-changed");
    assert!(
        err_chg.to_string().contains("tls-error: certificate-changed"),
        "expected certificate-changed marker, got: {err_chg}"
    );
    assert!(err_chg.is_fatal_security_error());
    let chg_review = host
        .get_certificate_review("main", fx::ACCOUNT)
        .unwrap()
        .expect("key change must populate review");
    assert_eq!(chg_review.kind, ReviewKind::KeyChanged);
    assert_eq!(chg_review.fingerprint, fx::SECOND_SPKI);
    assert_eq!(chg_review.saved_fingerprint.as_deref(), Some(fx::SELF_SPKI));

    // 7. Forget saved pin -> normal WebPKI refusal (`certificate-untrusted`) is restored.
    host.forget_trusted_certificate(fx::ACCOUNT).unwrap();
    assert!(host.get_trusted_certificate(fx::ACCOUNT).unwrap().is_none());
    *active_acceptor.lock().unwrap() = build_test_tls_acceptor(fx::SELF_CERT, fx::SELF_KEY);
    let err_after = host
        .dispatch_command_with_window(
            CoreCommand::Connect {
                account_jid: fx::ACCOUNT.into(),
                certificate_approval: None,
            },
            Some("main"),
        )
        .await
        .expect_err("after forgetting pin, self-signed server must be untrusted again");
    assert!(
        err_after
            .to_string()
            .contains("tls-error: certificate-untrusted"),
        "expected certificate-untrusted after forget, got: {err_after}"
    );

    server_task.abort();
}

#[tokio::test]
async fn e2e_starttls_spki_pinning_enforces_before_sasl_and_persists_pin() {
    use cert_pinning_e2e_fixtures as fx;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use yakyu_core::trust::{ReviewKind, Route};

    let (_dir, host, _, _) = make_host("e2e-starttls-pin");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let active_acceptor = Arc::new(StdMutex::new(build_test_tls_acceptor(
        fx::SELF_CERT,
        fx::SELF_KEY,
    )));
    let acceptor_for_srv = Arc::clone(&active_acceptor);
    let server_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acc = acceptor_for_srv.lock().unwrap().clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                // 1. Plaintext stream open -> offer STARTTLS required.
                let _ = tcp.read(&mut buf).await;
                let _ = tcp
                    .write_all(
                        b"<?xml version='1.0'?><stream:stream from='chat.fixture.test' id='st1' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>",
                    )
                    .await;
                let _ = tcp.flush().await;
                // 2. Read <starttls/> -> reply <proceed/> -> TLS accept.
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                if n == 0 || !String::from_utf8_lossy(&buf[..n]).contains("starttls") {
                    return;
                }
                let _ = tcp
                    .write_all(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
                    .await;
                let _ = tcp.flush().await;
                if let Ok(tls) = acc.accept(tcp).await {
                    run_minimal_xmpp_server_over_tls(tls).await;
                }
            });
        }
    });

    let mut cfg = yakyu_core::AccountConfig::new(fx::ACCOUNT, Some("secret".into()));
    cfg.host_override = Some("127.0.0.1".into());
    cfg.port_override = Some(port);
    cfg.transport_mode = yakyu_core::AccountTransportMode::StartTls;
    cfg.tls_insecure = false;
    host.dispatch_command(CoreCommand::AddAccount { config: cfg })
        .await
        .unwrap();

    // 1. Initial STARTTLS Connect fails with `certificate-untrusted` before SASL.
    let err = host
        .dispatch_command_with_window(
            CoreCommand::Connect {
                account_jid: fx::ACCOUNT.into(),
                certificate_approval: None,
            },
            Some("main"),
        )
        .await
        .expect_err("self-signed STARTTLS server must be refused initially");
    assert!(
        err.to_string().contains("tls-error: certificate-untrusted"),
        "expected certificate-untrusted marker on STARTTLS, got: {err}"
    );

    let review = host
        .get_certificate_review("main", fx::ACCOUNT)
        .unwrap()
        .expect("STARTTLS refusal must populate review");
    assert_eq!(review.kind, ReviewKind::UnknownIssuer);
    assert_eq!(review.route, Route::Starttls);
    assert_eq!(review.fingerprint, fx::SELF_SPKI);

    // 2. Approve and retry -> succeeds with Identity::Pinned and persists SPKI pin.
    host.trust_certificate("main", fx::ACCOUNT, &review.challenge, &review.fingerprint)
        .unwrap();
    host.dispatch_command_with_window(
        CoreCommand::Connect {
            account_jid: fx::ACCOUNT.into(),
            certificate_approval: Some(review.challenge),
        },
        Some("main"),
    )
    .await
    .expect("approved STARTTLS retry must succeed");

    let snap = host
        .build_snapshot_preferring_live(Some(fx::ACCOUNT), 5)
        .await
        .unwrap();
    let sec = snap.accounts[0]
        .connection_security
        .as_ref()
        .expect("STARTTLS connection security report present");
    assert_eq!(sec.identity.as_deref(), Some("pinned"));
    assert_eq!(sec.route.as_deref(), Some("starttls"));

    // 3. Subsequent normal reconnect without approval succeeds using persisted SPKI pin.
    host.dispatch_command(CoreCommand::Disconnect {
        account_jid: fx::ACCOUNT.into(),
        invalidate_fast_token: false,
    })
    .await
    .unwrap();
    host.dispatch_command(CoreCommand::Connect {
        account_jid: fx::ACCOUNT.into(),
        certificate_approval: None,
    })
    .await
    .expect("subsequent normal STARTTLS reconnect must succeed with persisted pin");

    server_task.abort();
}

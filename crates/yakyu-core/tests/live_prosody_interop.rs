//! Live Prosody 13.0 end-to-end integration tests for `yakyu-core`.
//!
//! All tests are `#[ignore]` by default and executed against a real ephemeral
//! Prosody 13.0 container by `tests/interop/run-prosody-interop.sh`:
//! ```bash
//! cargo test -p yakyu-core --test live_prosody_interop -- --ignored --nocapture --test-threads=1
//! ```

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use tempfile::TempDir;
use yakyu_core::{
    AccountConfig, AccountTransportMode, CoreCommand, CoreEvent, EventSubscription,
    OpenPgpProvider, YakyuRuntime,
};
use yakyu_openpgp::KeyProfile;
use yakyu_store::{AttachmentRecord, InMemoryAccountStore, MessagePageQuery};
use yakyu_xmpp::stanza::message::ReplyTo;
use yakyu_xmpp::transport_native::{NativeTcpTransport, NativeTransportConfig};
use yakyu_xmpp::XmppError;

const ALICE_JID: &str = "alice@localhost";
const BOB_JID: &str = "bob@localhost";
const CAROL_JID: &str = "carol@localhost";

fn prosody_host() -> String {
    std::env::var("PROSODY_HOST").unwrap_or_else(|_| "127.0.0.1".to_string())
}

fn prosody_c2s_port() -> u16 {
    std::env::var("PROSODY_C2S_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15222)
}

fn prosody_direct_tls_port() -> u16 {
    std::env::var("PROSODY_DIRECT_TLS_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15223)
}

fn read_prosody_ca_der() -> Vec<u8> {
    let ca_path = std::env::var_os("SSL_CERT_FILE")
        .filter(|v| !v.is_empty())
        .expect("SSL_CERT_FILE must point to Prosody ephemeral CA PEM");
    let pem = std::fs::read_to_string(&ca_path)
        .unwrap_or_else(|e| panic!("failed to read SSL_CERT_FILE ({ca_path:?}): {e}"));
    let mut b64 = String::new();
    let mut in_cert = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            continue;
        }
        if trimmed == "-----END CERTIFICATE-----" {
            break;
        }
        if in_cert {
            b64.push_str(trimmed);
        }
    }
    assert!(
        !b64.is_empty(),
        "SSL_CERT_FILE ({ca_path:?}) did not contain a PEM certificate block"
    );
    B64.decode(b64.as_bytes())
        .expect("valid base64 DER inside SSL_CERT_FILE")
}

async fn connect_verified_tls(
    jid: &str,
    pass: &str,
    resource: Option<&str>,
    direct_tls: bool,
    ca_der: &[u8],
) -> (YakyuRuntime, EventSubscription) {
    let port = if direct_tls {
        prosody_direct_tls_port()
    } else {
        prosody_c2s_port()
    };
    let net_cfg = NativeTransportConfig {
        domain: "localhost".into(),
        host_override: Some(prosody_host()),
        port_override: Some(port),
        direct_tls: Some(direct_tls),
        connect_timeout: Duration::from_secs(15),
        extra_root_certs_der: vec![ca_der.to_vec()],
        tls_insecure: false,
        min_security_level: 0,
        trust_context: None,
    };
    let transport = NativeTcpTransport::connect(&net_cfg)
        .await
        .unwrap_or_else(|e| panic!("verified TLS connect (direct_tls={direct_tls}) failed: {e}"));

    let mut cfg = AccountConfig::new(jid, Some(pass.to_string()));
    cfg.host_override = Some(prosody_host());
    cfg.port_override = Some(port);
    cfg.transport_mode = if direct_tls {
        AccountTransportMode::DirectTls
    } else {
        AccountTransportMode::StartTls
    };
    cfg.tls_insecure = false;
    cfg.resource = resource.map(str::to_owned);
    cfg.auto_connect = true;

    let mut rt = YakyuRuntime::new();
    let events = rt.subscribe();
    let store = Arc::new(InMemoryAccountStore::new(jid));
    rt.add_account_with_transport_and_store(cfg, store, Box::new(transport), true)
        .await
        .unwrap_or_else(|e| {
            panic!("failed to authenticate {jid} over verified TLS (direct_tls={direct_tls}): {e}")
        });
    rt.account_mut(jid)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .unwrap_or_else(|e| panic!("failed to flush bootstrap for {jid}: {e}"));
    (rt, events)
}

fn alice_pass() -> String {
    std::env::var("PROSODY_ALICE_PASS").unwrap_or_else(|_| "alice-pass-123".to_string())
}

fn bob_pass() -> String {
    std::env::var("PROSODY_BOB_PASS").unwrap_or_else(|_| "bob-pass-456".to_string())
}

fn carol_pass() -> String {
    std::env::var("PROSODY_CAROL_PASS").unwrap_or_else(|_| "carol-pass-789".to_string())
}

fn unique_room(prefix: &str) -> String {
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..10];
    format!("{prefix}-{suffix}@conference.localhost")
}

fn make_account_config(jid: &str, pass: &str, resource: Option<&str>) -> AccountConfig {
    let mut cfg = AccountConfig::new(jid, Some(pass.to_string()));
    cfg.host_override = Some(prosody_host());
    cfg.port_override = Some(prosody_c2s_port());
    cfg.transport_mode = AccountTransportMode::StartTls;
    cfg.tls_insecure = true;
    cfg.resource = resource.map(str::to_owned);
    cfg.auto_connect = true;
    cfg
}

async fn connect_and_flush(
    jid: &str,
    pass: &str,
    resource: Option<&str>,
    data_dir: &Path,
) -> (YakyuRuntime, EventSubscription) {
    let mut rt = YakyuRuntime::new();
    let events = rt.subscribe();
    let cfg = make_account_config(jid, pass, resource);
    rt.add_native_account(cfg, data_dir)
        .await
        .unwrap_or_else(|e| panic!("failed to connect native account {jid}: {e}"));
    rt.account_mut(jid)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .unwrap_or_else(|e| panic!("failed to flush background bootstrap for {jid}: {e}"));
    (rt, events)
}

async fn pump_once_short(rt: &mut YakyuRuntime, jid: &str, wait: Duration) {
    let _ = tokio::time::timeout(wait, rt.pump_account(jid)).await;
}

async fn pump_pair_for(
    rt_a: &mut YakyuRuntime,
    jid_a: &str,
    rt_b: &mut YakyuRuntime,
    jid_b: &str,
    duration: Duration,
) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        pump_once_short(rt_a, jid_a, Duration::from_millis(45)).await;
        pump_once_short(rt_b, jid_b, Duration::from_millis(45)).await;
    }
}

async fn ensure_mutual_subscription(
    rt_a: &mut YakyuRuntime,
    jid_a: &str,
    rt_b: &mut YakyuRuntime,
    jid_b: &str,
) {
    let _ = rt_a
        .dispatch(CoreCommand::AddContact {
            account_jid: jid_a.into(),
            jid: jid_b.into(),
            name: None,
            groups: vec![],
        })
        .await;
    pump_pair_for(rt_a, jid_a, rt_b, jid_b, Duration::from_millis(300)).await;
    let _ = rt_b
        .dispatch(CoreCommand::RespondSubscription {
            account_jid: jid_b.into(),
            jid: jid_a.into(),
            approve: true,
        })
        .await;
    let _ = rt_b
        .dispatch(CoreCommand::AddContact {
            account_jid: jid_b.into(),
            jid: jid_a.into(),
            name: None,
            groups: vec![],
        })
        .await;
    pump_pair_for(rt_a, jid_a, rt_b, jid_b, Duration::from_millis(300)).await;
    let _ = rt_a
        .dispatch(CoreCommand::RespondSubscription {
            account_jid: jid_a.into(),
            jid: jid_b.into(),
            approve: true,
        })
        .await;
    pump_pair_for(rt_a, jid_a, rt_b, jid_b, Duration::from_millis(400)).await;
}

async fn clean_disconnect(rt: &mut YakyuRuntime, jid: &str) {
    let _ = rt
        .dispatch(CoreCommand::Disconnect {
            account_jid: jid.into(),
            invalidate_fast_token: false,
        })
        .await;
}

/// Join a brand-new MUC room as creator and pump until self-presence + XEP-0045 §10.1.2
/// status-201 instant-room unlock completes on live Prosody before other participants join.
async fn join_and_unlock_muc(rt: &mut YakyuRuntime, jid: &str, room: &str, nick: &str) {
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: jid.into(),
        room_jid: room.into(),
        nick: nick.into(),
        password: None,
        max_stanzas: Some(0),
    })
    .await
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        pump_once_short(rt, jid, Duration::from_millis(80)).await;
        let snap = rt.snapshot(Some(jid), 5).await.unwrap().accounts.remove(0);
        if snap.joined_mucs.contains_key(room) {
            // Pump briefly so the instant-room unlock IQ result is processed on Prosody.
            pump_once_short(rt, jid, Duration::from_millis(200)).await;
            return;
        }
    }
    panic!("Creator {jid} failed to join & unlock brand-new MUC {room}");
}

/// Test 1: Cold-process SM Resume over real Prosody 13.0 restores joined MUCs,
/// live occupant lists, contact presences, discovered server capabilities, and
/// live bidirectional 1:1 messaging.
#[tokio::test]
#[ignore = "requires live ephemeral Prosody 13.0 via tests/interop/run-prosody-interop.sh"]
async fn live_sm_resume_cold_restart_restores_muc_presence_caps_and_messaging() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();

    let (mut alice_rt, _alice_events) =
        connect_and_flush(ALICE_JID, &alice_pass(), Some("alice-sm-cold"), alice_dir.path()).await;
    let (mut bob_rt, _bob_events) =
        connect_and_flush(BOB_JID, &bob_pass(), Some("bob-sm-peer"), bob_dir.path()).await;

    ensure_mutual_subscription(&mut alice_rt, ALICE_JID, &mut bob_rt, BOB_JID).await;

    let room = unique_room("sm-cold");
    join_and_unlock_muc(&mut alice_rt, ALICE_JID, &room, "alice").await;
    bob_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: BOB_JID.into(),
            room_jid: room.clone(),
            nick: "bob".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();

    let room_c = room.clone();
    let joined_before = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            let snap = alice_rt
                .snapshot(Some(ALICE_JID), 10)
                .await
                .unwrap()
                .accounts
                .remove(0);
            let occs: BTreeSet<String> = snap
                .occupants_by_room
                .get(&room_c)
                .map(|v| v.iter().map(|o| o.nick.clone()).collect())
                .unwrap_or_default();
            if snap.joined_mucs.contains_key(&room_c)
                && occs.contains("alice")
                && occs.contains("bob")
                && snap
                    .contact_presences
                    .get(BOB_JID)
                    .is_some_and(|v| !v.is_empty())
            {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        joined_before,
        "Alice must see joined MUC, both occupants, and Bob online before cold restart"
    );

    let snap_before = alice_rt
        .snapshot(Some(ALICE_JID), 10)
        .await
        .unwrap()
        .accounts
        .remove(0);
    assert!(
        !snap_before.server_features.is_empty(),
        "server_features must be populated before restart"
    );
    assert_eq!(
        snap_before.upload_service_jid.as_deref(),
        Some("upload.localhost")
    );

    // Simulate a sudden process crash / cold restart: drop connection preserving SM,
    // then completely destroy the old runtime and create a fresh one over the same SQLite DB.
    alice_rt.drop_dead_connection(ALICE_JID).await.unwrap();
    drop(alice_rt);

    // While Alice's TCP socket is dead (and Prosody holds her XEP-0198 SM session open),
    // Bob sends a message that Prosody queues for delivery upon SM resume!
    let offline_sm_body = format!("queued-while-alice-dead-{}", uuid::Uuid::new_v4().simple());
    bob_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: BOB_JID.into(),
            to: ALICE_JID.into(),
            body: offline_sm_body.clone(),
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
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();
    pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(200)).await;

    let mut alice_rt2 = YakyuRuntime::new();
    let alice_cfg2 = make_account_config(ALICE_JID, &alice_pass(), Some("alice-sm-cold"));
    alice_rt2
        .add_native_account(alice_cfg2, alice_dir.path())
        .await
        .unwrap();
    assert!(
        alice_rt2.account(ALICE_JID).unwrap().is_resumed(),
        "Cold-process reconnect MUST resume XEP-0198 SM session on live Prosody 13.0"
    );

    // IMMEDIATELY after cold-process `add_native_account` (BEFORE `flush_background_bootstrap`),
    // persisted `ServerCapsCache` / `SmSessionState` must already populate capabilities!
    let snap_immediate = alice_rt2
        .snapshot(Some(ALICE_JID), 10)
        .await
        .unwrap()
        .accounts
        .remove(0);
    assert!(
        !snap_immediate.server_features.is_empty(),
        "server_features must be hydrated immediately on cold SM resume before flush_background_bootstrap()"
    );
    assert_eq!(
        snap_immediate.upload_service_jid.as_deref(),
        Some("upload.localhost"),
        "upload_service_jid must be hydrated immediately on cold SM resume before flush_background_bootstrap()"
    );

    alice_rt2
        .account_mut(ALICE_JID)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .unwrap();

    // Pump both sides so Prosody delivers the queued offline SM message, re-joined MUC occupants, and presence probes.
    let rehydrated = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt2, ALICE_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            let snap = alice_rt2
                .snapshot(Some(ALICE_JID), 10)
                .await
                .unwrap()
                .accounts
                .remove(0);
            let occs: BTreeSet<String> = snap
                .occupants_by_room
                .get(&room)
                .map(|v| v.iter().map(|o| o.nick.clone()).collect())
                .unwrap_or_default();
            let got_queued = alice_rt2
                .account(ALICE_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: BOB_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap()
                .iter()
                .any(|m| m.body == offline_sm_body);
            if snap.joined_mucs.contains_key(&room)
                && occs.contains("alice")
                && occs.contains("bob")
                && !snap.server_features.is_empty()
                && snap.upload_service_jid.as_deref() == Some("upload.localhost")
                && snap
                    .contact_presences
                    .get(BOB_JID)
                    .is_some_and(|v| !v.is_empty())
                && got_queued
            {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        rehydrated,
        "Post-SM-resume snapshot must restore joined_mucs, live muc_occupants, contact_presences, server_features, upload_service_jid, AND deliver server-queued SM message"
    );

    // Verify live bidirectional messaging post-SM-resume.
    let ping_body = format!("post-resume-alice-to-bob-{}", uuid::Uuid::new_v4().simple());
    let pong_body = format!("post-resume-bob-to-alice-{}", uuid::Uuid::new_v4().simple());

    alice_rt2
        .dispatch(CoreCommand::SendMessage {
            account_jid: ALICE_JID.into(),
            to: BOB_JID.into(),
            body: ping_body.clone(),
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
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();

    let bob_got_ping = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut found = false;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut alice_rt2, ALICE_JID, Duration::from_millis(40)).await;
            let msgs = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: ALICE_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if msgs.iter().any(|m| m.body == ping_body) {
                found = true;
                break;
            }
        }
        found
    };
    assert!(bob_got_ping, "Bob must receive Alice's post-SM-resume message");

    bob_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: BOB_JID.into(),
            to: ALICE_JID.into(),
            body: pong_body.clone(),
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
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();

    let alice_got_pong = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut found = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt2, ALICE_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(40)).await;
            let msgs = alice_rt2
                .account(ALICE_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: BOB_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if msgs.iter().any(|m| m.body == pong_body) {
                found = true;
                break;
            }
        }
        found
    };
    assert!(
        alice_got_pong,
        "Alice must receive Bob's live reply over resumed SM stream"
    );

    clean_disconnect(&mut alice_rt2, ALICE_JID).await;
    clean_disconnect(&mut bob_rt, BOB_JID).await;
}

/// Test 2: Multi-resource contact presence tracking (`bob/res1` + `bob/res2`)
/// and strict MUC vs contact presence isolation.
#[tokio::test]
#[ignore = "requires live ephemeral Prosody 13.0 via tests/interop/run-prosody-interop.sh"]
async fn live_multi_resource_presence_and_muc_isolation() {
    let alice_dir = TempDir::new().unwrap();
    let bob1_dir = TempDir::new().unwrap();
    let bob2_dir = TempDir::new().unwrap();

    let (mut alice_rt, mut alice_events) =
        connect_and_flush(ALICE_JID, &alice_pass(), Some("alice-pres"), alice_dir.path()).await;
    let (mut bob1_rt, _) =
        connect_and_flush(BOB_JID, &bob_pass(), Some("res1"), bob1_dir.path()).await;
    ensure_mutual_subscription(&mut alice_rt, ALICE_JID, &mut bob1_rt, BOB_JID).await;

    let (mut bob2_rt, _) =
        connect_and_flush(BOB_JID, &bob_pass(), Some("res2"), bob2_dir.path()).await;

    // Wait until Alice tracks BOTH Bob resources (`res1` and `res2`).
    let both_online = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut bob1_rt, BOB_JID, Duration::from_millis(40)).await;
            pump_once_short(&mut bob2_rt, BOB_JID, Duration::from_millis(40)).await;
            let snap = alice_rt
                .snapshot(Some(ALICE_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0);
            let resources: BTreeSet<String> = snap
                .contact_presences
                .get(BOB_JID)
                .map(|v| v.iter().map(|p| p.resource.clone()).collect())
                .unwrap_or_default();
            let has_res = |tag: &str| {
                resources
                    .iter()
                    .any(|r| r == tag || r.starts_with(&format!("{tag}.")))
            };
            if has_res("res1") && has_res("res2") {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        both_online,
        "Alice must track both Bob resources (res1 and res2) simultaneously in contact_presences"
    );

    // Join a MUC room with Alice & Bob1 and verify MUC presence NEVER emits PresenceUpdated
    // or pollutes contact_presences.
    let room = unique_room("pres-iso");
    join_and_unlock_muc(&mut alice_rt, ALICE_JID, &room, "alice").await;
    bob1_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: BOB_JID.into(),
            room_jid: room.clone(),
            nick: "bob".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    pump_pair_for(
        &mut alice_rt,
        ALICE_JID,
        &mut bob1_rt,
        BOB_JID,
        Duration::from_millis(600),
    )
    .await;

    // Drain old events, then trigger Bob1 MUC leave + rejoin while inspecting every CoreEvent.
    while alice_events.try_recv().is_ok() {}
    bob1_rt
        .dispatch(CoreCommand::LeaveMuc {
            account_jid: BOB_JID.into(),
            room_jid: room.clone(),
            status: Some("brb".into()),
        })
        .await
        .unwrap();
    pump_pair_for(
        &mut alice_rt,
        ALICE_JID,
        &mut bob1_rt,
        BOB_JID,
        Duration::from_millis(400),
    )
    .await;
    bob1_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: BOB_JID.into(),
            room_jid: room.clone(),
            nick: "bob".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    pump_pair_for(
        &mut alice_rt,
        ALICE_JID,
        &mut bob1_rt,
        BOB_JID,
        Duration::from_millis(500),
    )
    .await;

    while let Ok(ev) = alice_events.try_recv() {
        if let CoreEvent::PresenceUpdated { from, .. } = ev {
            assert!(
                !from.starts_with(&room),
                "MUC presence from '{from}' MUST NEVER emit CoreEvent::PresenceUpdated"
            );
        }
    }
    let snap_mid = alice_rt
        .snapshot(Some(ALICE_JID), 5)
        .await
        .unwrap()
        .accounts
        .remove(0);
    assert!(
        !snap_mid.contact_presences.contains_key(&room),
        "MUC room JID must never pollute contact_presences"
    );

    // Take res1 offline -> res2 MUST remain online in contact_presences.
    clean_disconnect(&mut bob1_rt, BOB_JID).await;
    let only_res2 = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(80)).await;
            let snap = alice_rt
                .snapshot(Some(ALICE_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0);
            let resources: BTreeSet<String> = snap
                .contact_presences
                .get(BOB_JID)
                .map(|v| v.iter().map(|p| p.resource.clone()).collect())
                .unwrap_or_default();
            let has_res = |tag: &str| {
                resources
                    .iter()
                    .any(|r| r == tag || r.starts_with(&format!("{tag}.")))
            };
            if !has_res("res1") && has_res("res2") {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        only_res2,
        "Disconnecting bob/res1 must keep bob/res2 online in contact_presences"
    );

    // Take res2 offline -> Bob must now be completely removed from contact_presences.
    clean_disconnect(&mut bob2_rt, BOB_JID).await;
    let both_offline = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(80)).await;
            let snap = alice_rt
                .snapshot(Some(ALICE_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0);
            if snap
                .contact_presences
                .get(BOB_JID)
                .map(|v| v.is_empty())
                .unwrap_or(true)
            {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        both_offline,
        "Disconnecting both bob/res1 and bob/res2 must remove Bob from contact_presences"
    );

    clean_disconnect(&mut alice_rt, ALICE_JID).await;
}

/// Test 3: Encrypted `aesgcm://` image upload over Prosody HTTPS upload service (port 15281)
/// + `SendMessage` with `encrypt: true` AND `body: uploaded.url` (ChatView.tsx:1201 pattern).
/// Verifies sender & receiver have clean `body == ""`, intact attachment metadata, zero wire
/// cleartext `aesgcm://` leakage, and decrypted OX payload carrying OOB + SFS + `<fallback>` + `<file>`.
#[tokio::test]
#[ignore = "requires live ephemeral Prosody 13.0 via tests/interop/run-prosody-interop.sh"]
async fn live_encrypted_image_upload_body_eq_url_clean_oob_fallback() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();

    let (mut alice_rt, _) =
        connect_and_flush(ALICE_JID, &alice_pass(), Some("alice-upload"), alice_dir.path()).await;
    let (mut bob_rt, _) =
        connect_and_flush(BOB_JID, &bob_pass(), Some("bob-upload"), bob_dir.path()).await;

    // Generate & publish fresh PQC OpenPGP keys for both Alice and Bob, then discover each other.
    alice_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: ALICE_JID.into(),
            profile: KeyProfile::V6Pqc,
            publish: true,
            passphrase: None,
        })
        .await
        .unwrap();
    bob_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: BOB_JID.into(),
            profile: KeyProfile::V6Pqc,
            publish: true,
            passphrase: None,
        })
        .await
        .unwrap();
    alice_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: ALICE_JID.into(),
            peer_jid: BOB_JID.into(),
        })
        .await
        .unwrap();
    bob_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: BOB_JID.into(),
            peer_jid: ALICE_JID.into(),
        })
        .await
        .unwrap();

    // Valid 1x1 transparent PNG.
    let png_b64 =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    let upload_res = alice_rt
        .dispatch(CoreCommand::UploadFile {
            account_jid: ALICE_JID.into(),
            upload_service_jid: None,
            filename: "photo.png".into(),
            content_type: "image/png".into(),
            data_base64: png_b64.into(),
            encrypt_aesgcm: true,
        })
        .await
        .unwrap();

    assert_eq!(upload_res["encrypted"], true);
    let uploaded_url = upload_res["url"]
        .as_str()
        .expect("UploadFile must return url")
        .to_owned();
    let aesgcm_url = upload_res["aesgcmUrl"]
        .as_str()
        .expect("encrypted UploadFile must return aesgcmUrl")
        .to_owned();
    assert!(
        uploaded_url.starts_with("aesgcm://") && aesgcm_url.starts_with("aesgcm://"),
        "encrypted upload must produce aesgcm:// URL, got: {uploaded_url}"
    );
    let uploaded_size = upload_res["size"].as_u64();

    // Simulate ChatView.tsx:1201 sending `body = uploaded.url` alongside `attachments`.
    let sent = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: ALICE_JID.into(),
            to: BOB_JID.into(),
            body: uploaded_url.clone(),
            is_groupchat: false,
            encrypt: true,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![AttachmentRecord {
                url: uploaded_url.clone(),
                media_type: Some("image/png".into()),
                name: Some("photo.png".into()),
                size: uploaded_size,
                width: Some(1),
                height: Some(1),
                thumbnail_url: None,
                aesgcm_url: Some(aesgcm_url.clone()),
                hashes: vec![],
                ..AttachmentRecord::default()
            }],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .unwrap();
    let sent_id = sent["id"].as_str().unwrap().to_owned();

    // Verify sender's persisted MessageRecord has empty body (no raw aesgcm:// or .bin URL!).
    let alice_msg = alice_rt
        .account(ALICE_JID)
        .unwrap()
        .store()
        .get_message_in_conversation(BOB_JID, &sent_id)
        .await
        .unwrap()
        .expect("sender MessageRecord must be persisted");
    assert_eq!(
        alice_msg.body, "",
        "sender attachment-only message body must be empty, got: '{}'",
        alice_msg.body
    );
    assert_eq!(alice_msg.attachments.len(), 1);
    assert_eq!(
        alice_msg.attachments[0].aesgcm_url.as_deref(),
        Some(aesgcm_url.as_str())
    );
    assert_eq!(
        alice_msg.attachments[0].media_type.as_deref(),
        Some("image/png")
    );
    assert_eq!(alice_msg.attachments[0].name.as_deref(), Some("photo.png"));

    // Pump Bob until he receives and decrypts the OX attachment message.
    let bob_msg = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(40)).await;
            let msgs = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: ALICE_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs
                .into_iter()
                .find(|m| m.origin_id.as_deref() == Some(sent_id.as_str()) || m.id == sent_id)
            {
                found = Some(m);
                break;
            }
        }
        found.expect("Bob must receive Alice's encrypted image message")
    };

    assert_eq!(
        bob_msg.body, "",
        "receiver attachment-only message body must be empty (no raw aesgcm:// URL), got: '{}'",
        bob_msg.body
    );
    assert_eq!(bob_msg.attachments.len(), 1);
    assert_eq!(
        bob_msg.attachments[0].aesgcm_url.as_deref(),
        Some(aesgcm_url.as_str())
    );
    assert_eq!(
        bob_msg.attachments[0].media_type.as_deref(),
        Some("image/png")
    );
    assert_eq!(bob_msg.attachments[0].name.as_deref(), Some("photo.png"));
    assert!(
        bob_msg
            .security
            .as_ref()
            .is_some_and(|s| s.decrypted_with_pqc),
        "message must be decrypted with PQC OpenPGP"
    );

    // Inspect the raw wire stanza + decrypted inner OX payload!
    let raw_xml = bob_msg
        .raw_xml
        .as_deref()
        .expect("received OX message must keep raw_xml");
    assert!(
        !raw_xml.to_ascii_lowercase().contains("aesgcm://"),
        "wire OX stanza MUST NEVER leak aesgcm:// URL in cleartext"
    );
    let outer_el: minidom::Element = raw_xml.parse().expect("valid outer message XML");
    let openpgp_b64 = outer_el
        .get_child("openpgp", yakyu_xmpp::ns::OPENPGP)
        .expect("wire message must carry <openpgp>")
        .text();
    let ox_bytes = B64
        .decode(openpgp_b64.trim())
        .expect("valid base64 inside <openpgp>");
    let bob_secret = bob_rt
        .account(BOB_JID)
        .unwrap()
        .openpgp()
        .primary_key()
        .unwrap()
        .secret_armored
        .as_str()
        .to_owned();
    let alice_pub = alice_rt
        .account(ALICE_JID)
        .unwrap()
        .openpgp()
        .primary_key()
        .unwrap()
        .public_armored
        .clone();
    let dec = yakyu_openpgp::decrypt_and_verify(
        &ox_bytes,
        &[bob_secret.as_str()],
        std::slice::from_ref(&alice_pub),
    )
    .expect("Bob must decrypt raw OX payload");
    assert!(
        dec.plaintext.contains("jabber:x:oob"),
        "decrypted OX payload must carry XEP-0066 OOB element: {}",
        dec.plaintext
    );
    assert!(
        dec.plaintext.contains("urn:xmpp:sfs:0"),
        "decrypted OX payload must carry XEP-0447 SFS element: {}",
        dec.plaintext
    );
    assert!(
        dec.plaintext.contains("urn:xmpp:fallback:0"),
        "decrypted OX payload must carry XEP-0428 <fallback> element: {}",
        dec.plaintext
    );
    assert!(
        dec.plaintext.contains("urn:xmpp:file:metadata:0"),
        "decrypted OX payload must carry XEP-0446 <file> metadata element: {}",
        dec.plaintext
    );

    // Download the encrypted blob via verified HTTPS GET using Prosody's ephemeral CA (`SSL_CERT_FILE`),
    // decrypt with AES-256-GCM, and verify byte-for-byte PNG integrity!
    let parsed_aesgcm =
        yakyu_openpgp::parse_aesgcm_url(&aesgcm_url).expect("valid aesgcm:// URL");
    let mut http_builder = reqwest::Client::builder().timeout(Duration::from_secs(15));
    if let Some(ca_path) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
        let pem = std::fs::read(&ca_path).expect("readable SSL_CERT_FILE");
        let cert = reqwest::Certificate::from_pem(&pem).expect("valid CA PEM");
        http_builder = http_builder.add_root_certificate(cert);
    }
    let http_client = http_builder.build().unwrap();
    let get_resp = http_client
        .get(&parsed_aesgcm.https_url)
        .send()
        .await
        .expect("HTTPS GET of encrypted upload must succeed");
    assert!(
        get_resp.status().is_success(),
        "HTTPS GET returned non-success status {}",
        get_resp.status()
    );
    let ciphertext = get_resp.bytes().await.unwrap();
    let decrypted_png = OpenPgpProvider::decrypt_media(&ciphertext, &parsed_aesgcm.fragment)
        .expect("AES-256-GCM decryption must succeed");
    let expected_png = B64.decode(png_b64).unwrap();
    assert_eq!(
        decrypted_png, expected_png,
        "decrypted downloaded PNG must match uploaded PNG byte-for-byte"
    );

    // Also verify caption + encrypted attachment preserves the exact caption while stripping the URL suffix!
    let caption_text = "Look at this encrypted photo!";
    let cap_sent = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: ALICE_JID.into(),
            to: BOB_JID.into(),
            body: caption_text.into(),
            is_groupchat: false,
            encrypt: true,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![AttachmentRecord {
                url: uploaded_url.clone(),
                media_type: Some("image/png".into()),
                name: Some("photo.png".into()),
                size: uploaded_size,
                width: Some(1),
                height: Some(1),
                thumbnail_url: None,
                aesgcm_url: Some(aesgcm_url.clone()),
                hashes: vec![],
                ..AttachmentRecord::default()
            }],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .unwrap();
    let cap_sent_id = cap_sent["id"].as_str().unwrap().to_owned();
    let alice_cap = alice_rt
        .account(ALICE_JID)
        .unwrap()
        .store()
        .get_message_in_conversation(BOB_JID, &cap_sent_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_cap.body, caption_text);
    assert_eq!(alice_cap.attachments.len(), 1);

    let bob_cap = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(40)).await;
            let msgs = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: ALICE_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs
                .into_iter()
                .find(|m| m.origin_id.as_deref() == Some(cap_sent_id.as_str()) || m.id == cap_sent_id)
            {
                found = Some(m);
                break;
            }
        }
        found.expect("Bob must receive Alice's captioned encrypted image")
    };
    assert_eq!(bob_cap.body, caption_text);
    assert_eq!(bob_cap.attachments.len(), 1);

    clean_disconnect(&mut alice_rt, ALICE_JID).await;
    clean_disconnect(&mut bob_rt, BOB_JID).await;
}

/// Test 4: Three-participant MUC occupant list (Alice, Bob, Carol) initially
/// AND freshly re-populated after Alice performs a cold-process SM resume.
#[tokio::test]
#[ignore = "requires live ephemeral Prosody 13.0 via tests/interop/run-prosody-interop.sh"]
async fn live_three_participant_muc_occupants_initial_and_post_resume() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let carol_dir = TempDir::new().unwrap();

    let (mut alice_rt, _) =
        connect_and_flush(ALICE_JID, &alice_pass(), Some("alice-muc3"), alice_dir.path()).await;
    let (mut bob_rt, _) =
        connect_and_flush(BOB_JID, &bob_pass(), Some("bob-muc3"), bob_dir.path()).await;
    let (mut carol_rt, _) =
        connect_and_flush(CAROL_JID, &carol_pass(), Some("carol-muc3"), carol_dir.path()).await;

    let room = unique_room("three-party");
    join_and_unlock_muc(&mut alice_rt, ALICE_JID, &room, "alice").await;
    for (rt, jid, nick) in [
        (&mut bob_rt, BOB_JID, "bob"),
        (&mut carol_rt, CAROL_JID, "carol"),
    ] {
        rt.dispatch(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: room.clone(),
            nick: nick.into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    }

    let expected: BTreeSet<String> = ["alice", "bob", "carol"]
        .into_iter()
        .map(str::to_owned)
        .collect();

    let saw_all_three_initial = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(40)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            let snap = alice_rt
                .snapshot(Some(ALICE_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0);
            let nicks: BTreeSet<String> = snap
                .occupants_by_room
                .get(&room)
                .map(|v| v.iter().map(|o| o.nick.clone()).collect())
                .unwrap_or_default();
            if nicks == expected {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        saw_all_three_initial,
        "Alice must see all 3 occupants (alice, bob, carol) in MUC initially"
    );

    // Cold-process SM resume on Alice!
    alice_rt.drop_dead_connection(ALICE_JID).await.unwrap();
    drop(alice_rt);

    let mut alice_rt2 = YakyuRuntime::new();
    alice_rt2
        .add_native_account(
            make_account_config(ALICE_JID, &alice_pass(), Some("alice-muc3")),
            alice_dir.path(),
        )
        .await
        .unwrap();
    assert!(
        alice_rt2.account(ALICE_JID).unwrap().is_resumed(),
        "Alice must resume XEP-0198 SM session across cold restart"
    );
    alice_rt2
        .account_mut(ALICE_JID)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .unwrap();

    let saw_all_three_post_resume = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt2, ALICE_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(40)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            let snap = alice_rt2
                .snapshot(Some(ALICE_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0);
            let nicks: BTreeSet<String> = snap
                .occupants_by_room
                .get(&room)
                .map(|v| v.iter().map(|o| o.nick.clone()).collect())
                .unwrap_or_default();
            if snap.joined_mucs.contains_key(&room) && nicks == expected {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        saw_all_three_post_resume,
        "Alice must re-populate all 3 MUC occupants (alice, bob, carol) post-cold-SM-resume"
    );

    clean_disconnect(&mut alice_rt2, ALICE_JID).await;
    clean_disconnect(&mut bob_rt, BOB_JID).await;
    clean_disconnect(&mut carol_rt, CAROL_JID).await;
}

/// Test 5: P0 MUC whisper privacy — Alice whispers Bob, edits the whisper, and
/// retracts the whisper. Bob receives all three privately (`type="chat"` with
/// `<x xmlns='muc#user'/>`), while Carol in the same room receives ZERO stanzas!
#[tokio::test]
#[ignore = "requires live ephemeral Prosody 13.0 via tests/interop/run-prosody-interop.sh"]
async fn live_muc_whisper_edit_and_retract_never_leak_to_public_room() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();
    let carol_dir = TempDir::new().unwrap();

    let (mut alice_rt, _) =
        connect_and_flush(ALICE_JID, &alice_pass(), Some("alice-wh"), alice_dir.path()).await;
    let (mut bob_rt, _) =
        connect_and_flush(BOB_JID, &bob_pass(), Some("bob-wh"), bob_dir.path()).await;
    let (mut carol_rt, mut carol_events) =
        connect_and_flush(CAROL_JID, &carol_pass(), Some("carol-wh"), carol_dir.path()).await;

    let room = unique_room("whisper-priv");
    join_and_unlock_muc(&mut alice_rt, ALICE_JID, &room, "alice").await;
    for (rt, jid, nick) in [
        (&mut bob_rt, BOB_JID, "bob"),
        (&mut carol_rt, CAROL_JID, "carol"),
    ] {
        rt.dispatch(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: room.clone(),
            nick: nick.into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    }

    let expected: BTreeSet<String> = ["alice", "bob", "carol"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let all_joined = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(60)).await;
            let a_nicks: BTreeSet<String> = alice_rt
                .snapshot(Some(ALICE_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0)
                .occupants_by_room
                .get(&room)
                .map(|v| v.iter().map(|o| o.nick.clone()).collect())
                .unwrap_or_default();
            let b_nicks: BTreeSet<String> = bob_rt
                .snapshot(Some(BOB_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0)
                .occupants_by_room
                .get(&room)
                .map(|v| v.iter().map(|o| o.nick.clone()).collect())
                .unwrap_or_default();
            let c_nicks: BTreeSet<String> = carol_rt
                .snapshot(Some(CAROL_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0)
                .occupants_by_room
                .get(&room)
                .map(|v| v.iter().map(|o| o.nick.clone()).collect())
                .unwrap_or_default();
            if a_nicks == expected && b_nicks == expected && c_nicks == expected {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        all_joined,
        "Alice, Bob, and Carol must all see each other in the MUC before whisper test"
    );

    // Drain any join events from Carol before the private whisper sequence begins.
    while carol_events.try_recv().is_ok() {}

    // 1. Alice sends private MUC whisper to Bob.
    let whisper_res = alice_rt
        .dispatch(CoreCommand::SendMucWhisper {
            account_jid: ALICE_JID.into(),
            room_jid: room.clone(),
            nick: "bob".into(),
            body: "Private whisper v1".into(),
            attachments: vec![],
        })
        .await
        .unwrap();
    let whisper_id = whisper_res["id"].as_str().unwrap().to_owned();

    let bob_whisper = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            if let Some(m) = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .get_message_in_conversation(&room, &whisper_id)
                .await
                .unwrap()
            {
                found = Some(m);
                break;
            }
        }
        found.expect("Bob must receive Alice's private MUC whisper")
    };
    assert_eq!(bob_whisper.body, "Private whisper v1");
    assert!(
        bob_whisper.extras.as_ref().is_some_and(|e| e.is_private),
        "Bob's received whisper must be marked is_private=true"
    );
    let whisper_raw = bob_whisper.raw_xml.as_deref().unwrap_or("");
    assert!(
        whisper_raw.contains("type=\"chat\"") || whisper_raw.contains("type='chat'"),
        "whisper wire stanza must be type='chat': {whisper_raw}"
    );
    assert!(
        whisper_raw.contains("http://jabber.org/protocol/muc#user"),
        "whisper wire stanza must carry muc#user namespace: {whisper_raw}"
    );

    // 2. Alice edits the whisper (passing `is_groupchat: true` as the UI does for MUC conversations!).
    alice_rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: ALICE_JID.into(),
            to: room.clone(),
            target_id: whisper_id.clone(),
            new_body: "Private whisper EDITED v2".into(),
            is_groupchat: true,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: None,
        })
        .await
        .unwrap();

    let bob_saw_edit = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            if let Some(m) = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .get_message_in_conversation(&room, &whisper_id)
                .await
                .unwrap()
            {
                if m.body == "Private whisper EDITED v2" && m.edited_at_ms.is_some() {
                    ok = true;
                    break;
                }
            }
        }
        ok
    };
    assert!(
        bob_saw_edit,
        "Bob must receive Alice's private whisper edit in place"
    );

    // 2b. Alice reacts to the whisper (`SendReaction` with `is_groupchat: true`) -> Bob receives privately!
    alice_rt
        .dispatch(CoreCommand::SendReaction {
            account_jid: ALICE_JID.into(),
            to: room.clone(),
            target_id: whisper_id.clone(),
            emojis: vec!["🔥".into()],
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap();
    let bob_saw_reaction = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            if let Some(m) = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .get_message_in_conversation(&room, &whisper_id)
                .await
                .unwrap()
            {
                if m.reactions.iter().any(|r| r.emoji == "🔥") {
                    ok = true;
                    break;
                }
            }
        }
        ok
    };
    assert!(
        bob_saw_reaction,
        "Bob must receive Alice's private whisper reaction"
    );

    // 2c. Alice attaches a link preview to the whisper (`SendLinkPreview` with `is_groupchat: true`) -> Bob receives privately!
    alice_rt
        .dispatch(CoreCommand::SendLinkPreview {
            account_jid: ALICE_JID.into(),
            to: room.clone(),
            target_id: whisper_id.clone(),
            url: "https://example.com/private-whisper-doc".into(),
            title: Some("Private Whisper Preview".into()),
            description: Some("Eyes only".into()),
            image_url: None,
            site_name: Some("Example".into()),
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap();
    let bob_saw_preview = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            if let Some(m) = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .get_message_in_conversation(&room, &whisper_id)
                .await
                .unwrap()
            {
                if m.extras
                    .as_ref()
                    .and_then(|e| e.link_preview.as_ref())
                    .is_some_and(|lp| lp.url == "https://example.com/private-whisper-doc")
                {
                    ok = true;
                    break;
                }
            }
        }
        ok
    };
    assert!(
        bob_saw_preview,
        "Bob must receive Alice's private whisper link preview"
    );

    // 3. Alice retracts the whisper (again with `is_groupchat: true`).
    alice_rt
        .dispatch(CoreCommand::RetractMessage {
            account_jid: ALICE_JID.into(),
            to: room.clone(),
            target_id: whisper_id.clone(),
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap();

    let bob_saw_retract = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            if let Some(m) = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .get_message_in_conversation(&room, &whisper_id)
                .await
                .unwrap()
            {
                if m.retracted && m.body.is_empty() {
                    ok = true;
                    break;
                }
            }
        }
        ok
    };
    assert!(
        bob_saw_retract,
        "Bob must receive Alice's private whisper retraction"
    );

    // 3b. Bob leaves the room -> subsequent whisper Edit/React/LinkPreview from Alice MUST fail closed!
    bob_rt
        .dispatch(CoreCommand::LeaveMuc {
            account_jid: BOB_JID.into(),
            room_jid: room.clone(),
            status: None,
        })
        .await
        .unwrap();
    let bob_left_seen = {
        let deadline = Instant::now() + Duration::from_secs(6);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(60)).await;
            pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(40)).await;
            let snap = alice_rt
                .snapshot(Some(ALICE_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0);
            let bob_still_here = snap
                .occupants_by_room
                .get(&room)
                .is_some_and(|v| v.iter().any(|o| o.nick == "bob"));
            if !bob_still_here {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(bob_left_seen, "Alice must observe Bob leaving the MUC");
    assert!(
        alice_rt
            .dispatch(CoreCommand::EditMessage {
                account_jid: ALICE_JID.into(),
                to: room.clone(),
                target_id: whisper_id.clone(),
                new_body: "must fail after bob leaves".into(),
                is_groupchat: true,
                encrypt: false,
                attachments: vec![],
                references: vec![],
                forwarded: None,
            })
            .await
            .is_err(),
        "EditMessage on whisper after counterpart leaves room MUST fail closed"
    );

    // Pump Carol an extra window to be certain zero delayed public room stanzas arrive.
    let extra_deadline = Instant::now() + Duration::from_millis(400);
    while Instant::now() < extra_deadline {
        pump_once_short(&mut carol_rt, CAROL_JID, Duration::from_millis(60)).await;
    }

    // 4. Verify Carol received ZERO messages and ZERO wire stanzas from the whisper, edit, reaction, preview, or retract!
    let carol_msgs = carol_rt
        .account(CAROL_JID)
        .unwrap()
        .store()
        .list_messages(&MessagePageQuery {
            conversation_jid: room.clone(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(
        carol_msgs.is_empty(),
        "Carol MUST NOT receive any message in room from Alice's private whisper sequence, got: {carol_msgs:?}"
    );

    while let Ok(ev) = carol_events.try_recv() {
        match ev {
            CoreEvent::MessageReceived { ref message, .. }
            | CoreEvent::MessageUpdated { ref message, .. }
                if message.conversation_jid == room =>
            {
                panic!(
                    "PRIVACY LEAK: Carol received room message event from Alice's whisper sequence: {message:?}"
                );
            }
            CoreEvent::RawStanza {
                ref direction,
                ref xml,
                ..
            } if direction == "in" => {
                assert!(
                    !xml.contains("Private whisper")
                        && !xml.contains("Private Whisper Preview")
                        && !xml.contains("private-whisper-doc")
                        && !xml.contains(&whisper_id)
                        && !xml.contains("<replace")
                        && !xml.contains("<retract")
                        && !xml.contains("<reactions")
                        && !xml.contains("<apply-to"),
                    "PRIVACY LEAK: Carol received raw stanza from Alice's whisper/edit/react/preview/retract: {xml}"
                );
            }
            _ => {}
        }
    }

    clean_disconnect(&mut alice_rt, ALICE_JID).await;
    clean_disconnect(&mut bob_rt, BOB_JID).await;
    clean_disconnect(&mut carol_rt, CAROL_JID).await;
}

/// Test 6: Multi-level nested reply roundtrip (A -> B -> C -> A), MUC nick-conflict auto-retry (`_1`),
/// failed MUC join clearing `joining_mucs`, Avatar batch lifecycle, and Saved Messages PEP roundtrip.
#[tokio::test]
#[ignore = "requires live ephemeral Prosody 13.0 via tests/interop/run-prosody-interop.sh"]
async fn live_nested_reply_roundtrip_and_muc_nick_conflict_and_saved_messages() {
    let alice_dir = TempDir::new().unwrap();
    let bob_dir = TempDir::new().unwrap();

    let (mut alice_rt, _) =
        connect_and_flush(ALICE_JID, &alice_pass(), Some("alice-t6"), alice_dir.path()).await;
    let (mut bob_rt, mut bob_events) =
        connect_and_flush(BOB_JID, &bob_pass(), Some("bob-t6"), bob_dir.path()).await;

    // Ensure mutual subscription so Prosody PEP `access_model=presence` permits avatar fetches.
    ensure_mutual_subscription(&mut alice_rt, ALICE_JID, &mut bob_rt, BOB_JID).await;

    // -------------------------------------------------------------------------
    // Part A: Multi-level nested reply A -> B -> C -> A (including multi-line body)
    // -------------------------------------------------------------------------
    let m1_body = "Line one of original\nLine two of original";
    let m1_sent = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: ALICE_JID.into(),
            to: BOB_JID.into(),
            body: m1_body.into(),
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
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();
    let m1_id = m1_sent["id"].as_str().unwrap().to_owned();

    let bob_m1 = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            let msgs = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: ALICE_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs
                .into_iter()
                .find(|m| m.origin_id.as_deref() == Some(m1_id.as_str()) || m.id == m1_id)
            {
                found = Some(m);
                break;
            }
        }
        found.expect("Bob must receive m1")
    };
    assert_eq!(bob_m1.body, m1_body);

    // B replies to A (multi-line quoted fallback)
    let m2_sent = bob_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: BOB_JID.into(),
            to: ALICE_JID.into(),
            body: "Bob replies to Alice".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: Some(ReplyTo {
                to: Some(ALICE_JID.into()),
                id: m1_id.clone(),
            }),
            reply_fallback_author: Some("Alice".into()),
            reply_fallback_body: Some(bob_m1.body.clone()),
            reply_from_encrypted: false,
            attachments: vec![],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();
    let m2_id = m2_sent["id"].as_str().unwrap().to_owned();

    let alice_m2 = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(60)).await;
            let msgs = alice_rt
                .account(ALICE_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: BOB_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs
                .into_iter()
                .find(|m| m.origin_id.as_deref() == Some(m2_id.as_str()) || m.id == m2_id)
            {
                found = Some(m);
                break;
            }
        }
        found.expect("Alice must receive m2 reply")
    };
    assert_eq!(alice_m2.body, "Bob replies to Alice");
    assert!(!alice_m2.body.contains('>'));
    assert_eq!(
        alice_m2
            .extras
            .as_ref()
            .and_then(|e| e.reply_to_fallback_body.as_deref()),
        Some(m1_body)
    );

    // C (Alice) replies to B's reply (passing dirty nested quote text to verify flattening!)
    let m3_sent = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: ALICE_JID.into(),
            to: BOB_JID.into(),
            body: "Alice replies to Bob reply".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: Some(ReplyTo {
                to: Some(BOB_JID.into()),
                id: m2_id.clone(),
            }),
            reply_fallback_author: Some("Bob".into()),
            reply_fallback_body: Some(
                "> Alice wrote:\n> Line one of original\n\nBob replies to Alice".into(),
            ),
            reply_from_encrypted: false,
            attachments: vec![],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();
    let m3_id = m3_sent["id"].as_str().unwrap().to_owned();

    let bob_m3 = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(60)).await;
            let msgs = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: ALICE_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs
                .into_iter()
                .find(|m| m.origin_id.as_deref() == Some(m3_id.as_str()) || m.id == m3_id)
            {
                found = Some(m);
                break;
            }
        }
        found.expect("Bob must receive m3 nested reply")
    };
    assert_eq!(bob_m3.body, "Alice replies to Bob reply");
    assert!(!bob_m3.body.contains('>'));
    assert_eq!(
        bob_m3
            .extras
            .as_ref()
            .and_then(|e| e.reply_to_fallback_body.as_deref()),
        Some("Bob replies to Alice")
    );

    // 4th level: Bob replies to Alice's m3
    let m4_sent = bob_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: BOB_JID.into(),
            to: ALICE_JID.into(),
            body: "Fourth level nested reply".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: Some(ReplyTo {
                to: Some(ALICE_JID.into()),
                id: m3_id.clone(),
            }),
            reply_fallback_author: Some("Alice".into()),
            reply_fallback_body: Some(bob_m3.body.clone()),
            reply_from_encrypted: false,
            attachments: vec![],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();
    let m4_id = m4_sent["id"].as_str().unwrap().to_owned();

    let alice_m4 = {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(60)).await;
            let msgs = alice_rt
                .account(ALICE_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: BOB_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs
                .into_iter()
                .find(|m| m.origin_id.as_deref() == Some(m4_id.as_str()) || m.id == m4_id)
            {
                found = Some(m);
                break;
            }
        }
        found.expect("Alice must receive 4th-level nested reply")
    };
    assert_eq!(alice_m4.body, "Fourth level nested reply");
    assert!(!alice_m4.body.contains('>'));
    assert_eq!(
        alice_m4
            .extras
            .as_ref()
            .and_then(|e| e.reply_to_fallback_body.as_deref()),
        Some("Alice replies to Bob reply")
    );

    // -------------------------------------------------------------------------
    // Part B: MUC nick-conflict auto-retry (`_1`) + failed MUC join clearing `joining_mucs`
    // -------------------------------------------------------------------------
    let conflict_room = unique_room("nick-conflict");
    join_and_unlock_muc(&mut alice_rt, ALICE_JID, &conflict_room, "sharednick").await;

    bob_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: BOB_JID.into(),
            room_jid: conflict_room.clone(),
            nick: "sharednick".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    let bob_auto_retried = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(40)).await;
            let snap = bob_rt
                .snapshot(Some(BOB_JID), 5)
                .await
                .unwrap()
                .accounts
                .remove(0);
            if snap.joined_mucs.get(&conflict_room).map(String::as_str) == Some("sharednick_1")
                && !snap.joining_mucs.contains(&conflict_room)
            {
                ok = true;
                break;
            }
        }
        ok
    };
    assert!(
        bob_auto_retried,
        "Bob must auto-retry MUC nick conflict to 'sharednick_1' and clear joining_mucs"
    );

    // Create a members-only MUC room owned by Alice and verify Bob's failed join emits
    // Error + MucLeft and clears `joining_mucs` cleanly!
    let locked_room = unique_room("members-only");
    join_and_unlock_muc(&mut alice_rt, ALICE_JID, &locked_room, "alice").await;
    alice_rt
        .dispatch(CoreCommand::SendRawIq {
            account_jid: ALICE_JID.into(),
            iq_xml: format!(
                "<iq type='set' to='{locked_room}'>\
                   <query xmlns='http://jabber.org/protocol/muc#owner'>\
                     <x xmlns='jabber:x:data' type='submit'>\
                       <field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roomconfig</value></field>\
                       <field var='muc#roomconfig_membersonly'><value>1</value></field>\
                     </x>\
                   </query>\
                 </iq>"
            ),
        })
        .await
        .unwrap();

    while bob_events.try_recv().is_ok() {}
    bob_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: BOB_JID.into(),
            room_jid: locked_room.clone(),
            nick: "bob".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    let mut saw_join_err = false;
    let mut saw_muc_left = false;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline && !(saw_join_err && saw_muc_left) {
        pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
        while let Ok(ev) = bob_events.try_recv() {
            match ev {
                CoreEvent::Error { code, .. } if code.starts_with("muc_presence_") => {
                    saw_join_err = true;
                }
                CoreEvent::MucLeft { room_jid, .. } if room_jid == locked_room => {
                    saw_muc_left = true;
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_join_err && saw_muc_left,
        "Failed MUC join must emit both muc_presence_* Error and MucLeft (err={saw_join_err}, left={saw_muc_left})"
    );
    let bob_snap_after_fail = bob_rt
        .snapshot(Some(BOB_JID), 5)
        .await
        .unwrap()
        .accounts
        .remove(0);
    assert!(
        !bob_snap_after_fail.joining_mucs.contains(&locked_room),
        "Failed MUC join MUST clear joining_mucs"
    );
    assert!(
        !bob_snap_after_fail.joined_mucs.contains_key(&locked_room),
        "Failed MUC join MUST NOT mark room as joined"
    );

    // -------------------------------------------------------------------------
    // Part C: Avatar batch lifecycle (`SetOwnAvatar` -> `FetchAvatarsBatch` -> `GetCachedAvatars`)
    // -------------------------------------------------------------------------
    let png_b64 =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    let set_av = alice_rt
        .dispatch(CoreCommand::SetOwnAvatar {
            account_jid: ALICE_JID.into(),
            data_base64: png_b64.into(),
            content_type: "image/png".into(),
            width: Some(1),
            height: Some(1),
        })
        .await
        .unwrap();
    let expected_hash = set_av["hash"].as_str().unwrap().to_owned();

    let fetched_batch = bob_rt
        .dispatch(CoreCommand::FetchAvatarsBatch {
            account_jid: BOB_JID.into(),
            jids: vec![ALICE_JID.into()],
            force: true,
        })
        .await
        .unwrap();
    assert_eq!(
        fetched_batch["avatars"][ALICE_JID]["hash"].as_str(),
        Some(expected_hash.as_str())
    );
    assert_eq!(
        fetched_batch["avatars"][ALICE_JID]["mediaType"].as_str(),
        Some("image/png")
    );

    let cached_batch = bob_rt
        .dispatch(CoreCommand::GetCachedAvatars {
            account_jid: BOB_JID.into(),
            jids: vec![ALICE_JID.into()],
        })
        .await
        .unwrap();
    assert_eq!(
        cached_batch["avatars"][ALICE_JID]["hash"].as_str(),
        Some(expected_hash.as_str())
    );

    // -------------------------------------------------------------------------
    // Part D: Saved Messages PEP roundtrip (`SaveMessage` -> `ListSavedMessages` -> `RemoveSavedMessage`)
    // -------------------------------------------------------------------------
    let saved_body = format!("Saved PEP note {}", uuid::Uuid::new_v4().simple());
    let save_res = alice_rt
        .dispatch(CoreCommand::SaveMessage {
            account_jid: ALICE_JID.into(),
            conversation_jid: BOB_JID.into(),
            message_id: m1_id.clone(),
            body: saved_body.clone(),
            sender: ALICE_JID.into(),
            encrypt: false,
            to: Some(BOB_JID.into()),
            is_groupchat: Some(false),
            sent_at_ms: Some(1_700_000_000_000),
            stanza_id: Some("sid-saved-t6".into()),
            origin_id: Some(m1_id.clone()),
            occupant_id: None,
            source_encrypted: false,
        })
        .await
        .unwrap();
    let item_id = save_res["itemId"].as_str().unwrap().to_owned();

    let listed = alice_rt
        .dispatch(CoreCommand::ListSavedMessages {
            account_jid: ALICE_JID.into(),
        })
        .await
        .unwrap();
    let items = listed.as_array().expect("saved messages list array");
    let saved_item = items
        .iter()
        .find(|i| i["itemId"].as_str() == Some(item_id.as_str()))
        .expect("saved message item must appear in ListSavedMessages");
    assert_eq!(saved_item["body"].as_str(), Some(saved_body.as_str()));
    assert_eq!(saved_item["stanzaId"].as_str(), Some("sid-saved-t6"));
    assert_eq!(saved_item["originId"].as_str(), Some(m1_id.as_str()));
    assert_eq!(saved_item["sentAtMs"].as_i64(), Some(1_700_000_000_000));

    alice_rt
        .dispatch(CoreCommand::RemoveSavedMessage {
            account_jid: ALICE_JID.into(),
            item_id: item_id.clone(),
        })
        .await
        .unwrap();
    let listed_after = alice_rt
        .dispatch(CoreCommand::ListSavedMessages {
            account_jid: ALICE_JID.into(),
        })
        .await
        .unwrap();
    assert!(
        !listed_after
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["itemId"].as_str() == Some(item_id.as_str())),
        "RemoveSavedMessage must remove item from PEP"
    );

    clean_disconnect(&mut alice_rt, ALICE_JID).await;
    clean_disconnect(&mut bob_rt, BOB_JID).await;
}

/// Test 7:
/// Verified TLS (`tls_insecure = false`) for both XEP-0368 Direct TLS (15223) and RFC 6120
/// STARTTLS (15222) + fail-closed hostname verification, `CreateRoom` (`members_only: true`,
/// `persistent: true`) preserving config across status `201`, live Fluux Poll create/vote/
/// forged-close-rejection/creator-close, XEP-0191 `BlockJid`/`UnblockJid`, and XEP-0490 MDS
/// `MarkDisplayed` PEP persistence against real Prosody 13.0.
#[tokio::test]
#[ignore = "requires live Prosody 13.0 container (run tests/interop/run-prosody-interop.sh)"]
async fn live_verified_tls_and_direct_tls_and_create_room_and_poll_and_blocking_and_mds() {
    let ca_der = read_prosody_ca_der();

    // -------------------------------------------------------------------------
    // Part A: Verified TLS (`tls_insecure = false`) — negative + Direct TLS + STARTTLS
    // -------------------------------------------------------------------------
    let mismatch_cfg = NativeTransportConfig {
        domain: "mismatch.example.invalid".into(),
        host_override: Some(prosody_host()),
        port_override: Some(prosody_direct_tls_port()),
        direct_tls: Some(true),
        connect_timeout: Duration::from_secs(10),
        extra_root_certs_der: vec![ca_der.clone()],
        tls_insecure: false,
        min_security_level: 0,
        trust_context: None,
    };
    let mismatch_err = match NativeTcpTransport::connect(&mismatch_cfg).await {
        Ok(_) => panic!("verified TLS with mismatched domain MUST fail closed"),
        Err(err) => err,
    };
    assert!(
        matches!(mismatch_err, XmppError::Tls(_)),
        "expected XmppError::Tls on hostname mismatch, got: {mismatch_err:?}"
    );

    // Positive XEP-0368 Direct TLS (port 15223) with verified CA (`tls_insecure = false`).
    let (mut alice_direct, _direct_events) = connect_verified_tls(
        ALICE_JID,
        &alice_pass(),
        Some("t7-direct-tls"),
        true,
        &ca_der,
    )
    .await;
    assert!(
        alice_direct.account(ALICE_JID).unwrap().is_connected(),
        "Alice must authenticate cleanly over verified Direct TLS (port 15223)"
    );
    clean_disconnect(&mut alice_direct, ALICE_JID).await;

    // Positive RFC 6120 STARTTLS (port 15222) with verified CA (`tls_insecure = false`).
    let (mut alice_rt, _alice_events) = connect_verified_tls(
        ALICE_JID,
        &alice_pass(),
        Some("t7-starttls-a"),
        false,
        &ca_der,
    )
    .await;
    let (mut bob_rt, _bob_events) = connect_verified_tls(
        BOB_JID,
        &bob_pass(),
        Some("t7-starttls-b"),
        false,
        &ca_der,
    )
    .await;

    // -------------------------------------------------------------------------
    // Part B: `CreateRoom` (`members_only: true`, `persistent: true`) + Fluux Poll lifecycle
    // -------------------------------------------------------------------------
    let room = unique_room("t7-private");
    let created = alice_rt
        .dispatch(CoreCommand::CreateRoom {
            account_jid: ALICE_JID.into(),
            room_jid: room.clone(),
            nick: "alice".into(),
            name: Some("T7 Private HQ".into()),
            members_only: true,
            persistent: true,
            is_public: None,
            allow_invites: false,
        })
        .await
        .expect("CreateRoom must succeed on Prosody");
    assert_eq!(created["created"], true);
    pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(200)).await;

    let info = alice_rt
        .dispatch(CoreCommand::GetRoomInfo {
            account_jid: ALICE_JID.into(),
            room_jid: room.clone(),
        })
        .await
        .expect("GetRoomInfo must succeed");
    let features: Vec<&str> = info["features"]
        .as_array()
        .expect("room features array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(
        features.contains(&"muc_membersonly"),
        "CreateRoom(members_only=true) must keep muc_membersonly after draining 201, features={features:?}"
    );
    assert!(
        features.contains(&"muc_persistent"),
        "CreateRoom(persistent=true) must keep muc_persistent, features={features:?}"
    );

    // Grant Bob member affiliation and have Bob join the members-only room.
    alice_rt
        .dispatch(CoreCommand::SetMucAffiliation {
            account_jid: ALICE_JID.into(),
            room_jid: room.clone(),
            target_jid: BOB_JID.into(),
            affiliation: "member".into(),
            reason: None,
        })
        .await
        .expect("SetMucAffiliation(member) for Bob must succeed");
    bob_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: BOB_JID.into(),
            room_jid: room.clone(),
            nick: "bob".into(),
            password: None,
            max_stanzas: Some(50),
        })
        .await
        .expect("Bob must join members-only room");
    pump_pair_for(
        &mut alice_rt,
        ALICE_JID,
        &mut bob_rt,
        BOB_JID,
        Duration::from_millis(600),
    )
    .await;

    // Alice creates a Fluux Poll in the room.
    let poll_res = alice_rt
        .dispatch(CoreCommand::SendPoll {
            account_jid: ALICE_JID.into(),
            to: room.clone(),
            question: "Dinner tonight?".into(),
            options: vec!["Pizza".into(), "Tacos".into()],
            multiple: false,
            is_groupchat: true,
            description: Some("Pick one".into()),
            deadline: None,
            hide_results: false,
            custom_emojis: vec!["🍕".into(), "🌮".into()],
        })
        .await
        .expect("SendPoll in MUC must succeed");
    let alice_poll_id = poll_res["id"].as_str().unwrap().to_owned();

    let bob_poll = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(40)).await;
            let msgs = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: room.clone(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs.into_iter().find(|m| {
                m.origin_id.as_deref() == Some(alice_poll_id.as_str())
                    || m.id == alice_poll_id
                    || m.raw_xml
                        .as_deref()
                        .is_some_and(|x| x.contains("Dinner tonight?"))
            }) {
                found = Some(m);
                break;
            }
        }
        found.expect("Bob must receive Alice's MUC poll")
    };

    // Bob votes for option index "0" -> "🍕".
    let vote_res = bob_rt
        .dispatch(CoreCommand::VotePoll {
            account_jid: BOB_JID.into(),
            to: room.clone(),
            poll_id: bob_poll.id.clone(),
            option_ids: vec!["0".into()],
            is_groupchat: true,
        })
        .await
        .expect("Bob VotePoll must succeed");
    assert_eq!(vote_res["emojis"], serde_json::json!(["🍕"]));

    // Wait until Alice observes Bob's "🍕" vote on the poll.
    let alice_saw_vote = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(40)).await;
            if let Some(m) = alice_rt
                .account(ALICE_JID)
                .unwrap()
                .store()
                .get_message_in_conversation(&room, &alice_poll_id)
                .await
                .unwrap()
            {
                if m.reactions.iter().any(|r| r.emoji == "🍕") {
                    ok = true;
                    break;
                }
            }
        }
        ok
    };
    assert!(
        alice_saw_vote,
        "Alice must receive Bob's '🍕' poll vote reaction over Prosody"
    );

    // Non-creator Bob tries to forge `<poll-closed>` -> MUST be rejected by Alice!
    let wire_poll_id = bob_poll
        .stanza_id
        .clone()
        .or_else(|| bob_poll.origin_id.clone())
        .unwrap_or_else(|| bob_poll.id.clone());
    bob_rt
        .dispatch(CoreCommand::SendRawXml {
            account_jid: BOB_JID.into(),
            xml: format!(
                "<message xmlns='jabber:client' to='{room}' type='groupchat' id='forged-close-t7'>\
                   <poll-closed xmlns='urn:fluux:poll:0' message-id='{wire_poll_id}'>\
                     <title>Dinner tonight?</title>\
                   </poll-closed>\
                 </message>"
            ),
        })
        .await
        .expect("SendRawXml forged poll-closed");
    pump_pair_for(
        &mut alice_rt,
        ALICE_JID,
        &mut bob_rt,
        BOB_JID,
        Duration::from_millis(600),
    )
    .await;
    let alice_poll_after_forge = alice_rt
        .account(ALICE_JID)
        .unwrap()
        .store()
        .get_message_in_conversation(&room, &alice_poll_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        alice_poll_after_forge
            .extras
            .as_ref()
            .and_then(|e| e.poll_closed_at_ms)
            .is_none(),
        "non-creator Bob's forged <poll-closed> MUST be rejected on live Prosody!"
    );

    // Real creator Alice closes the poll -> Bob MUST accept and mark poll closed!
    alice_rt
        .dispatch(CoreCommand::ClosePoll {
            account_jid: ALICE_JID.into(),
            to: room.clone(),
            poll_id: alice_poll_id.clone(),
            is_groupchat: true,
        })
        .await
        .expect("Creator Alice ClosePoll must succeed");
    let bob_saw_closed = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut ok = false;
        while Instant::now() < deadline {
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(40)).await;
            if let Some(m) = bob_rt
                .account(BOB_JID)
                .unwrap()
                .store()
                .get_message_in_conversation(&room, &bob_poll.id)
                .await
                .unwrap()
            {
                if m.extras
                    .as_ref()
                    .and_then(|e| e.poll_closed_at_ms)
                    .is_some()
                {
                    ok = true;
                    break;
                }
            }
        }
        ok
    };
    assert!(
        bob_saw_closed,
        "Bob must accept creator Alice's <poll-closed> over live Prosody"
    );

    // -------------------------------------------------------------------------
    // Part C: Live XEP-0191 Blocking (`BlockJid` -> server `<blocklist/>` -> `UnblockJid`)
    // -------------------------------------------------------------------------
    alice_rt
        .dispatch(CoreCommand::BlockJid {
            account_jid: ALICE_JID.into(),
            jid: CAROL_JID.into(),
        })
        .await
        .expect("BlockJid must succeed on Prosody");
    assert!(
        alice_rt
            .account(ALICE_JID)
            .unwrap()
            .store()
            .list_blocked_jids()
            .await
            .unwrap()
            .iter()
            .any(|j| j == CAROL_JID),
        "BlockJid must persist Carol in blocked_jids"
    );
    let blocklist_q1 = alice_rt
        .dispatch(CoreCommand::SendRawIq {
            account_jid: ALICE_JID.into(),
            iq_xml: "<iq type='get'><blocklist xmlns='urn:xmpp:blocking'/></iq>".into(),
        })
        .await
        .expect("server blocklist query after BlockJid");
    assert!(
        blocklist_q1["xml"]
            .as_str()
            .unwrap_or("")
            .contains(CAROL_JID),
        "Prosody server blocklist must contain {CAROL_JID}: {}",
        blocklist_q1["xml"]
    );

    alice_rt
        .dispatch(CoreCommand::UnblockJid {
            account_jid: ALICE_JID.into(),
            jid: CAROL_JID.into(),
        })
        .await
        .expect("UnblockJid must succeed on Prosody");
    assert!(
        !alice_rt
            .account(ALICE_JID)
            .unwrap()
            .store()
            .list_blocked_jids()
            .await
            .unwrap()
            .iter()
            .any(|j| j == CAROL_JID),
        "UnblockJid must remove Carol from blocked_jids"
    );
    let blocklist_q2 = alice_rt
        .dispatch(CoreCommand::SendRawIq {
            account_jid: ALICE_JID.into(),
            iq_xml: "<iq type='get'><blocklist xmlns='urn:xmpp:blocking'/></iq>".into(),
        })
        .await
        .expect("server blocklist query after UnblockJid");
    assert!(
        !blocklist_q2["xml"]
            .as_str()
            .unwrap_or("")
            .contains(CAROL_JID),
        "Prosody server blocklist must remove {CAROL_JID}: {}",
        blocklist_q2["xml"]
    );

    // -------------------------------------------------------------------------
    // Part D: Live XEP-0490 MDS (`MarkDisplayed`) roundtrip + PEP persistence
    // -------------------------------------------------------------------------
    let dm_body = format!("MDS marker check {}", uuid::Uuid::new_v4().simple());
    bob_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: BOB_JID.into(),
            to: ALICE_JID.into(),
            body: dm_body.clone(),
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
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .expect("Bob DM send for MDS test");

    let alice_dm = {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut found = None;
        while Instant::now() < deadline {
            pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(80)).await;
            pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(40)).await;
            let msgs = alice_rt
                .account(ALICE_JID)
                .unwrap()
                .store()
                .list_messages(&MessagePageQuery {
                    conversation_jid: BOB_JID.into(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: 20,
                })
                .await
                .unwrap();
            if let Some(m) = msgs.into_iter().find(|m| m.body == dm_body) {
                found = Some(m);
                break;
            }
        }
        found.expect("Alice must receive Bob's DM for MDS test")
    };
    let mds_stanza_id = alice_dm
        .stanza_id
        .clone()
        .or_else(|| alice_dm.origin_id.clone())
        .unwrap_or_else(|| alice_dm.id.clone());

    alice_rt
        .dispatch(CoreCommand::MarkDisplayed {
            account_jid: ALICE_JID.into(),
            conversation_jid: BOB_JID.into(),
            stanza_id: mds_stanza_id.clone(),
            is_groupchat: false,
        })
        .await
        .expect("MarkDisplayed must succeed on Prosody");

    let markers = alice_rt
        .account(ALICE_JID)
        .unwrap()
        .store()
        .list_read_markers()
        .await
        .unwrap();
    assert!(
        markers
            .iter()
            .any(|m| m.conversation_jid == BOB_JID && m.last_read_stanza_id == mds_stanza_id),
        "MarkDisplayed must persist ReadMarkerRecord locally"
    );

    let mds_pep = alice_rt
        .dispatch(CoreCommand::SendRawIq {
            account_jid: ALICE_JID.into(),
            iq_xml: "<iq type='get'><pubsub xmlns='http://jabber.org/protocol/pubsub'><items node='urn:xmpp:mds:displayed:0'/></pubsub></iq>".into(),
        })
        .await
        .expect("PEP query for urn:xmpp:mds:displayed:0 must succeed");
    assert!(
        mds_pep["xml"]
            .as_str()
            .unwrap_or("")
            .contains(&mds_stanza_id),
        "Prosody PEP node urn:xmpp:mds:displayed:0 must store stanza_id={mds_stanza_id}: {}",
        mds_pep["xml"]
    );

    // XEP-0313 §3 live Prosody 13.0 regression: Prosody advertises `urn:xmpp:mam:2` ONLY on
    // the account's bare JID (not on the server domain). Verify `discover_server_capabilities()`
    // merges bare-JID features so `AccountSnapshot.server_features` includes `urn:xmpp:mam:2`!
    alice_rt
        .account_mut(ALICE_JID)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .expect("Phase-B background bootstrap must succeed on Prosody");
    let caps_snap = alice_rt.snapshot(Some(ALICE_JID), 20).await.unwrap();
    let alice_caps = caps_snap
        .accounts
        .iter()
        .find(|a| a.account_jid == ALICE_JID)
        .expect("Alice snapshot must exist");
    assert!(
        alice_caps.server_features.iter().any(|f| f == "urn:xmpp:mam:2"),
        "XEP-0313 §3: AccountSnapshot.server_features on real Prosody MUST include urn:xmpp:mam:2 from bare-JID disco#info; got {:?}",
        alice_caps.server_features
    );

    // Quick Chat mediated invitation live Prosody 13.0 regression:
    // Bob creates a non-persistent, members_only=false, is_public=false, allow_invites=true
    // Quick Chat room and sends a mediated invite to Alice. Alice MUST receive
    // `CoreEvent::MucInvitationReceived { is_quick_chat: true }` WITHOUT creating a bogus 1:1
    // chat from Prosody's XEP-0045 §7.8.2 fallback `<body>`, and joining + sending groupchat
    // messages MUST succeed bidirectionally.
    let qc_room = unique_room("quickchat-interop");
    let mut alice_ev_rx = alice_rt.subscribe();
    let qc_created = bob_rt
        .dispatch(CoreCommand::CreateRoom {
            account_jid: BOB_JID.into(),
            room_jid: qc_room.clone(),
            nick: "bob".into(),
            name: Some("Live Quick Chat".into()),
            members_only: false,
            persistent: false,
            is_public: Some(false),
            allow_invites: true,
        })
        .await
        .expect("Bob CreateRoom for Quick Chat must succeed on Prosody");
    assert_eq!(qc_created["created"], true);
    bob_rt
        .dispatch(CoreCommand::InviteToRoom {
            account_jid: BOB_JID.into(),
            room_jid: qc_room.clone(),
            invitee_jid: ALICE_JID.into(),
            reason: Some("Join quick chat: Live Quick Chat".into()),
            password: None,
            is_quick_chat: true,
        })
        .await
        .expect("Bob mediated Quick Chat invite must succeed on Prosody");

    let mut alice_got_qc_invite = false;
    for _ in 0..20 {
        pump_once_short(&mut alice_rt, ALICE_JID, Duration::from_millis(200)).await;
        while let Ok(ev) = alice_ev_rx.try_recv() {
            if let CoreEvent::MucInvitationReceived { invitation, .. } = ev {
                if invitation.room_jid == qc_room {
                    assert!(
                        invitation.is_quick_chat,
                        "live Prosody Quick Chat invite must set is_quick_chat=true"
                    );
                    alice_got_qc_invite = true;
                }
            }
        }
        if alice_got_qc_invite {
            break;
        }
    }
    assert!(
        alice_got_qc_invite,
        "Alice must receive MucInvitationReceived for {qc_room} on live Prosody"
    );
    assert!(
        alice_rt
            .account(ALICE_JID)
            .unwrap()
            .store()
            .get_conversation(&qc_room)
            .await
            .unwrap()
            .is_none(),
        "Prosody mediated Quick Chat invite fallback <body> MUST NOT leak into a 1:1 conversation!"
    );

    // Alice joins the Quick Chat and sends a message; Bob must receive it in the room!
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: ALICE_JID.into(),
            room_jid: qc_room.clone(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .expect("Alice JoinMuc for Quick Chat must succeed on Prosody");
    pump_pair_for(
        &mut alice_rt,
        ALICE_JID,
        &mut bob_rt,
        BOB_JID,
        Duration::from_millis(600),
    )
    .await;
    let qc_body = format!("quickchat-live-ok-{}", chrono::Utc::now().timestamp_millis());
    alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: ALICE_JID.into(),
            to: qc_room.clone(),
            body: qc_body.clone(),
            is_groupchat: true,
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
        })
        .await
        .expect("Alice must be able to send groupchat message in Quick Chat on Prosody");
    let mut bob_got_qc_msg = false;
    for _ in 0..20 {
        pump_once_short(&mut bob_rt, BOB_JID, Duration::from_millis(200)).await;
        let msgs = bob_rt
            .account(BOB_JID)
            .unwrap()
            .store()
            .list_messages(&MessagePageQuery {
                conversation_jid: qc_room.clone(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 20,
            })
            .await
            .unwrap();
        if msgs.iter().any(|m| m.body == qc_body) {
            bob_got_qc_msg = true;
            break;
        }
    }
    assert!(
        bob_got_qc_msg,
        "Bob must receive Alice's Quick Chat message on live Prosody"
    );

    clean_disconnect(&mut alice_rt, ALICE_JID).await;
    clean_disconnect(&mut bob_rt, BOB_JID).await;
}

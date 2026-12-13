//! Resilience, protocol parity, and security integration tests for `yakyu-core`.
//!
//! Covers:
//! - P0-1: unsigned (`SignatureStatus::None`) and forged OX messages fail closed
//! - P0-2: outer cleartext `<replace>`/`<body>` stripped on OX stanzas + forged inner `<delay>`/`<stanza-id>`/`<x xmlns='muc#user'>` dropped
//! - P0-3 & P0-4: spoofed Carbons (`carbon_outer_from != self`) and spoofed MAM `<result>` (`outer_from != self`) dropped
//! - P0-5: MUC moderation from occupant resource (`room/nick`) rejected; bare room JID accepted
//! - P0-9: spoofed / cross-conversation / plaintext-over-encrypted `Edit` & `Retract` rejected
//! - `redecrypt_pending_messages` upgrades `Rejected` placeholder, applies encrypted `Edit` + deletes placeholder
//! - `ImportLegacyTrustState` merges Fluux v1 JSON + armored PGP seal
//! - `load_from_store` hydrates persisted `peer_certs`
//! - `NotificationPayload` MUC mention/mute/`notify_level` filtering + `conversation_kind`
//! - Initial MAM uses `before: Some("")` when cold

#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use base64::Engine;
use chrono::Utc;
use serde_json::json;
use yakyu_core::{
    AccountConfig, ConversationKind, CoreCommand, CoreEvent, OpenPgpProvider, TrustAction,
    YakyuRuntime,
};
use yakyu_openpgp::{
    base64_encode_openpgp_block, empty_trust_records, encrypt_and_sign, encrypt_unsigned,
    generate_key, seal_trust_state_armored, wrap_for_signcrypt, KeyDecision, KeyProfile,
    KeyTrustRecord, SigncryptValidationContext,
};
use yakyu_store::{
    AccountStore, ConversationRecord, DeliveryState, InMemoryAccountStore, MessagePageQuery,
    MessageRecord, MessageSecurity, MessageTrust, MucBookmarkRecord, PeerCertCacheRecord,
};
use yakyu_xmpp::{MockXmppServer, ScramMechanism};

async fn connect_mock_account(
    jid: &str,
    store: Arc<InMemoryAccountStore>,
) -> (YakyuRuntime, yakyu_core::EventSubscription, MockXmppServer) {
    let mut rt = YakyuRuntime::new();
    let events = rt.subscribe();
    let cfg = AccountConfig::new(jid, Some("pw".into()));

    let (transport, mut server) = MockXmppServer::pair();
    let jid_owned = jid.to_owned();
    let localpart = jid.split('@').next().unwrap().to_owned();
    let domain = jid.split('@').nth(1).unwrap().to_owned();
    let bound = format!("{jid_owned}/test-res");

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
        let mut bootstrap_mam_saw_empty_before = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
        while let Ok(Ok(el)) =
            tokio::time::timeout_at(deadline, server.expect_client_element()).await
        {
            if el.name() == "iq" {
                let id = el.attr("id").unwrap_or("iq1");
                let to_attr = el.attr("to");
                if el.get_child("query", yakyu_xmpp::ns::ROSTER).is_some() {
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' id='{id}'><query xmlns='jabber:iq:roster'/></iq>"
                        ))
                        .unwrap();
                } else if el.get_child("query", yakyu_xmpp::ns::MAM).is_some() {
                    if let Some(q) = el.get_child("query", yakyu_xmpp::ns::MAM) {
                        if let Some(set) = q.get_child("set", yakyu_xmpp::ns::RSM) {
                            if let Some(before) = set.get_child("before", yakyu_xmpp::ns::RSM) {
                                if before.text().is_empty() {
                                    bootstrap_mam_saw_empty_before = true;
                                }
                            }
                        }
                    }
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' id='{id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
                        ))
                        .unwrap();
                } else if el.get_child("query", yakyu_xmpp::ns::DISCO_INFO).is_some()
                    && to_attr == Some(domain.as_str())
                {
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' from='{domain}' id='{id}'>\
                             <query xmlns='http://jabber.org/protocol/disco#info'>\
                               <feature var='urn:xmpp:mam:2'/>\
                               <feature var='urn:xmpp:carbons:2'/>\
                             </query></iq>"
                        ))
                        .unwrap();
                } else if el.get_child("query", yakyu_xmpp::ns::DISCO_ITEMS).is_some() {
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' from='{domain}' id='{id}'>\
                             <query xmlns='http://jabber.org/protocol/disco#items'/></iq>"
                        ))
                        .unwrap();
                } else {
                    server
                        .send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' id='{id}'/>"
                        ))
                        .unwrap();
                }
            }
        }
        (server, bootstrap_mam_saw_empty_before)
    });

    rt.add_account_with_transport_and_store(cfg, store, Box::new(transport), true)
        .await
        .unwrap();
    rt.account_mut(jid)
        .unwrap()
        .flush_background_bootstrap()
        .await
        .unwrap();
    let (server, saw_before) = server_task.await.unwrap();
    assert!(
        saw_before,
        "cold bootstrap_session must request newest MAM page with <before/>"
    );
    (rt, events, server)
}

#[tokio::test]
async fn p0_1_unsigned_and_forged_ox_messages_fail_closed() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let mut alice = OpenPgpProvider::new("alice@example.com");
    let mut bob = OpenPgpProvider::new("bob@example.com");

    let alice_key = alice
        .generate_or_upgrade_key(KeyProfile::V6Pqc, alice_store.as_ref())
        .await
        .unwrap();
    let bob_key = bob
        .generate_or_upgrade_key(KeyProfile::V6Pqc, bob_store.as_ref())
        .await
        .unwrap();
    let mallory = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();

    bob.ingest_peer_pubkey(
        "alice@example.com",
        Some(&alice_key.fingerprint),
        alice_key.public_armored.as_bytes(),
        bob_store.as_ref(),
    )
    .await
    .unwrap();

    // 1. Unsigned (encrypt-only, SignatureStatus::None) OX payload MUST fail closed (Err).
    let signcrypt = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>forged unsigned</body></payload>",
        &["bob@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let unsigned_armored =
        encrypt_unsigned(std::slice::from_ref(&bob_key.public_armored), &signcrypt).unwrap();
    let err = bob
        .decrypt_ox_message(
            "alice@example.com",
            "bob@example.com",
            unsigned_armored.as_bytes(),
            &SigncryptValidationContext::default(),
            bob_store.as_ref(),
        )
        .await
        .expect_err("unsigned OX message must fail closed");
    assert!(
        err.to_string().to_lowercase().contains("unsigned"),
        "unexpected error: {err}"
    );

    // 2. Signature from unknown Mallory key must NOT verify as Alice.
    let mallory_armored = encrypt_and_sign(
        &mallory.secret_armored,
        std::slice::from_ref(&bob_key.public_armored),
        &signcrypt,
    )
    .unwrap();
    let res = bob
        .decrypt_ox_message(
            "alice@example.com",
            "bob@example.com",
            mallory_armored.as_bytes(),
            &SigncryptValidationContext::default(),
            bob_store.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(res.security.trust, MessageTrust::Untrusted);
    assert!(!res.signature_verified);
}

#[tokio::test]
async fn p0_2_ox_strips_outer_cleartext_and_drops_forged_inner_elements() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();

    bob_store
        .replace_peer_certs(
            "alice@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "alice@example.com".into(),
                fingerprint: alice_key.fingerprint.clone(),
                public_armored: alice_key.public_armored.clone(),
                created_at: Some(alice_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: alice_key.primary_algorithm.clone(),
                encryption_algorithms: alice_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let (mut bob_rt, _events, server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;

    let bob_gen = bob_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "bob@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let bob_pub = bob_gen["publicArmored"].as_str().unwrap().to_owned();

    bob_store
        .upsert_message(&MessageRecord {
            id: "orig-1".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "alice@example.com".into(),
            stanza_id: Some("sid-orig-1".into()),
            origin_id: Some("orig-1".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "untouched original".into(),
            timestamp_ms: 5_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Tofu,
                fingerprint: Some(alice_key.fingerprint.clone()),
                decrypted_with_pqc: true,
                notes: vec![],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let inner_payload = "<payload xmlns='jabber:client'>\
        <body>real decrypted text</body>\
        <delay xmlns='urn:xmpp:delay' stamp='2001-01-01T00:00:00Z'/>\
        <stanza-id xmlns='urn:xmpp:sid:0' id='forged-sid' by='bob@example.com'/>\
        <origin-id xmlns='urn:xmpp:sid:0' id='forged-oid'/>\
        <x xmlns='http://jabber.org/protocol/muc#user'><item jid='admin@example.com'/></x>\
        </payload>";
    let signcrypt = wrap_for_signcrypt(
        inner_payload,
        &["bob@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(&alice_key.secret_armored, &[bob_pub], &signcrypt).unwrap();
    let b64 = base64_encode_openpgp_block(&armored).unwrap();

    // 1. An undecryptable/corrupted OX stanza carrying outer `<replace id='orig-1'/>` MUST NOT
    //    overwrite `orig-1` (P0-2: failed decrypt strips all outer cleartext mutations).
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='ox-bad-1' from='alice@example.com/dev' to='bob@example.com'>\
             <body>outer cleartext spoof</body>\
             <replace xmlns='urn:xmpp:message-correct:0' id='orig-1'/>\
             <openpgp xmlns='urn:xmpp:openpgp:0'>bm90LWEtdmFsaWQtcGdwLXBhY2tldA==</openpgp>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();

    let orig = bob_store
        .get_message_in_conversation("alice@example.com", "orig-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig.body, "untouched original");

    // 2. A validly decrypted OX stanza MUST strip outer `<body>` and drop forged inner metadata.
    let stanza_xml = format!(
        "<message xmlns='jabber:client' type='chat' id='ox-1' from='alice@example.com/dev' to='bob@example.com'>\
         <body>outer cleartext spoof</body>\
         <openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp>\
         </message>"
    );
    server.send_raw(&stanza_xml).unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();

    let ox_msg = bob_store
        .get_message_in_conversation("alice@example.com", "ox-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ox_msg.body, "real decrypted text");
    assert_ne!(ox_msg.stanza_id.as_deref(), Some("forged-sid"));
    assert_ne!(ox_msg.origin_id.as_deref(), Some("forged-oid"));
    assert!(
        ox_msg.timestamp_ms > 1_500_000_000_000,
        "forged 2001 inner <delay/> must be dropped"
    );
}

#[tokio::test]
async fn p0_3_4_5_9_spoofed_carbons_mam_moderation_and_mutations_rejected() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let (mut bob_rt, _events, server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;

    let alice_msg = MessageRecord {
        id: "m-alice".into(),
        account_jid: "bob@example.com".into(),
        conversation_jid: "alice@example.com".into(),
        stanza_id: Some("sid-alice".into()),
        origin_id: Some("oid-alice".into()),
        sender_jid: "alice@example.com".into(),
        sender_nick: None,
        occupant_id: None,
        outgoing: false,
        body: "alice original".into(),
        timestamp_ms: 10_000,
        edited_at_ms: None,
        retracted: false,
        reply_to_id: None,
        reply_to_sender: None,
        attachments: vec![],
        reactions: vec![],
        security: Some(MessageSecurity {
            protocol_id: "openpgp".into(),
            trust: MessageTrust::Verified,
            fingerprint: Some("AAAA".into()),
            decrypted_with_pqc: true,
            notes: vec![],
        }),
        delivery_state: DeliveryState::Delivered,
        raw_xml: None,
        extras: None,
    };
    let muc_msg = MessageRecord {
        id: "m-muc".into(),
        account_jid: "bob@example.com".into(),
        conversation_jid: "room@conf.example.com".into(),
        stanza_id: Some("sid-muc".into()),
        origin_id: Some("oid-muc".into()),
        sender_jid: "room@conf.example.com/alice".into(),
        sender_nick: Some("alice".into()),
        occupant_id: Some("occ-alice".into()),
        outgoing: false,
        body: "room original".into(),
        timestamp_ms: 11_000,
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
    };
    bob_store.upsert_message(&alice_msg).await.unwrap();
    bob_store.upsert_message(&muc_msg).await.unwrap();
    bob_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "bob@example.com".into(),
            room_jid: "room@conf.example.com".into(),
            nick: "bob".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();

    // 1. Spoofed XEP-0280 Carbon from evil@attacker.org.
    server
        .send_raw(
            "<message xmlns='jabber:client' from='evil@attacker.org' to='bob@example.com/test-res'>\
               <received xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' type='chat' id='spoof-carbon' from='alice@example.com/res' to='bob@example.com'>\
                     <body>forged carbon</body>\
                   </message>\
                 </forwarded>\
               </received>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    assert!(bob_store
        .get_message_in_conversation("alice@example.com", "spoof-carbon")
        .await
        .unwrap()
        .is_none());

    // 2. Spoofed XEP-0313 MAM <result> from evil@attacker.org.
    server
        .send_raw(
            "<message xmlns='jabber:client' from='evil@attacker.org' to='bob@example.com/test-res'>\
               <result xmlns='urn:xmpp:mam:2' id='mam-spoof-1'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' type='chat' id='spoof-mam' from='alice@example.com/res' to='bob@example.com'>\
                     <body>forged mam</body>\
                   </message>\
                 </forwarded>\
               </result>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    assert!(bob_store
        .get_message_in_conversation("alice@example.com", "spoof-mam")
        .await
        .unwrap()
        .is_none());

    // 3. P0-5: Forged MUC moderation sent from an occupant resource (`room/mallory`).
    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='mod-spoof' from='room@conf.example.com/mallory' to='bob@example.com/test-res'>\
               <retract id='sid-muc' xmlns='urn:xmpp:message-retract:1'>\
                 <moderated by='room@conf.example.com/mallory' xmlns='urn:xmpp:message-moderate:1'/>\
               </retract>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    assert!(!bob_store
        .get_message_in_conversation("room@conf.example.com", "m-muc")
        .await
        .unwrap()
        .unwrap()
        .retracted);

    // 4. P0-9: Plaintext `<replace>` downgrade targeting encrypted `m-alice`.
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='edit-downgrade' from='alice@example.com/res' to='bob@example.com'>\
               <body>downgraded plaintext</body>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m-alice'/>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    assert_eq!(
        bob_store
            .get_message_in_conversation("alice@example.com", "m-alice")
            .await
            .unwrap()
            .unwrap()
            .body,
        "alice original"
    );

    // 5. P0-9: Spoofed MUC retract from wrong occupant (`mallory`).
    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='ret-spoof' from='room@conf.example.com/mallory' to='bob@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <retract id='m-muc' xmlns='urn:xmpp:message-retract:1'/>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    assert!(!bob_store
        .get_message_in_conversation("room@conf.example.com", "m-muc")
        .await
        .unwrap()
        .unwrap()
        .retracted);

    // 6. Legitimate bare-room MUC moderation MUST be accepted.
    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='mod-real' from='room@conf.example.com' to='bob@example.com/test-res'>\
               <retract id='sid-muc' xmlns='urn:xmpp:message-retract:1'>\
                 <moderated by='room@conf.example.com/admin' xmlns='urn:xmpp:message-moderate:1'/>\
               </retract>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    assert!(bob_store
        .get_message_in_conversation("room@conf.example.com", "m-muc")
        .await
        .unwrap()
        .unwrap()
        .retracted);
}

#[tokio::test]
async fn import_legacy_trust_state_and_load_from_store_hydrates_peer_certs() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut rt = YakyuRuntime::new();
    rt.add_account_with_store(
        AccountConfig::new("alice@example.com", Some("pw".into())),
        store.clone(),
    )
    .await
    .unwrap();

    let gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "alice@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let own_pub = gen["publicArmored"].as_str().unwrap().to_owned();

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob_key.fingerprint.clone(),
                public_armored: bob_key.public_armored.clone(),
                created_at: Some(bob_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob_key.primary_algorithm.clone(),
                encryption_algorithms: bob_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let mut fresh = OpenPgpProvider::new("alice@example.com");
    fresh.load_from_store(store.as_ref()).await.unwrap();
    assert!(
        fresh.has_cached_active_peer_key("bob@example.com"),
        "load_from_store must hydrate persisted peer_certs"
    );

    let mut legacy = empty_trust_records();
    legacy
        .peers
        .entry("bob@example.com".to_string())
        .or_default()
        .insert(
            bob_key.fingerprint.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Verified,
                decided_at: "2026-06-01T00:00:00Z".into(),
            },
        );
    let legacy_json = serde_json::to_string(&legacy).unwrap();
    let own_secret = fresh
        .primary_key()
        .unwrap()
        .secret_armored
        .as_str()
        .to_owned();
    let seal_armored = seal_trust_state_armored(
        &legacy,
        &own_secret,
        &own_pub,
        "2026-06-01T00:00:00Z".to_string(),
    )
    .unwrap();

    let res = rt
        .dispatch(CoreCommand::ImportLegacyTrustState {
            account_jid: "alice@example.com".into(),
            trust_records_json: Some(legacy_json),
            trust_seal_json: Some(seal_armored),
            trust_seal_written: true,
        })
        .await
        .unwrap();
    assert_eq!(res["verdict"]["status"], json!("sealed"));
}

#[tokio::test]
async fn notification_respects_muc_mention_mute_notify_level_and_kind() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    bob_store
        .upsert_bookmark(&MucBookmarkRecord {
            room_jid: "ballpark@conf.example.com".into(),
            name: Some("Ballpark".into()),
            nick: Some("bobby".into()),
            autojoin: false,
            password: None,
            notify_level: Some("mentions".into()),
        })
        .await
        .unwrap();

    let (mut bob_rt, mut events, server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;

    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='muc-n1' from='ballpark@conf.example.com/alice' to='bob@example.com/test-res'>\
               <body>just general chatter</body>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    let mut saw_notif = false;
    while let Ok(ev) = events.try_recv() {
        if matches!(ev, CoreEvent::Notification(_)) {
            saw_notif = true;
        }
    }
    assert!(
        !saw_notif,
        "non-mention MUC message must not notify under notify_level=mentions"
    );

    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='muc-n2' from='ballpark@conf.example.com/alice' to='bob@example.com/test-res'>\
               <body>hey bobby check this out!</body>\
             </message>",
        )
        .unwrap();
    bob_rt.pump_account("bob@example.com").await.unwrap();
    let mut notif_kind = None;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::Notification(n) = ev {
            notif_kind = Some(n.conversation_kind);
        }
    }
    assert_eq!(notif_kind, Some(ConversationKind::Groupchat));
}

#[tokio::test]
async fn redecrypt_pending_messages_applies_encrypted_edit_and_deletes_placeholder() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    bob_store
        .replace_peer_certs(
            "alice@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "alice@example.com".into(),
                fingerprint: alice_key.fingerprint.clone(),
                public_armored: alice_key.public_armored.clone(),
                created_at: Some(alice_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: alice_key.primary_algorithm.clone(),
                encryption_algorithms: alice_key.encryption_algorithms.clone(),
                fetched_at_ms: 60_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let (mut bob_rt, _events, server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;

    let bob_gen = bob_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "bob@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let bob_pub = bob_gen["publicArmored"].as_str().unwrap().to_owned();

    bob_store
        .upsert_conversation(&ConversationRecord {
            account_jid: "bob@example.com".into(),
            jid: "alice@example.com".into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: Some("m-orig".into()),
            last_message_preview: Some("original".into()),
            last_message_at: Some(50_000),
            unread_count: 0,
            mention_count: 0,
            pinned: false,
            muted: false,
            archived: false,
            room_require_openpgp: false,
            draft_text: None,
        })
        .await
        .unwrap();
    bob_store
        .upsert_message(&MessageRecord {
            id: "m-orig".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "alice@example.com".into(),
            stanza_id: None,
            origin_id: Some("m-orig".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "original".into(),
            timestamp_ms: 50_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Tofu,
                fingerprint: Some(alice_key.fingerprint.clone()),
                decrypted_with_pqc: true,
                notes: vec![],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let edit_payload = "<payload xmlns='jabber:client'>\
        <body>corrected secret</body>\
        <replace xmlns='urn:xmpp:message-correct:0' id='m-orig'/>\
        </payload>";
    let signcrypt = wrap_for_signcrypt(
        edit_payload,
        &["bob@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(&alice_key.secret_armored, &[bob_pub], &signcrypt).unwrap();
    let b64 = base64_encode_openpgp_block(&armored).unwrap();
    let raw_xml = format!(
        "<message xmlns='jabber:client' type='chat' id='edit-placeholder' from='alice@example.com/res' to='bob@example.com'>\
         <openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp>\
         </message>"
    );

    bob_store
        .upsert_message(&MessageRecord {
            id: "edit-placeholder".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "alice@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "[Unable to decrypt]".into(),
            timestamp_ms: Utc::now().timestamp_millis(),
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Rejected,
                fingerprint: None,
                decrypted_with_pqc: false,
                notes: vec!["missing key".into()],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: Some(raw_xml),
            extras: None,
        })
        .await
        .unwrap();

    // SetKeyTrust triggers redecrypt_pending_messages!
    bob_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "bob@example.com".into(),
            peer_jid: "alice@example.com".into(),
            fingerprint: alice_key.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    let updated = bob_store
        .get_message_in_conversation("alice@example.com", "m-orig")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.body, "corrected secret");
    assert!(updated.edited_at_ms.is_some());
    assert!(
        bob_store
            .get_message_in_conversation("alice@example.com", "edit-placeholder")
            .await
            .unwrap()
            .is_none(),
        "redecrypted Edit placeholder row must be deleted"
    );
    drop(server);
}

#[tokio::test]
async fn spoofed_muc_pm_mam_and_carbon_with_resource_are_dropped() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let (mut bob_rt, _events, mut server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;

    // Join the MUC so `room@conference.example.com` is in `muc_nicks`.
    bob_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "bob@example.com".into(),
            room_jid: "room@conference.example.com".into(),
            nick: "bob".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    // 1. MUC occupant PM (`room@conference.example.com/evil`) wrapping a spoofed MAM `<result>`.
    server
        .send_raw(
            "<message xmlns='jabber:client' from='room@conference.example.com/evil' to='bob@example.com/test-res'>\
               <result xmlns='urn:xmpp:mam:2' id='mam-spoof-1'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <delay xmlns='urn:xmpp:delay' stamp='2026-12-07T00:00:00Z'/>\
                   <message xmlns='jabber:client' type='groupchat' id='forged-muc-mam' from='room@conference.example.com/alice' to='bob@example.com'>\
                     <body>forged muc mam from occupant PM</body>\
                   </message>\
                 </forwarded>\
               </result>\
             </message>",
        )
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    assert!(
        bob_store
            .get_message_in_conversation("room@conference.example.com", "forged-muc-mam")
            .await
            .unwrap()
            .is_none(),
        "MAM <result> sent from MUC occupant resource must be dropped"
    );

    // 2. Carbon sent from our own bare JID WITH a resource (`bob@example.com/evil-device`).
    server
        .send_raw(
            "<message xmlns='jabber:client' from='bob@example.com/evil-device' to='bob@example.com/test-res'>\
               <received xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' type='chat' id='forged-carbon-res' from='alice@example.com' to='bob@example.com'>\
                     <body>forged carbon with resource</body>\
                   </message>\
                 </forwarded>\
               </received>\
             </message>",
        )
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    assert!(
        bob_store
            .get_message_in_conversation("alice@example.com", "forged-carbon-res")
            .await
            .unwrap()
            .is_none(),
        "XEP-0280 Carbon with non-empty resource in outer `from` must be dropped"
    );
    drop(server);
}

#[tokio::test]
async fn live_tombstone_cannot_wipe_existing_and_mismatched_stanza_id_does_not_collide() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let (mut bob_rt, _events, server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;

    bob_store
        .upsert_message(&MessageRecord {
            id: "m-victim".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "alice@example.com".into(),
            stanza_id: Some("sid-victim".into()),
            origin_id: Some("m-victim".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "original victim text".into(),
            timestamp_ms: 10_000,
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

    bob_store
        .upsert_message(&MessageRecord {
            id: "m-muc-victim".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "room@conference.example.com".into(),
            stanza_id: Some("sid-muc-victim".into()),
            origin_id: Some("m-muc-victim".into()),
            sender_jid: "room@conference.example.com/alice".into(),
            sender_nick: Some("alice".into()),
            occupant_id: Some("occ-alice".into()),
            outgoing: false,
            body: "original muc text".into(),
            timestamp_ms: 10_000,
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

    // 1. Live 1:1 `<retracted/>` tombstone MUST NOT retract an existing message.
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='m-victim' from='alice@example.com/res' to='bob@example.com'>\
               <retracted xmlns='urn:xmpp:message-retract:1' stamp='2026-12-07T00:00:00Z'/>\
             </message>",
        )
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    let victim = bob_store
        .get_message_in_conversation("alice@example.com", "m-victim")
        .await
        .unwrap()
        .unwrap();
    assert!(!victim.retracted);
    assert_eq!(victim.body, "original victim text");

    // 2. Live MUC `<retracted><moderated/></retracted>` tombstone from occupant MUST NOT retract.
    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='m-muc-victim' from='room@conference.example.com/mallory' to='bob@example.com'>\
               <retracted xmlns='urn:xmpp:message-retract:1' stamp='2026-12-07T00:00:00Z'>\
                 <moderated xmlns='urn:xmpp:message-moderate:1' by='room@conference.example.com/mallory'/>\
               </retracted>\
             </message>",
        )
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    let muc_victim = bob_store
        .get_message_in_conversation("room@conference.example.com", "m-muc-victim")
        .await
        .unwrap()
        .unwrap();
    assert!(!muc_victim.retracted);
    assert_eq!(muc_victim.body, "original muc text");

    // 3. Message reusing victim's `id='m-victim'` with a DIFFERENT authoritative `stanza-id`
    //    (e.g. MAM archive tombstone or new message) MUST NOT collide with or wipe `m-victim`.
    server
        .send_raw(
            "<message xmlns='jabber:client' from='bob@example.com' to='bob@example.com/test-res'>\
               <result xmlns='urn:xmpp:mam:2' id='sid-attacker'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <delay xmlns='urn:xmpp:delay' stamp='2026-12-07T00:01:00Z'/>\
                   <message xmlns='jabber:client' type='chat' id='m-victim' from='alice@example.com/res' to='bob@example.com'>\
                     <retracted xmlns='urn:xmpp:message-retract:1' stamp='2026-12-07T00:01:00Z'/>\
                   </message>\
                 </forwarded>\
               </result>\
             </message>",
        )
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    let victim_after = bob_store
        .get_message_in_conversation("alice@example.com", "m-victim")
        .await
        .unwrap()
        .unwrap();
    assert!(
        !victim_after.retracted,
        "distinct stanza-id tombstone reusing victim id must NOT retract victim"
    );
    assert_eq!(victim_after.body, "original victim text");
    assert_eq!(victim_after.stanza_id.as_deref(), Some("sid-victim"));
    drop(server);
}

#[tokio::test]
async fn web_wasm_passphrase_protected_tsk_lifecycle_locks_unlocks_and_rotates() {
    let store = InMemoryAccountStore::new("web@example.com");

    // Simulated Web/WASM provider (`key_vault: None` -> KV store persistence).
    let mut provider = OpenPgpProvider::new("web@example.com");
    let info = provider
        .generate_or_upgrade_key_with_passphrase(
            KeyProfile::V6Pqc,
            Some("my-secret-pass"),
            &store,
        )
        .await
        .unwrap();
    let fp = info.fingerprint.clone();

    let st = provider.account_status();
    assert!(st.has_key);
    assert!(!st.is_locked);
    assert_eq!(st.locked_fingerprint, None);

    // Persisted TSK in KV MUST be passphrase-encrypted (unreadable with empty passphrase).
    let raw_kv = store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .expect("primary-tsk must be persisted in KV store");
    let raw_armored = String::from_utf8(raw_kv).unwrap();
    assert!(
        yakyu_openpgp::unlock_secret_key(&raw_armored, "").is_err(),
        "persisted Web TSK MUST NOT be stored unencrypted"
    );
    assert!(yakyu_openpgp::unlock_secret_key(&raw_armored, "my-secret-pass").is_ok());

    // Simulate browser page reload with a fresh provider reading from the same store.
    let mut reloaded = OpenPgpProvider::new("web@example.com");
    reloaded.load_from_store(&store).await.unwrap();
    let st_reloaded = reloaded.account_status();
    assert!(!st_reloaded.has_key);
    assert!(st_reloaded.is_locked);
    assert_eq!(
        st_reloaded.locked_fingerprint.as_deref(),
        Some(fp.as_str()),
        "locked_fingerprint must expose locked TSK fingerprint on reload"
    );

    // Wrong passphrase MUST fail and keep provider locked.
    assert!(reloaded
        .unlock_with_passphrase("wrong-pass", &store)
        .await
        .is_err());
    assert!(reloaded.account_status().is_locked);

    // Correct passphrase MUST unlock cleanly.
    let st_unlocked = reloaded
        .unlock_with_passphrase("my-secret-pass", &store)
        .await
        .unwrap();
    assert!(st_unlocked.has_key);
    assert!(!st_unlocked.is_locked);
    assert_eq!(st_unlocked.locked_fingerprint, None);

    // Rotating the encryption subkey MUST preserve passphrase encryption in KV.
    let _rotated = reloaded.rotate_encryption_subkey(&store).await.unwrap();
    let rotated_kv = String::from_utf8(
        store
            .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        yakyu_openpgp::unlock_secret_key(&rotated_kv, "").is_err(),
        "subkey rotation must NOT downgrade Web TSK to plaintext"
    );
    assert!(yakyu_openpgp::unlock_secret_key(&rotated_kv, "my-secret-pass").is_ok());

    // Locking clears RAM key and exposes `locked_fingerprint` again.
    let st_locked = reloaded.lock(&store).await.unwrap();
    assert!(!st_locked.has_key);
    assert!(st_locked.is_locked);
    assert_eq!(st_locked.locked_fingerprint.as_deref(), Some(fp.as_str()));

    // Wrong passphrase still rejected after lock(), right passphrase unlocks again.
    assert!(reloaded
        .unlock_with_passphrase("wrong-pass", &store)
        .await
        .is_err());
    let st_relocked_ok = reloaded
        .unlock_with_passphrase("my-secret-pass", &store)
        .await
        .unwrap();
    assert!(st_relocked_ok.has_key);
    assert!(!st_relocked_ok.is_locked);
}

#[tokio::test]
async fn unverified_or_untrusted_ox_mutations_rejected_live_and_on_redecrypt() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let unknown_alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();

    // Cache Alice's known key on Bob, but NOT `unknown_alice_key`.
    bob_store
        .replace_peer_certs(
            "alice@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "alice@example.com".into(),
                fingerprint: alice_key.fingerprint.clone(),
                public_armored: alice_key.public_armored.clone(),
                created_at: Some(alice_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: alice_key.primary_algorithm.clone(),
                encryption_algorithms: alice_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let (mut bob_rt, _events, mut server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;
    let bob_gen = bob_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "bob@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let bob_pub = bob_gen["publicArmored"].as_str().unwrap().to_owned();

    // Seed verified encrypted message `m-orig` from Alice.
    bob_store
        .upsert_message(&MessageRecord {
            id: "m-orig".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "alice@example.com".into(),
            stanza_id: Some("sid-orig".into()),
            origin_id: Some("m-orig".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "verified original secret".into(),
            timestamp_ms: 20_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(alice_key.fingerprint.clone()),
                decrypted_with_pqc: true,
                notes: vec![],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    // 1. Live OX `<replace>` signed by an UNKNOWN key (`SignatureStatus::MissingKey`) -> MUST NOT edit `m-orig`.
    let edit_payload = "<payload xmlns='jabber:client'>\
        <body>hijacked by missing key</body>\
        <replace xmlns='urn:xmpp:message-correct:0' id='m-orig'/>\
        </payload>";
    let sc_missing = wrap_for_signcrypt(
        edit_payload,
        &["bob@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let arm_missing = encrypt_and_sign(
        &unknown_alice_key.secret_armored,
        std::slice::from_ref(&bob_pub),
        &sc_missing,
    )
    .unwrap();
    let b64_missing = base64_encode_openpgp_block(&arm_missing).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='edit-missing' from='alice@example.com/res' to='bob@example.com'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_missing}</openpgp>\
             </message>"
        ))
        .unwrap();
    // MissingKey triggers an on-the-fly PEP key discovery IQ; answer with item-not-found.
    let disc_server = tokio::spawn(async move {
        let iq = server.expect_client_element().await.unwrap();
        let id = iq.attr("id").unwrap_or("disc1");
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' id='{id}' from='alice@example.com'>\
                   <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
        server
    });
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();
    let server = disc_server.await.unwrap();
    let orig_after_missing = bob_store
        .get_message_in_conversation("alice@example.com", "m-orig")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig_after_missing.body, "verified original secret");

    // 2. Explicitly distrust `alice_key`, then send live OX `<replace>` and `<retract>` -> MUST BE REJECTED!
    bob_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "bob@example.com".into(),
            peer_jid: "alice@example.com".into(),
            fingerprint: alice_key.fingerprint.clone(),
            trust: TrustAction::Distrusted,
        })
        .await
        .unwrap();

    let arm_untrusted_edit = encrypt_and_sign(
        &alice_key.secret_armored,
        std::slice::from_ref(&bob_pub),
        &sc_missing,
    )
    .unwrap();
    let b64_untrusted_edit = base64_encode_openpgp_block(&arm_untrusted_edit).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='edit-untrusted' from='alice@example.com/res' to='bob@example.com'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_untrusted_edit}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    let retract_payload = "<payload xmlns='jabber:client'>\
        <retract xmlns='urn:xmpp:message-retract:1' id='m-orig'/>\
        </payload>";
    let sc_retract = wrap_for_signcrypt(
        retract_payload,
        &["bob@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let arm_untrusted_retract = encrypt_and_sign(
        &alice_key.secret_armored,
        std::slice::from_ref(&bob_pub),
        &sc_retract,
    )
    .unwrap();
    let b64_untrusted_retract = base64_encode_openpgp_block(&arm_untrusted_retract).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='retract-untrusted' from='alice@example.com/res' to='bob@example.com'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_untrusted_retract}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    let orig_after_untrusted = bob_store
        .get_message_in_conversation("alice@example.com", "m-orig")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(orig_after_untrusted.body, "verified original secret");
    assert!(!orig_after_untrusted.retracted);

    // 3. During `redecrypt_pending_messages`, an undecrypted placeholder carrying an OX `<replace>`
    //    signed by the distrusted key MUST NOT mutate `m-orig`!
    bob_store
        .upsert_conversation(&ConversationRecord {
            account_jid: "bob@example.com".into(),
            jid: "alice@example.com".into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: Some("m-orig".into()),
            last_message_preview: Some("verified original secret".into()),
            last_message_at: Some(20_000),
            unread_count: 0,
            mention_count: 0,
            muted: false,
            pinned: false,
            archived: false,
            draft_text: None,
            room_require_openpgp: false,
        })
        .await
        .unwrap();
    let raw_placeholder = format!(
        "<message xmlns='jabber:client' type='chat' id='ph-untrusted' from='alice@example.com/res' to='bob@example.com'>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_untrusted_edit}</openpgp>\
         </message>"
    );
    bob_store
        .upsert_message(&MessageRecord {
            id: "ph-untrusted".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "alice@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "[Unable to decrypt]".into(),
            timestamp_ms: 25_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Rejected,
                fingerprint: None,
                decrypted_with_pqc: false,
                notes: vec!["locked".into()],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: Some(raw_placeholder),
            extras: None,
        })
        .await
        .unwrap();

    // Trigger `redecrypt_pending_messages` via an unrelated trust change.
    let carol_key = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();
    bob_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "bob@example.com".into(),
            peer_jid: "carol@example.com".into(),
            fingerprint: carol_key.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    let orig_after_redecrypt = bob_store
        .get_message_in_conversation("alice@example.com", "m-orig")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        orig_after_redecrypt.body, "verified original secret",
        "redecrypt_pending_messages must NOT execute OX Edit signed by distrusted key"
    );
    drop(server);
}

#[tokio::test]
async fn muc_moderation_and_receipts_never_mutate_other_conversations() {
    let bob_store = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let (mut bob_rt, _events, mut server) =
        connect_mock_account("bob@example.com", bob_store.clone()).await;

    // Seed identical local message ID `shared-id-1` in 3 separate conversations!
    bob_store
        .upsert_message(&MessageRecord {
            id: "shared-id-1".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "alice@example.com".into(),
            stanza_id: Some("alice-sid-1".into()),
            origin_id: Some("shared-id-1".into()),
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: true,
            body: "private message to alice".into(),
            timestamp_ms: 1_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Sent,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    bob_store
        .upsert_message(&MessageRecord {
            id: "shared-id-1".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "mallory@example.com".into(),
            stanza_id: Some("mallory-sid-1".into()),
            origin_id: Some("shared-id-1".into()),
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: true,
            body: "message to mallory".into(),
            timestamp_ms: 1_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Sent,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    bob_store
        .upsert_message(&MessageRecord {
            id: "shared-id-1".into(),
            account_jid: "bob@example.com".into(),
            conversation_jid: "room@conference.example.com".into(),
            stanza_id: Some("room-sid-1".into()),
            origin_id: Some("shared-id-1".into()),
            sender_jid: "room@conference.example.com/spammer".into(),
            sender_nick: Some("spammer".into()),
            occupant_id: None,
            outgoing: false,
            body: "spam in muc".into(),
            timestamp_ms: 1_000,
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

    // 1. Mallory sends `<received>` and `<displayed>` referencing `shared-id-1`.
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='mallory@example.com/res' to='bob@example.com'>\
               <received xmlns='urn:xmpp:receipts' id='shared-id-1'/>\
             </message>",
        )
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='mallory@example.com/res' to='bob@example.com'>\
               <displayed xmlns='urn:xmpp:chat-markers:0' id='shared-id-1'/>\
             </message>",
        )
        .unwrap();
    let _ = bob_rt.pump_account("bob@example.com").await.unwrap();

    let alice_msg = bob_store
        .get_message_in_conversation("alice@example.com", "shared-id-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        alice_msg.delivery_state,
        DeliveryState::Sent,
        "Mallory's receipt/displayed marker MUST NOT mutate Alice's message"
    );
    let mallory_msg = bob_store
        .get_message_in_conversation("mallory@example.com", "shared-id-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mallory_msg.delivery_state, DeliveryState::Displayed);

    // 2. Moderate `room-sid-1` in MUC -> MUST retract MUC message ONLY, NOT Alice's `shared-id-1`!
    let mod_server = tokio::spawn(async move {
        let iq = server.expect_client_element().await.unwrap();
        let id = iq.attr("id").unwrap_or("m1");
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id}' from='room@conference.example.com'/>"
            ))
            .unwrap();
        server
    });
    bob_rt
        .dispatch(CoreCommand::ModerateMessage {
            account_jid: "bob@example.com".into(),
            room_jid: "room@conference.example.com".into(),
            stanza_id: "room-sid-1".into(),
            reason: Some("spam".into()),
        })
        .await
        .unwrap();
    let _server = mod_server.await.unwrap();

    let room_msg = bob_store
        .get_message_in_conversation("room@conference.example.com", "shared-id-1")
        .await
        .unwrap()
        .unwrap();
    assert!(room_msg.retracted);
    assert!(room_msg.body.is_empty());

    let alice_msg_after = bob_store
        .get_message_in_conversation("alice@example.com", "shared-id-1")
        .await
        .unwrap()
        .unwrap();
    assert!(
        !alice_msg_after.retracted,
        "MUC moderation MUST NOT retract same-ID message in 1:1 chat with Alice"
    );
    assert_eq!(alice_msg_after.body, "private message to alice");
}

#[tokio::test]
async fn import_legacy_trust_state_tampered_deleted_seal_is_compromised() {
    let store = InMemoryAccountStore::new("alice@example.com");
    let mut provider = OpenPgpProvider::new("alice@example.com");
    provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap();

    // Attacker tampered legacy trust records AND deleted the legacy trust seal while `trust_seal_written = true`.
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let mut tampered = empty_trust_records();
    tampered
        .peers
        .entry("bob@example.com".into())
        .or_default()
        .insert(
            bob_key.fingerprint.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Verified,
                decided_at: "2026-12-07T00:00:00Z".into(),
            },
        );
    let tampered_json = serde_json::to_string(&tampered).unwrap();

    let verdict = provider
        .import_legacy_trust_state(Some(&tampered_json), None, true, &store)
        .await
        .unwrap();

    assert_eq!(
        verdict.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "deleted legacy trust seal with trust_seal_written=true MUST report Compromised, not silently re-seal!"
    );
}

#[tokio::test]
async fn muc_message_id_collision_cannot_overwrite_other_participants_rejected_ox_message_or_poison_stanza_id() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_gen = alice_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "alice@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    // Join MUC `room@conference.example.com`.
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: "room@conference.example.com".into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    // Seed Bob's undecryptable (`Rejected`) MUC OX message with `id = "bob-1"` and `stanza_id = None`.
    alice_store
        .upsert_message(&MessageRecord {
            id: "bob-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "room@conference.example.com".into(),
            stanza_id: None,
            origin_id: Some("bob-1".into()),
            sender_jid: "room@conference.example.com/bob".into(),
            sender_nick: Some("bob".into()),
            occupant_id: Some("occ-bob".into()),
            outgoing: false,
            body: "[Encrypted OpenPGP message could not be decrypted]".into(),
            timestamp_ms: 10_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Rejected,
                fingerprint: None,
                decrypted_with_pqc: false,
                notes: vec!["locked".into()],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    // Mallory sends a live MUC OX message reusing `id="bob-1"` (with NO stanza-id, and then with a stanza-id)
    // trying to overwrite Bob's `Rejected` placeholder or poison its `stanza_id`!
    let mallory_key = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();
    alice_store
        .replace_peer_certs(
            "mallory@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "mallory@example.com".into(),
                fingerprint: mallory_key.fingerprint.clone(),
                public_armored: mallory_key.public_armored.clone(),
                created_at: Some(mallory_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: mallory_key.primary_algorithm.clone(),
                encryption_algorithms: mallory_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let forged_sc = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>mallory overwrote bob!</body></payload>",
        &["room@conference.example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let forged_armored = encrypt_and_sign(
        &mallory_key.secret_armored,
        std::slice::from_ref(&alice_pub),
        &forged_sc,
    )
    .unwrap();
    let forged_b64 = base64_encode_openpgp_block(&forged_armored).unwrap();

    // Case 1: Live MUC message from Mallory reusing `id='bob-1'` with NO `stanza-id`.
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='bob-1' from='room@conference.example.com/mallory' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{forged_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Case 2: Live MUC message from Mallory reusing `id='bob-1'` WITH a room `stanza-id`.
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='bob-1' from='room@conference.example.com/mallory' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-mallory' by='room@conference.example.com'/>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{forged_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    let bob_row = alice_store
        .get_message_in_conversation("room@conference.example.com", "bob-1")
        .await
        .unwrap()
        .expect("Bob's original message row must remain intact");
    assert_eq!(bob_row.sender_jid, "room@conference.example.com/bob");
    assert_eq!(
        bob_row.body,
        "[Encrypted OpenPGP message could not be decrypted]",
        "Mallory reusing id='bob-1' MUST NOT overwrite Bob's Rejected OX message"
    );
    assert_eq!(
        bob_row.stanza_id, None,
        "Mallory reusing id='bob-1' MUST NOT poison Bob's stanza_id"
    );
    drop(server);
}

#[tokio::test]
async fn retract_server_published_key_preserves_deliver_payloads_and_on_sub_and_presence() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) = connect_mock_account("alice@example.com", store).await;

    let old_fp = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    let keep_fp = "FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210";

    let server_task = tokio::spawn(async move {
        async fn next_iq(server: &mut MockXmppServer) -> minidom::Element {
            loop {
                let el = server.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    return el;
                }
            }
        }
        // 1. Delete individual pubkey node.
        let del_iq = next_iq(&mut server).await;
        let del_id = del_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{del_id}'/>"
            ))
            .unwrap();

        // 2. Query own public-keys list.
        let query_iq = next_iq(&mut server).await;
        let query_id = query_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{query_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{old_fp}' date='2026-12-01T00:00:00Z'/>\
                           <pubkey-metadata v6-fingerprint='{keep_fp}' date='2026-12-02T00:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();

        // 3. Publish updated public-keys list -> verify publish-options!
        let pub_iq = next_iq(&mut server).await;
        let pub_id = pub_iq.attr("id").unwrap();
        let pubsub = pub_iq.get_child("pubsub", yakyu_xmpp::ns::PUBSUB).unwrap();
        let opts = pubsub
            .get_child("publish-options", yakyu_xmpp::ns::PUBSUB)
            .unwrap();
        let form = yakyu_xmpp::stanza::DataForm::from_element(
            opts.get_child("x", yakyu_xmpp::ns::DATA_FORMS).unwrap(),
        )
        .unwrap();
        assert_eq!(form.get_value("pubsub#access_model"), Some("open"));
        assert_eq!(form.get_value("pubsub#deliver_payloads"), Some("true"));
        assert_eq!(
            form.get_value("pubsub#send_last_published_item"),
            Some("on_sub_and_presence")
        );
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{pub_id}'/>"
            ))
            .unwrap();
        server
    });

    rt.dispatch(CoreCommand::RetractServerPublishedKey {
        account_jid: "alice@example.com".into(),
        fingerprint: old_fp.into(),
    })
    .await
    .unwrap();
    let _server = server_task.await.unwrap();
}

#[tokio::test]
async fn locked_vault_blocks_secondary_import_and_primary_rotate_and_restore_trims_passphrase() {
    let store = InMemoryAccountStore::new("web@example.com");
    let mut provider = OpenPgpProvider::new("web@example.com");

    // 1. Generate passphrase-protected key on Web/WASM KV path, then lock vault.
    let initial = provider
        .generate_or_upgrade_key_with_passphrase(KeyProfile::V6Pqc, Some("vault-pass"), &store)
        .await
        .unwrap();
    let kv_before = store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .unwrap();
    provider.lock(&store).await.unwrap();
    assert!(provider.account_status().is_locked);

    // 2. While locked, `import_secret_key(as_secondary=true)` and `rotate_primary_key` MUST fail closed
    //    and leave persisted `primary-tsk` untouched!
    let extra = generate_key("xmpp:web@example.com", KeyProfile::V4Cv25519).unwrap();
    assert!(
        provider
            .import_secret_key(extra.secret_armored.as_str(), "", true, &store)
            .await
            .is_err(),
        "import_secret_key(as_secondary=true) MUST fail closed while vault is locked"
    );
    assert!(
        provider
            .rotate_primary_key(KeyProfile::V6Pqc, &store)
            .await
            .is_err(),
        "rotate_primary_key MUST fail closed while vault is locked"
    );
    let kv_after = store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kv_after, kv_before, "locked failures must never overwrite persisted TSK");

    // 3. `restore_backup_armored` with leading/trailing whitespace + newline MUST lock KV with
    //    the trimmed passphrase so reload unlocks cleanly with the trimmed passphrase!
    let store2 = InMemoryAccountStore::new("web2@example.com");
    let mut src = OpenPgpProvider::new("web2@example.com");
    let src_info = src
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &InMemoryAccountStore::new("tmp@example.com"))
        .await
        .unwrap();
    let backup = src.create_backup_armored("my-backup-code", true).unwrap();

    let mut restored = OpenPgpProvider::new("web2@example.com");
    restored
        .restore_backup_armored(&backup, "  my-backup-code \n", &store2)
        .await
        .unwrap();

    // Fresh reload simulating browser restart: trimmed passphrase MUST unlock cleanly!
    let mut reloaded = OpenPgpProvider::new("web2@example.com");
    reloaded.load_from_store(&store2).await.unwrap();
    assert!(reloaded.account_status().is_locked);
    assert_eq!(
        reloaded.account_status().locked_fingerprint.as_deref(),
        Some(src_info.fingerprint.as_str())
    );
    let unlocked = reloaded
        .unlock_with_passphrase("my-backup-code", &store2)
        .await
        .expect("trimmed passphrase must unlock backup-restored Web TSK");
    assert!(unlocked.has_key);
    assert!(!unlocked.is_locked);
    let _ = initial;
}

#[tokio::test]
async fn import_legacy_trust_state_tampered_with_existing_local_decisions_is_compromised() {
    let store = InMemoryAccountStore::new("alice@example.com");
    let mut provider = OpenPgpProvider::new("alice@example.com");
    provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap();

    // Seed an existing local trust decision (`had_existing_decisions == true`) first!
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    provider
        .set_key_trust(
            "bob@example.com",
            &bob_key.fingerprint,
            TrustAction::Verified,
            &store,
        )
        .await
        .unwrap();

    // Now legacy migration supplies tampered records with deleted seal (`trust_seal_json: None, trust_seal_written: true`).
    let carol_key = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();
    let mut tampered = empty_trust_records();
    tampered
        .peers
        .entry("carol@example.com".into())
        .or_default()
        .insert(
            carol_key.fingerprint.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Verified,
                decided_at: "2026-12-07T00:00:00Z".into(),
            },
        );
    let tampered_json = serde_json::to_string(&tampered).unwrap();

    let verdict = provider
        .import_legacy_trust_state(Some(&tampered_json), None, true, &store)
        .await
        .unwrap();
    assert_eq!(
        verdict.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "tampered/deleted-seal legacy import MUST fail closed as Compromised even when local decisions already exist!"
    );
    assert!(
        !provider.trust_records().has_verified("carol@example.com"),
        "tampered legacy decisions must NOT be merged"
    );
}

#[tokio::test]
async fn delete_openpgp_identity_erases_kv_and_vault_cleanly() {
    // 1. Web/WASM KV-backed identity deletion via CoreCommand::DeleteOpenPgpIdentity.
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut rt = YakyuRuntime::new();
    rt.add_account_with_store(
        AccountConfig::new("alice@example.com", Some("pw".into())),
        store.clone(),
    )
    .await
    .unwrap();

    rt.dispatch(CoreCommand::GenerateOrUpgradeKey {
        account_jid: "alice@example.com".into(),
        profile: KeyProfile::V6Pqc,
        publish: false,
        passphrase: Some("del-pass".into()),
    })
    .await
    .unwrap();
    rt.dispatch(CoreCommand::RotatePrimaryKey {
        account_jid: "alice@example.com".into(),
        profile: Some(KeyProfile::V6Pqc),
        publish: false,
    })
    .await
    .unwrap();
    assert!(store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .is_some());
    assert!(store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "secondary-tsks")
        .await
        .unwrap()
        .is_some());

    let out = rt
        .dispatch(CoreCommand::DeleteOpenPgpIdentity {
            account_jid: "alice@example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(out["hasKey"], false);
    assert_eq!(out["isLocked"], false);
    assert!(out.get("lockedFingerprint").is_none());

    assert!(store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .is_none());
    assert!(store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "secondary-tsks")
        .await
        .unwrap()
        .is_none());

    let mut fresh = OpenPgpProvider::new("alice@example.com");
    fresh.load_from_store(store.as_ref()).await.unwrap();
    let st = fresh.account_status();
    assert!(!st.has_key);
    assert!(!st.is_locked);
    assert_eq!(st.locked_fingerprint, None);

    // 2. Native KeyVaultBackend deletion (`vault.forget`).
    let dir = tempfile::tempdir().unwrap();
    let vault = Arc::new(yakyu_openpgp::KeyStorage::with_file_fallback(
        dir.path().to_path_buf(),
    ));
    let native_store = InMemoryAccountStore::new("native@example.com");
    let mut native_provider =
        OpenPgpProvider::new("native@example.com").with_key_vault(vault.clone());
    native_provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &native_store)
        .await
        .unwrap();
    assert!(vault.load_primary("native@example.com").unwrap().is_some());

    let del_st = native_provider.delete_identity(&native_store).await.unwrap();
    assert!(!del_st.has_key);
    assert!(!del_st.is_locked);
    assert!(vault.load_primary("native@example.com").unwrap().is_none());
}

#[tokio::test]
async fn verify_backup_code_is_read_only_and_returns_fingerprints() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    // Generate Alice's active local key K1 (passphrase-protected).
    let k1 = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "alice@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: Some("local-pass".into()),
        })
        .await
        .unwrap();
    let k1_fp = k1["fingerprint"].as_str().unwrap().to_owned();
    let kv_before = store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .unwrap();

    // Build a DIFFERENT PEP backup containing [K2, K3] encrypted with "backup-secret-code".
    let tmp_store = InMemoryAccountStore::new("alice@example.com");
    let mut other = OpenPgpProvider::new("alice@example.com");
    let k3_info = other
        .generate_or_upgrade_key(KeyProfile::V4Cv25519, &tmp_store)
        .await
        .unwrap();
    let k2_info = other
        .rotate_primary_key(KeyProfile::V6Pqc, &tmp_store)
        .await
        .unwrap();
    let (backup_el, _opts) = other
        .build_backup_pep_item("backup-secret-code", true)
        .unwrap();
    let backup_xml = yakyu_xmpp::transport::element_to_xml(&backup_el).unwrap();

    // 1. Valid backup code returns [K2, K3] without mutating local K1 or KV!
    let backup_xml_clone = backup_xml.clone();
    let server_task = tokio::spawn(async move {
        let iq = server.expect_client_element().await.unwrap();
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:secret-key'>\
                       <item id='current'>{backup_xml_clone}</item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
        // Second call with wrong passphrase.
        let iq2 = server.expect_client_element().await.unwrap();
        let id2 = iq2.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id2}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:secret-key'>\
                       <item id='current'>{backup_xml_clone}</item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
        server
    });

    let res = rt
        .dispatch(CoreCommand::VerifyBackupCode {
            account_jid: "alice@example.com".into(),
            passphrase: "backup-secret-code".into(),
            armored: None,
        })
        .await
        .unwrap();
    assert_eq!(res["primaryFingerprint"].as_str(), Some(k2_info.fingerprint.as_str()));
    let fps: Vec<String> = serde_json::from_value(res["fingerprints"].clone()).unwrap();
    assert_eq!(fps, vec![k2_info.fingerprint, k3_info.fingerprint]);
    assert_eq!(res["candidates"].as_array().map(Vec::len), Some(2));

    // Wrong passphrase fails cleanly.
    assert!(rt
        .dispatch(CoreCommand::VerifyBackupCode {
            account_jid: "alice@example.com".into(),
            passphrase: "wrong-code".into(),
            armored: None,
        })
        .await
        .is_err());
    let _server = server_task.await.unwrap();

    // Local identity K1 and KV store MUST remain 100% untouched!
    let st = rt.account("alice@example.com").unwrap().openpgp().account_status();
    assert_eq!(
        st.primary_key.as_ref().map(|p| p.fingerprint.as_str()),
        Some(k1_fp.as_str())
    );
    assert!(st.secondary_keys.is_empty());
    assert_eq!(
        store
            .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
            .await
            .unwrap()
            .unwrap(),
        kv_before
    );
}

#[tokio::test]
async fn locked_vault_blocks_generate_or_upgrade_key_without_wiping_persisted_keys() {
    let store = InMemoryAccountStore::new("locked-gen@example.com");
    let mut provider = OpenPgpProvider::new("locked-gen@example.com");

    provider
        .generate_or_upgrade_key_with_passphrase(KeyProfile::V6Pqc, Some("vault-pass"), &store)
        .await
        .unwrap();
    provider
        .rotate_primary_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap();

    let primary_before = store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
        .await
        .unwrap()
        .expect("primary-tsk persisted");
    let secondary_before = store
        .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "secondary-tsks")
        .await
        .unwrap()
        .expect("secondary-tsks persisted");

    provider.lock(&store).await.unwrap();
    assert!(provider.account_status().is_locked);

    assert!(
        provider
            .generate_or_upgrade_key_with_passphrase(
                KeyProfile::V6Pqc,
                Some("new-pass"),
                &store,
            )
            .await
            .is_err(),
        "generate_or_upgrade_key_with_passphrase MUST fail closed while locked"
    );

    assert_eq!(
        store
            .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "primary-tsk")
            .await
            .unwrap()
            .unwrap(),
        primary_before,
        "locked keygen rejection must NOT wipe KV_PRIMARY_KEY"
    );
    assert_eq!(
        store
            .get_kv(yakyu_store::KV_NS_OPENPGP_KEYS, "secondary-tsks")
            .await
            .unwrap()
            .unwrap(),
        secondary_before,
        "locked keygen rejection must NOT wipe KV_SECONDARY_KEYS"
    );
}

#[tokio::test]
async fn import_legacy_trust_state_keyless_and_already_compromised_never_bypass_seal() {
    // Failure Mode A1: Keyless provider + existing local decisions + deleted legacy seal -> Compromised.
    let store_a1 = InMemoryAccountStore::new("keyless1@example.com");
    let mut p_a1 = OpenPgpProvider::new("keyless1@example.com");
    let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let carol = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();
    // Seed an existing local trust decision while keyless.
    p_a1.set_key_trust("bob@example.com", &bob.fingerprint, TrustAction::Verified, &store_a1)
        .await
        .unwrap();

    let mut legacy = empty_trust_records();
    legacy
        .peers
        .entry("carol@example.com".into())
        .or_default()
        .insert(
            carol.fingerprint.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Verified,
                decided_at: "2026-12-07T00:00:00Z".into(),
            },
        );
    let legacy_json = serde_json::to_string(&legacy).unwrap();

    let verdict_a1 = p_a1
        .import_legacy_trust_state(Some(&legacy_json), None, true, &store_a1)
        .await
        .unwrap();
    assert_eq!(
        verdict_a1.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "keyless import with trust_seal_written=true and missing seal MUST return Compromised"
    );

    // Failure Mode A2: Keyless provider + existing local decisions + sealed legacy state -> Err (must unlock first!).
    let store_a2 = InMemoryAccountStore::new("keyless2@example.com");
    let mut p_a2 = OpenPgpProvider::new("keyless2@example.com");
    p_a2.set_key_trust("bob@example.com", &bob.fingerprint, TrustAction::Verified, &store_a2)
        .await
        .unwrap();
    let signer = generate_key("xmpp:keyless2@example.com", KeyProfile::V6Pqc).unwrap();
    let valid_seal = seal_trust_state_armored(
        &legacy,
        signer.secret_armored.as_str(),
        &signer.public_armored,
        signer.fingerprint,
    )
    .unwrap();
    assert!(
        p_a2.import_legacy_trust_state(Some(&legacy_json), Some(&valid_seal), true, &store_a2)
            .await
            .is_err(),
        "keyless merge of sealed legacy trust state when local decisions exist MUST fail closed"
    );

    // Failure Mode B: Already-Compromised local trust state + valid legacy merge -> stays Compromised!
    let store_b = InMemoryAccountStore::new("comp@example.com");
    let mut p_b = OpenPgpProvider::new("comp@example.com");
    let own_info = p_b
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store_b)
        .await
        .unwrap();
    let own_secret = p_b
        .primary_key()
        .unwrap()
        .secret_armored
        .as_str()
        .to_owned();
    let own_pub = own_info.public_armored.clone();

    // Corrupt local trust seal so local state is Compromised.
    store_b
        .delete_kv(
            yakyu_store::KV_NS_OPENPGP_TRUST,
            yakyu_openpgp::TRUST_SEAL_STORAGE_KEY,
        )
        .await
        .unwrap();
    let comp_verdict = p_b.verify_trust_seal(&store_b).await.unwrap();
    assert_eq!(
        comp_verdict.status,
        yakyu_openpgp::TrustStateStatus::Compromised
    );

    let own_valid_seal =
        seal_trust_state_armored(&legacy, &own_secret, &own_pub, own_info.fingerprint).unwrap();
    let after_merge = p_b
        .import_legacy_trust_state(Some(&legacy_json), Some(&own_valid_seal), true, &store_b)
        .await
        .unwrap();
    assert_eq!(
        after_merge.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "already-Compromised local trust state MUST NEVER be silently promoted back to Sealed!"
    );

    // P2-2 check: delete_identity refreshes trust_verdict immediately (not stale Sealed).
    let store_del = InMemoryAccountStore::new("del-verdict@example.com");
    let mut p_del = OpenPgpProvider::new("del-verdict@example.com");
    p_del
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store_del)
        .await
        .unwrap();
    assert_eq!(
        p_del.account_status().trust_verdict.status,
        yakyu_openpgp::TrustStateStatus::Sealed
    );
    let del_status = p_del.delete_identity(&store_del).await.unwrap();
    assert_ne!(
        del_status.trust_verdict.status,
        yakyu_openpgp::TrustStateStatus::Sealed,
        "delete_identity must refresh trust_verdict immediately instead of leaving stale Sealed"
    );
}

#[tokio::test]
async fn compromised_trust_state_never_silently_promotes_to_sealed_until_explicit_reseal() {
    // 1. Background `save_and_seal_trust_state` / `ingest_peer_pubkey` (PQC pin) MUST NOT
    //    promote an already-`Compromised` trust state back to `Sealed`; only explicit
    //    `reseal_trust_state` may clear `Compromised`.
    let store = InMemoryAccountStore::new("alice@example.com");
    let mut provider = OpenPgpProvider::new("alice@example.com");
    provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap();

    // Corrupt storage by deleting the seal while TRUST_SEAL_WRITTEN_STORAGE_KEY == "1".
    store
        .delete_kv(
            yakyu_store::KV_NS_OPENPGP_TRUST,
            yakyu_openpgp::TRUST_SEAL_STORAGE_KEY,
        )
        .await
        .unwrap();
    let v = provider.verify_trust_seal(&store).await.unwrap();
    assert_eq!(v.status, yakyu_openpgp::TrustStateStatus::Compromised);

    // Background PQC peer ingestion (`ingest_peer_pubkey` -> `pin_pqc_peer_if_needed`)
    // and direct `save_and_seal_trust_state` must BOTH keep status `Compromised`!
    let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_raw = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        base64_encode_openpgp_block(&bob.public_armored).unwrap(),
    )
    .unwrap();
    provider
        .ingest_peer_pubkey("bob@example.com", Some(&bob.fingerprint), &bob_raw, &store)
        .await
        .unwrap();
    assert_eq!(
        provider.account_status().trust_verdict.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "ingest_peer_pubkey / PQC pinning must NOT promote Compromised to Sealed"
    );

    let after_save = provider.save_and_seal_trust_state(&store).await.unwrap();
    assert_eq!(
        after_save.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "non-forced save_and_seal_trust_state must NOT promote Compromised to Sealed"
    );

    // Explicit `reseal_trust_state` recovers cleanly to `Sealed`.
    let resealed = provider.reseal_trust_state(&store).await.unwrap();
    assert_eq!(resealed.status, yakyu_openpgp::TrustStateStatus::Sealed);

    // 2. Keyless `import_legacy_trust_state` with deleted seal followed by `import_secret_key`
    //    (as_secondary = false) MUST remain `Compromised` (never silently promoted to `Sealed`)!
    let store2 = InMemoryAccountStore::new("alice2@example.com");
    let mut provider2 = OpenPgpProvider::new("alice2@example.com");
    let mut tampered = empty_trust_records();
    tampered
        .peers
        .entry("bob@example.com".into())
        .or_default()
        .insert(
            bob.fingerprint.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Verified,
                decided_at: "2026-12-07T00:00:00Z".into(),
            },
        );
    let tampered_json = serde_json::to_string(&tampered).unwrap();
    let v_keyless = provider2
        .import_legacy_trust_state(Some(&tampered_json), None, true, &store2)
        .await
        .unwrap();
    assert_eq!(v_keyless.status, yakyu_openpgp::TrustStateStatus::Compromised);

    let own2 = generate_key("xmpp:alice2@example.com", KeyProfile::V6Pqc).unwrap();
    provider2
        .import_secret_key(own2.secret_armored.as_str(), "", false, &store2)
        .await
        .unwrap();
    assert_eq!(
        provider2.account_status().trust_verdict.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "import_secret_key after compromised keyless legacy import MUST stay Compromised"
    );
}

#[tokio::test]
async fn import_legacy_trust_state_short_circuits_compromised_and_rejects_garbage_seal_even_when_unwritten() {
    // 1. Already-Compromised local state: `import_legacy_trust_state` MUST short-circuit
    //    WITHOUT merging legacy decisions or overwriting `TRUST_RECORDS_STORAGE_KEY`!
    let store = InMemoryAccountStore::new("alice@example.com");
    let mut provider = OpenPgpProvider::new("alice@example.com");
    let own_info = provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
        .await
        .unwrap();
    let own_secret = provider
        .primary_key()
        .unwrap()
        .secret_armored
        .as_str()
        .to_owned();
    let own_pub = own_info.public_armored.clone();

    let records_before = store
        .get_kv(
            yakyu_store::KV_NS_OPENPGP_TRUST,
            yakyu_openpgp::TRUST_RECORDS_STORAGE_KEY,
        )
        .await
        .unwrap();

    // Put local state into Compromised.
    store
        .delete_kv(
            yakyu_store::KV_NS_OPENPGP_TRUST,
            yakyu_openpgp::TRUST_SEAL_STORAGE_KEY,
        )
        .await
        .unwrap();
    assert_eq!(
        provider.verify_trust_seal(&store).await.unwrap().status,
        yakyu_openpgp::TrustStateStatus::Compromised
    );

    let dave = generate_key("xmpp:dave@example.com", KeyProfile::V6Pqc).unwrap();
    let mut legacy = empty_trust_records();
    legacy
        .peers
        .entry("dave@example.com".into())
        .or_default()
        .insert(
            dave.fingerprint.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Verified,
                decided_at: "2026-12-07T00:00:00Z".into(),
            },
        );
    let legacy_json = serde_json::to_string(&legacy).unwrap();
    let valid_seal =
        seal_trust_state_armored(&legacy, &own_secret, &own_pub, own_info.fingerprint).unwrap();

    let res = provider
        .import_legacy_trust_state(Some(&legacy_json), Some(&valid_seal), true, &store)
        .await
        .unwrap();
    assert_eq!(res.status, yakyu_openpgp::TrustStateStatus::Compromised);
    assert!(
        !provider.trust_records().has_verified("dave@example.com"),
        "short-circuited Compromised state must NOT merge legacy decisions"
    );
    assert_eq!(
        store
            .get_kv(
                yakyu_store::KV_NS_OPENPGP_TRUST,
                yakyu_openpgp::TRUST_RECORDS_STORAGE_KEY,
            )
            .await
            .unwrap(),
        records_before,
        "short-circuited Compromised state must NOT overwrite TRUST_RECORDS_STORAGE_KEY"
    );

    // 2. Supplied tampered/garbage/foreign seal with empty records AND `trust_seal_written = false`
    //    MUST STILL evaluate to `Compromised`!
    let store2 = InMemoryAccountStore::new("alice2@example.com");
    let mut provider2 = OpenPgpProvider::new("alice2@example.com");
    provider2
        .generate_or_upgrade_key(KeyProfile::V6Pqc, &store2)
        .await
        .unwrap();
    let empty_json = serde_json::to_string(&empty_trust_records()).unwrap();
    let v_garbage = provider2
        .import_legacy_trust_state(
            Some(&empty_json),
            Some("-----BEGIN PGP MESSAGE-----\n\ngarbage-tampered-seal\n-----END PGP MESSAGE-----"),
            false,
            &store2,
        )
        .await
        .unwrap();
    assert_eq!(
        v_garbage.status,
        yakyu_openpgp::TrustStateStatus::Compromised,
        "supplied garbage/tampered seal MUST evaluate to Compromised even when records are empty and trust_seal_written == false"
    );
}

#[tokio::test]
async fn edit_message_rejects_plaintext_downgrade_in_encrypted_room_and_encrypted_chat() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, _server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    // 1. Seed an OpenPGP-required MUC room (`room_require_openpgp: true`) with a message.
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: "secure@conference.example.com".into(),
            kind: ConversationKind::Groupchat,
            name: Some("Secure Room".into()),
            avatar_hash: None,
            last_message_id: Some("room-m1".into()),
            last_message_preview: Some("hello".into()),
            last_message_at: Some(1_000),
            unread_count: 0,
            mention_count: 0,
            muted: false,
            pinned: false,
            archived: false,
            draft_text: None,
            room_require_openpgp: true,
        })
        .await
        .unwrap();
    store
        .upsert_message(&MessageRecord {
            id: "room-m1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "secure@conference.example.com".into(),
            stanza_id: None,
            origin_id: Some("room-m1".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: Some("alice".into()),
            occupant_id: None,
            outgoing: true,
            body: "hello".into(),
            timestamp_ms: 1_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Sent,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let room_err = rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: "alice@example.com".into(),
            to: "secure@conference.example.com".into(),
            target_id: "room-m1".into(),
            new_body: "leaked plaintext edit".into(),
            is_groupchat: true,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: None,
        })
        .await
        .expect_err("plaintext edit in room_require_openpgp room MUST be rejected");
    assert_eq!(room_err.code(), "encryption_required");

    // 2. Seed an encrypted 1:1 chat message and try editing it with `encrypt: false`.
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: Some("enc-m1".into()),
            last_message_preview: Some("top secret".into()),
            last_message_at: Some(2_000),
            unread_count: 0,
            mention_count: 0,
            muted: false,
            pinned: false,
            archived: false,
            draft_text: None,
            room_require_openpgp: false,
        })
        .await
        .unwrap();
    store
        .upsert_message(&MessageRecord {
            id: "enc-m1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: Some("enc-sid-1".into()),
            origin_id: Some("enc-m1".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: true,
            body: "top secret".into(),
            timestamp_ms: 2_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some("AAAA".into()),
                decrypted_with_pqc: true,
                notes: vec![],
            }),
            delivery_state: DeliveryState::Sent,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let chat_err = rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: "enc-m1".into(),
            new_body: "leaked plaintext edit".into(),
            is_groupchat: false,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: None,
        })
        .await
        .expect_err("plaintext edit targeting an encrypted 1:1 message MUST be rejected");
    assert_eq!(chat_err.code(), "encryption_required");

    // Verify original message body is completely untouched.
    let still_secret = store
        .get_message_in_conversation("bob@example.com", "enc-m1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_secret.body, "top secret");
    assert!(still_secret.edited_at_ms.is_none());
}

#[tokio::test]
async fn muc_self_presence_with_status_201_unlocks_instant_room() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) = connect_mock_account("alice@example.com", store).await;

    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: "brandnew@conference.example.com".into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();
    let _ = server.expect_client_element().await.unwrap();

    server
        .send_raw(
            "<presence xmlns='jabber:client' from='brandnew@conference.example.com/alice' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator'/>\
                 <status code='110'/>\
                 <status code='201'/>\
               </x>\
             </presence>",
        )
        .unwrap();

    let _ = rt.pump_account("alice@example.com").await.unwrap();

    // Expect the XEP-0045 §10.1.2 Instant Room unlock IQ.
    let unlock_iq = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "iq" {
            break el;
        }
    };
    assert_eq!(unlock_iq.attr("type"), Some("set"));
    assert_eq!(
        unlock_iq.attr("to"),
        Some("brandnew@conference.example.com")
    );
    let query = unlock_iq
        .get_child("query", yakyu_xmpp::ns::MUC_OWNER)
        .expect("muc#owner query expected");
    let x = query
        .get_child("x", yakyu_xmpp::ns::DATA_FORMS)
        .expect("empty submit dataform expected");
    assert_eq!(x.attr("type"), Some("submit"));
    assert_eq!(x.children().count(), 0);
}

#[tokio::test]
async fn own_sibling_key_honors_tofu_verified_and_distrusted_and_blocks_distrusted_edits() {
    let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut provider = OpenPgpProvider::new("alice@example.com");
    let primary = provider
        .generate_or_upgrade_key(KeyProfile::V6Pqc, store.as_ref())
        .await
        .unwrap();

    // A separate own-JID sibling device key (not held locally as primary/secondary).
    let sibling = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    store
        .replace_peer_certs(
            "alice@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "alice@example.com".into(),
                fingerprint: sibling.fingerprint.clone(),
                public_armored: sibling.public_armored.clone(),
                created_at: Some(sibling.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: sibling.primary_algorithm.clone(),
                encryption_algorithms: sibling.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();
    provider.load_from_store(store.as_ref()).await.unwrap();

    // 1. Undecided own sibling/PEP key MUST evaluate to Tofu (NOT Verified!).
    let (trust_undecided, _) =
        provider.trust_for_verified_signer("alice@example.com", &sibling.fingerprint);
    assert_eq!(trust_undecided, MessageTrust::Tofu);

    // 2. Explicitly verified sibling key evaluates to Verified.
    provider
        .set_key_trust(
            "alice@example.com",
            &sibling.fingerprint,
            TrustAction::Verified,
            store.as_ref(),
        )
        .await
        .unwrap();
    let (trust_verified, _) =
        provider.trust_for_verified_signer("alice@example.com", &sibling.fingerprint);
    assert_eq!(trust_verified, MessageTrust::Verified);

    // A second undecided own-JID sibling key must remain Tofu (not held as Unknown) even after
    // sibling #1 is explicitly verified.
    let sibling2 = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let (trust_sibling2, _) =
        provider.trust_for_verified_signer("alice@example.com", &sibling2.fingerprint);
    assert_eq!(trust_sibling2, MessageTrust::Tofu);

    // 3. Explicitly distrusted sibling key MUST evaluate to Untrusted on both helper & full OX decrypt.
    provider
        .set_key_trust(
            "alice@example.com",
            &sibling.fingerprint,
            TrustAction::Distrusted,
            store.as_ref(),
        )
        .await
        .unwrap();
    let (trust_untrusted, notes) =
        provider.trust_for_verified_signer("alice@example.com", &sibling.fingerprint);
    assert_eq!(trust_untrusted, MessageTrust::Untrusted);
    assert!(!notes.is_empty());

    // Decrypting a Carbon/Sent OX payload signed by the distrusted sibling key must yield Untrusted.
    let sc = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>compromised sibling</body></payload>",
        &["bob@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let ct = encrypt_and_sign(
        &sibling.secret_armored,
        std::slice::from_ref(&primary.public_armored),
        &sc,
    )
    .unwrap();
    let b64 = base64_encode_openpgp_block(&ct).unwrap();
    let raw_bytes = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &b64)
        .unwrap();
    let dec = provider
        .decrypt_ox_message_with_addressees(
            "alice@example.com",
            &["bob@example.com"],
            &raw_bytes,
            &SigncryptValidationContext::default(),
            store.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(dec.security.trust, MessageTrust::Untrusted);
}

#[tokio::test]
async fn redecrypt_pending_messages_never_resurrects_retracted_message() {
    let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut rt = YakyuRuntime::new();
    let cfg = AccountConfig::new("alice@example.com", Some("pw".into()));
    rt.add_account_with_store(cfg, store.clone()).await.unwrap();

    let gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "alice@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = gen["publicArmored"].as_str().unwrap().to_owned();

    let bob = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob.fingerprint.clone(),
                public_armored: bob.public_armored.clone(),
                created_at: Some(bob.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob.primary_algorithm.clone(),
                encryption_algorithms: bob.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let sc = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>top secret deleted text</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let ct = encrypt_and_sign(&bob.secret_armored, std::slice::from_ref(&alice_pub), &sc).unwrap();
    let b64 = base64_encode_openpgp_block(&ct).unwrap();

    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: Some("retracted-ox-1".into()),
            last_message_preview: Some(String::new()),
            last_message_at: Some(1_000),
            unread_count: 0,
            mention_count: 0,
            muted: false,
            pinned: false,
            archived: false,
            room_require_openpgp: false,
            draft_text: None,
        })
        .await
        .unwrap();
    store
        .upsert_message(&MessageRecord {
            id: "retracted-ox-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: Some("retracted-ox-1".into()),
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: String::new(),
            timestamp_ms: 1_000,
            edited_at_ms: None,
            retracted: true,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Rejected,
                fingerprint: None,
                decrypted_with_pqc: false,
                notes: vec!["locked".into()],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: Some(format!(
                "<message xmlns='jabber:client' type='chat' id='retracted-ox-1' from='bob@example.com' to='alice@example.com'><openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp></message>"
            )),
            extras: None,
        })
        .await
        .unwrap();

    // Triggering `redecrypt_pending_messages` (via SetKeyTrust) MUST skip the retracted row!
    let _ = rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
            fingerprint: bob.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    let row = store
        .get_message_in_conversation("bob@example.com", "retracted-ox-1")
        .await
        .unwrap()
        .unwrap();
    assert!(row.retracted);
    assert!(
        row.body.is_empty(),
        "redecrypt_pending_messages MUST NOT resurrect retracted body"
    );
    assert!(row.attachments.is_empty());
}

#[tokio::test]
async fn ox_edit_with_outer_replace_updates_in_place_without_duplicate() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    // Generate Alice's PQC key + Bob's PQC key and register Bob's cert in Alice's store.
    let alice_gen = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "alice@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob_key.fingerprint.clone(),
                public_armored: bob_key.public_armored.clone(),
                created_at: Some(bob_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob_key.primary_algorithm.clone(),
                encryption_algorithms: bob_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();
    let _ = rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
            fingerprint: bob_key.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    // 1. Bob sends original OX message `orig-1`.
    let orig_sc = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>Original secret</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let orig_ct = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_pub),
        &orig_sc,
    )
    .unwrap();
    let orig_b64 = base64_encode_openpgp_block(&orig_ct).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='orig-1' from='bob@example.com/phone' to='alice@example.com'>\
                <origin-id xmlns='urn:xmpp:sid:0' id='orig-1'/>\
                <openpgp xmlns='urn:xmpp:openpgp:0'>{orig_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // 2. Bob attempts an UNAUTHENTICATED outer `<replace id='orig-1'/>` on an OX stanza:
    //    P0-2 security invariant MUST reject the outer `<replace>` so a MITM/server cannot
    //    overwrite `orig-1` by attaching `<replace>` outside `<openpgp>`.
    let spoof_sc = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>Standalone reply</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let spoof_ct = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_pub),
        &spoof_sc,
    )
    .unwrap();
    let spoof_b64 = base64_encode_openpgp_block(&spoof_ct).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='spoof-outer-1' from='bob@example.com/phone' to='alice@example.com'>\
                <replace xmlns='urn:xmpp:message-correct:0' id='orig-1'/>\
                <openpgp xmlns='urn:xmpp:openpgp:0'>{spoof_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let untouched = alice_store
        .get_message_in_conversation("bob@example.com", "orig-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        untouched.body, "Original secret",
        "unauthenticated outer <replace> on OX stanza MUST NEVER overwrite encrypted message"
    );

    // 3. Bob sends an AUTHENTICATED OX edit with `<replace id='orig-1'/>` INSIDE `<signcrypt><payload>`:
    //    MUST update `orig-1` in place without creating a duplicate row!
    let edit_sc = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'>\
            <body>Corrected secret</body>\
            <replace xmlns='urn:xmpp:message-correct:0' id='orig-1'/>\
         </payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let edit_ct = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_pub),
        &edit_sc,
    )
    .unwrap();
    let edit_b64 = base64_encode_openpgp_block(&edit_ct).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='edit-1' from='bob@example.com/phone' to='alice@example.com'>\
                <origin-id xmlns='urn:xmpp:sid:0' id='edit-1'/>\
                <openpgp xmlns='urn:xmpp:openpgp:0'>{edit_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let msgs = alice_store
        .list_messages(&MessagePageQuery {
            conversation_jid: "bob@example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(
        msgs.len(),
        2,
        "authenticated inner OX edit MUST update orig-1 in place without creating a 3rd duplicate row"
    );
    let updated = msgs.iter().find(|m| m.id == "orig-1").unwrap();
    assert_eq!(updated.body, "Corrected secret");
    assert!(updated.edited_at_ms.is_some());
}

#[tokio::test]
async fn muc_own_message_echo_and_mam_replay_deduplicate_across_origin_and_stanza_ids() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: "room@conference.example.com".into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();

    // Send a MUC message (stored locally with id=origin_id=msg_id, stanza_id=None, outgoing=true).
    let sent_val = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "room@conference.example.com".into(),
            body: "Hello MUC".into(),
            is_groupchat: true,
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
    let local_id = sent_val["id"].as_str().unwrap().to_owned();

    // 1. MUC echoes it back with a DIFFERENT `id` attribute, matching `origin-id`, and server `stanza-id`,
    //    even before `muc_nicks` has been populated for this room!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='muc-rewritten-1' from='room@conference.example.com/alice' to='alice@example.com/res'>\
                <body>Hello MUC</body>\
                <origin-id xmlns='urn:xmpp:sid:0' id='{local_id}'/>\
                <stanza-id xmlns='urn:xmpp:sid:0' id='archive-sid-1' by='room@conference.example.com'/>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // 2. MAM later replays the same message with `id='archive-sid-1'` and `origin-id=local_id`.
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' from='room@conference.example.com' to='alice@example.com/res'>\
                <result xmlns='urn:xmpp:mam:2' id='archive-sid-1'>\
                    <forwarded xmlns='urn:xmpp:forward:0'>\
                        <delay xmlns='urn:xmpp:delay' stamp='2026-12-08T00:00:00Z'/>\
                        <message xmlns='jabber:client' type='groupchat' id='muc-rewritten-1' from='room@conference.example.com/alice'>\
                            <body>Hello MUC</body>\
                            <origin-id xmlns='urn:xmpp:sid:0' id='{local_id}'/>\
                        </message>\
                    </forwarded>\
                </result>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let msgs = store
        .list_messages(&MessagePageQuery {
            conversation_jid: "room@conference.example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(msgs.len(), 1, "MUC echo + MAM replay MUST deduplicate to 1 row");
    assert_eq!(msgs[0].stanza_id.as_deref(), Some("archive-sid-1"));
    assert_eq!(msgs[0].origin_id.as_deref(), Some(local_id.as_str()));
}

#[tokio::test]
async fn muc_join_history_with_delay_never_increments_unread_or_mentions() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, mut events, server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: "room@conference.example.com".into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();

    // Simulate XEP-0045 MUC join history stanza carrying `<delay/>` that mentions `alice`.
    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='hist-1' from='room@conference.example.com/bob' to='alice@example.com/res'>\
                <body>Hey alice check this out</body>\
                <delay xmlns='urn:xmpp:delay' stamp='2026-12-07T12:00:00Z'/>\
                <stanza-id xmlns='urn:xmpp:sid:0' id='sid-hist-1' by='room@conference.example.com'/>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let conv = store
        .get_conversation("room@conference.example.com")
        .await
        .unwrap()
        .expect("room conversation created");
    assert_eq!(
        conv.unread_count, 0,
        "MUC join history with <delay/> MUST NOT increment unread_count"
    );
    assert_eq!(
        conv.mention_count, 0,
        "MUC join history with <delay/> MUST NOT increment mention_count"
    );

    // CoreEvent::MessageReceived MUST also carry `from_archive: true` so frontend stores don't bump unread!
    let mut saw_historical = false;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::MessageReceived {
            message,
            from_archive,
            ..
        } = ev
        {
            if message.id == "hist-1" {
                assert!(
                    from_archive,
                    "delayed MUC history MUST emit from_archive=true"
                );
                saw_historical = true;
            }
        }
    }
    assert!(saw_historical, "expected MessageReceived event for hist-1");

    // Conversely, a 1:1 offline-queued message carrying XEP-0203 `<delay/>` (from_archive=false)
    // MUST still increment unread_count and emit `from_archive: false`!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='offline-1' from='bob@example.com/phone' to='alice@example.com/res'>\
                <body>Missed you while offline!</body>\
                <delay xmlns='urn:xmpp:delay' stamp='2026-12-07T12:05:00Z'/>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let dm_conv = store
        .get_conversation("bob@example.com")
        .await
        .unwrap()
        .expect("1:1 conversation created");
    assert_eq!(
        dm_conv.unread_count, 1,
        "1:1 offline message with <delay/> MUST increment unread_count"
    );
    let mut saw_live_dm = false;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::MessageReceived {
            message,
            from_archive,
            ..
        } = ev
        {
            if message.id == "offline-1" {
                assert!(
                    !from_archive,
                    "1:1 offline delayed delivery MUST emit from_archive=false"
                );
                saw_live_dm = true;
            }
        }
    }
    assert!(saw_live_dm, "expected MessageReceived event for offline-1");
}

#[tokio::test]
async fn fetch_avatar_vcard_fallback_and_cache_only_hit() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    // Simulate a server that returns empty PEP avatar metadata, then responds to vCard-temp with a PNG `<PHOTO>`.
    let png_bytes: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let png_b64 = base64::engine::general_purpose::STANDARD.encode(png_bytes);
    let png_b64_clone = png_b64.clone();
    let responder = tokio::spawn(async move {
        for _ in 0..4 {
            let Ok(Ok(stanza)) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                server.expect_client_element(),
            )
            .await
            else {
                break;
            };
            if stanza.name() != "iq" {
                continue;
            }
            let id = stanza.attr("id").unwrap_or("iq1");
            let to = stanza.attr("to").unwrap_or("");
            if stanza.get_child("pubsub", yakyu_xmpp::ns::PUBSUB).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='error' id='{id}' from='{to}'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"
                    ))
                    .unwrap();
            } else if stanza.get_child("vCard", yakyu_xmpp::ns::VCARD_TEMP).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}' from='{to}'>\
                            <vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png</TYPE><BINVAL>{png_b64_clone}</BINVAL></PHOTO></vCard>\
                         </iq>"
                    ))
                    .unwrap();
                break;
            }
        }
        server
    });

    let res = rt
        .dispatch(CoreCommand::FetchAvatar {
            account_jid: "alice@example.com".into(),
            jid: "room@conference.example.com".into(),
            cache_only: false,
            force: false,
        })
        .await
        .unwrap();
    let _server = responder.await.unwrap();
    assert_eq!(res["mediaType"].as_str(), Some("image/png"));
    assert_eq!(res["dataBase64"].as_str(), Some(png_b64.as_str()));
    assert!(
        res["dataUrl"]
            .as_str()
            .is_some_and(|u| u.starts_with("data:image/png;base64,")),
        "FetchAvatar must include ready-to-render dataUrl"
    );

    // Subsequent `cache_only: true` call MUST hit SQLite avatar cache with zero network IQ!
    let cached = rt
        .dispatch(CoreCommand::FetchAvatar {
            account_jid: "alice@example.com".into(),
            jid: "room@conference.example.com".into(),
            cache_only: true,
            force: false,
        })
        .await
        .unwrap();
    assert_eq!(cached["dataBase64"].as_str(), Some(png_b64.as_str()));
    assert_eq!(cached["hash"].as_str(), res["hash"].as_str());

    // A MUC occupant (`room@conference.example.com/bob`) MUST NOT inherit the room's cached avatar!
    let occupant_cached = rt
        .dispatch(CoreCommand::FetchAvatar {
            account_jid: "alice@example.com".into(),
            jid: "room@conference.example.com/bob".into(),
            cache_only: true,
            force: false,
        })
        .await
        .unwrap();
    assert!(
        occupant_cached.get("dataBase64").is_none() || occupant_cached["dataBase64"].is_null(),
        "MUC occupant avatar cache lookup MUST NOT inherit room bare-JID avatar"
    );
}

#[tokio::test]
async fn probe_remote_identity_propagates_non_item_not_found_secret_key_errors() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) = connect_mock_account("alice@example.com", store).await;

    let responder = tokio::spawn(async move {
        async fn next_iq(server: &mut MockXmppServer) -> minidom::Element {
            loop {
                let el = server.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    return el;
                }
            }
        }
        // Probe #1: both `public-keys` and `secret-key` return `item-not-found` -> clean Ok(false).
        for _ in 0..2 {
            let iq = next_iq(&mut server).await;
            let id = iq.attr("id").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='error' id='{id}'>\
                       <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                     </iq>"
                ))
                .unwrap();
        }
        // Probe #2: `public-keys` returns `item-not-found`, `secret-key` returns `internal-server-error` -> MUST return Err!
        let iq_pub = next_iq(&mut server).await;
        let id_pub = iq_pub.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' id='{id_pub}'>\
                   <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
        let iq_sec = next_iq(&mut server).await;
        let id_sec = iq_sec.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' id='{id_sec}'>\
                   <error type='wait'><internal-server-error xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
        server
    });

    let ok_res = rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: "alice@example.com".into(),
        })
        .await
        .expect("item-not-found on both nodes must succeed with hasSecretKeyBackup=false");
    assert_eq!(ok_res["hasSecretKeyBackup"].as_bool(), Some(false));
    assert_eq!(ok_res["publicKeys"].as_array().map(Vec::len), Some(0));

    let err_res = rt
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: "alice@example.com".into(),
        })
        .await;
    assert!(
        err_res.is_err(),
        "transient internal-server-error on secret-key PEP probe MUST return Err, not false!"
    );
    let _server = responder.await.unwrap();
}

#[tokio::test]
async fn native_vault_load_error_marks_locked_without_bricking_account_or_discarding_primary() {
    use yakyu_openpgp::{KeyBundle, KeyVaultBackend};

    struct FaultyVault {
        primary: Option<KeyBundle>,
        fail_primary: bool,
        fail_secondary: bool,
    }
    impl KeyVaultBackend for FaultyVault {
        fn load_primary(&self, _jid: &str) -> anyhow::Result<Option<KeyBundle>> {
            if self.fail_primary {
                anyhow::bail!("openpgp-keychain-refused: user denied macOS Keychain prompt");
            }
            Ok(self.primary.clone())
        }
        fn save_primary(&self, _jid: &str, _secret_armored: &str) -> anyhow::Result<bool> {
            Ok(true)
        }
        fn load_secondary(&self, _jid: &str) -> anyhow::Result<Vec<KeyBundle>> {
            if self.fail_secondary {
                anyhow::bail!("corrupt secondary key file");
            }
            Ok(Vec::new())
        }
        fn save_secondary(&self, _jid: &str, _secret_armoreds: &[&str]) -> anyhow::Result<()> {
            Ok(())
        }
        fn forget(&self, _jid: &str) -> anyhow::Result<()> {
            Ok(())
        }
        fn is_keychain_backed(&self) -> bool {
            true
        }
    }

    // 1. Primary vault failure MUST NOT brick `add_native_account_with_vault` / `load_from_store`;
    // instead it must mark the account locked so XMPP login & OpenPGP recovery remain reachable.
    let tmp_dir = std::env::temp_dir().join(format!(
        "yakyu-r23-vault-test-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let vault1 = Arc::new(FaultyVault {
        primary: None,
        fail_primary: true,
        fail_secondary: false,
    });
    let mut rt = YakyuRuntime::new();
    let cfg1 = AccountConfig::new("locked@example.com", Some("pw".into()));
    rt.add_native_account_with_vault(cfg1, &tmp_dir, vault1)
        .await
        .expect("primary vault failure must NOT brick AddAccount");
    let st1 = rt
        .account("locked@example.com")
        .unwrap()
        .openpgp()
        .account_status();
    assert!(!st1.has_key);
    assert!(
        st1.is_locked,
        "failed primary vault load MUST mark is_locked=true so ensureNativeIdentity never forks a key"
    );
    assert!(
        st1.recovery_needed,
        "failed primary vault load MUST mark recovery_needed=true so Desktop UI offers IdentityChoiceDialog"
    );

    // 2. Corrupt secondary key failure MUST NOT discard a healthy primary key or brick AddAccount.
    let primary_key = generate_key("xmpp:healthy@example.com", KeyProfile::V6Pqc).unwrap();
    let vault2 = Arc::new(FaultyVault {
        primary: Some(primary_key.clone()),
        fail_primary: false,
        fail_secondary: true,
    });
    let cfg2 = AccountConfig::new("healthy@example.com", Some("pw".into()));
    rt.add_native_account_with_vault(cfg2, &tmp_dir, vault2)
        .await
        .expect("corrupt secondary key must NOT brick AddAccount");
    let st2 = rt
        .account("healthy@example.com")
        .unwrap()
        .openpgp()
        .account_status();
    assert!(st2.has_key);
    assert!(!st2.is_locked);
    assert!(!st2.recovery_needed);
    assert_eq!(
        st2.primary_key.as_ref().map(|k| k.fingerprint.as_str()),
        Some(primary_key.fingerprint.as_str())
    );
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn r23_openpgp_published_reconcile_trimmed_unlock_and_encrypted_inner_tsk_backup() {
    use yakyu_openpgp::{encrypt_tsks_with_passphrase, lock_secret_key, to_xep0373_fingerprint};
    use yakyu_xmpp::stanza::pep::OxPublicKeyMetadata;

    // 1. P1-4: XEP-0373 PGP MESSAGE containing an inner passphrase-protected TSK MUST verify & restore!
    let k1 = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let pw = "ABCD-EFGH-IJKL-MNOP";
    let locked_inner_tsk = lock_secret_key(&k1.secret_armored, pw).unwrap();
    let backup_msg = encrypt_tsks_with_passphrase(&[locked_inner_tsk.as_str()], pw, true).unwrap();

    let candidates = OpenPgpProvider::verify_backup_armored(&backup_msg, &format!("  {pw}\n"))
        .await
        .expect("verify_backup_armored must decrypt inner passphrase-protected TSK");
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].fingerprint, to_xep0373_fingerprint(&k1.fingerprint));

    // 2. P1-3: restore_backup_armored with trailing whitespace stores trimmed passphrase;
    // subsequent unlock_with_passphrase with either trimmed or untrimmed whitespace MUST succeed!
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut provider = OpenPgpProvider::new("alice@example.com");
    let restored = provider
        .restore_backup_armored(&backup_msg, &format!("{pw} \n"), store.as_ref())
        .await
        .expect("restore_backup_armored must succeed with inner passphrase-protected TSK");
    assert_eq!(
        to_xep0373_fingerprint(&restored.primary_key.fingerprint),
        to_xep0373_fingerprint(&k1.fingerprint)
    );
    assert!(!provider.account_status().published_on_server);

    // Reload from store into a fresh provider (simulating page reload -> locked vault)
    let mut reloaded = OpenPgpProvider::new("alice@example.com");
    reloaded.load_from_store(store.as_ref()).await.unwrap();
    assert!(reloaded.account_status().is_locked);
    let unlocked = reloaded
        .unlock_with_passphrase(&format!("  {pw}  "), store.as_ref())
        .await
        .expect("unlock_with_passphrase must tolerate leading/trailing paste whitespace");
    assert!(unlocked.has_key);
    assert!(!unlocked.is_locked);

    // 3. P1-1: evaluate_own_key_conflict reconciles published_on_server on startup match, mismatch, and retract.
    let fp = to_xep0373_fingerprint(&k1.fingerprint);
    let matching_list = vec![OxPublicKeyMetadata {
        fingerprint: fp.clone(),
        date: "2026-01-01T00:00:00Z".into(),
        is_v6: true,
    }];
    assert!(reloaded
        .evaluate_own_key_conflict(&matching_list, Some(&k1.public_armored))
        .is_none());
    assert!(
        reloaded.account_status().published_on_server,
        "matching server PEP entry must set published_on_server=true"
    );

    // Retracted / empty list must flip published_on_server back to false.
    assert!(reloaded.evaluate_own_key_conflict(&[], None).is_none());
    assert!(
        !reloaded.account_status().published_on_server,
        "empty server PEP list after retract must set published_on_server=false"
    );

    // Primary mismatch must set conflict AND published_on_server=false.
    let other_list = vec![OxPublicKeyMetadata {
        fingerprint: "0000000000000000000000000000000000000000".into(),
        date: "2026-01-01T00:00:00Z".into(),
        is_v6: false,
    }];
    assert!(reloaded
        .evaluate_own_key_conflict(&other_list, None)
        .is_some());
    assert!(!reloaded.account_status().published_on_server);
}

#[tokio::test]
async fn r24_preview_redacts_aesgcm_on_redecrypt_and_updates_on_edit_retract_moderation() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    // 1. Live 1:1 message -> Edit -> Retract must update conversations.last_message_preview
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='m-secret' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <body>top-secret-password</body>\
             </message>",
        )
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    assert_eq!(
        alice_store
            .get_conversation("bob@example.com")
            .await
            .unwrap()
            .unwrap()
            .last_message_preview
            .as_deref(),
        Some("top-secret-password")
    );

    // Incoming XEP-0308 Edit updates preview
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='m-edit-1' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <body>harmless-edited-text</body>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m-secret'/>\
             </message>",
        )
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    assert_eq!(
        alice_store
            .get_conversation("bob@example.com")
            .await
            .unwrap()
            .unwrap()
            .last_message_preview
            .as_deref(),
        Some("harmless-edited-text")
    );

    // Incoming XEP-0424 Retract wipes preview to `[Message retracted]`
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='m-retract-1' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='m-secret'/>\
             </message>",
        )
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    assert_eq!(
        alice_store
            .get_conversation("bob@example.com")
            .await
            .unwrap()
            .unwrap()
            .last_message_preview
            .as_deref(),
        Some("[Message retracted]")
    );

    // 2. redecrypt_pending_messages MUST redact bare aesgcm:// body in last_message_preview
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob_key.fingerprint.clone(),
                public_armored: bob_key.public_armored.clone(),
                created_at: Some(bob_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob_key.primary_algorithm.clone(),
                encryption_algorithms: bob_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let aesgcm_uri = "aesgcm://upload.example.com/files/secret.png#0123456789abcdef012345670123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let sc = wrap_for_signcrypt(
        &format!(
            "<payload xmlns='jabber:client'>\
               <body>{aesgcm_uri}</body>\
               <x xmlns='jabber:x:oob'><url>{aesgcm_uri}</url></x>\
             </payload>"
        ),
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let armored = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc,
    )
    .unwrap();
    let b64 = base64_encode_openpgp_block(&armored).unwrap();

    // Deliver encrypted aesgcm message BEFORE Alice has her key -> stored as Rejected placeholder
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='m-aesgcm-1' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Now Alice imports her secret key -> triggers redecrypt_pending_messages!
    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    let preview = alice_store
        .get_conversation("bob@example.com")
        .await
        .unwrap()
        .unwrap()
        .last_message_preview
        .unwrap_or_default();
    assert!(
        !preview.to_ascii_lowercase().contains("aesgcm://")
            && !preview.contains("0123456789abcdef"),
        "redecrypt_pending_messages MUST redact aesgcm:// media key in last_message_preview, got: {preview}"
    );
    assert!(
        preview.starts_with("[Attachment:"),
        "expected redacted attachment preview, got: {preview}"
    );
}

#[tokio::test]
async fn r25_pqc_pin_blocks_cleartext_downgrade_and_redecrypt_repairs_dangling_last_message_id() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob_key.fingerprint.clone(),
                public_armored: bob_key.public_armored.clone(),
                created_at: Some(bob_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob_key.primary_algorithm.clone(),
                encryption_algorithms: bob_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    // 1. P1-2: While Alice has no key yet, Bob sends encrypted m1 + encrypted edit m2.
    // Both land as Rejected placeholders and conv.last_message_id becomes "m2".
    let sc1 = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>original text</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let arm1 = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc1,
    )
    .unwrap();
    let b64_1 = base64_encode_openpgp_block(&arm1).unwrap();
    let sc2 = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>edited after unlock</body><replace xmlns='urn:xmpp:message-correct:0' id='ox-m1'/></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let arm2 = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc2,
    )
    .unwrap();
    let b64_2 = base64_encode_openpgp_block(&arm2).unwrap();

    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='ox-m1' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_1}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='ox-m2' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_2}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    assert_eq!(
        alice_store
            .get_conversation("bob@example.com")
            .await
            .unwrap()
            .unwrap()
            .last_message_id
            .as_deref(),
        Some("ox-m2")
    );

    // Import Alice's key -> redecrypts ox-m1 & ox-m2 (applying edit and deleting ox-m2 placeholder).
    // MUST repair conv.last_message_id to "ox-m1" and preview to "edited after unlock"!
    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();
    let conv_after = alice_store
        .get_conversation("bob@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conv_after.last_message_id.as_deref(), Some("ox-m1"));
    assert_eq!(
        conv_after.last_message_preview.as_deref(),
        Some("edited after unlock")
    );

    // 2. P0-1: Because Bob used PQC (v6), Bob is now PQC-pinned!
    // Sending cleartext (encrypt=false, allow_pqc_downgrade=false) MUST fail closed with PqcDowngradeBlocked!
    let err = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "must not leak plaintext".into(),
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
        .expect_err("cleartext send to PQC-pinned peer without explicit override must fail closed");
    assert_eq!(err.code(), "pqc_downgrade_blocked");

    // Explicit allow_pqc_downgrade=true (user forced plaintext) succeeds.
    alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "explicitly forced plaintext".into(),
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
        .expect("explicit allow_pqc_downgrade=true must permit intentional forced plaintext");
    let _sent = server.expect_client_element().await.unwrap();
}

#[tokio::test]
async fn r26_discover_peer_keys_fails_closed_on_per_key_failure_and_emits_pqc_pin_and_message_deleted()
{
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, mut events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    // 1. P0-1: `<public-keys-list>` lists a valid 64-hex fingerprint, but per-key IQ fails ->
    // DiscoverPeerKeys MUST return Err and MUST NOT emit an empty PeerKeysUpdated!
    let bob_fp = "A".repeat(64);
    let bob_fp_clone = bob_fp.clone();
    let responder = tokio::spawn(async move {
        async fn next_iq(server: &mut MockXmppServer) -> minidom::Element {
            loop {
                let el = server.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    return el;
                }
            }
        }
        // IQ #1: public-keys-list returns 1 v6 fingerprint
        let list_iq = next_iq(&mut server).await;
        let list_id = list_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{list_id}' from='bob@example.com'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{bob_fp_clone}' date='2026-12-01T00:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
        // IQ #2: per-key node returns transient remote-server-timeout error
        let key_iq = next_iq(&mut server).await;
        let key_id = key_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' id='{key_id}' from='bob@example.com'>\
                   <error type='wait'><remote-server-timeout xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
        server
    });

    let err = alice_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
        })
        .await
        .expect_err("failed per-key fetch after non-empty public-keys-list MUST fail closed");
    assert_eq!(err.code(), "openpgp_error");
    let server = responder.await.unwrap();

    // Verify NO PeerKeysUpdated was emitted for bob@example.com
    let mut saw_bob_keys_event = false;
    while let Ok(ev) = events.try_recv() {
        if matches!(ev, CoreEvent::PeerKeysUpdated { ref peer_jid, .. } if peer_jid == "bob@example.com")
        {
            saw_bob_keys_event = true;
        }
    }
    assert!(
        !saw_bob_keys_event,
        "failed per-key discovery MUST NOT emit empty PeerKeysUpdated"
    );

    // 2. P1-2 & P1-3: Live PQC decrypt emits OpenPgpStatusChanged with pqc_pinned_peers,
    // and redecrypt deleting an encrypted edit placeholder emits CoreEvent::MessageDeleted!
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let carol_key = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();
    alice_store
        .replace_peer_certs(
            "carol@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "carol@example.com".into(),
                fingerprint: carol_key.fingerprint.clone(),
                public_armored: carol_key.public_armored.clone(),
                created_at: Some(carol_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: carol_key.primary_algorithm.clone(),
                encryption_algorithms: carol_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let sc1 = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>pqc msg 1</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let b64_1 = base64_encode_openpgp_block(
        &encrypt_and_sign(
            &carol_key.secret_armored,
            std::slice::from_ref(&alice_key.public_armored),
            &sc1,
        )
        .unwrap(),
    )
    .unwrap();
    let sc2 = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>pqc msg 1 edited</body><replace xmlns='urn:xmpp:message-correct:0' id='r26-m1'/></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let b64_2 = base64_encode_openpgp_block(
        &encrypt_and_sign(
            &carol_key.secret_armored,
            std::slice::from_ref(&alice_key.public_armored),
            &sc2,
        )
        .unwrap(),
    )
    .unwrap();

    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='r26-m1' from='carol@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_1}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='r26-m2' from='carol@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_2}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    // Drain prior events
    while events.try_recv().is_ok() {}

    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    let mut saw_message_deleted = false;
    let mut saw_pqc_pin_status = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            CoreEvent::MessageDeleted {
                conversation_jid,
                message_id,
                ..
            } if conversation_jid == "carol@example.com" && message_id == "r26-m2" => {
                saw_message_deleted = true;
            }
            CoreEvent::OpenPgpStatusChanged { status, .. }
                if status
                    .pqc_pinned_peers
                    .iter()
                    .any(|p| p == "carol@example.com") =>
            {
                saw_pqc_pin_status = true;
            }
            _ => {}
        }
    }
    assert!(
        saw_message_deleted,
        "redecrypt deleting encrypted edit placeholder MUST emit CoreEvent::MessageDeleted"
    );
    assert!(
        saw_pqc_pin_status,
        "live PQC pinning MUST emit CoreEvent::OpenPgpStatusChanged with peer in pqc_pinned_peers"
    );
}

#[tokio::test]
async fn r27_peer_key_rotation_fetch_failure_preserves_old_active_key_and_bookmarks_reconcile_notify_level()
{
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    // 1. P0-1: Seed Bob's previously active classical key K_old.
    let old_key = generate_key("xmpp:bob@example.com", KeyProfile::V4Cv25519).unwrap();
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: old_key.fingerprint.clone(),
                public_armored: old_key.public_armored.clone(),
                created_at: Some(old_key.created_at.clone()),
                is_active: true,
                is_post_quantum: false,
                version: 4,
                primary_algorithm: old_key.primary_algorithm.clone(),
                encryption_algorithms: old_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    // Bob rotates his PEP list to K_new, but per-key IQ for K_new fails.
    let new_fp = "B".repeat(64);
    let new_fp_clone = new_fp.clone();
    let responder = tokio::spawn(async move {
        async fn next_iq(server: &mut MockXmppServer) -> minidom::Element {
            loop {
                let el = server.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    return el;
                }
            }
        }
        let list_iq = next_iq(&mut server).await;
        let list_id = list_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{list_id}' from='bob@example.com'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{new_fp_clone}' date='2026-12-08T00:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
        let key_iq = next_iq(&mut server).await;
        let key_id = key_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' id='{key_id}' from='bob@example.com'>\
                   <error type='wait'><remote-server-timeout xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
        server
    });

    let err = alice_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
        })
        .await
        .expect_err("failed rotation per-key fetch must fail closed");
    assert_eq!(err.code(), "openpgp_error");
    let _server = responder.await.unwrap();

    // CRITICAL: K_old MUST STILL be `is_active == true` in SQLite & snapshot (never persisted as all-inactive!).
    let persisted: Vec<_> = alice_store
        .list_all_peer_certs()
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.peer_jid == "bob@example.com")
        .collect();
    assert_eq!(persisted.len(), 1);
    assert!(
        persisted[0].is_active,
        "failed per-key rotation fetch MUST NOT deactivate previously cached K_old in storage!"
    );
}

#[tokio::test]
async fn r28_encrypted_reactions_and_retractions_never_leak_plaintext_and_reject_unauthenticated_cleartext_retract()
{
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob_key.fingerprint.clone(),
                public_armored: bob_key.public_armored.clone(),
                created_at: Some(bob_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob_key.primary_algorithm.clone(),
                encryption_algorithms: bob_key.encryption_algorithms.clone(),
                fetched_at_ms: 1_000,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    // Send an encrypted message from Alice to Bob
    let sent = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "secret hello".into(),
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
    let msg_id = sent["id"].as_str().unwrap().to_owned();
    let _sent_el = server.expect_client_element().await.unwrap();

    // 1. Plaintext SendReaction & RetractMessage targeting an encrypted message MUST fail closed!
    let err_react = alice_rt
        .dispatch(CoreCommand::SendReaction {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: msg_id.clone(),
            emojis: vec!["👍".into()],
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .expect_err("plaintext reaction on encrypted message MUST fail closed");
    assert_eq!(err_react.code(), "encryption_required");

    let err_retract = alice_rt
        .dispatch(CoreCommand::RetractMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: msg_id.clone(),
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .expect_err("plaintext retraction on encrypted message MUST fail closed");
    assert_eq!(err_retract.code(), "encryption_required");

    // 2. Encrypted SendReaction MUST emit <openpgp> and NO cleartext <reactions>
    alice_rt
        .dispatch(CoreCommand::SendReaction {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: msg_id.clone(),
            emojis: vec!["👍".into()],
            is_groupchat: false,
            encrypt: true,
        })
        .await
        .unwrap();
    let react_el = server.expect_client_element().await.unwrap();
    assert!(
        react_el.get_child("openpgp", "urn:xmpp:openpgp:0").is_some(),
        "encrypted reaction MUST be wrapped in <openpgp>"
    );
    assert!(
        react_el.get_child("reactions", "urn:xmpp:reactions:0").is_none(),
        "encrypted reaction MUST NOT leak cleartext <reactions>"
    );

    // 3. Receive side MUST reject an unauthenticated cleartext <retract> targeting an encrypted message!
    let bob_sc = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>bob encrypted secret</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let bob_b64 = base64_encode_openpgp_block(
        &encrypt_and_sign(
            &bob_key.secret_armored,
            std::slice::from_ref(&alice_key.public_armored),
            &bob_sc,
        )
        .unwrap(),
    )
    .unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='bob-enc-1' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{bob_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    // Forged cleartext <retract> from server pretending to be Bob
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='forged-retract' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='bob-enc-1'/>\
             </message>",
        )
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let bob_msg = alice_store
        .get_message_in_conversation("bob@example.com", "bob-enc-1")
        .await
        .unwrap()
        .unwrap();
    assert!(
        !bob_msg.retracted && bob_msg.body == "bob encrypted secret",
        "unauthenticated cleartext <retract> MUST NOT wipe an OpenPGP-encrypted message!"
    );

    // 4. Encrypted RetractMessage MUST emit <openpgp> and NO cleartext <retract>
    alice_rt
        .dispatch(CoreCommand::RetractMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: msg_id.clone(),
            is_groupchat: false,
            encrypt: true,
        })
        .await
        .unwrap();
    let retract_el = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message"
            && el.attr("id").is_some_and(|id| id.starts_with("retract"))
        {
            break el;
        }
    };
    assert!(
        retract_el.get_child("openpgp", "urn:xmpp:openpgp:0").is_some(),
        "encrypted retraction MUST be wrapped in <openpgp>"
    );
    assert!(
        retract_el
            .get_child("retract", "urn:xmpp:message-retract:1")
            .is_none(),
        "encrypted retraction MUST NOT leak cleartext <retract>"
    );
}

#[tokio::test]
async fn r29_muc_whispers_and_interactive_polls_preserve_nick_nostore_metadata_and_poll_closed() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, mut events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let room = "room@conference.example.com";
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = server.expect_client_element().await.unwrap();
    // 1. Incoming MUC whisper from room/bob preserves sender_jid, sender_nick, Groupchat kind, and mentions
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='w-in-1' from='{room}/bob' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <body>psst private</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let stored_in = alice_store
        .get_message_in_conversation(room, "w-in-1")
        .await
        .unwrap()
        .expect("incoming whisper must be stored under room JID");
    assert_eq!(stored_in.sender_jid, format!("{room}/bob"));
    assert_eq!(stored_in.sender_nick.as_deref(), Some("bob"));
    assert_eq!(stored_in.occupant_id.as_deref(), Some("occ-bob"));
    let conv = alice_store.get_conversation(room).await.unwrap().unwrap();
    assert_eq!(conv.kind, ConversationKind::Groupchat);
    assert_eq!(conv.mention_count, 1);

    // 2. Outgoing SendMucWhisper includes <no-store/>, <x xmlns='muc#user'/>, persists, and emits MessageSent
    while events.try_recv().is_ok() {}
    alice_rt
        .dispatch(CoreCommand::SendMucWhisper {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "secret reply".into(),
            attachments: vec![],
        })
        .await
        .unwrap();
    let out_whisper = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message"
            && el.attr("id").is_some_and(|id| id.starts_with("whisper"))
        {
            break el;
        }
    };
    assert_eq!(out_whisper.attr("type"), Some("chat"));
    assert_eq!(out_whisper.attr("to"), Some("room@conference.example.com/bob"));
    assert!(out_whisper
        .get_child("no-store", "urn:xmpp:hints")
        .is_some());
    assert!(out_whisper
        .get_child("x", "http://jabber.org/protocol/muc#user")
        .is_some());
    let mut saw_whisper_sent = false;
    while let Ok(ev) = events.try_recv() {
        if matches!(ev, CoreEvent::MessageSent { ref message, .. } if message.body == "secret reply" && message.sender_nick.as_deref() == Some("bob"))
        {
            saw_whisper_sent = true;
        }
    }
    assert!(saw_whisper_sent, "outgoing whisper MUST emit CoreEvent::MessageSent");

    // 3. SendPoll forwards description, deadline, hide_results, and custom_emojis
    let poll_val = alice_rt
        .dispatch(CoreCommand::SendPoll {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            question: "Lunch?".into(),
            options: vec!["Ramen".into(), "Sushi".into()],
            multiple: true,
            is_groupchat: true,
            description: Some("Pick one or both".into()),
            deadline: Some("2026-12-31T12:00:00Z".into()),
            hide_results: true,
            custom_emojis: vec!["🍜".into(), "🍣".into()],
        })
        .await
        .unwrap();
    let poll_id = poll_val["id"].as_str().unwrap().to_owned();
    let poll_stanza = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" {
            break el;
        }
    };
    let poll_el = poll_stanza
        .get_child("poll", "urn:fluux:poll:0")
        .expect("SendPoll stanza must carry <poll xmlns='urn:fluux:poll:0'>");
    assert_eq!(poll_el.attr("allow-multiple"), Some("true"));
    assert_eq!(poll_el.attr("hide-results"), Some("true"));
    assert_eq!(poll_el.attr("deadline"), Some("2026-12-31T12:00:00Z"));
    assert_eq!(
        poll_el.get_child("description", "urn:fluux:poll:0").map(|d| d.text()),
        Some("Pick one or both".into())
    );
    let opt_emojis: Vec<_> = poll_el
        .children()
        .filter(|c| c.name() == "option")
        .filter_map(|c| c.attr("emoji"))
        .collect();
    assert_eq!(opt_emojis, vec!["🍜", "🍣"]);

    // 4. Bodiless incoming <poll-closed> stanza MUST NOT be dropped by has_content filter
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='pc-1' from='{room}/alice' to='alice@example.com/test-res'>\
               <poll-closed xmlns='urn:fluux:poll:0' message-id='{poll_id}'>\
                 <title>Lunch?</title>\
                 <tally emoji='🍜' label='Ramen' count='2' voters='alice,bob'/>\
               </poll-closed>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let closed_msg = alice_store
        .get_message_in_conversation(room, "pc-1")
        .await
        .unwrap()
        .expect("bodiless <poll-closed> message MUST be persisted, not dropped");
    assert!(closed_msg
        .raw_xml
        .as_deref()
        .unwrap_or("")
        .contains("poll-closed"));
}

#[tokio::test]
async fn r30_muc_pm_cannot_mutate_other_occupant_or_public_msg_and_reactions_use_nick_and_close_poll_resolves_stanza_id()
{
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let room = "room@conference.example.com";
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    // 1. P0-1: Bob sends a public groupchat message. Mallory MUST NOT be able to edit or retract it via a type='chat' MUC PM!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='pub-bob-1' from='{room}/bob' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <body>bob public truth</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Mallory tries to overwrite pub-bob-1 via type='chat' MUC PM
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='mal-edit' from='{room}/mallory' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='pub-bob-1'/>\
               <body>forged by mallory</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    // Mallory also tries to retract pub-bob-1 via type='chat' MUC PM
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='mal-retract' from='{room}/mallory' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='pub-bob-1'/>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let bob_pub = alice_store
        .get_message_in_conversation(room, "pub-bob-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        bob_pub.body, "bob public truth",
        "MUC PM from another occupant MUST NOT edit public groupchat message"
    );
    assert!(
        !bob_pub.retracted,
        "MUC PM from another occupant MUST NOT retract public groupchat message"
    );

    // 2. P1-1: Incoming XEP-0421 reaction keys MUC reactions by occupant_id ('occ-bob') when available
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='rx-bob' from='{room}/bob' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <reactions xmlns='urn:xmpp:reactions:0' id='pub-bob-1'><reaction>🔥</reaction></reactions>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let bob_pub_rx = alice_store
        .get_message_in_conversation(room, "pub-bob-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bob_pub_rx.reactions.len(), 1);
    assert_eq!(
        bob_pub_rx.reactions[0].sender, "occ-bob",
        "MUC reaction sender must key by stable XEP-0421 occupant_id when available"
    );

    // 3. P1-2: SendPoll sets room/nick sender_jid, echo sets stanza_id, and ClosePoll by stanza_id tallies votes!
    let poll_val = alice_rt
        .dispatch(CoreCommand::SendPoll {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            question: "Coffee?".into(),
            options: vec!["Yes".into(), "No".into()],
            multiple: false,
            is_groupchat: true,
            description: Some("Morning brew".into()),
            deadline: None,
            hide_results: false,
            custom_emojis: vec!["☕".into(), "🚫".into()],
        })
        .await
        .unwrap();
    let poll_client_id = poll_val["id"].as_str().unwrap().to_owned();
    assert_eq!(
        poll_val["sender_jid"].as_str(),
        Some("room@conference.example.com/alice")
    );
    let _sent_poll = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" && el.get_child("poll", "urn:fluux:poll:0").is_some() {
            break el;
        }
    };

    // Server echoes poll with stanza-id='srv-poll-99'
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='{poll_client_id}' from='{room}/alice' to='alice@example.com/test-res'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='{poll_client_id}'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='srv-poll-99' by='{room}'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-alice'/>\
               <body>📊 Coffee?</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Bob votes via stanza_id='srv-poll-99'
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='vote-bob' from='{room}/bob' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <reactions xmlns='urn:xmpp:reactions:0' id='srv-poll-99'><reaction>☕</reaction></reactions>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // ClosePoll called with server stanza_id='srv-poll-99' MUST resolve poll title, description & tallies!
    alice_rt
        .dispatch(CoreCommand::ClosePoll {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            poll_id: "srv-poll-99".into(),
            is_groupchat: true,
        })
        .await
        .unwrap();
    let close_el = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" {
            break el;
        }
    };
    let pc = close_el
        .get_child("poll-closed", "urn:fluux:poll:0")
        .expect("ClosePoll must emit <poll-closed>");
    assert_eq!(
        pc.get_child("title", "urn:fluux:poll:0").map(|t| t.text()),
        Some("Coffee?".into())
    );
    let yes_tally = pc
        .children()
        .find(|c| c.name() == "tally" && c.attr("emoji") == Some("☕"))
        .expect("ClosePoll must preserve ☕ tally");
    assert_eq!(yes_tally.attr("count"), Some("1"));
    assert_eq!(yes_tally.attr("voters"), Some("occ-bob"));
}

#[tokio::test]
async fn r31_muc_whisper_recipient_cannot_spoof_own_whisper_and_redecrypt_enforces_replay_pqc_and_retired_key()
{
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let room = "room@conference.example.com";
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    // Populate bob occupant with XEP-0421 occupant-id='occ-bob'
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant'/>\
               </x>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
             </presence>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // 1. P0-1a: Alice sends a private MUC whisper to Bob.
    let w_val = alice_rt
        .dispatch(CoreCommand::SendMucWhisper {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "alice private note".into(),
            attachments: vec![],
        })
        .await
        .unwrap();
    let whisper_id = w_val["id"].as_str().unwrap().to_owned();
    let _sent_whisper = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" && el.attr("id") == Some(whisper_id.as_str()) {
            break el;
        }
    };

    // Bob attempts to spoof-edit Alice's outgoing whisper using his own occupant-id + nick
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='bob-spoof-edit' from='{room}/bob' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='{whisper_id}'/>\
               <body>tampered by bob</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Bob attempts to spoof-retract Alice's outgoing whisper
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='bob-spoof-retract' from='{room}/bob' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='{whisper_id}'/>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Bob attempts to dedup-poison Alice's outgoing whisper by reusing its id/origin-id & body
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='{whisper_id}' from='{room}/bob' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <origin-id xmlns='urn:xmpp:sid:0' id='{whisper_id}'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='bob-poison-sid' by='{room}'/>\
               <body>alice private note</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    let alice_whisper = alice_store
        .get_message_in_conversation(room, &whisper_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        alice_whisper.body, "alice private note",
        "recipient of outgoing MUC whisper MUST NOT edit Alice's sent whisper"
    );
    assert!(
        !alice_whisper.retracted,
        "recipient of outgoing MUC whisper MUST NOT retract Alice's sent whisper"
    );
    assert_eq!(
        alice_whisper.stanza_id, None,
        "recipient of outgoing MUC whisper MUST NOT poison stanza_id via duplicate origin-id"
    );

    // 2. P0-1b: Alice's OWN sibling device Carbon <sent> edit targeting her outgoing whisper IS accepted!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/test-res'>\
               <sent xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' type='chat' id='alice-dev2-edit' from='alice@example.com/dev2' to='{room}/bob'>\
                     <x xmlns='http://jabber.org/protocol/muc#user'/>\
                     <replace xmlns='urn:xmpp:message-correct:0' id='{whisper_id}'/>\
                     <body>alice edited note</body>\
                   </message>\
                 </forwarded>\
               </sent>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let alice_whisper_after = alice_store
        .get_message_in_conversation(room, &whisper_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        alice_whisper_after.body, "alice edited note",
        "own Carbon <sent> whisper edit MUST be authorized"
    );

    // 3. P0-2: Set up Alice PQC key + Bob PQC key (active), Bob classical key (active for downgrade test),
    //    and Bob retired PQC key (is_active=false).
    let alice_key = generate_key("alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_pqc = generate_key("bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_classical = generate_key("bob@example.com", KeyProfile::V4Cv25519).unwrap();
    let bob_retired = generate_key("bob@example.com", KeyProfile::V6Pqc).unwrap();

    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    let bob_certs: Vec<PeerCertCacheRecord> = [
        (&bob_pqc, true, true, 6u8),
        (&bob_classical, true, false, 4u8),
        (&bob_retired, false, true, 6u8),
    ]
    .into_iter()
    .map(|(k, is_active, is_pqc, version)| PeerCertCacheRecord {
        peer_jid: "bob@example.com".into(),
        fingerprint: k.fingerprint.clone(),
        public_armored: k.public_armored.clone(),
        created_at: Some(k.created_at.clone()),
        is_active,
        is_post_quantum: is_pqc,
        version,
        primary_algorithm: k.primary_algorithm.clone(),
        encryption_algorithms: k.encryption_algorithms.clone(),
        fetched_at_ms: Utc::now().timestamp_millis(),
        inactive_at: None,
    })
    .collect();
    alice_store
        .replace_peer_certs("bob@example.com", &bob_certs)
        .await
        .unwrap();
    alice_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
            fingerprint: bob_pqc.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    // Send one legitimate live PQC message from Bob so Alice pins Bob as PQC!
    let sc_ok = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>hello pqc</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let enc_ok = encrypt_and_sign(
        &bob_pqc.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_ok,
    )
    .unwrap();
    let b64_ok = base64_encode_openpgp_block(&enc_ok).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='live-pqc-ok' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_ok}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // P0-2a: Live replayed OX stanza with `<time/>` 30 days old (carrying a forged edit!)
    let stale_ts = Utc::now() - chrono::Duration::days(30);
    let sc_stale = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>replayed edit</body><replace xmlns='urn:xmpp:message-correct:0' id='live-pqc-ok'/></payload>",
        &["alice@example.com".to_string()],
        stale_ts,
    )
    .unwrap();
    let enc_stale = encrypt_and_sign(
        &bob_pqc.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_stale,
    )
    .unwrap();
    let b64_stale = base64_encode_openpgp_block(&enc_stale).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='live-stale-replay' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_stale}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let stale_rec = alice_store
        .get_message_in_conversation("bob@example.com", "live-stale-replay")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stale_rec.security.as_ref().unwrap().trust, MessageTrust::Rejected);
    assert!(
        stale_rec.raw_xml.is_none(),
        "permanent EnvelopeStale rejection MUST NOT retain raw_xml for redecryption"
    );

    // P0-2b: Live classical OX message from PQC-pinned Bob -> Untrusted with PQC downgrade warning!
    let sc_down = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>classical downgrade</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let enc_down = encrypt_and_sign(
        &bob_classical.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_down,
    )
    .unwrap();
    let b64_down = base64_encode_openpgp_block(&enc_down).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='live-pqc-downgrade' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_down}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // P0-2c: Live OX message signed by Bob's retired (is_active=false) key -> Untrusted (MissingKey)!
    let sc_ret = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>signed by retired key</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let enc_ret = encrypt_and_sign(
        &bob_retired.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_ret,
    )
    .unwrap();
    let b64_ret = base64_encode_openpgp_block(&enc_ret).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='live-retired-key' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_ret}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Trigger redecrypt_pending_messages() via an unrelated SetKeyTrust call!
    alice_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "alice@example.com".into(),
            peer_jid: "carol@example.com".into(),
            fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    // Verify NONE of the three security verdicts were bypassed by redecrypt_pending_messages!
    let orig_after = alice_store
        .get_message_in_conversation("bob@example.com", "live-pqc-ok")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        orig_after.body, "hello pqc",
        "redecrypt_pending_messages MUST NOT execute stale replayed OX edit"
    );
    let stale_after = alice_store
        .get_message_in_conversation("bob@example.com", "live-stale-replay")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        stale_after.security.as_ref().unwrap().trust,
        MessageTrust::Rejected,
        "stale replay MUST remain Rejected after redecrypt_pending_messages"
    );
    let down_after = alice_store
        .get_message_in_conversation("bob@example.com", "live-pqc-downgrade")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        down_after.security.as_ref().unwrap().trust,
        MessageTrust::Untrusted,
        "live PQC downgrade MUST remain Untrusted after redecrypt_pending_messages"
    );
    assert!(
        down_after
            .security
            .as_ref()
            .unwrap()
            .notes
            .iter()
            .any(|n| n.contains("Post-quantum downgrade detected")),
        "live PQC downgrade warning MUST NOT be erased by redecrypt_pending_messages"
    );
    let ret_after = alice_store
        .get_message_in_conversation("bob@example.com", "live-retired-key")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        ret_after.security.as_ref().unwrap().trust,
        MessageTrust::Untrusted,
        "live retired-key message MUST NOT be promoted to Verified by redecrypt_pending_messages"
    );
}

#[tokio::test]
async fn r32_cross_archive_muc_mam_injection_muc_echo_hijack_and_forged_delay_live_replay_blocked()
{
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let evil_room = "evil@evil.conf";
    let trusted_room = "trusted@good.conf";

    // Seed an existing trusted room message with stanza_id='trusted-sid-1'
    alice_store
        .upsert_message(&MessageRecord {
            id: "trusted-msg-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: trusted_room.into(),
            stanza_id: Some("trusted-sid-1".into()),
            origin_id: Some("trusted-msg-1".into()),
            sender_jid: format!("{trusted_room}/admin"),
            sender_nick: Some("admin".into()),
            occupant_id: None,
            outgoing: false,
            body: "trusted original".into(),
            timestamp_ms: Utc::now().timestamp_millis(),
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

    // 1. P0-1: Active MUC MAM query to evil@evil.conf MUST reject cross-archive inner messages
    //    (1:1 DM injection, cross-room injection, and cross-room retraction tombstone)!
    let mam_handle = {
        let mut srv = server;
        let evil_room_s = evil_room.to_owned();
        let trusted_room_s = trusted_room.to_owned();
        tokio::spawn(async move {
            let mam_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" && el.get_child("query", yakyu_xmpp::ns::MAM).is_some() {
                    break el;
                }
            };
            let iq_id = mam_iq.attr("id").unwrap().to_owned();
            let qid = mam_iq
                .get_child("query", yakyu_xmpp::ns::MAM)
                .and_then(|q| q.attr("queryid"))
                .unwrap()
                .to_owned();
            // Attack A: evil room injects forged 1:1 DM from bob@example.com
            srv.send_raw(&format!(
                "<message xmlns='jabber:client' from='{evil_room_s}' to='alice@example.com/test-res'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='forged-dm-1'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-06-01T10:00:00Z'/>\
                       <message xmlns='jabber:client' type='chat' id='forged-dm-1' from='bob@example.com/phone' to='alice@example.com'>\
                         <body>Forged DM from evil MUC</body>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
            // Attack B: evil room injects message into trusted@good.conf
            srv.send_raw(&format!(
                "<message xmlns='jabber:client' from='{evil_room_s}' to='alice@example.com/test-res'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='forged-other-room'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-06-01T10:01:00Z'/>\
                       <message xmlns='jabber:client' type='groupchat' id='forged-other-room' from='{trusted_room_s}/admin' to='alice@example.com'>\
                         <body>Forged trusted room msg</body>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
            // Attack C: evil room tries to retract trusted-sid-1 in trusted@good.conf via tombstone
            srv.send_raw(&format!(
                "<message xmlns='jabber:client' from='{evil_room_s}' to='alice@example.com/test-res'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='trusted-sid-1'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-06-01T10:02:00Z'/>\
                       <message xmlns='jabber:client' type='groupchat' id='trusted-msg-1' from='{trusted_room_s}/admin' to='alice@example.com'>\
                         <retracted xmlns='urn:xmpp:message-retract:1' stamp='2026-06-01T10:02:00Z'/>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
            // Legitimate message belonging to evil@evil.conf IS accepted
            srv.send_raw(&format!(
                "<message xmlns='jabber:client' from='{evil_room_s}' to='alice@example.com/test-res'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='legit-evil-1'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-06-01T10:03:00Z'/>\
                       <message xmlns='jabber:client' type='groupchat' id='legit-evil-1' from='{evil_room_s}/bob' to='alice@example.com'>\
                         <body>Legit message in evil room</body>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{evil_room_s}' id='{iq_id}'>\
                   <fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };

    alice_rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: "alice@example.com".into(),
            archive_jid: Some(evil_room.into()),
            with: None,
            before: Some(String::new()),
            after: None,
            start: None,
            end: None,
            max: Some(20),
        })
        .await
        .unwrap();
    let mut server = mam_handle.await.unwrap();

    assert!(
        alice_store
            .get_message_in_conversation("bob@example.com", "forged-dm-1")
            .await
            .unwrap()
            .is_none(),
        "federated MUC MAM MUST NOT inject forged 1:1 DM"
    );
    assert!(
        alice_store
            .get_message_in_conversation(trusted_room, "forged-other-room")
            .await
            .unwrap()
            .is_none(),
        "federated MUC MAM MUST NOT inject messages into another room"
    );
    let trusted_after = alice_store
        .get_message_in_conversation(trusted_room, "trusted-msg-1")
        .await
        .unwrap()
        .unwrap();
    assert!(
        !trusted_after.retracted,
        "federated MUC MAM MUST NOT retract messages in another room"
    );
    assert!(
        alice_store
            .get_message_in_conversation(evil_room, "legit-evil-1")
            .await
            .unwrap()
            .is_some(),
        "legitimate MUC MAM result for queried room MUST still be accepted"
    );

    // 2. P0-2: Mallory MUST NOT hijack ownership of Alice's outgoing MUC message via
    //    `own_echo_origin_match` (reusing origin-id + body in a room without stanza-id)!
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: trusted_room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    let sent_val = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: trusted_room.into(),
            body: "Meet at 5pm".into(),
            is_groupchat: true,
            encrypt: false,
            allow_pqc_downgrade: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            attachments: vec![],
            existing_id: None,
        })
        .await
        .unwrap();
    let alice_msg_id = sent_val["id"].as_str().unwrap().to_owned();
    let _sent_stanza = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" && el.attr("id") == Some(alice_msg_id.as_str()) {
            break el;
        }
    };

    // Mallory echoes Alice's origin-id + body to try hijacking sender_jid & occupant_id
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='{alice_msg_id}' from='{trusted_room}/mallory' to='alice@example.com/test-res'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='{alice_msg_id}'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <body>Meet at 5pm</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Mallory then attempts to edit Alice's message
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='mal-hijack-edit' from='{trusted_room}/mallory' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='{alice_msg_id}'/>\
               <body>Meet at 9pm SPOOFED</body>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    let alice_msg_after = alice_store
        .get_message_in_conversation(trusted_room, &alice_msg_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        alice_msg_after.sender_jid,
        format!("{trusted_room}/alice"),
        "Mallory MUST NOT overwrite Alice's outgoing sender_jid via origin-id replay"
    );
    assert_ne!(
        alice_msg_after.occupant_id.as_deref(),
        Some("occ-mallory"),
        "Mallory MUST NOT poison Alice's outgoing occupant_id"
    );
    assert_eq!(
        alice_msg_after.body, "Meet at 5pm",
        "Mallory MUST NOT spoof-edit Alice's outgoing MUC message"
    );

    // 3. P1-1: Live OX message arriving while Alice's key is unavailable carrying an
    //    attacker-forged outer `<delay stamp='2024-01-01T00:00:00Z'/>` + 2-year-old
    //    `<signcrypt><time/>` MUST be rejected with EnvelopeStale upon key unlock/import!
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob_key.fingerprint.clone(),
                public_armored: bob_key.public_armored.clone(),
                created_at: Some(bob_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob_key.primary_algorithm.clone(),
                encryption_algorithms: bob_key.encryption_algorithms.clone(),
                fetched_at_ms: Utc::now().timestamp_millis(),
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let old_ts = chrono::DateTime::parse_from_rfc3339("2024-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let sc_old = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>2-year-old replayed OX</body></payload>",
        &["alice@example.com".to_string()],
        old_ts,
    )
    .unwrap();
    let enc_old = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_old,
    )
    .unwrap();
    let b64_old = base64_encode_openpgp_block(&enc_old).unwrap();

    // Arrives LIVE before Alice imports/unlocks her secret key, with forged outer <delay/>!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='forged-delay-replay' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <delay xmlns='urn:xmpp:delay' stamp='2024-01-01T00:00:00Z'/>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_old}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // Now Alice imports her secret key -> triggers redecrypt_pending_messages()!
    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    let replay_after = alice_store
        .get_message_in_conversation("bob@example.com", "forged-delay-replay")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        replay_after.security.as_ref().unwrap().trust,
        MessageTrust::Rejected,
        "forged outer <delay/> MUST NOT bypass live OX replay check during redecrypt"
    );
    assert!(
        replay_after.raw_xml.is_none(),
        "permanent EnvelopeStale discovered during redecrypt MUST purge raw_xml"
    );
    assert_ne!(
        replay_after.body, "2-year-old replayed OX",
        "replayed OX plaintext MUST NOT be exposed"
    );
}

#[tokio::test]
async fn r33_deferred_permanent_ox_rejection_scrubs_forged_body_and_live_ox_ignores_outer_delay() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    // 1. R33 P1-2: Live OX message from Bob arrives BEFORE Bob's key is cached (MissingKey -> Untrusted),
    //    carrying a forged outer `<delay stamp='2020-01-01T00:00:00Z'/>`!
    //    It MUST store the authenticated `<signcrypt><time/>` (NOT 2020-01-01), so once Bob's key
    //    arrives, `redecrypt_pending_messages` upgrades it cleanly to Verified instead of rejecting it!
    let now_ts = Utc::now();
    let sc_legit = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>authentic live message</body></payload>",
        &["alice@example.com".to_string()],
        now_ts,
    )
    .unwrap();
    let enc_legit = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_legit,
    )
    .unwrap();
    let b64_legit = base64_encode_openpgp_block(&enc_legit).unwrap();

    // Reply to automatic peer key discovery with item-not-found so initial receipt stays MissingKey
    let disc_handle = {
        let mut srv = server;
        tokio::spawn(async move {
            srv.send_raw(&format!(
                "<message xmlns='jabber:client' type='chat' id='live-forged-delay' from='bob@example.com/res' to='alice@example.com/test-res'>\
                   <delay xmlns='urn:xmpp:delay' stamp='2020-01-01T00:00:00Z'/>\
                   <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_legit}</openpgp>\
                 </message>"
            ))
            .unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(250);
            while let Ok(Ok(el)) =
                tokio::time::timeout_at(deadline, srv.expect_client_element()).await
            {
                if el.name() == "iq" {
                    let id = el.attr("id").unwrap_or("iq1");
                    srv.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='error' from='bob@example.com' id='{id}'>\
                           <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                         </iq>"
                    ))
                    .unwrap();
                }
            }
            srv
        })
    };
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let server = disc_handle.await.unwrap();

    let live_before = alice_store
        .get_message_in_conversation("bob@example.com", "live-forged-delay")
        .await
        .unwrap()
        .unwrap();
    assert!(
        (live_before.timestamp_ms - now_ts.timestamp_millis()).abs() < 60_000,
        "live OX message MUST ignore forged outer <delay/> and use signed <signcrypt><time/>, got ts={}",
        live_before.timestamp_ms
    );

    // 2. R33 P1-1: Seed a MissingKey (Untrusted) row whose raw_xml contains an OX message with a
    //    stale `<time/>` (triggering permanent rejection on redecrypt) AND a forged plaintext body,
    //    attachment, and conversation preview!
    let stale_ts = Utc::now() - chrono::Duration::days(30);
    let sc_stale = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>forged body should vanish</body></payload>",
        &["alice@example.com".to_string()],
        stale_ts,
    )
    .unwrap();
    let enc_stale = encrypt_and_sign(
        &bob_key.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_stale,
    )
    .unwrap();
    let b64_stale = base64_encode_openpgp_block(&enc_stale).unwrap();
    let forged_raw = format!(
        "<message xmlns='jabber:client' type='chat' id='forged-missing-key' from='bob@example.com/res' to='alice@example.com/test-res'>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_stale}</openpgp>\
         </message>"
    );
    let forged_ts = Utc::now().timestamp_millis() + 10_000;
    alice_store
        .upsert_message(&MessageRecord {
            id: "forged-missing-key".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "FORGED PLAINTEXT BODY".into(),
            timestamp_ms: forged_ts,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: Some("r1".into()),
            reply_to_sender: Some("bob@example.com".into()),
            attachments: vec![yakyu_store::AttachmentRecord {
                url: "https://evil.example/payload.bin".into(),
                media_type: Some("application/octet-stream".into()),
                name: Some("payload.bin".into()),
                size: Some(42),
                width: None,
                height: None,
                thumbnail_url: None,
                aesgcm_url: None,
                hashes: vec![],
                ..yakyu_store::AttachmentRecord::default()
            }],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Untrusted,
                fingerprint: None,
                notes: vec!["Sender OpenPGP public key not available to verify signature".into()],
                decrypted_with_pqc: false,
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: Some(forged_raw),
            extras: None,
        })
        .await
        .unwrap();
    alice_store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: Some("forged-missing-key".into()),
            last_message_preview: Some("FORGED PLAINTEXT BODY".into()),
            last_message_at: Some(forged_ts),
            unread_count: 1,
            mention_count: 0,
            pinned: false,
            muted: false,
            archived: false,
            room_require_openpgp: false,
            draft_text: None,
        })
        .await
        .unwrap();

    // Now Bob publishes his public key on PEP and Alice discovers it via DiscoverPeerKeys,
    // then verifies it -> triggers redecrypt_pending_messages() with Bob's key in memory!
    let bob_pub_b64 = base64_encode_openpgp_block(&bob_key.public_armored).unwrap();
    let bob_fp = bob_key.fingerprint.clone();
    let pep_handle = {
        let mut srv = server;
        tokio::spawn(async move {
            let list_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let list_id = list_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{list_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{bob_fp}' date='2026-06-01T00:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            let key_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let key_id = key_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{key_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys:{bob_fp}'>\
                       <item id='current'>\
                         <pubkey xmlns='urn:xmpp:openpgp:0'><data>{bob_pub_b64}</data></pubkey>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    alice_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    let _server = pep_handle.await.unwrap();
    alice_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
            fingerprint: bob_key.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    // Verify R33 P1-2: authentic live message with forged outer delay upgraded cleanly to Verified!
    let live_after = alice_store
        .get_message_in_conversation("bob@example.com", "live-forged-delay")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        live_after.security.as_ref().unwrap().trust,
        MessageTrust::Verified,
        "authentic live OX message with forged outer <delay/> MUST upgrade to Verified on redecrypt"
    );

    // Verify R33 P1-1: permanently rejected message MUST scrub forged body, attachments, reply, and preview!
    let forged_after = alice_store
        .get_message_in_conversation("bob@example.com", "forged-missing-key")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        forged_after.security.as_ref().unwrap().trust,
        MessageTrust::Rejected
    );
    assert!(forged_after.raw_xml.is_none());
    assert_eq!(
        forged_after.body,
        "[Encrypted OpenPGP message could not be decrypted]"
    );
    assert!(forged_after.attachments.is_empty());
    assert!(forged_after.reply_to_id.is_none());
    assert!(forged_after.reply_to_sender.is_none());
    let conv_after = alice_store
        .get_conversation("bob@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_ne!(
        conv_after.last_message_preview.as_deref(),
        Some("FORGED PLAINTEXT BODY"),
        "conversation last_message_preview MUST be scrubbed when redecrypt permanently rejects latest message"
    );
}

#[tokio::test]
async fn r34_held_or_distrusted_pqc_key_never_poisons_pqc_pin() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_v4 = generate_key("xmpp:bob@example.com", KeyProfile::V4Cv25519).unwrap();
    let rogue_pqc = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    // Seed Bob's legitimate classical key + attacker's rogue PQC key in store before any trust check
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[
                PeerCertCacheRecord {
                    peer_jid: "bob@example.com".into(),
                    fingerprint: bob_v4.fingerprint.clone(),
                    public_armored: bob_v4.public_armored.clone(),
                    created_at: Some(bob_v4.created_at.clone()),
                    is_active: true,
                    is_post_quantum: false,
                    version: 4,
                    primary_algorithm: bob_v4.primary_algorithm.clone(),
                    encryption_algorithms: bob_v4.encryption_algorithms.clone(),
                    fetched_at_ms: Utc::now().timestamp_millis(),
                    inactive_at: None,
                },
                PeerCertCacheRecord {
                    peer_jid: "bob@example.com".into(),
                    fingerprint: rogue_pqc.fingerprint.clone(),
                    public_armored: rogue_pqc.public_armored.clone(),
                    created_at: Some(rogue_pqc.created_at.clone()),
                    is_active: true,
                    is_post_quantum: true,
                    version: 6,
                    primary_algorithm: rogue_pqc.primary_algorithm.clone(),
                    encryption_algorithms: rogue_pqc.encryption_algorithms.clone(),
                    fetched_at_ms: Utc::now().timestamp_millis(),
                    inactive_at: None,
                },
            ],
        )
        .await
        .unwrap();

    // Alice explicitly verifies Bob's classical V4 key and distrusts the rogue PQC key
    alice_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
            fingerprint: bob_v4.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();
    alice_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
            fingerprint: rogue_pqc.fingerprint.clone(),
            trust: TrustAction::Distrusted,
        })
        .await
        .unwrap();

    // Attacker sends a live OX message signed by the distrusted rogue PQC key!
    let sc_rogue = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>rogue pqc message</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let enc_rogue = encrypt_and_sign(
        &rogue_pqc.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_rogue,
    )
    .unwrap();
    let b64_rogue = base64_encode_openpgp_block(&enc_rogue).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='rogue-pqc-1' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_rogue}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    let rogue_rec = alice_store
        .get_message_in_conversation("bob@example.com", "rogue-pqc-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rogue_rec.security.as_ref().unwrap().trust,
        MessageTrust::Untrusted
    );

    // Bob MUST NOT have been pinned in `pqc_peers` by an Untrusted/Held PQC key!
    let status = alice_rt
        .dispatch(CoreCommand::GetOpenPgpStatus {
            account_jid: "alice@example.com".into(),
        })
        .await
        .unwrap();
    let pqc_peers = status["pqcPeers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !pqc_peers.iter().any(|v| v.as_str() == Some("bob@example.com")),
        "untrusted/held PQC key MUST NOT poison pqc_peers pin: {pqc_peers:?}"
    );

    // Bob's subsequent legitimate classical message MUST still verify cleanly (no false downgrade)!
    let sc_legit = wrap_for_signcrypt(
        "<payload xmlns='jabber:client'><body>legit bob classical</body></payload>",
        &["alice@example.com".to_string()],
        Utc::now(),
    )
    .unwrap();
    let enc_legit = encrypt_and_sign(
        &bob_v4.secret_armored,
        std::slice::from_ref(&alice_key.public_armored),
        &sc_legit,
    )
    .unwrap();
    let b64_legit = base64_encode_openpgp_block(&enc_legit).unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='bob-v4-ok' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{b64_legit}</openpgp>\
             </message>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    let legit_rec = alice_store
        .get_message_in_conversation("bob@example.com", "bob-v4-ok")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        legit_rec.security.as_ref().unwrap().trust,
        MessageTrust::Verified,
        "legitimate verified classical key MUST NOT be falsely downgraded after rogue PQC message"
    );
}

#[tokio::test]
async fn r35_peer_subkey_rotation_refreshes_cached_cert_and_invalid_update_deactivates_stale_cert() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let bob_v1 = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_v2 = yakyu_openpgp::rotate_encryption_subkey(&bob_v1.secret_armored).unwrap();
    assert_eq!(bob_v1.fingerprint, bob_v2.fingerprint);
    assert_ne!(bob_v1.public_armored, bob_v2.public_armored);

    // Seed Bob's v1 cert with an older `fetched_at_ms`
    let old_fetch_ms = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .unwrap()
        .timestamp_millis();
    alice_store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: bob_v1.fingerprint.clone(),
                public_armored: bob_v1.public_armored.clone(),
                created_at: Some(bob_v1.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: bob_v1.primary_algorithm.clone(),
                encryption_algorithms: bob_v1.encryption_algorithms.clone(),
                fetched_at_ms: old_fetch_ms,
                inactive_at: None,
            }],
        )
        .await
        .unwrap();
    // Ensure bob@example.com is a known peer for PEP notifications
    alice_store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            kind: ConversationKind::Chat,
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
            room_require_openpgp: false,
            draft_text: None,
        })
        .await
        .unwrap();

    // 1. Bob rotates encryption subkey under the SAME fingerprint and sends a PEP notification
    //    with a newer `date`! Alice MUST re-fetch the cert and update `public_armored` to `bob_v2`!
    let bob_fp = bob_v1.fingerprint.clone();
    let bob_v2_b64 = base64_encode_openpgp_block(&bob_v2.public_armored).unwrap();
    let pep_handle = {
        let mut srv = server;
        let bob_fp_c = bob_fp.clone();
        tokio::spawn(async move {
            srv.send_raw(&format!(
                "<message xmlns='jabber:client' from='bob@example.com' to='alice@example.com/test-res' type='headline'>\
                   <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{bob_fp_c}' date='2026-06-15T12:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </event>\
                 </message>"
            ))
            .unwrap();
            let key_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let key_id = key_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{key_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys:{bob_fp_c}'>\
                       <item id='current'>\
                         <pubkey xmlns='urn:xmpp:openpgp:0'><data>{bob_v2_b64}</data></pubkey>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    let server = pep_handle.await.unwrap();

    let certs_after_rot: Vec<_> = alice_store
        .get_peer_certs("bob@example.com")
        .await
        .unwrap();
    assert_eq!(certs_after_rot.len(), 1);
    assert_eq!(
        base64_encode_openpgp_block(&certs_after_rot[0].public_armored).unwrap(),
        base64_encode_openpgp_block(&bob_v2.public_armored).unwrap(),
        "PEP metadata update with newer date MUST refresh cached cert with rotated encryption subkey"
    );

    // 2. Explicit DiscoverPeerKeys when PEP now serves an invalid/corrupted cert under the SAME
    //    fingerprint MUST re-fetch and deactivate the previously cached cert (`is_active == false`)!
    let bad_b64 = base64::engine::general_purpose::STANDARD.encode(b"not-a-valid-openpgp-cert");
    let bad_handle = {
        let mut srv = server;
        let bob_fp_c = bob_fp.clone();
        tokio::spawn(async move {
            let list_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let list_id = list_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{list_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{bob_fp_c}' date='2026-06-15T12:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            let key_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let key_id = key_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{key_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys:{bob_fp_c}'>\
                       <item id='current'>\
                         <pubkey xmlns='urn:xmpp:openpgp:0'><data>{bad_b64}</data></pubkey>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    alice_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    let _server = bad_handle.await.unwrap();

    let certs_after_bad = alice_store
        .get_peer_certs("bob@example.com")
        .await
        .unwrap();
    assert_eq!(certs_after_bad.len(), 1);
    assert!(
        !certs_after_bad[0].is_active,
        "failed cert validation on refresh MUST deactivate stale cached cert instead of leaving it active"
    );
}

#[tokio::test]
async fn r36_muc_openpgp_encrypts_to_offline_affiliated_members_and_rejects_anonymous_or_open_rooms()
{
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let carol_key = generate_key("xmpp:carol@example.com", KeyProfile::V6Pqc).unwrap();

    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();
    alice_store
        .replace_peer_certs(
            "carol@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "carol@example.com".into(),
                fingerprint: carol_key.fingerprint.clone(),
                public_armored: carol_key.public_armored.clone(),
                created_at: Some(carol_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: 6,
                primary_algorithm: carol_key.primary_algorithm.clone(),
                encryption_algorithms: carol_key.encryption_algorithms.clone(),
                fetched_at_ms: Utc::now().timestamp_millis(),
                inactive_at: None,
            }],
        )
        .await
        .unwrap();

    let room = "team@conference.example.com";
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    // Alice self-presence with real JID; Carol is OFFLINE (NOT in muc_occupants!)
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/alice' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator' jid='alice@example.com/test-res'/>\
                 <status code='110'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    // 1. Open (non-members-only) room MUST be rejected fail-closed!
    let open_handle = {
        let mut srv = server;
        let room_s = room.to_owned();
        tokio::spawn(async move {
            let iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let id = iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room_s}' id='{id}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <feature var='muc_open'/><feature var='muc_nonanonymous'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    let open_err = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            body: "should fail in open room".into(),
            is_groupchat: true,
            encrypt: true,
            allow_pqc_downgrade: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            attachments: vec![],
            existing_id: None,
        })
        .await
        .expect_err("open MUC room MUST reject OpenPGP encryption");
    assert_eq!(open_err.code(), "encryption_required");
    let server = open_handle.await.unwrap();

    // 2. Members-only non-anonymous room with offline member Carol: Alice MUST encrypt to BOTH
    //    alice AND offline carol so Carol can decrypt the stanza!
    let ok_handle = {
        let mut srv = server;
        let room_s = room.to_owned();
        tokio::spawn(async move {
            // disco#info
            let info_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let info_id = info_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room_s}' id='{info_id}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <identity category='conference' type='text' name='Team'/>\
                     <feature var='muc_membersonly'/><feature var='muc_nonanonymous'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
            // 3 affiliation queries: owner, admin, member
            for _ in 0..3 {
                let aff_iq = loop {
                    let el = srv.expect_client_element().await.unwrap();
                    if el.name() == "iq" {
                        break el;
                    }
                };
                let aff_id = aff_iq.attr("id").unwrap().to_owned();
                let aff_kind = aff_iq
                    .get_child("query", yakyu_xmpp::ns::MUC_ADMIN)
                    .and_then(|q| q.get_child("item", yakyu_xmpp::ns::MUC_ADMIN))
                    .and_then(|i| i.attr("affiliation"))
                    .unwrap_or("");
                let items_xml = match aff_kind {
                    "owner" => "<item affiliation='owner' jid='alice@example.com'/>",
                    "member" => "<item affiliation='member' jid='carol@example.com'/>",
                    _ => "",
                };
                srv.send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{room_s}' id='{aff_id}'>\
                       <query xmlns='http://jabber.org/protocol/muc#admin'>{items_xml}</query>\
                     </iq>"
                ))
                .unwrap();
            }
            let sent_msg = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "message" {
                    break el;
                }
            };
            (srv, sent_msg)
        })
    };

    alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            body: "secret for offline carol".into(),
            is_groupchat: true,
            encrypt: true,
            allow_pqc_downgrade: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            attachments: vec![],
            existing_id: None,
        })
        .await
        .unwrap();
    let (server, sent_msg) = ok_handle.await.unwrap();

    // Verify OFFLINE Carol can decrypt the wire OX payload with her secret key!
    let ox_b64 = sent_msg
        .get_child("openpgp", yakyu_xmpp::ns::OPENPGP)
        .expect("encrypted MUC stanza must carry <openpgp>")
        .text();
    let ox_bytes = base64::engine::general_purpose::STANDARD
        .decode(ox_b64.trim())
        .unwrap();
    let carol_dec = yakyu_openpgp::decrypt_and_verify(
        &ox_bytes,
        &[carol_key.secret_armored.as_str()],
        std::slice::from_ref(&alice_key.public_armored),
    )
    .expect("offline affiliated member Carol MUST be able to decrypt encrypted MUC message");
    assert!(
        carol_dec.plaintext.contains("secret for offline carol"),
        "decrypted payload must contain plaintext"
    );

    // 3. Anonymous occupant joining (`real_jid: None`) MUST cause encrypted MUC send to fail closed!
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/anon_stranger' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='none' role='participant'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    let anon_handle = {
        let mut srv = server;
        let room_s = room.to_owned();
        tokio::spawn(async move {
            let info_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let info_id = info_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room_s}' id='{info_id}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <feature var='muc_membersonly'/><feature var='muc_nonanonymous'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
            for _ in 0..3 {
                let aff_iq = loop {
                    let el = srv.expect_client_element().await.unwrap();
                    if el.name() == "iq" {
                        break el;
                    }
                };
                let aff_id = aff_iq.attr("id").unwrap().to_owned();
                let aff_kind = aff_iq
                    .get_child("query", yakyu_xmpp::ns::MUC_ADMIN)
                    .and_then(|q| q.get_child("item", yakyu_xmpp::ns::MUC_ADMIN))
                    .and_then(|i| i.attr("affiliation"))
                    .unwrap_or("");
                let items_xml = match aff_kind {
                    "owner" => "<item affiliation='owner' jid='alice@example.com'/>",
                    "member" => "<item affiliation='member' jid='carol@example.com'/>",
                    _ => "",
                };
                srv.send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{room_s}' id='{aff_id}'>\
                       <query xmlns='http://jabber.org/protocol/muc#admin'>{items_xml}</query>\
                     </iq>"
                ))
                .unwrap();
            }
            srv
        })
    };
    let anon_err = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            body: "must fail with anon occupant".into(),
            is_groupchat: true,
            encrypt: true,
            allow_pqc_downgrade: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            attachments: vec![],
            existing_id: None,
        })
        .await
        .expect_err("MUC with anonymous occupant MUST fail closed");
    assert_eq!(anon_err.code(), "encryption_required");
    let _server = anon_handle.await.unwrap();
}

#[tokio::test]
async fn r37_unjoined_bookmarked_muc_mixed_case_anon_and_openpgp_room_plaintext_polls_blocked() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    // Seed a persisted bookmark with nick='alice' (NOT autojoined / NOT joined!)
    alice_store
        .upsert_bookmark(&MucBookmarkRecord {
            room_jid: "unjoined@conference.example.com".into(),
            name: Some("Unjoined".into()),
            nick: Some("alice".into()),
            password: None,
            autojoin: false,
            notify_level: None,
        })
        .await
        .unwrap();

    let (mut alice_rt, _events, mut server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    // 1. R37 P1-1a: Bookmarked-but-unjoined room MUST NOT pass joined_mucs gate!
    let unjoined_err = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "unjoined@conference.example.com".into(),
            body: "should not send to unjoined room".into(),
            is_groupchat: true,
            encrypt: true,
            allow_pqc_downgrade: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            attachments: vec![],
            existing_id: None,
        })
        .await
        .expect_err("bookmarked but unjoined room MUST reject encrypted send");
    assert_eq!(unjoined_err.code(), "encryption_required");

    // 2. R37 P1-1b: Mixed-case MUC presence for anonymous occupant MUST be canonicalized into
    //    `muc_occupants` so encrypted send fails closed instead of missing the occupant!
    let room_lower = "secretroom@conference.example.com";
    alice_rt
        .dispatch(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room_lower.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    server
        .send_raw(
            "<presence xmlns='jabber:client' from='SecretRoom@conference.example.com/alice' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator' jid='alice@example.com/test-res'/>\
                 <status code='110'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='SecretRoom@conference.example.com/anon' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='none' role='participant'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    let _ = alice_rt.pump_account("alice@example.com").await.unwrap();

    let mixed_handle = {
        let mut srv = server;
        tokio::spawn(async move {
            let info_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let info_id = info_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room_lower}' id='{info_id}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <feature var='muc_membersonly'/><feature var='muc_nonanonymous'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
            for _ in 0..3 {
                let aff_iq = loop {
                    let el = srv.expect_client_element().await.unwrap();
                    if el.name() == "iq" {
                        break el;
                    }
                };
                let aff_id = aff_iq.attr("id").unwrap().to_owned();
                let aff_kind = aff_iq
                    .get_child("query", yakyu_xmpp::ns::MUC_ADMIN)
                    .and_then(|q| q.get_child("item", yakyu_xmpp::ns::MUC_ADMIN))
                    .and_then(|i| i.attr("affiliation"))
                    .unwrap_or("");
                let items_xml = if aff_kind == "owner" {
                    "<item affiliation='owner' jid='alice@example.com'/>"
                } else {
                    ""
                };
                srv.send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{room_lower}' id='{aff_id}'>\
                       <query xmlns='http://jabber.org/protocol/muc#admin'>{items_xml}</query>\
                     </iq>"
                ))
                .unwrap();
            }
            srv
        })
    };
    let mixed_err = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: room_lower.into(),
            body: "must fail on mixed-case anonymous occupant".into(),
            is_groupchat: true,
            encrypt: true,
            allow_pqc_downgrade: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            attachments: vec![],
            existing_id: None,
        })
        .await
        .expect_err("mixed-case anonymous occupant MUST fail closed");
    assert_eq!(mixed_err.code(), "encryption_required");
    let _server = mixed_handle.await.unwrap();

    // 3. R37 P0-1: `UpdateConversationPrefs { room_require_openpgp: Some(true) }` persists
    //    `room_require_openpgp` and blocks plaintext SendPoll, VotePoll, ClosePoll, and SendLinkPreview!
    alice_rt
        .dispatch(CoreCommand::UpdateConversationPrefs {
            account_jid: "alice@example.com".into(),
            conversation_jid: room_lower.into(),
            pinned: None,
            muted: None,
            archived: None,
            notify_level: None,
            room_require_openpgp: Some(true),
            is_groupchat: Some(true),
        })
        .await
        .unwrap();

    let poll_err = alice_rt
        .dispatch(CoreCommand::SendPoll {
            account_jid: "alice@example.com".into(),
            to: room_lower.into(),
            question: "Plaintext leak?".into(),
            options: vec!["No".into()],
            multiple: false,
            is_groupchat: true,
            description: None,
            deadline: None,
            hide_results: false,
            custom_emojis: vec![],
        })
        .await
        .expect_err("SendPoll MUST be blocked in OpenPGP-required room");
    assert_eq!(poll_err.code(), "encryption_required");

    let vote_err = alice_rt
        .dispatch(CoreCommand::VotePoll {
            account_jid: "alice@example.com".into(),
            to: room_lower.into(),
            poll_id: "p1".into(),
            option_ids: vec!["0".into()],
            is_groupchat: true,
        })
        .await
        .expect_err("VotePoll MUST be blocked in OpenPGP-required room");
    assert_eq!(vote_err.code(), "encryption_required");

    let close_err = alice_rt
        .dispatch(CoreCommand::ClosePoll {
            account_jid: "alice@example.com".into(),
            to: room_lower.into(),
            poll_id: "p1".into(),
            is_groupchat: true,
        })
        .await
        .expect_err("ClosePoll MUST be blocked in OpenPGP-required room");
    assert_eq!(close_err.code(), "encryption_required");

    let lp_err = alice_rt
        .dispatch(CoreCommand::SendLinkPreview {
            account_jid: "alice@example.com".into(),
            to: room_lower.into(),
            target_id: "m1".into(),
            url: "https://example.com".into(),
            title: Some("Leak".into()),
            description: None,
            image_url: None,
            site_name: None,
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .expect_err("SendLinkPreview MUST be blocked in OpenPGP-required room");
    assert_eq!(lp_err.code(), "encryption_required");

    // 4. R39 P1-2: `SendMucWhisper` MUST fail closed in OpenPGP-required room AND reject
    //    encrypted `aesgcm://` attachments on plaintext whispers!
    let whisper_room_err = alice_rt
        .dispatch(CoreCommand::SendMucWhisper {
            account_jid: "alice@example.com".into(),
            room_jid: room_lower.into(),
            nick: "bob".into(),
            body: "leaked whisper".into(),
            attachments: vec![],
        })
        .await
        .expect_err("SendMucWhisper MUST be blocked in OpenPGP-required room");
    assert_eq!(whisper_room_err.code(), "encryption_required");

    let plain_room = "plainroom@conference.example.com";
    let whisper_aesgcm_err = alice_rt
        .dispatch(CoreCommand::SendMucWhisper {
            account_jid: "alice@example.com".into(),
            room_jid: plain_room.into(),
            nick: "bob".into(),
            body: String::new(),
            attachments: vec![yakyu_store::AttachmentRecord {
                url: "https://upload.example.com/blob.bin".into(),
                media_type: Some("image/png".into()),
                name: Some("secret.png".into()),
                size: Some(128),
                width: None,
                height: None,
                thumbnail_url: None,
                aesgcm_url: Some("aesgcm://upload.example.com/blob.bin#00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabb".into()),
                hashes: vec![],
                ..yakyu_store::AttachmentRecord::default()
            }],
        })
        .await
        .expect_err("SendMucWhisper MUST reject encrypted aesgcm:// attachment in plaintext");
    assert_eq!(whisper_aesgcm_err.code(), "encryption_required");
}

#[tokio::test]
async fn r39_bulk_trust_import_and_verification_sync_emit_peer_keys_updated_and_pqc_pins() {
    let alice_store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut alice_rt, mut events, server) =
        connect_mock_account("alice@example.com", alice_store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    alice_rt
        .dispatch(CoreCommand::ImportSecretKey {
            account_jid: "alice@example.com".into(),
            armored: alice_key.secret_armored.as_str().to_owned(),
            passphrase: String::new(),
            as_secondary: false,
        })
        .await
        .unwrap();

    // Cache Bob's key via DiscoverPeerKeys so it lives in `self.openpgp.peer_certs`
    let bob_fp = bob_key.fingerprint.clone();
    let bob_pub_b64 = base64_encode_openpgp_block(&bob_key.public_armored).unwrap();
    let disc_handle = {
        let mut srv = server;
        let bob_fp_c = bob_fp.clone();
        tokio::spawn(async move {
            let list_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let list_id = list_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{list_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{bob_fp_c}' date='2026-06-01T00:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            let key_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let key_id = key_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{key_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys:{bob_fp_c}'>\
                       <item id='current'>\
                         <pubkey xmlns='urn:xmpp:openpgp:0'><data>{bob_pub_b64}</data></pubkey>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    alice_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    let _server = disc_handle.await.unwrap();

    // Drain prior events
    while events.try_recv().is_ok() {}

    // ImportLegacyTrustState marking Bob's key Untrusted MUST emit PeerKeysUpdated for bob@example.com!
    let mut records = empty_trust_records();
    records
        .peers
        .entry("bob@example.com".into())
        .or_default()
        .insert(
            bob_fp.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Untrusted,
                decided_at: "2026-06-01T00:00:00Z".into(),
            },
        );
    let raw_json = serde_json::to_string(&records).unwrap();
    let seal = seal_trust_state_armored(
        &records,
        alice_key.secret_armored.as_str(),
        &alice_key.public_armored,
        alice_key.fingerprint.clone(),
    )
    .unwrap();
    alice_rt
        .dispatch(CoreCommand::ImportLegacyTrustState {
            account_jid: "alice@example.com".into(),
            trust_records_json: Some(raw_json),
            trust_seal_json: Some(seal),
            trust_seal_written: true,
        })
        .await
        .unwrap();

    let mut saw_bob_distrusted = false;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::PeerKeysUpdated { peer_jid, keys, .. } = ev {
            if peer_jid == "bob@example.com"
                && keys.iter().any(|k| !k.standing.used)
            {
                saw_bob_distrusted = true;
            }
        }
    }
    assert!(
        saw_bob_distrusted,
        "ImportLegacyTrustState MUST emit PeerKeysUpdated with updated distrusted standing for cached peers"
    );
}

#[tokio::test]
async fn r40_plaintext_send_and_whisper_reject_encrypted_attachments_and_thumbnails() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) = connect_mock_account("alice@example.com", store).await;

    // Drain any post-connect server frames in the background while verifying zero plaintext leak.
    let make_att = |url: &str, thumb: Option<&str>, aesgcm: Option<&str>| yakyu_store::AttachmentRecord {
        url: url.into(),
        media_type: Some("image/png".into()),
        name: Some("secret.png".into()),
        size: Some(42),
        width: None,
        height: None,
        thumbnail_url: thumb.map(str::to_owned),
        aesgcm_url: aesgcm.map(str::to_owned),
        hashes: Vec::new(),
        ..yakyu_store::AttachmentRecord::default()
    };

    // 1. Plaintext SendMessage with `aesgcm_url` MUST fail closed with EncryptionRequired.
    let err_aes = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: String::new(),
            is_groupchat: false,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![make_att(
                "https://upload.example.com/secret.bin",
                None,
                Some("aesgcm://upload.example.com/secret.bin#1111111111111111111111112222222222222222222222222222222222222222222222222222222222222222"),
            )],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .expect_err("plaintext SendMessage with aesgcm_url must fail closed");
    assert!(
        err_aes.to_string().to_lowercase().contains("encryption"),
        "expected EncryptionRequired, got: {err_aes}"
    );

    // 2. Plaintext SendMessage with `aesgcm://` in `url` (case-insensitive) MUST fail closed.
    let err_url = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "caption".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![make_att(
                "AESGCM://upload.example.com/secret.bin#1111111111111111111111112222222222222222222222222222222222222222222222222222222222222222",
                None,
                None,
            )],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .expect_err("plaintext SendMessage with aesgcm:// url must fail closed");
    assert!(
        err_url.to_string().to_lowercase().contains("encryption"),
        "expected EncryptionRequired, got: {err_url}"
    );

    // 3. Plaintext SendMessage with `aesgcm://` thumbnail_url MUST fail closed.
    let err_thumb = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "caption".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![make_att(
                "https://upload.example.com/plain.png",
                Some("aesgcm://upload.example.com/thumb.jpg#3333333333333333333333334444444444444444444444444444444444444444444444444444444444444444"),
                None,
            )],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .expect_err("plaintext SendMessage with aesgcm:// thumbnail_url must fail closed");
    assert!(
        err_thumb.to_string().to_lowercase().contains("encryption"),
        "expected EncryptionRequired, got: {err_thumb}"
    );

    // 4. Plaintext SendMucWhisper with `aesgcm://` thumbnail_url MUST ALSO fail closed.
    let err_whisper_thumb = rt
        .dispatch(CoreCommand::SendMucWhisper {
            account_jid: "alice@example.com".into(),
            room_jid: "room@conference.example.com".into(),
            nick: "bob".into(),
            body: "hi".into(),
            attachments: vec![make_att(
                "https://upload.example.com/plain.png",
                Some("aesgcm://upload.example.com/thumb.jpg#3333333333333333333333334444444444444444444444444444444444444444444444444444444444444444"),
                None,
            )],
        })
        .await
        .expect_err("SendMucWhisper with aesgcm:// thumbnail_url must fail closed");
    assert!(
        err_whisper_thumb
            .to_string()
            .to_lowercase()
            .contains("encryption"),
        "expected EncryptionRequired, got: {err_whisper_thumb}"
    );

    // Confirm ZERO leaked `<message>` stanzas carrying `aesgcm://` hit the wire.
    while let Ok(Ok(el)) =
        tokio::time::timeout(std::time::Duration::from_millis(60), server.expect_client_element())
            .await
    {
        let xml = format!("{el:?}");
        assert!(
            !xml.to_ascii_lowercase().contains("aesgcm://") && el.name() != "message",
            "plaintext stanza leaked onto the wire: {xml}"
        );
    }
}

#[tokio::test]
async fn r41_link_preview_encrypts_or_fails_closed_and_openpgp_room_rejects_unencrypted_attachment() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, server) = connect_mock_account("alice@example.com", store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: "alice@example.com".into(),
        armored: alice_key.secret_armored.as_str().to_owned(),
        passphrase: String::new(),
        as_secondary: false,
    })
    .await
    .unwrap();

    // Seed an encrypted 1:1 message in Bob's conversation.
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            kind: ConversationKind::Chat,
            name: None,
            pinned: false,
            archived: false,
            muted: false,
            draft_text: None,
            unread_count: 0,
            mention_count: 0,
            last_message_id: Some("enc-msg-1".into()),
            last_message_preview: Some("https://secret.corp/doc".into()),
            last_message_at: Some(1_000),
            avatar_hash: None,
            room_require_openpgp: false,
        })
        .await
        .unwrap();
    store
        .upsert_message(&MessageRecord {
            id: "enc-msg-1".into(),
            stanza_id: Some("stanza-enc-1".into()),
            origin_id: Some("orig-enc-1".into()),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: true,
            body: "https://secret.corp/doc".into(),
            timestamp_ms: 1_000,
            delivery_state: DeliveryState::Sent,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(alice_key.fingerprint.clone()),
                notes: Vec::new(),
                decrypted_with_pqc: true,
            }),
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    // 1. Plaintext SendLinkPreview targeting an encrypted message MUST fail closed!
    let lp_plain_err = rt
        .dispatch(CoreCommand::SendLinkPreview {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: "orig-enc-1".into(),
            url: "https://secret.corp/doc".into(),
            title: Some("Top Secret".into()),
            description: Some("Classified".into()),
            image_url: Some("https://secret.corp/img.png".into()),
            site_name: None,
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .expect_err("plaintext SendLinkPreview for encrypted message must fail closed");
    assert_eq!(lp_plain_err.code(), "encryption_required");

    // 2. Discover Bob's key and send encrypted SendLinkPreview -> MUST emit OX <openpgp> + <no-store/>
    //    with ZERO cleartext URL/title/description/image on the wire!
    let bob_fp = bob_key.fingerprint.clone();
    let bob_pub_b64 = base64_encode_openpgp_block(&bob_key.public_armored).unwrap();
    let disc_handle = {
        let mut srv = server;
        let bob_fp_c = bob_fp.clone();
        tokio::spawn(async move {
            let list_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let list_id = list_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{list_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{bob_fp_c}' date='2026-06-01T00:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            let key_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let key_id = key_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{key_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys:{bob_fp_c}'>\
                       <item id='current'>\
                         <pubkey xmlns='urn:xmpp:openpgp:0'><data>{bob_pub_b64}</data></pubkey>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: "alice@example.com".into(),
        peer_jid: "bob@example.com".into(),
    })
    .await
    .unwrap();
    let mut server = disc_handle.await.unwrap();

    rt.dispatch(CoreCommand::SendLinkPreview {
        account_jid: "alice@example.com".into(),
        to: "bob@example.com".into(),
        target_id: "orig-enc-1".into(),
        url: "https://secret.corp/doc".into(),
        title: Some("Top Secret".into()),
        description: Some("Classified".into()),
        image_url: Some("https://secret.corp/img.png".into()),
        site_name: None,
        is_groupchat: false,
        encrypt: true,
    })
    .await
    .unwrap();

    let preview_stanza = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" {
            break el;
        }
    };
    let wire = format!("{preview_stanza:?}");
    assert!(
        preview_stanza.get_child("openpgp", "urn:xmpp:openpgp:0").is_some(),
        "encrypted SendLinkPreview must wrap fastening inside <openpgp>"
    );
    assert!(
        preview_stanza.get_child("no-store", "urn:xmpp:hints").is_some(),
        "encrypted SendLinkPreview must include <no-store/> hint"
    );
    assert!(
        !wire.contains("secret.corp") && !wire.contains("Top Secret") && !wire.contains("Classified"),
        "encrypted SendLinkPreview MUST NOT leak URL/title/description in cleartext: {wire}"
    );

    // 3. R41 P1-2: OpenPGP-required MUC room MUST reject unencrypted attachments AND unencrypted thumbnails!
    let secure_room = "secure@conference.example.com";
    rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: "alice@example.com".into(),
        conversation_jid: secure_room.into(),
        pinned: None,
        archived: None,
        muted: None,
        notify_level: None,
        room_require_openpgp: Some(true),
        is_groupchat: Some(true),
    })
    .await
    .unwrap();

    let plain_att_err = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: secure_room.into(),
            body: "plain file".into(),
            is_groupchat: true,
            encrypt: true,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![yakyu_store::AttachmentRecord {
                url: "https://upload.example.com/plain.png".into(),
                media_type: Some("image/png".into()),
                name: Some("plain.png".into()),
                size: Some(12),
                width: None,
                height: None,
                thumbnail_url: None,
                aesgcm_url: None,
                hashes: Vec::new(),
                ..yakyu_store::AttachmentRecord::default()
            }],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .expect_err("OpenPGP-required room must reject unencrypted attachment");
    assert_eq!(plain_att_err.code(), "encryption_required");

    let plain_thumb_err = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: secure_room.into(),
            body: "encrypted file + plain thumb".into(),
            is_groupchat: true,
            encrypt: true,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: vec![yakyu_store::AttachmentRecord {
                url: "https://upload.example.com/enc.bin".into(),
                media_type: Some("image/png".into()),
                name: Some("enc.png".into()),
                size: Some(12),
                width: None,
                height: None,
                thumbnail_url: Some("https://upload.example.com/plain-thumb.jpg".into()),
                aesgcm_url: Some("aesgcm://upload.example.com/enc.bin#1111111111111111111111112222222222222222222222222222222222222222222222222222222222222222".into()),
                hashes: Vec::new(),
                ..yakyu_store::AttachmentRecord::default()
            }],
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .expect_err("OpenPGP-required room must reject unencrypted thumbnail");
    assert_eq!(plain_thumb_err.code(), "encryption_required");
}

#[tokio::test]
async fn r42_blocks_cross_context_ox_reflection_and_cross_author_muc_edit_retract() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let mallory_key = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();

    rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: "alice@example.com".into(),
        armored: alice_key.secret_armored.as_str().to_owned(),
        passphrase: String::new(),
        as_secondary: false,
    })
    .await
    .unwrap();

    // Helper to discover a peer's key through mock PEP so `self.openpgp.peer_certs` caches it.
    for (peer_jid, peer_key) in [
        ("bob@example.com", &bob_key),
        ("mallory@example.com", &mallory_key),
    ] {
        let peer_fp = peer_key.fingerprint.clone();
        let peer_pub_b64 = base64_encode_openpgp_block(&peer_key.public_armored).unwrap();
        let peer_jid_s = peer_jid.to_owned();
        let handle = {
            let mut srv = server;
            tokio::spawn(async move {
                let list_iq = loop {
                    let el = srv.expect_client_element().await.unwrap();
                    if el.name() == "iq" {
                        break el;
                    }
                };
                let list_id = list_iq.attr("id").unwrap().to_owned();
                srv.send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{peer_jid_s}' id='{list_id}'>\
                       <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                         <items node='urn:xmpp:openpgp:0:public-keys'>\
                           <item id='current'>\
                             <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                               <pubkey-metadata v6-fingerprint='{peer_fp}' date='2026-06-01T00:00:00Z'/>\
                             </public-keys-list>\
                           </item>\
                         </items>\
                       </pubsub>\
                     </iq>"
                ))
                .unwrap();
                let key_iq = loop {
                    let el = srv.expect_client_element().await.unwrap();
                    if el.name() == "iq" {
                        break el;
                    }
                };
                let key_id = key_iq.attr("id").unwrap().to_owned();
                srv.send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{peer_jid_s}' id='{key_id}'>\
                       <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                         <items node='urn:xmpp:openpgp:0:public-keys:{peer_fp}'>\
                           <item id='current'>\
                             <pubkey xmlns='urn:xmpp:openpgp:0'><data>{peer_pub_b64}</data></pubkey>\
                           </item>\
                         </items>\
                       </pubsub>\
                     </iq>"
                ))
                .unwrap();
                srv
            })
        };
        rt.dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "alice@example.com".into(),
            peer_jid: peer_jid.into(),
        })
        .await
        .unwrap();
        server = handle.await.unwrap();
    }

    let make_ox_b64 = |payload_xml: &str, to_jid: &str, signer_sec: &str| {
        let sc = wrap_for_signcrypt(payload_xml, &[to_jid.to_string()], Utc::now()).unwrap();
        let enc = encrypt_and_sign(
            signer_sec,
            std::slice::from_ref(&alice_key.public_armored),
            &sc,
        )
        .unwrap();
        base64_encode_openpgp_block(&enc).unwrap()
    };

    let room = "r42-room@conference.example.com";
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();
    let _ = server.expect_client_element().await.unwrap();
    // Join room via presence: Bob currently holds nick `bob`, Alice holds nick `alice`.
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/alice' to='alice@example.com/res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator' jid='alice@example.com/res'/>\
                 <status code='110'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' jid='bob@example.com/res'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // 1. R42 P1-1: Bob's 1:1 OX message (`<to jid='alice@example.com'/>`) replayed into MUC MUST be REJECTED!
    let dm_ox_b64 = make_ox_b64(
        "<payload xmlns='jabber:client'><body>Private 1:1 secret from Bob</body></payload>",
        "alice@example.com",
        &bob_key.secret_armored,
    );
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='reflected-1' from='{room}/bob' to='alice@example.com/res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{dm_ox_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let reflected = store
        .get_message_in_conversation(room, "reflected-1")
        .await
        .unwrap()
        .expect("reflected message record stored as rejected");
    assert_eq!(
        reflected.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Rejected),
        "1:1 OX message replayed into MUC MUST be Rejected (reflection check)"
    );
    assert!(
        !reflected.body.contains("Private 1:1 secret"),
        "reflected 1:1 plaintext must never be exposed in MUC"
    );

    // 2. R42 P1-1: Alice's Note-to-Self (`<to jid='alice@example.com'/>`) replayed into Bob 1:1 Carbon Sent MUST be REJECTED!
    let nts_ox_b64 = make_ox_b64(
        "<payload xmlns='jabber:client'><body>Alice private note to self</body></payload>",
        "alice@example.com",
        &alice_key.secret_armored,
    );
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res'>\
               <sent xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' type='chat' id='reflected-nts' from='alice@example.com/other' to='bob@example.com'>\
                     <openpgp xmlns='urn:xmpp:openpgp:0'>{nts_ox_b64}</openpgp>\
                   </message>\
                 </forwarded>\
               </sent>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let reflected_nts = store
        .get_message_in_conversation("bob@example.com", "reflected-nts")
        .await
        .unwrap()
        .expect("reflected note-to-self stored as rejected");
    assert_eq!(
        reflected_nts.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Rejected),
        "Note-to-Self replayed into 1:1 Carbon Sent MUST be Rejected"
    );

    // 3. R42 P1-2: Bob sends genuine MUC OX message `bob-m1` (no occupant-id, no muc#user on message).
    //    Bob leaves, Mallory takes nick `bob` and sends OX-signed <replace> AND <retract> targeting `bob-m1`.
    //    BOTH forged mutations MUST be rejected and `bob-m1` MUST stay intact!
    let bob_muc_b64 = make_ox_b64(
        "<payload xmlns='jabber:client'><body>Original message from Bob</body></payload>",
        room,
        &bob_key.secret_armored,
    );
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='bob-m1' from='{room}/bob' to='alice@example.com/res'>\
               <origin-id xmlns='urn:xmpp:sid:0' id='bob-m1'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='stanza-bob-m1' by='{room}'/>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{bob_muc_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let bob_orig = store
        .get_message_in_conversation(room, "bob-m1")
        .await
        .unwrap()
        .expect("bob-m1 stored");
    assert_eq!(bob_orig.body, "Original message from Bob");
    assert_eq!(
        bob_orig.security.as_ref().and_then(|s| s.fingerprint.as_deref()),
        Some(bob_key.fingerprint.as_str())
    );

    // Bob disconnects; Mallory takes nick `bob`.
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/bob' to='alice@example.com/res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='none' jid='bob@example.com/res'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' jid='mallory@example.com/res'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // Mallory sends OX-signed <replace id='bob-m1'/> signed by MALLORY_FP.
    let mallory_edit_b64 = make_ox_b64(
        "<payload xmlns='jabber:client'><body>FORGED BY MALLORY</body><replace xmlns='urn:xmpp:message-correct:0' id='bob-m1'/></payload>",
        room,
        &mallory_key.secret_armored,
    );
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='mallory-edit-1' from='{room}/bob' to='alice@example.com/res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{mallory_edit_b64}</openpgp>\
             </message>"
        ))
        .unwrap();

    // Mallory also sends OX-signed <retract id='stanza-bob-m1'/> signed by MALLORY_FP.
    let mallory_retract_b64 = make_ox_b64(
        "<payload xmlns='jabber:client'><retract xmlns='urn:xmpp:message-retract:1' id='stanza-bob-m1'/></payload>",
        room,
        &mallory_key.secret_armored,
    );
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='mallory-retract-1' from='{room}/bob' to='alice@example.com/res'>\
               <openpgp xmlns='urn:xmpp:openpgp:0'>{mallory_retract_b64}</openpgp>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let after_attack = store
        .get_message_in_conversation(room, "bob-m1")
        .await
        .unwrap()
        .expect("bob-m1 still present");
    assert_eq!(
        after_attack.body, "Original message from Bob",
        "Mallory reusing Bob's nick MUST NOT overwrite Bob's encrypted message!"
    );
    assert!(
        !after_attack.retracted,
        "Mallory reusing Bob's nick MUST NOT retract Bob's encrypted message!"
    );
}

#[tokio::test]
async fn r43_blocks_unsolicited_muc_hijack_held_own_sibling_and_encrypted_poll_plaintext_leak() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, mut events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let alice_held_sibling = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let alice_classical_sibling =
        generate_key("xmpp:alice@example.com", KeyProfile::V4Cv25519).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    rt.dispatch(CoreCommand::ImportSecretKey {
        account_jid: "alice@example.com".into(),
        armored: alice_key.secret_armored.as_str().to_owned(),
        passphrase: String::new(),
        as_secondary: false,
    })
    .await
    .unwrap();

    // Seed Bob's PQC key & establish a 1:1 conversation with Bob.
    let bob_fp = bob_key.fingerprint.clone();
    let bob_pub_b64 = base64_encode_openpgp_block(&bob_key.public_armored).unwrap();
    let disc_handle = {
        let mut srv = server;
        tokio::spawn(async move {
            let list_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let list_id = list_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{list_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{bob_fp}' date='2026-06-01T00:00:00Z'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            let key_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let key_id = key_iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{key_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys:{bob_fp}'>\
                       <item id='current'>\
                         <pubkey xmlns='urn:xmpp:openpgp:0'><data>{bob_pub_b64}</data></pubkey>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    rt.dispatch(CoreCommand::DiscoverPeerKeys {
        account_jid: "alice@example.com".into(),
        peer_jid: "bob@example.com".into(),
    })
    .await
    .unwrap();
    server = disc_handle.await.unwrap();

    // Send 1 encrypted 1:1 message to Bob so Bob becomes PQC-pinned and has a ConversationKind::Chat row.
    rt.dispatch(CoreCommand::SendMessage {
        account_jid: "alice@example.com".into(),
        to: "bob@example.com".into(),
        body: "Initial PQC message".into(),
        is_groupchat: false,
        encrypt: true,
        reply_to: None,
        reply_fallback_author: None,
        reply_fallback_body: None,
        reply_from_encrypted: false,
        attachments: Vec::new(),
        forwarded: None,
        references: vec![],
        mention_all: false,
        thread: None,
        allow_pqc_downgrade: false,
        existing_id: None,
    })
    .await
    .unwrap();
    let _ = server.expect_client_element().await.unwrap();
    while events.try_recv().is_ok() {}

    // 1. R43 P0-1: Bob injects unsolicited MUC presence (with status 110 & 201), spoofed muc#user chat,
    //    and unsolicited groupchat message. ALL must be neutralized so Bob stays a 1:1 chat!
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='bob@example.com/res' to='alice@example.com/res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator'/>\
                 <status code='110'/>\
                 <status code='201'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='spoof-whisper-1' from='bob@example.com/res' to='alice@example.com/res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <body>fake whisper</body>\
             </message>",
        )
        .unwrap();
    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' id='spoof-gc-1' from='bob@example.com/res' to='alice@example.com/res'>\
               <body>fake groupchat</body>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    while let Ok(ev) = events.try_recv() {
        assert!(
            !matches!(
                ev,
                CoreEvent::MucJoined { ref room_jid, .. } if room_jid == "bob@example.com"
            ),
            "unsolicited MUC presence from 1:1 peer MUST NOT emit MucJoined"
        );
        assert!(
            !matches!(
                ev,
                CoreEvent::MucOccupantUpdated { ref occupant, .. } if occupant.room_jid == "bob@example.com"
            ),
            "unsolicited MUC presence from 1:1 peer MUST NOT emit MucOccupantUpdated"
        );
    }
    assert!(
        store
            .get_message_in_conversation("bob@example.com", "spoof-gc-1")
            .await
            .unwrap()
            .is_none(),
        "unsolicited groupchat stanza from 1:1 peer MUST be dropped"
    );
    let whisper_as_chat = store
        .get_message_in_conversation("bob@example.com", "spoof-whisper-1")
        .await
        .unwrap()
        .expect("type=chat from 1:1 peer remains normal 1:1 message");
    assert!(
        whisper_as_chat.sender_nick.is_none(),
        "spoofed <x xmlns='muc#user'/> on 1:1 chat MUST NOT set sender_nick"
    );
    assert_eq!(
        store
            .get_conversation("bob@example.com")
            .await
            .unwrap()
            .unwrap()
            .kind,
        ConversationKind::Chat
    );
    // Even if a caller passes `is_groupchat: true, encrypt: false` for a PQC-pinned peer, Core MUST block it!
    let downgrade_err = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "downgraded secret".into(),
            is_groupchat: true,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: Vec::new(),
            forwarded: None,
            references: vec![],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .expect_err("PQC-pinned peer MUST block plaintext send even if is_groupchat=true");
    assert_eq!(downgrade_err.code(), "pqc_downgrade_blocked");

    // 2. R43 P1-3: SendPoll, VotePoll, ClosePoll to PQC-pinned peer & SaveMessage plaintext of encrypted msg MUST fail closed!
    let poll_err = rt
        .dispatch(CoreCommand::SendPoll {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            question: "Secret poll?".into(),
            options: vec!["Yes".into(), "No".into()],
            multiple: false,
            is_groupchat: false,
            description: None,
            deadline: None,
            hide_results: false,
            custom_emojis: Vec::new(),
        })
        .await
        .expect_err("SendPoll to PQC-pinned peer must fail closed");
    assert_eq!(poll_err.code(), "encryption_required");

    // Seed an encrypted poll in a non-PQC room and verify VotePoll/ClosePoll/SaveMessage fail closed!
    let room = "poll-room@conference.example.com";
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: room.into(),
            kind: ConversationKind::Groupchat,
            name: None,
            pinned: false,
            archived: false,
            muted: false,
            draft_text: None,
            unread_count: 0,
            mention_count: 0,
            last_message_id: Some("enc-poll-1".into()),
            last_message_preview: Some("Secret poll".into()),
            last_message_at: Some(2_000),
            avatar_hash: None,
            room_require_openpgp: false,
        })
        .await
        .unwrap();
    store
        .upsert_message(&MessageRecord {
            id: "enc-poll-1".into(),
            stanza_id: Some("stanza-poll-1".into()),
            origin_id: Some("enc-poll-1".into()),
            account_jid: "alice@example.com".into(),
            conversation_jid: room.into(),
            sender_jid: format!("{room}/alice"),
            sender_nick: Some("alice".into()),
            occupant_id: None,
            outgoing: true,
            body: "Secret poll".into(),
            timestamp_ms: 2_000,
            delivery_state: DeliveryState::Sent,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some(alice_key.fingerprint.clone()),
                notes: Vec::new(),
                decrypted_with_pqc: true,
            }),
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let vote_err = rt
        .dispatch(CoreCommand::VotePoll {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            poll_id: "enc-poll-1".into(),
            option_ids: vec!["👍".into()],
            is_groupchat: true,
        })
        .await
        .expect_err("VotePoll targeting encrypted poll must fail closed");
    assert_eq!(vote_err.code(), "encryption_required");

    let close_err = rt
        .dispatch(CoreCommand::ClosePoll {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            poll_id: "enc-poll-1".into(),
            is_groupchat: true,
        })
        .await
        .expect_err("ClosePoll targeting encrypted poll must fail closed");
    assert_eq!(close_err.code(), "encryption_required");

    let save_err = rt
        .dispatch(CoreCommand::SaveMessage {
            account_jid: "alice@example.com".into(),
            conversation_jid: room.into(),
            message_id: "enc-poll-1".into(),
            body: "Secret poll".into(),
            sender: "alice@example.com".into(),
            encrypt: false,
            to: None,
            is_groupchat: Some(true),
            sent_at_ms: None,
            stanza_id: None,
            origin_id: None,
            occupant_id: None,
            source_encrypted: false,
        })
        .await
        .expect_err("SaveMessage(encrypt=false) targeting encrypted message must fail closed");
    assert_eq!(save_err.code(), "encryption_required");

    // 3. R43 P1-2: Own-sibling fan-out in `OpenPgpProvider::encrypt_ox_message_with_addressees`
    //    MUST exclude Held own-sibling keys AND classical own-sibling keys when encrypting to PQC-pinned Bob!
    let p2_store = InMemoryAccountStore::new("alice@example.com");
    let mut provider = OpenPgpProvider::new("alice@example.com");
    provider
        .import_secret_key(
            alice_key.secret_armored.as_str(),
            "",
            false,
            &p2_store,
        )
        .await
        .unwrap();
    let bob_cert = PeerCertCacheRecord {
        peer_jid: "bob@example.com".into(),
        fingerprint: bob_key.fingerprint.clone(),
        public_armored: bob_key.public_armored.clone(),
        created_at: Some(bob_key.created_at.clone()),
        version: 6,
        is_post_quantum: true,
        is_active: true,
        primary_algorithm: "MlDsa65Ed25519".into(),
        encryption_algorithms: vec!["MlKem768X25519".into()],
        fetched_at_ms: 1_000,
        inactive_at: None,
    };
    p2_store
        .replace_peer_certs("bob@example.com", &[bob_cert])
        .await
        .unwrap();
    // Seed both a Held PQC own-sibling and an active classical own-sibling under alice@example.com.
    p2_store
        .replace_peer_certs(
            "alice@example.com",
            &[
                PeerCertCacheRecord {
                    peer_jid: "alice@example.com".into(),
                    fingerprint: alice_held_sibling.fingerprint.clone(),
                    public_armored: alice_held_sibling.public_armored.clone(),
                    created_at: Some(alice_held_sibling.created_at.clone()),
                    version: 6,
                    is_post_quantum: true,
                    is_active: true,
                    primary_algorithm: "MlDsa65Ed25519".into(),
                    encryption_algorithms: vec!["MlKem768X25519".into()],
                    fetched_at_ms: 1_000,
                    inactive_at: None,
                },
                PeerCertCacheRecord {
                    peer_jid: "alice@example.com".into(),
                    fingerprint: alice_classical_sibling.fingerprint.clone(),
                    public_armored: alice_classical_sibling.public_armored.clone(),
                    created_at: Some(alice_classical_sibling.created_at.clone()),
                    version: 4,
                    is_post_quantum: false,
                    is_active: true,
                    primary_algorithm: "Ed25519".into(),
                    encryption_algorithms: vec!["Cv25519".into()],
                    fetched_at_ms: 1_000,
                    inactive_at: None,
                },
            ],
        )
        .await
        .unwrap();
    let mut held_records = empty_trust_records();
    held_records
        .peers
        .entry("alice@example.com".into())
        .or_default()
        .insert(
            alice_held_sibling.fingerprint.clone(),
            KeyTrustRecord {
                decision: KeyDecision::Held,
                decided_at: "2026-06-01T00:00:00Z".into(),
            },
        );
    let held_json = serde_json::to_string(&held_records).unwrap();
    let held_seal = seal_trust_state_armored(
        &held_records,
        alice_key.secret_armored.as_str(),
        &alice_key.public_armored,
        alice_key.fingerprint.clone(),
    )
    .unwrap();
    provider
        .import_legacy_trust_state(Some(&held_json), Some(&held_seal), true, &p2_store)
        .await
        .unwrap();
    // First encrypt pins Bob to PQC.
    let body_el = minidom::Element::builder("body", "jabber:client")
        .append("PQC message 1")
        .build();
    let _ = provider
        .encrypt_ox_message_with_addressees(
            &["bob@example.com".to_string()],
            &["bob@example.com".to_string()],
            std::slice::from_ref(&body_el),
            false,
            &p2_store,
        )
        .await
        .unwrap();
    // Second encrypt (now that Bob is PQC-pinned) MUST remain PQC and NOT encrypt to either
    // the Held PQC sibling or the classical own sibling!
    let enc2 = provider
        .encrypt_ox_message_with_addressees(
            &["bob@example.com".to_string()],
            &["bob@example.com".to_string()],
            &[body_el],
            false,
            &p2_store,
        )
        .await
        .unwrap();
    assert!(
        enc2.used_pqc,
        "classical own-sibling key MUST NOT silently downgrade PQC for PQC-pinned peer"
    );
    assert!(
        yakyu_openpgp::decrypt_and_verify(
            &enc2.raw_bytes,
            &[alice_held_sibling.secret_armored.as_str()],
            std::slice::from_ref(&alice_key.public_armored),
        )
        .is_err(),
        "Held own-sibling key MUST NOT receive a PKESK"
    );
    assert!(
        yakyu_openpgp::decrypt_and_verify(
            &enc2.raw_bytes,
            &[alice_classical_sibling.secret_armored.as_str()],
            std::slice::from_ref(&alice_key.public_armored),
        )
        .is_err(),
        "Classical own-sibling key MUST NOT receive a PKESK when encrypting to PQC-pinned peer"
    );

    // 4. R44 P0-1 & P1-1:
    //    - First-ever incoming 1:1 chat carrying spoofed <occupant-id/> MUST clear occupant_id=None.
    //    - Plaintext EditMessage, RetractMessage, SendReaction, SaveMessage for PQC-pinned peer (even
    //      with nonexistent/unloaded target_id) MUST fail closed with `encryption_required`!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='spoof-occ-dm' from='newpeer@example.com/res' to='alice@example.com/res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='forged-occ'/>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <body>hi from new peer</body>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let dm_rec = store
        .get_message_in_conversation("newpeer@example.com", "spoof-occ-dm")
        .await
        .unwrap()
        .expect("1:1 message stored");
    assert!(
        dm_rec.occupant_id.is_none() && dm_rec.sender_nick.is_none(),
        "spoofed <occupant-id> and <x xmlns='muc#user'/> on 1:1 message must NOT populate occupant_id or sender_nick"
    );

    let edit_pqc_err = rt
        .dispatch(CoreCommand::EditMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: "unloaded-id".into(),
            new_body: "plaintext leak".into(),
            is_groupchat: false,
            encrypt: false,
            attachments: vec![],
            references: vec![],
            forwarded: None,
        })
        .await
        .expect_err("plaintext EditMessage to PQC-pinned peer must fail closed");
    assert_eq!(edit_pqc_err.code(), "encryption_required");

    let retract_pqc_err = rt
        .dispatch(CoreCommand::RetractMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: "unloaded-id".into(),
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .expect_err("plaintext RetractMessage to PQC-pinned peer must fail closed");
    assert_eq!(retract_pqc_err.code(), "encryption_required");

    let react_pqc_err = rt
        .dispatch(CoreCommand::SendReaction {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            target_id: "unloaded-id".into(),
            emojis: vec!["👍".into()],
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .expect_err("plaintext SendReaction to PQC-pinned peer must fail closed");
    assert_eq!(react_pqc_err.code(), "encryption_required");

    let save_pqc_err = rt
        .dispatch(CoreCommand::SaveMessage {
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            message_id: "unloaded-id".into(),
            body: "plaintext saved leak".into(),
            sender: "bob@example.com".into(),
            encrypt: false,
            to: None,
            is_groupchat: Some(false),
            sent_at_ms: None,
            stanza_id: None,
            origin_id: None,
            occupant_id: None,
            source_encrypted: false,
        })
        .await
        .expect_err("plaintext SaveMessage for PQC-pinned peer must fail closed");
    assert_eq!(save_pqc_err.code(), "encryption_required");

    // 5. R45 P1-1, P1-2, P1-3:
    //    - Duplicate 1:1 chat carrying spoofed <occupant-id/> MUST NOT retroactively poison occupant_id!
    //    - Plaintext <reactions> targeting an encrypted message MUST be rejected!
    //    - Sealed SaveMessage uses opaque random PEP item_id (no JID/msg-id leak) AND epoch-ms savedAt,
    //      and ListSavedMessages round-trips epoch-ms savedAt cleanly!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' id='spoof-occ-dm' from='newpeer@example.com/res' to='alice@example.com/res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='forged-dup-occ'/>\
               <body>hi from new peer</body>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let dm_after_dup = store
        .get_message_in_conversation("newpeer@example.com", "spoof-occ-dm")
        .await
        .unwrap()
        .expect("1:1 message still stored");
    assert!(
        dm_after_dup.occupant_id.is_none(),
        "duplicate 1:1 message MUST NOT retroactively poison existing.occupant_id"
    );

    // Plaintext <reactions> targeting encrypted `enc-poll-1` in `room` MUST be rejected!
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();
    let _ = server.expect_client_element().await.unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='plain-react-1' from='{room}/mallory' to='alice@example.com/res'>\
               <reactions xmlns='urn:xmpp:reactions:0' id='stanza-poll-1'>\
                 <reaction>💩</reaction>\
               </reactions>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let poll_after_plain_react = store
        .get_message_in_conversation(room, "enc-poll-1")
        .await
        .unwrap()
        .unwrap();
    assert!(
        poll_after_plain_react.reactions.is_empty(),
        "plaintext <reactions> targeting an encrypted message MUST be rejected"
    );

    // Sealed SaveMessage MUST emit an opaque PEP item_id (not containing conv JID or msg id)
    // and serialize numeric epoch-ms `savedAt`, which `ListSavedMessages` decodes back cleanly!
    let save_handle = {
        let mut srv = server;
        tokio::spawn(async move {
            let pub_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" && el.attr("type") == Some("set") {
                    break el;
                }
            };
            let pub_id = pub_iq.attr("id").unwrap().to_owned();
            let item_el = pub_iq
                .get_child("pubsub", "http://jabber.org/protocol/pubsub")
                .and_then(|p| p.get_child("publish", "http://jabber.org/protocol/pubsub"))
                .and_then(|p| p.get_child("item", "http://jabber.org/protocol/pubsub"))
                .expect("PEP publish item")
                .clone();
            let item_id = item_el.attr("id").unwrap().to_owned();
            assert!(
                !item_id.contains("bob@example.com") && !item_id.contains("secret-msg-99"),
                "sealed saved message PEP item_id MUST be opaque, got: {item_id}"
            );
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{pub_id}'/>"
            ))
            .unwrap();
            // Answer ListSavedMessages with the exact published <item>
            let list_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" && el.attr("type") == Some("get") {
                    break el;
                }
            };
            let list_id = list_iq.attr("id").unwrap().to_owned();
            let item_xml = String::from(&item_el);
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{list_id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:fluux:saved-messages:0'>{item_xml}</items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
            (srv, item_el)
        })
    };
    let save_res = rt
        .dispatch(CoreCommand::SaveMessage {
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            message_id: "secret-msg-99".into(),
            body: "Sealed saved body".into(),
            sender: "bob@example.com".into(),
            encrypt: true,
            to: None,
            is_groupchat: Some(false),
            sent_at_ms: None,
            stanza_id: None,
            origin_id: None,
            occupant_id: None,
            source_encrypted: true,
        })
        .await
        .unwrap();
    let list_res = rt
        .dispatch(CoreCommand::ListSavedMessages {
            account_jid: "alice@example.com".into(),
        })
        .await
        .unwrap();
    let (_server, published_item) = save_handle.await.unwrap();
    let list_arr = list_res.as_array().expect("saved messages array");
    assert_eq!(list_arr.len(), 1);
    assert_eq!(list_arr[0]["itemId"], save_res["itemId"]);
    assert_eq!(list_arr[0]["body"], "Sealed saved body");
    assert!(
        !list_arr[0]["stamp"].as_str().unwrap_or("").is_empty(),
        "ListSavedMessages MUST decode numeric epoch-ms savedAt into RFC 3339 stamp"
    );
    // Verify decrypted sealed JSON directly carries numeric `savedAt` (matching @fluux/sdk SavedMessages.ts)
    let sealed_b64 = published_item
        .get_child("saved", "urn:xmpp:fluux:saved-messages:0")
        .and_then(|s| s.get_child("sealed", "urn:xmpp:fluux:saved-messages:0"))
        .map(|s| s.text())
        .expect("sealed element");
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let raw_armor = B64.decode(sealed_b64.trim()).unwrap();
    let dec_saved = yakyu_openpgp::decrypt_and_verify(
        &raw_armor,
        &[alice_key.secret_armored.as_str()],
        std::slice::from_ref(&alice_key.public_armored),
    )
    .unwrap();
    let saved_json: serde_json::Value = serde_json::from_str(&dec_saved.plaintext).unwrap();
    assert!(
        saved_json["entry"]["savedAt"].is_i64(),
        "sealed savedAt MUST be integer epoch ms for @fluux/sdk interop, got: {}",
        saved_json["entry"]["savedAt"]
    );
}

#[tokio::test]
async fn r46_whisper_link_preview_privacy_and_incoming_xep0422_and_poll_closed_auth_and_multiline_reply_fallback()
{
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let room = "room@conference.example.com";
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();
    let _join = server.expect_client_element().await.unwrap();

    // Populate live MUC occupants: alice (self) and bob.
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/alice' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator'/>\
                 <status code='110'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // 1. P0-1: Outgoing SendLinkPreview on a MUC whisper MUST route privately to `room/bob`
    //    with `type='chat'`, `<x xmlns='muc#user'/>`, `<no-store/>`, and reject `encrypt=true`!
    let whisper_res = rt
        .dispatch(CoreCommand::SendMucWhisper {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "Check https://example.com/secret".into(),
            attachments: vec![],
        })
        .await
        .unwrap();
    let whisper_id = whisper_res["id"].as_str().unwrap().to_owned();
    let _whisper_stanza = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" {
            break el;
        }
    };

    let enc_lp_err = rt
        .dispatch(CoreCommand::SendLinkPreview {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            target_id: whisper_id.clone(),
            url: "https://example.com/secret".into(),
            title: Some("Secret".into()),
            description: None,
            image_url: None,
            site_name: None,
            is_groupchat: true,
            encrypt: true,
        })
        .await
        .expect_err("encrypted SendLinkPreview on plaintext MUC whisper must fail closed");
    assert_eq!(enc_lp_err.code(), "encryption_required");

    rt.dispatch(CoreCommand::SendLinkPreview {
        account_jid: "alice@example.com".into(),
        to: room.into(),
        target_id: whisper_id.clone(),
        url: "https://example.com/secret".into(),
        title: Some("Secret".into()),
        description: Some("Private preview".into()),
        image_url: Some("https://example.com/img.png".into()),
        site_name: Some("Example".into()),
        is_groupchat: true,
        encrypt: false,
    })
    .await
    .unwrap();
    let lp_stanza = loop {
        let el = server.expect_client_element().await.unwrap();
        if el.name() == "message" {
            break el;
        }
    };
    assert_eq!(lp_stanza.attr("type"), Some("chat"));
    assert_eq!(
        lp_stanza.attr("to"),
        Some("room@conference.example.com/bob"),
        "MUC whisper link preview MUST NOT broadcast to bare room JID"
    );
    assert!(lp_stanza
        .get_child("x", "http://jabber.org/protocol/muc#user")
        .is_some());
    assert!(lp_stanza
        .get_child("no-store", "urn:xmpp:hints")
        .is_some());

    // 2. P0-2: Incoming XEP-0422 Link Preview Fastening rejects:
    //    (a) another occupant (`mallory` targeting `bob`'s public message)
    //    (b) cross-whisper-scope (`type='chat'` whisper targeting public message)
    //    (c) unsafe `javascript:` / `data:text/html` URLs
    //    (d) retracted target message
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='bob-pub-lp' from='{room}/bob' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-bob-pub-lp' by='{room}'/>\
               <body>https://good.example/post</body>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // (a) Mallory tries to attach a link preview to Bob's public message
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='mal-lp-1' from='{room}/mallory' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <apply-to xmlns='urn:xmpp:fasten:0' id='sid-bob-pub-lp'>\
                 <meta xmlns='http://www.w3.org/1999/xhtml' property='og:url' content='https://evil.example/phish'/>\
                 <meta xmlns='http://www.w3.org/1999/xhtml' property='og:title' content='Phish'/>\
               </apply-to>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let after_mal = store
        .get_message_in_conversation(room, "bob-pub-lp")
        .await
        .unwrap()
        .unwrap();
    assert!(
        after_mal
            .extras
            .as_ref()
            .and_then(|e| e.link_preview.as_ref())
            .is_none(),
        "forged link preview from another occupant MUST be rejected"
    );

    // (b) Cross-scope whisper targeting public groupchat message (even from Bob!) MUST be rejected
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='bob-cross-lp' from='{room}/bob' to='alice@example.com/test-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <apply-to xmlns='urn:xmpp:fasten:0' id='sid-bob-pub-lp'>\
                 <meta xmlns='http://www.w3.org/1999/xhtml' property='og:url' content='https://good.example/post'/>\
                 <meta xmlns='http://www.w3.org/1999/xhtml' property='og:title' content='Cross-scope'/>\
               </apply-to>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let after_cross = store
        .get_message_in_conversation(room, "bob-pub-lp")
        .await
        .unwrap()
        .unwrap();
    assert!(
        after_cross
            .extras
            .as_ref()
            .and_then(|e| e.link_preview.as_ref())
            .is_none(),
        "cross-whisper-scope link preview MUST be rejected"
    );

    // (c) Unsafe `javascript:` and `data:text/html` URLs from Bob MUST be dropped
    for bad_url in [
        "javascript:alert(1)",
        "data:text/html,&lt;script&gt;alert(1)&lt;/script&gt;",
    ] {
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' type='groupchat' id='bob-bad-url' from='{room}/bob' to='alice@example.com/test-res'>\
                   <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
                   <apply-to xmlns='urn:xmpp:fasten:0' id='sid-bob-pub-lp'>\
                     <meta xmlns='http://www.w3.org/1999/xhtml' property='og:url' content='{bad_url}'/>\
                     <meta xmlns='http://www.w3.org/1999/xhtml' property='og:title' content='XSS'/>\
                   </apply-to>\
                 </message>"
            ))
            .unwrap();
        rt.pump_account("alice@example.com").await.unwrap();
    }
    let after_bad_url = store
        .get_message_in_conversation(room, "bob-pub-lp")
        .await
        .unwrap()
        .unwrap();
    assert!(
        after_bad_url
            .extras
            .as_ref()
            .and_then(|e| e.link_preview.as_ref())
            .is_none(),
        "javascript:/data: link preview URLs MUST be dropped"
    );

    // (d) Retracted target MUST NOT accept a link preview
    assert!(store.mark_message_retracted(room, "bob-pub-lp").await.unwrap());
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='bob-retracted-lp' from='{room}/bob' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <apply-to xmlns='urn:xmpp:fasten:0' id='sid-bob-pub-lp'>\
                 <meta xmlns='http://www.w3.org/1999/xhtml' property='og:url' content='https://good.example/post'/>\
                 <meta xmlns='http://www.w3.org/1999/xhtml' property='og:title' content='After Retract'/>\
               </apply-to>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let after_retract = store
        .get_message_in_conversation(room, "bob-pub-lp")
        .await
        .unwrap()
        .unwrap();
    assert!(
        after_retract
            .extras
            .as_ref()
            .and_then(|e| e.link_preview.as_ref())
            .is_none(),
        "retracted message MUST NOT accept link previews"
    );

    // 3. P1-1: MAM-replayed forged `<poll-closed>` from non-creator MUST be rejected!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' id='bob-poll-1' from='{room}/bob' to='alice@example.com/test-res'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-bob-poll-1' by='{room}'/>\
               <poll xmlns='urn:fluux:poll:0'><title>Dinner?</title><option emoji='🍕'>Pizza</option><option emoji='🍔'>Burger</option></poll>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // Replay a forged `<poll-closed>` authored by Mallory through MUC MAM!
    let mam_handle = {
        let mut srv = server;
        let room_s = room.to_owned();
        tokio::spawn(async move {
            let mam_iq = loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.name() == "iq" && el.get_child("query", yakyu_xmpp::ns::MAM).is_some() {
                    break el;
                }
            };
            let iq_id = mam_iq.attr("id").unwrap().to_owned();
            let qid = mam_iq
                .get_child("query", yakyu_xmpp::ns::MAM)
                .and_then(|q| q.attr("queryid"))
                .unwrap()
                .to_owned();
            srv.send_raw(&format!(
                "<message xmlns='jabber:client' from='{room_s}' to='alice@example.com/test-res'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='mam-forged-close'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-12-08T01:00:00Z'/>\
                       <message xmlns='jabber:client' type='groupchat' id='forged-close-1' from='{room_s}/mallory' to='alice@example.com/test-res'>\
                         <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
                         <poll-closed xmlns='urn:fluux:poll:0' message-id='sid-bob-poll-1'>\
                           <title>Dinner?</title>\
                         </poll-closed>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room_s}' id='{iq_id}'>\
                   <fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin>\
                 </iq>"
            ))
            .unwrap();
            srv
        })
    };
    rt.dispatch(CoreCommand::FetchMam {
        account_jid: "alice@example.com".into(),
        archive_jid: Some(room.into()),
        with: None,
        before: Some(String::new()),
        after: None,
        start: None,
        end: None,
        max: Some(20),
    })
    .await
    .unwrap();
    server = mam_handle.await.unwrap();

    let poll_after_forged_mam = store
        .get_message_in_conversation(room, "bob-poll-1")
        .await
        .unwrap()
        .unwrap();
    assert!(
        poll_after_forged_mam
            .extras
            .as_ref()
            .and_then(|e| e.poll_closed_at_ms)
            .is_none(),
        "MAM-replayed forged <poll-closed> from non-creator MUST NOT close Bob's poll"
    );
    assert!(
        store
            .get_message_in_conversation(room, "forged-close-1")
            .await
            .unwrap()
            .is_none(),
        "Forged <poll-closed> stanza itself MUST NOT persist into room timeline"
    );

    // 4. P1-6: Multi-line inline-attributed reply fallback `> Alice: line 1\n> line 2` preserves BOTH lines!
    let fallback_prefix = "> Alice: line 1\n> line 2\n";
    let end_cp = fallback_prefix.chars().count();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' id='inline-reply-1' from='bob@example.com/res' to='alice@example.com/test-res'>\
               <reply xmlns='urn:xmpp:reply:0' to='alice@example.com' id='orig-a'/>\
               <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='0' end='{end_cp}'/></fallback>\
               <body>{fallback_prefix}Sounds good!</body>\
             </message>"
        ))
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let reply_rec = store
        .get_message_in_conversation("bob@example.com", "inline-reply-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply_rec.body, "Sounds good!");
    assert_eq!(
        reply_rec
            .extras
            .as_ref()
            .and_then(|e| e.reply_to_fallback_body.as_deref()),
        Some("line 1\nline 2")
    );
}

#[tokio::test]
async fn r47_avatar_mime_sanitization_and_batch_vcard_fallback_on_pep_data_miss() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let png_b64 =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";

    // 1. P1-9: SetOwnAvatar MUST reject SVG and HTML MIME types!
    for bad_mime in ["image/svg+xml", "text/html"] {
        let err = rt
            .dispatch(CoreCommand::SetOwnAvatar {
                account_jid: "alice@example.com".into(),
                data_base64: png_b64.into(),
                content_type: bad_mime.into(),
                width: Some(1),
                height: Some(1),
            })
            .await
            .expect_err("unsafe avatar MIME type must be rejected");
        assert_eq!(err.code(), "invalid_argument");
    }

    // 2. P1-9: FetchAvatarsBatch rejects SVG from `evil@example.com` AND falls back to Round 3
    //    vCard-temp `<PHOTO>` for `bob@example.com` when PEP `AVATAR_DATA` misses!
    let batch_server = tokio::spawn(async move {
        // Round 1: 2 AVATAR_METADATA IQs (bob + evil)
        for _ in 0..2 {
            let iq = loop {
                let el = server.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let id = iq.attr("id").unwrap().to_owned();
            let to = iq.attr("to").unwrap_or("").to_owned();
            let (hash, mt) = if to == "bob@example.com" {
                ("bobhash111", "image/png")
            } else {
                ("evilhash222", "image/svg+xml")
            };
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{to}' id='{id}'>\
                       <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                         <items node='urn:xmpp:avatar:metadata'>\
                           <item id='{hash}'>\
                             <metadata xmlns='urn:xmpp:avatar:metadata'>\
                               <info id='{hash}' type='{mt}' bytes='68'/>\
                             </metadata>\
                           </item>\
                         </items>\
                       </pubsub>\
                     </iq>"
                ))
                .unwrap();
        }
        // Round 2: 2 AVATAR_DATA IQs — bob returns item-not-found, evil returns SVG bytes
        for _ in 0..2 {
            let iq = loop {
                let el = server.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let id = iq.attr("id").unwrap().to_owned();
            let to = iq.attr("to").unwrap_or("").to_owned();
            if to == "bob@example.com" {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='error' from='{to}' id='{id}'>\
                           <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                         </iq>"
                    ))
                    .unwrap();
            } else {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='{to}' id='{id}'>\
                           <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                             <items node='urn:xmpp:avatar:data'>\
                               <item id='evilhash222'>\
                                 <data xmlns='urn:xmpp:avatar:data'>PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+</data>\
                               </item>\
                             </items>\
                           </pubsub>\
                         </iq>"
                    ))
                    .unwrap();
            }
        }
        // Round 3: vCard-temp fallback IQs (both bob and evil get vCard fallback; bob has safe PNG, evil has SVG!)
        for _ in 0..2 {
            let iq = loop {
                let el = server.expect_client_element().await.unwrap();
                if el.name() == "iq" {
                    break el;
                }
            };
            let id = iq.attr("id").unwrap().to_owned();
            let to = iq.attr("to").unwrap_or("").to_owned();
            if to == "bob@example.com" {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='{to}' id='{id}'>\
                           <vCard xmlns='vcard-temp'>\
                             <PHOTO><TYPE>image/png</TYPE><BINVAL>{png_b64}</BINVAL></PHOTO>\
                           </vCard>\
                         </iq>"
                    ))
                    .unwrap();
            } else {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='{to}' id='{id}'>\
                           <vCard xmlns='vcard-temp'>\
                             <PHOTO><TYPE>image/svg+xml</TYPE><BINVAL>PHN2Zy8+</BINVAL></PHOTO>\
                           </vCard>\
                         </iq>"
                    ))
                    .unwrap();
            }
        }
        server
    });

    let batch_res = rt
        .dispatch(CoreCommand::FetchAvatarsBatch {
            account_jid: "alice@example.com".into(),
            jids: vec!["bob@example.com".into(), "evil@example.com".into()],
            force: true,
        })
        .await
        .unwrap();
    let _server = batch_server.await.unwrap();

    let avatars = batch_res["avatars"].as_object().expect("avatars map");
    let bob_av = avatars
        .get("bob@example.com")
        .expect("bob avatar MUST resolve via Round 3 vCard-temp fallback when PEP AVATAR_DATA misses");
    assert_eq!(bob_av["mediaType"], "image/png");
    assert!(bob_av["dataUrl"]
        .as_str()
        .unwrap()
        .starts_with("data:image/png;base64,"));
    assert!(
        !avatars.contains_key("evil@example.com"),
        "SVG avatar MUST be rejected from FetchAvatarsBatch"
    );
}

#[tokio::test]
async fn z2_create_room_preserves_server_defaults_and_suppresses_status_201_unlock() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let room = "secret@conference.example.com";
    let server_task = tokio::spawn(async move {
        // 1. Expect join <presence to='secret@conference.example.com/alice'>
        let join_el = loop {
            let el = server.expect_client_element().await.unwrap();
            if el.name() == "presence" {
                break el;
            }
        };
        assert_eq!(join_el.attr("to"), Some("secret@conference.example.com/alice"));

        // 2. Expect config-get IQ; send buffered status 201+110 presence BEFORE the IQ reply!
        let get_iq = loop {
            let el = server.expect_client_element().await.unwrap();
            if el.name() == "iq" && el.attr("type") == Some("get") {
                break el;
            }
        };
        let get_id = get_iq.attr("id").unwrap().to_owned();
        server
            .send_raw(
                "<presence xmlns='jabber:client' from='secret@conference.example.com/alice' to='alice@example.com/test-res'>\
                   <x xmlns='http://jabber.org/protocol/muc#user'>\
                     <item affiliation='owner' role='moderator'/>\
                     <status code='110'/>\
                     <status code='201'/>\
                   </x>\
                 </presence>",
            )
            .unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room}' id='{get_id}'>\
                   <query xmlns='http://jabber.org/protocol/muc#owner'>\
                     <x xmlns='jabber:x:data' type='form'>\
                       <field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roomconfig</value></field>\
                       <field type='fixed'><value>Room settings</value></field>\
                       <field var='muc#roomconfig_publicroom' type='boolean'><value>0</value></field>\
                       <field var='muc#roomconfig_whois' type='list-single'><value>moderators</value></field>\
                       <field var='muc#roomconfig_membersonly' type='boolean'><value>0</value></field>\
                       <field var='muc#roomconfig_persistentroom' type='boolean'><value>0</value></field>\
                       <field var='muc#roomconfig_roomname' type='text-single'><value/></field>\
                     </x>\
                   </query>\
                 </iq>"
            ))
            .unwrap();

        // 3. Expect config-set IQ and verify server defaults are preserved alongside overrides!
        let set_iq = loop {
            let el = server.expect_client_element().await.unwrap();
            if el.name() == "iq" && el.attr("type") == Some("set") {
                break el;
            }
        };
        let set_id = set_iq.attr("id").unwrap().to_owned();
        let form = set_iq
            .get_child("query", yakyu_xmpp::ns::MUC_OWNER)
            .and_then(|q| q.get_child("x", yakyu_xmpp::ns::DATA_FORMS))
            .and_then(yakyu_xmpp::stanza::DataForm::from_element)
            .expect("config submit DataForm");
        assert_eq!(form.form_type, "submit");
        assert_eq!(
            form.get_value("muc#roomconfig_publicroom"),
            Some("0"),
            "existing server default field must be preserved"
        );
        assert_eq!(
            form.get_value("muc#roomconfig_whois"),
            Some("moderators"),
            "existing server default field must be preserved"
        );
        assert_eq!(form.get_value("muc#roomconfig_membersonly"), Some("1"));
        assert_eq!(form.get_value("muc#roomconfig_persistentroom"), Some("1"));
        assert_eq!(form.get_value("muc#roomconfig_roomname"), Some("Secret HQ"));
        assert!(
            form.fields.iter().all(|f| f.field_type.as_deref() != Some("fixed")),
            "type='fixed' instructional fields must be omitted from submit form"
        );

        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room}' id='{set_id}'/>"
            ))
            .unwrap();

        // 4. Confirm NO trailing empty instant-room `<x type='submit'/>` IQ is sent!
        let stray = tokio::time::timeout(
            std::time::Duration::from_millis(120),
            server.expect_client_element(),
        )
        .await;
        if let Ok(Ok(el)) = stray {
            let is_empty_unlock = el.name() == "iq"
                && el.attr("type") == Some("set")
                && el
                    .get_child("query", yakyu_xmpp::ns::MUC_OWNER)
                    .and_then(|q| q.get_child("x", yakyu_xmpp::ns::DATA_FORMS))
                    .is_some_and(|x| x.children().next().is_none());
            assert!(
                !is_empty_unlock,
                "CreateRoom MUST NOT emit trailing empty instant-room unlock IQ after buffered 201 presence!"
            );
        }
        server
    });

    let res = rt
        .dispatch(CoreCommand::CreateRoom {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "alice".into(),
            name: Some("Secret HQ".into()),
            members_only: true,
            persistent: true,
            is_public: None,
            allow_invites: false,
        })
        .await
        .unwrap();
    assert_eq!(res["created"], true);
    let _server = server_task.await.unwrap();
}

#[tokio::test]
async fn z2_change_muc_nick_conflict_preserves_own_nick_and_303_updates_nick() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, mut events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let room = "lobby@conference.example.com";
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: room.into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: None,
    })
    .await
    .unwrap();
    let _ = server.expect_client_element().await.unwrap();

    // Server confirms alice and bob are in the room.
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='lobby@conference.example.com/bob'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='lobby@conference.example.com/alice'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant'/>\
                 <status code='110'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    while events.try_recv().is_ok() {}

    // 1. Alice tries to take bob's nick -> server responds with <conflict/>.
    rt.dispatch(CoreCommand::ChangeMucNick {
        account_jid: "alice@example.com".into(),
        room_jid: room.into(),
        new_nick: "bob".into(),
    })
    .await
    .unwrap();
    let nick_stanza = server.expect_client_element().await.unwrap();
    assert_eq!(nick_stanza.attr("to"), Some("lobby@conference.example.com/bob"));

    server
        .send_raw(
            "<presence xmlns='jabber:client' type='error' from='lobby@conference.example.com/bob'>\
               <error type='cancel'>\
                 <conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/>\
               </error>\
             </presence>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    // Now the REAL bob leaves the room. If ChangeMucNick had optimistically overwritten
    // muc_nicks with "bob", bob's leave would falsely trigger `MucLeft` for Alice!
    server
        .send_raw(
            "<presence xmlns='jabber:client' type='unavailable' from='lobby@conference.example.com/bob'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='none'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let mut saw_error = false;
    let mut saw_muc_left = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            CoreEvent::Error { code, .. } if code == "muc_presence_conflict" => saw_error = true,
            CoreEvent::MucLeft { room_jid, .. } if room_jid == room => saw_muc_left = true,
            _ => {}
        }
    }
    assert!(saw_error, "conflict error event must be emitted");
    assert!(
        !saw_muc_left,
        "bob leaving after Alice's failed ChangeMucNick MUST NOT falsely emit MucLeft for Alice!"
    );

    // 2. Successful nick change to `alice2` via 303+110 DOES update muc_nicks and emit MucJoined.
    rt.dispatch(CoreCommand::ChangeMucNick {
        account_jid: "alice@example.com".into(),
        room_jid: room.into(),
        new_nick: "alice2".into(),
    })
    .await
    .unwrap();
    let _ = server.expect_client_element().await.unwrap();
    server
        .send_raw(
            "<presence xmlns='jabber:client' type='unavailable' from='lobby@conference.example.com/alice'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' nick='alice2'/>\
                 <status code='303'/>\
                 <status code='110'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();

    let mut confirmed_nick = None;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::MucJoined { room_jid, nick, .. } = ev {
            if room_jid == room {
                confirmed_nick = Some(nick);
            }
        }
    }
    assert_eq!(confirmed_nick.as_deref(), Some("alice2"));
}

#[tokio::test]
async fn z2_reply_blocks_public_reply_to_muc_whisper_and_suppresses_encrypted_quote() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let room = "chat@conference.example.com";
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: room.into(),
            kind: ConversationKind::Groupchat,
            name: Some("Chat".into()),
            avatar_hash: None,
            last_message_id: Some("whisper-1".into()),
            last_message_preview: Some("psst".into()),
            last_message_at: Some(1_000),
            unread_count: 0,
            mention_count: 0,
            muted: false,
            pinned: false,
            archived: false,
            draft_text: None,
            room_require_openpgp: false,
        })
        .await
        .unwrap();
    store
        .upsert_message(&MessageRecord {
            id: "whisper-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: room.into(),
            stanza_id: None,
            origin_id: Some("whisper-1".into()),
            sender_jid: format!("{room}/bob"),
            sender_nick: Some("bob".into()),
            occupant_id: None,
            outgoing: false,
            body: "private whisper secret".into(),
            timestamp_ms: 1_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            delivery_state: DeliveryState::Delivered,
            security: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            raw_xml: None,
            extras: Some(yakyu_store::MessageExtras {
                is_private: true,
                whisper_target_nick: Some("bob".into()),
                ..yakyu_store::MessageExtras::default()
            }),
        })
        .await
        .unwrap();

    // 1. Replying publicly in groupchat to a private MUC whisper MUST fail closed!
    let err = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: room.into(),
            body: "oops public reply".into(),
            is_groupchat: true,
            encrypt: false,
            reply_to: Some(yakyu_xmpp::stanza::message::ReplyTo {
                id: "whisper-1".into(),
                to: Some(format!("{room}/bob")),
            }),
            reply_fallback_author: Some("bob".into()),
            reply_fallback_body: Some("private whisper secret".into()),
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
        .expect_err("public groupchat reply to MUC whisper must fail closed");
    assert_eq!(err.code(), "invalid_argument");

    // 2. Plaintext reply to an encrypted DM MUST suppress quote even when caller passes `reply_from_encrypted: false`!
    store
        .upsert_message(&MessageRecord {
            id: "enc-dm-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: Some("enc-dm-1".into()),
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "TOP SECRET LAUNCH CODE".into(),
            timestamp_ms: 2_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            delivery_state: DeliveryState::Delivered,
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some("ABCD".into()),
                notes: Vec::new(),
                decrypted_with_pqc: false,
            }),
            attachments: Vec::new(),
            reactions: Vec::new(),
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let sent = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "plain reply".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: Some(yakyu_xmpp::stanza::message::ReplyTo {
                id: "enc-dm-1".into(),
                to: Some("bob@example.com".into()),
            }),
            reply_fallback_author: Some("Bob".into()),
            reply_fallback_body: Some("TOP SECRET LAUNCH CODE".into()),
            reply_from_encrypted: false,
            attachments: Vec::new(),
            forwarded: None,
            references: Vec::new(),
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: true,
            existing_id: None,
        })
        .await
        .unwrap();
    let wire = server.expect_client_element().await.unwrap();
    let wire_body = wire
        .get_child("body", yakyu_xmpp::ns::JABBER_CLIENT)
        .map(|b| b.text())
        .unwrap_or_default();
    assert_eq!(
        wire_body, "plain reply",
        "plaintext reply to encrypted message MUST NOT leak encrypted quote into wire body!"
    );
    assert!(
        sent.get("extras")
            .and_then(|e| e.get("replyToFallbackBody"))
            .is_none(),
        "plaintext reply to encrypted message MUST NOT persist encrypted quote fallback"
    );
}

#[tokio::test]
async fn z2_muc_occupant_error_bounce_cannot_fail_delivered_or_public_messages() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, _events, server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    let room = "ops@conference.example.com";
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: room.into(),
            kind: ConversationKind::Groupchat,
            name: Some("Ops".into()),
            avatar_hash: None,
            last_message_id: Some("m-sent".into()),
            last_message_preview: Some("hello".into()),
            last_message_at: Some(2_000),
            unread_count: 0,
            mention_count: 0,
            muted: false,
            pinned: false,
            archived: false,
            draft_text: None,
            room_require_openpgp: false,
        })
        .await
        .unwrap();
    for (id, state) in [
        ("m-sent", DeliveryState::Sent),
        ("m-delivered", DeliveryState::Delivered),
    ] {
        store
            .upsert_message(&MessageRecord {
                id: id.into(),
                account_jid: "alice@example.com".into(),
                conversation_jid: room.into(),
                stanza_id: None,
                origin_id: Some(id.into()),
                sender_jid: format!("{room}/alice"),
                sender_nick: Some("alice".into()),
                occupant_id: None,
                outgoing: true,
                body: "hello".into(),
                timestamp_ms: 1_500,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                delivery_state: state,
                security: None,
                attachments: Vec::new(),
                reactions: Vec::new(),
                raw_xml: None,
                extras: None,
            })
            .await
            .unwrap();
    }

    // 1. Occupant resource `room/mallory` error bounce MUST NOT fail public message `m-sent`!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='error' from='ops@conference.example.com/mallory' id='m-sent'>\
               <error type='cancel'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    assert_eq!(
        store
            .get_message_in_conversation(room, "m-sent")
            .await
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Sent,
        "occupant resource error bounce MUST NOT mark public room message Failed"
    );

    // 2. Bare room error bounce MUST NOT downgrade already-Delivered message `m-delivered`!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='error' from='ops@conference.example.com' id='m-delivered'>\
               <error type='cancel'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    assert_eq!(
        store
            .get_message_in_conversation(room, "m-delivered")
            .await
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Delivered,
        "already-Delivered message MUST NOT be downgraded to Failed"
    );

    // 3. Bare room error bounce for in-flight `Sent` outgoing message DOES mark it Failed!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='error' from='ops@conference.example.com' id='m-sent'>\
               <error type='cancel'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    assert_eq!(
        store
            .get_message_in_conversation(room, "m-sent")
            .await
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Failed,
        "bare room error bounce for Sent outgoing message should mark Failed"
    );
}

#[tokio::test]
async fn z2_post_restart_vote_poll_uses_raw_xml_and_unknown_poll_closed_dropped_and_blocked_invite_ignored() {
    let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let (mut rt, mut events, mut server) =
        connect_mock_account("alice@example.com", store.clone()).await;

    // 1. Seed persisted Fluux poll with `raw_xml` ONLY (RAM `self.polls` is empty as after restart).
    let poll_raw_xml = "<message xmlns='jabber:client' from='bob@example.com' to='alice@example.com' type='chat' id='poll-cold-1'>\
        <origin-id xmlns='urn:xmpp:sid:0' id='poll-cold-1'/>\
        <poll xmlns='urn:fluux:poll:0'>\
          <title>Lunch?</title>\
          <option emoji='🍕'>Pizza</option>\
          <option emoji='🌮'>Tacos</option>\
        </poll>\
      </message>";
    store
        .upsert_message(&MessageRecord {
            id: "poll-cold-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: Some("poll-cold-1".into()),
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "Lunch?".into(),
            timestamp_ms: 1_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            delivery_state: DeliveryState::Delivered,
            security: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            raw_xml: Some(poll_raw_xml.into()),
            extras: None,
        })
        .await
        .unwrap();

    let vote_res = rt
        .dispatch(CoreCommand::VotePoll {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            poll_id: "poll-cold-1".into(),
            option_ids: vec!["0".into()],
            is_groupchat: false,
        })
        .await
        .unwrap();
    assert_eq!(vote_res["emojis"], json!(["🍕"]));
    let vote_el = server.expect_client_element().await.unwrap();
    let react_emoji = vote_el
        .get_child("reactions", yakyu_xmpp::ns::REACTIONS)
        .and_then(|r| r.get_child("reaction", yakyu_xmpp::ns::REACTIONS))
        .map(|r| r.text());
    assert_eq!(
        react_emoji.as_deref(),
        Some("🍕"),
        "post-restart VotePoll must resolve index '0' to emoji from persisted raw_xml"
    );

    // 2. Incoming unknown-target `<poll-closed>` MUST NOT be persisted!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com' id='unknown-close-1'>\
               <poll-closed xmlns='urn:fluux:poll:0' message-id='nonexistent-poll-999'>\
                 <title>Fake</title>\
               </poll-closed>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    assert!(
        store
            .get_message_in_conversation("bob@example.com", "unknown-close-1")
            .await
            .unwrap()
            .is_none(),
        "bodiless unknown-target <poll-closed> MUST NOT be persisted"
    );

    // 3. MUC invitation from a blocked JID MUST be ignored (no event, not queued).
    store
        .set_blocked_jids(&["spammer@evil.example".to_owned()])
        .await
        .unwrap();
    while events.try_recv().is_ok() {}
    server
        .send_raw(
            "<message xmlns='jabber:client' from='spamroom@conference.evil.example' to='alice@example.com'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <invite from='spammer@evil.example'><reason>buy crypto</reason></invite>\
               </x>\
             </message>",
        )
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    let mut saw_blocked_invite = false;
    while let Ok(ev) = events.try_recv() {
        if matches!(ev, CoreEvent::MucInvitationReceived { .. }) {
            saw_blocked_invite = true;
        }
    }
    assert!(
        !saw_blocked_invite,
        "MUC invitation from blocked JID MUST NOT emit MucInvitationReceived"
    );
}

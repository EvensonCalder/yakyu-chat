// @scope.file yakyu_core.integration_tests
// @hash sha256:pending
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_core.lib sha256:8813c01cfb70b442
// @ref default yakyu_core.e2ee sha256:069264ca645d73c0
// @ref default yakyu_core.session sha256:f5fc9e796b5c9335
// @ref default yakyu_core.runtime sha256:eb73f3e1d4414524
// @ref default yakyu_core.export sha256:0a07c631d4b0caef
// Comprehensive offline integration tests for yakyu-core covering two-party PQC OX chat over MockXmppServer, PQC anti-downgrade blocking, outer-signature fail-closed warning, TrustStateSeal v2 tamper detection & verification sync, XEP-0373 §5 multi-key backup/restore, full XEP session flows (edit/retract/reaction/receipt/MAM/MUC/moderation/snapshot/notification), and CLI plaintext history export with attachment download & XEP-0454 aesgcm decryption.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use minidom::Element;
use sequoia_openpgp::{
    cert::Cert,
    parse::Parse,
    policy::StandardPolicy,
    serialize::stream::{LiteralWriter, Message, Recipient, Signer},
};

use yakyu_core::{
    export_messages_to_file_with_fetcher, export_messages_to_string_with_fetcher,
    sanitize_attachment_filename, AccountConfig, AttachmentFetcher, CoreCommand, CoreError,
    CoreEvent, CoreResult, ExportFilter, ExportFormat, OpenPgpProvider, TrustAction, YakyuRuntime,
};
use yakyu_openpgp::{
    encrypt_media_bytes, format_aesgcm_url, generate_key, now_system_time,
    serialize_payload_envelope, wrap_for_signcrypt, KeyProfile, SigncryptValidationContext,
    TrustStateStatus, OUTER_SIGNATURE_NOTE, TRUST_RECORDS_STORAGE_KEY, VERIFICATION_SETS_NODE,
};
use yakyu_store::{
    AccountStore, AttachmentRecord, ConversationKind, ConversationRecord, DeliveryState,
    InMemoryAccountStore, MessagePageQuery, MessageRecord, MessageSecurity, MessageTrust,
    SqliteAccountStore, KV_NS_OPENPGP_TRUST,
};
use yakyu_xmpp::mock::MockXmppServer;
use yakyu_xmpp::ns;
use yakyu_xmpp::sasl::ScramMechanism;

fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName")
}

/// Receive the next client stanza (`<iq>`, `<message>`, `<presence>`), skipping any XEP-0198 `<r/>` ack requests.
async fn expect_client_stanza(server: &mut MockXmppServer) -> Element {
    loop {
        let el = server.expect_client_element().await.unwrap();
        if el.is("r", ns::SM) || el.is("a", ns::SM) {
            continue;
        }
        return el;
    }
}

/// Extract a PEP publish `<item>` payload and node name from an outgoing `<iq type='set'>`.
fn extract_pep_publish(iq: &Element) -> (String, String, Element) {
    let iq_id = iq.attr("id").unwrap().to_owned();
    let pubsub = iq.get_child("pubsub", ns::PUBSUB).unwrap();
    let publish = pubsub.get_child("publish", ns::PUBSUB).unwrap();
    let node = publish.attr("node").unwrap().to_owned();
    let item = publish.get_child("item", ns::PUBSUB).unwrap();
    let payload = item.children().next().unwrap().clone();
    (iq_id, node, payload)
}

fn iq_result(id: &str, payload: Option<Element>) -> Element {
    let mut b = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "result")
        .attr(nc("id"), id);
    if let Some(el) = payload {
        b = b.append(el);
    }
    b.build()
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
    let mut b = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "result")
        .attr(nc("id"), iq_id);
    if let Some(f) = from {
        b = b.attr(nc("from"), f);
    }
    b.append(pubsub).build()
}

/// Test 1 & 2: Two-party E2E PQC OpenPGP chat over `MockXmppServer` + PQC anti-downgrade protection.
#[tokio::test]
async fn two_party_pqc_ox_chat_and_anti_downgrade_guard() {
    let (alice_transport, mut alice_server) = MockXmppServer::pair();
    let (bob_transport, mut bob_server) = MockXmppServer::pair();

    let alice_store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let bob_store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("bob@example.com"));

    let mut alice_rt = YakyuRuntime::new();
    let mut bob_rt = YakyuRuntime::new();
    let mut bob_events = bob_rt.subscribe();

    // Shared in-memory PEP store bridged by the mock server tasks.
    let pep_storage: Arc<tokio::sync::Mutex<HashMap<(String, String), Element>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    // Spawn Alice's mock server.
    let pep_a = pep_storage.clone();
    let (alice_to_bob_tx, mut alice_to_bob_rx) = tokio::sync::mpsc::unbounded_channel::<Element>();
    let alice_srv_task = tokio::spawn(async move {
        alice_server
            .accept_scram_session(
                "example.com",
                "alice",
                "alice-pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/dev1",
                "sm-alice-1",
            )
            .await
            .unwrap();

        // 1. Alice queries own existing public-keys-list (multi-device merge) then publishes pubkey + public-keys-list (2 PEP publish IQs).
        let mut published = 0usize;
        while published < 2 {
            let iq = expect_client_stanza(&mut alice_server).await;
            let id = iq.attr("id").unwrap().to_owned();
            if iq
                .get_child("pubsub", ns::PUBSUB)
                .and_then(|p| p.get_child("items", ns::PUBSUB))
                .is_some()
            {
                alice_server.send_element(&iq_result(&id, None)).unwrap();
                continue;
            }
            let (id, node, payload) = extract_pep_publish(&iq);
            pep_a
                .lock()
                .await
                .insert(("alice@example.com".into(), node), payload);
            alice_server.send_element(&iq_result(&id, None)).unwrap();
            published += 1;
        }

        // 2. Alice queries Bob's public-keys-list and Bob's specific pubkey node.
        for _ in 0..2 {
            let iq = expect_client_stanza(&mut alice_server).await;
            let id = iq.attr("id").unwrap().to_owned();
            let to = iq.attr("to").unwrap().to_owned();
            let node = iq
                .get_child("pubsub", ns::PUBSUB)
                .unwrap()
                .get_child("items", ns::PUBSUB)
                .unwrap()
                .attr("node")
                .unwrap()
                .to_owned();
            let payload = pep_a.lock().await.get(&(to.clone(), node.clone())).unwrap().clone();
            alice_server
                .send_element(&pep_items_result(&id, Some(&to), &node, "current", payload))
                .unwrap();
        }

        // 3. Alice sends an encrypted OX message to Bob -> relay it to Bob's mock server!
        let ox_msg = expect_client_stanza(&mut alice_server).await;
        assert_eq!(ox_msg.name(), "message");
        assert!(ox_msg.get_child("openpgp", ns::OPENPGP).is_some());
        alice_to_bob_tx.send(ox_msg).unwrap();
    });

    // Spawn Bob's mock server.
    let pep_b = pep_storage.clone();
    let bob_srv_task = tokio::spawn(async move {
        bob_server
            .accept_scram_session(
                "example.com",
                "bob",
                "bob-pw",
                ScramMechanism::ScramSha256,
                "bob@example.com/dev1",
                "sm-bob-1",
            )
            .await
            .unwrap();

        // 1. Bob queries own existing public-keys-list (multi-device merge) then publishes pubkey + public-keys-list (2 PEP publish IQs).
        let mut published = 0usize;
        while published < 2 {
            let iq = expect_client_stanza(&mut bob_server).await;
            let id = iq.attr("id").unwrap().to_owned();
            if iq
                .get_child("pubsub", ns::PUBSUB)
                .and_then(|p| p.get_child("items", ns::PUBSUB))
                .is_some()
            {
                bob_server.send_element(&iq_result(&id, None)).unwrap();
                continue;
            }
            let (id, node, payload) = extract_pep_publish(&iq);
            pep_b
                .lock()
                .await
                .insert(("bob@example.com".into(), node), payload);
            bob_server.send_element(&iq_result(&id, None)).unwrap();
            published += 1;
        }

        // 2. Bob discovers Alice's public-keys-list + pubkey.
        for _ in 0..2 {
            let iq = expect_client_stanza(&mut bob_server).await;
            let id = iq.attr("id").unwrap().to_owned();
            let to = iq.attr("to").unwrap().to_owned();
            let node = iq
                .get_child("pubsub", ns::PUBSUB)
                .unwrap()
                .get_child("items", ns::PUBSUB)
                .unwrap()
                .attr("node")
                .unwrap()
                .to_owned();
            let payload = pep_b.lock().await.get(&(to.clone(), node.clone())).unwrap().clone();
            bob_server
                .send_element(&pep_items_result(&id, Some(&to), &node, "current", payload))
                .unwrap();
        }

        // 3. Relay Alice's OX message to Bob with `from='alice@example.com/dev1'`.
        let relayed = alice_to_bob_rx.recv().await.unwrap();
        let mut with_from = Element::builder("message", ns::JABBER_CLIENT)
            .attr(nc("from"), "alice@example.com/dev1")
            .attr(nc("to"), "bob@example.com/dev1")
            .attr(nc("type"), "chat")
            .attr(nc("id"), relayed.attr("id").unwrap());
        for child in relayed.children() {
            with_from = with_from.append(child.clone());
        }
        bob_server.send_element(&with_from.build()).unwrap();

        // Bob auto-sends XEP-0184 receipt; drain it cleanly.
        let _receipt = expect_client_stanza(&mut bob_server).await;
        bob_server.close();
    });

    // Connect both clients.
    alice_rt
        .add_account_with_transport_and_store(
            AccountConfig::new("alice@example.com", Some("alice-pw".into())),
            alice_store.clone(),
            Box::new(alice_transport),
            false,
        )
        .await
        .unwrap();
    bob_rt
        .add_account_with_transport_and_store(
            AccountConfig::new("bob@example.com", Some("bob-pw".into())),
            bob_store.clone(),
            Box::new(bob_transport),
            false,
        )
        .await
        .unwrap();

    // Generate & publish V6Pqc keys on both sides.
    alice_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "alice@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: true,
            passphrase: None,
        })
        .await
        .unwrap();
    bob_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: "bob@example.com".into(),
            profile: KeyProfile::V6Pqc,
            publish: true,
            passphrase: None,
        })
        .await
        .unwrap();

    // Both discover each other's PQC keys via PEP.
    let bob_keys_seen_by_alice = alice_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "alice@example.com".into(),
            peer_jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(bob_keys_seen_by_alice.as_array().unwrap().len(), 1);
    assert_eq!(bob_keys_seen_by_alice[0]["isPostQuantum"], true);

    let alice_keys_seen_by_bob = bob_rt
        .dispatch(CoreCommand::DiscoverPeerKeys {
            account_jid: "bob@example.com".into(),
            peer_jid: "alice@example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(alice_keys_seen_by_bob.as_array().unwrap().len(), 1);
    assert_eq!(alice_keys_seen_by_bob[0]["isPostQuantum"], true);

    // Bob explicitly verifies Alice's fingerprint so incoming message gets `MessageTrust::Verified`.
    let alice_fp = alice_keys_seen_by_bob[0]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    bob_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: "bob@example.com".into(),
            peer_jid: "alice@example.com".into(),
            fingerprint: alice_fp.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();

    // Alice sends an encrypted PQC OX message to Bob!
    let sent = alice_rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "Post-quantum baseball greeting!".into(),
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
    assert_eq!(sent["security"]["decrypted_with_pqc"], true);

    // Bob pumps the incoming OX message.
    bob_rt.pump_account("bob@example.com").await.unwrap();

    // Verify Bob persisted decrypted plaintext with PQC + Verified trust!
    let bob_msgs = bob_store
        .list_messages(&MessagePageQuery {
            conversation_jid: "alice@example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(bob_msgs.len(), 1);
    assert_eq!(bob_msgs[0].body, "Post-quantum baseball greeting!");
    let sec = bob_msgs[0].security.as_ref().unwrap();
    assert_eq!(sec.protocol_id, "openpgp");
    assert_eq!(sec.trust, MessageTrust::Verified);
    assert!(sec.decrypted_with_pqc);
    assert_eq!(sec.fingerprint.as_deref(), Some(alice_fp.as_str()));

    // Verify Bob emitted a Notification event for the incoming decrypted message!
    let mut saw_notif = false;
    while let Ok(ev) = bob_events.try_recv() {
        if let CoreEvent::Notification(n) = ev {
            assert_eq!(n.body, "Post-quantum baseball greeting!");
            assert!(n.is_encrypted);
            assert!(n.is_pqc);
            assert_eq!(n.unread_total, 1);
            saw_notif = true;
        }
    }
    assert!(saw_notif, "expected CoreEvent::Notification on Bob");

    alice_srv_task.await.unwrap();
    bob_srv_task.await.unwrap();

    // Verify PQC anti-downgrade pin is active on Alice for Bob!
    let alice_sess = alice_rt.account_mut("alice@example.com").unwrap();
    assert!(alice_sess.openpgp().is_peer_pqc_pinned("bob@example.com"));

    // Now simulate Bob switching his PEP key list to a classical-only V4 key!
    let bob_v4 = generate_key("xmpp:bob@example.com", KeyProfile::V4Cv25519).unwrap();
    let v4_entry = yakyu_xmpp::stanza::pep::OxPublicKeyMetadata {
        fingerprint: bob_v4.fingerprint.clone(),
        date: "2026-12-07T12:00:00Z".into(),
        is_v6: false,
    };
    let missing = alice_sess
        .openpgp_mut()
        .ingest_peer_key_list("bob@example.com", &[v4_entry], alice_store.as_ref())
        .await
        .unwrap();
    assert_eq!(missing.len(), 1);
    alice_sess
        .openpgp_mut()
        .ingest_peer_pubkey(
            "bob@example.com",
            Some(&bob_v4.fingerprint),
            bob_v4.public_armored.as_bytes(),
            alice_store.as_ref(),
        )
        .await
        .unwrap();

    // Attempting to encrypt without `allow_pqc_downgrade` MUST fail closed with `PqcDowngradeBlocked`!
    let body_el = Element::builder("body", ns::JABBER_CLIENT)
        .append("should be blocked")
        .build();
    let err = alice_sess
        .openpgp_mut()
        .encrypt_ox_message(
            &["bob@example.com".into()],
            std::slice::from_ref(&body_el),
            false,
            alice_store.as_ref(),
        )
        .await
        .expect_err("silent PQC downgrade must be blocked");
    assert!(
        matches!(err, CoreError::PqcDowngradeBlocked { ref peer_jid, .. } if peer_jid == "bob@example.com"),
        "expected PqcDowngradeBlocked, got {err:?}"
    );

    // Explicit user override (`allow_pqc_downgrade = true`) succeeds.
    let enc_override = alice_sess
        .openpgp_mut()
        .encrypt_ox_message(
            &["bob@example.com".into()],
            &[body_el],
            true,
            alice_store.as_ref(),
        )
        .await
        .unwrap();
    assert!(!enc_override.used_pqc);
}

/// Test 3: Outer-signed (Encrypt-then-Sign) stanza NEVER gets Verified trust and carries `OUTER_SIGNATURE_NOTE`.
#[tokio::test]
async fn outer_signature_never_verified_and_emits_red_warning() {
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let mut bob_pgp = OpenPgpProvider::new("bob@example.com");
    let bob_info = bob_pgp
        .generate_or_upgrade_key(KeyProfile::V6Pqc, bob_store.as_ref())
        .await
        .unwrap();

    // Bob caches AND verifies Alice's key so any legitimate inner signature WOULD be `Verified`.
    bob_pgp
        .ingest_peer_pubkey(
            "alice@example.com",
            Some(&alice_key.fingerprint),
            alice_key.public_armored.as_bytes(),
            bob_store.as_ref(),
        )
        .await
        .unwrap();
    bob_pgp
        .set_key_trust(
            "alice@example.com",
            &alice_key.fingerprint,
            TrustAction::Verified,
            bob_store.as_ref(),
        )
        .await
        .unwrap();

    // Build a valid <signcrypt> XML, then Encrypt-then-Sign (WRONG layer ordering: outer signature!).
    let body_el = Element::builder("body", ns::JABBER_CLIENT)
        .append("forged-outer-signed-body")
        .build();
    let payload_xml = serialize_payload_envelope(&[body_el]).unwrap();
    let signcrypt_xml = wrap_for_signcrypt(
        &payload_xml,
        &["bob@example.com".into()],
        DateTime::<Utc>::from(now_system_time()),
    )
    .unwrap();

    let policy = StandardPolicy::new();
    let now = now_system_time();
    let alice_cert = Cert::from_bytes(alice_key.secret_armored.as_bytes()).unwrap();
    let bob_cert = Cert::from_bytes(bob_info.public_armored.as_bytes()).unwrap();

    let mut inner_encrypted = Vec::new();
    {
        let recipients: Vec<Recipient> = bob_cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .map(Recipient::from)
            .collect();
        let msg = Message::new(&mut inner_encrypted);
        let msg = sequoia_openpgp::serialize::stream::Encryptor::for_recipients(msg, recipients)
            .build()
            .unwrap();
        let mut literal = LiteralWriter::new(msg).build().unwrap();
        literal.write_all(signcrypt_xml.as_bytes()).unwrap();
        literal.finalize().unwrap();
    }
    let mut outer_signed_raw = Vec::new();
    {
        let signer_kp = alice_cert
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
        let msg = Message::new(&mut outer_signed_raw);
        let mut signer = Signer::new(msg, signer_kp).unwrap().build().unwrap();
        signer.write_all(&inner_encrypted).unwrap();
        signer.finalize().unwrap();
    }

    let decrypted = bob_pgp
        .decrypt_ox_message(
            "alice@example.com",
            "bob@example.com",
            &outer_signed_raw,
            &SigncryptValidationContext::default(),
            bob_store.as_ref(),
        )
        .await
        .unwrap();

    assert_eq!(decrypted.signature_status, yakyu_openpgp::SignatureStatus::OuterSignature);
    assert!(!decrypted.signature_verified);
    assert_eq!(decrypted.security.trust, MessageTrust::Untrusted);
    assert!(
        decrypted
            .security
            .notes
            .iter()
            .any(|n| n == OUTER_SIGNATURE_NOTE),
        "expected OUTER_SIGNATURE_NOTE in {:?}",
        decrypted.security.notes
    );
}

/// Test 4: Trust seal v2 tamper detection + cross-device Verification Sync (`urn:xmpp:fluux:verifications:1`).
#[tokio::test]
async fn trust_seal_v2_tamper_detection_and_cross_device_verification_sync() {
    let store_dev1: Arc<dyn AccountStore> =
        Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut dev1 = OpenPgpProvider::new("alice@example.com");
    let _alice_info = dev1
        .generate_or_upgrade_key(KeyProfile::V6Pqc, store_dev1.as_ref())
        .await
        .unwrap();

    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    dev1.ingest_peer_pubkey(
        "bob@example.com",
        Some(&bob_key.fingerprint),
        bob_key.public_armored.as_bytes(),
        store_dev1.as_ref(),
    )
    .await
    .unwrap();

    // Verify Bob's key on Device 1 -> seals trust state v2.
    let verdict = dev1
        .set_key_trust(
            "bob@example.com",
            &bob_key.fingerprint,
            TrustAction::Verified,
            store_dev1.as_ref(),
        )
        .await
        .unwrap();
    assert_eq!(verdict.status, TrustStateStatus::Sealed);

    // Export verification sync PEP IQ on Device 1.
    let sync_iq = dev1
        .build_verification_sync_pep_iq(store_dev1.as_ref())
        .await
        .unwrap();
    let (_iq_id, node, sync_payload) = extract_pep_publish(&sync_iq);
    assert_eq!(node, VERIFICATION_SETS_NODE);

    // Tamper with stored trust records JSON on Device 1 -> verify_trust_seal MUST report Compromised!
    let mut tampered_json: serde_json::Value = serde_json::from_slice(
        &store_dev1
            .get_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    tampered_json["peers"]["bob@example.com"][&bob_key.fingerprint]["decision"] =
        serde_json::json!("tofu");
    store_dev1
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            &serde_json::to_vec(&tampered_json).unwrap(),
        )
        .await
        .unwrap();

    let tamper_verdict = dev1.verify_trust_seal(store_dev1.as_ref()).await.unwrap();
    assert_eq!(tamper_verdict.status, TrustStateStatus::Compromised);

    // Device 2 (fresh store with same account primary key) applies Device 1's verification sync payload!
    let store_dev2: Arc<dyn AccountStore> =
        Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut dev2 = OpenPgpProvider::new("alice@example.com");
    let backup = dev1.create_backup_armored("sync-pass-123", true).unwrap();
    dev2.restore_backup_armored(&backup, "sync-pass-123", store_dev2.as_ref())
        .await
        .unwrap();

    let outcome = dev2
        .apply_verification_sync_element(&sync_payload, store_dev2.as_ref())
        .await
        .unwrap();
    assert!(outcome.applied);
    assert_eq!(outcome.sync_version, 1);
    assert_eq!(outcome.changed_decisions, 1);
    assert!(dev2.trust_records().has_verified("bob@example.com"));
    assert!(dev2.is_peer_pqc_pinned("bob@example.com"));
    assert_eq!(dev2.trust_verdict().status, TrustStateStatus::Sealed);
}

/// Test 5: Multi-key backup & restore (XEP-0373 §5) decrypts historical message encrypted to archived secondary key.
#[tokio::test]
async fn multi_key_backup_restore_decrypts_historical_secondary_key_message() {
    let store_orig: Arc<dyn AccountStore> =
        Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut alice = OpenPgpProvider::new("alice@example.com");

    // 1. Alice starts with a V4 key.
    let v4_info = alice
        .generate_or_upgrade_key(KeyProfile::V4Cv25519, store_orig.as_ref())
        .await
        .unwrap();

    // Bob encrypts a historical message to Alice's V4 key.
    let bob_store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let mut bob = OpenPgpProvider::new("bob@example.com");
    let bob_info = bob
        .generate_or_upgrade_key(KeyProfile::V6Pqc, bob_store.as_ref())
        .await
        .unwrap();
    bob.ingest_peer_pubkey(
        "alice@example.com",
        Some(&v4_info.fingerprint),
        v4_info.public_armored.as_bytes(),
        bob_store.as_ref(),
    )
    .await
    .unwrap();
    let hist_body = Element::builder("body", ns::JABBER_CLIENT)
        .append("Historical message from 2025")
        .build();
    let hist_encrypted = bob
        .encrypt_ox_message(
            &["alice@example.com".into()],
            &[hist_body],
            false,
            bob_store.as_ref(),
        )
        .await
        .unwrap();

    // 2. Alice upgrades to V6Pqc (archiving her V4 key into secondary_keys).
    let pqc_info = alice
        .generate_or_upgrade_key(KeyProfile::V6Pqc, store_orig.as_ref())
        .await
        .unwrap();
    assert_ne!(pqc_info.fingerprint, v4_info.fingerprint);
    assert_eq!(alice.secondary_keys().len(), 1);

    // 3. Alice creates an XEP-0373 §5 multi-key backup and restores into a brand-new provider!
    let backup = alice
        .create_backup_armored("K9X2-PQ7M-W4RN-88TZ", true)
        .unwrap();

    let store_fresh: Arc<dyn AccountStore> =
        Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut restored_alice = OpenPgpProvider::new("alice@example.com");
    let res = restored_alice
        .restore_backup_armored(&backup, "K9X2-PQ7M-W4RN-88TZ", store_fresh.as_ref())
        .await
        .unwrap();
    assert_eq!(res.primary_key.fingerprint, pqc_info.fingerprint);
    assert_eq!(res.secondary_keys_restored, 1);
    assert!(!res.used_legacy_normalization);

    // Cache Bob's pubkey so signature verifies cleanly, and decrypt the historical V4 message!
    restored_alice
        .ingest_peer_pubkey(
            "bob@example.com",
            Some(&bob_info.fingerprint),
            bob_info.public_armored.as_bytes(),
            store_fresh.as_ref(),
        )
        .await
        .unwrap();
    let dec = restored_alice
        .decrypt_ox_message(
            "bob@example.com",
            "alice@example.com",
            &hist_encrypted.raw_bytes,
            &SigncryptValidationContext::default(),
            store_fresh.as_ref(),
        )
        .await
        .unwrap();
    assert!(dec.signature_verified);
    assert_eq!(dec.children[0].text(), "Historical message from 2025");
}

/// Test 6: Full XEP session flow: Edit (0308), Retract (0424), Reaction (0444), Receipt (0184),
/// MAM backfill (0313), MUC join + message + Moderation (0425), UiSnapshot hydration, and Notification.
#[tokio::test]
async fn full_xep_session_flow_mam_muc_moderation_snapshot_and_notifications() {
    let (transport, mut server) = MockXmppServer::pair();
    let store: Arc<dyn AccountStore> = Arc::new(SqliteAccountStore::open_in_memory("alice@example.com").unwrap());
    let mut rt = YakyuRuntime::new();
    let mut events = rt.subscribe();

    let srv_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/cli",
                "sm-full-1",
            )
            .await
            .unwrap();

        // 1. Receive Alice's plain message m1 -> reply with receipt + incoming reply + edit + reaction + retract.
        let m1 = server.expect_client_element().await.unwrap();
        let m1_id = m1.attr("id").unwrap().to_owned();
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/cli' type='chat' id='rcpt-1'>\
                    <received xmlns='urn:xmpp:receipts' id='{m1_id}'/>\
                </message>"
            ))
            .unwrap();

        // Incoming message from Bob with id='bob-m1', then Bob edits it, reacts to it, then retracts another message 'bob-m2'.
        server
            .send_raw(
                "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/cli' type='chat' id='bob-m1'>\
                    <body>Initial hello</body>\
                </message>",
            )
            .unwrap();
        server
            .send_raw(
                "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/cli' type='chat' id='bob-edit-1'>\
                    <body>Edited hello!</body>\
                    <replace xmlns='urn:xmpp:message-correct:0' id='bob-m1'/>\
                </message>",
            )
            .unwrap();
        server
            .send_raw(
                "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/cli' type='chat' id='bob-react-1'>\
                    <reactions xmlns='urn:xmpp:reactions:0' id='bob-m1'><reaction>⚾</reaction></reactions>\
                </message>",
            )
            .unwrap();
        server
            .send_raw(
                "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/cli' type='chat' id='bob-m2'>\
                    <body>Oops typo</body>\
                </message>",
            )
            .unwrap();
        server
            .send_raw(
                "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/cli' type='chat' id='bob-ret-1'>\
                    <retract xmlns='urn:xmpp:message-retract:1' id='bob-m2'/>\
                </message>",
            )
            .unwrap();

        // 2. Expect MAM query IQ -> stream 1 archived result + <fin complete='true'/>.
        let mam_iq = server.expect_client_element().await.unwrap();
        let mam_iq_id = mam_iq.attr("id").unwrap().to_owned();
        let query_id = mam_iq
            .get_child("query", ns::MAM)
            .unwrap()
            .attr("queryid")
            .unwrap()
            .to_owned();
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' from='alice@example.com'>\
                    <result xmlns='urn:xmpp:mam:2' queryid='{query_id}' id='arch-1'>\
                        <forwarded xmlns='urn:xmpp:forward:0'>\
                            <delay xmlns='urn:xmpp:delay' stamp='2026-12-01T10:00:00Z'/>\
                            <message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com' type='chat' id='mam-old-1'>\
                                <body>Archived from MAM</body>\
                            </message>\
                        </forwarded>\
                    </result>\
                </message>"
            ))
            .unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{mam_iq_id}'>\
                    <fin xmlns='urn:xmpp:mam:2' complete='true'>\
                        <set xmlns='http://jabber.org/protocol/rsm'><first>arch-1</first><last>arch-1</last><count>1</count></set>\
                    </fin>\
                </iq>"
            ))
            .unwrap();

        // 3. Expect MUC join presence -> reply self-presence (status 110) + groupchat msg + XEP-0425 moderation signal.
        let muc_join = server.expect_client_element().await.unwrap();
        assert_eq!(muc_join.name(), "presence");
        server
            .send_raw(
                "<presence xmlns='jabber:client' from='team@conf.example.com/alice' to='alice@example.com/cli'>\
                    <x xmlns='http://jabber.org/protocol/muc#user'>\
                        <item affiliation='owner' role='moderator'/>\
                        <status code='110'/>\
                    </x>\
                </presence>",
            )
            .unwrap();
        server
            .send_raw(
                "<message xmlns='jabber:client' from='team@conf.example.com/spammer' to='alice@example.com/cli' type='groupchat' id='spam-1'>\
                    <stanza-id xmlns='urn:xmpp:sid:0' id='muc-sid-99' by='team@conf.example.com'/>\
                    <body>Buy cheap bats</body>\
                </message>",
            )
            .unwrap();
        server
            .send_raw(
                "<message xmlns='jabber:client' from='team@conf.example.com' to='alice@example.com/cli' type='groupchat'>\
                    <retract xmlns='urn:xmpp:message-retract:1' id='muc-sid-99'>\
                        <moderated xmlns='urn:xmpp:message-moderate:1' by='team@conf.example.com/mod'/>\
                        <reason>spam</reason>\
                    </retract>\
                </message>",
            )
            .unwrap();

        server.close();
    });

    rt.add_account_with_transport_and_store(
        AccountConfig::new("alice@example.com", Some("pw".into())),
        store.clone(),
        Box::new(transport),
        false,
    )
    .await
    .unwrap();

    // Send plain message m1.
    let sent = rt
        .dispatch(CoreCommand::SendMessage {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            body: "Hi Bob".into(),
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
    let m1_id = sent["id"].as_str().unwrap().to_owned();

    // Pump receipt + bob-m1 + edit + reaction + bob-m2 + retract (6 incoming stanzas).
    for _ in 0..6 {
        rt.pump_account("alice@example.com").await.unwrap();
    }

    assert_eq!(
        store.get_message(&m1_id).await.unwrap().unwrap().delivery_state,
        DeliveryState::Delivered
    );
    let bob_m1 = store.get_message("bob-m1").await.unwrap().unwrap();
    assert_eq!(bob_m1.body, "Edited hello!");
    assert!(bob_m1.edited_at_ms.is_some());
    assert_eq!(bob_m1.reactions.len(), 1);
    assert_eq!(bob_m1.reactions[0].emoji, "⚾");
    assert!(store.get_message("bob-m2").await.unwrap().unwrap().retracted);

    // Fetch MAM (buffers the streamed MAM result during IQ wait, then pump it).
    let fin = rt
        .dispatch(CoreCommand::FetchMam {
            account_jid: "alice@example.com".into(),
            archive_jid: None,
            with: Some("bob@example.com".into()),
            start: None,
            end: None,
            before: None,
            after: None,
            max: Some(10),
        })
        .await
        .unwrap();
    assert_eq!(fin["complete"], true);
    // `FetchMam` drains buffered `MamResult` stanzas into SQLite before returning `<fin>`.
    assert_eq!(
        store.get_message("mam-old-1").await.unwrap().unwrap().body,
        "Archived from MAM"
    );

    // Join MUC & pump self-presence + groupchat msg + moderation.
    rt.dispatch(CoreCommand::JoinMuc {
        account_jid: "alice@example.com".into(),
        room_jid: "team@conf.example.com".into(),
        nick: "alice".into(),
        password: None,
        max_stanzas: Some(20),
    })
    .await
    .unwrap();
    for _ in 0..3 {
        rt.pump_account("alice@example.com").await.unwrap();
    }

    let moderated = store
        .get_message_by_stanza_id("team@conf.example.com", "muc-sid-99")
        .await
        .unwrap()
        .unwrap();
    assert!(moderated.retracted);

    // Verify UiSnapshot hydration contains both conversations, recent messages, and unread totals!
    let snap = rt.snapshot(None, 20).await.unwrap();
    assert_eq!(snap.accounts.len(), 1);
    assert_eq!(snap.accounts[0].conversations.len(), 2);
    assert!(snap.accounts[0]
        .recent_messages
        .contains_key("bob@example.com"));
    assert!(snap.accounts[0]
        .recent_messages
        .contains_key("team@conf.example.com"));

    // Verify MUC joined, moderation, and notifications were emitted on EventBus.
    let mut saw_muc_joined = false;
    let mut saw_muc_moderated = false;
    let mut notif_count = 0usize;
    while let Ok(ev) = events.try_recv() {
        match ev {
            CoreEvent::MucJoined { room_jid, .. } if room_jid == "team@conf.example.com" => {
                saw_muc_joined = true;
            }
            CoreEvent::MucModerated { target_id, .. } if target_id == "muc-sid-99" => {
                saw_muc_moderated = true;
            }
            CoreEvent::Notification(_) => notif_count += 1,
            _ => {}
        }
    }
    assert!(saw_muc_joined);
    assert!(saw_muc_moderated);
    assert!(notif_count >= 2);

    srv_task.await.unwrap();
}

/// Mock `AttachmentFetcher` serving pre-seeded HTTPS bytes for deterministic offline export tests.
struct MockAttachmentFetcher {
    blobs: HashMap<String, Vec<u8>>,
}

#[async_trait]
impl AttachmentFetcher for MockAttachmentFetcher {
    async fn fetch(&self, url: &str, max_bytes: usize) -> CoreResult<Vec<u8>> {
        let bytes = self
            .blobs
            .get(url)
            .ok_or_else(|| CoreError::Export(format!("404 not found: {url}")))?;
        if bytes.len() > max_bytes {
            return Err(CoreError::Export(format!(
                "exceeded max bytes ({max_bytes})"
            )));
        }
        Ok(bytes.clone())
    }
}

/// Test 7: CLI Plaintext History Export across all 5 formats + time/conversation filters + CSV escaping
/// + plain HTTPS and XEP-0454 `aesgcm://` attachment download & decryption + traversal sanitization + `0o600` perms.
#[tokio::test]
async fn cli_export_all_formats_filters_attachments_aesgcm_and_0600_permissions() {
    let store = InMemoryAccountStore::new("alice@example.com");

    // Prepare a real XEP-0454 aesgcm:// encrypted image and a plain HTTPS document.
    let secret_png_bytes = b"\x89PNG\r\n\x1a\nFAKE_DECRYPTED_IMAGE_BYTES".to_vec();
    let (ciphertext, fragment) = encrypt_media_bytes(&secret_png_bytes).unwrap();
    let https_ct_url = "https://upload.example.com/slot/secret_photo.bin";
    let aesgcm_uri = format_aesgcm_url(https_ct_url, &fragment).unwrap();

    let plain_txt_url = "https://upload.example.com/slot/notes.txt";
    let plain_txt_bytes = b"Lineup notes for Game 7".to_vec();

    let mut blobs = HashMap::new();
    blobs.insert(https_ct_url.to_string(), ciphertext);
    blobs.insert(plain_txt_url.to_string(), plain_txt_bytes.clone());
    let fetcher = MockAttachmentFetcher { blobs };

    // Seed two conversations (bob & carol) with timestamps across 3 days.
    let t1 = DateTime::parse_from_rfc3339("2026-12-05T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let t2 = t1 + Duration::days(1);
    let t3 = t1 + Duration::days(2);

    for jid in ["bob@example.com", "carol@example.com"] {
        store
            .upsert_conversation(&ConversationRecord {
                account_jid: "alice@example.com".into(),
                jid: jid.into(),
                kind: ConversationKind::Chat,
                name: Some(jid.split('@').next().unwrap().to_owned()),
                avatar_hash: None,
                last_message_id: None,
                last_message_preview: None,
                last_message_at: Some(t3.timestamp_millis()),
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
    }

    // Message 1 (before `--since`): should be filtered out when since = t2.
    store
        .upsert_message(&MessageRecord {
            id: "m-old".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "Too old".into(),
            timestamp_ms: t1.timestamp_millis(),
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

    // Message 2 (within window): PQC Verified message with CSV-tricky body AND malicious traversal filename on aesgcm image + plain HTTPS doc + broken URL!
    store
        .upsert_message(&MessageRecord {
            id: "m-in-window".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: Some("sid-2".into()),
            origin_id: None,
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "Hello, \"Alice\"\nLine 2".into(),
            timestamp_ms: t2.timestamp_millis(),
            edited_at_ms: Some(t2.timestamp_millis() + 1000),
            retracted: false,
            reply_to_id: Some("m-old".into()),
            reply_to_sender: None,
            attachments: vec![
                AttachmentRecord {
                    url: aesgcm_uri.clone(),
                    media_type: Some("image/png".into()),
                    // Attempt path traversal in filename -> MUST be sanitized!
                    name: Some("../../etc/passwd/../../../photo.png".into()),
                    size: Some(secret_png_bytes.len() as u64),
                    width: None,
                    height: None,
                    thumbnail_url: None,
                    aesgcm_url: Some(aesgcm_uri.clone()),
                    hashes: vec![],
                    ..AttachmentRecord::default()
                },
                AttachmentRecord {
                    url: plain_txt_url.to_string(),
                    media_type: Some("text/plain".into()),
                    name: Some("notes.txt".into()),
                    size: Some(plain_txt_bytes.len() as u64),
                    width: None,
                    height: None,
                    thumbnail_url: None,
                    aesgcm_url: None,
                    hashes: vec![],
                    ..AttachmentRecord::default()
                },
                AttachmentRecord {
                    url: "https://upload.example.com/missing.bin".into(),
                    media_type: Some("application/octet-stream".into()),
                    name: Some("missing.bin".into()),
                    size: None,
                    width: None,
                    height: None,
                    thumbnail_url: None,
                    aesgcm_url: None,
                    hashes: vec![],
                    ..AttachmentRecord::default()
                },
            ],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some("ABCD".repeat(16)),
                notes: vec![],
                decrypted_with_pqc: true,
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    // Message 3 in Carol's conversation (should be excluded by `conversations: ["bob@example.com"]`).
    store
        .upsert_message(&MessageRecord {
            id: "m-carol".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "carol@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "carol@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "Carol secret".into(),
            timestamp_ms: t2.timestamp_millis(),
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

    // Verify filename traversal sanitizer directly.
    let safe = sanitize_attachment_filename(
        "m-1",
        0,
        Some("../../evil\\..\\secret.png"),
        "https://example.com/x",
        Some("image/png"),
    );
    assert!(!safe.contains(".."));
    assert!(!safe.contains('/'));
    assert!(!safe.contains('\\'));
    assert!(safe.ends_with("secret.png"));

    // Export to Markdown file WITH attachment downloading + aesgcm decryption!
    let tmp = tempfile::tempdir().unwrap();
    let md_path = tmp.path().join("bob_history.md");
    let filter = ExportFilter {
        conversations: vec!["bob@example.com".into()],
        since: Some(t2),
        until: Some(t3),
        include_retracted: false,
        include_attachments_meta: true,
        download_attachments: true,
        attachments_dir: None, // auto-derives `bob_history_attachments/`
        ..ExportFilter::default()
    };

    let summary = export_messages_to_file_with_fetcher(
        &store,
        "alice@example.com",
        &filter,
        ExportFormat::Markdown,
        &md_path,
        &fetcher,
    )
    .await
    .unwrap();

    assert_eq!(summary.conversations_exported, 1);
    assert_eq!(summary.messages_exported, 1);
    assert_eq!(summary.attachments_downloaded, 2);
    assert_eq!(summary.attachments_decrypted, 1);
    assert_eq!(summary.attachments_failed, 1);

    let md_content = std::fs::read_to_string(&md_path).unwrap();
    assert!(md_content.contains("# Chat History: alice@example.com"));
    assert!(md_content.contains("[PQC ✓]"));
    assert!(md_content.contains("![../../etc/passwd/../../../photo.png](bob_history_attachments/m-in-window_0_photo.png) (decrypted aesgcm)"));
    assert!(md_content.contains("[notes.txt](bob_history_attachments/m-in-window_1_notes.txt)"));
    assert!(md_content.contains("download failed"));
    assert!(!md_content.contains("Too old"));
    assert!(!md_content.contains("Carol secret"));

    // Verify decrypted attachment file contents and Unix 0o600 permissions!
    let att_dir = tmp.path().join("bob_history_attachments");
    let decrypted_file = att_dir.join("m-in-window_0_photo.png");
    let plain_file = att_dir.join("m-in-window_1_notes.txt");
    assert_eq!(std::fs::read(&decrypted_file).unwrap(), secret_png_bytes);
    assert_eq!(std::fs::read(&plain_file).unwrap(), plain_txt_bytes);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&md_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "exported plaintext file must be 0o600"
        );
        assert_eq!(
            std::fs::metadata(&decrypted_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "downloaded decrypted attachment must be 0o600"
        );
        assert_eq!(
            std::fs::metadata(&att_dir).unwrap().permissions().mode() & 0o777,
            0o700,
            "attachments directory must be 0o700"
        );
    }

    // Verify TXT, JSON, JSONL, and CSV formats with attachment metadata & RFC 4180 CSV escaping!
    let str_filter = ExportFilter {
        conversations: vec!["bob@example.com".into()],
        since: Some(t2),
        until: Some(t3),
        download_attachments: true,
        attachments_dir: Some(tmp.path().join("str_atts")),
        ..ExportFilter::default()
    };

    let (txt_out, _) = export_messages_to_string_with_fetcher(
        &store,
        "alice@example.com",
        &str_filter,
        ExportFormat::Txt,
        &fetcher,
    )
    .await
    .unwrap();
    assert!(txt_out.contains("[attachment:"));
    assert!(txt_out.contains("(decrypted aesgcm)"));

    let (json_out, _) = export_messages_to_string_with_fetcher(
        &store,
        "alice@example.com",
        &str_filter,
        ExportFormat::Json,
        &fetcher,
    )
    .await
    .unwrap();
    let parsed_json: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    let att0 = &parsed_json["conversations"][0]["messages"][0]["attachments"][0];
    assert_eq!(att0["decrypted"], true);
    assert!(att0["localPath"].as_str().unwrap().ends_with("m-in-window_0_photo.png"));
    let att2 = &parsed_json["conversations"][0]["messages"][0]["attachments"][2];
    assert!(att2["downloadError"].as_str().unwrap().contains("404"));

    let (jsonl_out, _) = export_messages_to_string_with_fetcher(
        &store,
        "alice@example.com",
        &str_filter,
        ExportFormat::Jsonl,
        &fetcher,
    )
    .await
    .unwrap();
    let lines: Vec<&str> = jsonl_out.lines().collect();
    assert_eq!(lines.len(), 1);
    let row: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(row["conversationJid"], "bob@example.com");

    let (csv_out, _) = export_messages_to_string_with_fetcher(
        &store,
        "alice@example.com",
        &str_filter,
        ExportFormat::Csv,
        &fetcher,
    )
    .await
    .unwrap();
    assert!(csv_out.starts_with(
        "timestamp,conversation_jid,conversation_kind,message_id,sender,encrypted,protocol,is_pqc,trust,retracted,edited,body,attachments\n"
    ));
    // Verify RFC 4180 escaping of comma, double-quotes, and embedded newline in body!
    assert!(csv_out.contains("\"Hello, \"\"Alice\"\"\nLine 2\""));
    assert!(csv_out.contains("m-in-window_0_photo.png"));
}

/// In-memory custom [`yakyu_openpgp::KeyVaultBackend`] simulating Tauri's OS-keychain-backed storage.
struct MemoryKeyVault {
    primary: std::sync::Mutex<HashMap<String, String>>,
    secondary: std::sync::Mutex<HashMap<String, Vec<String>>>,
    keychain_backed: bool,
}

impl MemoryKeyVault {
    fn new(keychain_backed: bool) -> Self {
        Self {
            primary: std::sync::Mutex::new(HashMap::new()),
            secondary: std::sync::Mutex::new(HashMap::new()),
            keychain_backed,
        }
    }
}

impl yakyu_openpgp::KeyVaultBackend for MemoryKeyVault {
    fn load_primary(&self, jid: &str) -> anyhow::Result<Option<yakyu_openpgp::KeyBundle>> {
        let guard = self.primary.lock().unwrap();
        let Some(armored) = guard.get(jid) else {
            return Ok(None);
        };
        let mut bundles = yakyu_openpgp::parse_tsks_from_input(armored, "")?;
        let mut bundle = bundles.drain(..).next();
        if let Some(ref mut b) = bundle {
            b.keychain_backed = self.keychain_backed;
        }
        Ok(bundle)
    }

    fn save_primary(&self, jid: &str, secret_armored: &str) -> anyhow::Result<bool> {
        self.primary
            .lock()
            .unwrap()
            .insert(jid.to_owned(), secret_armored.to_owned());
        Ok(self.keychain_backed)
    }

    fn load_secondary(&self, jid: &str) -> anyhow::Result<Vec<yakyu_openpgp::KeyBundle>> {
        let guard = self.secondary.lock().unwrap();
        let Some(list) = guard.get(jid) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for armored in list {
            let mut parsed = yakyu_openpgp::parse_tsks_from_input(armored, "")?;
            for mut b in parsed.drain(..) {
                b.keychain_backed = self.keychain_backed;
                out.push(b);
            }
        }
        Ok(out)
    }

    fn save_secondary(&self, jid: &str, secret_armoreds: &[&str]) -> anyhow::Result<()> {
        let items: Vec<String> = secret_armoreds.iter().map(|s| (*s).to_owned()).collect();
        self.secondary.lock().unwrap().insert(jid.to_owned(), items);
        Ok(())
    }

    fn forget(&self, jid: &str) -> anyhow::Result<()> {
        self.primary.lock().unwrap().remove(jid);
        self.secondary.lock().unwrap().remove(jid);
        Ok(())
    }

    fn is_keychain_backed(&self) -> bool {
        self.keychain_backed
    }
}

/// Test 8: Custom `KeyVaultBackend` injection + `RotatePrimaryKey` / `PromoteSecondaryKey` /
/// `RemoveSecondaryKey` / `ExportSecretKey` + `ResealTrustState`.
#[tokio::test]
async fn custom_key_vault_injection_rotate_promote_remove_export_and_reseal_trust_state() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = Arc::new(MemoryKeyVault::new(true));

    let mut rt = YakyuRuntime::new();
    let jid = rt
        .add_native_account_with_vault(
            AccountConfig::new("alice@example.com", None),
            tmp.path(),
            vault.clone(),
        )
        .await
        .unwrap();
    assert_eq!(jid, "alice@example.com");

    // 1. Generate initial V4 key -> persisted into custom keychain-backed vault.
    let v4_out = rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: jid.clone(),
            profile: KeyProfile::V4Cv25519,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let v4_fp = v4_out["fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(v4_out["keychainBacked"], true);

    // 2. Rotate primary key to V6Pqc -> archives V4 into secondary vault.
    let v6_out = rt
        .dispatch(CoreCommand::RotatePrimaryKey {
            account_jid: jid.clone(),
            profile: Some(KeyProfile::V6Pqc),
            publish: false,
        })
        .await
        .unwrap();
    let v6_fp = v6_out["fingerprint"].as_str().unwrap().to_owned();
    assert_ne!(v6_fp, v4_fp);
    assert_eq!(v6_out["isPostQuantum"], true);

    let status_after_rotate = rt
        .dispatch(CoreCommand::GetOpenPgpStatus {
            account_jid: jid.clone(),
        })
        .await
        .unwrap();
    assert_eq!(status_after_rotate["keychainBacked"], true);
    assert_eq!(status_after_rotate["isLocked"], false);
    assert_eq!(status_after_rotate["secondaryKeys"].as_array().unwrap().len(), 1);
    assert_eq!(status_after_rotate["secondaryKeys"][0]["fingerprint"], v4_fp);

    // 3. Export passphrase-locked secret key and verify it unlocks with that passphrase.
    let exported = rt
        .dispatch(CoreCommand::ExportSecretKey {
            account_jid: jid.clone(),
            fingerprint: None,
            passphrase: "export-pass-42".into(),
        })
        .await
        .unwrap();
    let secret_armored = exported["secretArmored"].as_str().unwrap();
    assert!(secret_armored.contains("BEGIN PGP PRIVATE KEY BLOCK"));
    let unlocked = yakyu_openpgp::unlock_secret_key(secret_armored, "export-pass-42").unwrap();
    assert_eq!(unlocked.fingerprint, v6_fp);

    // 4. Promote archived V4 secondary key back to primary -> V6 moves to secondary.
    let promoted = rt
        .dispatch(CoreCommand::PromoteSecondaryKey {
            account_jid: jid.clone(),
            fingerprint: v4_fp.clone(),
            publish: false,
        })
        .await
        .unwrap();
    assert_eq!(promoted["fingerprint"], v4_fp);

    // 5. Remove the V6 secondary key.
    let removed = rt
        .dispatch(CoreCommand::RemoveSecondaryKey {
            account_jid: jid.clone(),
            fingerprint: v6_fp.clone(),
        })
        .await
        .unwrap();
    assert_eq!(removed["removed"], true);
    let sec_list = rt
        .dispatch(CoreCommand::ListSecondaryKeys {
            account_jid: jid.clone(),
        })
        .await
        .unwrap();
    assert!(sec_list.as_array().unwrap().is_empty());

    // 6. Reload into a fresh runtime with the same custom vault -> primary key hydrates seamlessly.
    let mut rt2 = YakyuRuntime::new();
    rt2.add_native_account_with_vault(
        AccountConfig::new("alice@example.com", None),
        tmp.path(),
        vault.clone(),
    )
    .await
    .unwrap();
    let status2 = rt2
        .dispatch(CoreCommand::GetOpenPgpStatus {
            account_jid: jid.clone(),
        })
        .await
        .unwrap();
    assert_eq!(status2["hasKey"], true);
    assert_eq!(status2["primaryKey"]["fingerprint"], v4_fp);
    assert_eq!(status2["keychainBacked"], true);

    // 7. Tamper trust records -> Compromised -> ResealTrustState restores Sealed!
    let store2 = rt2.account(&jid).unwrap().store().clone();
    store2
        .put_kv(
            KV_NS_OPENPGP_TRUST,
            TRUST_RECORDS_STORAGE_KEY,
            br#"{"v":1,"peers":{"bob@example.com":{"AAAA":{"decision":"tofu","decidedAt":"2026-12-07T00:00:00Z"}}},"rejections":{},"syncVersion":0,"setsAdopted":false}"#,
        )
        .await
        .unwrap();
    let compromised = rt2
        .dispatch(CoreCommand::GetTrustState {
            account_jid: jid.clone(),
            peer_jid: None,
        })
        .await
        .unwrap();
    assert_eq!(compromised["verdict"]["status"], "compromised");

    let resealed = rt2
        .dispatch(CoreCommand::ResealTrustState {
            account_jid: jid.clone(),
        })
        .await
        .unwrap();
    assert_eq!(resealed["status"], "sealed");
}

/// Test 9: Conversation UX commands (`UpdateConversationPrefs`, `SetDraft`, `SetForcedPlaintext`,
/// `MarkConversationRead`, `MarkAllRead`) and enriched `AccountSnapshot` reflection.
#[tokio::test]
async fn conversation_prefs_draft_forced_plaintext_and_mark_read() {
    let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut rt = YakyuRuntime::new();
    rt.add_account_with_store(
        AccountConfig::new("alice@example.com", None),
        store.clone(),
    )
    .await
    .unwrap();

    for (peer, unread) in [("bob@example.com", 3u32), ("carol@example.com", 2u32)] {
        store
            .upsert_conversation(&ConversationRecord {
                account_jid: "alice@example.com".into(),
                jid: peer.into(),
                kind: ConversationKind::Chat,
                name: None,
                avatar_hash: None,
                last_message_id: None,
                last_message_preview: None,
                last_message_at: Some(1_700_000_000_000),
                unread_count: unread,
                mention_count: 1,
                pinned: false,
                muted: false,
                archived: false,
                room_require_openpgp: false,
                draft_text: None,
            })
            .await
            .unwrap();
    }

    rt.dispatch(CoreCommand::UpdateConversationPrefs {
        account_jid: "alice@example.com".into(),
        conversation_jid: "bob@example.com".into(),
        pinned: Some(true),
        muted: Some(true),
        archived: Some(false),
        notify_level: Some("mentions".into()),
        room_require_openpgp: None,
        is_groupchat: None,
    })
    .await
    .unwrap();

    rt.dispatch(CoreCommand::SetDraft {
        account_jid: "alice@example.com".into(),
        conversation_jid: "bob@example.com".into(),
        draft_text: Some("See you at the ballpark".into()),
        is_groupchat: None,
    })
    .await
    .unwrap();

    rt.dispatch(CoreCommand::SetForcedPlaintext {
        account_jid: "alice@example.com".into(),
        conversation_jid: "bob@example.com".into(),
        forced: true,
    })
    .await
    .unwrap();

    rt.dispatch(CoreCommand::MarkConversationRead {
        account_jid: "alice@example.com".into(),
        conversation_jid: "bob@example.com".into(),
    })
    .await
    .unwrap();

    let snap = rt.snapshot(Some("alice@example.com"), 10).await.unwrap();
    assert_eq!(snap.unread_total, 2);
    let bob_conv = snap.accounts[0]
        .conversations
        .iter()
        .find(|c| c.record.jid == "bob@example.com")
        .unwrap();
    assert!(bob_conv.record.pinned);
    assert!(bob_conv.record.muted);
    assert!(!bob_conv.record.archived);
    assert_eq!(bob_conv.record.unread_count, 0);
    assert_eq!(bob_conv.record.mention_count, 0);
    assert_eq!(
        bob_conv.record.draft_text.as_deref(),
        Some("See you at the ballpark")
    );
    assert_eq!(bob_conv.notify_level.as_deref(), Some("mentions"));
    assert!(bob_conv.forced_plaintext);

    let mark_all = rt
        .dispatch(CoreCommand::MarkAllRead {
            account_jid: "alice@example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(mark_all["updatedCount"], 1);
    let snap2 = rt.snapshot(Some("alice@example.com"), 10).await.unwrap();
    assert_eq!(snap2.unread_total, 0);
}

/// Test 10: `RequestUploadSlot` and `SendRawIq` over `MockXmppServer` with `RawStanza` events.
#[tokio::test]
async fn request_upload_slot_and_send_raw_iq_over_mock_server() {
    let (transport, mut server) = MockXmppServer::pair();
    let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut rt = YakyuRuntime::new();
    let mut events = rt.subscribe();

    let srv_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/dev1",
                "sm-slot-1",
            )
            .await
            .unwrap();

        // 1. Expect XEP-0363 HTTP upload slot request IQ.
        let slot_iq = expect_client_stanza(&mut server).await;
        assert_eq!(slot_iq.name(), "iq");
        assert_eq!(slot_iq.attr("to"), Some("upload.example.com"));
        let slot_id = slot_iq.attr("id").unwrap().to_owned();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{slot_id}' from='upload.example.com'>\
                    <slot xmlns='urn:xmpp:http:upload:0'>\
                        <put url='https://up.example.com/put/42'>\
                            <header name='Authorization'>Bearer slot-token</header>\
                        </put>\
                        <get url='https://up.example.com/get/42'/>\
                    </slot>\
                </iq>"
            ))
            .unwrap();

        // 2. Expect SendRawIq (with auto-injected id and bare XML without xmlns='jabber:client').
        let raw_iq = expect_client_stanza(&mut server).await;
        assert_eq!(raw_iq.name(), "iq");
        assert_eq!(raw_iq.attr("to"), Some("example.com"));
        let raw_id = raw_iq.attr("id").unwrap().to_owned();
        assert!(!raw_id.is_empty());
        assert!(raw_iq.get_child("ping", ns::PING).is_some());
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{raw_id}' from='example.com'/>"
            ))
            .unwrap();

        server.close();
    });

    rt.add_account_with_transport_and_store(
        AccountConfig::new("alice@example.com", Some("pw".into())),
        store,
        Box::new(transport),
        false,
    )
    .await
    .unwrap();

    // RequestUploadSlot
    let slot = rt
        .dispatch(CoreCommand::RequestUploadSlot {
            account_jid: "alice@example.com".into(),
            filename: "video.mp4".into(),
            size: 10_485_760,
            content_type: "video/mp4".into(),
            upload_service_jid: Some("upload.example.com".into()),
            suggested_retention_seconds: None,
        })
        .await
        .unwrap();
    assert_eq!(slot["putUrl"], "https://up.example.com/put/42");
    assert_eq!(slot["getUrl"], "https://up.example.com/get/42");
    assert_eq!(slot["headers"]["Authorization"], "Bearer slot-token");
    assert_eq!(slot["uploadServiceJid"], "upload.example.com");

    // SendRawIq (bare <iq> without xmlns or id)
    let raw_reply = rt
        .dispatch(CoreCommand::SendRawIq {
            account_jid: "alice@example.com".into(),
            iq_xml: "<iq type='get' to='example.com'><ping xmlns='urn:xmpp:ping'/></iq>".into(),
        })
        .await
        .unwrap();
    assert!(!raw_reply["id"].as_str().unwrap().is_empty());
    let reply_xml = raw_reply["xml"].as_str().unwrap();
    assert!(reply_xml.contains("result"));

    let mut saw_out = false;
    let mut saw_in = false;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::RawStanza { direction, .. } = ev {
            if direction == "out" {
                saw_out = true;
            } else if direction == "in" {
                saw_in = true;
            }
        }
    }
    assert!(saw_out && saw_in, "expected both out and in RawStanza events");

    srv_task.await.unwrap();
}

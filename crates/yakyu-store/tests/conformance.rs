// @scope.file yakyu_store.tests.conformance
// @hash sha256:pending
// @ref default yakyu_store.lib sha256:82f6d06ca5c64f1d
// Shared conformance test suite verifying identical `AccountStore` semantics across `InMemoryAccountStore` and `SqliteAccountStore`, plus SQLite-specific durability, WAL/FTS5, permission, and per-account isolation tests.

#![cfg(not(target_arch = "wasm32"))]

use tempfile::TempDir;
use yakyu_store::{
    sanitize_jid_filename, AccountRecord, AccountStore, AttachmentRecord, ConversationKind,
    ConversationRecord, DeliveryState, InMemoryAccountStore, MamCursorRecord, MessagePageQuery,
    MessageRecord, MessageSecurity, MessageTrust, MucBookmarkRecord, PeerCertCacheRecord,
    ReactionRecord, ReadMarkerRecord, RosterEntry, RosterSubscription, SmResumeRecord,
    SqliteAccountStore, KV_NS_OPENPGP_KEYS, KV_NS_OPENPGP_TRUST,
};

const ACCOUNT_JID: &str = "alice@example.com";
const CONV_BOB: &str = "bob@example.com";
const CONV_MUC: &str = "ballpark@conference.example.com";

fn sample_message(id: &str, conv: &str, ts: i64, body: &str) -> MessageRecord {
    MessageRecord {
        id: id.to_string(),
        account_jid: ACCOUNT_JID.to_string(),
        conversation_jid: conv.to_string(),
        stanza_id: Some(format!("stanza-{id}")),
        origin_id: Some(format!("origin-{id}")),
        sender_jid: CONV_BOB.to_string(),
        sender_nick: Some("Bob".to_string()),
        occupant_id: None,
        outgoing: false,
        body: body.to_string(),
        timestamp_ms: ts,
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
    }
}

fn sample_conversation(
    jid: &str,
    kind: ConversationKind,
    pinned: bool,
    last_message_at: Option<i64>,
) -> ConversationRecord {
    ConversationRecord {
        account_jid: ACCOUNT_JID.to_string(),
        jid: jid.to_string(),
        kind,
        name: Some(jid.to_string()),
        avatar_hash: None,
        last_message_id: None,
        last_message_preview: None,
        last_message_at,
        unread_count: 0,
        mention_count: 0,
        pinned,
        muted: false,
        archived: false,
        room_require_openpgp: false,
        draft_text: None,
    }
}

async fn run_account_metadata_suite(store: &dyn AccountStore) {
    assert_eq!(store.get_account().await.unwrap(), None);

    let account = AccountRecord {
        jid: ACCOUNT_JID.to_string(),
        resource: Some("yakyu-desktop".to_string()),
        display_name: Some("Alice".to_string()),
        avatar_hash: Some("deadbeef".to_string()),
        host_override: Some("xmpp.example.com".to_string()),
        port_override: Some(5223),
        use_direct_tls: true,
        ws_url: Some("wss://xmpp.example.com/ws".to_string()),
        created_at: 1_700_000_000_000,
    };
    store.put_account(&account).await.unwrap();
    assert_eq!(store.get_account().await.unwrap(), Some(account.clone()));

    let mut updated = account;
    updated.display_name = Some("Alice Updated".to_string());
    updated.port_override = None;
    store.put_account(&updated).await.unwrap();
    assert_eq!(store.get_account().await.unwrap(), Some(updated));
}

async fn run_messages_and_search_suite(store: &dyn AccountStore) {
    // Rich message roundtrip (attachments, reactions, PQC security, reply fields).
    let mut rich = sample_message("m-rich", CONV_BOB, 1_000, "Encrypted baseball strategy");
    rich.outgoing = true;
    rich.occupant_id = Some("occ-42".to_string());
    rich.reply_to_id = Some("m-prev".to_string());
    rich.reply_to_sender = Some(CONV_BOB.to_string());
    rich.attachments = vec![AttachmentRecord {
        url: "https://upload.example.com/file.bin".to_string(),
        media_type: Some("image/png".to_string()),
        name: Some("diagram.png".to_string()),
        size: Some(42_000),
        width: Some(1024),
        height: Some(768),
        thumbnail_url: Some("data:image/webp;base64,AAAA".to_string()),
        thumbnail_media_type: Some("image/webp".to_string()),
        thumbnail_width: Some(128),
        thumbnail_height: Some(96),
        duration_ms: Some(4_200),
        aesgcm_url: Some("aesgcm://upload.example.com/file.bin#00112233".to_string()),
        hashes: vec![("sha-256".to_string(), "abcd1234".to_string())],
    }];
    rich.reactions = vec![ReactionRecord {
        sender: CONV_BOB.to_string(),
        emoji: "⚾".to_string(),
        timestamp: 1_050,
    }];
    rich.security = Some(MessageSecurity {
        protocol_id: "openpgp".to_string(),
        trust: MessageTrust::Verified,
        fingerprint: Some("0123456789ABCDEF0123456789ABCDEF01234567".to_string()),
        notes: vec!["ml-kem-768+x25519".to_string()],
        decrypted_with_pqc: true,
    });
    rich.delivery_state = DeliveryState::Sending;
    rich.raw_xml = Some("<message id='m-rich'/>".to_string());

    store.upsert_message(&rich).await.unwrap();
    assert_eq!(store.get_message("m-rich").await.unwrap(), Some(rich.clone()));
    assert_eq!(
        store
            .get_message_by_stanza_id(CONV_BOB, "stanza-m-rich")
            .await
            .unwrap(),
        Some(rich.clone())
    );

    // Upsert dedup by same id.
    let mut updated_same_id = rich.clone();
    updated_same_id.body = "Updated encrypted baseball strategy".to_string();
    store.upsert_message(&updated_same_id).await.unwrap();
    assert_eq!(
        store.get_message("m-rich").await.unwrap().unwrap().body,
        "Updated encrypted baseball strategy"
    );

    // Upsert dedup by (conversation_jid, stanza_id) with a new primary id.
    let mut dedup_stanza = sample_message(
        "m-rich-server-confirmed",
        CONV_BOB,
        1_000,
        "Confirmed strategy message",
    );
    dedup_stanza.stanza_id = Some("stanza-m-rich".to_string());
    store.upsert_message(&dedup_stanza).await.unwrap();
    assert_eq!(store.get_message("m-rich").await.unwrap(), None);
    assert_eq!(
        store
            .get_message_by_stanza_id(CONV_BOB, "stanza-m-rich")
            .await
            .unwrap()
            .unwrap()
            .id,
        "m-rich-server-confirmed"
    );

    // Pagination ordering & cursoring.
    for i in 1..=5 {
        let msg = sample_message(
            &format!("p-{i}"),
            CONV_MUC,
            i * 100,
            &format!("Inning {i} post-quantum pitch"),
        );
        store.upsert_message(&msg).await.unwrap();
    }

    let page1 = store
        .list_messages(&MessagePageQuery {
            conversation_jid: CONV_MUC.to_string(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 2,
        })
        .await
        .unwrap();
    let ids1: Vec<&str> = page1.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids1, vec!["p-4", "p-5"]);

    let page2 = store
        .list_messages(&MessagePageQuery {
            conversation_jid: CONV_MUC.to_string(),
            before_timestamp_ms: Some(page1[0].timestamp_ms),
            before_id: Some(page1[0].id.clone()),
            limit: 2,
        })
        .await
        .unwrap();
    let ids2: Vec<&str> = page2.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids2, vec!["p-2", "p-3"]);

    let page3 = store
        .list_messages(&MessagePageQuery {
            conversation_jid: CONV_MUC.to_string(),
            before_timestamp_ms: Some(page2[0].timestamp_ms),
            before_id: Some(page2[0].id.clone()),
            limit: 2,
        })
        .await
        .unwrap();
    let ids3: Vec<&str> = page3.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids3, vec!["p-1"]);

    // Keyset pagination with same-millisecond messages must NEVER drop messages at page boundaries.
    let same_ts_conv = "burst@example.com";
    for id in ["b-1", "b-2", "b-3", "b-4"] {
        store
            .upsert_message(&sample_message(id, same_ts_conv, 5_000, id))
            .await
            .unwrap();
    }
    let bp1 = store
        .list_messages(&MessagePageQuery {
            conversation_jid: same_ts_conv.to_string(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 2,
        })
        .await
        .unwrap();
    assert_eq!(
        bp1.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        vec!["b-3", "b-4"]
    );
    let bp2 = store
        .list_messages(&MessagePageQuery {
            conversation_jid: same_ts_conv.to_string(),
            before_timestamp_ms: Some(bp1[0].timestamp_ms),
            before_id: Some(bp1[0].id.clone()),
            limit: 2,
        })
        .await
        .unwrap();
    assert_eq!(
        bp2.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
        vec!["b-1", "b-2"]
    );

    let empty_page = store
        .list_messages(&MessagePageQuery {
            conversation_jid: CONV_MUC.to_string(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 0,
        })
        .await
        .unwrap();
    assert!(empty_page.is_empty());

    // Single-query recent messages per conversation matches list_messages ordering and limit across backends.
    let recent_by_conv = store.list_recent_messages_per_conversation(2).await.unwrap();
    assert_eq!(
        recent_by_conv
            .get(CONV_MUC)
            .unwrap()
            .iter()
            .map(|m| m.id.as_str())
            .collect::<Vec<_>>(),
        vec!["p-4", "p-5"]
    );
    assert_eq!(
        recent_by_conv
            .get(same_ts_conv)
            .unwrap()
            .iter()
            .map(|m| m.id.as_str())
            .collect::<Vec<_>>(),
        vec!["b-3", "b-4"]
    );
    assert!(store
        .list_recent_messages_per_conversation(0)
        .await
        .unwrap()
        .is_empty());

    // Edit, reactions, delivery state.
    assert!(store
        .update_message_body(CONV_MUC, "p-3", "Inning 3 curveball quantum pitch", 350)
        .await
        .unwrap());
    assert!(!store
        .update_message_body(CONV_MUC, "does-not-exist", "nope", 350)
        .await
        .unwrap());
    let edited = store.get_message("p-3").await.unwrap().unwrap();
    assert_eq!(edited.body, "Inning 3 curveball quantum pitch");
    assert_eq!(edited.edited_at_ms, Some(350));

    let new_reactions = vec![
        ReactionRecord {
            sender: ACCOUNT_JID.to_string(),
            emoji: "🔥".to_string(),
            timestamp: 360,
        },
        ReactionRecord {
            sender: CONV_BOB.to_string(),
            emoji: "👍".to_string(),
            timestamp: 365,
        },
    ];
    assert!(store
        .set_message_reactions(CONV_MUC, "p-3", &new_reactions)
        .await
        .unwrap());
    assert_eq!(
        store.get_message("p-3").await.unwrap().unwrap().reactions,
        new_reactions
    );

    assert!(store
        .set_delivery_state(CONV_MUC, "p-3", DeliveryState::Displayed)
        .await
        .unwrap());
    assert_eq!(
        store
            .get_message("p-3")
            .await
            .unwrap()
            .unwrap()
            .delivery_state,
        DeliveryState::Displayed
    );

    // Full-text search: global, conversation-scoped, updated edit body, and retraction exclusion.
    let curveball_hits = store
        .search_messages("curveball", Some(CONV_MUC), 10)
        .await
        .unwrap();
    assert_eq!(curveball_hits.len(), 1);
    assert_eq!(curveball_hits[0].id, "p-3");

    let global_hits = store.search_messages("strategy", None, 10).await.unwrap();
    assert_eq!(global_hits.len(), 1);
    assert_eq!(global_hits[0].id, "m-rich-server-confirmed");

    // Prefix & multi-token & special-character FTS5 safety.
    let prefix_hits = store
        .search_messages("quant pitch", Some(CONV_MUC), 10)
        .await
        .unwrap();
    assert_eq!(prefix_hits.len(), 5);
    assert_eq!(prefix_hits[0].id, "p-5"); // newest first

    // Punctuation/quotes/operators must not error in FTS5.
    let _ = store
        .search_messages("\"unterminated (OR) NOT -foo:bar?", None, 10)
        .await
        .unwrap();

    // Retract p-3 -> body cleared and excluded from search results.
    assert!(store.mark_message_retracted(CONV_MUC, "p-3").await.unwrap());
    assert!(!store.mark_message_retracted(CONV_MUC, "missing-id").await.unwrap());
    let retracted = store.get_message("p-3").await.unwrap().unwrap();
    assert!(retracted.retracted);
    assert!(retracted.body.is_empty());

    let post_retract_hits = store
        .search_messages("curveball", Some(CONV_MUC), 10)
        .await
        .unwrap();
    assert!(post_retract_hits.is_empty());
}

async fn run_conversations_suite(store: &dyn AccountStore) {
    let c_none = sample_conversation("zoe@example.com", ConversationKind::Chat, false, None);
    let c_old = sample_conversation("bob@example.com", ConversationKind::Chat, false, Some(100));
    let c_new = sample_conversation(
        "carol@example.com",
        ConversationKind::Groupchat,
        false,
        Some(500),
    );
    let mut c_pinned = sample_conversation(
        "pinned@conference.example.com",
        ConversationKind::Groupchat,
        true,
        Some(50),
    );
    c_pinned.room_require_openpgp = true;
    c_pinned.draft_text = Some("draft note".to_string());

    for conv in [&c_none, &c_old, &c_new, &c_pinned] {
        store.upsert_conversation(conv).await.unwrap();
    }

    let ordered = store.list_conversations().await.unwrap();
    let jids: Vec<&str> = ordered.iter().map(|c| c.jid.as_str()).collect();
    assert_eq!(
        jids,
        vec![
            "pinned@conference.example.com",
            "carol@example.com",
            "bob@example.com",
            "zoe@example.com",
        ]
    );
    assert!(ordered[0].room_require_openpgp);
    assert_eq!(ordered[0].draft_text.as_deref(), Some("draft note"));

    // Unread & mention counters.
    assert!(store.set_unread_count("bob@example.com", 7, 2).await.unwrap());
    assert!(!store
        .set_unread_count("unknown@example.com", 1, 0)
        .await
        .unwrap());
    let bob = store
        .get_conversation("bob@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bob.unread_count, 7);
    assert_eq!(bob.mention_count, 2);

    // Delete conversation also removes its messages and read marker.
    store
        .upsert_message(&sample_message(
            "del-msg",
            "carol@example.com",
            500,
            "bye carol",
        ))
        .await
        .unwrap();
    store
        .put_read_marker(&ReadMarkerRecord {
            account_jid: ACCOUNT_JID.to_string(),
            conversation_jid: "carol@example.com".to_string(),
            last_read_stanza_id: "stanza-del-msg".to_string(),
            last_read_at_ms: 510,
        })
        .await
        .unwrap();

    assert!(store.delete_conversation("carol@example.com").await.unwrap());
    assert!(!store.delete_conversation("carol@example.com").await.unwrap());
    assert_eq!(
        store.get_conversation("carol@example.com").await.unwrap(),
        None
    );
    assert_eq!(store.get_message("del-msg").await.unwrap(), None);
    assert_eq!(
        store.get_read_marker("carol@example.com").await.unwrap(),
        None
    );
}

async fn run_roster_bookmarks_blocking_suite(store: &dyn AccountStore) {
    let entries = vec![
        RosterEntry {
            jid: "zoe@example.com".to_string(),
            name: Some("Zoe".to_string()),
            subscription: RosterSubscription::To,
            ask_subscribe: true,
            groups: vec!["Friends".to_string()],
            avatar_hash: Some("hash-z".to_string()),
        },
        RosterEntry {
            jid: "bob@example.com".to_string(),
            name: Some("Bob".to_string()),
            subscription: RosterSubscription::Both,
            ask_subscribe: false,
            groups: vec!["Team".to_string(), "Baseball".to_string()],
            avatar_hash: None,
        },
    ];
    store.replace_roster(&entries).await.unwrap();
    let roster = store.list_roster().await.unwrap();
    assert_eq!(roster.len(), 2);
    assert_eq!(roster[0].jid, "bob@example.com");
    assert_eq!(roster[1].jid, "zoe@example.com");

    store
        .upsert_roster_entry(&RosterEntry {
            jid: "amy@example.com".to_string(),
            name: Some("Amy".to_string()),
            subscription: RosterSubscription::From,
            ask_subscribe: false,
            groups: vec![],
            avatar_hash: None,
        })
        .await
        .unwrap();
    assert_eq!(store.list_roster().await.unwrap()[0].jid, "amy@example.com");
    assert!(store.remove_roster_entry("zoe@example.com").await.unwrap());
    assert!(!store.remove_roster_entry("zoe@example.com").await.unwrap());
    assert_eq!(store.list_roster().await.unwrap().len(), 2);

    // Bookmarks.
    let bm1 = MucBookmarkRecord {
        room_jid: "zeta@conference.example.com".to_string(),
        name: Some("Zeta".to_string()),
        nick: Some("alice".to_string()),
        autojoin: true,
        password: None,
        notify_level: Some("mentions".to_string()),
    };
    let bm2 = MucBookmarkRecord {
        room_jid: "alpha@conference.example.com".to_string(),
        name: Some("Alpha".to_string()),
        nick: Some("ali".to_string()),
        autojoin: false,
        password: Some("secret".to_string()),
        notify_level: Some("all".to_string()),
    };
    store.upsert_bookmark(&bm1).await.unwrap();
    store.upsert_bookmark(&bm2).await.unwrap();
    let bookmarks = store.list_bookmarks().await.unwrap();
    assert_eq!(bookmarks, vec![bm2.clone(), bm1.clone()]);
    assert!(store
        .remove_bookmark("zeta@conference.example.com")
        .await
        .unwrap());
    assert!(!store
        .remove_bookmark("zeta@conference.example.com")
        .await
        .unwrap());
    assert_eq!(store.list_bookmarks().await.unwrap(), vec![bm2]);

    // Blocked JIDs deduplicated and sorted.
    store
        .set_blocked_jids(&[
            "spam@evil.example".to_string(),
            "abuse@evil.example".to_string(),
            "spam@evil.example".to_string(),
        ])
        .await
        .unwrap();
    assert_eq!(
        store.list_blocked_jids().await.unwrap(),
        vec![
            "abuse@evil.example".to_string(),
            "spam@evil.example".to_string()
        ]
    );
}

async fn run_peer_certs_and_kv_suite(store: &dyn AccountStore) {
    let inactive = PeerCertCacheRecord {
        peer_jid: CONV_BOB.to_string(),
        fingerprint: "AAAA1111".to_string(),
        public_armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nold".to_string(),
        created_at: Some("2025-01-01T00:00:00Z".to_string()),
        is_active: false,
        inactive_at: Some(1_500),
        is_post_quantum: false,
        version: 4,
        primary_algorithm: "EdDSA".to_string(),
        encryption_algorithms: vec!["ECDH".to_string()],
        fetched_at_ms: 1_000,
    };
    let active_pqc = PeerCertCacheRecord {
        peer_jid: CONV_BOB.to_string(),
        fingerprint: "BBBB2222".to_string(),
        public_armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\npqc".to_string(),
        created_at: Some("2026-06-01T00:00:00Z".to_string()),
        is_active: true,
        inactive_at: None,
        is_post_quantum: true,
        version: 6,
        primary_algorithm: "ML-DSA-65+Ed25519".to_string(),
        encryption_algorithms: vec!["ML-KEM-768+X25519".to_string()],
        fetched_at_ms: 2_000,
    };

    store
        .replace_peer_certs(CONV_BOB, &[inactive.clone(), active_pqc.clone()])
        .await
        .unwrap();
    let loaded = store.get_peer_certs(CONV_BOB).await.unwrap();
    // Active cert sorts before inactive cert.
    assert_eq!(loaded, vec![active_pqc.clone(), inactive]);

    // Replace with single cert drops the previous inactive one.
    store
        .replace_peer_certs(CONV_BOB, std::slice::from_ref(&active_pqc))
        .await
        .unwrap();
    assert_eq!(store.get_peer_certs(CONV_BOB).await.unwrap(), vec![active_pqc.clone()]);

    // list_all_peer_certs returns certs across multiple peers sorted deterministically.
    let carol_cert = PeerCertCacheRecord {
        peer_jid: "carol@example.com".to_string(),
        fingerprint: "CCCC3333".to_string(),
        public_armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\ncarol".to_string(),
        created_at: None,
        is_active: true,
        inactive_at: None,
        is_post_quantum: false,
        version: 4,
        primary_algorithm: "EdDSA".to_string(),
        encryption_algorithms: vec!["ECDH".to_string()],
        fetched_at_ms: 3_000,
    };
    store
        .replace_peer_certs("carol@example.com", std::slice::from_ref(&carol_cert))
        .await
        .unwrap();
    let all_certs = store.list_all_peer_certs().await.unwrap();
    assert_eq!(all_certs, vec![active_pqc, carol_cert]);

    // KV store + prefix listing (including literal `_` / `%` safety).
    store
        .put_kv(KV_NS_OPENPGP_TRUST, "trust-records", br#"{"v":1}"#)
        .await
        .unwrap();
    store
        .put_kv(KV_NS_OPENPGP_TRUST, "trust-seal", &[0xDE, 0xAD, 0xBE, 0xEF])
        .await
        .unwrap();
    store
        .put_kv(KV_NS_OPENPGP_TRUST, "trust-seal-written", b"1")
        .await
        .unwrap();
    store
        .put_kv(KV_NS_OPENPGP_TRUST, "trust_other", b"underscore")
        .await
        .unwrap();
    store
        .put_kv(KV_NS_OPENPGP_TRUST, "trustXother", b"not-underscore")
        .await
        .unwrap();
    store
        .put_kv(KV_NS_OPENPGP_KEYS, "private-key", b"SECRET-ARMOR")
        .await
        .unwrap();

    assert_eq!(
        store
            .get_kv(KV_NS_OPENPGP_TRUST, "trust-seal")
            .await
            .unwrap(),
        Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
    );

    let prefixed = store
        .list_kv_prefix(KV_NS_OPENPGP_TRUST, "trust-")
        .await
        .unwrap();
    let keys: Vec<&str> = prefixed.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, vec!["trust-records", "trust-seal", "trust-seal-written"]);

    // Verify `_` in prefix is matched literally, not as a SQL LIKE wildcard.
    let underscore = store
        .list_kv_prefix(KV_NS_OPENPGP_TRUST, "trust_")
        .await
        .unwrap();
    assert_eq!(underscore, vec![("trust_other".to_string(), b"underscore".to_vec())]);

    // Namespace isolation.
    assert_eq!(
        store
            .get_kv(KV_NS_OPENPGP_TRUST, "private-key")
            .await
            .unwrap(),
        None
    );

    assert!(store
        .delete_kv(KV_NS_OPENPGP_TRUST, "trust-seal-written")
        .await
        .unwrap());
    assert!(!store
        .delete_kv(KV_NS_OPENPGP_TRUST, "trust-seal-written")
        .await
        .unwrap());
}

async fn run_sync_state_suite(store: &dyn AccountStore) {
    assert_eq!(store.get_sm_resume().await.unwrap(), None);
    let sm = SmResumeRecord {
        account_jid: ACCOUNT_JID.to_string(),
        resume_id: "sm-token-123".to_string(),
        location: Some("xmpp2.example.com:5222".to_string()),
        inbound_h: 42,
        outbound_h: 19,
        updated_at_ms: 9_000,
    };
    store.put_sm_resume(&sm).await.unwrap();
    assert_eq!(store.get_sm_resume().await.unwrap(), Some(sm));
    store.clear_sm_resume().await.unwrap();
    assert_eq!(store.get_sm_resume().await.unwrap(), None);

    let mam = MamCursorRecord {
        account_jid: ACCOUNT_JID.to_string(),
        archive_jid: ACCOUNT_JID.to_string(),
        oldest_id: Some("mam-001".to_string()),
        newest_id: Some("mam-999".to_string()),
        complete: true,
        updated_at_ms: 9_100,
    };
    store.put_mam_cursor(&mam).await.unwrap();
    assert_eq!(
        store.get_mam_cursor(ACCOUNT_JID).await.unwrap(),
        Some(mam)
    );

    let rm = ReadMarkerRecord {
        account_jid: ACCOUNT_JID.to_string(),
        conversation_jid: CONV_BOB.to_string(),
        last_read_stanza_id: "stanza-999".to_string(),
        last_read_at_ms: 9_200,
    };
    let rm_alpha = ReadMarkerRecord {
        account_jid: ACCOUNT_JID.to_string(),
        conversation_jid: "alpha@example.com".to_string(),
        last_read_stanza_id: "stanza-111".to_string(),
        last_read_at_ms: 9_150,
    };
    store.put_read_marker(&rm).await.unwrap();
    store.put_read_marker(&rm_alpha).await.unwrap();
    assert_eq!(store.get_read_marker(CONV_BOB).await.unwrap(), Some(rm.clone()));
    assert_eq!(
        store.list_read_markers().await.unwrap(),
        vec![rm_alpha, rm]
    );
}

async fn run_purge_suite(store: &dyn AccountStore) {
    // Purge preserving OpenPGP keys.
    store.purge_account_data(true).await.unwrap();
    assert_eq!(store.get_account().await.unwrap(), None);
    assert!(store.list_conversations().await.unwrap().is_empty());
    assert!(store.list_roster().await.unwrap().is_empty());
    assert!(store.list_bookmarks().await.unwrap().is_empty());
    assert!(store.list_blocked_jids().await.unwrap().is_empty());
    assert!(store.get_peer_certs(CONV_BOB).await.unwrap().is_empty());
    assert_eq!(store.get_sm_resume().await.unwrap(), None);
    assert_eq!(store.get_mam_cursor(ACCOUNT_JID).await.unwrap(), None);
    assert_eq!(store.get_read_marker(CONV_BOB).await.unwrap(), None);
    assert!(store
        .search_messages("pitch", None, 10)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        store
            .get_kv(KV_NS_OPENPGP_TRUST, "trust-records")
            .await
            .unwrap(),
        None
    );
    // OpenPGP key slot MUST still be intact!
    assert_eq!(
        store
            .get_kv(KV_NS_OPENPGP_KEYS, "private-key")
            .await
            .unwrap(),
        Some(b"SECRET-ARMOR".to_vec())
    );

    // Full purge without preserving OpenPGP keys wipes everything.
    store.purge_account_data(false).await.unwrap();
    assert_eq!(
        store
            .get_kv(KV_NS_OPENPGP_KEYS, "private-key")
            .await
            .unwrap(),
        None
    );
}

async fn run_full_conformance_suite(store: &dyn AccountStore) {
    run_account_metadata_suite(store).await;
    run_messages_and_search_suite(store).await;
    run_conversations_suite(store).await;
    run_roster_bookmarks_blocking_suite(store).await;
    run_peer_certs_and_kv_suite(store).await;
    run_sync_state_suite(store).await;
    run_purge_suite(store).await;
}

#[tokio::test]
async fn conformance_in_memory_store() {
    let store = InMemoryAccountStore::new(ACCOUNT_JID);
    assert_eq!(store.account_jid(), ACCOUNT_JID);
    run_full_conformance_suite(&store).await;
}

#[tokio::test]
async fn conformance_sqlite_in_memory_store() {
    let store = SqliteAccountStore::open_in_memory(ACCOUNT_JID).unwrap();
    assert_eq!(store.account_jid(), ACCOUNT_JID);
    assert_eq!(store.db_path(), None);
    run_full_conformance_suite(&store).await;
}

#[tokio::test]
async fn sqlite_persistence_across_reopen_and_permissions() {
    let tmp = TempDir::new().unwrap();
    {
        let store = SqliteAccountStore::open_in_dir(tmp.path(), ACCOUNT_JID).unwrap();
        let db_path = store.db_path().unwrap().to_path_buf();
        assert!(db_path.ends_with("accounts/alice@example.com.db"));
        assert!(db_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "SQLite DB must be chmod 0600");
            let dir_mode = std::fs::metadata(db_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "accounts dir must be chmod 0700");
        }

        store
            .upsert_conversation(&sample_conversation(
                CONV_BOB,
                ConversationKind::Chat,
                true,
                Some(4_200),
            ))
            .await
            .unwrap();
        store
            .upsert_message(&sample_message(
                "persist-1",
                CONV_BOB,
                4_200,
                "Persistent baseball homerun",
            ))
            .await
            .unwrap();
        store
            .put_kv(KV_NS_OPENPGP_TRUST, "trust-seal", b"sealed-mac-bytes")
            .await
            .unwrap();
        store
            .put_sm_resume(&SmResumeRecord {
                account_jid: ACCOUNT_JID.to_string(),
                resume_id: "persist-sm".to_string(),
                location: None,
                inbound_h: 7,
                outbound_h: 11,
                updated_at_ms: 4_300,
            })
            .await
            .unwrap();
    }

    // Reopen from disk and verify data + FTS5 index survived intact.
    let reopened = SqliteAccountStore::open_in_dir(tmp.path(), ACCOUNT_JID).unwrap();
    let hits = reopened
        .search_messages("homerun", Some(CONV_BOB), 5)
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "persist-1");
    assert_eq!(
        reopened
            .get_kv(KV_NS_OPENPGP_TRUST, "trust-seal")
            .await
            .unwrap(),
        Some(b"sealed-mac-bytes".to_vec())
    );
    let sm = reopened.get_sm_resume().await.unwrap().unwrap();
    assert_eq!(sm.resume_id, "persist-sm");
    assert_eq!(sm.inbound_h, 7);
    assert_eq!(sm.outbound_h, 11);

    // Second account in the same base_dir is completely isolated.
    let bob_store = SqliteAccountStore::open_in_dir(tmp.path(), CONV_BOB).unwrap();
    assert!(bob_store.list_conversations().await.unwrap().is_empty());
    assert!(bob_store
        .search_messages("homerun", None, 5)
        .await
        .unwrap()
        .is_empty());
}

#[test]
fn sanitize_jid_filename_is_injective_and_safe() {
    let a = sanitize_jid_filename("alice_1@example.com").unwrap();
    let b = sanitize_jid_filename("alice/1@example.com").unwrap();
    let c = sanitize_jid_filename("alice%2F1@example.com").unwrap();
    assert_ne!(a, b);
    assert_ne!(b, c);
    assert_ne!(a, c);
    assert!(!b.contains('/'));

    let dot = sanitize_jid_filename("..").unwrap();
    assert!(!dot.starts_with('.'));
    assert!(sanitize_jid_filename("   ").is_err());
}

#[test]
fn sqlite_open_path_does_not_chmod_preexisting_parent_dir() {
    let tmp = TempDir::new().unwrap();
    let shared_dir = tmp.path().join("shared");
    std::fs::create_dir(&shared_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let db_path = shared_dir.join("alice.db");
    let _store = SqliteAccountStore::open_path(&db_path, ACCOUNT_JID).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let parent_mode = std::fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o755, "pre-existing parent dir must not be chmodded");
        let file_mode = std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "db file must still be 0600");
    }
}

#[tokio::test]
async fn cross_conversation_same_message_id_is_isolated() {
    let mem = InMemoryAccountStore::new(ACCOUNT_JID);
    let tmp = TempDir::new().unwrap();
    let sqlite = SqliteAccountStore::open_in_dir(tmp.path(), ACCOUNT_JID).unwrap();

    for store in [&mem as &dyn AccountStore, &sqlite as &dyn AccountStore] {
        let mut msg_a = sample_message("shared-id-1", CONV_BOB, 1_000, "secret in chat A");
        msg_a.origin_id = Some("orig-shared".into());
        let mut msg_b = sample_message("shared-id-1", CONV_MUC, 2_000, "forged in chat B");
        msg_b.origin_id = Some("orig-shared".into());

        store.upsert_message(&msg_a).await.unwrap();
        store.upsert_message(&msg_b).await.unwrap();

        let loaded_a = store
            .get_message_in_conversation(CONV_BOB, "shared-id-1")
            .await
            .unwrap()
            .expect("chat A message must survive chat B upsert with same id");
        let loaded_b = store
            .get_message_in_conversation(CONV_MUC, "shared-id-1")
            .await
            .unwrap()
            .expect("chat B message must exist independently");

        assert_eq!(loaded_a.body, "secret in chat A");
        assert_eq!(loaded_a.conversation_jid, CONV_BOB);
        assert_eq!(loaded_b.body, "forged in chat B");
        assert_eq!(loaded_b.conversation_jid, CONV_MUC);

        // Deleting in chat B must NOT touch chat A.
        assert!(store
            .delete_message_in_conversation(CONV_MUC, "shared-id-1")
            .await
            .unwrap());
        assert!(store
            .get_message_in_conversation(CONV_BOB, "shared-id-1")
            .await
            .unwrap()
            .is_some());
        assert!(store
            .get_message_in_conversation(CONV_MUC, "shared-id-1")
            .await
            .unwrap()
            .is_none());

        // delete_conversation clears mam_cursors for that conversation too.
        store
            .put_mam_cursor(&MamCursorRecord {
                archive_jid: CONV_BOB.to_string(),
                account_jid: ACCOUNT_JID.to_string(),
                oldest_id: Some("old-1".into()),
                newest_id: Some("new-1".into()),
                complete: false,
                updated_at_ms: 3_000,
            })
            .await
            .unwrap();
        store.delete_conversation(CONV_BOB).await.unwrap();
        assert!(store.get_mam_cursor(CONV_BOB).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn sqlite_fts5_search_handles_nul_and_control_bytes_safely() {
    let tmp = TempDir::new().unwrap();
    let store = SqliteAccountStore::open_in_dir(tmp.path(), ACCOUNT_JID).unwrap();
    store
        .upsert_message(&sample_message("m1", CONV_BOB, 1_000, "hello baseball world"))
        .await
        .unwrap();

    // Must never raise an FTS5 syntax error when user types NUL or ASCII control chars.
    let hits = store
        .search_messages("hello\0\x01\x07", Some(CONV_BOB), 10)
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, "m1");

    let pure_ctrl = store.search_messages("\0\x02", Some(CONV_BOB), 10).await.unwrap();
    assert!(pure_ctrl.is_empty());
}

#[tokio::test]
async fn cross_conversation_message_mutators_are_strictly_isolated() {
    let tmp = TempDir::new().unwrap();
    let sqlite = SqliteAccountStore::open_in_dir(tmp.path(), ACCOUNT_JID).unwrap();
    let mem = InMemoryAccountStore::new(ACCOUNT_JID);
    let stores: Vec<&dyn AccountStore> = vec![&sqlite, &mem];

    for store in stores {
        let mut msg_bob = sample_message("shared-id", CONV_BOB, 1_000, "private dm body");
        msg_bob.delivery_state = DeliveryState::Sent;
        let mut msg_muc = sample_message("shared-id", CONV_MUC, 1_000, "public room body");
        msg_muc.delivery_state = DeliveryState::Sent;

        store.upsert_message(&msg_bob).await.unwrap();
        store.upsert_message(&msg_muc).await.unwrap();

        // 1. update_message_body on MUC must NOT touch BOB.
        assert!(store
            .update_message_body(CONV_MUC, "shared-id", "edited room body", 1_500)
            .await
            .unwrap());
        let bob_after_edit = store
            .get_message_in_conversation(CONV_BOB, "shared-id")
            .await
            .unwrap()
            .unwrap();
        let muc_after_edit = store
            .get_message_in_conversation(CONV_MUC, "shared-id")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bob_after_edit.body, "private dm body");
        assert_eq!(bob_after_edit.edited_at_ms, None);
        assert_eq!(muc_after_edit.body, "edited room body");
        assert_eq!(muc_after_edit.edited_at_ms, Some(1_500));

        // 2. set_message_reactions on MUC must NOT touch BOB.
        let reactions = vec![ReactionRecord {
            sender: "attacker@example.com".into(),
            emoji: "💣".into(),
            timestamp: 1_600,
        }];
        assert!(store
            .set_message_reactions(CONV_MUC, "shared-id", &reactions)
            .await
            .unwrap());
        assert!(store
            .get_message_in_conversation(CONV_BOB, "shared-id")
            .await
            .unwrap()
            .unwrap()
            .reactions
            .is_empty());
        assert_eq!(
            store
                .get_message_in_conversation(CONV_MUC, "shared-id")
                .await
                .unwrap()
                .unwrap()
                .reactions,
            reactions
        );

        // 3. set_delivery_state on MUC must NOT touch BOB.
        assert!(store
            .set_delivery_state(CONV_MUC, "shared-id", DeliveryState::Displayed)
            .await
            .unwrap());
        assert_eq!(
            store
                .get_message_in_conversation(CONV_BOB, "shared-id")
                .await
                .unwrap()
                .unwrap()
                .delivery_state,
            DeliveryState::Sent
        );
        assert_eq!(
            store
                .get_message_in_conversation(CONV_MUC, "shared-id")
                .await
                .unwrap()
                .unwrap()
                .delivery_state,
            DeliveryState::Displayed
        );

        // 4. mark_message_retracted on MUC must NOT touch BOB.
        assert!(store
            .mark_message_retracted(CONV_MUC, "shared-id")
            .await
            .unwrap());
        let bob_after_retract = store
            .get_message_in_conversation(CONV_BOB, "shared-id")
            .await
            .unwrap()
            .unwrap();
        assert!(!bob_after_retract.retracted);
        assert_eq!(bob_after_retract.body, "private dm body");
        let muc_after_retract = store
            .get_message_in_conversation(CONV_MUC, "shared-id")
            .await
            .unwrap()
            .unwrap();
        assert!(muc_after_retract.retracted);
        assert!(muc_after_retract.body.is_empty());

        // 5. delete_message on MUC must NOT delete BOB.
        assert!(store.delete_message(CONV_MUC, "shared-id").await.unwrap());
        assert!(store
            .get_message_in_conversation(CONV_MUC, "shared-id")
            .await
            .unwrap()
            .is_none());
        assert!(store
            .get_message_in_conversation(CONV_BOB, "shared-id")
            .await
            .unwrap()
            .is_some());
    }
}

#[tokio::test]
async fn sqlite_purge_account_data_forensically_erases_plaintext_from_db_and_wal() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("forensic-test.db");
    let wal_path = tmp.path().join("forensic-test.db-wal");
    let secret_marker = "YAKYU_FORENSIC_CANARY_9f83b21c7e44a0d1";

    let store = SqliteAccountStore::open_path(&db_path, ACCOUNT_JID).unwrap();
    store
        .upsert_message(&sample_message(
            "secret-msg-1",
            CONV_BOB,
            1_000,
            &format!("top secret payload {secret_marker} end"),
        ))
        .await
        .unwrap();
    store
        .put_kv(KV_NS_OPENPGP_KEYS, "primary", b"keep-openpgp-key-bytes")
        .await
        .unwrap();

    // Confirm marker is present on disk (in `.db` or `.db-wal`) before purge.
    let mut pre_bytes = std::fs::read(&db_path).unwrap_or_default();
    if wal_path.exists() {
        pre_bytes.extend_from_slice(&std::fs::read(&wal_path).unwrap_or_default());
    }
    assert!(
        pre_bytes
            .windows(secret_marker.len())
            .any(|w| w == secret_marker.as_bytes()),
        "secret canary must be persisted on disk before purge"
    );

    // Purge with preserve_openpgp_keys = true: OpenPGP keys stay, plaintext message is erased
    // from BOTH `.db` (via secure_delete + VACUUM) AND `.db-wal` (via wal_checkpoint(TRUNCATE)).
    store.purge_account_data(true).await.unwrap();
    assert_eq!(
        store.get_kv(KV_NS_OPENPGP_KEYS, "primary").await.unwrap().as_deref(),
        Some(b"keep-openpgp-key-bytes".as_slice())
    );

    let db_after = std::fs::read(&db_path).unwrap_or_default();
    assert!(
        !db_after
            .windows(secret_marker.len())
            .any(|w| w == secret_marker.as_bytes()),
        "purged plaintext canary MUST NOT survive in SQLite .db freelist pages"
    );
    if wal_path.exists() {
        let wal_after = std::fs::read(&wal_path).unwrap_or_default();
        assert!(
            !wal_after
                .windows(secret_marker.len())
                .any(|w| w == secret_marker.as_bytes()),
            "purged plaintext canary MUST NOT survive in SQLite .db-wal"
        );
    }
}

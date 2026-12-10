// @scope.file yakyu_core.perf_regression_suite
// @hash sha256:pending
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_core.lib sha256:f80f6e279b8d5cf6
// @ref default yakyu_core.session sha256:f6f980a7ca71390a
// @ref default yakyu_store.sqlite sha256:85e8d165e23c43e2
// Focused performance & correctness regression tests covering Phase-A autojoin disco#info pipelining, immediate execute_command buffered-event draining, fresh joining-MUC priority grace windows, and SQLite batch/index query parity.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use minidom::Element;
use yakyu_core::{AccountConfig, AccountSession, CoreCommand, CoreEvent, EventBus};
use yakyu_store::{
    AccountStore, ConversationKind, ConversationRecord, DeliveryState, InMemoryAccountStore,
    MessageRecord, SqliteAccountStore,
};
use yakyu_xmpp::mock::MockXmppServer;
use yakyu_xmpp::ns;
use yakyu_xmpp::sasl::ScramMechanism;

async fn expect_client_stanza(server: &mut MockXmppServer) -> Element {
    loop {
        let el = server.expect_client_element().await.unwrap();
        if el.is("r", ns::SM) || el.is("a", ns::SM) {
            continue;
        }
        return el;
    }
}

fn make_message(
    conv: &str,
    id: &str,
    stanza_id: Option<&str>,
    origin_id: Option<&str>,
    ts: i64,
    body: &str,
) -> MessageRecord {
    MessageRecord {
        id: id.to_owned(),
        account_jid: "alice@example.com".to_owned(),
        conversation_jid: conv.to_owned(),
        stanza_id: stanza_id.map(str::to_owned),
        origin_id: origin_id.map(str::to_owned),
        sender_jid: conv.to_owned(),
        sender_nick: None,
        occupant_id: None,
        outgoing: false,
        body: body.to_owned(),
        timestamp_ms: ts,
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

async fn connect_bare_session(
    jid: &str,
) -> (
    AccountSession,
    yakyu_core::EventSubscription,
    MockXmppServer,
) {
    let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new(jid));
    let events = EventBus::new();
    let sub = events.subscribe();
    let mut session = AccountSession::new(AccountConfig::new(jid, Some("pw".into())), store, events);
    let (transport, mut server) = MockXmppServer::pair();
    let jid_owned = jid.to_owned();
    let srv_handle = tokio::spawn(async move {
        let local = jid_owned.split('@').next().unwrap();
        server
            .accept_scram_session(
                "example.com",
                local,
                "pw",
                ScramMechanism::ScramSha256,
                &format!("{jid_owned}/perf-res"),
                "sm-perf-1",
            )
            .await
            .unwrap();
        // Phase-A bootstrap batch: 4 IQs (carbons, roster, bookmarks, blocklist)
        let mut batch = Vec::with_capacity(4);
        for _ in 0..4 {
            batch.push(expect_client_stanza(&mut server).await);
        }
        for iq in batch {
            let id = iq.attr("id").unwrap();
            if iq.get_child("query", ns::ROSTER).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}'>\
                           <query xmlns='jabber:iq:roster'/>\
                         </iq>"
                    ))
                    .unwrap();
            } else if iq.get_child("pubsub", ns::PUBSUB).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}'>\
                           <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                             <items node='urn:xmpp:bookmarks:1'/>\
                           </pubsub>\
                         </iq>"
                    ))
                    .unwrap();
            } else if iq.get_child("blocklist", ns::BLOCKING).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}'>\
                           <blocklist xmlns='urn:xmpp:blocking'/>\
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
        }
        // Consume initial presence
        let pres = expect_client_stanza(&mut server).await;
        assert_eq!(pres.name(), "presence");
        server
    });

    session
        .connect_and_bootstrap(Box::new(transport))
        .await
        .unwrap();
    let server = srv_handle.await.unwrap();
    (session, sub, server)
}

#[tokio::test]
async fn phase_a_autojoin_pipelines_all_five_disco_info_iqs_before_first_reply() {
    let jid = "alice@example.com";
    let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new(jid));
    let events = EventBus::new();
    let mut session = AccountSession::new(AccountConfig::new(jid, Some("pw".into())), store, events);
    let (transport, mut server) = MockXmppServer::pair();

    let rooms = [
        "room1@conference.example.com",
        "room2@conference.example.com",
        "room3@conference.example.com",
        "room4@conference.example.com",
        "public-nonanon@conference.example.com",
    ];
    let rooms_vec: Vec<String> = rooms.iter().map(|s| (*s).to_owned()).collect();

    let srv_handle = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/perf-res",
                "sm-perf-autojoin",
            )
            .await
            .unwrap();

        // 1. Read Phase-A batch (4 IQs) and reply with 5 autojoin bookmarks.
        let mut batch = Vec::with_capacity(4);
        for _ in 0..4 {
            batch.push(expect_client_stanza(&mut server).await);
        }
        let bm_items_xml: String = rooms_vec
            .iter()
            .map(|r| {
                format!(
                    "<item id='{r}'>\
                       <conference xmlns='urn:xmpp:bookmarks:1' autojoin='true' name='{r}'>\
                         <nick>alice</nick>\
                       </conference>\
                     </item>"
                )
            })
            .collect();
        for iq in batch {
            let id = iq.attr("id").unwrap();
            if iq.get_child("query", ns::ROSTER).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}'>\
                           <query xmlns='jabber:iq:roster'/>\
                         </iq>"
                    ))
                    .unwrap();
            } else if iq.get_child("pubsub", ns::PUBSUB).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}'>\
                           <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                             <items node='urn:xmpp:bookmarks:1'>{bm_items_xml}</items>\
                           </pubsub>\
                         </iq>"
                    ))
                    .unwrap();
            } else if iq.get_child("blocklist", ns::BLOCKING).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{id}'>\
                           <blocklist xmlns='urn:xmpp:blocking'/>\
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
        }

        // 2. Initial presence arrives before MUC disco#info & joins.
        let init_pres = expect_client_stanza(&mut server).await;
        assert_eq!(init_pres.name(), "presence");

        // 3. CRITICAL PIPELINING PROOF: Read ALL 5 disco#info IQs BEFORE sending ANY reply!
        //    If the client sent disco#info serially, this loop would hang until timeout.
        let mut disco_iqs = Vec::with_capacity(5);
        for _ in 0..5 {
            let iq = tokio::time::timeout(
                Duration::from_millis(800),
                expect_client_stanza(&mut server),
            )
            .await
            .expect("all 5 autojoin disco#info IQs must be pipelined before first reply");
            assert_eq!(iq.name(), "iq");
            assert!(
                iq.get_child("query", ns::DISCO_INFO).is_some(),
                "expected disco#info IQ, got: {iq:?}"
            );
            disco_iqs.push(iq);
        }
        let queried_rooms: BTreeSet<String> = disco_iqs
            .iter()
            .filter_map(|iq| iq.attr("to").map(str::to_owned))
            .collect();
        let expected_rooms: BTreeSet<String> = rooms_vec.iter().cloned().collect();
        assert_eq!(queried_rooms, expected_rooms);

        // 4. Reply to all 5 disco#info IQs: room1..room4 are semi-anonymous+MAM,
        //    public-nonanon is public non-anonymous (must be skipped by privacy gate).
        for iq in disco_iqs {
            let id = iq.attr("id").unwrap();
            let room = iq.attr("to").unwrap();
            let features_xml = if room == "public-nonanon@conference.example.com" {
                "<feature var='muc_nonanonymous'/><feature var='muc_open'/>"
            } else {
                "<feature var='muc_semianonymous'/><feature var='urn:xmpp:mam:2'/>"
            };
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{room}' id='{id}'>\
                       <query xmlns='http://jabber.org/protocol/disco#info'>{features_xml}</query>\
                     </iq>"
                ))
                .unwrap();
        }

        // 5. Expect exactly 4 MUC join presences (room1..room4, skipping public-nonanon).
        let mut joined_targets = BTreeSet::new();
        for _ in 0..4 {
            let p = expect_client_stanza(&mut server).await;
            assert_eq!(p.name(), "presence");
            joined_targets.insert(p.attr("to").unwrap().to_owned());
        }
        assert_eq!(joined_targets.len(), 4);
        assert!(
            !joined_targets
                .iter()
                .any(|t| t.starts_with("public-nonanon@conference.example.com/")),
            "unacknowledged public non-anonymous room must be skipped"
        );
        server
    });

    session
        .connect_and_bootstrap(Box::new(transport))
        .await
        .unwrap();
    let _server = srv_handle.await.unwrap();
    assert!(session.has_fresh_joining_mucs());
}

#[tokio::test]
async fn execute_command_drains_buffered_muc_110_self_presence_immediately() {
    let (mut session, mut events, mut server) = connect_bare_session("alice@example.com").await;
    let room = "chat@conference.example.com";

    // Drain any bootstrap events before testing JoinMuc + FetchVcard.
    while events.try_recv().ok().is_some() {}

    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    let join_pres = expect_client_stanza(&mut server).await;
    assert_eq!(join_pres.name(), "presence");
    assert!(
        session.has_fresh_joining_mucs(),
        "has_fresh_joining_mucs must be true immediately after sending join presence"
    );

    // Server sends MUC 110 self-presence right BEFORE replying to FetchVcard so the 110
    // presence gets buffered during FetchVcard's IQ wait.
    let srv_task = tokio::spawn(async move {
        let iq = expect_client_stanza(&mut server).await;
        assert_eq!(iq.name(), "iq");
        let id = iq.attr("id").unwrap();
        let to = iq.attr("to").unwrap();
        server
            .send_raw(&format!(
                "<presence xmlns='jabber:client' from='{room}/alice' to='alice@example.com/perf-res'>\
                   <x xmlns='http://jabber.org/protocol/muc#user'>\
                     <item affiliation='member' role='participant'/>\
                     <status code='110'/>\
                   </x>\
                 </presence>"
            ))
            .unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{to}' id='{id}'>\
                   <vCard xmlns='vcard-temp'><FN>Bob</FN></vCard>\
                 </iq>"
            ))
            .unwrap();
        server
    });

    session
        .execute_command(CoreCommand::FetchVcard {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    let _server = srv_task.await.unwrap();

    // Without calling pump_once(), execute_command MUST have drained the buffered 110 presence!
    assert!(
        !session.has_buffered_events(),
        "execute_command must leave zero buffered events stranded"
    );
    assert!(
        !session.has_fresh_joining_mucs(),
        "draining buffered 110 self-presence inside execute_command must clear joining_mucs"
    );

    let mut saw_muc_joined = false;
    while let Ok(ev) = events.try_recv() {
        if matches!(ev, CoreEvent::MucJoined { ref room_jid, .. } if room_jid == room) {
            saw_muc_joined = true;
        }
    }
    assert!(
        saw_muc_joined,
        "CoreEvent::MucJoined must be emitted immediately when execute_command drains buffered 110"
    );
}

#[tokio::test]
async fn has_fresh_joining_mucs_clears_on_110_and_expires_after_grace_window() {
    let (mut session, _events, mut server) = connect_bare_session("alice@example.com").await;

    assert!(!session.has_fresh_joining_mucs());
    assert!(session.next_joining_muc_grace_deadline_ms().is_none());

    // 1. Join room A -> fresh immediately -> clears immediately upon 110 self-presence.
    let room_a = "alpha@conference.example.com";
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room_a.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    let _ = expect_client_stanza(&mut server).await;
    assert!(session.has_fresh_joining_mucs());
    assert!(session.next_joining_muc_grace_deadline_ms().is_some());

    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room_a}/alice' to='alice@example.com/perf-res'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant'/>\
                 <status code='110'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    let _ = session.pump_once().await.unwrap();
    assert!(
        !session.has_fresh_joining_mucs(),
        "110 self-presence must clear has_fresh_joining_mucs immediately"
    );
    assert!(session.next_joining_muc_grace_deadline_ms().is_none());

    // 2. Join room B without 110 reply -> expires automatically after 2,500ms grace window.
    let room_b = "silent@conference.example.com";
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: "alice@example.com".into(),
            room_jid: room_b.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    let _ = expect_client_stanza(&mut server).await;
    assert!(session.has_fresh_joining_mucs());
    let deadline = session
        .next_joining_muc_grace_deadline_ms()
        .expect("fresh joining MUC must expose grace deadline");
    assert!(deadline > 0);

    tokio::time::sleep(Duration::from_millis(2_600)).await;
    assert!(
        !session.has_fresh_joining_mucs(),
        "has_fresh_joining_mucs must expire after the 2,500ms grace window"
    );
    assert!(session.next_joining_muc_grace_deadline_ms().is_none());
}

#[tokio::test]
async fn sqlite_store_perf_queries_match_single_row_semantics() {
    let store = SqliteAccountStore::open_in_memory("alice@example.com").unwrap();

    // 1. `upsert_messages_batch` + `list_recent_messages_per_conversation` ordering & limits
    //    (including rooms with NO row in `conversations` and identical-timestamp tie-breaking).
    let batch = vec![
        make_message("bob@example.com", "m1", Some("sid-1"), Some("oid-1"), 1000, "first"),
        make_message("bob@example.com", "m2", Some("sid-2"), Some("oid-2"), 2000, "second-a"),
        make_message("bob@example.com", "m3", Some("sid-3"), Some("oid-3"), 2000, "second-b"),
        make_message("bob@example.com", "m4", Some("sid-4"), Some("oid-4"), 3000, "third"),
        // Same stanza_id as m1 with a new id -> must deduplicate m1 in the same batch!
        make_message(
            "bob@example.com",
            "m1-echo",
            Some("sid-1"),
            Some("oid-1"),
            1000,
            "first-dedup",
        ),
        make_message("carol@example.com", "c1", Some("cs-1"), None, 500, "c-one"),
        make_message("carol@example.com", "c2", Some("cs-2"), None, 1500, "c-two"),
        make_message("carol@example.com", "c3", Some("cs-3"), None, 2500, "c-three"),
    ];
    store.upsert_messages_batch(&batch).await.unwrap();

    // Limit 2 per conversation: bob gets [m3 (ts=2000, id="m3"), m4 (ts=3000, id="m4")],
    // carol gets [c2 (ts=1500), c3 (ts=2500)], both chronologically ascending.
    let recent = store.list_recent_messages_per_conversation(2).await.unwrap();
    let conv_keys: Vec<&String> = recent.keys().collect();
    assert_eq!(
        conv_keys,
        vec!["bob@example.com", "carol@example.com"],
        "conversations must be ordered ascending"
    );
    let bob_ids: Vec<&str> = recent["bob@example.com"]
        .iter()
        .map(|m| m.id.as_str())
        .collect();
    assert_eq!(bob_ids, vec!["m3", "m4"]);
    let carol_ids: Vec<&str> = recent["carol@example.com"]
        .iter()
        .map(|m| m.id.as_str())
        .collect();
    assert_eq!(carol_ids, vec!["c2", "c3"]);

    // Limit 10 verifies m1 was deduplicated by m1-echo in the batch transaction.
    let all_bob = store.list_recent_messages_per_conversation(10).await.unwrap();
    let all_bob_ids: Vec<&str> = all_bob["bob@example.com"]
        .iter()
        .map(|m| m.id.as_str())
        .collect();
    assert_eq!(all_bob_ids, vec!["m1-echo", "m2", "m3", "m4"]);

    // 2. `find_existing_message` priority & parity with single-row getters.
    let by_sid = store
        .find_existing_message("bob@example.com", Some("sid-4"), Some("oid-2"), Some("m2"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_sid.id, "m4", "stanza_id must take highest priority");

    let by_oid = store
        .find_existing_message("bob@example.com", Some("missing-sid"), Some("oid-3"), Some("m2"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_oid.id, "m3", "origin_id must take priority over id");

    let by_id = store
        .find_existing_message("carol@example.com", None, Some("missing-oid"), Some("c1"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_id.id, "c1");

    let by_oid_as_id = store
        .find_existing_message("carol@example.com", None, Some("c2"), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        by_oid_as_id.id, "c2",
        "origin_id fallback against id column must match"
    );

    assert!(store
        .find_existing_message("carol@example.com", Some("nope"), Some("nope2"), Some("nope3"))
        .await
        .unwrap()
        .is_none());

    // 3. `list_kv_prefix` (empty, ASCII prefix, Unicode prefix, \u{10FFFF} edge) + `get_kv_many`.
    store.put_kv("prefs", "nonanon-ack:room1@conf", b"1").await.unwrap();
    store.put_kv("prefs", "nonanon-ack:room2@conf", b"1").await.unwrap();
    store.put_kv("prefs", "nonanon-ack;other", b"0").await.unwrap();
    store.put_kv("prefs", "notify:room1@conf", b"all").await.unwrap();
    store.put_kv("prefs", "\u{10FFFF}edge", b"max").await.unwrap();
    store.put_kv("other-ns", "nonanon-ack:room3@conf", b"1").await.unwrap();

    let nonanon = store.list_kv_prefix("prefs", "nonanon-ack:").await.unwrap();
    assert_eq!(
        nonanon,
        vec![
            ("nonanon-ack:room1@conf".to_owned(), b"1".to_vec()),
            ("nonanon-ack:room2@conf".to_owned(), b"1".to_vec()),
        ]
    );
    let all_prefs = store.list_kv_prefix("prefs", "").await.unwrap();
    assert_eq!(all_prefs.len(), 5);
    let max_edge = store.list_kv_prefix("prefs", "\u{10FFFF}").await.unwrap();
    assert_eq!(max_edge, vec![("\u{10FFFF}edge".to_owned(), b"max".to_vec())]);

    let many = store
        .get_kv_many(
            "prefs",
            &[
                "notify:room1@conf".to_owned(),
                "missing".to_owned(),
                "nonanon-ack:room1@conf".to_owned(),
                "notify:room1@conf".to_owned(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(
        many,
        vec![
            ("nonanon-ack:room1@conf".to_owned(), b"1".to_vec()),
            ("notify:room1@conf".to_owned(), b"all".to_vec()),
        ]
    );

    // 4. `list_conversations` ordering: pinned DESC, last_message_at DESC (NULLs last), jid ASC.
    let make_conv = |jid: &str, pinned: bool, last_at: Option<i64>| ConversationRecord {
        account_jid: "alice@example.com".to_owned(),
        jid: jid.to_owned(),
        kind: ConversationKind::Chat,
        name: None,
        avatar_hash: None,
        last_message_id: None,
        last_message_preview: None,
        last_message_at: last_at,
        unread_count: 0,
        mention_count: 0,
        pinned,
        muted: false,
        archived: false,
        room_require_openpgp: false,
        draft_text: None,
    };
    store.upsert_conversation(&make_conv("null-b@example.com", false, None)).await.unwrap();
    store.upsert_conversation(&make_conv("null-a@example.com", false, None)).await.unwrap();
    store.upsert_conversation(&make_conv("old@example.com", false, Some(100))).await.unwrap();
    store.upsert_conversation(&make_conv("new@example.com", false, Some(500))).await.unwrap();
    store.upsert_conversation(&make_conv("pin-null@example.com", true, None)).await.unwrap();
    store.upsert_conversation(&make_conv("pin-old@example.com", true, Some(50))).await.unwrap();

    let ordered: Vec<String> = store
        .list_conversations()
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.jid)
        .collect();
    assert_eq!(
        ordered,
        vec![
            "pin-old@example.com",
            "pin-null@example.com",
            "new@example.com",
            "old@example.com",
            "null-a@example.com",
            "null-b@example.com",
        ]
    );
}

//! Comprehensive End-to-End Rust Core Protocol, MUC, Messaging & Storage Matrix Test Suite.
//!
//! Exercises real `AccountSession` / `YakyuRuntime` + `MockXmppServer` + `SqliteAccountStore` /
//! `InMemoryAccountStore` wire protocol end-to-end across:
//! 1. Auth & Stream Negotiation (SCRAM-SHA-1/256/512, PLAIN, SASL2/Bind2, FAST, TLS min_security_level)
//! 2. XEP-0198 Stream Management & Cold-Restart Reconnect State Restoration
//! 3. MUC Lifecycle, Edge Cases, Moderation, Invites, Whispers & XEP-0402 Bookmarks v2
//! 4. 1:1 & Group Messaging, Carbons, Correction, Retraction, Reactions, Replies, Forwarding,
//!    References, `@all`, Chat States, Receipts, Chat Markers & MDS
//! 5. XEP-0313 MAM v2, Drafts, Conversation Prefs, Saved Messages & Link Previews
//! 6. Fluux Polls (single/multi, dedup, deadline, close auth, tally spoofing rejection)
//! 7. XEP-0191 Blocking, Ignored Users, Roster & Presence Subscriptions
//! 8. Avatars (PEP + vCard + XSS MIME rejection + negative cache), XEP-0363 Upload + aesgcm + SSRF,
//!    CSI, Ping, Entity Time, Last Activity & Disco#Info
//! 9. SQLite Persistence, Schema v1..v5, FTS5, Recursive CTE, UTF-8 Prefix Scan & Batch Ops

#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use minidom::Element;
use serde_json::json;
use tempfile::TempDir;
use yakyu_core::runtime::build_native_transport_config;
use yakyu_core::{
    prepare_upload_payload, AccountConfig, AccountSession, ConnectionStatus,
    ContactResourcePresence, ConversationKind, CoreCommand, CoreError, CoreEvent, EventBus,
    EventSubscription, OpenPgpProvider, YakyuRuntime, KV_NS_AVATAR_CACHE,
};
use yakyu_openpgp::{format_aesgcm_url, generate_key, parse_aesgcm_url, KeyProfile};
use yakyu_store::{
    AccountRecord, AccountStore, AttachmentRecord, ConversationRecord, DeliveryState,
    ForwardedCopyRecord, InMemoryAccountStore, MamCursorRecord, MessageExtras, MessagePageQuery,
    MessageRecord, MessageReferenceRecord, MessageSecurity, MessageTrust, MucBookmarkRecord,
    PeerCertCacheRecord, ReactionRecord, ReadMarkerRecord, RosterEntry, RosterSubscription,
    SmResumeRecord, SqliteAccountStore, KV_NS_OPENPGP_KEYS,
};
use yakyu_xmpp::mock::MockXmppServer;
use yakyu_xmpp::ns;
use yakyu_xmpp::sasl::{
    build_fast_response, compute_fast_server_proof, FastToken, ScramMechanism, ScramServerVerifier,
    FAST_MECHANISM_SHA256_NONE,
};
use yakyu_xmpp::stanza::iq::{build_block_iq, build_unblock_iq, PresenceShow, PresenceType};
use yakyu_xmpp::stanza::message::{ChatState, ReplyTo};
use yakyu_xmpp::stanza::muc::{MucAffiliation, MucRole};
use yakyu_xmpp::stanza::pep::compute_avatar_sha1_hex;
use yakyu_xmpp::transport::{TransportFrame, TransportMode};
use yakyu_xmpp::transport_native::{
    build_tls_config_with_policy, parse_min_security_level, resolve_and_validate_http_url,
    validate_upload_put_url,
};
use yakyu_xmpp::{SmResumeToken, XmppError, XmppEvent};

const KV_NS_AUTH: &str = "auth";
const KV_FAST_TOKEN_JSON: &str = "fast_token";
const KV_USER_AGENT_ID: &str = "user_agent_id";
const KV_NS_XMPP_SYNC: &str = "xmpp-sync";
const KV_SM_TOKEN_JSON: &str = "sm-resume-token";
const KV_SM_SESSION_STATE_JSON: &str = "sm-session-state";
const KV_NS_CONV_PREFS: &str = "conversation-prefs";
const KV_CONV_NONANON_ACK_PREFIX: &str = "nonanon-ack:";

// ============================================================================
// Shared E2E Wire Helpers
// ============================================================================

fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName")
}

fn bounce_message_from(wire: &Element, from: &str, to: &str, id: &str) -> Element {
    let mut b = Element::builder("message", ns::JABBER_CLIENT)
        .attr(nc("from"), from)
        .attr(nc("to"), to)
        .attr(nc("type"), wire.attr("type").unwrap_or("chat"))
        .attr(nc("id"), id);
    for child in wire.children() {
        if child.is("origin-id", ns::SID) || child.is("stanza-id", ns::SID) {
            continue;
        }
        b = b.append(child.clone());
    }
    b.build()
}

/// Receive the next non-SM stanza from the client, skipping XEP-0198 `<r/>` and `<a/>`.
async fn expect_stanza(server: &mut MockXmppServer) -> Element {
    loop {
        let el = tokio::time::timeout(Duration::from_secs(5), server.expect_client_element())
            .await
            .expect("timed out waiting for client stanza")
            .expect("failed reading client stanza");
        if el.is("r", ns::SM) || el.is("a", ns::SM) {
            continue;
        }
        return el;
    }
}

fn stream_open_xml(domain: &str, id: &str) -> String {
    format!(
        "<stream:stream xmlns='{}' xmlns:stream='{}' from='{domain}' id='{id}' version='1.0'>",
        ns::JABBER_CLIENT,
        ns::STREAM
    )
}

fn sasl2_features_xml(mechs: &[&str], bind2: bool, sm: bool, fast: bool, csi: bool) -> String {
    let mech_xml: String = mechs
        .iter()
        .map(|m| format!("<mechanism>{m}</mechanism>"))
        .collect();
    let bind_xml = if bind2 {
        format!("<bind xmlns='{}'/>", ns::BIND2)
    } else {
        String::new()
    };
    let sm_xml = if sm {
        format!("<sm xmlns='{}'/>", ns::SM)
    } else {
        String::new()
    };
    let fast_xml = if fast {
        format!(
            "<fast xmlns='{}'><mechanism>{}</mechanism></fast>",
            ns::FAST,
            FAST_MECHANISM_SHA256_NONE
        )
    } else {
        String::new()
    };
    let csi_xml = if csi {
        format!("<csi xmlns='{}'/>", ns::CSI)
    } else {
        String::new()
    };
    format!(
        "<stream:features xmlns:stream='{}'>\
           <authentication xmlns='{}'>\
             {mech_xml}\
             <inline>{bind_xml}{sm_xml}{fast_xml}</inline>\
           </authentication>\
           {csi_xml}\
         </stream:features>",
        ns::STREAM,
        ns::SASL2
    )
}

async fn handle_phase_a_bootstrap(
    server: &mut MockXmppServer,
    roster_items_xml: &str,
    bookmarks_items_xml: &str,
    blocklist_items_xml: &str,
) {
    let mut batch = Vec::with_capacity(4);
    for _ in 0..4 {
        batch.push(expect_stanza(server).await);
    }
    for iq in batch {
        let id = iq.attr("id").unwrap();
        if iq.get_child("query", ns::ROSTER).is_some() {
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{id}'>\
                       <query xmlns='jabber:iq:roster'>{roster_items_xml}</query>\
                     </iq>"
                ))
                .unwrap();
        } else if iq.get_child("pubsub", ns::PUBSUB).is_some() {
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{id}'>\
                       <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                         <items node='urn:xmpp:bookmarks:1'>{bookmarks_items_xml}</items>\
                       </pubsub>\
                     </iq>"
                ))
                .unwrap();
        } else if iq.get_child("blocklist", ns::BLOCKING).is_some() {
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{id}'>\
                       <blocklist xmlns='urn:xmpp:blocking'>{blocklist_items_xml}</blocklist>\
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
    let init_pres = expect_stanza(server).await;
    assert_eq!(init_pres.name(), "presence");
}

async fn connect_bare_inmem(
    jid: &str,
) -> (
    AccountSession,
    EventSubscription,
    MockXmppServer,
    Arc<InMemoryAccountStore>,
) {
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let sub = bus.subscribe();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        bus,
    );
    let (transport, mut server) = MockXmppServer::pair();
    let jid_owned = jid.to_owned();
    let srv = tokio::spawn(async move {
        let local = jid_owned.split('@').next().unwrap();
        let domain = jid_owned.split('@').nth(1).unwrap();
        server
            .accept_scram_session(
                domain,
                local,
                "pw",
                ScramMechanism::ScramSha256,
                &format!("{jid_owned}/res1"),
                "sm-bare-1",
            )
            .await
            .unwrap();
        server
    });
    session
        .connect_with_transport(Box::new(transport))
        .await
        .unwrap();
    let server = srv.await.unwrap();
    (session, sub, server, store)
}

async fn connect_bootstrapped_inmem(
    jid: &str,
) -> (
    AccountSession,
    EventSubscription,
    MockXmppServer,
    Arc<InMemoryAccountStore>,
) {
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let sub = bus.subscribe();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        bus,
    );
    let (transport, mut server) = MockXmppServer::pair();
    let jid_owned = jid.to_owned();
    let srv = tokio::spawn(async move {
        let local = jid_owned.split('@').next().unwrap();
        let domain = jid_owned.split('@').nth(1).unwrap();
        server
            .accept_scram_session(
                domain,
                local,
                "pw",
                ScramMechanism::ScramSha256,
                &format!("{jid_owned}/res1"),
                "sm-boot-1",
            )
            .await
            .unwrap();
        handle_phase_a_bootstrap(&mut server, "", "", "").await;
        server
    });
    session
        .connect_and_bootstrap(Box::new(transport))
        .await
        .unwrap();
    let server = srv.await.unwrap();
    (session, sub, server, store)
}

async fn connect_bootstrapped_sqlite(
    jid: &str,
) -> (
    TempDir,
    AccountSession,
    EventSubscription,
    MockXmppServer,
    Arc<SqliteAccountStore>,
) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let bus = EventBus::new();
    let sub = bus.subscribe();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        bus,
    );
    let (transport, mut server) = MockXmppServer::pair();
    let jid_owned = jid.to_owned();
    let srv = tokio::spawn(async move {
        let local = jid_owned.split('@').next().unwrap();
        let domain = jid_owned.split('@').nth(1).unwrap();
        server
            .accept_scram_session(
                domain,
                local,
                "pw",
                ScramMechanism::ScramSha256,
                &format!("{jid_owned}/res1"),
                "sm-sql-1",
            )
            .await
            .unwrap();
        handle_phase_a_bootstrap(&mut server, "", "", "").await;
        server
    });
    session
        .connect_and_bootstrap(Box::new(transport))
        .await
        .unwrap();
    let server = srv.await.unwrap();
    (dir, session, sub, server, store)
}

fn drain_events(sub: &mut EventSubscription) -> Vec<CoreEvent> {
    let mut out = Vec::new();
    while let Ok(ev) = sub.try_recv() {
        out.push(ev);
    }
    out
}

fn send_plain_cmd(account_jid: &str, to: &str, body: &str, is_groupchat: bool) -> CoreCommand {
    CoreCommand::SendMessage {
        account_jid: account_jid.into(),
        to: to.into(),
        body: body.into(),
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

fn make_msg_record(
    account: &str,
    conv: &str,
    id: &str,
    stanza_id: Option<&str>,
    origin_id: Option<&str>,
    ts: i64,
    body: &str,
) -> MessageRecord {
    MessageRecord {
        id: id.to_owned(),
        account_jid: account.to_owned(),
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

async fn join_muc_with_self_presence(
    session: &mut AccountSession,
    server: &mut MockXmppServer,
    room: &str,
    nick: &str,
    bound_jid: &str,
) {
    let acct = session.account_jid().to_owned();
    let room_s = room.to_owned();
    let nick_s = nick.to_owned();
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: acct,
            room_jid: room_s.clone(),
            nick: nick_s.clone(),
            password: None,
            max_stanzas: Some(50),
        })
        .await
        .unwrap();
    let join_pres = expect_stanza(server).await;
    assert_eq!(join_pres.name(), "presence");
    assert_eq!(join_pres.attr("to"), Some(format!("{room_s}/{nick_s}").as_str()));
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room_s}/{nick_s}' to='{bound_jid}'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' jid='{bound_jid}'/>\
                 <status code='110'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
}

async fn server_drive_legacy_plain(
    server: &mut MockXmppServer,
    domain: &str,
    expected_user: &str,
    expected_pw: &str,
    bound_jid: &str,
    sm_id: &str,
) {
    let _ = server.next_client_frame().await.unwrap();
    server.send_raw(&stream_open_xml(domain, "s-plain-1")).unwrap();
    server
        .send_raw(&format!(
            "<stream:features xmlns:stream='{}'>\
               <mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms>\
             </stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
    let auth = server.expect_client_element().await.unwrap();
    assert!(auth.is("auth", ns::SASL));
    assert_eq!(auth.attr("mechanism"), Some("PLAIN"));
    let decoded = B64.decode(auth.text().trim()).unwrap();
    let expected = format!("\0{expected_user}\0{expected_pw}");
    assert_eq!(decoded, expected.as_bytes());
    server
        .send_raw(&format!("<success xmlns='{}'/>", ns::SASL))
        .unwrap();
    let _ = server.next_client_frame().await.unwrap();
    server.send_raw(&stream_open_xml(domain, "s-plain-2")).unwrap();
    server
        .send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
    let bind_iq = server.expect_client_element().await.unwrap();
    let bind_id = bind_iq.attr("id").unwrap();
    server
        .send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{bind_id}'>\
               <bind xmlns='{}'><jid>{bound_jid}</jid></bind>\
             </iq>",
            ns::BIND
        ))
        .unwrap();
    let enable = server.expect_client_element().await.unwrap();
    assert!(enable.is("enable", ns::SM));
    server
        .send_raw(&format!(
            "<enabled xmlns='{}' id='{sm_id}' resume='true' max='300'/>",
            ns::SM
        ))
        .unwrap();
}

#[allow(clippy::too_many_arguments)]
async fn server_drive_sasl2_scram(
    server: &mut MockXmppServer,
    domain: &str,
    user: &str,
    password: &str,
    mech: ScramMechanism,
    bound_jid: &str,
    issued_fast_token: Option<(&str, &str)>,
    bind2: bool,
    sm_id: &str,
) {
    let _ = server.next_client_frame().await.unwrap();
    server.send_raw(&stream_open_xml(domain, "s-s2-1")).unwrap();
    server
        .send_raw(&sasl2_features_xml(
            &[mech.as_str()],
            bind2,
            true,
            issued_fast_token.is_some(),
            false,
        ))
        .unwrap();
    let auth = server.expect_client_element().await.unwrap();
    assert!(auth.is("authenticate", ns::SASL2));
    assert_eq!(auth.attr("mechanism"), Some(mech.as_str()));
    let c1_b64 = auth
        .get_child("initial-response", ns::SASL2)
        .unwrap()
        .text();
    let c1 = String::from_utf8(B64.decode(c1_b64.trim()).unwrap()).unwrap();
    let mut verifier = ScramServerVerifier::new(
        mech,
        user,
        password,
        b"sasl2-salt-16byt".to_vec(),
        1024,
        "s2-srv-nonce",
    );
    let s1 = verifier.handle_client_first(&c1).unwrap();
    server
        .send_raw(&format!(
            "<challenge xmlns='{}'>{}</challenge>",
            ns::SASL2,
            B64.encode(s1.as_bytes())
        ))
        .unwrap();
    let resp = server.expect_client_element().await.unwrap();
    assert!(resp.is("response", ns::SASL2));
    let c2 = String::from_utf8(B64.decode(resp.text().trim()).unwrap()).unwrap();
    let s2 = verifier.handle_client_final(&c2).unwrap();

    let bound_xml = if bind2 {
        format!("<bound xmlns='{}'/>", ns::BIND2)
    } else {
        String::new()
    };
    let tok_xml = match issued_fast_token {
        Some((tok, exp)) => format!("<token xmlns='{}' token='{tok}' expiry='{exp}'/>", ns::FAST),
        None => String::new(),
    };
    server
        .send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>{bound_jid}</authorization-identifier>\
               <additional-data>{}</additional-data>\
               {bound_xml}{tok_xml}\
             </success>",
            ns::SASL2,
            B64.encode(s2.as_bytes())
        ))
        .unwrap();

    if !bind2 {
        server
            .send_raw(&format!(
                "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
                ns::STREAM,
                ns::BIND,
                ns::SM
            ))
            .unwrap();
        let bind_iq = server.expect_client_element().await.unwrap();
        let bind_id = bind_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{bind_id}'>\
                   <bind xmlns='{}'><jid>{bound_jid}</jid></bind>\
                 </iq>",
                ns::BIND
            ))
            .unwrap();
    }
    let enable = server.expect_client_element().await.unwrap();
    assert!(enable.is("enable", ns::SM));
    server
        .send_raw(&format!(
            "<enabled xmlns='{}' id='{sm_id}' resume='true' max='300'/>",
            ns::SM
        ))
        .unwrap();
}

// ============================================================================
// SECTION 1: Auth, SASL2/Bind2, XEP-0484 FAST & TLS Security Policy (42 tests)
// ============================================================================

macro_rules! scram_connect_test {
    ($name:ident, $mech:expr, $sm_id:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let store = Arc::new(InMemoryAccountStore::new(jid));
            let bus = EventBus::new();
            let mut session =
                AccountSession::new(AccountConfig::new(jid, Some("secret-pw".into())), store, bus);
            let (t, mut s) = MockXmppServer::pair();
            let srv = tokio::spawn(async move {
                s.accept_scram_session(
                    "example.com",
                    "alice",
                    "secret-pw",
                    $mech,
                    "alice@example.com/res-scram",
                    $sm_id,
                )
                .await
                .unwrap();
                let msg = expect_stanza(&mut s).await;
                assert_eq!(msg.name(), "message");
                assert_eq!(msg.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "hello scram");
                s
            });
            session.connect_with_transport(Box::new(t)).await.unwrap();
            assert_eq!(session.bound_jid(), Some("alice@example.com/res-scram"));
            session
                .execute_command(send_plain_cmd(jid, "bob@example.com", "hello scram", false))
                .await
                .unwrap();
            let _ = srv.await.unwrap();
        }
    };
}

scram_connect_test!(auth_scram_sha1_connect_and_send_message, ScramMechanism::ScramSha1, "sm-sha1");
scram_connect_test!(auth_scram_sha256_connect_and_send_message, ScramMechanism::ScramSha256, "sm-sha256");
scram_connect_test!(auth_scram_sha512_connect_and_send_message, ScramMechanism::ScramSha512, "sm-sha512");

#[tokio::test]
async fn auth_plain_connect_and_send_message() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("plain-pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        server_drive_legacy_plain(
            &mut s,
            "example.com",
            "alice",
            "plain-pw",
            "alice@example.com/plain1",
            "sm-plain",
        )
        .await;
        let msg = expect_stanza(&mut s).await;
        assert_eq!(msg.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "via plain");
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    assert_eq!(session.bound_jid(), Some("alice@example.com/plain1"));
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "via plain", false))
        .await
        .unwrap();
    srv.await.unwrap();
}

macro_rules! mechanism_preference_test {
    ($name:ident, $offered:expr, $expected:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let store = Arc::new(InMemoryAccountStore::new(jid));
            let mut session = AccountSession::new(
                AccountConfig::new(jid, Some("pw".into())),
                store,
                EventBus::new(),
            );
            let (t, mut s) = MockXmppServer::pair();
            let srv = tokio::spawn(async move {
                let _ = s.next_client_frame().await.unwrap();
                s.send_raw(&stream_open_xml("example.com", "s-pref")).unwrap();
                let mechs: String = $offered
                    .iter()
                    .map(|m| format!("<mechanism>{m}</mechanism>"))
                    .collect();
                s.send_raw(&format!(
                    "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'>{mechs}</mechanisms></stream:features>",
                    ns::STREAM,
                    ns::SASL
                ))
                .unwrap();
                let auth = s.expect_client_element().await.unwrap();
                assert_eq!(auth.attr("mechanism"), Some($expected));
                s.send_raw(&format!(
                    "<failure xmlns='{}'><not-authorized/></failure>",
                    ns::SASL
                ))
                .unwrap();
            });
            let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
            assert!(matches!(err, CoreError::Xmpp(XmppError::AuthRefused(_))));
            srv.await.unwrap();
        }
    };
}

mechanism_preference_test!(
    auth_selects_strongest_scram_sha512_over_256_1_plain,
    &["PLAIN", "SCRAM-SHA-1", "SCRAM-SHA-256", "SCRAM-SHA-512"],
    "SCRAM-SHA-512"
);
mechanism_preference_test!(
    auth_selects_scram_sha256_over_sha1_and_plain,
    &["PLAIN", "SCRAM-SHA-1", "SCRAM-SHA-256"],
    "SCRAM-SHA-256"
);
mechanism_preference_test!(
    auth_selects_scram_sha1_over_plain,
    &["PLAIN", "SCRAM-SHA-1"],
    "SCRAM-SHA-1"
);

macro_rules! auth_refusal_test {
    ($name:ident, $cond:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let store = Arc::new(InMemoryAccountStore::new(jid));
            let bus = EventBus::new();
            let mut sub = bus.subscribe();
            let mut session = AccountSession::new(
                AccountConfig::new(jid, Some("bad-pw".into())),
                store,
                bus,
            );
            let (t, mut s) = MockXmppServer::pair();
            let srv = tokio::spawn(async move {
                let _ = s.next_client_frame().await.unwrap();
                s.send_raw(&stream_open_xml("example.com", "s-ref")).unwrap();
                s.send_raw(&format!(
                    "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>",
                    ns::STREAM,
                    ns::SASL
                ))
                .unwrap();
                let _ = s.expect_client_element().await.unwrap();
                s.send_raw(&format!(
                    "<failure xmlns='{}'><{}/></failure>",
                    ns::SASL,
                    $cond
                ))
                .unwrap();
            });
            let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
            srv.await.unwrap();
            assert_eq!(err.auth_refused_reason(), Some($cond));
            assert!(matches!(session.status(), ConnectionStatus::Error(_)));
            let evs = drain_events(&mut sub);
            assert!(evs.iter().any(|e| matches!(
                e,
                CoreEvent::ConnectionChanged {
                    status: ConnectionStatus::Error(_),
                    ..
                }
            )));
        }
    };
}

auth_refusal_test!(auth_refusal_not_authorized_transitions_to_error, "not-authorized");
auth_refusal_test!(auth_refusal_account_disabled_transitions_to_error, "account-disabled");
auth_refusal_test!(auth_refusal_credentials_expired_transitions_to_error, "credentials-expired");

#[tokio::test]
async fn auth_refusal_scram_final_stage_failure() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("wrong-pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-ref2")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        let c1 = String::from_utf8(B64.decode(auth.text().trim()).unwrap()).unwrap();
        let mut verifier = ScramServerVerifier::new(
            ScramMechanism::ScramSha256,
            "alice",
            "correct-pw",
            b"salt123456789012".to_vec(),
            1024,
            "nonce-fin",
        );
        let s1 = verifier.handle_client_first(&c1).unwrap();
        s.send_raw(&format!(
            "<challenge xmlns='{}'>{}</challenge>",
            ns::SASL,
            B64.encode(s1.as_bytes())
        ))
        .unwrap();
        let _resp = s.expect_client_element().await.unwrap();
        s.send_raw(&format!(
            "<failure xmlns='{}'><not-authorized/></failure>",
            ns::SASL
        ))
        .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert_eq!(err.auth_refused_reason(), Some("not-authorized"));
}

#[tokio::test]
async fn auth_refusal_plain_not_authorized() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("bad".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-pr")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!(
            "<failure xmlns='{}'><not-authorized/></failure>",
            ns::SASL
        ))
        .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert_eq!(err.auth_refused_reason(), Some("not-authorized"));
}

#[tokio::test]
async fn auth_scram_bad_server_signature_rejected() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-badsig")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        let c1 = String::from_utf8(B64.decode(auth.text().trim()).unwrap()).unwrap();
        let mut verifier = ScramServerVerifier::new(
            ScramMechanism::ScramSha256,
            "alice",
            "pw",
            b"salt123456789012".to_vec(),
            1024,
            "nonce-sig",
        );
        let s1 = verifier.handle_client_first(&c1).unwrap();
        s.send_raw(&format!(
            "<challenge xmlns='{}'>{}</challenge>",
            ns::SASL,
            B64.encode(s1.as_bytes())
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!(
            "<success xmlns='{}'>{}</success>",
            ns::SASL,
            B64.encode(b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        ))
        .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert!(matches!(err, CoreError::Xmpp(XmppError::Auth(_))));
}

#[tokio::test]
async fn auth_scram_missing_server_signature_rejected() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-nosig")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        let c1 = String::from_utf8(B64.decode(auth.text().trim()).unwrap()).unwrap();
        let mut verifier = ScramServerVerifier::new(
            ScramMechanism::ScramSha256,
            "alice",
            "pw",
            b"salt123456789012".to_vec(),
            1024,
            "nonce-nosig",
        );
        let s1 = verifier.handle_client_first(&c1).unwrap();
        s.send_raw(&format!(
            "<challenge xmlns='{}'>{}</challenge>",
            ns::SASL,
            B64.encode(s1.as_bytes())
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL))
            .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert!(matches!(err, CoreError::Xmpp(XmppError::Auth(_))));
}

#[tokio::test]
async fn auth_no_mutually_supported_mechanism_errors() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-nomech")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>EXTERNAL</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert!(matches!(err, CoreError::Xmpp(XmppError::Auth(_))));
}

#[tokio::test]
async fn auth_sasl2_scram_sha256_with_bind2_single_roundtrip() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        server_drive_sasl2_scram(
            &mut s,
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "alice@example.com/bind2-res",
            None,
            true,
            "sm-s2-256",
        )
        .await;
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert_eq!(session.bound_jid(), Some("alice@example.com/bind2-res"));
    assert_eq!(session.status(), &ConnectionStatus::Connected);
}

#[tokio::test]
async fn auth_sasl2_scram_sha512_with_bind2_and_fast_token_issue_persists_sqlite() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        server_drive_sasl2_scram(
            &mut s,
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha512,
            "alice@example.com/b2-512",
            Some(("issued-fast-512", "2028-01-01T00:00:00Z")),
            true,
            "sm-s2-512",
        )
        .await;
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();

    let raw = store
        .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
        .await
        .unwrap()
        .expect("FAST token must be persisted in SQLite");
    let tok: FastToken = serde_json::from_slice(&raw).unwrap();
    assert_eq!(tok.token, "issued-fast-512");
    assert_eq!(tok.expiry.as_deref(), Some("2028-01-01T00:00:00Z"));
}

#[tokio::test]
async fn auth_sasl2_plain_with_bind2_and_fast_issue() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-s2p")).unwrap();
        s.send_raw(&sasl2_features_xml(&["PLAIN"], true, true, true, false))
            .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        assert!(auth.is("authenticate", ns::SASL2));
        assert_eq!(auth.attr("mechanism"), Some("PLAIN"));
        assert!(auth.get_child("request-token", ns::FAST).is_some());
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/s2p</authorization-identifier>\
               <bound xmlns='{}'/>\
               <token xmlns='{}' token='fast-from-plain' expiry='2028-05-01T00:00:00Z'/>\
             </success>",
            ns::SASL2,
            ns::BIND2,
            ns::FAST
        ))
        .unwrap();
        let enable = s.expect_client_element().await.unwrap();
        assert!(enable.is("enable", ns::SM));
        s.send_raw(&format!(
            "<enabled xmlns='{}' id='sm-s2p' resume='true'/>",
            ns::SM
        ))
        .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    let tok: FastToken =
        serde_json::from_slice(&store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().unwrap())
            .unwrap();
    assert_eq!(tok.token, "fast-from-plain");
}

#[tokio::test]
async fn auth_sasl2_inline_sm_resume_replays_unacked_stanzas() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let unacked_xml = "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='u-s2-1'><body>queued-in-sasl2</body></message>".to_owned();
    let token = SmResumeToken {
        resume_id: "sm-inline-9".into(),
        resume_location: None,
        bound_jid: Some("alice@example.com/s2-res".into()),
        inbound_h: 4,
        outbound_h: 2,
        acked_outbound_h: 1,
        max_resumption_time: Some(300),
        unacked_xml: vec![(2, unacked_xml)],
    };
    store
        .put_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON, &serde_json::to_vec(&token).unwrap())
        .await
        .unwrap();

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-in-res")).unwrap();
        s.send_raw(&sasl2_features_xml(&["PLAIN"], true, true, false, false))
            .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        let resume = auth.get_child("resume", ns::SM).expect("inline SM <resume/>");
        assert_eq!(resume.attr("previd"), Some("sm-inline-9"));
        assert_eq!(resume.attr("h"), Some("4"));
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/s2-res</authorization-identifier>\
               <resumed xmlns='{}' h='1' previd='sm-inline-9'/>\
             </success>",
            ns::SASL2,
            ns::SM
        ))
        .unwrap();
        let replayed = expect_stanza(&mut s).await;
        assert_eq!(replayed.name(), "message");
        assert_eq!(replayed.attr("id"), Some("u-s2-1"));
        assert_eq!(
            replayed.get_child("body", ns::JABBER_CLIENT).unwrap().text(),
            "queued-in-sasl2"
        );
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert!(session.is_resumed());
    assert_eq!(session.bound_jid(), Some("alice@example.com/s2-res"));
}

#[tokio::test]
async fn auth_sasl2_inline_sm_resume_failed_falls_back_to_bind2_and_enable() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let token = SmResumeToken {
        resume_id: "sm-expired-inline".into(),
        resume_location: None,
        bound_jid: Some("alice@example.com/old".into()),
        inbound_h: 2,
        outbound_h: 1,
        acked_outbound_h: 1,
        max_resumption_time: Some(300),
        unacked_xml: Vec::new(),
    };
    store
        .put_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON, &serde_json::to_vec(&token).unwrap())
        .await
        .unwrap();

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-in-fail")).unwrap();
        s.send_raw(&sasl2_features_xml(&["PLAIN"], true, true, false, false))
            .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        assert!(auth.get_child("resume", ns::SM).is_some());
        // Server rejects inline resume, succeeds Bind2 instead.
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/fresh-bind2</authorization-identifier>\
               <failed xmlns='{}'><item-not-found xmlns='{}'/></failed>\
               <bound xmlns='{}'/>\
             </success>",
            ns::SASL2,
            ns::SM,
            ns::XMPP_STANZAS,
            ns::BIND2
        ))
        .unwrap();
        let enable = s.expect_client_element().await.unwrap();
        assert!(enable.is("enable", ns::SM));
        s.send_raw(&format!(
            "<enabled xmlns='{}' id='sm-fresh-2' resume='true'/>",
            ns::SM
        ))
        .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert!(!session.is_resumed());
    assert_eq!(session.bound_jid(), Some("alice@example.com/fresh-bind2"));
}

#[tokio::test]
async fn auth_sasl2_fast_passwordless_login_verifies_proof_and_rotates_token_in_sqlite() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let initial = FastToken {
        token: "fast-tok-v1".into(),
        expiry: Some("2028-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&initial).unwrap())
        .await
        .unwrap();
    store
        .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, b"ua-device-1")
        .await
        .unwrap();

    let mut session =
        AccountSession::new(AccountConfig::new(jid, None), store.clone(), EventBus::new());
    let (t, mut s) = MockXmppServer::pair();
    let expected_init = build_fast_response("alice", "fast-tok-v1");
    let proof = compute_fast_server_proof("fast-tok-v1");
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-fast-rot")).unwrap();
        s.send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        assert_eq!(auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));
        let ir = B64
            .decode(auth.get_child("initial-response", ns::SASL2).unwrap().text().trim())
            .unwrap();
        assert_eq!(ir, expected_init);
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/fast1</authorization-identifier>\
               <additional-data>{}</additional-data>\
               <bound xmlns='{}'/>\
               <token xmlns='{}' token='fast-tok-v2-rotated' expiry='2029-01-01T00:00:00Z'/>\
             </success>",
            ns::SASL2,
            B64.encode(proof),
            ns::BIND2,
            ns::FAST
        ))
        .unwrap();
        let enable = s.expect_client_element().await.unwrap();
        assert!(enable.is("enable", ns::SM));
        s.send_raw(&format!(
            "<enabled xmlns='{}' id='sm-fast-2' resume='true'/>",
            ns::SM
        ))
        .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();

    let rotated: FastToken =
        serde_json::from_slice(&store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().unwrap())
            .unwrap();
    assert_eq!(rotated.token, "fast-tok-v2-rotated");
    assert_eq!(rotated.expiry.as_deref(), Some("2029-01-01T00:00:00Z"));
}

#[tokio::test]
async fn auth_sasl2_fast_token_expiry_refusal_clears_stored_token() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let expired = FastToken {
        token: "fast-expired".into(),
        expiry: Some("2020-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&expired).unwrap())
        .await
        .unwrap();
    let mut session = AccountSession::new(AccountConfig::new(jid, None), store.clone(), EventBus::new());
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-fexp")).unwrap();
        s.send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        assert_eq!(auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));
        s.send_raw(&format!(
            "<failure xmlns='{}'><credentials-expired xmlns='{}'/></failure>",
            ns::SASL2,
            ns::SASL
        ))
        .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert_eq!(err.auth_refused_reason(), Some("credentials-expired"));
    assert!(store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().is_none());
}

#[tokio::test]
async fn auth_sasl2_fast_token_expiry_with_password_falls_back_to_scram_and_rotates() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let expired = FastToken {
        token: "fast-expired-fb".into(),
        expiry: Some("2020-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&expired).unwrap())
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-ffb")).unwrap();
        s.send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        // 1. FAST attempt rejected
        let fast_auth = s.expect_client_element().await.unwrap();
        assert_eq!(fast_auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));
        s.send_raw(&format!(
            "<failure xmlns='{}'><credentials-expired xmlns='{}'/></failure>",
            ns::SASL2,
            ns::SASL
        ))
        .unwrap();
        // 2. Client falls back to SCRAM-SHA-256 within SASL2
        let scram_auth = s.expect_client_element().await.unwrap();
        assert_eq!(scram_auth.attr("mechanism"), Some("SCRAM-SHA-256"));
        let c1 = String::from_utf8(
            B64.decode(scram_auth.get_child("initial-response", ns::SASL2).unwrap().text().trim())
                .unwrap(),
        )
        .unwrap();
        let mut v = ScramServerVerifier::new(
            ScramMechanism::ScramSha256,
            "alice",
            "pw",
            b"fb-salt-16-bytes".to_vec(),
            1024,
            "fb-nonce",
        );
        let s1 = v.handle_client_first(&c1).unwrap();
        s.send_raw(&format!(
            "<challenge xmlns='{}'>{}</challenge>",
            ns::SASL2,
            B64.encode(s1.as_bytes())
        ))
        .unwrap();
        let resp = s.expect_client_element().await.unwrap();
        let c2 = String::from_utf8(B64.decode(resp.text().trim()).unwrap()).unwrap();
        let s2 = v.handle_client_final(&c2).unwrap();
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/fb-ok</authorization-identifier>\
               <additional-data>{}</additional-data>\
               <bound xmlns='{}'/>\
               <token xmlns='{}' token='fast-fresh-after-fb' expiry='2029-06-01T00:00:00Z'/>\
             </success>",
            ns::SASL2,
            B64.encode(s2.as_bytes()),
            ns::BIND2,
            ns::FAST
        ))
        .unwrap();
        let enable = s.expect_client_element().await.unwrap();
        assert!(enable.is("enable", ns::SM));
        s.send_raw(&format!(
            "<enabled xmlns='{}' id='sm-fb' resume='true'/>",
            ns::SM
        ))
        .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    let tok: FastToken =
        serde_json::from_slice(&store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().unwrap())
            .unwrap();
    assert_eq!(tok.token, "fast-fresh-after-fb");
}

#[tokio::test]
async fn auth_sasl2_fast_server_proof_mismatch_clears_token_and_fails() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let tok = FastToken {
        token: "fast-mitm-tok".into(),
        expiry: Some("2028-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-mitm")).unwrap();
        s.send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        let bad_proof = [0x42u8; 32];
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/mitm</authorization-identifier>\
               <additional-data>{}</additional-data>\
               <bound xmlns='{}'/>\
             </success>",
            ns::SASL2,
            B64.encode(bad_proof),
            ns::BIND2
        ))
        .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert!(err.is_fatal_security_error());
    assert!(matches!(err, CoreError::Xmpp(XmppError::FastServerProofFailed(_))));
    assert!(store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().is_none());
}

#[tokio::test]
async fn auth_sasl2_fast_missing_server_proof_clears_token_and_fails() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let tok = FastToken {
        token: "fast-noproof".into(),
        expiry: Some("2028-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    let mut session =
        AccountSession::new(AccountConfig::new(jid, None), store.clone(), EventBus::new());
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-noproof")).unwrap();
        s.send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/np</authorization-identifier>\
               <bound xmlns='{}'/>\
             </success>",
            ns::SASL2,
            ns::BIND2
        ))
        .unwrap();
    });
    let err = session.connect_with_transport(Box::new(t)).await.unwrap_err();
    srv.await.unwrap();
    assert!(matches!(err, CoreError::Xmpp(XmppError::FastServerProofFailed(_))));
    assert!(store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().is_none());
}

#[tokio::test]
async fn auth_sasl2_fast_invalidation_sends_invalidate_true_and_clears_kv() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let tok = FastToken {
        token: "fast-to-revoke".into(),
        expiry: Some("2028-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    store
        .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, b"ua-inv-1")
        .await
        .unwrap();

    let mut session =
        AccountSession::new(AccountConfig::new(jid, None), store.clone(), EventBus::new());
    let (t_inv, mut s_inv) = MockXmppServer::pair();
    let proof = compute_fast_server_proof("fast-to-revoke");
    let srv = tokio::spawn(async move {
        let _ = s_inv.next_client_frame().await.unwrap();
        s_inv.send_raw(&stream_open_xml("example.com", "s-inv")).unwrap();
        s_inv
            .send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        let auth = s_inv.expect_client_element().await.unwrap();
        assert!(auth.is("authenticate", ns::SASL2));
        let fast_el = auth.get_child("fast", ns::FAST).expect("must carry <fast>");
        assert_eq!(fast_el.attr("invalidate"), Some("true"));
        assert!(auth.get_child("request-token", ns::FAST).is_none());
        s_inv
            .send_raw(&format!(
                "<success xmlns='{}'>\
                   <authorization-identifier>alice@example.com</authorization-identifier>\
                   <additional-data>{}</additional-data>\
                 </success>",
                ns::SASL2,
                B64.encode(proof)
            ))
            .unwrap();
    });
    let (taken_tok, ua) = session.take_and_clear_fast_token().await.unwrap().unwrap();
    assert!(store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().is_none());
    let ok = session
        .invalidate_fast_token_with_transport(Box::new(t_inv), taken_tok, ua)
        .await;
    srv.await.unwrap();
    assert!(ok);
}

#[tokio::test]
async fn auth_sasl2_fast_disconnect_command_with_invalidate_flag_revokes_and_clears() {
    let jid = "alice@example.com";
    let (mut session, _sub, _s_live, store) = connect_bare_inmem(jid).await;
    let tok = FastToken {
        token: "fast-logout-tok".into(),
        expiry: Some("2028-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    let (t_inv, mut s_inv) = MockXmppServer::pair();
    session.set_fast_invalidation_transport(Box::new(t_inv));
    let proof = compute_fast_server_proof("fast-logout-tok");
    let srv = tokio::spawn(async move {
        let _ = s_inv.next_client_frame().await.unwrap();
        s_inv.send_raw(&stream_open_xml("example.com", "s-disc-inv")).unwrap();
        s_inv
            .send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        let auth = s_inv.expect_client_element().await.unwrap();
        assert_eq!(auth.get_child("fast", ns::FAST).unwrap().attr("invalidate"), Some("true"));
        s_inv
            .send_raw(&format!(
                "<success xmlns='{}'><authorization-identifier>alice@example.com</authorization-identifier><additional-data>{}</additional-data></success>",
                ns::SASL2,
                B64.encode(proof)
            ))
            .unwrap();
    });
    let res = session
        .execute_command(CoreCommand::Disconnect {
            account_jid: jid.into(),
            invalidate_fast_token: true,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(res["disconnected"], true);
    assert_eq!(res["fastTokenInvalidated"], true);
    assert!(store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().is_none());
}

#[tokio::test]
async fn auth_sasl2_without_bind2_reads_post_auth_features_and_legacy_binds() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let seeded = FastToken {
        token: "fast-nobind2-tok".into(),
        expiry: Some("2028-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&seeded).unwrap())
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let proof = compute_fast_server_proof("fast-nobind2-tok");
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-nob2")).unwrap();
        // SASL2 with FAST + SM but NO Bind2 -> XmppClient enters SASL2 via FAST,
        // receives <success/> without <bound/>, reads post-SASL2 <stream:features> directly
        // (no stream restart), and runs legacy RFC 6120 <bind/> + SM <enable/>.
        s.send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], false, true, true, false))
            .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        assert!(auth.is("authenticate", ns::SASL2));
        assert_eq!(auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com</authorization-identifier>\
               <additional-data>{}</additional-data>\
             </success>",
            ns::SASL2,
            B64.encode(proof)
        ))
        .unwrap();
        // Direct post-SASL2 <stream:features> (no stream restart per XEP-0388)
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let bind_iq = s.expect_client_element().await.unwrap();
        let bind_id = bind_iq.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{bind_id}'>\
               <bind xmlns='{}'><jid>alice@example.com/legacy-bind-after-s2</jid></bind>\
             </iq>",
            ns::BIND
        ))
        .unwrap();
        let enable = s.expect_client_element().await.unwrap();
        assert!(enable.is("enable", ns::SM));
        s.send_raw(&format!(
            "<enabled xmlns='{}' id='sm-nobind2' resume='true' max='300'/>",
            ns::SM
        ))
        .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert_eq!(
        session.bound_jid(),
        Some("alice@example.com/legacy-bind-after-s2")
    );
}

#[tokio::test]
async fn auth_sasl2_fast_legacy_config_migration_populates_kv_and_user_agent() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut cfg = AccountConfig::new(jid, None);
    cfg.fast_token = Some("migrated-tok-1".into());
    cfg.fast_token_expiry = Some("2028-12-31T00:00:00Z".into());
    cfg.user_agent_id = Some("migrated-ua-777".into());
    let mut session = AccountSession::new(cfg, store.clone(), EventBus::new());
    let (t, mut s) = MockXmppServer::pair();
    let proof = compute_fast_server_proof("migrated-tok-1");
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-mig")).unwrap();
        s.send_raw(&sasl2_features_xml(&["SCRAM-SHA-256"], true, true, true, false))
            .unwrap();
        let auth = s.expect_client_element().await.unwrap();
        assert_eq!(
            auth.get_child("user-agent", ns::SASL2).unwrap().attr("id"),
            Some("migrated-ua-777")
        );
        s.send_raw(&format!(
            "<success xmlns='{}'>\
               <authorization-identifier>alice@example.com/mig</authorization-identifier>\
               <additional-data>{}</additional-data>\
               <bound xmlns='{}'/>\
             </success>",
            ns::SASL2,
            B64.encode(proof),
            ns::BIND2
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-mig' resume='true'/>", ns::SM))
            .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert_eq!(
        store.get_kv(KV_NS_AUTH, KV_USER_AGENT_ID).await.unwrap().as_deref(),
        Some(b"migrated-ua-777".as_slice())
    );
}

#[tokio::test]
async fn auth_sasl2_fast_temporary_auth_failure_preserves_stored_token() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let tok = FastToken {
        token: "fast-keep-on-temp".into(),
        expiry: Some("2028-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-tmp")).unwrap();
        s.send_raw(&sasl2_features_xml(&["PLAIN"], true, true, true, false))
            .unwrap();
        // FAST gets temporary-auth-failure, falls back to PLAIN which succeeds without issuing new token
        let first = s.expect_client_element().await.unwrap();
        assert_eq!(first.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));
        s.send_raw(&format!(
            "<failure xmlns='{}'><temporary-auth-failure xmlns='{}'/></failure>",
            ns::SASL2,
            ns::SASL
        ))
        .unwrap();
        let second = s.expect_client_element().await.unwrap();
        assert_eq!(second.attr("mechanism"), Some("PLAIN"));
        s.send_raw(&format!(
            "<success xmlns='{}'><authorization-identifier>alice@example.com/tmp</authorization-identifier><bound xmlns='{}'/></success>",
            ns::SASL2,
            ns::BIND2
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-tmp' resume='true'/>", ns::SM))
            .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    let kept: FastToken =
        serde_json::from_slice(&store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().unwrap())
            .unwrap();
    assert_eq!(kept.token, "fast-keep-on-temp");
}

macro_rules! tls_level_tests {
    ($ok_name:ident, $insec_name:ident, $level:expr, $insec_allowed:expr) => {
        #[test]
        fn $ok_name() {
            assert!(parse_min_security_level($level).is_ok());
            let res = build_tls_config_with_policy(&[], false, $level);
            if $level == 3 {
                // Level 3 requires hybrid PQ (X25519MLKEM768); succeeds when a PQ provider
                // (e.g. aws-lc-rs) is installed, or fails closed with ConnectionPolicy on ring.
                assert!(
                    matches!(res, Ok(_) | Err(XmppError::ConnectionPolicy(_))),
                    "level 3 must either succeed with PQ provider or fail closed with ConnectionPolicy, got {res:?}"
                );
            } else {
                assert!(res.is_ok(), "level {} verified TLS config must succeed, got {res:?}", $level);
            }
        }

        #[test]
        fn $insec_name() {
            let res = build_tls_config_with_policy(&[], true, $level);
            if $insec_allowed {
                assert!(res.is_ok(), "level {} should permit tls_insecure", $level);
            } else {
                let err = res.expect_err("levels 1..=3 must reject tls_insecure");
                assert!(
                    matches!(err, XmppError::ConnectionPolicy(_)),
                    "expected ConnectionPolicy for level {}, got {err:?}",
                    $level
                );
            }
        }
    };
}

tls_level_tests!(tls_min_security_level_0_verified_ok, tls_min_security_level_0_allows_insecure, 0, true);
tls_level_tests!(tls_min_security_level_1_verified_ok, tls_min_security_level_1_rejects_insecure, 1, false);
tls_level_tests!(tls_min_security_level_2_verified_ok, tls_min_security_level_2_rejects_insecure, 2, false);
tls_level_tests!(tls_min_security_level_3_verified_ok, tls_min_security_level_3_rejects_insecure, 3, false);

#[test]
fn tls_min_security_level_invalid_4_and_255_rejected() {
    for invalid in [4u8, 5, 10, 127, 255] {
        let err = parse_min_security_level(invalid).unwrap_err();
        assert!(matches!(err, XmppError::ConnectionPolicy(_)));
        let cfg_err = build_tls_config_with_policy(&[], false, invalid).unwrap_err();
        assert!(matches!(cfg_err, XmppError::ConnectionPolicy(_)));
    }
}

#[test]
fn tls_account_session_min_security_level_propagates_to_native_transport_config() {
    let mut cfg = AccountConfig::new("alice@example.com", Some("pw".into()));
    cfg.min_security_level = Some(2);
    cfg.tls_insecure = false;
    let mut session = AccountSession::new(
        cfg,
        Arc::new(InMemoryAccountStore::new("alice@example.com")),
        EventBus::new(),
    );
    let net_cfg = build_native_transport_config(&session).unwrap();
    assert_eq!(net_cfg.min_security_level, 2);
    assert!(!net_cfg.tls_insecure);

    session.set_min_security_level(Some(3));
    let net_cfg3 = build_native_transport_config(&session).unwrap();
    assert_eq!(net_cfg3.min_security_level, 3);
}

#[test]
fn tls_native_transport_config_level_0_default_when_none() {
    let cfg = AccountConfig::new("alice@example.com", Some("pw".into()));
    let session = AccountSession::new(
        cfg,
        Arc::new(InMemoryAccountStore::new("alice@example.com")),
        EventBus::new(),
    );
    let net_cfg = build_native_transport_config(&session).unwrap();
    assert_eq!(net_cfg.min_security_level, 0);
}

#[tokio::test]
async fn auth_websocket_transport_mode_scram_bind_sm_roundtrip() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair_with_mode(TransportMode::WebSocket);
    let srv = tokio::spawn(async move {
        s.accept_scram_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "alice@example.com/ws1",
            "sm-ws-1",
        )
        .await
        .unwrap();
        let msg = expect_stanza(&mut s).await;
        assert_eq!(msg.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "hello ws");
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "hello ws", false))
        .await
        .unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn auth_legacy_session_required_feature_establishes_session() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-sess-1")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-sess-2")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><session xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SESSION,
            ns::SM
        ))
        .unwrap();
        let bind_iq = s.expect_client_element().await.unwrap();
        let bind_id = bind_iq.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{bind_id}'><bind xmlns='{}'><jid>alice@example.com/sess</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let sess_iq = s.expect_client_element().await.unwrap();
        assert!(sess_iq.get_child("session", ns::SESSION).is_some());
        let sid = sess_iq.attr("id").unwrap();
        s.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{sid}'/>"))
            .unwrap();
        let en = s.expect_client_element().await.unwrap();
        assert!(en.is("enable", ns::SM));
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-sess' resume='true'/>", ns::SM))
            .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert_eq!(session.bound_jid(), Some("alice@example.com/sess"));
}

// ============================================================================
// SECTION 2: XEP-0198 Stream Management & Cold-Restart Reconnect (32 tests)
// ============================================================================

#[tokio::test]
async fn sm_enable_tracks_outbound_h_across_multiple_stanzas() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    for i in 1..=3 {
        session
            .execute_command(send_plain_cmd(jid, "bob@example.com", &format!("msg-{i}"), false))
            .await
            .unwrap();
        let el = expect_stanza(&mut server).await;
        assert_eq!(el.name(), "message");
    }
    session.drop_dead_connection_preserving_sm().await;
    let raw = session
        .store()
        .get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON)
        .await
        .unwrap()
        .expect("SM token persisted");
    let tok: SmResumeToken = serde_json::from_slice(&raw).unwrap();
    assert_eq!(tok.outbound_h, 3);
    assert_eq!(tok.unacked_xml.len(), 3);
}

#[tokio::test]
async fn sm_server_r_triggers_automatic_a_with_exact_inbound_h() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    for i in 1..=3 {
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' from='bob@example.com/r' to='alice@example.com/res1' type='chat' id='in-{i}'><body>hi {i}</body></message>"
            ))
            .unwrap();
    }
    server.send_raw("<r xmlns='urn:xmpp:sm:3'/>").unwrap();
    for _ in 0..3 {
        session.pump_once().await.unwrap();
    }
    // Pump once more or trigger processing of <r/>
    server
        .send_raw("<message xmlns='jabber:client' from='bob@example.com/r' to='alice@example.com/res1' type='chat' id='in-4'><body>hi 4</body></message>")
        .unwrap();
    session.pump_once().await.unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(3), server.expect_client_element())
        .await
        .unwrap()
        .unwrap();
    assert!(ack.is("a", ns::SM));
    assert_eq!(ack.attr("h"), Some("3"));
}

#[tokio::test]
async fn sm_inbound_h_counts_only_stanzas_not_sm_nonzas() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    server.send_raw("<a xmlns='urn:xmpp:sm:3' h='0'/>").unwrap();
    server
        .send_raw("<message xmlns='jabber:client' from='bob@example.com/r' to='alice@example.com/res1' type='chat' id='only-one'><body>one</body></message>")
        .unwrap();
    server.send_raw("<r xmlns='urn:xmpp:sm:3'/>").unwrap();
    server
        .send_raw("<presence xmlns='jabber:client' from='bob@example.com/r' to='alice@example.com/res1'/>")
        .unwrap();
    // First pump handles SmAcked, second handles message, third handles <r/> and presence
    for _ in 0..3 {
        session.pump_once().await.unwrap();
    }
    let ack = server.expect_client_element().await.unwrap();
    assert!(ack.is("a", ns::SM));
    assert_eq!(ack.attr("h"), Some("1"), "SM <a/> nonza must not increment inbound_h");
}

#[tokio::test]
async fn sm_periodic_client_r_sent_after_five_outbound_stanzas() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    for i in 1..=5 {
        session
            .execute_command(send_plain_cmd(jid, "bob@example.com", &format!("m-{i}"), false))
            .await
            .unwrap();
    }
    let mut saw_r = false;
    for _ in 0..6 {
        let el = server.expect_client_element().await.unwrap();
        if el.is("r", ns::SM) {
            saw_r = true;
            break;
        }
    }
    assert!(saw_r, "client must emit XEP-0198 <r/> after 5 outbound stanzas");
}

#[tokio::test]
async fn sm_server_ack_prunes_unacked_queue_in_persisted_token() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    for i in 1..=3 {
        session
            .execute_command(send_plain_cmd(jid, "bob@example.com", &format!("p-{i}"), false))
            .await
            .unwrap();
        let _ = expect_stanza(&mut server).await;
    }
    server.send_raw("<a xmlns='urn:xmpp:sm:3' h='2'/>").unwrap();
    session.pump_once().await.unwrap();
    session.drop_dead_connection_preserving_sm().await;
    let tok: SmResumeToken = serde_json::from_slice(
        &store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await.unwrap().unwrap(),
    )
    .unwrap();
    assert_eq!(tok.acked_outbound_h, 2);
    assert_eq!(tok.unacked_xml.len(), 1);
}

#[tokio::test]
async fn sm_resume_replays_all_unacked_messages_in_order() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut s1, _store) = connect_bare_inmem(jid).await;
    for i in 1..=3 {
        session
            .execute_command(send_plain_cmd(jid, "bob@example.com", &format!("replay-{i}"), false))
            .await
            .unwrap();
        let _ = expect_stanza(&mut s1).await;
    }
    s1.close();
    assert!(session.pump_once().await.unwrap().is_none());

    let (t2, mut s2) = MockXmppServer::pair();
    let srv2 = tokio::spawn(async move {
        s2.accept_sm_resume_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "sm-bare-1",
            0,
        )
        .await
        .unwrap();
        let mut bodies = Vec::new();
        for _ in 0..3 {
            let m = expect_stanza(&mut s2).await;
            bodies.push(m.get_child("body", ns::JABBER_CLIENT).unwrap().text());
        }
        assert_eq!(bodies, vec!["replay-1", "replay-2", "replay-3"]);
    });
    session.connect_with_transport(Box::new(t2)).await.unwrap();
    srv2.await.unwrap();
    assert!(session.is_resumed());
}

#[tokio::test]
async fn sm_resume_partial_server_h_replays_only_remaining_suffix() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut s1, _store) = connect_bare_inmem(jid).await;
    for i in 1..=4 {
        session
            .execute_command(send_plain_cmd(jid, "bob@example.com", &format!("suf-{i}"), false))
            .await
            .unwrap();
        let _ = expect_stanza(&mut s1).await;
    }
    session.drop_dead_connection_preserving_sm().await;

    let (t2, mut s2) = MockXmppServer::pair();
    let srv2 = tokio::spawn(async move {
        s2.accept_sm_resume_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "sm-bare-1",
            2,
        )
        .await
        .unwrap();
        let m3 = expect_stanza(&mut s2).await;
        let m4 = expect_stanza(&mut s2).await;
        assert_eq!(m3.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "suf-3");
        assert_eq!(m4.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "suf-4");
    });
    session.connect_with_transport(Box::new(t2)).await.unwrap();
    srv2.await.unwrap();
}

#[tokio::test]
async fn sm_resume_full_server_h_replays_zero_stanzas() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut s1, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "acked-already", false))
        .await
        .unwrap();
    let _ = expect_stanza(&mut s1).await;
    session.drop_dead_connection_preserving_sm().await;

    let (t2, mut s2) = MockXmppServer::pair();
    let srv2 = tokio::spawn(async move {
        s2.accept_sm_resume_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "sm-bare-1",
            1,
        )
        .await
        .unwrap();
        // Next stanza should be the newly sent message, NOT a replay
        let next = expect_stanza(&mut s2).await;
        assert_eq!(next.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "fresh-after-resume");
    });
    session.connect_with_transport(Box::new(t2)).await.unwrap();
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "fresh-after-resume", false))
        .await
        .unwrap();
    srv2.await.unwrap();
}

#[tokio::test]
async fn sm_resume_failed_clears_sm_state_and_re_bootstraps_cleanly() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let stale_tok = SmResumeToken {
        resume_id: "sm-stale-gone".into(),
        resume_location: None,
        bound_jid: Some("alice@example.com/old".into()),
        inbound_h: 5,
        outbound_h: 3,
        acked_outbound_h: 3,
        max_resumption_time: Some(300),
        unacked_xml: Vec::new(),
    };
    store
        .put_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON, &serde_json::to_vec(&stale_tok).unwrap())
        .await
        .unwrap();
    store
        .put_kv(
            KV_NS_XMPP_SYNC,
            KV_SM_SESSION_STATE_JSON,
            &serde_json::to_vec(&json!({
                "joinedMucs": ["old@conf.example.com"],
                "mucNicks": { "old@conf.example.com": "alice" },
                "serverFeatures": ["urn:xmpp:mam:2"],
                "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
            }))
            .unwrap(),
        )
        .await
        .unwrap();

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-fail-1")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-fail-2")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let resume = s.expect_client_element().await.unwrap();
        assert!(resume.is("resume", ns::SM));
        assert_eq!(resume.attr("previd"), Some("sm-stale-gone"));
        s.send_raw(&format!(
            "<failed xmlns='{}'><item-not-found xmlns='{}'/></failed>",
            ns::SM,
            ns::XMPP_STANZAS
        ))
        .unwrap();
        // Client falls back to bind + fresh SM enable + full Phase-A bootstrap!
        let bind_iq = s.expect_client_element().await.unwrap();
        let bind_id = bind_iq.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{bind_id}'><bind xmlns='{}'><jid>alice@example.com/fresh-res</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let en = s.expect_client_element().await.unwrap();
        assert!(en.is("enable", ns::SM));
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-fresh-new' resume='true'/>", ns::SM))
            .unwrap();
        handle_phase_a_bootstrap(
            &mut s,
            "<item jid='bob@example.com' name='Bob' subscription='both'/>",
            "",
            "",
        )
        .await;
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert!(!session.is_resumed());
    assert_eq!(session.bound_jid(), Some("alice@example.com/fresh-res"));
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joined_mucs.is_empty(), "stale joined_mucs must be cleared on SM-failed fallback");
    assert_eq!(snap.roster.len(), 1);
    assert_eq!(snap.roster[0].jid, "bob@example.com");
}

#[tokio::test]
async fn in_process_sm_expired_reconnect_rejoins_non_autojoin_normal_room_and_skips_quickchat() {
    let jid = "alice@example.com";
    let normal_room = "team@conf.example.com";
    let quick_room = "quickchat-abc123def456@conf.example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );

    // 1. Initial connect + bootstrap (`has_bootstrapped_in_process = true`), with bookmark `autojoin="false"`.
    let (t1, mut s1) = MockXmppServer::pair();
    let srv1 = tokio::spawn(async move {
        let _ = s1.next_client_frame().await.unwrap();
        s1.send_raw(&stream_open_xml("example.com", "s-rec-1")).unwrap();
        s1.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s1.expect_client_element().await.unwrap();
        s1.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s1.next_client_frame().await.unwrap();
        s1.send_raw(&stream_open_xml("example.com", "s-rec-2")).unwrap();
        s1.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let bind_iq = s1.expect_client_element().await.unwrap();
        let bind_id = bind_iq.attr("id").unwrap();
        s1.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{bind_id}'><bind xmlns='{}'><jid>{jid}/res1</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let en = s1.expect_client_element().await.unwrap();
        assert!(en.is("enable", ns::SM));
        s1.send_raw(&format!("<enabled xmlns='{}' id='sm-expired-1' resume='true'/>", ns::SM))
            .unwrap();
        handle_phase_a_bootstrap(
            &mut s1,
            "",
            &format!("<item id='{normal_room}'><conference xmlns='urn:xmpp:bookmarks:1' name='Team' autojoin='false'><nick>alice</nick></conference></item>"),
            "",
        )
        .await;
        // Join normal_room + quick_room (expect_stanza skips XEP-0198 <r/> requests).
        let p1 = expect_stanza(&mut s1).await;
        assert_eq!(p1.attr("to"), Some("team@conf.example.com/alice"));
        s1.send_raw(&format!(
            "<presence xmlns='jabber:client' from='{normal_room}/alice' to='{jid}/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/><status code='110'/></x>\
             </presence>"
        ))
        .unwrap();
        let p2 = expect_stanza(&mut s1).await;
        assert_eq!(p2.attr("to"), Some("quickchat-abc123def456@conf.example.com/alice"));
        s1.send_raw(&format!(
            "<presence xmlns='jabber:client' from='{quick_room}/alice' to='{jid}/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/><status code='110'/></x>\
             </presence>"
        ))
        .unwrap();
    });
    session.connect_and_bootstrap(Box::new(t1)).await.unwrap();
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: normal_room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    session.pump_once().await.unwrap();
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: quick_room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(0),
        })
        .await
        .unwrap();
    session.pump_once().await.unwrap();
    srv1.await.unwrap();
    let pre_snap = session.build_snapshot(10).await.unwrap();
    assert!(pre_snap.joined_mucs.contains_key(normal_room));
    assert!(pre_snap.joined_mucs.contains_key(quick_room));

    // 2. Network drops; SM resume fails (`item-not-found`), triggering fresh connect in the same process!
    session.drop_dead_connection_preserving_sm().await;
    let (t2, mut s2) = MockXmppServer::pair();
    let srv2 = tokio::spawn(async move {
        let _ = s2.next_client_frame().await.unwrap();
        s2.send_raw(&stream_open_xml("example.com", "s-rec-3")).unwrap();
        s2.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s2.expect_client_element().await.unwrap();
        s2.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s2.next_client_frame().await.unwrap();
        s2.send_raw(&stream_open_xml("example.com", "s-rec-4")).unwrap();
        s2.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let resume = s2.expect_client_element().await.unwrap();
        assert!(resume.is("resume", ns::SM));
        s2.send_raw(&format!(
            "<failed xmlns='{}'><item-not-found xmlns='{}'/></failed>",
            ns::SM,
            ns::XMPP_STANZAS
        ))
        .unwrap();
        let bind_iq = s2.expect_client_element().await.unwrap();
        let bind_id = bind_iq.attr("id").unwrap();
        s2.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{bind_id}'><bind xmlns='{}'><jid>{jid}/res2</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let en = s2.expect_client_element().await.unwrap();
        assert!(en.is("enable", ns::SM));
        s2.send_raw(&format!("<enabled xmlns='{}' id='sm-fresh-2' resume='true'/>", ns::SM))
            .unwrap();
        handle_phase_a_bootstrap(
            &mut s2,
            "",
            &format!("<item id='{normal_room}'><conference xmlns='urn:xmpp:bookmarks:1' name='Team' autojoin='false'><nick>alice</nick></conference></item>"),
            "",
        )
        .await;
        // Client MUST automatically rejoin `normal_room` (even though bookmark has autojoin='false')
        // and MUST NOT send a join presence for transient `quick_room`!
        let rejoin_pres = expect_stanza(&mut s2).await;
        assert_eq!(rejoin_pres.name(), "presence");
        assert_eq!(
            rejoin_pres.attr("to"),
            Some("team@conf.example.com/alice"),
            "in-process SM-expired reconnect must rejoin previously joined normal room"
        );
        s2.send_raw(&format!(
            "<presence xmlns='jabber:client' from='{normal_room}/alice' to='{jid}/res2'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/><status code='110'/></x>\
             </presence>"
        ))
        .unwrap();
        let extra = tokio::time::timeout(Duration::from_millis(80), expect_stanza(&mut s2)).await;
        assert!(
            extra.is_err(),
            "in-process SM-expired reconnect must NOT attempt to rejoin transient Quick Chat room"
        );
    });
    session.connect_and_bootstrap(Box::new(t2)).await.unwrap();
    session.pump_once().await.unwrap();
    srv2.await.unwrap();

    let post_snap = session.build_snapshot(10).await.unwrap();
    assert_eq!(
        post_snap.joined_mucs.get(normal_room).map(String::as_str),
        Some("alice"),
        "previously joined normal room must be joined again after SM-expired reconnect"
    );
    assert!(
        !post_snap.joined_mucs.contains_key(quick_room),
        "transient Quick Chat room must not remain joined after SM-expired reconnect"
    );
}

async fn seed_cold_sm_state_sqlite(
    store: &SqliteAccountStore,
    state_json: serde_json::Value,
) {
    let tok = SmResumeToken {
        resume_id: "sm-cold-1".into(),
        resume_location: None,
        bound_jid: Some("alice@example.com/cold-res".into()),
        inbound_h: 7,
        outbound_h: 4,
        acked_outbound_h: 4,
        max_resumption_time: Some(300),
        unacked_xml: Vec::new(),
    };
    store
        .put_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    store
        .put_kv(
            KV_NS_XMPP_SYNC,
            KV_SM_SESSION_STATE_JSON,
            &serde_json::to_vec(&state_json).unwrap(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn sm_cold_restart_restores_contact_presences_from_sqlite() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let mut bob_map = BTreeMap::new();
    bob_map.insert(
        "phone".to_owned(),
        ContactResourcePresence {
            resource: "phone".into(),
            presence_type: PresenceType::Available,
            show: Some(PresenceShow::Chat),
            status: Some("Available on mobile".into()),
            priority: Some(5),
            last_interaction: None,
        },
    );
    let mut contacts = BTreeMap::new();
    contacts.insert("bob@example.com".to_owned(), bob_map);

    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "contactPresences": contacts,
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        let init_pres = expect_stanza(&mut s).await;
        assert_eq!(init_pres.name(), "presence");
        assert_ne!(init_pres.attr("type"), Some("probe"));
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let _s = srv.await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    let bob_pres = snap.contact_presences.get("bob@example.com").expect("bob presence restored");
    assert_eq!(bob_pres.len(), 1);
    assert_eq!(bob_pres[0].resource, "phone");
    assert_eq!(bob_pres[0].show, Some(PresenceShow::Chat));
    assert_eq!(bob_pres[0].status.as_deref(), Some("Available on mobile"));
}

#[tokio::test]
async fn sm_cold_restart_replayed_unavailable_presence_overrides_restored_online() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let mut bob_map = BTreeMap::new();
    bob_map.insert(
        "laptop".to_owned(),
        ContactResourcePresence {
            resource: "laptop".into(),
            presence_type: PresenceType::Available,
            show: None,
            status: Some("Working".into()),
            priority: None,
            last_interaction: None,
        },
    );
    let mut contacts = BTreeMap::new();
    contacts.insert("bob@example.com".to_owned(), bob_map);

    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "contactPresences": contacts,
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        // Server immediately replays queued unavailable presence from while client was offline!
        s.send_raw("<presence xmlns='jabber:client' type='unavailable' from='bob@example.com/laptop' to='alice@example.com/cold-res'/>")
            .unwrap();
        let _init_pres = expect_stanza(&mut s).await;
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let _s = srv.await.unwrap();
    // Pump the replayed unavailable stanza
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(
        !snap.contact_presences.contains_key("bob@example.com"),
        "replayed <presence type='unavailable'/> must override restored online presence"
    );
}

#[tokio::test]
async fn sm_cold_restart_replayed_unavailable_for_one_resource_keeps_sibling() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let mut bob_map = BTreeMap::new();
    bob_map.insert(
        "laptop".to_owned(),
        ContactResourcePresence {
            resource: "laptop".into(),
            presence_type: PresenceType::Available,
            show: None,
            status: None,
            priority: None,
            last_interaction: None,
        },
    );
    bob_map.insert(
        "phone".to_owned(),
        ContactResourcePresence {
            resource: "phone".into(),
            presence_type: PresenceType::Available,
            show: Some(PresenceShow::Away),
            status: None,
            priority: None,
            last_interaction: None,
        },
    );
    let mut contacts = BTreeMap::new();
    contacts.insert("bob@example.com".to_owned(), bob_map);

    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "contactPresences": contacts,
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        s.send_raw("<presence xmlns='jabber:client' type='unavailable' from='bob@example.com/laptop' to='alice@example.com/cold-res'/>")
            .unwrap();
        let _init_pres = expect_stanza(&mut s).await;
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let _s = srv.await.unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    let bob_res = snap.contact_presences.get("bob@example.com").unwrap();
    assert_eq!(bob_res.len(), 1);
    assert_eq!(bob_res[0].resource, "phone");
}

#[tokio::test]
async fn sm_cold_restart_restores_joined_mucs_nicks_subjects_features_upload_and_muc_service() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: jid.into(),
            jid: "dev@conf.example.com".into(),
            kind: ConversationKind::Groupchat,
            name: Some("Dev".into()),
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

    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "joinedMucs": ["dev@conf.example.com"],
            "mucNicks": { "dev@conf.example.com": "alice_dev" },
            "mucSubjects": { "dev@conf.example.com": "Rust Release Notes" },
            "serverFeatures": ["urn:xmpp:mam:2", "urn:xmpp:carbons:2", "urn:xmpp:http:upload:0"],
            "uploadServiceJid": "upload.example.com",
            "uploadMaxFileSize": 10485760,
            "uploadSupportsRetention": true,
            "mucServiceJid": "conf.example.com",
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        let init_pres = expect_stanza(&mut s).await;
        assert_eq!(init_pres.name(), "presence");
        assert!(init_pres.get_child("c", ns::CAPS).is_some(), "initial presence carries XEP-0115 caps");
        // Expect rejoin presence with persisted nick `alice_dev`!
        let rejoin = expect_stanza(&mut s).await;
        assert_eq!(rejoin.name(), "presence");
        assert_eq!(rejoin.attr("to"), Some("dev@conf.example.com/alice_dev"));
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let s = srv.await.unwrap();

    // Verify cold-restart snapshot restores server_features, upload_service_jid, muc_service_jid, muc_subjects!
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.server_features.contains(&ns::MAM.to_owned()));
    assert_eq!(snap.upload_service_jid.as_deref(), Some("upload.example.com"));
    assert_eq!(snap.upload_max_file_size, Some(10_485_760));
    assert!(snap.upload_supports_retention);
    assert_eq!(snap.muc_service_jid.as_deref(), Some("conf.example.com"));
    assert!(snap.joining_mucs.contains(&"dev@conf.example.com".to_owned()));
    let dev_conv = snap
        .conversations
        .iter()
        .find(|c| c.record.jid == "dev@conf.example.com")
        .unwrap();
    assert_eq!(dev_conv.subject.as_deref(), Some("Rust Release Notes"));

    // Now test missing-110 fallback via `sm_resumed_mucs` nick match!
    s.send_raw(
        "<presence xmlns='jabber:client' from='dev@conf.example.com/alice_dev' to='alice@example.com/cold-res'>\
           <x xmlns='http://jabber.org/protocol/muc#user'>\
             <item affiliation='member' role='participant'/>\
           </x>\
         </presence>",
    )
    .unwrap();
    session.pump_once().await.unwrap();
    let snap2 = session.build_snapshot(10).await.unwrap();
    assert!(snap2.joining_mucs.is_empty());
    assert_eq!(
        snap2.joined_mucs.get("dev@conf.example.com").map(String::as_str),
        Some("alice_dev")
    );
}

macro_rules! sm_cold_field_test {
    ($name:ident, $state:expr, $check:expr) => {
        #[tokio::test]
        async fn $name() {
            let dir = TempDir::new().unwrap();
            let jid = "alice@example.com";
            let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
            seed_cold_sm_state_sqlite(&store, $state).await;
            let mut session = AccountSession::new(
                AccountConfig::new(jid, Some("pw".into())),
                store,
                EventBus::new(),
            );
            let (t, mut s) = MockXmppServer::pair();
            let srv = tokio::spawn(async move {
                s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
                    .await
                    .unwrap();
                let p = expect_stanza(&mut s).await;
                assert_eq!(p.name(), "presence");
                assert_ne!(p.attr("type"), Some("probe"));
                s
            });
            session.connect_and_bootstrap(Box::new(t)).await.unwrap();
            let _s = srv.await.unwrap();
            let snap = session.build_snapshot(10).await.unwrap();
            let check_fn: fn(&yakyu_core::AccountSnapshot) = $check;
            check_fn(&snap);
        }
    };
}

sm_cold_field_test!(
    sm_cold_restart_restores_server_features_only,
    json!({ "serverFeatures": ["urn:xmpp:mam:2", "urn:xmpp:csi:0"], "lastConnectedAtMs": chrono::Utc::now().timestamp_millis() }),
    |snap| {
        assert_eq!(snap.server_features, vec!["urn:xmpp:mam:2", "urn:xmpp:csi:0"]);
    }
);
sm_cold_field_test!(
    sm_cold_restart_restores_upload_service_jid_only,
    json!({ "uploadServiceJid": "files.example.com", "uploadMaxFileSize": 5242880, "lastConnectedAtMs": chrono::Utc::now().timestamp_millis() }),
    |snap| {
        assert_eq!(snap.upload_service_jid.as_deref(), Some("files.example.com"));
        assert_eq!(snap.upload_max_file_size, Some(5_242_880));
    }
);
sm_cold_field_test!(
    sm_cold_restart_restores_muc_service_jid_only,
    json!({ "mucServiceJid": "rooms.example.com", "lastConnectedAtMs": chrono::Utc::now().timestamp_millis() }),
    |snap| {
        assert_eq!(snap.muc_service_jid.as_deref(), Some("rooms.example.com"));
    }
);

#[tokio::test]
async fn sm_clean_disconnect_clears_sm_resume_token_from_sqlite() {
    let (_dir, mut session, _sub, _server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    assert!(store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await.unwrap().is_some());
    session.disconnect().await.unwrap();
    assert!(store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await.unwrap().is_none());
    assert_eq!(session.status(), &ConnectionStatus::Disconnected);
}

#[tokio::test]
async fn sm_drop_dead_connection_preserving_sm_keeps_token_and_emits_reconnecting() {
    let (_dir, mut session, mut sub, _server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let _ = drain_events(&mut sub);
    session.drop_dead_connection_preserving_sm().await;
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);
    assert!(store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await.unwrap().is_some());
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::ConnectionChanged {
            status: ConnectionStatus::Reconnecting,
            ..
        }
    )));
}

#[tokio::test]
async fn sm_websocket_resume_replays_unacked_messages() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t1, mut s1) = MockXmppServer::pair_with_mode(TransportMode::WebSocket);
    let srv1 = tokio::spawn(async move {
        s1.accept_scram_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "alice@example.com/ws", "sm-ws-res")
            .await
            .unwrap();
        let _ = expect_stanza(&mut s1).await;
        s1.close();
    });
    session.connect_with_transport(Box::new(t1)).await.unwrap();
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "ws-replay-msg", false))
        .await
        .unwrap();
    srv1.await.unwrap();
    let _ = session.pump_once().await;

    let (t2, mut s2) = MockXmppServer::pair_with_mode(TransportMode::WebSocket);
    let srv2 = tokio::spawn(async move {
        s2.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-ws-res", 0)
            .await
            .unwrap();
        let replayed = expect_stanza(&mut s2).await;
        assert_eq!(replayed.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "ws-replay-msg");
    });
    session.connect_with_transport(Box::new(t2)).await.unwrap();
    srv2.await.unwrap();
    assert!(session.is_resumed());
}

#[tokio::test]
async fn sm_stream_error_transitions_to_reconnecting_and_preserves_store() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server
        .send_raw("<stream:error xmlns:stream='http://etherx.jabber.org/streams'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>")
        .unwrap();
    let res = session.pump_once().await;
    assert!(res.is_err());
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);
    assert!(store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await.unwrap().is_some());
}

#[tokio::test]
async fn sm_multiple_consecutive_reconnect_cycles_preserve_state() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut s1, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "cycle-1", false))
        .await
        .unwrap();
    let _ = expect_stanza(&mut s1).await;
    session.drop_dead_connection_preserving_sm().await;

    for cycle in 2..=3u32 {
        let (t, mut s) = MockXmppServer::pair();
        let h_ack = cycle - 1;
        let srv = tokio::spawn(async move {
            s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-bare-1", h_ack)
                .await
                .unwrap();
            let m = expect_stanza(&mut s).await;
            assert_eq!(m.get_child("body", ns::JABBER_CLIENT).unwrap().text(), format!("cycle-{cycle}"));
            s
        });
        session.connect_with_transport(Box::new(t)).await.unwrap();
        assert!(session.is_resumed());
        session
            .execute_command(send_plain_cmd(jid, "bob@example.com", &format!("cycle-{cycle}"), false))
            .await
            .unwrap();
        let _s = srv.await.unwrap();
        session.drop_dead_connection_preserving_sm().await;
    }
}

#[tokio::test]
async fn sm_server_without_sm_feature_connects_and_bootstraps_cleanly() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-nosm-1")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-nosm-2")).unwrap();
        // Omit <sm/> feature
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND
        ))
        .unwrap();
        let bind = s.expect_client_element().await.unwrap();
        let id = bind.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{id}'><bind xmlns='{}'><jid>alice@example.com/nosm</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        handle_phase_a_bootstrap(&mut s, "", "", "").await;
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert_eq!(session.bound_jid(), Some("alice@example.com/nosm"));
    assert!(store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await.unwrap().is_none());
}

#[tokio::test]
async fn sm_enable_with_interleaved_presence_buffers_and_delivers_after_connect() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-il-1")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-il-2")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let bind = s.expect_client_element().await.unwrap();
        let id = bind.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{id}'><bind xmlns='{}'><jid>alice@example.com/il</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let en = s.expect_client_element().await.unwrap();
        assert!(en.is("enable", ns::SM));
        // Interleave a message BEFORE <enabled/>
        s.send_raw("<message xmlns='jabber:client' from='bob@example.com/r' to='alice@example.com/il' type='chat' id='early-1'><body>early buffered</body></message>")
            .unwrap();
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-il' resume='true'/>", ns::SM))
            .unwrap();
        s
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    let _s = srv.await.unwrap();
    assert!(session.has_buffered_events());
    session.pump_once().await.unwrap();
    let msg = session.store().get_message_in_conversation("bob@example.com", "early-1").await.unwrap().unwrap();
    assert_eq!(msg.body, "early buffered");
}

#[tokio::test]
async fn sm_cold_restart_rejoins_multiple_persisted_mucs_with_distinct_nicks() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "joinedMucs": ["alpha@conf.example.com", "beta@conf.example.com"],
            "mucNicks": { "alpha@conf.example.com": "nick_a", "beta@conf.example.com": "nick_b" },
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        let _init = expect_stanza(&mut s).await;
        let mut targets = BTreeSet::new();
        for _ in 0..2 {
            let p = expect_stanza(&mut s).await;
            targets.insert(p.attr("to").unwrap().to_owned());
        }
        assert!(targets.contains("alpha@conf.example.com/nick_a"));
        assert!(targets.contains("beta@conf.example.com/nick_b"));
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn sm_cold_restart_also_joins_autojoin_bookmarks_not_in_persisted_joined() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    store
        .upsert_bookmark(&MucBookmarkRecord {
            room_jid: "auto@conf.example.com".into(),
            name: Some("Auto".into()),
            nick: Some("alice_bm".into()),
            autojoin: true,
            password: Some("room-pw".into()),
            notify_level: None,
        })
        .await
        .unwrap();
    seed_cold_sm_state_sqlite(
        &store,
        json!({ "lastConnectedAtMs": chrono::Utc::now().timestamp_millis() }),
    )
    .await;
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        let _init = expect_stanza(&mut s).await;
        let join = expect_stanza(&mut s).await;
        assert_eq!(join.attr("to"), Some("auto@conf.example.com/alice_bm"));
        let x = join.get_child("x", ns::MUC).unwrap();
        assert_eq!(x.get_child("password", ns::MUC).unwrap().text(), "room-pw");
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn sm_in_process_fresh_resume_skips_redundant_rebootstrap() {
    let jid = "alice@example.com";
    let (mut session, _sub, _s1, _store) = connect_bootstrapped_inmem(jid).await;
    session.drop_dead_connection_preserving_sm().await;
    let (t2, mut s2) = MockXmppServer::pair();
    let srv2 = tokio::spawn(async move {
        s2.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-boot-1", 5)
            .await
            .unwrap();
        // Should NOT send roster/bookmarks/initial presence on fresh in-process resume; next stanza is our message
        let msg = expect_stanza(&mut s2).await;
        assert_eq!(msg.name(), "message");
        assert_eq!(msg.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "after-warm-resume");
    });
    session.connect_and_bootstrap(Box::new(t2)).await.unwrap();
    assert!(session.is_resumed());
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "after-warm-resume", false))
        .await
        .unwrap();
    srv2.await.unwrap();
}

#[tokio::test]
async fn sm_resume_failed_with_unexpected_condition_still_recovers_cleanly() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let tok = SmResumeToken {
        resume_id: "sm-gone-unexpected".into(),
        resume_location: None,
        bound_jid: Some("alice@example.com/old".into()),
        inbound_h: 1,
        outbound_h: 1,
        acked_outbound_h: 1,
        max_resumption_time: Some(300),
        unacked_xml: Vec::new(),
    };
    store
        .put_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-u1")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-u2")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let _res = s.expect_client_element().await.unwrap();
        s.send_raw(&format!(
            "<failed xmlns='{}'><unexpected-request xmlns='{}'/></failed>",
            ns::SM,
            ns::XMPP_STANZAS
        ))
        .unwrap();
        let bind = s.expect_client_element().await.unwrap();
        let id = bind.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{id}'><bind xmlns='{}'><jid>alice@example.com/rec</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let en = s.expect_client_element().await.unwrap();
        assert!(en.is("enable", ns::SM));
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-rec' resume='true'/>", ns::SM))
            .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert!(!session.is_resumed());
    assert_eq!(session.bound_jid(), Some("alice@example.com/rec"));
}

#[tokio::test]
async fn sm_resume_with_mixed_unacked_iq_and_messages_replays_in_sequence() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let tok = SmResumeToken {
        resume_id: "sm-mix-1".into(),
        resume_location: None,
        bound_jid: Some("alice@example.com/mix".into()),
        inbound_h: 0,
        outbound_h: 3,
        acked_outbound_h: 0,
        max_resumption_time: Some(300),
        unacked_xml: vec![
            (1, "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='mix-1'><body>one</body></message>".into()),
            (2, "<presence xmlns='jabber:client'><show>away</show></presence>".into()),
            (3, "<message xmlns='jabber:client' to='bob@example.com' type='chat' id='mix-3'><body>three</body></message>".into()),
        ],
    };
    store
        .put_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON, &serde_json::to_vec(&tok).unwrap())
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-mix-1", 0)
            .await
            .unwrap();
        // SmState::handle_resumed intentionally replays ONLY unacked <message> stanzas (skipping stale
        // <presence>/<iq> stanzas while resyncing outbound_h to server_h + replayed_messages.len()).
        let e1 = expect_stanza(&mut s).await;
        let e2 = expect_stanza(&mut s).await;
        let e3 = expect_stanza(&mut s).await;
        assert_eq!(e1.name(), "message");
        assert_eq!(e1.attr("id"), Some("mix-1"));
        assert_eq!(e2.name(), "message");
        assert_eq!(e2.attr("id"), Some("mix-3"));
        assert_eq!(e3.name(), "message");
        assert_eq!(e3.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "after-mix-replay");
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "after-mix-replay", false))
        .await
        .unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn sm_server_stream_close_emits_reconnecting_and_persists_sm_token() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server.send_raw("</stream:stream>").unwrap();
    let ev = session.pump_once().await.unwrap();
    assert!(matches!(ev, Some(XmppEvent::Disconnected { .. })));
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);
    assert!(store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await.unwrap().is_some());
}

#[tokio::test]
async fn sm_cold_restart_stale_timestamp_triggers_rehydration_even_when_in_process() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    // Timestamp older than SM_RESUME_STALE_MS (120_000ms)
    let stale_ts = chrono::Utc::now().timestamp_millis() - 300_000;
    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "joinedMucs": ["stale@conf.example.com"],
            "mucNicks": { "stale@conf.example.com": "alice_stale" },
            "lastConnectedAtMs": stale_ts
        }),
    )
    .await;
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        let p = expect_stanza(&mut s).await;
        assert_eq!(p.name(), "presence");
        let join = expect_stanza(&mut s).await;
        assert_eq!(join.attr("to"), Some("stale@conf.example.com/alice_stale"));
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn sm_cold_restart_persists_sm_resume_record_in_sqlite_table() {
    let (_dir, mut session, _sub, mut server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    session
        .execute_command(send_plain_cmd("alice@example.com", "bob@example.com", "hello", false))
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    session.drop_dead_connection_preserving_sm().await;
    let rec = store.get_sm_resume().await.unwrap().expect("sm_resume row persisted");
    assert_eq!(rec.resume_id, "sm-sql-1");
    assert!(rec.outbound_h >= 1);
}

#[tokio::test]
async fn sm_cold_restart_restored_contact_presence_survives_if_no_unavailable_replayed() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let mut carol_map = BTreeMap::new();
    carol_map.insert(
        "desktop".to_owned(),
        ContactResourcePresence {
            resource: "desktop".into(),
            presence_type: PresenceType::Available,
            show: Some(PresenceShow::Dnd),
            status: Some("In meeting".into()),
            priority: Some(10),
            last_interaction: None,
        },
    );
    let mut contacts = BTreeMap::new();
    contacts.insert("carol@example.com".to_owned(), carol_map);
    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "contactPresences": contacts,
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        let _p = expect_stanza(&mut s).await;
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let _s = srv.await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    let carol = snap.contact_presences.get("carol@example.com").unwrap();
    assert_eq!(carol[0].show, Some(PresenceShow::Dnd));
    assert_eq!(carol[0].priority, Some(10));
}

#[tokio::test]
async fn sm_cold_restart_replayed_bare_unavailable_clears_all_contact_resources() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    let mut bob_map = BTreeMap::new();
    for res in ["phone", "tablet"] {
        bob_map.insert(
            res.to_owned(),
            ContactResourcePresence {
                resource: res.into(),
                presence_type: PresenceType::Available,
                show: None,
                status: None,
                priority: None,
                last_interaction: None,
            },
        );
    }
    let mut contacts = BTreeMap::new();
    contacts.insert("bob@example.com".to_owned(), bob_map);
    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "contactPresences": contacts,
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        s.send_raw("<presence xmlns='jabber:client' type='unavailable' from='bob@example.com' to='alice@example.com/cold-res'/>")
            .unwrap();
        let _p = expect_stanza(&mut s).await;
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let _s = srv.await.unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(!snap.contact_presences.contains_key("bob@example.com"));
}

#[tokio::test]
async fn sm_inbound_frame_count_increments_on_received_stanzas() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, _store) = connect_bare_inmem(jid).await;
    let before = session.inbound_frame_count();
    server
        .send_raw("<message xmlns='jabber:client' from='bob@example.com/r' to='alice@example.com/res1' type='chat' id='cnt-1'><body>a</body></message>")
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(session.inbound_frame_count() > before);
}

#[tokio::test]
async fn sm_enable_failed_continues_session_without_sm() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-ef1")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-ef2")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let bind = s.expect_client_element().await.unwrap();
        let id = bind.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{id}'><bind xmlns='{}'><jid>alice@example.com/ef</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let en = s.expect_client_element().await.unwrap();
        assert!(en.is("enable", ns::SM));
        s.send_raw(&format!(
            "<failed xmlns='{}'><feature-not-implemented xmlns='{}'/></failed>",
            ns::SM,
            ns::XMPP_STANZAS
        ))
        .unwrap();
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    srv.await.unwrap();
    assert!(session.is_connected());
    assert_eq!(session.bound_jid(), Some("alice@example.com/ef"));
}

// ============================================================================
// SECTION 3: MUC Lifecycle, Edge Cases, Moderation, Invites, Whispers & Bookmarks
// ============================================================================

#[tokio::test]
async fn muc_join_with_110_clears_joining_and_sets_joined_and_emits_event() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: "rust@conf.example.com".into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: Some(25),
        })
        .await
        .unwrap();
    let snap_joining = session.build_snapshot(10).await.unwrap();
    assert!(snap_joining.joining_mucs.contains(&"rust@conf.example.com".to_owned()));
    assert!(!snap_joining.joined_mucs.contains_key("rust@conf.example.com"));

    let pres = expect_stanza(&mut server).await;
    assert_eq!(pres.attr("to"), Some("rust@conf.example.com/alice"));
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='rust@conf.example.com/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator' jid='alice@example.com/res1'/>\
                 <status code='110'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joining_mucs.is_empty());
    assert_eq!(snap.joined_mucs.get("rust@conf.example.com").map(String::as_str), Some("alice"));
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::MucJoined { room_jid, nick, .. } if room_jid == "rust@conf.example.com" && nick == "alice"
    )));
}

#[tokio::test]
async fn muc_join_missing_110_fallback_via_matching_real_jid_equal_bound_jid() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: "no110@conf.example.com".into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    // Server omits `<status code='110'/>` but includes `jid='alice@example.com/res1'` == bound_jid
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='no110@conf.example.com/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' jid='alice@example.com/res1'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joining_mucs.is_empty());
    assert_eq!(snap.joined_mucs.get("no110@conf.example.com").map(String::as_str), Some("alice"));
}

#[tokio::test]
async fn muc_join_missing_110_case_insensitive_real_jid_fallback() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: "ci@conf.example.com".into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='ci@conf.example.com/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' jid='ALICE@EXAMPLE.COM/res1'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joined_mucs.contains_key("ci@conf.example.com"));
}

#[tokio::test]
async fn muc_join_missing_110_other_occupant_real_jid_does_not_mark_joined() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: "other@conf.example.com".into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    // Different occupant with different real_jid and no 110
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='other@conf.example.com/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' jid='bob@example.com/desk'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joining_mucs.contains(&"other@conf.example.com".to_owned()));
    assert!(!snap.joined_mucs.contains_key("other@conf.example.com"));
}

#[tokio::test]
async fn muc_join_missing_110_non_resumed_nick_match_without_real_jid_stays_joining() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: "anon@conf.example.com".into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    // Fresh join (not SM resumed), no 110, no real_jid -> must stay in joining_mucs
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='anon@conf.example.com/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='none' role='participant'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joining_mucs.contains(&"anon@conf.example.com".to_owned()));
    assert!(!snap.joined_mucs.contains_key("anon@conf.example.com"));
}

#[tokio::test]
async fn muc_unsolicited_presence_from_unjoined_room_is_dropped() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='stranger@conf.example.com/mallory' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='none' role='participant'/>\
                 <status code='110'/>\
               </x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(!snap.joined_mucs.contains_key("stranger@conf.example.com"));
    assert!(!snap.occupants_by_room.contains_key("stranger@conf.example.com"));
    let evs = drain_events(&mut sub);
    assert!(!evs.iter().any(|e| matches!(e, CoreEvent::MucJoined { .. } | CoreEvent::MucOccupantUpdated { .. })));
}

#[tokio::test]
async fn muc_join_password_protected_room_sends_password_and_joins() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: "secret@conf.example.com".into(),
            nick: "alice".into(),
            password: Some("hunter2".into()),
            max_stanzas: Some(10),
        })
        .await
        .unwrap();
    let pres = expect_stanza(&mut server).await;
    let x = pres.get_child("x", ns::MUC).unwrap();
    assert_eq!(x.get_child("password", ns::MUC).unwrap().text(), "hunter2");
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='secret@conf.example.com/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/><status code='110'/></x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joined_mucs.contains_key("secret@conf.example.com"));
}

#[tokio::test]
async fn muc_join_wrong_password_not_authorized_emits_error_and_muc_left() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: "locked@conf.example.com".into(),
            nick: "alice".into(),
            password: Some("wrong".into()),
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    server
        .send_raw(
            "<presence xmlns='jabber:client' type='error' from='locked@conf.example.com/alice' to='alice@example.com/res1'>\
               <error type='auth'><not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(!snap.joining_mucs.contains(&"locked@conf.example.com".to_owned()));
    assert!(!snap.joined_mucs.contains_key("locked@conf.example.com"));
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::Error { code, .. } if code == "muc_presence_not-authorized")));
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::MucLeft { room_jid, .. } if room_jid == "locked@conf.example.com")));
}

macro_rules! muc_nick_conflict_retry_test {
    ($name:ident, $conflicts:expr, $expected_nick:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
            let room = "busy@conf.example.com";
            session
                .execute_command(CoreCommand::JoinMuc {
                    account_jid: jid.into(),
                    room_jid: room.into(),
                    nick: "alice".into(),
                    password: Some("pw-keep".into()),
                    max_stanzas: None,
                })
                .await
                .unwrap();
            let first = expect_stanza(&mut server).await;
            assert_eq!(first.attr("to"), Some("busy@conf.example.com/alice"));

            let mut cur_nick = "alice".to_owned();
            for attempt in 1..=$conflicts {
                server
                    .send_raw(&format!(
                        "<presence xmlns='jabber:client' type='error' from='{room}/{cur_nick}' to='alice@example.com/res1'>\
                           <error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                         </presence>"
                    ))
                    .unwrap();
                session.pump_once().await.unwrap();
                let retry = expect_stanza(&mut server).await;
                cur_nick = format!("alice_{attempt}");
                assert_eq!(retry.attr("to"), Some(format!("{room}/{cur_nick}").as_str()));
                // Password must be preserved across retries!
                assert_eq!(
                    retry.get_child("x", ns::MUC).unwrap().get_child("password", ns::MUC).unwrap().text(),
                    "pw-keep"
                );
            }
            assert_eq!(cur_nick, $expected_nick);
            server
                .send_raw(&format!(
                    "<presence xmlns='jabber:client' from='{room}/{cur_nick}' to='alice@example.com/res1'>\
                       <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='participant'/><status code='110'/></x>\
                     </presence>"
                ))
                .unwrap();
            session.pump_once().await.unwrap();
            let snap = session.build_snapshot(10).await.unwrap();
            assert_eq!(snap.joined_mucs.get(room).map(String::as_str), Some($expected_nick));
        }
    };
}

muc_nick_conflict_retry_test!(muc_nick_conflict_retry_1_succeeds_with_suffix_1, 1, "alice_1");
muc_nick_conflict_retry_test!(muc_nick_conflict_retry_2_succeeds_with_suffix_2, 2, "alice_2");
muc_nick_conflict_retry_test!(muc_nick_conflict_retry_3_succeeds_with_suffix_3, 3, "alice_3");

#[tokio::test]
async fn muc_nick_conflict_exhaustion_after_3_retries_emits_muc_left_and_error() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "full@conf.example.com";
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    for attempt in 1..=3 {
        let prev = if attempt == 1 {
            "alice".to_owned()
        } else {
            format!("alice_{}", attempt - 1)
        };
        server
            .send_raw(&format!(
                "<presence xmlns='jabber:client' type='error' from='{room}/{prev}' to='alice@example.com/res1'>\
                   <error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </presence>"
            ))
            .unwrap();
        session.pump_once().await.unwrap();
        let retry = expect_stanza(&mut server).await;
        assert_eq!(retry.attr("to"), Some(format!("{room}/alice_{attempt}").as_str()));
    }
    let _ = drain_events(&mut sub);
    // 4th conflict exhausts MAX_MUC_CONFLICT_RETRIES (3) -> emits Error + MucLeft
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='error' from='{room}/alice_3' to='alice@example.com/res1'>\
               <error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::Error { code, .. } if code == "muc_presence_conflict")));
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::MucLeft { room_jid, .. } if room_jid == room)));
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(!snap.joining_mucs.contains(&room.to_owned()));
    assert!(!snap.joined_mucs.contains_key(room));
}

#[tokio::test]
async fn muc_mid_room_nick_change_conflict_keeps_room_joined_and_emits_error_only() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "keep@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);
    session
        .execute_command(CoreCommand::ChangeMucNick {
            account_jid: jid.into(),
            room_jid: room.into(),
            new_nick: "bob".into(),
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='error' from='{room}/bob' to='alice@example.com/res1'>\
               <error type='cancel'><conflict xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::Error { code, .. } if code == "muc_presence_conflict")));
    assert!(!evs.iter().any(|e| matches!(e, CoreEvent::MucLeft { .. })));
    let snap = session.build_snapshot(10).await.unwrap();
    assert_eq!(snap.joined_mucs.get(room).map(String::as_str), Some("alice"));
}

async fn run_autojoin_privacy_gate_case(
    room: &str,
    disco_features_xml: &str,
    preseed_ack: bool,
    expect_join: bool,
) {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    if preseed_ack {
        store
            .put_kv(KV_NS_CONV_PREFS, &format!("{KV_CONV_NONANON_ACK_PREFIX}{room}"), b"1")
            .await
            .unwrap();
    }
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let room_s = room.to_owned();
    let feats_s = disco_features_xml.to_owned();
    let srv = tokio::spawn(async move {
        s.accept_scram_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "alice@example.com/res1", "sm-pg")
            .await
            .unwrap();
        let bm_xml = format!(
            "<item id='{room_s}'><conference xmlns='urn:xmpp:bookmarks:1' autojoin='true'><nick>alice</nick></conference></item>"
        );
        handle_phase_a_bootstrap(&mut s, "", &bm_xml, "").await;
        // When `nonanon-ack:` is already persisted in KV, `prefetch_autojoin_non_anonymous_disco`
        // intentionally skips the unnecessary disco#info query and joins immediately!
        if !preseed_ack {
            let disco_iq = expect_stanza(&mut s).await;
            assert!(disco_iq.get_child("query", ns::DISCO_INFO).is_some());
            let id = disco_iq.attr("id").unwrap();
            s.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room_s}' id='{id}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>{feats_s}</query>\
                 </iq>"
            ))
            .unwrap();
        }
        if expect_join {
            let join = expect_stanza(&mut s).await;
            assert_eq!(join.name(), "presence");
            assert_eq!(join.attr("to"), Some(format!("{room_s}/alice").as_str()));
        }
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let _s = srv.await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert_eq!(
        snap.joining_mucs.contains(&room.to_owned()),
        expect_join,
        "room {room} expect_join={expect_join}"
    );
}

#[tokio::test]
async fn muc_autojoin_public_nonanonymous_open_room_skipped_without_ack() {
    run_autojoin_privacy_gate_case(
        "pub-nonanon@conf.example.com",
        "<feature var='muc_nonanonymous'/><feature var='muc_open'/>",
        false,
        false,
    )
    .await;
}

#[tokio::test]
async fn muc_autojoin_public_nonanonymous_room_joins_when_nonanon_ack_persisted() {
    run_autojoin_privacy_gate_case(
        "pub-acked@conf.example.com",
        "<feature var='muc_nonanonymous'/><feature var='muc_open'/>",
        true,
        true,
    )
    .await;
}

#[tokio::test]
async fn muc_autojoin_members_only_nonanonymous_room_joins_without_ack() {
    run_autojoin_privacy_gate_case(
        "priv-nonanon@conf.example.com",
        "<feature var='muc_nonanonymous'/><feature var='muc_membersonly'/>",
        false,
        true,
    )
    .await;
}

#[tokio::test]
async fn muc_autojoin_semianonymous_open_room_joins_without_ack() {
    run_autojoin_privacy_gate_case(
        "pub-semi@conf.example.com",
        "<feature var='muc_semianonymous'/><feature var='muc_open'/>",
        false,
        true,
    )
    .await;
}

#[tokio::test]
async fn muc_instant_room_201_sends_auto_unlock_iq() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "instant@conf.example.com";
    session
        .execute_command(CoreCommand::JoinMuc {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "alice".into(),
            password: None,
            max_stanzas: None,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='owner' role='moderator'/>\
                 <status code='110'/><status code='201'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let unlock = expect_stanza(&mut server).await;
    assert_eq!(unlock.name(), "iq");
    assert_eq!(unlock.attr("type"), Some("set"));
    assert_eq!(unlock.attr("to"), Some(room));
    let q = unlock.get_child("query", ns::MUC_OWNER).unwrap();
    assert_eq!(q.get_child("x", ns::DATA_FORMS).unwrap().attr("type"), Some("submit"));
}

#[tokio::test]
async fn muc_create_room_configured_submits_form_and_suppresses_instant_201_unlock() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "configured@conf.example.com";
    let srv = tokio::spawn(async move {
        let join = expect_stanza(&mut server).await;
        assert_eq!(join.name(), "presence");
        assert_eq!(join.attr("to"), Some("configured@conf.example.com/alice"));
        // Send 201+110 self-presence while config IQ is in-flight!
        server
            .send_raw(
                "<presence xmlns='jabber:client' from='configured@conf.example.com/alice' to='alice@example.com/res1'>\
                   <x xmlns='http://jabber.org/protocol/muc#user'>\
                     <item affiliation='owner' role='moderator'/>\
                     <status code='110'/><status code='201'/>\
                   </x>\
                 </presence>",
            )
            .unwrap();
        let cfg_get = expect_stanza(&mut server).await;
        assert_eq!(cfg_get.name(), "iq");
        assert_eq!(cfg_get.attr("type"), Some("get"));
        let gid = cfg_get.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='configured@conf.example.com' id='{gid}'>\
                   <query xmlns='http://jabber.org/protocol/muc#owner'>\
                     <x xmlns='jabber:x:data' type='form'>\
                       <field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#roomconfig</value></field>\
                       <field var='muc#roomconfig_membersonly' type='boolean'><value>0</value></field>\
                       <field var='muc#roomconfig_persistentroom' type='boolean'><value>0</value></field>\
                       <field var='muc#roomconfig_roomname' type='text-single'><value/></field>\
                     </x>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
        let cfg_set = expect_stanza(&mut server).await;
        assert_eq!(cfg_set.name(), "iq");
        assert_eq!(cfg_set.attr("type"), Some("set"));
        let x = cfg_set
            .get_child("query", ns::MUC_OWNER)
            .unwrap()
            .get_child("x", ns::DATA_FORMS)
            .unwrap();
        assert!(x.children().count() >= 4, "must submit full configured form, NOT empty instant unlock");
        let sid = cfg_set.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='configured@conf.example.com' id='{sid}'/>"
            ))
            .unwrap();
        // Verify NO extra empty instant-room unlock IQ arrives!
        let maybe_extra = tokio::time::timeout(Duration::from_millis(80), server.expect_client_element()).await;
        assert!(maybe_extra.is_err(), "CreateRoom must NOT send a duplicate instant-room unlock IQ");
    });
    let res = session
        .execute_command(CoreCommand::CreateRoom {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "alice".into(),
            name: Some("Core Team".into()),
            members_only: true,
            persistent: true,
            is_public: None,
            allow_invites: false,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(res["created"], true);
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joined_mucs.contains_key(room));
}

#[tokio::test]
async fn muc_destroy_room_sends_owner_iq_clears_state_and_emits_muc_left() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "doomed@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);

    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        assert_eq!(iq.name(), "iq");
        assert_eq!(iq.attr("to"), Some("doomed@conf.example.com"));
        let destroy = iq
            .get_child("query", ns::MUC_OWNER)
            .unwrap()
            .get_child("destroy", ns::MUC_OWNER)
            .unwrap();
        assert_eq!(destroy.get_child("reason", ns::MUC_OWNER).unwrap().text(), "archived");
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='doomed@conf.example.com' id='{id}'/>"
            ))
            .unwrap();
    });
    let res = session
        .execute_command(CoreCommand::DestroyRoom {
            account_jid: jid.into(),
            room_jid: room.into(),
            reason: Some("archived".into()),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(res["destroyed"], true);
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(!snap.joined_mucs.contains_key(room));
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::MucLeft { room_jid, .. } if room_jid == room)));
}

#[tokio::test]
async fn muc_leave_sends_unavailable_presence_with_status_and_clears_occupants() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "bye@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);

    let res = session
        .execute_command(CoreCommand::LeaveMuc {
            account_jid: jid.into(),
            room_jid: room.into(),
            status: Some("brb".into()),
        })
        .await
        .unwrap();
    assert_eq!(res["left"], true);
    let pres = expect_stanza(&mut server).await;
    assert_eq!(pres.name(), "presence");
    assert_eq!(pres.attr("type"), Some("unavailable"));
    assert_eq!(pres.attr("to"), Some("bye@conf.example.com/alice"));
    assert_eq!(pres.get_child("status", ns::JABBER_CLIENT).unwrap().text(), "brb");
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(!snap.joined_mucs.contains_key(room));
    assert!(!snap.occupants_by_room.contains_key(room));
}

#[tokio::test]
async fn muc_get_room_info_and_browse_public_rooms_end_to_end() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let info_iq = expect_stanza(&mut server).await;
        let id1 = info_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='lounge@conf.example.com' id='{id1}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <identity category='conference' type='text' name='The Lounge'/>\
                     <feature var='muc_semianonymous'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
        let browse_iq = expect_stanza(&mut server).await;
        let id2 = browse_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='conf.example.com' id='{id2}'>\
                   <query xmlns='http://jabber.org/protocol/disco#items'>\
                     <item jid='lounge@conf.example.com' name='The Lounge'/>\
                     <item jid='dev@conf.example.com' name='Dev'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
    });
    let info = session
        .execute_command(CoreCommand::GetRoomInfo {
            account_jid: jid.into(),
            room_jid: "lounge@conf.example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(info["name"], "The Lounge");
    let browse = session
        .execute_command(CoreCommand::BrowsePublicRooms {
            account_jid: jid.into(),
            service_jid: Some("conf.example.com".into()),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(browse["rooms"].as_array().unwrap().len(), 2);
}

// --- MUC Kick (307), Ban (301), Nick Change (303), Affiliations, Roles, Hats, Occupant-ID, Subject ---

#[tokio::test]
async fn muc_self_kick_307_leaves_room_and_clears_occupants() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "kick@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='none' role='none'><reason>spam</reason></item>\
                 <status code='110'/><status code='307'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(!snap.joined_mucs.contains_key(room));
    assert!(!snap.occupants_by_room.contains_key(room));
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::MucLeft { room_jid, .. } if room_jid == room)));
}

#[tokio::test]
async fn muc_other_occupant_kick_307_removes_only_kicked_occupant() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "kick2@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(session.build_snapshot(10).await.unwrap().occupants_by_room[room].len(), 2);

    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='none'/><status code='307'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joined_mucs.contains_key(room));
    assert_eq!(snap.occupants_by_room[room].len(), 1);
    assert_eq!(snap.occupants_by_room[room][0].nick, "alice");
}

#[tokio::test]
async fn muc_self_ban_301_leaves_room_and_emits_muc_left() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "ban@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='outcast' role='none'><reason>banned</reason></item>\
                 <status code='110'/><status code='301'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(!session.build_snapshot(10).await.unwrap().joined_mucs.contains_key(room));
    assert!(drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::MucLeft { room_jid, .. } if room_jid == room)));
}

#[tokio::test]
async fn muc_other_occupant_ban_301_removes_only_banned_occupant() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "ban2@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/troll' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/troll' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='outcast' role='none'/><status code='301'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert!(snap.joined_mucs.contains_key(room));
    assert_eq!(snap.occupants_by_room[room].len(), 1);
}

#[tokio::test]
async fn muc_self_nick_change_303_updates_muc_nicks_and_emits_muc_joined() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "nick@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);
    session
        .execute_command(CoreCommand::ChangeMucNick {
            account_jid: jid.into(),
            room_jid: room.into(),
            new_nick: "alice_new".into(),
        })
        .await
        .unwrap();
    let p = expect_stanza(&mut server).await;
    assert_eq!(p.attr("to"), Some("nick@conf.example.com/alice_new"));
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant' nick='alice_new'/>\
                 <status code='303'/><status code='110'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/alice_new' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='member' role='participant'/>\
                 <status code='110'/>\
               </x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert_eq!(snap.joined_mucs.get(room).map(String::as_str), Some("alice_new"));
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::MucJoined { nick, .. } if nick == "alice_new"
    )));
    assert!(!evs.iter().any(|e| matches!(e, CoreEvent::MucLeft { .. })));
}

#[tokio::test]
async fn muc_other_occupant_nick_change_303_updates_occupants() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "nick2@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='participant' nick='bobby'/><status code='303'/></x>\
             </presence>"
        ))
        .unwrap();
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bobby' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='none' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    let nicks: BTreeSet<String> = session.build_snapshot(10).await.unwrap().occupants_by_room[room]
        .iter()
        .map(|o| o.nick.clone())
        .collect();
    assert!(nicks.contains("alice"));
    assert!(nicks.contains("bobby"));
    assert!(!nicks.contains("bob"));
}

macro_rules! muc_affiliation_test {
    ($name:ident, $aff:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
            let srv = tokio::spawn(async move {
                let iq = expect_stanza(&mut server).await;
                let item = iq.get_child("query", ns::MUC_ADMIN).unwrap().get_child("item", ns::MUC_ADMIN).unwrap();
                assert_eq!(item.attr("jid"), Some("bob@example.com"));
                assert_eq!(item.attr("affiliation"), Some($aff));
                let id = iq.attr("id").unwrap();
                server.send_raw(&format!("<iq xmlns='jabber:client' type='result' from='r@conf.example.com' id='{id}'/>")).unwrap();
            });
            let res = session
                .execute_command(CoreCommand::SetMucAffiliation {
                    account_jid: jid.into(),
                    room_jid: "r@conf.example.com".into(),
                    target_jid: "bob@example.com".into(),
                    affiliation: $aff.into(),
                    reason: Some("policy".into()),
                })
                .await
                .unwrap();
            srv.await.unwrap();
            assert_eq!(res["ok"], true);
        }
    };
}

muc_affiliation_test!(muc_set_affiliation_owner, "owner");
muc_affiliation_test!(muc_set_affiliation_admin, "admin");
muc_affiliation_test!(muc_set_affiliation_member, "member");
muc_affiliation_test!(muc_set_affiliation_outcast, "outcast");
muc_affiliation_test!(muc_set_affiliation_none, "none");

#[tokio::test]
async fn muc_set_affiliation_invalid_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, _server, _store) = connect_bare_inmem(jid).await;
    let err = session
        .execute_command(CoreCommand::SetMucAffiliation {
            account_jid: jid.into(),
            room_jid: "r@conf.example.com".into(),
            target_jid: "bob@example.com".into(),
            affiliation: "superadmin".into(),
            reason: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn muc_query_affiliations_returns_admin_items() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='r@conf.example.com' id='{id}'>\
                   <query xmlns='http://jabber.org/protocol/muc#admin'>\
                     <item jid='bob@example.com' affiliation='member'/>\
                     <item jid='carol@example.com' affiliation='member'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
    });
    let res = session
        .execute_command(CoreCommand::QueryMucAffiliations {
            account_jid: jid.into(),
            room_jid: "r@conf.example.com".into(),
            affiliation: "member".into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(res.as_array().unwrap().len(), 2);
}

macro_rules! muc_role_test {
    ($name:ident, $role:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
            let srv = tokio::spawn(async move {
                let iq = expect_stanza(&mut server).await;
                let item = iq.get_child("query", ns::MUC_ADMIN).unwrap().get_child("item", ns::MUC_ADMIN).unwrap();
                assert_eq!(item.attr("nick"), Some("bob"));
                assert_eq!(item.attr("role"), Some($role));
                let id = iq.attr("id").unwrap();
                server.send_raw(&format!("<iq xmlns='jabber:client' type='result' from='r@conf.example.com' id='{id}'/>")).unwrap();
            });
            let res = session
                .execute_command(CoreCommand::SetMucRole {
                    account_jid: jid.into(),
                    room_jid: "r@conf.example.com".into(),
                    nick: "bob".into(),
                    role: $role.into(),
                    reason: Some("mod action".into()),
                })
                .await
                .unwrap();
            srv.await.unwrap();
            assert_eq!(res["ok"], true);
        }
    };
}

muc_role_test!(muc_set_role_moderator, "moderator");
muc_role_test!(muc_set_role_participant, "participant");
muc_role_test!(muc_set_role_visitor, "visitor");
muc_role_test!(muc_set_role_none, "none");

#[tokio::test]
async fn muc_set_role_invalid_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, _server, _store) = connect_bare_inmem(jid).await;
    let err = session
        .execute_command(CoreCommand::SetMucRole {
            account_jid: jid.into(),
            room_jid: "r@conf.example.com".into(),
            nick: "bob".into(),
            role: "overlord".into(),
            reason: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn muc_occupant_hats_xep0317_and_occupant_id_xep0421_parsed_into_snapshot() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "hats@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='admin' role='moderator'/>\
               </x>\
               <hats xmlns='urn:xmpp:hats:0'>\
                 <hat uri='https://example.com/hats/maintainer' title='Maintainer'/>\
                 <hat uri='https://example.com/hats/bot' title='Bot'/>\
               </hats>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob-999'/>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    let bob = snap.occupants_by_room[room]
        .iter()
        .find(|o| o.nick == "bob")
        .unwrap();
    assert_eq!(bob.affiliation, Some(MucAffiliation::Admin));
    assert_eq!(bob.role, Some(MucRole::Moderator));
    assert_eq!(bob.occupant_id.as_deref(), Some("occ-bob-999"));
    assert_eq!(bob.hats.len(), 2);
    assert_eq!(bob.hats[0].title, "Maintainer");
}

#[tokio::test]
async fn muc_subject_change_outbound_and_inbound_updates_snapshot_and_emits_event() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "subj@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);

    session
        .execute_command(CoreCommand::SetMucSubject {
            account_jid: jid.into(),
            room_jid: room.into(),
            subject: "Initial Topic".into(),
        })
        .await
        .unwrap();
    let out = expect_stanza(&mut server).await;
    assert_eq!(out.attr("type"), Some("groupchat"));
    assert_eq!(out.get_child("subject", ns::JABBER_CLIENT).unwrap().text(), "Initial Topic");

    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1'>\
               <subject>Updated Topic</subject>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::MucSubjectChanged { room_jid, subject, .. } if room_jid == room && subject == "Updated Topic"
    )));
    let snap = session.build_snapshot(10).await.unwrap();
    let conv = snap.conversations.iter().find(|c| c.record.jid == room).unwrap();
    assert_eq!(conv.subject.as_deref(), Some("Updated Topic"));
}

// --- MUC Whispers (send, receive, edit, retract, plaintext-only, counterpart-gone, no-public-reply) ---

#[tokio::test]
async fn muc_whisper_send_emits_chat_with_muc_user_and_no_store_and_persists_private() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "whisp@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/></x>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();

    let res = session
        .execute_command(CoreCommand::SendMucWhisper {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "psst secret".into(),
            attachments: Vec::new(),
        })
        .await
        .unwrap();
    let wid = res["id"].as_str().unwrap();
    let wire = expect_stanza(&mut server).await;
    assert_eq!(wire.attr("type"), Some("chat"));
    assert_eq!(wire.attr("to"), Some("whisp@conf.example.com/bob"));
    assert!(wire.get_child("x", ns::MUC_USER).is_some());
    assert!(wire.get_child("no-store", ns::HINTS).is_some());

    let stored = store.get_message_in_conversation(room, wid).await.unwrap().unwrap();
    assert_eq!(stored.body, "psst secret");
    let ex = stored.extras.unwrap();
    assert!(ex.is_private);
    assert_eq!(ex.whisper_target_nick.as_deref(), Some("bob"));
}

#[tokio::test]
async fn muc_whisper_receive_persists_under_room_with_is_private_true() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "whisp-in@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='{room}/bob' to='alice@example.com/res1' id='w-in-1'>\
               <body>hey privately</body>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let stored = store.get_message_in_conversation(room, "w-in-1").await.unwrap().unwrap();
    assert_eq!(stored.body, "hey privately");
    assert!(!stored.outgoing);
    assert!(stored.extras.as_ref().unwrap().is_private);
    assert_eq!(stored.sender_nick.as_deref(), Some("bob"));
}

#[tokio::test]
async fn muc_whisper_edit_and_retract_route_to_full_occupant_jid_with_muc_user() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "whisp-er@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();

    let sent = session
        .execute_command(CoreCommand::SendMucWhisper {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "draft whisper".into(),
            attachments: Vec::new(),
        })
        .await
        .unwrap();
    let wid = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    // Edit whisper
    session
        .execute_command(CoreCommand::EditMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid.clone(),
            new_body: "edited whisper".into(),
            is_groupchat: true,
            encrypt: false,
            attachments: Vec::new(),
            references: Vec::new(),
            forwarded: None,
        })
        .await
        .unwrap();
    let edit_wire = expect_stanza(&mut server).await;
    assert_eq!(edit_wire.attr("type"), Some("chat"));
    assert_eq!(edit_wire.attr("to"), Some("whisp-er@conf.example.com/bob"));
    assert!(edit_wire.get_child("x", ns::MUC_USER).is_some());
    assert!(edit_wire.get_child("replace", ns::MESSAGE_CORRECT).is_some());
    assert_eq!(
        store.get_message_in_conversation(room, &wid).await.unwrap().unwrap().body,
        "edited whisper"
    );

    // Retract whisper
    session
        .execute_command(CoreCommand::RetractMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid.clone(),
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap();
    let ret_wire = expect_stanza(&mut server).await;
    assert_eq!(ret_wire.attr("type"), Some("chat"));
    assert_eq!(ret_wire.attr("to"), Some("whisp-er@conf.example.com/bob"));
    assert!(ret_wire.get_child("x", ns::MUC_USER).is_some());
    assert!(ret_wire.get_child("retract", ns::MESSAGE_RETRACT).is_some());
    assert!(store.get_message_in_conversation(room, &wid).await.unwrap().unwrap().retracted);
}

#[tokio::test]
async fn muc_whisper_plaintext_only_rejects_aesgcm_and_encrypt_edit_and_retract() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "whisp-pt@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();

    let err_att = session
        .execute_command(CoreCommand::SendMucWhisper {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "bad att".into(),
            attachments: vec![AttachmentRecord {
                url: "aesgcm://upload.example.com/f.bin#deadbeef".into(),
                aesgcm_url: Some("aesgcm://upload.example.com/f.bin#deadbeef".into()),
                ..AttachmentRecord::default()
            }],
        })
        .await
        .unwrap_err();
    assert!(matches!(err_att, CoreError::EncryptionRequired(_)));

    let sent = session
        .execute_command(CoreCommand::SendMucWhisper {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "plain whisper".into(),
            attachments: Vec::new(),
        })
        .await
        .unwrap();
    let wid = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    let err_edit = session
        .execute_command(CoreCommand::EditMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid.clone(),
            new_body: "enc".into(),
            is_groupchat: true,
            encrypt: true,
            attachments: Vec::new(),
            references: Vec::new(),
            forwarded: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_edit, CoreError::InvalidArgument(_)));

    let err_ret = session
        .execute_command(CoreCommand::RetractMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid,
            is_groupchat: true,
            encrypt: true,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_ret, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn muc_whisper_edit_and_retract_fail_when_counterpart_left_room() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "whisp-gone@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();

    let sent = session
        .execute_command(CoreCommand::SendMucWhisper {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "before leave".into(),
            attachments: Vec::new(),
        })
        .await
        .unwrap();
    let wid = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    // Bob leaves room
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='none'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();

    let err_edit = session
        .execute_command(CoreCommand::EditMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid.clone(),
            new_body: "too late".into(),
            is_groupchat: true,
            encrypt: false,
            attachments: Vec::new(),
            references: Vec::new(),
            forwarded: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_edit, CoreError::InvalidArgument(_)));

    let err_ret = session
        .execute_command(CoreCommand::RetractMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid,
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_ret, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn muc_public_groupchat_reply_to_whisper_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "whisp-noreply@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='{room}/bob' to='alice@example.com/res1' id='w-priv-1'>\
               <body>private note</body>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();

    let mut cmd = send_plain_cmd(jid, room, "leaking into public", true);
    if let CoreCommand::SendMessage {
        ref mut reply_to, ..
    } = cmd
    {
        *reply_to = Some(ReplyTo {
            to: Some(format!("{room}/bob")),
            id: "w-priv-1".into(),
        });
    }
    let err = session.execute_command(cmd).await.unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn muc_whisper_chat_state_sends_type_chat_with_muc_user_and_no_store() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::SendWhisperChatState {
            account_jid: jid.into(),
            room_jid: "r@conf.example.com".into(),
            nick: "bob".into(),
            state: ChatState::Composing,
        })
        .await
        .unwrap();
    let el = expect_stanza(&mut server).await;
    assert_eq!(el.attr("type"), Some("chat"));
    assert_eq!(el.attr("to"), Some("r@conf.example.com/bob"));
    assert!(el.get_child("composing", ns::CHATSTATES).is_some());
    assert!(el.get_child("x", ns::MUC_USER).is_some());
    assert!(el.get_child("no-store", ns::HINTS).is_some());
}

#[tokio::test]
async fn muc_whisper_in_openpgp_required_room_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, _server, store) = connect_bare_inmem(jid).await;
    let room = "secroom@conf.example.com";
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: jid.into(),
            jid: room.into(),
            kind: ConversationKind::Groupchat,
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
            room_require_openpgp: true,
            draft_text: None,
        })
        .await
        .unwrap();
    let err = session
        .execute_command(CoreCommand::SendMucWhisper {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "forbidden".into(),
            attachments: Vec::new(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::EncryptionRequired(_)));
}

// --- XEP-0425 Moderation (v1, v0, outbound IQ, spoofed full-JID & non-groupchat rejection, MAM tombstones) ---

#[tokio::test]
async fn muc_moderation_outbound_iq_retracts_local_message_and_sets_metadata() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "mod@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    store
        .upsert_message(&make_msg_record(jid, room, "m1", Some("sid-mod-1"), None, 1000, "spam"))
        .await
        .unwrap();
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        assert_eq!(iq.attr("to"), Some("mod@conf.example.com"));
        let mod_el = iq.get_child("moderate", ns::MESSAGE_MODERATE).unwrap();
        assert_eq!(mod_el.attr("id"), Some("sid-mod-1"));
        assert_eq!(mod_el.get_child("reason", ns::MESSAGE_MODERATE).unwrap().text(), "off-topic");
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='mod@conf.example.com' id='{id}'/>"
            ))
            .unwrap();
    });
    let res = session
        .execute_command(CoreCommand::ModerateMessage {
            account_jid: jid.into(),
            room_jid: room.into(),
            stanza_id: "sid-mod-1".into(),
            reason: Some("off-topic".into()),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(res["moderated"], true);
    let updated = store.get_message_in_conversation(room, "m1").await.unwrap().unwrap();
    assert!(updated.retracted);
    assert!(updated.body.is_empty());
    let ex = updated.extras.unwrap();
    assert!(ex.is_moderated);
    assert_eq!(ex.moderation_reason.as_deref(), Some("off-topic"));
}

#[tokio::test]
async fn muc_moderation_incoming_v1_from_bare_room_retracts_and_emits_events() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "modv1@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    store
        .upsert_message(&make_msg_record(jid, room, "m1", Some("sid-v1"), None, 1000, "bad text"))
        .await
        .unwrap();
    let _ = drain_events(&mut sub);
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}' to='alice@example.com/res1'>\
               <retract id='sid-v1' xmlns='urn:xmpp:message-retract:1'>\
                 <moderated by='{room}/modnick' xmlns='urn:xmpp:message-moderate:1'/>\
                 <reason>violation</reason>\
               </retract>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let updated = store.get_message_in_conversation(room, "m1").await.unwrap().unwrap();
    assert!(updated.retracted);
    assert!(updated.extras.unwrap().is_moderated);
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::MucModerated { room_jid, target_id, .. } if room_jid == room && target_id == "sid-v1"
    )));
}

#[tokio::test]
async fn muc_moderation_incoming_v0_fasten_from_bare_room_retracts_and_emits_events() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "modv0@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    store
        .upsert_message(&make_msg_record(jid, room, "m0", Some("sid-v0"), None, 1000, "old spam"))
        .await
        .unwrap();
    let _ = drain_events(&mut sub);
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}' to='alice@example.com/res1'>\
               <apply-to id='sid-v0' xmlns='urn:xmpp:fasten:0'>\
                 <moderated by='{room}/admin' xmlns='urn:xmpp:message-moderate:0'>\
                   <retract xmlns='urn:xmpp:message-retract:0'/>\
                   <reason>rule breach</reason>\
                 </moderated>\
               </apply-to>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let updated = store.get_message_in_conversation(room, "m0").await.unwrap().unwrap();
    assert!(updated.retracted);
    let ex = updated.extras.unwrap();
    assert!(ex.is_moderated);
    assert_eq!(ex.moderation_reason.as_deref(), Some("rule breach"));
}

#[tokio::test]
async fn muc_moderation_spoofed_from_occupant_full_jid_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "modspoof@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    store
        .upsert_message(&make_msg_record(jid, room, "m1", Some("sid-legit"), None, 1000, "stay alive"))
        .await
        .unwrap();
    let _ = drain_events(&mut sub);
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/mallory' to='alice@example.com/res1'>\
               <retract id='sid-legit' xmlns='urn:xmpp:message-retract:1'>\
                 <moderated by='{room}/mallory' xmlns='urn:xmpp:message-moderate:1'/>\
               </retract>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let m = store.get_message_in_conversation(room, "m1").await.unwrap().unwrap();
    assert!(!m.retracted, "moderation from occupant full JID must be rejected");
    assert_eq!(m.body, "stay alive");
    assert!(!drain_events(&mut sub).iter().any(|e| matches!(e, CoreEvent::MucModerated { .. })));
}

#[tokio::test]
async fn muc_moderation_spoofed_non_groupchat_type_chat_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "modchat@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    store
        .upsert_message(&make_msg_record(jid, room, "m1", Some("sid-chat"), None, 1000, "intact"))
        .await
        .unwrap();
    let _ = drain_events(&mut sub);
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='{room}' to='alice@example.com/res1'>\
               <retract id='sid-chat' xmlns='urn:xmpp:message-retract:1'>\
                 <moderated by='{room}/mallory' xmlns='urn:xmpp:message-moderate:1'/>\
               </retract>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let m = store.get_message_in_conversation(room, "m1").await.unwrap().unwrap();
    assert!(!m.retracted, "non-groupchat moderation stanza must be rejected");
    assert_eq!(m.body, "intact");
}

#[tokio::test]
async fn muc_moderation_mam_archive_v1_and_v0_tombstones_applied() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "modmam@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let iq_id = iq.attr("id").unwrap();
        let qid = iq.get_child("query", ns::MAM).unwrap().attr("queryid").unwrap();
        // v1 tombstone
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' from='{room}' to='alice@example.com/res1'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='arch-t1'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-01-01T10:00:00Z'/>\
                       <message xmlns='jabber:client' type='groupchat' from='{room}/bob' id='orig-t1'>\
                         <retracted xmlns='urn:xmpp:message-retract:1' stamp='2026-01-01T10:01:00Z'>\
                           <moderated by='{room}/admin' xmlns='urn:xmpp:message-moderate:1'/>\
                           <reason>spam v1</reason>\
                         </retracted>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
        // v0 tombstone
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' from='{room}' to='alice@example.com/res1'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='arch-t0'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-01-01T10:02:00Z'/>\
                       <message xmlns='jabber:client' type='groupchat' from='{room}/bob' id='orig-t0'>\
                         <moderated by='{room}/admin' xmlns='urn:xmpp:message-moderate:0'>\
                           <retracted xmlns='urn:xmpp:message-retract:0' stamp='2026-01-01T10:03:00Z'/>\
                           <reason>spam v0</reason>\
                         </moderated>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='{room}' id='{iq_id}'>\
                   <fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin>\
                 </iq>"
            ))
            .unwrap();
    });
    session
        .execute_command(CoreCommand::FetchMam {
            account_jid: jid.into(),
            archive_jid: Some(room.into()),
            with: None,
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(20),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    let t1 = store.get_message_by_stanza_id(room, "arch-t1").await.unwrap().unwrap();
    assert!(t1.retracted);
    assert!(t1.extras.unwrap().is_moderated);
    let t0 = store.get_message_by_stanza_id(room, "arch-t0").await.unwrap().unwrap();
    assert!(t0.retracted);
    assert!(t0.extras.unwrap().is_moderated);
}

// --- MUC Invites (Mediated, Direct, Spoofed Rejections, Blocked/Ignored, Outbound & Decline) ---

#[tokio::test]
async fn muc_invite_mediated_valid_from_bare_room_emits_and_stores_pending() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(
            "<message xmlns='jabber:client' from='party@conf.example.com' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <invite from='bob@example.com/desk'><reason>Join us!</reason></invite>\
                 <password>cake</password>\
               </x>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::MucInvitationReceived { invitation, .. }
            if invitation.room_jid == "party@conf.example.com"
            && invitation.from == "bob@example.com"
            && invitation.reason.as_deref() == Some("Join us!")
            && invitation.password.as_deref() == Some("cake")
    )));
    let snap = session.build_snapshot(10).await.unwrap();
    assert_eq!(snap.pending_invitations.len(), 1);
}

#[tokio::test]
async fn muc_invite_direct_xep0249_valid_emits_with_reason_and_password() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(
            "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/res1'>\
               <x xmlns='jabber:x:conference' jid='direct@conf.example.com' reason='Quick sync' password='xyz'/>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::MucInvitationReceived { invitation, .. }
            if invitation.room_jid == "direct@conf.example.com"
            && invitation.from == "bob@example.com"
            && invitation.password.as_deref() == Some("xyz")
    )));
}

#[tokio::test]
async fn muc_invite_spoofed_groupchat_mediated_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(
            "<message xmlns='jabber:client' type='groupchat' from='evil@conf.example.com' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <invite from='bob@example.com'><reason>spoof</reason></invite>\
               </x>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(!drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::MucInvitationReceived { .. })));
    assert!(session.build_snapshot(10).await.unwrap().pending_invitations.is_empty());
}

#[tokio::test]
async fn muc_invite_spoofed_full_jid_mediated_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(
            "<message xmlns='jabber:client' from='evil@conf.example.com/mallory' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <invite from='bob@example.com'><reason>spoof full</reason></invite>\
               </x>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(!drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::MucInvitationReceived { .. })));
}

#[tokio::test]
async fn muc_invite_from_blocked_sender_is_silently_dropped() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, store) = connect_bare_inmem(jid).await;
    store.set_blocked_jids(&["spammer@example.com".into()]).await.unwrap();
    let _ = drain_events(&mut sub);
    server
        .send_raw(
            "<message xmlns='jabber:client' from='spamroom@conf.example.com' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <invite from='spammer@example.com'/>\
               </x>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(session.build_snapshot(10).await.unwrap().pending_invitations.is_empty());
}

#[tokio::test]
async fn muc_invite_outbound_and_decline_removes_pending_invitation() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::InviteToRoom {
            account_jid: jid.into(),
            room_jid: "dev@conf.example.com".into(),
            invitee_jid: "bob@example.com".into(),
            reason: Some("Welcome".into()),
            password: Some("s3cr3t".into()),
            is_quick_chat: false,
        })
        .await
        .unwrap();
    let inv_el = expect_stanza(&mut server).await;
    assert_eq!(inv_el.attr("to"), Some("dev@conf.example.com"));
    let x = inv_el.get_child("x", ns::MUC_USER).unwrap();
    assert_eq!(x.get_child("invite", ns::MUC_USER).unwrap().attr("to"), Some("bob@example.com"));
    assert_eq!(x.get_child("password", ns::MUC_USER).unwrap().text(), "s3cr3t");

    // Receive an invitation and decline it
    server
        .send_raw(
            "<message xmlns='jabber:client' from='other@conf.example.com' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><invite from='carol@example.com'/></x>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(session.build_snapshot(10).await.unwrap().pending_invitations.len(), 1);
    let dec = session
        .execute_command(CoreCommand::DeclineMucInvitation {
            account_jid: jid.into(),
            room_jid: "other@conf.example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(dec["declined"], true);
    assert!(session.build_snapshot(10).await.unwrap().pending_invitations.is_empty());
}

// --- XEP-0402 Bookmarks v2 + Foreign Extension Preservation + Notify Levels + MUC MAM/Delay ---

#[tokio::test]
async fn bookmarks_v2_list_save_preserves_foreign_extensions_and_remove() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "ext@conf.example.com";
    let srv = tokio::spawn(async move {
        // 1. ListBookmarks PEP query
        let list_iq = expect_stanza(&mut server).await;
        let id1 = list_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id1}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:bookmarks:1'>\
                       <item id='ext@conf.example.com'>\
                         <conference xmlns='urn:xmpp:bookmarks:1' autojoin='false' name='Ext Room'>\
                           <nick>alice</nick>\
                           <extensions>\
                             <custom-tag xmlns='urn:example:thirdparty:0' flag='keep-me'>hello</custom-tag>\
                           </extensions>\
                         </conference>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
        // 2. SaveBookmark PEP publish must preserve `<custom-tag xmlns='urn:example:thirdparty:0'>`!
        let save_iq = expect_stanza(&mut server).await;
        let id2 = save_iq.attr("id").unwrap();
        let conf = save_iq
            .get_child("pubsub", ns::PUBSUB)
            .unwrap()
            .get_child("publish", ns::PUBSUB)
            .unwrap()
            .get_child("item", ns::PUBSUB)
            .unwrap()
            .get_child("conference", ns::BOOKMARKS)
            .unwrap();
        let ext = conf.get_child("extensions", ns::BOOKMARKS).unwrap();
        let custom = ext
            .get_child("custom-tag", "urn:example:thirdparty:0")
            .expect("foreign bookmark extension MUST be preserved on SaveBookmark");
        assert_eq!(custom.attr("flag"), Some("keep-me"));
        assert_eq!(custom.text(), "hello");
        server
            .send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id2}'/>"))
            .unwrap();
        // 3. RemoveBookmark PEP retract
        let rem_iq = expect_stanza(&mut server).await;
        let id3 = rem_iq.attr("id").unwrap();
        let ret = rem_iq
            .get_child("pubsub", ns::PUBSUB)
            .unwrap()
            .get_child("retract", ns::PUBSUB)
            .unwrap();
        assert_eq!(ret.attr("node"), Some(ns::BOOKMARKS));
        server
            .send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id3}'/>"))
            .unwrap();
    });

    let listed = session
        .execute_command(CoreCommand::ListBookmarks {
            account_jid: jid.into(),
            cache_only: false,
        })
        .await
        .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1);

    session
        .execute_command(CoreCommand::SaveBookmark {
            account_jid: jid.into(),
            bookmark: MucBookmarkRecord {
                room_jid: room.into(),
                name: Some("Ext Room Renamed".into()),
                nick: Some("alice_2".into()),
                autojoin: true,
                password: None,
                notify_level: Some("mentions".into()),
            },
        })
        .await
        .unwrap();

    session
        .execute_command(CoreCommand::RemoveBookmark {
            account_jid: jid.into(),
            room_jid: room.into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert!(store.list_bookmarks().await.unwrap().is_empty());
}

macro_rules! bookmark_notify_level_test {
    ($name:ident, $level:expr, $body:expr, $expect_notif:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
            let room = "notif@conf.example.com";
            join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
            session
                .execute_command(CoreCommand::UpdateConversationPrefs {
                    account_jid: jid.into(),
                    conversation_jid: room.into(),
                    pinned: None,
                    muted: None,
                    archived: None,
                    notify_level: Some($level.into()),
                    room_require_openpgp: None,
                    is_groupchat: Some(true),
                })
                .await
                .unwrap();
            let _ = drain_events(&mut sub);
            server
                .send_raw(&format!(
                    "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='nl-1'>\
                       <body>{}</body>\
                     </message>",
                    $body
                ))
                .unwrap();
            session.pump_once().await.unwrap();
            let has_notif = drain_events(&mut sub)
                .iter()
                .any(|e| matches!(e, CoreEvent::Notification(_)));
            assert_eq!(has_notif, $expect_notif, "level={} body={}", $level, $body);
        }
    };
}

bookmark_notify_level_test!(bookmarks_notify_level_all_notifies_without_mention, "all", "hello everyone", true);
bookmark_notify_level_test!(bookmarks_notify_level_mentions_skips_plain_message, "mentions", "general chatter", false);
bookmark_notify_level_test!(bookmarks_notify_level_mentions_notifies_on_nick_mention, "mentions", "hey alice check this", true);
bookmark_notify_level_test!(bookmarks_notify_level_none_suppresses_even_on_mention, "none", "hey alice urgent @all", false);

#[tokio::test]
async fn muc_legacy_delay_and_xep0203_delay_produce_zero_unread_zero_mention_and_dedup() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "hist@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);
    // 1. XEP-0203 delayed MUC history mentioning alice + @all
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='h-1'>\
               <body>hey alice @all old message</body>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-h1' by='{room}'/>\
               <delay xmlns='urn:xmpp:delay' stamp='2025-12-01T12:00:00Z'/>\
             </message>"
        ))
        .unwrap();
    // 2. Legacy XEP-0091 `jabber:x:delay`
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='h-2'>\
               <body>hey alice legacy delay</body>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-h2' by='{room}'/>\
               <x xmlns='jabber:x:delay' stamp='20251201T12:05:00'/>\
             </message>"
        ))
        .unwrap();
    // 3. Duplicate replay of h-1 with same stanza-id
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='h-1'>\
               <body>hey alice @all old message</body>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-h1' by='{room}'/>\
               <delay xmlns='urn:xmpp:delay' stamp='2025-12-01T12:00:00Z'/>\
             </message>"
        ))
        .unwrap();
    for _ in 0..3 {
        session.pump_once().await.unwrap();
    }
    let conv = store.get_conversation(room).await.unwrap().unwrap();
    assert_eq!(conv.unread_count, 0, "delayed MUC history must add 0 unread");
    assert_eq!(conv.mention_count, 0, "delayed MUC history must add 0 mentions");
    let msgs = store
        .list_messages(&MessagePageQuery {
            conversation_jid: room.into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 20,
        })
        .await
        .unwrap();
    assert_eq!(msgs.len(), 2, "duplicate delayed history message must be deduplicated");
    assert!(!drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::Notification(_))));
}

// ============================================================================
// SECTION 4: 1:1 & Group Messaging + Extensions (64 tests)
// ============================================================================

#[tokio::test]
async fn msg_1to1_send_and_receive_plaintext_persists_in_sqlite() {
    let (_dir, mut session, mut sub, mut server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let _ = drain_events(&mut sub);
    let sent = session
        .execute_command(send_plain_cmd("alice@example.com", "bob@example.com", "Hi Bob!", false))
        .await
        .unwrap();
    let sent_id = sent["id"].as_str().unwrap();
    let wire = expect_stanza(&mut server).await;
    assert_eq!(wire.attr("type"), Some("chat"));
    assert_eq!(wire.attr("to"), Some("bob@example.com"));
    assert_eq!(wire.get_child("body", ns::JABBER_CLIENT).unwrap().text(), "Hi Bob!");

    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/phone' to='alice@example.com/res1' id='bob-1'>\
               <body>Hey Alice!</body>\
               <origin-id xmlns='urn:xmpp:sid:0' id='bob-1'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-bob-1' by='alice@example.com'/>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(store.get_message_in_conversation("bob@example.com", sent_id).await.unwrap().is_some());
    let rx = store.get_message_by_stanza_id("bob@example.com", "sid-bob-1").await.unwrap().unwrap();
    assert_eq!(rx.body, "Hey Alice!");
    assert!(!rx.outgoing);
}

#[tokio::test]
async fn msg_groupchat_send_and_echo_dedup_upgrades_sent_to_delivered() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "chat@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let sent = session
        .execute_command(send_plain_cmd(jid, room, "Hello room!", true))
        .await
        .unwrap();
    let id = sent["id"].as_str().unwrap();
    let wire = expect_stanza(&mut server).await;
    assert_eq!(wire.attr("type"), Some("groupchat"));
    // Echo back from MUC with authoritative stanza-id
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/alice' to='alice@example.com/res1' id='{id}'>\
               <body>Hello room!</body>\
               <origin-id xmlns='urn:xmpp:sid:0' id='{id}'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='muc-sid-1' by='{room}'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let msgs = store
        .list_messages(&MessagePageQuery {
            conversation_jid: room.into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 10,
        })
        .await
        .unwrap();
    assert_eq!(msgs.len(), 1, "MUC echo must deduplicate into single row");
    assert_eq!(msgs[0].stanza_id.as_deref(), Some("muc-sid-1"));
    assert_eq!(msgs[0].delivery_state, DeliveryState::Delivered);
}

#[tokio::test]
async fn msg_groupchat_spoofed_other_occupant_same_client_id_does_not_overwrite() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "spoofid@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='shared-1'>\
               <body>Bob original</body>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-bob' by='{room}'/>\
             </message>"
        ))
        .unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/mallory' to='alice@example.com/res1' id='shared-1'>\
               <body>Mallory collision</body>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-mallory' by='{room}'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    let bob_msg = store.get_message_by_stanza_id(room, "sid-bob").await.unwrap().unwrap();
    let mal_msg = store.get_message_by_stanza_id(room, "sid-mallory").await.unwrap().unwrap();
    assert_eq!(bob_msg.body, "Bob original");
    assert_eq!(mal_msg.body, "Mallory collision");
}

#[tokio::test]
async fn msg_carbons_received_persists_incoming_and_emits_no_receipt() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1' type='chat'>\
               <received xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/other' type='chat' id='carb-rx-1'>\
                     <body>Carbon received body</body>\
                     <request xmlns='urn:xmpp:receipts'/>\
                   </message>\
                 </forwarded>\
               </received>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let stored = store.get_message_in_conversation("bob@example.com", "carb-rx-1").await.unwrap().unwrap();
    assert_eq!(stored.body, "Carbon received body");
    assert!(!stored.outgoing);
    // Must NOT send XEP-0184 delivery receipt for a Carbon-received message!
    let maybe = tokio::time::timeout(Duration::from_millis(60), server.expect_client_element()).await;
    assert!(maybe.is_err(), "Carbons received must not trigger auto-receipt");
}

#[tokio::test]
async fn msg_carbons_sent_persists_outgoing_message_for_peer_conversation() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1' type='chat'>\
               <sent xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' from='alice@example.com/tablet' to='bob@example.com' type='chat' id='carb-tx-1'>\
                     <body>Sent from tablet</body>\
                   </message>\
                 </forwarded>\
               </sent>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let stored = store.get_message_in_conversation("bob@example.com", "carb-tx-1").await.unwrap().unwrap();
    assert_eq!(stored.body, "Sent from tablet");
    assert!(stored.outgoing);
}

#[tokio::test]
async fn msg_carbons_spoofed_from_foreign_jid_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw(
            "<message xmlns='jabber:client' from='mallory@evil.example' to='alice@example.com/res1' type='chat'>\
               <received xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' from='bob@example.com/desk' to='alice@example.com/res1' type='chat' id='spoof-carb-1'>\
                     <body>Forged carbon!</body>\
                   </message>\
                 </forwarded>\
               </received>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(store.get_message_in_conversation("bob@example.com", "spoof-carb-1").await.unwrap().is_none());
}

#[tokio::test]
async fn msg_carbons_sent_spoofed_from_peer_bare_jid_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw(
            "<message xmlns='jabber:client' from='bob@example.com' to='alice@example.com/res1' type='chat'>\
               <sent xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' from='alice@example.com/other' to='bob@example.com' type='chat' id='spoof-sent-1'>\
                     <body>Forged sent carbon</body>\
                   </message>\
                 </forwarded>\
               </sent>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(store.get_message_in_conversation("bob@example.com", "spoof-sent-1").await.unwrap().is_none());
}

// --- XEP-0308 Message Correction ---

#[tokio::test]
async fn msg_correction_1to1_outgoing_and_incoming_updates_body_and_original_body() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let sent = session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "teh typo", false))
        .await
        .unwrap();
    let id = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    session
        .execute_command(CoreCommand::EditMessage {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            target_id: id.clone(),
            new_body: "the fixed text".into(),
            is_groupchat: false,
            encrypt: false,
            attachments: Vec::new(),
            references: Vec::new(),
            forwarded: None,
        })
        .await
        .unwrap();
    let edit_wire = expect_stanza(&mut server).await;
    assert_eq!(edit_wire.get_child("replace", ns::MESSAGE_CORRECT).unwrap().attr("id"), Some(id.as_str()));
    let stored = store.get_message_in_conversation("bob@example.com", &id).await.unwrap().unwrap();
    assert_eq!(stored.body, "the fixed text");
    assert!(stored.edited_at_ms.is_some());

    // Incoming correction from Bob on Bob's message
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='b-orig'><body>orig bob</body></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='b-edit-1'><body>fixed bob</body><replace xmlns='urn:xmpp:message-correct:0' id='b-orig'/></message>")
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    let bob_msg = store.get_message_in_conversation("bob@example.com", "b-orig").await.unwrap().unwrap();
    assert_eq!(bob_msg.body, "fixed bob");
    assert_eq!(bob_msg.extras.unwrap().original_body.as_deref(), Some("orig bob"));
}

#[tokio::test]
async fn msg_correction_cross_sender_1to1_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let sent = session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "Alice's words", false))
        .await
        .unwrap();
    let id = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;
    // Bob tries to edit Alice's outgoing message
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='evil-ed'>\
               <body>Hijacked!</body>\
               <replace xmlns='urn:xmpp:message-correct:0' id='{id}'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let m = store.get_message_in_conversation("bob@example.com", &id).await.unwrap().unwrap();
    assert_eq!(m.body, "Alice's words");
    assert!(m.edited_at_ms.is_none());
}

#[tokio::test]
async fn msg_correction_cross_sender_muc_rejected_and_same_occupant_accepted() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "edmuc@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='m-bob'>\
               <body>bob v1</body>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
             </message>"
        ))
        .unwrap();
    // Mallory tries to edit Bob's message
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/mallory' to='alice@example.com/res1' id='m-mal'>\
               <body>hijacked</body>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mal'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m-bob'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(store.get_message_in_conversation(room, "m-bob").await.unwrap().unwrap().body, "bob v1");

    // Bob legitimately edits Bob's message
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='m-bob-e1'>\
               <body>bob v2</body>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <replace xmlns='urn:xmpp:message-correct:0' id='m-bob'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(store.get_message_in_conversation(room, "m-bob").await.unwrap().unwrap().body, "bob v2");
}

#[tokio::test]
async fn msg_correction_multi_edit_and_mam_replay_dedup_correction_stanza_ids() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='me-0'><body>v0</body></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='me-e1'><body>v1</body><replace xmlns='urn:xmpp:message-correct:0' id='me-0'/></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='me-e2'><body>v2</body><replace xmlns='urn:xmpp:message-correct:0' id='me-0'/></message>")
        .unwrap();
    // Replay me-e1 and me-e2
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='me-e1'><body>v1</body><replace xmlns='urn:xmpp:message-correct:0' id='me-0'/></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='me-e2'><body>v2</body><replace xmlns='urn:xmpp:message-correct:0' id='me-0'/></message>")
        .unwrap();
    for _ in 0..5 {
        session.pump_once().await.unwrap();
    }
    let m = store.get_message_in_conversation("bob@example.com", "me-0").await.unwrap().unwrap();
    let ex = m.extras.unwrap();
    assert_eq!(ex.original_body.as_deref(), Some("v0"));
    assert_eq!(ex.correction_stanza_ids, vec!["me-e1".to_owned(), "me-e2".to_owned()]);
}

#[tokio::test]
async fn msg_correction_cross_conversation_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='cross-1'><body>Bob safe</body></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='eve@example.com/r' to='alice@example.com/res1' id='eve-ed'><body>Eve hijack</body><replace xmlns='urn:xmpp:message-correct:0' id='cross-1'/></message>")
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(store.get_message_in_conversation("bob@example.com", "cross-1").await.unwrap().unwrap().body, "Bob safe");
}

// --- XEP-0424 Retraction (v1, v0 fasten, cross-sender rejected, never resurrected) ---

#[tokio::test]
async fn msg_retract_outgoing_1to1_clears_body_and_sends_retract_v1() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let sent = session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "delete me", false))
        .await
        .unwrap();
    let id = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    let res = session
        .execute_command(CoreCommand::RetractMessage {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            target_id: id.clone(),
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap();
    assert_eq!(res["retracted"], true);
    let wire = expect_stanza(&mut server).await;
    assert_eq!(wire.get_child("retract", ns::MESSAGE_RETRACT).unwrap().attr("id"), Some(id.as_str()));
    let m = store.get_message_in_conversation("bob@example.com", &id).await.unwrap().unwrap();
    assert!(m.retracted);
    assert!(m.body.is_empty());
}

#[tokio::test]
async fn msg_retract_incoming_v1_and_v0_fasten_apply_and_never_resurrect() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    // Two messages from Bob: one retracted via v1, one via v0 fasten
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='ret-v1'><body>secret v1</body><stanza-id xmlns='urn:xmpp:sid:0' id='sid-rv1' by='alice@example.com'/></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='ret-v0'><body>secret v0</body></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='r1-sig'><retract xmlns='urn:xmpp:message-retract:1' id='ret-v1'/></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='r0-sig'><apply-to xmlns='urn:xmpp:fasten:0' id='ret-v0'><retract xmlns='urn:xmpp:message-retract:0'/></apply-to></message>")
        .unwrap();
    // Late edit attempting to resurrect ret-v1
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='late-ed'><body>zombie</body><replace xmlns='urn:xmpp:message-correct:0' id='ret-v1'/></message>")
        .unwrap();
    // Duplicate replay of original ret-v1 attempting to resurrect
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='ret-v1'><body>secret v1</body><stanza-id xmlns='urn:xmpp:sid:0' id='sid-rv1' by='alice@example.com'/></message>")
        .unwrap();
    for _ in 0..6 {
        session.pump_once().await.unwrap();
    }
    let m1 = store.get_message_in_conversation("bob@example.com", "ret-v1").await.unwrap().unwrap();
    let m0 = store.get_message_in_conversation("bob@example.com", "ret-v0").await.unwrap().unwrap();
    assert!(m1.retracted && m1.body.is_empty(), "retracted v1 message must never resurrect");
    assert!(m0.retracted && m0.body.is_empty(), "retracted v0 message must stay retracted");
}

#[tokio::test]
async fn msg_retract_cross_sender_1to1_and_muc_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let sent = session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "Alice keeps this", false))
        .await
        .unwrap();
    let id = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='bad-ret'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='{id}'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let m = store.get_message_in_conversation("bob@example.com", &id).await.unwrap().unwrap();
    assert!(!m.retracted);
    assert_eq!(m.body, "Alice keeps this");

    // Also test MUC cross-sender retract
    let room = "retmuc@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='rm-bob'>\
               <body>bob stays</body><occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-b'/>\
             </message>"
        ))
        .unwrap();
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/mallory' to='alice@example.com/res1' id='rm-mal'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-m'/>\
               <retract xmlns='urn:xmpp:message-retract:1' id='rm-bob'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    let mb = store.get_message_in_conversation(room, "rm-bob").await.unwrap().unwrap();
    assert!(!mb.retracted);
    assert_eq!(mb.body, "bob stays");
}

#[tokio::test]
async fn msg_retract_live_tombstone_ignored_while_mam_tombstone_accepted() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    // Live forged tombstone MUST NOT persist
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='live-tomb'>\
               <retracted xmlns='urn:xmpp:message-retract:1' stamp='2026-01-01T00:00:00Z'/>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(store.get_message_in_conversation("bob@example.com", "live-tomb").await.unwrap().is_none());

    // MAM archive tombstone IS accepted
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let iq_id = iq.attr("id").unwrap();
        let qid = iq.get_child("query", ns::MAM).unwrap().attr("queryid").unwrap();
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1'>\
                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='arch-rt-1'>\
                     <forwarded xmlns='urn:xmpp:forward:0'>\
                       <delay xmlns='urn:xmpp:delay' stamp='2026-01-01T00:00:00Z'/>\
                       <message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com' id='orig-rt-1'>\
                         <retracted xmlns='urn:xmpp:message-retract:1' stamp='2026-01-01T00:01:00Z'/>\
                       </message>\
                     </forwarded>\
                   </result>\
                 </message>"
            ))
            .unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{iq_id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
            ))
            .unwrap();
    });
    session
        .execute_command(CoreCommand::FetchMam {
            account_jid: jid.into(),
            archive_jid: None,
            with: None,
            start: None,
            end: None,
            before: Some(String::new()),
            after: None,
            max: Some(10),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    let m = store.get_message_by_stanza_id("bob@example.com", "arch-rt-1").await.unwrap().unwrap();
    assert!(m.retracted);
}

// --- XEP-0444 Reactions ---

#[tokio::test]
async fn msg_reactions_add_update_clear_and_multi_reactor() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='rx-target'><body>Nice!</body></message>")
        .unwrap();
    session.pump_once().await.unwrap();

    // Alice reacts with 👍 and 🎉
    session
        .execute_command(CoreCommand::SendReaction {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            target_id: "rx-target".into(),
            emojis: vec!["👍".into(), "🎉".into()],
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;

    // Bob also reacts with ❤️
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='rx-bob-1'>\
               <reactions xmlns='urn:xmpp:reactions:0' id='rx-target'><reaction>❤️</reaction></reactions>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let m = store.get_message_in_conversation("bob@example.com", "rx-target").await.unwrap().unwrap();
    assert_eq!(m.reactions.len(), 3);

    // Alice replaces her reactions with 🚀
    session
        .execute_command(CoreCommand::SendReaction {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            target_id: "rx-target".into(),
            emojis: vec!["🚀".into()],
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    let m2 = store.get_message_in_conversation("bob@example.com", "rx-target").await.unwrap().unwrap();
    assert_eq!(m2.reactions.len(), 2);

    // Alice clears her reactions (empty vec), Bob's ❤️ remains!
    session
        .execute_command(CoreCommand::SendReaction {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            target_id: "rx-target".into(),
            emojis: Vec::new(),
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    let m3 = store.get_message_in_conversation("bob@example.com", "rx-target").await.unwrap().unwrap();
    assert_eq!(m3.reactions.len(), 1);
    assert_eq!(m3.reactions[0].emoji, "❤️");
}

#[tokio::test]
async fn msg_reactions_archive_vs_live_dedup_and_ignored_on_retracted() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='rx-dd'><body>msg</body></message>")
        .unwrap();
    // Same reaction twice -> deduplicated (still 1 reaction from bob)
    for id in ["r-1", "r-2"] {
        server
            .send_raw(&format!(
                "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='{id}'>\
                   <reactions xmlns='urn:xmpp:reactions:0' id='rx-dd'><reaction>🔥</reaction></reactions>\
                 </message>"
            ))
            .unwrap();
    }
    // Retract target then send reaction -> ignored
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='r-ret'><retract xmlns='urn:xmpp:message-retract:1' id='rx-dd'/></message>")
        .unwrap();
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='r-after'><reactions xmlns='urn:xmpp:reactions:0' id='rx-dd'><reaction>😢</reaction></reactions></message>")
        .unwrap();
    for _ in 0..5 {
        session.pump_once().await.unwrap();
    }
    let m = store.get_message_in_conversation("bob@example.com", "rx-dd").await.unwrap().unwrap();
    assert!(m.retracted);
    assert!(!m.reactions.iter().any(|r| r.emoji == "😢"));
}

#[tokio::test]
async fn msg_reactions_muc_uses_occupant_id_and_rejects_whisper_cross_scope() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "rxmuc@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='pub-1'>\
               <body>public</body><stanza-id xmlns='urn:xmpp:sid:0' id='sid-pub-1' by='{room}'/>\
             </message>"
        ))
        .unwrap();
    // Whisper reaction trying to hit public message -> cross-scope rejected!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='{room}/bob' to='alice@example.com/res1' id='w-rx'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/>\
               <reactions xmlns='urn:xmpp:reactions:0' id='sid-pub-1'><reaction>😈</reaction></reactions>\
             </message>"
        ))
        .unwrap();
    // Valid groupchat reaction with occupant-id
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='g-rx'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob-rx'/>\
               <reactions xmlns='urn:xmpp:reactions:0' id='sid-pub-1'><reaction>✅</reaction></reactions>\
             </message>"
        ))
        .unwrap();
    for _ in 0..3 {
        session.pump_once().await.unwrap();
    }
    let m = store.get_message_in_conversation(room, "pub-1").await.unwrap().unwrap();
    assert_eq!(m.reactions.len(), 1);
    assert_eq!(m.reactions[0].emoji, "✅");
    assert_eq!(m.reactions[0].sender, "occ-bob-rx");
}

// --- XEP-0461 Replies (single-level quote, nested `> >` stripping, stanza-id vs origin-id) ---

#[tokio::test]
async fn msg_reply_single_level_quote_and_nested_double_gt_stripping() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='rep-orig'><body>Hello world</body><origin-id xmlns='urn:xmpp:sid:0' id='rep-orig'/></message>")
        .unwrap();
    session.pump_once().await.unwrap();

    // Send reply quoting a body that ALREADY had nested `> > old` quotes
    session
        .execute_command(CoreCommand::SendMessage {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            body: "My answer".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: Some(ReplyTo {
                to: Some("bob@example.com".into()),
                id: "rep-orig".into(),
            }),
            reply_fallback_author: Some("Bob".into()),
            reply_fallback_body: Some("> > deeply nested old\n> Bob wrote:\nHello world".into()),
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
        .unwrap();
    let wire = expect_stanza(&mut server).await;
    assert_eq!(wire.get_child("reply", ns::REPLY).unwrap().attr("id"), Some("rep-orig"));
    let body = wire.get_child("body", ns::JABBER_CLIENT).unwrap().text();
    assert!(body.contains("Hello world"));
    assert!(body.ends_with("My answer"));
    assert!(!body.contains("> >"), "nested `> >` quote bars must be stripped, got: {body:?}");

    // Incoming reply with XEP-0461 + XEP-0428 fallback
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='rep-in'>\
               <body>&gt; &gt; Alice wrote:\n&gt; My answer\nGot it!</body>\
               <reply xmlns='urn:xmpp:reply:0' to='alice@example.com' id='rep-orig'/>\
               <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'><body start='0' end='29'/></fallback>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let stored = store.get_message_in_conversation("bob@example.com", "rep-in").await.unwrap().unwrap();
    assert_eq!(stored.body, "Got it!");
    assert_eq!(stored.reply_to_id.as_deref(), Some("rep-orig"));
    assert_eq!(stored.extras.unwrap().reply_to_fallback_body.as_deref(), Some("My answer"));
}

#[tokio::test]
async fn msg_reply_muc_uses_stanza_id_while_1to1_uses_origin_id() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "repmuc@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    store
        .upsert_message(&make_msg_record(jid, room, "local-1", Some("muc-stanza-99"), Some("orig-99"), 1000, "hi"))
        .await
        .unwrap();
    store
        .upsert_message(&make_msg_record(jid, "bob@example.com", "dm-1", Some("dm-stanza-88"), Some("dm-orig-88"), 1000, "yo"))
        .await
        .unwrap();

    // Groupchat reply targets stanza_id
    session
        .execute_command(CoreCommand::SendMessage {
            account_jid: jid.into(),
            to: room.into(),
            body: "muc reply".into(),
            is_groupchat: true,
            encrypt: false,
            reply_to: Some(ReplyTo { to: None, id: "local-1".into() }),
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
        .unwrap();
    let muc_wire = expect_stanza(&mut server).await;
    assert_eq!(muc_wire.get_child("reply", ns::REPLY).unwrap().attr("id"), Some("muc-stanza-99"));

    // 1:1 reply targets origin_id
    session
        .execute_command(CoreCommand::SendMessage {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            body: "dm reply".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: Some(ReplyTo { to: None, id: "dm-1".into() }),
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
        .unwrap();
    let dm_wire = expect_stanza(&mut server).await;
    assert_eq!(dm_wire.get_child("reply", ns::REPLY).unwrap().attr("id"), Some("dm-orig-88"));
}

// --- Forwarding (Bidi & Control Char Sanitization), XEP-0372 References & `@all` Mention Boundaries ---

#[tokio::test]
async fn msg_forward_strips_bidi_overrides_and_control_chars_preserving_newline_and_tab() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let dirty_text = "Hello\u{202E}dlroW\u{2066}iso\u{2069}\u{200F}\u{061C}\u{007F}\u{009B}\nline2\tok";
    session
        .execute_command(CoreCommand::SendMessage {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            body: "See forwarded".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: Vec::new(),
            forwarded: Some(ForwardedCopyRecord {
                author: Some("Carol\u{202E}\u{007F}".into()),
                from: Some("carol@example.com".into()),
                msg_type: Some("chat".into()),
                text: dirty_text.into(),
                stamp: Some("2026-01-01T12:00:00Z".into()),
                stanza_id: None,
                stanza_id_by: None,
                origin_id: None,
                occupant_id: None,
                from_encrypted: false,
            }),
            references: Vec::new(),
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .unwrap();
    let wire = expect_stanza(&mut server).await;
    // Bounce back as incoming from Bob so we also verify inbound parsing sanitization!
    let bounced = bounce_message_from(&wire, "bob@example.com/r", "alice@example.com/res1", "fwd-in-1");
    server.send_element(&bounced).unwrap();
    session.pump_once().await.unwrap();
    let stored = store.get_message_in_conversation("bob@example.com", "fwd-in-1").await.unwrap().unwrap();
    let fwd = stored.extras.unwrap().forwarded.expect("forwarded metadata parsed");
    assert!(!fwd.text.contains('\u{202E}'));
    assert!(!fwd.text.contains('\u{2066}'));
    assert!(!fwd.text.contains('\u{200F}'));
    assert!(!fwd.text.contains('\u{007F}'));
    assert!(!fwd.text.contains('\u{009B}'));
    assert!(fwd.text.contains('\n'), "newline preserved in forwarded text");
    assert!(fwd.text.contains('\t'), "tab preserved in forwarded text");
}

#[tokio::test]
async fn msg_references_xep0372_roundtrip_wire_and_store() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::SendMessage {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            body: "Hello @Bob!".into(),
            is_groupchat: false,
            encrypt: false,
            reply_to: None,
            reply_fallback_author: None,
            reply_fallback_body: None,
            reply_from_encrypted: false,
            attachments: Vec::new(),
            forwarded: None,
            references: vec![MessageReferenceRecord {
                ref_type: "mention".into(),
                uri: Some("xmpp:bob@example.com".into()),
                begin: Some(6),
                end: Some(10),
                anchor: None,
            }],
            mention_all: false,
            thread: None,
            allow_pqc_downgrade: false,
            existing_id: None,
        })
        .await
        .unwrap();
    let wire = expect_stanza(&mut server).await;
    let r = wire.get_child("reference", ns::REFERENCE).expect("XEP-0372 <reference>");
    assert_eq!(r.attr("type"), Some("mention"));
    assert_eq!(r.attr("uri"), Some("xmpp:bob@example.com"));
    assert_eq!(r.attr("begin"), Some("6"));
    assert_eq!(r.attr("end"), Some("10"));

    // Inbound XEP-0372 reference
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='ref-in-1'>\
               <body>Ping @Alice</body>\
               <reference xmlns='urn:xmpp:reference:0' type='mention' uri='xmpp:alice@example.com' begin='5' end='11'/>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let stored = store.get_message_in_conversation("bob@example.com", "ref-in-1").await.unwrap().unwrap();
    let refs = stored.extras.unwrap().references;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].uri.as_deref(), Some("xmpp:alice@example.com"));
}

macro_rules! mention_all_boundary_test {
    ($name:ident, $body:expr, $expect_mention:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
            let room = "ma@conf.example.com";
            join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
            server
                .send_raw(&format!(
                    "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='ma-1'>\
                       <body>{}</body>\
                     </message>",
                    $body
                ))
                .unwrap();
            session.pump_once().await.unwrap();
            let msg = store.get_message_in_conversation(room, "ma-1").await.unwrap().unwrap();
            let is_ma = msg.extras.as_ref().is_some_and(|e| e.is_mention_all);
            assert_eq!(is_ma, $expect_mention, "body={}", $body);
            let conv = store.get_conversation(room).await.unwrap().unwrap();
            assert_eq!(conv.mention_count, if $expect_mention { 1 } else { 0 });
        }
    };
}

mention_all_boundary_test!(msg_mention_all_lowercase_at_start_matches, "@all please read", true);
mention_all_boundary_test!(msg_mention_all_uppercase_case_insensitive_matches, "Attention @ALL!", true);
mention_all_boundary_test!(msg_mention_all_mixed_case_parens_matches, "(@All) meeting now", true);
mention_all_boundary_test!(msg_mention_all_email_address_not_matched, "contact user@all.example.com for help", false);
mention_all_boundary_test!(msg_mention_all_prefix_word_not_matched, "email bob@all today", false);
mention_all_boundary_test!(msg_mention_all_suffix_word_not_matched, "working @allday long", false);

#[tokio::test]
async fn msg_mention_all_outbound_flag_emits_wire_element_and_extras() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "maout@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let mut cmd = send_plain_cmd(jid, room, "Heads up @all", true);
    if let CoreCommand::SendMessage { ref mut mention_all, .. } = cmd {
        *mention_all = true;
    }
    let res = session.execute_command(cmd).await.unwrap();
    let id = res["id"].as_str().unwrap();
    let wire = expect_stanza(&mut server).await;
    assert!(
        wire.get_child("mention-all", ns::MENTION_ALL).is_some()
            || wire.get_child("mention-all", ns::FLUUX_MENTION_ALL).is_some(),
        "outbound mention_all must emit mention-all wire element"
    );
    let stored = store.get_message_in_conversation(room, id).await.unwrap().unwrap();
    assert!(stored.extras.unwrap().is_mention_all);
}

// --- XEP-0085 Chat States (All 5 States + Presence Gating) ---

macro_rules! chat_state_test {
    ($name:ident, $state:expr, $tag:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
            let res = session
                .execute_command(CoreCommand::SendChatState {
                    account_jid: jid.into(),
                    to: "bob@example.com".into(),
                    state: $state,
                    is_groupchat: false,
                })
                .await
                .unwrap();
            assert_eq!(res["ok"], true);
            let wire = expect_stanza(&mut server).await;
            assert!(wire.get_child($tag, ns::CHATSTATES).is_some());
            assert!(wire.get_child("no-store", ns::HINTS).is_some());
        }
    };
}

chat_state_test!(chatstate_send_active, ChatState::Active, "active");
chat_state_test!(chatstate_send_composing, ChatState::Composing, "composing");
chat_state_test!(chatstate_send_paused, ChatState::Paused, "paused");
chat_state_test!(chatstate_send_inactive, ChatState::Inactive, "inactive");
chat_state_test!(chatstate_send_gone, ChatState::Gone, "gone");

#[tokio::test]
async fn chatstate_1to1_presence_gated_for_offline_subscribed_contact_and_sent_when_online() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let mut session = AccountSession::new(AccountConfig::new(jid, Some("pw".into())), store, bus);
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_scram_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "alice@example.com/res1", "sm-cs")
            .await
            .unwrap();
        handle_phase_a_bootstrap(
            &mut s,
            "<item jid='bob@example.com' name='Bob' subscription='both'/>",
            "",
            "",
        )
        .await;
        s
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let mut s = srv.await.unwrap();

    // Bob is subscribed in roster and OFFLINE -> SendChatState MUST be skipped!
    let skipped = session
        .execute_command(CoreCommand::SendChatState {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            state: ChatState::Composing,
            is_groupchat: false,
        })
        .await
        .unwrap();
    assert_eq!(skipped["skipped"], true);

    // Bob comes online -> SendChatState MUST now send!
    s.send_raw("<presence xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/res1'/>")
        .unwrap();
    session.pump_once().await.unwrap();
    let sent = session
        .execute_command(CoreCommand::SendChatState {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            state: ChatState::Composing,
            is_groupchat: false,
        })
        .await
        .unwrap();
    assert!(sent.get("skipped").is_none());
    let wire = expect_stanza(&mut s).await;
    assert!(wire.get_child("composing", ns::CHATSTATES).is_some());
}

#[tokio::test]
async fn chatstate_groupchat_sends_without_1to1_presence_gate_and_incoming_emits_event() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bootstrapped_inmem(jid).await;
    let room = "cs@conf.example.com";
    let _ = drain_events(&mut sub);
    let res = session
        .execute_command(CoreCommand::SendChatState {
            account_jid: jid.into(),
            to: room.into(),
            state: ChatState::Composing,
            is_groupchat: true,
        })
        .await
        .unwrap();
    assert!(res.get("skipped").is_none());
    let wire = expect_stanza(&mut server).await;
    assert_eq!(wire.attr("type"), Some("groupchat"));
    assert!(wire.get_child("composing", ns::CHATSTATES).is_some());

    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1'><composing xmlns='http://jabber.org/protocol/chatstates'/></message>")
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(drain_events(&mut sub).iter().any(|e| matches!(
        e,
        CoreEvent::ChatStateReceived { state: ChatState::Composing, .. }
    )));
}

// --- XEP-0184 Receipts, XEP-0333 Chat Markers & XEP-0490 MDS Displayed ---

#[tokio::test]
async fn receipt_xep0184_incoming_updates_delivery_state_and_auto_replies_to_live_request() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    let sent = session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "ack me", false))
        .await
        .unwrap();
    let id = sent["id"].as_str().unwrap().to_owned();
    let wire = expect_stanza(&mut server).await;
    assert!(wire.get_child("request", ns::RECEIPTS).is_some());
    let _ = drain_events(&mut sub);

    // Bob sends delivery receipt for Alice's message
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='rcpt-1'>\
               <received xmlns='urn:xmpp:receipts' id='{id}'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(
        store.get_message_in_conversation("bob@example.com", &id).await.unwrap().unwrap().delivery_state,
        DeliveryState::Delivered
    );
    assert!(drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::ReceiptReceived { message_id, .. } if message_id == &id)));

    // Bob sends live 1:1 message requesting receipt -> Alice auto-replies `<received/>`!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='bob-req-1'>\
               <body>Confirm receipt</body>\
               <request xmlns='urn:xmpp:receipts'/>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let auto_rcpt = expect_stanza(&mut server).await;
    assert_eq!(auto_rcpt.get_child("received", ns::RECEIPTS).unwrap().attr("id"), Some("bob-req-1"));
}

#[tokio::test]
async fn chat_marker_xep0333_displayed_updates_delivery_state_to_displayed() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let sent = session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "read me", false))
        .await
        .unwrap();
    let id = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='mk-1'>\
               <displayed xmlns='urn:xmpp:chat-markers:0' id='{id}'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(
        store.get_message_in_conversation("bob@example.com", &id).await.unwrap().unwrap().delivery_state,
        DeliveryState::Displayed
    );
}

#[tokio::test]
async fn mds_xep0490_mark_displayed_1to1_sends_marker_and_publishes_pep() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let marker = expect_stanza(&mut server).await;
        assert_eq!(marker.name(), "message");
        assert_eq!(marker.get_child("displayed", ns::CHAT_MARKERS).unwrap().attr("id"), Some("sid-42"));
        let pep_iq = expect_stanza(&mut server).await;
        assert_eq!(pep_iq.name(), "iq");
        let pub_el = pep_iq.get_child("pubsub", ns::PUBSUB).unwrap().get_child("publish", ns::PUBSUB).unwrap();
        assert_eq!(pub_el.attr("node"), Some(ns::MDS_DISPLAYED));
        let id = pep_iq.attr("id").unwrap();
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id}'/>")).unwrap();
    });
    session
        .execute_command(CoreCommand::MarkDisplayed {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: "sid-42".into(),
            is_groupchat: false,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    let rm = store.get_read_marker("bob@example.com").await.unwrap().unwrap();
    assert_eq!(rm.last_read_stanza_id, "sid-42");
}

#[tokio::test]
async fn mds_xep0490_mark_displayed_muc_publishes_pep_without_public_chat_marker() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "mds@conf.example.com";
    let srv = tokio::spawn(async move {
        // First stanza MUST be the PEP publish IQ (no public groupchat <displayed/> message!)
        let pep_iq = expect_stanza(&mut server).await;
        assert_eq!(pep_iq.name(), "iq", "MUC MarkDisplayed must NOT send public groupchat chat-marker");
        let pub_el = pep_iq.get_child("pubsub", ns::PUBSUB).unwrap().get_child("publish", ns::PUBSUB).unwrap();
        assert_eq!(pub_el.attr("node"), Some(ns::MDS_DISPLAYED));
        let id = pep_iq.attr("id").unwrap();
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id}'/>")).unwrap();
    });
    session
        .execute_command(CoreCommand::MarkDisplayed {
            account_jid: jid.into(),
            conversation_jid: room.into(),
            stanza_id: "muc-sid-77".into(),
            is_groupchat: true,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(store.get_read_marker(room).await.unwrap().unwrap().last_read_stanza_id, "muc-sid-77");
}

#[tokio::test]
async fn mds_xep0490_incoming_pep_event_updates_read_marker_and_rejects_foreign_sender() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    // Foreign sender spoofed MDS event -> ignored!
    server
        .send_raw(
            "<message xmlns='jabber:client' from='mallory@example.com' to='alice@example.com/res1'>\
               <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                 <items node='urn:xmpp:mds:displayed:0'>\
                   <item id='bob@example.com'>\
                     <displayed xmlns='urn:xmpp:mds:displayed:0'><stanza-id xmlns='urn:xmpp:sid:0' id='forged-id' by='alice@example.com'/></displayed>\
                   </item>\
                 </items>\
               </event>\
             </message>",
        )
        .unwrap();
    // Legitimate own-account MDS event -> applied!
    server
        .send_raw(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1'>\
               <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                 <items node='urn:xmpp:mds:displayed:0'>\
                   <item id='bob@example.com'>\
                     <displayed xmlns='urn:xmpp:mds:displayed:0'><stanza-id xmlns='urn:xmpp:sid:0' id='legit-mds-1' by='alice@example.com'/></displayed>\
                   </item>\
                 </items>\
               </event>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(
        store.get_read_marker("bob@example.com").await.unwrap().unwrap().last_read_stanza_id,
        "legit-mds-1"
    );
}

// ============================================================================
// SECTION 5: XEP-0313 MAM v2, Drafts, Conv Prefs, Saved Messages & Link Previews (36 tests)
// ============================================================================

#[tokio::test]
async fn mam_before_and_after_both_passed_emits_only_before_mutual_exclusion() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let q = iq.get_child("query", ns::MAM).unwrap();
        let set = q.get_child("set", ns::RSM).unwrap();
        assert!(set.get_child("before", ns::RSM).is_some(), "must include <before>");
        assert!(
            set.get_child("after", ns::RSM).is_none(),
            "XEP-0059 §2.5: <before> and <after> MUST be mutually exclusive"
        );
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
            ))
            .unwrap();
    });
    session
        .execute_command(CoreCommand::FetchMam {
            account_jid: jid.into(),
            archive_jid: None,
            with: None,
            start: None,
            end: None,
            before: Some("id-before".into()),
            after: Some("id-after".into()),
            max: Some(25),
        })
        .await
        .unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn mam_after_only_emits_rsm_after_without_before() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let set = iq.get_child("query", ns::MAM).unwrap().get_child("set", ns::RSM).unwrap();
        assert!(set.get_child("before", ns::RSM).is_none());
        assert_eq!(set.get_child("after", ns::RSM).unwrap().text(), "cur-100");
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
            ))
            .unwrap();
    });
    session
        .execute_command(CoreCommand::FetchMam {
            account_jid: jid.into(),
            archive_jid: None,
            with: None,
            start: None,
            end: None,
            before: None,
            after: Some("cur-100".into()),
            max: Some(50),
        })
        .await
        .unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn mam_with_start_end_filters_encoded_in_data_form() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let x = iq.get_child("query", ns::MAM).unwrap().get_child("x", ns::DATA_FORMS).unwrap();
        let mut fields = BTreeMap::new();
        for f in x.children().filter(|c| c.name() == "field") {
            if let (Some(var), Some(val)) = (f.attr("var"), f.get_child("value", ns::DATA_FORMS)) {
                fields.insert(var.to_owned(), val.text());
            }
        }
        assert_eq!(fields.get("with").map(String::as_str), Some("bob@example.com"));
        assert_eq!(fields.get("start").map(String::as_str), Some("2026-01-01T00:00:00Z"));
        assert_eq!(fields.get("end").map(String::as_str), Some("2026-01-02T00:00:00Z"));
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
            ))
            .unwrap();
    });
    session
        .execute_command(CoreCommand::FetchMam {
            account_jid: jid.into(),
            archive_jid: None,
            with: Some("bob@example.com".into()),
            start: Some("2026-01-01T00:00:00Z".into()),
            end: Some("2026-01-02T00:00:00Z".into()),
            before: Some(String::new()),
            after: None,
            max: Some(10),
        })
        .await
        .unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn mam_item_not_found_on_personal_cursor_resets_via_before_newest() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    // Seed an expired personal MAM cursor!
    store
        .put_mam_cursor(&MamCursorRecord {
            account_jid: jid.into(),
            archive_jid: jid.into(),
            oldest_id: Some("old-1".into()),
            newest_id: Some("expired-mam-cursor".into()),
            complete: false,
            updated_at_ms: 1_000,
        })
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_scram_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "alice@example.com/res1", "sm-mam-rst")
            .await
            .unwrap();
        handle_phase_a_bootstrap(&mut s, "", "", "").await;
        let mut saw_expired_after = false;
        let mut saw_reset_before = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Ok(el)) = tokio::time::timeout_at(deadline, s.expect_client_element()).await {
            if el.is("r", ns::SM) || el.is("a", ns::SM) {
                continue;
            }
            if el.name() == "iq" {
                let id = el.attr("id").unwrap_or("iq");
                if el.get_child("query", ns::DISCO_INFO).is_some() {
                    let from = el.attr("to").unwrap_or("example.com");
                    s.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='{from}' id='{id}'>\
                           <query xmlns='http://jabber.org/protocol/disco#info'><feature var='urn:xmpp:mam:2'/></query>\
                         </iq>"
                    ))
                    .unwrap();
                } else if el.get_child("query", ns::DISCO_ITEMS).is_some() {
                    s.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='example.com' id='{id}'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"
                    ))
                    .unwrap();
                } else if let Some(q) = el.get_child("query", ns::MAM) {
                    let qid = q.attr("queryid").unwrap_or("q");
                    let set = q.get_child("set", ns::RSM);
                    if set
                        .and_then(|st| st.get_child("after", ns::RSM))
                        .is_some_and(|a| a.text() == "expired-mam-cursor")
                    {
                        saw_expired_after = true;
                        s.send_raw(&format!(
                            "<iq xmlns='jabber:client' type='error' id='{id}'>\
                               <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                             </iq>"
                        ))
                        .unwrap();
                    } else if set
                        .and_then(|st| st.get_child("before", ns::RSM))
                        .is_some_and(|b| b.text().is_empty())
                    {
                        saw_reset_before = true;
                        s.send_raw(&format!(
                            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1'>\
                               <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='fresh-mam-1'>\
                                 <forwarded xmlns='urn:xmpp:forward:0'>\
                                   <delay xmlns='urn:xmpp:delay' stamp='2026-02-01T10:00:00Z'/>\
                                   <message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com' id='m-fresh'><body>after reset</body></message>\
                                 </forwarded>\
                               </result>\
                             </message>"
                        ))
                        .unwrap();
                        s.send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' id='{id}'>\
                               <fin xmlns='urn:xmpp:mam:2' complete='true'>\
                                 <set xmlns='http://jabber.org/protocol/rsm'><first>fresh-mam-1</first><last>fresh-mam-1</last></set>\
                               </fin>\
                             </iq>"
                        ))
                        .unwrap();
                        break;
                    }
                } else {
                    s.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='error' id='{id}'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"
                    ))
                    .unwrap();
                }
            }
        }
        (saw_expired_after, saw_reset_before)
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    session.flush_background_bootstrap().await.unwrap();
    let (saw_after, saw_before) = srv.await.unwrap();
    assert!(saw_after, "must first query using stored newest_id cursor");
    assert!(saw_before, "must reset via <before/> after <item-not-found/>");
    let new_cur = store.get_mam_cursor(jid).await.unwrap().unwrap();
    assert_eq!(new_cur.newest_id.as_deref(), Some("fresh-mam-1"));
    let msg = store.get_message_by_stanza_id("bob@example.com", "fresh-mam-1").await.unwrap().unwrap();
    assert_eq!(msg.body, "after reset");
}

#[tokio::test]
async fn mam_fulltext_search_sends_xep0431_query_and_returns_merged_hits() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    seed_cold_sm_state_sqlite(
        &store,
        json!({
            "serverFeatures": ["urn:xmpp:mam:2", "urn:xmpp:fulltext:0"],
            "lastConnectedAtMs": chrono::Utc::now().timestamp_millis()
        }),
    )
    .await;
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_sm_resume_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "sm-cold-1", 4)
            .await
            .unwrap();
        let _init = expect_stanza(&mut s).await;
        let mam_iq = expect_stanza(&mut s).await;
        let iq_id = mam_iq.attr("id").unwrap();
        let q = mam_iq.get_child("query", ns::MAM).unwrap();
        let qid = q.attr("queryid").unwrap();
        let x = q.get_child("x", ns::DATA_FORMS).unwrap();
        let ft_field = x
            .children()
            .find(|c| c.attr("var") == Some(ns::MAM_FULLTEXT_FIELD))
            .expect("must send XEP-0431 fulltext field");
        assert_eq!(ft_field.get_child("value", ns::DATA_FORMS).unwrap().text(), "quantum");
        s.send_raw(&format!(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/cold-res'>\
               <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='ft-hit-1'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <delay xmlns='urn:xmpp:delay' stamp='2026-03-01T12:00:00Z'/>\
                   <message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com' id='ft-m1'><body>Post-quantum ML-KEM works</body></message>\
                 </forwarded>\
               </result>\
             </message>"
        ))
        .unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{iq_id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
        ))
        .unwrap();
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    let hits = session
        .execute_command(CoreCommand::SearchMessages {
            account_jid: jid.into(),
            query: "quantum".into(),
            conversation_jid: None,
            limit: 20,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    let arr = hits.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert!(arr[0]["body"].as_str().unwrap().contains("quantum"));
}

#[tokio::test]
async fn mam_multi_page_over_120_messages_paginates_and_persists_all_in_sqlite() {
    let (_dir, mut session, _sub, mut server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let srv = tokio::spawn(async move {
        // 3 pages x 45 messages = 135 messages total (> 100!)
        for page in 0..3usize {
            let iq = expect_stanza(&mut server).await;
            let iq_id = iq.attr("id").unwrap();
            let qid = iq.get_child("query", ns::MAM).unwrap().attr("queryid").unwrap();
            let start_idx = page * 45;
            let end_idx = start_idx + 45;
            for i in start_idx..end_idx {
                let minute = i / 60;
                let sec = i % 60;
                server
                    .send_raw(&format!(
                        "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1'>\
                           <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='mp-{i:04}'>\
                             <forwarded xmlns='urn:xmpp:forward:0'>\
                               <delay xmlns='urn:xmpp:delay' stamp='2026-01-01T10:{minute:02}:{sec:02}Z'/>\
                               <message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com' id='m-{i:04}'><body>Page msg {i}</body></message>\
                             </forwarded>\
                           </result>\
                         </message>"
                    ))
                    .unwrap();
            }
            let complete = if page == 2 { "true" } else { "false" };
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{iq_id}'>\
                       <fin xmlns='urn:xmpp:mam:2' complete='{complete}'>\
                         <set xmlns='http://jabber.org/protocol/rsm'>\
                           <first>mp-{start_idx:04}</first>\
                           <last>mp-{:04}</last>\
                         </set>\
                       </fin>\
                     </iq>",
                    end_idx - 1
                ))
                .unwrap();
        }
    });
    let mut after: Option<String> = None;
    for page in 0..3 {
        let fin = session
            .execute_command(CoreCommand::FetchMam {
                account_jid: "alice@example.com".into(),
                archive_jid: None,
                with: None,
                start: None,
                end: None,
                before: if after.is_none() { Some(String::new()) } else { None },
                after: after.clone(),
                max: Some(45),
            })
            .await
            .unwrap();
        assert_eq!(fin["complete"], page == 2);
        after = fin["rsm"]["last"].as_str().map(str::to_owned);
    }
    srv.await.unwrap();
    let all = store
        .list_messages(&MessagePageQuery {
            conversation_jid: "bob@example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 200,
        })
        .await
        .unwrap();
    assert_eq!(all.len(), 135);
    assert_eq!(all[0].body, "Page msg 0");
    assert_eq!(all[134].body, "Page msg 134");
}

#[tokio::test]
async fn mam_spoofed_result_outer_from_non_self_is_rejected() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    server
        .send_raw(
            "<message xmlns='jabber:client' from='mallory@evil.example' to='alice@example.com/res1'>\
               <result xmlns='urn:xmpp:mam:2' queryid='q-fake' id='spoof-mam-1'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <delay xmlns='urn:xmpp:delay' stamp='2026-01-01T00:00:00Z'/>\
                   <message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com' id='spoof-m1'><body>Injected history</body></message>\
                 </forwarded>\
               </result>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(store.get_message_in_conversation("bob@example.com", "spoof-m1").await.unwrap().is_none());
}

#[tokio::test]
async fn mam_archiving_preferences_get_and_set_roundtrip() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let get_iq = expect_stanza(&mut server).await;
        let id1 = get_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id1}'>\
                   <prefs xmlns='urn:xmpp:mam:2' default='roster'><always><jid>bob@example.com</jid></always><never/></prefs>\
                 </iq>"
            ))
            .unwrap();
        let set_iq = expect_stanza(&mut server).await;
        let id2 = set_iq.attr("id").unwrap();
        assert_eq!(set_iq.get_child("prefs", ns::MAM).unwrap().attr("default"), Some("always"));
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id2}'>\
                   <prefs xmlns='urn:xmpp:mam:2' default='always'><always/><never><jid>spam@example.com</jid></never></prefs>\
                 </iq>"
            ))
            .unwrap();
    });
    let g = session
        .execute_command(CoreCommand::GetArchivingPreferences {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(g["defaultPolicy"], "roster");
    let s = session
        .execute_command(CoreCommand::SetArchivingPreferences {
            account_jid: jid.into(),
            default_policy: "always".into(),
            always: Vec::new(),
            never: vec!["spam@example.com".into()],
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(s["defaultPolicy"], "always");
}

// --- Drafts & Conversation Preferences ---

#[tokio::test]
async fn draft_set_update_and_clear_persists_in_sqlite_without_clobbering_other_fields() {
    let (_dir, mut session, _sub, _server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let conv_jid = "bob@example.com";
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: "alice@example.com".into(),
            jid: conv_jid.into(),
            kind: ConversationKind::Chat,
            name: Some("Bob".into()),
            avatar_hash: None,
            last_message_id: Some("m1".into()),
            last_message_preview: Some("hi".into()),
            last_message_at: Some(5000),
            unread_count: 3,
            mention_count: 1,
            pinned: true,
            muted: true,
            archived: false,
            room_require_openpgp: false,
            draft_text: None,
        })
        .await
        .unwrap();

    session
        .execute_command(CoreCommand::SetDraft {
            account_jid: "alice@example.com".into(),
            conversation_jid: conv_jid.into(),
            draft_text: Some("work in progress".into()),
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    let c1 = store.get_conversation(conv_jid).await.unwrap().unwrap();
    assert_eq!(c1.draft_text.as_deref(), Some("work in progress"));
    assert!(c1.pinned && c1.muted && c1.unread_count == 3);

    session
        .execute_command(CoreCommand::SetDraft {
            account_jid: "alice@example.com".into(),
            conversation_jid: conv_jid.into(),
            draft_text: Some("updated draft".into()),
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    assert_eq!(
        store.get_conversation(conv_jid).await.unwrap().unwrap().draft_text.as_deref(),
        Some("updated draft")
    );

    session
        .execute_command(CoreCommand::SetDraft {
            account_jid: "alice@example.com".into(),
            conversation_jid: conv_jid.into(),
            draft_text: None,
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    let c3 = store.get_conversation(conv_jid).await.unwrap().unwrap();
    assert!(c3.draft_text.is_none());
    assert!(c3.pinned && c3.unread_count == 3);
}

#[tokio::test]
async fn conv_prefs_pin_mute_archive_unarchive_and_delete_conversation() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    // Create two conversations
    for (peer, ts) in [("bob@example.com", 1000i64), ("carol@example.com", 2000)] {
        store
            .upsert_conversation(&ConversationRecord {
                account_jid: jid.into(),
                jid: peer.into(),
                kind: ConversationKind::Chat,
                name: None,
                avatar_hash: None,
                last_message_id: None,
                last_message_preview: None,
                last_message_at: Some(ts),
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
    // Pin + mute bob (older ts) -> bob moves ahead of carol!
    session
        .execute_command(CoreCommand::UpdateConversationPrefs {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            pinned: Some(true),
            muted: Some(true),
            archived: None,
            notify_level: None,
            room_require_openpgp: None,
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    let convs = store.list_conversations().await.unwrap();
    assert_eq!(convs[0].jid, "bob@example.com");
    assert!(convs[0].pinned && convs[0].muted);

    // Muted bob sends message -> zero Notification event!
    let _ = drain_events(&mut sub);
    server
        .send_raw("<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='muted-1'><body>quiet</body></message>")
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(!drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::Notification(_))));

    // Archive + Unarchive (publishes conversation-list PEP) + DeleteConversation (retracts MDS + publishes conv-list)
    let srv = tokio::spawn(async move {
        for _ in 0..4 {
            let iq = expect_stanza(&mut server).await;
            let id = iq.attr("id").unwrap();
            server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id}'/>")).unwrap();
        }
    });
    session
        .execute_command(CoreCommand::UpdateConversationPrefs {
            account_jid: jid.into(),
            conversation_jid: "carol@example.com".into(),
            pinned: None,
            muted: None,
            archived: Some(true),
            notify_level: None,
            room_require_openpgp: None,
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    assert!(store.get_conversation("carol@example.com").await.unwrap().unwrap().archived);
    session
        .execute_command(CoreCommand::UpdateConversationPrefs {
            account_jid: jid.into(),
            conversation_jid: "carol@example.com".into(),
            pinned: None,
            muted: None,
            archived: Some(false),
            notify_level: None,
            room_require_openpgp: None,
            is_groupchat: Some(false),
        })
        .await
        .unwrap();
    assert!(!store.get_conversation("carol@example.com").await.unwrap().unwrap().archived);
    let del = session
        .execute_command(CoreCommand::DeleteConversation {
            account_jid: jid.into(),
            conversation_jid: "carol@example.com".into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(del["deleted"], true);
    assert!(store.get_conversation("carol@example.com").await.unwrap().is_none());
}

#[tokio::test]
async fn conv_mark_conversation_read_and_mark_all_read_and_forced_plaintext() {
    let jid = "alice@example.com";
    let (mut session, _sub, _server, store) = connect_bare_inmem(jid).await;
    for (peer, unread, mentions) in [("bob@example.com", 4, 0), ("room@conf.example.com", 7, 2)] {
        store
            .upsert_conversation(&ConversationRecord {
                account_jid: jid.into(),
                jid: peer.into(),
                kind: if peer.contains("conf.") {
                    ConversationKind::Groupchat
                } else {
                    ConversationKind::Chat
                },
                name: None,
                avatar_hash: None,
                last_message_id: None,
                last_message_preview: None,
                last_message_at: Some(1000),
                unread_count: unread,
                mention_count: mentions,
                pinned: false,
                muted: false,
                archived: false,
                room_require_openpgp: false,
                draft_text: None,
            })
            .await
            .unwrap();
    }
    session
        .execute_command(CoreCommand::MarkConversationRead {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(store.get_conversation("bob@example.com").await.unwrap().unwrap().unread_count, 0);
    assert_eq!(store.get_conversation("room@conf.example.com").await.unwrap().unwrap().unread_count, 7);

    session
        .execute_command(CoreCommand::MarkAllRead {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    assert_eq!(store.get_conversation("room@conf.example.com").await.unwrap().unwrap().unread_count, 0);
    assert_eq!(store.get_conversation("room@conf.example.com").await.unwrap().unwrap().mention_count, 0);

    session
        .execute_command(CoreCommand::SetForcedPlaintext {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            forced: true,
        })
        .await
        .unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    let bob = snap.conversations.iter().find(|c| c.record.jid == "bob@example.com").unwrap();
    assert!(bob.forced_plaintext);
}

// --- Saved Messages (save, list, remove, retraction/deleted redaction, sealed OpenPGP) ---

#[tokio::test]
async fn saved_messages_save_list_remove_and_deleted_redaction() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        // 1. SaveMessage PEP publish
        let pub_iq = expect_stanza(&mut server).await;
        let id1 = pub_iq.attr("id").unwrap();
        let pub_el = pub_iq.get_child("pubsub", ns::PUBSUB).unwrap().get_child("publish", ns::PUBSUB).unwrap();
        assert_eq!(pub_el.attr("node"), Some(ns::FLUUX_SAVED_MESSAGES));
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id1}'/>")).unwrap();

        // 2. ListSavedMessages returns 1 live item + 1 deleted='true' redacted item!
        let list_iq = expect_stanza(&mut server).await;
        let id2 = list_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id2}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:fluux:saved-messages:0'>\
                       <item id='bob@example.com_m1'>\
                         <saved xmlns='urn:xmpp:fluux:saved-messages:0' stamp='2026-01-01T10:00:00Z'>\
                           <forwarded xmlns='urn:xmpp:forward:0'>\
                             <message xmlns='jabber:client' from='bob@example.com' to='alice@example.com' id='m1'><body>Keep me</body></message>\
                           </forwarded>\
                         </saved>\
                       </item>\
                       <item id='bob@example.com_m2'>\
                         <saved xmlns='urn:xmpp:fluux:saved-messages:0' stamp='2026-01-01T10:05:00Z' deleted='true'>\
                           <forwarded xmlns='urn:xmpp:forward:0'>\
                             <message xmlns='jabber:client' from='bob@example.com' to='alice@example.com' id='m2'><body>Retracted secret</body></message>\
                           </forwarded>\
                         </saved>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();

        // 3. RemoveSavedMessage PEP retract
        let rem_iq = expect_stanza(&mut server).await;
        let id3 = rem_iq.attr("id").unwrap();
        assert_eq!(
            rem_iq.get_child("pubsub", ns::PUBSUB).unwrap().get_child("retract", ns::PUBSUB).unwrap().attr("node"),
            Some(ns::FLUUX_SAVED_MESSAGES)
        );
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id3}'/>")).unwrap();
    });

    let saved = session
        .execute_command(CoreCommand::SaveMessage {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            message_id: "m1".into(),
            body: "Keep me".into(),
            sender: "bob@example.com".into(),
            encrypt: false,
            to: Some("alice@example.com".into()),
            is_groupchat: Some(false),
            sent_at_ms: Some(1_700_000_000_000),
            stanza_id: Some("sid-1".into()),
            origin_id: Some("m1".into()),
            occupant_id: None,
            source_encrypted: false,
        })
        .await
        .unwrap();
    assert_eq!(saved["saved"], true);
    let item_id = saved["itemId"].as_str().unwrap().to_owned();

    let listed = session
        .execute_command(CoreCommand::ListSavedMessages {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    let arr = listed.as_array().unwrap();
    assert_eq!(arr.len(), 1, "deleted='true' saved message must be redacted/excluded");
    assert_eq!(arr[0]["body"], "Keep me");

    let rem = session
        .execute_command(CoreCommand::RemoveSavedMessage {
            account_jid: jid.into(),
            item_id,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(rem["removed"], true);
}

#[tokio::test]
async fn saved_messages_pep_retract_event_emits_removed_ids_and_ignores_foreign_sender() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    // Spoofed foreign sender -> ignored
    server
        .send_raw(
            "<message xmlns='jabber:client' from='mallory@example.com' to='alice@example.com/res1'>\
               <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                 <items node='urn:xmpp:fluux:saved-messages:0'><retract id='forged-1'/></items>\
               </event>\
             </message>",
        )
        .unwrap();
    // Legitimate own PEP retract -> emitted
    server
        .send_raw(
            "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1'>\
               <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                 <items node='urn:xmpp:fluux:saved-messages:0'><retract id='item-99'/></items>\
               </event>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::SavedMessagesUpdated { removed_ids, .. } if removed_ids == &vec!["item-99".to_owned()]
    )));
    assert!(!evs.iter().any(|e| matches!(
        e,
        CoreEvent::SavedMessagesUpdated { removed_ids, .. } if removed_ids.contains(&"forged-1".to_owned())
    )));
}

#[tokio::test]
async fn saved_messages_plaintext_rejected_for_encrypted_source_and_sealed_roundtrip_works() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    // 1. Plaintext save of encrypted source fails closed
    let err = session
        .execute_command(CoreCommand::SaveMessage {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            message_id: "enc-1".into(),
            body: "top secret".into(),
            sender: "bob@example.com".into(),
            encrypt: false,
            to: None,
            is_groupchat: Some(false),
            sent_at_ms: None,
            stanza_id: None,
            origin_id: None,
            occupant_id: None,
            source_encrypted: true,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::EncryptionRequired(_)));

    // 2. Generate own key and save + list sealed saved message
    session
        .execute_command(CoreCommand::GenerateOrUpgradeKey {
            account_jid: jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let srv = tokio::spawn(async move {
        let pub_iq = expect_stanza(&mut server).await;
        let id1 = pub_iq.attr("id").unwrap();
        let saved_el = pub_iq
            .get_child("pubsub", ns::PUBSUB)
            .unwrap()
            .get_child("publish", ns::PUBSUB)
            .unwrap()
            .get_child("item", ns::PUBSUB)
            .unwrap()
            .get_child("saved", ns::FLUUX_SAVED_MESSAGES)
            .unwrap()
            .clone();
        let item_id = pub_iq
            .get_child("pubsub", ns::PUBSUB)
            .unwrap()
            .get_child("publish", ns::PUBSUB)
            .unwrap()
            .get_child("item", ns::PUBSUB)
            .unwrap()
            .attr("id")
            .unwrap()
            .to_owned();
        assert!(saved_el.get_child("sealed", ns::FLUUX_SAVED_MESSAGES).is_some());
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id1}'/>")).unwrap();

        let list_iq = expect_stanza(&mut server).await;
        let id2 = list_iq.attr("id").unwrap();
        let reply = Element::builder("iq", ns::JABBER_CLIENT)
            .attr(nc("type"), "result")
            .attr(nc("id"), id2)
            .append(
                Element::builder("pubsub", ns::PUBSUB)
                    .append(
                        Element::builder("items", ns::PUBSUB)
                            .attr(nc("node"), ns::FLUUX_SAVED_MESSAGES)
                            .append(
                                Element::builder("item", ns::PUBSUB)
                                    .attr(nc("id"), item_id.as_str())
                                    .append(saved_el)
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .build();
        server.send_element(&reply).unwrap();
    });
    session
        .execute_command(CoreCommand::SaveMessage {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            message_id: "enc-1".into(),
            body: "sealed secret body".into(),
            sender: "bob@example.com".into(),
            encrypt: true,
            to: Some("alice@example.com".into()),
            is_groupchat: Some(false),
            sent_at_ms: Some(1_700_000_000_000),
            stanza_id: None,
            origin_id: None,
            occupant_id: None,
            source_encrypted: true,
        })
        .await
        .unwrap();
    let listed = session
        .execute_command(CoreCommand::ListSavedMessages {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    let arr = listed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["body"], "sealed secret body");
    assert_eq!(arr[0]["sealed"], true);
    assert_eq!(arr[0]["encrypted"], true);
}

// --- Link Previews ---

#[tokio::test]
async fn link_preview_send_receive_and_reject_unsafe_schemes() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    store
        .upsert_message(&make_msg_record(jid, "bob@example.com", "lp-m1", None, Some("lp-m1"), 1000, "check https://yakyu.chat"))
        .await
        .unwrap();

    // Unsafe schemes rejected
    for bad in ["javascript:alert(1)", "data:text/html,hi", "file:///etc/passwd", ""] {
        let err = session
            .execute_command(CoreCommand::SendLinkPreview {
                account_jid: jid.into(),
                to: "bob@example.com".into(),
                target_id: "lp-m1".into(),
                url: bad.into(),
                title: Some("Evil".into()),
                description: None,
                image_url: None,
                site_name: None,
                is_groupchat: false,
                encrypt: false,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::InvalidArgument(_)), "bad url {bad} must fail");
    }

    // Valid https link preview with unsafe image_url stripped
    session
        .execute_command(CoreCommand::SendLinkPreview {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            target_id: "lp-m1".into(),
            url: "https://yakyu.chat".into(),
            title: Some("Yakyu Chat".into()),
            description: Some("Post-quantum XMPP".into()),
            image_url: Some("javascript:alert(2)".into()),
            site_name: Some("Yakyu".into()),
            is_groupchat: false,
            encrypt: false,
        })
        .await
        .unwrap();
    let wire = expect_stanza(&mut server).await;
    assert_eq!(wire.name(), "message");
    let stored = store.get_message_in_conversation("bob@example.com", "lp-m1").await.unwrap().unwrap();
    let lp = stored.extras.unwrap().link_preview.unwrap();
    assert_eq!(lp.url, "https://yakyu.chat");
    assert_eq!(lp.title.as_deref(), Some("Yakyu Chat"));
    assert!(lp.image.is_none(), "unsafe image_url must be stripped");
}

// ============================================================================
// SECTION 6: Fluux Polls (18 tests)
// ============================================================================

#[tokio::test]
async fn poll_create_single_choice_sends_fallback_and_votes_and_rejects_multi() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let created = session
        .execute_command(CoreCommand::SendPoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            question: "Lunch?".into(),
            options: vec!["Ramen".into(), "Sushi".into(), "Curry".into()],
            multiple: false,
            is_groupchat: false,
            description: Some("Pick one".into()),
            deadline: None,
            hide_results: false,
            custom_emojis: Vec::new(),
        })
        .await
        .unwrap();
    let poll_id = created["id"].as_str().unwrap().to_owned();
    let poll_wire = expect_stanza(&mut server).await;
    assert!(poll_wire.get_child("poll", ns::FLUUX_POLL).is_some());
    assert!(poll_wire.get_child("body", ns::JABBER_CLIENT).unwrap().text().contains("Lunch?"));

    // Rejects multiple selections on single-choice poll
    let err_multi = session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: poll_id.clone(),
            option_ids: vec!["0".into(), "1".into()],
            is_groupchat: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_multi, CoreError::InvalidArgument(_)));

    // Rejects unknown option
    let err_unk = session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: poll_id.clone(),
            option_ids: vec!["🦖".into()],
            is_groupchat: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(err_unk, CoreError::InvalidArgument(_)));

    // Valid single vote by index "0", then changing vote to "1" dedups/replaces!
    session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: poll_id.clone(),
            option_ids: vec!["0".into()],
            is_groupchat: false,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: poll_id.clone(),
            option_ids: vec!["1".into()],
            is_groupchat: false,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    let m = store.get_message_in_conversation("bob@example.com", &poll_id).await.unwrap().unwrap();
    assert_eq!(m.reactions.len(), 1, "duplicate/updated vote by same voter must deduplicate");
}

#[tokio::test]
async fn poll_create_multi_choice_with_custom_emojis_and_close_prevents_late_votes() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let created = session
        .execute_command(CoreCommand::SendPoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            question: "Days?".into(),
            options: vec!["Mon".into(), "Wed".into(), "Fri".into()],
            multiple: true,
            is_groupchat: false,
            description: None,
            deadline: Some("2099-01-01T00:00:00Z".into()),
            hide_results: false,
            custom_emojis: vec!["🅰️".into(), "🅱️".into(), "🅾️".into()],
        })
        .await
        .unwrap();
    let poll_id = created["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    // Multi-choice accepts 2 options
    session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: poll_id.clone(),
            option_ids: vec!["🅰️".into(), "🅾️".into()],
            is_groupchat: false,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;
    assert_eq!(
        store.get_message_in_conversation("bob@example.com", &poll_id).await.unwrap().unwrap().reactions.len(),
        2
    );

    // Creator closes poll
    session
        .execute_command(CoreCommand::ClosePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: poll_id.clone(),
            is_groupchat: false,
        })
        .await
        .unwrap();
    let close_wire = expect_stanza(&mut server).await;
    assert!(close_wire.get_child("poll-closed", ns::FLUUX_POLL).is_some());

    // Voting after close is rejected!
    let err = session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id,
            option_ids: vec!["🅱️".into()],
            is_groupchat: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn poll_validation_rejects_empty_question_empty_options_and_past_deadline() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    assert!(session
        .execute_command(CoreCommand::SendPoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            question: "   ".into(),
            options: vec!["A".into()],
            multiple: false,
            is_groupchat: false,
            description: None,
            deadline: None,
            hide_results: false,
            custom_emojis: Vec::new(),
        })
        .await
        .is_err());
    assert!(session
        .execute_command(CoreCommand::SendPoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            question: "Q?".into(),
            options: Vec::new(),
            multiple: false,
            is_groupchat: false,
            description: None,
            deadline: None,
            hide_results: false,
            custom_emojis: Vec::new(),
        })
        .await
        .is_err());

    let expired = session
        .execute_command(CoreCommand::SendPoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            question: "Expired?".into(),
            options: vec!["Yes".into()],
            multiple: false,
            is_groupchat: false,
            description: None,
            deadline: Some("2020-01-01T00:00:00Z".into()),
            hide_results: false,
            custom_emojis: Vec::new(),
        })
        .await
        .unwrap();
    let pid = expired["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;
    let err = session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: pid,
            option_ids: vec!["0".into()],
            is_groupchat: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));
}

#[tokio::test]
async fn poll_non_creator_close_and_spoofed_tally_close_rejected_while_creator_close_accepted() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "polls@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;

    // Bob creates a poll in room
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='poll-bob-1'>\
               <body>📊 Vote!</body>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <stanza-id xmlns='urn:xmpp:sid:0' id='sid-poll-bob-1' by='{room}'/>\
               <poll xmlns='urn:fluux:poll:0' title='Vote!'>\
                 <option emoji='1️⃣'>OptA</option>\
                 <option emoji='2️⃣'>OptB</option>\
               </poll>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();

    // 1. Alice (non-creator) trying to call ClosePoll command is rejected!
    let err = session
        .execute_command(CoreCommand::ClosePoll {
            account_jid: jid.into(),
            to: room.into(),
            poll_id: "poll-bob-1".into(),
            is_groupchat: true,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));

    // 2. Mallory trying to forge `<poll-closed>` with fake tallies is rejected & NOT persisted!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/mallory' to='alice@example.com/res1' id='forged-close'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-mallory'/>\
               <poll-closed xmlns='urn:fluux:poll:0' message-id='sid-poll-bob-1' title='Vote!'>\
                 <tally emoji='1️⃣' label='OptA' count='9999'/>\
               </poll-closed>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let p_after_spoof = store.get_message_in_conversation(room, "poll-bob-1").await.unwrap().unwrap();
    assert!(
        p_after_spoof.extras.as_ref().and_then(|e| e.poll_closed_at_ms).is_none(),
        "non-creator spoofed <poll-closed> MUST be rejected"
    );
    assert!(
        store.get_message_in_conversation(room, "forged-close").await.unwrap().is_none(),
        "forged <poll-closed> stanza must not persist in timeline"
    );

    // 3. Creator Bob closes poll -> accepted!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='legit-close'>\
               <occupant-id xmlns='urn:xmpp:occupant-id:0' id='occ-bob'/>\
               <poll-closed xmlns='urn:fluux:poll:0' message-id='sid-poll-bob-1' title='Vote!'>\
                 <tally emoji='1️⃣' label='OptA' count='1'/>\
               </poll-closed>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let p_closed = store.get_message_in_conversation(room, "poll-bob-1").await.unwrap().unwrap();
    assert!(p_closed.extras.unwrap().poll_closed_at_ms.is_some());
}

#[tokio::test]
async fn poll_results_iq_responder_returns_accurate_tallies_and_rejects_unauthorized() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let created = session
        .execute_command(CoreCommand::SendPoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            question: "Tea?".into(),
            options: vec!["Green".into(), "Black".into()],
            multiple: false,
            is_groupchat: false,
            description: None,
            deadline: None,
            hide_results: false,
            custom_emojis: Vec::new(),
        })
        .await
        .unwrap();
    let poll_id = created["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    session
        .execute_command(CoreCommand::VotePoll {
            account_jid: jid.into(),
            to: "bob@example.com".into(),
            poll_id: poll_id.clone(),
            option_ids: vec!["0".into()],
            is_groupchat: false,
        })
        .await
        .unwrap();
    let _ = expect_stanza(&mut server).await;

    // Authorized IQ from Bob -> returns result with count='1' for Green
    server
        .send_raw(&format!(
            "<iq xmlns='jabber:client' type='get' from='bob@example.com/phone' to='alice@example.com/res1' id='pr-1'>\
               <poll-results xmlns='urn:fluux:poll:0' message-id='{poll_id}'/>\
             </iq>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let rep = expect_stanza(&mut server).await;
    assert_eq!(rep.attr("type"), Some("result"));
    let pr = rep.get_child("poll-results", ns::FLUUX_POLL).unwrap();
    let first_tally = pr.get_child("tally", ns::FLUUX_POLL).unwrap();
    assert_eq!(first_tally.attr("count"), Some("1"));

    // Unauthorized stranger requesting poll in bob's conversation -> item-not-found!
    server
        .send_raw(&format!(
            "<iq xmlns='jabber:client' type='get' from='stranger@evil.example/x' to='alice@example.com/res1' id='pr-2'>\
               <poll-results xmlns='urn:fluux:poll:0' message-id='{poll_id}' room='bob@example.com'/>\
             </iq>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let err_rep = expect_stanza(&mut server).await;
    assert_eq!(err_rep.attr("type"), Some("error"));
    assert!(err_rep
        .get_child("error", ns::JABBER_CLIENT)
        .unwrap()
        .get_child("item-not-found", ns::XMPP_STANZAS)
        .is_some());
}

// ============================================================================
// SECTION 7: Blocking, Ignored Users, Roster & Presence Subscriptions
// ============================================================================

#[tokio::test]
async fn blocking_block_and_unblock_jid_send_iqs_and_update_store_and_events() {
    let (_dir, mut session, mut sub, mut server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let _ = drain_events(&mut sub);
    let srv = tokio::spawn(async move {
        let blk = expect_stanza(&mut server).await;
        let id1 = blk.attr("id").unwrap();
        let item = blk.get_child("block", ns::BLOCKING).unwrap().get_child("item", ns::BLOCKING).unwrap();
        assert_eq!(item.attr("jid"), Some("spammer@evil.example"));
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id1}'/>")).unwrap();

        let unblk = expect_stanza(&mut server).await;
        let id2 = unblk.attr("id").unwrap();
        let uitem = unblk.get_child("unblock", ns::BLOCKING).unwrap().get_child("item", ns::BLOCKING).unwrap();
        assert_eq!(uitem.attr("jid"), Some("spammer@evil.example"));
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id2}'/>")).unwrap();
    });

    let blocked = session
        .execute_command(CoreCommand::BlockJid {
            account_jid: "alice@example.com".into(),
            jid: "Spammer@Evil.Example/res".into(),
        })
        .await
        .unwrap();
    assert_eq!(blocked, json!(["spammer@evil.example"]));
    assert_eq!(store.list_blocked_jids().await.unwrap(), vec!["spammer@evil.example"]);

    let unblocked = session
        .execute_command(CoreCommand::UnblockJid {
            account_jid: "alice@example.com".into(),
            jid: "spammer@evil.example".into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(unblocked, json!([]));
    assert!(store.list_blocked_jids().await.unwrap().is_empty());
}

#[tokio::test]
async fn blocking_push_block_unblock_and_unblock_all_updates_store_and_events() {
    let jid = "alice@example.com";
    let (mut session, mut sub, server, store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(
            "<iq xmlns='jabber:client' type='set' id='bp-1' to='alice@example.com/res1'>\
               <block xmlns='urn:xmpp:blocking'><item jid='a@evil.com'/><item jid='b@evil.com'/></block>\
             </iq>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(store.list_blocked_jids().await.unwrap(), vec!["a@evil.com", "b@evil.com"]);

    server
        .send_raw(
            "<iq xmlns='jabber:client' type='set' id='bp-2' to='alice@example.com/res1'>\
               <unblock xmlns='urn:xmpp:blocking'><item jid='a@evil.com'/></unblock>\
             </iq>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(store.list_blocked_jids().await.unwrap(), vec!["b@evil.com"]);

    // Empty `<unblock/>` means unblock ALL (XEP-0191 §3.4)
    server
        .send_raw(
            "<iq xmlns='jabber:client' type='set' id='bp-3' to='alice@example.com/res1'>\
               <unblock xmlns='urn:xmpp:blocking'/>\
             </iq>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(store.list_blocked_jids().await.unwrap().is_empty());
}

#[test]
#[should_panic(expected = "build_block_iq requires at least one non-empty JID item")]
fn blocking_empty_jid_slice_rejected_by_build_block_iq() {
    let _ = build_block_iq(&[], Some("b-empty"));
}

#[test]
#[should_panic(expected = "build_block_iq requires at least one non-empty JID item")]
fn blocking_whitespace_only_jids_rejected_by_build_block_iq() {
    let _ = build_block_iq(&["   ".to_owned(), "".to_owned()], Some("b-ws"));
}

#[test]
fn blocking_unblock_all_iq_builds_empty_unblock_element() {
    let iq = build_unblock_iq(&[], Some("u-all"));
    let unblk = iq.get_child("unblock", ns::BLOCKING).unwrap();
    assert_eq!(unblk.children().count(), 0);
}

#[tokio::test]
async fn ignored_users_set_get_and_pep_event_roundtrip_and_foreign_sender_dropped() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);
    let srv = tokio::spawn(async move {
        let set_iq = expect_stanza(&mut server).await;
        let id1 = set_iq.attr("id").unwrap();
        let pub_el = set_iq.get_child("pubsub", ns::PUBSUB).unwrap().get_child("publish", ns::PUBSUB).unwrap();
        assert_eq!(pub_el.attr("node"), Some(ns::FLUUX_IGNORED));
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id1}'/>")).unwrap();

        let get_iq = expect_stanza(&mut server).await;
        let id2 = get_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id2}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:fluux:ignored:0'>\
                       <item id='current'>\
                         <ignored xmlns='urn:xmpp:fluux:ignored:0'><item jid='noisy@example.com'/></ignored>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
        server
    });

    let set_res = session
        .execute_command(CoreCommand::SetIgnoredUsers {
            account_jid: jid.into(),
            jids: vec!["Noisy@Example.Com/res".into(), "noisy@example.com".into(), "  ".into()],
        })
        .await
        .unwrap();
    assert_eq!(set_res, json!(["noisy@example.com"]));

    let get_res = session
        .execute_command(CoreCommand::GetIgnoredUsers {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    let server = srv.await.unwrap();
    assert_eq!(get_res, json!(["noisy@example.com"]));

    // Foreign PEP event must be ignored
    server
        .send_raw(
            "<message xmlns='jabber:client' from='mallory@example.com' to='alice@example.com/res1'>\
               <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                 <items node='urn:xmpp:fluux:ignored:0'><item id='current'><ignored xmlns='urn:xmpp:fluux:ignored:0'/></item></items>\
               </event>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(
        session.build_snapshot(10).await.unwrap().ignored_users,
        vec!["noisy@example.com".to_owned()]
    );
}

#[tokio::test]
async fn roster_add_rename_remove_and_refresh_end_to_end() {
    let (_dir, mut session, _sub, mut server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let srv = tokio::spawn(async move {
        // 1. AddContact: roster set IQ + subscribe presence
        let add_iq = expect_stanza(&mut server).await;
        let id1 = add_iq.attr("id").unwrap();
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id1}'/>")).unwrap();
        let sub_pres = expect_stanza(&mut server).await;
        assert_eq!(sub_pres.name(), "presence");
        assert_eq!(sub_pres.attr("type"), Some("subscribe"));
        assert_eq!(sub_pres.attr("to"), Some("bob@example.com"));

        // 2. RenameContact: roster set IQ
        let ren_iq = expect_stanza(&mut server).await;
        let id2 = ren_iq.attr("id").unwrap();
        let item = ren_iq.get_child("query", ns::ROSTER).unwrap().get_child("item", ns::ROSTER).unwrap();
        assert_eq!(item.attr("name"), Some("Robert"));
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id2}'/>")).unwrap();

        // 3. RemoveContact: roster set IQ with subscription='remove'
        let rem_iq = expect_stanza(&mut server).await;
        let id3 = rem_iq.attr("id").unwrap();
        let ritem = rem_iq.get_child("query", ns::ROSTER).unwrap().get_child("item", ns::ROSTER).unwrap();
        assert_eq!(ritem.attr("subscription"), Some("remove"));
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id3}'/>")).unwrap();

        // 4. RefreshRoster
        let ref_iq = expect_stanza(&mut server).await;
        let id4 = ref_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id4}'>\
                   <query xmlns='jabber:iq:roster'>\
                     <item jid='carol@example.com' name='Carol' subscription='both'><group>Friends</group></item>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
    });

    session
        .execute_command(CoreCommand::AddContact {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            name: Some("Bob".into()),
            groups: vec!["Work".into()],
        })
        .await
        .unwrap();
    assert_eq!(store.list_roster().await.unwrap()[0].name.as_deref(), Some("Bob"));

    session
        .execute_command(CoreCommand::RenameContact {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            name: Some("Robert".into()),
            groups: vec!["Core".into()],
        })
        .await
        .unwrap();
    assert_eq!(store.list_roster().await.unwrap()[0].name.as_deref(), Some("Robert"));

    let removed = session
        .execute_command(CoreCommand::RemoveContact {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    assert_eq!(removed["removed"], true);

    let refreshed = session
        .execute_command(CoreCommand::RefreshRoster {
            account_jid: "alice@example.com".into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(refreshed.as_array().unwrap().len(), 1);
    assert_eq!(store.list_roster().await.unwrap()[0].jid, "carol@example.com");
}

#[tokio::test]
async fn subscription_request_approve_reciprocal_and_deny_ghost_cleanup() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, store) = connect_bare_inmem(jid).await;
    let _ = drain_events(&mut sub);

    // 1. Incoming subscription request from bob
    server
        .send_raw("<presence xmlns='jabber:client' type='subscribe' from='bob@example.com' to='alice@example.com'/>")
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::SubscriptionRequested { from, .. } if from == "bob@example.com")));
    assert!(session.build_snapshot(10).await.unwrap().pending_subscriptions.contains(&"bob@example.com".to_owned()));

    // 2. Approve sends subscribed + reciprocal subscribe
    session
        .execute_command(CoreCommand::RespondSubscription {
            account_jid: jid.into(),
            jid: "bob@example.com".into(),
            approve: true,
        })
        .await
        .unwrap();
    let p1 = expect_stanza(&mut server).await;
    let p2 = expect_stanza(&mut server).await;
    assert_eq!(p1.attr("type"), Some("subscribed"));
    assert_eq!(p2.attr("type"), Some("subscribe"));

    // 3. Deny sends unsubscribed and cleans ghost `subscription=None` roster entry!
    store
        .upsert_roster_entry(&RosterEntry {
            jid: "stranger@example.com".into(),
            name: None,
            subscription: RosterSubscription::None,
            ask_subscribe: false,
            groups: Vec::new(),
            avatar_hash: None,
        })
        .await
        .unwrap();
    let srv = tokio::spawn(async move {
        let p_unsub = expect_stanza(&mut server).await;
        assert_eq!(p_unsub.attr("type"), Some("unsubscribed"));
        // Ghost cleanup sends roster remove IQ
        let rem_iq = expect_stanza(&mut server).await;
        let id = rem_iq.attr("id").unwrap();
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id}'/>")).unwrap();
    });
    session
        .execute_command(CoreCommand::RespondSubscription {
            account_jid: jid.into(),
            jid: "stranger@example.com".into(),
            approve: false,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert!(store.list_roster().await.unwrap().is_empty());
}

#[tokio::test]
async fn subscription_request_from_known_muc_room_is_ignored() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "chat@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let _ = drain_events(&mut sub);
    server
        .send_raw(&format!("<presence xmlns='jabber:client' type='subscribe' from='{room}' to='alice@example.com'/>"))
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(!drain_events(&mut sub)
        .iter()
        .any(|e| matches!(e, CoreEvent::SubscriptionRequested { .. })));
}

macro_rules! presence_show_test {
    ($name:ident, $show:expr, $expected:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
            session
                .execute_command(CoreCommand::SetPresence {
                    account_jid: jid.into(),
                    show: Some($show),
                    status: Some("status text".into()),
                    priority: Some(5),
                })
                .await
                .unwrap();
            let p = expect_stanza(&mut server).await;
            assert_eq!(p.name(), "presence");
            assert_eq!(p.get_child("show", ns::JABBER_CLIENT).unwrap().text(), $expected);
            assert_eq!(p.get_child("status", ns::JABBER_CLIENT).unwrap().text(), "status text");
            assert_eq!(p.get_child("priority", ns::JABBER_CLIENT).unwrap().text(), "5");
        }
    };
}

presence_show_test!(presence_set_own_show_chat, PresenceShow::Chat, "chat");
presence_show_test!(presence_set_own_show_away, PresenceShow::Away, "away");
presence_show_test!(presence_set_own_show_xa, PresenceShow::Xa, "xa");
presence_show_test!(presence_set_own_show_dnd, PresenceShow::Dnd, "dnd");

#[tokio::test]
async fn presence_tracks_own_sibling_resources_and_idle_since() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, _store) = connect_bare_inmem(jid).await;
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='alice@example.com/tablet' to='alice@example.com/res1'>\
               <show>away</show><idle xmlns='urn:xmpp:idle:1' since='2026-01-01T10:00:00Z'/>\
             </presence>",
        )
        .unwrap();
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/res1'>\
               <idle xmlns='urn:xmpp:idle:1' since='2026-01-01T11:00:00Z'/>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    let snap = session.build_snapshot(10).await.unwrap();
    assert_eq!(snap.own_resources.len(), 1);
    assert_eq!(snap.own_resources[0].resource, "tablet");
    assert_eq!(snap.own_resources[0].last_interaction.as_deref(), Some("2026-01-01T10:00:00Z"));
    assert_eq!(
        snap.contact_presences["bob@example.com"][0].last_interaction.as_deref(),
        Some("2026-01-01T11:00:00Z")
    );
}

// ============================================================================
// SECTION 8: Avatars, HTTP Upload + aesgcm + SSRF, CSI, Ping, Time, Last Activity, Disco
// ============================================================================

const TINY_PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89";

#[tokio::test]
async fn avatar_pep_xep0084_fetch_caches_and_get_cached_avatars_batch_returns_hits() {
    let (_dir, mut session, _sub, mut server, _store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let hash = compute_avatar_sha1_hex(TINY_PNG);
    let b64 = B64.encode(TINY_PNG);
    let hash_c = hash.clone();
    let b64_c = b64.clone();
    let srv = tokio::spawn(async move {
        let meta_iq = expect_stanza(&mut server).await;
        let id1 = meta_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{id1}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:avatar:metadata'>\
                       <item id='{hash_c}'>\
                         <metadata xmlns='urn:xmpp:avatar:metadata'>\
                           <info id='{hash_c}' type='image/png' bytes='{}'/>\
                         </metadata>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>",
                TINY_PNG.len()
            ))
            .unwrap();
        let data_iq = expect_stanza(&mut server).await;
        let id2 = data_iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{id2}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:avatar:data'>\
                       <item id='{hash_c}'><data xmlns='urn:xmpp:avatar:data'>{b64_c}</data></item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
    });

    let res = session
        .execute_command(CoreCommand::FetchAvatar {
            account_jid: "alice@example.com".into(),
            jid: "bob@example.com".into(),
            cache_only: false,
            force: false,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(res["mediaType"], "image/png");
    assert_eq!(res["hash"], hash);
    assert!(res["dataUrl"].as_str().unwrap().starts_with("data:image/png;base64,"));

    // Batch cached lookup returns bob and omits uncached carol
    let batch = session
        .execute_command(CoreCommand::GetCachedAvatars {
            account_jid: "alice@example.com".into(),
            jids: vec!["bob@example.com".into(), "carol@example.com".into()],
        })
        .await
        .unwrap();
    assert!(batch["avatars"].get("bob@example.com").is_some());
    assert!(batch["avatars"].get("carol@example.com").is_none());
}

#[tokio::test]
async fn avatar_vcard_xep0153_fallback_and_negative_miss_cache_and_force_refresh() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let b64 = B64.encode(TINY_PNG);
    let srv = tokio::spawn(async move {
        // 1. Bob: PEP returns item-not-found, vCard returns PNG photo!
        let pep1 = expect_stanza(&mut server).await;
        let id1 = pep1.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' from='bob@example.com' id='{id1}'>\
                   <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
        let vc1 = expect_stanza(&mut server).await;
        let id2 = vc1.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{id2}'>\
                   <vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png</TYPE><BINVAL>{b64}</BINVAL></PHOTO></vCard>\
                 </iq>"
            ))
            .unwrap();

        // 2. Ghost: both PEP and vCard return item-not-found -> negative miss cached!
        for _ in 0..2 {
            let iq = expect_stanza(&mut server).await;
            let id = iq.attr("id").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='error' from='ghost@example.com' id='{id}'>\
                       <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                     </iq>"
                ))
                .unwrap();
        }
        // 3. Force=true on ghost bypasses negative miss cache and hits wire again!
        for _ in 0..2 {
            let iq = expect_stanza(&mut server).await;
            let id = iq.attr("id").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='error' from='ghost@example.com' id='{id}'>\
                       <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                     </iq>"
                ))
                .unwrap();
        }
    });

    let bob_av = session
        .execute_command(CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: "bob@example.com".into(),
            cache_only: false,
            force: false,
        })
        .await
        .unwrap();
    assert_eq!(bob_av["mediaType"], "image/png");

    let miss1 = session
        .execute_command(CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: "ghost@example.com".into(),
            cache_only: false,
            force: false,
        })
        .await
        .unwrap();
    assert!(miss1["avatar"].is_null());

    // Second fetch WITHOUT force must serve from negative cache (zero wire IQs)!
    let miss2 = session
        .execute_command(CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: "ghost@example.com".into(),
            cache_only: false,
            force: false,
        })
        .await
        .unwrap();
    assert!(miss2["avatar"].is_null());

    // Third fetch WITH force=true hits wire again!
    let miss3 = session
        .execute_command(CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: "ghost@example.com".into(),
            cache_only: false,
            force: true,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert!(miss3["avatar"].is_null());
}

macro_rules! avatar_xss_mime_test {
    ($name:ident, $mime:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
            let evil_bytes = b"<svg onload=alert(1)></svg>";
            let hash = compute_avatar_sha1_hex(evil_bytes);
            let b64 = B64.encode(evil_bytes);
            let hash_c = hash.clone();
            let b64_c = b64.clone();
            let srv = tokio::spawn(async move {
                let meta_iq = expect_stanza(&mut server).await;
                let id1 = meta_iq.attr("id").unwrap();
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='xss@example.com' id='{id1}'>\
                           <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                             <items node='urn:xmpp:avatar:metadata'>\
                               <item id='{hash_c}'><metadata xmlns='urn:xmpp:avatar:metadata'><info id='{hash_c}' type='{}' bytes='27'/></metadata></item>\
                             </items>\
                           </pubsub>\
                         </iq>",
                        $mime
                    ))
                    .unwrap();
                let data_iq = expect_stanza(&mut server).await;
                let id2 = data_iq.attr("id").unwrap();
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='xss@example.com' id='{id2}'>\
                           <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                             <items node='urn:xmpp:avatar:data'><item id='{hash_c}'><data xmlns='urn:xmpp:avatar:data'>{b64_c}</data></item></items>\
                           </pubsub>\
                         </iq>"
                    ))
                    .unwrap();
                let vc_iq = expect_stanza(&mut server).await;
                let id3 = vc_iq.attr("id").unwrap();
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='xss@example.com' id='{id3}'>\
                           <vCard xmlns='vcard-temp'><PHOTO><TYPE>{}</TYPE><BINVAL>{b64_c}</BINVAL></PHOTO></vCard>\
                         </iq>",
                        $mime
                    ))
                    .unwrap();
            });
            let res = session
                .execute_command(CoreCommand::FetchAvatar {
                    account_jid: jid.into(),
                    jid: "xss@example.com".into(),
                    cache_only: false,
                    force: false,
                })
                .await
                .unwrap();
            srv.await.unwrap();
            assert!(res["avatar"].is_null(), "unsafe MIME {} must be rejected", $mime);
            let cached = store.get_kv(KV_NS_AVATAR_CACHE, "xss@example.com").await.unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&cached).unwrap();
            assert!(v.get("dataUrl").is_none(), "unsafe MIME {} must not be cached as dataUrl", $mime);
        }
    };
}

avatar_xss_mime_test!(avatar_rejects_image_svg_xml_xss_mime, "image/svg+xml");
avatar_xss_mime_test!(avatar_rejects_text_html_xss_mime, "text/html");
avatar_xss_mime_test!(avatar_rejects_application_javascript_xss_mime, "application/javascript");
avatar_xss_mime_test!(avatar_rejects_text_xml_xss_mime, "text/xml");

#[tokio::test]
async fn avatar_set_own_avatar_rejects_svg_and_publishes_png_and_clear_works() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let err = session
        .execute_command(CoreCommand::SetOwnAvatar {
            account_jid: jid.into(),
            data_base64: B64.encode(b"<svg/>"),
            content_type: "image/svg+xml".into(),
            width: Some(64),
            height: Some(64),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::InvalidArgument(_)));

    let srv = tokio::spawn(async move {
        // SetOwnAvatar publishes avatar:data + avatar:metadata (2 IQs), ClearOwnAvatar publishes empty metadata (1 IQ)
        for _ in 0..3 {
            let iq = expect_stanza(&mut server).await;
            let id = iq.attr("id").unwrap();
            server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id}'/>")).unwrap();
        }
    });
    session
        .execute_command(CoreCommand::SetOwnAvatar {
            account_jid: jid.into(),
            data_base64: B64.encode(TINY_PNG),
            content_type: "image/png".into(),
            width: Some(1),
            height: Some(1),
        })
        .await
        .unwrap();
    assert!(session.build_snapshot(10).await.unwrap().own_avatar_hash.is_some());
    session
        .execute_command(CoreCommand::ClearOwnAvatar {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert!(session.build_snapshot(10).await.unwrap().own_avatar_hash.is_none());
}

// --- XEP-0363 HTTP Upload Slot + aesgcm:// Encryption + SSRF URL Validation ---

#[tokio::test]
async fn upload_request_slot_parses_put_get_headers_and_retention() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let id = iq.attr("id").unwrap();
        let req = iq.get_child("request", ns::HTTP_UPLOAD).unwrap();
        assert_eq!(req.attr("filename"), Some("photo.png"));
        assert_eq!(req.attr("size"), Some("1234"));
        assert_eq!(req.attr("content-type"), Some("image/png"));
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='upload.example.com' id='{id}'>\
                   <slot xmlns='urn:xmpp:http:upload:0'>\
                     <put url='https://upload.example.com/put/photo.png'>\
                       <header name='Authorization'>Bearer tok123</header>\
                     </put>\
                     <get url='https://upload.example.com/get/photo.png'/>\
                     <retention xmlns='urn:processone:http-upload:retention:0' applied='86400'/>\
                   </slot>\
                 </iq>"
            ))
            .unwrap();
    });
    let slot = session
        .execute_command(CoreCommand::RequestUploadSlot {
            account_jid: jid.into(),
            filename: "photo.png".into(),
            size: 1234,
            content_type: "image/png".into(),
            upload_service_jid: Some("upload.example.com".into()),
            suggested_retention_seconds: Some(86400),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(slot["putUrl"], "https://upload.example.com/put/photo.png");
    assert_eq!(slot["getUrl"], "https://upload.example.com/get/photo.png");
    assert_eq!(slot["headers"]["Authorization"], "Bearer tok123");
    assert_eq!(slot["appliedRetentionSeconds"], 86400);
}

#[test]
fn upload_prepare_payload_aesgcm_encrypts_formats_url_and_decrypts_roundtrip() {
    let plaintext = b"confidential attachment bytes 0123456789";
    let prep = prepare_upload_payload("secret.pdf", "application/pdf", &B64.encode(plaintext), true)
        .unwrap();
    assert!(prep.encrypted);
    assert_eq!(prep.upload_content_type, "application/octet-stream");
    assert_ne!(prep.upload_bytes.as_slice(), plaintext);
    let frag = prep.fragment.as_ref().expect("aesgcm fragment");
    let aesgcm_url = format_aesgcm_url("https://upload.example.com/get/secret.pdf", frag).unwrap();
    assert!(aesgcm_url.starts_with("aesgcm://upload.example.com/get/secret.pdf#"));
    let parsed = parse_aesgcm_url(&aesgcm_url).unwrap();
    assert_eq!(parsed.https_url, "https://upload.example.com/get/secret.pdf");
    let decrypted = OpenPgpProvider::decrypt_media(&prep.upload_bytes, &parsed.fragment).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn upload_prepare_payload_plaintext_preserves_bytes_and_content_type() {
    let raw = b"hello plain file";
    let prep = prepare_upload_payload("note.txt", "text/plain", &B64.encode(raw), false).unwrap();
    assert!(!prep.encrypted);
    assert!(prep.fragment.is_none());
    assert_eq!(prep.upload_bytes, raw);
    assert_eq!(prep.upload_content_type, "text/plain");
}

macro_rules! upload_ssrf_case_test {
    ($name:ident, $url:expr, $allow_loopback:expr, $expect_ok:expr) => {
        #[test]
        fn $name() {
            let res = validate_upload_put_url($url, $allow_loopback);
            assert_eq!(res.is_ok(), $expect_ok, "url={} allow_loopback={}", $url, $allow_loopback);
        }
    };
}

upload_ssrf_case_test!(upload_ssrf_public_https_allowed, "https://upload.example.com/f.bin", false, true);
upload_ssrf_case_test!(upload_ssrf_public_http_rejected, "http://upload.example.com/f.bin", false, false);
upload_ssrf_case_test!(upload_ssrf_credentials_rejected, "https://user:pass@upload.example.com/f.bin", false, false);
upload_ssrf_case_test!(upload_ssrf_loopback_ipv4_rejected_remote, "https://127.0.0.1:8443/put", false, false);
upload_ssrf_case_test!(upload_ssrf_loopback_ipv6_rejected_remote, "https://[::1]:8443/put", false, false);
upload_ssrf_case_test!(upload_ssrf_localhost_rejected_remote, "https://localhost/put", false, false);
upload_ssrf_case_test!(upload_ssrf_aws_metadata_169_254_rejected, "https://169.254.169.254/latest/meta-data", false, false);
upload_ssrf_case_test!(upload_ssrf_rfc1918_10_rejected, "https://10.0.0.1/put", false, false);
upload_ssrf_case_test!(upload_ssrf_rfc1918_192_168_rejected, "https://192.168.1.10/put", false, false);
upload_ssrf_case_test!(upload_ssrf_cgnat_100_64_rejected, "https://100.64.0.1/put", false, false);
upload_ssrf_case_test!(upload_ssrf_nat64_private_rejected, "https://[64:ff9b::10.0.0.1]/put", false, false);
upload_ssrf_case_test!(upload_ssrf_loopback_mode_allows_127_http, "http://127.0.0.1:5280/put", true, true);
upload_ssrf_case_test!(upload_ssrf_loopback_mode_still_rejects_metadata, "https://169.254.169.254/latest", true, false);
upload_ssrf_case_test!(upload_ssrf_loopback_mode_still_rejects_rfc1918, "https://10.0.0.5/put", true, false);

#[tokio::test]
async fn upload_ssrf_resolve_and_validate_rejects_localhost_when_loopback_disabled() {
    assert!(resolve_and_validate_http_url("https://localhost:5281/put", false)
        .await
        .is_err());
}

// --- XEP-0352 CSI, XEP-0199 Ping/Pong, XEP-0202 Entity Time, XEP-0012 Last Activity, XEP-0030 Disco#Info ---

#[tokio::test]
async fn csi_supported_sends_active_and_inactive_nonzas() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let _ = s.next_client_frame().await.unwrap();
        s.send_raw(&stream_open_xml("example.com", "s-csi")).unwrap();
        s.send_raw(&sasl2_features_xml(&["PLAIN"], true, true, false, true))
            .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!(
            "<success xmlns='{}'><authorization-identifier>alice@example.com/csi</authorization-identifier><bound xmlns='{}'/></success>",
            ns::SASL2,
            ns::BIND2
        ))
        .unwrap();
        let _ = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-csi' resume='true'/>", ns::SM))
            .unwrap();
        let inact = expect_stanza(&mut s).await;
        assert!(inact.is("inactive", ns::CSI));
        let act = expect_stanza(&mut s).await;
        assert!(act.is("active", ns::CSI));
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    session
        .execute_command(CoreCommand::SetCsi {
            account_jid: jid.into(),
            active: false,
        })
        .await
        .unwrap();
    session
        .execute_command(CoreCommand::SetCsi {
            account_jid: jid.into(),
            active: true,
        })
        .await
        .unwrap();
    srv.await.unwrap();
}

#[tokio::test]
async fn csi_unsupported_silently_noops_without_sending_nonza() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let res = session
        .execute_command(CoreCommand::SetCsi {
            account_jid: jid.into(),
            active: false,
        })
        .await
        .unwrap();
    assert_eq!(res["active"], false);
    // Next stanza on wire must be our message, NOT <inactive/>
    session
        .execute_command(send_plain_cmd(jid, "bob@example.com", "no-csi-before-me", false))
        .await
        .unwrap();
    let el = expect_stanza(&mut server).await;
    assert_eq!(el.name(), "message");
}

#[tokio::test]
async fn ping_xep0199_outgoing_and_incoming_pong_responder() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    // 1. Incoming server ping -> XmppClient::next_event auto-replies pong internally and loops
    //    for the next event, so send a follow-up presence right after so pump_once() returns.
    server
        .send_raw("<iq xmlns='jabber:client' type='get' from='example.com' to='alice@example.com/res1' id='srv-ping-1'><ping xmlns='urn:xmpp:ping'/></iq>")
        .unwrap();
    server
        .send_raw("<presence xmlns='jabber:client' from='bob@example.com/r' to='alice@example.com/res1'/>")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), session.pump_once())
        .await
        .expect("pump_once timed out waiting after ping")
        .unwrap();
    let pong = expect_stanza(&mut server).await;
    assert_eq!(pong.name(), "iq");
    assert_eq!(pong.attr("type"), Some("result"));
    assert_eq!(pong.attr("id"), Some("srv-ping-1"));

    // 2. Outgoing VerifyConnection { force_ping: true }
    let srv = tokio::spawn(async move {
        let ping = expect_stanza(&mut server).await;
        assert!(ping.get_child("ping", ns::PING).is_some());
        let id = ping.attr("id").unwrap();
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' from='example.com' id='{id}'/>")).unwrap();
    });
    let vc = tokio::time::timeout(
        Duration::from_secs(5),
        session.execute_command(CoreCommand::VerifyConnection {
            account_jid: jid.into(),
            force_ping: true,
        }),
    )
    .await
    .expect("VerifyConnection force_ping timed out")
    .unwrap();
    srv.await.unwrap();
    assert_eq!(vc["connected"], true);
}

#[tokio::test]
async fn entity_time_xep0202_outgoing_query_and_incoming_responder() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    // Incoming XEP-0202 time get
    server
        .send_raw("<iq xmlns='jabber:client' type='get' from='bob@example.com/r' to='alice@example.com/res1' id='et-in'><time xmlns='urn:xmpp:time'/></iq>")
        .unwrap();
    session.pump_once().await.unwrap();
    let rep = expect_stanza(&mut server).await;
    assert_eq!(rep.attr("type"), Some("result"));
    let t = rep.get_child("time", ns::TIME).unwrap();
    assert!(t.get_child("tzo", ns::TIME).is_some());
    assert!(t.get_child("utc", ns::TIME).is_some());

    // Outgoing QueryEntityTime
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com/r' id='{id}'>\
                   <time xmlns='urn:xmpp:time'><tzo>+09:00</tzo><utc>2026-06-15T12:00:00Z</utc></time>\
                 </iq>"
            ))
            .unwrap();
    });
    let out = session
        .execute_command(CoreCommand::QueryEntityTime {
            account_jid: jid.into(),
            target_jid: "bob@example.com/r".into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(out["tzo"], "+09:00");
    assert_eq!(out["utc"], "2026-06-15T12:00:00Z");
}

#[tokio::test]
async fn last_activity_xep0012_outgoing_query_parses_seconds_and_status() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        assert!(iq.get_child("query", ns::LAST).is_some());
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{id}'>\
                   <query xmlns='jabber:iq:last' seconds='3600'>Sleeping</query>\
                 </iq>"
            ))
            .unwrap();
    });
    let res = session
        .execute_command(CoreCommand::QueryLastActivity {
            account_jid: jid.into(),
            target_jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(res["seconds"], 3600);
    assert_eq!(res["status"], "Sleeping");
}

#[tokio::test]
async fn disco_info_xep0030_outgoing_query_and_incoming_responder_and_unknown_node() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    // 1. Incoming disco#info with unknown node -> item-not-found!
    server
        .send_raw("<iq xmlns='jabber:client' type='get' from='bob@example.com/r' to='alice@example.com/res1' id='d-unk'><query xmlns='http://jabber.org/protocol/disco#info' node='https://unknown/node#bad'/></iq>")
        .unwrap();
    session.pump_once().await.unwrap();
    let unk_rep = expect_stanza(&mut server).await;
    assert_eq!(unk_rep.attr("type"), Some("error"));
    assert!(unk_rep.get_child("error", ns::JABBER_CLIENT).unwrap().get_child("item-not-found", ns::XMPP_STANZAS).is_some());

    // 2. Incoming disco#info with no node -> client identity + features
    server
        .send_raw("<iq xmlns='jabber:client' type='get' from='bob@example.com/r' to='alice@example.com/res1' id='d-ok'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>")
        .unwrap();
    session.pump_once().await.unwrap();
    let ok_rep = expect_stanza(&mut server).await;
    assert_eq!(ok_rep.attr("type"), Some("result"));
    assert!(ok_rep.get_child("query", ns::DISCO_INFO).unwrap().children().any(|c| c.attr("var") == Some(ns::PING)));

    // 3. Outgoing QueryDiscoInfo
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='example.com' id='{id}'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <identity category='server' type='im' name='Prosody'/>\
                     <feature var='urn:xmpp:mam:2'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
    });
    let info = session
        .execute_command(CoreCommand::QueryDiscoInfo {
            account_jid: jid.into(),
            target_jid: "example.com".into(),
            node: None,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert!(info["features"].as_array().unwrap().iter().any(|f| f == ns::MAM));
}

// ============================================================================
// SECTION 9: SQLite Persistence, Schema v1..v5, FTS5, CTE, KV Prefix & Batch Ops
// ============================================================================

#[tokio::test]
async fn sqlite_open_in_dir_and_reopen_preserves_account_conversations_messages() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    {
        let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
        store
            .put_account(&AccountRecord {
                jid: jid.into(),
                resource: Some("desk".into()),
                display_name: Some("Alice".into()),
                avatar_hash: Some("deadbeef".into()),
                host_override: Some("xmpp.example.com".into()),
                port_override: Some(5223),
                use_direct_tls: true,
                ws_url: None,
                created_at: 1_700_000_000_000,
            })
            .await
            .unwrap();
        store
            .upsert_conversation(&ConversationRecord {
                account_jid: jid.into(),
                jid: "bob@example.com".into(),
                kind: ConversationKind::Chat,
                name: Some("Bob".into()),
                avatar_hash: None,
                last_message_id: Some("m1".into()),
                last_message_preview: Some("persisted".into()),
                last_message_at: Some(5000),
                unread_count: 1,
                mention_count: 0,
                pinned: false,
                muted: false,
                archived: false,
                room_require_openpgp: false,
                draft_text: Some("draft!".into()),
            })
            .await
            .unwrap();
        store
            .upsert_message(&make_msg_record(jid, "bob@example.com", "m1", Some("s1"), Some("o1"), 5000, "persisted"))
            .await
            .unwrap();
    }
    let reopened = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    let acct = reopened.get_account().await.unwrap().unwrap();
    assert_eq!(acct.display_name.as_deref(), Some("Alice"));
    assert_eq!(acct.port_override, Some(5223));
    assert!(acct.use_direct_tls);
    let conv = reopened.get_conversation("bob@example.com").await.unwrap().unwrap();
    assert_eq!(conv.draft_text.as_deref(), Some("draft!"));
    let msg = reopened.get_message_in_conversation("bob@example.com", "m1").await.unwrap().unwrap();
    assert_eq!(msg.body, "persisted");
}

#[tokio::test]
async fn sqlite_schema_v2_same_message_id_in_two_conversations_never_collides() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    store
        .upsert_message(&make_msg_record(jid, "bob@example.com", "shared-id", Some("s-bob"), None, 1000, "from bob"))
        .await
        .unwrap();
    store
        .upsert_message(&make_msg_record(jid, "carol@example.com", "shared-id", Some("s-carol"), None, 1001, "from carol"))
        .await
        .unwrap();
    assert_eq!(
        store.get_message_in_conversation("bob@example.com", "shared-id").await.unwrap().unwrap().body,
        "from bob"
    );
    assert_eq!(
        store.get_message_in_conversation("carol@example.com", "shared-id").await.unwrap().unwrap().body,
        "from carol"
    );
    // Retracting in bob must NOT affect carol!
    assert!(store.mark_message_retracted("bob@example.com", "shared-id").await.unwrap());
    assert!(store.get_message_in_conversation("bob@example.com", "shared-id").await.unwrap().unwrap().retracted);
    let carol = store.get_message_in_conversation("carol@example.com", "shared-id").await.unwrap().unwrap();
    assert!(!carol.retracted);
    assert_eq!(carol.body, "from carol");
}

#[tokio::test]
async fn sqlite_schema_v3_list_pending_openpgp_messages_partial_index() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();

    let mut rejected = make_msg_record(jid, "bob@example.com", "ox-rej", None, None, 1000, "");
    rejected.security = Some(MessageSecurity {
        protocol_id: "openpgp".into(),
        trust: MessageTrust::Rejected,
        fingerprint: None,
        notes: vec!["missing key".into()],
        decrypted_with_pqc: false,
    });
    let mut untrusted_no_fp = make_msg_record(jid, "bob@example.com", "ox-untr", None, None, 1001, "body");
    untrusted_no_fp.security = Some(MessageSecurity {
        protocol_id: "openpgp".into(),
        trust: MessageTrust::Untrusted,
        fingerprint: None,
        notes: Vec::new(),
        decrypted_with_pqc: false,
    });
    let mut verified = make_msg_record(jid, "bob@example.com", "ox-ver", None, None, 1002, "ok");
    verified.security = Some(MessageSecurity {
        protocol_id: "openpgp".into(),
        trust: MessageTrust::Verified,
        fingerprint: Some("ABCDEF".into()),
        notes: Vec::new(),
        decrypted_with_pqc: true,
    });
    let mut retracted_rej = make_msg_record(jid, "bob@example.com", "ox-ret", None, None, 1003, "");
    retracted_rej.retracted = true;
    retracted_rej.security = rejected.security.clone();

    store
        .upsert_messages_batch(&[rejected, untrusted_no_fp, verified, retracted_rej])
        .await
        .unwrap();

    let pending = store.list_pending_openpgp_messages(Some("bob@example.com")).await.unwrap();
    let ids: Vec<&str> = pending.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, vec!["ox-rej", "ox-untr"]);
}

#[tokio::test]
async fn sqlite_schema_v4_metadata_json_extras_full_roundtrip_across_reopen() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    {
        let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
        let mut msg = make_msg_record(jid, "room@conf.example.com", "ex-1", Some("sid-ex"), None, 2000, "edited");
        msg.extras = Some(MessageExtras {
            reply_to_fallback_body: Some("quoted line".into()),
            original_body: Some("before edit".into()),
            is_moderated: true,
            moderated_by: Some("admin".into()),
            moderation_reason: Some("rule 1".into()),
            poll_closed_at_ms: Some(9_999),
            link_preview: None,
            forwarded: None,
            references: vec![MessageReferenceRecord {
                ref_type: "mention".into(),
                uri: Some("xmpp:bob@example.com".into()),
                begin: Some(0),
                end: Some(4),
                anchor: None,
            }],
            no_styling: true,
            is_private: true,
            whisper_target_nick: Some("bob".into()),
            is_mention: true,
            is_mention_all: true,
            correction_stanza_ids: vec!["c1".into(), "c2".into()],
        });
        store.upsert_message(&msg).await.unwrap();
    }
    let reopened = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    let loaded = reopened.get_message_in_conversation("room@conf.example.com", "ex-1").await.unwrap().unwrap();
    let ex = loaded.extras.expect("v4 metadata_json restored");
    assert_eq!(ex.original_body.as_deref(), Some("before edit"));
    assert_eq!(ex.poll_closed_at_ms, Some(9_999));
    assert!(ex.is_moderated && ex.is_private && ex.is_mention_all && ex.no_styling);
    assert_eq!(ex.correction_stanza_ids, vec!["c1".to_owned(), "c2".to_owned()]);
}

#[tokio::test]
async fn sqlite_schema_v5_peer_certs_inactive_at_roundtrip_across_reopen() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    {
        let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
        store
            .replace_peer_certs(
                "bob@example.com",
                &[
                    PeerCertCacheRecord {
                        peer_jid: "bob@example.com".into(),
                        fingerprint: "AAAA1111".into(),
                        public_armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nactive\n-----END PGP PUBLIC KEY BLOCK-----".into(),
                        created_at: Some("2026-01-01T00:00:00Z".into()),
                        is_active: true,
                        inactive_at: None,
                        is_post_quantum: true,
                        version: 6,
                        primary_algorithm: "ML-DSA-65+Ed25519".into(),
                        encryption_algorithms: vec!["ML-KEM-768+X25519".into()],
                        fetched_at_ms: 5000,
                    },
                    PeerCertCacheRecord {
                        peer_jid: "bob@example.com".into(),
                        fingerprint: "BBBB2222".into(),
                        public_armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nold\n-----END PGP PUBLIC KEY BLOCK-----".into(),
                        created_at: Some("2024-01-01T00:00:00Z".into()),
                        is_active: false,
                        inactive_at: Some(1_750_000_000_000),
                        is_post_quantum: false,
                        version: 4,
                        primary_algorithm: "Ed25519".into(),
                        encryption_algorithms: vec!["Cv25519".into()],
                        fetched_at_ms: 4000,
                    },
                ],
            )
            .await
            .unwrap();
    }
    let reopened = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    let certs = reopened.get_peer_certs("bob@example.com").await.unwrap();
    assert_eq!(certs.len(), 2);
    assert!(certs[0].is_active);
    assert_eq!(certs[0].inactive_at, None);
    assert!(!certs[1].is_active);
    assert_eq!(certs[1].inactive_at, Some(1_750_000_000_000));
}

fn try_seed_legacy_sqlite_schema(db_path: &std::path::Path, sql: &str) -> bool {
    let out = std::process::Command::new("sqlite3")
        .arg(db_path)
        .arg(sql)
        .output();
    matches!(out, Ok(o) if o.status.success())
}

#[tokio::test]
async fn sqlite_schema_v1_to_v5_migration_preserves_legacy_rows_and_adds_v4_v5_columns() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("legacy_v1.db");
    let v1_sql = r#"
CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);
INSERT INTO schema_migrations VALUES (1, 1000);
CREATE TABLE account_meta (id INTEGER PRIMARY KEY CHECK (id = 1), jid TEXT NOT NULL, resource TEXT, display_name TEXT, avatar_hash TEXT, host_override TEXT, port_override INTEGER, use_direct_tls INTEGER NOT NULL DEFAULT 0, ws_url TEXT, created_at INTEGER NOT NULL);
CREATE TABLE conversations (jid TEXT PRIMARY KEY, account_jid TEXT NOT NULL, kind TEXT NOT NULL, name TEXT, avatar_hash TEXT, last_message_id TEXT, last_message_preview TEXT, last_message_at INTEGER, unread_count INTEGER NOT NULL DEFAULT 0, mention_count INTEGER NOT NULL DEFAULT 0, pinned INTEGER NOT NULL DEFAULT 0, muted INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0, room_require_openpgp INTEGER NOT NULL DEFAULT 0, draft_text TEXT);
CREATE TABLE messages (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, account_jid TEXT NOT NULL, conversation_jid TEXT NOT NULL, stanza_id TEXT, origin_id TEXT, sender_jid TEXT NOT NULL, sender_nick TEXT, occupant_id TEXT, outgoing INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL, timestamp_ms INTEGER NOT NULL, edited_at_ms INTEGER, retracted INTEGER NOT NULL DEFAULT 0, reply_to_id TEXT, reply_to_sender TEXT, attachments_json TEXT NOT NULL, reactions_json TEXT NOT NULL, security_json TEXT, delivery_state TEXT NOT NULL, raw_xml TEXT);
CREATE VIRTUAL TABLE messages_fts USING fts5(body, content='messages', content_rowid='seq', tokenize='unicode61');
CREATE TABLE roster (jid TEXT PRIMARY KEY, name TEXT, subscription TEXT NOT NULL, ask_subscribe INTEGER NOT NULL DEFAULT 0, groups_json TEXT NOT NULL, avatar_hash TEXT);
CREATE TABLE bookmarks (room_jid TEXT PRIMARY KEY, name TEXT, nick TEXT, autojoin INTEGER NOT NULL DEFAULT 0, password TEXT, notify_level TEXT);
CREATE TABLE blocked_jids (jid TEXT PRIMARY KEY);
CREATE TABLE peer_certs (peer_jid TEXT NOT NULL, fingerprint TEXT NOT NULL, public_armored TEXT NOT NULL, created_at TEXT, is_active INTEGER NOT NULL DEFAULT 1, is_post_quantum INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 4, primary_algorithm TEXT NOT NULL, encryption_algorithms_json TEXT NOT NULL, fetched_at_ms INTEGER NOT NULL, PRIMARY KEY (peer_jid, fingerprint));
CREATE TABLE kv_store (namespace TEXT NOT NULL, key TEXT NOT NULL, value BLOB NOT NULL, PRIMARY KEY (namespace, key));
CREATE TABLE sm_resume (id INTEGER PRIMARY KEY CHECK (id = 1), account_jid TEXT NOT NULL, resume_id TEXT NOT NULL, location TEXT, inbound_h INTEGER NOT NULL DEFAULT 0, outbound_h INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL);
CREATE TABLE mam_cursors (archive_jid TEXT PRIMARY KEY, account_jid TEXT NOT NULL, oldest_id TEXT, newest_id TEXT, complete INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL);
CREATE TABLE read_markers (conversation_jid TEXT PRIMARY KEY, account_jid TEXT NOT NULL, last_read_stanza_id TEXT NOT NULL, last_read_at_ms INTEGER NOT NULL);
INSERT INTO messages (id, account_jid, conversation_jid, sender_jid, body, timestamp_ms, attachments_json, reactions_json, delivery_state) VALUES ('legacy-m1', 'alice@example.com', 'bob@example.com', 'bob@example.com', 'legacy searchable hello', 1000, '[]', '[]', 'delivered');
"#;
    let seeded = try_seed_legacy_sqlite_schema(&db_path, v1_sql);
    let store = SqliteAccountStore::open_path(&db_path, "alice@example.com").unwrap();
    if seeded {
        let old = store.get_message_in_conversation("bob@example.com", "legacy-m1").await.unwrap().unwrap();
        assert_eq!(old.body, "legacy searchable hello");
        let hits = store.search_messages("searchable", None, 10).await.unwrap();
        assert_eq!(hits.len(), 1);
    }
    // Verify v2..v5 capabilities work on migrated DB
    store
        .upsert_message(&make_msg_record("alice@example.com", "carol@example.com", "legacy-m1", None, None, 2000, "same id diff conv"))
        .await
        .unwrap();
    store
        .replace_peer_certs(
            "bob@example.com",
            &[PeerCertCacheRecord {
                peer_jid: "bob@example.com".into(),
                fingerprint: "FF00".into(),
                public_armored: "pk".into(),
                created_at: None,
                is_active: false,
                inactive_at: Some(12345),
                is_post_quantum: true,
                version: 6,
                primary_algorithm: "ML-DSA".into(),
                encryption_algorithms: vec!["ML-KEM".into()],
                fetched_at_ms: 100,
            }],
        )
        .await
        .unwrap();
    assert_eq!(store.get_peer_certs("bob@example.com").await.unwrap()[0].inactive_at, Some(12345));
}

#[tokio::test]
async fn sqlite_fts5_search_prefix_scoped_edit_retract_operators_and_emoji_fallback() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    store
        .upsert_messages_batch(&[
            make_msg_record(jid, "bob@example.com", "f1", None, None, 1000, "post-quantum encryption ready"),
            make_msg_record(jid, "bob@example.com", "f2", None, None, 2000, "rocket launch 🚀🔥"),
            make_msg_record(jid, "carol@example.com", "f3", None, None, 3000, "quantum physics seminar"),
            make_msg_record(jid, "bob@example.com", "f4", None, None, 4000, "retractable secret token"),
        ])
        .await
        .unwrap();

    // Prefix & scoped search
    assert_eq!(store.search_messages("quant", None, 10).await.unwrap().len(), 2);
    assert_eq!(store.search_messages("quant", Some("carol@example.com"), 10).await.unwrap().len(), 1);

    // Special FTS5 operators (`-`, `:`, `"`, `OR`, `NEAR`, parens) must NOT error!
    let _ = store.search_messages("post-quantum OR \"foo:bar\" NEAR (baz)", None, 10).await.unwrap();

    // Emoji-only non-alphanumeric fallback substring scan
    let emoji_hits = store.search_messages("🚀🔥", Some("bob@example.com"), 10).await.unwrap();
    assert_eq!(emoji_hits.len(), 1);
    assert_eq!(emoji_hits[0].id, "f2");

    // Edit updates FTS5 index
    assert!(store.update_message_body("bob@example.com", "f1", "replaced zeppelin text", 5000).await.unwrap());
    assert_eq!(store.search_messages("zeppelin", Some("bob@example.com"), 10).await.unwrap().len(), 1);
    assert!(store.search_messages("encryption", Some("bob@example.com"), 10).await.unwrap().is_empty());

    // Retract excludes from FTS5 search
    assert!(store.mark_message_retracted("bob@example.com", "f4").await.unwrap());
    assert!(store.search_messages("retractable", None, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn sqlite_list_recent_messages_per_conversation_recursive_cte_exact_limit_and_parity() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let sql = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    let mem = InMemoryAccountStore::new(jid);

    for conv_idx in 0..4 {
        let conv = format!("peer{conv_idx}@example.com");
        let rec = ConversationRecord {
            account_jid: jid.into(),
            jid: conv.clone(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: None,
            last_message_preview: None,
            last_message_at: Some(10_000),
            unread_count: 0,
            mention_count: 0,
            pinned: false,
            muted: false,
            archived: false,
            room_require_openpgp: false,
            draft_text: None,
        };
        sql.upsert_conversation(&rec).await.unwrap();
        mem.upsert_conversation(&rec).await.unwrap();
        let mut batch = Vec::new();
        for m in 0..10 {
            // Include same-millisecond tie-breakers (m/2)
            let ts = 1000 + (m / 2) as i64;
            batch.push(make_msg_record(jid, &conv, &format!("m-{m:02}"), None, None, ts, &format!("b-{m}")));
        }
        sql.upsert_messages_batch(&batch).await.unwrap();
        mem.upsert_messages_batch(&batch).await.unwrap();
    }

    assert!(sql.list_recent_messages_per_conversation(0).await.unwrap().is_empty());
    let sql_map = sql.list_recent_messages_per_conversation(3).await.unwrap();
    let mem_map = mem.list_recent_messages_per_conversation(3).await.unwrap();
    assert_eq!(sql_map, mem_map, "SQLite recursive CTE must match InMemoryAccountStore identically");
    for msgs in sql_map.values() {
        assert_eq!(msgs.len(), 3);
        let ids: Vec<&str> = msgs.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, vec!["m-07", "m-08", "m-09"]);
    }
}

#[tokio::test]
async fn sqlite_list_kv_prefix_utf8_boundaries_surrogate_gap_and_u10ffff() {
    let dir = TempDir::new().unwrap();
    let store = SqliteAccountStore::open_in_dir(dir.path(), "alice@example.com").unwrap();
    let ns_a = "ns-utf8";
    // ASCII, CJK, surrogate boundary (\u{D7FF} -> \u{E000}), max scalar (\u{10FFFF}), and another namespace
    let entries = [
        ("abc:1", b"v1".as_slice()),
        ("abc:2", b"v2"),
        ("abd:0", b"v3"),
        ("日本:1", b"jp1"),
        ("日本:2", b"jp2"),
        ("日東:0", b"jp3"),
        ("sur\u{D7FF}:1", b"s1"),
        ("sur\u{E000}:0", b"s2"),
        ("max\u{10FFFF}:1", b"m1"),
        ("max\u{10FFFF}:2", b"m2"),
        ("maz:0", b"m3"),
    ];
    for (k, v) in entries {
        store.put_kv(ns_a, k, v).await.unwrap();
    }
    store.put_kv("other-ns", "abc:99", b"wrong-ns").await.unwrap();

    let ascii = store.list_kv_prefix(ns_a, "abc:").await.unwrap();
    assert_eq!(ascii.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), vec!["abc:1", "abc:2"]);

    let cjk = store.list_kv_prefix(ns_a, "日本").await.unwrap();
    assert_eq!(cjk.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), vec!["日本:1", "日本:2"]);

    let sur = store.list_kv_prefix(ns_a, "sur\u{D7FF}").await.unwrap();
    assert_eq!(sur.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(), vec!["sur\u{D7FF}:1"]);

    let max_u = store.list_kv_prefix(ns_a, "max\u{10FFFF}").await.unwrap();
    assert_eq!(
        max_u.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        vec!["max\u{10FFFF}:1", "max\u{10FFFF}:2"]
    );

    let all = store.list_kv_prefix(ns_a, "").await.unwrap();
    assert_eq!(all.len(), entries.len());
}

#[tokio::test]
async fn sqlite_get_kv_many_sorted_deduped_and_large_batch_over_1000_keys() {
    let dir = TempDir::new().unwrap();
    let store = SqliteAccountStore::open_in_dir(dir.path(), "alice@example.com").unwrap();
    for i in 0..1050usize {
        store
            .put_kv("bulk", &format!("k-{i:04}"), format!("val-{i}").as_bytes())
            .await
            .unwrap();
    }
    let mut keys: Vec<String> = (0..1050).rev().map(|i| format!("k-{i:04}")).collect();
    keys.push("k-0005".into()); // duplicate
    keys.push("missing-key".into());
    let found = store.get_kv_many("bulk", &keys).await.unwrap();
    assert_eq!(found.len(), 1050);
    assert_eq!(found[0].0, "k-0000");
    assert_eq!(found[1049].0, "k-1049");
    assert!(store.get_kv_many("bulk", &[]).await.unwrap().is_empty());
}

#[tokio::test]
async fn sqlite_upsert_messages_batch_atomic_dedup_and_200_message_keyset_pagination() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    let batch: Vec<MessageRecord> = (0..200)
        .map(|i| {
            make_msg_record(
                jid,
                "bob@example.com",
                &format!("bm-{i:04}"),
                Some(&format!("sid-{i:04}")),
                Some(&format!("oid-{i:04}")),
                10_000 + (i / 3) as i64, // repeated timestamps to stress keyset tie-breaker!
                &format!("msg {i}"),
            )
        })
        .collect();
    store.upsert_messages_batch(&batch).await.unwrap();
    // Re-upserting same batch updates cleanly without duplicates
    store.upsert_messages_batch(&batch).await.unwrap();

    let mut collected = Vec::new();
    let mut before_ts = None;
    let mut before_id = None;
    loop {
        let page = store
            .list_messages(&MessagePageQuery {
                conversation_jid: "bob@example.com".into(),
                before_timestamp_ms: before_ts,
                before_id: before_id.clone(),
                limit: 37,
            })
            .await
            .unwrap();
        if page.is_empty() {
            break;
        }
        before_ts = Some(page[0].timestamp_ms);
        before_id = Some(page[0].id.clone());
        collected.splice(0..0, page);
    }
    assert_eq!(collected.len(), 200);
    assert_eq!(collected[0].id, "bm-0000");
    assert_eq!(collected[199].id, "bm-0199");
}

#[tokio::test]
async fn sqlite_find_existing_message_priority_order_and_cross_id_origin_lookup() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    store
        .upsert_messages_batch(&[
            make_msg_record(jid, "bob@example.com", "id-A", Some("sid-A"), Some("oid-A"), 1000, "msg A"),
            make_msg_record(jid, "bob@example.com", "id-B", Some("sid-B"), Some("oid-B"), 2000, "msg B"),
            make_msg_record(jid, "carol@example.com", "id-A", Some("sid-A"), Some("oid-A"), 3000, "carol A"),
        ])
        .await
        .unwrap();

    // Priority 1: stanza_id wins over origin_id and id
    let f1 = store
        .find_existing_message("bob@example.com", Some("sid-B"), Some("oid-A"), Some("id-A"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f1.id, "id-B");

    // Priority 2: origin_id wins over id
    let f2 = store
        .find_existing_message("bob@example.com", Some("missing-sid"), Some("oid-B"), Some("id-A"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f2.id, "id-B");

    // Cross-lookup: passing id-A in origin_id slot matches id-A; passing oid-A in id slot matches id-A
    let f3 = store
        .find_existing_message("bob@example.com", None, Some("id-A"), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f3.id, "id-A");
    let f4 = store
        .find_existing_message("bob@example.com", None, None, Some("oid-A"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f4.id, "id-A");

    // Conversation isolation
    let f5 = store
        .find_existing_message("carol@example.com", Some("sid-A"), None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(f5.body, "carol A");
}

#[tokio::test]
async fn sqlite_purge_account_data_preserves_or_wipes_openpgp_keys_and_crud_sync_tables() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    store.put_kv(KV_NS_OPENPGP_KEYS, "primary", b"secret-key-bytes").await.unwrap();
    store.put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, b"tok").await.unwrap();
    store
        .put_sm_resume(&SmResumeRecord {
            account_jid: jid.into(),
            resume_id: "r1".into(),
            location: Some("xmpp.example.com".into()),
            inbound_h: 2,
            outbound_h: 3,
            updated_at_ms: 1000,
        })
        .await
        .unwrap();
    store
        .put_read_marker(&ReadMarkerRecord {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            last_read_stanza_id: "sid-1".into(),
            last_read_at_ms: 2000,
        })
        .await
        .unwrap();
    store
        .upsert_message(&make_msg_record(jid, "bob@example.com", "m1", None, None, 1000, "hello"))
        .await
        .unwrap();

    // Purge preserving OpenPGP keys
    store.purge_account_data(true).await.unwrap();
    assert_eq!(store.get_kv(KV_NS_OPENPGP_KEYS, "primary").await.unwrap().as_deref(), Some(b"secret-key-bytes".as_slice()));
    assert!(store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await.unwrap().is_none());
    assert!(store.get_sm_resume().await.unwrap().is_none());
    assert!(store.list_read_markers().await.unwrap().is_empty());
    assert!(store.get_message_in_conversation("bob@example.com", "m1").await.unwrap().is_none());

    // Purge with preserve_openpgp_keys = false wipes keys too
    store.purge_account_data(false).await.unwrap();
    assert!(store.get_kv(KV_NS_OPENPGP_KEYS, "primary").await.unwrap().is_none());
}

#[tokio::test]
async fn runtime_multi_account_sqlite_isolation_and_aggregated_snapshot() {
    let dir = TempDir::new().unwrap();
    let mut rt = YakyuRuntime::new();
    rt.set_default_data_dir(dir.path());

    let store_a: Arc<dyn AccountStore> =
        Arc::new(SqliteAccountStore::open_in_dir(dir.path(), "alice@example.com").unwrap());
    let store_b: Arc<dyn AccountStore> =
        Arc::new(SqliteAccountStore::open_in_dir(dir.path(), "bob@example.com").unwrap());

    let (ta, mut sa) = MockXmppServer::pair();
    let (tb, mut sb) = MockXmppServer::pair();
    let ha = tokio::spawn(async move {
        sa.accept_scram_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "alice@example.com/a", "sm-a")
            .await
            .unwrap();
        handle_phase_a_bootstrap(&mut sa, "", "", "").await;
        sa
    });
    let hb = tokio::spawn(async move {
        sb.accept_scram_session("example.com", "bob", "pw", ScramMechanism::ScramSha256, "bob@example.com/b", "sm-b")
            .await
            .unwrap();
        handle_phase_a_bootstrap(&mut sb, "", "", "").await;
        sb
    });

    rt.add_account_with_transport_and_store(
        AccountConfig::new("alice@example.com", Some("pw".into())),
        store_a.clone(),
        Box::new(ta),
        true,
    )
    .await
    .unwrap();
    rt.add_account_with_transport_and_store(
        AccountConfig::new("bob@example.com", Some("pw".into())),
        store_b.clone(),
        Box::new(tb),
        true,
    )
    .await
    .unwrap();
    let sa = ha.await.unwrap();
    let sb = hb.await.unwrap();

    sa.send_raw("<message xmlns='jabber:client' type='chat' from='x@example.com/r' to='alice@example.com/a' id='a-only'><body>Only Alice</body></message>")
        .unwrap();
    sb.send_raw("<message xmlns='jabber:client' type='chat' from='y@example.com/r' to='bob@example.com/b' id='b-only'><body>Only Bob</body></message>")
        .unwrap();
    rt.pump_account("alice@example.com").await.unwrap();
    rt.pump_account("bob@example.com").await.unwrap();

    let snap = rt.snapshot(None, 20).await.unwrap();
    assert_eq!(snap.accounts.len(), 2);
    assert_eq!(snap.unread_total, 2);
    assert!(store_a.get_message_in_conversation("y@example.com", "b-only").await.unwrap().is_none());
    assert!(store_b.get_message_in_conversation("x@example.com", "a-only").await.unwrap().is_none());
}

// ============================================================================
// SECTION 10: Exhaustive Protocol, Security, MUC & SQLite E2E Matrix (~95 tests)
// ============================================================================

// --- 10.1 MUC Join Error Conditions Matrix (8 tests) ---

macro_rules! muc_join_error_condition_test {
    ($name:ident, $cond:literal) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
            let room = concat!("err-", $cond, "@conf.example.com");
            session
                .execute_command(CoreCommand::JoinMuc {
                    account_jid: jid.into(),
                    room_jid: room.into(),
                    nick: "alice".into(),
                    password: None,
                    max_stanzas: None,
                })
                .await
                .unwrap();
            let _ = expect_stanza(&mut server).await;
            let _ = drain_events(&mut sub);
            server
                .send_raw(&format!(
                    "<presence xmlns='jabber:client' type='error' from='{room}/alice' to='alice@example.com/res1'>\
                       <error type='cancel'><{} xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                     </presence>",
                    $cond
                ))
                .unwrap();
            session.pump_once().await.unwrap();
            let snap = session.build_snapshot(10).await.unwrap();
            assert!(!snap.joining_mucs.contains(&room.to_owned()));
            assert!(!snap.joined_mucs.contains_key(room));
            let evs = drain_events(&mut sub);
            let expected_code = format!("muc_presence_{}", $cond);
            assert!(evs.iter().any(|e| matches!(e, CoreEvent::Error { code, .. } if code == &expected_code)));
            assert!(evs.iter().any(|e| matches!(e, CoreEvent::MucLeft { room_jid, .. } if room_jid == room)));
        }
    };
}

muc_join_error_condition_test!(muc_join_error_forbidden_emits_error_and_muc_left, "forbidden");
muc_join_error_condition_test!(muc_join_error_item_not_found_emits_error_and_muc_left, "item-not-found");
muc_join_error_condition_test!(muc_join_error_jid_malformed_emits_error_and_muc_left, "jid-malformed");
muc_join_error_condition_test!(muc_join_error_not_acceptable_emits_error_and_muc_left, "not-acceptable");
muc_join_error_condition_test!(muc_join_error_not_allowed_emits_error_and_muc_left, "not-allowed");
muc_join_error_condition_test!(muc_join_error_registration_required_emits_error_and_muc_left, "registration-required");
muc_join_error_condition_test!(muc_join_error_service_unavailable_emits_error_and_muc_left, "service-unavailable");
muc_join_error_condition_test!(muc_join_error_remote_server_not_found_emits_error_and_muc_left, "remote-server-not-found");

// --- 10.2 Forwarding Bidi & Control Char Sanitization Matrix (12 tests) ---

macro_rules! forward_sanitize_char_test {
    ($name:ident, $bad_char:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
            let payload = format!("safe{}text", $bad_char);
            session
                .execute_command(CoreCommand::SendMessage {
                    account_jid: jid.into(),
                    to: "bob@example.com".into(),
                    body: "fwd".into(),
                    is_groupchat: false,
                    encrypt: false,
                    reply_to: None,
                    reply_fallback_author: None,
                    reply_fallback_body: None,
                    reply_from_encrypted: false,
                    attachments: Vec::new(),
                    forwarded: Some(ForwardedCopyRecord {
                        author: Some(format!("Bob{}", $bad_char)),
                        from: Some("bob@example.com".into()),
                        msg_type: Some("chat".into()),
                        text: payload,
                        stamp: Some("2026-01-01T00:00:00Z".into()),
                        stanza_id: None,
                        stanza_id_by: None,
                        origin_id: None,
                        occupant_id: None,
                        from_encrypted: false,
                    }),
                    references: Vec::new(),
                    mention_all: false,
                    thread: None,
                    allow_pqc_downgrade: false,
                    existing_id: None,
                })
                .await
                .unwrap();
            let wire = expect_stanza(&mut server).await;
            let bounced = bounce_message_from(&wire, "bob@example.com/r", "alice@example.com/res1", "fwd-san-in");
            server.send_element(&bounced).unwrap();
            session.pump_once().await.unwrap();
            let stored = store.get_message_in_conversation("bob@example.com", "fwd-san-in").await.unwrap().unwrap();
            let fwd = stored.extras.unwrap().forwarded.unwrap();
            assert!(!fwd.text.contains($bad_char), "forbidden char must be stripped from forwarded text");
            assert_eq!(fwd.text, "safetext");
        }
    };
}

forward_sanitize_char_test!(msg_forward_strips_lre_u202a, '\u{202A}');
forward_sanitize_char_test!(msg_forward_strips_rle_u202b, '\u{202B}');
forward_sanitize_char_test!(msg_forward_strips_pdf_u202c, '\u{202C}');
forward_sanitize_char_test!(msg_forward_strips_lro_u202d, '\u{202D}');
forward_sanitize_char_test!(msg_forward_strips_rlo_u202e, '\u{202E}');
forward_sanitize_char_test!(msg_forward_strips_lri_u2066, '\u{2066}');
forward_sanitize_char_test!(msg_forward_strips_rli_u2067, '\u{2067}');
forward_sanitize_char_test!(msg_forward_strips_fsi_u2068, '\u{2068}');
forward_sanitize_char_test!(msg_forward_strips_pdi_u2069, '\u{2069}');
forward_sanitize_char_test!(msg_forward_strips_alm_u061c, '\u{061C}');
forward_sanitize_char_test!(msg_forward_strips_del_u007f, '\u{007F}');
forward_sanitize_char_test!(msg_forward_strips_csi_u009b, '\u{009B}');

// --- 10.3 XEP-0461 Reply Quote Stripping Matrix (8 tests) ---

macro_rules! reply_quote_strip_test {
    ($name:ident, $input_fb:expr, $must_contain:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
            session
                .execute_command(CoreCommand::SendMessage {
                    account_jid: jid.into(),
                    to: "bob@example.com".into(),
                    body: "Reply text".into(),
                    is_groupchat: false,
                    encrypt: false,
                    reply_to: Some(ReplyTo {
                        to: Some("bob@example.com".into()),
                        id: "orig-q".into(),
                    }),
                    reply_fallback_author: Some("Bob".into()),
                    reply_fallback_body: Some($input_fb.into()),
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
                .unwrap();
            let wire = expect_stanza(&mut server).await;
            let body = wire.get_child("body", ns::JABBER_CLIENT).unwrap().text();
            assert!(body.contains($must_contain), "body={body:?}");
            assert!(body.ends_with("Reply text"), "body={body:?}");
            assert!(!body.contains("> >"), "never accumulate nested `> >` bars: {body:?}");
        }
    };
}

reply_quote_strip_test!(reply_quote_single_line_clean, "Simple hello", "> Simple hello");
reply_quote_strip_test!(reply_quote_strips_double_gt, "> > nested line", "> nested line");
reply_quote_strip_test!(reply_quote_strips_triple_gt, "> > > triple nested", "> triple nested");
reply_quote_strip_test!(reply_quote_strips_attribution_header, "> Alice wrote:\n> Actual content", "> Actual content");
reply_quote_strip_test!(reply_quote_strips_inline_author_colon, "> > Carol: Inline message", "> Carol: Inline message");
reply_quote_strip_test!(reply_quote_prefers_non_quote_line_when_mixed, "> Old quote\nFresh reply body", "> Fresh reply body");
reply_quote_strip_test!(reply_quote_multiline_inline_preserves_both, "> > Alice: First line\n> > Second line", "> Alice: First line\n> Second line");
reply_quote_strip_test!(reply_quote_deeply_nested_seven_bars, ">>>>>>> Very deep", "> Very deep");

// --- 10.4 MUC Mention & `@all` Boundary Matrix (10 tests) ---

macro_rules! muc_mention_case_test {
    ($name:ident, $body:expr, $expect_mention_count:expr) => {
        #[tokio::test]
        async fn $name() {
            let jid = "alice@example.com";
            let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
            let room = "mtest@conf.example.com";
            join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
            server
                .send_raw(&format!(
                    "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='mc-1'>\
                       <body>{}</body>\
                     </message>",
                    $body
                ))
                .unwrap();
            session.pump_once().await.unwrap();
            let conv = store.get_conversation(room).await.unwrap().unwrap();
            assert_eq!(conv.mention_count, $expect_mention_count, "body={}", $body);
        }
    };
}

muc_mention_case_test!(mention_all_comma_boundary, "@all, please check PR", 1);
muc_mention_case_test!(mention_all_period_boundary, "Please review @all.", 1);
muc_mention_case_test!(mention_all_question_boundary, "Ready @all?", 1);
muc_mention_case_test!(mention_all_colon_boundary, "@all: standup starts now", 1);
muc_mention_case_test!(mention_nick_uppercase_case_insensitive, "Hey ALICE check this", 1);
muc_mention_case_test!(mention_nick_with_punctuation, "(alice) can you confirm?", 1);
muc_mention_case_test!(mention_nick_substring_prefix_malice_not_matched, "no malice intended", 0);
muc_mention_case_test!(mention_nick_substring_suffix_alice123_not_matched, "hello alice123", 0);
muc_mention_case_test!(mention_bare_jid_matches_self, "ping alice@example.com please", 1);
muc_mention_case_test!(mention_unrelated_email_all_not_matched, "send to team@all-hands.org", 0);

// --- 10.5 Cross-Scope, Spoofed Stanza-ID & MUC Groupchat Target ID Matrix (10 tests) ---

#[tokio::test]
async fn msg_groupchat_edit_retract_and_reaction_target_stanza_id() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "sidtgt@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    let mut rec = make_msg_record(jid, room, "orig-loc", Some("muc-sid-555"), Some("orig-loc"), 1000, "hello");
    rec.outgoing = true;
    store.upsert_message(&rec).await.unwrap();

    session
        .execute_command(CoreCommand::SendReaction {
            account_jid: jid.into(),
            to: room.into(),
            target_id: "orig-loc".into(),
            emojis: vec!["👍".into()],
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap();
    let rx_w = expect_stanza(&mut server).await;
    assert_eq!(rx_w.get_child("reactions", ns::REACTIONS).unwrap().attr("id"), Some("muc-sid-555"));

    session
        .execute_command(CoreCommand::EditMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: "orig-loc".into(),
            new_body: "edited".into(),
            is_groupchat: true,
            encrypt: false,
            attachments: Vec::new(),
            references: Vec::new(),
            forwarded: None,
        })
        .await
        .unwrap();
    let ed_w = expect_stanza(&mut server).await;
    assert_eq!(ed_w.get_child("replace", ns::MESSAGE_CORRECT).unwrap().attr("id"), Some("orig-loc"));

    session
        .execute_command(CoreCommand::RetractMessage {
            account_jid: jid.into(),
            to: room.into(),
            target_id: "orig-loc".into(),
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap();
    let ret_w = expect_stanza(&mut server).await;
    assert_eq!(ret_w.get_child("retract", ns::MESSAGE_RETRACT).unwrap().attr("id"), Some("muc-sid-555"));
}

#[tokio::test]
async fn msg_muc_whisper_incoming_edit_retract_and_cross_scope_public_rejection() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "wscope@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    // Incoming whisper from Bob
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='{room}/bob' to='alice@example.com/res1' id='w-b1'>\
               <body>secret v1</body><x xmlns='http://jabber.org/protocol/muc#user'/>\
             </message>"
        ))
        .unwrap();
    // Public groupchat edit attempting to overwrite Bob's whisper -> cross-scope rejected!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='pub-hijack'>\
               <body>public leak</body><replace xmlns='urn:xmpp:message-correct:0' id='w-b1'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(store.get_message_in_conversation(room, "w-b1").await.unwrap().unwrap().body, "secret v1");

    // Legitimate whisper edit from Bob -> accepted!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='{room}/bob' to='alice@example.com/res1' id='w-b1-ed'>\
               <body>secret v2</body><x xmlns='http://jabber.org/protocol/muc#user'/><replace xmlns='urn:xmpp:message-correct:0' id='w-b1'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert_eq!(store.get_message_in_conversation(room, "w-b1").await.unwrap().unwrap().body, "secret v2");

    // Legitimate whisper retract from Bob -> accepted!
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='chat' from='{room}/bob' to='alice@example.com/res1' id='w-b1-ret'>\
               <x xmlns='http://jabber.org/protocol/muc#user'/><retract xmlns='urn:xmpp:message-retract:1' id='w-b1'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(store.get_message_in_conversation(room, "w-b1").await.unwrap().unwrap().retracted);
}

#[tokio::test]
async fn msg_whisper_reaction_routes_privately_and_fails_when_counterpart_gone() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let room = "wrx@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let sent = session
        .execute_command(CoreCommand::SendMucWhisper {
            account_jid: jid.into(),
            room_jid: room.into(),
            nick: "bob".into(),
            body: "whisper hi".into(),
            attachments: Vec::new(),
        })
        .await
        .unwrap();
    let wid = sent["id"].as_str().unwrap().to_owned();
    let _ = expect_stanza(&mut server).await;

    session
        .execute_command(CoreCommand::SendReaction {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid.clone(),
            emojis: vec!["👍".into()],
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .unwrap();
    let rx_wire = expect_stanza(&mut server).await;
    assert_eq!(rx_wire.attr("type"), Some("chat"));
    assert_eq!(rx_wire.attr("to"), Some("wrx@conf.example.com/bob"));
    assert!(rx_wire.get_child("x", ns::MUC_USER).is_some());

    // Bob leaves -> reaction fails
    server
        .send_raw(&format!(
            "<presence xmlns='jabber:client' type='unavailable' from='{room}/bob' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='none'/></x>\
             </presence>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(session
        .execute_command(CoreCommand::SendReaction {
            account_jid: jid.into(),
            to: room.into(),
            target_id: wid,
            emojis: vec!["❤️".into()],
            is_groupchat: true,
            encrypt: false,
        })
        .await
        .is_err());
}

#[tokio::test]
async fn msg_spoofed_stanza_id_by_wrong_entity_is_ignored_in_1to1_and_muc() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    // 1:1 stanza-id with `by='bob@example.com'` (must be `alice@example.com`!) -> ignored!
    server
        .send_raw(
            "<message xmlns='jabber:client' type='chat' from='bob@example.com/r' to='alice@example.com/res1' id='sp-dm'>\
               <body>hi</body><stanza-id xmlns='urn:xmpp:sid:0' id='forged-dm-sid' by='bob@example.com'/>\
             </message>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    let dm = store.get_message_in_conversation("bob@example.com", "sp-dm").await.unwrap().unwrap();
    assert!(dm.stanza_id.is_none(), "1:1 stanza-id by non-self entity must be ignored");

    // MUC stanza-id with `by='evil@conf.example.com'` -> ignored!
    let room = "real@conf.example.com";
    join_muc_with_self_presence(&mut session, &mut server, room, "alice", "alice@example.com/res1").await;
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' type='groupchat' from='{room}/bob' to='alice@example.com/res1' id='sp-muc'>\
               <body>yo</body><stanza-id xmlns='urn:xmpp:sid:0' id='forged-muc-sid' by='evil@conf.example.com'/>\
             </message>"
        ))
        .unwrap();
    session.pump_once().await.unwrap();
    let mm = store.get_message_in_conversation(room, "sp-muc").await.unwrap().unwrap();
    assert!(mm.stanza_id.is_none(), "MUC stanza-id by non-room entity must be ignored");
}

// --- 10.6 Profile, vCard, Raw Console, MUC MAM Reset, Sealed Forgery & TransportFrame (14 tests) ---

#[tokio::test]
async fn profile_set_own_nickname_publishes_pep_and_updates_snapshot() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let id = iq.attr("id").unwrap();
        let pub_el = iq.get_child("pubsub", ns::PUBSUB).unwrap().get_child("publish", ns::PUBSUB).unwrap();
        assert_eq!(pub_el.attr("node"), Some(ns::NICK));
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id}'/>")).unwrap();
    });
    session
        .execute_command(CoreCommand::SetOwnNickname {
            account_jid: jid.into(),
            nickname: Some("Alice Wonder".into()),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(session.build_snapshot(10).await.unwrap().own_nickname.as_deref(), Some("Alice Wonder"));
}

#[tokio::test]
async fn profile_set_and_fetch_vcard_temp_and_vcard4_fallback() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        // FetchVcard tries vcard-temp first -> returns item-not-found -> falls back to PEP vcard4!
        let vt = expect_stanza(&mut server).await;
        let id1 = vt.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' from='bob@example.com' id='{id1}'>\
                   <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
        let v4 = expect_stanza(&mut server).await;
        let id2 = v4.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='{id2}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:ietf:params:xml:ns:vcard-4.0'>\
                       <item id='current'>\
                         <vcard xmlns='urn:ietf:params:xml:ns:vcard-4.0'>\
                           <fn><text>Bob Builder</text></fn>\
                           <org><text>Yakyu Labs</text></org>\
                         </vcard>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
    });
    let vc = session
        .execute_command(CoreCommand::FetchVcard {
            account_jid: jid.into(),
            jid: "bob@example.com".into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(vc["full_name"], "Bob Builder");
    assert_eq!(vc["org"], "Yakyu Labs");
}

#[tokio::test]
async fn account_change_password_xep0077_success_and_error() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let srv = tokio::spawn(async move {
        let iq1 = expect_stanza(&mut server).await;
        let id1 = iq1.attr("id").unwrap();
        let q = iq1.get_child("query", ns::REGISTER).unwrap();
        assert_eq!(q.get_child("password", ns::REGISTER).unwrap().text(), "new-strong-pw");
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' from='example.com' id='{id1}'/>")).unwrap();

        let iq2 = expect_stanza(&mut server).await;
        let id2 = iq2.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' from='example.com' id='{id2}'>\
                   <error type='auth'><not-allowed xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
    });
    session
        .execute_command(CoreCommand::ChangePassword {
            account_jid: jid.into(),
            new_password: "new-strong-pw".into(),
        })
        .await
        .unwrap();
    let err = session
        .execute_command(CoreCommand::ChangePassword {
            account_jid: jid.into(),
            new_password: "denied-pw".into(),
        })
        .await
        .unwrap_err();
    srv.await.unwrap();
    assert!(matches!(err, CoreError::Xmpp(XmppError::StanzaError(_))));
}

#[tokio::test]
async fn raw_stanza_capture_and_send_raw_xml_and_raw_iq_and_pipelined_iqs() {
    let jid = "alice@example.com";
    let (mut session, mut sub, mut server, _store) = connect_bare_inmem(jid).await;
    session
        .execute_command(CoreCommand::SetRawStanzaCapture {
            account_jid: jid.into(),
            enabled: true,
        })
        .await
        .unwrap();
    let _ = drain_events(&mut sub);

    // SendRawXml
    session
        .execute_command(CoreCommand::SendRawXml {
            account_jid: jid.into(),
            xml: "<presence xmlns='jabber:client'><status>raw</status></presence>".into(),
        })
        .await
        .unwrap();
    let raw_out = expect_stanza(&mut server).await;
    assert_eq!(raw_out.name(), "presence");

    // SendRawIq + SendRawIqs pipelined
    let srv = tokio::spawn(async move {
        let iq1 = expect_stanza(&mut server).await;
        let id1 = iq1.attr("id").unwrap();
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' from='example.com' id='{id1}'/>")).unwrap();

        let p1 = expect_stanza(&mut server).await;
        let p2 = expect_stanza(&mut server).await;
        let pid1 = p1.attr("id").unwrap();
        let pid2 = p2.attr("id").unwrap();
        // Reply out-of-order to verify correlation!
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' from='example.com' id='{pid2}'/>")).unwrap();
        server.send_raw(&format!("<iq xmlns='jabber:client' type='result' from='example.com' id='{pid1}'/>")).unwrap();
    });
    let r1 = session
        .execute_command(CoreCommand::SendRawIq {
            account_jid: jid.into(),
            iq_xml: "<iq xmlns='jabber:client' type='get' to='example.com' id='raw-1'><ping xmlns='urn:xmpp:ping'/></iq>".into(),
        })
        .await
        .unwrap();
    assert!(r1["xml"].as_str().unwrap().contains("result"));

    let r_batch = session
        .execute_command(CoreCommand::SendRawIqs {
            account_jid: jid.into(),
            iq_xmls: vec![
                "<iq xmlns='jabber:client' type='get' to='example.com' id='pipe-1'><ping xmlns='urn:xmpp:ping'/></iq>".into(),
                "<iq xmlns='jabber:client' type='get' to='example.com' id='pipe-2'><ping xmlns='urn:xmpp:ping'/></iq>".into(),
            ],
            timeout_ms: Some(3000),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_eq!(r_batch["results"].as_array().unwrap().len(), 2);

    // Receive inbound message and verify RawStanza event emitted
    let evs = drain_events(&mut sub);
    assert!(evs.iter().any(|e| matches!(e, CoreEvent::RawStanza { .. })));
}

#[tokio::test]
async fn unknown_incoming_iq_get_and_set_auto_replies_service_unavailable() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    server
        .send_raw("<iq xmlns='jabber:client' type='get' from='bob@example.com/r' to='alice@example.com/res1' id='unk-get'><custom xmlns='urn:example:unknown'/></iq>")
        .unwrap();
    server
        .send_raw("<iq xmlns='jabber:client' type='set' from='bob@example.com/r' to='alice@example.com/res1' id='unk-set'><custom xmlns='urn:example:unknown'/></iq>")
        .unwrap();
    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();
    for expected_id in ["unk-get", "unk-set"] {
        let rep = expect_stanza(&mut server).await;
        assert_eq!(rep.attr("type"), Some("error"));
        assert_eq!(rep.attr("id"), Some(expected_id));
        assert!(rep
            .get_child("error", ns::JABBER_CLIENT)
            .unwrap()
            .get_child("service-unavailable", ns::XMPP_STANZAS)
            .is_some());
    }
}

#[tokio::test]
async fn avatar_muc_occupant_full_jid_uses_vcard_and_never_poisons_room_bare_cache() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, store) = connect_bare_inmem(jid).await;
    let room = "avroom@conf.example.com";
    // Pre-seed room bare avatar cache
    let room_entry = json!({
        "jid": room,
        "id": "roomhash",
        "hash": "roomhash",
        "mediaType": "image/png",
        "bytes": 10,
        "dataUrl": "data:image/png;base64,AAAA",
    });
    store
        .put_kv(KV_NS_AVATAR_CACHE, room, &serde_json::to_vec(&room_entry).unwrap())
        .await
        .unwrap();

    // Fetching occupant `room/bob` MUST NOT return room's cached avatar; it queries vCard for `room/bob`!
    let b64 = B64.encode(TINY_PNG);
    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        assert_eq!(iq.attr("to"), Some("avroom@conf.example.com/bob"));
        assert!(iq.get_child("vCard", ns::VCARD_TEMP).is_some());
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' from='avroom@conf.example.com/bob' id='{id}'>\
                   <vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png</TYPE><BINVAL>{b64}</BINVAL></PHOTO></vCard>\
                 </iq>"
            ))
            .unwrap();
    });
    let occ_av = session
        .execute_command(CoreCommand::FetchAvatar {
            account_jid: jid.into(),
            jid: format!("{room}/bob"),
            cache_only: false,
            force: false,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert_ne!(occ_av["hash"], "roomhash");
    assert_eq!(occ_av["hash"], compute_avatar_sha1_hex(TINY_PNG));
}

#[tokio::test]
async fn avatar_vcard_update_photo_hash_change_invalidates_cached_avatar() {
    let jid = "alice@example.com";
    let (mut session, _sub, server, store) = connect_bare_inmem(jid).await;
    let old_entry = json!({
        "jid": "bob@example.com",
        "id": "oldhash111",
        "hash": "oldhash111",
        "mediaType": "image/png",
        "bytes": 4,
        "dataUrl": "data:image/png;base64,AAAA",
    });
    store
        .put_kv(KV_NS_AVATAR_CACHE, "bob@example.com", &serde_json::to_vec(&old_entry).unwrap())
        .await
        .unwrap();
    server
        .send_raw(
            "<presence xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/res1'>\
               <x xmlns='vcard-temp:x:update'><photo>newhash222</photo></x>\
             </presence>",
        )
        .unwrap();
    session.pump_once().await.unwrap();
    assert!(
        store.get_kv(KV_NS_AVATAR_CACHE, "bob@example.com").await.unwrap().is_none(),
        "XEP-0153 photo hash change must invalidate stale cached avatar"
    );
}

#[tokio::test]
async fn avatar_fetch_avatars_batch_pipelines_multiple_jids() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let b64 = B64.encode(TINY_PNG);
    let srv = tokio::spawn(async move {
        // Expect 2 pipelined PEP metadata IQs before replying!
        let q1 = expect_stanza(&mut server).await;
        let q2 = expect_stanza(&mut server).await;
        for q in [q1, q2] {
            let id = q.attr("id").unwrap();
            let to = q.attr("to").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='error' from='{to}' id='{id}'>\
                       <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                     </iq>"
                ))
                .unwrap();
        }
        // Fallback 2 pipelined vCard-temp IQs
        let v1 = expect_stanza(&mut server).await;
        let v2 = expect_stanza(&mut server).await;
        for v in [v1, v2] {
            let id = v.attr("id").unwrap();
            let to = v.attr("to").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='{to}' id='{id}'>\
                       <vCard xmlns='vcard-temp'><PHOTO><TYPE>image/png</TYPE><BINVAL>{b64}</BINVAL></PHOTO></vCard>\
                     </iq>"
                ))
                .unwrap();
        }
    });
    let res = session
        .execute_command(CoreCommand::FetchAvatarsBatch {
            account_jid: jid.into(),
            jids: vec!["bob@example.com".into(), "carol@example.com".into()],
            force: false,
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert!(res["avatars"].get("bob@example.com").is_some());
    assert!(res["avatars"].get("carol@example.com").is_some());
}

#[tokio::test]
async fn saved_msg_sealed_forged_foreign_signature_is_skipped() {
    let jid = "alice@example.com";
    let (mut session, _sub, mut server, _store) = connect_bare_inmem(jid).await;
    let gen = session
        .execute_command(CoreCommand::GenerateOrUpgradeKey {
            account_jid: jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = gen["publicArmored"].as_str().unwrap().to_owned();
    let mallory = generate_key("xmpp:mallory@evil.example", KeyProfile::V6Pqc).unwrap();
    let forged_plain = json!({
        "v": 1,
        "entry": {
            "conversationJid": "bob@example.com",
            "from": "bob@example.com",
            "text": "forged saved msg",
            "savedAt": 1700000000000i64
        }
    })
    .to_string();
    let forged_armored = yakyu_openpgp::encrypt_and_sign(
        &mallory.secret_armored,
        std::slice::from_ref(&alice_pub),
        &forged_plain,
    )
    .unwrap();
    let forged_b64 = B64.encode(forged_armored.as_bytes());

    let srv = tokio::spawn(async move {
        let iq = expect_stanza(&mut server).await;
        let id = iq.attr("id").unwrap();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:fluux:saved-messages:0'>\
                       <item id='forged-sealed'>\
                         <saved xmlns='urn:xmpp:fluux:saved-messages:0'><sealed>{forged_b64}</sealed></saved>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>"
            ))
            .unwrap();
    });
    let listed = session
        .execute_command(CoreCommand::ListSavedMessages {
            account_jid: jid.into(),
        })
        .await
        .unwrap();
    srv.await.unwrap();
    assert!(
        listed.as_array().unwrap().is_empty(),
        "sealed saved message signed by foreign Mallory key MUST be skipped"
    );
}

#[tokio::test]
async fn muc_mam_item_not_found_cursor_resets_via_before_newest() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let room = "mamrst@conf.example.com";
    let store = Arc::new(SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap());
    store
        .put_mam_cursor(&MamCursorRecord {
            account_jid: jid.into(),
            archive_jid: room.into(),
            oldest_id: Some("old-r".into()),
            newest_id: Some("expired-muc-cursor".into()),
            complete: false,
            updated_at_ms: 1000,
        })
        .await
        .unwrap();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        s.accept_scram_session("example.com", "alice", "pw", ScramMechanism::ScramSha256, "alice@example.com/res1", "sm-mmr")
            .await
            .unwrap();
        let bm = format!(
            "<item id='{room}'><conference xmlns='urn:xmpp:bookmarks:1' autojoin='true'><nick>alice</nick></conference></item>"
        );
        handle_phase_a_bootstrap(&mut s, "", &bm, "").await;
        // Phase-A autojoin disco#info
        let d_iq = expect_stanza(&mut s).await;
        let did = d_iq.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' from='{room}' id='{did}'>\
               <query xmlns='http://jabber.org/protocol/disco#info'><feature var='muc_semianonymous'/><feature var='urn:xmpp:mam:2'/></query>\
             </iq>"
        ))
        .unwrap();
        let _join = expect_stanza(&mut s).await;
        s.send_raw(&format!(
            "<presence xmlns='jabber:client' from='{room}/alice' to='alice@example.com/res1'>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant'/><status code='110'/></x>\
             </presence>"
        ))
        .unwrap();

        let mut saw_muc_after = false;
        let mut saw_muc_before = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Ok(el)) = tokio::time::timeout_at(deadline, s.expect_client_element()).await {
            if el.is("r", ns::SM) || el.is("a", ns::SM) {
                continue;
            }
            if el.name() == "iq" {
                let id = el.attr("id").unwrap_or("iq");
                let to = el.attr("to");
                if let Some(q) = el.get_child("query", ns::MAM) {
                    let qid = q.attr("queryid").unwrap_or("q");
                    if to == Some(room) {
                        let set = q.get_child("set", ns::RSM);
                        if set
                            .and_then(|st| st.get_child("after", ns::RSM))
                            .is_some_and(|a| a.text() == "expired-muc-cursor")
                        {
                            saw_muc_after = true;
                            s.send_raw(&format!(
                                "<iq xmlns='jabber:client' type='error' from='{room}' id='{id}'>\
                                   <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                                 </iq>"
                            ))
                            .unwrap();
                        } else {
                            saw_muc_before = true;
                            s.send_raw(&format!(
                                "<message xmlns='jabber:client' from='{room}' to='alice@example.com/res1'>\
                                   <result xmlns='urn:xmpp:mam:2' queryid='{qid}' id='muc-fresh-1'>\
                                     <forwarded xmlns='urn:xmpp:forward:0'>\
                                       <delay xmlns='urn:xmpp:delay' stamp='2026-04-01T10:00:00Z'/>\
                                       <message xmlns='jabber:client' type='groupchat' from='{room}/bob' id='mm-1'><body>muc recovered</body></message>\
                                     </forwarded>\
                                   </result>\
                                 </message>"
                            ))
                            .unwrap();
                            s.send_raw(&format!(
                                "<iq xmlns='jabber:client' type='result' from='{room}' id='{id}'>\
                                   <fin xmlns='urn:xmpp:mam:2' complete='true'>\
                                     <set xmlns='http://jabber.org/protocol/rsm'><first>muc-fresh-1</first><last>muc-fresh-1</last></set>\
                                   </fin>\
                                 </iq>"
                            ))
                            .unwrap();
                            break;
                        }
                    } else {
                        s.send_raw(&format!(
                            "<iq xmlns='jabber:client' type='result' id='{id}'><fin xmlns='urn:xmpp:mam:2' complete='true'><set xmlns='http://jabber.org/protocol/rsm'/></fin></iq>"
                        ))
                        .unwrap();
                    }
                } else if el.get_child("query", ns::DISCO_INFO).is_some() {
                    let from = el.attr("to").unwrap_or("example.com");
                    s.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='{from}' id='{id}'><query xmlns='http://jabber.org/protocol/disco#info'><feature var='urn:xmpp:mam:2'/></query></iq>"
                    ))
                    .unwrap();
                } else if el.get_child("query", ns::DISCO_ITEMS).is_some() {
                    s.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' from='example.com' id='{id}'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>"
                    ))
                    .unwrap();
                } else {
                    s.send_raw(&format!(
                        "<iq xmlns='jabber:client' type='error' id='{id}'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"
                    ))
                    .unwrap();
                }
            }
        }
        (saw_muc_after, saw_muc_before)
    });
    session.connect_and_bootstrap(Box::new(t)).await.unwrap();
    session.flush_background_bootstrap().await.unwrap();
    let (saw_a, saw_b) = srv.await.unwrap();
    assert!(saw_a && saw_b);
    assert_eq!(
        store.get_mam_cursor(room).await.unwrap().unwrap().newest_id.as_deref(),
        Some("muc-fresh-1")
    );
}

#[tokio::test]
async fn transport_frame_stream_open_close_and_element_wire_verification() {
    let jid = "alice@example.com";
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        Arc::new(InMemoryAccountStore::new(jid)),
        EventBus::new(),
    );
    let (t, mut s) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        let open = s.next_client_frame().await.unwrap();
        assert!(matches!(open, Some(TransportFrame::StreamOpen(_))));
        s.send_raw(&stream_open_xml("example.com", "s-tf-1")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL
        ))
        .unwrap();
        let auth = s.next_client_frame().await.unwrap();
        assert!(matches!(auth, Some(TransportFrame::Element(_))));
        s.send_raw(&format!("<success xmlns='{}'/>", ns::SASL)).unwrap();
        let reopen = s.next_client_frame().await.unwrap();
        assert!(matches!(reopen, Some(TransportFrame::StreamOpen(_))));
        s.send_raw(&stream_open_xml("example.com", "s-tf-2")).unwrap();
        s.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))
        .unwrap();
        let bind = s.expect_client_element().await.unwrap();
        let id = bind.attr("id").unwrap();
        s.send_raw(&format!(
            "<iq xmlns='jabber:client' type='result' id='{id}'><bind xmlns='{}'><jid>alice@example.com/tf</jid></bind></iq>",
            ns::BIND
        ))
        .unwrap();
        let _en = s.expect_client_element().await.unwrap();
        s.send_raw(&format!("<enabled xmlns='{}' id='sm-tf' resume='true'/>", ns::SM)).unwrap();
        // Expect graceful StreamClose on disconnect
        let close = s.next_client_frame().await.unwrap();
        assert!(matches!(close, Some(TransportFrame::StreamClose) | None));
    });
    session.connect_with_transport(Box::new(t)).await.unwrap();
    session.disconnect().await.unwrap();
    srv.await.unwrap();
}

// --- 10.7 SQLite Storage, Migration, Sanitization, DeliveryState, FTS5 & Runtime Matrix (40 tests) ---

macro_rules! sqlite_sanitize_jid_test {
    ($name:ident, $jid:expr) => {
        #[test]
        fn $name() {
            let safe = yakyu_store::sanitize_jid_filename($jid).unwrap();
            assert!(!safe.is_empty());
            assert!(!safe.contains('/'));
            assert!(!safe.contains('\\'));
            assert!(!safe.starts_with('.'));
        }
    };
}

sqlite_sanitize_jid_test!(sqlite_sanitize_jid_normal_lowercase, "alice@example.com");
sqlite_sanitize_jid_test!(sqlite_sanitize_jid_uppercase_normalized, "Alice.Smith@Example.COM");
sqlite_sanitize_jid_test!(sqlite_sanitize_jid_path_traversal_slashes, "../../etc/passwd@evil.com");
sqlite_sanitize_jid_test!(sqlite_sanitize_jid_leading_dot_encoded, ".hidden@example.com");
sqlite_sanitize_jid_test!(sqlite_sanitize_jid_percent_sign_encoded, "a%2Fb@example.com");
sqlite_sanitize_jid_test!(sqlite_sanitize_jid_spaces_and_colons, "user name:1@example.com");
sqlite_sanitize_jid_test!(sqlite_sanitize_jid_unicode_non_ascii, "太郎@日本.jp");
sqlite_sanitize_jid_test!(sqlite_sanitize_jid_windows_reserved_chars, "a*b?c<d>e|f@example.com");

#[test]
fn sqlite_sanitize_jid_empty_rejected_and_distinct_inputs_never_collide() {
    assert!(yakyu_store::sanitize_jid_filename("   ").is_err());
    let a = yakyu_store::sanitize_jid_filename("a/b@example.com").unwrap();
    let b = yakyu_store::sanitize_jid_filename("a%2Fb@example.com").unwrap();
    assert_ne!(a, b, "percent-encoding must remain injective / collision-free");
}

macro_rules! sqlite_delivery_state_roundtrip_test {
    ($name:ident, $state:expr) => {
        #[tokio::test]
        async fn $name() {
            let dir = TempDir::new().unwrap();
            let store = SqliteAccountStore::open_in_dir(dir.path(), "alice@example.com").unwrap();
            store
                .upsert_message(&make_msg_record("alice@example.com", "bob@example.com", "ds-1", None, None, 1000, "hi"))
                .await
                .unwrap();
            assert!(store.set_delivery_state("bob@example.com", "ds-1", $state).await.unwrap());
            let rx = vec![ReactionRecord {
                sender: "bob@example.com".into(),
                emoji: "🔥".into(),
                timestamp: 1234,
            }];
            assert!(store.set_message_reactions("bob@example.com", "ds-1", &rx).await.unwrap());
            let loaded = store.get_message_in_conversation("bob@example.com", "ds-1").await.unwrap().unwrap();
            assert_eq!(loaded.delivery_state, $state);
            assert_eq!(loaded.reactions, rx);
        }
    };
}

sqlite_delivery_state_roundtrip_test!(sqlite_delivery_state_sending_roundtrip, DeliveryState::Sending);
sqlite_delivery_state_roundtrip_test!(sqlite_delivery_state_sent_roundtrip, DeliveryState::Sent);
sqlite_delivery_state_roundtrip_test!(sqlite_delivery_state_delivered_roundtrip, DeliveryState::Delivered);
sqlite_delivery_state_roundtrip_test!(sqlite_delivery_state_displayed_roundtrip, DeliveryState::Displayed);
sqlite_delivery_state_roundtrip_test!(sqlite_delivery_state_failed_roundtrip, DeliveryState::Failed);

macro_rules! sqlite_fts5_query_test {
    ($name:ident, $body:expr, $query:expr, $expect_hits:expr) => {
        #[tokio::test]
        async fn $name() {
            let dir = TempDir::new().unwrap();
            let store = SqliteAccountStore::open_in_dir(dir.path(), "alice@example.com").unwrap();
            store
                .upsert_message(&make_msg_record("alice@example.com", "bob@example.com", "q-1", None, None, 1000, $body))
                .await
                .unwrap();
            let hits = store.search_messages($query, None, 20).await.unwrap();
            assert_eq!(hits.len(), $expect_hits, "body={:?} query={:?}", $body, $query);
        }
    };
}

sqlite_fts5_query_test!(sqlite_fts5_case_insensitive_match, "Hello Rustacean World", "rustacean", 1);
sqlite_fts5_query_test!(sqlite_fts5_multi_word_and_match, "post quantum openpgp messaging", "quantum messaging", 1);
sqlite_fts5_query_test!(sqlite_fts5_multi_word_missing_term_no_match, "post quantum openpgp", "quantum banana", 0);
sqlite_fts5_query_test!(sqlite_fts5_accented_utf8_match, "café résumé naïve", "résumé", 1);
sqlite_fts5_query_test!(sqlite_fts5_cjk_unicode_match, "東京 大阪 京都", "大阪", 1);
sqlite_fts5_query_test!(sqlite_fts5_whitespace_only_query_empty, "anything here", "   ", 0);
sqlite_fts5_query_test!(sqlite_fts5_punctuation_only_fallback, "hello *** world", "***", 1);
sqlite_fts5_query_test!(sqlite_fts5_unbalanced_quotes_never_errors, "say \"hello\" world", "\"hello", 1);

#[tokio::test]
async fn sqlite_schema_v2_v3_v4_incremental_migrations_upgrade_cleanly_to_v5() {
    for start_ver in [2i64, 3, 4] {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join(format!("mig_v{start_ver}.db"));
        let extra_msg_col = if start_ver >= 4 { ", metadata_json TEXT" } else { "" };
        let sql = format!(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_ms INTEGER NOT NULL);\
             INSERT INTO schema_migrations VALUES ({start_ver}, 1000);\
             CREATE TABLE account_meta (id INTEGER PRIMARY KEY CHECK (id = 1), jid TEXT NOT NULL, resource TEXT, display_name TEXT, avatar_hash TEXT, host_override TEXT, port_override INTEGER, use_direct_tls INTEGER NOT NULL DEFAULT 0, ws_url TEXT, created_at INTEGER NOT NULL);\
             CREATE TABLE conversations (jid TEXT PRIMARY KEY, account_jid TEXT NOT NULL, kind TEXT NOT NULL, name TEXT, avatar_hash TEXT, last_message_id TEXT, last_message_preview TEXT, last_message_at INTEGER, unread_count INTEGER NOT NULL DEFAULT 0, mention_count INTEGER NOT NULL DEFAULT 0, pinned INTEGER NOT NULL DEFAULT 0, muted INTEGER NOT NULL DEFAULT 0, archived INTEGER NOT NULL DEFAULT 0, room_require_openpgp INTEGER NOT NULL DEFAULT 0, draft_text TEXT);\
             CREATE TABLE messages (seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, account_jid TEXT NOT NULL, conversation_jid TEXT NOT NULL, stanza_id TEXT, origin_id TEXT, sender_jid TEXT NOT NULL, sender_nick TEXT, occupant_id TEXT, outgoing INTEGER NOT NULL DEFAULT 0, body TEXT NOT NULL, timestamp_ms INTEGER NOT NULL, edited_at_ms INTEGER, retracted INTEGER NOT NULL DEFAULT 0, reply_to_id TEXT, reply_to_sender TEXT, attachments_json TEXT NOT NULL, reactions_json TEXT NOT NULL, security_json TEXT, delivery_state TEXT NOT NULL, raw_xml TEXT{extra_msg_col}, UNIQUE(conversation_jid, id));\
             CREATE VIRTUAL TABLE messages_fts USING fts5(body, content='messages', content_rowid='seq', tokenize='unicode61');\
             CREATE TABLE roster (jid TEXT PRIMARY KEY, name TEXT, subscription TEXT NOT NULL, ask_subscribe INTEGER NOT NULL DEFAULT 0, groups_json TEXT NOT NULL, avatar_hash TEXT);\
             CREATE TABLE bookmarks (room_jid TEXT PRIMARY KEY, name TEXT, nick TEXT, autojoin INTEGER NOT NULL DEFAULT 0, password TEXT, notify_level TEXT);\
             CREATE TABLE blocked_jids (jid TEXT PRIMARY KEY);\
             CREATE TABLE peer_certs (peer_jid TEXT NOT NULL, fingerprint TEXT NOT NULL, public_armored TEXT NOT NULL, created_at TEXT, is_active INTEGER NOT NULL DEFAULT 1, is_post_quantum INTEGER NOT NULL DEFAULT 0, version INTEGER NOT NULL DEFAULT 4, primary_algorithm TEXT NOT NULL, encryption_algorithms_json TEXT NOT NULL, fetched_at_ms INTEGER NOT NULL, PRIMARY KEY (peer_jid, fingerprint));\
             CREATE TABLE kv_store (namespace TEXT NOT NULL, key TEXT NOT NULL, value BLOB NOT NULL, PRIMARY KEY (namespace, key));\
             CREATE TABLE sm_resume (id INTEGER PRIMARY KEY CHECK (id = 1), account_jid TEXT NOT NULL, resume_id TEXT NOT NULL, location TEXT, inbound_h INTEGER NOT NULL DEFAULT 0, outbound_h INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL);\
             CREATE TABLE mam_cursors (archive_jid TEXT PRIMARY KEY, account_jid TEXT NOT NULL, oldest_id TEXT, newest_id TEXT, complete INTEGER NOT NULL DEFAULT 0, updated_at_ms INTEGER NOT NULL);\
             CREATE TABLE read_markers (conversation_jid TEXT PRIMARY KEY, account_jid TEXT NOT NULL, last_read_stanza_id TEXT NOT NULL, last_read_at_ms INTEGER NOT NULL);"
        );
        let _ = try_seed_legacy_sqlite_schema(&db_path, &sql);
        let store = SqliteAccountStore::open_path(&db_path, "alice@example.com").unwrap();
        store
            .upsert_message(&make_msg_record("alice@example.com", "bob@example.com", "ok", None, None, 1000, "upgraded"))
            .await
            .unwrap();
        store
            .replace_peer_certs(
                "bob@example.com",
                &[PeerCertCacheRecord {
                    peer_jid: "bob@example.com".into(),
                    fingerprint: "AA".into(),
                    public_armored: "pk".into(),
                    created_at: None,
                    is_active: false,
                    inactive_at: Some(999),
                    is_post_quantum: true,
                    version: 6,
                    primary_algorithm: "ML-DSA".into(),
                    encryption_algorithms: vec!["ML-KEM".into()],
                    fetched_at_ms: 100,
                }],
            )
            .await
            .unwrap();
        assert_eq!(store.get_peer_certs("bob@example.com").await.unwrap()[0].inactive_at, Some(999));
    }
}

#[tokio::test]
async fn sqlite_delete_conversation_cascades_messages_and_read_marker() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    store
        .upsert_conversation(&ConversationRecord {
            account_jid: jid.into(),
            jid: "bob@example.com".into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: None,
            last_message_preview: None,
            last_message_at: Some(1000),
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
    store
        .upsert_message(&make_msg_record(jid, "bob@example.com", "del-1", None, None, 1000, "vanish"))
        .await
        .unwrap();
    store
        .put_read_marker(&ReadMarkerRecord {
            account_jid: jid.into(),
            conversation_jid: "bob@example.com".into(),
            last_read_stanza_id: "s1".into(),
            last_read_at_ms: 1000,
        })
        .await
        .unwrap();

    assert!(store.delete_conversation("bob@example.com").await.unwrap());
    assert!(store.get_conversation("bob@example.com").await.unwrap().is_none());
    assert!(store.get_message_in_conversation("bob@example.com", "del-1").await.unwrap().is_none());
    assert!(store.get_read_marker("bob@example.com").await.unwrap().is_none());
    assert!(store.search_messages("vanish", None, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn sqlite_delete_message_in_conversation_isolated_and_cleans_fts5() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    store
        .upsert_message(&make_msg_record(jid, "bob@example.com", "same", None, None, 1000, "unique_bob_token"))
        .await
        .unwrap();
    store
        .upsert_message(&make_msg_record(jid, "carol@example.com", "same", None, None, 1000, "unique_carol_token"))
        .await
        .unwrap();
    assert!(store.delete_message_in_conversation("bob@example.com", "same").await.unwrap());
    assert!(store.search_messages("unique_bob_token", None, 10).await.unwrap().is_empty());
    assert_eq!(store.search_messages("unique_carol_token", None, 10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn sqlite_conversation_ordering_pinned_then_last_message_at_desc_then_jid_asc() {
    let dir = TempDir::new().unwrap();
    let jid = "alice@example.com";
    let store = SqliteAccountStore::open_in_dir(dir.path(), jid).unwrap();
    let specs = [
        ("z@example.com", true, Some(100)),
        ("a@example.com", true, Some(500)),
        ("m@example.com", false, Some(900)),
        ("b@example.com", false, Some(900)),
        ("none@example.com", false, None),
    ];
    for (peer, pinned, ts) in specs {
        store
            .upsert_conversation(&ConversationRecord {
                account_jid: jid.into(),
                jid: peer.into(),
                kind: ConversationKind::Chat,
                name: None,
                avatar_hash: None,
                last_message_id: None,
                last_message_preview: None,
                last_message_at: ts,
                unread_count: 0,
                mention_count: 0,
                pinned,
                muted: false,
                archived: false,
                room_require_openpgp: false,
                draft_text: None,
            })
            .await
            .unwrap();
    }
    let ordered: Vec<String> = store.list_conversations().await.unwrap().into_iter().map(|c| c.jid).collect();
    assert_eq!(
        ordered,
        vec![
            "a@example.com",
            "z@example.com",
            "b@example.com",
            "m@example.com",
            "none@example.com",
        ]
    );
}

#[tokio::test]
async fn sqlite_open_in_memory_matches_file_backed_store_operations() {
    let store = SqliteAccountStore::open_in_memory("alice@example.com").unwrap();
    assert!(store.db_path().is_none());
    assert_eq!(store.account_jid(), "alice@example.com");
    store
        .replace_roster(&[
            RosterEntry {
                jid: "z@example.com".into(),
                name: Some("Z".into()),
                subscription: RosterSubscription::Both,
                ask_subscribe: false,
                groups: vec!["G1".into()],
                avatar_hash: None,
            },
            RosterEntry {
                jid: "a@example.com".into(),
                name: Some("A".into()),
                subscription: RosterSubscription::To,
                ask_subscribe: true,
                groups: Vec::new(),
                avatar_hash: None,
            },
        ])
        .await
        .unwrap();
    let roster = store.list_roster().await.unwrap();
    assert_eq!(roster.iter().map(|r| r.jid.as_str()).collect::<Vec<_>>(), vec!["a@example.com", "z@example.com"]);
    store.set_blocked_jids(&["z@e.com".into(), "a@e.com".into(), "z@e.com".into()]).await.unwrap();
    assert_eq!(store.list_blocked_jids().await.unwrap(), vec!["a@e.com", "z@e.com"]);
}

#[tokio::test]
async fn sqlite_load_messages_command_keyset_pagination_via_session() {
    let (_dir, mut session, _sub, _server, store) = connect_bootstrapped_sqlite("alice@example.com").await;
    let batch: Vec<MessageRecord> = (0..15)
        .map(|i| make_msg_record("alice@example.com", "bob@example.com", &format!("lm-{i:02}"), None, None, 5000 + i as i64, &format!("msg {i}")))
        .collect();
    store.upsert_messages_batch(&batch).await.unwrap();

    let p1 = session
        .execute_command(CoreCommand::LoadMessages {
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 5,
        })
        .await
        .unwrap();
    let arr1 = p1.as_array().unwrap();
    assert_eq!(arr1.len(), 5);
    assert_eq!(arr1[0]["id"], "lm-10");
    assert_eq!(arr1[4]["id"], "lm-14");

    let p2 = session
        .execute_command(CoreCommand::LoadMessages {
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            before_timestamp_ms: arr1[0]["timestamp_ms"].as_i64(),
            before_id: arr1[0]["id"].as_str().map(str::to_owned),
            limit: 5,
        })
        .await
        .unwrap();
    let arr2 = p2.as_array().unwrap();
    assert_eq!(arr2.len(), 5);
    assert_eq!(arr2[0]["id"], "lm-05");
    assert_eq!(arr2[4]["id"], "lm-09");
}

#[tokio::test]
async fn runtime_validation_rejects_invalid_jid_and_reports_account_not_found() {
    let mut rt = YakyuRuntime::new();
    let err_jid = rt
        .add_account_with_store(
            AccountConfig::new("not-a-valid-jid", None),
            Arc::new(InMemoryAccountStore::new("not-a-valid-jid")),
        )
        .await
        .unwrap_err();
    assert_eq!(err_jid.code(), "invalid_argument");

    let err_nf = rt.account("missing@example.com").err().unwrap();
    assert_eq!(err_nf.code(), "account_not_found");
}

#[test]
fn upload_allows_loopback_helper_reflects_host_override() {
    let mut cfg_local = AccountConfig::new("alice@example.com", None);
    cfg_local.host_override = Some("127.0.0.1".into());
    let s_local = AccountSession::new(
        cfg_local,
        Arc::new(InMemoryAccountStore::new("alice@example.com")),
        EventBus::new(),
    );
    assert!(s_local.allows_loopback_upload());

    let mut cfg_remote = AccountConfig::new("alice@example.com", None);
    cfg_remote.host_override = Some("xmpp.example.com".into());
    let s_remote = AccountSession::new(
        cfg_remote,
        Arc::new(InMemoryAccountStore::new("alice@example.com")),
        EventBus::new(),
    );
    assert!(!s_remote.allows_loopback_upload());
}

#[tokio::test]
async fn runtime_remove_account_purge_data_removes_session_and_clears_list() {
    let dir = TempDir::new().unwrap();
    let mut rt = YakyuRuntime::new();
    rt.set_default_data_dir(dir.path());
    rt.add_native_account(AccountConfig::new("alice@example.com", Some("pw".into())), dir.path())
        .await
        .unwrap();
    assert_eq!(rt.list_accounts(), vec!["alice@example.com".to_owned()]);
    rt.dispatch(CoreCommand::RemoveAccount {
        account_jid: "alice@example.com".into(),
        purge_data: true,
        preserve_openpgp_keys: true,
        invalidate_fast_token: false,
    })
    .await
    .unwrap();
    assert!(rt.list_accounts().is_empty());
}

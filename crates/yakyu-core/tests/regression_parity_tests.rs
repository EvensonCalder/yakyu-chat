//! P0 regression parity integration tests for `yakyu-core`.
//!
//! Covers:
//! 1. Reconnect state machine never emits `ConnectionStatus::Disconnected` or
//!    `ConnectionStatus::Error` on transient drops (abrupt EOF, `<stream:error>`,
//!    server stream close / `XmppEvent::Disconnected`, `drop_dead_connection_preserving_sm`,
//!    and transient reconnect dial failures while `was_reconnecting == true`), while
//!    `AuthRefused` with `password: None` (stale FAST token) DOES emit `Error` and
//!    deletes `KV_FAST_TOKEN_JSON` from the store.
//! 2. Legacy XEP-0484 FAST token + `user_agent_id` migration & passwordless SASL2
//!    `HT-SHA-256-NONE` authentication, including rotated `<token/>` persistence into
//!    `KV_FAST_TOKEN_JSON` and `prefer_hint` override of stale auto-generated UUIDs.
//! 3. Recovery key `RestoreBackup` + PEP verification sync (`urn:xmpp:fluux:verifications:1`
//!    and legacy `urn:xmpp:fluux:verifications:0` fallback on `<item-not-found/>`) +
//!    automatic `Tofu` -> `Verified` trust re-evaluation and pending OX message
//!    decryption without manual `SetKeyTrust`/`SyncVerifications`, plus `SetKeyTrust`
//!    pushing updated verifications to `urn:xmpp:fluux:verifications:1`.

#![cfg(not(target_arch = "wasm32"))]

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::Utc;
use minidom::Element;
use serde_json::json;
use yakyu_core::e2ee::build_verifications_data_element;
use yakyu_core::{
    AccountConfig, AccountSession, BackupDestination, BackupSource, ConnectionStatus,
    ConversationKind, CoreCommand, CoreError, CoreEvent, EventBus, EventSubscription, TrustAction,
    YakyuRuntime,
};
use yakyu_openpgp::{
    base64_encode_openpgp_block, encrypt_and_sign, encrypt_tsks_with_passphrase, generate_key,
    wrap_for_signcrypt, KeyProfile, KeyTrustLevel, LEGACY_VERIFICATIONS_NODE,
    VERIFICATION_SETS_NODE,
};
use yakyu_store::{
    AccountStore, ConversationRecord, DeliveryState, InMemoryAccountStore, MessagePageQuery,
    MessageRecord, MessageSecurity, MessageTrust, PeerCertCacheRecord, RosterEntry,
    RosterSubscription,
};
use yakyu_xmpp::mock::MockXmppServer;
use yakyu_xmpp::ns;
use yakyu_xmpp::sasl::{
    build_fast_response, FastToken, ScramMechanism, FAST_MECHANISM_SHA256_NONE,
};
use yakyu_xmpp::stanza::pep::build_ox_secretkey;
use yakyu_xmpp::{XmppError, XmppEvent};

const KV_NS_AUTH: &str = "auth";
const KV_FAST_TOKEN_JSON: &str = "fast_token";
const KV_USER_AGENT_ID: &str = "user_agent_id";

fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName")
}

/// Drain all currently queued `CoreEvent::ConnectionChanged` statuses for `account_jid`.
fn drain_connection_statuses(
    events: &mut EventSubscription,
    account_jid: &str,
) -> Vec<ConnectionStatus> {
    let mut out = Vec::new();
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::ConnectionChanged {
            account_jid: ev_jid,
            status,
            ..
        } = ev
        {
            if ev_jid == account_jid {
                out.push(status);
            }
        }
    }
    out
}

/// Receive the next non-SM stanza from the client (skipping XEP-0198 `<r/>` and `<a/>`).
async fn expect_client_stanza(server: &mut MockXmppServer) -> Element {
    loop {
        let el = server.expect_client_element().await.unwrap();
        if el.is("r", ns::SM) || el.is("a", ns::SM) {
            continue;
        }
        return el;
    }
}

/// Extract `(iq_id, node, item_id, payload)` from an outgoing PEP publish `<iq type='set'>`.
fn extract_pep_publish(iq: &Element) -> (String, String, Option<String>, Element) {
    assert_eq!(iq.name(), "iq", "expected <iq>, got {iq:?}");
    assert_eq!(iq.attr("type"), Some("set"));
    let iq_id = iq.attr("id").expect("IQ missing id").to_owned();
    let pubsub = iq
        .get_child("pubsub", ns::PUBSUB)
        .expect("IQ missing <pubsub>");
    let publish = pubsub
        .get_child("publish", ns::PUBSUB)
        .expect("pubsub missing <publish>");
    let node = publish.attr("node").expect("publish missing node").to_owned();
    let item = publish
        .get_child("item", ns::PUBSUB)
        .expect("publish missing <item>");
    let item_id = item.attr("id").map(str::to_owned);
    let payload = item
        .children()
        .next()
        .expect("publish <item> missing payload")
        .clone();
    (iq_id, node, item_id, payload)
}

/// Extract `(iq_id, node)` from an outgoing PEP items `<iq type='get'>`.
fn extract_pep_get(iq: &Element) -> (String, String) {
    assert_eq!(iq.name(), "iq", "expected <iq>, got {iq:?}");
    assert_eq!(iq.attr("type"), Some("get"));
    let iq_id = iq.attr("id").expect("IQ missing id").to_owned();
    let pubsub = iq
        .get_child("pubsub", ns::PUBSUB)
        .expect("IQ missing <pubsub>");
    let items = pubsub
        .get_child("items", ns::PUBSUB)
        .expect("pubsub missing <items>");
    let node = items.attr("node").expect("items missing node").to_owned();
    (iq_id, node)
}

fn iq_empty_result(id: &str) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "result")
        .attr(nc("id"), id)
        .build()
}

fn pep_items_result(iq_id: &str, node: &str, item_id: &str, payload: Element) -> Element {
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
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "result")
        .attr(nc("id"), iq_id)
        .append(pubsub)
        .build()
}

fn iq_item_not_found(iq_id: &str) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(nc("type"), "error")
        .attr(nc("id"), iq_id)
        .append(
            Element::builder("error", ns::JABBER_CLIENT)
                .attr(nc("type"), "cancel")
                .append(Element::builder("item-not-found", ns::XMPP_STANZAS).build())
                .build(),
        )
        .build()
}

fn sasl2_fast_features_xml() -> String {
    format!(
        "<stream:features xmlns:stream='{}'>\
           <authentication xmlns='{}'>\
             <mechanism>SCRAM-SHA-256</mechanism>\
             <inline>\
               <bind xmlns='{}'/>\
               <sm xmlns='{}'/>\
               <fast xmlns='{}'>\
                 <mechanism>{}</mechanism>\
               </fast>\
             </inline>\
           </authentication>\
         </stream:features>",
        ns::STREAM,
        ns::SASL2,
        ns::BIND2,
        ns::SM,
        ns::FAST,
        FAST_MECHANISM_SHA256_NONE,
    )
}

fn server_stream_open_xml(domain: &str, id: &str) -> String {
    format!(
        "<stream:stream xmlns='{}' xmlns:stream='{}' from='{domain}' id='{id}' version='1.0'>",
        ns::JABBER_CLIENT,
        ns::STREAM
    )
}

// ============================================================================
// 1. Reconnect state machine never emits `Disconnected` or `Error` on
//    transient drops, and `AuthRefused` with passwordless stale FAST token
//    emits `Error` + deletes `KV_FAST_TOKEN_JSON`.
// ============================================================================

#[tokio::test]
async fn transient_drops_stream_errors_and_reconnect_failures_only_emit_reconnecting() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let mut events = bus.subscribe();
    let cfg = AccountConfig::new(jid, Some("pw".into()));
    let mut session = AccountSession::new(cfg, store.clone(), bus);

    // --- Initial connect ---
    let (t1, mut s1) = MockXmppServer::pair();
    let srv1 = tokio::spawn(async move {
        s1.accept_scram_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "alice@example.com/res1",
            "sm-res-1",
        )
        .await
        .unwrap();
        s1
    });
    session.connect_with_transport(Box::new(t1)).await.unwrap();
    let mut s1 = srv1.await.unwrap();
    assert_eq!(session.status(), &ConnectionStatus::Connected);

    let initial_statuses = drain_connection_statuses(&mut events, jid);
    assert_eq!(
        initial_statuses,
        vec![ConnectionStatus::Connecting, ConnectionStatus::Connected]
    );

    let mut all_post_connect_statuses: Vec<ConnectionStatus> = Vec::new();

    // --- Path A: Abrupt server EOF / TCP close ---
    s1.close();
    let eof_res = session.pump_once().await.unwrap();
    assert!(eof_res.is_none(), "EOF must return Ok(None)");
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);

    let step_a = drain_connection_statuses(&mut events, jid);
    assert_eq!(
        step_a,
        vec![ConnectionStatus::Reconnecting],
        "abrupt EOF must transition directly to Reconnecting"
    );
    all_post_connect_statuses.extend(step_a);

    // --- Path B: Transient reconnect dial/stream failure while `was_reconnecting == true` ---
    let (t_fail, mut s_fail) = MockXmppServer::pair();
    let srv_fail = tokio::spawn(async move {
        let _open = s_fail.next_client_frame().await;
        // Drop immediately before completing handshake (transient transport failure).
        s_fail.close();
    });
    let dial_err = session
        .connect_with_transport(Box::new(t_fail))
        .await
        .expect_err("abruptly closed reconnect transport must fail");
    srv_fail.await.unwrap();
    assert!(
        !matches!(dial_err, CoreError::Xmpp(XmppError::AuthRefused(_))),
        "expected transient transport error, got {dial_err:?}"
    );
    assert_eq!(
        session.status(),
        &ConnectionStatus::Reconnecting,
        "transient reconnect failure while was_reconnecting must remain Reconnecting"
    );

    let step_b = drain_connection_statuses(&mut events, jid);
    assert!(
        !step_b.is_empty() && step_b.iter().all(|s| *s == ConnectionStatus::Reconnecting),
        "transient reconnect failure while reconnecting must only emit Reconnecting, got {step_b:?}"
    );
    all_post_connect_statuses.extend(step_b);

    // Recover via XEP-0198 SM resume!
    let (t2, mut s2) = MockXmppServer::pair();
    let srv2 = tokio::spawn(async move {
        s2.accept_sm_resume_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "sm-res-1",
            0,
        )
        .await
        .unwrap();
        s2
    });
    session.connect_with_transport(Box::new(t2)).await.unwrap();
    let s2 = srv2.await.unwrap();
    assert!(session.is_resumed(), "SM resume token must have been preserved");
    assert_eq!(session.status(), &ConnectionStatus::Connected);

    let step_b_rec = drain_connection_statuses(&mut events, jid);
    assert_eq!(
        step_b_rec,
        vec![ConnectionStatus::Connected],
        "recovery from Reconnecting must transition directly to Connected"
    );
    all_post_connect_statuses.extend(step_b_rec);

    // --- Path C: Server sends `<stream:error>` ---
    s2.send_raw(
        "<stream:error xmlns:stream='http://etherx.jabber.org/streams'>\
           <system-shutdown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/>\
         </stream:error>",
    )
    .unwrap();
    let stream_err = session
        .pump_once()
        .await
        .expect_err("<stream:error> must surface XmppError::StreamError");
    assert!(
        matches!(stream_err, CoreError::Xmpp(XmppError::StreamError { .. })),
        "expected StreamError, got {stream_err:?}"
    );
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);

    let step_c = drain_connection_statuses(&mut events, jid);
    assert_eq!(
        step_c,
        vec![ConnectionStatus::Reconnecting],
        "<stream:error> must transition to Reconnecting, never Disconnected or Error"
    );
    all_post_connect_statuses.extend(step_c);

    // Host calling `drop_dead_connection_preserving_sm()` after error also stays Reconnecting.
    session.drop_dead_connection_preserving_sm().await;
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);
    let step_c_drop = drain_connection_statuses(&mut events, jid);
    assert_eq!(step_c_drop, vec![ConnectionStatus::Reconnecting]);
    all_post_connect_statuses.extend(step_c_drop);

    // Recover again via SM resume.
    let (t3, mut s3) = MockXmppServer::pair();
    let srv3 = tokio::spawn(async move {
        s3.accept_sm_resume_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "sm-res-1",
            0,
        )
        .await
        .unwrap();
        s3
    });
    session.connect_with_transport(Box::new(t3)).await.unwrap();
    let s3 = srv3.await.unwrap();
    assert_eq!(session.status(), &ConnectionStatus::Connected);
    let step_c_rec = drain_connection_statuses(&mut events, jid);
    assert_eq!(step_c_rec, vec![ConnectionStatus::Connected]);
    all_post_connect_statuses.extend(step_c_rec);

    // --- Path D: Server sends `</stream:stream>` (`XmppEvent::Disconnected`) via cancel-safe loop ---
    s3.send_raw("</stream:stream>").unwrap();
    let raw_ev = session
        .poll_next_xmpp_event()
        .await
        .unwrap()
        .expect("server stream close must yield XmppEvent::Disconnected");
    assert!(
        matches!(raw_ev, XmppEvent::Disconnected { .. }),
        "expected XmppEvent::Disconnected, got {raw_ev:?}"
    );
    session.process_xmpp_event(raw_ev).await.unwrap();
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);

    let step_d = drain_connection_statuses(&mut events, jid);
    assert_eq!(
        step_d,
        vec![ConnectionStatus::Reconnecting],
        "XmppEvent::Disconnected must transition to Reconnecting, never Disconnected"
    );
    all_post_connect_statuses.extend(step_d);

    // Final recovery to Connected.
    let (t4, mut s4) = MockXmppServer::pair();
    let srv4 = tokio::spawn(async move {
        s4.accept_sm_resume_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "sm-res-1",
            0,
        )
        .await
        .unwrap();
        s4
    });
    session.connect_with_transport(Box::new(t4)).await.unwrap();
    let _s4 = srv4.await.unwrap();
    assert_eq!(session.status(), &ConnectionStatus::Connected);
    let step_d_rec = drain_connection_statuses(&mut events, jid);
    assert_eq!(step_d_rec, vec![ConnectionStatus::Connected]);
    all_post_connect_statuses.extend(step_d_rec);

    // --- Global invariant across EVERY post-connect transition ---
    assert!(
        !all_post_connect_statuses.is_empty(),
        "must have observed post-connect ConnectionChanged events"
    );
    for status in &all_post_connect_statuses {
        assert!(
            matches!(
                status,
                ConnectionStatus::Reconnecting | ConnectionStatus::Connected
            ),
            "post-connect transient drop/reconnect MUST ONLY emit Reconnecting or Connected; \
             found forbidden status {status:?} in {all_post_connect_statuses:?}"
        );
    }
    assert!(
        !all_post_connect_statuses
            .iter()
            .any(|s| matches!(s, ConnectionStatus::Disconnected | ConnectionStatus::Error(_))),
        "ZERO Disconnected and ZERO Error events allowed across transient drops"
    );
}

#[tokio::test]
async fn auth_refused_with_passwordless_stale_fast_token_emits_error_and_deletes_kv_token() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let stale_tok = FastToken {
        token: "stale-fast-token-revoked".into(),
        expiry: Some("2026-01-01T00:00:00Z".into()),
    };
    store
        .put_kv(
            KV_NS_AUTH,
            KV_FAST_TOKEN_JSON,
            &serde_json::to_vec(&stale_tok).unwrap(),
        )
        .await
        .unwrap();
    store
        .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, b"ua-stale-device")
        .await
        .unwrap();

    let bus = EventBus::new();
    let mut events = bus.subscribe();
    // Passwordless account relying solely on the persisted FAST token.
    let cfg = AccountConfig::new(jid, None);
    let mut session = AccountSession::new(cfg, store.clone(), bus);

    // Case 1: Initial connect rejected with SASL2 `<failure><not-authorized/></failure>`.
    let (t1, mut s1) = MockXmppServer::pair();
    let srv1 = tokio::spawn(async move {
        let _open = s1.next_client_frame().await.unwrap();
        s1.send_raw(&server_stream_open_xml("example.com", "s-fast-fail-1"))
            .unwrap();
        s1.send_raw(&sasl2_fast_features_xml()).unwrap();

        let auth = s1.expect_client_element().await.unwrap();
        assert!(auth.is("authenticate", ns::SASL2));
        assert_eq!(auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));

        s1.send_raw(
            "<failure xmlns='urn:xmpp:sasl:2'>\
               <not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>\
             </failure>",
        )
        .unwrap();
    });

    let err = session
        .connect_with_transport(Box::new(t1))
        .await
        .expect_err("revoked FAST token without password must fail with AuthRefused");
    srv1.await.unwrap();
    assert!(
        matches!(err, CoreError::Xmpp(XmppError::AuthRefused(_))),
        "expected AuthRefused, got {err:?}"
    );
    assert!(
        matches!(session.status(), ConnectionStatus::Error(_)),
        "AuthRefused must transition status to ConnectionStatus::Error, got {:?}",
        session.status()
    );

    let statuses1 = drain_connection_statuses(&mut events, jid);
    assert!(
        statuses1
            .last()
            .is_some_and(|s| matches!(s, ConnectionStatus::Error(_))),
        "must emit ConnectionStatus::Error on AuthRefused, got {statuses1:?}"
    );
    assert!(
        store
            .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
            .await
            .unwrap()
            .is_none(),
        "KV_FAST_TOKEN_JSON must be deleted from store when AuthRefused occurs with password: None"
    );

    // Case 2: Even when `was_reconnecting == true`, `AuthRefused` MUST emit `Error`
    // (NOT stay stuck in `Reconnecting`) and delete the stale FAST token!
    store
        .put_kv(
            KV_NS_AUTH,
            KV_FAST_TOKEN_JSON,
            &serde_json::to_vec(&stale_tok).unwrap(),
        )
        .await
        .unwrap();
    session.drop_dead_connection_preserving_sm().await;
    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);
    let _ = drain_connection_statuses(&mut events, jid);

    let (t2, mut s2) = MockXmppServer::pair();
    let srv2 = tokio::spawn(async move {
        let _open = s2.next_client_frame().await.unwrap();
        s2.send_raw(&server_stream_open_xml("example.com", "s-fast-fail-2"))
            .unwrap();
        s2.send_raw(&sasl2_fast_features_xml()).unwrap();

        let auth = s2.expect_client_element().await.unwrap();
        assert!(auth.is("authenticate", ns::SASL2));
        assert_eq!(auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));

        s2.send_raw(
            "<failure xmlns='urn:xmpp:sasl:2'>\
               <credentials-expired xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>\
             </failure>",
        )
        .unwrap();
    });

    let err2 = session
        .connect_with_transport(Box::new(t2))
        .await
        .expect_err("AuthRefused during reconnect must fail");
    srv2.await.unwrap();
    assert!(matches!(err2, CoreError::Xmpp(XmppError::AuthRefused(_))));
    assert!(
        matches!(session.status(), ConnectionStatus::Error(_)),
        "AuthRefused while was_reconnecting == true MUST still emit Error, got {:?}",
        session.status()
    );
    let statuses2 = drain_connection_statuses(&mut events, jid);
    assert_eq!(statuses2.len(), 1);
    assert!(matches!(statuses2[0], ConnectionStatus::Error(_)));
    assert!(
        store
            .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
            .await
            .unwrap()
            .is_none(),
        "stale KV_FAST_TOKEN_JSON must be deleted on reconnect AuthRefused"
    );
}

// ============================================================================
// 2. Legacy XEP-0484 FAST token + `user_agent_id` migration & passwordless
//    SASL2 `HT-SHA-256-NONE` authentication + rotated token persistence.
// ============================================================================

#[tokio::test]
async fn legacy_fast_token_and_user_agent_id_migrate_for_passwordless_sasl2_auth() {
    // Subcase A: Fresh store (KV_FAST_TOKEN_JSON and KV_USER_AGENT_ID both empty).
    // Subcase B: Store already contains a stale auto-generated KV_USER_AGENT_ID,
    //            while KV_FAST_TOKEN_JSON is empty -> `prefer_hint` must override it
    //            with the migrated `legacy-ua-uuid-999` bound to the legacy FAST token.
    for preseed_stale_ua in [false, true] {
        let jid = "alice@example.com";
        let store = Arc::new(InMemoryAccountStore::new(jid));
        assert!(
            store
                .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
                .await
                .unwrap()
                .is_none(),
            "store must start without persisted KV_FAST_TOKEN_JSON"
        );
        if preseed_stale_ua {
            store
                .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, b"stale-random-ua-000")
                .await
                .unwrap();
        }

        let mut cfg = AccountConfig::new(jid, None);
        cfg.fast_token = Some("legacy-fast-tok-123".into());
        cfg.fast_token_expiry = Some("2027-01-01T00:00:00Z".into());
        cfg.user_agent_id = Some("legacy-ua-uuid-999".into());

        let bus = EventBus::new();
        let mut events = bus.subscribe();
        let mut session = AccountSession::new(cfg, store.clone(), bus);

        let (transport, mut server) = MockXmppServer::pair();
        let expected_initial_resp = build_fast_response("alice", "legacy-fast-tok-123");

        let server_task = tokio::spawn(async move {
            let _open = server.next_client_frame().await.unwrap();
            server
                .send_raw(&server_stream_open_xml("example.com", "s-fast-mig"))
                .unwrap();
            server.send_raw(&sasl2_fast_features_xml()).unwrap();

            let auth = server.expect_client_element().await.unwrap();
            assert!(
                auth.is("authenticate", ns::SASL2),
                "expected <authenticate xmlns='urn:xmpp:sasl:2'>, got {auth:?}"
            );
            assert_eq!(
                auth.attr("mechanism"),
                Some(FAST_MECHANISM_SHA256_NONE),
                "passwordless migrated session must authenticate with HT-SHA-256-NONE"
            );

            // Verify migrated `<user-agent id="legacy-ua-uuid-999">`!
            let ua = auth
                .get_child("user-agent", ns::SASL2)
                .expect("<authenticate> missing <user-agent>");
            assert_eq!(
                ua.attr("id"),
                Some("legacy-ua-uuid-999"),
                "client must send legacy user_agent_id bound to migrated FAST token"
            );

            // Verify `<fast/>` and `<request-token mechanism='HT-SHA-256-NONE'/>`.
            assert!(
                auth.get_child("fast", ns::FAST).is_some(),
                "<authenticate> must include <fast xmlns='urn:xmpp:fast:0'/>"
            );
            let req_tok = auth
                .get_child("request-token", ns::FAST)
                .expect("<authenticate> must request a rotated FAST token");
            assert_eq!(req_tok.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));

            // Verify `<initial-response>` cryptographically matches HMAC-SHA-256("legacy-fast-tok-123", "Initiator").
            let init_resp_el = auth
                .get_child("initial-response", ns::SASL2)
                .expect("<authenticate> missing <initial-response>");
            let decoded = B64
                .decode(init_resp_el.text().trim())
                .expect("valid base64 in <initial-response>");
            assert_eq!(
                decoded, expected_initial_resp,
                "HT-SHA-256-NONE initial-response must derive from legacy-fast-tok-123"
            );

            // Server accepts FAST auth, binds inline via Bind 2, and issues a rotated FAST token!
            server
                .send_raw(
                    "<success xmlns='urn:xmpp:sasl:2'>\
                       <authorization-identifier>alice@example.com/fast-device</authorization-identifier>\
                       <bound xmlns='urn:xmpp:bind:0'/>\
                       <token xmlns='urn:xmpp:fast:0' token='rotated-fast-tok-456' expiry='2027-06-01T00:00:00Z'/>\
                     </success>",
                )
                .unwrap();

            // Client enables XEP-0198 SM after Bind 2.
            let enable = server.expect_client_element().await.unwrap();
            assert!(enable.is("enable", ns::SM));
            server
                .send_raw("<enabled xmlns='urn:xmpp:sm:3' id='sm-fast-1' resume='true'/>")
                .unwrap();

            server
        });

        session
            .connect_with_transport(Box::new(transport))
            .await
            .unwrap();
        let _server = server_task.await.unwrap();

        assert_eq!(session.status(), &ConnectionStatus::Connected);
        assert_eq!(session.bound_jid(), Some("alice@example.com/fast-device"));

        let statuses = drain_connection_statuses(&mut events, jid);
        assert_eq!(
            statuses,
            vec![ConnectionStatus::Connecting, ConnectionStatus::Connected]
        );

        // Verify rotated FAST token was persisted into `KV_FAST_TOKEN_JSON`!
        let persisted_bytes = store
            .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
            .await
            .unwrap()
            .expect("rotated FAST token must be persisted in KV_FAST_TOKEN_JSON");
        let persisted_tok: FastToken = serde_json::from_slice(&persisted_bytes).unwrap();
        assert_eq!(
            persisted_tok,
            FastToken {
                token: "rotated-fast-tok-456".into(),
                expiry: Some("2027-06-01T00:00:00Z".into()),
            }
        );

        // Verify migrated `user_agent_id` was persisted in `KV_USER_AGENT_ID`!
        let persisted_ua = store
            .get_kv(KV_NS_AUTH, KV_USER_AGENT_ID)
            .await
            .unwrap()
            .expect("user_agent_id must be persisted in KV_USER_AGENT_ID");
        assert_eq!(
            String::from_utf8(persisted_ua).unwrap(),
            "legacy-ua-uuid-999"
        );
    }
}

// ============================================================================
// 3. Recovery key `RestoreBackup` + PEP verification sync (`:1` and legacy `:0`
//    fallback) + `Tofu` -> `Verified` re-evaluation (NO manual `reverify`) +
//    `SetKeyTrust` pushing to `urn:xmpp:fluux:verifications:1`.
// ============================================================================

#[tokio::test]
async fn set_key_trust_pushes_v1_and_restore_backup_verifies_peer_and_upgrades_messages() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let recovery_code = "yakyu-recovery-passphrase-2026";

    // Bob's real OpenPGP keypair.
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_peer_cert = PeerCertCacheRecord {
        peer_jid: bob_jid.into(),
        fingerprint: bob_key.fingerprint.clone(),
        public_armored: bob_key.public_armored.clone(),
        created_at: Some(bob_key.created_at.clone()),
        is_active: true,
        is_post_quantum: true,
        version: bob_key.version,
        primary_algorithm: bob_key.primary_algorithm.clone(),
        encryption_algorithms: bob_key.encryption_algorithms.clone(),
        fetched_at_ms: 10_000,
    };

    // ------------------------------------------------------------------
    // Device 1: Alice generates her real OpenPGP key, backs it up to PEP
    // (`urn:xmpp:openpgp:0:secret-key`), and verifies Bob via `SetKeyTrust`
    // (which MUST automatically push to `urn:xmpp:fluux:verifications:1`).
    // ------------------------------------------------------------------
    let dev1_store = Arc::new(InMemoryAccountStore::new(alice_jid));
    dev1_store
        .replace_peer_certs(bob_jid, std::slice::from_ref(&bob_peer_cert))
        .await
        .unwrap();

    let (t1, mut s1) = MockXmppServer::pair();
    let dev1_connect_srv = tokio::spawn(async move {
        s1.accept_scram_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "alice@example.com/dev1",
            "sm-dev1",
        )
        .await
        .unwrap();
        s1
    });

    let mut dev1_rt = YakyuRuntime::new();
    dev1_rt
        .add_account_with_transport_and_store(
            AccountConfig::new(alice_jid, Some("pw".into())),
            dev1_store.clone(),
            Box::new(t1),
            false,
        )
        .await
        .unwrap();
    let mut s1 = dev1_connect_srv.await.unwrap();

    let alice_gen = dev1_rt
        .dispatch(CoreCommand::GenerateOrUpgradeKey {
            account_jid: alice_jid.into(),
            profile: KeyProfile::V6Pqc,
            publish: false,
            passphrase: None,
        })
        .await
        .unwrap();
    let alice_pub = alice_gen["publicArmored"].as_str().unwrap().to_owned();
    let alice_fp = alice_gen["fingerprint"].as_str().unwrap().to_owned();

    // Device 1 publishes encrypted secret-key backup to `urn:xmpp:openpgp:0:secret-key`
    // and then verifies Bob via `SetKeyTrust` which pushes to `urn:xmpp:fluux:verifications:1`.
    let dev1_pep_srv = tokio::spawn(async move {
        // 1. Expect CreateBackup PEP publish on `urn:xmpp:openpgp:0:secret-key`.
        let backup_iq = expect_client_stanza(&mut s1).await;
        let (backup_iq_id, backup_node, backup_item_id, secretkey_payload) =
            extract_pep_publish(&backup_iq);
        assert_eq!(backup_node, ns::OPENPGP_SECRET_KEY);
        assert_eq!(backup_item_id.as_deref(), Some("current"));
        assert!(
            secretkey_payload.is("secretkey", ns::OPENPGP),
            "expected <secretkey xmlns='urn:xmpp:openpgp:0'>, got {secretkey_payload:?}"
        );
        s1.send_element(&iq_empty_result(&backup_iq_id)).unwrap();

        // 2. Expect SetKeyTrust automatic PEP publish on `urn:xmpp:fluux:verifications:1`.
        let verif_iq = expect_client_stanza(&mut s1).await;
        let (verif_iq_id, verif_node, verif_item_id, verif_payload) =
            extract_pep_publish(&verif_iq);
        assert_eq!(
            verif_node, VERIFICATION_SETS_NODE,
            "SetKeyTrust must push updated verifications to urn:xmpp:fluux:verifications:1"
        );
        assert_eq!(verif_item_id.as_deref(), Some("current"));
        assert!(
            verif_payload.is("verifications-data", VERIFICATION_SETS_NODE),
            "expected <verifications-data xmlns='urn:xmpp:fluux:verifications:1'>, got {verif_payload:?}"
        );
        s1.send_element(&iq_empty_result(&verif_iq_id)).unwrap();

        (secretkey_payload, verif_payload)
    });

    let backup_res = dev1_rt
        .dispatch(CoreCommand::CreateBackup {
            account_jid: alice_jid.into(),
            passphrase: recovery_code.into(),
            use_aead: true,
            destination: BackupDestination::Pep,
        })
        .await
        .unwrap();
    assert_eq!(backup_res["published"], json!(true));

    let trust_res = dev1_rt
        .dispatch(CoreCommand::SetKeyTrust {
            account_jid: alice_jid.into(),
            peer_jid: bob_jid.into(),
            fingerprint: bob_key.fingerprint.clone(),
            trust: TrustAction::Verified,
        })
        .await
        .unwrap();
    assert_eq!(trust_res["keys"][0]["standing"]["trust"], json!("verified"));

    let (captured_secretkey_el, captured_v1_verif_el) = dev1_pep_srv.await.unwrap();

    // ------------------------------------------------------------------
    // Device 2: Fresh device with NO Alice private key yet.
    // Has Bob's cached cert, a previously-decrypted message from Bob at
    // `MessageTrust::Tofu`, AND a live OX message from Bob that fails
    // decryption (`MessageTrust::Rejected`) before recovery restore.
    // ------------------------------------------------------------------
    let dev2_store = Arc::new(InMemoryAccountStore::new(alice_jid));
    dev2_store
        .replace_peer_certs(bob_jid, std::slice::from_ref(&bob_peer_cert))
        .await
        .unwrap();
    dev2_store
        .upsert_conversation(&ConversationRecord {
            account_jid: alice_jid.into(),
            jid: bob_jid.into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: Some("msg-tofu-1".into()),
            last_message_preview: Some("already decrypted under tofu".into()),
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
    dev2_store
        .upsert_message(&MessageRecord {
            id: "msg-tofu-1".into(),
            account_jid: alice_jid.into(),
            conversation_jid: bob_jid.into(),
            stanza_id: Some("sid-tofu-1".into()),
            origin_id: Some("msg-tofu-1".into()),
            sender_jid: bob_jid.into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "already decrypted under tofu".into(),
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
                fingerprint: Some(bob_key.fingerprint.clone()),
                decrypted_with_pqc: true,
                notes: vec![],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    // Real OX message encrypted & signed by Bob to Alice's public key.
    let bob_inner =
        "<payload xmlns='jabber:client'><body>secret from bob before restore</body></payload>";
    let bob_signcrypt =
        wrap_for_signcrypt(bob_inner, &[alice_jid.to_string()], Utc::now()).unwrap();
    let bob_armored =
        encrypt_and_sign(bob_key.secret_armored.as_str(), &[alice_pub], &bob_signcrypt).unwrap();
    let bob_b64 = base64_encode_openpgp_block(&bob_armored).unwrap();
    let bob_ox_stanza = format!(
        "<message xmlns='jabber:client' type='chat' id='msg-pending-ox-2' from='bob@example.com/phone' to='alice@example.com'>\
           <openpgp xmlns='urn:xmpp:openpgp:0'>{bob_b64}</openpgp>\
         </message>"
    );

    let (t2, mut s2) = MockXmppServer::pair();
    let dev2_connect_srv = tokio::spawn(async move {
        s2.accept_scram_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "alice@example.com/dev2",
            "sm-dev2",
        )
        .await
        .unwrap();
        s2
    });

    let mut dev2_rt = YakyuRuntime::new();
    let mut dev2_events = dev2_rt.subscribe();
    dev2_rt
        .add_account_with_transport_and_store(
            AccountConfig::new(alice_jid, Some("pw".into())),
            dev2_store.clone(),
            Box::new(t2),
            false,
        )
        .await
        .unwrap();
    let mut s2 = dev2_connect_srv.await.unwrap();

    // Deliver Bob's encrypted message while Device 2 has NO Alice key yet.
    s2.send_raw(&bob_ox_stanza).unwrap();
    dev2_rt.pump_account(alice_jid).await.unwrap();

    let pre_pending = dev2_store
        .get_message_in_conversation(bob_jid, "msg-pending-ox-2")
        .await
        .unwrap()
        .expect("undecryptable OX message must be stored as placeholder");
    assert_eq!(
        pre_pending.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Rejected)
    );
    let pre_trust = dev2_rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: alice_jid.into(),
            peer_jid: Some(bob_jid.into()),
        })
        .await
        .unwrap();
    assert_ne!(
        pre_trust["peerKeys"][0]["standing"]["trust"],
        json!("verified"),
        "Bob must NOT be verified on Device 2 before RestoreBackup"
    );
    while dev2_events.try_recv().is_ok() {}

    // Device 2 mock server serves the real PEP backup & real `:1` verification set.
    let dev2_restore_srv = tokio::spawn(async move {
        // 1. RestoreBackup fetches `urn:xmpp:openpgp:0:secret-key`.
        let get_backup = expect_client_stanza(&mut s2).await;
        let (backup_id, backup_node) = extract_pep_get(&get_backup);
        assert_eq!(backup_node, ns::OPENPGP_SECRET_KEY);
        s2.send_element(&pep_items_result(
            &backup_id,
            ns::OPENPGP_SECRET_KEY,
            "current",
            captured_secretkey_el,
        ))
        .unwrap();

        // 2. RestoreBackup automatically pulls `urn:xmpp:fluux:verifications:1`.
        let get_verif = expect_client_stanza(&mut s2).await;
        let (verif_id, verif_node) = extract_pep_get(&get_verif);
        assert_eq!(verif_node, VERIFICATION_SETS_NODE);
        s2.send_element(&pep_items_result(
            &verif_id,
            VERIFICATION_SETS_NODE,
            "current",
            captured_v1_verif_el,
        ))
        .unwrap();

        s2
    });

    // Call ONLY `RestoreBackup` (NO manual `SetKeyTrust`, NO manual `SyncVerifications`)!
    let restored = dev2_rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: alice_jid.into(),
            passphrase: recovery_code.into(),
            source: BackupSource::Pep,
        })
        .await
        .unwrap();
    let _s2 = dev2_restore_srv.await.unwrap();
    assert_eq!(restored["primaryKey"]["fingerprint"], json!(alice_fp));

    // Assert Bob's key trust immediately became `Verified`!
    let post_trust = dev2_rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: alice_jid.into(),
            peer_jid: Some(bob_jid.into()),
        })
        .await
        .unwrap();
    assert_eq!(
        post_trust["peerKeys"][0]["standing"]["trust"],
        json!("verified"),
        "Bob's key trust must immediately become Verified after RestoreBackup"
    );
    assert_eq!(post_trust["peerKeys"][0]["standing"]["used"], json!(true));

    // Assert `PeerKeysUpdated` event also reported Bob as `KeyTrustLevel::Verified`.
    let mut saw_bob_verified_event = false;
    while let Ok(ev) = dev2_events.try_recv() {
        if let CoreEvent::PeerKeysUpdated {
            peer_jid, keys, ..
        } = ev
        {
            if peer_jid == bob_jid
                && keys.iter().any(|k| {
                    k.fingerprint == bob_key.fingerprint
                        && k.standing.trust == KeyTrustLevel::Verified
                })
            {
                saw_bob_verified_event = true;
            }
        }
    }
    assert!(
        saw_bob_verified_event,
        "RestoreBackup must emit PeerKeysUpdated showing Bob's key as Verified"
    );

    // Assert previously-decrypted `Tofu` message upgraded to `Verified`!
    let post_tofu = dev2_store
        .get_message_in_conversation(bob_jid, "msg-tofu-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        post_tofu.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Verified),
        "previously decrypted Tofu message must upgrade to Verified on RestoreBackup"
    );

    // Assert previously-undecryptable OX message decrypted AND immediately became `Verified`!
    let post_pending = dev2_store
        .get_message_in_conversation(bob_jid, "msg-pending-ox-2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(post_pending.body, "secret from bob before restore");
    assert_eq!(
        post_pending.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Verified),
        "newly decrypted message after RestoreBackup must immediately be Verified (not Tofu)"
    );
}

#[tokio::test]
async fn restore_backup_falls_back_to_legacy_v0_verifications_node_on_item_not_found() {
    let alice_jid = "alice@example.com";
    let bob_jid = "bob@example.com";
    let recovery_code = "legacy-fallback-recovery-2026";

    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_key = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    // Build real XEP-0373 §5 PEP `<secretkey>` backup for Alice.
    let backup_armored =
        encrypt_tsks_with_passphrase(&[alice_key.secret_armored.as_str()], recovery_code, true)
            .unwrap();
    let backup_b64 = base64_encode_openpgp_block(&backup_armored).unwrap();
    let backup_raw = B64.decode(&backup_b64).unwrap();
    let secretkey_el = build_ox_secretkey(&backup_raw);

    // Build real legacy `urn:xmpp:fluux:verifications:0` (v: 1) payload signed & encrypted to Alice.
    let legacy_json = json!({
        "v": 1,
        "verifications": {
            bob_jid: bob_key.fingerprint,
        }
    })
    .to_string();
    let legacy_armored = encrypt_and_sign(
        alice_key.secret_armored.as_str(),
        std::slice::from_ref(&alice_key.public_armored),
        &legacy_json,
    )
    .unwrap();
    let legacy_v0_el = build_verifications_data_element(LEGACY_VERIFICATIONS_NODE, &legacy_armored);

    // Seed fresh Device 2 store with Bob's cert and a `Tofu` message from Bob.
    let dev2_store = Arc::new(InMemoryAccountStore::new(alice_jid));
    dev2_store
        .replace_peer_certs(
            bob_jid,
            &[PeerCertCacheRecord {
                peer_jid: bob_jid.into(),
                fingerprint: bob_key.fingerprint.clone(),
                public_armored: bob_key.public_armored.clone(),
                created_at: Some(bob_key.created_at.clone()),
                is_active: true,
                is_post_quantum: true,
                version: bob_key.version,
                primary_algorithm: bob_key.primary_algorithm.clone(),
                encryption_algorithms: bob_key.encryption_algorithms.clone(),
                fetched_at_ms: 20_000,
            }],
        )
        .await
        .unwrap();
    dev2_store
        .upsert_conversation(&ConversationRecord {
            account_jid: alice_jid.into(),
            jid: bob_jid.into(),
            kind: ConversationKind::Chat,
            name: None,
            avatar_hash: None,
            last_message_id: Some("msg-legacy-tofu".into()),
            last_message_preview: Some("legacy tofu message".into()),
            last_message_at: Some(60_000),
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
    dev2_store
        .upsert_message(&MessageRecord {
            id: "msg-legacy-tofu".into(),
            account_jid: alice_jid.into(),
            conversation_jid: bob_jid.into(),
            stanza_id: Some("sid-legacy-tofu".into()),
            origin_id: Some("msg-legacy-tofu".into()),
            sender_jid: bob_jid.into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "legacy tofu message".into(),
            timestamp_ms: 60_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Tofu,
                fingerprint: Some(bob_key.fingerprint.clone()),
                decrypted_with_pqc: true,
                notes: vec![],
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        })
        .await
        .unwrap();

    let (t2, mut s2) = MockXmppServer::pair();
    let connect_srv = tokio::spawn(async move {
        s2.accept_scram_session(
            "example.com",
            "alice",
            "pw",
            ScramMechanism::ScramSha256,
            "alice@example.com/dev-legacy",
            "sm-dev-legacy",
        )
        .await
        .unwrap();
        s2
    });

    let mut dev2_rt = YakyuRuntime::new();
    dev2_rt
        .add_account_with_transport_and_store(
            AccountConfig::new(alice_jid, Some("pw".into())),
            dev2_store.clone(),
            Box::new(t2),
            false,
        )
        .await
        .unwrap();
    let mut s2 = connect_srv.await.unwrap();

    let restore_srv = tokio::spawn(async move {
        // 1. Fetch `urn:xmpp:openpgp:0:secret-key`.
        let get_backup = expect_client_stanza(&mut s2).await;
        let (backup_id, backup_node) = extract_pep_get(&get_backup);
        assert_eq!(backup_node, ns::OPENPGP_SECRET_KEY);
        s2.send_element(&pep_items_result(
            &backup_id,
            ns::OPENPGP_SECRET_KEY,
            "current",
            secretkey_el,
        ))
        .unwrap();

        // 2. First verification pull tries `:1` -> server returns `<item-not-found/>`!
        let get_v1 = expect_client_stanza(&mut s2).await;
        let (v1_id, v1_node) = extract_pep_get(&get_v1);
        assert_eq!(v1_node, VERIFICATION_SETS_NODE);
        s2.send_element(&iq_item_not_found(&v1_id)).unwrap();

        // 3. Client MUST fall back to legacy `:0` node and receive legacy payload!
        let get_v0 = expect_client_stanza(&mut s2).await;
        let (v0_id, v0_node) = extract_pep_get(&get_v0);
        assert_eq!(
            v0_node, LEGACY_VERIFICATIONS_NODE,
            "RestoreBackup must fall back to urn:xmpp:fluux:verifications:0 on :1 item-not-found"
        );
        s2.send_element(&pep_items_result(
            &v0_id,
            LEGACY_VERIFICATIONS_NODE,
            "current",
            legacy_v0_el,
        ))
        .unwrap();

        s2
    });

    let restored = dev2_rt
        .dispatch(CoreCommand::RestoreBackup {
            account_jid: alice_jid.into(),
            passphrase: recovery_code.into(),
            source: BackupSource::Pep,
        })
        .await
        .unwrap();
    let _s2 = restore_srv.await.unwrap();
    assert_eq!(
        restored["primaryKey"]["fingerprint"],
        json!(alice_key.fingerprint)
    );

    // Bob's key trust must immediately become `Verified` via the legacy `:0` fallback!
    let post_trust = dev2_rt
        .dispatch(CoreCommand::GetTrustState {
            account_jid: alice_jid.into(),
            peer_jid: Some(bob_jid.into()),
        })
        .await
        .unwrap();
    assert_eq!(
        post_trust["peerKeys"][0]["standing"]["trust"],
        json!("verified"),
        "legacy :0 fallback must verify Bob's key immediately on RestoreBackup"
    );

    // And Bob's previously decrypted `Tofu` message must upgrade to `Verified`!
    let post_msg = dev2_store
        .get_message_in_conversation(bob_jid, "msg-legacy-tofu")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        post_msg.security.as_ref().map(|s| s.trust),
        Some(MessageTrust::Verified),
        "Tofu message must upgrade to Verified after legacy :0 fallback restore"
    );
}

// ============================================================================
// 4. vCard `org` & `country` in `SetOwnVcard` preserving `<PHOTO>` and
//    round-tripping via `FetchVcard`.
// ============================================================================

#[tokio::test]
async fn set_own_vcard_with_org_and_country_preserves_photo_and_roundtrips_via_fetch_vcard() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let mut rt = YakyuRuntime::new();
    let (transport, mut server) = MockXmppServer::pair();

    let server_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/vc",
                "sm-vc-1",
            )
            .await
            .unwrap();

        // 1. `SetOwnVcard` first fetches existing `vcard-temp` so `<PHOTO>` can be preserved.
        let get_existing = expect_client_stanza(&mut server).await;
        assert_eq!(get_existing.name(), "iq");
        assert_eq!(get_existing.attr("type"), Some("get"));
        assert_eq!(get_existing.attr("to"), Some(jid));
        assert!(get_existing.get_child("vCard", ns::VCARD_TEMP).is_some());
        let get_id = get_existing.attr("id").unwrap().to_owned();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{get_id}'>\
                   <vCard xmlns='vcard-temp'>\
                     <FN>Old Name</FN>\
                     <PHOTO><TYPE>image/png</TYPE><BINVAL>QUFB</BINVAL></PHOTO>\
                   </vCard>\
                 </iq>"
            ))
            .unwrap();

        // 2. `SetOwnVcard` sends `<iq type='set'><vCard xmlns='vcard-temp'>...</vCard></iq>`.
        let set_iq = expect_client_stanza(&mut server).await;
        assert_eq!(set_iq.name(), "iq");
        assert_eq!(set_iq.attr("type"), Some("set"));
        let set_id = set_iq.attr("id").unwrap().to_owned();
        let vcard = set_iq
            .get_child("vCard", ns::VCARD_TEMP)
            .expect("SetOwnVcard must send <vCard xmlns='vcard-temp'>");

        // Verify `<PHOTO>` was preserved verbatim!
        let photo = vcard
            .get_child("PHOTO", ns::VCARD_TEMP)
            .expect("existing <PHOTO> MUST be preserved on SetOwnVcard");
        assert_eq!(
            photo.get_child("TYPE", ns::VCARD_TEMP).map(|e| e.text()),
            Some("image/png".into())
        );
        assert_eq!(
            photo.get_child("BINVAL", ns::VCARD_TEMP).map(|e| e.text()),
            Some("QUFB".into())
        );

        // Verify managed fields including `<ORG><ORGNAME>` and `<ADR><CTRY>`.
        assert_eq!(
            vcard.get_child("FN", ns::VCARD_TEMP).map(|e| e.text()),
            Some("Alice Example".into())
        );
        assert_eq!(
            vcard
                .get_child("NICKNAME", ns::VCARD_TEMP)
                .map(|e| e.text()),
            Some("Alice".into())
        );
        assert_eq!(
            vcard
                .get_child("ORG", ns::VCARD_TEMP)
                .and_then(|o| o.get_child("ORGNAME", ns::VCARD_TEMP))
                .map(|e| e.text()),
            Some("Acme Corp".into())
        );
        assert_eq!(
            vcard
                .get_child("EMAIL", ns::VCARD_TEMP)
                .and_then(|e| e.get_child("USERID", ns::VCARD_TEMP))
                .map(|e| e.text()),
            Some("alice@example.com".into())
        );
        assert_eq!(
            vcard
                .get_child("ADR", ns::VCARD_TEMP)
                .and_then(|a| a.get_child("CTRY", ns::VCARD_TEMP))
                .map(|e| e.text()),
            Some("Japan".into())
        );
        assert_eq!(
            vcard.get_child("DESC", ns::VCARD_TEMP).map(|e| e.text()),
            Some("XMPP enthusiast".into())
        );

        let saved_vcard = vcard.clone();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{set_id}'/>"
            ))
            .unwrap();

        // 3. `FetchVcard` queries `vcard-temp` and receives the saved vCard back.
        let fetch_iq = expect_client_stanza(&mut server).await;
        assert_eq!(fetch_iq.name(), "iq");
        assert_eq!(fetch_iq.attr("type"), Some("get"));
        assert_eq!(fetch_iq.attr("to"), Some(jid));
        assert!(fetch_iq.get_child("vCard", ns::VCARD_TEMP).is_some());
        let fetch_id = fetch_iq.attr("id").unwrap().to_owned();
        let reply = Element::builder("iq", ns::JABBER_CLIENT)
            .attr(nc("type"), "result")
            .attr(nc("id"), fetch_id)
            .append(saved_vcard)
            .build();
        server.send_element(&reply).unwrap();

        server
    });

    rt.add_account_with_transport_and_store(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        Box::new(transport),
        false,
    )
    .await
    .unwrap();

    let set_res = rt
        .dispatch(CoreCommand::SetOwnVcard {
            account_jid: jid.into(),
            full_name: Some("Alice Example".into()),
            nickname: Some("Alice".into()),
            note: Some("XMPP enthusiast".into()),
            email: Some("alice@example.com".into()),
            org: Some("Acme Corp".into()),
            country: Some("Japan".into()),
        })
        .await
        .unwrap();
    assert_eq!(set_res["full_name"], json!("Alice Example"));
    assert_eq!(set_res["org"], json!("Acme Corp"));
    assert_eq!(set_res["country"], json!("Japan"));

    let fetched = rt
        .dispatch(CoreCommand::FetchVcard {
            account_jid: jid.into(),
            jid: jid.into(),
        })
        .await
        .unwrap();
    let _server = server_task.await.unwrap();

    assert_eq!(fetched["full_name"], json!("Alice Example"));
    assert_eq!(fetched["nickname"], json!("Alice"));
    assert_eq!(fetched["email"], json!("alice@example.com"));
    assert_eq!(fetched["note"], json!("XMPP enthusiast"));
    assert_eq!(fetched["org"], json!("Acme Corp"));
    assert_eq!(fetched["country"], json!("Japan"));
}

// ============================================================================
// 5. Incoming XEP-0045 MUC voice request emits `CoreEvent::MucVoiceRequestReceived`
//    and creates ZERO bogus room messages.
// ============================================================================

#[tokio::test]
async fn incoming_muc_voice_request_emits_event_and_creates_zero_room_messages() {
    let jid = "mod@example.com";
    let room = "moderated@conf.example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let mut events = bus.subscribe();
    let mut session = AccountSession::new(AccountConfig::new(jid, Some("pw".into())), store.clone(), bus);

    let (transport, mut server) = MockXmppServer::pair();
    let server_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "mod",
                "pw",
                ScramMechanism::ScramSha256,
                "mod@example.com/desk",
                "sm-vr-1",
            )
            .await
            .unwrap();
        server
    });
    session.connect_with_transport(Box::new(transport)).await.unwrap();
    let server = server_task.await.unwrap();

    // Drain connect events before testing voice request delivery.
    while events.try_recv().is_ok() {}

    // 1. Valid XEP-0045 §8.6 voice request form from bare room JID.
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' from='{room}' to='mod@example.com/desk' id='vr-101'>\
               <x xmlns='jabber:x:data' type='form'>\
                 <title>Voice Request</title>\
                 <field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#request</value></field>\
                 <field var='muc#role' type='text-single'><value>participant</value></field>\
                 <field var='muc#jid' type='jid-single'><value>visitor@example.com/phone</value></field>\
                 <field var='muc#roomnick' type='text-single'><value>VisitorNick</value></field>\
                 <field var='muc#request_allow' type='boolean'><value>false</value></field>\
               </x>\
             </message>"
        ))
        .unwrap();

    // 2. Spoofed whisper from full occupant JID MUST NOT emit MucVoiceRequestReceived.
    server
        .send_raw(&format!(
            "<message xmlns='jabber:client' from='{room}/evil' to='mod@example.com/desk' id='vr-spoof'>\
               <x xmlns='jabber:x:data' type='form'>\
                 <field var='FORM_TYPE' type='hidden'><value>http://jabber.org/protocol/muc#request</value></field>\
                 <field var='muc#role' type='text-single'><value>participant</value></field>\
                 <field var='muc#jid' type='jid-single'><value>evil@example.com/res</value></field>\
                 <field var='muc#roomnick' type='text-single'><value>Evil</value></field>\
                 <field var='muc#request_allow' type='boolean'><value>false</value></field>\
               </x>\
             </message>"
        ))
        .unwrap();

    session.pump_once().await.unwrap();
    session.pump_once().await.unwrap();

    let mut voice_events = Vec::new();
    let mut msg_received_count = 0usize;
    while let Ok(ev) = events.try_recv() {
        match ev {
            CoreEvent::MucVoiceRequestReceived {
                account_jid,
                room_jid,
                request_id,
                user_jid,
                user_nick,
                role,
            } => {
                voice_events.push((account_jid, room_jid, request_id, user_jid, user_nick, role));
            }
            CoreEvent::MessageReceived { .. } => {
                msg_received_count += 1;
            }
            _ => {}
        }
    }

    assert_eq!(
        voice_events,
        vec![(
            jid.to_owned(),
            room.to_owned(),
            "vr-101".to_owned(),
            "visitor@example.com/phone".to_owned(),
            "VisitorNick".to_owned(),
            "participant".to_owned(),
        )],
        "expected exactly one MucVoiceRequestReceived event from the room service"
    );
    assert_eq!(
        msg_received_count, 0,
        "incoming MUC voice request MUST NOT emit MessageReceived"
    );

    let stored_msgs = store
        .list_messages(&MessagePageQuery {
            conversation_jid: room.into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(
        stored_msgs.is_empty(),
        "incoming MUC voice request MUST create zero room message rows"
    );
    assert!(
        store.list_conversations().await.unwrap().is_empty(),
        "incoming MUC voice request MUST NOT create bogus conversation rows"
    );
}

// ============================================================================
// 6. `Disconnect` and `RemoveAccount` with `invalidate_fast_token: true` delete
//    `KV_FAST_TOKEN_JSON` locally and perform XEP-0484 §6 `<fast invalidate='true'/>`.
// ============================================================================

#[tokio::test]
async fn disconnect_and_remove_account_invalidate_fast_token_sends_xep0484_and_deletes_kv() {
    let jid = "alice@example.com";

    // --- Subcase A: `Disconnect { invalidate_fast_token: true }` confirms server invalidation ---
    {
        let store = Arc::new(InMemoryAccountStore::new(jid));
        let stored_tok = FastToken {
            token: "tok-logout-abc".into(),
            expiry: Some("2027-06-01T00:00:00Z".into()),
        };
        store
            .put_kv(
                KV_NS_AUTH,
                KV_FAST_TOKEN_JSON,
                &serde_json::to_vec(&stored_tok).unwrap(),
            )
            .await
            .unwrap();
        store
            .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, b"ua-logout-111")
            .await
            .unwrap();

        let mut rt = YakyuRuntime::new();
        let (conn_transport, mut conn_server) = MockXmppServer::pair();
        let conn_task = tokio::spawn(async move {
            conn_server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/d1",
                    "sm-inv-1",
                )
                .await
                .unwrap();
            conn_server
        });
        rt.add_account_with_transport_and_store(
            AccountConfig::new(jid, Some("pw".into())),
            store.clone(),
            Box::new(conn_transport),
            false,
        )
        .await
        .unwrap();
        let _conn_server = conn_task.await.unwrap();

        let (inval_transport, mut inval_server) = MockXmppServer::pair();
        rt.account(jid)
            .unwrap()
            .set_fast_invalidation_transport(Box::new(inval_transport));

        let expected_resp = build_fast_response("alice", "tok-logout-abc");
        let inval_task = tokio::spawn(async move {
            let _open = inval_server.next_client_frame().await.unwrap();
            inval_server
                .send_raw(&server_stream_open_xml("example.com", "s-fast-inval"))
                .unwrap();
            inval_server.send_raw(&sasl2_fast_features_xml()).unwrap();

            let auth = inval_server.expect_client_element().await.unwrap();
            assert!(auth.is("authenticate", ns::SASL2));
            assert_eq!(auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));

            let ua = auth
                .get_child("user-agent", ns::SASL2)
                .expect("FAST invalidation must send <user-agent>");
            assert_eq!(ua.attr("id"), Some("ua-logout-111"));

            let fast = auth
                .get_child("fast", ns::FAST)
                .expect("FAST invalidation must include <fast xmlns='urn:xmpp:fast:0'/>");
            assert_eq!(
                fast.attr("invalidate"),
                Some("true"),
                "XEP-0484 §6 requires invalidate='true' on <fast/>"
            );
            assert!(
                auth.get_child("request-token", ns::FAST).is_none(),
                "XEP-0484 §6 invalidation MUST NOT request a replacement token"
            );

            let init_b64 = auth
                .get_child("initial-response", ns::SASL2)
                .expect("missing <initial-response>")
                .text();
            assert_eq!(B64.decode(init_b64.trim()).unwrap(), expected_resp);

            inval_server
                .send_raw(
                    "<success xmlns='urn:xmpp:sasl:2'>\
                       <authorization-identifier>alice@example.com</authorization-identifier>\
                     </success>",
                )
                .unwrap();
            inval_server
        });

        let res = rt
            .dispatch(CoreCommand::Disconnect {
                account_jid: jid.into(),
                invalidate_fast_token: true,
            })
            .await
            .unwrap();
        let _inval_server = inval_task.await.unwrap();

        assert_eq!(res["disconnected"], json!(true));
        assert_eq!(res["fastTokenInvalidated"], json!(true));
        assert!(
            store
                .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
                .await
                .unwrap()
                .is_none(),
            "KV_FAST_TOKEN_JSON must be deleted on Disconnect with invalidate_fast_token: true"
        );
    }

    // --- Subcase B: `RemoveAccount { invalidate_fast_token: true }` clears KV even on server failure ---
    {
        let store = Arc::new(InMemoryAccountStore::new(jid));
        let stored_tok = FastToken {
            token: "tok-remove-xyz".into(),
            expiry: None,
        };
        store
            .put_kv(
                KV_NS_AUTH,
                KV_FAST_TOKEN_JSON,
                &serde_json::to_vec(&stored_tok).unwrap(),
            )
            .await
            .unwrap();
        store
            .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, b"ua-remove-222")
            .await
            .unwrap();

        let mut rt = YakyuRuntime::new();
        rt.add_account_with_store(AccountConfig::new(jid, None), store.clone())
            .await
            .unwrap();

        let (inval_transport, mut inval_server) = MockXmppServer::pair();
        rt.account(jid)
            .unwrap()
            .set_fast_invalidation_transport(Box::new(inval_transport));

        let inval_task = tokio::spawn(async move {
            let _open = inval_server.next_client_frame().await.unwrap();
            inval_server
                .send_raw(&server_stream_open_xml("example.com", "s-fast-inval-fail"))
                .unwrap();
            inval_server.send_raw(&sasl2_fast_features_xml()).unwrap();

            let auth = inval_server.expect_client_element().await.unwrap();
            assert_eq!(
                auth.get_child("fast", ns::FAST)
                    .and_then(|f| f.attr("invalidate")),
                Some("true")
            );
            inval_server
                .send_raw(
                    "<failure xmlns='urn:xmpp:sasl:2'>\
                       <not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>\
                     </failure>",
                )
                .unwrap();
            inval_server
        });

        let res = rt
            .dispatch(CoreCommand::RemoveAccount {
                account_jid: jid.into(),
                purge_data: false,
                preserve_openpgp_keys: true,
                invalidate_fast_token: true,
            })
            .await
            .unwrap();
        let _inval_server = inval_task.await.unwrap();

        assert_eq!(res["removed"], json!(true));
        assert_eq!(res["fastTokenInvalidated"], json!(false));
        assert!(
            store
                .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
                .await
                .unwrap()
                .is_none(),
            "KV_FAST_TOKEN_JSON must ALWAYS be deleted locally even when server rejects invalidation"
        );
    }
}

// ============================================================================
// 7. `RespondSubscription { approve: true }` sends `<presence type='subscribed'/>`
//    plus reciprocal `<presence type='subscribe'/>` when contact is not yet `to`/`both`.
// ============================================================================

#[tokio::test]
async fn respond_subscription_approve_sends_reciprocal_subscribe_only_when_needed() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    // Pre-populate Carol with `Both` so approving Carol does NOT send a duplicate `subscribe`.
    store
        .upsert_roster_entry(&RosterEntry {
            jid: "carol@example.com".into(),
            name: Some("Carol".into()),
            subscription: RosterSubscription::Both,
            ask_subscribe: false,
            groups: vec![],
            avatar_hash: None,
        })
        .await
        .unwrap();

    let mut rt = YakyuRuntime::new();
    let (transport, mut server) = MockXmppServer::pair();
    let server_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/sub",
                "sm-sub-1",
            )
            .await
            .unwrap();

        let p1 = expect_client_stanza(&mut server).await;
        let p2 = expect_client_stanza(&mut server).await;
        let p3 = expect_client_stanza(&mut server).await;
        let p4 = expect_client_stanza(&mut server).await;
        (server, vec![p1, p2, p3, p4])
    });

    rt.add_account_with_transport_and_store(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        Box::new(transport),
        false,
    )
    .await
    .unwrap();

    // 1. Approve Bob (not yet in roster) -> `subscribed` + reciprocal `subscribe`.
    rt.dispatch(CoreCommand::RespondSubscription {
        account_jid: jid.into(),
        jid: "bob@example.com".into(),
        approve: true,
    })
    .await
    .unwrap();

    // 2. Approve Carol (already `Both`) -> ONLY `subscribed`.
    rt.dispatch(CoreCommand::RespondSubscription {
        account_jid: jid.into(),
        jid: "carol@example.com".into(),
        approve: true,
    })
    .await
    .unwrap();

    // 3. Reject Dave -> ONLY `unsubscribed`.
    rt.dispatch(CoreCommand::RespondSubscription {
        account_jid: jid.into(),
        jid: "dave@example.com".into(),
        approve: false,
    })
    .await
    .unwrap();

    let (_server, stanzas) = server_task.await.unwrap();
    let summary: Vec<(&str, Option<&str>, Option<&str>)> = stanzas
        .iter()
        .map(|s| (s.name(), s.attr("to"), s.attr("type")))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("presence", Some("bob@example.com"), Some("subscribed")),
            ("presence", Some("bob@example.com"), Some("subscribe")),
            ("presence", Some("carol@example.com"), Some("subscribed")),
            ("presence", Some("dave@example.com"), Some("unsubscribed")),
        ]
    );
}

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

            // Server accepts FAST auth, binds inline via Bind 2, proves token knowledge in
            // `<additional-data>`, and issues a rotated FAST token!
            let proof_b64 = B64.encode(yakyu_xmpp::sasl::compute_fast_server_proof(
                "legacy-fast-tok-123",
            ));
            server
                .send_raw(&format!(
                    "<success xmlns='urn:xmpp:sasl:2'>\
                       <authorization-identifier>alice@example.com/fast-device</authorization-identifier>\
                       <additional-data>{proof_b64}</additional-data>\
                       <bound xmlns='urn:xmpp:bind:0'/>\
                       <token xmlns='urn:xmpp:fast:0' token='rotated-fast-tok-456' expiry='2027-06-01T00:00:00Z'/>\
                     </success>"
                ))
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
        inactive_at: None,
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
                inactive_at: None,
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

            let proof = yakyu_xmpp::compute_fast_server_proof("tok-logout-abc");
            inval_server
                .send_raw(&format!(
                    "<success xmlns='urn:xmpp:sasl:2'>\
                       <authorization-identifier>alice@example.com</authorization-identifier>\
                       <additional-data>{}</additional-data>\
                     </success>",
                    B64.encode(proof)
                ))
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

// ============================================================================
// 8. Interleaved live message arriving mid-IQ survives `drop_dead_connection_preserving_sm`
// ============================================================================

#[tokio::test]
async fn interleaved_live_message_during_iq_survives_disconnect_preserving_sm() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let mut events = bus.subscribe();
    let mut session = AccountSession::new(AccountConfig::new(jid, Some("pw".into())), store.clone(), bus);

    let (transport, mut server) = MockXmppServer::pair();
    let srv_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/dev",
                "sm-interleave-1",
            )
            .await
            .unwrap();

        // Client sends an IQ (e.g. QueryLastActivity); BEFORE replying, server pushes a live
        // message and abruptly closes the socket so the IQ fails mid-flight.
        let iq = expect_client_stanza(&mut server).await;
        assert_eq!(iq.name(), "iq", "expected outgoing IQ, got {iq:?}");

        server
            .send_raw(
                "<message xmlns='jabber:client' type='chat' from='bob@example.com/phone' \
                    to='alice@example.com/dev' id='interleaved-live-1'>\
                   <body>Do not lose me!</body>\
                   <stanza-id xmlns='urn:xmpp:sid:0' id='srv-sid-interleaved-1' by='alice@example.com'/>\
                 </message>",
            )
            .unwrap();
        server.close();
    });

    session
        .connect_with_transport(Box::new(transport))
        .await
        .unwrap();

    // Execute an IQ command that will observe EOF mid-flight after the interleaved live message
    // was buffered inside `XmppClient`. `execute_command` calls `drop_dead_connection_preserving_sm()`,
    // which MUST drain buffered events BEFORE persisting SM and dropping `self.client`.
    let iq_err = session
        .execute_command(CoreCommand::QueryLastActivity {
            account_jid: jid.into(),
            target_jid: "bob@example.com".into(),
        })
        .await
        .expect_err("IQ must fail when server closes socket before replying");
    let _ = iq_err;
    srv_task.await.unwrap();

    assert_eq!(session.status(), &ConnectionStatus::Reconnecting);
    assert!(
        store.get_sm_resume().await.unwrap().is_some(),
        "SM resume token must be preserved across drop_dead_connection_preserving_sm"
    );

    let stored = store
        .get_message_in_conversation("bob@example.com", "interleaved-live-1")
        .await
        .unwrap()
        .expect("interleaved live message must be drained and persisted before dropping dead client");
    assert_eq!(stored.body, "Do not lose me!");
    assert_eq!(stored.stanza_id.as_deref(), Some("srv-sid-interleaved-1"));

    let mut saw_msg_event = false;
    while let Ok(ev) = events.try_recv() {
        if let CoreEvent::MessageReceived { message, .. } = ev {
            if message.id == "interleaved-live-1" && message.body == "Do not lose me!" {
                saw_msg_event = true;
            }
        }
    }
    assert!(
        saw_msg_event,
        "interleaved live message must emit CoreEvent::MessageReceived before client drop"
    );
}

// ============================================================================
// 9. Live messages advance `mam_cursor.newest_id`; `FetchMamCatchup` paginates
//    past 1 page and recovers from `<item-not-found/>` via `<before/>` fallback.
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn build_mam_result_stanza(
    to: &str,
    query_id: &str,
    archive_id: &str,
    from: &str,
    msg_id: &str,
    body: &str,
    msg_type: &str,
    archive_by: Option<&str>,
) -> String {
    let from_attr = archive_by
        .map(|b| format!(" from='{b}'"))
        .unwrap_or_default();
    format!(
        "<message xmlns='jabber:client' to='{to}'{from_attr}>\
           <result xmlns='urn:xmpp:mam:2' queryid='{query_id}' id='{archive_id}'>\
             <forwarded xmlns='urn:xmpp:forward:0'>\
               <delay xmlns='urn:xmpp:delay' stamp='2026-01-15T12:00:00Z'/>\
               <message xmlns='jabber:client' type='{msg_type}' from='{from}' to='{to}' id='{msg_id}'>\
                 <body>{body}</body>\
               </message>\
             </forwarded>\
           </result>\
         </message>"
    )
}

fn build_mam_fin_iq(iq_id: &str, complete: bool, first: &str, last: &str, from: Option<&str>) -> String {
    let from_attr = from.map(|f| format!(" from='{f}'")).unwrap_or_default();
    format!(
        "<iq xmlns='jabber:client' type='result' id='{iq_id}'{from_attr}>\
           <fin xmlns='urn:xmpp:mam:2' complete='{complete}'>\
             <set xmlns='http://jabber.org/protocol/rsm'>\
               <first>{first}</first>\
               <last>{last}</last>\
             </set>\
           </fin>\
         </iq>"
    )
}

#[tokio::test]
async fn live_messages_advance_mam_cursor_and_catchup_paginates_and_recovers_from_item_not_found() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();

    // --- Part A: Live personal message advances `mam_cursor.newest_id` ---
    {
        let mut session = AccountSession::new(
            AccountConfig::new(jid, Some("pw".into())),
            store.clone(),
            bus.clone(),
        );
        let (transport, mut server) = MockXmppServer::pair();
        let srv = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/live",
                    "sm-mam-a",
                )
                .await
                .unwrap();
            server
                .send_raw(
                    "<message xmlns='jabber:client' type='chat' from='bob@example.com/phone' \
                        to='alice@example.com/live' id='live-m1'>\
                       <body>Live 1</body>\
                       <stanza-id xmlns='urn:xmpp:sid:0' id='mam-id-10' by='alice@example.com'/>\
                     </message>",
                )
                .unwrap();
            server
        });
        session
            .connect_with_transport(Box::new(transport))
            .await
            .unwrap();
        let _ev = session.pump_once().await.unwrap();
        session.drop_dead_connection_preserving_sm().await;
        let _server = srv.await.unwrap();

        let cursor = store
            .get_mam_cursor(jid)
            .await
            .unwrap()
            .expect("live message must advance persisted personal mam_cursor");
        assert_eq!(cursor.newest_id.as_deref(), Some("mam-id-10"));
    }

    // Clear SM token so Part B runs a fresh `connect_and_bootstrap` + `FetchMamCatchup`.
    store.clear_sm_resume().await.unwrap();
    let _ = store.delete_kv("xmpp-sync", "sm-resume-token").await;

    // --- Part B: `FetchMamCatchup` paginates across 2 pages when `complete="false"` ---
    {
        let mut session = AccountSession::new(
            AccountConfig::new(jid, Some("pw".into())),
            store.clone(),
            bus.clone(),
        );
        let (transport, mut server) = MockXmppServer::pair();
        let srv = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/page",
                    "sm-mam-b",
                )
                .await
                .unwrap();

            let mut mam_afters: Vec<Option<String>> = Vec::new();
            let mut mam_calls = 0usize;
            while mam_calls < 2 {
                let el = expect_client_stanza(&mut server).await;
                if el.name() != "iq" {
                    continue;
                }
                let iq_id = el.attr("id").unwrap_or("").to_owned();
                if let Some(mam_q) = el.get_child("query", ns::MAM) {
                    let qid = mam_q.attr("queryid").unwrap_or("").to_owned();
                    let after_val = mam_q
                        .get_child("set", ns::RSM)
                        .and_then(|s| s.get_child("after", ns::RSM))
                        .map(|a| a.text());
                    mam_afters.push(after_val);
                    mam_calls += 1;
                    if mam_calls == 1 {
                        server
                            .send_raw(&build_mam_result_stanza(
                                "alice@example.com/page",
                                &qid,
                                "mam-id-60",
                                "bob@example.com/phone",
                                "page1-msg",
                                "Page 1 msg",
                                "chat",
                                None,
                            ))
                            .unwrap();
                        server
                            .send_raw(&build_mam_fin_iq(
                                &iq_id,
                                false,
                                "mam-id-11",
                                "mam-id-60",
                                None,
                            ))
                            .unwrap();
                    } else {
                        server
                            .send_raw(&build_mam_result_stanza(
                                "alice@example.com/page",
                                &qid,
                                "mam-id-75",
                                "bob@example.com/phone",
                                "page2-msg",
                                "Page 2 msg",
                                "chat",
                                None,
                            ))
                            .unwrap();
                        server
                            .send_raw(&build_mam_fin_iq(
                                &iq_id,
                                true,
                                "mam-id-61",
                                "mam-id-75",
                                None,
                            ))
                            .unwrap();
                    }
                } else if el.get_child("pubsub", ns::PUBSUB).is_some() {
                    server.send_element(&iq_item_not_found(&iq_id)).unwrap();
                } else {
                    server.send_element(&iq_empty_result(&iq_id)).unwrap();
                }
            }
            // Answer any trailing PEP key discovery IQ gracefully until client disconnects.
            while let Ok(el) = server.expect_client_element().await {
                if el.name() == "iq" {
                    let iq_id = el.attr("id").unwrap_or("");
                    server.send_element(&iq_item_not_found(iq_id)).unwrap();
                }
            }
            mam_afters
        });

        session
            .connect_and_bootstrap(Box::new(transport))
            .await
            .unwrap();
        session.flush_background_bootstrap().await.unwrap();
        session.disconnect().await.unwrap();

        let mam_afters = srv.await.unwrap();
        assert_eq!(
            mam_afters,
            vec![Some("mam-id-10".to_owned()), Some("mam-id-60".to_owned())],
            "FetchMamCatchup must start from live-advanced cursor and paginate page 2 after mam-id-60"
        );
        assert!(
            store
                .get_message_in_conversation("bob@example.com", "page1-msg")
                .await
                .unwrap()
                .is_some(),
            "page 1 MAM message must be stored"
        );
        assert!(
            store
                .get_message_in_conversation("bob@example.com", "page2-msg")
                .await
                .unwrap()
                .is_some(),
            "page 2 MAM message must be stored"
        );
        let cursor = store.get_mam_cursor(jid).await.unwrap().unwrap();
        assert_eq!(cursor.newest_id.as_deref(), Some("mam-id-75"));
    }

    // --- Part C: Expired cursor `<item-not-found/>` recovers via `<before/>` fallback ---
    store
        .put_mam_cursor(&yakyu_store::MamCursorRecord {
            account_jid: jid.into(),
            archive_jid: jid.into(),
            oldest_id: Some("mam-expired-1".into()),
            newest_id: Some("mam-expired-999".into()),
            complete: true,
            updated_at_ms: 1_700_000_000_000,
        })
        .await
        .unwrap();
    store.clear_sm_resume().await.unwrap();
    let _ = store.delete_kv("xmpp-sync", "sm-resume-token").await;

    {
        let mut session = AccountSession::new(
            AccountConfig::new(jid, Some("pw".into())),
            store.clone(),
            bus.clone(),
        );
        let (transport, mut server) = MockXmppServer::pair();
        let srv = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/recover",
                    "sm-mam-c",
                )
                .await
                .unwrap();

            let mut queries: Vec<(Option<String>, Option<String>)> = Vec::new();
            while queries.len() < 2 {
                let el = expect_client_stanza(&mut server).await;
                if el.name() != "iq" {
                    continue;
                }
                let iq_id = el.attr("id").unwrap_or("").to_owned();
                if let Some(mam_q) = el.get_child("query", ns::MAM) {
                    let qid = mam_q.attr("queryid").unwrap_or("").to_owned();
                    let rsm = mam_q.get_child("set", ns::RSM);
                    let before_val = rsm
                        .and_then(|s| s.get_child("before", ns::RSM))
                        .map(|b| b.text());
                    let after_val = rsm
                        .and_then(|s| s.get_child("after", ns::RSM))
                        .map(|a| a.text());
                    queries.push((before_val, after_val));
                    if queries.len() == 1 {
                        server.send_element(&iq_item_not_found(&iq_id)).unwrap();
                    } else {
                        server
                            .send_raw(&build_mam_result_stanza(
                                "alice@example.com/recover",
                                &qid,
                                "mam-fresh-1",
                                "bob@example.com/phone",
                                "recovered-msg",
                                "Recovered after prune",
                                "chat",
                                None,
                            ))
                            .unwrap();
                        server
                            .send_raw(&build_mam_fin_iq(
                                &iq_id,
                                true,
                                "mam-fresh-1",
                                "mam-fresh-1",
                                None,
                            ))
                            .unwrap();
                    }
                } else if el.get_child("pubsub", ns::PUBSUB).is_some() {
                    server.send_element(&iq_item_not_found(&iq_id)).unwrap();
                } else {
                    server.send_element(&iq_empty_result(&iq_id)).unwrap();
                }
            }
            while let Ok(el) = server.expect_client_element().await {
                if el.name() == "iq" {
                    let iq_id = el.attr("id").unwrap_or("");
                    server.send_element(&iq_item_not_found(iq_id)).unwrap();
                }
            }
            queries
        });

        session
            .connect_and_bootstrap(Box::new(transport))
            .await
            .unwrap();
        session.flush_background_bootstrap().await.unwrap();
        session.disconnect().await.unwrap();

        let queries = srv.await.unwrap();
        assert_eq!(
            queries,
            vec![
                (None, Some("mam-expired-999".to_owned())),
                (Some(String::new()), None),
            ],
            "item-not-found on expired cursor must immediately fall back to newest-50 <before/> query"
        );
        let recovered = store
            .get_message_in_conversation("bob@example.com", "recovered-msg")
            .await
            .unwrap()
            .expect("recovered MAM message must be stored");
        assert_eq!(recovered.body, "Recovered after prune");
        let cursor = store.get_mam_cursor(jid).await.unwrap().unwrap();
        assert_eq!(cursor.newest_id.as_deref(), Some("mam-fresh-1"));
    }
}

// ============================================================================
// 10. `CoreCommand::LoadMessages` with `before_id` never skips same-ms messages
// ============================================================================

#[tokio::test]
async fn load_messages_with_before_id_never_skips_same_millisecond_messages() {
    let jid = "alice@example.com";
    let peer = "bob@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let same_ts = 1_700_000_000_000i64;

    for (id, body) in [("msg-a", "First"), ("msg-b", "Second"), ("msg-c", "Third")] {
        store
            .upsert_message(&MessageRecord {
                id: id.into(),
                account_jid: jid.into(),
                conversation_jid: peer.into(),
                stanza_id: None,
                origin_id: Some(id.into()),
                sender_jid: peer.into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: body.into(),
                timestamp_ms: same_ts,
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
            })
            .await
            .unwrap();
    }

    let mut rt = YakyuRuntime::new();
    rt.add_account_with_store(AccountConfig::new(jid, None), store)
        .await
        .unwrap();

    // Page 1: newest 2 messages (`msg-b`, `msg-c`).
    let page1_val = rt
        .dispatch(CoreCommand::LoadMessages {
            account_jid: jid.into(),
            conversation_jid: peer.into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 2,
        })
        .await
        .unwrap();
    let page1: Vec<MessageRecord> = serde_json::from_value(page1_val).unwrap();
    let page1_ids: Vec<&str> = page1.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(page1_ids, vec!["msg-b", "msg-c"]);

    // Page 2: keyset cursor using `(timestamp_ms, before_id = "msg-b")` MUST return `msg-a`!
    let page2_val = rt
        .dispatch(CoreCommand::LoadMessages {
            account_jid: jid.into(),
            conversation_jid: peer.into(),
            before_timestamp_ms: Some(page1[0].timestamp_ms),
            before_id: Some(page1[0].id.clone()),
            limit: 2,
        })
        .await
        .unwrap();
    let page2: Vec<MessageRecord> = serde_json::from_value(page2_val).unwrap();
    let page2_ids: Vec<&str> = page2.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(
        page2_ids,
        vec!["msg-a"],
        "keyset pagination with before_id must NEVER skip same-millisecond messages"
    );
}

// ============================================================================
// 11. Stale SM resume rejoins MUC with history (`maxstanzas=50`) AND catches up via MUC MAM
// ============================================================================

#[tokio::test]
async fn stale_sm_resume_rejoins_muc_with_history_and_catches_up() {
    let jid = "alice@example.com";
    let room = "team@conference.example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();

    // Seed an SM resume token + a stale `sm-session-state` (older than SM_RESUME_STALE_MS)
    // indicating Alice had previously joined `team@conference.example.com`.
    let sm_token = yakyu_xmpp::sm::SmResumeToken {
        resume_id: "sm-muc-stale-1".into(),
        resume_location: None,
        bound_jid: Some("alice@example.com/dev".into()),
        inbound_h: 0,
        outbound_h: 0,
        acked_outbound_h: 0,
        max_resumption_time: Some(300),
        unacked_xml: Vec::new(),
    };
    store
        .put_kv(
            "xmpp-sync",
            "sm-resume-token",
            &serde_json::to_vec(&sm_token).unwrap(),
        )
        .await
        .unwrap();
    let stale_session_state = json!({
        "joinedMucs": [room],
        "mucNicks": { "team@conference.example.com": "alice" },
        "mucSubjects": {},
        "serverFeatures": ["urn:xmpp:mam:2"],
        "lastConnectedAtMs": 1_000
    });
    store
        .put_kv(
            "xmpp-sync",
            "sm-session-state",
            &serde_json::to_vec(&stale_session_state).unwrap(),
        )
        .await
        .unwrap();

    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        bus,
    );

    let (transport, mut server) = MockXmppServer::pair();
    let room_c = room.to_owned();
    let srv = tokio::spawn(async move {
        server
            .accept_sm_resume_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "sm-muc-stale-1",
                0,
            )
            .await
            .unwrap();

        let mut saw_muc_rejoin_max_stanzas: Option<String> = None;
        let mut saw_muc_mam_query = false;

        loop {
            let Ok(el) = server.expect_client_element().await else {
                break;
            };
            if el.is("r", ns::SM) || el.is("a", ns::SM) {
                continue;
            }
            if el.name() == "presence" {
                if let Some(to) = el.attr("to") {
                    if to.starts_with(&room_c) {
                        saw_muc_rejoin_max_stanzas = el
                            .get_child("x", ns::MUC)
                            .and_then(|x| x.get_child("history", ns::MUC))
                            .and_then(|h| h.attr("maxstanzas"))
                            .map(str::to_owned);
                        // Send self-presence (110) + a delayed MUC history message.
                        server
                            .send_raw(&format!(
                                "<presence xmlns='jabber:client' from='{room_c}/alice' to='alice@example.com/dev'>\
                                   <x xmlns='http://jabber.org/protocol/muc#user'>\
                                     <item affiliation='member' role='participant'/>\
                                     <status code='110'/>\
                                   </x>\
                                 </presence>"
                            ))
                            .unwrap();
                        server
                            .send_raw(&format!(
                                "<message xmlns='jabber:client' type='groupchat' from='{room_c}/bob' \
                                    to='alice@example.com/dev' id='muc-hist-1'>\
                                   <body>Missed room history</body>\
                                   <delay xmlns='urn:xmpp:delay' stamp='2026-01-15T11:55:00Z'/>\
                                   <stanza-id xmlns='urn:xmpp:sid:0' id='muc-sid-1' by='{room_c}'/>\
                                 </message>"
                            ))
                            .unwrap();
                    }
                }
            } else if el.name() == "iq" {
                let iq_id = el.attr("id").unwrap_or("").to_owned();
                if let Some(mam_q) = el.get_child("query", ns::MAM) {
                    let qid = mam_q.attr("queryid").unwrap_or("").to_owned();
                    let is_room_mam = el.attr("to") == Some(room_c.as_str());
                    if is_room_mam {
                        saw_muc_mam_query = true;
                        server
                            .send_raw(&build_mam_result_stanza(
                                "alice@example.com/dev",
                                &qid,
                                "muc-mam-42",
                                &format!("{room_c}/carol"),
                                "muc-mam-msg-1",
                                "Missed room MAM msg",
                                "groupchat",
                                Some(&room_c),
                            ))
                            .unwrap();
                        server
                            .send_raw(&build_mam_fin_iq(
                                &iq_id,
                                true,
                                "muc-mam-42",
                                "muc-mam-42",
                                Some(&room_c),
                            ))
                            .unwrap();
                    } else {
                        server
                            .send_raw(&build_mam_fin_iq(&iq_id, true, "", "", None))
                            .unwrap();
                    }
                } else if el.get_child("pubsub", ns::PUBSUB).is_some() {
                    server.send_element(&iq_item_not_found(&iq_id)).unwrap();
                } else {
                    server.send_element(&iq_empty_result(&iq_id)).unwrap();
                }
            }
        }
        (saw_muc_rejoin_max_stanzas, saw_muc_mam_query)
    });

    session
        .connect_and_bootstrap(Box::new(transport))
        .await
        .unwrap();
    session.flush_background_bootstrap().await.unwrap();
    session.disconnect().await.unwrap();

    let (max_stanzas, saw_muc_mam_query) = srv.await.unwrap();
    assert_eq!(
        max_stanzas.as_deref(),
        Some("50"),
        "stale SM resume MUC rejoin MUST request maxstanzas='50', NOT '0'"
    );
    assert!(
        saw_muc_mam_query,
        "stale SM resume MUST enqueue and execute FetchMucMamCatchup for rejoined rooms"
    );

    assert!(
        store
            .get_message_in_conversation(room, "muc-hist-1")
            .await
            .unwrap()
            .is_some(),
        "MUC rejoin history message must be stored"
    );
    assert!(
        store
            .get_message_in_conversation(room, "muc-mam-msg-1")
            .await
            .unwrap()
            .is_some(),
        "MUC MAM catch-up message must be stored"
    );
}

// ============================================================================
// 12. `SendChatState` uses cached roster (zero DB scan) & `persist_sm_state`
//     debounces burst inbound stanza writes
// ============================================================================

struct CountingAccountStore {
    inner: InMemoryAccountStore,
    list_roster_calls: std::sync::atomic::AtomicUsize,
    put_sm_resume_calls: std::sync::atomic::AtomicUsize,
}

impl CountingAccountStore {
    fn new(account_jid: &str) -> Self {
        Self {
            inner: InMemoryAccountStore::new(account_jid),
            list_roster_calls: std::sync::atomic::AtomicUsize::new(0),
            put_sm_resume_calls: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl AccountStore for CountingAccountStore {
    async fn get_account(&self) -> yakyu_store::StoreResult<Option<yakyu_store::AccountRecord>> {
        self.inner.get_account().await
    }
    async fn put_account(&self, account: &yakyu_store::AccountRecord) -> yakyu_store::StoreResult<()> {
        self.inner.put_account(account).await
    }
    async fn upsert_message(&self, msg: &MessageRecord) -> yakyu_store::StoreResult<()> {
        self.inner.upsert_message(msg).await
    }
    async fn get_message(&self, id: &str) -> yakyu_store::StoreResult<Option<MessageRecord>> {
        self.inner.get_message(id).await
    }
    async fn get_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> yakyu_store::StoreResult<Option<MessageRecord>> {
        self.inner.get_message_in_conversation(conversation_jid, id).await
    }
    async fn get_message_by_stanza_id(
        &self,
        conversation_jid: &str,
        stanza_id: &str,
    ) -> yakyu_store::StoreResult<Option<MessageRecord>> {
        self.inner.get_message_by_stanza_id(conversation_jid, stanza_id).await
    }
    async fn get_message_by_origin_id(
        &self,
        conversation_jid: &str,
        origin_id: &str,
    ) -> yakyu_store::StoreResult<Option<MessageRecord>> {
        self.inner.get_message_by_origin_id(conversation_jid, origin_id).await
    }
    async fn list_messages(&self, query: &MessagePageQuery) -> yakyu_store::StoreResult<Vec<MessageRecord>> {
        self.inner.list_messages(query).await
    }
    async fn list_pending_openpgp_messages(
        &self,
        conversation_jid: Option<&str>,
    ) -> yakyu_store::StoreResult<Vec<MessageRecord>> {
        self.inner.list_pending_openpgp_messages(conversation_jid).await
    }
    async fn search_messages(
        &self,
        query_text: &str,
        conversation_jid: Option<&str>,
        limit: usize,
    ) -> yakyu_store::StoreResult<Vec<MessageRecord>> {
        self.inner.search_messages(query_text, conversation_jid, limit).await
    }
    async fn mark_message_retracted(&self, conversation_jid: &str, id: &str) -> yakyu_store::StoreResult<bool> {
        self.inner.mark_message_retracted(conversation_jid, id).await
    }
    async fn update_message_body(
        &self,
        conversation_jid: &str,
        id: &str,
        new_body: &str,
        edited_at_ms: i64,
    ) -> yakyu_store::StoreResult<bool> {
        self.inner.update_message_body(conversation_jid, id, new_body, edited_at_ms).await
    }
    async fn set_message_reactions(
        &self,
        conversation_jid: &str,
        id: &str,
        reactions: &[yakyu_store::ReactionRecord],
    ) -> yakyu_store::StoreResult<bool> {
        self.inner.set_message_reactions(conversation_jid, id, reactions).await
    }
    async fn set_delivery_state(
        &self,
        conversation_jid: &str,
        id: &str,
        state: DeliveryState,
    ) -> yakyu_store::StoreResult<bool> {
        self.inner.set_delivery_state(conversation_jid, id, state).await
    }
    async fn delete_message(&self, conversation_jid: &str, id: &str) -> yakyu_store::StoreResult<bool> {
        self.inner.delete_message(conversation_jid, id).await
    }
    async fn delete_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> yakyu_store::StoreResult<bool> {
        self.inner.delete_message_in_conversation(conversation_jid, id).await
    }
    async fn upsert_conversation(&self, conv: &ConversationRecord) -> yakyu_store::StoreResult<()> {
        self.inner.upsert_conversation(conv).await
    }
    async fn get_conversation(&self, jid: &str) -> yakyu_store::StoreResult<Option<ConversationRecord>> {
        self.inner.get_conversation(jid).await
    }
    async fn list_conversations(&self) -> yakyu_store::StoreResult<Vec<ConversationRecord>> {
        self.inner.list_conversations().await
    }
    async fn set_unread_count(
        &self,
        jid: &str,
        unread_count: u32,
        mention_count: u32,
    ) -> yakyu_store::StoreResult<bool> {
        self.inner.set_unread_count(jid, unread_count, mention_count).await
    }
    async fn set_conversation_draft(
        &self,
        jid: &str,
        draft_text: Option<&str>,
    ) -> yakyu_store::StoreResult<bool> {
        self.inner.set_conversation_draft(jid, draft_text).await
    }
    async fn delete_conversation(&self, jid: &str) -> yakyu_store::StoreResult<bool> {
        self.inner.delete_conversation(jid).await
    }
    async fn replace_roster(&self, entries: &[RosterEntry]) -> yakyu_store::StoreResult<()> {
        self.inner.replace_roster(entries).await
    }
    async fn upsert_roster_entry(&self, entry: &RosterEntry) -> yakyu_store::StoreResult<()> {
        self.inner.upsert_roster_entry(entry).await
    }
    async fn remove_roster_entry(&self, jid: &str) -> yakyu_store::StoreResult<bool> {
        self.inner.remove_roster_entry(jid).await
    }
    async fn list_roster(&self) -> yakyu_store::StoreResult<Vec<RosterEntry>> {
        self.list_roster_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.list_roster().await
    }
    async fn upsert_bookmark(&self, bookmark: &yakyu_store::MucBookmarkRecord) -> yakyu_store::StoreResult<()> {
        self.inner.upsert_bookmark(bookmark).await
    }
    async fn remove_bookmark(&self, room_jid: &str) -> yakyu_store::StoreResult<bool> {
        self.inner.remove_bookmark(room_jid).await
    }
    async fn list_bookmarks(&self) -> yakyu_store::StoreResult<Vec<yakyu_store::MucBookmarkRecord>> {
        self.inner.list_bookmarks().await
    }
    async fn set_blocked_jids(&self, jids: &[String]) -> yakyu_store::StoreResult<()> {
        self.inner.set_blocked_jids(jids).await
    }
    async fn list_blocked_jids(&self) -> yakyu_store::StoreResult<Vec<String>> {
        self.inner.list_blocked_jids().await
    }
    async fn replace_peer_certs(
        &self,
        peer_jid: &str,
        certs: &[PeerCertCacheRecord],
    ) -> yakyu_store::StoreResult<()> {
        self.inner.replace_peer_certs(peer_jid, certs).await
    }
    async fn get_peer_certs(&self, peer_jid: &str) -> yakyu_store::StoreResult<Vec<PeerCertCacheRecord>> {
        self.inner.get_peer_certs(peer_jid).await
    }
    async fn list_all_peer_certs(&self) -> yakyu_store::StoreResult<Vec<PeerCertCacheRecord>> {
        self.inner.list_all_peer_certs().await
    }
    async fn get_kv(&self, namespace: &str, key: &str) -> yakyu_store::StoreResult<Option<Vec<u8>>> {
        self.inner.get_kv(namespace, key).await
    }
    async fn put_kv(&self, namespace: &str, key: &str, value: &[u8]) -> yakyu_store::StoreResult<()> {
        self.inner.put_kv(namespace, key, value).await
    }
    async fn delete_kv(&self, namespace: &str, key: &str) -> yakyu_store::StoreResult<bool> {
        self.inner.delete_kv(namespace, key).await
    }
    async fn list_kv_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> yakyu_store::StoreResult<Vec<(String, Vec<u8>)>> {
        self.inner.list_kv_prefix(namespace, prefix).await
    }
    async fn get_sm_resume(&self) -> yakyu_store::StoreResult<Option<yakyu_store::SmResumeRecord>> {
        self.inner.get_sm_resume().await
    }
    async fn put_sm_resume(&self, record: &yakyu_store::SmResumeRecord) -> yakyu_store::StoreResult<()> {
        self.put_sm_resume_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put_sm_resume(record).await
    }
    async fn clear_sm_resume(&self) -> yakyu_store::StoreResult<()> {
        self.inner.clear_sm_resume().await
    }
    async fn get_mam_cursor(&self, archive_jid: &str) -> yakyu_store::StoreResult<Option<yakyu_store::MamCursorRecord>> {
        self.inner.get_mam_cursor(archive_jid).await
    }
    async fn put_mam_cursor(&self, cursor: &yakyu_store::MamCursorRecord) -> yakyu_store::StoreResult<()> {
        self.inner.put_mam_cursor(cursor).await
    }
    async fn get_read_marker(
        &self,
        conversation_jid: &str,
    ) -> yakyu_store::StoreResult<Option<yakyu_store::ReadMarkerRecord>> {
        self.inner.get_read_marker(conversation_jid).await
    }
    async fn list_read_markers(&self) -> yakyu_store::StoreResult<Vec<yakyu_store::ReadMarkerRecord>> {
        self.inner.list_read_markers().await
    }
    async fn put_read_marker(&self, marker: &yakyu_store::ReadMarkerRecord) -> yakyu_store::StoreResult<()> {
        self.inner.put_read_marker(marker).await
    }
    async fn purge_account_data(&self, preserve_openpgp_keys: bool) -> yakyu_store::StoreResult<()> {
        self.inner.purge_account_data(preserve_openpgp_keys).await
    }
}

#[tokio::test]
async fn send_chat_state_uses_cached_roster_without_db_scan_and_persist_sm_state_debounces_burst_writes() {
    let jid = "alice@example.com";
    let store = Arc::new(CountingAccountStore::new(jid));
    let bus = EventBus::new();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store.clone(),
        bus,
    );

    let (transport, mut server) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/perf",
                "sm-perf-1",
            )
            .await
            .unwrap();

        // Respond to Phase-A bootstrap (carbons, roster with bob@example.com subscription='both',
        // bookmarks, blocklist) and absorb initial presence.
        for _ in 0..4 {
            let iq = expect_client_stanza(&mut server).await;
            let iq_id = iq.attr("id").unwrap_or("").to_owned();
            if iq.get_child("query", ns::ROSTER).is_some() {
                server
                    .send_raw(&format!(
                        "<iq xmlns='jabber:client' type='result' id='{iq_id}'>\
                           <query xmlns='jabber:iq:roster'>\
                             <item jid='bob@example.com' subscription='both'/>\
                           </query>\
                         </iq>"
                    ))
                    .unwrap();
            } else if iq.get_child("pubsub", ns::PUBSUB).is_some() {
                server.send_element(&iq_item_not_found(&iq_id)).unwrap();
            } else {
                server.send_element(&iq_empty_result(&iq_id)).unwrap();
            }
        }
        // Absorb initial presence.
        let pres = expect_client_stanza(&mut server).await;
        assert_eq!(pres.name(), "presence");

        // Expect ONLY the chat state stanza sent to `stranger@example.com` (bob is offline + subscribed -> skipped!).
        let cs = expect_client_stanza(&mut server).await;
        assert_eq!(cs.name(), "message");
        assert_eq!(cs.attr("to"), Some("stranger@example.com"));

        // Now send a rapid burst of 15 live messages to test SM persistence debouncing.
        for i in 1..=15 {
            server
                .send_raw(&format!(
                    "<message xmlns='jabber:client' type='chat' from='bob@example.com/phone' \
                        to='alice@example.com/perf' id='burst-{i}'>\
                       <body>Burst {i}</body>\
                     </message>"
                ))
                .unwrap();
        }
        server
    });

    session
        .connect_and_bootstrap(Box::new(transport))
        .await
        .unwrap();

    // Part A: Zero `list_roster()` DB scans during repeated `SendChatState` calls.
    store
        .list_roster_calls
        .store(0, std::sync::atomic::Ordering::SeqCst);

    for _ in 0..5 {
        let skipped = session
            .execute_command(CoreCommand::SendChatState {
                account_jid: jid.into(),
                to: "bob@example.com".into(),
                state: yakyu_xmpp::stanza::message::ChatState::Composing,
                is_groupchat: false,
            })
            .await
            .unwrap();
        assert_eq!(skipped["skipped"], true, "offline subscribed roster contact must skip chat state");
    }
    let sent = session
        .execute_command(CoreCommand::SendChatState {
            account_jid: jid.into(),
            to: "stranger@example.com".into(),
            state: yakyu_xmpp::stanza::message::ChatState::Composing,
            is_groupchat: false,
        })
        .await
        .unwrap();
    assert!(sent.get("skipped").is_none());

    assert_eq!(
        store
            .list_roster_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "SendChatState MUST check cached roster_bare_jids in RAM with ZERO DB list_roster() scans"
    );

    // Part B: Rapid burst of 15 inbound stanzas must debounce `put_sm_resume()` writes!
    store
        .put_sm_resume_calls
        .store(0, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..15 {
        let ev = session.pump_once().await.unwrap();
        assert!(ev.is_some());
    }
    let burst_writes = store
        .put_sm_resume_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        burst_writes <= 2,
        "15 rapid inbound stanzas must be debounced (expected <= 2 put_sm_resume writes, got {burst_writes})"
    );

    // Disconnect unconditionally flushes final SM `inbound_h`!
    session.drop_dead_connection_preserving_sm().await;
    let after_drop_writes = store
        .put_sm_resume_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        after_drop_writes > burst_writes,
        "drop_dead_connection_preserving_sm must unconditionally flush SM state"
    );
    let sm = store
        .get_sm_resume()
        .await
        .unwrap()
        .expect("SM resume must be persisted");
    assert!(
        sm.inbound_h >= 15,
        "flushed SM inbound_h must include all 15 burst stanzas, got {}",
        sm.inbound_h
    );

    let _server = srv.await.unwrap();
}

/// Regression: `CoreCommand::SendRawIqs` pipelines multiple IQs concurrently over one RTT
/// with a bounded shared timeout so one unresponsive service/IQ never stalls sibling admin
/// statistics queries for 15+ seconds.
#[tokio::test]
async fn send_raw_iqs_pipelines_and_isolates_timeout() {
    let jid = "alice@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        bus,
    );
    let (transport, mut server) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/admin",
                "sm-pipe-1",
            )
            .await
            .unwrap();
        let mut replied = 0usize;
        while replied < 3 {
            let el = expect_client_stanza(&mut server).await;
            if el.name() != "iq" {
                continue;
            }
            let iq_id = el.attr("id").unwrap_or("").to_owned();
            if iq_id == "iq-silent" {
                // Deliberately never answer this IQ to simulate an unresponsive component!
                continue;
            }
            if iq_id == "iq-ver" {
                server
                    .send_raw(&format!(
                        "<iq type='result' from='example.com' id='{iq_id}'><query xmlns='jabber:iq:version'><name>Prosody</name><version>0.12</version></query></iq>"
                    ))
                    .unwrap();
                replied += 1;
            } else if iq_id == "iq-last" {
                server
                    .send_raw(&format!(
                        "<iq type='result' from='example.com' id='{iq_id}'><query xmlns='jabber:iq:last' seconds='3600'/></iq>"
                    ))
                    .unwrap();
                replied += 1;
            } else if iq_id == "iq-err" {
                server.send_element(&iq_item_not_found(&iq_id)).unwrap();
                replied += 1;
            } else {
                server.send_element(&iq_empty_result(&iq_id)).unwrap();
            }
        }
        server
    });

    session
        .connect_and_bootstrap(Box::new(transport))
        .await
        .unwrap();

    let started = std::time::Instant::now();
    let out = session
        .execute_command(CoreCommand::SendRawIqs {
            account_jid: jid.into(),
            iq_xmls: vec![
                "<iq type='get' to='example.com' id='iq-ver'><query xmlns='jabber:iq:version'/></iq>".into(),
                "<iq type='get' to='silent.example.com' id='iq-silent'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>".into(),
                "<iq type='get' to='example.com' id='iq-last'><query xmlns='jabber:iq:last'/></iq>".into(),
                "<iq type='get' to='example.com' id='iq-err'><query xmlns='jabber:iq:private'/></iq>".into(),
            ],
            timeout_ms: Some(500),
        })
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "pipelined SendRawIqs with 500ms timeout must complete quickly, took {elapsed:?}"
    );
    let results = out["results"].as_array().expect("results array");
    assert_eq!(results.len(), 4);
    assert_eq!(results[0]["id"], "iq-ver");
    assert_eq!(results[0]["ok"], true);
    assert!(results[0]["xml"].as_str().unwrap().contains("Prosody"));
    assert_eq!(results[1]["id"], "iq-silent");
    assert_eq!(results[1]["ok"], false);
    assert_eq!(results[2]["id"], "iq-last");
    assert_eq!(results[2]["ok"], true);
    assert!(results[2]["xml"].as_str().unwrap().contains("3600"));
    assert_eq!(results[3]["id"], "iq-err");
    assert_eq!(results[3]["ok"], false);

    let _server = srv.await.unwrap();
}

/// Regression: `CoreEvent::MessageSent` and `CoreCommand::SendMessage` response MUST strip
/// bulky `raw_xml` (same as `MessageReceived` / `MessageUpdated` / `AccountSnapshot`) while
/// preserving full `raw_xml` in `AccountStore` if stored.
#[tokio::test]
async fn send_message_strips_bulky_raw_xml_from_event_and_ipc_response() {
    let jid = "alice@example.com";
    let bob = "bob@example.com";
    let store = Arc::new(InMemoryAccountStore::new(jid));
    let bus = EventBus::new();
    let mut rx = bus.subscribe();
    let mut session = AccountSession::new(
        AccountConfig::new(jid, Some("pw".into())),
        store,
        bus,
    );
    let (transport, mut server) = MockXmppServer::pair();
    let srv = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/chat",
                "sm-sent-strip-1",
            )
            .await
            .unwrap();
        let el = expect_client_stanza(&mut server).await;
        assert_eq!(el.name(), "message");
        server
    });

    session
        .connect_with_transport(Box::new(transport))
        .await
        .unwrap();

    let out = session
        .execute_command(CoreCommand::SendMessage {
            account_jid: jid.into(),
            to: bob.into(),
            body: "hello no raw_xml".into(),
            is_groupchat: false,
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
        .unwrap();

    assert!(
        out["raw_xml"].is_null(),
        "SendMessage IPC response must strip bulky raw_xml, got: {out}"
    );

    let mut saw_sent_event = false;
    while let Ok(ev) = rx.try_recv() {
        if let CoreEvent::MessageSent { message, .. } = ev {
            assert!(
                message.raw_xml.is_none(),
                "CoreEvent::MessageSent must strip bulky raw_xml, got: {:?}",
                message.raw_xml
            );
            saw_sent_event = true;
        }
    }
    assert!(saw_sent_event, "expected CoreEvent::MessageSent");

    let _server = srv.await.unwrap();
}

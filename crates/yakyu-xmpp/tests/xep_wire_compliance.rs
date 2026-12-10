//! Strict XEP / RFC wire compliance tests for `yakyu-xmpp`.
//!
//! Enforces XEP-0060, XEP-0313/0059, XEP-0045, XEP-0425, XEP-0402, XEP-0363,
//! XEP-0191, XEP-0424, XEP-0428, XEP-0352, XEP-0388/0484, RFC 6120/6121,
//! RFC 5802/7677, XEP-0012, XEP-0202, XEP-0077, XEP-0199, and XML framing rules.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use minidom::Element;
use yakyu_xmpp::ns;
use yakyu_xmpp::sasl::{
    build_fast_response, build_plain_response, ScramServerVerifier, FAST_MECHANISM_SHA256_NONE,
};
use yakyu_xmpp::stanza::iq::{
    build_block_iq, build_blocklist_get_iq, build_change_password_iq, build_entity_time_get_iq,
    build_entity_time_result_iq, build_last_activity_iq, build_ping_iq, build_ping_pong_iq,
    build_unblock_iq, build_upload_slot_request_iq, is_ping_iq, parse_blocking_push,
    parse_blocklist_iq, parse_entity_time, parse_last_activity, BlockingPush, EntityTime,
};
use yakyu_xmpp::stanza::mam::{
    build_mam_prefs_get_iq, build_mam_prefs_set_iq, build_mam_query_iq, parse_mam_prefs,
    parse_mam_result, MamPrefs, MamQuery, RsmRequest,
};
use yakyu_xmpp::stanza::message::{parse_message, FallbackIndication, MessageUpdate};
use yakyu_xmpp::stanza::muc::{
    build_bookmark_conference, build_moderate_iq, build_muc_affiliation_get_iq,
    build_muc_affiliation_set_iq, build_muc_config_get_iq, build_muc_config_set_iq,
    build_muc_destroy_iq, build_muc_direct_invite_message, build_muc_join_presence,
    build_muc_leave_presence, build_muc_mediated_invite_message, build_muc_nick_change_presence,
    build_muc_role_set_iq, build_muc_subject_message, parse_bookmark_item, parse_moderation_signal,
    parse_muc_admin_items, parse_muc_invitation, Bookmark, MucAffiliation, MucJoinOptions, MucRole,
};
use yakyu_xmpp::stanza::pep::{
    build_avatar_metadata, build_ox_pubkey, build_ox_secretkey, build_pep_configure_node_iq,
    build_pep_delete_node_iq, build_pep_publish_iq, build_pep_query_iq, build_pep_retract_iq,
    parse_avatar_metadata, parse_ox_pubkey, parse_ox_secretkey, parse_pep_event, AccessModel,
    AvatarInfo, MaxItems, PepEventKind, PublishModel, PublishOptions, SendLastPublished,
};
use yakyu_xmpp::stanza::{parse_xml, DataForm, DataFormField, IqType, MessageType};
use yakyu_xmpp::{
    compute_fast_server_proof, FastToken, MockXmppServer, ScramClient, ScramMechanism,
    TransportFrame, XmlStreamFramer, XmppClient, XmppClientConfig, XmppError, XmppEvent,
};

// ============================================================================
// 1. XEP-0060 §6.5.8.2 PubSub / PEP, OX Key Codecs, PEP Events, Avatars
// ============================================================================

#[test]
fn xep0060_pep_query_iq_never_emits_both_max_items_and_item_child() {
    let iq = build_pep_query_iq(
        Some("bob@example.com"),
        ns::AVATAR_DATA,
        Some("sha1"),
        Some(1),
        Some("q1"),
    );
    assert_eq!(iq.attr("type"), Some("get"));
    assert_eq!(iq.attr("to"), Some("bob@example.com"));
    assert_eq!(iq.attr("id"), Some("q1"));

    let pubsub = iq.get_child("pubsub", ns::PUBSUB).expect("<pubsub>");
    let items = pubsub.get_child("items", ns::PUBSUB).expect("<items>");
    assert_eq!(items.attr("node"), Some(ns::AVATAR_DATA));

    let has_max_items = items.attr("max_items").is_some();
    let item_child = items.get_child("item", ns::PUBSUB);
    assert!(
        !(has_max_items && item_child.is_some()),
        "XEP-0060 §6.5.8.2: <items> MUST NOT carry both max_items attribute and <item id='...'/> child"
    );
    assert_eq!(
        item_child.and_then(|i| i.attr("id")),
        Some("sha1"),
        "when an explicit item_id is given, <item id='sha1'/> must be emitted without max_items"
    );
}

#[test]
fn xep0060_pep_query_iq_distinct_max_items_and_item_id_modes() {
    // Mode A: item_id = None, max_items = Some(1) -> max_items="1" and no <item/>
    let iq_max = build_pep_query_iq(
        Some("bob@example.com"),
        ns::AVATAR_METADATA,
        None,
        Some(1),
        Some("q-max"),
    );
    let items_max = iq_max
        .get_child("pubsub", ns::PUBSUB)
        .unwrap()
        .get_child("items", ns::PUBSUB)
        .unwrap();
    assert_eq!(items_max.attr("max_items"), Some("1"));
    assert!(
        items_max.get_child("item", ns::PUBSUB).is_none(),
        "max_items-only query must not emit <item/>"
    );

    // Mode B: item_id = Some("current"), max_items = None -> <item id="current"/> and no max_items
    let iq_id = build_pep_query_iq(
        None,
        ns::OPENPGP_PUBLIC_KEYS,
        Some("current"),
        None,
        Some("q-id"),
    );
    assert_eq!(iq_id.attr("to"), None);
    let items_id = iq_id
        .get_child("pubsub", ns::PUBSUB)
        .unwrap()
        .get_child("items", ns::PUBSUB)
        .unwrap();
    assert_eq!(items_id.attr("max_items"), None);
    let child = items_id
        .get_child("item", ns::PUBSUB)
        .expect("item_id query must emit <item/>");
    assert_eq!(child.attr("id"), Some("current"));
}

#[test]
fn xep0060_pep_configure_delete_retract_and_publish_options_wire_contracts() {
    let opts = PublishOptions {
        persist_items: Some(true),
        access_model: Some(AccessModel::Whitelist),
        publish_model: Some(PublishModel::Publishers),
        max_items: Some(MaxItems::Max),
        send_last_published_item: Some(SendLastPublished::Never),
        deliver_payloads: Some(true),
    };

    // Publish with publish-options FORM_TYPE = http://jabber.org/protocol/pubsub#publish-options
    let payload = Element::builder("nick", ns::NICK).append("Alice").build();
    let pub_iq = build_pep_publish_iq(ns::NICK, Some("current"), payload, Some(&opts), Some("pub-1"));
    assert_eq!(pub_iq.attr("type"), Some("set"));
    assert_eq!(pub_iq.attr("id"), Some("pub-1"));
    let pubsub = pub_iq.get_child("pubsub", ns::PUBSUB).unwrap();
    let pub_opts_el = pubsub
        .get_child("publish-options", ns::PUBSUB)
        .expect("<publish-options>");
    let pub_form = DataForm::from_element(
        pub_opts_el
            .get_child("x", ns::DATA_FORMS)
            .expect("<x xmlns='jabber:x:data'>"),
    )
    .expect("valid DataForm");
    assert_eq!(pub_form.form_type, "submit");
    let ft_field = pub_form
        .fields
        .iter()
        .find(|f| f.var == "FORM_TYPE")
        .expect("FORM_TYPE field");
    assert_eq!(ft_field.field_type.as_deref(), Some("hidden"));
    assert_eq!(
        ft_field.values,
        vec!["http://jabber.org/protocol/pubsub#publish-options".to_string()]
    );
    assert_eq!(pub_form.get_value("pubsub#persist_items"), Some("true"));
    assert_eq!(pub_form.get_value("pubsub#access_model"), Some("whitelist"));
    assert_eq!(pub_form.get_value("pubsub#publish_model"), Some("publishers"));
    assert_eq!(pub_form.get_value("pubsub#max_items"), Some("max"));
    assert_eq!(
        pub_form.get_value("pubsub#send_last_published_item"),
        Some("never")
    );
    assert_eq!(pub_form.get_value("pubsub#deliver_payloads"), Some("true"));

    // Empty PublishOptions emits no <publish-options>
    assert!(PublishOptions::default().to_element().is_none());

    // Configure node IQ uses pubsub#owner + pubsub#node_config FORM_TYPE
    let cfg_iq = build_pep_configure_node_iq(ns::OPENPGP_SECRET_KEY, &opts, Some("cfg-1"));
    assert_eq!(cfg_iq.attr("type"), Some("set"));
    assert_eq!(cfg_iq.attr("id"), Some("cfg-1"));
    let cfg_el = cfg_iq
        .get_child("pubsub", ns::PUBSUB_OWNER)
        .expect("<pubsub xmlns='...#owner'>")
        .get_child("configure", ns::PUBSUB_OWNER)
        .expect("<configure>");
    assert_eq!(cfg_el.attr("node"), Some(ns::OPENPGP_SECRET_KEY));
    let cfg_form = DataForm::from_element(cfg_el.get_child("x", ns::DATA_FORMS).unwrap()).unwrap();
    assert_eq!(cfg_form.get_value("FORM_TYPE"), Some(ns::PUBSUB_NODE_CONFIG));
    assert_eq!(cfg_form.get_value("pubsub#access_model"), Some("whitelist"));

    // Delete node IQ uses pubsub#owner
    let del_iq = build_pep_delete_node_iq(ns::OPENPGP_SECRET_KEY, Some("del-1"));
    assert_eq!(del_iq.attr("type"), Some("set"));
    assert_eq!(del_iq.attr("id"), Some("del-1"));
    let del_el = del_iq
        .get_child("pubsub", ns::PUBSUB_OWNER)
        .unwrap()
        .get_child("delete", ns::PUBSUB_OWNER)
        .expect("<delete>");
    assert_eq!(del_el.attr("node"), Some(ns::OPENPGP_SECRET_KEY));

    // Retract IQ with notify=true and notify=false
    let ret_notify = build_pep_retract_iq(ns::BOOKMARKS, "room@conf.example.com", true, Some("ret-1"));
    let ret_el = ret_notify
        .get_child("pubsub", ns::PUBSUB)
        .unwrap()
        .get_child("retract", ns::PUBSUB)
        .unwrap();
    assert_eq!(ret_el.attr("node"), Some(ns::BOOKMARKS));
    assert_eq!(ret_el.attr("notify"), Some("true"));
    assert_eq!(
        ret_el.get_child("item", ns::PUBSUB).unwrap().attr("id"),
        Some("room@conf.example.com")
    );

    let ret_quiet = build_pep_retract_iq(ns::BOOKMARKS, "room@conf.example.com", false, Some("ret-2"));
    let ret_quiet_el = ret_quiet
        .get_child("pubsub", ns::PUBSUB)
        .unwrap()
        .get_child("retract", ns::PUBSUB)
        .unwrap();
    assert_eq!(ret_quiet_el.attr("notify"), None);
}

#[test]
fn xep0373_ox_pubkey_and_secretkey_reject_empty_payloads() {
    // Valid round-trips first
    let pk = build_ox_pubkey(b"\x99\x01\x02pubkey-bytes");
    assert_eq!(parse_ox_pubkey(&pk).unwrap(), b"\x99\x01\x02pubkey-bytes");

    let sk = build_ox_secretkey(b"\x8c\x0d\x04secretkey-bytes");
    assert_eq!(
        parse_ox_secretkey(&sk).unwrap(),
        b"\x8c\x0d\x04secretkey-bytes"
    );

    // Empty <data/> and whitespace-only <data> MUST fail closed
    let empty_pk = parse_xml("<pubkey xmlns='urn:xmpp:openpgp:0'><data/></pubkey>").unwrap();
    assert!(
        parse_ox_pubkey(&empty_pk).is_err(),
        "parse_ox_pubkey MUST reject empty <data/> instead of returning Ok(vec![])"
    );

    let ws_pk =
        parse_xml("<pubkey xmlns='urn:xmpp:openpgp:0'><data>  \n\t </data></pubkey>").unwrap();
    assert!(
        parse_ox_pubkey(&ws_pk).is_err(),
        "parse_ox_pubkey MUST reject whitespace-only <data>"
    );

    // Empty <secretkey/> and whitespace-only <secretkey> MUST fail closed
    let empty_sk = parse_xml("<secretkey xmlns='urn:xmpp:openpgp:0'/>").unwrap();
    assert!(
        parse_ox_secretkey(&empty_sk).is_err(),
        "parse_ox_secretkey MUST reject empty <secretkey/> instead of returning Ok(vec![])"
    );

    let ws_sk = parse_xml("<secretkey xmlns='urn:xmpp:openpgp:0'> \r\n\t </secretkey>").unwrap();
    assert!(
        parse_ox_secretkey(&ws_sk).is_err(),
        "parse_ox_secretkey MUST reject whitespace-only <secretkey>"
    );
}

#[test]
fn xep0060_pep_event_retract_purge_and_xep0084_avatar_clear() {
    // PEP <retract/>
    let retract_msg = parse_xml(
        "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/cli' type='headline'>\
            <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                <items node='urn:xmpp:bookmarks:1'>\
                    <retract id='oldroom@conf.example.com'/>\
                </items>\
            </event>\
        </message>",
    )
    .unwrap();
    let ev = parse_pep_event(&retract_msg).expect("retract PEP event");
    assert_eq!(ev.from, "alice@example.com");
    assert_eq!(ev.node, ns::BOOKMARKS);
    assert_eq!(
        ev.kind,
        PepEventKind::Items {
            items: vec![],
            retracted_ids: vec!["oldroom@conf.example.com".into()],
        }
    );

    // PEP <purge/>
    let purge_msg = parse_xml(
        "<message xmlns='jabber:client' from='bob@example.com' type='headline'>\
            <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                <purge node='urn:xmpp:avatar:metadata'/>\
            </event>\
        </message>",
    )
    .unwrap();
    let purge_ev = parse_pep_event(&purge_msg).expect("purge PEP event");
    assert_eq!(purge_ev.from, "bob@example.com");
    assert_eq!(purge_ev.node, ns::AVATAR_METADATA);
    assert_eq!(purge_ev.kind, PepEventKind::Purge);

    // XEP-0163 §4.2: PEP event from full JID or groupchat MUST be rejected
    let spoof_full = parse_xml(
        "<message xmlns='jabber:client' from='room@conf.example.com/mallory' type='headline'>\
            <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                <purge node='urn:xmpp:avatar:metadata'/>\
            </event>\
        </message>",
    )
    .unwrap();
    assert!(parse_pep_event(&spoof_full).is_none());

    // XEP-0084 empty <metadata/> clears avatar -> Some(None)
    let clear_el = build_avatar_metadata(None);
    assert_eq!(parse_avatar_metadata(&clear_el), Some(None));

    // XEP-0084 populated <metadata/> round-trip
    let info = AvatarInfo {
        id: "0123456789abcdef0123456789abcdef01234567".into(),
        media_type: "image/png".into(),
        bytes: 4096,
        width: Some(128),
        height: Some(128),
    };
    let meta_el = build_avatar_metadata(Some(&info));
    assert_eq!(parse_avatar_metadata(&meta_el), Some(Some(info)));
}

// ============================================================================
// 2. XEP-0313 MAM & XEP-0059 RSM
// ============================================================================

#[test]
fn xep0059_mam_query_must_not_emit_both_before_and_after_in_rsm_set() {
    let (iq, _, _) = build_mam_query_iq(&MamQuery {
        iq_id: Some("mam-rsm-both".into()),
        query_id: Some("q-rsm-both".into()),
        rsm: Some(RsmRequest {
            max: Some(25),
            before: Some("arch-20".into()),
            after: Some("arch-10".into()),
            index: None,
        }),
        ..MamQuery::default()
    });
    let set = iq
        .get_child("query", ns::MAM)
        .unwrap()
        .get_child("set", ns::RSM)
        .expect("RSM <set>");

    let has_before = set.get_child("before", ns::RSM).is_some();
    let has_after = set.get_child("after", ns::RSM).is_some();
    assert!(
        !(has_before && has_after),
        "XEP-0059 §2.2/§2.3: RSM <set> MUST NOT contain both <before> and <after>"
    );
}

#[test]
fn xep0313_mam_form_type_present_iff_filter_fields_exist() {
    // No filter fields -> no <x xmlns='jabber:x:data'>
    let (unfiltered_iq, _, _) = build_mam_query_iq(&MamQuery {
        iq_id: Some("mam-nofilter".into()),
        query_id: Some("q-nofilter".into()),
        rsm: Some(RsmRequest {
            max: Some(20),
            before: Some(String::new()),
            ..RsmRequest::default()
        }),
        ..MamQuery::default()
    });
    let unfiltered_q = unfiltered_iq.get_child("query", ns::MAM).unwrap();
    assert!(
        unfiltered_q.get_child("x", ns::DATA_FORMS).is_none(),
        "unfiltered MAM query must omit data form"
    );

    // Filter field present -> hidden FORM_TYPE='urn:xmpp:mam:2' present
    let (filtered_iq, _, _) = build_mam_query_iq(&MamQuery {
        iq_id: Some("mam-filter".into()),
        query_id: Some("q-filter".into()),
        with: Some("bob@example.com".into()),
        ..MamQuery::default()
    });
    let filtered_q = filtered_iq.get_child("query", ns::MAM).unwrap();
    let form = DataForm::from_element(
        filtered_q
            .get_child("x", ns::DATA_FORMS)
            .expect("filtered MAM query must include data form"),
    )
    .unwrap();
    let ft = form
        .fields
        .iter()
        .find(|f| f.var == "FORM_TYPE")
        .expect("FORM_TYPE field");
    assert_eq!(ft.field_type.as_deref(), Some("hidden"));
    assert_eq!(ft.values, vec![ns::MAM.to_string()]);
    assert_eq!(form.get_value("with"), Some("bob@example.com"));
}

#[test]
fn xep0313_mam_prefs_and_result_error_handling() {
    // Prefs GET IQ
    let get_iq = build_mam_prefs_get_iq(Some("prefs-get-1"));
    assert_eq!(get_iq.attr("type"), Some("get"));
    assert_eq!(get_iq.attr("id"), Some("prefs-get-1"));
    assert!(get_iq.get_child("prefs", ns::MAM).is_some());

    // Prefs SET -> parse round-trip
    let prefs = MamPrefs {
        default_policy: "roster".into(),
        always: vec!["bob@example.com".into(), "carol@example.com".into()],
        never: vec!["ephemeral@example.com".into()],
    };
    let set_iq = build_mam_prefs_set_iq(&prefs, Some("prefs-set-1"));
    assert_eq!(set_iq.attr("type"), Some("set"));
    assert_eq!(set_iq.attr("id"), Some("prefs-set-1"));
    let parsed_prefs = parse_mam_prefs(&set_iq).unwrap();
    assert_eq!(parsed_prefs, prefs);

    // parse_mam_result ignores type="error"
    let error_msg = parse_xml(
        "<message xmlns='jabber:client' type='error' from='alice@example.com'>\
            <result xmlns='urn:xmpp:mam:2' queryid='q1' id='a1'>\
                <forwarded xmlns='urn:xmpp:forward:0'>\
                    <message xmlns='jabber:client' from='bob@example.com' type='chat'><body>err</body></message>\
                </forwarded>\
            </result>\
        </message>",
    )
    .unwrap();
    assert!(parse_mam_result(&error_msg).unwrap().is_none());

    // parse_mam_result errors on missing <forwarded>
    let missing_fwd = parse_xml(
        "<message xmlns='jabber:client' from='alice@example.com'>\
            <result xmlns='urn:xmpp:mam:2' queryid='q1' id='a1'/>\
        </message>",
    )
    .unwrap();
    assert!(parse_mam_result(&missing_fwd).is_err());

    // parse_mam_result errors on <forwarded> missing inner <message>
    let missing_inner = parse_xml(
        "<message xmlns='jabber:client' from='alice@example.com'>\
            <result xmlns='urn:xmpp:mam:2' queryid='q1' id='a1'>\
                <forwarded xmlns='urn:xmpp:forward:0'>\
                    <delay xmlns='urn:xmpp:delay' stamp='2026-06-01T12:00:00Z'/>\
                </forwarded>\
            </result>\
        </message>",
    )
    .unwrap();
    assert!(parse_mam_result(&missing_inner).is_err());
}

// ============================================================================
// 3. XEP-0045 MUC, XEP-0425 Moderation, XEP-0402 Bookmarks 2
// ============================================================================

#[test]
fn xep0045_mediated_invite_rejects_groupchat_and_full_jid_spoofing() {
    // Valid mediated invite from bare room JID
    let valid_mediated = parse_xml(
        "<message xmlns='jabber:client' from='room@conf.example.com' to='bob@example.com'>\
            <x xmlns='http://jabber.org/protocol/muc#user'>\
                <invite from='alice@example.com'>\
                    <reason>Join us!</reason>\
                </invite>\
                <password>secret</password>\
            </x>\
        </message>",
    )
    .unwrap();
    let inv = parse_muc_invitation(&valid_mediated).expect("valid bare mediated invite");
    assert_eq!(inv.room_jid, "room@conf.example.com");
    assert_eq!(inv.from, "alice@example.com");
    assert_eq!(inv.reason.as_deref(), Some("Join us!"));
    assert_eq!(inv.password.as_deref(), Some("secret"));

    // XEP-0045 §7.8.2 spoofing #1: type="groupchat" MUST be rejected
    let spoof_groupchat = parse_xml(
        "<message xmlns='jabber:client' type='groupchat' from='room@conf.example.com' to='bob@example.com'>\
            <x xmlns='http://jabber.org/protocol/muc#user'>\
                <invite from='alice@example.com'><reason>spoof</reason></invite>\
            </x>\
        </message>",
    )
    .unwrap();
    assert!(
        parse_muc_invitation(&spoof_groupchat).is_none(),
        "XEP-0045 §7.8.2: mediated invite with type='groupchat' MUST be rejected"
    );

    // XEP-0045 §7.8.2 spoofing #2: full-JID occupant from="room@conf.example.com/mallory" MUST be rejected
    let spoof_full_jid = parse_xml(
        "<message xmlns='jabber:client' from='room@conf.example.com/mallory' to='bob@example.com/phone'>\
            <x xmlns='http://jabber.org/protocol/muc#user'>\
                <invite from='admin@example.com'><reason>click here</reason></invite>\
            </x>\
        </message>",
    )
    .unwrap();
    assert!(
        parse_muc_invitation(&spoof_full_jid).is_none(),
        "XEP-0045 §7.8.2: mediated invite from full JID occupant MUST be rejected"
    );
}

#[test]
fn xep0425_moderation_signal_rejects_non_groupchat_and_full_jid_from() {
    // Valid XEP-0425 v1 moderation broadcast (groupchat + bare room JID)
    let valid_v1 = parse_xml(
        "<message xmlns='jabber:client' type='groupchat' from='room@conf.example.com' to='alice@example.com/c1'>\
            <retract xmlns='urn:xmpp:message-retract:1' id='stanza-42'>\
                <moderated xmlns='urn:xmpp:message-moderate:1' by='room@conf.example.com/Mod'/>\
                <reason>off-topic</reason>\
            </retract>\
        </message>",
    )
    .unwrap();
    let mod_info = parse_moderation_signal(&valid_v1).expect("valid v1 moderation");
    assert_eq!(mod_info.target_id.as_deref(), Some("stanza-42"));
    assert_eq!(mod_info.moderated_by.as_deref(), Some("Mod"));
    assert_eq!(mod_info.reason.as_deref(), Some("off-topic"));

    // Spoofed moderation with type="chat" MUST be rejected
    let spoof_chat = parse_xml(
        "<message xmlns='jabber:client' type='chat' from='room@conf.example.com' to='alice@example.com/c1'>\
            <retract xmlns='urn:xmpp:message-retract:1' id='stanza-42'>\
                <moderated xmlns='urn:xmpp:message-moderate:1' by='room@conf.example.com/Mod'/>\
            </retract>\
        </message>",
    )
    .unwrap();
    assert!(
        parse_moderation_signal(&spoof_chat).is_none(),
        "XEP-0425: moderation signal with non-groupchat type MUST be rejected"
    );

    // Spoofed moderation from full-JID occupant MUST be rejected (both v1 and v0)
    let spoof_full_v1 = parse_xml(
        "<message xmlns='jabber:client' type='groupchat' from='room@conf.example.com/mallory'>\
            <retract xmlns='urn:xmpp:message-retract:1' id='stanza-42'>\
                <moderated xmlns='urn:xmpp:message-moderate:1' by='room@conf.example.com/Mod'/>\
            </retract>\
        </message>",
    )
    .unwrap();
    assert!(
        parse_moderation_signal(&spoof_full_v1).is_none(),
        "XEP-0425: moderation signal from full-JID occupant MUST be rejected"
    );

    let spoof_full_v0 = parse_xml(
        "<message xmlns='jabber:client' type='groupchat' from='room@conf.example.com/mallory'>\
            <apply-to xmlns='urn:xmpp:fasten:0' id='stanza-42'>\
                <moderated xmlns='urn:xmpp:message-moderate:0' by='room@conf.example.com/Mod'>\
                    <retract xmlns='urn:xmpp:message-retract:0'/>\
                </moderated>\
            </apply-to>\
        </message>",
    )
    .unwrap();
    assert!(
        parse_moderation_signal(&spoof_full_v0).is_none(),
        "XEP-0425 v0: moderation signal from full-JID occupant MUST be rejected"
    );
}

#[test]
fn xep0045_xep0402_xep0425_muc_builders_and_bookmarks_wire_round_trips() {
    // 1. Join presence with maxstanzas, since, password
    let join = build_muc_join_presence(
        "room@conf.example.com",
        "Alice",
        &MucJoinOptions {
            password: Some("room-pass".into()),
            max_stanzas: Some(50),
            since: Some("2026-06-01T00:00:00Z".into()),
        },
    );
    assert_eq!(join.name(), "presence");
    assert_eq!(join.attr("to"), Some("room@conf.example.com/Alice"));
    let x_muc = join.get_child("x", ns::MUC).expect("<x xmlns='...#muc'>");
    assert_eq!(
        x_muc.get_child("password", ns::MUC).map(|e| e.text()),
        Some("room-pass".into())
    );
    let hist = x_muc.get_child("history", ns::MUC).expect("<history>");
    assert_eq!(hist.attr("maxstanzas"), Some("50"));
    assert_eq!(hist.attr("since"), Some("2026-06-01T00:00:00Z"));

    // 2. Leave presence
    let leave = build_muc_leave_presence("room@conf.example.com", "Alice", Some("bye"));
    assert_eq!(leave.attr("to"), Some("room@conf.example.com/Alice"));
    assert_eq!(leave.attr("type"), Some("unavailable"));
    assert_eq!(
        leave.get_child("status", ns::JABBER_CLIENT).map(|e| e.text()),
        Some("bye".into())
    );

    // 3. Subject message
    let subj = build_muc_subject_message("room@conf.example.com", "Welcome!");
    assert_eq!(subj.attr("to"), Some("room@conf.example.com"));
    assert_eq!(subj.attr("type"), Some("groupchat"));
    assert_eq!(
        subj.get_child("subject", ns::JABBER_CLIENT).map(|e| e.text()),
        Some("Welcome!".into())
    );

    // 4. Nick change presence
    let nick = build_muc_nick_change_presence("room@conf.example.com", "Alice2");
    assert_eq!(nick.name(), "presence");
    assert_eq!(nick.attr("to"), Some("room@conf.example.com/Alice2"));
    assert!(nick.get_child("x", ns::MUC).is_none());

    // 5. Mediated & direct invite messages
    let med = build_muc_mediated_invite_message(
        "room@conf.example.com",
        "bob@example.com",
        Some("come chat"),
        Some("pw123"),
    );
    assert_eq!(med.attr("to"), Some("room@conf.example.com"));
    let med_x = med.get_child("x", ns::MUC_USER).unwrap();
    let med_inv = med_x.get_child("invite", ns::MUC_USER).unwrap();
    assert_eq!(med_inv.attr("to"), Some("bob@example.com"));
    assert_eq!(
        med_inv.get_child("reason", ns::MUC_USER).map(|r| r.text()),
        Some("come chat".into())
    );
    assert_eq!(
        med_x.get_child("password", ns::MUC_USER).map(|p| p.text()),
        Some("pw123".into())
    );

    let dir = build_muc_direct_invite_message(
        "room@conf.example.com",
        "bob@example.com",
        Some("direct invite"),
        Some("pw123"),
    );
    assert_eq!(dir.attr("to"), Some("bob@example.com"));
    let dir_x = dir.get_child("x", ns::CONFERENCE).unwrap();
    assert_eq!(dir_x.attr("jid"), Some("room@conf.example.com"));
    assert_eq!(dir_x.attr("reason"), Some("direct invite"));
    assert_eq!(dir_x.attr("password"), Some("pw123"));
    let parsed_dir = parse_muc_invitation(&dir).expect("parse direct invite");
    assert_eq!(parsed_dir.room_jid, "room@conf.example.com");
    assert_eq!(parsed_dir.reason.as_deref(), Some("direct invite"));
    assert_eq!(parsed_dir.password.as_deref(), Some("pw123"));

    // 6. Config get/set IQs
    let cfg_get = build_muc_config_get_iq("room@conf.example.com", Some("mc-get"));
    assert_eq!(cfg_get.attr("type"), Some("get"));
    assert_eq!(cfg_get.attr("to"), Some("room@conf.example.com"));
    assert!(cfg_get.get_child("query", ns::MUC_OWNER).is_some());

    let form = DataForm::submit(vec![
        DataFormField::hidden("FORM_TYPE", ns::MUC_ROOMCONFIG),
        DataFormField::single("muc#roomconfig_roomname", "Baseball Talk"),
    ]);
    let cfg_set = build_muc_config_set_iq("room@conf.example.com", &form, Some("mc-set"));
    assert_eq!(cfg_set.attr("type"), Some("set"));
    let parsed_form = DataForm::from_element(
        cfg_set
            .get_child("query", ns::MUC_OWNER)
            .unwrap()
            .get_child("x", ns::DATA_FORMS)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(parsed_form.get_value("muc#roomconfig_roomname"), Some("Baseball Talk"));

    // 7. Affiliation get/set & role set IQs + parse_muc_admin_items
    let aff_get =
        build_muc_affiliation_get_iq("room@conf.example.com", MucAffiliation::Member, Some("ag-1"));
    assert_eq!(aff_get.attr("type"), Some("get"));
    let ag_items = parse_muc_admin_items(&aff_get).unwrap();
    assert_eq!(ag_items.len(), 1);
    assert_eq!(ag_items[0].affiliation, Some(MucAffiliation::Member));

    let aff_set = build_muc_affiliation_set_iq(
        "room@conf.example.com",
        "troll@example.com",
        MucAffiliation::Outcast,
        Some("spam"),
        Some("as-1"),
    );
    assert_eq!(aff_set.attr("type"), Some("set"));
    let as_items = parse_muc_admin_items(&aff_set).unwrap();
    assert_eq!(as_items[0].jid.as_deref(), Some("troll@example.com"));
    assert_eq!(as_items[0].affiliation, Some(MucAffiliation::Outcast));
    assert_eq!(as_items[0].reason.as_deref(), Some("spam"));

    let role_set = build_muc_role_set_iq(
        "room@conf.example.com",
        "Mallory",
        MucRole::None,
        Some("kicked"),
        Some("rs-1"),
    );
    let rs_items = parse_muc_admin_items(&role_set).unwrap();
    assert_eq!(rs_items[0].nick.as_deref(), Some("Mallory"));
    assert_eq!(rs_items[0].role, Some(MucRole::None));
    assert_eq!(rs_items[0].reason.as_deref(), Some("kicked"));

    // 8. Destroy IQ
    let destroy = build_muc_destroy_iq("room@conf.example.com", Some("closing"), Some("d-1"));
    assert_eq!(destroy.attr("type"), Some("set"));
    let destroy_el = destroy
        .get_child("query", ns::MUC_OWNER)
        .unwrap()
        .get_child("destroy", ns::MUC_OWNER)
        .unwrap();
    assert_eq!(
        destroy_el.get_child("reason", ns::MUC_OWNER).map(|r| r.text()),
        Some("closing".into())
    );

    // 9. XEP-0425 Moderate IQ
    let mod_iq = build_moderate_iq("room@conf.example.com", "sid-99", Some("abuse"), Some("m-1"));
    assert_eq!(mod_iq.attr("type"), Some("set"));
    assert_eq!(mod_iq.attr("to"), Some("room@conf.example.com"));
    let m_el = mod_iq.get_child("moderate", ns::MESSAGE_MODERATE).unwrap();
    assert_eq!(m_el.attr("id"), Some("sid-99"));
    assert!(m_el.get_child("retract", ns::MESSAGE_RETRACT).is_some());
    assert_eq!(
        m_el.get_child("reason", ns::MESSAGE_MODERATE).map(|r| r.text()),
        Some("abuse".into())
    );

    // 10. XEP-0402 Bookmarks 2 round-trip preserving foreign <extensions>
    let bm = Bookmark {
        jid: "room@conf.example.com".into(),
        name: Some("Yakyu Room".into()),
        nick: Some("Alice".into()),
        autojoin: true,
        password: Some("pw".into()),
        notify_level: Some("mentions".into()),
        foreign_extensions: vec!["<custom xmlns='urn:example:client:0' flag='1'/>".into()],
    };
    let conf = build_bookmark_conference(&bm);
    let item_xml = {
        let mut buf = Vec::new();
        conf.write_to(&mut buf).unwrap();
        format!(
            "<item xmlns='{}' id='room@conf.example.com'>{}</item>",
            ns::PUBSUB,
            String::from_utf8(buf).unwrap()
        )
    };
    let parsed_bm = parse_bookmark_item(&parse_xml(&item_xml).unwrap()).expect("bookmark");
    assert_eq!(parsed_bm.jid, bm.jid);
    assert_eq!(parsed_bm.name, bm.name);
    assert_eq!(parsed_bm.nick, bm.nick);
    assert_eq!(parsed_bm.autojoin, bm.autojoin);
    assert_eq!(parsed_bm.password, bm.password);
    assert_eq!(parsed_bm.notify_level, bm.notify_level);
    assert_eq!(parsed_bm.foreign_extensions.len(), 1);
    assert!(parsed_bm.foreign_extensions[0].contains("urn:example:client:0"));
}

// ============================================================================
// 4. XEP-0363 §4 HTTP File Upload
// ============================================================================

#[test]
fn xep0363_upload_slot_request_omits_empty_content_type_attribute() {
    let iq = build_upload_slot_request_iq(
        "upload.example.com",
        "archive.bin",
        1024,
        "",
        None,
        Some("slot-empty-ct"),
    );
    let req = iq
        .get_child("request", ns::HTTP_UPLOAD)
        .expect("<request xmlns='urn:xmpp:http:upload:0'>");
    assert_eq!(req.attr("filename"), Some("archive.bin"));
    assert_eq!(req.attr("size"), Some("1024"));
    assert_eq!(
        req.attr("content-type"),
        None,
        "XEP-0363 §4: empty content-type MUST be omitted, not serialized as content-type=''"
    );

    // Non-empty content-type is preserved
    let iq_typed = build_upload_slot_request_iq(
        "upload.example.com",
        "photo.png",
        2048,
        "image/png",
        Some(3600),
        Some("slot-typed"),
    );
    let req_typed = iq_typed.get_child("request", ns::HTTP_UPLOAD).unwrap();
    assert_eq!(req_typed.attr("content-type"), Some("image/png"));
}

// ============================================================================
// 5. XEP-0191 §3.3 Blocking
// ============================================================================

#[test]
fn xep0191_empty_block_iq_must_not_emit_bare_block_element_while_unblock_all_is_valid() {
    // XEP-0191 §3.4: empty <unblock xmlns='urn:xmpp:blocking'/> IS valid (unblock all)
    let unblock_all = build_unblock_iq(&[], Some("u-all"));
    let unblk = unblock_all
        .get_child("unblock", ns::BLOCKING)
        .expect("<unblock>");
    assert!(unblk.children().next().is_none());
    assert_eq!(
        parse_blocking_push(&unblock_all),
        Some(BlockingPush::UnblockAll)
    );

    // XEP-0191 §3.3: <block xmlns='urn:xmpp:blocking'/> with zero <item/> children is INVALID
    let empty_block_res = std::panic::catch_unwind(|| build_block_iq(&[], Some("b-empty")));
    if let Ok(iq) = empty_block_res {
        let has_empty_block = iq
            .get_child("block", ns::BLOCKING)
            .is_some_and(|b| b.children().next().is_none());
        assert!(
            !has_empty_block,
            "XEP-0191 §3.3: build_block_iq(&[]) MUST NOT emit a bare <block xmlns='urn:xmpp:blocking'/> with no <item/> children"
        );
    }

    // Valid non-empty blocklist / block / unblock round-trip
    let get_bl = build_blocklist_get_iq(Some("bl-1"));
    assert!(get_bl.get_child("blocklist", ns::BLOCKING).is_some());
    let bl_resp = parse_xml(
        "<iq xmlns='jabber:client' type='result' id='bl-1'>\
            <blocklist xmlns='urn:xmpp:blocking'>\
                <item jid='spam1@example.com'/>\
                <item jid='spam2@example.com'/>\
            </blocklist>\
        </iq>",
    )
    .unwrap();
    assert_eq!(
        parse_blocklist_iq(&bl_resp).unwrap(),
        vec!["spam1@example.com".to_string(), "spam2@example.com".to_string()]
    );
}

// ============================================================================
// 6. XEP-0424 v0 Retraction
// ============================================================================

#[test]
fn xep0424_v0_fasten_retraction_is_parsed_as_message_retract() {
    let v0_xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com/phone' to='alice@example.com' id='ret-v0'>\
        <apply-to xmlns='urn:xmpp:fasten:0' id='orig-1'>\
            <retract xmlns='urn:xmpp:message-retract:0'/>\
        </apply-to>\
        <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:message-retract:0'/>\
        <body>This person attempted to retract a previous message.</body>\
    </message>";
    let parsed = parse_message(&parse_xml(v0_xml).unwrap()).unwrap();
    assert_eq!(
        parsed.update,
        Some(MessageUpdate::Retract {
            target_id: "orig-1".into(),
        }),
        "XEP-0424 v0 <apply-to id='orig-1'><retract xmlns='urn:xmpp:message-retract:0'/></apply-to> MUST parse as MessageUpdate::Retract"
    );

    // XEP-0424 v1 direct <retract id='orig-2'/> still works
    let v1_xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com/phone' to='alice@example.com' id='ret-v1'>\
        <retract xmlns='urn:xmpp:message-retract:1' id='orig-2'/>\
    </message>";
    let parsed_v1 = parse_message(&parse_xml(v1_xml).unwrap()).unwrap();
    assert_eq!(
        parsed_v1.update,
        Some(MessageUpdate::Retract {
            target_id: "orig-2".into(),
        })
    );
}

// ============================================================================
// 7. XEP-0428 Code-Point Fallbacks, XEP-0297 Forwarded Copy, Fluux Polls
// ============================================================================

#[test]
fn xep0428_code_point_fallbacks_preserve_emoji_offsets_and_unknown_or_bad_ranges() {
    // Astral emoji `😀👍` are 2 Unicode code points (4 UTF-16 code units, 8 UTF-8 bytes).
    // "> 😀👍 hi\n" is 8 Unicode code points: '>', ' ', '😀', '👍', ' ', 'h', 'i', '\n'.
    let emoji_reply_xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com' id='fb-emoji'>\
        <body>&gt; 😀👍 hi\nActual reply text</body>\
        <reply xmlns='urn:xmpp:reply:0' to='alice@example.com' id='orig-1'/>\
        <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'>\
            <body start='0' end='8'/>\
        </fallback>\
    </message>";
    let parsed = parse_message(&parse_xml(emoji_reply_xml).unwrap()).unwrap();
    let body = parsed.body.as_deref().expect("raw body preserved");
    assert_eq!(parsed.fallbacks.len(), 1);
    assert_eq!(
        parsed.fallbacks[0],
        FallbackIndication {
            for_ns: ns::REPLY.into(),
            body_start: Some(0),
            body_end: Some(8),
        }
    );
    let chars: Vec<char> = body.chars().collect();
    let prefix: String = chars[0..8].iter().collect();
    let remainder: String = chars[8..].iter().collect();
    assert_eq!(prefix, "> 😀👍 hi\n");
    assert_eq!(remainder, "Actual reply text");

    // Unknown fallback namespace MUST NOT strip body
    let unknown_fb_xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com' id='fb-unk'>\
        <body>Keep this message body intact</body>\
        <fallback xmlns='urn:xmpp:fallback:0' for='urn:example:unknown-feature:0'/>\
    </message>";
    let parsed_unk = parse_message(&parse_xml(unknown_fb_xml).unwrap()).unwrap();
    assert_eq!(
        parsed_unk.body.as_deref(),
        Some("Keep this message body intact")
    );
    assert_eq!(parsed_unk.fallbacks.len(), 1);
    assert_eq!(parsed_unk.fallbacks[0].for_ns, "urn:example:unknown-feature:0");

    // Poll fallback in 1:1 chat vs groupchat preserves message type and raw body cleanly
    let poll_chat_xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com' id='fb-poll-chat'>\
        <body>Poll fallback text in DM</body>\
        <fallback xmlns='urn:xmpp:fallback:0' for='urn:fluux:poll:0'/>\
    </message>";
    let parsed_poll_chat = parse_message(&parse_xml(poll_chat_xml).unwrap()).unwrap();
    assert_eq!(parsed_poll_chat.msg_type, MessageType::Chat);
    assert_eq!(
        parsed_poll_chat.body.as_deref(),
        Some("Poll fallback text in DM")
    );

    // Out-of-bounds, inverted, and negative fallback ranges leave body intact without panic
    let bad_ranges_xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com' id='fb-bad'>\
        <body>Short</body>\
        <fallback xmlns='urn:xmpp:fallback:0' for='urn:xmpp:reply:0'>\
            <body start='0' end='9999'/>\
            <body start='10' end='2'/>\
            <body start='-1' end='3'/>\
        </fallback>\
    </message>";
    let parsed_bad = parse_message(&parse_xml(bad_ranges_xml).unwrap()).unwrap();
    assert_eq!(parsed_bad.body.as_deref(), Some("Short"));
    assert_eq!(parsed_bad.fallbacks.len(), 3);
    assert_eq!(parsed_bad.fallbacks[2].body_start, None);
}

#[test]
fn xep0297_forwarded_copy_strips_bidi_and_control_chars_and_ignores_nested_forward() {
    // Include bidi override U+202E, bidi isolate U+2066/U+2069, and BEL/DEL control chars,
    // plus a nested <forwarded> inside the inner <message>.
    let xml = "<message xmlns='jabber:client' type='chat' from='bob@example.com' to='alice@example.com' id='fwd-1'>\
        <body>Look at this</body>\
        <forwarded xmlns='urn:xmpp:forward:0'>\
            <delay xmlns='urn:xmpp:delay' stamp='2026-06-01T10:00:00Z'/>\
            <message xmlns='jabber:client' type='groupchat' from='room@conf.example.com/Al\u{202E}ice\u{2066}' id='orig-fwd'>\
                <body>Hello \u{202E}spoof\u{2069}\x7F world</body>\
                <forwarded xmlns='urn:xmpp:forward:0'>\
                    <message xmlns='jabber:client' from='nested@example.com' id='nested-id'>\
                        <body>Nested forward must be ignored</body>\
                    </message>\
                </forwarded>\
            </message>\
        </forwarded>\
    </message>";

    let parsed = parse_message(&parse_xml(xml).unwrap()).unwrap();
    let fwd = parsed.forwarded_copy.expect("forwarded_copy");
    assert_eq!(fwd.id.as_deref(), Some("orig-fwd"));
    assert_eq!(fwd.delay_stamp.as_deref(), Some("2026-06-01T10:00:00Z"));

    let fwd_body = fwd.body.as_deref().expect("forwarded body");
    assert!(
        !fwd_body.contains("Nested forward must be ignored"),
        "nested <forwarded> inside inner <message> must be ignored"
    );
    assert!(
        !fwd_body.contains('\u{202E}')
            && !fwd_body.contains('\u{2069}')
            && !fwd_body.contains('\x7F'),
        "forwarded copy body must strip bidi overrides/isolates and control chars, got {fwd_body:?}"
    );
    let fwd_from = fwd.from.as_deref().expect("forwarded from");
    assert!(
        !fwd_from.contains('\u{202E}') && !fwd_from.contains('\u{2066}'),
        "forwarded copy from must strip bidi overrides/isolates, got {fwd_from:?}"
    );
}

#[test]
fn fluux_poll_rejects_fewer_than_two_valid_options_and_ignores_invalid_tally_counts() {
    // Poll with 2 <option> elements, but one has an empty label -> < 2 valid options -> must NOT parse as a valid poll
    let bad_poll_xml = "<message xmlns='jabber:client' type='groupchat' from='room@conf.example.com/Alice' id='p-bad'>\
        <poll xmlns='urn:fluux:poll:0'>\
            <title>Lunch?</title>\
            <option emoji='1️⃣'>Pizza</option>\
            <option emoji='2️⃣'>   </option>\
        </poll>\
    </message>";
    let parsed_bad = parse_message(&parse_xml(bad_poll_xml).unwrap()).unwrap();
    assert!(
        parsed_bad.poll.is_none(),
        "poll with fewer than 2 non-empty options after trimming must be rejected, got {:?}",
        parsed_bad.poll
    );

    // Poll-closed with negative and non-numeric tally counts -> invalid tallies dropped, valid kept
    let closed_xml = "<message xmlns='jabber:client' type='groupchat' from='room@conf.example.com/Alice' id='pc-1'>\
        <poll-closed xmlns='urn:fluux:poll:0' message-id='p-orig'>\
            <title>Lunch?</title>\
            <tally emoji='1️⃣' label='Pizza' count='3' voters='Alice,Bob,Carol'/>\
            <tally emoji='2️⃣' label='Sushi' count='-5' voters='Mallory'/>\
            <tally emoji='3️⃣' label='Tacos' count='not-a-number' voters='Eve'/>\
        </poll-closed>\
    </message>";
    let parsed_closed = parse_message(&parse_xml(closed_xml).unwrap()).unwrap();
    let closed = parsed_closed.poll_closed.expect("poll_closed");
    assert_eq!(closed.message_id, "p-orig");
    assert_eq!(closed.tallies.len(), 1);
    assert_eq!(closed.tallies[0].label, "Pizza");
    assert_eq!(closed.tallies[0].count, 3);
    assert_eq!(closed.tallies[0].voters, vec!["Alice", "Bob", "Carol"]);
}

// ============================================================================
// 8. XEP-0352 CSI, XEP-0388 SASL2 + XEP-0484 FAST, RFC 6120 §8.2.3,
//    SASL UTF-8 / Escaping, IQ Correlation, Utility XEPs, XML Entity Decoding
// ============================================================================

#[tokio::test]
async fn xep0352_csi_must_not_send_inactive_when_server_does_not_advertise_csi() {
    let (transport, mut server) = MockXmppServer::pair();
    let cfg = XmppClientConfig::new("alice@example.com", "pw-secret");
    let mut client = XmppClient::new(cfg, Box::new(transport));

    let server_task = tokio::spawn(async move {
        // accept_scram_session advertises <bind/> and <sm/> ONLY (no <csi xmlns='urn:xmpp:csi:0'/>).
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw-secret",
                ScramMechanism::ScramSha256,
                "alice@example.com/c1",
                "sm-csi-1",
            )
            .await
            .unwrap();

        let mut csi_elements_seen = Vec::new();
        loop {
            let el = server.expect_client_element().await.unwrap();
            if el.ns() == ns::CSI {
                csi_elements_seen.push(el.name().to_owned());
                continue;
            }
            if el.name() == "iq" && el.attr("id") == Some("csi-probe") {
                server
                    .send_raw(
                        "<iq xmlns='jabber:client' type='result' from='example.com' id='csi-probe'/>",
                    )
                    .unwrap();
                break;
            }
        }
        csi_elements_seen
    });

    client.connect().await.unwrap();
    client.set_csi(false).await.unwrap();
    client
        .send_iq(build_ping_iq(Some("example.com"), Some("csi-probe")))
        .await
        .unwrap();

    let csi_seen = server_task.await.unwrap();
    assert!(
        csi_seen.is_empty(),
        "XEP-0352 §4.1: client MUST NOT send CSI nonzas when server did not advertise <csi xmlns='urn:xmpp:csi:0'/>; sent: {csi_seen:?}"
    );
}

#[tokio::test]
async fn xep0388_sasl2_with_fast_must_be_used_even_without_bind2() {
    let (transport, mut server) = MockXmppServer::pair();
    let mut cfg = XmppClientConfig::new("alice@example.com", "fallback-pw");
    cfg.user_agent_id = Some("00000000-0000-4000-8000-000000000001".into());
    cfg.fast_token = Some(FastToken {
        token: "fast-token-v1".into(),
        expiry: None,
    });
    cfg.handshake_timeout_ms = 2_000;
    let mut client = XmppClient::new(cfg, Box::new(transport));

    let server_task = tokio::spawn(async move {
        // 1. Initial stream open + features advertising SASL2 with FAST inline ONLY (NO Bind 2!)
        let _open = server.next_client_frame().await.unwrap();
        server
            .send_raw("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-fast' version='1.0'>")
            .unwrap();
        server
            .send_raw(
                "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                    <mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>\
                        <mechanism>SCRAM-SHA-256</mechanism>\
                    </mechanisms>\
                    <authentication xmlns='urn:xmpp:sasl:2'>\
                        <mechanism>SCRAM-SHA-256</mechanism>\
                        <inline>\
                            <fast xmlns='urn:xmpp:fast:0'>\
                                <mechanism>HT-SHA-256-NONE</mechanism>\
                            </fast>\
                        </inline>\
                    </authentication>\
                </stream:features>",
            )
            .unwrap();

        let auth = server.expect_client_element().await.unwrap();
        if !auth.is("authenticate", ns::SASL2) {
            server.close();
            return Err(format!(
                "expected XEP-0388 <authenticate xmlns='urn:xmpp:sasl:2'> with FAST, got <{} xmlns='{}'>",
                auth.name(),
                auth.ns()
            ));
        }
        if auth.attr("mechanism") != Some(FAST_MECHANISM_SHA256_NONE) {
            server.close();
            return Err(format!(
                "expected FAST mechanism {FAST_MECHANISM_SHA256_NONE}, got {:?}",
                auth.attr("mechanism")
            ));
        }
        let init_b64 = auth
            .get_child("initial-response", ns::SASL2)
            .map(|e| e.text())
            .unwrap_or_default();
        let expected_init = build_fast_response("alice", "fast-token-v1");
        if B64.decode(init_b64.trim()).ok().as_deref() != Some(expected_init.as_slice()) {
            server.close();
            return Err("FAST initial-response mismatch".into());
        }

        // Send SASL2 <success> with valid server proof and rotated FAST token
        let proof_b64 = B64.encode(compute_fast_server_proof("fast-token-v1"));
        server
            .send_raw(&format!(
                "<success xmlns='urn:xmpp:sasl:2'>\
                    <authorization-identifier>alice@example.com</authorization-identifier>\
                    <additional-data>{proof_b64}</additional-data>\
                    <token xmlns='urn:xmpp:fast:0' token='fast-token-v2'/>\
                </success>"
            ))
            .unwrap();

        // Post-SASL2 <stream:features> without stream restart (Bind 2 was not offered, so legacy bind follows)
        server
            .send_raw(
                "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                    <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>\
                    <sm xmlns='urn:xmpp:sm:3'/>\
                </stream:features>",
            )
            .unwrap();

        let bind_iq = server.expect_client_element().await.unwrap();
        let bind_id = bind_iq.attr("id").unwrap().to_owned();
        server
            .send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{bind_id}'>\
                    <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'>\
                        <jid>alice@example.com/fast1</jid>\
                    </bind>\
                </iq>"
            ))
            .unwrap();

        let enable = server.expect_client_element().await.unwrap();
        assert!(enable.is("enable", ns::SM));
        server
            .send_raw("<enabled xmlns='urn:xmpp:sm:3' id='sm-fast-1' resume='true'/>")
            .unwrap();
        Ok(())
    });

    let connect_res = client.connect().await;
    let server_res = server_task.await.unwrap();
    assert!(
        server_res.is_ok(),
        "SASL2 + FAST without Bind 2 failed: {}",
        server_res.unwrap_err()
    );
    match connect_res.unwrap() {
        XmppEvent::Connected {
            bound_jid,
            fast_token,
            ..
        } => {
            assert_eq!(bound_jid, "alice@example.com/fast1");
            assert_eq!(
                fast_token.as_ref().map(|t| t.token.as_str()),
                Some("fast-token-v2")
            );
        }
        other => panic!("expected Connected, got {other:?}"),
    }
}

#[tokio::test]
async fn rfc6120_roster_push_and_blocking_push_acks_must_echo_from_as_to() {
    let (transport, mut server) = MockXmppServer::pair();
    let cfg = XmppClientConfig::new("alice@example.com", "pw-secret");
    let mut client = XmppClient::new(cfg, Box::new(transport));

    let server_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw-secret",
                ScramMechanism::ScramSha256,
                "alice@example.com/c1",
                "sm-push-1",
            )
            .await
            .unwrap();

        // 1. Valid RFC 6121 §2.1.6 Roster Push with explicit from='alice@example.com'
        server
            .send_raw(
                "<iq xmlns='jabber:client' type='set' id='rp-1' from='alice@example.com' to='alice@example.com/c1'>\
                    <query xmlns='jabber:iq:roster'>\
                        <item jid='bob@example.com' name='Bob' subscription='both'/>\
                    </query>\
                </iq>",
            )
            .unwrap();
        let roster_ack = server.expect_client_element().await.unwrap();

        // 2. Valid XEP-0191 Blocking Push with explicit from='example.com'
        server
            .send_raw(
                "<iq xmlns='jabber:client' type='set' id='bp-1' from='example.com' to='alice@example.com/c1'>\
                    <block xmlns='urn:xmpp:blocking'>\
                        <item jid='spam@example.com'/>\
                    </block>\
                </iq>",
            )
            .unwrap();
        let block_ack = server.expect_client_element().await.unwrap();

        (roster_ack, block_ack)
    });

    client.connect().await.unwrap();

    match client.next_event().await.unwrap().unwrap() {
        XmppEvent::RosterPush { id, items } => {
            assert_eq!(id, "rp-1");
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].jid, "bob@example.com");
        }
        other => panic!("expected RosterPush, got {other:?}"),
    }

    match client.next_event().await.unwrap().unwrap() {
        XmppEvent::BlockingPush { id, push } => {
            assert_eq!(id, "bp-1");
            assert_eq!(push, BlockingPush::Block(vec!["spam@example.com".into()]));
        }
        other => panic!("expected BlockingPush, got {other:?}"),
    }

    let (roster_ack, block_ack) = server_task.await.unwrap();
    assert_eq!(roster_ack.attr("type"), Some("result"));
    assert_eq!(roster_ack.attr("id"), Some("rp-1"));
    assert_eq!(
        roster_ack.attr("to"),
        Some("alice@example.com"),
        "RFC 6120 §8.2.3: Roster Push <iq type='result'> ACK MUST swap incoming 'from' into 'to'"
    );

    assert_eq!(block_ack.attr("type"), Some("result"));
    assert_eq!(block_ack.attr("id"), Some("bp-1"));
    assert_eq!(
        block_ack.attr("to"),
        Some("example.com"),
        "RFC 6120 §8.2.3: Blocking Push <iq type='result'> ACK MUST include to='example.com'"
    );
}

#[tokio::test]
async fn sasl2_scram_rejects_missing_or_forged_additional_data() {
    for (case_name, send_forged_data) in [("missing", false), ("forged", true)] {
        let (transport, mut server) = MockXmppServer::pair();
        let mut cfg = XmppClientConfig::new("alice@example.com", "pw-secret");
        cfg.user_agent_id = Some("00000000-0000-4000-8000-000000000002".into());
        cfg.handshake_timeout_ms = 2_000;
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            let _open = server.next_client_frame().await.unwrap();
            server
                .send_raw("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-s2' version='1.0'>")
                .unwrap();
            server
                .send_raw(
                    "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                        <authentication xmlns='urn:xmpp:sasl:2'>\
                            <mechanism>SCRAM-SHA-256</mechanism>\
                            <inline><bind xmlns='urn:xmpp:bind:0'/></inline>\
                        </authentication>\
                    </stream:features>",
                )
                .unwrap();

            let auth = server.expect_client_element().await.unwrap();
            assert!(auth.is("authenticate", ns::SASL2));
            let c1_b64 = auth.get_child("initial-response", ns::SASL2).unwrap().text();
            let c1 = String::from_utf8(B64.decode(c1_b64.trim()).unwrap()).unwrap();

            let mut verifier = ScramServerVerifier::new(
                ScramMechanism::ScramSha256,
                "alice",
                "pw-secret",
                b"0123456789abcdef".to_vec(),
                1024,
                "srvnonce",
            );
            let s1 = verifier.handle_client_first(&c1).unwrap();
            server
                .send_raw(&format!(
                    "<challenge xmlns='urn:xmpp:sasl:2'>{}</challenge>",
                    B64.encode(s1.as_bytes())
                ))
                .unwrap();

            let resp = server.expect_client_element().await.unwrap();
            assert!(resp.is("response", ns::SASL2));
            let c2 = String::from_utf8(B64.decode(resp.text().trim()).unwrap()).unwrap();
            let _valid_s2 = verifier.handle_client_final(&c2).unwrap();

            if send_forged_data {
                let forged = B64.encode(b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
                server
                    .send_raw(&format!(
                        "<success xmlns='urn:xmpp:sasl:2'>\
                            <authorization-identifier>alice@example.com/b2</authorization-identifier>\
                            <additional-data>{forged}</additional-data>\
                            <bound xmlns='urn:xmpp:bind:0'/>\
                        </success>"
                    ))
                    .unwrap();
            } else {
                server
                    .send_raw(
                        "<success xmlns='urn:xmpp:sasl:2'>\
                            <authorization-identifier>alice@example.com/b2</authorization-identifier>\
                            <bound xmlns='urn:xmpp:bind:0'/>\
                        </success>",
                    )
                    .unwrap();
            }
        });

        let err = client
            .connect()
            .await
            .expect_err(&format!("SASL2 SCRAM with {case_name} <additional-data> must fail closed"));
        assert!(
            matches!(err, XmppError::Auth(_)),
            "expected Auth error for {case_name} additional-data, got {err:?}"
        );
        server_task.await.unwrap();
    }
}

#[tokio::test]
async fn sasl2_fast_failure_with_password_configured_falls_back_cleanly_to_scram() {
    let (transport, mut server) = MockXmppServer::pair();
    let mut cfg = XmppClientConfig::new("alice@example.com", "pw-secret");
    cfg.user_agent_id = Some("00000000-0000-4000-8000-000000000003".into());
    cfg.fast_token = Some(FastToken {
        token: "expired-fast-token".into(),
        expiry: None,
    });
    cfg.handshake_timeout_ms = 2_000;
    let mut client = XmppClient::new(cfg, Box::new(transport));

    let server_task = tokio::spawn(async move {
        let _open = server.next_client_frame().await.unwrap();
        server
            .send_raw("<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-fb' version='1.0'>")
            .unwrap();
        server
            .send_raw(
                "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                    <authentication xmlns='urn:xmpp:sasl:2'>\
                        <mechanism>SCRAM-SHA-256</mechanism>\
                        <inline>\
                            <bind xmlns='urn:xmpp:bind:0'/>\
                            <fast xmlns='urn:xmpp:fast:0'>\
                                <mechanism>HT-SHA-256-NONE</mechanism>\
                            </fast>\
                        </inline>\
                    </authentication>\
                </stream:features>",
            )
            .unwrap();

        // 1. Client tries FAST first -> server rejects with <not-authorized/>
        let fast_auth = server.expect_client_element().await.unwrap();
        assert!(fast_auth.is("authenticate", ns::SASL2));
        assert_eq!(fast_auth.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));
        server
            .send_raw(
                "<failure xmlns='urn:xmpp:sasl:2'>\
                    <not-authorized xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>\
                </failure>",
            )
            .unwrap();

        // 2. Client falls back to password SCRAM-SHA-256 over SASL2 and requests a fresh FAST token
        let scram_auth = server.expect_client_element().await.unwrap();
        assert!(scram_auth.is("authenticate", ns::SASL2));
        assert_eq!(scram_auth.attr("mechanism"), Some("SCRAM-SHA-256"));
        assert!(scram_auth.get_child("request-token", ns::FAST).is_some());

        let c1_b64 = scram_auth
            .get_child("initial-response", ns::SASL2)
            .unwrap()
            .text();
        let c1 = String::from_utf8(B64.decode(c1_b64.trim()).unwrap()).unwrap();
        let mut verifier = ScramServerVerifier::new(
            ScramMechanism::ScramSha256,
            "alice",
            "pw-secret",
            b"fedcba9876543210".to_vec(),
            1024,
            "srvfb",
        );
        let s1 = verifier.handle_client_first(&c1).unwrap();
        server
            .send_raw(&format!(
                "<challenge xmlns='urn:xmpp:sasl:2'>{}</challenge>",
                B64.encode(s1.as_bytes())
            ))
            .unwrap();

        let resp = server.expect_client_element().await.unwrap();
        let c2 = String::from_utf8(B64.decode(resp.text().trim()).unwrap()).unwrap();
        let s2 = verifier.handle_client_final(&c2).unwrap();
        server
            .send_raw(&format!(
                "<success xmlns='urn:xmpp:sasl:2'>\
                    <authorization-identifier>alice@example.com/fb1</authorization-identifier>\
                    <additional-data>{}</additional-data>\
                    <bound xmlns='urn:xmpp:bind:0'/>\
                    <token xmlns='urn:xmpp:fast:0' token='fresh-fast-token'/>\
                </success>",
                B64.encode(s2.as_bytes())
            ))
            .unwrap();
    });

    match client.connect().await.unwrap() {
        XmppEvent::Connected {
            bound_jid,
            fast_token,
            ..
        } => {
            assert_eq!(bound_jid, "alice@example.com/fb1");
            assert_eq!(
                fast_token.as_ref().map(|t| t.token.as_str()),
                Some("fresh-fast-token")
            );
        }
        other => panic!("expected Connected after FAST fallback, got {other:?}"),
    }
    server_task.await.unwrap();
}

#[test]
fn sasl_plain_and_scram_utf8_passwords_and_username_escaping() {
    let utf8_passwords = ["café-naïve", "野球チャット", "⚾🔥🔑-pass"];
    let escaped_user = "a,b=c";

    for pw in utf8_passwords {
        // RFC 4616 PLAIN UTF-8 encoding: \0user\0password
        let plain = build_plain_response(escaped_user, pw);
        let expected_plain = format!("\0{escaped_user}\0{pw}");
        assert_eq!(plain, expected_plain.as_bytes());

        // RFC 5802 / 7677 SCRAM SHA-512, SHA-256, SHA-1 with UTF-8 password and ','/'=' username escaping
        for mech in [
            ScramMechanism::ScramSha512,
            ScramMechanism::ScramSha256,
            ScramMechanism::ScramSha1,
        ] {
            let mut client = ScramClient::with_nonce(mech, escaped_user, pw, "client-nonce-123");
            let c1 = client.client_first_message();
            assert_eq!(
                c1, "n,,n=a=2Cb=3Dc,r=client-nonce-123",
                "RFC 5802 §5.1: ',' must escape to '=2C' and '=' must escape to '=3D'"
            );

            let mut server = ScramServerVerifier::new(
                mech,
                escaped_user,
                pw,
                b"utf8-salt-16byte".to_vec(),
                1024,
                "srv-nonce",
            );
            let s1 = server.handle_client_first(&c1).unwrap();
            let c2 = client.process_server_first(&s1).unwrap();
            let s2 = server.handle_client_final(&c2).unwrap();
            client.verify_server_final(&s2).unwrap();
        }
    }
}

#[tokio::test]
async fn incoming_iq_get_with_same_id_as_pending_outgoing_iq_does_not_resolve_it() {
    let (transport, mut server) = MockXmppServer::pair();
    let cfg = XmppClientConfig::new("alice@example.com", "pw-secret");
    let mut client = XmppClient::new(cfg, Box::new(transport));

    let server_task = tokio::spawn(async move {
        server
            .accept_scram_session(
                "example.com",
                "alice",
                "pw-secret",
                ScramMechanism::ScramSha256,
                "alice@example.com/c1",
                "sm-iq-1",
            )
            .await
            .unwrap();

        let out_iq = server.expect_client_element().await.unwrap();
        assert_eq!(out_iq.attr("id"), Some("shared-42"));

        // Inject an incoming IQ type="get" with the EXACT SAME id="shared-42"
        server
            .send_raw(
                "<iq xmlns='jabber:client' type='get' id='shared-42' from='bob@example.com/phone' to='alice@example.com/c1'>\
                    <query xmlns='http://jabber.org/protocol/disco#info'/>\
                </iq>",
            )
            .unwrap();

        // Now send the real result for our outgoing ping IQ
        server
            .send_raw(
                "<iq xmlns='jabber:client' type='result' id='shared-42' from='example.com' to='alice@example.com/c1'/>",
            )
            .unwrap();
    });

    client.connect().await.unwrap();
    let reply = client
        .send_iq(build_ping_iq(Some("example.com"), Some("shared-42")))
        .await
        .unwrap();
    assert_eq!(reply.attr("type"), Some("result"));
    assert_eq!(reply.attr("from"), Some("example.com"));
    assert_eq!(reply.attr("id"), Some("shared-42"));

    // The colliding incoming IQ type="get" must have been buffered, NOT lost or mis-correlated
    match client.next_event().await.unwrap().unwrap() {
        XmppEvent::Iq {
            id,
            iq_type,
            from,
            raw,
        } => {
            assert_eq!(id, "shared-42");
            assert_eq!(iq_type, IqType::Get);
            assert_eq!(from.as_deref(), Some("bob@example.com/phone"));
            assert!(raw.get_child("query", ns::DISCO_INFO).is_some());
        }
        other => panic!("expected buffered incoming Iq Get, got {other:?}"),
    }

    server_task.await.unwrap();
}

#[test]
fn xep0012_xep0202_xep0077_xep0199_utility_iq_wire_round_trips() {
    // XEP-0012 Last Activity
    let la_get = build_last_activity_iq("bob@example.com", Some("la-1"));
    assert_eq!(la_get.attr("type"), Some("get"));
    assert_eq!(la_get.attr("to"), Some("bob@example.com"));
    assert!(la_get.get_child("query", ns::LAST).is_some());

    let la_res = parse_xml(
        "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='la-1'>\
            <query xmlns='jabber:iq:last' seconds='903'>At the ballpark</query>\
        </iq>",
    )
    .unwrap();
    let la = parse_last_activity(&la_res).unwrap();
    assert_eq!(la.seconds, 903);
    assert_eq!(la.status.as_deref(), Some("At the ballpark"));

    let la_no_status = parse_xml(
        "<iq xmlns='jabber:client' type='result' from='bob@example.com' id='la-2'>\
            <query xmlns='jabber:iq:last' seconds='0'/>\
        </iq>",
    )
    .unwrap();
    let la2 = parse_last_activity(&la_no_status).unwrap();
    assert_eq!(la2.seconds, 0);
    assert_eq!(la2.status, None);

    // XEP-0202 Entity Time
    let et_get = build_entity_time_get_iq("bob@example.com/phone", Some("et-1"));
    assert_eq!(et_get.attr("type"), Some("get"));
    assert_eq!(et_get.attr("to"), Some("bob@example.com/phone"));
    assert!(et_get.get_child("time", ns::TIME).is_some());

    let expected_time = EntityTime {
        tzo: "+09:00".into(),
        utc: "2026-06-15T12:34:56Z".into(),
    };
    let et_res = build_entity_time_result_iq("alice@example.com/c1", "et-1", &expected_time);
    assert_eq!(et_res.attr("type"), Some("result"));
    assert_eq!(et_res.attr("to"), Some("alice@example.com/c1"));
    assert_eq!(parse_entity_time(&et_res).unwrap(), expected_time);

    // XEP-0077 Change Password
    let pw_iq = build_change_password_iq("alice", "new-pass-⚾", "example.com", Some("pw-1"));
    assert_eq!(pw_iq.attr("type"), Some("set"));
    assert_eq!(pw_iq.attr("to"), Some("example.com"));
    assert_eq!(pw_iq.attr("id"), Some("pw-1"));
    let reg = pw_iq.get_child("query", ns::REGISTER).expect("<query>");
    assert_eq!(
        reg.get_child("username", ns::REGISTER).map(|e| e.text()),
        Some("alice".into())
    );
    assert_eq!(
        reg.get_child("password", ns::REGISTER).map(|e| e.text()),
        Some("new-pass-⚾".into())
    );

    // XEP-0199 Ping / Pong
    let ping = build_ping_iq(Some("example.com"), Some("p-1"));
    assert!(is_ping_iq(&ping));
    let pong = build_ping_pong_iq(Some("example.com"), "p-1");
    assert!(!is_ping_iq(&pong));
    assert_eq!(pong.attr("type"), Some("result"));
    assert_eq!(pong.attr("to"), Some("example.com"));
    assert_eq!(pong.attr("id"), Some("p-1"));
}

#[test]
fn xml_stream_framer_decodes_entities_once_without_double_decoding() {
    let mut framer = XmlStreamFramer::new();
    let frames = framer
        .parse_frame_str(
            "<message xmlns='jabber:client' type='chat' id='ent-1'>\
                <body>&amp;apos; &amp;lt;tag&amp;gt; &amp;quot; &amp;amp; &apos;</body>\
            </message>",
        )
        .unwrap();
    assert_eq!(frames.len(), 1);
    match &frames[0] {
        TransportFrame::Element(el) => {
            let body = el.get_child("body", ns::JABBER_CLIENT).unwrap().text();
            assert_eq!(
                body, "&apos; &lt;tag&gt; &quot; &amp; '",
                "&amp;apos; must decode to literal \"&apos;\", never double-decoded to \"'\""
            );
        }
        other => panic!("expected Element frame, got {other:?}"),
    }

    // Forbidden <!DOCTYPE / <!ENTITY must be rejected by XmlStreamFramer
    let mut bad_framer = XmlStreamFramer::new();
    assert!(bad_framer
        .parse_frame_str("<!DOCTYPE stream [<!ENTITY xxe 'boom'>]><message/>")
        .is_err());
}

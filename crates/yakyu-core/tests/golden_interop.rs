// @scope.file yakyu_core.golden_interop
// @hash sha256:pending
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_core.lib sha256:8813c01cfb70b442
// @ref default yakyu_core.e2ee sha256:069264ca645d73c0
// @ref default yakyu_openpgp.lib sha256:54533b018295dbdf
// @ref default yakyu_openpgp.trust sha256:9c7a1c8fc54084f7
// @ref default yakyu_openpgp.signcrypt sha256:65ddcbc0f0300e0d
// @ref default yakyu_openpgp.media sha256:0e11afc72c4ce978
// @ref default yakyu_openpgp.backup sha256:0e5e1ed7559bdd15
// @ref default yakyu_openpgp.crypto sha256:ba322da3bc2769c8
// Cross-engine golden vector parity test suite verifying exact wire, XML, and JSON compatibility between `yakyu-core`/`yakyu-openpgp` and existing `@fluux/openpgp-plugin`, `sequoia-wasm`, WebCrypto AES-256-GCM, OpenPGP.js, and OpenKeychain formats.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Duration, Utc};
use minidom::Element;
use sequoia_openpgp::{
    cert::Cert,
    parse::Parse,
    policy::StandardPolicy,
    serialize::stream::{Encryptor, LiteralWriter, Message, Recipient, Signer},
};
use serde_json::{json, Value};

use yakyu_core::e2ee::{build_verifications_data_element, parse_verifications_data_element};
use yakyu_core::{OpenPgpProvider, TrustAction};
use yakyu_openpgp::{
    build_trust_state_seal_payload, canonical_json, decode_legacy_verifications_payload,
    decode_verification_sets_payload, decrypt_all_tsks_with_legacy_fallback,
    decrypt_all_tsks_with_passphrase, decrypt_and_verify, decrypt_media_bytes,
    empty_trust_records, encode_verification_sets_payload, encrypt_and_sign, encrypt_media_bytes,
    encrypt_tsks_with_passphrase, fingerprints_equal, format_aesgcm_url, generate_key,
    is_aesgcm_uri, legacy_normalize_passphrase, now_system_time, parse_aesgcm_url,
    parse_payload_envelope, parse_tsks_from_input, seal_trust_state_armored,
    serialize_payload_envelope, unwrap_signcrypt, validate_cert, validate_signcrypt_envelope,
    verify_trust_state_seal_armored, verify_trust_state_seal_payload, wrap_for_signcrypt,
    KeyDecision, KeyProfile, KeyTrustRecord, MediaCryptoError, SignatureStatus, SigncryptEnvelope,
    SigncryptError, SigncryptValidationContext, TrustStateStatus, AESGCM_IV_BYTES,
    AESGCM_LEGACY_IV_BYTES, AESGCM_TAG_BYTES, LEGACY_VERIFICATIONS_NODE, OUTER_SIGNATURE_NOTE,
    PAYLOAD_NAMESPACE, VERIFICATION_SETS_NODE,
};
use yakyu_store::{AccountStore, InMemoryAccountStore, MessageTrust};
use yakyu_xmpp::ns;

const FP_V6_BOB: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
const FP_V4_CAROL: &str = "FEDCBA9876543210FEDCBA9876543210FEDCBA98";
const FP_V4_DAVE: &str = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678";

/// Minimal lowercase/uppercase hex decoder so `yakyu-core` tests stay free of extra dev-dependencies.
fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "hex input must have even length");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16).expect("valid hex char") as u8;
        let lo = (pair[1] as char).to_digit(16).expect("valid hex char") as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packages/openpgp-plugin/src/fixtures")
}

// =============================================================================
// 1. TrustStateSeal v2 JSON Canonicalization, Legacy Compatibility & Tamper Reject
// =============================================================================

#[test]
fn golden_trust_state_seal_v2_canonicalization_legacy_and_tamper() {
    let own = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let foreign = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();

    // Canonical JSON matches `canonicalJson` in `packages/openpgp-plugin/src/trustStateIntegrity.ts`
    // (lexicographically sorted object keys at every depth, no extraneous whitespace).
    let unsorted_a = json!({
        "pqcPeers": { "zoe@example.com": "2026-06-02T00:00:00Z", "bob@example.com": "2026-06-01T00:00:00Z" },
        "v": 2,
        "decisions": {
            "carol@example.com": { FP_V4_CAROL: "untrusted" },
            "bob@example.com": { FP_V6_BOB: "verified", FP_V4_DAVE: "tofu" }
        },
        "accountHolds": { "carol@example.com": [FP_V4_CAROL] },
        "setsAdopted": true,
        "syncVersion": 9
    });
    let unsorted_b = json!({
        "v": 2,
        "syncVersion": 9,
        "setsAdopted": true,
        "accountHolds": { "carol@example.com": [FP_V4_CAROL] },
        "decisions": {
            "bob@example.com": { FP_V4_DAVE: "tofu", FP_V6_BOB: "verified" },
            "carol@example.com": { FP_V4_CAROL: "untrusted" }
        },
        "pqcPeers": { "bob@example.com": "2026-06-01T00:00:00Z", "zoe@example.com": "2026-06-02T00:00:00Z" }
    });
    assert_eq!(canonical_json(&unsorted_a), canonical_json(&unsorted_b));
    assert_eq!(
        canonical_json(&json!({"v": 2, "pqcPeers": ["bob@example.com"], "records": {"b": 1, "a": 2}})),
        r#"{"pqcPeers":["bob@example.com"],"records":{"a":2,"b":1},"v":2}"#
    );

    // Construct records matching `@fluux/openpgp-plugin`'s exact TrustRecordsData v1 shape.
    let mut records = empty_trust_records();
    records.sync_version = 9;
    records.sets_adopted = true;
    records.peers.insert(
        "bob@example.com".to_string(),
        BTreeMap::from([(
            FP_V6_BOB.to_string(),
            KeyTrustRecord {
                decision: KeyDecision::Verified,
                decided_at: "2026-06-01T00:00:00Z".to_string(),
            },
        )]),
    );
    records.peers.insert(
        "carol@example.com".to_string(),
        BTreeMap::from([(
            FP_V4_CAROL.to_string(),
            KeyTrustRecord {
                decision: KeyDecision::Untrusted,
                decided_at: "2026-06-01T01:00:00Z".to_string(),
            },
        )]),
    );
    records.account_holds = Some(BTreeMap::from([(
        "dave@example.com".to_string(),
        vec![FP_V4_DAVE.to_string()],
    )]));
    records.pqc_peers = Some(BTreeMap::from([(
        "bob@example.com".to_string(),
        "2026-06-01T00:00:00Z".to_string(),
    )]));

    // Verify exact v2 seal JSON field names emitted by Rust match TS `TrustStateSealPayload`.
    let seal_payload = build_trust_state_seal_payload(&records, "2026-06-01T12:00:00Z".into());
    let seal_val: Value = serde_json::to_value(&seal_payload).unwrap();
    assert_eq!(seal_val["v"], 2);
    assert_eq!(seal_val["sealedAt"], "2026-06-01T12:00:00Z");
    assert_eq!(seal_val["syncVersion"], 9);
    assert_eq!(seal_val["setsAdopted"], true);
    assert_eq!(seal_val["decisions"]["bob@example.com"][FP_V6_BOB], "verified");
    assert_eq!(
        seal_val["decisions"]["carol@example.com"][FP_V4_CAROL],
        "untrusted"
    );
    assert_eq!(
        seal_val["accountHolds"]["dave@example.com"],
        json!([FP_V4_DAVE])
    );
    assert_eq!(
        seal_val["pqcPeers"]["bob@example.com"],
        "2026-06-01T00:00:00Z"
    );

    // Armored encrypt-and-sign-to-self roundtrip -> Sealed.
    let armored_seal = seal_trust_state_armored(
        &records,
        own.secret_armored.as_str(),
        &own.public_armored,
        "2026-06-01T12:00:00Z".into(),
    )
    .unwrap();
    let ok_verdict = verify_trust_state_seal_armored(
        Some(&armored_seal),
        true,
        &records,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(ok_verdict.status, TrustStateStatus::Sealed);

    // Cross-verify a TS-emitted legacy v2 seal JSON WITHOUT `"pqcPeers"` key:
    // - When local `pqcPeers` is absent -> `Sealed`
    // - When local `pqcPeers` is present -> `PendingSeal` (NEVER false `Compromised`)
    let legacy_ts_seal_json = json!({
        "v": 2,
        "sealedAt": "2026-05-01T00:00:00Z",
        "decisions": {
            "bob@example.com": { FP_V6_BOB: "verified" },
            "carol@example.com": { FP_V4_CAROL: "untrusted" }
        },
        "syncVersion": 9,
        "setsAdopted": true,
        "accountHolds": { "dave@example.com": [FP_V4_DAVE] }
    })
    .to_string();

    let mut records_no_pqc = records.clone();
    records_no_pqc.pqc_peers = None;
    let legacy_clean = verify_trust_state_seal_payload(&legacy_ts_seal_json, &records_no_pqc);
    assert_eq!(legacy_clean.status, TrustStateStatus::Sealed);

    let legacy_upgrade = verify_trust_state_seal_payload(&legacy_ts_seal_json, &records);
    assert_eq!(legacy_upgrade.status, TrustStateStatus::PendingSeal);

    // Tampering: mutated decision -> Compromised.
    let mut tampered = records.clone();
    tampered
        .peers
        .get_mut("bob@example.com")
        .unwrap()
        .get_mut(FP_V6_BOB)
        .unwrap()
        .decision = KeyDecision::Tofu;
    let v_tampered = verify_trust_state_seal_armored(
        Some(&armored_seal),
        true,
        &tampered,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v_tampered.status, TrustStateStatus::Compromised);

    // Tampering: removed PQC pin -> Compromised.
    let mut tampered_pqc = records.clone();
    tampered_pqc.pqc_peers = None;
    let v_pqc = verify_trust_state_seal_armored(
        Some(&armored_seal),
        true,
        &tampered_pqc,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v_pqc.status, TrustStateStatus::Compromised);

    // Tampering: deleted seal after `seal_written == true` -> Compromised.
    let v_deleted = verify_trust_state_seal_armored(
        None,
        true,
        &records,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v_deleted.status, TrustStateStatus::Compromised);

    // Tampering: seal encrypted to Alice's public key but signed by Mallory (foreign signer) -> Compromised.
    let forged_seal = encrypt_and_sign(
        foreign.secret_armored.as_str(),
        std::slice::from_ref(&own.public_armored),
        &serde_json::to_string(&seal_payload).unwrap(),
    )
    .unwrap();
    let v_forged = verify_trust_state_seal_armored(
        Some(&forged_seal),
        true,
        &records,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v_forged.status, TrustStateStatus::Compromised);
}

// =============================================================================
// 2. Verification Sync v1 (`urn:xmpp:fluux:verifications:1`) + PEP XML + Legacy v0
// =============================================================================

#[tokio::test]
async fn golden_verification_sync_v1_pep_xml_and_legacy_v0_parity() {
    assert_eq!(VERIFICATION_SETS_NODE, "urn:xmpp:fluux:verifications:1");
    assert_eq!(LEGACY_VERIFICATIONS_NODE, "urn:xmpp:fluux:verifications:0");

    // Verify exact JSON emitted by `encode_verification_sets_payload` matches `verificationSync.ts`.
    let verified_sets = BTreeMap::from([("bob@example.com".to_string(), vec![FP_V6_BOB.to_string()])]);
    let held_sets = BTreeMap::from([("carol@example.com".to_string(), vec![FP_V4_CAROL.to_string()])]);
    let pqc_peers = BTreeMap::from([(
        "bob@example.com".to_string(),
        "2026-06-01T00:00:00Z".to_string(),
    )]);

    let encoded_json = encode_verification_sets_payload(
        &verified_sets,
        5,
        1_780_000_000_000,
        &held_sets,
        Some(&pqc_peers),
    )
    .unwrap();
    let parsed: Value = serde_json::from_str(&encoded_json).unwrap();
    assert_eq!(parsed["v"], 1);
    assert_eq!(parsed["ts"], 1_780_000_000_000_i64);
    assert_eq!(parsed["version"], 5);
    assert_eq!(parsed["verified"]["bob@example.com"], json!([FP_V6_BOB]));
    assert_eq!(parsed["held"]["carol@example.com"], json!([FP_V4_CAROL]));
    assert_eq!(
        parsed["pqcPeers"]["bob@example.com"],
        "2026-06-01T00:00:00Z"
    );

    let decoded = decode_verification_sets_payload(&encoded_json).unwrap();
    assert_eq!(decoded.version, 5);
    assert_eq!(decoded.sets, verified_sets);
    assert_eq!(decoded.held, Some(held_sets));
    assert_eq!(decoded.pqc_peers, Some(pqc_peers.clone()));

    // Verify TS-built payload without `held` or `pqcPeers` (earlier v1 build) preserves `pqc_peers: None`.
    let minimal_ts_v1 = json!({
        "v": 1,
        "ts": 1_700_000_000_000_i64,
        "version": 3,
        "verified": { "bob@example.com": [FP_V6_BOB] }
    })
    .to_string();
    let min_decoded = decode_verification_sets_payload(&minimal_ts_v1).unwrap();
    assert_eq!(min_decoded.version, 3);
    assert_eq!(min_decoded.sets["bob@example.com"], vec![FP_V6_BOB]);
    assert_eq!(min_decoded.held, None);
    assert_eq!(min_decoded.pqc_peers, None);

    // Verify legacy `urn:xmpp:fluux:verifications:0` (both v1 without `version` and v2 with `version`).
    let legacy_v0_v1 = json!({
        "v": 1,
        "verifications": { "bob@example.com": FP_V4_CAROL }
    })
    .to_string();
    let dec_v0_v1 = decode_legacy_verifications_payload(&legacy_v0_v1).unwrap();
    assert_eq!(dec_v0_v1.version, 0);
    assert_eq!(dec_v0_v1.sets["bob@example.com"], vec![FP_V4_CAROL]);

    let legacy_v0_v2 = json!({
        "v": 2,
        "version": 4,
        "verifications": { "bob@example.com": FP_V4_CAROL }
    })
    .to_string();
    let dec_v0_v2 = decode_legacy_verifications_payload(&legacy_v0_v2).unwrap();
    assert_eq!(dec_v0_v2.version, 4);
    assert_eq!(dec_v0_v2.sets["bob@example.com"], vec![FP_V4_CAROL]);

    // End-to-end PEP XML `<verifications-data xmlns='urn:xmpp:fluux:verifications:1'><data>base64(armored)</data></verifications-data>`
    // parity across two isolated OpenPgpProvider devices of Alice.
    let alice_key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let store_dev1: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let store_dev2: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));

    let mut dev1 = OpenPgpProvider::new("alice@example.com");
    dev1.import_secret_key(
        alice_key.secret_armored.as_str(),
        "",
        false,
        store_dev1.as_ref(),
    )
    .await
    .unwrap();
    dev1.set_key_trust(
        "bob@example.com",
        FP_V6_BOB,
        TrustAction::Verified,
        store_dev1.as_ref(),
    )
    .await
    .unwrap();

    // Device 1 builds the exact PEP publish IQ.
    let publish_iq = dev1
        .build_verification_sync_pep_iq(store_dev1.as_ref())
        .await
        .unwrap();
    let pubsub = publish_iq.get_child("pubsub", ns::PUBSUB).unwrap();
    let publish = pubsub.get_child("publish", ns::PUBSUB).unwrap();
    assert_eq!(publish.attr("node"), Some(VERIFICATION_SETS_NODE));
    let item = publish.get_child("item", ns::PUBSUB).unwrap();
    assert_eq!(item.attr("id"), Some("current"));
    let verifications_el = item
        .get_child("verifications-data", VERIFICATION_SETS_NODE)
        .expect("<verifications-data> child must exist");
    let data_el = verifications_el
        .children()
        .find(|c| c.name() == "data")
        .expect("<data> child must exist");
    let raw_armored = String::from_utf8(B64.decode(data_el.text().trim()).unwrap()).unwrap();
    assert!(raw_armored.contains("-----BEGIN PGP MESSAGE-----"));

    // Roundtrip helper check (`parse_verifications_data_element`).
    let (parsed_armored, is_legacy) = parse_verifications_data_element(verifications_el).unwrap();
    assert!(!is_legacy);
    assert_eq!(parsed_armored, raw_armored);

    // Device 2 imports the same key, applies Device 1's PEP XML payload, and verifies Bob is now Verified.
    let mut dev2 = OpenPgpProvider::new("alice@example.com");
    dev2.import_secret_key(
        alice_key.secret_armored.as_str(),
        "",
        false,
        store_dev2.as_ref(),
    )
    .await
    .unwrap();
    let outcome = dev2
        .apply_verification_sync_element(verifications_el, store_dev2.as_ref())
        .await
        .unwrap();
    assert!(outcome.applied);
    assert_eq!(outcome.sync_version, 1);
    assert_eq!(outcome.changed_decisions, 1);
    assert!(dev2.trust_records().has_verified("bob@example.com"));

    // Replay protection: applying a strictly older snapshot (version 0) MUST NOT apply or roll back.
    let stale_armored = encrypt_and_sign(
        alice_key.secret_armored.as_str(),
        std::slice::from_ref(&alice_key.public_armored),
        &json!({ "v": 1, "ts": 1000, "version": 0, "verified": {}, "held": {} }).to_string(),
    )
    .unwrap();
    let stale_el = build_verifications_data_element(VERIFICATION_SETS_NODE, &stale_armored);
    let replay_outcome = dev2
        .apply_verification_sync_element(&stale_el, store_dev2.as_ref())
        .await
        .unwrap();
    assert!(!replay_outcome.applied);
    assert!(dev2.trust_records().has_verified("bob@example.com"));

    // Foreign authorship protection: server-forged payload encrypted to Alice's public key but signed by Mallory MUST be rejected.
    let mallory = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();
    let forged_armored = encrypt_and_sign(
        mallory.secret_armored.as_str(),
        std::slice::from_ref(&alice_key.public_armored),
        &json!({ "v": 1, "ts": 99999, "version": 99, "verified": { "mallory@example.com": [FP_V4_DAVE] }, "held": {} }).to_string(),
    )
    .unwrap();
    let forged_el = build_verifications_data_element(VERIFICATION_SETS_NODE, &forged_armored);
    let forged_err = dev2
        .apply_verification_sync_element(&forged_el, store_dev2.as_ref())
        .await
        .expect_err("foreign-signed verification sync MUST be rejected");
    assert!(forged_err.to_string().contains("not signed by own primary key"));
}

// =============================================================================
// 3. XEP-0373 `<signcrypt>` XML Wire Parity (Inherited NS, Reflection, Skew Bounds)
// =============================================================================

#[test]
fn golden_xep0373_signcrypt_wire_parity_and_guards() {
    let now = DateTime::parse_from_rfc3339("2026-12-07T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // Exact JS/TS / Gajim wire XML where `<payload xmlns='urn:xmpp:openpgp:0'>` inherits the OX namespace
    // on `<body/>` while carrying sibling XEP extensions (`urn:xmpp:reply:0`, `jabber:x:oob`).
    let wire_xml = concat!(
        "<signcrypt xmlns='urn:xmpp:openpgp:0'>",
        "<to jid='bob@example.com'/>",
        "<time stamp='2026-12-07T11:55:00.250Z'/>",
        "<rpad>aB3dEf901234567890</rpad>",
        "<payload xmlns='urn:xmpp:openpgp:0'>",
        "<body>Hello from JS/TS OX client!</body>",
        "<reply xmlns='urn:xmpp:reply:0' to='bob@example.com' id='msg-42'/>",
        "<x xmlns='jabber:x:oob'><url>aesgcm://upload.example.com/a.bin#00</url></x>",
        "</payload>",
        "</signcrypt>"
    );

    let env = unwrap_signcrypt(wire_xml).expect("must unwrap JS/TS signcrypt wire XML");
    assert_eq!(env.addressees, vec!["bob@example.com"]);
    assert_eq!(
        env.timestamp,
        DateTime::parse_from_rfc3339("2026-12-07T11:55:00.250Z")
            .unwrap()
            .with_timezone(&Utc)
    );

    let children = parse_payload_envelope(&env.payload_xml).expect("must parse normalized <payload>");
    assert_eq!(children.len(), 3);
    assert_eq!(children[0].name(), "body");
    assert_eq!(children[0].ns(), PAYLOAD_NAMESPACE);
    assert_eq!(children[0].text(), "Hello from JS/TS OX client!");
    assert_eq!(children[1].name(), "reply");
    assert_eq!(children[1].ns(), "urn:xmpp:reply:0");
    assert_eq!(children[1].attr("id"), Some("msg-42"));
    assert_eq!(children[2].name(), "x");
    assert_eq!(children[2].ns(), "jabber:x:oob");

    // Valid live delivery to bob@example.com/desktop passes.
    validate_signcrypt_envelope(
        &env,
        "BOB@example.com/desktop",
        now,
        &SigncryptValidationContext::default(),
    )
    .expect("case-insensitive bare JID match must pass");

    // Self-signed reflection attack: message addressed to `bob@example.com` reflected to `alice@example.com` MUST fail!
    let refl_err = validate_signcrypt_envelope(
        &env,
        "alice@example.com",
        now,
        &SigncryptValidationContext::default(),
    )
    .expect_err("reflection attack must fail closed");
    assert!(matches!(refl_err, SigncryptError::EnvelopeReflection { .. }));

    // Live ±7-day skew bounds: +8 days and -8 days MUST fail.
    let stale_live = SigncryptEnvelope {
        timestamp: now - Duration::days(8),
        ..env.clone()
    };
    assert!(matches!(
        validate_signcrypt_envelope(
            &stale_live,
            "bob@example.com",
            now,
            &SigncryptValidationContext::default(),
        ),
        Err(SigncryptError::EnvelopeStale(_))
    ));

    let future_live = SigncryptEnvelope {
        timestamp: now + Duration::days(8),
        ..env.clone()
    };
    assert!(matches!(
        validate_signcrypt_envelope(
            &future_live,
            "bob@example.com",
            now,
            &SigncryptValidationContext::default(),
        ),
        Err(SigncryptError::EnvelopeStale(_))
    ));

    // Archive WITH `<delay/>`: 90-day-old message within ±7 days of server delay passes; 9 days off fails.
    let archive_ts = now - Duration::days(90);
    let archive_env = SigncryptEnvelope {
        timestamp: archive_ts,
        ..env.clone()
    };
    validate_signcrypt_envelope(
        &archive_env,
        "bob@example.com",
        now,
        &SigncryptValidationContext {
            from_retry: false,
            from_archive: true,
            archive_timestamp: Some(archive_ts + Duration::hours(2)),
        },
    )
    .expect("archive message within ±7d of server delay must pass");

    assert!(matches!(
        validate_signcrypt_envelope(
            &archive_env,
            "bob@example.com",
            now,
            &SigncryptValidationContext {
                from_retry: false,
                from_archive: true,
                archive_timestamp: Some(archive_ts + Duration::days(9)),
            },
        ),
        Err(SigncryptError::EnvelopeStale(_))
    ));

    // Archive WITHOUT `<delay/>`: pre-2000 timestamp fails closed.
    let pre_2000_env = SigncryptEnvelope {
        timestamp: DateTime::parse_from_rfc3339("1999-12-31T23:59:59Z")
            .unwrap()
            .with_timezone(&Utc),
        ..env
    };
    assert!(matches!(
        validate_signcrypt_envelope(
            &pre_2000_env,
            "bob@example.com",
            now,
            &SigncryptValidationContext {
                from_retry: false,
                from_archive: true,
                archive_timestamp: None,
            },
        ),
        Err(SigncryptError::EnvelopeStale(_))
    ));
}

// =============================================================================
// 4. XEP-0454 `aesgcm://` WebCrypto AES-256-GCM Golden Parity (12-byte & 16-byte IV)
// =============================================================================

#[test]
fn golden_xep0454_aesgcm_webcrypto_12byte_and_16byte_iv_parity() {
    // Ciphertexts generated independently by Node.js WebCrypto `crypto.subtle.encrypt("AES-GCM", tagLength: 128)`:
    const EXPECTED_PLAINTEXT: &[u8] = b"XEP-0454 WebCrypto <-> yakyu-openpgp golden attachment!";
    const KEY_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    // Standard 12-byte IV + 32-byte key -> 88 hex chars.
    const IV12_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaab";
    const CT12_HEX: &str = "be5d2c0075ff378b4232e2b14408b9ae04c3792cbf896215fd655ff352c40564bc06208f8f453c513bf96ae8680ef79824732b2d0ca43b3f28f38435890b13dbba45b3e6c1deba";

    let frag88 = format!("{IV12_HEX}{KEY_HEX}");
    assert_eq!(frag88.len(), 88);
    let uri12 = format!("aesgcm://upload.example.org/files/photo.png#{frag88}");
    assert!(is_aesgcm_uri(&uri12));

    let parsed12 = parse_aesgcm_url(&uri12).expect("must parse 88-char standard fragment");
    assert_eq!(parsed12.https_url, "https://upload.example.org/files/photo.png");
    assert_eq!(parsed12.fragment.iv.len(), AESGCM_IV_BYTES);
    assert_eq!(parsed12.fragment.to_hex(), frag88);

    let ct12 = decode_hex(CT12_HEX);
    assert_eq!(ct12.len(), EXPECTED_PLAINTEXT.len() + AESGCM_TAG_BYTES);
    let recovered12 =
        decrypt_media_bytes(&ct12, &parsed12.fragment).expect("must decrypt WebCrypto 12-byte IV ciphertext");
    assert_eq!(recovered12, EXPECTED_PLAINTEXT);

    // Tampered 12-byte IV ciphertext MUST fail closed.
    let mut tampered12 = ct12.clone();
    tampered12[5] ^= 0x01;
    assert_eq!(
        decrypt_media_bytes(&tampered12, &parsed12.fragment),
        Err(MediaCryptoError::AuthenticationFailed)
    );

    // Legacy 16-byte IV + 32-byte key -> 96 hex chars.
    const IV16_HEX: &str = "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    const CT16_HEX: &str = "e948d45fda6720840ff4ce128497996ade7288e0c3305e4f3dfa4168748ccee05f42df107439115a1634bafd98f17f32755187469290db1b11af2d13d57a411afbfec9f80d5e84";

    let frag96 = format!("{IV16_HEX}{KEY_HEX}");
    assert_eq!(frag96.len(), 96);
    let uri16 = format!("aesgcm://legacy.example.org/media/clip.mp4?token=1#{frag96}");
    let parsed16 = parse_aesgcm_url(&uri16).expect("must parse 96-char legacy fragment");
    assert_eq!(
        parsed16.https_url,
        "https://legacy.example.org/media/clip.mp4?token=1"
    );
    assert_eq!(parsed16.fragment.iv.len(), AESGCM_LEGACY_IV_BYTES);

    let ct16 = decode_hex(CT16_HEX);
    let recovered16 =
        decrypt_media_bytes(&ct16, &parsed16.fragment).expect("must decrypt WebCrypto 16-byte legacy IV ciphertext");
    assert_eq!(recovered16, EXPECTED_PLAINTEXT);

    // Format roundtrip enforces HTTPS and strips userinfo / pre-existing fragments.
    let (ct_out, frag_out) = encrypt_media_bytes(EXPECTED_PLAINTEXT).unwrap();
    let formatted =
        format_aesgcm_url("https://user:pass@upload.example.org/x.bin?a=1#old", &frag_out).unwrap();
    assert!(formatted.starts_with("aesgcm://upload.example.org/x.bin?a=1#"));
    let reparsed = parse_aesgcm_url(&formatted).unwrap();
    assert_eq!(decrypt_media_bytes(&ct_out, &reparsed.fragment).unwrap(), EXPECTED_PLAINTEXT);
}

// =============================================================================
// 5. XEP-0373 §5 Multi-Key Backup + Legacy NFKD Passphrase Heal + Frozen Fixtures
// =============================================================================

#[tokio::test]
async fn golden_xep0373_multikey_backup_and_legacy_nfkd_passphrase_heal() {
    let v6_pqc = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let v4_classical = generate_key("xmpp:alice@example.com", KeyProfile::V4Cv25519).unwrap();

    // User's original passphrase contains accented Latin + fullwidth Unicode + mixed case + extra whitespace.
    let user_entered = "  Café\tＦＬＵＵＸ   ＳＯＬＥＩＬ-2026\n ";
    let legacy_normalized = legacy_normalize_passphrase(user_entered);
    assert_eq!(legacy_normalized, "cafe\u{0301} fluux soleil-2026");

    // Simulate a pre-0.17.2 Fluux multi-key backup (v6 PQC primary + archived v4 secondary)
    // encrypted under the legacy NFKD-normalized passphrase.
    let legacy_backup = encrypt_tsks_with_passphrase(
        &[v6_pqc.secret_armored.as_str(), v4_classical.secret_armored.as_str()],
        &legacy_normalized,
        true,
    )
    .unwrap();
    assert!(legacy_backup.contains("-----BEGIN PGP MESSAGE-----"));

    // Strict verbatim decrypt fails because the backup was encrypted under the legacy normalized form.
    assert!(decrypt_all_tsks_with_passphrase(&legacy_backup, user_entered).is_err());

    // Legacy fallback heals seamlessly and preserves BOTH v6 PQC primary and v4 classical secondary!
    let (recovered_armors, used_legacy) =
        decrypt_all_tsks_with_legacy_fallback(&legacy_backup, user_entered).unwrap();
    assert!(used_legacy, "must report legacy NFKD fallback was used");
    assert_eq!(recovered_armors.len(), 2);

    let bundles0 = parse_tsks_from_input(&recovered_armors[0], "").unwrap();
    let bundles1 = parse_tsks_from_input(&recovered_armors[1], "").unwrap();
    assert!(fingerprints_equal(&bundles0[0].fingerprint, &v6_pqc.fingerprint));
    assert!(bundles0[0].is_post_quantum);
    assert_eq!(bundles0[0].version, 6);
    assert!(fingerprints_equal(
        &bundles1[0].fingerprint,
        &v4_classical.fingerprint
    ));
    assert!(!bundles1[0].is_post_quantum);
    assert_eq!(bundles1[0].version, 4);

    // Provider-level restore preserves both primary + secondary in storage and flags `used_legacy_normalization`.
    let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("alice@example.com"));
    let mut provider = OpenPgpProvider::new("alice@example.com");
    let restore = provider
        .restore_backup_armored(&legacy_backup, user_entered, store.as_ref())
        .await
        .unwrap();
    assert!(restore.used_legacy_normalization);
    assert!(fingerprints_equal(
        &restore.primary_key.fingerprint,
        &v6_pqc.fingerprint
    ));
    assert!(restore.primary_key.is_post_quantum);
    assert_eq!(restore.secondary_keys_restored, 1);
    assert_eq!(provider.secondary_keys().len(), 1);
    assert!(fingerprints_equal(
        &provider.secondary_keys()[0].fingerprint,
        &v4_classical.fingerprint
    ));
}

#[test]
fn golden_frozen_openpgpjs_sequoia_and_openkeychain_fixtures() {
    let dir = fixtures_dir();
    if !dir.join("web_meta.json").exists() {
        // Fixtures directory absent in standalone crate checkout; skip gracefully.
        return;
    }

    // (A) OpenPGP.js-generated golden vectors (`web_*`).
    let web_meta: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("web_meta.json")).unwrap())
            .unwrap();
    let web_alice_fp = web_meta["aliceFingerprint"].as_str().unwrap();
    let web_bob_fp = web_meta["bobFingerprint"].as_str().unwrap();
    let web_plaintext = web_meta["plaintext"].as_str().unwrap();
    let web_pass = web_meta["backupPassphrase"].as_str().unwrap();

    let web_alice_pub = std::fs::read_to_string(dir.join("web_alice_public.asc")).unwrap();
    let web_bob_pub = std::fs::read_to_string(dir.join("web_bob_public.asc")).unwrap();
    let web_bob_backup = std::fs::read_to_string(dir.join("web_bob_backup.asc")).unwrap();
    let web_msg = std::fs::read_to_string(dir.join("web_alice_to_bob.asc")).unwrap();

    let alice_val = validate_cert(&web_alice_pub).expect("validate openpgp.js Alice pubkey");
    let bob_val = validate_cert(&web_bob_pub).expect("validate openpgp.js Bob pubkey");
    assert!(fingerprints_equal(&alice_val.fingerprint, web_alice_fp));
    assert!(fingerprints_equal(&bob_val.fingerprint, web_bob_fp));

    let (bob_tsks, _) = decrypt_all_tsks_with_legacy_fallback(&web_bob_backup, web_pass)
        .expect("decrypt openpgp.js Bob backup");
    assert_eq!(bob_tsks.len(), 1);
    let dec_web = decrypt_and_verify(
        web_msg.as_bytes(),
        &[bob_tsks[0].as_str()],
        &[web_alice_pub],
    )
    .expect("decrypt openpgp.js message with Sequoia");
    assert_eq!(dec_web.plaintext, web_plaintext);
    assert_eq!(dec_web.signature_status, SignatureStatus::Verified);
    assert!(dec_web.signature_verified);
    assert!(fingerprints_equal(
        dec_web.signer_fingerprint.as_deref().unwrap(),
        web_alice_fp
    ));

    // (B) Sequoia-generated golden vectors (`sequoia_*`).
    let seq_meta: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("sequoia_meta.json")).unwrap())
            .unwrap();
    let seq_alice_fp = seq_meta["aliceFingerprint"].as_str().unwrap();
    let seq_plaintext = seq_meta["plaintext"].as_str().unwrap();
    let seq_pass = seq_meta["backupPassphrase"].as_str().unwrap();

    let seq_alice_pub = std::fs::read_to_string(dir.join("sequoia_alice_public.asc")).unwrap();
    let seq_alice_backup = std::fs::read_to_string(dir.join("sequoia_alice_backup.asc")).unwrap();
    let seq_msg = std::fs::read_to_string(dir.join("sequoia_alice_to_bob.asc")).unwrap();

    let (seq_alice_tsks, _) = decrypt_all_tsks_with_legacy_fallback(&seq_alice_backup, seq_pass)
        .expect("decrypt Sequoia Alice backup");
    let dec_seq = decrypt_and_verify(
        seq_msg.as_bytes(),
        &[seq_alice_tsks[0].as_str()],
        &[seq_alice_pub],
    )
    .expect("decrypt Sequoia encrypt-to-self message");
    assert_eq!(dec_seq.plaintext, seq_plaintext);
    assert_eq!(dec_seq.signature_status, SignatureStatus::Verified);
    assert!(fingerprints_equal(
        dec_seq.signer_fingerprint.as_deref().unwrap(),
        seq_alice_fp
    ));

    // (C) OpenKeychain (Android) numeric9x4 backup fixture (armored PUBLIC KEY + PRIVATE KEY stream).
    let mig_meta: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("migration_meta.json")).unwrap())
            .unwrap();
    let okc_pass = mig_meta["openkeychain"]["passphrase"].as_str().unwrap();
    let okc_fp = mig_meta["openkeychain"]["fingerprint"].as_str().unwrap();
    let okc_backup =
        std::fs::read_to_string(dir.join("openkeychain_numeric9x4_backup.asc")).unwrap();

    let (okc_tsks, _) = decrypt_all_tsks_with_legacy_fallback(&okc_backup, okc_pass)
        .expect("decrypt OpenKeychain numeric9x4 backup");
    assert_eq!(okc_tsks.len(), 1);
    let okc_bundles = parse_tsks_from_input(&okc_tsks[0], "").unwrap();
    assert!(fingerprints_equal(&okc_bundles[0].fingerprint, okc_fp));
}

// =============================================================================
// 6. Encrypt-then-Sign (`outer-signature`) Golden Vector
// =============================================================================

#[tokio::test]
async fn golden_encrypt_then_sign_outer_signature_is_never_verified() {
    let alice = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let bob_store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new("bob@example.com"));
    let mut bob_pgp = OpenPgpProvider::new("bob@example.com");
    let bob_pub = bob_pgp
        .generate_or_upgrade_key(KeyProfile::V6Pqc, bob_store.as_ref())
        .await
        .unwrap();

    // Bob explicitly verifies Alice's key so a valid inner signature would yield `MessageTrust::Verified`.
    bob_pgp
        .ingest_peer_pubkey(
            "alice@example.com",
            Some(&alice.fingerprint),
            alice.public_armored.as_bytes(),
            bob_store.as_ref(),
        )
        .await
        .unwrap();
    bob_pgp
        .set_key_trust(
            "alice@example.com",
            &alice.fingerprint,
            TrustAction::Verified,
            bob_store.as_ref(),
        )
        .await
        .unwrap();

    let body = Element::builder("body", ns::JABBER_CLIENT)
        .append("encrypt-then-sign-golden-vector")
        .build();
    let payload_xml = serialize_payload_envelope(&[body]).unwrap();
    let signcrypt_xml = wrap_for_signcrypt(
        &payload_xml,
        &["bob@example.com".to_string()],
        DateTime::<Utc>::from(now_system_time()),
    )
    .unwrap();

    // Construct Encrypt-then-Sign packet structure: Signer wraps an already-encrypted unsigned ciphertext.
    let policy = StandardPolicy::new();
    let now = now_system_time();
    let alice_cert = Cert::from_bytes(alice.secret_armored.as_bytes()).unwrap();
    let bob_cert = Cert::from_bytes(bob_pub.public_armored.as_bytes()).unwrap();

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
        let msg = Encryptor::for_recipients(msg, recipients).build().unwrap();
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

    // Low-level crypto check: `SignatureStatus::OuterSignature`, `signature_verified == false`.
    let bob_secret = bob_pgp
        .primary_key()
        .unwrap()
        .secret_armored
        .as_str()
        .to_owned();
    let low = decrypt_and_verify(
        &outer_signed_raw,
        &[bob_secret.as_str()],
        std::slice::from_ref(&alice.public_armored),
    )
    .expect("outer-signed message still decrypts for danger surfacing");
    assert_eq!(low.signature_status, SignatureStatus::OuterSignature);
    assert!(!low.signature_verified);
    assert!(low.signature_present);
    assert_eq!(low.signer_fingerprint, None);

    // High-level provider check: NEVER `MessageTrust::Verified`, classified as `Untrusted`, carries `OUTER_SIGNATURE_NOTE`.
    let dec = bob_pgp
        .decrypt_ox_message(
            "alice@example.com",
            "bob@example.com",
            &outer_signed_raw,
            &SigncryptValidationContext::default(),
            bob_store.as_ref(),
        )
        .await
        .expect("provider returns decrypted payload with fail-closed Untrusted + danger note");
    assert_eq!(dec.signature_status, SignatureStatus::OuterSignature);
    assert!(!dec.signature_verified);
    assert_ne!(dec.security.trust, MessageTrust::Verified);
    assert_eq!(dec.security.trust, MessageTrust::Untrusted);
    assert!(
        dec.security
            .notes
            .iter()
            .any(|n| n == OUTER_SIGNATURE_NOTE),
        "expected OUTER_SIGNATURE_NOTE in {:?}",
        dec.security.notes
    );
}

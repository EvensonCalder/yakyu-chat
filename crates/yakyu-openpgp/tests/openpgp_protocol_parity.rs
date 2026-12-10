//! Strict XEP-0373 OpenPGP and trust-state protocol parity tests for `yakyu-openpgp`.
//!
//! Enforces XEP-0373 §3.1/§10 `<signcrypt>` namespace compliance, TrustStateSeal v2
//! fail-closed integrity semantics, dedicated `[S]` signing subkey primary-fingerprint
//! attribution, tolerant trust-records parsing, fingerprint validation, 7-case armor
//! detection, and XEP-0373 backup header / recovery-code interoperability.

use chrono::{DateTime, Utc};
use minidom::Element;
use sequoia_openpgp::cert::{CertBuilder, CipherSuite};
use sequoia_openpgp::policy::StandardPolicy;
use sequoia_openpgp::Profile;
use std::collections::BTreeMap;
use yakyu_openpgp::backup::canonicalize_xep0373_backup_code;
use yakyu_openpgp::{
    build_trust_state_seal_payload, bundle_from_cert, canonical_fingerprint,
    decrypt_all_tsks_with_legacy_fallback, decrypt_and_verify, detect_armor_kind,
    empty_trust_records, encrypt_and_sign, encrypt_tsk_with_passphrase, encrypt_unsigned,
    generate_key, now_system_time, parse_payload_envelope, parse_trust_records,
    parse_tsks_from_input, seal_trust_state_armored, serialize_payload_envelope, unwrap_signcrypt,
    verify_trust_state_seal_armored, verify_trust_state_seal_payload,
    wrap_for_signcrypt_with_rpad_len, ArmorKind, CertRejection, CertRejectionCode, KeyDecision,
    KeyProfile, KeyTrustRecord, SignatureStatus, TrustRecordsData, TrustStateStatus,
    OPENPGP_NAMESPACE, PAYLOAD_NAMESPACE,
};

const FP_V6_A: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
const FP_V6_B: &str = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
const FP_V4_A: &str = "FEDCBA9876543210FEDCBA9876543210FEDCBA98";
const FP_V4_B: &str = "00112233445566778899AABBCCDDEEFF00112233";

fn sample_records() -> TrustRecordsData {
    let mut data = empty_trust_records();
    data.sync_version = 5;
    data.sets_adopted = true;
    data.peers.insert(
        "bob@example.com".into(),
        BTreeMap::from([
            (
                FP_V6_A.into(),
                KeyTrustRecord {
                    decision: KeyDecision::Verified,
                    decided_at: "2026-06-01T00:00:00Z".into(),
                },
            ),
            (
                FP_V4_A.into(),
                KeyTrustRecord {
                    decision: KeyDecision::Held,
                    decided_at: "2026-06-02T00:00:00Z".into(),
                },
            ),
        ]),
    );
    data.account_holds = Some(BTreeMap::from([(
        "carol@example.com".into(),
        vec![FP_V4_B.into()],
    )]));
    data.pqc_peers = Some(BTreeMap::from([(
        "bob@example.com".into(),
        "2026-06-01T00:00:00Z".into(),
    )]));
    data
}

// ============================================================================
// 1. XEP-0373 §3.1 & §10 <signcrypt> XML Namespace Compliance
// ============================================================================

#[test]
fn xep0373_wrap_for_signcrypt_emits_payload_in_openpgp_ns_and_body_in_jabber_client() {
    let ts = DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let body = Element::builder("body", "jabber:client")
        .append("hello xep-0373")
        .build();
    let payload_xml = serialize_payload_envelope(&[body]).unwrap();
    let signcrypt_xml = wrap_for_signcrypt_with_rpad_len(
        &payload_xml,
        &["bob@example.com".to_string()],
        ts,
        16,
    )
    .unwrap();

    // Parse serialized XML and inspect exact XML namespaces of <signcrypt>, <payload>, and <body>.
    let root: Element = signcrypt_xml
        .parse()
        .expect("serialized signcrypt must be well-formed XML");
    assert_eq!(root.name(), "signcrypt");
    assert_eq!(root.ns(), OPENPGP_NAMESPACE);

    assert!(
        !signcrypt_xml.contains("<payload xmlns=\"jabber:client\"")
            && !signcrypt_xml.contains("<payload xmlns='jabber:client'"),
        "XEP-0373 §3.1 & §10: <payload> MUST NOT declare xmlns='jabber:client'; got: {signcrypt_xml}"
    );

    let payload_el = root
        .get_child("payload", OPENPGP_NAMESPACE)
        .expect("XEP-0373 §3.1 & §10: <payload> MUST be in namespace urn:xmpp:openpgp:0");
    let body_el = payload_el
        .get_child("body", "jabber:client")
        .expect("XEP-0373 §3.1 & §10: inner <body> MUST be in namespace jabber:client");
    assert_eq!(body_el.text(), "hello xep-0373");
}

#[test]
fn xep0373_unwrap_signcrypt_accepts_both_spec_openpgp_and_legacy_jabber_client_payload() {
    // 1. Spec-compliant XEP-0373 §3.1: <payload> in urn:xmpp:openpgp:0, <body xmlns='jabber:client'>
    let spec_xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'>\
        <to jid='bob@example.com'/>\
        <time stamp='2026-06-15T12:00:00Z'/>\
        <rpad>randompad</rpad>\
        <payload>\
            <body xmlns='jabber:client'>spec message</body>\
            <x xmlns='jabber:x:oob'><url>https://upload.example.com/f.png</url></x>\
        </payload>\
    </signcrypt>";
    let spec_env = unwrap_signcrypt(spec_xml).expect("unwrap spec signcrypt");
    let spec_children = parse_payload_envelope(&spec_env.payload_xml).unwrap();
    assert_eq!(spec_children.len(), 2);
    assert_eq!(spec_children[0].name(), "body");
    assert_eq!(spec_children[0].ns(), PAYLOAD_NAMESPACE);
    assert_eq!(spec_children[0].text(), "spec message");
    assert_eq!(spec_children[1].name(), "x");
    assert_eq!(spec_children[1].ns(), "jabber:x:oob");

    // 2. Legacy <payload xmlns='jabber:client'><body>...</body></payload>
    let legacy_xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'>\
        <to jid='bob@example.com'/>\
        <time stamp='2026-06-15T12:00:00Z'/>\
        <rpad>randompad</rpad>\
        <payload xmlns='jabber:client'>\
            <body>legacy message</body>\
            <origin-id xmlns='urn:xmpp:sid:0' id='oid-1'/>\
        </payload>\
    </signcrypt>";
    let legacy_env = unwrap_signcrypt(legacy_xml).expect("unwrap legacy signcrypt");
    let legacy_children = parse_payload_envelope(&legacy_env.payload_xml).unwrap();
    assert_eq!(legacy_children.len(), 2);
    assert_eq!(legacy_children[0].name(), "body");
    assert_eq!(legacy_children[0].ns(), PAYLOAD_NAMESPACE);
    assert_eq!(legacy_children[0].text(), "legacy message");
    assert_eq!(legacy_children[1].name(), "origin-id");
    assert_eq!(legacy_children[1].ns(), "urn:xmpp:sid:0");
}

// ============================================================================
// 2. Trust Seal v2 Integrity Parity
// ============================================================================

#[test]
fn trust_seal_garbage_unreadable_or_foreign_signed_with_empty_records_and_seal_written_false_is_compromised() {
    let own = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let foreign = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();
    let empty = empty_trust_records();

    // Case 1: Garbage non-PGP string when seal_written == false && empty == true -> MUST be Compromised
    let v_garbage = verify_trust_state_seal_armored(
        Some("not-even-pgp-armor-garbage"),
        false,
        &empty,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(
        v_garbage.status,
        TrustStateStatus::Compromised,
        "garbage seal_armored with seal_written=false & empty records MUST return Compromised, not PendingSeal"
    );

    // Case 2: Corrupted armored PGP message when seal_written == false && empty == true -> MUST be Compromised
    let v_corrupt = verify_trust_state_seal_armored(
        Some("-----BEGIN PGP MESSAGE-----\nAAAA\n-----END PGP MESSAGE-----"),
        false,
        &empty,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(
        v_corrupt.status,
        TrustStateStatus::Compromised,
        "unreadable PGP seal_armored with seal_written=false & empty records MUST return Compromised"
    );

    // Case 3: Seal encrypted to a different key (cannot decrypt) when seal_written == false && empty == true -> MUST be Compromised
    let wrong_key_seal = seal_trust_state_armored(
        &empty,
        &foreign.secret_armored,
        &foreign.public_armored,
        "2026-06-01T00:00:00Z".into(),
    )
    .unwrap();
    let v_wrong_key = verify_trust_state_seal_armored(
        Some(&wrong_key_seal),
        false,
        &empty,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(
        v_wrong_key.status,
        TrustStateStatus::Compromised,
        "seal encrypted to a foreign key with seal_written=false & empty records MUST return Compromised"
    );

    // Case 4: Decryptable by own key, but signed by a FOREIGN key when seal_written == false && empty == true -> MUST be Compromised
    let empty_payload_json = serde_json::to_string(&build_trust_state_seal_payload(
        &empty,
        "2026-06-01T00:00:00Z".into(),
    ))
    .unwrap();
    let foreign_signed_seal = encrypt_and_sign(
        &foreign.secret_armored,
        std::slice::from_ref(&own.public_armored),
        &empty_payload_json,
    )
    .unwrap();
    let v_foreign_sig = verify_trust_state_seal_armored(
        Some(&foreign_signed_seal),
        false,
        &empty,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(
        v_foreign_sig.status,
        TrustStateStatus::Compromised,
        "foreign-signed seal_armored with seal_written=false & empty records MUST return Compromised"
    );

    // Case 5: Unsigned ciphertext encrypted to own key when seal_written == false && empty == true -> MUST be Compromised
    let unsigned_seal =
        encrypt_unsigned(std::slice::from_ref(&own.public_armored), &empty_payload_json).unwrap();
    let v_unsigned = verify_trust_state_seal_armored(
        Some(&unsigned_seal),
        false,
        &empty,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(
        v_unsigned.status,
        TrustStateStatus::Compromised,
        "unsigned seal_armored with seal_written=false & empty records MUST return Compromised"
    );
}

#[test]
fn trust_seal_v2_tamper_matrix_catches_every_mutation() {
    let own = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let foreign = generate_key("xmpp:mallory@example.com", KeyProfile::V6Pqc).unwrap();
    let records = sample_records();

    let sealed_armored = seal_trust_state_armored(
        &records,
        &own.secret_armored,
        &own.public_armored,
        "2026-06-05T00:00:00Z".into(),
    )
    .unwrap();

    // Baseline: untouched records verify as Sealed
    let baseline = verify_trust_state_seal_armored(
        Some(&sealed_armored),
        true,
        &records,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(baseline.status, TrustStateStatus::Sealed);

    // 1. Mutate sync_version
    let mut bad_sync_version = records.clone();
    bad_sync_version.sync_version += 1;
    let v1 = verify_trust_state_seal_armored(
        Some(&sealed_armored),
        true,
        &bad_sync_version,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v1.status, TrustStateStatus::Compromised);

    // 2. Mutate sets_adopted
    let mut bad_sets_adopted = records.clone();
    bad_sets_adopted.sets_adopted = !bad_sets_adopted.sets_adopted;
    let v2 = verify_trust_state_seal_armored(
        Some(&sealed_armored),
        true,
        &bad_sets_adopted,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v2.status, TrustStateStatus::Compromised);

    // 3. Mutate account_holds
    let mut bad_account_holds = records.clone();
    bad_account_holds.account_holds = None;
    let v3 = verify_trust_state_seal_armored(
        Some(&sealed_armored),
        true,
        &bad_account_holds,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v3.status, TrustStateStatus::Compromised);

    // 4. Remove a sealed Held key from records.peers
    let mut removed_sealed_hold = records.clone();
    removed_sealed_hold
        .peers
        .get_mut("bob@example.com")
        .unwrap()
        .remove(FP_V4_A);
    let v4 = verify_trust_state_seal_armored(
        Some(&sealed_armored),
        true,
        &removed_sealed_hold,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v4.status, TrustStateStatus::Compromised);

    // 5. Replace a sealed Verified decision with Held
    let mut replaced_with_hold = records.clone();
    replaced_with_hold
        .peers
        .get_mut("bob@example.com")
        .unwrap()
        .get_mut(FP_V6_A)
        .unwrap()
        .decision = KeyDecision::Held;
    let v5 = verify_trust_state_seal_armored(
        Some(&sealed_armored),
        true,
        &replaced_with_hold,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v5.status, TrustStateStatus::Compromised);

    // 6. Downgrade seal payload version to v: 1
    let mut payload_val =
        serde_json::to_value(build_trust_state_seal_payload(&records, "2026-06-05T00:00:00Z".into()))
            .unwrap();
    payload_val["v"] = serde_json::json!(1);
    let v6 = verify_trust_state_seal_payload(&payload_val.to_string(), &records);
    assert_eq!(v6.status, TrustStateStatus::Compromised);

    // 7. Sign identical payload with a foreign key
    let exact_json = serde_json::to_string(&build_trust_state_seal_payload(
        &records,
        "2026-06-05T00:00:00Z".into(),
    ))
    .unwrap();
    let foreign_seal = encrypt_and_sign(
        &foreign.secret_armored,
        std::slice::from_ref(&own.public_armored),
        &exact_json,
    )
    .unwrap();
    let v7 = verify_trust_state_seal_armored(
        Some(&foreign_seal),
        true,
        &records,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v7.status, TrustStateStatus::Compromised);

    // Contrast: adding a brand-new Held key for a previously unsealed fingerprint returns PendingSeal
    let mut added_new_hold = records.clone();
    added_new_hold
        .peers
        .get_mut("bob@example.com")
        .unwrap()
        .insert(
            FP_V6_B.into(),
            KeyTrustRecord {
                decision: KeyDecision::Held,
                decided_at: "2026-06-06T00:00:00Z".into(),
            },
        );
    let v_new_hold = verify_trust_state_seal_armored(
        Some(&sealed_armored),
        true,
        &added_new_hold,
        &[own.secret_armored.as_str()],
        &own.public_armored,
        &own.fingerprint,
    );
    assert_eq!(v_new_hold.status, TrustStateStatus::PendingSeal);
}

// ============================================================================
// 3. Dedicated [S] Signing Subkey Attribution -> Primary Fingerprint
// ============================================================================

#[test]
fn dedicated_signing_subkey_attributes_verified_signature_to_primary_fingerprint() {
    let now = now_system_time();
    let policy = StandardPolicy::new();
    let recipient = generate_key("xmpp:bob@example.com", KeyProfile::V6Pqc).unwrap();

    for (label, profile, suite) in [
        ("v6-pqc", Profile::RFC9580, CipherSuite::MLDSA65_Ed25519),
        ("v4-cv25519", Profile::RFC4880, CipherSuite::Cv25519),
    ] {
        // CertBuilder::new() creates a [C]-only primary key; .add_signing_subkey() creates a dedicated [S] subkey.
        let (cert, _rev) = CertBuilder::new()
            .set_profile(profile)
            .unwrap()
            .set_cipher_suite(suite)
            .set_creation_time(now)
            .set_validity_period(None)
            .add_userid("xmpp:subkey-signer@example.com")
            .add_signing_subkey()
            .add_transport_encryption_subkey()
            .generate()
            .unwrap();

        let primary_fp = cert.fingerprint().to_hex();
        let signing_fps: Vec<String> = cert
            .keys()
            .with_policy(&policy, now)
            .supported()
            .alive()
            .revoked(false)
            .for_signing()
            .map(|ka| ka.key().fingerprint().to_hex())
            .collect();
        assert_eq!(
            signing_fps.len(),
            1,
            "{label}: expected exactly one dedicated signing subkey"
        );
        assert_ne!(
            signing_fps[0], primary_fp,
            "{label}: signing key must be a distinct subkey, not the primary key"
        );

        let sender_bundle = bundle_from_cert(&cert, false).unwrap();
        let ct = encrypt_and_sign(
            &sender_bundle.secret_armored,
            std::slice::from_ref(&recipient.public_armored),
            "signed by dedicated subkey",
        )
        .unwrap();

        let dec = decrypt_and_verify(
            ct.as_bytes(),
            &[recipient.secret_armored.as_str()],
            std::slice::from_ref(&sender_bundle.public_armored),
        )
        .unwrap();
        assert_eq!(dec.plaintext, "signed by dedicated subkey");
        assert!(dec.signature_verified, "{label}: signature must verify");
        assert_eq!(dec.signature_status, SignatureStatus::Verified);
        assert_eq!(
            dec.signer_fingerprint.as_deref(),
            Some(primary_fp.as_str()),
            "{label}: verified signature from dedicated [S] subkey MUST attribute to PRIMARY fingerprint, not subkey fingerprint"
        );
    }
}

// ============================================================================
// 4. Trust Records Parsing, Canonical Fingerprint, & 7-Case Armor Detection
// ============================================================================

#[test]
fn parse_trust_records_drops_malformed_entries_while_preserving_valid_ones() {
    let mixed = serde_json::json!({
        "v": 1,
        "peers": {
            "bob@example.com": {
                "0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef 0123 4567 89ab cdef": {
                    "decision": "verified",
                    "decidedAt": "2026-06-01T00:00:00Z"
                },
                "fedcba9876543210fedcba9876543210fedcba98": {
                    "decision": "untrusted",
                    "decidedAt": "2026-06-02T00:00:00Z"
                },
                "TOO_SHORT_FP": {
                    "decision": "verified",
                    "decidedAt": "2026-06-01T00:00:00Z"
                },
                "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ": {
                    "decision": "verified",
                    "decidedAt": "2026-06-01T00:00:00Z"
                },
                "00112233445566778899AABBCCDDEEFF00112233": {
                    "decision": "not-a-real-decision",
                    "decidedAt": "2026-06-01T00:00:00Z"
                },
                "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789": {
                    "decision": "tofu"
                }
            },
            "bad-peer-not-an-object": 42
        },
        "rejections": {
            "eve@example.com": [
                {
                    "fingerprint": FP_V4_A,
                    "code": "uid_mismatch",
                    "detail": "wrong UID",
                    "observedAt": "2026-06-01T00:00:00Z"
                },
                {
                    "fingerprint": FP_V4_B,
                    "code": "not_a_valid_code"
                }
            ]
        },
        "syncVersion": 9,
        "setsAdopted": true,
        "accountHolds": {
            "carol@example.com": [
                "00112233445566778899aabbccddeeff00112233",
                "bad-fp",
                123
            ]
        },
        "pqcPeers": {
            "bob@example.com": "2026-06-01T00:00:00Z",
            "empty-ts@example.com": ""
        }
    });

    let parsed = parse_trust_records(&serde_json::to_vec(&mixed).unwrap()).expect("valid v1 blob");
    assert_eq!(parsed.v, 1);
    assert_eq!(parsed.sync_version, 9);
    assert!(parsed.sets_adopted);

    let bob_keys = parsed.peers.get("bob@example.com").expect("bob kept");
    assert_eq!(bob_keys.len(), 2);
    assert_eq!(bob_keys[FP_V6_A].decision, KeyDecision::Verified);
    assert_eq!(bob_keys[FP_V4_A].decision, KeyDecision::Untrusted);
    assert!(!parsed.peers.contains_key("bad-peer-not-an-object"));

    assert_eq!(
        parsed.rejections.get("eve@example.com"),
        Some(&vec![CertRejection {
            fingerprint: FP_V4_A.into(),
            code: CertRejectionCode::UidMismatch,
            detail: "wrong UID".into(),
            observed_at: "2026-06-01T00:00:00Z".into(),
        }])
    );
    assert_eq!(
        parsed.account_holds.as_ref().unwrap().get("carol@example.com"),
        Some(&vec![FP_V4_B.to_string()])
    );
    assert_eq!(
        parsed.pqc_peers.as_ref().unwrap(),
        &BTreeMap::from([("bob@example.com".to_string(), "2026-06-01T00:00:00Z".to_string())])
    );

    // Non-v1, invalid JSON, or non-object JSON return None
    assert!(parse_trust_records(br#"{"v": 2}"#).is_none());
    assert!(parse_trust_records(b"not json").is_none());
    assert!(parse_trust_records(b"[1, 2, 3]").is_none());
}

#[test]
fn canonical_fingerprint_validates_v4_v6_and_rejects_invalid_hex_and_lengths() {
    assert_eq!(
        canonical_fingerprint("fedc ba98 7654 3210 fedc ba98 7654 3210 fedc ba98").as_deref(),
        Some(FP_V4_A)
    );
    assert_eq!(
        canonical_fingerprint(&FP_V6_A.to_lowercase()).as_deref(),
        Some(FP_V6_A)
    );

    for invalid in [
        "",
        "0123456789ABCDEF",
        &"A".repeat(39),
        &"A".repeat(41),
        &"A".repeat(63),
        &"A".repeat(65),
        &format!("G{}", "0".repeat(39)),
        &format!("!{}", "A".repeat(63)),
    ] {
        assert_eq!(
            canonical_fingerprint(invalid),
            None,
            "expected None for invalid fingerprint {invalid:?}"
        );
    }
}

#[test]
fn detect_armor_kind_seven_case_matrix() {
    // 1. PGP MESSAGE
    assert_eq!(
        detect_armor_kind("-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----"),
        ArmorKind::Message
    );
    // 2. PGP PRIVATE KEY BLOCK
    assert_eq!(
        detect_armor_kind(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----"
        ),
        ArmorKind::PrivateKey
    );
    // 3. PGP PUBLIC KEY BLOCK -> Unknown (not importable as secret key/backup)
    assert_eq!(
        detect_armor_kind(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----"
        ),
        ArmorKind::Unknown
    );
    // 4. Empty string
    assert_eq!(detect_armor_kind(""), ArmorKind::Unknown);
    // 5. Random garbage
    assert_eq!(detect_armor_kind("hello world not openpgp"), ArmorKind::Unknown);
    // 6. Leading UTF-8 BOM
    assert_eq!(
        detect_armor_kind("\u{FEFF}-----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----"),
        ArmorKind::Message
    );
    assert_eq!(
        detect_armor_kind(
            "\u{FEFF}-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----"
        ),
        ArmorKind::PrivateKey
    );
    // 7. Leading whitespace / tabs / CRLF (and whitespace-only)
    assert_eq!(
        detect_armor_kind(
            " \t\r\n  -----BEGIN PGP MESSAGE-----\n\nAAAA\n-----END PGP MESSAGE-----"
        ),
        ArmorKind::Message
    );
    assert_eq!(detect_armor_kind("   \t\r\n  "), ArmorKind::Unknown);
}

// ============================================================================
// 5. Backup Export Header (Passphrase-Format: xep0373) & Recovery Code Parity
// ============================================================================

#[test]
fn backup_importer_accepts_passphrase_format_xep0373_header_and_canonical_recovery_code() {
    let key = generate_key("xmpp:alice@example.com", KeyProfile::V6Pqc).unwrap();
    let code = "TWNK-KD5Y-MT3T-E1GS-ABCD-EFGH";
    assert_eq!(
        canonicalize_xep0373_backup_code("twnkkd5ymt3te1gsabcdefgh").as_deref(),
        Some(code)
    );
    // Excluded ambiguous characters '0' and 'O' must be rejected by XEP-0373 §5.4 alphabet
    assert_eq!(
        canonicalize_xep0373_backup_code("0000-OOOO-MT3T-E1GS-ABCD-EFGH"),
        None
    );

    let raw_backup = encrypt_tsk_with_passphrase(&key.secret_armored, code, true).unwrap();
    // Simulate a file export carrying the OpenKeychain / Fluux `Passphrase-Format: xep0373` armor header
    let with_header = raw_backup.replacen(
        "-----BEGIN PGP MESSAGE-----\n",
        "-----BEGIN PGP MESSAGE-----\nPassphrase-Format: xep0373\n",
        1,
    );
    assert!(with_header.contains("Passphrase-Format: xep0373"));
    assert_eq!(detect_armor_kind(&with_header), ArmorKind::Message);

    // Import succeeds with lowercase, undashed recovery code via canonicalization (not legacy NFKD!)
    let (tsks, used_legacy) =
        decrypt_all_tsks_with_legacy_fallback(&with_header, "  twnk kd5y mt3t e1gs abcd efgh  ")
            .unwrap();
    assert!(!used_legacy);
    assert_eq!(tsks.len(), 1);

    let bundles = parse_tsks_from_input(&with_header, "twnkkd5ymt3te1gsabcdefgh").unwrap();
    assert_eq!(bundles.len(), 1);
    assert_eq!(bundles[0].fingerprint, key.fingerprint);
}

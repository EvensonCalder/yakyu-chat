// @scope.file yakyu_openpgp.lib
// @hash sha256:1928cdde3cda95a4
// @implements spec.yakyu_openpgp sha256:1a380f54acece266
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref default yakyu_openpgp.backup sha256:5d88354d9842a4bc
// @ref default yakyu_openpgp.signcrypt sha256:22afc51d402008d0
// @ref default yakyu_openpgp.media sha256:bc6ba9eab0a336af
// @ref default yakyu_openpgp.trust sha256:1393532151b88382
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// Crate root for `yakyu-openpgp`, re-exporting the unified Native + WebAssembly Sequoia-PGP engine (RFC 4880 / 9580 / 9980 PQC), XEP-0373 signcrypt & passphrase backup codecs, XEP-0454 AES-256-GCM media crypto, trust-state seal/sync codecs, and native 0600 key storage.

pub mod backup;
pub mod crypto;
pub mod media;
pub mod signcrypt;
#[cfg(not(target_arch = "wasm32"))]
pub mod storage;
pub mod trust;

pub use backup::{
    decrypt_all_tsks_with_legacy_fallback, decrypt_all_tsks_with_passphrase,
    decrypt_backup_with_limit, decrypt_tsk_with_passphrase, detect_armor_kind,
    encrypt_tsk_with_passphrase, encrypt_tsks_with_passphrase, legacy_normalize_passphrase,
    parse_tsk_certs_from_input, parse_tsks_from_input, prepare_passphrase, ArmorKind,
    MAX_BACKUP_PLAINTEXT_BYTES,
};
pub use crypto::{
    algo_label, base64_decode_openpgp_block, base64_encode_openpgp_block, bundle_from_cert,
    clear_cert_cache, decrypt_and_verify, decrypt_and_verify_with_limit, encrypt_and_sign,
    encrypt_and_sign_at, encrypt_unsigned, ensure_uid_and_clear_expiry, fingerprints_equal,
    generate_key, inspect_key_fingerprint, is_pqc_algorithm, lock_secret_key,
    normalize_fingerprint, now_system_time, rotate_encryption_subkey, to_xep0373_fingerprint,
    unlock_secret_key, validate_cert, verify_exclusive_tsk_uid, CertValidation, DecryptOutput,
    KeyBundle, KeyProfile, OpenPgpBlockKind, PublicKeyInfo, SecondaryKeyInfo, SignatureStatus,
    ZeroizingBytes, ZeroizingString, MAX_MESSAGE_PLAINTEXT_BYTES,
    SIGNATURE_CLOCK_SKEW_TOLERANCE_SECS,
};
pub use media::{
    decrypt_media_bytes, encrypt_media_bytes, format_aesgcm_url, is_aesgcm_uri, parse_aesgcm_url,
    AesgcmFragment, MediaCryptoError, ParsedAesgcmUrl, AESGCM_IV_BYTES, AESGCM_KEY_BYTES,
    AESGCM_LEGACY_IV_BYTES, AESGCM_TAG_BYTES,
};
pub use signcrypt::{
    parse_payload_envelope, serialize_payload_envelope, unwrap_signcrypt,
    validate_signcrypt_envelope, validate_signcrypt_envelope_any, wrap_for_signcrypt,
    wrap_for_signcrypt_with_rpad_len, SigncryptEnvelope, SigncryptError,
    SigncryptValidationContext, MIN_SIGNCRYPT_EPOCH_MS, OPENPGP_NAMESPACE, OUTER_SIGNATURE_NOTE,
    PAYLOAD_NAMESPACE, SIGNCRYPT_CLOCK_SKEW_MS,
};
#[cfg(not(target_arch = "wasm32"))]
pub use storage::{
    atomic_write_0600, sanitize_jid, Argon2Params, FileFallbackSecretStore, KeyStorage,
    KeyVaultBackend, SecretStore,
};
pub use trust::{
    build_trust_state_seal_payload, canonical_fingerprint, canonical_json,
    decode_legacy_verifications_payload, decode_verification_sets_payload, empty_trust_records,
    encode_verification_sets_payload, key_standing, parse_key_lists, parse_pqc_peers,
    parse_trust_records, plan_verified_sets_update, seal_trust_state_armored,
    serialize_trust_records, union_key_lists, verify_trust_state_seal_armored,
    verify_trust_state_seal_payload, without_holds_added_since, CertRejection, CertRejectionCode,
    KeyDecision, KeyDecisionChange, KeyStanding, KeyTrustLevel, KeyTrustRecord, NotUsedReason,
    TrustRecordsData, TrustStateSealPayload, TrustStateStatus, TrustStateVerdict,
    VerificationSetsPayload, VerificationSetsSnapshot, LEGACY_VERIFICATIONS_NODE,
    TRUST_RECORDS_STORAGE_KEY, TRUST_SEAL_STORAGE_KEY, TRUST_SEAL_WRITTEN_STORAGE_KEY,
    VERIFICATION_SETS_NODE,
};

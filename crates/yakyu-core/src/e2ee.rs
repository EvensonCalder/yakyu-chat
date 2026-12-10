// @scope.file yakyu_core.e2ee
// @hash sha256:33d599a9f519f583
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_core.error sha256:528cb4d47c1937b6
// @ref default yakyu_core.protocol sha256:e19e8a0a3f19168e
// @ref default yakyu_openpgp.lib sha256:1928cdde3cda95a4
// @ref default yakyu_store.traits sha256:fb7da10b35e61d2c
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// @ref default yakyu_xmpp.stanza.pep sha256:24c00b5fbe1c6174
// @ref default yakyu_openpgp.backup sha256:5d88354d9842a4bc
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref default yakyu_openpgp.media sha256:bc6ba9eab0a336af
// @ref default yakyu_openpgp.signcrypt sha256:22afc51d402008d0
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// @ref default yakyu_openpgp.trust sha256:1393532151b88382
// @ref default yakyu_core.lib sha256:c36a23c847977692
// @ref default yakyu_store.memory sha256:23afb688f629281a
// @ref.ignore tauri.core_host : Calls KeyVaultBackend::is_account_keychain_backed trait method in yakyu_openpgp.storage.
// Pluggable E2EE abstraction (`E2eeProvider`) and first-class `OpenPgpProvider` implementing XEP-0373/0374 OX signcrypt, RFC 9980 post-quantum anti-downgrade pins (`pqcPeers`), TrustStateSeal v2 tamper detection, cross-device verification sync (`urn:xmpp:fluux:verifications:1`), XEP-0373 §5 multi-key backup/restore, and XEP-0454 `aesgcm://` media crypto.

use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, SecondsFormat, Utc};
use minidom::Element;
use serde::{Deserialize, Serialize};

use yakyu_openpgp::{
    base64_decode_openpgp_block, base64_encode_openpgp_block, clear_cert_cache,
    decrypt_all_tsks_with_legacy_fallback, decrypt_and_verify, decrypt_media_bytes,
    empty_trust_records, encode_verification_sets_payload, encrypt_and_sign, encrypt_media_bytes,
    encrypt_tsks_with_passphrase, ensure_uid_and_clear_expiry, fingerprints_equal, generate_key,
    inspect_key_fingerprint, key_standing, lock_secret_key, parse_payload_envelope,
    parse_trust_records, parse_tsks_from_input, plan_verified_sets_update,
    rotate_encryption_subkey, seal_trust_state_armored, serialize_payload_envelope,
    serialize_trust_records, to_xep0373_fingerprint, union_key_lists, unwrap_signcrypt,
    validate_cert, validate_signcrypt_envelope_any, verify_trust_state_seal_armored,
    wrap_for_signcrypt, AesgcmFragment, CertRejection, CertRejectionCode, KeyBundle, KeyDecision,
    KeyProfile, KeyTrustLevel, KeyTrustRecord, OpenPgpBlockKind, PublicKeyInfo, SecondaryKeyInfo,
    SignatureStatus, SigncryptValidationContext, TrustRecordsData, TrustStateStatus,
    TrustStateVerdict, ZeroizingString, decode_legacy_verifications_payload,
    decode_verification_sets_payload, OUTER_SIGNATURE_NOTE, TRUST_RECORDS_STORAGE_KEY,
    TRUST_SEAL_STORAGE_KEY, TRUST_SEAL_WRITTEN_STORAGE_KEY, VERIFICATION_SETS_NODE,
};
#[cfg(not(target_arch = "wasm32"))]
use yakyu_openpgp::{KeyStorage, KeyVaultBackend};
use yakyu_store::{
    AccountStore, MessageSecurity, MessageTrust, PeerCertCacheRecord, StoreThreadSafety,
    KV_NS_OPENPGP_KEYS, KV_NS_OPENPGP_TRUST,
};
use yakyu_xmpp::ns;
use yakyu_xmpp::stanza::pep::{
    build_ox_pubkey, build_ox_public_keys_list, build_ox_secretkey, build_pep_publish_iq,
    ox_public_key_node, parse_ox_secretkey, AccessModel, MaxItems, OxPublicKeyMetadata,
    PublishOptions, SendLastPublished,
};

use crate::error::{CoreError, CoreResult};
use crate::protocol::{OpenPgpAccountStatus, OwnKeyConflictInfo, PeerKeySummary, TrustAction};
use crate::{canonical_bare_jid, nc, now_ms, now_utc};

/// KV key inside [`KV_NS_OPENPGP_KEYS`] storing the primary secret key armor (used when no native `KeyStorage` is configured, e.g. WASM or in-memory tests).
const KV_PRIMARY_KEY: &str = "primary-tsk";
/// KV key inside [`KV_NS_OPENPGP_KEYS`] storing JSON array of secondary decrypt-only secret key armors.
const KV_SECONDARY_KEYS: &str = "secondary-tsks";
/// Canonical security note attached to live classical OX messages from a PQC-pinned peer.
pub const PQC_DOWNGRADE_NOTE: &str = "Post-quantum downgrade detected for PQC-pinned peer";
/// Clock-skew tolerance (60 seconds) applied when checking a message timestamp against a
/// retired peer certificate's `inactive_at` timestamp.
const INACTIVE_CERT_GRACE_MS: i64 = 60_000;

/// Request passed to [`E2eeProvider::encrypt_message`].
#[derive(Debug, Clone)]
pub struct EncryptMessageRequest {
    pub recipients: Vec<String>,
    pub payload_children: Vec<Element>,
    pub allow_pqc_downgrade: bool,
}

/// Output produced by [`E2eeProvider::encrypt_message`].
#[derive(Debug, Clone)]
pub struct EncryptedPayload {
    pub protocol_id: &'static str,
    pub raw_bytes: Vec<u8>,
    pub used_pqc: bool,
    pub sender_fingerprint: String,
    pub recipient_fingerprints: Vec<String>,
}

/// Request passed to [`E2eeProvider::decrypt_message`].
#[derive(Debug, Clone)]
pub struct DecryptMessageRequest {
    pub sender_jid: String,
    pub expected_addressee: String,
    pub raw_bytes: Vec<u8>,
    pub validation_ctx: SigncryptValidationContext,
}

/// Output produced by [`E2eeProvider::decrypt_message`].
#[derive(Debug, Clone)]
pub struct DecryptedPayload {
    pub children: Vec<Element>,
    pub envelope_timestamp: DateTime<Utc>,
    pub security: MessageSecurity,
    pub signature_status: SignatureStatus,
    pub signature_verified: bool,
}

/// Generic status summary for any pluggable [`E2eeProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct E2eeProviderStatus {
    pub protocol_id: String,
    pub ready: bool,
    pub is_post_quantum: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

/// Pluggable end-to-end encryption provider abstraction.
///
/// [`OpenPgpProvider`] is the default first-class provider; additional engines
/// (such as OMEMO) can implement this trait without modifying `AccountSession`.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait E2eeProvider: StoreThreadSafety {
    /// Stable protocol identifier (e.g. `"openpgp"`, `"omemo"`).
    fn protocol_id(&self) -> &'static str;

    /// Encrypt and authenticate an outgoing message payload.
    async fn encrypt_message(
        &mut self,
        req: EncryptMessageRequest,
        store: &dyn AccountStore,
    ) -> CoreResult<EncryptedPayload>;

    /// Decrypt and authenticate an incoming encrypted message payload.
    async fn decrypt_message(
        &mut self,
        req: DecryptMessageRequest,
        store: &dyn AccountStore,
    ) -> CoreResult<DecryptedPayload>;

    /// Report readiness and cryptographic posture of this provider.
    fn status(&self) -> E2eeProviderStatus;
}

/// Result of restoring an XEP-0373 §5 passphrase-encrypted secret-key backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreBackupResult {
    pub primary_key: PublicKeyInfo,
    pub secondary_keys_restored: usize,
    pub used_legacy_normalization: bool,
}

/// Result of applying a remote verification-sync payload (`urn:xmpp:fluux:verifications:1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationSyncOutcome {
    pub applied: bool,
    pub sync_version: i64,
    pub changed_decisions: usize,
    pub pqc_peers_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_peers: Vec<String>,
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn run_blocking_crypto<F, R>(label: &'static str, f: F) -> CoreResult<R>
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle
            .spawn_blocking(f)
            .await
            .map_err(|e| CoreError::Internal(format!("{label}: {e}")))
    } else {
        Ok(f())
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn run_blocking_crypto<F, R>(_label: &'static str, f: F) -> CoreResult<R>
where
    F: FnOnce() -> R,
{
    Ok(f())
}

/// PEP publish descriptor `(node, item_id, payload, publish_options)`.
pub type PepPublishItem = (String, Option<String>, Element, PublishOptions);

const MAX_REJECTIONS_PER_PEER: usize = 10;
const MAX_NEGATIVE_PEER_CACHE_ENTRIES: usize = 2048;

/// First-class XEP-0373/0374 + RFC 9980 post-quantum OpenPGP provider.
pub struct OpenPgpProvider {
    account_jid: String,
    primary_key: Option<KeyBundle>,
    secondary_keys: Vec<KeyBundle>,
    preserved_locked_secondary_armors: Vec<(Option<String>, String)>,
    peer_certs: BTreeMap<String, Vec<PeerCertCacheRecord>>,
    trust_records: TrustRecordsData,
    trust_verdict: TrustStateVerdict,
    published_on_server: bool,
    is_locked: bool,
    locked_fingerprint: Option<String>,
    storage_passphrase: Option<ZeroizingString>,
    own_key_conflict: Option<OwnKeyConflictInfo>,
    keychain_backed: bool,
    recovery_needed: bool,
    pqc_pins_changed: bool,
    loaded: bool,
    peer_certs_checked_empty: BTreeSet<String>,
    incomplete_peer_keysets: BTreeSet<String>,
    confirmed_no_key_peers: BTreeSet<String>,
    fresh_peer_keys: BTreeSet<String>,
    #[cfg(not(target_arch = "wasm32"))]
    key_vault: Option<Arc<dyn KeyVaultBackend>>,
}

impl OpenPgpProvider {
    /// Create a new [`OpenPgpProvider`] scoped to `account_jid`.
    pub fn new(account_jid: impl Into<String>) -> Self {
        Self {
            account_jid: canonical_bare_jid(&account_jid.into()),
            primary_key: None,
            secondary_keys: Vec::new(),
            preserved_locked_secondary_armors: Vec::new(),
            peer_certs: BTreeMap::new(),
            trust_records: empty_trust_records(),
            trust_verdict: TrustStateVerdict {
                status: TrustStateStatus::Uninitialized,
                details: None,
            },
            published_on_server: false,
            is_locked: false,
            locked_fingerprint: None,
            storage_passphrase: None,
            own_key_conflict: None,
            keychain_backed: false,
            recovery_needed: false,
            pqc_pins_changed: false,
            loaded: false,
            peer_certs_checked_empty: BTreeSet::new(),
            incomplete_peer_keysets: BTreeSet::new(),
            confirmed_no_key_peers: BTreeSet::new(),
            fresh_peer_keys: BTreeSet::new(),
            #[cfg(not(target_arch = "wasm32"))]
            key_vault: None,
        }
    }

    /// Attach a native on-disk [`KeyStorage`] (`<dir>/<sanitized_jid>.key` and `.secondary.keys`)
    /// so key persistence stays 100% byte-compatible with existing desktop clients.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_key_storage(self, storage: KeyStorage) -> Self {
        self.with_key_vault(Arc::new(storage))
    }

    /// Attach any pluggable native [`KeyVaultBackend`] (such as Tauri's OS-keychain-backed
    /// `<app_data>/openpgp/<jid>.tsk.asc` storage adapter).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_key_vault(mut self, vault: Arc<dyn KeyVaultBackend>) -> Self {
        self.keychain_backed = vault.is_account_keychain_backed(&self.account_jid);
        self.key_vault = Some(vault);
        self
    }

    pub fn account_jid(&self) -> &str {
        &self.account_jid
    }

    pub fn primary_key(&self) -> Option<&KeyBundle> {
        self.primary_key.as_ref()
    }

    pub fn secondary_keys(&self) -> &[KeyBundle] {
        &self.secondary_keys
    }

    /// Returns true if `fingerprint` (case-insensitive) belongs to a known primary/secondary
    /// key of `self.account_jid` (when `jid == self.account_jid`) or a cached peer certificate
    /// of `jid`. Used to bind OX edits/retractions cryptographically to the original author
    /// across legitimate key rotations while blocking cross-author MUC nick reuse forgery.
    pub fn fingerprint_belongs_to_jid(&self, jid: &str, fingerprint: &str) -> bool {
        let bare = canonical_bare_jid(jid);
        let fp_upper = fingerprint.trim().to_ascii_uppercase();
        if fp_upper.is_empty() {
            return false;
        }
        if bare == self.account_jid {
            if self
                .primary_key
                .as_ref()
                .is_some_and(|k| k.fingerprint.eq_ignore_ascii_case(&fp_upper))
            {
                return true;
            }
            if self
                .secondary_keys
                .iter()
                .any(|k| k.fingerprint.eq_ignore_ascii_case(&fp_upper))
            {
                return true;
            }
        }
        self.peer_certs
            .get(&bare)
            .is_some_and(|certs| certs.iter().any(|c| c.fingerprint.eq_ignore_ascii_case(&fp_upper)))
    }

    pub fn trust_records(&self) -> &TrustRecordsData {
        &self.trust_records
    }

    pub fn trust_verdict(&self) -> &TrustStateVerdict {
        &self.trust_verdict
    }

    /// Returns `true` when the local trust-state integrity seal is `Compromised`.
    pub fn is_trust_state_compromised(&self) -> bool {
        self.trust_verdict.status == TrustStateStatus::Compromised
    }

    /// Returns `true` once cross-device verification sets v1 (`urn:xmpp:fluux:verifications:1`)
    /// have been adopted so callers never revert to legacy v0.
    pub fn is_sets_adopted(&self) -> bool {
        self.trust_records.sets_adopted
    }

    /// Mark `peer_jid`'s discovered OpenPGP keyset as incomplete (e.g. a PEP fetch failed with
    /// a transient or server error) so outbound encryption fails closed until a complete refresh.
    pub fn mark_peer_keyset_incomplete(&mut self, peer_jid: &str) {
        let peer = canonical_bare_jid(peer_jid);
        if !peer.is_empty() {
            self.incomplete_peer_keysets.insert(peer);
        }
    }

    /// Clear the incomplete-keyset marker for `peer_jid` after a complete PEP refresh succeeds.
    pub fn clear_peer_keyset_incomplete(&mut self, peer_jid: &str) {
        let peer = canonical_bare_jid(peer_jid);
        self.incomplete_peer_keysets.remove(&peer);
    }

    /// Returns `true` when `peer_jid`'s last OpenPGP key discovery was incomplete.
    pub fn is_peer_keyset_incomplete(&self, peer_jid: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        self.incomplete_peer_keysets.contains(&peer)
    }

    /// Record that `peer_jid` was explicitly confirmed by PEP (`item-not-found` / empty list)
    /// to have no published OpenPGP keys (allowing MUC fan-out to skip them while still failing
    /// closed on incomplete discovery or 1:1 DMs).
    pub fn mark_peer_confirmed_no_keys(&mut self, peer_jid: &str) {
        let peer = canonical_bare_jid(peer_jid);
        if !peer.is_empty() {
            if self.confirmed_no_key_peers.len() >= MAX_NEGATIVE_PEER_CACHE_ENTRIES
                && !self.confirmed_no_key_peers.contains(&peer)
            {
                let _ = self.confirmed_no_key_peers.pop_first();
            }
            self.confirmed_no_key_peers.insert(peer);
        }
    }

    /// Clear the confirmed-no-keys marker for `peer_jid`.
    pub fn clear_peer_confirmed_no_keys(&mut self, peer_jid: &str) {
        let peer = canonical_bare_jid(peer_jid);
        self.confirmed_no_key_peers.remove(&peer);
    }

    /// Returns `true` when `peer_jid` is explicitly confirmed without published OpenPGP keys.
    pub fn is_peer_confirmed_no_keys(&self, peer_jid: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        self.confirmed_no_key_peers.contains(&peer)
    }

    /// Invalidate cached peer key freshness across all peers (e.g. on non-resumed XMPP reconnect)
    /// so the next outbound encrypted send refreshes PEP keys before encrypting.
    pub fn invalidate_all_peer_key_freshness(&mut self) {
        self.fresh_peer_keys.clear();
    }

    /// Invalidate cached peer key freshness for a single `peer_jid`.
    pub fn invalidate_peer_key_freshness(&mut self, peer_jid: &str) {
        let peer = canonical_bare_jid(peer_jid);
        self.fresh_peer_keys.remove(&peer);
    }

    /// Mark `peer_jid`'s cached OpenPGP keys as freshly verified against live PEP in this session.
    pub fn mark_peer_key_fresh(&mut self, peer_jid: &str) {
        let peer = canonical_bare_jid(peer_jid);
        if !peer.is_empty() {
            self.fresh_peer_keys.insert(peer);
        }
    }

    /// Returns `true` if `peer_jid`'s cached OpenPGP keys were freshly synced in this connection.
    pub fn is_peer_key_fresh(&self, peer_jid: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        self.fresh_peer_keys.contains(&peer)
    }

    pub fn mark_published_on_server(&mut self, published: bool) {
        self.published_on_server = published;
    }

    pub fn is_locked(&self) -> bool {
        self.is_locked
    }

    pub fn own_key_conflict(&self) -> Option<&OwnKeyConflictInfo> {
        self.own_key_conflict.as_ref()
    }

    pub fn set_own_key_conflict(&mut self, conflict: Option<OwnKeyConflictInfo>) {
        self.own_key_conflict = conflict;
    }

    /// Consume and return whether `trust_records.pqc_peers` changed since the last status emit.
    pub fn take_pqc_pins_changed(&mut self) -> bool {
        std::mem::replace(&mut self.pqc_pins_changed, false)
    }

    /// Snapshot of public key material, secondary vault, trust verdict, and PQC pins.
    pub fn account_status(&self) -> OpenPgpAccountStatus {
        let pqc_pinned_peers = self
            .trust_records
            .pqc_peers_map()
            .keys()
            .cloned()
            .collect();
        let keychain_backed = self
            .primary_key
            .as_ref()
            .map(|k| k.keychain_backed)
            .unwrap_or(self.keychain_backed);
        OpenPgpAccountStatus {
            has_key: self.primary_key.is_some(),
            primary_key: self.primary_key.as_ref().map(PublicKeyInfo::from),
            secondary_keys: self
                .secondary_keys
                .iter()
                .map(SecondaryKeyInfo::from)
                .collect(),
            trust_verdict: self.trust_verdict.clone(),
            published_on_server: self.published_on_server,
            pqc_pinned_peers,
            is_locked: self.is_locked,
            locked_fingerprint: self.locked_fingerprint.clone(),
            own_key_conflict: self.own_key_conflict.clone(),
            keychain_backed,
            recovery_needed: self.recovery_needed,
        }
    }

    /// Export our active public key in ASCII-armored form.
    pub fn export_public_key(&self) -> CoreResult<String> {
        let primary = self
            .primary_key
            .as_ref()
            .ok_or_else(|| CoreError::OpenPgp("no primary OpenPGP key loaded".into()))?;
        Ok(primary.public_armored.clone())
    }

    /// Hydrate local secret keys, cached peer certificates, trust records, and verify the
    /// trust-state integrity seal from `store` (and native `KeyVaultBackend` if configured).
    pub async fn load_from_store(&mut self, store: &dyn AccountStore) -> CoreResult<()> {
        // 1. Load primary & secondary secret keys (offloading Argon2id unlock on native).
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(vault) = self.key_vault.clone() {
            self.keychain_backed = vault.is_account_keychain_backed(&self.account_jid);
            let jid = self.account_jid.clone();
            let (primary_res, secondaries_res) = run_blocking_crypto(
                "openpgp vault load task failed",
                move || {
                    let primary = vault.load_primary(&jid);
                    let secondaries = vault.load_secondary(&jid);
                    (primary, secondaries)
                },
            )
            .await?;
            match primary_res {
                Ok(Some(primary)) => {
                    self.keychain_backed = primary.keychain_backed;
                    self.primary_key = Some(primary);
                    self.is_locked = false;
                    self.recovery_needed = false;
                    self.locked_fingerprint = None;
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        account = %self.account_jid,
                        error = %err,
                        "native OpenPGP primary key load failed; marking vault locked so XMPP login and recovery remain available"
                    );
                    self.primary_key = None;
                    self.is_locked = true;
                    self.recovery_needed = true;
                    self.locked_fingerprint = None;
                }
            }
            match secondaries_res {
                Ok(secondaries) => {
                    if !secondaries.is_empty() {
                        self.secondary_keys = secondaries;
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        account = %self.account_jid,
                        error = %err,
                        "native OpenPGP secondary keys load failed; continuing without archived secondary keys"
                    );
                }
            }
        }

        if self.primary_key.is_none() && !self.is_locked {
            if let Some(bytes) = store.get_kv(KV_NS_OPENPGP_KEYS, KV_PRIMARY_KEY).await? {
                let armored = String::from_utf8(bytes)
                    .map_err(|e| CoreError::OpenPgp(format!("invalid UTF-8 in stored primary key: {e}")))?;
                let armored_owned = ZeroizingString::from(armored);
                let parsed = run_blocking_crypto("openpgp load primary key task failed", move || {
                    match parse_tsks_from_input(armored_owned.as_str(), "") {
                        Ok(bundles) => Ok(bundles),
                        Err(_) => Err(inspect_key_fingerprint(armored_owned.as_str()).ok()),
                    }
                })
                .await?;
                match parsed {
                    Ok(bundles) => {
                        if let Some(bundle) = bundles.into_iter().next() {
                            self.primary_key = Some(bundle);
                            self.is_locked = false;
                            self.recovery_needed = false;
                            self.locked_fingerprint = None;
                        }
                    }
                    Err(locked_fp) => {
                        // Secret key is passphrase-protected at rest (e.g. Web/WASM locked vault).
                        self.primary_key = None;
                        self.is_locked = true;
                        self.locked_fingerprint = locked_fp;
                    }
                }
            }
        }

        if self.secondary_keys.is_empty() && !self.is_locked {
            if let Some(bytes) = store.get_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS).await? {
                if let Ok(armoreds) = serde_json::from_slice::<Vec<String>>(&bytes) {
                    if !armoreds.is_empty() {
                        let (loaded, still_locked) = run_blocking_crypto(
                            "openpgp load secondary keys task failed",
                            move || {
                                let mut out = Vec::with_capacity(armoreds.len());
                                let mut locked_out: Vec<(Option<String>, String)> = Vec::new();
                                for armored in armoreds {
                                    if let Ok(mut bundles) = parse_tsks_from_input(&armored, "") {
                                        if let Some(b) = bundles.drain(..).next() {
                                            out.push(b);
                                            continue;
                                        }
                                    }
                                    let fp_opt = inspect_key_fingerprint(&armored).ok();
                                    locked_out.push((fp_opt, armored));
                                }
                                (out, locked_out)
                            },
                        )
                        .await?;
                        self.secondary_keys = loaded;
                        for (fp_opt, armored) in still_locked {
                            self.preserve_locked_secondary_armor(fp_opt, armored);
                        }
                    }
                }
            }
        }

        // 2. Hydrate all cached peer OpenPGP certificates from store so startup snapshots
        // and signature verification work immediately without redundant PEP round-trips.
        self.peer_certs_checked_empty.clear();
        let cached_certs = store.list_all_peer_certs().await?;
        let mut grouped: BTreeMap<String, Vec<PeerCertCacheRecord>> = BTreeMap::new();
        for cert in cached_certs {
            let peer = canonical_bare_jid(&cert.peer_jid);
            grouped.entry(peer).or_default().push(cert);
        }
        for (peer, certs) in grouped {
            self.peer_certs.insert(peer, certs);
        }

        // 3. Load trust records and verify trust-state seal v2.
        self.trust_verdict = self.verify_trust_seal(store).await?;
        self.loaded = true;
        Ok(())
    }

    /// Ensure state has been loaded at least once from `store`.
    pub async fn ensure_loaded(&mut self, store: &dyn AccountStore) -> CoreResult<()> {
        if !self.loaded {
            self.load_from_store(store).await?;
        }
        Ok(())
    }

    /// Persist primary and secondary keys to native `KeyVaultBackend` (when configured) or to `KV_NS_OPENPGP_KEYS`
    /// (encrypting secret key material with `storage_passphrase` when set for Web/WASM IndexedDB persistence).
    async fn save_keys_to_store(&mut self, store: &dyn AccountStore) -> CoreResult<()> {
        #[cfg(not(target_arch = "wasm32"))]
        let mut persisted_to_disk = false;
        #[cfg(target_arch = "wasm32")]
        let persisted_to_disk = false;
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(vault) = self.key_vault.clone() {
            let jid = self.account_jid.clone();
            let primary_armor = self
                .primary_key
                .as_ref()
                .map(|p| p.secret_armored.as_str().to_owned());
            let sec_armors: Vec<String> = self
                .secondary_keys
                .iter()
                .map(|k| k.secret_armored.as_str().to_owned())
                .collect();
            let backed = run_blocking_crypto(
                "openpgp vault save task failed",
                move || -> CoreResult<Option<bool>> {
                    let backed = if let Some(ref pa) = primary_armor {
                        Some(vault.save_primary(&jid, pa)?)
                    } else {
                        None
                    };
                    let sec_refs: Vec<&str> = sec_armors.iter().map(String::as_str).collect();
                    vault.save_secondary(&jid, &sec_refs)?;
                    Ok(backed)
                },
            )
            .await??;
            if let (Some(ref mut primary), Some(b)) = (&mut self.primary_key, backed) {
                primary.keychain_backed = b;
                self.keychain_backed = b;
            }
            persisted_to_disk = true;
        }

        if !persisted_to_disk {
            let pass_opt = self
                .storage_passphrase
                .as_ref()
                .filter(|s| !s.as_str().is_empty())
                .cloned();
            let (primary_to_store, mut sec_armors) = if let Some(pw) = pass_opt {
                let primary_secret = self
                    .primary_key
                    .as_ref()
                    .map(|p| ZeroizingString::from(p.secret_armored.as_str()));
                let sec_secrets: Vec<ZeroizingString> = self
                    .secondary_keys
                    .iter()
                    .map(|k| ZeroizingString::from(k.secret_armored.as_str()))
                    .collect();
                run_blocking_crypto(
                    "openpgp lock stored keys task failed",
                    move || -> CoreResult<(Option<String>, Vec<String>)> {
                        let primary_locked = match primary_secret {
                            Some(s) => Some(lock_secret_key(s.as_str(), pw.as_str())?),
                            None => None,
                        };
                        let mut locked_secs = Vec::with_capacity(sec_secrets.len());
                        for s in sec_secrets {
                            locked_secs.push(lock_secret_key(s.as_str(), pw.as_str())?);
                        }
                        Ok((primary_locked, locked_secs))
                    },
                )
                .await??
            } else {
                let primary_plain = self
                    .primary_key
                    .as_ref()
                    .map(|p| p.secret_armored.as_str().to_owned());
                let sec_plain: Vec<String> = self
                    .secondary_keys
                    .iter()
                    .map(|k| k.secret_armored.as_str().to_owned())
                    .collect();
                (primary_plain, sec_plain)
            };
            for (fp_opt, armored) in &self.preserved_locked_secondary_armors {
                let dup_primary = fp_opt.as_deref().is_some_and(|fp| {
                    self.primary_key
                        .as_ref()
                        .is_some_and(|p| fingerprints_equal(&p.fingerprint, fp))
                });
                let dup_secondary = fp_opt.as_deref().is_some_and(|fp| {
                    self.secondary_keys
                        .iter()
                        .any(|k| fingerprints_equal(&k.fingerprint, fp))
                });
                if !dup_primary && !dup_secondary && !sec_armors.iter().any(|s| s == armored) {
                    sec_armors.push(armored.clone());
                }
            }
            if let Some(to_store) = primary_to_store {
                store
                    .put_kv(KV_NS_OPENPGP_KEYS, KV_PRIMARY_KEY, to_store.as_bytes())
                    .await?;
            }
            let serialized = serde_json::to_vec(&sec_armors)?;
            store
                .put_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS, &serialized)
                .await?;
        }
        Ok(())
    }

    /// Persist `self.trust_records` to `KV_NS_OPENPGP_TRUST` and seal under our primary key if available.
    ///
    /// Never silently promotes an already-`Compromised` trust state back to `Sealed`; use
    /// [`Self::reseal_trust_state`] after explicit user review to clear `Compromised`.
    pub async fn save_and_seal_trust_state(
        &mut self,
        store: &dyn AccountStore,
    ) -> CoreResult<TrustStateVerdict> {
        self.save_and_seal_trust_state_inner(store, false).await
    }

    async fn save_and_seal_trust_state_inner(
        &mut self,
        store: &dyn AccountStore,
        force_reseal: bool,
    ) -> CoreResult<TrustStateVerdict> {
        let raw_records = serialize_trust_records(&self.trust_records)?;
        store
            .put_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY, &raw_records)
            .await?;

        if self.trust_verdict.status == TrustStateStatus::Compromised && !force_reseal {
            let _ = store
                .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
                .await?;
            store
                .put_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_WRITTEN_STORAGE_KEY, b"1")
                .await?;
            return Ok(self.trust_verdict.clone());
        }

        if let Some(ref primary) = self.primary_key {
            let sealed_at = now_utc().to_rfc3339_opts(SecondsFormat::Secs, true);
            let records_clone = self.trust_records.clone();
            let secret_clone = primary.secret_armored.clone();
            let public_clone = primary.public_armored.clone();
            let seal_armored = run_blocking_crypto("seal_trust_state", move || {
                seal_trust_state_armored(
                    &records_clone,
                    secret_clone.as_str(),
                    &public_clone,
                    sealed_at,
                )
            })
            .await??;
            store
                .put_kv(
                    KV_NS_OPENPGP_TRUST,
                    TRUST_SEAL_STORAGE_KEY,
                    seal_armored.as_bytes(),
                )
                .await?;
            store
                .put_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_WRITTEN_STORAGE_KEY, b"1")
                .await?;
            self.trust_verdict = TrustStateVerdict {
                status: TrustStateStatus::Sealed,
                details: None,
            };
        } else {
            self.trust_verdict = TrustStateVerdict {
                status: TrustStateStatus::PendingSeal,
                details: None,
            };
        }
        Ok(self.trust_verdict.clone())
    }

    /// Reconcile trust-state seal after a primary key change (`generate_or_upgrade_key_with_passphrase`,
    /// `promote_secondary_key`, `import_secret_key`, or `restore_backup_armored`).
    ///
    /// Re-seals only when the previous trust state was already verified intact with a loaded key,
    /// OR when verifying against storage returns `Uninitialized`/`PendingSeal`. NEVER silently
    /// promotes a `Compromised` trust state to `Sealed`.
    async fn reconcile_trust_seal_after_primary_key_change(
        &mut self,
        had_verified_intact_trust: bool,
        store: &dyn AccountStore,
    ) -> CoreResult<TrustStateVerdict> {
        if had_verified_intact_trust {
            return self.save_and_seal_trust_state_inner(store, true).await;
        }
        let verdict = self.verify_trust_seal(store).await?;
        if matches!(
            verdict.status,
            TrustStateStatus::Uninitialized | TrustStateStatus::PendingSeal
        ) {
            return self.save_and_seal_trust_state_inner(store, false).await;
        }
        Ok(verdict)
    }

    /// Re-read trust records & trust seal v2 from `store` and verify cryptographic integrity.
    ///
    /// Any out-of-band modification of trust decisions, account holds, or `pqcPeers` in storage
    /// yields [`TrustStateStatus::Compromised`].
    pub async fn verify_trust_seal(
        &mut self,
        store: &dyn AccountStore,
    ) -> CoreResult<TrustStateVerdict> {
        if let Some(bytes) = store
            .get_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY)
            .await?
        {
            if let Some(parsed) = parse_trust_records(&bytes) {
                self.trust_records = parsed;
            } else {
                self.trust_verdict = TrustStateVerdict {
                    status: TrustStateStatus::Compromised,
                    details: Some(vec!["Stored trust records JSON is corrupted".into()]),
                };
                return Ok(self.trust_verdict.clone());
            }
        }

        let seal_bytes = store
            .get_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
            .await?;
        let seal_str = seal_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok());
        let seal_written = store
            .get_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_WRITTEN_STORAGE_KEY)
            .await?
            .is_some();

        let Some(ref primary) = self.primary_key else {
            let has_state = !self.trust_records.decisions().is_empty()
                || !self.trust_records.pqc_peers_map().is_empty()
                || !self.trust_records.account_holds_map().is_empty()
                || seal_str.is_some()
                || seal_written;
            self.trust_verdict = TrustStateVerdict {
                status: if has_state {
                    TrustStateStatus::AwaitingKey
                } else {
                    TrustStateStatus::Uninitialized
                },
                details: None,
            };
            return Ok(self.trust_verdict.clone());
        };

        let secret_owned: Vec<ZeroizingString> = self
            .primary_key
            .iter()
            .chain(self.secondary_keys.iter())
            .map(|k| k.secret_armored.clone())
            .collect();
        let seal_owned = seal_str.map(str::to_owned);
        let records_clone = self.trust_records.clone();
        let pub_clone = primary.public_armored.clone();
        let fp_clone = primary.fingerprint.clone();
        let verdict = run_blocking_crypto("verify_trust_seal", move || {
            let secret_refs: Vec<&str> = secret_owned.iter().map(|s| s.as_str()).collect();
            verify_trust_state_seal_armored(
                seal_owned.as_deref(),
                seal_written,
                &records_clone,
                &secret_refs,
                &pub_clone,
                &fp_clone,
            )
        })
        .await?;
        self.trust_verdict = verdict.clone();
        Ok(verdict)
    }

    /// Generate a fresh key (or upgrade an existing key to a stronger profile such as `V6Pqc`),
    /// archiving the previous primary key into the decrypt-only secondary vault so MAM history stays readable.
    pub async fn generate_or_upgrade_key(
        &mut self,
        profile: KeyProfile,
        store: &dyn AccountStore,
    ) -> CoreResult<PublicKeyInfo> {
        self.generate_or_upgrade_key_with_passphrase(profile, None, store)
            .await
    }

    /// Generate or upgrade the account's primary key, optionally encrypting persisted KV keys
    /// at rest with `passphrase` when no native `KeyVaultBackend` is configured (Web/WASM IndexedDB).
    pub async fn generate_or_upgrade_key_with_passphrase(
        &mut self,
        profile: KeyProfile,
        passphrase: Option<&str>,
        store: &dyn AccountStore,
    ) -> CoreResult<PublicKeyInfo> {
        self.ensure_loaded(store).await?;
        if self.is_locked {
            return Err(CoreError::OpenPgp(
                "OpenPGP vault is locked; unlock or delete identity before generating a new key"
                    .into(),
            ));
        }
        if let Some(pw) = passphrase.filter(|s| !s.is_empty()) {
            self.storage_passphrase = Some(ZeroizingString::from(pw));
        }
        let uid = format!("xmpp:{}", self.account_jid);
        #[cfg(not(target_arch = "wasm32"))]
        let new_bundle =
            run_blocking_crypto("openpgp keygen task failed", move || generate_key(&uid, profile))
                .await??;
        #[cfg(target_arch = "wasm32")]
        let new_bundle = generate_key(&uid, profile)?;

        let had_verified_intact_trust = self.primary_key.is_some()
            && matches!(
                self.trust_verdict.status,
                TrustStateStatus::Sealed | TrustStateStatus::PendingSeal
            );
        if let Some(old_primary) = self.primary_key.take() {
            if !fingerprints_equal(&old_primary.fingerprint, &new_bundle.fingerprint)
                && !self
                    .secondary_keys
                    .iter()
                    .any(|k| fingerprints_equal(&k.fingerprint, &old_primary.fingerprint))
            {
                self.secondary_keys.push(old_primary);
            }
        }
        self.primary_key = Some(new_bundle);
        self.published_on_server = false;
        self.is_locked = false;
        self.recovery_needed = false;
        self.locked_fingerprint = None;
        self.own_key_conflict = None;
        self.save_keys_to_store(store).await?;
        let _ = self
            .reconcile_trust_seal_after_primary_key_change(had_verified_intact_trust, store)
            .await?;
        let info = PublicKeyInfo::from(
            self.primary_key
                .as_ref()
                .expect("primary_key just assigned"),
        );
        Ok(info)
    }

    /// Generate a fresh primary key (alias for rotating the primary identity key), archiving the
    /// previous primary key into the decrypt-only secondary vault so MAM history stays readable.
    pub async fn rotate_primary_key(
        &mut self,
        profile: KeyProfile,
        store: &dyn AccountStore,
    ) -> CoreResult<PublicKeyInfo> {
        self.ensure_loaded(store).await?;
        if self.is_locked {
            return Err(CoreError::OpenPgp(
                "OpenPGP vault is locked; unlock before modifying keys".into(),
            ));
        }
        self.generate_or_upgrade_key(profile, store).await
    }

    /// Remove an archived decrypt-only secondary key by fingerprint.
    /// Returns `true` if a matching secondary key existed and was removed.
    pub async fn remove_secondary_key(
        &mut self,
        fingerprint: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<bool> {
        self.ensure_loaded(store).await?;
        if self.is_locked {
            return Err(CoreError::OpenPgp(
                "OpenPGP vault is locked; unlock before modifying keys".into(),
            ));
        }
        let before = self.secondary_keys.len();
        self.secondary_keys
            .retain(|k| !fingerprints_equal(&k.fingerprint, fingerprint));
        let before_preserved = self.preserved_locked_secondary_armors.len();
        self.preserved_locked_secondary_armors.retain(|(fp_opt, _)| {
            !fp_opt
                .as_deref()
                .is_some_and(|fp| fingerprints_equal(fp, fingerprint))
        });
        let removed = self.secondary_keys.len() < before
            || self.preserved_locked_secondary_armors.len() < before_preserved;
        if removed {
            self.save_keys_to_store(store).await?;
        }
        Ok(removed)
    }

    /// Promote an archived secondary key (matched by `fingerprint`) to become the active primary key,
    /// archiving the previous primary key into the secondary vault and re-sealing trust state.
    pub async fn promote_secondary_key(
        &mut self,
        fingerprint: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<PublicKeyInfo> {
        self.ensure_loaded(store).await?;
        if self.is_locked {
            return Err(CoreError::OpenPgp(
                "OpenPGP vault is locked; unlock before modifying keys".into(),
            ));
        }
        let idx = self
            .secondary_keys
            .iter()
            .position(|k| fingerprints_equal(&k.fingerprint, fingerprint))
            .ok_or_else(|| {
                CoreError::InvalidArgument(format!(
                    "secondary key '{fingerprint}' not found for {}",
                    self.account_jid
                ))
            })?;
        let had_verified_intact_trust = self.primary_key.is_some()
            && matches!(
                self.trust_verdict.status,
                TrustStateStatus::Sealed | TrustStateStatus::PendingSeal
            );
        let promoted = self.secondary_keys.remove(idx);
        if let Some(old_primary) = self.primary_key.take() {
            if !fingerprints_equal(&old_primary.fingerprint, &promoted.fingerprint) {
                self.push_secondary_dedup(old_primary);
            }
        }
        self.primary_key = Some(promoted);
        self.published_on_server = false;
        self.is_locked = false;
        self.recovery_needed = false;
        self.locked_fingerprint = None;
        self.own_key_conflict = None;
        self.save_keys_to_store(store).await?;
        let _ = self
            .reconcile_trust_seal_after_primary_key_change(had_verified_intact_trust, store)
            .await?;
        let info = PublicKeyInfo::from(
            self.primary_key
                .as_ref()
                .expect("primary_key just promoted"),
        );
        Ok(info)
    }

    /// Export a passphrase-locked ASCII-armored secret key (`PGP PRIVATE KEY BLOCK`).
    /// When `fingerprint` is `None`, exports the active primary key; otherwise matches the primary
    /// or any secondary key by fingerprint.
    pub fn export_secret_key(
        &self,
        fingerprint: Option<&str>,
        passphrase: &str,
    ) -> CoreResult<String> {
        if passphrase.trim().is_empty() {
            return Err(CoreError::InvalidArgument(
                "passphrase is required to export a secret key".into(),
            ));
        }
        let target: &KeyBundle = match fingerprint {
            None => self
                .primary_key
                .as_ref()
                .ok_or_else(|| CoreError::OpenPgp("no primary OpenPGP key loaded".into()))?,
            Some(fp) => {
                if let Some(ref p) = self.primary_key {
                    if fingerprints_equal(&p.fingerprint, fp) {
                        p
                    } else {
                        self.secondary_keys
                            .iter()
                            .find(|k| fingerprints_equal(&k.fingerprint, fp))
                            .ok_or_else(|| {
                                CoreError::InvalidArgument(format!(
                                    "no local secret key matches fingerprint '{fp}'"
                                ))
                            })?
                    }
                } else {
                    self.secondary_keys
                        .iter()
                        .find(|k| fingerprints_equal(&k.fingerprint, fp))
                        .ok_or_else(|| {
                            CoreError::InvalidArgument(format!(
                                "no local secret key matches fingerprint '{fp}'"
                            ))
                        })?
                }
            }
        };
        Ok(lock_secret_key(target.secret_armored.as_str(), passphrase)?)
    }

    /// Async non-blocking variant of [`Self::export_secret_key`] offloading Argon2id key locking
    /// to a blocking thread pool on native targets.
    pub async fn export_secret_key_async(
        &self,
        fingerprint: Option<&str>,
        passphrase: &str,
    ) -> CoreResult<String> {
        if passphrase.trim().is_empty() {
            return Err(CoreError::InvalidArgument(
                "passphrase is required to export a secret key".into(),
            ));
        }
        let target_armor = match fingerprint {
            None => self
                .primary_key
                .as_ref()
                .ok_or_else(|| CoreError::OpenPgp("no primary key to export".into()))?
                .secret_armored
                .as_str()
                .to_owned(),
            Some(fp) => {
                if let Some(ref p) = self.primary_key {
                    if fingerprints_equal(&p.fingerprint, fp) {
                        p.secret_armored.as_str().to_owned()
                    } else {
                        self.secondary_keys
                            .iter()
                            .find(|k| fingerprints_equal(&k.fingerprint, fp))
                            .ok_or_else(|| {
                                CoreError::InvalidArgument(format!(
                                    "no local secret key matches fingerprint '{fp}'"
                                ))
                            })?
                            .secret_armored
                            .as_str()
                            .to_owned()
                    }
                } else {
                    self.secondary_keys
                        .iter()
                        .find(|k| fingerprints_equal(&k.fingerprint, fp))
                        .ok_or_else(|| {
                            CoreError::InvalidArgument(format!(
                                "no local secret key matches fingerprint '{fp}'"
                            ))
                        })?
                        .secret_armored
                        .as_str()
                        .to_owned()
                }
            }
        };
        let secret_owned = ZeroizingString::from(target_armor);
        let pass_owned = ZeroizingString::from(passphrase);
        run_blocking_crypto("openpgp export_secret_key task failed", move || {
            lock_secret_key(secret_owned.as_str(), pass_owned.as_str())
        })
        .await?
        .map_err(CoreError::from)
    }

    /// Unlock persisted secret keys using `passphrase` (Web passphrase/Passkey vault or native vault)
    /// and re-verify the trust-state integrity seal.
    pub async fn unlock_with_passphrase(
        &mut self,
        passphrase: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<OpenPgpAccountStatus> {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(vault) = self.key_vault.clone() {
            self.keychain_backed = vault.is_account_keychain_backed(&self.account_jid);
            let jid = self.account_jid.clone();
            let should_retry_refusal = self.recovery_needed;
            let (primary_opt, secondaries) = run_blocking_crypto(
                "openpgp unlock task failed",
                move || -> CoreResult<_> {
                    if should_retry_refusal {
                        let _ = vault.retry_refused_access(&jid)?;
                    }
                    let primary = vault.load_primary(&jid)?;
                    let secondaries = if primary.is_some() {
                        match vault.load_secondary(&jid) {
                            Ok(secs) => secs,
                            Err(err) => {
                                tracing::warn!(
                                    account = %jid,
                                    error = %err,
                                    "native OpenPGP secondary keys unlock failed; continuing with primary key"
                                );
                                Vec::new()
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    Ok((primary, secondaries))
                },
            )
            .await??;
            if let Some(primary) = primary_opt {
                self.keychain_backed = primary.keychain_backed;
                self.primary_key = Some(primary);
                self.secondary_keys = secondaries;
                self.is_locked = false;
                self.recovery_needed = false;
                self.locked_fingerprint = None;
                self.loaded = true;
                self.trust_verdict = self.verify_trust_seal(store).await?;
                return Ok(self.account_status());
            }
        }

        if let Some(bytes) = store.get_kv(KV_NS_OPENPGP_KEYS, KV_PRIMARY_KEY).await? {
            let armored = String::from_utf8(bytes).map_err(|e| {
                CoreError::OpenPgp(format!("invalid UTF-8 in stored primary key: {e}"))
            })?;
            let armored_owned = ZeroizingString::from(armored);
            let pass_owned = ZeroizingString::from(passphrase);
            let (bundles, matched_pw) = run_blocking_crypto(
                "openpgp unlock primary key task failed",
                move || -> CoreResult<(Vec<KeyBundle>, ZeroizingString)> {
                    let pw = pass_owned.as_str();
                    match parse_tsks_from_input(armored_owned.as_str(), pw) {
                        Ok(b) => Ok((b, ZeroizingString::from(pw))),
                        Err(first_err) => {
                            let trimmed = pw.trim();
                            if trimmed != pw {
                                match parse_tsks_from_input(armored_owned.as_str(), trimmed) {
                                    Ok(b) => Ok((b, ZeroizingString::from(trimmed))),
                                    Err(_) => Err(first_err.into()),
                                }
                            } else {
                                Err(first_err.into())
                            }
                        }
                    }
                },
            )
            .await??;
            let primary = bundles.into_iter().next().ok_or_else(|| {
                CoreError::OpenPgp("stored primary key contained no secret key packets".into())
            })?;
            self.primary_key = Some(primary);
            self.is_locked = false;
            self.recovery_needed = false;
            self.locked_fingerprint = None;
            if !matched_pw.as_str().is_empty() {
                self.storage_passphrase = Some(matched_pw);
            }
        } else if self.primary_key.is_none() {
            return Err(CoreError::OpenPgp(
                "no persisted OpenPGP key available to unlock".into(),
            ));
        } else {
            self.is_locked = false;
            self.recovery_needed = false;
            self.locked_fingerprint = None;
            if !passphrase.is_empty() {
                self.storage_passphrase = Some(ZeroizingString::from(passphrase));
            }
        }

        if let Some(bytes) = store.get_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS).await? {
            if let Ok(armoreds) = serde_json::from_slice::<Vec<String>>(&bytes) {
                if !armoreds.is_empty() {
                    let effective_pw = ZeroizingString::from(
                        self.storage_passphrase.as_deref().unwrap_or(passphrase),
                    );
                    let raw_pw = ZeroizingString::from(passphrase);
                    let (loaded, still_locked) = run_blocking_crypto(
                        "openpgp unlock secondary keys task failed",
                        move || {
                            let mut out = Vec::with_capacity(armoreds.len());
                            let mut locked_out: Vec<(Option<String>, String)> = Vec::new();
                            for armored in armoreds {
                                let parsed =
                                    parse_tsks_from_input(&armored, effective_pw.as_str())
                                        .or_else(|_| {
                                            if effective_pw.as_str() != raw_pw.as_str() {
                                                parse_tsks_from_input(&armored, raw_pw.as_str())
                                            } else {
                                                Err(anyhow::anyhow!(
                                                    "skip duplicate passphrase attempt"
                                                ))
                                            }
                                        })
                                        .or_else(|_| parse_tsks_from_input(&armored, ""));
                                if let Ok(mut bundles) = parsed {
                                    if let Some(b) = bundles.drain(..).next() {
                                        out.push(b);
                                        continue;
                                    }
                                }
                                let fp_opt = inspect_key_fingerprint(&armored).ok();
                                locked_out.push((fp_opt, armored));
                            }
                            (out, locked_out)
                        },
                    )
                    .await?;
                    self.secondary_keys = loaded;
                    self.preserved_locked_secondary_armors.retain(|(fp_opt, _)| {
                        let matches_primary = fp_opt.as_deref().is_some_and(|fp| {
                            self.primary_key
                                .as_ref()
                                .is_some_and(|p| fingerprints_equal(&p.fingerprint, fp))
                        });
                        let matches_secondary = fp_opt.as_deref().is_some_and(|fp| {
                            self.secondary_keys
                                .iter()
                                .any(|k| fingerprints_equal(&k.fingerprint, fp))
                        });
                        !matches_primary && !matches_secondary
                    });
                    for (fp_opt, armored) in still_locked {
                        self.preserve_locked_secondary_armor(fp_opt, armored);
                    }
                }
            }
        }

        self.loaded = true;
        self.trust_verdict = self.verify_trust_seal(store).await?;
        Ok(self.account_status())
    }

    /// Clear unlocked secret key material from memory (zeroizing on drop) without deleting
    /// persisted keys from disk/store, marking the provider as locked when a persisted key exists.
    pub async fn lock(&mut self, store: &dyn AccountStore) -> CoreResult<OpenPgpAccountStatus> {
        let had_in_memory = self.primary_key.is_some() || !self.secondary_keys.is_empty();
        if let Some(ref primary) = self.primary_key {
            self.locked_fingerprint = Some(primary.fingerprint.clone());
        }
        self.primary_key = None;
        self.secondary_keys.clear();
        self.preserved_locked_secondary_armors.clear();
        self.storage_passphrase = None;
        clear_cert_cache();
        let kv_primary = store.get_kv(KV_NS_OPENPGP_KEYS, KV_PRIMARY_KEY).await?;
        let has_kv = kv_primary.is_some();
        if self.locked_fingerprint.is_none() {
            if let Some(ref bytes) = kv_primary {
                if let Ok(armored) = std::str::from_utf8(bytes) {
                    self.locked_fingerprint = inspect_key_fingerprint(armored).ok();
                }
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        let has_vault = if had_in_memory || has_kv {
            false
        } else if let Some(vault) = self.key_vault.clone() {
            let jid = self.account_jid.clone();
            run_blocking_crypto("openpgp lock check failed", move || {
                vault.load_primary(&jid).ok().flatten().is_some()
            })
            .await
            .unwrap_or(false)
        } else {
            false
        };
        #[cfg(target_arch = "wasm32")]
        let has_vault = false;

        self.is_locked = had_in_memory || has_kv || has_vault || self.recovery_needed;
        if !self.is_locked {
            self.locked_fingerprint = None;
        }
        self.loaded = true;
        Ok(self.account_status())
    }

    /// Explicitly re-seal the current trust records under the active primary key (recovering
    /// from `PendingSeal` or `Compromised` after user review).
    pub async fn reseal_trust_state(
        &mut self,
        store: &dyn AccountStore,
    ) -> CoreResult<TrustStateVerdict> {
        self.ensure_loaded(store).await?;
        self.save_and_seal_trust_state_inner(store, true).await
    }

    /// Permanently erase persisted local OpenPGP identity keys (primary + secondary) from
    /// memory, `AccountStore` KV, and any configured native `KeyVaultBackend` / OS keychain.
    pub async fn delete_identity(
        &mut self,
        store: &dyn AccountStore,
    ) -> CoreResult<OpenPgpAccountStatus> {
        self.primary_key = None;
        self.secondary_keys.clear();
        self.preserved_locked_secondary_armors.clear();
        self.storage_passphrase = None;
        clear_cert_cache();
        self.is_locked = false;
        self.recovery_needed = false;
        self.locked_fingerprint = None;
        self.published_on_server = false;
        self.own_key_conflict = None;
        self.loaded = true;

        let _ = store.delete_kv(KV_NS_OPENPGP_KEYS, KV_PRIMARY_KEY).await?;
        let _ = store
            .delete_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS)
            .await?;

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(vault) = self.key_vault.clone() {
            let jid_owned = self.account_jid.clone();
            run_blocking_crypto("vault_forget", move || vault.forget(&jid_owned)).await??;
        }

        let _ = self.verify_trust_seal(store).await?;
        Ok(self.account_status())
    }

    /// Import legacy WebView `localStorage` OpenPGP trust records and optional ASCII-armored
    /// trust-state seal, merging without clobbering newer local decisions, then verify/reseal.
    pub async fn import_legacy_trust_state(
        &mut self,
        trust_records_json: Option<&str>,
        trust_seal_json: Option<&str>,
        trust_seal_written: bool,
        store: &dyn AccountStore,
    ) -> CoreResult<TrustStateVerdict> {
        self.ensure_loaded(store).await?;

        let imported_records: Option<TrustRecordsData> =
            if let Some(raw_json) = trust_records_json.map(str::trim).filter(|s| !s.is_empty()) {
                Some(parse_trust_records(raw_json.as_bytes()).ok_or_else(|| {
                    CoreError::InvalidArgument(
                        "invalid legacy trust_records_json (expected TrustRecordsData v1 JSON)"
                            .into(),
                    )
                })?)
            } else {
                None
            };
        let imported_seal = trust_seal_json.map(str::trim).filter(|s| !s.is_empty());

        // Security (P1-2): Unconditionally fail closed when legacy state indicates a trust seal
        // was previously written but the seal itself is missing (even when keyless or when local
        // decisions already exist).
        if imported_seal.is_none() && trust_seal_written {
            let _ = store
                .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
                .await?;
            store
                .put_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_WRITTEN_STORAGE_KEY, b"1")
                .await?;
            self.trust_verdict = TrustStateVerdict {
                status: TrustStateStatus::Compromised,
                details: Some(vec![
                    "Trust state seal was removed after previously being sealed".to_string(),
                ]),
            };
            return Ok(self.trust_verdict.clone());
        }

        let was_compromised = self.trust_verdict.status == TrustStateStatus::Compromised;
        if was_compromised {
            return Ok(self.trust_verdict.clone());
        }
        let had_existing_decisions = !self.trust_records.peers.is_empty()
            || self
                .trust_records
                .pqc_peers
                .as_ref()
                .is_some_and(|m| !m.is_empty())
            || self
                .trust_records
                .account_holds
                .as_ref()
                .is_some_and(|m| !m.is_empty());

        if self.primary_key.is_none() && had_existing_decisions && imported_seal.is_some() {
            return Err(CoreError::OpenPgp(
                "unlock primary key before merging sealed legacy trust state".into(),
            ));
        }

        // Security (P1-C / P1-B): Whenever our primary key is loaded and the legacy state carried a
        // trust seal, verify the imported legacy records against the imported seal BEFORE merging
        // or re-sealing — passing `seal_written = true` so any supplied tampered/garbage/foreign
        // seal ALWAYS evaluates to `Compromised` even if `records_to_verify` has empty decisions
        // and `trust_seal_written == false`!
        if let Some(ref primary) = self.primary_key {
            if imported_seal.is_some() {
                let records_to_verify = imported_records
                    .as_ref()
                    .unwrap_or(&self.trust_records)
                    .clone();
                let mut secret_owned: Vec<ZeroizingString> =
                    vec![primary.secret_armored.clone()];
                for sec in &self.secondary_keys {
                    secret_owned.push(sec.secret_armored.clone());
                }
                let seal_owned = imported_seal.map(str::to_owned);
                let pub_owned = primary.public_armored.clone();
                let fp_owned = primary.fingerprint.clone();
                let pre_verdict = run_blocking_crypto(
                    "verify legacy trust seal task failed",
                    move || {
                        let secret_refs: Vec<&str> =
                            secret_owned.iter().map(|s| s.as_str()).collect();
                        verify_trust_state_seal_armored(
                            seal_owned.as_deref(),
                            true,
                            &records_to_verify,
                            &secret_refs,
                            &pub_owned,
                            &fp_owned,
                        )
                    },
                )
                .await?;
                if pre_verdict.status == TrustStateStatus::Compromised {
                    let _ = store
                        .delete_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_STORAGE_KEY)
                        .await?;
                    store
                        .put_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_WRITTEN_STORAGE_KEY, b"1")
                        .await?;
                    self.trust_verdict = pre_verdict.clone();
                    return Ok(pre_verdict);
                }
            }
        }

        let mut merged_any = false;

        if let Some(imported) = imported_records {
            // Merge per-peer decisions without clobbering newer existing records.
            for (peer, fps) in imported.peers {
                let peer_bare = canonical_bare_jid(&peer);
                let target_map = self.trust_records.peers.entry(peer_bare).or_default();
                for (fp, rec) in fps {
                    let canon_fp = to_xep0373_fingerprint(&fp);
                    match target_map.get(&canon_fp) {
                        Some(existing) if existing.decided_at >= rec.decided_at => {}
                        _ => {
                            target_map.insert(canon_fp, rec);
                            merged_any = true;
                        }
                    }
                }
            }

            // Merge account holds (set union).
            if let Some(ref imp_holds) = imported.account_holds {
                let current_holds = self.trust_records.account_holds_map();
                let merged_holds = union_key_lists(&current_holds, imp_holds);
                if merged_holds != current_holds {
                    self.trust_records.account_holds = if merged_holds.is_empty() {
                        None
                    } else {
                        Some(merged_holds)
                    };
                    merged_any = true;
                }
            }

            // Merge PQC anti-downgrade pins (keep earliest observed timestamp).
            if let Some(ref imp_pqc) = imported.pqc_peers {
                let mut merged_pins = self.trust_records.pqc_peers_map();
                let before_pins = merged_pins.clone();
                for (peer, seen_at) in imp_pqc {
                    let peer_bare = canonical_bare_jid(peer);
                    merged_pins
                        .entry(peer_bare)
                        .and_modify(|existing| {
                            if seen_at < existing {
                                *existing = seen_at.clone();
                                merged_any = true;
                            }
                        })
                        .or_insert_with(|| {
                            merged_any = true;
                            seen_at.clone()
                        });
                }
                if merged_pins != before_pins {
                    self.pqc_pins_changed = true;
                }
                self.trust_records.pqc_peers = if merged_pins.is_empty() {
                    None
                } else {
                    Some(merged_pins)
                };
            }

            // Merge sync metadata & rejections.
            if imported.sync_version > self.trust_records.sync_version {
                self.trust_records.sync_version = imported.sync_version;
                merged_any = true;
            }
            if imported.sets_adopted && !self.trust_records.sets_adopted {
                self.trust_records.sets_adopted = true;
                merged_any = true;
            }
            for (peer, rejs) in imported.rejections {
                let peer_bare = canonical_bare_jid(&peer);
                let target = self.trust_records.rejections.entry(peer_bare).or_default();
                for rej in rejs {
                    if !target.iter().any(|e| {
                        fingerprints_equal(&e.fingerprint, &rej.fingerprint)
                            && e.code == rej.code
                            && e.observed_at == rej.observed_at
                    }) {
                        target.push(rej);
                        merged_any = true;
                    }
                }
            }
        }

        // Persist raw records first.
        if merged_any {
            let raw_records = serialize_trust_records(&self.trust_records)?;
            store
                .put_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY, &raw_records)
                .await?;
        }

        // Import legacy armored trust seal if provided and no existing local decisions existed yet
        // (replacing any empty initial seal written during key generation, unless already compromised).
        let mut stored_imported_seal = false;
        if !had_existing_decisions && !was_compromised {
            if let Some(seal_armored) = imported_seal {
                store
                    .put_kv(
                        KV_NS_OPENPGP_TRUST,
                        TRUST_SEAL_STORAGE_KEY,
                        seal_armored.as_bytes(),
                    )
                    .await?;
                store
                    .put_kv(KV_NS_OPENPGP_TRUST, TRUST_SEAL_WRITTEN_STORAGE_KEY, b"1")
                    .await?;
                stored_imported_seal = true;
            }
        }

        // Pure first-time import with a legacy seal, or an already-Compromised trust state:
        // ALWAYS verify fail-closed — NEVER silently promote Compromised back to Sealed!
        if self.primary_key.is_some() {
            if stored_imported_seal || was_compromised {
                return self.verify_trust_seal(store).await;
            }
            if merged_any {
                return self.save_and_seal_trust_state(store).await;
            }
        }

        self.verify_trust_seal(store).await
    }

    /// Compare local primary key against server-published `<public-keys-list>` metadata (and
    /// optionally the server-published armored public cert) to detect `"primary-mismatch"` or
    /// `"subkey-mismatch"` conflicts.
    pub fn evaluate_own_key_conflict(
        &mut self,
        server_entries: &[OxPublicKeyMetadata],
        server_pub_armored: Option<&str>,
    ) -> Option<OwnKeyConflictInfo> {
        let Some(ref primary) = self.primary_key else {
            self.own_key_conflict = None;
            self.published_on_server = false;
            return None;
        };
        if server_entries.is_empty() {
            self.own_key_conflict = None;
            self.published_on_server = false;
            return None;
        }
        let local_fp = to_xep0373_fingerprint(&primary.fingerprint);
        let matched = server_entries
            .iter()
            .find(|e| fingerprints_equal(&e.fingerprint, &local_fp));
        let conflict = match matched {
            None => {
                let first = &server_entries[0];
                Some(OwnKeyConflictInfo {
                    kind: "primary-mismatch".into(),
                    local_fingerprint: local_fp,
                    published_fingerprint: to_xep0373_fingerprint(&first.fingerprint),
                    published_date: (!first.date.is_empty()).then(|| first.date.clone()),
                })
            }
            Some(entry) => {
                let subkey_mismatch = server_pub_armored
                    .and_then(|arm| {
                        let srv = validate_cert(arm).ok()?;
                        let loc = validate_cert(&primary.public_armored).ok()?;
                        let srv_subs: BTreeSet<String> = srv
                            .subkey_fingerprints
                            .into_iter()
                            .map(|f| to_xep0373_fingerprint(&f))
                            .collect();
                        let loc_subs: BTreeSet<String> = loc
                            .subkey_fingerprints
                            .into_iter()
                            .map(|f| to_xep0373_fingerprint(&f))
                            .collect();
                        Some(srv_subs != loc_subs)
                    })
                    .unwrap_or(false);
                if subkey_mismatch {
                    Some(OwnKeyConflictInfo {
                        kind: "subkey-mismatch".into(),
                        local_fingerprint: local_fp,
                        published_fingerprint: to_xep0373_fingerprint(&entry.fingerprint),
                        published_date: (!entry.date.is_empty()).then(|| entry.date.clone()),
                    })
                } else {
                    None
                }
            }
        };
        self.published_on_server = matched.is_some() && conflict.is_none();
        self.own_key_conflict = conflict.clone();
        conflict
    }

    /// Build a PEP publish IQ replacing own `urn:xmpp:openpgp:0:public-keys` list with `entries`.
    pub fn build_publish_public_keys_list_iq(&self, entries: &[OxPublicKeyMetadata]) -> Element {
        let list_opts = public_keys_list_publish_options();
        build_pep_publish_iq(
            ns::OPENPGP_PUBLIC_KEYS,
            Some("current"),
            build_ox_public_keys_list(entries),
            Some(&list_opts),
            None,
        )
    }

    /// Rotate the active encryption subkey on the primary key while keeping retired subkeys
    /// in the secret bundle for historical decryption.
    pub async fn rotate_encryption_subkey(
        &mut self,
        store: &dyn AccountStore,
    ) -> CoreResult<PublicKeyInfo> {
        self.ensure_loaded(store).await?;
        let current_secret = ZeroizingString::from(
            self.primary_key
                .as_ref()
                .ok_or_else(|| CoreError::OpenPgp("no primary key to rotate".into()))?
                .secret_armored
                .as_str(),
        );
        let rotated = run_blocking_crypto("openpgp subkey rotation task failed", move || {
            rotate_encryption_subkey(current_secret.as_str())
        })
        .await??;
        self.primary_key = Some(rotated);
        self.published_on_server = false;
        self.own_key_conflict = None;
        self.save_keys_to_store(store).await?;
        let info = PublicKeyInfo::from(
            self.primary_key
                .as_ref()
                .expect("primary_key just rotated"),
        );
        Ok(info)
    }

    /// Import an armored secret key block (or passphrase-protected backup) as either primary or secondary key.
    pub async fn import_secret_key(
        &mut self,
        armored_or_backup: &str,
        passphrase: &str,
        as_secondary: bool,
        store: &dyn AccountStore,
    ) -> CoreResult<PublicKeyInfo> {
        self.ensure_loaded(store).await?;
        if as_secondary && self.is_locked {
            return Err(CoreError::OpenPgp(
                "OpenPGP vault is locked; unlock before modifying keys".into(),
            ));
        }
        let armor_kind = yakyu_openpgp::detect_armor_kind(armored_or_backup);
        let armored_owned = ZeroizingString::from(armored_or_backup);
        let pass_owned = ZeroizingString::from(passphrase);
        let mut bundles = run_blocking_crypto("openpgp import_secret_key task failed", move || {
            parse_tsks_from_input(armored_owned.as_str(), pass_owned.as_str())
        })
        .await??;
        let first = bundles
            .drain(..)
            .next()
            .ok_or_else(|| CoreError::OpenPgp("no secret keys found in import payload".into()))?;

        if as_secondary {
            let info = PublicKeyInfo::from(&first);
            self.push_secondary_dedup(first);
            for extra in bundles {
                self.push_secondary_dedup(extra);
            }
            self.save_keys_to_store(store).await?;
            return Ok(info);
        }

        let had_verified_intact_trust = self.primary_key.is_some()
            && matches!(
                self.trust_verdict.status,
                TrustStateStatus::Sealed | TrustStateStatus::PendingSeal
            );
        let was_locked_or_recovery = self.is_locked || self.recovery_needed;
        let canonical_uid = format!("xmpp:{}", self.account_jid);
        let first_secret = ZeroizingString::from(first.secret_armored.as_str());
        let normalized = run_blocking_crypto("openpgp normalize uid task failed", move || {
            ensure_uid_and_clear_expiry(first_secret.as_str(), &canonical_uid)
        })
        .await?
        .unwrap_or(first);
        if !normalized.has_encryption_subkey {
            return Err(CoreError::OpenPgp(
                "imported primary OpenPGP secret key has no valid encryption subkey".into(),
            ));
        }
        if let Some(old) = self.primary_key.take() {
            if !fingerprints_equal(&old.fingerprint, &normalized.fingerprint) {
                self.push_secondary_dedup(old);
            }
        }
        self.primary_key = Some(normalized);
        self.is_locked = false;
        self.recovery_needed = false;
        self.locked_fingerprint = None;
        self.own_key_conflict = None;
        #[cfg(not(target_arch = "wasm32"))]
        let has_native_vault = self.key_vault.is_some();
        #[cfg(target_arch = "wasm32")]
        let has_native_vault = false;
        if !has_native_vault {
            let effective_pw = if matches!(armor_kind, yakyu_openpgp::ArmorKind::Message)
                || passphrase.trim().is_empty()
            {
                passphrase.trim()
            } else {
                passphrase
            };
            if !effective_pw.is_empty() {
                self.storage_passphrase = Some(ZeroizingString::from(effective_pw));
            }
        }
        for extra in bundles {
            if !self
                .primary_key
                .as_ref()
                .map(|p| fingerprints_equal(&p.fingerprint, &extra.fingerprint))
                .unwrap_or(false)
            {
                self.push_secondary_dedup(extra);
            }
        }
        if was_locked_or_recovery {
            self.merge_persisted_secondary_keys_on_recovery(passphrase, store)
                .await?;
        }
        self.published_on_server = false;
        self.save_keys_to_store(store).await?;
        let _ = self
            .reconcile_trust_seal_after_primary_key_change(had_verified_intact_trust, store)
            .await?;
        let info = PublicKeyInfo::from(
            self.primary_key
                .as_ref()
                .expect("primary_key just imported"),
        );
        Ok(info)
    }

    /// Build the XEP-0373 §4.1 PEP publish descriptors `(node, item_id, payload, options)` for the
    /// primary key, merging with `existing_entries` so sibling device keys are preserved.
    pub fn publish_public_key_items_with_existing(
        &self,
        existing_entries: &[OxPublicKeyMetadata],
    ) -> CoreResult<Vec<PepPublishItem>> {
        let primary = self
            .primary_key
            .as_ref()
            .ok_or_else(|| CoreError::OpenPgp("no primary key to publish".into()))?;

        let pub_b64 = base64_encode_openpgp_block(&primary.public_armored)?;
        let pub_raw = B64
            .decode(&pub_b64)
            .map_err(|e| CoreError::OpenPgp(format!("decode public key base64: {e}")))?;

        let fp = to_xep0373_fingerprint(&primary.fingerprint);
        let pub_node = ox_public_key_node(&fp);
        let now_iso = now_utc().to_rfc3339_opts(SecondsFormat::Secs, true);
        let item_date = if primary.created_at.trim().is_empty() {
            now_iso.clone()
        } else {
            primary.created_at.clone()
        };

        let key_opts = PublishOptions {
            persist_items: Some(true),
            access_model: Some(AccessModel::Open),
            max_items: Some(MaxItems::Count(1)),
            ..PublishOptions::default()
        };

        let mut merged_entries: Vec<OxPublicKeyMetadata> = existing_entries
            .iter()
            .filter(|e| !fingerprints_equal(&e.fingerprint, &fp))
            .cloned()
            .collect();
        merged_entries.push(OxPublicKeyMetadata {
            fingerprint: fp,
            date: now_iso,
            is_v6: primary.version >= 6,
        });

        let list_opts = public_keys_list_publish_options();

        Ok(vec![
            (pub_node, Some(item_date), build_ox_pubkey(&pub_raw), key_opts),
            (
                ns::OPENPGP_PUBLIC_KEYS.to_owned(),
                Some("current".to_owned()),
                build_ox_public_keys_list(&merged_entries),
                list_opts,
            ),
        ])
    }

    /// Build the XEP-0373 §4.1 PEP publish descriptors `(node, item_id, payload, options)` for the primary key:
    /// 1. `urn:xmpp:openpgp:0:public-keys:<FP>` (`<pubkey><data>...</data></pubkey>`, `access_model=open`)
    /// 2. `urn:xmpp:openpgp:0:public-keys` (`<public-keys-list>`, `access_model=open`)
    pub fn publish_public_key_items(&self) -> CoreResult<Vec<PepPublishItem>> {
        self.publish_public_key_items_with_existing(&[])
    }

    /// Build the XEP-0373 §4.1 PEP publish IQ stanzas for the primary key:
    /// 1. `urn:xmpp:openpgp:0:public-keys:<FP>` (`<pubkey><data>...</data></pubkey>`, `access_model=open`)
    /// 2. `urn:xmpp:openpgp:0:public-keys` (`<public-keys-list>`, `access_model=open`)
    pub fn publish_public_key_stanzas(&self) -> CoreResult<Vec<Element>> {
        Ok(self
            .publish_public_key_items()?
            .into_iter()
            .map(|(node, item_id, payload, opts)| {
                build_pep_publish_iq(&node, item_id.as_deref(), payload, Some(&opts), None)
            })
            .collect())
    }

    /// Return announced fingerprints from `entries` that are missing from local cache OR stale
    /// (XEP-0373 §4.1 `<pubkey-metadata date='...'/>` newer than `cached.fetched_at_ms`, or
    /// `force_refresh == true`), WITHOUT mutating `is_active` flags or writing to `store`.
    /// Callers should fetch those keys from PEP first and only commit `is_active` transitions via
    /// [`Self::ingest_peer_key_list`] once fetching succeeds.
    pub async fn missing_peer_key_fingerprints(
        &mut self,
        peer_jid: &str,
        entries: &[OxPublicKeyMetadata],
        force_refresh: bool,
        store: &dyn AccountStore,
    ) -> CoreResult<Vec<String>> {
        self.ensure_loaded(store).await?;
        let peer = canonical_bare_jid(peer_jid);
        self.ensure_peer_certs_loaded(&peer, store).await?;

        let cached = self.peer_certs.get(&peer).map(Vec::as_slice).unwrap_or(&[]);
        let mut seen = BTreeSet::new();
        let mut to_fetch = Vec::new();
        for entry in entries {
            let fp = to_xep0373_fingerprint(&entry.fingerprint);
            if !seen.insert(fp.clone()) {
                continue;
            }
            if force_refresh {
                to_fetch.push(fp);
                continue;
            }
            let existing = cached
                .iter()
                .find(|c| fingerprints_equal(&c.fingerprint, &fp));
            let needs_fetch = match existing {
                None => true,
                Some(cert) => match DateTime::parse_from_rfc3339(&entry.date) {
                    Ok(announced_dt) => announced_dt.timestamp_millis() > cert.fetched_at_ms,
                    Err(_) => true,
                },
            };
            if needs_fetch {
                to_fetch.push(fp);
            }
        }
        Ok(to_fetch)
    }

    /// Return `true` when at least one fingerprint listed in `entries` is already cached locally
    /// for `peer_jid`.
    pub async fn has_any_cached_key_for_entries(
        &mut self,
        peer_jid: &str,
        entries: &[OxPublicKeyMetadata],
        store: &dyn AccountStore,
    ) -> CoreResult<bool> {
        self.ensure_loaded(store).await?;
        let peer = canonical_bare_jid(peer_jid);
        self.ensure_peer_certs_loaded(&peer, store).await?;

        let cached = self.peer_certs.get(&peer).map(Vec::as_slice).unwrap_or(&[]);
        Ok(entries.iter().any(|e| {
            let fp = to_xep0373_fingerprint(&e.fingerprint);
            cached.iter().any(|c| fingerprints_equal(&c.fingerprint, &fp))
        }))
    }

    /// Process a peer's `<public-keys-list>` metadata, updating `is_active` flags on cached certs
    /// and returning fingerprints that are not yet cached and must be fetched from PEP.
    pub async fn ingest_peer_key_list(
        &mut self,
        peer_jid: &str,
        entries: &[OxPublicKeyMetadata],
        store: &dyn AccountStore,
    ) -> CoreResult<Vec<String>> {
        self.ensure_loaded(store).await?;
        let peer = canonical_bare_jid(peer_jid);
        self.ensure_peer_certs_loaded(&peer, store).await?;

        let announced_fps: BTreeSet<String> = entries
            .iter()
            .map(|e| to_xep0373_fingerprint(&e.fingerprint))
            .collect();

        let mut missing = Vec::new();
        let mut changed = false;

        if let Some(cached) = self.peer_certs.get_mut(&peer) {
            let retired_now = now_ms();
            for cert in cached.iter_mut() {
                let now_active =
                    announced_fps.contains(&to_xep0373_fingerprint(&cert.fingerprint));
                if cert.is_active != now_active {
                    cert.is_active = now_active;
                    if now_active {
                        cert.inactive_at = None;
                    } else if cert.inactive_at.is_none() {
                        cert.inactive_at = Some(retired_now);
                    }
                    changed = true;
                }
            }

            for fp in &announced_fps {
                let have = cached
                    .iter()
                    .any(|c| fingerprints_equal(&c.fingerprint, fp));
                if !have {
                    missing.push(fp.clone());
                }
            }

            if changed {
                store.replace_peer_certs(&peer, cached).await?;
            }
        } else {
            missing.extend(announced_fps);
        }
        Ok(missing)
    }

    /// Validate and cache a peer's raw (or armored) public key fetched from `urn:xmpp:openpgp:0:public-keys:<fp>`.
    pub async fn ingest_peer_pubkey(
        &mut self,
        peer_jid: &str,
        expected_fp: Option<&str>,
        raw_or_armored: &[u8],
        store: &dyn AccountStore,
    ) -> CoreResult<PeerCertCacheRecord> {
        self.ensure_loaded(store).await?;
        let peer = canonical_bare_jid(peer_jid);
        self.ensure_peer_certs_loaded(&peer, store).await?;

        let public_armored = match std::str::from_utf8(raw_or_armored) {
            Ok(s) if s.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") => s.to_owned(),
            _ => base64_decode_openpgp_block(&B64.encode(raw_or_armored), OpenPgpBlockKind::PublicKey)?,
        };

        let validation_armor = public_armored.clone();
        let validation = match run_blocking_crypto(
            "openpgp validate peer cert task failed",
            move || validate_cert(&validation_armor),
        )
        .await?
        {
            Ok(v) => v,
            Err(err) => {
                if let Some(fp) = expected_fp {
                    self.deactivate_cached_peer_cert(&peer, fp, store).await?;
                    self.record_rejection(
                        &peer,
                        fp,
                        CertRejectionCode::ValidationFailed,
                        format!("{err:#}"),
                        store,
                    )
                    .await?;
                }
                return Err(CoreError::OpenPgp(format!(
                    "peer certificate validation failed for {peer}: {err:#}"
                )));
            }
        };

        let canonical_fp = to_xep0373_fingerprint(&validation.fingerprint);
        if let Some(exp) = expected_fp {
            if !fingerprints_equal(exp, &canonical_fp) {
                self.deactivate_cached_peer_cert(&peer, exp, store).await?;
                self.record_rejection(
                    &peer,
                    &canonical_fp,
                    CertRejectionCode::FingerprintMismatch,
                    format!("expected {exp}, got {canonical_fp}"),
                    store,
                )
                .await?;
                return Err(CoreError::OpenPgp(format!(
                    "peer certificate fingerprint mismatch for {peer}: expected {exp}, got {canonical_fp}"
                )));
            }
        }

        let expected_uid = format!("xmpp:{peer}");
        let has_matching_uid = validation.user_ids.iter().any(|u| {
            let trimmed = u.trim();
            trimmed.eq_ignore_ascii_case(&expected_uid)
                || trimmed
                    .split('<')
                    .nth(1)
                    .and_then(|rest| rest.strip_suffix('>'))
                    .is_some_and(|inner| inner.trim().eq_ignore_ascii_case(&expected_uid))
        });
        if !has_matching_uid {
            self.deactivate_cached_peer_cert(&peer, &canonical_fp, store)
                .await?;
            self.record_rejection(
                &peer,
                &canonical_fp,
                CertRejectionCode::UidMismatch,
                format!("certificate does not carry required UID '{expected_uid}'"),
                store,
            )
            .await?;
            return Err(CoreError::OpenPgp(format!(
                "peer certificate {canonical_fp} for {peer} missing required UID '{expected_uid}'"
            )));
        }

        if !validation.has_encryption_subkey {
            self.deactivate_cached_peer_cert(&peer, &canonical_fp, store)
                .await?;
            self.record_rejection(
                &peer,
                &canonical_fp,
                CertRejectionCode::NoEncryptionSubkey,
                "certificate has no active transport-encryption subkey".into(),
                store,
            )
            .await?;
            return Err(CoreError::OpenPgp(format!(
                "peer certificate {canonical_fp} for {peer} has no active encryption subkey"
            )));
        }

        let record = PeerCertCacheRecord {
            peer_jid: peer.clone(),
            fingerprint: canonical_fp.clone(),
            public_armored,
            created_at: Some(validation.created_at),
            is_active: true,
            inactive_at: None,
            is_post_quantum: validation.is_post_quantum,
            version: validation.version,
            primary_algorithm: validation.primary_algorithm,
            encryption_algorithms: validation.encryption_algorithms,
            fetched_at_ms: now_ms(),
        };

        self.peer_certs_checked_empty.remove(&peer);
        let list = self.peer_certs.entry(peer.clone()).or_default();
        if let Some(existing) = list
            .iter_mut()
            .find(|c| fingerprints_equal(&c.fingerprint, &canonical_fp))
        {
            *existing = record.clone();
        } else {
            list.push(record.clone());
        }
        store.replace_peer_certs(&peer, list).await?;
        self.confirmed_no_key_peers.remove(&peer);

        // If the peer already has verified keys (and is not self), hold newly introduced keys awaiting user decision.
        let holds_new_keys = peer != self.account_jid && self.trust_records.has_verified(&peer);
        let existing_decision = self.decision_for(&peer, &canonical_fp);
        if holds_new_keys && existing_decision.is_none() {
            let now_iso = now_utc().to_rfc3339_opts(SecondsFormat::Secs, true);
            self.trust_records
                .peers
                .entry(peer.clone())
                .or_default()
                .insert(
                    canonical_fp.clone(),
                    KeyTrustRecord {
                        decision: KeyDecision::Held,
                        decided_at: now_iso,
                    },
                );
            let _ = self.save_and_seal_trust_state(store).await?;
        } else if record.is_post_quantum && peer != self.account_jid {
            let standing = key_standing(existing_decision, holds_new_keys, false);
            if standing.used {
                self.pin_pqc_peer_if_needed(&peer, store).await?;
            }
        }

        Ok(record)
    }

    /// Return UI-ready summaries of all cached keys for `peer_jid` with their derived trust standings.
    pub async fn peer_key_summaries(
        &mut self,
        peer_jid: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<Vec<PeerKeySummary>> {
        self.ensure_loaded(store).await?;
        let peer = canonical_bare_jid(peer_jid);
        self.ensure_peer_certs_loaded(&peer, store).await?;

        let holds_new_keys = peer != self.account_jid && self.trust_records.has_verified(&peer);
        let certs = self.peer_certs.get(&peer).cloned().unwrap_or_default();

        Ok(certs
            .into_iter()
            .map(|c| {
                let fp = to_xep0373_fingerprint(&c.fingerprint);
                let dec = self.decision_for(&peer, &fp);
                let standing = key_standing(dec, holds_new_keys, false);
                let public_armored = (!c.public_armored.trim().is_empty())
                    .then_some(c.public_armored);
                PeerKeySummary {
                    peer_jid: peer.clone(),
                    fingerprint: fp,
                    is_active: c.is_active,
                    is_post_quantum: c.is_post_quantum,
                    version: c.version,
                    primary_algorithm: c.primary_algorithm,
                    encryption_algorithms: c.encryption_algorithms,
                    standing,
                    created_at: c.created_at,
                    public_armored,
                }
            })
            .collect())
    }

    /// Return all canonical peer bare JIDs currently cached in memory without cloning armor.
    pub fn cached_peer_jids(&self) -> Vec<String> {
        self.peer_certs.keys().cloned().collect()
    }

    /// Return `true` when any validated certificate (active or inactive) for `(peer_jid, fp)`
    /// is already cached in memory, allowing a transient key-node fetch blip to reuse it
    /// (matching upstream `OpenPGPPluginBase.refetchAndCachePeerKey`).
    pub fn has_cached_cert_for_fp(&self, peer_jid: &str, fp: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        self.peer_certs
            .get(&peer)
            .is_some_and(|list| list.iter().any(|c| fingerprints_equal(&c.fingerprint, fp)))
    }

    /// Returns `true` after [`Self::load_from_store`] has completed.
    pub fn is_loaded(&self) -> bool {
        self.loaded
    }

    /// Check whether `peer_jid` has an active OpenPGP certificate in memory or store,
    /// caching negative misses in memory so repeated lookups do not hit SQLite/IndexedDB.
    pub async fn has_active_peer_cert_cached_or_store(
        &mut self,
        peer_jid: &str,
        store: &dyn AccountStore,
    ) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        if self.has_cached_active_peer_key(&peer) {
            return true;
        }
        let _ = self.ensure_peer_certs_loaded(&peer, store).await;
        self.has_cached_active_peer_key(&peer)
    }

    /// Return all cached peer key summaries across every known peer (used for `UiSnapshot`).
    pub fn cached_peer_key_summaries_map(&self) -> BTreeMap<String, Vec<PeerKeySummary>> {
        let mut out = BTreeMap::new();
        for (peer, certs) in &self.peer_certs {
            let holds_new_keys =
                peer != &self.account_jid && self.trust_records.has_verified(peer);
            let summaries = certs
                .iter()
                .map(|c| {
                    let fp = to_xep0373_fingerprint(&c.fingerprint);
                    let dec = self.decision_for(peer, &fp);
                    let standing = key_standing(dec, holds_new_keys, false);
                    PeerKeySummary {
                        peer_jid: peer.clone(),
                        fingerprint: fp,
                        is_active: c.is_active,
                        is_post_quantum: c.is_post_quantum,
                        version: c.version,
                        primary_algorithm: c.primary_algorithm.clone(),
                        encryption_algorithms: c.encryption_algorithms.clone(),
                        standing,
                        created_at: c.created_at.clone(),
                        public_armored: (!c.public_armored.trim().is_empty())
                            .then(|| c.public_armored.clone()),
                    }
                })
                .collect();
            out.insert(peer.clone(), summaries);
        }
        out
    }

    /// Check whether `peer_jid` is pinned in the post-quantum anti-downgrade set (`pqcPeers`).
    pub fn is_peer_pqc_pinned(&self, peer_jid: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        self.trust_records.pqc_peers_map().contains_key(&peer)
    }

    /// Check whether `peer_jid` has any active cached OpenPGP certificate.
    pub fn has_cached_active_peer_key(&self, peer_jid: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        self.peer_certs
            .get(&peer)
            .map(|certs| certs.iter().any(|c| c.is_active))
            .unwrap_or(false)
    }

    /// Check whether `peer_jid` has any active cached post-quantum certificate.
    pub fn peer_has_active_pqc_key(&self, peer_jid: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        self.peer_certs
            .get(&peer)
            .map(|certs| certs.iter().any(|c| c.is_active && c.is_post_quantum))
            .unwrap_or(false)
    }

    /// Derive the current [`MessageTrust`] and human-readable notes for a message whose
    /// cryptographic inner OpenPGP signature already verified against `signer_fp` for `sender_jid`.
    pub fn trust_for_verified_signer(
        &self,
        sender_jid: &str,
        signer_fp: &str,
    ) -> (MessageTrust, Vec<String>) {
        let sender_bare = canonical_bare_jid(sender_jid);
        let canon_fp = to_xep0373_fingerprint(signer_fp);
        let decision = self.decision_for(&sender_bare, &canon_fp);
        if sender_bare == self.account_jid {
            let is_own_primary = self
                .primary_key
                .as_ref()
                .is_some_and(|p| fingerprints_equal(&p.fingerprint, &canon_fp));
            let is_own_secondary = self
                .secondary_keys
                .iter()
                .any(|s| fingerprints_equal(&s.fingerprint, &canon_fp));
            if is_own_primary || (is_own_secondary && decision != Some(KeyDecision::Untrusted)) {
                return (MessageTrust::Verified, Vec::new());
            }
        }
        let holds_new_keys =
            sender_bare != self.account_jid && self.trust_records.has_verified(&sender_bare);
        let standing = key_standing(decision, holds_new_keys, false);
        match standing.trust {
            KeyTrustLevel::Verified => (MessageTrust::Verified, Vec::new()),
            KeyTrustLevel::Tofu => (MessageTrust::Tofu, Vec::new()),
            KeyTrustLevel::Untrusted => (
                MessageTrust::Untrusted,
                vec!["Signed by a distrusted OpenPGP key".into()],
            ),
            KeyTrustLevel::Unknown => (
                MessageTrust::Untrusted,
                vec!["Signed by a newly introduced key awaiting verification".into()],
            ),
        }
    }

    /// Record a user trust decision (`Verified`, `Distrusted`, or `Tofu`) for `(peer_jid, fingerprint)`
    /// and immediately re-seal `TrustStateSeal` v2.
    pub async fn set_key_trust(
        &mut self,
        peer_jid: &str,
        fingerprint: &str,
        action: TrustAction,
        store: &dyn AccountStore,
    ) -> CoreResult<TrustStateVerdict> {
        self.ensure_loaded(store).await?;
        if self.is_locked {
            return Err(CoreError::OpenPgp(
                "OpenPGP vault is locked; unlock before changing key trust".into(),
            ));
        }
        let peer = canonical_bare_jid(peer_jid);
        let fp = to_xep0373_fingerprint(fingerprint);
        let decision: KeyDecision = action.into();
        let now_iso = now_utc().to_rfc3339_opts(SecondsFormat::Secs, true);

        // When verifying a peer's first key, snapshot any other active undecided TOFU keys
        // for that peer as explicit `KeyDecision::Tofu` so flipping `has_verified = true` does
        // not retroactively demote existing active devices into `AwaitingDecision` (`used: false`).
        if decision == KeyDecision::Verified
            && peer != self.account_jid
            && !self.trust_records.has_verified(&peer)
        {
            self.ensure_peer_certs_loaded(&peer, store).await?;
            let other_active_fps: Vec<String> = self
                .peer_certs
                .get(&peer)
                .map(|list| {
                    list.iter()
                        .filter(|c| c.is_active)
                        .map(|c| to_xep0373_fingerprint(&c.fingerprint))
                        .filter(|other_fp| !fingerprints_equal(other_fp, &fp))
                        .collect()
                })
                .unwrap_or_default();
            let peer_map = self.trust_records.peers.entry(peer.clone()).or_default();
            for other_fp in other_active_fps {
                peer_map.entry(other_fp).or_insert_with(|| KeyTrustRecord {
                    decision: KeyDecision::Tofu,
                    decided_at: now_iso.clone(),
                });
            }
        }

        self.trust_records
            .peers
            .entry(peer.clone())
            .or_default()
            .insert(
                fp.clone(),
                KeyTrustRecord {
                    decision,
                    decided_at: now_iso,
                },
            );

        // Clear any cross-device account hold on `(peer, fp)` once resolved by explicit decision.
        self.remove_account_hold(&peer, &fp);

        // If verifying a PQC cert, pin the peer in `pqcPeers`.
        if decision == KeyDecision::Verified {
            self.ensure_peer_certs_loaded(&peer, store).await?;
            let is_pqc = self
                .peer_certs
                .get(&peer)
                .and_then(|list| list.iter().find(|c| fingerprints_equal(&c.fingerprint, &fp)))
                .map(|c| c.is_post_quantum)
                .unwrap_or(false);
            if is_pqc && peer != self.account_jid {
                let mut pins = self.trust_records.pqc_peers_map();
                if let std::collections::btree_map::Entry::Vacant(entry) = pins.entry(peer) {
                    entry.insert(now_utc().to_rfc3339_opts(SecondsFormat::Secs, true));
                    self.trust_records.pqc_peers = Some(pins);
                    self.pqc_pins_changed = true;
                }
            }
        }

        self.save_and_seal_trust_state(store).await
    }

    /// Build the encrypted, own-signed XEP-0163 PEP publish payload & options for `urn:xmpp:fluux:verifications:1`.
    pub async fn build_verification_sync_pep_item(
        &mut self,
        store: &dyn AccountStore,
    ) -> CoreResult<(Element, PublishOptions)> {
        self.ensure_loaded(store).await?;
        if self.is_trust_state_compromised() {
            return Err(CoreError::OpenPgp(
                "refusing to publish verification sync while trust state is Compromised".into(),
            ));
        }
        let primary = self
            .primary_key
            .as_ref()
            .ok_or_else(|| CoreError::OpenPgp("cannot sync verifications without primary key".into()))?;

        let next_version = if self.trust_records.sync_version < 0 {
            1
        } else {
            self.trust_records.sync_version + 1
        };
        self.trust_records.sync_version = next_version;
        self.trust_records.sets_adopted = true;

        let verified = self.trust_records.verified_sets();
        let merged_held = union_key_lists(
            &self.trust_records.account_holds_map(),
            &self.trust_records.held_keys(),
        );
        let mut effective_held = BTreeMap::new();
        for (peer, fps) in merged_held {
            let verified_for_peer: BTreeSet<&str> = verified
                .get(&peer)
                .map(|v| v.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let remaining: Vec<String> = fps
                .into_iter()
                .filter(|fp| !verified_for_peer.contains(fp.as_str()))
                .collect();
            if !remaining.is_empty() {
                effective_held.insert(peer, remaining);
            }
        }
        let pqc_peers = self.trust_records.pqc_peers_map();

        let payload_json = encode_verification_sets_payload(
            &verified,
            next_version,
            now_ms(),
            &effective_held,
            Some(&pqc_peers),
        )?;

        let secret_clone = primary.secret_armored.clone();
        let public_clone = primary.public_armored.clone();
        let payload_clone = payload_json.clone();
        let armored = run_blocking_crypto("encrypt_verification_sync", move || {
            encrypt_and_sign(
                secret_clone.as_str(),
                std::slice::from_ref(&public_clone),
                &payload_clone,
            )
        })
        .await??;

        let _ = self.save_and_seal_trust_state(store).await?;

        let pep_payload = build_verifications_data_element(VERIFICATION_SETS_NODE, &armored);
        let opts = PublishOptions {
            persist_items: Some(true),
            access_model: Some(AccessModel::Whitelist),
            max_items: Some(MaxItems::Count(1)),
            ..PublishOptions::default()
        };
        Ok((pep_payload, opts))
    }

    /// Build an encrypted, own-signed XEP-0163 PEP publish IQ for `urn:xmpp:fluux:verifications:1`
    /// with strictly monotonic `version` to synchronize verified sets, account holds, and `pqcPeers`.
    pub async fn build_verification_sync_pep_iq(
        &mut self,
        store: &dyn AccountStore,
    ) -> CoreResult<Element> {
        let (pep_payload, opts) = self.build_verification_sync_pep_item(store).await?;
        Ok(build_pep_publish_iq(
            VERIFICATION_SETS_NODE,
            Some("current"),
            pep_payload,
            Some(&opts),
            None,
        ))
    }

    /// Decrypt, verify own-key authorship, enforce monotonic version freshness, and reconcile
    /// an incoming `<verifications-data xmlns='urn:xmpp:fluux:verifications:1'>` (or legacy `:0`) PEP element.
    pub async fn apply_verification_sync_element(
        &mut self,
        payload_el: &Element,
        store: &dyn AccountStore,
    ) -> CoreResult<VerificationSyncOutcome> {
        self.ensure_loaded(store).await?;
        if self.is_trust_state_compromised() {
            return Err(CoreError::OpenPgp(
                "refusing to apply verification sync while local trust state is Compromised".into(),
            ));
        }
        let primary = self
            .primary_key
            .as_ref()
            .ok_or_else(|| CoreError::OpenPgp("cannot apply verification sync without primary key".into()))?;

        let (armored, is_legacy) = parse_verifications_data_element(payload_el).ok_or_else(|| {
            CoreError::OpenPgp("invalid <verifications-data> PEP payload".into())
        })?;
        if is_legacy && self.trust_records.sets_adopted {
            return Ok(VerificationSyncOutcome {
                applied: false,
                sync_version: self.trust_records.sync_version,
                changed_decisions: 0,
                pqc_peers_count: self.trust_records.pqc_peers_map().len(),
                changed_peers: Vec::new(),
            });
        }

        let secret_owned: Vec<ZeroizingString> = self
            .primary_key
            .iter()
            .chain(self.secondary_keys.iter())
            .map(|k| k.secret_armored.clone())
            .collect();
        let primary_pub = primary.public_armored.clone();
        let primary_fp = primary.fingerprint.clone();
        let armored_bytes = armored.into_bytes();
        let decrypted = run_blocking_crypto("decrypt_verification_sync", move || {
            let secret_refs: Vec<&str> = secret_owned.iter().map(|s| s.as_str()).collect();
            decrypt_and_verify(
                &armored_bytes,
                &secret_refs,
                std::slice::from_ref(&primary_pub),
            )
        })
        .await??;

        // Fail-closed authorship check: MUST be inner-signed by our own primary key.
        let own_signed = decrypted.signature_verified
            && decrypted
                .signer_fingerprint
                .as_deref()
                .map(|fp| fingerprints_equal(fp, &primary_fp))
                .unwrap_or(false);
        if !own_signed {
            return Err(CoreError::OpenPgp(
                "rejected verification sync payload not signed by own primary key".into(),
            ));
        }

        let snapshot = if is_legacy {
            decode_legacy_verifications_payload(&decrypted.plaintext)
        } else {
            decode_verification_sets_payload(&decrypted.plaintext)
        }
        .ok_or_else(|| CoreError::OpenPgp("malformed verification sync JSON payload".into()))?;

        // Monotonic replay gate: reject strictly older versions.
        if snapshot.version < self.trust_records.sync_version {
            return Ok(VerificationSyncOutcome {
                applied: false,
                sync_version: self.trust_records.sync_version,
                changed_decisions: 0,
                pqc_peers_count: self.trust_records.pqc_peers_map().len(),
                changed_peers: Vec::new(),
            });
        }

        let now_iso = now_utc().to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut changed_decisions = 0usize;
        let mut changed_peers_set: BTreeSet<String> = BTreeSet::new();
        let mut state_mutated = false;

        // Merge account-held keys on equal or newer version, and mark undecided held keys as `Held`.
        if let Some(remote_held) = &snapshot.held {
            let prev_holds = self.trust_records.account_holds_map();
            let merged = union_key_lists(&prev_holds, remote_held);
            for (peer, fps) in remote_held {
                let peer_bare = canonical_bare_jid(peer);
                let map = self.trust_records.peers.entry(peer_bare.clone()).or_default();
                for fp in fps {
                    let canon_fp = to_xep0373_fingerprint(fp);
                    if let std::collections::btree_map::Entry::Vacant(entry) = map.entry(canon_fp) {
                        entry.insert(KeyTrustRecord {
                            decision: KeyDecision::Held,
                            decided_at: now_iso.clone(),
                        });
                        changed_peers_set.insert(peer_bare.clone());
                        state_mutated = true;
                    }
                }
            }
            self.trust_records.account_holds = if merged.is_empty() {
                None
            } else {
                Some(merged)
            };
            // Never retain already-verified keys inside account_holds.
            let already_verified = self.trust_records.verified_sets();
            for (peer, fps) in &already_verified {
                for fp in fps {
                    self.remove_account_hold(peer, fp);
                }
            }
            let after_holds = self.trust_records.account_holds_map();
            if after_holds != prev_holds {
                state_mutated = true;
                for peer in prev_holds.keys().chain(after_holds.keys()) {
                    if prev_holds.get(peer) != after_holds.get(peer) {
                        changed_peers_set.insert(canonical_bare_jid(peer));
                    }
                }
            }
        }

        // Apply PQC anti-downgrade pins: on strictly newer version replace with remote snapshot
        // (when present) so explicit un-pins propagate; on equal version merge earliest timestamps.
        if let Some(remote_pqc) = &snapshot.pqc_peers {
            let before_pins = self.trust_records.pqc_peers_map();
            let next_pins = if snapshot.version > self.trust_records.sync_version {
                remote_pqc
                    .iter()
                    .map(|(p, ts)| (canonical_bare_jid(p), ts.clone()))
                    .collect::<BTreeMap<String, String>>()
            } else {
                let mut merged_pins = before_pins.clone();
                for (peer, seen_at) in remote_pqc {
                    let peer_bare = canonical_bare_jid(peer);
                    merged_pins
                        .entry(peer_bare)
                        .and_modify(|existing| {
                            if seen_at < existing {
                                *existing = seen_at.clone();
                            }
                        })
                        .or_insert_with(|| seen_at.clone());
                }
                merged_pins
            };
            if next_pins != before_pins {
                self.pqc_pins_changed = true;
                state_mutated = true;
                for peer in before_pins.keys().chain(next_pins.keys()) {
                    if before_pins.get(peer) != next_pins.get(peer) {
                        changed_peers_set.insert(peer.clone());
                    }
                }
            }
            self.trust_records.pqc_peers = if next_pins.is_empty() {
                None
            } else {
                Some(next_pins)
            };
        }

        // Apply verified-sets diff only when remote version is strictly newer.
        if snapshot.version > self.trust_records.sync_version {
            state_mutated = true;
            let local_sets = self.trust_records.verified_sets();
            let changes = plan_verified_sets_update(&snapshot.sets, &local_sets);
            changed_decisions = changes.len();
            for ch in changes {
                if let Some(decision) = ch.decision {
                    let peer_bare = canonical_bare_jid(&ch.peer);
                    let canon_fp = to_xep0373_fingerprint(&ch.fingerprint);
                    self.trust_records
                        .peers
                        .entry(peer_bare.clone())
                        .or_default()
                        .insert(
                            canon_fp.clone(),
                            KeyTrustRecord {
                                decision,
                                decided_at: now_iso.clone(),
                            },
                        );
                    if decision == KeyDecision::Verified {
                        self.remove_account_hold(&peer_bare, &canon_fp);
                    }
                    changed_peers_set.insert(peer_bare);
                }
            }
            // Clear any remaining account_holds for keys confirmed verified in the newer snapshot.
            for (peer, fps) in &snapshot.sets {
                let peer_bare = canonical_bare_jid(peer);
                for fp in fps {
                    let canon_fp = to_xep0373_fingerprint(fp);
                    self.remove_account_hold(&peer_bare, &canon_fp);
                }
            }
            self.trust_records.sync_version = snapshot.version;
            if !is_legacy {
                self.trust_records.sets_adopted = true;
            }
        }

        if state_mutated {
            let _ = self.save_and_seal_trust_state(store).await?;
        }
        Ok(VerificationSyncOutcome {
            applied: true,
            sync_version: self.trust_records.sync_version,
            changed_decisions,
            pqc_peers_count: self.trust_records.pqc_peers_map().len(),
            changed_peers: changed_peers_set.into_iter().collect(),
        })
    }

    /// Create an XEP-0373 §5 passphrase-encrypted ASCII-armored backup containing the primary key
    /// followed by all archived decrypt-only secondary keys.
    pub fn create_backup_armored(&self, passphrase: &str, use_aead: bool) -> CoreResult<String> {
        let primary = self
            .primary_key
            .as_ref()
            .ok_or_else(|| CoreError::OpenPgp("no primary key to back up".into()))?;
        let mut tsks: Vec<&str> = Vec::with_capacity(1 + self.secondary_keys.len());
        tsks.push(primary.secret_armored.as_str());
        for sec in &self.secondary_keys {
            tsks.push(sec.secret_armored.as_str());
        }
        Ok(encrypt_tsks_with_passphrase(&tsks, passphrase, use_aead)?)
    }

    /// Async non-blocking variant of [`Self::create_backup_armored`] offloading Argon2id encryption
    /// to a blocking thread pool on native targets.
    pub async fn create_backup_armored_async(
        &self,
        passphrase: &str,
        use_aead: bool,
    ) -> CoreResult<String> {
        let primary = self
            .primary_key
            .as_ref()
            .ok_or_else(|| CoreError::OpenPgp("no primary key to back up".into()))?;
        let mut tsks_owned: Vec<ZeroizingString> = Vec::with_capacity(1 + self.secondary_keys.len());
        tsks_owned.push(ZeroizingString::from(primary.secret_armored.as_str()));
        for sec in &self.secondary_keys {
            tsks_owned.push(ZeroizingString::from(sec.secret_armored.as_str()));
        }
        let pass_owned = ZeroizingString::from(passphrase);
        run_blocking_crypto("openpgp create_backup task failed", move || {
            let refs: Vec<&str> = tsks_owned.iter().map(|s| s.as_str()).collect();
            encrypt_tsks_with_passphrase(&refs, pass_owned.as_str(), use_aead)
        })
        .await?
        .map_err(CoreError::from)
    }

    /// Build the PEP payload & strict `Whitelist` options for `urn:xmpp:openpgp:0:secret-key` (XEP-0373 §5).
    pub fn build_backup_pep_item(
        &self,
        passphrase: &str,
        use_aead: bool,
    ) -> CoreResult<(Element, PublishOptions)> {
        let armored = self.create_backup_armored(passphrase, use_aead)?;
        let b64 = base64_encode_openpgp_block(&armored)?;
        let raw = B64
            .decode(&b64)
            .map_err(|e| CoreError::OpenPgp(format!("decode backup base64: {e}")))?;
        let opts = PublishOptions {
            persist_items: Some(true),
            access_model: Some(AccessModel::Whitelist),
            max_items: Some(MaxItems::Count(1)),
            ..PublishOptions::default()
        };
        Ok((build_ox_secretkey(&raw), opts))
    }

    /// Async non-blocking variant of [`Self::build_backup_pep_item`].
    pub async fn build_backup_pep_item_async(
        &self,
        passphrase: &str,
        use_aead: bool,
    ) -> CoreResult<(Element, PublishOptions)> {
        let armored = self.create_backup_armored_async(passphrase, use_aead).await?;
        let b64 = base64_encode_openpgp_block(&armored)?;
        let raw = B64
            .decode(&b64)
            .map_err(|e| CoreError::OpenPgp(format!("decode backup base64: {e}")))?;
        let opts = PublishOptions {
            persist_items: Some(true),
            access_model: Some(AccessModel::Whitelist),
            max_items: Some(MaxItems::Count(1)),
            ..PublishOptions::default()
        };
        Ok((build_ox_secretkey(&raw), opts))
    }

    /// Build a PEP publish IQ for `urn:xmpp:openpgp:0:secret-key` (XEP-0373 §5).
    pub fn build_backup_pep_iq(&self, passphrase: &str, use_aead: bool) -> CoreResult<Element> {
        let (payload, opts) = self.build_backup_pep_item(passphrase, use_aead)?;
        Ok(build_pep_publish_iq(
            ns::OPENPGP_SECRET_KEY,
            Some("current"),
            payload,
            Some(&opts),
            None,
        ))
    }

    /// Restore primary + all secondary keys from a passphrase-encrypted XEP-0373 §5 armored backup
    /// (with legacy NFKD passphrase fallback).
    pub async fn restore_backup_armored(
        &mut self,
        backup_armored: &str,
        passphrase: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<RestoreBackupResult> {
        self.ensure_loaded(store).await?;
        let armored_owned = ZeroizingString::from(backup_armored);
        let pass_owned = ZeroizingString::from(passphrase);
        let canonical_uid = format!("xmpp:{}", self.account_jid);
        let (primary, rest_secondaries, used_legacy) = run_blocking_crypto(
            "openpgp restore backup task failed",
            move || -> CoreResult<(KeyBundle, Vec<KeyBundle>, bool)> {
                let (armored_tsks, used_legacy) = decrypt_all_tsks_with_legacy_fallback(
                    armored_owned.as_str(),
                    pass_owned.as_str(),
                )?;
                let mut recovered: Vec<KeyBundle> = Vec::new();
                let raw_pw = pass_owned.as_str();
                let trimmed_pw = raw_pw.trim();
                for tsk in armored_tsks {
                    let mut parsed = match parse_tsks_from_input(&tsk, trimmed_pw) {
                        Ok(b) => b,
                        Err(first_err) if trimmed_pw != raw_pw => {
                            parse_tsks_from_input(&tsk, raw_pw).map_err(|_| first_err)?
                        }
                        Err(first_err) => return Err(first_err.into()),
                    };
                    recovered.append(&mut parsed);
                }
                let mut iter = recovered.into_iter();
                let raw_primary = iter.next().ok_or_else(|| {
                    CoreError::OpenPgp("backup contained no valid secret keys".into())
                })?;
                let primary = ensure_uid_and_clear_expiry(
                    raw_primary.secret_armored.as_str(),
                    &canonical_uid,
                )
                .unwrap_or(raw_primary);
                Ok((primary, iter.collect(), used_legacy))
            },
        )
        .await??;
        let iter = rest_secondaries.into_iter();

        let had_verified_intact_trust = self.primary_key.is_some()
            && matches!(
                self.trust_verdict.status,
                TrustStateStatus::Sealed | TrustStateStatus::PendingSeal
            );
        let was_locked_or_recovery = self.is_locked || self.recovery_needed;
        let primary_info = PublicKeyInfo::from(&primary);
        if let Some(old_primary) = self.primary_key.take() {
            if !fingerprints_equal(&old_primary.fingerprint, &primary_info.fingerprint) {
                self.push_secondary_dedup(old_primary);
            }
        }
        self.primary_key = Some(primary);
        self.published_on_server = false;
        self.is_locked = false;
        self.recovery_needed = false;
        self.locked_fingerprint = None;
        self.own_key_conflict = None;
        #[cfg(not(target_arch = "wasm32"))]
        let has_native_vault = self.key_vault.is_some();
        #[cfg(target_arch = "wasm32")]
        let has_native_vault = false;
        let trimmed_pw = passphrase.trim();
        if !has_native_vault && !trimmed_pw.is_empty() {
            self.storage_passphrase = Some(ZeroizingString::from(trimmed_pw));
        }
        let mut sec_count = 0usize;
        for sec in iter {
            if !fingerprints_equal(&sec.fingerprint, &primary_info.fingerprint) {
                self.push_secondary_dedup(sec);
                sec_count += 1;
            }
        }
        if was_locked_or_recovery {
            self.merge_persisted_secondary_keys_on_recovery(passphrase, store)
                .await?;
        }

        self.save_keys_to_store(store).await?;
        let _ = self
            .reconcile_trust_seal_after_primary_key_change(had_verified_intact_trust, store)
            .await?;
        let updated_primary_info = PublicKeyInfo::from(
            self.primary_key
                .as_ref()
                .expect("primary_key just restored"),
        );

        Ok(RestoreBackupResult {
            primary_key: updated_primary_info,
            secondary_keys_restored: sec_count,
            used_legacy_normalization: used_legacy,
        })
    }

    /// Restore primary + secondary keys from a PEP `<secretkey xmlns='urn:xmpp:openpgp:0'>` element.
    pub async fn restore_backup_from_pep_element(
        &mut self,
        secretkey_el: &Element,
        passphrase: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<RestoreBackupResult> {
        let raw = parse_ox_secretkey(secretkey_el)?;
        let armored = base64_decode_openpgp_block(&B64.encode(&raw), OpenPgpBlockKind::Message)?;
        self.restore_backup_armored(&armored, passphrase, store)
            .await
    }

    /// Read-only verification/preview of an armored XEP-0373 encrypted backup (`PGP MESSAGE`)
    /// or armored private key file (`PGP PRIVATE KEY BLOCK`) against `passphrase` WITHOUT
    /// mutating any local keys, passphrase, lock state, or store data.
    /// Returns public metadata for all recovered secret keys (first is primary).
    pub async fn verify_backup_armored(
        armored: &str,
        passphrase: &str,
    ) -> CoreResult<Vec<PublicKeyInfo>> {
        let is_raw_tsk = armored.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
            && !armored.contains("-----BEGIN PGP MESSAGE-----");
        let bundles: Vec<KeyBundle> = if is_raw_tsk {
            let arm_owned = ZeroizingString::from(armored);
            let pw_owned = ZeroizingString::from(passphrase);
            run_blocking_crypto("openpgp verify tsk file task failed", move || {
                parse_tsks_from_input(arm_owned.as_str(), pw_owned.as_str())
            })
            .await??
        } else {
            let backup_owned = ZeroizingString::from(armored);
            let pw_owned = ZeroizingString::from(passphrase);
            run_blocking_crypto(
                "openpgp verify backup task failed",
                move || -> CoreResult<Vec<KeyBundle>> {
                    let raw_pw = pw_owned.as_str();
                    let (armored_tsks, _used_legacy) =
                        decrypt_all_tsks_with_legacy_fallback(backup_owned.as_str(), raw_pw)?;
                    let mut out = Vec::new();
                    let trimmed_pw = raw_pw.trim();
                    for tsk in armored_tsks {
                        let parsed = match parse_tsks_from_input(&tsk, trimmed_pw) {
                            Ok(b) => b,
                            Err(first_err) if trimmed_pw != raw_pw => {
                                parse_tsks_from_input(&tsk, raw_pw).map_err(|_| first_err)?
                            }
                            Err(first_err) => return Err(first_err.into()),
                        };
                        out.extend(parsed);
                    }
                    Ok(out)
                },
            )
            .await??
        };

        let mut candidates: Vec<PublicKeyInfo> = Vec::new();
        for bundle in bundles {
            let mut info = PublicKeyInfo::from(&bundle);
            info.fingerprint = to_xep0373_fingerprint(&info.fingerprint);
            if !candidates
                .iter()
                .any(|existing| existing.fingerprint == info.fingerprint)
            {
                candidates.push(info);
            }
        }
        if candidates.is_empty() {
            return Err(CoreError::OpenPgp(
                "backup contained no valid secret keys".into(),
            ));
        }
        Ok(candidates)
    }

    /// Read-only verification of a PEP `<secretkey xmlns='urn:xmpp:openpgp:0'>` backup against
    /// `passphrase` WITHOUT mutating any local keys, passphrase, lock state, or store data.
    /// Returns public metadata for all recovered secret keys (first is primary).
    pub async fn verify_backup_from_pep_element(
        secretkey_el: &Element,
        passphrase: &str,
    ) -> CoreResult<Vec<PublicKeyInfo>> {
        let raw = parse_ox_secretkey(secretkey_el)?;
        let armored = base64_decode_openpgp_block(&B64.encode(&raw), OpenPgpBlockKind::Message)?;
        Self::verify_backup_armored(&armored, passphrase).await
    }

    /// Encrypt and sign an XEP-0373/0374 OX message to `recipients` + self.
    ///
    /// Prefers post-quantum keys when available and enforces the `pqcPeers` anti-downgrade guard:
    /// refuses silent fallback to a classical-only key for a PQC-pinned peer unless
    /// `allow_pqc_downgrade` is explicitly `true`.
    pub async fn encrypt_ox_message(
        &mut self,
        recipients: &[String],
        payload_children: &[Element],
        allow_pqc_downgrade: bool,
        store: &dyn AccountStore,
    ) -> CoreResult<EncryptedPayload> {
        self.encrypt_ox_message_with_addressees(
            recipients,
            recipients,
            payload_children,
            allow_pqc_downgrade,
            store,
        )
        .await
    }

    /// Encrypt and sign an XEP-0373/0374 OX message using `encryption_recipients` for OpenPGP
    /// public-key encryption while addressing `envelope_to_jids` inside `<signcrypt><to jid='...'/>`
    /// (used by encrypted MUC so `<to/>` includes the room JID alongside member JIDs).
    pub async fn encrypt_ox_message_with_addressees(
        &mut self,
        encryption_recipients: &[String],
        envelope_to_jids: &[String],
        payload_children: &[Element],
        allow_pqc_downgrade: bool,
        store: &dyn AccountStore,
    ) -> CoreResult<EncryptedPayload> {
        self.ensure_loaded(store).await?;
        if let Some(ref conflict) = self.own_key_conflict {
            return Err(CoreError::EncryptionRequired(format!(
                "refusing to encrypt while unresolved own-key conflict ({}) exists between local {} and server {}",
                conflict.kind, conflict.local_fingerprint, conflict.published_fingerprint
            )));
        }
        let primary = self
            .primary_key
            .as_ref()
            .ok_or_else(|| CoreError::EncryptionRequired("no own OpenPGP key configured".into()))?
            .clone();

        if encryption_recipients.is_empty() && envelope_to_jids.is_empty() {
            return Err(CoreError::InvalidArgument(
                "at least one recipient JID is required".into(),
            ));
        }

        let bare_recipients: Vec<String> = encryption_recipients
            .iter()
            .map(|r| canonical_bare_jid(r))
            .filter(|r| !r.is_empty())
            .collect();
        let mut bare_envelope_to: Vec<String> = Vec::new();
        for addr in envelope_to_jids {
            let b = canonical_bare_jid(addr);
            if !b.is_empty() && !bare_envelope_to.contains(&b) {
                bare_envelope_to.push(b);
            }
        }
        if bare_envelope_to.is_empty() {
            bare_envelope_to = bare_recipients.clone();
        }

        let mut recipient_armors: Vec<String> = Vec::new();
        let mut recipient_fps: Vec<String> = Vec::new();
        let mut used_pqc = primary.is_post_quantum;
        let mut newly_pqc_peers: Vec<String> = Vec::new();
        let is_muc_fanout = !bare_envelope_to.is_empty()
            && !bare_envelope_to
                .iter()
                .all(|addr| bare_recipients.contains(addr));

        for peer in &bare_recipients {
            if peer == &self.account_jid {
                continue;
            }
            if self.incomplete_peer_keysets.contains(peer) {
                return Err(CoreError::EncryptionRequired(format!(
                    "refusing to encrypt to {peer}: peer OpenPGP key discovery was incomplete"
                )));
            }
            self.ensure_peer_certs_loaded(peer, store).await?;
            let certs = self.peer_certs.get(peer).cloned().unwrap_or_default();
            let active_certs: Vec<&PeerCertCacheRecord> =
                certs.iter().filter(|c| c.is_active).collect();
            if active_certs.is_empty() {
                if is_muc_fanout && self.confirmed_no_key_peers.contains(peer) {
                    continue;
                }
                return Err(CoreError::EncryptionRequired(format!(
                    "no active OpenPGP public key discovered for {peer}"
                )));
            }

            let holds_new_keys = self.trust_records.has_verified(peer);
            let usable: Vec<&PeerCertCacheRecord> = active_certs
                .into_iter()
                .filter(|c| {
                    let fp = to_xep0373_fingerprint(&c.fingerprint);
                    key_standing(self.decision_for(peer, &fp), holds_new_keys, false).used
                })
                .collect();

            if usable.is_empty() {
                return Err(CoreError::UntrustedPeer {
                    peer_jid: peer.clone(),
                    reason: "no approved/usable OpenPGP key (keys are distrusted or awaiting verification)"
                        .into(),
                });
            }

            let usable_pqc: Vec<&PeerCertCacheRecord> = usable
                .iter()
                .copied()
                .filter(|c| c.is_post_quantum)
                .collect();

            let pinned_since = self.trust_records.pqc_peers_map().get(peer).cloned();
            if let Some(pinned) = pinned_since {
                if usable_pqc.is_empty() && !allow_pqc_downgrade {
                    return Err(CoreError::PqcDowngradeBlocked {
                        peer_jid: peer.clone(),
                        pinned_since: pinned,
                    });
                }
            }

            let chosen: Vec<&PeerCertCacheRecord> = if !usable_pqc.is_empty() {
                newly_pqc_peers.push(peer.clone());
                usable_pqc
            } else {
                used_pqc = false;
                usable
            };

            for cert in chosen {
                recipient_armors.push(cert.public_armored.clone());
                recipient_fps.push(to_xep0373_fingerprint(&cert.fingerprint));
            }
        }

        // Always fan out PKESK encryption to our own active announced sibling device keys
        // (skipping `primary.fingerprint`, held/distrusted own keys, expired/revoked/invalid certs,
        // and classical sibling keys when encrypting to PQC-pinned peers without explicit downgrade)
        // so approved sibling Desktop/Web/Mobile devices can decrypt sent messages & Carbons.
        let own_jid = self.account_jid.clone();
        self.ensure_peer_certs_loaded(&own_jid, store).await?;
        let has_pqc_pinned_recipient = bare_recipients
            .iter()
            .any(|p| p != &own_jid && self.trust_records.pqc_peers_map().contains_key(p));
        let own_sibling_candidates: Vec<(String, String)> = self
            .peer_certs
            .get(&own_jid)
            .map(|own_certs| {
                own_certs
                    .iter()
                    .filter(|cert| {
                        cert.is_active && !fingerprints_equal(&cert.fingerprint, &primary.fingerprint)
                    })
                    .filter_map(|cert| {
                        let fp = to_xep0373_fingerprint(&cert.fingerprint);
                        // Enforce `key_standing`: exclude BOTH `KeyDecision::Held` and `KeyDecision::Untrusted`.
                        if !key_standing(self.decision_for(&own_jid, &fp), false, false).used {
                            return None;
                        }
                        Some((fp, cert.public_armored.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !own_sibling_candidates.is_empty() {
            let validated_siblings = run_blocking_crypto(
                "openpgp validate own sibling certs task failed",
                move || {
                    own_sibling_candidates
                        .into_iter()
                        .filter_map(|(fp, armor)| {
                            let validated = validate_cert(&armor).ok()?;
                            if !validated.has_encryption_subkey {
                                return None;
                            }
                            Some((fp, armor, validated.is_post_quantum))
                        })
                        .collect::<Vec<(String, String, bool)>>()
                },
            )
            .await?;
            for (fp, armor, is_pqc) in validated_siblings {
                // Never silently downgrade PQC to a classical own-sibling key when encrypting to
                // a PQC-pinned recipient unless downgrade was explicitly permitted.
                if !is_pqc && has_pqc_pinned_recipient && !allow_pqc_downgrade {
                    continue;
                }
                if !recipient_fps
                    .iter()
                    .any(|existing| fingerprints_equal(existing, &fp))
                {
                    if !is_pqc {
                        used_pqc = false;
                    }
                    recipient_armors.push(armor);
                    recipient_fps.push(fp);
                }
            }
        }

        let payload_xml = serialize_payload_envelope(payload_children)?;
        let signcrypt_xml = wrap_for_signcrypt(&payload_xml, &bare_envelope_to, now_utc())?;
        let primary_secret = ZeroizingString::from(primary.secret_armored.as_str());
        let armored = run_blocking_crypto("openpgp encrypt_and_sign task failed", move || {
            encrypt_and_sign(primary_secret.as_str(), &recipient_armors, &signcrypt_xml)
        })
        .await??;
        let b64 = base64_encode_openpgp_block(&armored)?;
        let raw_bytes = B64
            .decode(&b64)
            .map_err(|e| CoreError::OpenPgp(format!("decode encrypted message base64: {e}")))?;

        for peer in newly_pqc_peers {
            self.pin_pqc_peer_if_needed(&peer, store).await?;
        }

        Ok(EncryptedPayload {
            protocol_id: "openpgp",
            raw_bytes,
            used_pqc,
            sender_fingerprint: primary.fingerprint,
            recipient_fingerprints: recipient_fps,
        })
    }

    /// Decrypt, verify inner signature, validate XEP-0373 `<signcrypt/>` affixes, and extract
    /// `<payload/>` child elements.
    ///
    /// **Fail-closed invariants**:
    /// - `SignatureStatus::OuterSignature` is NEVER classified as `Verified`; it is returned as
    ///   [`MessageTrust::Untrusted`] carrying [`OUTER_SIGNATURE_NOTE`].
    /// - Reflection (`<to/>` mismatch) and stale/future `<time/>` outside ±7d (or pre-2000 archive
    ///   bound) fail closed with an error.
    pub async fn decrypt_ox_message(
        &mut self,
        sender_jid: &str,
        expected_addressee: &str,
        raw_openpgp_bytes: &[u8],
        validation_ctx: &SigncryptValidationContext,
        store: &dyn AccountStore,
    ) -> CoreResult<DecryptedPayload> {
        self.decrypt_ox_message_with_addressees(
            sender_jid,
            &[expected_addressee],
            raw_openpgp_bytes,
            validation_ctx,
            store,
        )
        .await
    }

    /// Multi-addressee variant of [`Self::decrypt_ox_message`] accepting `<signcrypt><to/>`
    /// matching any JID in `expected_addressees` (e.g. either room JID or own JID in MUC).
    pub async fn decrypt_ox_message_with_addressees(
        &mut self,
        sender_jid: &str,
        expected_addressees: &[&str],
        raw_openpgp_bytes: &[u8],
        validation_ctx: &SigncryptValidationContext,
        store: &dyn AccountStore,
    ) -> CoreResult<DecryptedPayload> {
        self.ensure_loaded(store).await?;
        if self.primary_key.is_none() && self.secondary_keys.is_empty() {
            return Err(CoreError::OpenPgp(
                "no local OpenPGP secret keys available for decryption".into(),
            ));
        }

        let sender_bare = canonical_bare_jid(sender_jid);
        let allow_retired_certs = validation_ctx.from_archive;
        self.ensure_peer_certs_loaded(&sender_bare, store).await?;

        let mut candidate_sender_certs: Vec<String> = self
            .peer_certs
            .get(&sender_bare)
            .map(|list| {
                list.iter()
                    .filter(|c| {
                        if c.is_active {
                            return true;
                        }
                        if let Some(retired_ms) = c.inactive_at {
                            if !(validation_ctx.from_archive || validation_ctx.from_retry) {
                                return false;
                            }
                            validation_ctx.archive_timestamp.is_none_or(|ts| {
                                ts.timestamp_millis()
                                    <= retired_ms.saturating_add(INACTIVE_CERT_GRACE_MS)
                            })
                        } else {
                            allow_retired_certs
                        }
                    })
                    .map(|c| c.public_armored.clone())
                    .collect()
            })
            .unwrap_or_default();

        // Include own keys when verifying self-authored messages (Carbons sent / MAM).
        if sender_bare == self.account_jid {
            if let Some(ref primary) = self.primary_key {
                candidate_sender_certs.push(primary.public_armored.clone());
            }
            if allow_retired_certs {
                for sec in &self.secondary_keys {
                    candidate_sender_certs.push(sec.public_armored.clone());
                }
            }
        }

        let secret_owned: Vec<ZeroizingString> = self
            .all_secret_armored_refs()
            .into_iter()
            .map(ZeroizingString::from)
            .collect();
        let raw_owned = raw_openpgp_bytes.to_vec();
        let output = run_blocking_crypto("openpgp decrypt_and_verify task failed", move || {
            let refs: Vec<&str> = secret_owned.iter().map(|s| s.as_str()).collect();
            decrypt_and_verify(&raw_owned, &refs, &candidate_sender_certs)
        })
        .await??;

        // Fail-closed signature classification: NEVER unwrap or render unsigned or cryptographically
        // forged (`SignatureStatus::None` / `SignatureStatus::Bad`) OX payloads!
        let mut notes: Vec<String> = Vec::new();
        let mut trust = match output.signature_status {
            SignatureStatus::None => {
                return Err(CoreError::OpenPgp(
                    "rejected unsigned OpenPGP message (XEP-0373 requires inner signature)".into(),
                ));
            }
            SignatureStatus::Bad => {
                let reason = if output.signature_not_yet_valid == Some(true) {
                    "rejected OpenPGP message: signature creation time is in the future"
                } else {
                    "rejected OpenPGP message: inner signature failed cryptographic verification"
                };
                return Err(CoreError::OpenPgp(reason.into()));
            }
            SignatureStatus::OuterSignature => {
                notes.push(OUTER_SIGNATURE_NOTE.to_string());
                MessageTrust::Untrusted
            }
            SignatureStatus::MissingKey => {
                notes.push("Sender OpenPGP public key not available to verify signature".into());
                MessageTrust::Untrusted
            }
            SignatureStatus::Verified => {
                let signer_fp = output
                    .signer_fingerprint
                    .as_deref()
                    .map(to_xep0373_fingerprint)
                    .unwrap_or_default();
                if sender_bare == self.account_jid {
                    let decision = self.decision_for(&sender_bare, &signer_fp);
                    let is_own_primary = self
                        .primary_key
                        .as_ref()
                        .is_some_and(|p| fingerprints_equal(&p.fingerprint, &signer_fp));
                    let is_own_secondary = allow_retired_certs
                        && decision != Some(KeyDecision::Untrusted)
                        && self
                            .secondary_keys
                            .iter()
                            .any(|s| fingerprints_equal(&s.fingerprint, &signer_fp));
                    if is_own_primary || is_own_secondary {
                        MessageTrust::Verified
                    } else {
                        let (t, mut n) = self.trust_for_verified_signer(&sender_bare, &signer_fp);
                        notes.append(&mut n);
                        t
                    }
                } else {
                    let (t, mut n) = self.trust_for_verified_signer(&sender_bare, &signer_fp);
                    notes.append(&mut n);
                    t
                }
            }
        };

        // Unwrap & validate XEP-0373 <signcrypt/> envelope.
        let envelope = unwrap_signcrypt(&output.plaintext)?;
        validate_signcrypt_envelope_any(&envelope, expected_addressees, now_utc(), validation_ctx)?;

        let children = parse_payload_envelope(&envelope.payload_xml).ok_or_else(|| {
            CoreError::OpenPgp("signcrypt <payload/> could not be parsed".into())
        })?;

        let mut signature_status = output.signature_status;
        let mut signature_verified = output.signature_verified;
        let mut signer_fingerprint = output
            .signer_fingerprint
            .map(|fp| to_xep0373_fingerprint(&fp));

        // Enforce `inactive_at` retirement cutoff against signed `<time/>` (and archive timestamp)
        // so retired peer keys verify messages authored before retirement (both archived and
        // deferred live retries) but NEVER messages stamped after retirement.
        if signature_status == SignatureStatus::Verified && sender_bare != self.account_jid {
            if let Some(ref signer_fp) = signer_fingerprint {
                let retired_cutoff_exceeded = self
                    .peer_certs
                    .get(&sender_bare)
                    .and_then(|list| {
                        list.iter()
                            .find(|c| fingerprints_equal(&c.fingerprint, signer_fp))
                    })
                    .is_some_and(|cert| {
                        !cert.is_active
                            && cert.inactive_at.is_some_and(|retired_ms| {
                                let cutoff = retired_ms.saturating_add(INACTIVE_CERT_GRACE_MS);
                                envelope.timestamp.timestamp_millis() > cutoff
                                    || validation_ctx
                                        .archive_timestamp
                                        .is_some_and(|ts| ts.timestamp_millis() > cutoff)
                            })
                    });
                if retired_cutoff_exceeded {
                    signature_status = SignatureStatus::MissingKey;
                    signature_verified = false;
                    signer_fingerprint = None;
                    trust = MessageTrust::Untrusted;
                    notes.clear();
                    notes.push(
                        "Sender OpenPGP key was retired before this message timestamp".into(),
                    );
                }
            }
        }

        // PQC pin & live downgrade detection for verified peer messages.
        if signature_status == SignatureStatus::Verified && sender_bare != self.account_jid {
            let signer_is_pqc = signer_fingerprint
                .as_deref()
                .and_then(|fp| {
                    self.peer_certs.get(&sender_bare).and_then(|list| {
                        list.iter()
                            .find(|c| fingerprints_equal(&c.fingerprint, fp))
                            .map(|c| c.is_post_quantum)
                    })
                })
                .unwrap_or(false);
            if output.decrypted_with_pqc && signer_is_pqc {
                if matches!(trust, MessageTrust::Verified | MessageTrust::Tofu) {
                    self.pin_pqc_peer_if_needed(&sender_bare, store).await?;
                }
            } else if self.is_peer_pqc_pinned(&sender_bare) {
                let is_pqc_downgrade = if allow_retired_certs {
                    self.trust_records
                        .pqc_peers_map()
                        .get(&sender_bare)
                        .and_then(|pinned_since| DateTime::parse_from_rfc3339(pinned_since).ok())
                        .is_some_and(|pinned_dt| {
                            let grace_cutoff =
                                pinned_dt.with_timezone(&Utc) + chrono::Duration::minutes(5);
                            envelope.timestamp > grace_cutoff
                        })
                } else {
                    true
                };
                if is_pqc_downgrade {
                    trust = MessageTrust::Untrusted;
                    notes.push(PQC_DOWNGRADE_NOTE.to_string());
                }
            }
        }

        let security = MessageSecurity {
            protocol_id: "openpgp".to_string(),
            trust,
            fingerprint: signer_fingerprint,
            notes,
            decrypted_with_pqc: output.decrypted_with_pqc,
        };

        Ok(DecryptedPayload {
            children,
            envelope_timestamp: envelope.timestamp,
            security,
            signature_status,
            signature_verified,
        })
    }

    /// Encrypt media bytes for XEP-0454 (`aesgcm://`).
    pub fn encrypt_media(plaintext: &[u8]) -> CoreResult<(Vec<u8>, AesgcmFragment)> {
        Ok(encrypt_media_bytes(plaintext)?)
    }

    /// Decrypt XEP-0454 (`aesgcm://`) media ciphertext.
    pub fn decrypt_media(ciphertext: &[u8], fragment: &AesgcmFragment) -> CoreResult<Vec<u8>> {
        Ok(decrypt_media_bytes(ciphertext, fragment)?)
    }

    // --- Internal helpers ---

    async fn merge_persisted_secondary_keys_on_recovery(
        &mut self,
        passphrase: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<()> {
        let primary_fp = self
            .primary_key
            .as_ref()
            .map(|p| p.fingerprint.clone());

        #[cfg(not(target_arch = "wasm32"))]
        if let Some(vault) = self.key_vault.clone() {
            let jid = self.account_jid.clone();
            if let Ok(Ok(vault_secs)) =
                run_blocking_crypto("openpgp recover vault secondary keys", move || {
                    vault.load_secondary(&jid)
                })
                .await
            {
                for sec in vault_secs {
                    if !primary_fp
                        .as_deref()
                        .is_some_and(|pfp| fingerprints_equal(pfp, &sec.fingerprint))
                    {
                        self.push_secondary_dedup(sec);
                    }
                }
            }
        }

        if let Some(bytes) = store.get_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS).await? {
            if let Ok(armoreds) = serde_json::from_slice::<Vec<String>>(&bytes) {
                if !armoreds.is_empty() {
                    let effective_pw = ZeroizingString::from(
                        self.storage_passphrase.as_deref().unwrap_or(passphrase),
                    );
                    let raw_pw = ZeroizingString::from(passphrase);
                    let (unlocked, still_locked) = run_blocking_crypto(
                        "openpgp recover kv secondary keys",
                        move || {
                            let mut unlocked_out = Vec::new();
                            let mut locked_out: Vec<(Option<String>, String)> = Vec::new();
                            for armored in armoreds {
                                let trimmed = raw_pw.as_str().trim();
                                let parsed = parse_tsks_from_input(&armored, effective_pw.as_str())
                                    .or_else(|_| {
                                        if effective_pw.as_str() != raw_pw.as_str() {
                                            parse_tsks_from_input(&armored, raw_pw.as_str())
                                        } else {
                                            Err(anyhow::anyhow!("skip duplicate passphrase"))
                                        }
                                    })
                                    .or_else(|_| {
                                        if trimmed != raw_pw.as_str()
                                            && trimmed != effective_pw.as_str()
                                        {
                                            parse_tsks_from_input(&armored, trimmed)
                                        } else {
                                            Err(anyhow::anyhow!("skip duplicate trimmed"))
                                        }
                                    })
                                    .or_else(|_| parse_tsks_from_input(&armored, ""));
                                if let Ok(mut bundles) = parsed {
                                    if let Some(b) = bundles.drain(..).next() {
                                        unlocked_out.push(b);
                                        continue;
                                    }
                                }
                                let fp_opt = inspect_key_fingerprint(&armored).ok();
                                locked_out.push((fp_opt, armored));
                            }
                            (unlocked_out, locked_out)
                        },
                    )
                    .await?;
                    for sec in unlocked {
                        if !primary_fp
                            .as_deref()
                            .is_some_and(|pfp| fingerprints_equal(pfp, &sec.fingerprint))
                        {
                            self.push_secondary_dedup(sec);
                        }
                    }
                    for (fp_opt, armored) in still_locked {
                        self.preserve_locked_secondary_armor(fp_opt, armored);
                    }
                }
            }
        }
        Ok(())
    }

    fn preserve_locked_secondary_armor(&mut self, fp_opt: Option<String>, armored: String) {
        let dup_primary = fp_opt.as_deref().is_some_and(|fp| {
            self.primary_key
                .as_ref()
                .is_some_and(|p| fingerprints_equal(&p.fingerprint, fp))
        });
        let dup_secondary = fp_opt.as_deref().is_some_and(|fp| {
            self.secondary_keys
                .iter()
                .any(|k| fingerprints_equal(&k.fingerprint, fp))
        });
        let dup_preserved = self.preserved_locked_secondary_armors.iter().any(
            |(existing_fp, existing_armored)| {
                existing_armored == &armored
                    || fp_opt.as_deref().is_some_and(|fp| {
                        existing_fp
                            .as_deref()
                            .is_some_and(|efp| fingerprints_equal(efp, fp))
                    })
            },
        );
        if !dup_primary && !dup_secondary && !dup_preserved {
            self.preserved_locked_secondary_armors
                .push((fp_opt, armored));
        }
    }

    fn all_secret_armored_refs(&self) -> Vec<&str> {
        let mut refs = Vec::with_capacity(
            usize::from(self.primary_key.is_some()) + self.secondary_keys.len(),
        );
        if let Some(ref primary) = self.primary_key {
            refs.push(primary.secret_armored.as_str());
        }
        for sec in &self.secondary_keys {
            refs.push(sec.secret_armored.as_str());
        }
        refs
    }

    fn push_secondary_dedup(&mut self, bundle: KeyBundle) {
        if !self
            .secondary_keys
            .iter()
            .any(|k| fingerprints_equal(&k.fingerprint, &bundle.fingerprint))
        {
            self.secondary_keys.push(bundle);
        }
    }

    fn decision_for(&self, peer_bare: &str, canonical_fp: &str) -> Option<KeyDecision> {
        self.trust_records
            .peers
            .get(peer_bare)
            .and_then(|map| map.get(canonical_fp))
            .map(|rec| rec.decision)
    }

    fn remove_account_hold(&mut self, peer_bare: &str, canonical_fp: &str) {
        if let Some(ref mut holds) = self.trust_records.account_holds {
            let mut empty_keys = Vec::new();
            for (k, fps) in holds.iter_mut() {
                if canonical_bare_jid(k) == peer_bare {
                    fps.retain(|existing| !fingerprints_equal(existing, canonical_fp));
                    if fps.is_empty() {
                        empty_keys.push(k.clone());
                    }
                }
            }
            for k in empty_keys {
                holds.remove(&k);
            }
            if holds.is_empty() {
                self.trust_records.account_holds = None;
            }
        }
    }

    async fn ensure_peer_certs_loaded(
        &mut self,
        peer_bare: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<()> {
        if self.peer_certs.contains_key(peer_bare)
            || self.peer_certs_checked_empty.contains(peer_bare)
        {
            return Ok(());
        }
        let cached = store.get_peer_certs(peer_bare).await?;
        if !cached.is_empty() {
            self.peer_certs.insert(peer_bare.to_owned(), cached);
        } else {
            if self.peer_certs_checked_empty.len() >= MAX_NEGATIVE_PEER_CACHE_ENTRIES
                && !self.peer_certs_checked_empty.contains(peer_bare)
            {
                let _ = self.peer_certs_checked_empty.pop_first();
            }
            self.peer_certs_checked_empty.insert(peer_bare.to_owned());
        }
        Ok(())
    }

    async fn pin_pqc_peer_if_needed(
        &mut self,
        peer_bare: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<()> {
        // Never mutate `trust_records.pqc_peers` while the own signing key is locked/absent:
        // writing unsealed `pqc_peers` would falsely trip `TrustStateStatus::Compromised` on unlock.
        if self.primary_key.is_none() {
            return Ok(());
        }
        let mut pins = self.trust_records.pqc_peers_map();
        if pins.contains_key(peer_bare) {
            return Ok(());
        }
        pins.insert(
            peer_bare.to_owned(),
            now_utc().to_rfc3339_opts(SecondsFormat::Secs, true),
        );
        self.trust_records.pqc_peers = Some(pins);
        self.pqc_pins_changed = true;
        let _ = self.save_and_seal_trust_state(store).await?;
        Ok(())
    }

    async fn deactivate_cached_peer_cert(
        &mut self,
        peer_bare: &str,
        fp: &str,
        store: &dyn AccountStore,
    ) -> CoreResult<()> {
        if let Some(list) = self.peer_certs.get_mut(peer_bare) {
            let retired_now = now_ms();
            let mut changed = false;
            for cert in list.iter_mut() {
                if fingerprints_equal(&cert.fingerprint, fp) && cert.is_active {
                    cert.is_active = false;
                    if cert.inactive_at.is_none() {
                        cert.inactive_at = Some(retired_now);
                    }
                    changed = true;
                }
            }
            if changed {
                store.replace_peer_certs(peer_bare, list).await?;
            }
        }
        Ok(())
    }

    async fn record_rejection(
        &mut self,
        peer_bare: &str,
        fp: &str,
        code: CertRejectionCode,
        detail: String,
        store: &dyn AccountStore,
    ) -> CoreResult<()> {
        let norm_fp = to_xep0373_fingerprint(fp);
        let entry = self
            .trust_records
            .rejections
            .entry(peer_bare.to_owned())
            .or_default();
        entry.retain(|r| !(fingerprints_equal(&r.fingerprint, &norm_fp) && r.code == code));
        entry.push(CertRejection {
            fingerprint: norm_fp,
            code,
            detail,
            observed_at: now_utc().to_rfc3339_opts(SecondsFormat::Secs, true),
        });
        if entry.len() > MAX_REJECTIONS_PER_PEER {
            let excess = entry.len() - MAX_REJECTIONS_PER_PEER;
            entry.drain(..excess);
        }
        let raw_records = serialize_trust_records(&self.trust_records)?;
        store
            .put_kv(KV_NS_OPENPGP_TRUST, TRUST_RECORDS_STORAGE_KEY, &raw_records)
            .await?;
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl E2eeProvider for OpenPgpProvider {
    fn protocol_id(&self) -> &'static str {
        "openpgp"
    }

    async fn encrypt_message(
        &mut self,
        req: EncryptMessageRequest,
        store: &dyn AccountStore,
    ) -> CoreResult<EncryptedPayload> {
        self.encrypt_ox_message(
            &req.recipients,
            &req.payload_children,
            req.allow_pqc_downgrade,
            store,
        )
        .await
    }

    async fn decrypt_message(
        &mut self,
        req: DecryptMessageRequest,
        store: &dyn AccountStore,
    ) -> CoreResult<DecryptedPayload> {
        self.decrypt_ox_message(
            &req.sender_jid,
            &req.expected_addressee,
            &req.raw_bytes,
            &req.validation_ctx,
            store,
        )
        .await
    }

    fn status(&self) -> E2eeProviderStatus {
        E2eeProviderStatus {
            protocol_id: "openpgp".to_string(),
            ready: self.primary_key.is_some(),
            is_post_quantum: self
                .primary_key
                .as_ref()
                .map(|k| k.is_post_quantum)
                .unwrap_or(false),
            fingerprint: self.primary_key.as_ref().map(|k| k.fingerprint.clone()),
        }
    }
}

/// Build `<verifications-data xmlns='...'><data>base64(armored)</data></verifications-data>`
/// matching `packages/openpgp-plugin/src/verificationSync.ts`.
pub fn build_verifications_data_element(xmlns: &str, armored: &str) -> Element {
    let encoded = B64.encode(armored.as_bytes());
    Element::builder("verifications-data", xmlns)
        .append(Element::builder("data", xmlns).append(encoded).build())
        .build()
}

/// Parse `<verifications-data xmlns='urn:xmpp:fluux:verifications:1|0'><data>...</data></verifications-data>`.
/// Returns `Some((armored_utf8, is_legacy_v0))`.
pub fn parse_verifications_data_element(el: &Element) -> Option<(String, bool)> {
    let is_legacy = if el.is("verifications-data", ns::FLUUX_VERIFICATIONS) {
        false
    } else if el.is("verifications-data", ns::FLUUX_VERIFICATIONS_V0) {
        true
    } else {
        return None;
    };
    let data = el.children().find(|c| c.name() == "data")?;
    let cleaned: String = data.text().chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let bytes = B64.decode(&cleaned).ok()?;
    let armored = String::from_utf8(bytes).ok()?;
    Some((armored, is_legacy))
}

/// Helper to build an attribute-safe empty `<body/>` or child elements for OX payloads.
pub fn build_ox_body_element(body: &str) -> Element {
    Element::builder("body", ns::JABBER_CLIENT)
        .append(body)
        .build()
}

/// Standard XEP-0373 §4.1 PEP `publish-options` for `urn:xmpp:openpgp:0:public-keys`.
pub(crate) fn public_keys_list_publish_options() -> PublishOptions {
    PublishOptions {
        persist_items: Some(true),
        access_model: Some(AccessModel::Open),
        max_items: Some(MaxItems::Count(1)),
        send_last_published_item: Some(SendLastPublished::OnSubAndPresence),
        deliver_payloads: Some(true),
        ..PublishOptions::default()
    }
}

/// Build an XEP-0461 `<reply/>` child element for embedding inside OX `<payload/>`.
pub fn build_ox_reply_element(to: Option<&str>, id: &str) -> Element {
    let mut b = Element::builder("reply", ns::REPLY).attr(nc("id"), id);
    if let Some(t) = to {
        b = b.attr(nc("to"), t);
    }
    b.build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use yakyu_store::InMemoryAccountStore;

    #[tokio::test]
    async fn export_secret_key_async_rejects_empty_and_whitespace_passphrase() {
        let store = InMemoryAccountStore::new("alice@example.com");
        let mut provider = OpenPgpProvider::new("alice@example.com");
        provider
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &store)
            .await
            .expect("generate v6 PQC key");

        for bad in ["", "   ", "\t\n"] {
            let sync_err = provider
                .export_secret_key(None, bad)
                .expect_err("sync export_secret_key must reject blank passphrase");
            assert!(
                matches!(sync_err, CoreError::InvalidArgument(_)),
                "expected InvalidArgument for sync export, got {sync_err:?}"
            );

            let async_err = provider
                .export_secret_key_async(None, bad)
                .await
                .expect_err("async export_secret_key_async must reject blank passphrase");
            assert!(
                matches!(async_err, CoreError::InvalidArgument(_)),
                "expected InvalidArgument for async export, got {async_err:?}"
            );
        }

        let exported = provider
            .export_secret_key_async(None, "strong-backup-passphrase")
            .await
            .expect("non-empty passphrase must succeed");
        assert!(exported.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"));
    }

    #[tokio::test]
    async fn import_and_restore_while_locked_preserve_persisted_secondary_keys() {
        let store = InMemoryAccountStore::new("alice@example.com");
        let mut provider = OpenPgpProvider::new("alice@example.com");
        let k1 = provider
            .generate_or_upgrade_key_with_passphrase(
                KeyProfile::V6Pqc,
                Some("vault-pass-1"),
                &store,
            )
            .await
            .unwrap();
        // Rotate to a new primary so k1 becomes a persisted secondary key.
        let k2 = provider
            .generate_or_upgrade_key_with_passphrase(
                KeyProfile::V6Pqc,
                Some("vault-pass-1"),
                &store,
            )
            .await
            .unwrap();
        assert_ne!(k1.fingerprint, k2.fingerprint);
        assert_eq!(provider.account_status().secondary_keys.len(), 1);

        let k2_exported = provider
            .export_secret_key_async(None, "vault-pass-1")
            .await
            .unwrap();
        let backup = provider
            .create_backup_armored_async("vault-pass-1", true)
            .await
            .unwrap();

        // Simulate reload in locked state (secondary_keys empty in RAM while locked).
        let mut locked_provider = OpenPgpProvider::new("alice@example.com");
        locked_provider.load_from_store(&store).await.unwrap();
        assert!(locked_provider.account_status().is_locked);
        assert!(locked_provider.secondary_keys.is_empty());

        // Path 1: import_secret_key while locked MUST preserve persisted secondary key k1!
        locked_provider
            .import_secret_key(&k2_exported, "vault-pass-1", false, &store)
            .await
            .unwrap();
        assert!(
            locked_provider
                .account_status()
                .secondary_keys
                .iter()
                .any(|s| fingerprints_equal(&s.fingerprint, &k1.fingerprint)),
            "import_secret_key while locked must preserve persisted secondary keys"
        );

        // Path 2: restore_backup_armored while locked with a different primary-only backup
        // must also preserve persisted secondary key k1 (or merge cleanly)!
        let mut fresh_other = OpenPgpProvider::new("alice@example.com");
        let other_store = InMemoryAccountStore::new("alice@example.com");
        let k3 = fresh_other
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &other_store)
            .await
            .unwrap();
        let k3_backup = fresh_other
            .create_backup_armored_async("other-pass", true)
            .await
            .unwrap();

        let mut locked2 = OpenPgpProvider::new("alice@example.com");
        locked2.load_from_store(&store).await.unwrap();
        assert!(locked2.account_status().is_locked);
        locked2
            .restore_backup_armored(&k3_backup, "other-pass", &store)
            .await
            .unwrap();
        assert!(fingerprints_equal(
            &locked2.account_status().primary_key.unwrap().fingerprint,
            &k3.fingerprint
        ));
        // Even when passphrase differs ("other-pass" vs "vault-pass-1"), KV_SECONDARY_KEYS must NOT be wiped to []!
        let kv_sec_bytes = store
            .get_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS)
            .await
            .unwrap()
            .expect("KV_SECONDARY_KEYS must remain present");
        let kv_secs: Vec<String> = serde_json::from_slice(&kv_sec_bytes).unwrap();
        assert!(
            !kv_secs.is_empty(),
            "persisted locked secondary keys must not be wiped to [] on locked restore"
        );

        // Restoring with matching passphrase recovers both primary and secondary cleanly.
        let mut locked3 = OpenPgpProvider::new("alice@example.com");
        locked3.load_from_store(&store).await.unwrap();
        locked3
            .restore_backup_armored(&backup, "vault-pass-1", &store)
            .await
            .unwrap();
        assert!(locked3
            .account_status()
            .secondary_keys
            .iter()
            .any(|s| fingerprints_equal(&s.fingerprint, &k1.fingerprint)));
    }

    #[tokio::test]
    async fn post_pin_classical_mam_message_triggers_pqc_downgrade_while_pre_pin_is_allowed() {
        let alice_store = InMemoryAccountStore::new("alice@example.com");
        let bob_store = InMemoryAccountStore::new("bob@example.com");
        let mut alice = OpenPgpProvider::new("alice@example.com");
        let mut bob_pqc = OpenPgpProvider::new("bob@example.com");
        let mut bob_v4 = OpenPgpProvider::new("bob@example.com");
        let bob_v4_store = InMemoryAccountStore::new("bob@example.com");

        let alice_key = alice
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &alice_store)
            .await
            .unwrap();
        let bob_pqc_key = bob_pqc
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &bob_store)
            .await
            .unwrap();
        let bob_v4_key = bob_v4
            .generate_or_upgrade_key(KeyProfile::V4Cv25519, &bob_v4_store)
            .await
            .unwrap();

        // Exchange keys: Alice caches Bob's V6Pqc (active) and V4Cv25519 (active so both verify).
        let alice_pub = alice.export_public_key().unwrap();
        let bob_pqc_pub = bob_pqc.export_public_key().unwrap();
        let bob_v4_pub = bob_v4.export_public_key().unwrap();

        alice
            .ingest_peer_pubkey("bob@example.com", Some(&bob_pqc_key.fingerprint), bob_pqc_pub.as_bytes(), &alice_store)
            .await
            .unwrap();
        alice
            .ingest_peer_pubkey("bob@example.com", Some(&bob_v4_key.fingerprint), bob_v4_pub.as_bytes(), &alice_store)
            .await
            .unwrap();
        alice
            .ingest_peer_key_list(
                "bob@example.com",
                &[
                    OxPublicKeyMetadata {
                        fingerprint: bob_pqc_key.fingerprint.clone(),
                        date: String::new(),
                        is_v6: true,
                    },
                    OxPublicKeyMetadata {
                        fingerprint: bob_v4_key.fingerprint.clone(),
                        date: String::new(),
                        is_v6: false,
                    },
                ],
                &alice_store,
            )
            .await
            .unwrap();
        bob_v4
            .ingest_peer_pubkey("alice@example.com", Some(&alice_key.fingerprint), alice_pub.as_bytes(), &bob_v4_store)
            .await
            .unwrap();
        bob_v4
            .ingest_peer_key_list(
                "alice@example.com",
                &[OxPublicKeyMetadata {
                    fingerprint: alice_key.fingerprint.clone(),
                    date: String::new(),
                    is_v6: true,
                }],
                &bob_v4_store,
            )
            .await
            .unwrap();

        // Encrypt a classical V4 message from Bob to Alice (envelope timestamp = now).
        let classical = bob_v4
            .encrypt_ox_message(
                &["alice@example.com".to_string()],
                &[build_ox_body_element("classical payload")],
                true,
                &bob_v4_store,
            )
            .await
            .unwrap();

        // Pin Bob as PQC with `pinned_since` = now - 10 minutes -> message timestamp is strictly > pinned_since + 5m!
        let mut pins = BTreeMap::new();
        pins.insert(
            "bob@example.com".to_string(),
            (now_utc() - chrono::Duration::minutes(10))
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        );
        alice.trust_records.pqc_peers = Some(pins);

        let mam_ctx = SigncryptValidationContext {
            from_retry: false,
            from_archive: true,
            archive_timestamp: Some(now_utc()),
        };
        let post_pin = alice
            .decrypt_ox_message(
                "bob@example.com",
                "alice@example.com",
                &classical.raw_bytes,
                &mam_ctx,
                &alice_store,
            )
            .await
            .unwrap();
        assert_eq!(post_pin.security.trust, MessageTrust::Untrusted);
        assert!(
            post_pin.security.notes.iter().any(|n| n == PQC_DOWNGRADE_NOTE),
            "post-pin classical MAM message must flag PQC_DOWNGRADE_NOTE, got {:?}",
            post_pin.security.notes
        );

        // Now set `pinned_since` = now + 10 minutes (message predates the PQC pin!) -> must NOT flag downgrade!
        let mut future_pins = BTreeMap::new();
        future_pins.insert(
            "bob@example.com".to_string(),
            (now_utc() + chrono::Duration::minutes(10))
                .to_rfc3339_opts(SecondsFormat::Secs, true),
        );
        alice.trust_records.pqc_peers = Some(future_pins);
        let pre_pin = alice
            .decrypt_ox_message(
                "bob@example.com",
                "alice@example.com",
                &classical.raw_bytes,
                &mam_ctx,
                &alice_store,
            )
            .await
            .unwrap();
        assert!(
            !pre_pin.security.notes.iter().any(|n| n == PQC_DOWNGRADE_NOTE),
            "historical pre-pin classical MAM message must NOT flag PQC_DOWNGRADE_NOTE"
        );
    }

    #[tokio::test]
    async fn e2ee_hygiene_bounds_rejections_no_empty_peer_certs_and_caps_negative_caches() {
        let store = InMemoryAccountStore::new("alice@example.com");
        let mut provider = OpenPgpProvider::new("alice@example.com");

        // 1. ingest_peer_key_list with no cached certs MUST NOT insert empty Vec into peer_certs.
        let missing = provider
            .ingest_peer_key_list("ghost@example.com", &[], &store)
            .await
            .unwrap();
        assert!(missing.is_empty());
        assert!(!provider.peer_certs.contains_key("ghost@example.com"));

        // 2. record_rejection deduplicates by (fingerprint, code) and caps at MAX_REJECTIONS_PER_PEER (10).
        for i in 0..15u32 {
            let fp = format!("{i:040X}");
            provider
                .record_rejection(
                    "peer@example.com",
                    &fp,
                    CertRejectionCode::ValidationFailed,
                    format!("err-{i}"),
                    &store,
                )
                .await
                .unwrap();
        }
        // Duplicate of last fp+code should update without growing past cap.
        let dup_fp = format!("{:040X}", 14u32);
        provider
            .record_rejection(
                "peer@example.com",
                &dup_fp,
                CertRejectionCode::ValidationFailed,
                "err-14-updated".into(),
                &store,
            )
            .await
            .unwrap();
        let list = &provider.trust_records.rejections["peer@example.com"];
        assert_eq!(list.len(), MAX_REJECTIONS_PER_PEER);
        assert_eq!(list.last().unwrap().detail, "err-14-updated");

        // 3. confirmed_no_key_peers is bounded at MAX_NEGATIVE_PEER_CACHE_ENTRIES.
        for i in 0..(MAX_NEGATIVE_PEER_CACHE_ENTRIES + 25) {
            provider.mark_peer_confirmed_no_keys(&format!("u{i:05}@example.com"));
        }
        assert!(provider.confirmed_no_key_peers.len() <= MAX_NEGATIVE_PEER_CACHE_ENTRIES);
    }

    #[tokio::test]
    async fn reload_and_unlock_preserve_still_locked_secondary_keys_across_saves() {
        let store = InMemoryAccountStore::new("alice@example.com");
        let mut provider = OpenPgpProvider::new("alice@example.com");

        // Primary k2 + secondary k1 locked under "pass-1".
        let k1 = provider
            .generate_or_upgrade_key_with_passphrase(
                KeyProfile::V6Pqc,
                Some("pass-1"),
                &store,
            )
            .await
            .unwrap();
        let k2 = provider
            .generate_or_upgrade_key_with_passphrase(
                KeyProfile::V6Pqc,
                Some("pass-1"),
                &store,
            )
            .await
            .unwrap();
        assert_ne!(k1.fingerprint, k2.fingerprint);

        // Prepare k3 backup encrypted under a different passphrase "pass-2".
        let other_store = InMemoryAccountStore::new("alice@example.com");
        let mut other = OpenPgpProvider::new("alice@example.com");
        let k3 = other
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &other_store)
            .await
            .unwrap();
        let k3_backup = other
            .create_backup_armored_async("pass-2", true)
            .await
            .unwrap();

        // Reload in locked state and recover k3 under "pass-2".
        let mut recovered = OpenPgpProvider::new("alice@example.com");
        recovered.load_from_store(&store).await.unwrap();
        assert!(recovered.account_status().is_locked);
        recovered
            .restore_backup_armored(&k3_backup, "pass-2", &store)
            .await
            .unwrap();

        // Fresh restart: load_from_store + unlock_with_passphrase("pass-2") -> save_keys_to_store().
        let mut restarted = OpenPgpProvider::new("alice@example.com");
        restarted.load_from_store(&store).await.unwrap();
        assert!(restarted.account_status().is_locked);
        let status = restarted
            .unlock_with_passphrase("pass-2", &store)
            .await
            .unwrap();
        assert!(!status.is_locked);
        assert!(fingerprints_equal(
            &status.primary_key.unwrap().fingerprint,
            &k3.fingerprint
        ));

        restarted.save_keys_to_store(&store).await.unwrap();
        let kv_bytes = store
            .get_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS)
            .await
            .unwrap()
            .expect("KV_SECONDARY_KEYS must remain present after unlock + save");
        let kv_armors: Vec<String> = serde_json::from_slice(&kv_bytes).unwrap();
        assert!(
            kv_armors.iter().any(|armored| {
                inspect_key_fingerprint(armored)
                    .ok()
                    .as_deref()
                    .is_some_and(|fp| fingerprints_equal(fp, &k1.fingerprint))
            }),
            "k1 armored entry must still be preserved in KV_SECONDARY_KEYS after unlock + save"
        );

        // Also cover the load_from_store unlocked-primary path with a locked secondary entry.
        let unlocked_primary_store = InMemoryAccountStore::new("alice@example.com");
        unlocked_primary_store
            .put_kv(
                KV_NS_OPENPGP_KEYS,
                KV_PRIMARY_KEY,
                restarted
                    .primary_key
                    .as_ref()
                    .unwrap()
                    .secret_armored
                    .as_str()
                    .as_bytes(),
            )
            .await
            .unwrap();
        unlocked_primary_store
            .put_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS, &kv_bytes)
            .await
            .unwrap();

        let mut loaded_unlocked = OpenPgpProvider::new("alice@example.com");
        loaded_unlocked
            .load_from_store(&unlocked_primary_store)
            .await
            .unwrap();
        assert!(!loaded_unlocked.account_status().is_locked);
        loaded_unlocked
            .save_keys_to_store(&unlocked_primary_store)
            .await
            .unwrap();
        let kv_bytes_after = unlocked_primary_store
            .get_kv(KV_NS_OPENPGP_KEYS, KV_SECONDARY_KEYS)
            .await
            .unwrap()
            .expect("KV_SECONDARY_KEYS must remain present after load_from_store + save");
        let kv_armors_after: Vec<String> = serde_json::from_slice(&kv_bytes_after).unwrap();
        assert!(
            kv_armors_after.iter().any(|armored| {
                inspect_key_fingerprint(armored)
                    .ok()
                    .as_deref()
                    .is_some_and(|fp| fingerprints_equal(fp, &k1.fingerprint))
            }),
            "k1 armored entry must still be preserved in KV_SECONDARY_KEYS after load_from_store + save"
        );
    }
}

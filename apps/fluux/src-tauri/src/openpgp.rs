// @scope.file tauri.openpgp
// @hash sha256:78b3f22157ad2c6f
// @ref default tauri.macos_secrets sha256:e7eb835415b6c5f2
// @ref default tauri.notifications.settings_pane sha256:0c3191ac532ba020
// @ref default tauri.openpgp_backup sha256:f964e8780789858e
// @ref default tauri.openpgp_storage sha256:65918b8d6c4d4204
// @ref.ignore yakyu_openpgp.storage : legacy tauri.openpgp_storage method name parity
// Own native Sequoia-PGP cryptographic operations and Tauri IPC commands for XEP-0373 (OX) signcrypt, key generation, backup import/export, and subkey rotation. Serializes per-account key lifecycle operations in request order over an in-memory cache backed by openpgp_storage.

//! OpenPGP operations for the XEP-0373 (OX) E2EE plugin.
//!
//! This module exposes Tauri commands that the TypeScript-side plugin
//! (`packages/openpgp-plugin/src/SequoiaPgpPlugin.ts`) invokes for the cryptographic
//! operations it cannot perform in the web layer. The crypto is provided by
//! [Sequoia-PGP](https://sequoia-pgp.org/) with its pure-Rust backend.
//!
//! # Signcrypt
//!
//! Outgoing messages are encrypted to the recipient **and** signed with the
//! sender's signing subkey. On decrypt, if the caller supplies the sender's
//! public key, we verify the signature and return the signing fingerprint so
//! the UI can lift trust from `untrusted` to `trusted` for messages that
//! match a known peer.
//!
//! # Key material lifecycle
//!
//! Keys are persisted across app restarts via [`crate::openpgp_storage`]:
//! the secret key lives on disk encrypted under a per-account passphrase
//! that lives in the OS keychain (or a 0600 fallback file when the
//! keychain is unreachable). The in-memory map here is a cache — the
//! first [`OpenpgpState::ensure_key`] call per account after a restart
//! loads from disk. [`openpgp_forget_account`] removes both the cached
//! entry and the on-disk material. Each account's unlock, import, rotation
//! and forget run one at a time, in the order they were requested.

use anyhow::{anyhow, Context, Result};
use sequoia_openpgp as openpgp;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::State;
use tokio::sync::{Mutex as AsyncMutex, OnceCell as AsyncOnceCell, OwnedMutexGuard};

use crate::keychain_refusal::RefusalState;
use crate::openpgp_storage::{KeyStorage, PassphraseBacking, PersistedKey};

use openpgp::{
    cert::{
        amalgamation::ValidateAmalgamation, Cert, CertBuilder, CertParser, CipherSuite, KeyBuilder,
    },
    crypto::{Password, SessionKey},
    packet::{
        signature::SignatureBuilder,
        Packet, UserID, PKESK, SKESK,
    },
    parse::{
        stream::{
            DecryptionHelper, DecryptorBuilder, MessageLayer, MessageStructure, VerificationHelper,
        },
        Parse,
    },
    policy::StandardPolicy,
    serialize::{
        stream::{Armorer, Encryptor, LiteralWriter, Message, Recipient, Signer},
        SerializeInto,
    },
    types::{KeyFlags, PublicKeyAlgorithm, SignatureType, SymmetricAlgorithm},
    Cert as _Cert, Fingerprint, KeyHandle,
};
use std::time::{Duration, SystemTime};

/// Upper bound on decrypted message plaintext size (8 MiB).
/// Generous enough for any XEP-0373 signcrypt stanza while defending against
/// OpenPGP compressed-data decompression bombs exhausting process memory.
const MAX_MESSAGE_PLAINTEXT_BYTES: u64 = 8 * 1024 * 1024;

/// Clock-skew tolerance (+1 hour) applied when verifying message signatures,
/// matching the Web WASM backend's `clockSkewMs = 3_600_000` so native and
/// Web clients agree identically on future-dated signatures.
const SIGNATURE_CLOCK_SKEW_TOLERANCE_SECS: u64 = 3600;

/// Heap-allocated string whose underlying buffer is overwritten with zeros
/// using volatile writes + a compiler fence when dropped. `Debug` is redacted
/// so cached secret-key armor never leaks into logs or panic messages.
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingString(String);

impl ZeroizingString {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for ZeroizingString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ZeroizingString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for ZeroizingString {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl std::fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("\"<redacted>\"")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        // SAFETY: We own the String's underlying Vec<u8> and clear it right
        // after overwriting every byte, so UTF-8 invariants remain intact.
        unsafe {
            let vec = self.0.as_mut_vec();
            for b in vec.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
            vec.clear();
        }
    }
}

/// Internal-to-Rust bundle. Holds the secret-key material that crypto
/// operations need; **never** crosses the IPC boundary. The Tauri command
/// shims project to [`PublicKeyInfo`] before serializing to the webview.
///
/// Marked `pub(crate)` so other modules in this crate can read it for
/// tests and helpers, but external callers (i.e. JS via Tauri commands)
/// cannot deserialize one — the type intentionally has no `Deserialize`
/// impl and no `Serialize` either.
#[derive(Debug, Clone)]
pub struct KeyBundle {
    /// Upper-case hex fingerprint (40 chars for v4 keys, 64 for v6),
    /// no separators.
    pub fingerprint: String,
    /// ASCII-armored public key block, suitable for publishing to a PEP node.
    pub public_armored: String,
    /// ASCII-armored secret key block. Stays inside the Rust process and is
    /// zeroized on drop (e.g. account forget, key rotation, or shutdown).
    pub secret_armored: ZeroizingString,
    /// `true` when the per-account passphrase is stored in the OS
    /// keychain; `false` when we fell through to a 0600-permissioned
    /// file.
    pub keychain_backed: bool,
    /// ISO 8601 primary-key creation time.
    pub created_at: String,
    /// Upper-case hex fingerprints of the primary key and EVERY subkey of the
    /// full certificate, retired ones included. `public_armored` omits retired
    /// encryption subkeys, so the backup identity record reads this instead.
    pub component_fingerprints: Vec<String>,
    /// OpenPGP primary key packet version (4 = RFC 4880, 6 = RFC 9580).
    pub version: u8,
    /// Human-readable primary key algorithm label (e.g. `"ML-DSA-65+Ed25519"`).
    pub primary_algorithm: String,
    /// Human-readable labels for active transport-encryption subkeys.
    pub encryption_algorithms: Vec<String>,
    /// True iff both primary and at least one active encryption subkey use RFC 9980 PQC.
    pub is_post_quantum: bool,
}

/// IPC DTO returned to the webview by every Tauri command that previously
/// returned a [`KeyBundle`]. Carries only the fields the TS plugin
/// actually consumes — the secret key block stays in the Rust process so
/// a webview compromise (XSS, devtools snoop, log leak) can't exfiltrate
/// the TSK. All crypto operations execute in Rust against the cached
/// [`KeyBundle`]; the TS side only needs the fingerprint to drive the
/// trust UI, the public armor to publish to PEP, and the keychain flag
/// to surface a fallback warning.
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyInfo {
    /// Upper-case hex fingerprint, no separators.
    pub fingerprint: String,
    /// ASCII-armored public key block.
    pub public_armored: String,
    /// `true` when the per-account passphrase is stored in the OS
    /// keychain; `false` when we fell through to a 0600-permissioned
    /// file. Surfaced so the UI can nudge the user to fix their setup.
    pub keychain_backed: bool,
    /// ISO 8601 primary-key creation time.
    pub created_at: String,
    /// Primary and every subkey fingerprint of the full certificate, retired
    /// subkeys included (the public armor above omits them).
    pub component_fingerprints: Vec<String>,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub is_post_quantum: bool,
}

impl From<&KeyBundle> for PublicKeyInfo {
    fn from(bundle: &KeyBundle) -> Self {
        Self {
            fingerprint: bundle.fingerprint.clone(),
            public_armored: bundle.public_armored.clone(),
            keychain_backed: bundle.keychain_backed,
            created_at: bundle.created_at.clone(),
            component_fingerprints: bundle.component_fingerprints.clone(),
            version: bundle.version,
            primary_algorithm: bundle.primary_algorithm.clone(),
            encryption_algorithms: bundle.encryption_algorithms.clone(),
            is_post_quantum: bundle.is_post_quantum,
        }
    }
}

/// IPC DTO describing one archived / decrypt-only secondary secret key stored
/// in the account's local decrypt-only vault (e.g. a legacy v4 key kept to
/// decrypt historical MAM messages after upgrading to RFC 9980 PQC).
/// Never exposes secret material across IPC.
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SecondaryKeyInfo {
    pub fingerprint: String,
    pub created_at: String,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub is_post_quantum: bool,
}

impl From<&KeyBundle> for SecondaryKeyInfo {
    fn from(bundle: &KeyBundle) -> Self {
        Self {
            fingerprint: bundle.fingerprint.clone(),
            created_at: bundle.created_at.clone(),
            version: bundle.version,
            primary_algorithm: bundle.primary_algorithm.clone(),
            encryption_algorithms: bundle.encryption_algorithms.clone(),
            is_post_quantum: bundle.is_post_quantum,
        }
    }
}

/// Serializable output of [`openpgp_decrypt`].
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DecryptOutput {
    /// Decrypted plaintext.
    pub plaintext: String,
    /// `true` iff the TS side supplied a `sender_public_armored` and at least
    /// one signature in the message was made by one of that cert's signing
    /// subkeys. `false` when verification wasn't attempted (no sender key
    /// provided) or no valid signature was found.
    pub signature_verified: bool,
    /// Fingerprint of the signing subkey's cert, when a signature was
    /// successfully verified. `None` otherwise.
    pub signer_fingerprint: Option<String>,
    /// `true` iff the decrypted message carried at least one signature
    /// packet — regardless of whether the TS side supplied a sender cert.
    /// The plugin uses this to distinguish "unsigned message" (never
    /// upgradable) from "signed but we didn't have the key to verify yet"
    /// (stash for later re-verification when the sender's PEP key arrives).
    pub signature_present: bool,
    /// Precise signature classification, one of:
    /// - `"verified"`: a supplied sender cert verified a signature **inside**
    ///   the encryption layer (Sign-then-Encrypt).
    /// - `"bad"`: we hold the signer's cert but the inner signature is invalid
    ///   (forgery/expired/malformed) — a permanent failure.
    /// - `"missing-key"`: the message carries an inner signature but no
    ///   supplied cert is the signer (an uncached device) — the plugin must
    ///   refresh the sender's keyset and re-verify, NOT reject.
    /// - `"outer-signature"`: a signature was placed *outside* the encryption
    ///   layer (Encrypt-then-Sign) with no inner signature; never authenticates
    ///   the sender and must surface as untrusted with a warning.
    /// - `"none"`: the message carried no signature.
    pub signature_status: String,
    /// True iff signature verification failed specifically because the
    /// signature's creation time is still in the future beyond the +1h
    /// clock-skew window (parity with Web WASM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_not_yet_valid: Option<bool>,
    /// Fingerprint of the local secret certificate that decrypted this message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decrypted_by_fingerprint: Option<String>,
    /// True iff the PKESK used to decrypt this message was a post-quantum KEM.
    pub decrypted_with_pqc: bool,
}

#[cfg(any(target_os = "ios", test))]
#[path = "openpgp_notification_subkeys.rs"]
mod notification_subkeys;

/// What the recovery panel may do with `account_jid`'s locked key (FLM-304).
/// Answered from cached state only, never from the keychain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeychainRetryAvailability {
    /// No refusal is held and no key is unlocked, so nothing is left to do.
    NotHeld,
    /// The user refused the items this launch, and nothing has read them since.
    Held,
    /// A keychain read is under way, perhaps an earlier retry still waiting on
    /// the user's answer. Its outcome decides, so neither answer holds yet.
    Pending,
    /// The key is unlocked here, for example by a retry whose prompt the user
    /// allowed after its caller stopped waiting (FLM-408 R5). Using it reads
    /// no keychain item.
    Unlocked,
}

impl From<RefusalState> for KeychainRetryAvailability {
    fn from(state: RefusalState) -> Self {
        match state {
            RefusalState::NotHeld => Self::NotHeld,
            RefusalState::Held => Self::Held,
            RefusalState::Pending => Self::Pending,
        }
    }
}

/// State held by the Tauri managed-state system. One entry per logged-in
/// account, keyed on the bare JID.
///
/// # Non-blocking unlock
///
/// The CPU-bound part of [`Self::ensure_key`] (Argon2id key-derivation,
/// one call per secret packet — ~500 ms total on M-series hardware) runs
/// on [`tauri::async_runtime::spawn_blocking`] so the Tauri IPC thread stays
/// responsive while we unlock. The async `ensure_key` Tauri command is
/// what surfaces that; the sync commands (`encrypt`, `decrypt`, etc.)
/// only do cheap in-memory lookups against the already-populated cell.
///
/// # Concurrent-call coalescing
///
/// Every account has an [`AsyncOnceCell<UnlockOutcome>`]: the first
/// `ensure_key` or `prewarm` caller for a given JID runs the unlock; any
/// concurrent caller waits its turn and reuses that cell's outcome instead
/// of running a second KDF. A failure reaches the callers already waiting
/// too, unless a forget, import or rotation took a turn after they asked.
/// On error the cell is evicted so a subsequent attempt starts fresh (e.g.
/// after the user fixes a vanished `.pass` fallback file).
///
/// # Per-account lifecycle order
///
/// Unlock ([`Self::ensure_key`]), backup import, subkey rotation and forget
/// each hold the account's lifecycle lock while they load, save or delete its
/// key file, passphrase and cached cell. The lock is granted in request order
/// and waiting for it yields the command thread. Each operation's blocking
/// work holds it too, so a caller that stops waiting does not release it
/// early. A forget still waiting on a keychain prompt after its frontend
/// deadline therefore finishes before a later `ensure_key` reads the
/// passphrase: the replacement key never saves under the passphrase forget
/// is deleting.
///
/// [`AsyncOnceCell`]: tokio::sync::OnceCell
pub struct OpenpgpState {
    /// Per-JID coordination cell. `Some(Ok(KeyBundle))` = unlocked and
    /// cached; pending inside the cell = unlock is in flight and awaiters
    /// should join; absent = no attempt started yet. Cells carrying `Err`
    /// are evicted after observation so the next caller retries.
    entries: Mutex<HashMap<String, Arc<AsyncOnceCell<UnlockOutcome>>>>,
    /// Per-JID decrypt-only secondary keys (e.g. retired v4 identities kept
    /// solely to read historical messages). Never used for signing, publishing,
    /// or encrypting-to-self.
    secondary_keys: Arc<Mutex<HashMap<String, Vec<KeyBundle>>>>,
    /// Per-JID lifecycle turn; see the type's lifecycle order section.
    lifecycle: AsyncMutex<HashMap<String, Arc<AccountTurn>>>,
    storage: Arc<KeyStorage>,
    /// Test-only instrumentation: how many times the blocking KDF path
    /// actually ran. Concurrent `ensure_key` calls must coalesce to one
    /// KDF; we assert that by reading this counter in tests.
    #[cfg(test)]
    blocking_runs: std::sync::atomic::AtomicUsize,
}

/// Shared result type stored in each [`AsyncOnceCell`]. `Clone` so
/// multiple awaiters can each take a copy without another KDF round.
type UnlockOutcome = Result<KeyBundle, String>;

/// One account's place in line for lifecycle work.
#[derive(Default)]
struct AccountTurn {
    /// Granted in request order; waiting for it yields.
    lock: Arc<AsyncMutex<()>>,
    /// Turns taken by forget, import and rotation, which replace the key or
    /// its cached cell. A waiting unlock compares it before sharing a failure.
    changes: AtomicU64,
}

impl OpenpgpState {
    /// Production constructor — persists keys under
    /// `<base_dir>/openpgp/` and prefers the OS keychain for the
    /// per-account passphrase.
    pub fn new(base_dir: PathBuf) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            secondary_keys: Arc::new(Mutex::new(HashMap::new())),
            lifecycle: AsyncMutex::default(),
            storage: Arc::new(KeyStorage::new(base_dir)),
            #[cfg(test)]
            blocking_runs: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Test constructor that writes under `base_dir` and skips the
    /// keychain (CI lacks one, and a macOS dev box would otherwise pop a
    /// keychain authorization dialog during `cargo test`).
    #[cfg(test)]
    pub fn for_testing(base_dir: PathBuf) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            secondary_keys: Arc::new(Mutex::new(HashMap::new())),
            lifecycle: AsyncMutex::default(),
            storage: Arc::new(KeyStorage::for_testing(base_dir)),
            blocking_runs: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub fn for_testing_with_storage(storage: KeyStorage) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            secondary_keys: Arc::new(Mutex::new(HashMap::new())),
            lifecycle: AsyncMutex::default(),
            storage: Arc::new(storage),
            blocking_runs: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Load-or-generate an OpenPGP identity for `account_jid`. The KDF
    /// work runs on a blocking worker thread so we never hold up the IPC
    /// runtime. Concurrent calls for the same JID coalesce to a single
    /// blocking run.
    ///
    /// Takes owned `String` arguments because they move into a
    /// `'static` blocking closure.
    pub async fn ensure_key(
        self: &Arc<Self>,
        account_jid: String,
        user_id: String,
    ) -> Result<KeyBundle, String> {
        let account = self.account_turn(&account_jid).await;
        // The attempt this call joins, and the changes made before it asked.
        let changes = account.changes.load(Ordering::SeqCst);
        let joined = self.cell_for(&account_jid);
        // Held through the cell, the unlock and an error eviction. The blocking
        // worker keeps its own share, so a caller that stops waiting cannot
        // release the turn while the unlock still loads or saves.
        let turn = Arc::new(Arc::clone(&account.lock).lock_owned().await);
        // A caller that waited on a failed unlock shares its error instead of
        // repeating the KDF, unless a forget, import or rotation ran since.
        if account.changes.load(Ordering::SeqCst) == changes {
            if let Some(Err(error)) = joined.get() {
                return Err(error.clone());
            }
        }
        let cell = self.cell_for(&account_jid);

        let storage = Arc::clone(&self.storage);
        let secondary_map = Arc::clone(&self.secondary_keys);
        let jid_for_task = account_jid.clone();
        let user_id_for_task = user_id;
        let worker_turn = Arc::clone(&turn);
        #[cfg(test)]
        let counter = &self.blocking_runs;

        let outcome = cell
            .get_or_init(|| async move {
                #[cfg(test)]
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tauri::async_runtime::spawn_blocking(move || {
                    let _turn = worker_turn;
                    let bundle = Self::run_blocking(&storage, &jid_for_task, &user_id_for_task)?;
                    Self::load_secondary_into_cache(
                        &storage,
                        &secondary_map,
                        &jid_for_task,
                        &bundle.fingerprint,
                        bundle.keychain_backed,
                    );
                    Ok(bundle)
                })
                .await
                .unwrap_or_else(|join_err| {
                    // A panic on the blocking thread maps to a clean
                    // error here rather than bubbling up as a join error.
                    Err(format!("openpgp unlock task panicked: {join_err}"))
                })
            })
            .await
            .clone();

        if outcome.is_err() {
            // Evict the cell so the next caller retries. A successful
            // unlock stays cached indefinitely (the fingerprint is
            // stable for the identity's lifetime).
            self.entries.lock().unwrap().remove(&account_jid);
        }
        drop(turn);

        outcome
    }

    /// Safe boot-time prewarm: only kicks off the unlock when a key
    /// file already exists on disk. Used from `main.rs` setup so we
    /// can overlap the Argon2id KDF with Tauri window creation / React
    /// boot without speculatively generating a key for a user who
    /// hasn't actually enabled E2EE. No-op when there's no persisted
    /// key for `account_jid`.
    pub fn prewarm_if_persisted(self: &Arc<Self>, account_jid: String, user_id: String) {
        if !self.storage.has_persisted_key(&account_jid) {
            return;
        }
        self.prewarm(account_jid, user_id);
    }

    /// Fire-and-forget unlock: starts the KDF on a background task if no
    /// attempt is already in flight, returns immediately. Idempotent —
    /// repeated calls for the same JID noop; a concurrent
    /// [`ensure_key`] awaits the same in-flight unlock.
    ///
    /// Called when the login form is submitted (before the XMPP socket
    /// connects) so the unlock overlaps with the login round-trip.
    pub fn prewarm(self: &Arc<Self>, account_jid: String, user_id: String) {
        // If the cell already has a Ready outcome, there's nothing to do.
        {
            let entries = self.entries.lock().unwrap();
            if let Some(cell) = entries.get(&account_jid) {
                if cell.initialized() {
                    return;
                }
            }
        }
        let this = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            match this.ensure_key(account_jid.clone(), user_id).await {
                Ok(bundle) => tracing::info!(
                    "openpgp prewarm: key ready for {} ({})",
                    account_jid,
                    short_fp(&bundle.fingerprint),
                ),
                Err(e) => {
                    tracing::warn!("openpgp prewarm: unlock failed for {}: {}", account_jid, e)
                }
            }
        });
    }

    /// Encrypt `plaintext` to `recipient_public_armored`, signed with
    /// the secret key stored for `sender_account_jid`. Matches the
    /// XEP-0373 signcrypt convention.
    ///
    /// Synchronous by design: it runs after [`Self::ensure_key`] has
    /// populated the cell, so this is a cheap in-memory lookup plus the
    /// Sequoia encrypt operation. The encrypt step itself is fast
    /// compared to the KDF — no IPC concern here.
    pub fn encrypt(
        &self,
        sender_account_jid: &str,
        recipient_public_armored: &[String],
        plaintext: &str,
    ) -> Result<String, String> {
        let bundle = self.read_cached_bundle(sender_account_jid, "sender")?;
        encrypt_and_sign(recipient_public_armored, &bundle.secret_armored, plaintext)
            .map_err(anyhow_to_string)
    }

    /// Decrypt `ciphertext` with the secret key for `account_jid`. Each entry
    /// in `sender_public_armored` is a candidate signer cert; the signature is
    /// verified against any of them and the verified signer fingerprint is
    /// reported. Passing an empty slice decrypts without verification.
    ///
    /// A malformed sender cert is logged and skipped — NOT a hard error —
    /// because the remaining certs may still verify the message; aborting
    /// would fail a verifiable message. (Defense in depth: with the
    /// deserialize sanitizer upstream, malformed certs should not reach here.)
    pub fn decrypt(
        &self,
        account_jid: &str,
        ciphertext: &str,
        sender_public_armored: &[String],
    ) -> Result<DecryptOutput, String> {
        let bundle = self.read_cached_bundle(account_jid, "account")?;
        let secondary_armored: Vec<ZeroizingString> = {
            let map = self.secondary_keys.lock().unwrap();
            map.get(account_jid)
                .map(|list| list.iter().map(|b| b.secret_armored.clone()).collect())
                .unwrap_or_default()
        };

        let mut senders: Vec<Cert> = Vec::with_capacity(sender_public_armored.len());
        for armored in sender_public_armored {
            match Cert::from_bytes(armored.as_bytes()) {
                Ok(cert) => senders.push(cert),
                Err(e) => {
                    tracing::warn!("skipping malformed sender cert during decrypt: {e}")
                }
            }
        }

        let mut secrets: Vec<&str> = Vec::with_capacity(1 + secondary_armored.len());
        secrets.push(&bundle.secret_armored);
        for sec in &secondary_armored {
            secrets.push(sec.as_str());
        }

        let policy = StandardPolicy::new();
        decrypt_and_verify(ciphertext.as_bytes(), &secrets, senders, &policy)
            .map_err(anyhow_to_string)
    }

    /// Forget the account: drop the cell AND remove every on-disk trace
    /// (encrypted TSK, fallback passphrase file, keychain entry). Safe
    /// to call for an unknown account. Waiting for the account's lifecycle
    /// lock yields; the state lock, file I/O and authorization run on the
    /// blocking pool, never on the command's event-loop thread.
    pub async fn forget_account(self: &Arc<Self>, account_jid: &str) -> Result<(), String> {
        let lifecycle = self.change_turn(account_jid).await;
        let state = Arc::clone(self);
        let account_jid = account_jid.to_owned();
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            state.entries.lock().unwrap().remove(&account_jid);
            state.secondary_keys.lock().unwrap().remove(&account_jid);
            state.storage.forget(&account_jid).map_err(anyhow_to_string)
        })
        .await
        .map_err(|error| format!("OpenPGP forget task panicked: {error}"))?
    }

    /// Whether the recovery panel may offer the keychain retry for
    /// `account_jid`: `Held` when its key exists on disk but is locked, and
    /// this launch holds the user's refusal of the items that unlock it.
    /// `Pending` while a keychain read is under way, such as a retry still
    /// waiting on the user's answer: the panel must not take that for a
    /// consumed refusal. `Unlocked` once the key is unlocked here, so a
    /// retry whose late answer unlocked it can still be used: the next retry
    /// returns that key without a read. It never reads the keychain and
    /// never waits.
    pub fn keychain_retry_available(
        &self,
        account_jid: &str,
    ) -> Result<KeychainRetryAvailability, String> {
        if self.read_cached_bundle(account_jid, "account").is_ok() {
            return Ok(KeychainRetryAvailability::Unlocked);
        }
        if !self.storage.has_persisted_key(account_jid) {
            return Ok(KeychainRetryAvailability::NotHeld);
        }
        self.storage
            .refused_access(account_jid)
            .map(KeychainRetryAvailability::from)
            .map_err(anyhow_to_string)
    }

    /// The user's explicit request, from the recovery panel, to ask the OS
    /// once more for the refused items that unlock `account_jid`'s key.
    /// Nothing calls it on its own. It unlocks only the key already on disk:
    /// it never generates, replaces or deletes one, and a restored account
    /// never reads its old items. Errors keep their recovery codes:
    /// `openpgp-keychain-refused:` when the user refuses again, and
    /// `openpgp-keychain-retry-unavailable:` when there is nothing to retry.
    pub async fn retry_keychain_access(
        self: &Arc<Self>,
        account_jid: String,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            if let Ok(bundle) = this.read_cached_bundle(&account_jid, "account") {
                return Ok(bundle);
            }
            let unavailable = || {
                format!("openpgp-keychain-retry-unavailable: no refused keychain access to retry for {account_jid}")
            };
            if !this.storage.has_persisted_key(&account_jid)
                || !this
                    .storage
                    .retry_refused_access(&account_jid)
                    .map_err(anyhow_to_string)?
            {
                return Err(unavailable());
            }
            let persisted = this
                .storage
                .load(&account_jid)
                .map_err(anyhow_to_string)?
                .ok_or_else(unavailable)?;
            let bundle = Self::unlocked_bundle(&this.storage, &account_jid, persisted)?;
            Self::load_secondary_into_cache(
                &this.storage,
                &this.secondary_keys,
                &account_jid,
                &bundle.fingerprint,
                bundle.keychain_backed,
            );
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(bundle.clone()));
            this.entries.lock().unwrap().insert(account_jid, cell);
            Ok(bundle)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("keychain retry task panicked: {join_err}")))
    }

    /// Produce a passphrase-encrypted backup of the currently-loaded TSK
    /// for `account_jid`, suitable for publishing to the XEP-0373 §5
    /// `urn:xmpp:openpgp:0:secret-key` PEP node.
    ///
    /// Runs the symmetric encryption on the blocking pool because the
    /// SKESK construction can pick an Argon2 S2K that adds ~100 ms of
    /// KDF work. Returns the armored OpenPGP message.
    pub async fn encrypt_backup(
        self: &Arc<Self>,
        account_jid: String,
        passphrase: String,
    ) -> Result<String, String> {
        let bundle = self.read_cached_bundle(&account_jid, "account")?;
        let mut tsks: Vec<ZeroizingString> = vec![bundle.secret_armored];
        {
            let map = self.secondary_keys.lock().unwrap();
            if let Some(list) = map.get(&account_jid) {
                for sec in list {
                    if !sec.fingerprint.eq_ignore_ascii_case(&bundle.fingerprint) {
                        tsks.push(sec.secret_armored.clone());
                    }
                }
            }
        }
        tauri::async_runtime::spawn_blocking(move || {
            crate::openpgp_backup::encrypt_tsks_with_passphrase(&tsks, &passphrase, USE_V6_KEYS)
                .map_err(anyhow_to_string)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("backup encrypt task panicked: {join_err}")))
    }

    /// Produce a passphrase-encrypted XEP-0373 §5 backup MESSAGE containing
    /// ONLY the single key matching `fingerprint` (either the active primary
    /// key or an archived decrypt-only secondary key).
    pub async fn encrypt_single_key_backup(
        self: &Arc<Self>,
        account_jid: String,
        fingerprint: String,
        passphrase: String,
    ) -> Result<String, String> {
        let target = fingerprint.to_uppercase();
        let primary = self.read_cached_bundle(&account_jid, "account")?;
        let secret_armored = if primary.fingerprint.to_uppercase() == target {
            primary.secret_armored
        } else {
            let map = self.secondary_keys.lock().unwrap();
            map.get(&account_jid)
                .and_then(|list| {
                    list.iter()
                        .find(|sec| sec.fingerprint.to_uppercase() == target)
                        .map(|sec| sec.secret_armored.clone())
                })
                .ok_or_else(|| format!("key not found for fingerprint {fingerprint}"))?
        };
        let tsks = vec![secret_armored];
        tauri::async_runtime::spawn_blocking(move || {
            crate::openpgp_backup::encrypt_tsks_with_passphrase(&tsks, &passphrase, USE_V6_KEYS)
                .map_err(anyhow_to_string)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("single-key backup encrypt task panicked: {join_err}")))
    }

    /// Import a backup fetched from the secret-key PEP node.
    ///
    /// Decrypts `backup_message` with `passphrase`, persists the recovered
    /// TSK via [`KeyStorage::save`] (re-wrapped with our per-account at-rest
    /// passphrase), and populates the in-memory cache so subsequent calls
    /// to [`Self::ensure_key`] return the imported bundle without another
    /// KDF round. Any extra TSKs bundled in the same XEP-0373 §5 backup
    /// stream (e.g. retired v4 keys for history reading) are preserved in
    /// the account's decrypt-only vault.
    pub async fn import_backup(
        self: &Arc<Self>,
        account_jid: String,
        backup_message: String,
        passphrase: String,
        without_migration: bool,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let tsks = crate::openpgp_backup::decrypt_all_tsks_with_passphrase(
                &backup_message,
                &passphrase,
            )
            .map_err(anyhow_to_string)?;
            let first_armored = tsks
                .first()
                .ok_or_else(|| "backup contains no secret key material".to_string())?;
            let cert = Cert::from_bytes(first_armored.as_bytes())
                .map_err(|e| format!("parse imported TSK: {e}"))?;
            let cert = ensure_account_user_id(cert, &account_jid).map_err(anyhow_to_string)?;
            let new_fp = cert.fingerprint().to_hex();

            let (prev_primary, had_existing_secondary) =
                this.capture_existing_keys_for_import(&account_jid, &new_fp, without_migration);
            let mut additions: Vec<Cert> = Vec::new();
            if let Some(prev) = prev_primary {
                additions.push(prev);
            }
            for armored in tsks.iter().skip(1) {
                if let Ok(extra) = Cert::from_bytes(armored.as_bytes()) {
                    if !extra.fingerprint().to_hex().eq_ignore_ascii_case(&new_fp) {
                        additions.push(extra);
                    }
                }
            }

            let backing = if without_migration {
                let b = this
                    .storage
                    .save_fresh(&account_jid, &cert)
                    .map_err(anyhow_to_string)?;
                if !additions.is_empty() || had_existing_secondary {
                    this.merge_and_persist_secondary(&account_jid, &new_fp, b, additions)?;
                }
                b
            } else {
                // Archive the previous local primary and any backup extras FIRST so an
                // interrupted restore can never lose decryption of local messages.
                if !additions.is_empty() || had_existing_secondary {
                    let existing_backing = this
                        .read_cached_bundle(&account_jid, "account")
                        .ok()
                        .map(|b| {
                            if b.keychain_backed {
                                PassphraseBacking::Keychain
                            } else {
                                PassphraseBacking::FilesystemFallback
                            }
                        })
                        .unwrap_or(PassphraseBacking::Keychain);
                    this.merge_and_persist_secondary(
                        &account_jid,
                        &new_fp,
                        existing_backing,
                        additions,
                    )?;
                }
                this.storage
                    .save(&account_jid, &cert)
                    .map_err(anyhow_to_string)?
            };
            let bundle = bundle_from_cert(&cert, backing).map_err(anyhow_to_string)?;

            // Replace any existing cell so the next ensure_key observes
            // the imported bundle. The lifecycle lock keeps unlocks and
            // forget for this account out until the cell is replaced.
            let mut entries = this.entries.lock().unwrap();
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(bundle.clone()));
            entries.insert(account_jid, cell);

            Ok(bundle)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("backup import task panicked: {join_err}")))
    }

    /// Parse all TSKs from a backup blob without persisting anything.
    /// Returns metadata (fingerprint, public armor, creation time) for
    /// each certificate found. The secret material stays in Rust — the
    /// webview only receives `PublicKeyInfo` so an XSS cannot exfiltrate
    /// key material during the selection step.
    pub async fn import_backup_all(
        self: &Arc<Self>,
        backup_message: String,
        passphrase: String,
    ) -> Result<Vec<PublicKeyInfo>, String> {
        tauri::async_runtime::spawn_blocking(move || {
            let tsks = crate::openpgp_backup::decrypt_all_tsks_with_passphrase(
                &backup_message,
                &passphrase,
            )
            .map_err(anyhow_to_string)?;

            let policy = StandardPolicy::new();
            let mut infos: Vec<PublicKeyInfo> = Vec::with_capacity(tsks.len());
            for tsk_armored in &tsks {
                let cert = Cert::from_bytes(tsk_armored.as_bytes())
                    .map_err(|e| format!("parse recovered TSK: {e}"))?;
                let created_at = key_creation_time(&cert).map_err(anyhow_to_string)?;
                let public_armored = armored_string(&published_cert(&cert), KeyExport::Public)
                    .map_err(anyhow_to_string)?;
                infos.push(PublicKeyInfo {
                    fingerprint: cert.fingerprint().to_hex(),
                    public_armored,
                    keychain_backed: false,
                    created_at,
                    component_fingerprints: component_fingerprints(&cert),
                    version: cert.primary_key().key().version(),
                    primary_algorithm: algo_label(cert.primary_key().key().pk_algo()),
                    encryption_algorithms: cert_encryption_algorithms(&cert, &policy),
                    is_post_quantum: cert_is_post_quantum(&cert, &policy),
                });
            }
            Ok(infos)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("backup parse task panicked: {join_err}")))
    }

    /// Decrypt a backup, find the TSK matching `selected_fingerprint`,
    /// persist it, and populate the in-memory cache — same as
    /// [`Self::import_backup`] but targeting a specific key when the
    /// blob contains multiple certificates.
    pub async fn import_backup_selected(
        self: &Arc<Self>,
        account_jid: String,
        backup_message: String,
        passphrase: String,
        selected_fingerprint: String,
        without_migration: bool,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let tsks = crate::openpgp_backup::decrypt_all_tsks_with_passphrase(
                &backup_message,
                &passphrase,
            )
            .map_err(anyhow_to_string)?;

            let target_fp = selected_fingerprint.to_uppercase();
            let tsk_armored = tsks
                .iter()
                .find(|a| {
                    Cert::from_bytes(a.as_bytes())
                        .map(|c| c.fingerprint().to_hex() == target_fp)
                        .unwrap_or(false)
                })
                .ok_or_else(|| {
                    format!("no TSK in backup matches fingerprint {selected_fingerprint}")
                })?;

            let cert = Cert::from_bytes(tsk_armored.as_bytes())
                .map_err(|e| format!("parse selected TSK: {e}"))?;
            let cert = ensure_account_user_id(cert, &account_jid).map_err(anyhow_to_string)?;
            let new_fp = cert.fingerprint().to_hex();

            let (prev_primary, had_existing_secondary) =
                this.capture_existing_keys_for_import(&account_jid, &new_fp, without_migration);
            let mut additions: Vec<Cert> = Vec::new();
            if let Some(prev) = prev_primary {
                additions.push(prev);
            }
            for armored in &tsks {
                if let Ok(extra) = Cert::from_bytes(armored.as_bytes()) {
                    if !extra.fingerprint().to_hex().eq_ignore_ascii_case(&new_fp) {
                        additions.push(extra);
                    }
                }
            }

            let backing = if without_migration {
                let b = this
                    .storage
                    .save_fresh(&account_jid, &cert)
                    .map_err(anyhow_to_string)?;
                if !additions.is_empty() || had_existing_secondary {
                    this.merge_and_persist_secondary(&account_jid, &new_fp, b, additions)?;
                }
                b
            } else {
                // Archive the previous local primary and any backup extras FIRST so an
                // interrupted restore can never lose decryption of local messages.
                if !additions.is_empty() || had_existing_secondary {
                    let existing_backing = this
                        .read_cached_bundle(&account_jid, "account")
                        .ok()
                        .map(|b| {
                            if b.keychain_backed {
                                PassphraseBacking::Keychain
                            } else {
                                PassphraseBacking::FilesystemFallback
                            }
                        })
                        .unwrap_or(PassphraseBacking::Keychain);
                    this.merge_and_persist_secondary(
                        &account_jid,
                        &new_fp,
                        existing_backing,
                        additions,
                    )?;
                }
                this.storage
                    .save(&account_jid, &cert)
                    .map_err(anyhow_to_string)?
            };
            let bundle = bundle_from_cert(&cert, backing).map_err(anyhow_to_string)?;

            let mut entries = this.entries.lock().unwrap();
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(bundle.clone()));
            entries.insert(account_jid, cell);

            Ok(bundle)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("backup import task panicked: {join_err}")))
    }

    /// Rotate the encryption subkey for `account_jid`: generate a fresh
    /// `[E]` subkey, expire superseded ones in place, persist the updated
    /// cert, and swap the cached bundle. The *primary* fingerprint stays
    /// the same — that's the whole point — so callers can re-publish the
    /// public cert to PEP without changing the advertised identity.
    ///
    /// Runs the CPU-bound parts on the blocking pool because fresh key
    /// generation + re-signing bindings + re-wrapping secret packets
    /// under Argon2id at save time adds up to noticeable latency.
    ///
    /// Returns the rotated [`KeyBundle`]. Fails when no key is currently
    /// loaded for `account_jid`: callers must have called
    /// [`Self::ensure_key`] first.
    pub async fn rotate_encryption_subkey(
        self: &Arc<Self>,
        account_jid: String,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let bundle = self.read_cached_bundle(&account_jid, "account")?;
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let current = Cert::from_bytes(bundle.secret_armored.as_bytes())
                .map_err(|e| format!("parse current cert for rotation: {e}"))?;
            let rotated = rotate_encryption_subkey(current).map_err(anyhow_to_string)?;
            let backing = this
                .storage
                .save(&account_jid, &rotated)
                .map_err(anyhow_to_string)?;
            let new_bundle = bundle_from_cert(&rotated, backing).map_err(anyhow_to_string)?;

            // Replace the cached cell so subsequent encrypt / decrypt
            // / backup calls observe the rotated material immediately.
            // The lifecycle lock keeps unlocks and forget for this
            // account out until the cell is replaced.
            let mut entries = this.entries.lock().unwrap();
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(new_bundle.clone()));
            entries.insert(account_jid, cell);

            Ok(new_bundle)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("rotation task panicked: {join_err}")))
    }

    /// List all archived / decrypt-only secondary keys currently cached for
    /// `account_jid`. Never returns secret material.
    pub fn list_decrypt_only_keys(&self, account_jid: &str) -> Result<Vec<SecondaryKeyInfo>, String> {
        let _ = self.read_cached_bundle(account_jid, "account")?;
        let map = self.secondary_keys.lock().unwrap();
        let list = map
            .get(account_jid)
            .map(|items| items.iter().map(SecondaryKeyInfo::from).collect())
            .unwrap_or_default();
        Ok(list)
    }

    /// Import one or more decrypt-only secondary secret keys (either a raw
    /// `PGP PRIVATE KEY BLOCK` — encrypted or unencrypted — or a passphrase-
    /// encrypted `PGP MESSAGE` backup). Never alters the active primary key;
    /// skips duplicates and any key matching the active primary fingerprint.
    /// Returns metadata for the newly added keys.
    pub async fn import_decrypt_only_keys(
        self: &Arc<Self>,
        account_jid: String,
        armored_or_backup: String,
        passphrase: String,
    ) -> Result<Vec<SecondaryKeyInfo>, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let primary = self.read_cached_bundle(&account_jid, "account")?;
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let parsed = parse_tsks_from_input(&armored_or_backup, &passphrase)
                .map_err(anyhow_to_string)?;
            let backing = if primary.keychain_backed {
                PassphraseBacking::Keychain
            } else {
                PassphraseBacking::FilesystemFallback
            };
            let existing_fps: std::collections::HashSet<String> = {
                let map = this.secondary_keys.lock().unwrap();
                map.get(&account_jid)
                    .map(|list| list.iter().map(|b| b.fingerprint.to_uppercase()).collect())
                    .unwrap_or_default()
            };
            let mut newly_added_certs: Vec<Cert> = Vec::new();
            let mut newly_added_infos: Vec<SecondaryKeyInfo> = Vec::new();
            let mut seen_new = std::collections::HashSet::new();
            for cert in parsed {
                let fp = cert.fingerprint().to_hex().to_uppercase();
                if fp == primary.fingerprint.to_uppercase()
                    || existing_fps.contains(&fp)
                    || !seen_new.insert(fp)
                {
                    continue;
                }
                let bundle = bundle_from_cert(&cert, backing).map_err(anyhow_to_string)?;
                newly_added_infos.push(SecondaryKeyInfo::from(&bundle));
                newly_added_certs.push(cert);
            }
            if newly_added_certs.is_empty() {
                return Ok(Vec::new());
            }
            this.merge_and_persist_secondary(
                &account_jid,
                &primary.fingerprint,
                backing,
                newly_added_certs,
            )?;
            Ok(newly_added_infos)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("secondary key import task panicked: {join_err}")))
    }

    /// Remove a single decrypt-only secondary key by fingerprint. Never
    /// affects the active primary key.
    pub async fn remove_decrypt_only_key(
        self: &Arc<Self>,
        account_jid: String,
        fingerprint: String,
    ) -> Result<(), String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let _ = self.read_cached_bundle(&account_jid, "account")?;
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let target = fingerprint.to_uppercase();
            let remaining: Vec<KeyBundle> = {
                let map = this.secondary_keys.lock().unwrap();
                let Some(existing) = map.get(&account_jid) else {
                    return Ok(());
                };
                let filtered: Vec<KeyBundle> = existing
                    .iter()
                    .filter(|b| b.fingerprint.to_uppercase() != target)
                    .cloned()
                    .collect();
                if filtered.len() == existing.len() {
                    return Ok(());
                }
                filtered
            };
            let certs: Vec<Cert> = remaining
                .iter()
                .map(|b| {
                    Cert::from_bytes(b.secret_armored.as_bytes())
                        .map_err(|e| format!("parse cached secondary TSK: {e}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            this.storage
                .save_secondary(&account_jid, &certs)
                .map_err(anyhow_to_string)?;
            this.secondary_keys
                .lock()
                .unwrap()
                .insert(account_jid, remaining);
            Ok(())
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("secondary key removal task panicked: {join_err}")))
    }

    /// Upgrade a classical (e.g. v4) primary key to a fresh RFC 9580 v6 +
    /// RFC 9980 post-quantum (`ML-DSA-65+Ed25519` + `ML-KEM-768+X25519`)
    /// primary key. The previous primary key is persisted into the decrypt-only
    /// secondary vault BEFORE the new primary overwrites disk storage so
    /// historical messages remain readable even if the upgrade is interrupted.
    ///
    /// Idempotent: when the primary key is already post-quantum, returns it
    /// unchanged.
    pub async fn upgrade_to_pqc(
        self: &Arc<Self>,
        account_jid: String,
        user_id: String,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let current = self.read_cached_bundle(&account_jid, "account")?;
        if current.is_post_quantum {
            return Ok(current);
        }
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let old_cert = Cert::from_bytes(current.secret_armored.as_bytes())
                .map_err(|e| format!("parse current cert for PQC upgrade: {e}"))?;
            let new_cert = generate_pqc_cert(&user_id).map_err(anyhow_to_string)?;
            let new_fp = new_cert.fingerprint().to_hex();

            let backing_before = if current.keychain_backed {
                PassphraseBacking::Keychain
            } else {
                PassphraseBacking::FilesystemFallback
            };
            // Persist the old primary into the decrypt-only vault FIRST so a
            // crash mid-upgrade never loses the ability to read old history.
            this.merge_and_persist_secondary(
                &account_jid,
                &new_fp,
                backing_before,
                vec![old_cert],
            )?;

            let backing = this
                .storage
                .save(&account_jid, &new_cert)
                .map_err(anyhow_to_string)?;
            let new_bundle = bundle_from_cert(&new_cert, backing).map_err(anyhow_to_string)?;

            let mut entries = this.entries.lock().unwrap();
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(new_bundle.clone()));
            entries.insert(account_jid, cell);

            Ok(new_bundle)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("PQC upgrade task panicked: {join_err}")))
    }

    /// Promote an archived decrypt-only secondary key (identified by
    /// `fingerprint`) to become the account's active primary key, demoting the
    /// previous primary into the decrypt-only secondary vault FIRST so no key
    /// material is ever lost on an interrupted swap.
    pub async fn promote_decrypt_only_key(
        self: &Arc<Self>,
        account_jid: String,
        fingerprint: String,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let current = self.read_cached_bundle(&account_jid, "account")?;
        let target = fingerprint.to_uppercase();
        if current.fingerprint.to_uppercase() == target {
            return Ok(current);
        }
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let (promoted_bundle, remaining_secondary): (KeyBundle, Vec<KeyBundle>) = {
                let map = this.secondary_keys.lock().unwrap();
                let list = map.get(&account_jid).cloned().unwrap_or_default();
                let mut found: Option<KeyBundle> = None;
                let mut rest = Vec::with_capacity(list.len());
                for item in list {
                    if found.is_none() && item.fingerprint.to_uppercase() == target {
                        found = Some(item);
                    } else {
                        rest.push(item);
                    }
                }
                let found = found.ok_or_else(|| {
                    format!("decrypt-only key not found for fingerprint {fingerprint}")
                })?;
                (found, rest)
            };

            let old_primary_cert = Cert::from_bytes(current.secret_armored.as_bytes())
                .map_err(|e| format!("parse current primary cert: {e}"))?;
            let promoted_cert = Cert::from_bytes(promoted_bundle.secret_armored.as_bytes())
                .map_err(|e| format!("parse promoted secondary cert: {e}"))?;
            let promoted_cert =
                ensure_account_user_id(promoted_cert, &account_jid).map_err(anyhow_to_string)?;

            let mut next_secondary_certs: Vec<Cert> =
                Vec::with_capacity(remaining_secondary.len() + 1);
            let mut next_secondary_bundles: Vec<KeyBundle> =
                Vec::with_capacity(remaining_secondary.len() + 1);
            for item in remaining_secondary {
                if let Ok(c) = Cert::from_bytes(item.secret_armored.as_bytes()) {
                    next_secondary_certs.push(c);
                    next_secondary_bundles.push(item);
                }
            }
            next_secondary_certs.push(old_primary_cert);
            next_secondary_bundles.push(current);

            this.storage
                .save_secondary(&account_jid, &next_secondary_certs)
                .map_err(anyhow_to_string)?;

            let backing = this
                .storage
                .save(&account_jid, &promoted_cert)
                .map_err(anyhow_to_string)?;
            let new_primary =
                bundle_from_cert(&promoted_cert, backing).map_err(anyhow_to_string)?;

            this.secondary_keys
                .lock()
                .unwrap()
                .insert(account_jid.clone(), next_secondary_bundles);

            let mut entries = this.entries.lock().unwrap();
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(new_primary.clone()));
            entries.insert(account_jid, cell);

            Ok(new_primary)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("promote secondary key task panicked: {join_err}")))
    }

    /// Delete ONLY the currently active primary key and promote the specified
    /// archived decrypt-only key (`promote_fingerprint`) to become the new
    /// active primary key. Never deletes or overwrites any other archived key
    /// or the account's OS keychain passphrase.
    pub async fn delete_primary_key_promoting_secondary(
        self: &Arc<Self>,
        account_jid: String,
        promote_fingerprint: String,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let current = self.read_cached_bundle(&account_jid, "account")?;
        let target = promote_fingerprint.to_uppercase();
        if current.fingerprint.to_uppercase() == target {
            return Err("cannot promote the primary key that is being deleted".to_string());
        }
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let (promoted_bundle, remaining_secondary): (KeyBundle, Vec<KeyBundle>) = {
                let map = this.secondary_keys.lock().unwrap();
                let list = map.get(&account_jid).cloned().unwrap_or_default();
                let mut found: Option<KeyBundle> = None;
                let mut rest = Vec::with_capacity(list.len());
                for item in list {
                    if found.is_none() && item.fingerprint.to_uppercase() == target {
                        found = Some(item);
                    } else {
                        rest.push(item);
                    }
                }
                let found = found.ok_or_else(|| {
                    format!("decrypt-only key not found for fingerprint {promote_fingerprint}")
                })?;
                (found, rest)
            };

            let promoted_cert = Cert::from_bytes(promoted_bundle.secret_armored.as_bytes())
                .map_err(|e| format!("parse promoted secondary cert: {e}"))?;
            let promoted_cert =
                ensure_account_user_id(promoted_cert, &account_jid).map_err(anyhow_to_string)?;

            let mut next_secondary_certs: Vec<Cert> =
                Vec::with_capacity(remaining_secondary.len());
            let mut next_secondary_bundles: Vec<KeyBundle> =
                Vec::with_capacity(remaining_secondary.len());
            for item in remaining_secondary {
                if let Ok(c) = Cert::from_bytes(item.secret_armored.as_bytes()) {
                    next_secondary_certs.push(c);
                    next_secondary_bundles.push(item);
                }
            }

            // Write the promoted key as the new primary FIRST (keeps the
            // account's keychain passphrase intact so all remaining archived
            // keys stay unlockable), then rewrite the secondary vault without
            // the promoted key (and without the deleted old primary).
            let backing = this
                .storage
                .save(&account_jid, &promoted_cert)
                .map_err(anyhow_to_string)?;
            this.storage
                .save_secondary(&account_jid, &next_secondary_certs)
                .map_err(anyhow_to_string)?;

            let new_primary =
                bundle_from_cert(&promoted_cert, backing).map_err(anyhow_to_string)?;

            this.secondary_keys
                .lock()
                .unwrap()
                .insert(account_jid.clone(), next_secondary_bundles);

            let mut entries = this.entries.lock().unwrap();
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(new_primary.clone()));
            entries.insert(account_jid, cell);

            Ok(new_primary)
        })
        .await
        .unwrap_or_else(|join_err| {
            Err(format!("delete primary key task panicked: {join_err}"))
        })
    }

    /// Full primary key rotation: archive the currently active primary key into
    /// the local decrypt-only secondary vault FIRST (preserving all previously
    /// archived keys so historical messages remain decryptable), then generate
    /// and persist a fresh RFC 9580 v6 + RFC 9980 post-quantum primary key.
    pub async fn rotate_primary_key(
        self: &Arc<Self>,
        account_jid: String,
        user_id: String,
    ) -> Result<KeyBundle, String> {
        let lifecycle = self.change_turn(&account_jid).await;
        let current = self.read_cached_bundle(&account_jid, "account")?;
        let this = Arc::clone(self);
        tauri::async_runtime::spawn_blocking(move || {
            let _lifecycle = lifecycle;
            let old_cert = Cert::from_bytes(current.secret_armored.as_bytes())
                .map_err(|e| format!("parse current cert for rotation: {e}"))?;
            let new_cert = generate_cert(&user_id).map_err(anyhow_to_string)?;
            let new_fp = new_cert.fingerprint().to_hex();

            let backing_before = if current.keychain_backed {
                PassphraseBacking::Keychain
            } else {
                PassphraseBacking::FilesystemFallback
            };
            // Persist the previous primary into the decrypt-only vault FIRST so
            // an interrupted rotation never loses decryption of past messages.
            this.merge_and_persist_secondary(
                &account_jid,
                &new_fp,
                backing_before,
                vec![old_cert],
            )?;

            let backing = this
                .storage
                .save(&account_jid, &new_cert)
                .map_err(anyhow_to_string)?;
            let new_bundle = bundle_from_cert(&new_cert, backing).map_err(anyhow_to_string)?;

            let mut entries = this.entries.lock().unwrap();
            let cell = Arc::new(AsyncOnceCell::new());
            let _ = cell.set(Ok(new_bundle.clone()));
            entries.insert(account_jid, cell);

            Ok(new_bundle)
        })
        .await
        .unwrap_or_else(|join_err| Err(format!("primary key rotation task panicked: {join_err}")))
    }

    #[cfg(target_os = "ios")]
    pub(crate) fn notification_subkeys(&self, jid: &str) -> Result<Vec<u8>, String> {
        let bundle = self.read_cached_bundle(jid, "notification")?;
        let cert = Cert::from_bytes(bundle.secret_armored.as_bytes())
            .map_err(|_| "Invalid notification key")?;
        notification_subkeys::reduce(cert)
            .map_err(|_| "Notification decryption subkeys unavailable".to_string())
    }

    // ---- internals ----------------------------------------------------

    /// This account's place in line, created on first use.
    async fn account_turn(&self, account_jid: &str) -> Arc<AccountTurn> {
        Arc::clone(
            self.lifecycle
                .lock()
                .await
                .entry(account_jid.to_owned())
                .or_default(),
        )
    }

    /// Wait, in request order, for this account's earlier lifecycle work, and
    /// record a turn that replaces the key or its cached cell.
    async fn change_turn(&self, account_jid: &str) -> OwnedMutexGuard<()> {
        let account = self.account_turn(account_jid).await;
        let turn = Arc::clone(&account.lock).lock_owned().await;
        account.changes.fetch_add(1, Ordering::SeqCst);
        turn
    }

    /// Get-or-insert the per-JID cell. The returned `Arc` is cheap to
    /// hold across an await because the inner `AsyncOnceCell` does its
    /// own synchronization.
    fn cell_for(&self, account_jid: &str) -> Arc<AsyncOnceCell<UnlockOutcome>> {
        let mut entries = self.entries.lock().unwrap();
        Arc::clone(
            entries
                .entry(account_jid.to_string())
                .or_insert_with(|| Arc::new(AsyncOnceCell::new())),
        )
    }

    /// Look up a cached unlock outcome for `jid`. Returns a clear error
    /// if the cell isn't initialised yet — callers that need the key
    /// eagerly must call [`Self::ensure_key`] first.
    ///
    /// `role` is used purely to shape the error message ("sender" /
    /// "account") so we stay backward-compatible with existing error
    /// strings that downstream tests match on.
    fn read_cached_bundle(&self, jid: &str, role: &str) -> Result<KeyBundle, String> {
        let cell = {
            let entries = self.entries.lock().unwrap();
            entries.get(jid).cloned()
        };
        let cell = cell.ok_or_else(|| format!("no key for {role} account: {jid}"))?;
        // `get` does not await — if the cell is still initialising we
        // treat it as "no key yet" rather than blocking the caller.
        let outcome = cell
            .get()
            .ok_or_else(|| format!("no key for {role} account: {jid}"))?;
        match outcome {
            Ok(bundle) => Ok(bundle.clone()),
            Err(e) => Err(e.clone()),
        }
    }

    /// The actual CPU-bound work: load-or-generate + persist. Pulled
    /// out of the method body so [`tauri::async_runtime::spawn_blocking`] can
    /// run it on a dedicated worker thread without capturing `&self`.
    fn run_blocking(storage: &KeyStorage, jid: &str, user_id: &str) -> Result<KeyBundle, String> {
        if let Some(persisted) = storage.load(jid).map_err(anyhow_to_string)? {
            return Self::unlocked_bundle(storage, jid, persisted);
        }
        let cert = generate_cert(user_id).map_err(anyhow_to_string)?;
        let backing = storage.save(jid, &cert).map_err(anyhow_to_string)?;
        bundle_from_cert(&cert, backing).map_err(anyhow_to_string)
    }

    /// The bundle of a persisted key that just unlocked, at startup or after
    /// the user's keychain retry.
    fn unlocked_bundle(
        storage: &KeyStorage,
        jid: &str,
        persisted: PersistedKey,
    ) -> Result<KeyBundle, String> {
        // Heal keys generated before we stopped setting a validity
        // period: Gajim refuses to restore an expiring secret key, and
        // the expiry lives in the signatures rather than in the backup
        // blob, so it has to be cleared here — once, on the way in.
        // A failure is logged and tolerated: an unhealed key still
        // works locally, and losing the unlock would lock the user out
        // of their own messages over an interop nicety.
        match strip_key_expiration(persisted.cert.clone()) {
            Ok(Some(healed)) => {
                let backing = storage.save(jid, &healed).map_err(anyhow_to_string)?;
                tracing::info!("openpgp: cleared key expiration for {}", jid);
                return bundle_from_cert(&healed, backing).map_err(anyhow_to_string);
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(
                    "openpgp: could not clear key expiration for {}: {:#}",
                    jid,
                    e
                )
            }
        }
        bundle_from_cert(&persisted.cert, persisted.backing).map_err(anyhow_to_string)
    }

    fn load_secondary_into_cache(
        storage: &KeyStorage,
        secondary_map: &Mutex<HashMap<String, Vec<KeyBundle>>>,
        jid: &str,
        primary_fp: &str,
        keychain_backed: bool,
    ) {
        let backing = if keychain_backed {
            PassphraseBacking::Keychain
        } else {
            PassphraseBacking::FilesystemFallback
        };
        let loaded = match storage.load_secondary(jid) {
            Ok(certs) => certs,
            Err(err) => {
                tracing::warn!("openpgp: failed to load decrypt-only keys for {jid}: {err:#}");
                return;
            }
        };
        let mut bundles: Vec<KeyBundle> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        seen.insert(primary_fp.to_uppercase());
        for cert in loaded {
            let fp = cert.fingerprint().to_hex().to_uppercase();
            if !seen.insert(fp) {
                continue;
            }
            match bundle_from_cert(&cert, backing) {
                Ok(b) => bundles.push(b),
                Err(err) => {
                    tracing::warn!("openpgp: skipping malformed secondary key for {jid}: {err:#}");
                }
            }
        }
        secondary_map.lock().unwrap().insert(jid.to_string(), bundles);
    }

    /// Snapshot any unlocked local primary key (whose fingerprint differs from
    /// `new_primary_fp`) and ensure any already-persisted secondary keys are
    /// loaded into memory before a backup restore overwrites the primary key
    /// file. Never prompts the keychain when `without_migration` is true.
    fn capture_existing_keys_for_import(
        &self,
        account_jid: &str,
        new_primary_fp: &str,
        without_migration: bool,
    ) -> (Option<Cert>, bool) {
        let cached_primary = self.read_cached_bundle(account_jid, "account").ok();
        let prev_primary_cert: Option<Cert> = if let Some(bundle) = cached_primary {
            if !bundle.fingerprint.eq_ignore_ascii_case(new_primary_fp) {
                Cert::from_bytes(bundle.secret_armored.as_bytes()).ok()
            } else {
                None
            }
        } else if !without_migration {
            self.storage
                .load(account_jid)
                .ok()
                .flatten()
                .and_then(|loaded| {
                    if !loaded
                        .cert
                        .fingerprint()
                        .to_hex()
                        .eq_ignore_ascii_case(new_primary_fp)
                    {
                        Some(loaded.cert)
                    } else {
                        None
                    }
                })
        } else {
            None
        };

        let mut had_existing_secondary = {
            let map = self.secondary_keys.lock().unwrap();
            map.get(account_jid).map(|v| !v.is_empty()).unwrap_or(false)
        };
        if !had_existing_secondary && !without_migration {
            if let Ok(disk_secondary) = self.storage.load_secondary(account_jid) {
                if !disk_secondary.is_empty() {
                    let bundles: Vec<KeyBundle> = disk_secondary
                        .iter()
                        .filter_map(|c| bundle_from_cert(c, PassphraseBacking::Keychain).ok())
                        .collect();
                    if !bundles.is_empty() {
                        had_existing_secondary = true;
                        self.secondary_keys
                            .lock()
                            .unwrap()
                            .insert(account_jid.to_string(), bundles);
                    }
                }
            }
        }

        (prev_primary_cert, had_existing_secondary)
    }

    fn merge_and_persist_secondary(
        &self,
        account_jid: &str,
        primary_fp: &str,
        backing: PassphraseBacking,
        additions: Vec<Cert>,
    ) -> Result<(), String> {
        let existing_bundles: Vec<KeyBundle> = {
            let map = self.secondary_keys.lock().unwrap();
            map.get(account_jid).cloned().unwrap_or_default()
        };
        let mut merged_bundles: Vec<KeyBundle> = Vec::new();
        let mut merged_certs: Vec<Cert> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        seen.insert(primary_fp.to_uppercase());

        for bundle in existing_bundles {
            let fp = bundle.fingerprint.to_uppercase();
            if !seen.insert(fp) {
                continue;
            }
            if let Ok(cert) = Cert::from_bytes(bundle.secret_armored.as_bytes()) {
                merged_certs.push(cert);
                merged_bundles.push(bundle);
            }
        }
        for cert in additions {
            let fp = cert.fingerprint().to_hex().to_uppercase();
            if !seen.insert(fp) {
                continue;
            }
            let bundle = bundle_from_cert(&cert, backing).map_err(anyhow_to_string)?;
            merged_certs.push(cert);
            merged_bundles.push(bundle);
        }

        self.storage
            .save_secondary(account_jid, &merged_certs)
            .map_err(anyhow_to_string)?;
        self.secondary_keys
            .lock()
            .unwrap()
            .insert(account_jid.to_string(), merged_bundles);
        Ok(())
    }

    /// Test helper — number of times the blocking KDF path executed
    /// for this state. Used by the concurrency test to prove that
    /// simultaneous `ensure_key` calls for the same JID coalesce.
    #[cfg(test)]
    pub fn blocking_run_count(&self) -> usize {
        self.blocking_runs
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test helper — whether lifecycle work holds `account_jid`'s turn.
    #[cfg(test)]
    fn turn_is_taken(&self, account_jid: &str) -> bool {
        let accounts = self.lifecycle.try_lock().expect("the turn map is free");
        accounts
            .get(account_jid)
            .is_some_and(|account| account.lock.try_lock().is_err())
    }

    /// Test helper — synchronous wrapper around the async `ensure_key`.
    /// Spins up a one-shot current-thread runtime so test code can keep
    /// its pre-async shape without every test needing `#[tokio::test]`.
    /// Production code always calls `ensure_key` from an existing
    /// Tauri-provided runtime instead.
    #[cfg(test)]
    pub fn ensure_key_sync(
        self: &Arc<Self>,
        account_jid: &str,
        user_id: &str,
    ) -> Result<KeyBundle, String> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test tokio runtime")
            .block_on(self.ensure_key(account_jid.to_string(), user_id.to_string()))
    }
}

/// First 16 hex chars of a fingerprint — enough to eyeball in a log
/// line without dragging the full 64 chars onto each prewarm record.
fn short_fp(full: &str) -> &str {
    &full[..full.len().min(16)]
}

pub fn fingerprint_of(public_armored: &str) -> Result<String, String> {
    let cert = Cert::from_bytes(public_armored.as_bytes())
        .map_err(|e| format!("not a recognizable OpenPGP public key: {e}"))?;
    Ok(cert.fingerprint().to_hex())
}

/// Structural metrics returned by [`openpgp_validate_cert`].
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CertValidation {
    /// Upper-case hex fingerprint of the primary key.
    pub fingerprint: String,
    pub created_at: String,
    /// Number of encryption-capable subkeys that pass [`StandardPolicy`]:
    /// alive, not revoked, supported, and with a valid binding signature.
    pub encryption_subkey_count: u32,
    /// `true` iff [`encryption_subkey_count`] > 0 — i.e. the cert has at least
    /// one usable encryption subkey and is therefore a valid recipient. Callers
    /// classify a cert with `false` as *definitively invalid* (a fetched cert
    /// that is provably not usable), distinct from a *transient* fetch failure.
    pub has_encryption_subkey: bool,
    /// Raw User ID strings from the certificate (e.g. `"xmpp:user@domain"`).
    pub user_ids: Vec<String>,
    /// Upper-case hex fingerprints of every subkey, independent of usage flags,
    /// policy, or expiry. Fingerprints identify the key material itself, so
    /// stripping an expiration or re-signing a binding signature leaves them
    /// unchanged while a rotation adds a new one. The own-key consistency
    /// check compares these instead of raw bytes to tell "same key, different
    /// bytes" apart from "a different key was published".
    pub subkey_fingerprints: Vec<String>,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub is_post_quantum: bool,
}

fn is_pqc_algorithm(algo: PublicKeyAlgorithm) -> bool {
    matches!(
        algo,
        PublicKeyAlgorithm::MLDSA65_Ed25519
            | PublicKeyAlgorithm::MLDSA87_Ed448
            | PublicKeyAlgorithm::MLKEM768_X25519
            | PublicKeyAlgorithm::MLKEM1024_X448
            | PublicKeyAlgorithm::SLHDSA128s
            | PublicKeyAlgorithm::SLHDSA128f
            | PublicKeyAlgorithm::SLHDSA256s
    )
}

fn algo_label(algo: PublicKeyAlgorithm) -> String {
    match algo {
        PublicKeyAlgorithm::MLDSA65_Ed25519 => "ML-DSA-65+Ed25519".to_string(),
        PublicKeyAlgorithm::MLDSA87_Ed448 => "ML-DSA-87+Ed448".to_string(),
        PublicKeyAlgorithm::MLKEM768_X25519 => "ML-KEM-768+X25519".to_string(),
        PublicKeyAlgorithm::MLKEM1024_X448 => "ML-KEM-1024+X448".to_string(),
        PublicKeyAlgorithm::SLHDSA128s => "SLH-DSA-128s".to_string(),
        PublicKeyAlgorithm::SLHDSA128f => "SLH-DSA-128f".to_string(),
        PublicKeyAlgorithm::SLHDSA256s => "SLH-DSA-256s".to_string(),
        PublicKeyAlgorithm::Ed25519 => "Ed25519".to_string(),
        PublicKeyAlgorithm::X25519 => "X25519".to_string(),
        PublicKeyAlgorithm::Ed448 => "Ed448".to_string(),
        PublicKeyAlgorithm::X448 => "X448".to_string(),
        PublicKeyAlgorithm::EdDSA => "EdDSA (legacy)".to_string(),
        PublicKeyAlgorithm::ECDH => "ECDH (legacy)".to_string(),
        PublicKeyAlgorithm::ECDSA => "ECDSA".to_string(),
        #[allow(deprecated)]
        PublicKeyAlgorithm::RSAEncryptSign
        | PublicKeyAlgorithm::RSAEncrypt
        | PublicKeyAlgorithm::RSASign => "RSA".to_string(),
        other => format!("{other}"),
    }
}

fn cert_encryption_algorithms(cert: &Cert, policy: &StandardPolicy) -> Vec<String> {
    cert.keys()
        .with_policy(policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
        .map(|ka| algo_label(ka.key().pk_algo()))
        .collect()
}

fn cert_is_post_quantum(cert: &Cert, policy: &StandardPolicy) -> bool {
    let primary_pqc = is_pqc_algorithm(cert.primary_key().key().pk_algo());
    let has_pqc_enc = cert
        .keys()
        .with_policy(policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
        .any(|ka| is_pqc_algorithm(ka.key().pk_algo()));
    primary_pqc && has_pqc_enc
}

/// Validate a PGP public key and return its structural metrics.
///
/// Applies [`StandardPolicy`] to every key component, which verifies
/// subkey binding signatures and rejects subkeys that fail. Returns an
/// error only when the cert is *unparseable*.
///
/// A cert that parses but has **no** usable encryption subkey is NOT an error:
/// it returns `has_encryption_subkey == false` so the caller can classify it as
/// *definitively invalid* (a fetched-but-unusable recipient) rather than confuse
/// it with a transient fetch failure. Callers use this at key-fetch time so a
/// cert with bad bindings is excluded before it enters the peer cache, rather
/// than surfacing the failure as a cryptic "no recipients" error at send time.
pub fn validate_cert(public_armored: &str) -> Result<CertValidation> {
    let policy = StandardPolicy::new();
    let cert = Cert::from_bytes(public_armored.as_bytes())
        .context("not a recognizable OpenPGP public key")?;

    let encryption_algorithms = cert_encryption_algorithms(&cert, &policy);
    let encryption_subkey_count = encryption_algorithms.len() as u32;

    let user_ids: Vec<String> = cert
        .userids()
        .map(|ua| String::from_utf8_lossy(ua.userid().value()).into_owned())
        .collect();

    // Every subkey fingerprint, unfiltered by policy or expiry: a re-signed or
    // expiry-stripped export keeps the same set, a rotation grows it.
    let subkey_fingerprints: Vec<String> = cert
        .keys()
        .subkeys()
        .map(|ka| ka.key().fingerprint().to_hex())
        .collect();

    Ok(CertValidation {
        fingerprint: cert.fingerprint().to_hex(),
        created_at: key_creation_time(&cert)?,
        encryption_subkey_count,
        has_encryption_subkey: encryption_subkey_count > 0,
        user_ids,
        subkey_fingerprints,
        version: cert.primary_key().key().version(),
        primary_algorithm: algo_label(cert.primary_key().key().pk_algo()),
        encryption_algorithms,
        is_post_quantum: cert_is_post_quantum(&cert, &policy),
    })
}

// ---------------------------------------------------------------------------
// Tauri command shims
// ---------------------------------------------------------------------------

/// Async — runs the Argon2id key-derivation on a blocking worker
/// thread so the Tauri IPC runtime thread isn't held up. Concurrent
/// invocations for the same JID coalesce to a single KDF run.
///
/// Returns the [`PublicKeyInfo`] DTO — the secret key block stays in
/// the Rust process. See [`PublicKeyInfo`] for the rationale.
#[tauri::command]
pub async fn openpgp_ensure_key(
    account_jid: String,
    user_id: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    let state = Arc::clone(&state);
    state
        .ensure_key(account_jid, user_id)
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

/// Fire-and-forget prewarm: starts unlocking in the background so a
/// later `openpgp_ensure_key` / `SequoiaPgpPlugin.init()` hits an
/// already-warm cache. Typically invoked the moment the user submits
/// the login form, overlapping the KDF with XMPP handshake round-trips.
///
/// `OpenpgpState::prewarm` schedules work through Tauri's async
/// runtime so callers do not need to be inside a current Tokio reactor.
#[tauri::command]
pub async fn openpgp_prewarm(
    account_jid: String,
    user_id: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<(), String> {
    Arc::clone(&state).prewarm(account_jid, user_id);
    Ok(())
}

#[tauri::command]
pub fn openpgp_encrypt(
    sender_account_jid: String,
    recipient_public_armored: Vec<String>,
    plaintext: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<String, String> {
    state.encrypt(&sender_account_jid, &recipient_public_armored, &plaintext)
}

#[tauri::command]
pub fn openpgp_decrypt(
    account_jid: String,
    ciphertext: String,
    sender_public_armored: Vec<String>,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<DecryptOutput, String> {
    state.decrypt(&account_jid, &ciphertext, &sender_public_armored)
}

#[tauri::command]
pub fn openpgp_fingerprint(public_armored: String) -> Result<String, String> {
    fingerprint_of(&public_armored)
}

#[tauri::command]
pub fn openpgp_validate_cert(public_armored: String) -> Result<CertValidation, String> {
    validate_cert(&public_armored).map_err(anyhow_to_string)
}

#[tauri::command]
pub async fn openpgp_forget_account(
    account_jid: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<(), String> {
    state.inner().forget_account(&account_jid).await
}

/// Cheap "has any persisted key for this JID?" probe. Used by the
/// restore-first flow to decide — without kicking off key generation —
/// whether the user already has local material or is starting fresh.
/// Just a file-exists check; does not touch the keychain or run any KDF.
#[tauri::command]
pub fn openpgp_has_persisted_key(account_jid: String, state: State<'_, Arc<OpenpgpState>>) -> bool {
    state.storage.has_persisted_key(&account_jid)
}

/// Whether the recovery panel may offer to ask the OS again for the items
/// the user refused this launch: `"held"`, `"not-held"`, `"pending"` while
/// a keychain read is under way, or `"unlocked"` once the key is unlocked
/// here. Reads only cached answers, never the keychain.
#[tauri::command]
pub fn openpgp_keychain_retry_available(
    account_jid: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<KeychainRetryAvailability, String> {
    state.keychain_retry_available(&account_jid)
}

/// The user's explicit keychain retry from the recovery panel. Unlocks the
/// existing key and returns its public projection; never generates one.
#[tauri::command]
pub async fn openpgp_retry_keychain_access(
    account_jid: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .retry_keychain_access(account_jid)
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

/// Encrypt the in-memory TSK for `account_jid` under `passphrase`. The
/// returned armored OpenPGP message is converted by the TS side to the
/// XEP-0373 §5 PEP payload: Base64 raw OpenPGP bytes in `<secretkey/>`.
#[tauri::command]
pub async fn openpgp_backup_encrypt(
    account_jid: String,
    passphrase: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<String, String> {
    Arc::clone(&state)
        .encrypt_backup(account_jid, passphrase)
        .await
}

#[tauri::command]
pub async fn openpgp_backup_encrypt_single_key(
    account_jid: String,
    fingerprint: String,
    passphrase: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<String, String> {
    Arc::clone(&state)
        .encrypt_single_key_backup(account_jid, fingerprint, passphrase)
        .await
}

/// Import a backup published on `urn:xmpp:openpgp:0:secret-key`: decrypts
/// with `passphrase`, persists the recovered TSK locally (wrapped with
/// our at-rest Argon2id passphrase), and returns the [`PublicKeyInfo`]
/// projection of the imported bundle. The secret key stays in Rust.
#[tauri::command]
pub async fn openpgp_backup_import(
    account_jid: String,
    backup_message: String,
    passphrase: String,
    without_migration: Option<bool>,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .import_backup(
            account_jid,
            backup_message,
            passphrase,
            without_migration.unwrap_or(false),
        )
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

/// Parse all TSKs from a backup blob and return metadata for each.
/// Does not persist anything — the caller picks one and then uses
/// [`openpgp_backup_import_selected`] to install it.
#[tauri::command]
pub async fn openpgp_backup_import_all(
    backup_message: String,
    passphrase: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<Vec<PublicKeyInfo>, String> {
    Arc::clone(&state)
        .import_backup_all(backup_message, passphrase)
        .await
}

/// Decrypt a backup, find the TSK matching `selected_fingerprint`,
/// persist it, and populate the in-memory cache.
#[tauri::command]
pub async fn openpgp_backup_import_selected(
    account_jid: String,
    backup_message: String,
    passphrase: String,
    selected_fingerprint: String,
    without_migration: Option<bool>,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .import_backup_selected(
            account_jid,
            backup_message,
            passphrase,
            selected_fingerprint,
            without_migration.unwrap_or(false),
        )
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

/// Rotate the encryption subkey for `account_jid`. The primary
/// fingerprint — which is what peers verify and what PEP metadata
/// advertises — is unchanged, so no re-verification is needed. The
/// returned [`PublicKeyInfo`] carries the *stripped* public cert (old
/// encryption subkeys removed) ready to be re-published to PEP.
///
/// Async because the heavy lifting (key generation, Argon2id re-wrap
/// on persist) runs on a blocking worker thread.
#[tauri::command]
pub async fn openpgp_rotate_encryption_subkey(
    account_jid: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .rotate_encryption_subkey(account_jid)
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

#[tauri::command]
pub fn openpgp_list_decrypt_only_keys(
    account_jid: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<Vec<SecondaryKeyInfo>, String> {
    state.list_decrypt_only_keys(&account_jid)
}

#[tauri::command]
pub async fn openpgp_import_decrypt_only_keys(
    account_jid: String,
    armored_or_backup: String,
    passphrase: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<Vec<SecondaryKeyInfo>, String> {
    Arc::clone(&state)
        .import_decrypt_only_keys(account_jid, armored_or_backup, passphrase)
        .await
}

#[tauri::command]
pub async fn openpgp_remove_decrypt_only_key(
    account_jid: String,
    fingerprint: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<(), String> {
    Arc::clone(&state)
        .remove_decrypt_only_key(account_jid, fingerprint)
        .await
}

#[tauri::command]
pub async fn openpgp_upgrade_to_pqc(
    account_jid: String,
    user_id: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .upgrade_to_pqc(account_jid, user_id)
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

#[tauri::command]
pub async fn openpgp_promote_decrypt_only_key(
    account_jid: String,
    fingerprint: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .promote_decrypt_only_key(account_jid, fingerprint)
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

#[tauri::command]
pub async fn openpgp_delete_primary_key_promoting_secondary(
    account_jid: String,
    promote_fingerprint: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .delete_primary_key_promoting_secondary(account_jid, promote_fingerprint)
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

#[tauri::command]
pub async fn openpgp_rotate_primary_key(
    account_jid: String,
    user_id: String,
    state: State<'_, Arc<OpenpgpState>>,
) -> Result<PublicKeyInfo, String> {
    Arc::clone(&state)
        .rotate_primary_key(account_jid, user_id)
        .await
        .map(|bundle| PublicKeyInfo::from(&bundle))
}

// ---------------------------------------------------------------------------
// Sequoia-backed primitives
// ---------------------------------------------------------------------------

/// Switch to `true` to generate RFC 9580 v6 keys (64-char SHA-256
/// fingerprints, Argon2id at rest). Existing v4 keys on disk load
/// transparently without forced wipes.
const USE_V6_KEYS: bool = true;

/// When `USE_V6_KEYS` is true, generate RFC 9980 hybrid post-quantum keys
/// (`ML-DSA-65+Ed25519` primary/signing + `ML-KEM-768+X25519` encryption).
const USE_PQC_KEYS: bool = true;

fn generate_cert(user_id: &str) -> Result<Cert> {
    let (profile, cipher_suite) = if USE_V6_KEYS {
        if USE_PQC_KEYS {
            (openpgp::Profile::RFC9580, CipherSuite::MLDSA65_Ed25519)
        } else {
            (openpgp::Profile::RFC9580, CipherSuite::Cv25519)
        }
    } else {
        (openpgp::Profile::RFC4880, CipherSuite::Cv25519)
    };
    let (cert, _revocation) = CertBuilder::general_purpose(Some(user_id))
        .set_profile(profile)
        .context("select OpenPGP key profile")?
        .set_cipher_suite(cipher_suite)
        .set_validity_period(None)
        .generate()
        .context("generate OpenPGP cert")?;
    Ok(cert)
}

fn generate_pqc_cert(user_id: &str) -> Result<Cert> {
    let (cert, _revocation) = CertBuilder::general_purpose(Some(user_id))
        .set_profile(openpgp::Profile::RFC9580)
        .context("select RFC 9580 OpenPGP profile")?
        .set_cipher_suite(CipherSuite::MLDSA65_Ed25519)
        .set_validity_period(None)
        .generate()
        .context("generate RFC 9980 PQC cert")?;
    Ok(cert)
}

fn unlock_tsk_if_encrypted(cert: Cert, passphrase: &str) -> Result<Cert> {
    let needs_unlock = cert
        .keys()
        .secret()
        .any(|ka| ka.key().secret().is_encrypted());
    if !needs_unlock {
        return Ok(cert);
    }
    let password = Password::from(passphrase);
    let mut packets: Vec<Packet> = Vec::new();
    for packet in cert.into_tsk().into_packets() {
        match packet {
            Packet::SecretKey(key) if key.secret().is_encrypted() => {
                let dec = key
                    .decrypt_secret(&password)
                    .context("decrypt primary secret key (wrong passphrase)")?;
                packets.push(Packet::SecretKey(dec));
            }
            Packet::SecretSubkey(key) if key.secret().is_encrypted() => {
                let dec = key
                    .decrypt_secret(&password)
                    .context("decrypt secret subkey (wrong passphrase)")?;
                packets.push(Packet::SecretSubkey(dec));
            }
            other => packets.push(other),
        }
    }
    Cert::from_packets(packets.into_iter()).context("rebuild unlocked TSK")
}

fn parse_tsks_from_input(armored_or_backup: &str, passphrase: &str) -> Result<Vec<Cert>> {
    let trimmed = armored_or_backup.trim();
    if trimmed.contains("BEGIN PGP MESSAGE") {
        let tsks =
            crate::openpgp_backup::decrypt_all_tsks_with_passphrase(trimmed, passphrase)?;
        let mut certs = Vec::with_capacity(tsks.len());
        for tsk_armored in tsks {
            let cert = Cert::from_bytes(tsk_armored.as_bytes()).context("parse TSK from backup")?;
            let cert = unlock_tsk_if_encrypted(cert, passphrase)?;
            if cert.is_tsk() {
                certs.push(cert);
            }
        }
        if certs.is_empty() {
            return Err(anyhow!("backup contains no secret keys"));
        }
        return Ok(certs);
    }

    let mut certs = Vec::new();
    for item in CertParser::from_bytes(trimmed.as_bytes()).context("parse OpenPGP private key")? {
        let cert = item.context("parse OpenPGP certificate packet")?;
        if !cert.is_tsk() {
            continue;
        }
        let unlocked = unlock_tsk_if_encrypted(cert, passphrase)?;
        certs.push(unlocked);
    }
    if certs.is_empty() {
        return Err(anyhow!("input contains no OpenPGP secret keys"));
    }
    Ok(certs)
}

/// Clear the key expiration that blocks a cross-client restore, returning
/// `Ok(None)` when the cert already has none and nothing was rewritten.
///
/// Keys generated before the [`generate_cert`] fix carry Sequoia's default
/// three-year validity on the primary *and* on both subkeys. The expiry
/// lives in the self-signatures, not in the backup wrapper, so re-publishing
/// the XEP-0373 §5 backup cannot fix it — the key itself has to be re-signed.
///
/// Only the primary and the **currently-alive** subkeys are touched. The
/// superseded `[E]` subkeys that [`rotate_encryption_subkey`] deliberately
/// expired must stay dead; clearing their expiry too would silently undo
/// every past rotation and put retired encryption subkeys back in service.
///
/// The primary key packet is never rewritten, so the fingerprint — and with
/// it every published identity and pinned peer trust — survives the heal.
fn strip_key_expiration(cert: Cert) -> Result<Option<Cert>> {
    let policy = StandardPolicy::new();
    let now = SystemTime::now();

    let primary_expires = cert
        .primary_key()
        .with_policy(&policy, now)
        .context("inspect primary key expiration")?
        .key_expiration_time()
        .is_some();
    let expiring_subkeys: Vec<_> = cert
        .keys()
        .with_policy(&policy, now)
        .subkeys()
        .filter(|ka| ka.alive().is_ok() && ka.key_expiration_time().is_some())
        .collect();

    if !primary_expires && expiring_subkeys.is_empty() {
        return Ok(None);
    }

    let primary_secret = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .context("primary key has no secret material — cannot clear its expiration")?;
    let mut primary_signer = primary_secret
        .into_keypair()
        .context("unlock primary key to re-sign without an expiration")?;

    let mut packets: Vec<Packet> = Vec::new();

    if primary_expires {
        // Updates the direct key signature and every valid User ID binding —
        // the certificate's expiration is read from the primary User ID, so
        // both have to be refreshed.
        let sigs = cert
            .set_expiration_time(&policy, now, &mut primary_signer, None)
            .context("re-sign primary key without an expiration")?;
        packets.extend(sigs.into_iter().map(Packet::from));
    }

    for subkey_ka in expiring_subkeys {
        // Cloning the live binding keeps the key flags and — for the signing
        // subkey — the embedded primary-key binding signature, which stays
        // valid because it is computed over the key pair rather than over the
        // binding signature we are replacing.
        let builder = SignatureBuilder::from(subkey_ka.binding_signature().clone())
            .set_signature_creation_time(now)
            .context("set heal-binding creation time")?
            .set_key_validity_period(None)
            .context("clear subkey validity period")?;
        let binding = subkey_ka
            .key()
            .clone()
            .bind(&mut primary_signer, &cert, builder)
            .context("sign subkey binding without an expiration")?;
        packets.push(binding.into());
    }

    let (healed, _) = cert
        .insert_packets(packets)
        .context("merge expiration-free signatures into cert")?;
    Ok(Some(healed))
}

/// Ensure `cert` carries the XEP-0373 §8.5 `xmpp:<jid>` User ID, self-signing
/// it when absent. Imported foreign keys (GnuPG / OpenKeychain) usually have
/// only a `Name <email>` UID, but peers verify against the bare `xmpp:` form,
/// so we add it before persisting. The primary key (and its fingerprint) is
/// left intact, so trust pinning still holds. No-op when the UID is present.
fn ensure_account_user_id(cert: Cert, account_jid: &str) -> Result<Cert> {
    let expected = format!("xmpp:{account_jid}");
    let has_xmpp = cert.userids().any(|ua| {
        std::str::from_utf8(ua.userid().value())
            .map(|s| s.eq_ignore_ascii_case(&expected))
            .unwrap_or(false)
    });

    // Self-sign the xmpp: UID when it is missing.
    let cert = if has_xmpp {
        cert
    } else {
        let primary_secret = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .context("imported key has no secret material, cannot self-sign user ID")?;
        let mut primary_signer = primary_secret
            .into_keypair()
            .context("unlock primary key for user-id binding")?;
        let uid = UserID::from(expected.clone());
        let binding = uid
            .bind(
                &mut primary_signer,
                &cert,
                SignatureBuilder::new(SignatureType::PositiveCertification),
            )
            .context("self-sign xmpp user id")?;
        cert.insert_packets(vec![Packet::from(uid), binding.into()])
            .context("insert xmpp user id")?
            .0
    };

    // Canonicalize to xmpp:-only: Fluux publishes no real-name / email UID (the
    // JID is the sole trust anchor, matching generated keys), so strip any
    // foreign UIDs the imported key carried.
    //
    // NOTE: if key *generation* ever starts adding a name/email UID, relax this
    // strip so it doesn't also drop those from imported keys.
    Ok(cert.retain_userids(|ua| {
        std::str::from_utf8(ua.userid().value())
            .map(|s| s.eq_ignore_ascii_case(&expected))
            .unwrap_or(false)
    }))
}

/// Strip retired encryption subkeys from `cert`, keeping:
///
/// - the primary key,
/// - every signing subkey,
/// - exactly the encryption subkeys that are currently *alive* per the
///   standard policy (i.e. whose binding signature has not been overridden
///   by a later one with an expired validity period).
///
/// Intended for **publication**: the PEP data node carries the result,
/// so peers only ever encrypt to the current rotation. Retired `[E]`
/// subkeys stay in the on-disk (secret) cert so historical messages
/// replayed from MAM are still decryptable.
fn published_cert(cert: &Cert) -> Cert {
    let policy = StandardPolicy::new();
    cert.clone()
        .retain_subkeys(|ka| match ka.with_policy(&policy, None) {
            Ok(vka) => match vka.key_flags() {
                Some(flags) => {
                    if flags.for_transport_encryption() || flags.for_storage_encryption() {
                        // Drop expired / superseded encryption subkeys.
                        vka.alive().is_ok()
                    } else {
                        // Keep signing subkeys and anything non-encryption as-is.
                        true
                    }
                }
                // A subkey with no declared flags is unusable; drop it.
                None => false,
            },
            // Unbound or policy-rejected subkey — not publishable.
            Err(_) => false,
        })
}

/// Rotate the encryption subkey on `cert`: generate a fresh `[E]` subkey
/// bound to the primary, and expire every currently-alive `[E]` subkey
/// in place so recipient selection (`.alive()`) picks only the new one.
///
/// The retired subkeys stay present in the returned cert — their binding
/// signatures are still valid, only their *key* validity period has been
/// overridden with a value in the past. That means:
///
/// - outbound encryption (which filters with `.alive()`) targets only the
///   new `[E]`, so senders converge on the current rotation;
/// - inbound decryption (which does **not** filter with `.alive()`) still
///   finds the retired `[E]` subkeys in the iterator, so historical MAM
///   messages remain readable;
/// - the primary fingerprint is unchanged, so peers' BTBV trust and the
///   PEP metadata node's `v6-fingerprint` attribute stay stable.
///
/// Requires the primary key's secret material to be unlocked (the caller
/// already holds it via `OpenpgpState`'s cache, which is populated by the
/// Argon2id unlock on startup).
fn rotate_encryption_subkey(cert: Cert) -> Result<Cert> {
    let policy = StandardPolicy::new();
    let now = SystemTime::now();

    // Primary signer. We need the secret material on the primary — a
    // public-only cert can't rotate itself. Fail loudly so callers
    // don't silently publish an unrotated cert.
    let primary_secret = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .context("primary key has no secret material — cannot rotate")?;
    let mut primary_signer = primary_secret
        .into_keypair()
        .context("unlock primary key for subkey binding")?;

    // Re-bind each currently-alive encryption subkey with a past validity
    // period. Cloning the old binding preserves the key flags, issuer
    // subpackets, and any other subpackets we don't care to reconstruct;
    // we only override the creation time and validity period.
    let mut rotation_packets: Vec<Packet> = Vec::new();
    for subkey_ka in cert.keys().with_policy(&policy, now).subkeys() {
        let flags = match subkey_ka.key_flags() {
            Some(f) => f,
            None => continue,
        };
        if !(flags.for_transport_encryption() || flags.for_storage_encryption()) {
            continue;
        }
        if subkey_ka.alive().is_err() {
            // Already retired from a previous rotation; don't re-bind.
            continue;
        }
        let old_binding = subkey_ka.binding_signature().clone();
        let expired_builder = SignatureBuilder::from(old_binding)
            .set_signature_creation_time(now)
            .context("set expired-binding creation time")?
            .set_key_validity_period(Duration::from_secs(1))
            .context("set expired validity period for retired encryption subkey")?;
        let expired_binding = subkey_ka
            .key()
            .clone()
            .bind(&mut primary_signer, &cert, expired_builder)
            .context("sign expired binding for retired encryption subkey")?;
        rotation_packets.push(expired_binding.into());
    }

    let (cert_with_expired, _) = if rotation_packets.is_empty() {
        (cert, false)
    } else {
        cert.insert_packets(rotation_packets)
            .context("apply retired encryption subkey bindings")?
    };

    // Preserve the primary certificate's algorithm tier:
    // - MLDSA65_Ed25519 -> MLKEM768_X25519
    // - MLDSA87_Ed448   -> MLKEM1024_X448
    // - Classical v6/v4 -> Cv25519 (matching cert version automatically via KeyBuilder)
    let suite = match cert_with_expired.primary_key().key().pk_algo() {
        PublicKeyAlgorithm::MLDSA65_Ed25519 => CipherSuite::MLDSA65_Ed25519,
        PublicKeyAlgorithm::MLDSA87_Ed448 => CipherSuite::MLDSA87_Ed448,
        _ => CipherSuite::Cv25519,
    };

    let vc = cert_with_expired
        .with_policy(&policy, now)
        .context("validate cert for subkey rotation")?;
    let rotated = KeyBuilder::new(KeyFlags::empty().set_transport_encryption())
        .set_cipher_suite(suite)
        .set_creation_time(now)
        .subkey(vc)
        .context("generate new encryption subkey")?
        .set_key_expiration_time(None)
        .context("clear expiration on rotated subkey")?
        .attach_cert()
        .context("attach rotated encryption subkey to cert")?;
    Ok(rotated)
}

/// Turn a Cert (either freshly generated or loaded from disk) into the
/// serializable [`KeyBundle`] the TS side consumes. The passphrase
/// backing is surfaced to the UI without the caller needing to know
/// anything about `KeyStorage`.
///
/// The *public* armor published to peers is the output of
/// [`published_cert`] — retired encryption subkeys are stripped so
/// senders encrypt only to the current rotation. The *secret* armor
/// keeps every subkey so historical messages stay decryptable locally.
fn bundle_from_cert(cert: &Cert, backing: PassphraseBacking) -> Result<KeyBundle> {
    let policy = StandardPolicy::new();
    let public_armored = armored_string(&published_cert(cert), KeyExport::Public)?;
    let secret_armored = ZeroizingString::from(armored_string(cert, KeyExport::Secret)?);
    Ok(KeyBundle {
        fingerprint: cert.fingerprint().to_hex(),
        public_armored,
        secret_armored,
        keychain_backed: backing == PassphraseBacking::Keychain,
        created_at: key_creation_time(cert)?,
        component_fingerprints: component_fingerprints(cert),
        version: cert.primary_key().key().version(),
        primary_algorithm: algo_label(cert.primary_key().key().pk_algo()),
        encryption_algorithms: cert_encryption_algorithms(cert, &policy),
        is_post_quantum: cert_is_post_quantum(cert, &policy),
    })
}

/// Primary and every subkey fingerprint of the full certificate, unfiltered by
/// policy, expiry or retirement.
fn component_fingerprints(cert: &Cert) -> Vec<String> {
    std::iter::once(cert.fingerprint().to_hex())
        .chain(cert.keys().subkeys().map(|ka| ka.key().fingerprint().to_hex()))
        .collect()
}

fn key_creation_time(cert: &Cert) -> Result<String> {
    let seconds = cert
        .primary_key()
        .key()
        .creation_time()
        .duration_since(std::time::UNIX_EPOCH)
        .context("primary key creation time predates Unix epoch")?
        .as_secs();
    Ok(format_iso8601(seconds))
}

enum KeyExport {
    Public,
    Secret,
}

fn armored_string(cert: &Cert, kind: KeyExport) -> Result<String> {
    let bytes = match kind {
        KeyExport::Public => cert
            .armored()
            .to_vec()
            .context("serialize public key to armor")?,
        KeyExport::Secret => cert
            .as_tsk()
            .armored()
            .to_vec()
            .context("serialize secret key to armor")?,
    };
    String::from_utf8(bytes).context("armored OpenPGP block is not UTF-8")
}

fn format_iso8601(epoch_secs: u64) -> String {
    let s = epoch_secs;
    let days = s / 86400;
    let time_of_day = s % 86400;
    let h = time_of_day / 3600;
    let m = (time_of_day % 3600) / 60;
    let sec = time_of_day % 60;

    // Civil date from day count (algorithm by Howard Hinnant).
    let z = days as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mon <= 2 { y + 1 } else { y };
    format!("{y:04}-{mon:02}-{d:02}T{h:02}:{m:02}:{sec:02}Z")
}

fn encrypt_and_sign(
    recipient_public_armored: &[String],
    sender_secret_armored: &str,
    plaintext: &str,
) -> Result<String> {
    let policy = StandardPolicy::new();
    let sender_cert =
        Cert::from_bytes(sender_secret_armored.as_bytes()).context("parse sender secret key")?;

    // Parse every recipient cert up front. A malformed recipient is a HARD
    // error — silently dropping one means that recipient can never read the
    // message (a silent security downgrade). A malformed *sender* cert on
    // decrypt is skipped instead; the asymmetry is deliberate.
    let mut recipient_certs: Vec<Cert> = Vec::with_capacity(recipient_public_armored.len());
    for armored in recipient_public_armored {
        let cert = Cert::from_bytes(armored.as_bytes())
            .context("parse recipient public key (multi-recipient encrypt)")?;
        recipient_certs.push(cert);
    }

    // Collect encryption-capable keys from every recipient cert PLUS the
    // sender's own (encrypt-to-self, so our other devices and this device on
    // MAM replay can read outgoing messages), deduped by fingerprint.
    //
    // Dedup must happen in Rust: the TS-side string dedup cannot remove the
    // local cert, which we append here for encrypt-to-self and which is also
    // present in the own-announced keyset the caller passes when the peer JID
    // equals the account JID. `Recipient` in this Sequoia version exposes only
    // `key_handle()` (no `key_id()`), so we dedup the encryption KEYS by
    // fingerprint BEFORE mapping to `Recipient` — the `recipients` vec is then
    // unique by construction.
    let mut seen_fingerprints = std::collections::HashSet::new();
    let mut recipients: Vec<Recipient> = Vec::new();
    for cert in recipient_certs.iter().chain(std::iter::once(&sender_cert)) {
        for ka in cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
        {
            if seen_fingerprints.insert(ka.key().fingerprint()) {
                recipients.push(Recipient::from(ka));
            }
        }
    }

    if recipients.is_empty() {
        return Err(anyhow!("no usable encryption-capable recipient key"));
    }

    let signer_keypair = sender_cert
        .keys()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_signing()
        .secret()
        .next()
        .ok_or_else(|| anyhow!("sender certificate has no usable signing key"))?
        .key()
        .clone()
        .into_keypair()
        .context("unlock sender signing key")?;

    let mut sink: Vec<u8> = Vec::new();
    {
        let message = Message::new(&mut sink);
        let message = Armorer::new(message).build().context("build armorer")?;
        let message = Encryptor::for_recipients(message, recipients)
            .build()
            .context("build encryptor")?;
        // Sign INSIDE the encryption layer per XEP-0373: the recipient
        // needs to decrypt before they can see (and verify) the signature.
        let message = Signer::new(message, signer_keypair)
            .context("build signer")?
            .build()
            .context("finalize signer")?;
        let mut message = LiteralWriter::new(message)
            .build()
            .context("build literal writer")?;
        message
            .write_all(plaintext.as_bytes())
            .context("write plaintext")?;
        message.finalize().context("finalize encryption")?;
    }

    String::from_utf8(sink).context("armored ciphertext is not UTF-8")
}

#[allow(deprecated)]
fn is_encryption_capable_algo(algo: PublicKeyAlgorithm) -> bool {
    matches!(
        algo,
        PublicKeyAlgorithm::RSAEncryptSign
            | PublicKeyAlgorithm::RSAEncrypt
            | PublicKeyAlgorithm::ElGamalEncrypt
            | PublicKeyAlgorithm::ElGamalEncryptSign
            | PublicKeyAlgorithm::ECDH
            | PublicKeyAlgorithm::X25519
            | PublicKeyAlgorithm::X448
            | PublicKeyAlgorithm::MLKEM768_X25519
            | PublicKeyAlgorithm::MLKEM1024_X448
    )
}

fn key_allows_encryption<P, R, R2>(
    ka: &openpgp::cert::amalgamation::key::KeyAmalgamation<'_, P, R, R2>,
) -> bool
where
    P: openpgp::packet::key::KeyParts,
    R: openpgp::packet::key::KeyRole,
{
    if !is_encryption_capable_algo(ka.key().pk_algo()) {
        return false;
    }
    if let Some(flags) = ka.self_signatures().next().and_then(|sig| sig.key_flags()) {
        return flags.for_transport_encryption() || flags.for_storage_encryption();
    }
    true
}

fn key_handle_is_wildcard(kh: &KeyHandle) -> bool {
    matches!(kh, KeyHandle::KeyID(id) if id.is_wildcard())
}

fn pkesk_is_wildcard(pkesk: &PKESK) -> bool {
    match pkesk.recipient() {
        None => true,
        Some(kh) => key_handle_is_wildcard(&kh),
    }
}

fn pkesk_matches_key<P, R>(pkesk: &PKESK, key: &openpgp::packet::Key<P, R>) -> bool
where
    P: openpgp::packet::key::KeyParts,
    R: openpgp::packet::key::KeyRole,
{
    match pkesk.recipient() {
        Some(recipient) if !key_handle_is_wildcard(&recipient) => {
            recipient.aliases(key.key_handle())
        }
        _ => false,
    }
}

fn decrypt_and_verify(
    ciphertext: &[u8],
    secret_armoreds: &[&str],
    senders: Vec<Cert>,
    policy: &StandardPolicy,
) -> Result<DecryptOutput> {
    decrypt_and_verify_with_limit(
        ciphertext,
        secret_armoreds,
        senders,
        policy,
        MAX_MESSAGE_PLAINTEXT_BYTES,
    )
}

fn decrypt_and_verify_with_limit(
    ciphertext: &[u8],
    secret_armoreds: &[&str],
    senders: Vec<Cert>,
    policy: &StandardPolicy,
    max_plaintext_bytes: u64,
) -> Result<DecryptOutput> {
    let mut secret_certs: Vec<Cert> = Vec::with_capacity(secret_armoreds.len());
    for (idx, armored) in secret_armoreds.iter().enumerate() {
        let cert = Cert::from_bytes(armored.as_bytes())
            .with_context(|| format!("parse secret key #{idx}"))?;
        secret_certs.push(cert);
    }
    if secret_certs.is_empty() {
        return Err(anyhow!("no secret key available for decryption"));
    }

    let verify_time = SystemTime::now() + Duration::from_secs(SIGNATURE_CLOCK_SKEW_TOLERANCE_SECS);

    // Shared state set by the helper during stream reading.
    let verified_fingerprint: Arc<Mutex<Option<Fingerprint>>> = Arc::new(Mutex::new(None));
    let signature_present: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    // Precise classification, refined as signatures are inspected. Starts at
    // "none" (no signature) and is upgraded by [`check`].
    let signature_status: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("none"));
    let signature_not_yet_valid: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let decrypted_by: Arc<Mutex<Option<(Fingerprint, bool)>>> = Arc::new(Mutex::new(None));

    let helper = DecryptHelper {
        secrets: &secret_certs,
        senders,
        policy,
        verify_time,
        verified_fingerprint: verified_fingerprint.clone(),
        signature_present: signature_present.clone(),
        signature_status: signature_status.clone(),
        signature_not_yet_valid: signature_not_yet_valid.clone(),
        decrypted_by: decrypted_by.clone(),
    };

    let decryptor = DecryptorBuilder::from_bytes(ciphertext)
        .context("parse ciphertext")?
        .with_policy(policy, verify_time, helper)
        .context("open decryptor")?;

    let mut plaintext = Vec::new();
    let mut limited = decryptor.take(max_plaintext_bytes.saturating_add(1));
    std::io::copy(&mut limited, &mut plaintext).context("read decrypted stream")?;
    if plaintext.len() as u64 > max_plaintext_bytes {
        return Err(anyhow!(
            "decrypted message exceeds maximum allowed size ({max_plaintext_bytes} bytes)"
        ));
    }
    let plaintext = String::from_utf8(plaintext).context("decrypted payload is not UTF-8")?;

    let signer = verified_fingerprint
        .lock()
        .map_err(|e| anyhow!("verification state poisoned: {e}"))?
        .clone();
    let status = *signature_status
        .lock()
        .map_err(|e| anyhow!("signature status state poisoned: {e}"))?;
    let not_yet_valid = *signature_not_yet_valid
        .lock()
        .map_err(|e| anyhow!("signature skew state poisoned: {e}"))?;
    let dec_info = decrypted_by
        .lock()
        .map_err(|e| anyhow!("decryptor state poisoned: {e}"))?
        .clone();

    Ok(DecryptOutput {
        // Only a VERIFIED inner signature yields a fingerprint — and it is the
        // signing key's cert PRIMARY fingerprint, which is what trust
        // comparison expects. 'missing-key'/'bad'/'outer-signature'/'none' → None.
        signature_verified: status == "verified",
        signer_fingerprint: signer.map(|fp| fp.to_hex()),
        plaintext,
        signature_present: status != "none",
        signature_status: status.to_string(),
        signature_not_yet_valid: if not_yet_valid { Some(true) } else { None },
        decrypted_by_fingerprint: dec_info.as_ref().map(|(fp, _)| fp.to_hex()),
        decrypted_with_pqc: dec_info.map(|(_, pqc)| pqc).unwrap_or(false),
    })
}

struct DecryptHelper<'a> {
    /// Local secret keys: primary first, followed by any decrypt-only secondary keys.
    secrets: &'a [Cert],
    /// Every candidate signer cert supplied by the caller (the peer's
    /// announced keyset, possibly with our own for encrypt-to-self replay).
    /// Any one of them verifying a signature is enough.
    senders: Vec<Cert>,
    policy: &'a StandardPolicy<'a>,
    verify_time: SystemTime,
    /// Set by [`check`] when at least one inner signature validates against a
    /// supplied sender. Observed by the outer function after the stream is
    /// drained.
    verified_fingerprint: Arc<Mutex<Option<Fingerprint>>>,
    /// Set to true by [`check`] when any signature result is observed —
    /// verified or not, keyed or not.
    signature_present: Arc<Mutex<bool>>,
    /// Precise classification set by [`check`]: `"verified"`, `"bad"`,
    /// `"missing-key"`, `"outer-signature"`, or the initial `"none"`.
    signature_status: Arc<Mutex<&'static str>>,
    /// Set to true when an inner signature failed specifically because its
    /// creation timestamp is beyond the +1h clock-skew window.
    signature_not_yet_valid: Arc<Mutex<bool>>,
    /// Which local certificate (and whether via a PQC KEM subkey) decrypted the message.
    decrypted_by: Arc<Mutex<Option<(Fingerprint, bool)>>>,
}

impl VerificationHelper for DecryptHelper<'_> {
    fn get_certs(&mut self, _ids: &[KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        // Hand the verifier every supplied sender cert so it can check the
        // signature against any of them. An empty Vec causes every signature
        // to be reported as `MissingKey`, which is exactly what we want when
        // no sender cert was provided: decrypt without verification.
        Ok(self.senders.clone())
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        use openpgp::parse::stream::VerificationError;
        // Walk outermost-to-innermost layers. Only signatures placed INSIDE
        // `MessageLayer::Encryption` (Sign-then-Encrypt) authenticate the
        // sender. An outer signature (Encrypt-then-Sign) can be stripped or
        // re-wrapped by a MITM over an unsigned ciphertext, so it is NEVER
        // accepted as `verified`; instead we report `"outer-signature"` when
        // no inner signature is present so the UI shows a red danger warning.
        let mut saw_encryption = false;
        let mut saw_inner_sig = false;
        let mut saw_outer_sig = false;

        for layer in structure.iter() {
            match layer {
                MessageLayer::Encryption { .. } => {
                    saw_encryption = true;
                }
                MessageLayer::SignatureGroup { results } => {
                    if !saw_encryption {
                        if !results.is_empty() {
                            saw_outer_sig = true;
                        }
                        continue;
                    }
                    for result in results {
                        saw_inner_sig = true;
                        if let Ok(mut slot) = self.signature_present.lock() {
                            *slot = true;
                        }
                        match result {
                            Ok(verification) => {
                                let fp = verification.ka.cert().fingerprint();
                                if let Ok(mut slot) = self.verified_fingerprint.lock() {
                                    *slot = Some(fp);
                                }
                                *self.signature_status.lock().unwrap() = "verified";
                                *self.signature_not_yet_valid.lock().unwrap() = false;
                                return Ok(());
                            }
                            Err(VerificationError::MissingKey { .. }) => {
                                // We hold no cert for this signer (an uncached
                                // device). Do not downgrade a prior 'bad' to
                                // 'missing-key'.
                                let mut s = self.signature_status.lock().unwrap();
                                if *s == "none" {
                                    *s = "missing-key";
                                }
                            }
                            Err(err) => {
                                let msg = format!("{err:#}").to_lowercase();
                                if msg.contains("not live")
                                    || msg.contains("in the future")
                                    || msg.contains("not yet valid")
                                {
                                    *self.signature_not_yet_valid.lock().unwrap() = true;
                                }
                                // BadSignature / BadKey / MalformedSignature /
                                // UnboundKey / UnknownSignature: we hold the
                                // signer's cert but the signature is invalid.
                                *self.signature_status.lock().unwrap() = "bad";
                            }
                        }
                    }
                }
                MessageLayer::Compression { .. } => {}
            }
        }

        if saw_encryption && !saw_inner_sig && saw_outer_sig {
            if let Ok(mut slot) = self.signature_present.lock() {
                *slot = true;
            }
            *self.signature_status.lock().unwrap() = "outer-signature";
        }
        Ok(())
    }
}

impl DecryptionHelper for DecryptHelper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        _skesks: &[SKESK],
        sym_algo: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        if self.secrets.is_empty() {
            return Ok(None);
        }

        let try_pkesk = |cert: &Cert,
                         key: &openpgp::packet::Key<
            openpgp::packet::key::SecretParts,
            openpgp::packet::key::UnspecifiedRole,
        >,
                         pkesk: &PKESK,
                         decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
                         decrypted_by: &Arc<Mutex<Option<(Fingerprint, bool)>>>|
         -> bool {
            let algo = key.pk_algo();
            if let Ok(mut pair) = key.clone().into_keypair() {
                if pkesk
                    .decrypt(&mut pair, sym_algo)
                    .map(|(a, sk)| decrypt(a, &sk))
                    .unwrap_or(false)
                {
                    if let Ok(mut slot) = decrypted_by.lock() {
                        *slot = Some((cert.fingerprint(), is_pqc_algorithm(algo)));
                    }
                    return true;
                }
            }
            false
        };

        // Pass 1 (targeted): policy-valid transport-encryption subkeys whose
        // KeyHandle explicitly matches a non-wildcard PKESK recipient.
        for cert in self.secrets {
            for ka in cert
                .keys()
                .with_policy(self.policy, self.verify_time)
                .for_transport_encryption()
                .secret()
            {
                for pkesk in pkesks {
                    if pkesk_matches_key(pkesk, ka.key())
                        && try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by)
                    {
                        return Ok(Some(cert.clone()));
                    }
                }
            }
        }

        // Pass 2 (targeted historical): encryption-capable secret keys
        // regardless of expiry/rotation (covers retired subkeys and archived
        // secondary keys for MAM history) matching a non-wildcard PKESK.
        // Signing-only keys are excluded to prevent cross-purpose key misuse.
        for cert in self.secrets {
            for ka in cert.keys().secret() {
                if !key_allows_encryption(&ka) {
                    continue;
                }
                for pkesk in pkesks {
                    if pkesk_matches_key(pkesk, ka.key())
                        && try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by)
                    {
                        return Ok(Some(cert.clone()));
                    }
                }
            }
        }

        // Pass 3 (wildcard/anonymous PKESK fallback): only when the message
        // carries a wildcard/anonymous PKESK (e.g. `--throw-keyids` or RFC 9580
        // anonymous PKESK) do we trial-decrypt across encryption-capable keys.
        let wildcard_pkesks: Vec<&PKESK> = pkesks
            .iter()
            .filter(|pkesk| pkesk_is_wildcard(pkesk))
            .collect();
        if !wildcard_pkesks.is_empty() {
            for cert in self.secrets {
                for ka in cert
                    .keys()
                    .with_policy(self.policy, self.verify_time)
                    .for_transport_encryption()
                    .secret()
                {
                    for pkesk in &wildcard_pkesks {
                        if try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by) {
                            return Ok(Some(cert.clone()));
                        }
                    }
                }
            }
            for cert in self.secrets {
                for ka in cert.keys().secret() {
                    if !key_allows_encryption(&ka) {
                        continue;
                    }
                    for pkesk in &wildcard_pkesks {
                        if try_pkesk(cert, ka.key(), pkesk, decrypt, &self.decrypted_by) {
                            return Ok(Some(cert.clone()));
                        }
                    }
                }
            }
        }

        Ok(None)
    }
}

fn anyhow_to_string(err: anyhow::Error) -> String {
    let mut out = format!("{err:#}");
    out = out.replace('\n', " ").replace("  ", " ");
    out
}

// The unused `_Cert` alias keeps the `Cert` import path explicit even when
// no other item in this module ends up referring to it bare — simplifies
// adding future helpers that operate on Cert values.
#[allow(dead_code)]
fn _cert_type_reference(_: &_Cert) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Produce a unique tempdir per test so parallel test runs don't
    /// collide on the persisted key files.
    fn fresh_tmp_dir() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("fluux-openpgp-state-test-{pid}-{n}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// `Arc<OpenpgpState>` because the async API takes `self: &Arc<Self>`
    /// so [`ensure_key`] can be spawned to background tasks. The test
    /// wrapper `ensure_key_sync` handles the async → sync bridging.
    fn new_state() -> Arc<OpenpgpState> {
        Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()))
    }

    fn setup_two_accounts() -> (Arc<OpenpgpState>, KeyBundle, KeyBundle) {
        let state = new_state();
        let alice = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let bob = state.ensure_key_sync("bob@example.com", "Bob").unwrap();
        (state, alice, bob)
    }

    #[test]
    fn generate_then_fingerprint_round_trip() {
        let state = new_state();
        let bundle = state
            .ensure_key_sync("alice@example.com", "Alice <alice@example.com>")
            .unwrap();
        let fp = fingerprint_of(&bundle.public_armored).unwrap();
        assert_eq!(fp, bundle.fingerprint);
        let expected_fp_len = if super::USE_V6_KEYS { 64 } else { 40 };
        assert_eq!(bundle.fingerprint.len(), expected_fp_len);
        // Tests use the filesystem fallback; production tests live in
        // the storage module. Surfacing the flag on the bundle is what
        // the TS side reads, so worth asserting here.
        assert!(!bundle.keychain_backed);
    }

    #[test]
    fn ensure_key_is_idempotent_per_account() {
        let state = new_state();
        let a = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let b = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        assert_eq!(a.fingerprint, b.fingerprint);
        assert_eq!(a.secret_armored, b.secret_armored);
    }

    #[test]
    fn different_accounts_get_distinct_fingerprints() {
        let state = new_state();
        let alice = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let bob = state.ensure_key_sync("bob@example.com", "Bob").unwrap();
        assert_ne!(alice.fingerprint, bob.fingerprint);
    }

    #[test]
    fn key_persists_across_state_instances() {
        // This is the core persistence guarantee: generate under one
        // OpenpgpState, drop it, create a fresh one pointing at the same
        // base dir, and get the same fingerprint back. If this test
        // fails the "stuck at key generation" UX on restart returns.
        let dir = fresh_tmp_dir();

        let first = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let initial = first.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let initial_fp = initial.fingerprint.clone();
        drop(first);

        let second = Arc::new(OpenpgpState::for_testing(dir));
        let reloaded = second
            .ensure_key_sync("alice@example.com", "Alice")
            .unwrap();
        assert_eq!(reloaded.fingerprint, initial_fp);
        // Secret block must also be stable — otherwise later encrypt /
        // sign calls on a reloaded state will produce signatures that
        // don't chain to the original cert.
        assert_eq!(reloaded.secret_armored, initial.secret_armored);
    }

    #[test]
    fn reloaded_key_can_still_encrypt_and_decrypt() {
        // Regression guard against the save/load cycle mangling the
        // secret material in a way that passes fingerprint comparison
        // but breaks crypto operations.
        let dir = fresh_tmp_dir();

        let first = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let alice = first.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let bob = first.ensure_key_sync("bob@example.com", "Bob").unwrap();
        drop(first);

        let reloaded = Arc::new(OpenpgpState::for_testing(dir));
        // `ensure_key` now hits disk and must produce identical bundles.
        let alice_reloaded = reloaded
            .ensure_key_sync("alice@example.com", "Alice")
            .unwrap();
        let bob_reloaded = reloaded.ensure_key_sync("bob@example.com", "Bob").unwrap();
        assert_eq!(alice_reloaded.fingerprint, alice.fingerprint);
        assert_eq!(bob_reloaded.fingerprint, bob.fingerprint);

        let ciphertext = reloaded
            .encrypt("alice@example.com", &[bob.public_armored.clone()], "ping")
            .unwrap();
        let out = reloaded
            .decrypt(
                "bob@example.com",
                &ciphertext,
                &[alice.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(out.plaintext, "ping");
        assert!(out.signature_verified);
    }

    #[test]
    fn encrypt_then_decrypt_round_trip() {
        let (state, alice, bob) = setup_two_accounts();
        let ciphertext = state
            .encrypt(
                "alice@example.com",
                &[bob.public_armored.clone()],
                "hello, bob",
            )
            .unwrap();
        assert!(
            ciphertext.contains("BEGIN PGP MESSAGE"),
            "expected PGP armored block, got {}",
            &ciphertext[..ciphertext.len().min(80)]
        );

        // Decrypt WITH alice's public key supplied — must verify the signature.
        let out = state
            .decrypt(
                "bob@example.com",
                &ciphertext,
                &[alice.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(out.plaintext, "hello, bob");
        assert!(
            out.signature_verified,
            "signature must verify for alice->bob"
        );
        assert_eq!(
            out.signer_fingerprint.as_deref(),
            Some(alice.fingerprint.as_str())
        );
    }

    #[test]
    fn decrypt_without_sender_key_succeeds_but_signature_not_verified() {
        let (state, _alice, bob) = setup_two_accounts();
        let ciphertext = state
            .encrypt("alice@example.com", &[bob.public_armored.clone()], "hi")
            .unwrap();
        let out = state.decrypt("bob@example.com", &ciphertext, &[]).unwrap();
        assert_eq!(out.plaintext, "hi");
        assert!(
            !out.signature_verified,
            "verification must be false when no sender cert is supplied"
        );
        assert!(out.signer_fingerprint.is_none());
        // The plugin relies on this flag to know "signed but not yet
        // verifiable" vs "unsigned" — keep it true whenever a signature
        // packet was observed, even without a sender cert.
        assert!(
            out.signature_present,
            "signature_present must be true for a signcrypted message even when no sender cert was supplied"
        );
    }

    /// Test-only: encrypt to `recipient_public_armored` and sign with
    /// `sender_secret_armored`, stamping the signature creation time at
    /// `signed_at`. Lets us simulate a sender whose machine clock is ahead of
    /// the verifier's. Mirrors `encrypt_and_sign` but for a single recipient
    /// and with an explicit signature time.
    fn sign_encrypt_at(
        recipient_public_armored: &str,
        sender_secret_armored: &str,
        plaintext: &str,
        signed_at: SystemTime,
        sig_validity: Option<Duration>,
    ) -> Result<String> {
        let policy = StandardPolicy::new();
        let recipient = Cert::from_bytes(recipient_public_armored.as_bytes())?;
        let sender = Cert::from_bytes(sender_secret_armored.as_bytes())?;
        let recipients: Vec<Recipient> = recipient
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .map(Recipient::from)
            .collect();
        let signer_keypair = sender
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_signing()
            .secret()
            .next()
            .expect("sender has a signing key")
            .key()
            .clone()
            .into_keypair()?;
        let mut sink: Vec<u8> = Vec::new();
        {
            let message = Message::new(&mut sink);
            let message = Armorer::new(message).build()?;
            let message = Encryptor::for_recipients(message, recipients).build()?;
            // When set, stamp a signature-expiration subpacket so the signature
            // is well-formed at sign time but policy-INVALID once it lapses —
            // used to exercise the `"bad"` (expired) classification on decrypt.
            // `build()` layers `creation_time` over the template, so the
            // expiration lands at `signed_at + validity`.
            let signer = match sig_validity {
                Some(validity) => {
                    let template = SignatureBuilder::new(SignatureType::Binary)
                        .set_signature_validity_period(validity)?;
                    Signer::with_template(message, signer_keypair, template)?
                }
                None => Signer::new(message, signer_keypair)?,
            };
            let message = signer.creation_time(signed_at).build()?;
            let mut message = LiteralWriter::new(message).build()?;
            message.write_all(plaintext.as_bytes())?;
            message.finalize()?;
        }
        String::from_utf8(sink).context("armored ciphertext is not UTF-8")
    }

    #[test]
    fn verifies_signature_from_a_clock_slightly_ahead() {
        // Regression for "[Message rejected: invalid signature]": a sender whose
        // machine clock runs a few minutes ahead stamps the signature in the
        // verifier's future. The verifier must tolerate a small clock-skew
        // window, otherwise a freshly-signed message is rejected.
        let (_state, alice, bob) = setup_two_accounts();
        let ten_min_ahead = SystemTime::now() + Duration::from_secs(600);
        let ct = sign_encrypt_at(
            &bob.public_armored,
            &alice.secret_armored,
            "hello",
            ten_min_ahead,
            None,
        )
        .unwrap();
        let out = decrypt_and_verify(
            ct.as_bytes(),
            &[bob.secret_armored.as_str()],
            vec![published_cert(
                &Cert::from_bytes(alice.public_armored.as_bytes()).unwrap(),
            )],
            &StandardPolicy::new(),
        )
        .unwrap();
        assert_eq!(out.plaintext, "hello");
        assert!(
            out.signature_verified,
            "a signature within the clock-skew tolerance must verify"
        );
    }

    #[test]
    fn rejects_signature_dated_far_beyond_skew_tolerance() {
        // Guard: the tolerance stays bounded — a grossly future-dated signature
        // is still not trusted.
        let (_state, alice, bob) = setup_two_accounts();
        let far_future = SystemTime::now() + Duration::from_secs(30 * 24 * 3600);
        let ct = sign_encrypt_at(
            &bob.public_armored,
            &alice.secret_armored,
            "x",
            far_future,
            None,
        )
        .unwrap();
        let out = decrypt_and_verify(
            ct.as_bytes(),
            &[bob.secret_armored.as_str()],
            vec![published_cert(
                &Cert::from_bytes(alice.public_armored.as_bytes()).unwrap(),
            )],
            &StandardPolicy::new(),
        )
        .unwrap();
        assert!(
            !out.signature_verified,
            "a grossly future-dated signature must still be rejected"
        );
    }

    #[test]
    fn encrypts_to_two_recipients_each_can_decrypt() {
        let policy = StandardPolicy::new();
        let a = generate_cert("xmpp:a@example.com").unwrap();
        let b = generate_cert("xmpp:b@example.com").unwrap();
        let signer = generate_cert("xmpp:me@example.com").unwrap();

        let a_pub = armored_string(&published_cert(&a), KeyExport::Public).unwrap();
        let b_pub = armored_string(&published_cert(&b), KeyExport::Public).unwrap();
        let signer_secret = armored_string(&signer, KeyExport::Secret).unwrap();

        let ct = encrypt_and_sign(&[a_pub, b_pub], &signer_secret, "hello").unwrap();

        // Each recipient decrypts independently, verifying against the signer.
        for recipient in [&a, &b] {
            let secret = armored_string(recipient, KeyExport::Secret).unwrap();
            let out = decrypt_and_verify(
                ct.as_bytes(),
                &[secret.as_str()],
                vec![published_cert(&signer)],
                &policy,
            )
            .unwrap();
            assert_eq!(out.plaintext, "hello");
            assert!(out.signature_verified);
        }
    }

    #[test]
    fn verifies_signature_from_any_of_several_sender_certs() {
        let policy = StandardPolicy::new();
        let recipient = generate_cert("xmpp:me@example.com").unwrap();
        let signer = generate_cert("xmpp:peer@example.com").unwrap();
        let decoy = generate_cert("xmpp:decoy@example.com").unwrap();

        let recipient_pub = armored_string(&published_cert(&recipient), KeyExport::Public).unwrap();
        let signer_secret = armored_string(&signer, KeyExport::Secret).unwrap();
        let recipient_secret = armored_string(&recipient, KeyExport::Secret).unwrap();

        let ct = encrypt_and_sign(&[recipient_pub], &signer_secret, "hi").unwrap();

        // Sender list contains the real signer among decoys, in any order.
        let out = decrypt_and_verify(
            ct.as_bytes(),
            &[recipient_secret.as_str()],
            vec![published_cert(&decoy), published_cert(&signer)],
            &policy,
        )
        .unwrap();
        assert_eq!(out.plaintext, "hi");
        assert_eq!(out.signature_status, "verified");
        assert_eq!(
            out.signer_fingerprint.unwrap(),
            signer.fingerprint().to_hex()
        );
    }

    #[test]
    fn signer_key_not_supplied_reports_missing_key() {
        // The real signer's cert is NOT among the supplied senders → 'missing-key'
        // (an uncached device, must refresh + defer), NOT 'bad'. No fingerprint is
        // returned — only a verified signature yields one.
        let policy = StandardPolicy::new();
        let recipient = generate_cert("xmpp:me@example.com").unwrap();
        let signer = generate_cert("xmpp:peer@example.com").unwrap();
        let decoy = generate_cert("xmpp:decoy@example.com").unwrap();
        let recipient_pub = armored_string(&published_cert(&recipient), KeyExport::Public).unwrap();
        let signer_secret = armored_string(&signer, KeyExport::Secret).unwrap();
        let recipient_secret = armored_string(&recipient, KeyExport::Secret).unwrap();
        let ct = encrypt_and_sign(&[recipient_pub], &signer_secret, "hi").unwrap();

        let out = decrypt_and_verify(
            ct.as_bytes(),
            &[recipient_secret.as_str()],
            vec![published_cert(&decoy)],
            &policy,
        )
        .unwrap();
        assert_eq!(out.signature_status, "missing-key");
        assert!(out.signer_fingerprint.is_none());
    }

    #[test]
    fn expired_signature_from_a_supplied_signer_reports_bad() {
        // A ciphertext's integrity protection (SEIPD/MDC) catches any byte-tampering
        // before signature check, so tampering can't reliably produce a 'bad' (it
        // errors the decrypt). Instead produce a signature that is cryptographically
        // well-formed but policy-INVALID at verify time: sign at time T with a short
        // signature expiration, then verify after it has expired. The signer's cert
        // IS supplied, so Sequoia reports an Err (not MissingKey) → status 'bad'.
        let policy = StandardPolicy::new();
        let recipient = generate_cert("xmpp:me@example.com").unwrap();
        let signer = generate_cert("xmpp:peer@example.com").unwrap();
        let recipient_pub = armored_string(&published_cert(&recipient), KeyExport::Public).unwrap();
        let signer_secret = armored_string(&signer, KeyExport::Secret).unwrap();
        let recipient_secret = armored_string(&recipient, KeyExport::Secret).unwrap();

        // Signed one hour ago with a 1-second validity → expired at verify time (now).
        let signed_at = SystemTime::now() - Duration::from_secs(3600);
        let ct = sign_encrypt_at(
            &recipient_pub,
            &signer_secret,
            "payload",
            signed_at,
            Some(Duration::from_secs(1)),
        )
        .unwrap();
        let out = decrypt_and_verify(
            ct.as_bytes(),
            &[recipient_secret.as_str()],
            vec![published_cert(&signer)],
            &policy,
        )
        .unwrap();
        // Cert supplied + signature invalid at verify time ⇒ Err(_) (not MissingKey) ⇒ 'bad'.
        assert_eq!(out.signature_status, "bad");
    }

    #[test]
    fn decrypt_verified_reports_signature_present() {
        // Positive-path companion to the key-not-cached case: a verified
        // signcrypt still sets signature_present so the plugin can treat
        // the "already verified" branch without re-inspecting the payload.
        let (state, alice, bob) = setup_two_accounts();
        let ciphertext = state
            .encrypt("alice@example.com", &[bob.public_armored.clone()], "hey")
            .unwrap();
        let out = state
            .decrypt(
                "bob@example.com",
                &ciphertext,
                &[alice.public_armored.clone()],
            )
            .unwrap();
        assert!(out.signature_verified);
        assert!(out.signature_present);
    }

    #[test]
    fn decrypt_with_wrong_sender_key_does_not_verify() {
        // Alice signs, but Bob's client mistakenly supplies Eve's public
        // key for verification. Decryption succeeds; signature does not.
        let (state, _alice, bob) = setup_two_accounts();
        let eve = state.ensure_key_sync("eve@example.com", "Eve").unwrap();
        let ciphertext = state
            .encrypt("alice@example.com", &[bob.public_armored.clone()], "hi")
            .unwrap();
        let out = state
            .decrypt(
                "bob@example.com",
                &ciphertext,
                &[eve.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(out.plaintext, "hi");
        assert!(
            !out.signature_verified,
            "alice-signed ciphertext must not verify against eve's cert"
        );
    }

    #[test]
    fn decrypt_rejects_ciphertext_for_another_account() {
        let (state, _alice, _bob) = setup_two_accounts();
        let ciphertext = state
            .encrypt(
                "alice@example.com",
                &[_alice.public_armored.clone()],
                "for alice",
            )
            .unwrap();
        let err = state
            .decrypt(
                "bob@example.com",
                &ciphertext,
                &[_alice.public_armored.clone()],
            )
            .expect_err("bob must not decrypt alice's ciphertext");
        assert!(!err.is_empty(), "expected an error");
    }

    #[test]
    fn decrypt_rejects_unknown_ciphertext_shape() {
        let state = new_state();
        state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let err = state
            .decrypt("alice@example.com", "not-a-pgp-ciphertext", &[])
            .expect_err("malformed ciphertext must be rejected");
        assert!(!err.is_empty(), "expected an error");
    }

    #[test]
    fn sender_can_decrypt_own_outgoing_ciphertext() {
        // XEP-0373 multi-device / MAM replay: when alice encrypts to bob,
        // the ciphertext must also be readable by alice herself so her
        // other devices (and this device, on MAM catch-up) recover the
        // plaintext instead of the fallback body.
        let (state, alice, bob) = setup_two_accounts();
        let ciphertext = state
            .encrypt(
                "alice@example.com",
                &[bob.public_armored.clone()],
                "note to self + bob",
            )
            .unwrap();
        let out = state
            .decrypt(
                "alice@example.com",
                &ciphertext,
                &[alice.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(out.plaintext, "note to self + bob");
        assert!(
            out.signature_verified,
            "alice's own signature must verify when alice decrypts her outgoing ciphertext"
        );
    }

    #[test]
    fn encrypt_fails_without_a_sender_key() {
        let state = new_state();
        // Generate only Bob's key; Alice is absent.
        let bob = state.ensure_key_sync("bob@example.com", "Bob").unwrap();
        let err = state
            .encrypt("alice@example.com", &[bob.public_armored.clone()], "hi")
            .expect_err("encrypt must fail without sender account");
        assert!(err.contains("no key for sender"), "unexpected error: {err}");
    }

    // FLM-93 F1: waiting for a native lock must not occupy the command runtime.
    #[tokio::test(flavor = "current_thread")]
    async fn forget_yields_while_the_state_lock_is_held() {
        use std::sync::mpsc;
        let dir = fresh_tmp_dir();
        let state = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let locked = Arc::clone(&state);
        let holder = std::thread::spawn(move || {
            let _guard = locked.entries.lock().unwrap();
            ready_tx.send(()).unwrap();
            // A bounded failure guard, not a sleep or a retry.
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(5));
        });
        ready_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let mut forget = Box::pin(state.forget_account("alice@example.com"));
        let yielded = futures_util::poll!(forget.as_mut()).is_pending();
        let _ = release_tx.send(());
        holder.join().unwrap();
        assert!(yielded, "forget must yield while the state lock is blocked");
        forget.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn forget_account_removes_key_and_persisted_file() {
        let dir = fresh_tmp_dir();
        let state = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let alice = state
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        let ciphertext = state
            .encrypt(
                "alice@example.com",
                &[alice.public_armored.clone()],
                "self-note",
            )
            .unwrap();

        state.forget_account("alice@example.com").await.unwrap();

        // In-memory cache was cleared: decrypt now fails.
        let err = state
            .decrypt("alice@example.com", &ciphertext, &[])
            .expect_err("decrypt must fail after forget");
        assert!(err.contains("no key"), "unexpected error: {err}");

        // Persistence was also wiped: a fresh state can't find the key.
        let fresh = Arc::new(OpenpgpState::for_testing(dir));
        let regenerated = fresh
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        assert_ne!(
            regenerated.fingerprint, alice.fingerprint,
            "forget must wipe the on-disk file so the next ensure_key generates fresh"
        );
    }

    /// Stand-in for the macOS keychain. Its first `pause` call ("get", "set"
    /// or "delete") waits for the test's answer, as a pending authorization
    /// prompt does; with `fail` that call then fails as an unreadable keychain.
    struct PausingStore {
        items: Mutex<HashMap<String, String>>,
        pause: &'static str,
        fail: bool,
        prompt: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    }

    impl PausingStore {
        /// The store, the signal that its paused call started, and its answer.
        fn new(
            pause: &'static str,
            fail: bool,
        ) -> (
            Arc<Self>,
            std::sync::mpsc::Receiver<()>,
            std::sync::mpsc::Sender<()>,
        ) {
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (answer_tx, answer_rx) = std::sync::mpsc::channel();
            let store = Arc::new(Self {
                items: Mutex::default(),
                pause,
                fail,
                prompt: Mutex::new(Some((entered_tx, answer_rx))),
            });
            (store, entered_rx, answer_tx)
        }

        /// Wait for the answer if this is the paused call; true when it was.
        fn paused(&self, operation: &str) -> bool {
            if operation != self.pause {
                return false;
            }
            let Some((entered, answered)) = self.prompt.lock().unwrap().take() else {
                return false;
            };
            let _ = entered.send(());
            // A bounded failure guard, not a sleep or a retry.
            let _ = answered.recv_timeout(std::time::Duration::from_secs(10));
            true
        }

        fn is_empty(&self) -> bool {
            self.items.lock().unwrap().is_empty()
        }
    }

    impl crate::credentials::SecretStore for PausingStore {
        fn get(&self, account: &str) -> Result<Option<String>, String> {
            if self.paused("get") && self.fail {
                return Err("keychain unavailable".into());
            }
            Ok(self.items.lock().unwrap().get(account).cloned())
        }
        fn set(&self, account: &str, secret: &str) -> Result<(), String> {
            self.paused("set");
            self.items
                .lock()
                .unwrap()
                .insert(account.into(), secret.into());
            Ok(())
        }
        fn delete(&self, account: &str) -> Result<(), String> {
            self.paused("delete");
            self.items.lock().unwrap().remove(account);
            Ok(())
        }
    }

    /// A state over `dir` whose passphrases live in `store`.
    fn state_with_store(dir: &std::path::Path, store: &Arc<PausingStore>) -> Arc<OpenpgpState> {
        Arc::new(OpenpgpState::for_testing_with_storage(
            KeyStorage::for_testing_with_store(dir.to_path_buf(), store.clone()),
        ))
    }

    /// Save a key for `jid` under `dir`; only a fallback file holds its passphrase.
    async fn seed_key(dir: &std::path::Path, jid: &str) -> KeyBundle {
        Arc::new(OpenpgpState::for_testing(dir.to_path_buf()))
            .ensure_key(jid.into(), "Alice".into())
            .await
            .unwrap()
    }

    // FLM-93 N1: replacing an identity calls ensure_key once forget's frontend
    // deadline passes, even while forget still waits on a keychain prompt. The
    // new key must not be saved under the passphrase forget is deleting.
    #[tokio::test(flavor = "current_thread")]
    async fn forget_holds_off_a_following_ensure_key_until_it_ends() {
        let (store, entered, answer) = PausingStore::new("delete", false);
        let dir = fresh_tmp_dir();
        let jid = "alice@example.com";
        let state = state_with_store(&dir, &store);
        let retired = state.ensure_key(jid.into(), "Alice".into()).await.unwrap();

        let mut forget = Box::pin(state.forget_account(jid));
        assert!(futures_util::poll!(forget.as_mut()).is_pending());
        entered
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("forget reaches the keychain delete");
        let mut replacement = Box::pin(state.ensure_key(jid.into(), "Alice".into()));
        assert!(futures_util::poll!(replacement.as_mut()).is_pending());
        assert_eq!(
            state.blocking_run_count(),
            1,
            "ensure_key must not load or save while forget is still deleting"
        );

        answer.send(()).unwrap();
        forget.await.unwrap();
        let replacement = replacement.await.unwrap();
        assert_ne!(replacement.fingerprint, retired.fingerprint);
        // Restart: the replacement key still unlocks from disk and the store.
        let reloaded = state_with_store(&dir, &store)
            .ensure_key(jid.into(), "Alice".into())
            .await
            .expect("the replacement key stays unlockable");
        assert_eq!(reloaded.fingerprint, replacement.fingerprint);
        std::fs::remove_dir_all(dir).unwrap();
    }

    // FLM-339 F1: an unlock whose caller stops waiting keeps the account's turn
    // until its blocking save ends, so a following forget cannot run under it
    // and leave the abandoned save's key and passphrase behind.
    #[tokio::test(flavor = "current_thread")]
    async fn an_abandoned_unlock_keeps_forget_out_until_its_save_ends() {
        let (store, entered, answer) = PausingStore::new("set", false);
        let dir = fresh_tmp_dir();
        let jid = "alice@example.com";
        let state = state_with_store(&dir, &store);

        let mut unlock = Box::pin(state.ensure_key(jid.into(), "Alice".into()));
        assert!(futures_util::poll!(unlock.as_mut()).is_pending());
        entered
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the unlock reaches the passphrase save");
        drop(unlock);
        assert!(
            state.turn_is_taken(jid),
            "the abandoned unlock's save must still hold the account's turn"
        );

        let forget = state.forget_account(jid);
        answer.send(()).unwrap();
        forget.await.unwrap();
        // Forget ran after the save, so nothing of that key is left behind.
        assert!(!state.storage.has_persisted_key(jid));
        assert!(store.is_empty(), "forget must remove the saved passphrase");
        std::fs::remove_dir_all(dir).unwrap();
    }

    // FLM-339 F2: callers already waiting on an unlock share its failure
    // instead of each repeating the KDF and recovery once it fails.
    #[tokio::test(flavor = "current_thread")]
    async fn callers_waiting_on_a_failed_unlock_share_its_error() {
        let dir = fresh_tmp_dir();
        let jid = "alice@example.com";
        seed_key(&dir, jid).await;
        let (store, entered, answer) = PausingStore::new("get", true);
        let state = state_with_store(&dir, &store);

        let mut first = Box::pin(state.ensure_key(jid.into(), "Alice".into()));
        assert!(futures_util::poll!(first.as_mut()).is_pending());
        entered
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the unlock reaches the keychain read");
        let mut waiting = Box::pin(state.ensure_key(jid.into(), "Alice".into()));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());

        answer.send(()).unwrap();
        let first = first.await.expect_err("the keychain read fails");
        let waiting = waiting.await.expect_err("the waiting caller fails too");
        assert_eq!(waiting, first);
        assert_eq!(
            state.blocking_run_count(),
            1,
            "a caller waiting on the failed unlock must not repeat it"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    // FLM-339 F2 with FLM-93 N1: a caller queued behind a forget does not share
    // a failure from before that forget; it gets a new key.
    #[tokio::test(flavor = "current_thread")]
    async fn a_caller_queued_behind_forget_does_not_share_an_earlier_failure() {
        let dir = fresh_tmp_dir();
        let jid = "alice@example.com";
        let retired = seed_key(&dir, jid).await;
        let (store, entered, answer) = PausingStore::new("get", true);
        let state = state_with_store(&dir, &store);

        let mut first = Box::pin(state.ensure_key(jid.into(), "Alice".into()));
        assert!(futures_util::poll!(first.as_mut()).is_pending());
        entered
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the unlock reaches the keychain read");
        let mut forget = Box::pin(state.forget_account(jid));
        assert!(futures_util::poll!(forget.as_mut()).is_pending());
        let mut replacement = Box::pin(state.ensure_key(jid.into(), "Alice".into()));
        assert!(futures_util::poll!(replacement.as_mut()).is_pending());

        answer.send(()).unwrap();
        first.await.expect_err("the keychain read fails");
        forget.await.unwrap();
        let replacement = replacement
            .await
            .expect("the caller queued behind forget gets a new key");
        assert_ne!(replacement.fingerprint, retired.fingerprint);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fingerprint_of_handles_non_pgp_input() {
        let err = fingerprint_of("not an OpenPGP block").expect_err("must reject");
        assert!(!err.is_empty());
    }

    #[test]
    fn public_key_armor_is_stable_across_generate_reads() {
        let state = new_state();
        let bundle = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let parsed = Cert::from_bytes(bundle.public_armored.as_bytes()).unwrap();
        assert_eq!(parsed.fingerprint().to_hex(), bundle.fingerprint);
    }

    #[test]
    fn public_key_info_uses_the_primary_key_creation_time() {
        let state = new_state();
        let bundle = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let info = PublicKeyInfo::from(&bundle);
        let cert = Cert::from_bytes(bundle.public_armored.as_bytes()).unwrap();

        assert_eq!(info.created_at, key_creation_time(&cert).unwrap());
    }

    // ---- concurrency / prewarm --------------------------------------

    /// Two tasks hitting the same account at the same time must
    /// coalesce to a single KDF run (one disk save, one fingerprint).
    /// Without the [`AsyncOnceCell`] per-JID coordination we'd see two
    /// saves race — the second would overwrite the first, and every
    /// concurrent caller could end up with a fingerprint that doesn't
    /// match the file on disk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_ensure_key_runs_kdf_exactly_once() {
        let state = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));

        // Spawn 4 concurrent ensure_key calls for the same JID. If the
        // coalescing is broken, this would produce 4 KDF runs; with the
        // coalescing, exactly 1.
        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                s.ensure_key("alice@example.com".into(), "Alice".into())
                    .await
            }));
        }

        let mut bundles = Vec::new();
        for h in handles {
            bundles.push(h.await.unwrap().unwrap());
        }

        // Every caller saw the same bundle.
        for b in &bundles[1..] {
            assert_eq!(b.fingerprint, bundles[0].fingerprint);
            assert_eq!(b.secret_armored, bundles[0].secret_armored);
        }
        // And the blocking KDF ran exactly once.
        assert_eq!(
            state.blocking_run_count(),
            1,
            "concurrent ensure_key calls must coalesce to a single KDF run"
        );
    }

    /// A cached entry serves later ensure_key calls without running
    /// the KDF again. (Separate from the concurrent test so a failure
    /// here points to the cache-hit path specifically.)
    #[tokio::test]
    async fn cached_entry_skips_subsequent_kdf_runs() {
        let state = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));

        let first = state
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        let second = state
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(state.blocking_run_count(), 1);
    }

    /// Prewarm is fire-and-forget: calling it kicks off an unlock we
    /// can observe by awaiting a subsequent ensure_key. There must be
    /// exactly one KDF run across prewarm + ensure_key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prewarm_is_observed_by_later_ensure_key() {
        let state = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));

        state.prewarm("alice@example.com".into(), "Alice".into());

        // ensure_key should either catch the in-flight prewarm task
        // (cell occupied but not yet initialised) or find the result
        // already cached (prewarm finished first). Either way the
        // count stays at 1.
        let bundle = state
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        let expected_fp_len = if super::USE_V6_KEYS { 64 } else { 40 };
        assert_eq!(bundle.fingerprint.len(), expected_fp_len);
        assert_eq!(
            state.blocking_run_count(),
            1,
            "prewarm + ensure_key must coalesce"
        );
    }

    /// Boot setup can call prewarm from a blocking thread, where there
    /// is no current Tokio reactor. The state should still schedule on
    /// Tauri's global async runtime instead of panicking.
    #[test]
    fn prewarm_can_start_without_current_tokio_reactor() {
        let state = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));

        state.prewarm("alice@example.com".into(), "Alice".into());

        let bundle = tauri::async_runtime::block_on(
            state.ensure_key("alice@example.com".into(), "Alice".into()),
        )
        .unwrap();
        let expected_fp_len = if super::USE_V6_KEYS { 64 } else { 40 };
        assert_eq!(bundle.fingerprint.len(), expected_fp_len);
        assert_eq!(
            state.blocking_run_count(),
            1,
            "prewarm + ensure_key must coalesce outside a current reactor"
        );
    }

    /// Full "second device" round-trip: device A generates, backs up with
    /// passphrase, device B (fresh base dir) imports and recovers the
    /// same identity. Any regression in the plumbing between `encrypt_backup`,
    /// `import_backup`, and the storage layer surfaces here.
    #[tokio::test]
    async fn backup_and_import_reproduces_identity_on_fresh_state() {
        let device_a = new_state();
        let original = device_a
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();

        let backup = device_a
            .encrypt_backup(
                "alice@example.com".into(),
                "correct-horse-battery-staple".into(),
            )
            .await
            .unwrap();

        let device_b = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));
        let imported = device_b
            .import_backup(
                "alice@example.com".into(),
                backup,
                "correct-horse-battery-staple".into(),
                false,
            )
            .await
            .unwrap();

        assert_eq!(imported.fingerprint, original.fingerprint);

        // Post-import, ensure_key on the second device must return the
        // imported bundle directly from the cache — no fresh generation,
        // no KDF round. The blocking counter confirms the short-circuit.
        let cached = device_b
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        assert_eq!(cached.fingerprint, original.fingerprint);
        assert_eq!(
            device_b.blocking_run_count(),
            0,
            "import_backup must prime the cell so ensure_key skips the KDF"
        );
    }

    /// FLM-299 / FLM-298: the user refused the old keychain items (legacy
    /// items only, or the old combined item too), so migration can never
    /// finish. Both production imports, told to skip migration, must restore
    /// the same identity through the very store that cached the refusal,
    /// decrypt the original ciphertext, and keep doing so after a restart
    /// without reading the refused items again. Other accounts are untouched.
    #[test]
    fn flm299_backup_import_without_migration_recovers_after_refused_keychain() {
        use crate::{
            credentials::SecretStore,
            macos_secrets::{Backend, Secrets, StoreError},
        };
        use std::sync::atomic::{AtomicUsize, Ordering as O};
        #[derive(Clone, Default)]
        struct Memory {
            items: Arc<Mutex<std::collections::BTreeMap<String, String>>>,
            refused_reads: Arc<AtomicUsize>,
            fresh: Arc<Mutex<Vec<String>>>,
        }
        impl SecretStore for Memory {
            fn get(&self, a: &str) -> Result<Option<String>, String> {
                Ok(self.items.lock().unwrap().get(a).cloned())
            }
            fn set(&self, a: &str, v: &str) -> Result<(), String> {
                self.items.lock().unwrap().insert(a.into(), v.into());
                Ok(())
            }
            fn delete(&self, a: &str) -> Result<(), String> {
                self.items.lock().unwrap().remove(a);
                Ok(())
            }
        }
        impl Backend for Memory {
            fn read(&self, a: &str) -> Result<Option<String>, StoreError> {
                // The fresh item reads normally, and so does an absent old
                // combined item; every old item that exists is refused.
                if a == "secrets-fresh-v1" || !self.items.lock().unwrap().contains_key(a) {
                    return self.get(a).map_err(Into::into);
                }
                self.refused_reads.fetch_add(1, O::SeqCst);
                Err(StoreError::denied())
            }
            fn accounts(&self) -> Result<Vec<String>, StoreError> {
                Ok(self.items.lock().unwrap().keys().cloned().collect())
            }
            fn fresh_accounts(&self) -> Result<Vec<String>, StoreError> {
                Ok(self.fresh.lock().unwrap().clone())
            }
            fn mark_fresh_account(&self, account: &str) -> Result<(), StoreError> {
                self.fresh.lock().unwrap().push(account.into());
                Ok(())
            }
        }
        let jid = "alice@example.com";
        let bob_account = "openpgp_passphrase:bob@example.com";
        let device_a = new_state();
        let original = device_a.ensure_key_sync(jid, "Alice").unwrap();
        device_a.ensure_key_sync("bob@example.com", "Bob").unwrap();
        let ciphertext = device_a
            .encrypt("bob@example.com", &[original.public_armored.clone()], "old message")
            .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let backup = rt
            .block_on(device_a.encrypt_backup(jid.into(), "backup-code".into()))
            .unwrap();
        let fingerprint = rt
            .block_on(device_a.import_backup_all(backup.clone(), "backup-code".into()))
            .unwrap()[0]
            .fingerprint
            .clone();

        for selected in [false, true] {
            for old_combined in [false, true] {
                let raw = Memory::default();
                raw.set("mcp-token", "old-mcp-token").unwrap();
                raw.set("openpgp_passphrase:alice@example.com", "b2xk").unwrap();
                raw.set(bob_account, "b3RoZXI=").unwrap();
                if old_combined {
                    raw.set("secrets-v1", "{\"version\":1,\"items\":{}}").unwrap();
                }
                let old_items = raw.items.lock().unwrap().clone();
                let dir = fresh_tmp_dir();
                let open = |secrets: Arc<Secrets<Memory>>| {
                    Arc::new(OpenpgpState::for_testing_with_storage(
                        KeyStorage::for_testing_with_store(dir.clone(), secrets),
                    ))
                };
                let import = |state: &Arc<OpenpgpState>, without_migration: bool| {
                    if selected {
                        rt.block_on(state.import_backup_selected(
                            jid.into(),
                            backup.clone(),
                            "backup-code".into(),
                            fingerprint.clone(),
                            without_migration,
                        ))
                    } else {
                        rt.block_on(state.import_backup(
                            jid.into(),
                            backup.clone(),
                            "backup-code".into(),
                            without_migration,
                        ))
                    }
                };
                // One store, whose cache remembers the refusal, for the whole
                // session: the restore must work through it.
                let secrets = Arc::new(Secrets::new(raw.clone()));
                let state = open(secrets.clone());
                assert!(import(&state, false).is_err());
                assert!(raw.refused_reads.load(O::SeqCst) > 0, "the refusal happened");
                let restored = import(&state, true).unwrap();
                assert_eq!(restored.fingerprint, original.fingerprint);
                assert_eq!(
                    state.decrypt(jid, &ciphertext, &[]).unwrap().plaintext,
                    "old message"
                );
                // Other accounts keep their old route, and its refusal.
                assert_eq!(*raw.fresh.lock().unwrap(), ["openpgp_passphrase:alice@example.com"]);
                assert!(secrets.get(bob_account).is_err());

                // Restart: a new cache over the same storage.
                let refused_before = raw.refused_reads.load(O::SeqCst);
                let restarted = open(Arc::new(Secrets::new(raw.clone())));
                let bundle = rt
                    .block_on(restarted.ensure_key(jid.into(), "Alice".into()))
                    .unwrap();
                assert_eq!(bundle.fingerprint, original.fingerprint);
                assert_eq!(
                    restarted.decrypt(jid, &ciphertext, &[]).unwrap().plaintext,
                    "old message"
                );
                assert_eq!(raw.refused_reads.load(O::SeqCst), refused_before);
                let items = raw.items.lock().unwrap();
                for (name, value) in &old_items {
                    assert_eq!(items.get(name), Some(value), "{name} preserved");
                }
                assert!(items.contains_key("secrets-fresh-v1"));
            }
        }
    }

    /// A stand-in keychain whose user refuses the items named in `refused`.
    /// Every read of an old item is logged; nothing touches a real keychain.
    #[derive(Clone, Default)]
    struct RefusingKeychain {
        items: Arc<Mutex<std::collections::BTreeMap<String, String>>>,
        refused: Arc<Mutex<std::collections::BTreeSet<String>>>,
        reads: Arc<Mutex<Vec<String>>>,
        /// While set, a read waits here, like macOS's prompt left open.
        prompt: Arc<Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    }
    impl crate::credentials::SecretStore for RefusingKeychain {
        fn get(&self, a: &str) -> Result<Option<String>, String> {
            Ok(self.items.lock().unwrap().get(a).cloned())
        }
        fn set(&self, a: &str, v: &str) -> Result<(), String> {
            self.items.lock().unwrap().insert(a.into(), v.into());
            Ok(())
        }
        fn delete(&self, a: &str) -> Result<(), String> {
            self.items.lock().unwrap().remove(a);
            Ok(())
        }
    }
    impl crate::macos_secrets::Backend for RefusingKeychain {
        fn read(&self, a: &str) -> Result<Option<String>, crate::macos_secrets::StoreError> {
            self.reads.lock().unwrap().push(a.into());
            if let Some(answer) = self.prompt.lock().unwrap().take() {
                let _ = answer.recv();
            }
            if self.refused.lock().unwrap().contains(a) {
                return Err(crate::macos_secrets::StoreError::denied());
            }
            Ok(self.items.lock().unwrap().get(a).cloned())
        }
        fn accounts(&self) -> Result<Vec<String>, crate::macos_secrets::StoreError> {
            Ok(self.items.lock().unwrap().keys().cloned().collect())
        }
    }
    impl RefusingKeychain {
        fn set_secret(&self, name: &str, value: &str) {
            self.items.lock().unwrap().insert(name.into(), value.into());
        }
        fn reads(&self) -> usize {
            self.reads.lock().unwrap().len()
        }
        fn refuse(&self, names: &[&str]) {
            *self.refused.lock().unwrap() = names.iter().map(|name| name.to_string()).collect();
        }
        /// Leave the next read's prompt open until the returned sender answers.
        fn open_prompt(&self) -> std::sync::mpsc::Sender<()> {
            let (answer, prompt) = std::sync::mpsc::channel();
            *self.prompt.lock().unwrap() = Some(prompt);
            answer
        }
        /// A launch: a new process cache over the same items and key files.
        fn launch(&self, dir: &std::path::Path) -> Arc<OpenpgpState> {
            Arc::new(OpenpgpState::for_testing_with_storage(KeyStorage::for_testing_with_store(
                dir.to_path_buf(),
                Arc::new(crate::macos_secrets::Secrets::new(self.clone())),
            )))
        }
    }
    fn key_files(dir: &std::path::Path) -> std::collections::BTreeMap<std::ffi::OsString, Vec<u8>> {
        std::fs::read_dir(dir.join("openpgp"))
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), std::fs::read(entry.path()).unwrap())
            })
            .collect()
    }

    /// FLM-304, the captain on FLM-298 review R3: "Never, but maybe an
    /// explicit retry try could be proposed in a advanced panel, in case there
    /// is no other way to recover the key". After the user refused the
    /// keychain at startup, nothing reads it again on its own; each explicit
    /// retry asks once; a granted retry unlocks the same key, which decrypts
    /// what arrived before, with no key generated, replaced or deleted.
    #[test]
    fn flm304_explicit_keychain_retry_unlocks_the_same_key_only_on_request() {
        let jid = "alice@example.com";
        let keychain = RefusingKeychain::default();
        let dir = fresh_tmp_dir();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let first = keychain.launch(&dir);
        let original = first.ensure_key_sync(jid, "Alice").unwrap();
        let ciphertext = first
            .encrypt(jid, &[original.public_armored.clone()], "waiting message")
            .unwrap();
        assert!(keychain.items.lock().unwrap().contains_key("secrets-v1"));
        let files = key_files(&dir);

        // The next launch, the user refuses the keychain prompt.
        keychain.refuse(&["secrets-v1"]);
        keychain.reads.lock().unwrap().clear();
        let state = keychain.launch(&dir);
        let refused = state.ensure_key_sync(jid, "Alice").unwrap_err();
        assert!(refused.starts_with("openpgp-storage-unavailable:"), "{refused}");
        assert_eq!(keychain.reads(), 1);

        // Never automatic: unlocking again, prewarming and offering the retry
        // all keep the refusal without asking the keychain.
        assert!(state.ensure_key_sync(jid, "Alice").is_err());
        // The prewarm unlocks in the background. Once it has started, the next
        // unlock waits for it to end, so no answer below is taken while the
        // prewarm holds the store (which answers `Pending`).
        let runs = state.blocking_run_count();
        state.prewarm(jid.into(), "Alice".into());
        while state.blocking_run_count() == runs {
            std::thread::yield_now();
        }
        assert!(state.ensure_key_sync(jid, "Alice").is_err());
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Held));
        assert_eq!(keychain.reads(), 1, "no read without the user's request");

        // One request, one read; a new refusal is kept like the first.
        let again = rt.block_on(state.retry_keychain_access(jid.into())).unwrap_err();
        assert!(again.starts_with("openpgp-keychain-refused:"), "{again}");
        assert_eq!(keychain.reads(), 2);
        assert!(state.ensure_key_sync(jid, "Alice").is_err());
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Held));
        assert_eq!(keychain.reads(), 2);

        // The user grants access on the next request.
        keychain.refuse(&[]);
        let runs = state.blocking_run_count();
        let unlocked = rt.block_on(state.retry_keychain_access(jid.into())).unwrap();
        assert_eq!(keychain.reads(), 3);
        assert_eq!(unlocked.fingerprint, original.fingerprint);
        assert_eq!(state.decrypt(jid, &ciphertext, &[]).unwrap().plaintext, "waiting message");
        assert_eq!(state.ensure_key_sync(jid, "Alice").unwrap().fingerprint, original.fingerprint);
        assert_eq!(state.blocking_run_count(), runs, "the retry primed the unlocked key");
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Unlocked));
        assert_eq!(
            rt.block_on(state.retry_keychain_access(jid.into())).unwrap().fingerprint,
            original.fingerprint
        );
        assert_eq!(keychain.reads(), 3, "an unlocked key reads nothing more");
        assert_eq!(key_files(&dir), files, "no key generated, replaced or deleted");

        // The next launch unlocks as usual.
        let restarted = keychain.launch(&dir);
        assert_eq!(restarted.ensure_key_sync(jid, "Alice").unwrap().fingerprint, original.fingerprint);
        assert_eq!(restarted.decrypt(jid, &ciphertext, &[]).unwrap().plaintext, "waiting message");
    }

    /// FLM-304: the retry is offered for, and reads, only a refusal that keeps
    /// an existing key locked. Without a key it neither reads nor generates.
    #[test]
    fn flm304_keychain_retry_never_generates_a_key() {
        let keychain = RefusingKeychain::default();
        keychain.set_secret("mcp-token", "token");
        keychain.refuse(&["secrets-v1"]);
        let dir = fresh_tmp_dir();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let state = keychain.launch(&dir);
        assert_eq!(state.keychain_retry_available("carol@example.com"), Ok(KeychainRetryAvailability::NotHeld));
        let unavailable = rt
            .block_on(state.retry_keychain_access("carol@example.com".into()))
            .unwrap_err();
        assert!(unavailable.starts_with("openpgp-keychain-retry-unavailable:"), "{unavailable}");
        assert_eq!(keychain.reads(), 0);
        assert!(!state.storage.has_persisted_key("carol@example.com"));
    }

    /// FLM-304: a key whose combined-item secret no longer unlocks it, and
    /// whose old per-account item the user refused, is the other locked case.
    /// The retry reads only that item, once, and unlocks the same key.
    #[test]
    fn flm304_retry_rereads_a_refused_old_item_for_a_desynced_key() {
        let jid = "alice@example.com";
        let account = "openpgp_passphrase:alice@example.com";
        let keychain = RefusingKeychain::default();
        let dir = fresh_tmp_dir();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let original = keychain.launch(&dir).ensure_key_sync(jid, "Alice").unwrap();
        // The old item keeps the working secret; the combined item lost it.
        let bundle = keychain.items.lock().unwrap()["secrets-v1"].clone();
        let mut parsed: serde_json::Value = serde_json::from_str(&bundle).unwrap();
        let working = parsed["items"][account].as_str().unwrap().to_owned();
        parsed["items"][account] = "c3RhbGU=".into();
        keychain.set_secret("secrets-v1", &parsed.to_string());
        keychain.set_secret(account, &working);
        keychain.refuse(&[account]);

        let state = keychain.launch(&dir);
        let locked = state.ensure_key_sync(jid, "Alice").unwrap_err();
        assert!(locked.contains("decrypt persisted TSK"), "{locked}");
        let old_reads = || keychain.reads.lock().unwrap().iter().filter(|a| *a == account).count();
        assert_eq!(old_reads(), 1);
        assert!(state.ensure_key_sync(jid, "Alice").is_err());
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Held));
        assert_eq!(old_reads(), 1, "no read without the user's request");

        keychain.refuse(&[]);
        let unlocked = rt.block_on(state.retry_keychain_access(jid.into())).unwrap();
        assert_eq!(unlocked.fingerprint, original.fingerprint);
        assert_eq!(old_reads(), 2);
        assert_eq!(keychain.items.lock().unwrap()[account], working, "the old item is kept");
    }

    /// FLM-408 R2: a granted read whose secret still cannot unlock the key
    /// consumes the refusal. Nothing is left to retry, so the panel's action
    /// goes away, and a further request reads nothing.
    #[test]
    fn flm304_a_granted_read_that_cannot_unlock_leaves_nothing_to_retry() {
        let jid = "alice@example.com";
        let account = "openpgp_passphrase:alice@example.com";
        let keychain = RefusingKeychain::default();
        let dir = fresh_tmp_dir();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        keychain.launch(&dir).ensure_key_sync(jid, "Alice").unwrap();
        // Neither the combined item nor the old item holds the working secret.
        let bundle = keychain.items.lock().unwrap()["secrets-v1"].clone();
        let mut parsed: serde_json::Value = serde_json::from_str(&bundle).unwrap();
        parsed["items"][account] = "c3RhbGU=".into();
        keychain.set_secret("secrets-v1", &parsed.to_string());
        keychain.set_secret(account, "b2xk");
        keychain.refuse(&[account]);

        let state = keychain.launch(&dir);
        assert!(state.ensure_key_sync(jid, "Alice").is_err());
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Held));
        let old_reads = || keychain.reads.lock().unwrap().iter().filter(|a| *a == account).count();
        assert_eq!(old_reads(), 1);

        keychain.refuse(&[]);
        let failed = rt.block_on(state.retry_keychain_access(jid.into())).unwrap_err();
        assert!(!failed.starts_with("openpgp-keychain-refused:"), "{failed}");
        assert_eq!(old_reads(), 2);
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::NotHeld));
        let unavailable = rt.block_on(state.retry_keychain_access(jid.into())).unwrap_err();
        assert!(unavailable.starts_with("openpgp-keychain-retry-unavailable:"), "{unavailable}");
        assert_eq!(old_reads(), 2, "nothing is left to ask again");
    }

    /// FLM-408 R4: a retry whose caller gave up while macOS's prompt stays
    /// open is unfinished, not a consumed refusal. Asking meanwhile answers
    /// `Pending` at once, and once the user refuses, the retry is offered again.
    #[test]
    fn flm304_a_retry_still_on_its_prompt_is_pending_not_consumed() {
        let jid = "alice@example.com";
        let keychain = RefusingKeychain::default();
        let dir = fresh_tmp_dir();
        keychain.launch(&dir).ensure_key_sync(jid, "Alice").unwrap();
        keychain.refuse(&["secrets-v1"]);
        keychain.reads.lock().unwrap().clear();
        let state = keychain.launch(&dir);
        assert!(state.ensure_key_sync(jid, "Alice").is_err());
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Held));
        assert_eq!(keychain.reads(), 1);

        let answer = keychain.open_prompt();
        let retry = {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                rt.block_on(state.retry_keychain_access(jid.into()))
            })
        };
        while keychain.reads() < 2 {
            std::thread::yield_now();
        }
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Pending));

        // The user refuses on the prompt that stayed open.
        answer.send(()).unwrap();
        let refused = retry.join().unwrap().unwrap_err();
        assert!(refused.starts_with("openpgp-keychain-refused:"), "{refused}");
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Held));
        assert_eq!(keychain.reads(), 2, "asking while the prompt was open read nothing");
    }

    /// FLM-408 R5: the user allows a retry's prompt only after the App
    /// stopped waiting for it. The key is then unlocked here while the App
    /// still has it locked, so asking answers `Unlocked`, not `NotHeld`, and
    /// the next request returns that key without reading the keychain.
    #[test]
    fn flm304_a_retry_allowed_after_its_caller_gave_up_leaves_the_key_ready() {
        let jid = "alice@example.com";
        let keychain = RefusingKeychain::default();
        let dir = fresh_tmp_dir();
        let original = keychain.launch(&dir).ensure_key_sync(jid, "Alice").unwrap();
        let files = key_files(&dir);
        keychain.refuse(&["secrets-v1"]);
        keychain.reads.lock().unwrap().clear();
        let state = keychain.launch(&dir);
        assert!(state.ensure_key_sync(jid, "Alice").is_err());
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Held));

        // The App's request outlives its time limit on the open prompt; its
        // caller no longer waits for the answer.
        let answer = keychain.open_prompt();
        let retry = {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
                rt.block_on(state.retry_keychain_access(jid.into()))
            })
        };
        while keychain.reads() < 2 {
            std::thread::yield_now();
        }
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Pending));

        // The user then allows that prompt.
        keychain.refuse(&[]);
        answer.send(()).unwrap();
        assert_eq!(retry.join().unwrap().unwrap().fingerprint, original.fingerprint);
        assert_eq!(state.keychain_retry_available(jid), Ok(KeychainRetryAvailability::Unlocked));
        assert_eq!(keychain.reads(), 2);

        // The panel's next press uses that key and asks the keychain nothing.
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert_eq!(
            rt.block_on(state.retry_keychain_access(jid.into())).unwrap().fingerprint,
            original.fingerprint
        );
        assert_eq!(keychain.reads(), 2, "using the unlocked key reads nothing");
        assert_eq!(key_files(&dir), files, "no key generated, replaced or deleted");
    }

    // ---- encryption-subkey rotation --------------------------------

    /// Count the alive encryption-capable subkeys in `cert` under the
    /// standard policy. Used by rotation tests to distinguish the
    /// "current subkey" from "retired subkeys still present for MAM".
    fn alive_encryption_subkey_count(cert: &Cert) -> usize {
        let policy = StandardPolicy::new();
        cert.keys()
            .with_policy(&policy, None)
            .subkeys()
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .count()
    }

    /// Return the fingerprints of every encryption-capable subkey
    /// (alive or retired) present in `cert`. Order is the cert's
    /// packet order.
    fn all_encryption_subkey_fingerprints(cert: &Cert) -> Vec<String> {
        let policy = StandardPolicy::new();
        cert.keys()
            .with_policy(&policy, None)
            .subkeys()
            .filter(|ka| {
                ka.key_flags()
                    .map(|f| f.for_transport_encryption() || f.for_storage_encryption())
                    .unwrap_or(false)
            })
            .map(|ka| ka.key().fingerprint().to_hex())
            .collect()
    }

    #[test]
    fn generated_cert_has_primary_plus_signing_and_encryption_subkeys() {
        // Rotation preserves the primary fingerprint by keeping a stable
        // identity key and rotating only the encryption subkey. Proof-
        // of-structure test: confirm the assumed primary [C] + [S] + [E]
        // shape Sequoia's `general_purpose` produces before we rely on
        // it elsewhere.
        let state = new_state();
        let bundle = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let cert = Cert::from_bytes(bundle.secret_armored.as_bytes()).unwrap();

        // Primary certifies (that's what a cert's fingerprint identifies).
        let expected_version = if super::USE_V6_KEYS { 6 } else { 4 };
        assert_eq!(
            cert.primary_key().key().version(),
            expected_version,
            "key version must match USE_V6_KEYS flag"
        );

        // Exactly one alive encryption subkey before rotation.
        assert_eq!(
            alive_encryption_subkey_count(&cert),
            1,
            "fresh cert should have exactly one alive encryption subkey"
        );

        // At least one signing subkey — we don't care about the exact
        // count, but a missing [S] would break the signer selection
        // in `encrypt_and_sign`.
        let policy = StandardPolicy::new();
        let signing_count = cert
            .keys()
            .with_policy(&policy, None)
            .subkeys()
            .for_signing()
            .count();
        assert!(
            signing_count >= 1,
            "general_purpose cert must expose a signing subkey"
        );
    }

    #[test]
    fn rotation_preserves_primary_fingerprint() {
        // The whole point of identity/subkey separation: peers who
        // verified the primary FP before rotation must still match
        // after. Any regression here silently breaks trust for every
        // peer on every rotation.
        let state = new_state();
        let before = state.ensure_key_sync("alice@example.com", "Alice").unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rotated = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();

        assert_eq!(
            rotated.fingerprint, before.fingerprint,
            "rotation must preserve the primary fingerprint"
        );
    }

    #[test]
    fn rotation_adds_a_fresh_encryption_subkey_and_retires_the_previous_one() {
        // Post-rotation we expect:
        // - exactly one ALIVE encryption subkey (the new one)
        // - two encryption subkeys total in the local cert (old + new)
        // - the alive one's fingerprint differs from the pre-rotation one
        let state = new_state();
        let before = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let before_cert = Cert::from_bytes(before.secret_armored.as_bytes()).unwrap();
        let pre_enc_fps = all_encryption_subkey_fingerprints(&before_cert);
        assert_eq!(pre_enc_fps.len(), 1);
        let original_enc_fp = pre_enc_fps[0].clone();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rotated = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();
        let rotated_cert = Cert::from_bytes(rotated.secret_armored.as_bytes()).unwrap();

        assert_eq!(
            alive_encryption_subkey_count(&rotated_cert),
            1,
            "only the new encryption subkey should be alive post-rotation"
        );

        let post_enc_fps = all_encryption_subkey_fingerprints(&rotated_cert);
        assert_eq!(
            post_enc_fps.len(),
            2,
            "local cert must retain the old [E] for MAM replay alongside the new one"
        );
        assert!(
            post_enc_fps.contains(&original_enc_fp),
            "old encryption subkey must stay in the local cert (got {post_enc_fps:?})"
        );

        // The new alive subkey has a fresh fingerprint.
        let policy = StandardPolicy::new();
        let alive_fp = rotated_cert
            .keys()
            .with_policy(&policy, None)
            .subkeys()
            .alive()
            .for_transport_encryption()
            .next()
            .unwrap()
            .key()
            .fingerprint()
            .to_hex();
        assert_ne!(
            alive_fp, original_enc_fp,
            "rotation must introduce a distinct encryption subkey"
        );
    }

    #[test]
    fn published_public_cert_strips_retired_encryption_subkeys() {
        // The PEP-published cert carries only the current [E]. Retired
        // subkeys stay local-only — if one leaks into the published
        // armor, senders would encrypt to material we may intentionally
        // prune from disk in a future retention policy.
        let state = new_state();
        let _ = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rotated = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();

        let published = Cert::from_bytes(rotated.public_armored.as_bytes()).unwrap();
        let local = Cert::from_bytes(rotated.secret_armored.as_bytes()).unwrap();

        // Local retains the retired subkey for MAM; published doesn't.
        assert_eq!(
            all_encryption_subkey_fingerprints(&local).len(),
            2,
            "local cert keeps retired [E] for historical decryption"
        );
        assert_eq!(
            all_encryption_subkey_fingerprints(&published).len(),
            1,
            "published cert must expose only the current [E] (retired stripped)"
        );
        // The backup identity record needs the retired subkey too (FLM-411):
        // the bundle reports every component of the full certificate.
        let full: std::collections::BTreeSet<String> = std::iter::once(local.fingerprint().to_hex())
            .chain(local.keys().subkeys().map(|ka| ka.key().fingerprint().to_hex()))
            .collect();
        let reported: std::collections::BTreeSet<String> =
            rotated.component_fingerprints.iter().cloned().collect();
        assert_eq!(reported, full, "component_fingerprints lists primary and every subkey, retired included");
        assert!(
            reported.len() > 1 + all_encryption_subkey_fingerprints(&published).len(),
            "the retired subkey is part of the reported components"
        );
    }

    #[test]
    fn rotated_backup_round_trip_keeps_retired_subkeys_in_component_fingerprints() {
        // FLM-411: a sibling device rotates and backs up; this device, which still holds the
        // earlier subkey, opens that backup. The components the backup reports must keep
        // the retired subkey, though the public armor omits it.
        let state = new_state();
        let _ = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rotated = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();
        let tsk = Cert::from_bytes(rotated.secret_armored.as_bytes()).unwrap();
        let backup = crate::openpgp_backup::encrypt_tsk_with_passphrase(
            &armored_string(&tsk, KeyExport::Secret).unwrap(),
            "round-trip-code",
            true,
        )
        .unwrap();
        let opened = runtime
            .block_on(state.import_backup_all(backup, "round-trip-code".into()))
            .unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].component_fingerprints, rotated.component_fingerprints);
        let published = Cert::from_bytes(opened[0].public_armored.as_bytes()).unwrap();
        let retired_kept = opened[0].component_fingerprints.len();
        let published_components = 1 + published.keys().subkeys().count();
        assert!(
            retired_kept > published_components,
            "public armor omits the retired subkey ({published_components}) while the backup components keep it ({retired_kept})"
        );
    }

    #[test]
    fn validate_cert_reports_every_subkey_fingerprint() {
        // The own-key consistency check (OpenPGPPluginBase) compares subkey
        // fingerprints instead of raw bytes so a re-signed / expiry-stripped
        // re-publish doesn't masquerade as a conflict. That only works if
        // validate_cert actually surfaces them.
        let state = new_state();
        let bundle = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        let cert = Cert::from_bytes(bundle.public_armored.as_bytes()).unwrap();
        let expected: Vec<String> = cert
            .keys()
            .subkeys()
            .map(|ka| ka.key().fingerprint().to_hex())
            .collect();
        assert!(!expected.is_empty(), "a generated cert must have a subkey");

        let validation = validate_cert(&bundle.public_armored).unwrap();
        assert_eq!(
            validation.subkey_fingerprints, expected,
            "validate_cert must report every subkey fingerprint"
        );
    }

    #[test]
    fn ciphertext_encrypted_to_old_subkey_still_decrypts_after_rotation() {
        // Historical MAM messages carry PKESK packets targeted at the
        // encryption subkey that was current at send time. If rotation
        // drops the old subkey from the *local* cert, those messages
        // become undecryptable on next replay. Guard against that with
        // a concrete pre-rotation send + post-rotation decrypt round.
        let (state, _alice, bob) = setup_two_accounts();

        // Bob encrypts to Alice while she's still on her original [E].
        let pre_rotation_ciphertext = state
            .encrypt(
                "bob@example.com",
                &[_alice.public_armored.clone()],
                "pre-rotation greeting",
            )
            .unwrap();

        // Alice rotates.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _rotated = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();

        // Alice replays the pre-rotation ciphertext. It targets the
        // retired [E], which is still present in her local cert — so
        // decryption must succeed.
        let out = state
            .decrypt(
                "alice@example.com",
                &pre_rotation_ciphertext,
                &[bob.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(out.plaintext, "pre-rotation greeting");
        assert!(
            out.signature_verified,
            "bob's signature must verify on replay regardless of alice's rotation"
        );
    }

    #[test]
    fn ciphertext_encrypted_to_expired_subkey_still_decrypts() {
        // The rotation expires the old subkey with a 1-second validity
        // window. After that window closes, the policy-filtered first
        // pass in DecryptionHelper won't find the old subkey. The
        // second pass (all secret keys, no policy) must still succeed.
        let (state, _alice, bob) = setup_two_accounts();

        let pre_rotation_ciphertext = state
            .encrypt(
                "bob@example.com",
                &[_alice.public_armored.clone()],
                "historical message",
            )
            .unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _rotated = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();

        // Wait for the 1-second validity window to close.
        std::thread::sleep(std::time::Duration::from_secs(2));

        let out = state
            .decrypt(
                "alice@example.com",
                &pre_rotation_ciphertext,
                &[bob.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(out.plaintext, "historical message");
    }

    #[test]
    fn new_ciphertext_targets_only_the_current_subkey_after_rotation() {
        // Encryption filters recipients with `.alive()`, so senders must
        // converge on the new [E] immediately — including encrypt-to-self,
        // which uses the sender's own cert.
        let (state, alice, bob) = setup_two_accounts();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();

        // Fetch Alice's rotated published cert — the bundle after
        // rotation exposes only the current [E] in its public armor.
        let alice_after = state.ensure_key_sync("alice@example.com", "Alice").unwrap();
        assert_eq!(
            alice_after.fingerprint, alice.fingerprint,
            "ensure_key post-rotation must still return the same fingerprint"
        );
        let alice_published = Cert::from_bytes(alice_after.public_armored.as_bytes()).unwrap();
        assert_eq!(
            alive_encryption_subkey_count(&alice_published),
            1,
            "post-rotation published cert must expose only the current [E]"
        );

        // Alice → Bob: new ciphertext must decrypt cleanly with Bob's key.
        let new_ct = state
            .encrypt(
                "alice@example.com",
                &[bob.public_armored.clone()],
                "after rotation",
            )
            .unwrap();
        let out = state
            .decrypt(
                "bob@example.com",
                &new_ct,
                &[alice_after.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(out.plaintext, "after rotation");
        assert!(out.signature_verified);
    }

    #[test]
    fn signer_fingerprint_is_stable_across_rotation() {
        // The trust comparison in the plugin uses `signerFingerprint`
        // (the Rust-reported fingerprint of the signing cert) and
        // matches it to the cached peer's primary fingerprint. Rotation
        // must not perturb this: the signer_fingerprint before and after
        // must both equal the primary FP.
        let (state, alice, bob) = setup_two_accounts();

        let ct_before = state
            .encrypt("alice@example.com", &[bob.public_armored.clone()], "before")
            .unwrap();
        let out_before = state
            .decrypt(
                "bob@example.com",
                &ct_before,
                &[alice.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(
            out_before.signer_fingerprint.as_deref(),
            Some(alice.fingerprint.as_str())
        );

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let alice_after = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();

        let ct_after = state
            .encrypt("alice@example.com", &[bob.public_armored.clone()], "after")
            .unwrap();
        let out_after = state
            .decrypt(
                "bob@example.com",
                &ct_after,
                &[alice_after.public_armored.clone()],
            )
            .unwrap();
        assert_eq!(
            out_after.signer_fingerprint.as_deref(),
            Some(alice.fingerprint.as_str()),
            "signer fingerprint must resolve to the primary, unchanged across rotation"
        );
    }

    #[test]
    fn rotation_persists_and_survives_state_restart() {
        // After rotation, a fresh OpenpgpState pointed at the same
        // base dir must load the rotated cert — otherwise rotation
        // would appear to take effect in-session only and peers would
        // silently revert to the old [E] after an app restart.
        let dir = fresh_tmp_dir();
        let state = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let _ = state.ensure_key_sync("alice@example.com", "Alice").unwrap();

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rotated = runtime
            .block_on(state.rotate_encryption_subkey("alice@example.com".into()))
            .unwrap();
        drop(state);

        let reloaded = Arc::new(OpenpgpState::for_testing(dir));
        let after_restart = reloaded
            .ensure_key_sync("alice@example.com", "Alice")
            .unwrap();
        assert_eq!(after_restart.fingerprint, rotated.fingerprint);

        let on_disk_cert = Cert::from_bytes(after_restart.secret_armored.as_bytes()).unwrap();
        assert_eq!(
            alive_encryption_subkey_count(&on_disk_cert),
            1,
            "post-restart cert must expose exactly one alive [E] (the rotated one)"
        );
        assert_eq!(
            all_encryption_subkey_fingerprints(&on_disk_cert).len(),
            2,
            "retired [E] must survive the disk round-trip for MAM replay"
        );
    }

    #[test]
    fn rotation_without_cached_key_fails_cleanly() {
        // Calling rotate before ensure_key is a programming error the
        // plugin guards against, but the Rust side should reject with
        // a clear message rather than panic.
        let state = new_state();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = runtime
            .block_on(state.rotate_encryption_subkey("ghost@example.com".into()))
            .expect_err("rotation without ensure_key must error");
        assert!(
            err.contains("no key"),
            "expected 'no key' error, got: {err}"
        );
    }

    // -----------------------------------------------------------------------
    // Cross-library interop: golden vector generation & consumption
    // -----------------------------------------------------------------------

    /// Fixtures directory shared with the TypeScript test suite.
    fn fixtures_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("..")
            .join("packages")
            .join("openpgp-plugin")
            .join("src")
            .join("fixtures")
    }

    /// Generate golden test vectors that the TypeScript (openpgp.js) tests
    /// consume. Run with:
    ///   cargo test generate_sequoia_golden_vectors -- --ignored --nocapture
    #[test]
    #[ignore]
    fn generate_sequoia_golden_vectors() {
        let dir = fixtures_dir();
        std::fs::create_dir_all(&dir).unwrap();

        let state = new_state();
        let alice = state
            .ensure_key_sync("alice@example.com", "xmpp:alice@example.com")
            .unwrap();
        let bob = state
            .ensure_key_sync("bob@example.com", "xmpp:bob@example.com")
            .unwrap();

        // 1. Public keys
        std::fs::write(dir.join("sequoia_alice_public.asc"), &alice.public_armored).unwrap();
        std::fs::write(dir.join("sequoia_bob_public.asc"), &bob.public_armored).unwrap();

        // 2. Alice → Bob ciphertext (signed by Alice, encrypted to Bob + Alice-self)
        let plaintext = "Hello from Sequoia — cross-library interop test";
        let ciphertext = state
            .encrypt(
                "alice@example.com",
                &[bob.public_armored.clone()],
                plaintext,
            )
            .unwrap();
        std::fs::write(dir.join("sequoia_alice_to_bob.asc"), &ciphertext).unwrap();

        // 3. Backup encrypted with a known passphrase
        let backup_passphrase = "TWNK-KD5Y-MT3T-E1GS-DRDB-KVTW";
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let backup = runtime
            .block_on(state.encrypt_backup("alice@example.com".into(), backup_passphrase.into()))
            .unwrap();
        std::fs::write(dir.join("sequoia_alice_backup.asc"), &backup).unwrap();

        // 4. Metadata JSON (fingerprints, plaintext, passphrase)
        let meta = format!(
            r#"{{
  "aliceFingerprint": "{}",
  "bobFingerprint": "{}",
  "plaintext": "{}",
  "backupPassphrase": "{}"
}}"#,
            alice.fingerprint, bob.fingerprint, plaintext, backup_passphrase
        );
        std::fs::write(dir.join("sequoia_meta.json"), meta).unwrap();

        eprintln!("Golden vectors written to {}", dir.display());
    }

    /// Consume vectors generated by the TypeScript (openpgp.js) side.
    /// Requires `packages/openpgp-plugin/src/fixtures/web_*.asc` to exist — run
    /// the TS generator first:
    ///   cd packages/openpgp-plugin && npx vitest run src/generateWebVectors.manual.test.ts
    #[test]
    #[ignore]
    fn consume_web_golden_vectors() {
        let dir = fixtures_dir();
        let meta_path = dir.join("web_meta.json");
        if !meta_path.exists() {
            panic!(
                "Web golden vectors not found at {}. \
                 Run `cd packages/openpgp-plugin && npx vitest run src/generateWebVectors.manual.test.ts` first.",
                meta_path.display()
            );
        }

        let meta_json: String = std::fs::read_to_string(&meta_path).unwrap();
        let meta: serde_json::Value = serde_json::from_str(&meta_json).unwrap();
        let alice_fp = meta["aliceFingerprint"].as_str().unwrap();
        let bob_fp = meta["bobFingerprint"].as_str().unwrap();
        let expected_plaintext = meta["plaintext"].as_str().unwrap();
        let backup_passphrase = meta["backupPassphrase"].as_str().unwrap();

        // 1. Validate web-generated public keys
        let alice_pub = std::fs::read_to_string(dir.join("web_alice_public.asc")).unwrap();
        let bob_pub = std::fs::read_to_string(dir.join("web_bob_public.asc")).unwrap();
        let alice_cert = Cert::from_bytes(alice_pub.as_bytes())
            .expect("Sequoia must parse web-generated Alice public key");
        let bob_cert = Cert::from_bytes(bob_pub.as_bytes())
            .expect("Sequoia must parse web-generated Bob public key");
        assert_eq!(
            alice_cert.fingerprint().to_hex().to_uppercase(),
            alice_fp.to_uppercase(),
            "Alice fingerprint must match between openpgp.js and Sequoia"
        );
        assert_eq!(
            bob_cert.fingerprint().to_hex().to_uppercase(),
            bob_fp.to_uppercase(),
            "Bob fingerprint must match"
        );

        // 2. Decrypt web-generated ciphertext with Sequoia
        let state = new_state();
        let _bob_bundle = state
            .ensure_key_sync("bob@example.com", "xmpp:bob@example.com")
            .unwrap();
        // We need Bob's key to decrypt, but the fixture was encrypted to
        // the web-generated Bob key, not ours. Instead, import the web Bob
        // TSK via backup if available, or just decrypt with the web key
        // material. For simplicity, we'll parse the ciphertext and verify
        // structural assertions.
        //
        // Actually, we CAN decrypt: import web Alice's backup to get her
        // secret key, then decrypt Alice→Bob ciphertext using Bob's backup.
        // But that requires web to export TSK, which is the backup fixture.
        // Let's test the backup path first, then use it for decrypt.

        // 3. Import web-generated backup into Sequoia
        let web_backup = std::fs::read_to_string(dir.join("web_alice_backup.asc")).unwrap();
        let fresh_state = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let imported = runtime
            .block_on(fresh_state.import_backup(
                "alice@example.com".into(),
                web_backup,
                backup_passphrase.into(),
                false,
            ))
            .expect("Sequoia must decrypt a backup created by openpgp.js");
        assert_eq!(
            imported.fingerprint.to_uppercase(),
            alice_fp.to_uppercase(),
            "imported backup fingerprint must match web Alice"
        );

        // 4. Use the imported web-Alice key to decrypt Alice→Bob ciphertext.
        //    We need web-Bob's secret key too. Import Bob's backup.
        let bob_backup = std::fs::read_to_string(dir.join("web_bob_backup.asc")).unwrap();
        let bob_state = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));
        let _bob_imported = runtime
            .block_on(bob_state.import_backup(
                "bob@example.com".into(),
                bob_backup,
                backup_passphrase.into(),
                false,
            ))
            .expect("Sequoia must decrypt Bob's web backup");

        let ciphertext = std::fs::read_to_string(dir.join("web_alice_to_bob.asc")).unwrap();
        let output = bob_state
            .decrypt("bob@example.com", &ciphertext, &[alice_pub.clone()])
            .expect("Sequoia must decrypt a message encrypted by openpgp.js");
        assert_eq!(output.plaintext, expected_plaintext);
        assert!(
            output.signature_verified,
            "Sequoia must verify the openpgp.js signature"
        );
        assert_eq!(
            output.signer_fingerprint.as_deref().unwrap().to_uppercase(),
            alice_fp.to_uppercase(),
            "signer fingerprint must be web-Alice's primary FP"
        );

        eprintln!("All web → Sequoia interop assertions passed!");
    }

    /// A wrong passphrase during import is a normal error, not a panic,
    /// so the UI can prompt the user again. The storage layer must also
    /// stay clean: a failed import leaves no partial TSK on disk that
    /// a later ensure_key would load instead of generating fresh.
    #[tokio::test]
    async fn import_with_wrong_passphrase_is_a_clean_error() {
        let device_a = new_state();
        let _ = device_a
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        let backup = device_a
            .encrypt_backup("alice@example.com".into(), "right".into())
            .await
            .unwrap();

        let device_b = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));
        let err = device_b
            .import_backup("alice@example.com".into(), backup, "wrong".into(), false)
            .await;
        assert!(err.is_err(), "wrong passphrase must not yield a bundle");

        // The failed import should not have populated the cache: a
        // subsequent ensure_key generates a FRESH key (different
        // fingerprint), rather than silently reusing a half-written one.
        let generated = device_b
            .ensure_key("alice@example.com".into(), "Alice".into())
            .await
            .unwrap();
        assert_ne!(
            generated.fingerprint,
            String::new(),
            "fresh generation must still succeed after a failed import"
        );
        let expected_fp_len = if super::USE_V6_KEYS { 64 } else { 40 };
        assert_eq!(generated.fingerprint.len(), expected_fp_len);
    }

    // ---- imported-key xmpp: User ID -------------------------------------

    fn has_uid(cert: &Cert, want: &str) -> bool {
        cert.userids().any(|u| {
            std::str::from_utf8(u.userid().value())
                .map(|s| s == want)
                .unwrap_or(false)
        })
    }

    #[test]
    fn ensure_account_user_id_adds_xmpp_uid_preserving_fingerprint() {
        let (cert, _) = CertBuilder::general_purpose(Some("Imported User <imported@example.org>"))
            .generate()
            .unwrap();
        let fp = cert.fingerprint().to_hex();
        assert!(
            !has_uid(&cert, "xmpp:imported@example.com"),
            "fixture must start without the xmpp: UID"
        );

        let augmented = ensure_account_user_id(cert, "imported@example.com").unwrap();

        assert_eq!(
            augmented.fingerprint().to_hex(),
            fp,
            "primary-key fingerprint must be preserved"
        );
        // The self-signed UID must be valid under the standard policy.
        let policy = StandardPolicy::new();
        let valid = augmented.with_policy(&policy, None).unwrap();
        assert!(
            valid
                .userids()
                .any(|u| std::str::from_utf8(u.userid().value()).unwrap()
                    == "xmpp:imported@example.com"),
            "added xmpp: UID must be present and valid"
        );
        // Canonicalized to xmpp:-only: the foreign name/email UID is stripped.
        assert!(
            !has_uid(&augmented, "Imported User <imported@example.org>"),
            "foreign name/email UID must be stripped"
        );
        assert_eq!(
            augmented.userids().count(),
            1,
            "only the xmpp: UID must remain"
        );
    }

    #[test]
    fn ensure_account_user_id_is_noop_when_already_present() {
        let (cert, _) = CertBuilder::general_purpose(Some("xmpp:already@example.com"))
            .generate()
            .unwrap();
        let before = cert.userids().count();
        let after = ensure_account_user_id(cert, "already@example.com").unwrap();
        assert_eq!(
            after.userids().count(),
            before,
            "must not append a duplicate xmpp: UID"
        );
    }

    // ---------- no key expiration (XEP-0373 §5 cross-client restore) ----------
    //
    // Gajim's `OpenPGP.import_key` refuses any restored secret key whose
    // primary carries an expiration (`SecretKeyExpirationImportError`,
    // "Imported key has expiration date"). Sequoia's `general_purpose()`
    // builder silently applies a three-year validity period, so every
    // desktop key we ever generated was permanently unimportable there.
    // These tests pin the two halves of the fix: fresh keys are born
    // without an expiry, and legacy keys are healed on load.

    /// A cert shaped like the ones Fluux ≤0.17.x generated: `general_purpose`
    /// with its default three-year validity on the primary *and* subkeys.
    fn legacy_expiring_cert(user_id: &str) -> Cert {
        let (cert, _rev) = CertBuilder::general_purpose(Some(user_id))
            .set_profile(openpgp::Profile::RFC4880)
            .unwrap()
            .generate()
            .unwrap();
        cert
    }

    fn primary_expiration(cert: &Cert) -> Option<SystemTime> {
        let policy = StandardPolicy::new();
        cert.primary_key()
            .with_policy(&policy, None)
            .unwrap()
            .key_expiration_time()
    }

    #[test]
    fn generated_cert_has_no_primary_expiration() {
        let cert = generate_cert("xmpp:alice@example.com").unwrap();
        assert_eq!(
            primary_expiration(&cert),
            None,
            "a freshly generated key must not expire — Gajim refuses to import one that does"
        );
    }

    #[test]
    fn validate_cert_reports_has_encryption_subkey_true_for_a_normal_cert() {
        // A general-purpose cert has exactly one alive encryption subkey, so
        // validate_cert must report it usable (has_encryption_subkey == true)
        // and no longer error out.
        let (cert, _) = CertBuilder::general_purpose(Some("xmpp:alice@example.com"))
            .generate()
            .unwrap();
        let armored = armored_string(&cert, KeyExport::Public).unwrap();

        let validation = validate_cert(&armored).unwrap();

        assert!(
            validation.has_encryption_subkey,
            "a general-purpose cert must report a usable encryption subkey"
        );
        assert!(
            validation.encryption_subkey_count >= 1,
            "encryption_subkey_count must be at least one"
        );
        assert_eq!(
            validation.fingerprint,
            cert.fingerprint().to_hex(),
            "fingerprint must be the primary key fingerprint"
        );
    }

    #[test]
    fn generated_cert_has_no_subkey_expiration() {
        let policy = StandardPolicy::new();
        let cert = generate_cert("xmpp:alice@example.com").unwrap();
        for subkey in cert.keys().with_policy(&policy, None).subkeys() {
            assert_eq!(
                subkey.key_expiration_time(),
                None,
                "subkey {} must not expire",
                subkey.key().fingerprint().to_hex()
            );
        }
    }

    #[test]
    fn heal_strips_primary_expiration() {
        let cert = legacy_expiring_cert("xmpp:legacy@example.com");
        assert!(
            primary_expiration(&cert).is_some(),
            "fixture must actually carry the legacy expiry, else this test proves nothing"
        );

        let healed = strip_key_expiration(cert)
            .unwrap()
            .expect("heal must apply");

        assert_eq!(
            primary_expiration(&healed),
            None,
            "heal must clear the primary expiration Gajim rejects"
        );
    }

    #[test]
    fn heal_preserves_fingerprint() {
        // The heal only re-signs; the primary key packet is untouched, so
        // published fingerprints and pinned peer trust survive it.
        let cert = legacy_expiring_cert("xmpp:legacy@example.com");
        let before = cert.fingerprint().to_hex();
        let healed = strip_key_expiration(cert)
            .unwrap()
            .expect("heal must apply");
        assert_eq!(healed.fingerprint().to_hex(), before);
    }

    #[test]
    fn heal_clears_expiration_on_live_subkeys() {
        // Clearing only the primary would leave encryption breaking three
        // years in — the subkey bindings carry their own validity period.
        let policy = StandardPolicy::new();
        let cert = legacy_expiring_cert("xmpp:legacy@example.com");
        let healed = strip_key_expiration(cert)
            .unwrap()
            .expect("heal must apply");

        let mut checked = 0;
        for subkey in healed.keys().with_policy(&policy, None).subkeys() {
            assert_eq!(
                subkey.key_expiration_time(),
                None,
                "live subkey {} must not expire after heal",
                subkey.key().fingerprint().to_hex()
            );
            checked += 1;
        }
        assert_eq!(checked, 2, "expected the [S] and [E] subkeys to be present");
    }

    #[test]
    fn heal_leaves_rotated_out_subkeys_expired() {
        // `rotate_encryption_subkey` retires superseded [E] subkeys by
        // expiring them on purpose. A blanket "clear every expiration"
        // heal would resurrect them and undo the rotation.
        let policy = StandardPolicy::new();
        let cert = legacy_expiring_cert("xmpp:rotate@example.com");
        let rotated = rotate_encryption_subkey(cert).unwrap();

        std::thread::sleep(std::time::Duration::from_secs(2));
        let retired: Vec<String> = rotated
            .keys()
            .with_policy(&policy, None)
            .subkeys()
            .filter(|ka| ka.alive().is_err())
            .map(|ka| ka.key().fingerprint().to_hex())
            .collect();
        assert!(
            !retired.is_empty(),
            "fixture must contain a retired subkey, else this test proves nothing"
        );

        let healed = strip_key_expiration(rotated)
            .unwrap()
            .expect("heal must apply");

        for fp in &retired {
            let still_dead = healed
                .keys()
                .with_policy(&policy, None)
                .subkeys()
                .find(|ka| ka.key().fingerprint().to_hex() == *fp)
                .map(|ka| ka.alive().is_err())
                .unwrap_or(true);
            assert!(
                still_dead,
                "retired subkey {fp} must stay expired — heal must not undo a rotation"
            );
        }
    }

    #[test]
    fn heal_is_noop_for_a_cert_that_never_expires() {
        // Signals "nothing to do" so the load path can skip a re-save on
        // every single unlock.
        let cert = generate_cert("xmpp:fresh@example.com").unwrap();
        let outcome = strip_key_expiration(cert).unwrap();
        assert!(
            outcome.is_none(),
            "a key with no expiration must report no heal needed"
        );
    }

    #[test]
    fn healed_cert_still_signcrypts() {
        // Re-signing must not damage the key: prove the healed cert can
        // still complete a real encrypt → decrypt round trip.
        let state = new_state();
        let bob = state.ensure_key_sync("bob@example.com", "Bob").unwrap();

        let alice_cert = legacy_expiring_cert("xmpp:alice@example.com");
        let healed = strip_key_expiration(alice_cert)
            .unwrap()
            .expect("heal must apply");
        let alice_secret = armored_string(&healed, KeyExport::Secret).unwrap();
        let alice_public = armored_string(&published_cert(&healed), KeyExport::Public).unwrap();

        let ciphertext = encrypt_and_sign(
            &[bob.public_armored.clone()],
            &alice_secret,
            "healed and working",
        )
        .unwrap();
        let out = state
            .decrypt("bob@example.com", &ciphertext, &[alice_public.clone()])
            .unwrap();
        assert_eq!(out.plaintext, "healed and working");
        assert!(out.signature_verified, "healed key must still sign");
    }

    #[test]
    fn loading_a_legacy_key_heals_and_persists_it() {
        // The whole point: users already hold expiring keys. Unlocking one
        // must heal it *and* write it back, so the next backup published to
        // the XEP-0373 §5 node is importable by Gajim.
        let dir = fresh_tmp_dir();
        let storage = KeyStorage::for_testing(dir.clone());
        let legacy = legacy_expiring_cert("xmpp:legacy@example.com");
        let legacy_fp = legacy.fingerprint().to_hex();
        storage.save("legacy@example.com", &legacy).unwrap();

        let state = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let bundle = state
            .ensure_key_sync("legacy@example.com", "xmpp:legacy@example.com")
            .unwrap();

        assert_eq!(
            bundle.fingerprint, legacy_fp,
            "heal must not change identity"
        );

        let reloaded = Cert::from_bytes(bundle.secret_armored.as_bytes()).unwrap();
        assert_eq!(
            primary_expiration(&reloaded),
            None,
            "the unlocked bundle must already be healed"
        );

        // And it must be durable — a fresh state reading the same storage
        // sees the healed key, not the legacy one.
        let persisted = KeyStorage::for_testing(dir)
            .load("legacy@example.com")
            .unwrap()
            .expect("key must still be on disk");
        assert_eq!(
            primary_expiration(&persisted.cert),
            None,
            "the heal must have been written back to disk"
        );
    }

    #[test]
    fn validate_cert_reports_no_encryption_subkey_without_erroring() {
        // A sign-only cert (primary + signing subkey, NO encryption subkey)
        // must parse successfully and report has_encryption_subkey == false —
        // NOT an Err. This is the "definitively invalid" recipient signal the
        // TS peer-cache classifier relies on to distinguish an unusable cert
        // from a transient fetch failure.
        let (cert, _) = CertBuilder::new()
            .add_userid("xmpp:signonly@example.com")
            .add_signing_subkey()
            .generate()
            .unwrap();
        let armored = armored_string(&cert, KeyExport::Public).unwrap();

        let validation = validate_cert(&armored).unwrap();

        assert!(
            !validation.has_encryption_subkey,
            "a sign-only cert must report no usable encryption subkey"
        );
        assert_eq!(
            validation.encryption_subkey_count, 0,
            "a sign-only cert must have zero encryption subkeys"
        );
    }

    fn generate_v4_cert(user_id: &str) -> Cert {
        let (cert, _) = CertBuilder::general_purpose(Some(user_id))
            .set_profile(openpgp::Profile::RFC4880)
            .unwrap()
            .set_cipher_suite(CipherSuite::Cv25519)
            .set_validity_period(None)
            .generate()
            .unwrap();
        cert
    }

    #[tokio::test]
    async fn decrypt_only_secondary_vault_persists_decrypts_and_backs_up() {
        let dir = fresh_tmp_dir();
        let state = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let primary = state
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert!(primary.is_post_quantum);
        assert_eq!(primary.version, 6);

        let bob = state
            .ensure_key("bob@example.com".into(), "xmpp:bob@example.com".into())
            .await
            .unwrap();

        let legacy1 = generate_v4_cert("xmpp:alice@example.com");
        let legacy2 = generate_v4_cert("xmpp:alice@example.com");
        let legacy1_pub = armored_string(&published_cert(&legacy1), KeyExport::Public).unwrap();
        let legacy2_pub = armored_string(&published_cert(&legacy2), KeyExport::Public).unwrap();
        let legacy1_sec = armored_string(&legacy1, KeyExport::Secret).unwrap();
        let legacy2_sec = armored_string(&legacy2, KeyExport::Secret).unwrap();

        // Bob sends historical messages encrypted to legacy1 and legacy2, and a fresh PQC message to primary.
        let ct_legacy1 = state
            .encrypt("bob@example.com", &[legacy1_pub], "msg for v4 key 1")
            .unwrap();
        let ct_legacy2 = state
            .encrypt("bob@example.com", &[legacy2_pub], "msg for v4 key 2")
            .unwrap();
        let ct_primary = state
            .encrypt("bob@example.com", &[primary.public_armored.clone()], "msg for v6 pqc")
            .unwrap();

        // Before importing, legacy messages cannot be decrypted.
        assert!(state
            .decrypt("alice@example.com", &ct_legacy1, &[bob.public_armored.clone()])
            .is_err());

        // Import legacy1 and legacy2 into decrypt-only vault.
        let added1 = state
            .import_decrypt_only_keys("alice@example.com".into(), legacy1_sec, String::new())
            .await
            .unwrap();
        assert_eq!(added1.len(), 1);
        assert_eq!(added1[0].fingerprint, legacy1.fingerprint().to_hex());
        assert_eq!(added1[0].version, 4);
        assert!(!added1[0].is_post_quantum);

        let added2 = state
            .import_decrypt_only_keys("alice@example.com".into(), legacy2_sec, String::new())
            .await
            .unwrap();
        assert_eq!(added2.len(), 1);
        assert_eq!(state.list_decrypt_only_keys("alice@example.com").unwrap().len(), 2);

        // Primary key must be untouched, and all 3 messages must decrypt cleanly.
        let d_primary = state
            .decrypt("alice@example.com", &ct_primary, &[bob.public_armored.clone()])
            .unwrap();
        assert_eq!(d_primary.plaintext, "msg for v6 pqc");
        assert!(d_primary.decrypted_with_pqc);
        assert_eq!(d_primary.decrypted_by_fingerprint.as_deref(), Some(primary.fingerprint.as_str()));

        let d1 = state
            .decrypt("alice@example.com", &ct_legacy1, &[bob.public_armored.clone()])
            .unwrap();
        assert_eq!(d1.plaintext, "msg for v4 key 1");
        assert!(!d1.decrypted_with_pqc);
        assert_eq!(d1.decrypted_by_fingerprint.as_deref(), Some(legacy1.fingerprint().to_hex().as_str()));

        let d2 = state
            .decrypt("alice@example.com", &ct_legacy2, &[bob.public_armored.clone()])
            .unwrap();
        assert_eq!(d2.plaintext, "msg for v4 key 2");

        // Multi-key backup bundles [primary, legacy1, legacy2] and restores cleanly on a fresh device.
        let backup = state
            .encrypt_backup("alice@example.com".into(), "sync-pass-123".into())
            .await
            .unwrap();
        let fresh_device = Arc::new(OpenpgpState::for_testing(fresh_tmp_dir()));
        let restored = fresh_device
            .import_backup("alice@example.com".into(), backup, "sync-pass-123".into(), false)
            .await
            .unwrap();
        assert_eq!(restored.fingerprint, primary.fingerprint);
        assert_eq!(fresh_device.list_decrypt_only_keys("alice@example.com").unwrap().len(), 2);
        assert_eq!(
            fresh_device
                .decrypt("alice@example.com", &ct_legacy2, &[bob.public_armored.clone()])
                .unwrap()
                .plaintext,
            "msg for v4 key 2"
        );

        // Removing legacy1 persists across state reload, while legacy2 remains readable.
        state
            .remove_decrypt_only_key("alice@example.com".into(), legacy1.fingerprint().to_hex())
            .await
            .unwrap();
        drop(state);

        let reloaded = Arc::new(OpenpgpState::for_testing(dir));
        let _ = reloaded
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        let remaining = reloaded.list_decrypt_only_keys("alice@example.com").unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].fingerprint, legacy2.fingerprint().to_hex());
        assert!(reloaded
            .decrypt("alice@example.com", &ct_legacy1, &[bob.public_armored.clone()])
            .is_err());
        assert_eq!(
            reloaded
                .decrypt("alice@example.com", &ct_legacy2, &[bob.public_armored.clone()])
                .unwrap()
                .plaintext,
            "msg for v4 key 2"
        );
    }

    #[tokio::test]
    async fn upgrade_v4_primary_to_pqc_demotes_v4_to_decrypt_only_vault() {
        let dir = fresh_tmp_dir();
        let storage = KeyStorage::for_testing(dir.clone());
        let v4_cert = generate_v4_cert("xmpp:alice@example.com");
        let v4_fp = v4_cert.fingerprint().to_hex();
        let v4_pub = armored_string(&published_cert(&v4_cert), KeyExport::Public).unwrap();
        storage.save("alice@example.com", &v4_cert).unwrap();

        let state = Arc::new(OpenpgpState::for_testing(dir.clone()));
        let loaded = state
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_eq!(loaded.fingerprint, v4_fp);
        assert_eq!(loaded.version, 4);
        assert!(!loaded.is_post_quantum);

        let bob = state
            .ensure_key("bob@example.com".into(), "xmpp:bob@example.com".into())
            .await
            .unwrap();
        let old_ct = state
            .encrypt("bob@example.com", &[v4_pub], "before upgrade")
            .unwrap();

        // Upgrade Alice's primary key to RFC 9980 PQC.
        let upgraded = state
            .upgrade_to_pqc("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_ne!(upgraded.fingerprint, v4_fp);
        assert_eq!(upgraded.version, 6);
        assert!(upgraded.is_post_quantum);
        assert_eq!(upgraded.primary_algorithm, "ML-DSA-65+Ed25519");

        // Idempotent second call keeps the exact same PQC primary key.
        let upgraded_again = state
            .upgrade_to_pqc("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_eq!(upgraded_again.fingerprint, upgraded.fingerprint);

        // Old v4 key is now in the decrypt-only vault and old history still decrypts.
        let vault = state.list_decrypt_only_keys("alice@example.com").unwrap();
        assert_eq!(vault.len(), 1);
        assert_eq!(vault[0].fingerprint, v4_fp);

        let old_plain = state
            .decrypt("alice@example.com", &old_ct, &[bob.public_armored.clone()])
            .unwrap();
        assert_eq!(old_plain.plaintext, "before upgrade");
        assert!(!old_plain.decrypted_with_pqc);

        // New messages encrypted to Alice's upgraded PQC public key decrypt with PQC.
        let new_ct = state
            .encrypt("bob@example.com", &[upgraded.public_armored.clone()], "after upgrade")
            .unwrap();
        let new_plain = state
            .decrypt("alice@example.com", &new_ct, &[bob.public_armored.clone()])
            .unwrap();
        assert_eq!(new_plain.plaintext, "after upgrade");
        assert!(new_plain.decrypted_with_pqc);

        // Survives full restart from disk.
        drop(state);
        let reloaded = Arc::new(OpenpgpState::for_testing(dir));
        let reloaded_primary = reloaded
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_eq!(reloaded_primary.fingerprint, upgraded.fingerprint);
        assert!(reloaded_primary.is_post_quantum);
        assert_eq!(reloaded.list_decrypt_only_keys("alice@example.com").unwrap().len(), 1);
        assert_eq!(
            reloaded
                .decrypt("alice@example.com", &old_ct, &[bob.public_armored.clone()])
                .unwrap()
                .plaintext,
            "before upgrade"
        );

        // Promoting the archived v4 key back to primary moves the PQC key into the vault
        // and keeps both new and old messages readable.
        let switched_back = reloaded
            .promote_decrypt_only_key("alice@example.com".into(), v4_fp.clone())
            .await
            .unwrap();
        assert_eq!(switched_back.fingerprint, v4_fp);
        let vault_after = reloaded.list_decrypt_only_keys("alice@example.com").unwrap();
        assert_eq!(vault_after.len(), 1);
        assert_eq!(vault_after[0].fingerprint, upgraded.fingerprint);
        assert_eq!(
            reloaded
                .decrypt("alice@example.com", &new_ct, &[bob.public_armored])
                .unwrap()
                .plaintext,
            "after upgrade"
        );
    }

    #[tokio::test]
    async fn rotate_primary_key_archives_old_and_targeted_delete_only_removes_specified_primary() {
        let dir = fresh_tmp_dir();
        let state = Arc::new(OpenpgpState::for_testing(dir.clone()));

        let bob = state
            .ensure_key("bob@example.com".into(), "xmpp:bob@example.com".into())
            .await
            .unwrap();
        let alice_k1 = state
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        let ct1 = state
            .encrypt("bob@example.com", &[alice_k1.public_armored.clone()], "msg-for-k1")
            .unwrap();

        // Rotate primary key: k1 moves to decrypt-only vault, fresh k2 becomes primary.
        let alice_k2 = state
            .rotate_primary_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_ne!(alice_k2.fingerprint, alice_k1.fingerprint);
        assert!(alice_k2.is_post_quantum);
        let vault_after_r1 = state.list_decrypt_only_keys("alice@example.com").unwrap();
        assert_eq!(vault_after_r1.len(), 1);
        assert_eq!(vault_after_r1[0].fingerprint, alice_k1.fingerprint);

        let ct2 = state
            .encrypt("bob@example.com", &[alice_k2.public_armored.clone()], "msg-for-k2")
            .unwrap();
        assert_eq!(
            state
                .decrypt("alice@example.com", &ct1, &[bob.public_armored.clone()])
                .unwrap()
                .plaintext,
            "msg-for-k1"
        );
        assert_eq!(
            state
                .decrypt("alice@example.com", &ct2, &[bob.public_armored.clone()])
                .unwrap()
                .plaintext,
            "msg-for-k2"
        );

        // Rotate again: now primary = k3, archive = [k1, k2].
        let alice_k3 = state
            .rotate_primary_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_ne!(alice_k3.fingerprint, alice_k2.fingerprint);
        let ct3 = state
            .encrypt("bob@example.com", &[alice_k3.public_armored.clone()], "msg-for-k3")
            .unwrap();
        assert_eq!(state.list_decrypt_only_keys("alice@example.com").unwrap().len(), 2);

        // Delete ONLY current primary (k3), promoting k1: k2 must remain untouched in archive!
        let promoted = state
            .delete_primary_key_promoting_secondary(
                "alice@example.com".into(),
                alice_k1.fingerprint.clone(),
            )
            .await
            .unwrap();
        assert_eq!(promoted.fingerprint, alice_k1.fingerprint);

        let vault_after_del = state.list_decrypt_only_keys("alice@example.com").unwrap();
        assert_eq!(vault_after_del.len(), 1);
        assert_eq!(vault_after_del[0].fingerprint, alice_k2.fingerprint);

        // k1 and k2 messages remain readable; deleted k3 message is no longer decryptable.
        assert_eq!(
            state
                .decrypt("alice@example.com", &ct1, &[bob.public_armored.clone()])
                .unwrap()
                .plaintext,
            "msg-for-k1"
        );
        assert_eq!(
            state
                .decrypt("alice@example.com", &ct2, &[bob.public_armored.clone()])
                .unwrap()
                .plaintext,
            "msg-for-k2"
        );
        assert!(
            state
                .decrypt("alice@example.com", &ct3, &[bob.public_armored.clone()])
                .is_err(),
            "deleted primary key k3 must no longer decrypt messages"
        );

        // Survives full restart from disk with k1 primary and k2 archived.
        drop(state);
        let reloaded = Arc::new(OpenpgpState::for_testing(dir));
        let reloaded_primary = reloaded
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_eq!(reloaded_primary.fingerprint, alice_k1.fingerprint);
        let reloaded_vault = reloaded.list_decrypt_only_keys("alice@example.com").unwrap();
        assert_eq!(reloaded_vault.len(), 1);
        assert_eq!(reloaded_vault[0].fingerprint, alice_k2.fingerprint);
        assert_eq!(
            reloaded
                .decrypt("alice@example.com", &ct2, &[bob.public_armored])
                .unwrap()
                .plaintext,
            "msg-for-k2"
        );
    }

    #[tokio::test]
    async fn restore_archives_distinct_local_primary_and_single_key_export_isolates_key() {
        let dir_a = fresh_tmp_dir();
        let state_a = Arc::new(OpenpgpState::for_testing(dir_a));
        let server_key = state_a
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        let server_backup = state_a
            .encrypt_backup("alice@example.com".into(), "SERVER-PASS-1234".into())
            .await
            .unwrap();

        let dir_b = fresh_tmp_dir();
        let state_b = Arc::new(OpenpgpState::for_testing(dir_b.clone()));
        let bob = state_b
            .ensure_key("bob@example.com".into(), "xmpp:bob@example.com".into())
            .await
            .unwrap();
        let local_key = state_b
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_ne!(local_key.fingerprint, server_key.fingerprint);
        let local_ct = state_b
            .encrypt("bob@example.com", &[local_key.public_armored.clone()], "local-before-restore")
            .unwrap();

        // Restoring a different key from server backup must auto-archive local_key into decrypt-only!
        let restored = state_b
            .import_backup_selected(
                "alice@example.com".into(),
                server_backup,
                "SERVER-PASS-1234".into(),
                server_key.fingerprint.clone(),
                false,
            )
            .await
            .unwrap();
        assert_eq!(restored.fingerprint, server_key.fingerprint);
        let vault = state_b.list_decrypt_only_keys("alice@example.com").unwrap();
        assert_eq!(vault.len(), 1);
        assert_eq!(vault[0].fingerprint, local_key.fingerprint);

        // Messages encrypted to the previous local key still decrypt seamlessly after restart!
        drop(state_b);
        let reloaded = Arc::new(OpenpgpState::for_testing(dir_b));
        let reloaded_primary = reloaded
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_eq!(reloaded_primary.fingerprint, server_key.fingerprint);
        assert_eq!(
            reloaded
                .decrypt("alice@example.com", &local_ct, &[bob.public_armored])
                .unwrap()
                .plaintext,
            "local-before-restore"
        );

        // Single-key export of the archived local key exports ONLY that single key (not the primary)!
        let exported_single = reloaded
            .encrypt_single_key_backup(
                "alice@example.com".into(),
                local_key.fingerprint.clone(),
                "SINGLE-EXPORT-PASS".into(),
            )
            .await
            .unwrap();
        let parsed = reloaded
            .import_backup_all(exported_single, "SINGLE-EXPORT-PASS".into())
            .await
            .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].fingerprint, local_key.fingerprint);
    }

    #[tokio::test]
    async fn multi_key_pqc_and_legacy_backup_restores_both_keys_on_clean_storage_with_and_without_migration() {
        // Source device: classical key upgraded to PQC so backup bundles [PQC primary, legacy secondary].
        let dir_src = fresh_tmp_dir();
        let state_src = Arc::new(OpenpgpState::for_testing(dir_src));
        let legacy_cert = generate_v4_cert("xmpp:alice@example.com");
        let legacy_fp = legacy_cert.fingerprint().to_hex();
        state_src
            .storage
            .save("alice@example.com", &legacy_cert)
            .unwrap();
        let loaded_legacy = state_src
            .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert_eq!(loaded_legacy.fingerprint, legacy_fp);

        let pqc_primary = state_src
            .upgrade_to_pqc("alice@example.com".into(), "xmpp:alice@example.com".into())
            .await
            .unwrap();
        assert!(pqc_primary.is_post_quantum);
        assert_ne!(pqc_primary.fingerprint, legacy_fp);

        let bob = state_src
            .ensure_key("bob@example.com".into(), "xmpp:bob@example.com".into())
            .await
            .unwrap();
        let ct_pqc = state_src
            .encrypt("bob@example.com", &[pqc_primary.public_armored.clone()], "pqc-history")
            .unwrap();
        let ct_legacy = state_src
            .encrypt("bob@example.com", &[loaded_legacy.public_armored.clone()], "legacy-history")
            .unwrap();

        let backup = state_src
            .encrypt_backup("alice@example.com".into(), "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF".into())
            .await
            .unwrap();

        for without_migration in [false, true] {
            let dir_dst = fresh_tmp_dir();
            let state_dst = Arc::new(OpenpgpState::for_testing(dir_dst.clone()));

            let restored = state_dst
                .import_backup_selected(
                    "alice@example.com".into(),
                    backup.clone(),
                    "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF".into(),
                    pqc_primary.fingerprint.clone(),
                    without_migration,
                )
                .await
                .unwrap();
            assert_eq!(restored.fingerprint, pqc_primary.fingerprint);

            let vault = state_dst.list_decrypt_only_keys("alice@example.com").unwrap();
            assert_eq!(vault.len(), 1, "without_migration={without_migration}");
            assert_eq!(vault[0].fingerprint, legacy_fp);
            assert!(!vault[0].is_post_quantum);

            // Cold restart from disk must reload BOTH primary PQC and archived legacy secondary key.
            drop(state_dst);
            let reloaded = Arc::new(OpenpgpState::for_testing(dir_dst));
            let reloaded_primary = reloaded
                .ensure_key("alice@example.com".into(), "xmpp:alice@example.com".into())
                .await
                .unwrap();
            assert_eq!(reloaded_primary.fingerprint, pqc_primary.fingerprint);
            let reloaded_vault = reloaded.list_decrypt_only_keys("alice@example.com").unwrap();
            assert_eq!(reloaded_vault.len(), 1);
            assert_eq!(reloaded_vault[0].fingerprint, legacy_fp);

            assert_eq!(
                reloaded
                    .decrypt("alice@example.com", &ct_pqc, &[bob.public_armored.clone()])
                    .unwrap()
                    .plaintext,
                "pqc-history"
            );
            assert_eq!(
                reloaded
                    .decrypt("alice@example.com", &ct_legacy, &[bob.public_armored.clone()])
                    .unwrap()
                    .plaintext,
                "legacy-history"
            );
        }
    }

    #[test]
    fn outer_signature_is_classified_as_outer_signature_and_never_verified() {
        let (_state, alice, bob) = setup_two_accounts();
        let policy = StandardPolicy::new();
        let alice_cert = Cert::from_bytes(alice.secret_armored.as_bytes()).unwrap();
        let bob_cert = Cert::from_bytes(bob.public_armored.as_bytes()).unwrap();

        // Build a malicious Encrypt-then-Sign OpenPGP message:
        // outer layer = Signature(alice), inner layer = Encryption(bob, Literal("spoofed")).
        let mut inner_encrypted = Vec::new();
        {
            let recipients: Vec<Recipient> = bob_cert
                .keys()
                .with_policy(&policy, None)
                .supported()
                .alive()
                .revoked(false)
                .for_transport_encryption()
                .map(Recipient::from)
                .collect();
            let msg = Message::new(&mut inner_encrypted);
            let msg = Encryptor::for_recipients(msg, recipients).build().unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(b"forged-outer-signed-body").unwrap();
            literal.finalize().unwrap();
        }
        let mut outer_signed = Vec::new();
        {
            let signer_kp = alice_cert
                .keys()
                .with_policy(&policy, None)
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
            let msg = Message::new(&mut outer_signed);
            let msg = Armorer::new(msg).build().unwrap();
            let mut signer = Signer::new(msg, signer_kp).unwrap().build().unwrap();
            signer.write_all(&inner_encrypted).unwrap();
            signer.finalize().unwrap();
        }

        let out = decrypt_and_verify(
            &outer_signed,
            &[bob.secret_armored.as_str()],
            vec![published_cert(&alice_cert)],
            &policy,
        )
        .unwrap();
        assert_eq!(out.plaintext, "forged-outer-signed-body");
        assert_eq!(out.signature_status, "outer-signature");
        assert!(!out.signature_verified);
        assert!(out.signer_fingerprint.is_none());
        assert!(out.signature_present);
    }

    #[test]
    fn rejects_oversized_decrypted_plaintext() {
        assert_eq!(MAX_MESSAGE_PLAINTEXT_BYTES, 8 * 1024 * 1024);
        let (_state, alice, bob) = setup_two_accounts();
        let ct = encrypt_and_sign(
            &[bob.public_armored.clone()],
            &alice.secret_armored,
            &"A".repeat(256),
        )
        .unwrap();
        let err = decrypt_and_verify_with_limit(
            ct.as_bytes(),
            &[bob.secret_armored.as_str()],
            vec![published_cert(
                &Cert::from_bytes(alice.public_armored.as_bytes()).unwrap(),
            )],
            &StandardPolicy::new(),
            128,
        )
        .expect_err("plaintext above limit must be rejected");
        assert!(
            format!("{err:#}").contains("exceeds maximum allowed size"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn native_clock_skew_parity_matches_web_one_hour_window() {
        let (_state, alice, bob) = setup_two_accounts();
        let alice_pub = published_cert(&Cert::from_bytes(alice.public_armored.as_bytes()).unwrap());
        let policy = StandardPolicy::new();

        // +45 minutes: within 1h skew tolerance -> verified (matches Web WASM).
        let ct_within = sign_encrypt_at(
            &bob.public_armored,
            &alice.secret_armored,
            "within-hour",
            SystemTime::now() + Duration::from_secs(45 * 60),
            None,
        )
        .unwrap();
        let out_within = decrypt_and_verify(
            ct_within.as_bytes(),
            &[bob.secret_armored.as_str()],
            vec![alice_pub.clone()],
            &policy,
        )
        .unwrap();
        assert!(out_within.signature_verified);
        assert_eq!(out_within.signature_status, "verified");
        assert_eq!(out_within.signature_not_yet_valid, None);

        // +2 hours: beyond 1h skew tolerance -> bad + signature_not_yet_valid = Some(true).
        let ct_future = sign_encrypt_at(
            &bob.public_armored,
            &alice.secret_armored,
            "beyond-hour",
            SystemTime::now() + Duration::from_secs(2 * 3600),
            None,
        )
        .unwrap();
        let out_future = decrypt_and_verify(
            ct_future.as_bytes(),
            &[bob.secret_armored.as_str()],
            vec![alice_pub],
            &policy,
        )
        .unwrap();
        assert!(!out_future.signature_verified);
        assert_eq!(out_future.signature_status, "bad");
        assert_eq!(out_future.signature_not_yet_valid, Some(true));
    }

    #[test]
    fn wildcard_pkesk_decrypts_and_signing_keys_are_excluded_from_encryption() {
        let (_state, alice, bob) = setup_two_accounts();
        let policy = StandardPolicy::new();
        let bob_cert = Cert::from_bytes(bob.secret_armored.as_bytes()).unwrap();
        let alice_cert = Cert::from_bytes(alice.secret_armored.as_bytes()).unwrap();

        // Primary key (ML-DSA / Ed25519) must NEVER be considered encryption-capable.
        assert!(!key_allows_encryption(&bob_cert.primary_key()));

        // Encrypt to Bob using a wildcard/anonymous Recipient (KeyID::wildcard).
        let enc_ka = bob_cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .next()
            .unwrap();
        let anon_recipient = Recipient::new(None, None, enc_ka.key());
        let signer_kp = alice_cert
            .keys()
            .with_policy(&policy, None)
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

        let mut sink = Vec::new();
        {
            let msg = Message::new(&mut sink);
            let msg = Armorer::new(msg).build().unwrap();
            let msg = Encryptor::for_recipients(msg, vec![anon_recipient])
                .build()
                .unwrap();
            let msg = Signer::new(msg, signer_kp).unwrap().build().unwrap();
            let mut literal = LiteralWriter::new(msg).build().unwrap();
            literal.write_all(b"anonymous-recipient-msg").unwrap();
            literal.finalize().unwrap();
        }

        let out = decrypt_and_verify(
            &sink,
            &[bob.secret_armored.as_str()],
            vec![published_cert(&alice_cert)],
            &policy,
        )
        .unwrap();
        assert_eq!(out.plaintext, "anonymous-recipient-msg");
        assert!(out.signature_verified);
    }

    #[test]
    fn zeroizing_string_redacts_debug_output() {
        let secret = ZeroizingString::from("super-secret-tsk-material".to_string());
        assert_eq!(secret.as_str(), "super-secret-tsk-material");
        assert!(!format!("{secret:?}").contains("super-secret"));
        assert_eq!(format!("{secret:?}"), "\"<redacted>\"");
    }
}

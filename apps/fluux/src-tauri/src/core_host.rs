// @scope.file tauri.core_host
// @hash sha256:a7ed772665c855ea
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core.runtime sha256:3bc9d7a087455320
// @ref default yakyu_core.protocol sha256:d6e143b43f1a13a6
// @ref default tauri.notifications.mod sha256:0d8c9ddff7829133
// @ref default yakyu_core.error sha256:9e4fb8da1c8a73d8
// @ref default yakyu_core.session sha256:1373f37626796b03
// @ref default tauri.openpgp_storage sha256:65e381ded7a118cf
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// @ref default yakyu_openpgp.backup sha256:aa1948a5e2febb01
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref default yakyu_openpgp.lib sha256:1928cdde3cda95a4
// @ref default yakyu_xmpp.transport_native sha256:d36576d6a41edeee
// @ref default yakyu_store.memory sha256:23afb688f629281a
// @ref default yakyu_core.e2ee sha256:33d599a9f519f583
// @ref.ignore yakyu_cli.config : AtomicU64::load is std::sync::atomic, not yakyu_cli.config.
// @ref.ignore yakyu_xmpp.mock : test-only MockXmppServer used in #[cfg(test)] concurrency tests
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// @ref default yakyu_xmpp.trust sha256:3e6bd00ed7f66e06
// Native Tauri host managing per-account isolated `AccountSession` slots with independent cancel-safe XMPP pump tasks (16-stanza burst draining, MUC join priority window deferring Phase-B bootstrap until `110`, buffered-event/50ms keepalive timeout grace, and non-blocking background reconnect dials), zero-migration OpenPGP key vault bridge (`TauriKeyVaultBackend` over `<app_data>/openpgp/<sanitized_jid>.tsk.asc` + OS keychain), lightweight lock-free local-read fast paths, `spawn_blocking` native OS notification delivery for unfocused/minimized/headless windows, headless macOS Dock & tray unread badge synchronization, IPC commands, and resident-account-gated desktop 30-second idle WebView destruction & on-demand recreation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use futures_util::{FutureExt, StreamExt};
use sequoia_openpgp::{parse::Parse, serialize::SerializeInto, Cert};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify};
use yakyu_core::{
    build_account_snapshot_from_store, prepare_upload_payload, AccountSession,
    AccountSnapshotMeta, ConnectionStatus, CoreCommand, CoreError, CoreEvent, CoreResult,
    EventBus, OpenPgpAccountStatus, UiSnapshot, YakyuRuntime, KV_NS_AVATAR_CACHE,
};
use yakyu_store::{AccountStore, MessagePageQuery};
use yakyu_openpgp::{
    parse_tsks_from_input, KeyBundle, KeyVaultBackend, ZeroizingBytes, ZeroizingString,
};

use crate::openpgp_storage::{KeyStorage as LegacyKeyStorage, PassphraseBacking};

/// Tauri event channel used to push JSON-encoded `CoreEvent`s to the active WebView.
pub const CORE_EVENT_NAME: &str = "yakyu-core://event";

/// Primary application window label matching `tauri.conf.json`.
pub const MAIN_WINDOW_LABEL: &str = "main";

/// Idle window-hidden delay before destroying the desktop WebView process to reclaim RAM.
pub const IDLE_DESTROY_DELAY: Duration = Duration::from_secs(30);

/// Initial exponential-backoff reconnect delay after an unexpected connection loss.
pub const RECONNECT_INITIAL_DELAY: Duration = Duration::from_secs(1);

/// Maximum capped exponential-backoff reconnect delay (1s -> 2s -> 4s -> 8s -> 16s -> 32s -> 60s).
pub const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(60);

/// Periodic XMPP keepalive ping cadence (`XEP-0199` / SM `<r/>` via `YakyuRuntime::ping_account`).
pub const KEEPALIVE_PING_INTERVAL: Duration = Duration::from_secs(45);

/// Maximum wall-clock time a single background keepalive ping may hold the runtime lock.
const KEEPALIVE_PING_TIMEOUT: Duration = Duration::from_secs(10);

/// Fast keepalive probe deadline (5 seconds) armed when `VerifyConnection` / wake nudge triggers
/// an immediate liveness check on a potentially half-open socket.
const VERIFY_PING_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum wall-clock time a single background reconnect attempt may hold the runtime lock.
const RECONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(12);

/// Outer safety timeout (25 seconds) guarding `attach_and_bootstrap_native_account` so even if
/// a lower layer stalls, `runtime.lock()` is never held indefinitely.
const ATTACH_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(25);

/// Default per-conversation message window returned by `yakyu_core_snapshot`.
const DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT: usize = 50;

/// Maximum immediately-ready inbound stanzas drained in one burst per account before yielding.
const MAX_BURST_EVENTS: usize = 16;

/// Short grace poll before declaring a keepalive-timed-out socket dead so a partial TLS/XML
/// frame or queued pong can finish arriving cleanly.
const KEEPALIVE_TIMEOUT_GRACE: Duration = Duration::from_millis(50);

/// Tray icon identifier registered by `main.rs` on Linux and Windows.
#[cfg(any(target_os = "linux", target_os = "windows"))]
const MAIN_TRAY_ID: &str = "fluux-main-tray";

/// Convert an already-unlocked Sequoia [`Cert`] loaded from `crate::openpgp_storage` into a
/// [`KeyBundle`] via ASCII-armored TSK serialization so `yakyu-openpgp` and `src-tauri` remain
/// decoupled across Sequoia patch versions while zeroizing transient secret armor.
fn cert_to_key_bundle(cert: &Cert, keychain_backed: bool) -> anyhow::Result<KeyBundle> {
    let mut raw = cert
        .as_tsk()
        .armored()
        .to_vec()
        .context("serialize unlocked TSK to ASCII armor")?;
    let armored = match String::from_utf8(std::mem::take(&mut raw)) {
        Ok(text) => ZeroizingString::from(text),
        Err(err) => {
            let _zeroize = ZeroizingBytes::new(err.into_bytes());
            return Err(anyhow!("unlocked TSK armor is not valid UTF-8"));
        }
    };
    let mut bundles = parse_tsks_from_input(armored.as_str(), "")
        .context("convert unlocked TSK into yakyu-openpgp KeyBundle")?;
    let mut bundle = bundles
        .drain(..)
        .next()
        .ok_or_else(|| anyhow!("serialized TSK contained no secret key bundle"))?;
    bundle.keychain_backed = keychain_backed;
    Ok(bundle)
}

/// Maximum lifetime of an unconsumed startup-prewarmed OpenPGP key bundle in RAM.
const PREWARM_CACHE_TTL: Duration = Duration::from_secs(60);

struct PrewarmedVaultEntry {
    primary: Option<KeyBundle>,
    secondary: Option<Vec<KeyBundle>>,
    inserted_at: Instant,
}

#[derive(Default)]
struct PrewarmCacheState {
    entries: HashMap<String, PrewarmedVaultEntry>,
    mutation_epoch: u64,
    in_flight_writes: usize,
}

impl PrewarmCacheState {
    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.inserted_at) < PREWARM_CACHE_TTL);
    }
}

/// RAII guard marking an in-flight key-vault write (`save_primary`, `save_secondary`, or
/// `forget`) so concurrent startup prewarming can never observe a stale on-disk key before
/// the write finishes and insert it into [`PrewarmCacheState`].
struct PrewarmWriteGuard<'a> {
    cache: &'a StdMutex<PrewarmCacheState>,
    bare: String,
}

impl<'a> PrewarmWriteGuard<'a> {
    fn new(cache: &'a StdMutex<PrewarmCacheState>, jid: &str) -> Self {
        let bare = canonical_bare_jid(jid);
        if let Ok(mut state) = cache.lock() {
            state.in_flight_writes = state.in_flight_writes.saturating_add(1);
            state.mutation_epoch = state.mutation_epoch.wrapping_add(1);
            state.entries.remove(&bare);
            state.prune_expired(Instant::now());
        }
        Self { cache, bare }
    }
}

impl Drop for PrewarmWriteGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.cache.lock() {
            state.in_flight_writes = state.in_flight_writes.saturating_sub(1);
            state.mutation_epoch = state.mutation_epoch.wrapping_add(1);
            state.entries.remove(&self.bare);
            state.prune_expired(Instant::now());
        }
    }
}

/// Adapter implementing [`KeyVaultBackend`] over Tauri's production
/// [`crate::openpgp_storage::KeyStorage`] (`<app_data>/openpgp/<sanitized_jid>.tsk.asc` + OS
/// keychain), giving existing desktop and mobile users 100% zero-migration OpenPGP key continuity
/// when running `yakyu-core`. Tracks keychain backing per canonical bare JID so multi-account
/// vaults never bleed backing state across accounts, and supports one-shot startup prewarming so
/// `AddAccount` avoids duplicate macOS Keychain / Argon2id unlocks.
pub struct TauriKeyVaultBackend {
    inner: Arc<LegacyKeyStorage>,
    vault_dir: PathBuf,
    default_keychain_backed: bool,
    keychain_backed_by_jid: StdMutex<HashMap<String, bool>>,
    prewarm_cache: StdMutex<PrewarmCacheState>,
    write_lock: StdMutex<()>,
}

impl TauriKeyVaultBackend {
    /// Construct a production vault rooted at `app_data_dir` (storing keys under
    /// `<app_data_dir>/openpgp/<sanitized_jid>.tsk.asc` and passphrases in the OS keychain).
    pub fn new(app_data_dir: PathBuf) -> Self {
        let vault_dir = app_data_dir.join("openpgp");
        let inner = Arc::new(LegacyKeyStorage::new(app_data_dir));
        Self {
            inner,
            vault_dir,
            default_keychain_backed: cfg!(any(target_os = "macos", target_os = "ios")),
            keychain_backed_by_jid: StdMutex::new(HashMap::new()),
            prewarm_cache: StdMutex::new(PrewarmCacheState::default()),
            write_lock: StdMutex::new(()),
        }
    }

    /// Test-only constructor wrapping a pre-configured [`LegacyKeyStorage`] (e.g.
    /// `KeyStorage::for_testing` or `KeyStorage::for_testing_with_store`).
    #[cfg(test)]
    pub fn from_storage(inner: Arc<LegacyKeyStorage>, vault_dir: PathBuf) -> Self {
        Self {
            inner,
            vault_dir,
            default_keychain_backed: false,
            keychain_backed_by_jid: StdMutex::new(HashMap::new()),
            prewarm_cache: StdMutex::new(PrewarmCacheState::default()),
            write_lock: StdMutex::new(()),
        }
    }

    #[cfg(test)]
    fn invalidate_prewarm(&self, jid: &str) {
        let bare = canonical_bare_jid(jid);
        if let Ok(mut state) = self.prewarm_cache.lock() {
            state.mutation_epoch = state.mutation_epoch.wrapping_add(1);
            state.entries.remove(&bare);
            state.prune_expired(Instant::now());
        }
    }

    /// Speculatively unlock a persisted OpenPGP key (primary + secondary) on a blocking thread
    /// during app startup so the first `AddAccount` call hits an in-memory cache in 0ms instead
    /// of paying macOS Keychain + Argon2id latency serially after React mounts.
    pub fn prewarm_account_if_persisted(&self, jid: &str) {
        self.prewarm_account_if_persisted_inner(jid, || {});
    }

    fn prewarm_account_if_persisted_inner(&self, jid: &str, before_insert_hook: impl FnOnce()) {
        let bare = canonical_bare_jid(jid);
        if bare.is_empty() {
            return;
        }
        let epoch_before = {
            let Ok(mut state) = self.prewarm_cache.lock() else {
                return;
            };
            state.prune_expired(Instant::now());
            if state.in_flight_writes > 0 {
                return;
            }
            state.mutation_epoch
        };
        let primary = match self.inner.load(&bare) {
            Ok(Some(persisted)) => {
                let backed = matches!(persisted.backing, PassphraseBacking::Keychain);
                self.record_account_keychain_backed(&bare, backed);
                cert_to_key_bundle(&persisted.cert, backed).ok()
            }
            _ => return,
        };
        let backed = self.is_account_keychain_backed(&bare);
        let secondary = self.inner.load_secondary(&bare).ok().map(|certs| {
            certs
                .iter()
                .filter_map(|c| cert_to_key_bundle(c, backed).ok())
                .collect::<Vec<_>>()
        });
        before_insert_hook();
        if let Ok(mut state) = self.prewarm_cache.lock() {
            let now = Instant::now();
            state.prune_expired(now);
            if state.in_flight_writes > 0 || state.mutation_epoch != epoch_before {
                return;
            }
            state.entries.insert(
                bare,
                PrewarmedVaultEntry {
                    primary,
                    secondary,
                    inserted_at: now,
                },
            );
        }
    }

    /// Directory containing persisted `<sanitized_jid>.tsk.asc` key files (`<app_data>/openpgp`).
    pub fn vault_dir(&self) -> &Path {
        &self.vault_dir
    }

    /// Record the passphrase backing state for one canonical bare account JID.
    fn record_account_keychain_backed(&self, jid: &str, backed: bool) {
        let bare = canonical_bare_jid(jid);
        if let Ok(mut map) = self.keychain_backed_by_jid.lock() {
            map.insert(bare, backed);
        }
    }

    /// Query whether `jid`'s persisted primary key is backed by the OS keychain,
    /// without cross-account leakage.
    pub fn is_account_keychain_backed(&self, jid: &str) -> bool {
        let bare = canonical_bare_jid(jid);
        self.keychain_backed_by_jid
            .lock()
            .ok()
            .and_then(|map| map.get(&bare).copied())
            .unwrap_or(self.default_keychain_backed)
    }
}

impl KeyVaultBackend for TauriKeyVaultBackend {
    fn load_primary(&self, jid: &str) -> anyhow::Result<Option<KeyBundle>> {
        let bare = canonical_bare_jid(jid);
        if let Ok(mut state) = self.prewarm_cache.lock() {
            state.prune_expired(Instant::now());
            if state.in_flight_writes == 0 {
                if let Some(entry) = state.entries.get_mut(&bare) {
                    if let Some(bundle) = entry.primary.take() {
                        if entry.secondary.is_none() {
                            state.entries.remove(&bare);
                        }
                        return Ok(Some(bundle));
                    }
                }
            }
            state.mutation_epoch = state.mutation_epoch.wrapping_add(1);
        }
        let Some(persisted) = self.inner.load(jid)? else {
            return Ok(None);
        };
        let backed = matches!(persisted.backing, PassphraseBacking::Keychain);
        self.record_account_keychain_backed(jid, backed);
        let bundle = cert_to_key_bundle(&persisted.cert, backed)?;
        Ok(Some(bundle))
    }

    fn save_primary(&self, jid: &str, secret_armored: &str) -> anyhow::Result<bool> {
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("TauriKeyVaultBackend write lock poisoned"))?;
        let _prewarm_write_guard = PrewarmWriteGuard::new(&self.prewarm_cache, jid);
        let cert = Cert::from_bytes(secret_armored.as_bytes())
            .context("parse primary TSK for Tauri key vault")?;
        if !cert.is_tsk() {
            return Err(anyhow!(
                "cannot persist public-only certificate as primary OpenPGP key"
            ));
        }
        // When macOS holds a keychain access refusal for `jid`, route through `save_fresh`
        // so backup restore, key import, or fresh keygen recovers cleanly into a fresh item
        // instead of failing on the refused legacy item.
        let use_fresh = matches!(
            self.inner.refused_access(jid),
            Ok(crate::keychain_refusal::RefusalState::Held)
        );
        let backing = if use_fresh {
            self.inner.save_fresh(jid, &cert)?
        } else {
            self.inner.save(jid, &cert)?
        };
        let backed = matches!(backing, PassphraseBacking::Keychain);
        self.record_account_keychain_backed(jid, backed);
        Ok(backed)
    }

    fn load_secondary(&self, jid: &str) -> anyhow::Result<Vec<KeyBundle>> {
        let bare = canonical_bare_jid(jid);
        if let Ok(mut state) = self.prewarm_cache.lock() {
            state.prune_expired(Instant::now());
            if state.in_flight_writes == 0 {
                if let Some(entry) = state.entries.get_mut(&bare) {
                    if let Some(bundles) = entry.secondary.take() {
                        if entry.primary.is_none() {
                            state.entries.remove(&bare);
                        }
                        return Ok(bundles);
                    }
                }
            }
        }
        let certs = self.inner.load_secondary(jid)?;
        let backed = self.is_account_keychain_backed(jid);
        let mut bundles = Vec::with_capacity(certs.len());
        for cert in &certs {
            bundles.push(cert_to_key_bundle(cert, backed)?);
        }
        Ok(bundles)
    }

    fn save_secondary(&self, jid: &str, secret_armoreds: &[&str]) -> anyhow::Result<()> {
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("TauriKeyVaultBackend write lock poisoned"))?;
        let _prewarm_write_guard = PrewarmWriteGuard::new(&self.prewarm_cache, jid);
        let mut certs = Vec::with_capacity(secret_armoreds.len());
        for (idx, armored) in secret_armoreds.iter().enumerate() {
            let cert = Cert::from_bytes(armored.as_bytes())
                .with_context(|| format!("parse secondary TSK #{idx} for Tauri key vault"))?;
            if !cert.is_tsk() {
                return Err(anyhow!(
                    "secondary OpenPGP key #{idx} contains no secret material"
                ));
            }
            certs.push(cert);
        }
        self.inner.save_secondary(jid, &certs)
    }

    fn forget(&self, jid: &str) -> anyhow::Result<()> {
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("TauriKeyVaultBackend write lock poisoned"))?;
        let _prewarm_write_guard = PrewarmWriteGuard::new(&self.prewarm_cache, jid);
        self.inner.forget(jid)?;
        let bare = canonical_bare_jid(jid);
        if let Ok(mut map) = self.keychain_backed_by_jid.lock() {
            map.remove(&bare);
        }
        Ok(())
    }

    fn is_keychain_backed(&self) -> bool {
        self.keychain_backed_by_jid
            .lock()
            .ok()
            .map(|map| {
                if map.is_empty() {
                    self.default_keychain_backed
                } else {
                    map.values().any(|&backed| backed)
                }
            })
            .unwrap_or(self.default_keychain_backed)
    }

    fn is_account_keychain_backed(&self, jid: &str) -> bool {
        TauriKeyVaultBackend::is_account_keychain_backed(self, jid)
    }

    fn retry_refused_access(&self, jid: &str) -> anyhow::Result<bool> {
        self.inner.retry_refused_access(jid)
    }
}

/// Pure gating policy deciding whether hiding the desktop window should arm the 30-second
/// idle WebView destruction timer.
///
/// Destroying the WebView is only safe when [`YakyuCoreHost`] owns at least one resident
/// account (so XMPP stays connected in Rust) or when the caller explicitly opted in.
/// When `resident_accounts == 0` (e.g. Login screen or legacy JS-managed XMPP session),
/// the window still hides cleanly without destroying or stranding the live WebView.
#[cfg(any(desktop, test))]
pub fn should_destroy_idle_webview(resident_accounts: usize, explicit_opt_in: bool) -> bool {
    resident_accounts > 0 || explicit_opt_in
}

/// Pure policy deciding whether `YakyuCoreHost` must deliver a native OS notification for an
/// incoming `CoreEvent::Notification`.
///
/// Native OS notifications are suppressed ONLY when the main desktop window exists AND is
/// visible AND is not minimized AND currently has OS focus. In every other state (destroyed /
/// headless, hidden pending destroy, invisible, minimized, or open behind another app), a
/// native OS notification MUST be posted.
#[cfg(any(desktop, test))]
pub fn should_post_native_notification(
    window_exists: bool,
    idle_hidden_or_destroyed: bool,
    is_visible: bool,
    is_minimized: bool,
    is_focused: bool,
) -> bool {
    if !window_exists || idle_hidden_or_destroyed {
        return true;
    }
    !(is_visible && !is_minimized && is_focused)
}

/// Pure exponential-backoff reconnect state machine for a single account
/// (`1s -> 2s -> 4s -> 8s -> 16s -> 32s -> max 60s`), with deterministic bounded jitter,
/// reset to `1s` on reconnect success, and complete suppression on explicit user disconnect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectBackoff {
    desired_connected: bool,
    attempt: u32,
    initial_delay: Duration,
    max_delay: Duration,
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self::new()
    }
}

impl ReconnectBackoff {
    /// Create a disconnected backoff state machine with default `1s..=60s` bounds.
    pub fn new() -> Self {
        Self {
            desired_connected: false,
            attempt: 0,
            initial_delay: RECONNECT_INITIAL_DELAY,
            max_delay: RECONNECT_MAX_DELAY,
        }
    }

    /// Record that the user connected this account (via `Connect` or `AddAccount { auto_connect: true }`),
    /// enabling automatic reconnect and resetting any prior backoff counter.
    pub fn mark_connected(&mut self) {
        self.desired_connected = true;
        self.attempt = 0;
    }

    /// Record an explicit user disconnect (`CoreCommand::Disconnect` / `RemoveAccount`),
    /// suppressing all automatic reconnects until the user connects again.
    pub fn mark_user_disconnected(&mut self) {
        self.desired_connected = false;
        self.attempt = 0;
    }

    /// Whether automatic reconnection is permitted for this account.
    pub fn should_reconnect(&self) -> bool {
        self.desired_connected
    }

    /// Consecutive reconnect attempt count since the last healthy connection (`0` when reset).
    pub fn attempts(&self) -> u32 {
        self.attempt
    }

    /// Reset backoff back to the initial `1s` step after a successful reconnect.
    pub fn on_reconnect_success(&mut self) {
        self.attempt = 0;
    }

    /// Record an unexpected disconnect or failed reconnect attempt and return the next base delay
    /// (`1s, 2s, 4s, 8s, 16s, 32s, 60s, 60s, ...`), or `None` if suppressed by user disconnect.
    pub fn next_base_delay(&mut self) -> Option<Duration> {
        if !self.desired_connected {
            return None;
        }
        let shift = self.attempt.min(20);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let delay = self
            .initial_delay
            .saturating_mul(factor)
            .min(self.max_delay);
        self.attempt = self.attempt.saturating_add(1);
        Some(delay)
    }

    /// Record an unexpected disconnect or failed reconnect attempt and return the next delay with
    /// small bounded additive jitter (`0..=min(20% of base, 2s)`, strictly capped at `max_delay`).
    pub fn next_delay_with_jitter(&mut self, jitter_seed: u64) -> Option<Duration> {
        let base = self.next_base_delay()?;
        Some(apply_reconnect_jitter(base, self.max_delay, jitter_seed))
    }
}

/// Apply small deterministic additive jitter (`0..=min(20% of base, 2s)`, capped at `max_delay`)
/// so reconnect retries spread out without exceeding the 60-second ceiling.
pub fn apply_reconnect_jitter(base: Duration, max_delay: Duration, seed: u64) -> Duration {
    let base_ms = base.as_millis() as u64;
    let max_jitter_ms = (base_ms / 5).min(2_000);
    if max_jitter_ms == 0 {
        return base.min(max_delay);
    }
    let jitter_ms = seed % (max_jitter_ms + 1);
    Duration::from_millis(base_ms.saturating_add(jitter_ms)).min(max_delay)
}

/// Pure multi-account unread aggregator keeping global Dock/tray badges accurate across
/// concurrent accounts (summing per-account unread counts updated from snapshots,
/// `ConversationUpdated`, `Notification`, and `RemoveAccount`).
#[derive(Debug, Default, Clone)]
pub struct UnreadTracker {
    /// Authoritative per-account unread totals keyed by canonical bare account JID.
    account_unread: HashMap<String, u32>,
    /// Per-conversation unread counts keyed by `(canonical_account_jid, canonical_conv_jid)`.
    conv_unread: HashMap<String, HashMap<String, u32>>,
}

impl UnreadTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace one account's conversation unread map and total from an `AccountSnapshot`,
    /// without disturbing other accounts' counts.
    pub fn apply_account_snapshot<'a>(
        &mut self,
        account_jid: &str,
        conversations: impl IntoIterator<Item = (&'a str, u32)>,
        account_unread_total: u32,
    ) -> u32 {
        let acc = canonical_bare_jid(account_jid);
        let mut convs = HashMap::new();
        for (conv_jid, count) in conversations {
            convs.insert(canonical_bare_jid(conv_jid), count);
        }
        self.conv_unread.insert(acc.clone(), convs);
        self.account_unread.insert(acc, account_unread_total);
        self.total()
    }

    /// Replace all tracked accounts from a full multi-account `UiSnapshot`, dropping any
    /// accounts no longer present in the snapshot.
    pub fn apply_full_snapshot(&mut self, snapshot: &yakyu_core::UiSnapshot) -> u32 {
        self.account_unread.clear();
        self.conv_unread.clear();
        for acc in &snapshot.accounts {
            let convs = acc
                .conversations
                .iter()
                .map(|c| (c.record.jid.as_str(), c.record.unread_count));
            let _ = self.apply_account_snapshot(&acc.account_jid, convs, acc.unread_total);
        }
        self.total()
    }

    /// Update a single conversation's unread count (e.g. from `CoreEvent::ConversationUpdated`),
    /// recomputing that account's sum and returning the global unread total across all accounts.
    pub fn update_conversation(
        &mut self,
        account_jid: &str,
        conversation_jid: &str,
        unread_count: u32,
    ) -> u32 {
        let acc = canonical_bare_jid(account_jid);
        let conv = canonical_bare_jid(conversation_jid);
        let entry = self.conv_unread.entry(acc.clone()).or_default();
        entry.insert(conv, unread_count);
        let acc_sum = entry.values().copied().fold(0u32, u32::saturating_add);
        self.account_unread.insert(acc, acc_sum);
        self.total()
    }

    /// Update an account's unread total from a per-account `CoreEvent::Notification` payload
    /// and return the global unread total across all accounts.
    pub fn update_account_notification(
        &mut self,
        account_jid: &str,
        account_unread_total: u32,
    ) -> u32 {
        let acc = canonical_bare_jid(account_jid);
        self.account_unread.insert(acc, account_unread_total);
        self.total()
    }

    /// Remove a deleted conversation (e.g. on `CoreCommand::DeleteConversation`), recompute
    /// that account's unread sum, and return the updated global total across all accounts.
    pub fn remove_conversation(&mut self, account_jid: &str, conversation_jid: &str) -> u32 {
        let acc = canonical_bare_jid(account_jid);
        let conv = canonical_bare_jid(conversation_jid);
        if let Some(convs) = self.conv_unread.get_mut(&acc) {
            convs.remove(&conv);
            let acc_sum = convs.values().copied().fold(0u32, u32::saturating_add);
            self.account_unread.insert(acc, acc_sum);
        }
        self.total()
    }

    /// Remove an account (e.g. on `CoreCommand::RemoveAccount`) and return the updated global total.
    pub fn remove_account(&mut self, account_jid: &str) -> u32 {
        let acc = canonical_bare_jid(account_jid);
        self.account_unread.remove(&acc);
        self.conv_unread.remove(&acc);
        self.total()
    }

    /// Total unread count summed across all tracked accounts.
    pub fn total(&self) -> u32 {
        self.account_unread
            .values()
            .copied()
            .fold(0u32, u32::saturating_add)
    }
}

/// Per-account live/reconnecting state managed by [`YakyuCoreHost`].
#[derive(Debug, Clone)]
struct AccountPumpState {
    backoff: ReconnectBackoff,
    live_connected: bool,
    next_retry_at: Option<Instant>,
    last_keepalive_at: Instant,
    ping_due_now: bool,
    /// When `Some(deadline)`, a non-blocking `<r/>` + XEP-0199 ping has been sent and we are
    /// awaiting any inbound XMPP event before `deadline`.
    pending_ping_deadline: Option<Instant>,
    /// Generation token of an active background TCP/TLS dial task spawned outside
    /// `run_pump_loop` so a dead/blackholed account can never stall sibling live accounts.
    in_flight_dial_gen: Option<u64>,
}

enum BackgroundDialOutcome {
    Connected(yakyu_core::NativeTcpTransport),
    TimedOut,
    Failed(CoreError),
}

struct DialResult {
    account_jid: String,
    dial_gen: u64,
    disconnect_gen: u64,
    outcome: BackgroundDialOutcome,
}

/// Desktop WebView lifecycle state controlled by [`IdleWebViewController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebViewLifecycleState {
    /// WebView window exists and is active.
    Alive,
    /// WebView window was hidden on `CloseRequested`; a 30-second destroy timer is armed for `generation`.
    #[cfg(any(desktop, test))]
    HiddenPendingDestroy { generation: u64 },
    /// `window.destroy()` has been dispatched and we are waiting for `WindowEvent::Destroyed`.
    /// When `reopen_requested` is `true`, `on_window_destroyed` immediately triggers recreation.
    #[cfg(any(desktop, test))]
    Destroying { reopen_requested: bool },
    /// WebView window was destroyed after 30s idle (or OS destroy); `YakyuRuntime` remains resident.
    #[cfg(any(desktop, test))]
    Destroyed,
    /// `WebviewWindowBuilder::from_config(...).build()` is actively running outside any lock.
    #[cfg(any(desktop, test))]
    Recreating,
}

/// Decision returned by [`IdleWebViewController::begin_reopen`] without holding any lock across
/// window creation or destruction.
#[cfg(any(desktop, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReopenAction {
    /// Main window exists and is not tearing down: show, unminimize, and focus it.
    ShowExisting,
    /// Main window is mid-`window.destroy()`: `reopen_requested` was latched so
    /// `WindowEvent::Destroyed` will recreate the window cleanly once teardown finishes.
    QueuedBehindDestroy,
    /// Another caller is already building the replacement WebView window.
    AlreadyRecreating,
    /// State transitioned to `Recreating`: release mutex, reset listener readiness, build window,
    /// then call [`IdleWebViewController::finish_recreate`].
    RecreateNow,
}

/// Pure, generation-guarded state machine coordinating the desktop 30-second idle WebView
/// destruction and lock-free recreation lifecycle (`spec.yakyu_bridge`).
///
/// Every hide/reopen/destroy transition increments a monotonic `generation` counter so a stale
/// timer firing after the user already reopened the window can never destroy the live WebView,
/// and async `window.destroy()` never races `ensure_main_window`.
#[derive(Debug, Clone)]
pub struct IdleWebViewController {
    state: WebViewLifecycleState,
    #[cfg(any(desktop, test))]
    generation: u64,
}

impl Default for IdleWebViewController {
    fn default() -> Self {
        Self::new()
    }
}

impl IdleWebViewController {
    /// Start in the `Alive` state matching initial application boot.
    pub fn new() -> Self {
        Self {
            state: WebViewLifecycleState::Alive,
            #[cfg(any(desktop, test))]
            generation: 0,
        }
    }

    /// Record that the desktop main window was hidden (on `CloseRequested`) and return the
    /// timer generation token that must still match after [`IDLE_DESTROY_DELAY`] elapses.
    #[cfg(any(desktop, test))]
    pub fn on_hidden(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.state = WebViewLifecycleState::HiddenPendingDestroy {
            generation: self.generation,
        };
        self.generation
    }

    /// Begin a user-requested window reopen (Dock click, Tray click, Notification click,
    /// Cmd+Tab, or second-instance launch) without holding any mutex across OS window calls.
    #[cfg(any(desktop, test))]
    pub fn begin_reopen(&mut self, window_currently_exists: bool) -> ReopenAction {
        match self.state {
            WebViewLifecycleState::Destroying {
                ref mut reopen_requested,
            } => {
                *reopen_requested = true;
                ReopenAction::QueuedBehindDestroy
            }
            WebViewLifecycleState::Recreating => {
                if window_currently_exists {
                    ReopenAction::ShowExisting
                } else {
                    ReopenAction::AlreadyRecreating
                }
            }
            WebViewLifecycleState::Alive
            | WebViewLifecycleState::HiddenPendingDestroy { .. }
            | WebViewLifecycleState::Destroyed => {
                self.generation = self.generation.wrapping_add(1);
                if window_currently_exists {
                    self.state = WebViewLifecycleState::Alive;
                    ReopenAction::ShowExisting
                } else {
                    self.state = WebViewLifecycleState::Recreating;
                    ReopenAction::RecreateNow
                }
            }
        }
    }

    /// Complete a [`ReopenAction::RecreateNow`] build attempt: transitions `Recreating -> Alive`
    /// on success, or rolls back `Recreating -> Destroyed` on error.
    #[cfg(any(desktop, test))]
    pub fn finish_recreate(&mut self, succeeded: bool) {
        if succeeded {
            self.generation = self.generation.wrapping_add(1);
            self.state = WebViewLifecycleState::Alive;
        } else if matches!(self.state, WebViewLifecycleState::Recreating) {
            self.state = WebViewLifecycleState::Destroyed;
        }
    }

    /// Cancel an armed `HiddenPendingDestroy` timer ONLY — leaving `Alive`, `Destroying`,
    /// `Destroyed`, and `Recreating` untouched so tray/activation handlers can never clobber
    /// an in-flight async destroy or window recreation.
    #[cfg(any(desktop, test))]
    pub fn cancel_pending_destroy(&mut self) -> bool {
        if matches!(self.state, WebViewLifecycleState::HiddenPendingDestroy { .. }) {
            self.generation = self.generation.wrapping_add(1);
            self.state = WebViewLifecycleState::Alive;
            true
        } else {
            false
        }
    }

    /// Cancel an armed `HiddenPendingDestroy { generation }` timer ONLY if its generation
    /// matches `expected_generation`, leaving all other states and newer generations untouched.
    #[cfg(any(desktop, test))]
    pub fn cancel_if_generation(&mut self, expected_generation: u64) -> bool {
        match self.state {
            WebViewLifecycleState::HiddenPendingDestroy { generation }
                if generation == expected_generation =>
            {
                self.generation = self.generation.wrapping_add(1);
                self.state = WebViewLifecycleState::Alive;
                true
            }
            _ => false,
        }
    }

    /// Record that the React frontend mounted and invoked `yakyu_core_webview_ready`.
    /// Cancels any pending idle destruction timer and asserts `Alive`, but NEVER clobbers
    /// `Destroying` or `Destroyed` states (preventing a late IPC from a dying WebView from
    /// clearing `Destroying { reopen_requested: true }`).
    pub fn on_webview_ready(&mut self) {
        #[cfg(any(desktop, test))]
        {
            if matches!(
                self.state,
                WebViewLifecycleState::Destroying { .. } | WebViewLifecycleState::Destroyed
            ) {
                return;
            }
            self.generation = self.generation.wrapping_add(1);
        }
        self.state = WebViewLifecycleState::Alive;
    }

    /// Attempt to transition `HiddenPendingDestroy { generation } -> Destroying { reopen_requested: false }`
    /// when the 30-second idle timer elapses.
    ///
    /// Returns `true` ONLY when the state is still `HiddenPendingDestroy` with the exact
    /// matching `generation`. Stale timers from superseded hide cycles return `false`.
    #[cfg(any(desktop, test))]
    pub fn try_begin_destroy(&mut self, expected_generation: u64) -> bool {
        match self.state {
            WebViewLifecycleState::HiddenPendingDestroy { generation }
                if generation == expected_generation =>
            {
                self.state = WebViewLifecycleState::Destroying {
                    reopen_requested: false,
                };
                true
            }
            _ => false,
        }
    }

    /// Roll back a `Destroying` / `Destroyed` transition if the window became visible again
    /// or `window.destroy()` itself failed. Returns `true` if a reopen was requested while
    /// attempting to destroy.
    #[cfg(any(desktop, test))]
    pub fn rollback_destroy_failure(&mut self) -> bool {
        let reopen_requested = matches!(
            self.state,
            WebViewLifecycleState::Destroying {
                reopen_requested: true
            }
        );
        if matches!(
            self.state,
            WebViewLifecycleState::Destroying { .. } | WebViewLifecycleState::Destroyed
        ) {
            self.generation = self.generation.wrapping_add(1);
            self.state = WebViewLifecycleState::Alive;
        }
        reopen_requested
    }

    /// Reconcile lifecycle state when `"main"` emits `WindowEvent::Destroyed`.
    /// Transitions to `Destroyed` and returns `true` iff a reopen was queued while
    /// `Destroying { reopen_requested: true }` so the caller immediately recreates the window.
    #[cfg(any(desktop, test))]
    pub fn on_window_destroyed(&mut self) -> bool {
        self.generation = self.generation.wrapping_add(1);
        let reopen_requested = matches!(
            self.state,
            WebViewLifecycleState::Destroying {
                reopen_requested: true
            }
        );
        self.state = WebViewLifecycleState::Destroyed;
        reopen_requested
    }

    #[cfg(test)]
    pub fn state(&self) -> WebViewLifecycleState {
        self.state
    }

    #[cfg(test)]
    pub fn current_generation(&self) -> u64 {
        self.generation
    }

    pub fn is_alive(&self) -> bool {
        #[cfg(any(desktop, test))]
        {
            matches!(
                self.state,
                WebViewLifecycleState::Alive | WebViewLifecycleState::HiddenPendingDestroy { .. }
            )
        }
        #[cfg(not(any(desktop, test)))]
        {
            matches!(self.state, WebViewLifecycleState::Alive)
        }
    }

    #[cfg(any(desktop, test))]
    pub fn is_destroyed(&self) -> bool {
        matches!(
            self.state,
            WebViewLifecycleState::Destroyed | WebViewLifecycleState::Destroying { .. }
        )
    }

    #[cfg(any(desktop, test))]
    pub fn is_hidden_pending_destroy(&self) -> bool {
        matches!(
            self.state,
            WebViewLifecycleState::HiddenPendingDestroy { .. }
        )
    }
}

/// Serializable status snapshot returned by `yakyu_core_webview_ready` and `yakyu_core_idle_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreIdleStatus {
    pub idle_timeout_secs: u64,
    pub webview_alive: bool,
    pub resident_accounts: usize,
    pub unread_total: u32,
    pub key_vault_path: String,
    pub keychain_backed: bool,
}

#[cfg(desktop)]
type WindowCreatedCallback = Arc<dyn Fn(&tauri::WebviewWindow) + Send + Sync>;

/// RAII guard signalling an active IPC command on one account so ONLY that account's
/// background XMPP pump task yields its session lock immediately and resumes once all
/// pending commands on that account finish.
struct CommandPriorityGuard {
    pending_commands: Arc<AtomicUsize>,
    command_cleared: Arc<Notify>,
}

impl Drop for CommandPriorityGuard {
    fn drop(&mut self) {
        let prev = self.pending_commands.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            self.command_cleared.notify_waiters();
        }
    }
}

/// Per-account isolated runtime slot owning one [`AccountSession`] behind its own async
/// mutex and command-priority coordination so slow operations (`Connect`, `FetchMam`,
/// `FetchAvatar`, Phase-B bootstrap) on Account A NEVER stall Account B.
struct AccountSlot {
    jid: String,
    session: Arc<AsyncMutex<Option<AccountSession>>>,
    pending_commands: Arc<AtomicUsize>,
    command_notify: Arc<Notify>,
    command_cleared: Arc<Notify>,
    pump_notify: Arc<Notify>,
    /// Active per-account pump task generation (`0` means no pump task is currently running).
    pump_task_gen: AtomicU64,
    pump_abort: StdMutex<Option<tokio::task::AbortHandle>>,
}

impl AccountSlot {
    fn new(jid: String, session: AccountSession) -> Self {
        Self {
            jid,
            session: Arc::new(AsyncMutex::new(Some(session))),
            pending_commands: Arc::new(AtomicUsize::new(0)),
            command_notify: Arc::new(Notify::new()),
            command_cleared: Arc::new(Notify::new()),
            pump_notify: Arc::new(Notify::new()),
            pump_task_gen: AtomicU64::new(0),
            pump_abort: StdMutex::new(None),
        }
    }

    fn enter_command(&self) -> CommandPriorityGuard {
        self.pending_commands.fetch_add(1, Ordering::SeqCst);
        self.command_notify.notify_waiters();
        CommandPriorityGuard {
            pending_commands: Arc::clone(&self.pending_commands),
            command_cleared: Arc::clone(&self.command_cleared),
        }
    }

    fn notify_pump(&self) {
        self.pump_notify.notify_waiters();
    }

    fn abort_pump_task(&self) {
        self.pump_task_gen.store(0, Ordering::SeqCst);
        if let Ok(mut guard) = self.pump_abort.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        self.pump_notify.notify_waiters();
        self.command_cleared.notify_waiters();
    }
}

impl Drop for AccountSlot {
    fn drop(&mut self) {
        self.abort_pump_task();
    }
}

/// RAII guard clearing `slot.pump_task_gen` when a per-account pump task exits or is aborted.
struct PumpTaskExitGuard {
    slot: Arc<AccountSlot>,
    my_gen: u64,
}

impl Drop for PumpTaskExitGuard {
    fn drop(&mut self) {
        let _ = self.slot.pump_task_gen.compare_exchange(
            self.my_gen,
            0,
            Ordering::SeqCst,
            Ordering::Relaxed,
        );
    }
}

/// Outcome of executing a single cooperative background bootstrap step in [`YakyuCoreHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootstrapStepOutcome {
    /// Executed one step and the session remains connected; yield before the next iteration.
    Stepped,
    /// No pending bootstrap step ran (`Ok(false)`); proceed to normal cancel-safe event polling.
    Idle,
    /// Session disconnected or account removed; dead socket closed, SM persisted, and backoff scheduled.
    Disconnected,
}

/// Per-account lock-free read handles enabling pure local vault & SQLite read IPC commands
/// (`ListSecondaryKeys`, `GetOpenPgpStatus`, `LoadMessages`, `SearchMessages`,
/// `FetchAvatar { cache_only: true }`) to complete in <1ms WITHOUT waiting behind in-flight
/// network IQs holding `runtime.lock()`.
#[derive(Clone)]
struct AccountFastHandles {
    store: Arc<dyn AccountStore>,
    openpgp_status: Option<OpenPgpAccountStatus>,
    snapshot_meta: AccountSnapshotMeta,
    /// Monotonic `EventBus` sequence captured when `snapshot_meta` was exported from runtime,
    /// so stale pre-refresh events queued on the `EventBus` cannot clobber fresher state.
    synced_seq: u64,
}

fn event_mutates_snapshot_meta(ev: &yakyu_core::runtime::XmppEvent) -> bool {
    match ev {
        yakyu_core::runtime::XmppEvent::Presence { .. }
        | yakyu_core::runtime::XmppEvent::Connected { .. }
        | yakyu_core::runtime::XmppEvent::Resumed { .. }
        | yakyu_core::runtime::XmppEvent::Disconnected { .. }
        | yakyu_core::runtime::XmppEvent::PepEvent(_)
        | yakyu_core::runtime::XmppEvent::BlockingPush { .. } => true,
        yakyu_core::runtime::XmppEvent::Message { message, raw } => {
            message.subject.is_some()
                || message.openpgp_payload.is_some()
                || raw
                    .children()
                    .any(|c| matches!(c.name(), "subject" | "event" | "x" | "openpgp"))
        }
        yakyu_core::runtime::XmppEvent::RawElement(el) => {
            el.name() == "presence"
                || (el.name() == "message"
                    && el
                        .children()
                        .any(|c| matches!(c.name(), "subject" | "event" | "x" | "openpgp")))
                || (el.name() == "iq"
                    && el
                        .children()
                        .any(|c| matches!(c.name(), "block" | "unblock")))
        }
        _ => false,
    }
}

fn command_mutates_snapshot_meta(cmd: &CoreCommand) -> bool {
    !matches!(
        cmd,
        CoreCommand::SendChatState { .. }
            | CoreCommand::MarkConversationRead { .. }
            | CoreCommand::MarkDisplayed { .. }
            | CoreCommand::SendMessage { .. }
            | CoreCommand::EditMessage { .. }
            | CoreCommand::RetractMessage { .. }
            | CoreCommand::SendReaction { .. }
            | CoreCommand::LoadMessages { .. }
            | CoreCommand::FetchMam { .. }
            | CoreCommand::SendRawIq { .. }
            | CoreCommand::SendRawIqs { .. }
            | CoreCommand::SendRawXml { .. }
            | CoreCommand::VerifyConnection { .. }
            | CoreCommand::SetRawStanzaCapture { .. }
            | CoreCommand::SetCsi { .. }
    )
}

/// Tauri managed state owning per-account isolated [`AccountSession`] slots, production OpenPGP
/// [`TauriKeyVaultBackend`], desktop 30s idle WebView lifecycle controller, independent per-account
/// background XMPP pump tasks, and OS badge/notification synchronization.
pub struct YakyuCoreHost {
    accounts: Arc<StdMutex<HashMap<String, Arc<AccountSlot>>>>,
    self_weak: OnceLock<Weak<YakyuCoreHost>>,
    pump_gen_counter: AtomicU64,
    event_bus: EventBus,
    fast_handles: Arc<StdMutex<HashMap<String, AccountFastHandles>>>,
    data_dir: PathBuf,
    key_vault: Arc<TauriKeyVaultBackend>,
    trusted_certs: Arc<yakyu_core::trust::TrustedStore>,
    pending_cert_reviews: Arc<yakyu_core::trust::PendingReviews>,
    idle: Arc<StdMutex<IdleWebViewController>>,
    #[cfg(any(desktop, test))]
    idle_destroy_opt_in: Arc<AtomicBool>,
    #[cfg(any(desktop, test))]
    shutting_down: Arc<AtomicBool>,
    #[cfg(desktop)]
    idle_timer_abort: Arc<StdMutex<Option<(u64, tokio::task::AbortHandle)>>>,
    #[cfg(any(desktop, test))]
    idle_destroy_exit_pending: Arc<AtomicBool>,
    #[cfg(desktop)]
    window_created_hook: Arc<StdMutex<Option<WindowCreatedCallback>>>,
    unread_total: Arc<AtomicU32>,
    last_synced_badge_total: Arc<AtomicU64>,
    unread_tracker: Arc<StdMutex<UnreadTracker>>,
    resident_accounts: Arc<AtomicUsize>,
    account_registry_epoch: Arc<AtomicU64>,
    account_states: Arc<StdMutex<HashMap<String, AccountPumpState>>>,
    disconnect_generations: Arc<StdMutex<HashMap<String, u64>>>,
    dial_gen_counter: Arc<AtomicU64>,
    nudge_tx: watch::Sender<u64>,
    jitter_counter: Arc<AtomicU64>,
    background_started: AtomicBool,
}

impl Drop for YakyuCoreHost {
    fn drop(&mut self) {
        if let Ok(mut map) = self.accounts.lock() {
            for (_, slot) in map.drain() {
                slot.abort_pump_task();
            }
        }
    }
}

impl YakyuCoreHost {
    /// Construct a new host storing per-account SQLite DBs under `data_dir` and sharing
    /// Tauri's production OpenPGP key vault under `<app_data_dir>/openpgp` + OS keychain,
    /// plus native SPKI server pins in `<app_data_dir>/trusted-certificates.json`.
    pub fn new(data_dir: PathBuf, app_data_dir: PathBuf) -> Self {
        let trusted_certs_path =
            app_data_dir.join(yakyu_core::trust::TRUSTED_CERTIFICATES_FILE_NAME);
        Self::with_key_vault_and_trust(
            data_dir,
            Arc::new(TauriKeyVaultBackend::new(app_data_dir)),
            Arc::new(yakyu_core::trust::TrustedStore::open(trusted_certs_path)),
        )
    }

    /// Pre-warm the OpenPGP key vault for `jid` (and OS native TLS root certificates) during
    /// desktop startup so the first `AddAccount` + `Connect` avoid serial Keychain / Argon2id /
    /// Security.framework root-cert scan delays.
    pub fn prewarm_startup_caches(&self, jid: Option<&str>) {
        yakyu_core::prewarm_native_root_certs();
        if let Some(account_jid) = jid {
            self.key_vault.prewarm_account_if_persisted(account_jid);
        }
    }

    #[cfg(test)]
    fn with_key_vault(data_dir: PathBuf, key_vault: Arc<TauriKeyVaultBackend>) -> Self {
        let trusted_certs_path = data_dir.join(yakyu_core::trust::TRUSTED_CERTIFICATES_FILE_NAME);
        Self::with_key_vault_and_trust(
            data_dir,
            key_vault,
            Arc::new(yakyu_core::trust::TrustedStore::open(trusted_certs_path)),
        )
    }

    fn with_key_vault_and_trust(
        data_dir: PathBuf,
        key_vault: Arc<TauriKeyVaultBackend>,
        trusted_certs: Arc<yakyu_core::trust::TrustedStore>,
    ) -> Self {
        #[cfg(any(desktop, test))]
        let idle_destroy_opt_in = std::env::var("YAKYU_IDLE_WEBVIEW_DESTROY")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
        let (nudge_tx, _nudge_rx) = watch::channel(0u64);
        let event_bus = EventBus::new();
        Self {
            accounts: Arc::new(StdMutex::new(HashMap::new())),
            self_weak: OnceLock::new(),
            pump_gen_counter: AtomicU64::new(0),
            event_bus,
            fast_handles: Arc::new(StdMutex::new(HashMap::new())),
            data_dir,
            key_vault,
            trusted_certs,
            pending_cert_reviews: Arc::new(yakyu_core::trust::PendingReviews::new()),
            idle: Arc::new(StdMutex::new(IdleWebViewController::new())),
            #[cfg(any(desktop, test))]
            idle_destroy_opt_in: Arc::new(AtomicBool::new(idle_destroy_opt_in)),
            #[cfg(any(desktop, test))]
            shutting_down: Arc::new(AtomicBool::new(false)),
            #[cfg(desktop)]
            idle_timer_abort: Arc::new(StdMutex::new(None)),
            #[cfg(any(desktop, test))]
            idle_destroy_exit_pending: Arc::new(AtomicBool::new(false)),
            #[cfg(desktop)]
            window_created_hook: Arc::new(StdMutex::new(None)),
            unread_total: Arc::new(AtomicU32::new(0)),
            last_synced_badge_total: Arc::new(AtomicU64::new(u64::MAX)),
            unread_tracker: Arc::new(StdMutex::new(UnreadTracker::new())),
            resident_accounts: Arc::new(AtomicUsize::new(0)),
            account_registry_epoch: Arc::new(AtomicU64::new(0)),
            account_states: Arc::new(StdMutex::new(HashMap::new())),
            disconnect_generations: Arc::new(StdMutex::new(HashMap::new())),
            dial_gen_counter: Arc::new(AtomicU64::new(1)),
            nudge_tx,
            jitter_counter: Arc::new(AtomicU64::new(1)),
            background_started: AtomicBool::new(false),
        }
    }

    /// Test-only helper enabling per-account background pump spawning without a Tauri `AppHandle`.
    #[cfg(test)]
    fn enable_pumps_for_tests(self: &Arc<Self>) {
        let _ = self.self_weak.set(Arc::downgrade(self));
        self.background_started.store(true, Ordering::Release);
    }

    fn get_slot(&self, account_jid: &str) -> Option<Arc<AccountSlot>> {
        let bare = canonical_bare_jid(account_jid);
        self.accounts
            .lock()
            .ok()
            .and_then(|map| map.get(&bare).cloned())
    }

    fn require_slot(&self, account_jid: &str) -> CoreResult<Arc<AccountSlot>> {
        let bare = canonical_bare_jid(account_jid);
        self.accounts
            .lock()
            .map_err(|_| CoreError::Internal("accounts lock poisoned".into()))?
            .get(&bare)
            .cloned()
            .ok_or(CoreError::AccountNotFound(bare))
    }

    fn sorted_slots(&self) -> Vec<(String, Arc<AccountSlot>)> {
        let Ok(map) = self.accounts.lock() else {
            return Vec::new();
        };
        let mut pairs: Vec<(String, Arc<AccountSlot>)> =
            map.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        pairs
    }

    fn insert_slot(&self, bare: String, mut session: AccountSession) -> Arc<AccountSlot> {
        session.set_tls_trust(
            Arc::clone(&self.trusted_certs),
            Arc::clone(&self.pending_cert_reviews),
        );
        let synced_seq = self.event_bus.current_seq();
        let snapshot_meta = session.export_snapshot_meta();
        let handles = AccountFastHandles {
            store: Arc::clone(session.store()),
            openpgp_status: Some(snapshot_meta.openpgp.clone()),
            snapshot_meta,
            synced_seq,
        };
        let slot = Arc::new(AccountSlot::new(bare.clone(), session));
        // Maintain consistent lock order (`accounts` -> `fast_handles`) so slot installation
        // and fast-handle registration are atomic with respect to concurrent removal/refresh.
        let (prev, count) = if let Ok(mut map) = self.accounts.lock() {
            let prev = map.insert(bare.clone(), Arc::clone(&slot));
            if let Ok(mut fh) = self.fast_handles.lock() {
                fh.insert(bare.clone(), handles);
            }
            (prev, map.len())
        } else {
            (None, 0)
        };
        if let Some(old_slot) = prev {
            old_slot.abort_pump_task();
            self.remove_account_state(&bare);
        }
        self.account_registry_epoch.fetch_add(1, Ordering::SeqCst);
        self.resident_accounts.store(count, Ordering::Relaxed);
        slot
    }

    fn ensure_account_pump_running(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        let Some(slot) = self.get_slot(&canonical) else {
            return;
        };
        slot.notify_pump();
        let Some(host_weak) = self.self_weak.get().cloned() else {
            return;
        };
        if host_weak.upgrade().is_none() {
            return;
        }
        let next_gen = self
            .pump_gen_counter
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        let next_gen = if next_gen == 0 { 1 } else { next_gen };
        if slot
            .pump_task_gen
            .compare_exchange(0, next_gen, Ordering::SeqCst, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let slot_for_task = Arc::clone(&slot);
        let abort_handle = if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
            rt_handle
                .spawn(async move {
                    run_single_account_pump_loop(host_weak, slot_for_task, next_gen).await;
                })
                .abort_handle()
        } else {
            tauri::async_runtime::spawn(async move {
                run_single_account_pump_loop(host_weak, slot_for_task, next_gen).await;
            })
            .inner()
            .abort_handle()
        };
        if let Ok(mut guard) = slot.pump_abort.lock() {
            if slot.pump_task_gen.load(Ordering::Acquire) == next_gen {
                *guard = Some(abort_handle);
            } else {
                abort_handle.abort();
            }
        };
    }

    /// Test-only constructor injecting a test [`TauriKeyVaultBackend`] (no OS keychain dialogs).
    #[cfg(test)]
    pub fn new_for_tests(data_dir: PathBuf, key_vault: Arc<TauriKeyVaultBackend>) -> Self {
        let host = Self::with_key_vault(data_dir, key_vault);
        host.idle_destroy_opt_in.store(false, Ordering::Relaxed);
        host
    }

    /// Explicitly opt in or out of 30s idle WebView destruction even when `resident_accounts == 0`.
    #[cfg(test)]
    pub fn set_idle_destroy_opt_in(&self, enabled: bool) {
        self.idle_destroy_opt_in.store(enabled, Ordering::Relaxed);
    }

    /// Mark the host as shutting down and abort any armed 30-second idle WebView destruction
    /// timer so no tray click, activation, single-instance launch, notification click, or
    /// `WindowEvent::Destroyed` callback can recreate `"main"` during graceful exit.
    #[cfg(any(desktop, test))]
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.clear_idle_destroy_exit_pending();
        #[cfg(desktop)]
        self.abort_pending_idle_timer();
    }

    /// Clear any pending idle-destroy exit flag so a missed `ExitRequested` during idle WebView
    /// destruction can never swallow a subsequent real user Quit / Cmd+Q.
    #[cfg(any(desktop, test))]
    pub fn clear_idle_destroy_exit_pending(&self) {
        self.idle_destroy_exit_pending
            .store(false, Ordering::SeqCst);
    }

    /// Whether application shutdown has been initiated.
    #[cfg(any(desktop, test))]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Whether the host currently allows arming the 30-second desktop idle WebView destruction timer.
    #[cfg(any(desktop, test))]
    pub fn should_destroy_on_idle(&self) -> bool {
        !self.is_shutting_down()
            && should_destroy_idle_webview(
                self.resident_accounts.load(Ordering::Relaxed),
                self.idle_destroy_opt_in.load(Ordering::Relaxed),
            )
    }

    fn refresh_fast_handles_from_session(
        &self,
        slot: &Arc<AccountSlot>,
        session: &AccountSession,
    ) {
        let bare = canonical_bare_jid(session.account_jid());
        let synced_seq = self.event_bus.current_seq();
        let snapshot_meta = session.export_snapshot_meta();
        let handles = AccountFastHandles {
            store: Arc::clone(session.store()),
            openpgp_status: Some(snapshot_meta.openpgp.clone()),
            snapshot_meta,
            synced_seq,
        };
        // Always lock `accounts` before `fast_handles` and verify slot identity via `Arc::ptr_eq`
        // so a removed or replaced `AccountSlot` can never resurrect or overwrite `fast_handles`.
        let Ok(accounts) = self.accounts.lock() else {
            return;
        };
        if !accounts.get(&bare).is_some_and(|cur| Arc::ptr_eq(cur, slot)) {
            return;
        }
        if let Ok(mut map) = self.fast_handles.lock() {
            map.insert(bare, handles);
        }
    }

    #[cfg(test)]
    async fn refresh_fast_handles_for_account(&self, account_jid: &str) {
        if let Some(slot) = self.get_slot(account_jid) {
            let guard = slot.session.lock().await;
            if let Some(session) = guard.as_ref() {
                self.refresh_fast_handles_from_session(&slot, session);
            }
        }
    }

    async fn build_snapshot_preferring_live(
        &self,
        account_jid: Option<&str>,
        recent_limit: usize,
    ) -> CoreResult<UiSnapshot> {
        let targets: Vec<(String, Option<Arc<AccountSlot>>)> = if let Some(target) = account_jid {
            let bare = canonical_bare_jid(target);
            let slot = self.get_slot(&bare);
            if slot.is_none()
                && !self
                    .fast_handles
                    .lock()
                    .map(|m| m.contains_key(&bare))
                    .unwrap_or(false)
            {
                return Err(CoreError::AccountNotFound(bare));
            }
            vec![(bare, slot)]
        } else {
            self.sorted_slots()
                .into_iter()
                .map(|(jid, slot)| (jid, Some(slot)))
                .collect()
        };

        let mut accounts = Vec::with_capacity(targets.len());
        let mut unread_total: u32 = 0;

        for (bare, slot_opt) in targets {
            let live_inputs = if let Some(slot) = slot_opt {
                let guard = slot.enter_command();
                // Allow an idle per-account pump loop (woken immediately by `enter_command()`)
                // up to 25ms to hand over `slot.session.lock()` ONLY to refresh fast handles and
                // clone `(store, snapshot_meta)` — NEVER holding `slot.session.lock()` across
                // SQLite I/O!
                match tokio::time::timeout(Duration::from_millis(25), slot.session.lock()).await {
                    Ok(session_guard) => {
                        let extracted = session_guard.as_ref().map(|session| {
                            self.refresh_fast_handles_from_session(&slot, session);
                            (Arc::clone(session.store()), session.export_snapshot_meta())
                        });
                        drop(session_guard);
                        drop(guard);
                        extracted
                    }
                    Err(_) => {
                        drop(guard);
                        None
                    }
                }
            } else {
                None
            };

            let (store, meta) = match live_inputs {
                Some(pair) => pair,
                None => {
                    let h = {
                        let map = self.fast_handles.lock().map_err(|_| {
                            CoreError::Internal("fast_handles lock poisoned".into())
                        })?;
                        map.get(&bare)
                            .cloned()
                            .ok_or_else(|| CoreError::AccountNotFound(bare.clone()))?
                    };
                    (h.store, h.snapshot_meta)
                }
            };
            let snap =
                build_account_snapshot_from_store(store.as_ref(), meta, recent_limit).await?;
            unread_total = unread_total.saturating_add(snap.unread_total);
            accounts.push(snap);
        }

        let generated_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Ok(UiSnapshot {
            generated_at_ms,
            unread_total,
            accounts,
        })
    }

    #[cfg(test)]
    async fn build_snapshot_from_fast_handles(
        &self,
        account_jid: Option<&str>,
        recent_limit: usize,
    ) -> CoreResult<UiSnapshot> {
        let targets: Vec<AccountFastHandles> = {
            let map = self
                .fast_handles
                .lock()
                .map_err(|_| CoreError::Internal("fast_handles lock poisoned".into()))?;
            if let Some(target) = account_jid {
                let bare = canonical_bare_jid(target);
                let Some(h) = map.get(&bare).cloned() else {
                    return Err(CoreError::AccountNotFound(bare));
                };
                vec![h]
            } else {
                let mut pairs: Vec<(String, AccountFastHandles)> =
                    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                pairs.sort_by(|a, b| a.0.cmp(&b.0));
                pairs.into_iter().map(|(_, v)| v).collect()
            }
        };

        let mut accounts = Vec::with_capacity(targets.len());
        let mut unread_total: u32 = 0;
        for h in targets {
            let snap =
                build_account_snapshot_from_store(h.store.as_ref(), h.snapshot_meta, recent_limit)
                    .await?;
            unread_total = unread_total.saturating_add(snap.unread_total);
            accounts.push(snap);
        }
        let generated_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        Ok(UiSnapshot {
            generated_at_ms,
            unread_total,
            accounts,
        })
    }

    fn store_for(&self, account_jid: &str) -> Option<Arc<dyn AccountStore>> {
        let bare = canonical_bare_jid(account_jid);
        self.fast_handles
            .lock()
            .ok()
            .and_then(|map| map.get(&bare).map(|h| Arc::clone(&h.store)))
    }

    fn openpgp_status_for(&self, account_jid: &str) -> Option<OpenPgpAccountStatus> {
        let bare = canonical_bare_jid(account_jid);
        self.fast_handles
            .lock()
            .ok()
            .and_then(|map| map.get(&bare).and_then(|h| h.openpgp_status.clone()))
    }

    #[cfg(test)]
    fn fast_handles_for(&self, account_jid: &str) -> Option<AccountFastHandles> {
        let bare = canonical_bare_jid(account_jid);
        self.fast_handles
            .lock()
            .ok()
            .and_then(|map| map.get(&bare).cloned())
    }

    /// Execute pure-local vault & SQLite commands WITHOUT acquiring any account session mutex
    /// or cloning `AccountSnapshotMeta`, so UI reads (`ListSecondaryKeys`, `GetOpenPgpStatus`,
    /// `LoadMessages`, `SearchMessages`, `ListBookmarks { cache_only: true }`,
    /// `GetCachedAvatars`, `FetchAvatar { cache_only: true }`, `SetDraft`) never stall behind
    /// slow server IQs (`ListServerPublishedKeys`, `FetchMam`, `DiscoverPeerKeys`, `Connect`).
    async fn try_dispatch_local_fast_path(&self, cmd: &CoreCommand) -> Option<CoreResult<Value>> {
        match cmd {
            CoreCommand::ListSecondaryKeys { account_jid } => {
                let status = self.openpgp_status_for(account_jid)?;
                Some(serde_json::to_value(status.secondary_keys).map_err(CoreError::from))
            }
            CoreCommand::GetOpenPgpStatus { account_jid } => {
                let status = self.openpgp_status_for(account_jid)?;
                Some(serde_json::to_value(status).map_err(CoreError::from))
            }
            CoreCommand::LoadMessages {
                account_jid,
                conversation_jid,
                before_timestamp_ms,
                before_id,
                limit,
            } => {
                let store = self.store_for(account_jid)?;
                let query = MessagePageQuery {
                    conversation_jid: canonical_bare_jid(conversation_jid),
                    before_timestamp_ms: *before_timestamp_ms,
                    before_id: before_id.clone(),
                    limit: *limit,
                };
                let res = store
                    .list_messages(&query)
                    .await
                    .map_err(CoreError::from)
                    .and_then(|msgs| serde_json::to_value(msgs).map_err(CoreError::from));
                Some(res)
            }
            CoreCommand::SearchMessages {
                account_jid,
                query,
                conversation_jid,
                limit,
            } => {
                let store = self.store_for(account_jid)?;
                let conv = conversation_jid.as_deref().map(canonical_bare_jid);
                let res = store
                    .search_messages(query, conv.as_deref(), *limit)
                    .await
                    .map_err(CoreError::from)
                    .and_then(|msgs| serde_json::to_value(msgs).map_err(CoreError::from));
                Some(res)
            }
            CoreCommand::ListBookmarks {
                account_jid,
                cache_only: true,
            } => {
                let store = self.store_for(account_jid)?;
                let res = store
                    .list_bookmarks()
                    .await
                    .map_err(CoreError::from)
                    .and_then(|bms| serde_json::to_value(bms).map_err(CoreError::from));
                Some(res)
            }
            CoreCommand::SetDraft {
                account_jid,
                conversation_jid,
                draft_text,
                is_groupchat: _,
            } => {
                let store = self.store_for(account_jid)?;
                let bare = canonical_bare_jid(conversation_jid);
                let normalized = draft_text.as_ref().filter(|s| !s.is_empty()).cloned();
                // `set_conversation_draft` only updates an existing conversation row; when no
                // row existed yet (`Ok(false)`), fall through to `AccountSession` so `is_groupchat`
                // creates the row with the right `ConversationKind`.
                match store
                    .set_conversation_draft(&bare, normalized.as_deref())
                    .await
                {
                    Ok(true) => Some(Ok(json!({ "conversationJid": bare, "draftText": normalized }))),
                    Ok(false) => None,
                    Err(err) => Some(Err(CoreError::from(err))),
                }
            }
            CoreCommand::GetCachedAvatars { account_jid, jids } => {
                let store = self.store_for(account_jid)?;
                let res = yakyu_core::session::get_cached_avatars_from_store(store.as_ref(), jids)
                    .await
                    .and_then(|val| serde_json::to_value(val).map_err(CoreError::from));
                Some(res)
            }
            CoreCommand::FetchAvatar {
                account_jid,
                jid,
                cache_only: true,
                force: false,
            } => {
                let store = self.store_for(account_jid)?;
                let target_key = jid.trim().to_ascii_lowercase();
                let bare = canonical_bare_jid(jid);
                let cache_key = if target_key.contains('/') {
                    target_key
                } else {
                    bare.clone()
                };
                let res: CoreResult<Value> = async {
                    if let Some(raw) = store.get_kv(KV_NS_AVATAR_CACHE, &cache_key).await? {
                        if let Ok(val) = serde_json::from_slice::<Value>(&raw) {
                            if val.get("cachedMissAtMs").is_some() {
                                return Ok(json!({ "jid": cache_key, "avatar": null }));
                            }
                            return Ok(val);
                        }
                    }
                    Ok(json!({ "jid": cache_key, "avatar": null }))
                }
                .await;
                Some(res)
            }
            _ => None,
        }
    }

    fn attach_trust_context(
        &self,
        net_cfg: &mut yakyu_core::NativeTransportConfig,
        account_jid: &str,
        window_label: &str,
        approval_challenge: Option<String>,
    ) {
        net_cfg.trust_context = Some(yakyu_core::trust::NativeTlsTrustContext {
            account_jid: account_jid.to_owned(),
            domain: net_cfg.domain.clone(),
            window_label: window_label.to_owned(),
            approval_challenge,
            store: Arc::clone(&self.trusted_certs),
            reviews: Arc::clone(&self.pending_cert_reviews),
        });
    }

    /// Return the latest refused certificate review for `account` bound to `window_label`.
    pub fn get_certificate_review(
        &self,
        window_label: &str,
        account: &str,
    ) -> Result<Option<yakyu_core::trust::ReviewSummary>, String> {
        Ok(self
            .pending_cert_reviews
            .review_summary_for(account, window_label))
    }

    /// Approve the active refused certificate challenge for `account` in `window_label` when
    /// `fingerprint` matches the presented SPKI SHA-256 digest (nothing is persisted yet).
    pub fn trust_certificate(
        &self,
        window_label: &str,
        account: &str,
        challenge: &str,
        fingerprint: &str,
    ) -> Result<(), String> {
        self.pending_cert_reviews
            .approve(account, window_label, challenge, fingerprint)
    }

    /// Withdraw either a specific challenge or all pending certificate reviews/approvals for `account`.
    pub fn withdraw_certificate_review(
        &self,
        account: &str,
        challenge: Option<&str>,
    ) -> Result<(), String> {
        match challenge {
            Some(c) => self.pending_cert_reviews.withdraw(account, c),
            None => self.pending_cert_reviews.withdraw_all(account),
        }
        Ok(())
    }

    /// Return the account's persisted trusted certificate/SPKI pin summary, failing closed on storage errors.
    pub fn get_trusted_certificate(
        &self,
        account: &str,
    ) -> Result<Option<yakyu_core::trust::TrustedSummary>, String> {
        self.trusted_certs.get_summary(account)
    }

    /// Forget the account's persisted trusted certificate/SPKI pin and clear pending reviews.
    pub fn forget_trusted_certificate(&self, account: &str) -> Result<(), String> {
        self.trusted_certs
            .forget(account, &self.pending_cert_reviews)
    }

    /// Dispatch a parsed `CoreCommand` to its isolated per-account [`AccountSession`], wiring
    /// `CoreCommand::AddAccount` to Tauri's [`TauriKeyVaultBackend`] for zero-migration
    /// OpenPGP key continuity (`<app_data>/openpgp/<sanitized_jid>.tsk.asc` + OS keychain).
    #[allow(dead_code)]
    pub async fn dispatch_command(&self, cmd: CoreCommand) -> CoreResult<Value> {
        self.dispatch_command_with_window(cmd, None).await
    }

    /// Like [`Self::dispatch_command`], binding any interactive TLS certificate review or
    /// approval consumption to `window_label` (defaulting to [`MAIN_WINDOW_LABEL`]).
    pub async fn dispatch_command_with_window(
        &self,
        cmd: CoreCommand,
        window_label: Option<&str>,
    ) -> CoreResult<Value> {
        let effective_window = window_label.unwrap_or(MAIN_WINDOW_LABEL);
        // Fast path: pure local vault & SQLite commands bypass every session mutex completely
        // so UI reads/drafts never block behind slow network IQs!
        if let Some(fast_res) = self.try_dispatch_local_fast_path(&cmd).await {
            return fast_res;
        }

        // Lock-free per-account connection verification / wake nudge: wakes ONLY the target
        // account's sleeping reconnect backoff or arms/clamps a short-timeout liveness probe
        // without disrupting sibling accounts.
        if let CoreCommand::VerifyConnection {
            account_jid,
            force_ping,
        } = &cmd
        {
            let bare = canonical_bare_jid(account_jid);
            let nudged = self.nudge_single_account(&bare, "verify_connection", *force_ping);
            return Ok(json!({ "ok": true, "accountJid": bare, "nudged": nudged }));
        }

        // 3-phase prepare + dial-outside-lock for `CoreCommand::AddAccount`:
        // Phase 1 opens SQLite (`spawn_blocking`) and unlocks OpenPGP keys off-lock.
        // Phase 2 inserts the isolated `AccountSlot` and populates `fast_handles` immediately
        // so local reads (`ListSecondaryKeys`, `LoadMessages`, `GetOpenPgpStatus`) never block.
        // Phase 3 (when `auto_connect`) dials TCP/TLS completely off-lock before attaching.
        if let CoreCommand::AddAccount { mut config } = cmd {
            let bare_pre = canonical_bare_jid(&config.jid);
            let gen_before = self.disconnect_generation(&bare_pre);
            let auto_connect = config.auto_connect;
            let dir = config
                .data_dir
                .clone()
                .unwrap_or_else(|| self.data_dir.to_string_lossy().into_owned());
            config.data_dir = Some(dir.clone());
            let dir_buf = PathBuf::from(&dir);
            let vault: Arc<dyn KeyVaultBackend> = self.key_vault.clone();
            let (bare, session) = YakyuRuntime::prepare_native_session_with_vault(
                config,
                dir_buf,
                vault,
                self.event_bus.clone(),
            )
            .await?;

            if self.disconnect_generation(&bare) != gen_before {
                return Err(CoreError::NotConnected(format!(
                    "addAccount cancelled by disconnect/remove for {bare}"
                )));
            }
            let dial_cfg = if auto_connect {
                let mut cfg = yakyu_core::runtime::build_native_transport_config(&session)?;
                self.attach_trust_context(&mut cfg, &bare, effective_window, None);
                Some(cfg)
            } else {
                None
            };
            let slot = self.insert_slot(bare.clone(), session);

            let Some(net_cfg) = dial_cfg else {
                return Ok(json!({ "accountJid": bare }));
            };

            let transport = yakyu_core::NativeTcpTransport::connect(&net_cfg)
                .await
                .map_err(CoreError::from)?;
            if self.disconnect_generation(&bare) != gen_before {
                return Err(CoreError::NotConnected(format!(
                    "connect cancelled by disconnect for {bare}"
                )));
            }
            let _guard = slot.enter_command();
            let result = {
                let mut session_guard = slot.session.lock().await;
                if self.disconnect_generation(&bare) != gen_before {
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                let session = session_guard
                    .as_mut()
                    .ok_or_else(|| CoreError::AccountNotFound(bare.clone()))?;
                if session.is_connected() {
                    self.refresh_fast_handles_from_session(&slot, session);
                    return Ok(json!({ "accountJid": bare }));
                }
                let attach_res = tokio::time::timeout(
                    ATTACH_BOOTSTRAP_TIMEOUT,
                    yakyu_core::runtime::attach_and_bootstrap_native_session(session, transport),
                )
                .await;
                let res = match attach_res {
                    Ok(inner) => inner.map(|()| json!({ "accountJid": bare })),
                    Err(_elapsed) => {
                        session.drop_dead_connection_preserving_sm().await;
                        Err(CoreError::Internal(format!(
                            "attach/bootstrap timed out after {}s for {bare}",
                            ATTACH_BOOTSTRAP_TIMEOUT.as_secs()
                        )))
                    }
                };
                if self.disconnect_generation(&bare) != gen_before {
                    let _ = session.disconnect().await;
                    self.refresh_fast_handles_from_session(&slot, session);
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                self.refresh_fast_handles_from_session(&slot, session);
                if res.is_ok() {
                    self.register_connected_account(&bare);
                }
                res
            };
            return result;
        }

        // 3-phase upload-outside-lock for `CoreCommand::UploadFile`:
        // Phase 1 base64-decodes and (optionally) AES-GCM encrypts on `spawn_blocking`.
        // Phase 2 acquires ONLY this account's `slot.session` lock for the short XEP-0363 IQ.
        // Phase 3 performs the HTTP PUT transfer completely outside every lock.
        if let CoreCommand::UploadFile {
            account_jid,
            filename,
            content_type,
            data_base64,
            encrypt_aesgcm,
            upload_service_jid,
        } = cmd
        {
            let fname = filename.clone();
            let ct = content_type.clone();
            let prepared = tokio::task::spawn_blocking(move || {
                prepare_upload_payload(&fname, &ct, &data_base64, encrypt_aesgcm)
            })
            .await
            .map_err(|e| CoreError::Internal(format!("upload prepare task failed: {e}")))??;
            let size = prepared.size();
            let upload_ct = prepared.upload_content_type.clone();
            let bare = canonical_bare_jid(&account_jid);
            let slot = self.require_slot(&bare)?;

            let (slot_val, allow_loopback) = {
                let _guard = slot.enter_command();
                let mut session_guard = slot.session.lock().await;
                let session = session_guard
                    .as_mut()
                    .ok_or_else(|| CoreError::AccountNotFound(bare.clone()))?;
                let allow_loopback = session.allows_loopback_upload();
                let rx_before = session.inbound_frame_count();
                let out = Box::pin(session.execute_command(CoreCommand::RequestUploadSlot {
                    account_jid: bare.clone(),
                    filename: prepared.filename.clone(),
                    size,
                    content_type: upload_ct,
                    upload_service_jid,
                    suggested_retention_seconds: None,
                }))
                .await;
                let out = match out {
                    Ok(v) => v,
                    Err(err) => {
                        self.refresh_fast_handles_from_session(&slot, session);
                        return Err(err);
                    }
                };
                if session.is_connected() && session.inbound_frame_count() > rx_before {
                    self.record_keepalive_activity(&bare);
                }
                (out, allow_loopback)
            };

            let put_url = slot_val
                .get("putUrl")
                .and_then(Value::as_str)
                .ok_or_else(|| CoreError::Internal("upload slot response missing putUrl".into()))?
                .to_owned();
            let get_url = slot_val
                .get("getUrl")
                .and_then(Value::as_str)
                .ok_or_else(|| CoreError::Internal("upload slot response missing getUrl".into()))?
                .to_owned();
            let put_headers: HashMap<String, String> = slot_val
                .get("headers")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                        .collect()
                })
                .unwrap_or_default();

            let res = yakyu_core::session::complete_native_upload_put_with_options(
                prepared,
                &put_url,
                &get_url,
                &put_headers,
                allow_loopback,
            )
            .await?;
            return serde_json::to_value(res).map_err(CoreError::from);
        }

        // 3-phase dial-outside-lock for `CoreCommand::Connect` so DNS/TCP/TLS connect
        // NEVER stalls sibling accounts or local IPC commands!
        if let CoreCommand::Connect {
            ref account_jid,
            ref certificate_approval,
        } = cmd
        {
            enum ConnectPlan {
                AlreadyConnected(Value),
                Dial(yakyu_core::NativeTransportConfig),
            }
            let bare = canonical_bare_jid(account_jid);
            if certificate_approval.is_none() {
                self.pending_cert_reviews.withdraw_all(&bare);
            }
            let slot = self.require_slot(&bare)?;
            let gen_before = self.disconnect_generation(&bare);
            let plan = {
                let _guard = slot.enter_command();
                let session_guard = slot.session.lock().await;
                let acc = session_guard
                    .as_ref()
                    .ok_or_else(|| CoreError::AccountNotFound(bare.clone()))?;
                if acc.is_connected() {
                    self.refresh_fast_handles_from_session(&slot, acc);
                    if self.disconnect_generation(&bare) == gen_before {
                        self.register_connected_account(&bare);
                    }
                    ConnectPlan::AlreadyConnected(json!({
                        "connected": true,
                        "accountJid": acc.account_jid(),
                        "boundJid": acc.bound_jid(),
                        "status": acc.status(),
                    }))
                } else {
                    let mut cfg = yakyu_core::runtime::build_native_transport_config(acc)?;
                    self.attach_trust_context(
                        &mut cfg,
                        &bare,
                        effective_window,
                        certificate_approval.clone(),
                    );
                    ConnectPlan::Dial(cfg)
                }
            };
            let net_cfg = match plan {
                ConnectPlan::AlreadyConnected(val) => return Ok(val),
                ConnectPlan::Dial(cfg) => cfg,
            };
            let transport = yakyu_core::NativeTcpTransport::connect(&net_cfg)
                .await
                .map_err(CoreError::from)?;
            if self.disconnect_generation(&bare) != gen_before {
                return Err(CoreError::NotConnected(format!(
                    "connect cancelled by disconnect for {bare}"
                )));
            }
            let _guard = slot.enter_command();
            let result = {
                let mut session_guard = slot.session.lock().await;
                if self.disconnect_generation(&bare) != gen_before {
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                let session = session_guard
                    .as_mut()
                    .ok_or_else(|| CoreError::AccountNotFound(bare.clone()))?;
                if session.is_connected() {
                    // Concurrent Connect already succeeded; drop duplicate transport cleanly.
                    self.refresh_fast_handles_from_session(&slot, session);
                    return Ok(json!({ "connected": true, "accountJid": bare }));
                }
                let attach_res = tokio::time::timeout(
                    ATTACH_BOOTSTRAP_TIMEOUT,
                    yakyu_core::runtime::attach_and_bootstrap_native_session(session, transport),
                )
                .await;
                let res = match attach_res {
                    Ok(inner) => inner.map(|()| json!({ "connected": true, "accountJid": bare })),
                    Err(_elapsed) => {
                        session.drop_dead_connection_preserving_sm().await;
                        Err(CoreError::Internal(format!(
                            "attach/bootstrap timed out after {}s for {bare}",
                            ATTACH_BOOTSTRAP_TIMEOUT.as_secs()
                        )))
                    }
                };
                if self.disconnect_generation(&bare) != gen_before {
                    let _ = session.disconnect().await;
                    self.refresh_fast_handles_from_session(&slot, session);
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                self.refresh_fast_handles_from_session(&slot, session);
                if res.is_ok() {
                    self.register_connected_account(&bare);
                }
                res
            };
            return result;
        }

        // RemoveAccount: suppress auto-reconnect, evict fast handles & slot, and purge
        // SQLite files off-thread via `spawn_blocking` without stalling sibling accounts!
        if let CoreCommand::RemoveAccount {
            account_jid,
            purge_data,
            preserve_openpgp_keys,
            invalidate_fast_token,
        } = cmd
        {
            let bare = canonical_bare_jid(&account_jid);
            self.mark_user_disconnected(&bare);
            let (removed_slot, remaining_count) = if let Ok(mut map) = self.accounts.lock() {
                let removed = map.remove(&bare);
                if let Ok(mut fh) = self.fast_handles.lock() {
                    fh.remove(&bare);
                }
                (removed, map.len())
            } else {
                if let Ok(mut fh) = self.fast_handles.lock() {
                    fh.remove(&bare);
                }
                (None, 0)
            };
            self.account_registry_epoch.fetch_add(1, Ordering::SeqCst);
            self.resident_accounts
                .store(remaining_count, Ordering::Relaxed);

            let had_slot = removed_slot.is_some();
            let result = if let Some(slot) = removed_slot {
                slot.abort_pump_task();
                let _guard = slot.enter_command();
                let owned_sess = {
                    let mut session_guard = slot.session.lock().await;
                    session_guard.take()
                };
                // Re-evict `fast_handles` after taking `owned_sess` (unless a replacement slot
                // has already been installed) so any `Arc<dyn AccountStore>` clone is dropped
                // before `remove_and_purge_session` deletes SQLite files.
                if let Ok(accounts) = self.accounts.lock() {
                    if !accounts
                        .get(&bare)
                        .is_some_and(|cur| !Arc::ptr_eq(cur, &slot))
                    {
                        if let Ok(mut map) = self.fast_handles.lock() {
                            map.remove(&bare);
                        }
                    }
                }
                if let Some(sess) = owned_sess {
                    yakyu_core::runtime::remove_and_purge_session(
                        sess,
                        Some(self.data_dir.clone()),
                        purge_data,
                        preserve_openpgp_keys,
                        invalidate_fast_token,
                    )
                    .await
                } else if purge_data {
                    yakyu_core::runtime::purge_orphaned_account_data(
                        &bare,
                        Some(self.data_dir.clone()),
                        preserve_openpgp_keys,
                    )
                    .await
                } else {
                    Err(CoreError::AccountNotFound(bare.clone()))
                }
            } else if purge_data {
                yakyu_core::runtime::purge_orphaned_account_data(
                    &bare,
                    Some(self.data_dir.clone()),
                    preserve_openpgp_keys,
                )
                .await
            } else {
                Err(CoreError::AccountNotFound(bare.clone()))
            };

            if had_slot || result.is_ok() {
                self.remove_account_state(&bare);
                let new_total = self
                    .unread_tracker
                    .lock()
                    .map(|mut tracker| tracker.remove_account(&bare))
                    .unwrap_or(0);
                self.unread_total.store(new_total, Ordering::Relaxed);
            }
            if result.is_ok() && purge_data && !preserve_openpgp_keys {
                let vault = Arc::clone(&self.key_vault);
                let bare_for_err = bare.clone();
                match tokio::task::spawn_blocking(move || vault.forget(&bare)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        return Err(CoreError::OpenPgp(format!(
                            "failed to forget persisted OpenPGP key for {bare_for_err}: {err:#}"
                        )));
                    }
                    Err(err) => {
                        return Err(CoreError::Internal(format!(
                            "key_vault.forget task join error during account purge for {bare_for_err}: {err}"
                        )));
                    }
                }
            }
            return result;
        }

        if let CoreCommand::ListAccounts = cmd {
            let slots = self.sorted_slots();
            let mut items = Vec::with_capacity(slots.len());
            for (jid, slot) in slots {
                if let Ok(guard) = slot.session.try_lock() {
                    if let Some(sess) = guard.as_ref() {
                        items.push(json!({
                            "accountJid": sess.account_jid(),
                            "boundJid": sess.bound_jid(),
                            "status": sess.status(),
                        }));
                        continue;
                    }
                }
                if let Ok(map) = self.fast_handles.lock() {
                    if let Some(h) = map.get(&jid) {
                        items.push(json!({
                            "accountJid": h.snapshot_meta.account_jid,
                            "boundJid": h.snapshot_meta.bound_jid,
                            "status": h.snapshot_meta.status,
                        }));
                    }
                }
            }
            return Ok(Value::Array(items));
        }

        if let CoreCommand::GetSnapshot {
            account_jid,
            recent_messages_limit,
        } = cmd
        {
            let snap = self
                .build_snapshot_preferring_live(
                    account_jid.as_deref(),
                    recent_messages_limit.unwrap_or(DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT),
                )
                .await?;
            self.event_bus.emit(CoreEvent::SnapshotReady {
                snapshot: snap.clone(),
            });
            return serde_json::to_value(snap).map_err(CoreError::from);
        }

        let should_refresh_handles = command_mutates_snapshot_meta(&cmd);
        let is_disconnect = matches!(&cmd, CoreCommand::Disconnect { .. });
        let delete_conv_after = match &cmd {
            CoreCommand::DeleteConversation {
                account_jid,
                conversation_jid,
            } => Some((
                canonical_bare_jid(account_jid),
                canonical_bare_jid(conversation_jid),
            )),
            _ => None,
        };
        let bare = yakyu_core::runtime::command_account_jid(&cmd)
            .map(|j| canonical_bare_jid(&j))
            .ok_or_else(|| CoreError::InvalidArgument("command missing accountJid".into()))?;

        // Suppress auto-reconnect BEFORE disconnecting so the account's pump loop can never
        // race to reconnect an account the user explicitly disconnected.
        if is_disconnect {
            self.mark_user_disconnected(&bare);
        }

        let slot = self.require_slot(&bare)?;
        let _guard = slot.enter_command();
        let result = {
            let mut session_guard = slot.session.lock().await;
            let session = session_guard
                .as_mut()
                .ok_or_else(|| CoreError::AccountNotFound(bare.clone()))?;
            let rx_before = session.inbound_frame_count();
            let out = Box::pin(session.execute_command(cmd)).await;
            if let Err(ref err) = out {
                self.event_bus.emit(CoreEvent::Error {
                    account_jid: Some(bare.clone()),
                    code: err.code().to_string(),
                    message: err.to_string(),
                });
            }
            if should_refresh_handles || out.is_err() {
                self.refresh_fast_handles_from_session(&slot, session);
            }
            if out.is_ok() {
                if !is_disconnect && session.is_connected() && session.inbound_frame_count() > rx_before
                {
                    self.record_keepalive_activity(&bare);
                }
                if is_disconnect {
                    self.mark_user_disconnected(&bare);
                }
            }
            out
        };

        if result.is_ok() {
            if let Some((acc, conv)) = delete_conv_after {
                let new_total = self
                    .unread_tracker
                    .lock()
                    .map(|mut tracker| tracker.remove_conversation(&acc, &conv))
                    .unwrap_or_else(|_| self.unread_total.load(Ordering::Relaxed));
                self.unread_total.store(new_total, Ordering::Relaxed);
            }
        }
        result
    }

    /// Register the desktop callback re-attaching platform window hooks (`CloseRequested`,
    /// title, Linux loopback proxy bypass) whenever `ensure_main_window` recreates the WebView.
    #[cfg(desktop)]
    pub fn set_window_created_hook<F>(&self, hook: F)
    where
        F: Fn(&tauri::WebviewWindow) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.window_created_hook.lock() {
            *guard = Some(Arc::new(hook));
        }
    }

    /// Spawn the background `CoreEvent` forwarder and enable independent per-account XMPP pump
    /// tasks for every connected/reconnecting account. Idempotent — calling more than once is a no-op.
    pub fn start_background_tasks(self: &Arc<Self>, app: AppHandle) {
        if self.background_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.self_weak.set(Arc::downgrade(self));

        // 1. EventBus consumer: streams JSON `CoreEvent`s to the active WebView, keeps
        //    unread counters + Dock/Tray badges synchronized, and posts native desktop OS
        //    notifications with already-decrypted OpenPGP previews while hidden or headless.
        let host_for_events = Arc::clone(self);
        let app_for_events = app.clone();
        let mut sub = self.event_bus.subscribe_sequenced();
        tauri::async_runtime::spawn(async move {
            while let Some((ev_seq, event)) = sub.next().await {
                host_for_events.handle_core_event(&app_for_events, ev_seq, &event);
            }
        });

        // 2. Spawn independent per-account pump tasks for any accounts already desired-connected.
        let desired_jids: Vec<String> = self
            .account_states
            .lock()
            .map(|map| {
                map.iter()
                    .filter(|(_, st)| st.backoff.should_reconnect())
                    .map(|(jid, _)| jid.clone())
                    .collect()
            })
            .unwrap_or_default();
        for jid in desired_jids {
            self.ensure_account_pump_running(&jid);
        }
    }

    /// Synchronize cached lock-free `fast_handles` metadata from a sequenced [`CoreEvent`],
    /// skipping any stale event with `ev_seq <= handles.synced_seq` that was already subsumed
    /// by a newer `refresh_fast_handles_from_runtime` export (e.g. a queued pre-reconnect
    /// `ConnectionChanged(Disconnected)` arriving after an SM-resume reconnect).
    fn apply_event_to_fast_handles(&self, ev_seq: u64, event: &CoreEvent) {
        match event {
            CoreEvent::OpenPgpStatusChanged {
                account_jid,
                status,
            } => {
                let bare = canonical_bare_jid(account_jid);
                if let Ok(mut map) = self.fast_handles.lock() {
                    if let Some(handles) = map.get_mut(&bare) {
                        if ev_seq <= handles.synced_seq {
                            return;
                        }
                        handles.openpgp_status = Some(status.clone());
                        handles.snapshot_meta.apply_event(event);
                    }
                }
            }
            CoreEvent::TrustStateChanged {
                account_jid,
                verdict,
                ..
            } => {
                let bare = canonical_bare_jid(account_jid);
                if let Ok(mut map) = self.fast_handles.lock() {
                    if let Some(handles) = map.get_mut(&bare) {
                        if ev_seq <= handles.synced_seq {
                            return;
                        }
                        if let Some(ref mut status) = handles.openpgp_status {
                            status.trust_verdict = verdict.clone();
                        }
                        handles.snapshot_meta.apply_event(event);
                    }
                }
            }
            CoreEvent::ConnectionChanged { account_jid, .. }
            | CoreEvent::ConversationUpdated { account_jid, .. }
            | CoreEvent::PeerKeysUpdated { account_jid, .. }
            | CoreEvent::PresenceUpdated { account_jid, .. }
            | CoreEvent::MucJoining { account_jid, .. }
            | CoreEvent::MucJoined { account_jid, .. }
            | CoreEvent::MucOccupantUpdated { account_jid, .. }
            | CoreEvent::MucLeft { account_jid, .. }
            | CoreEvent::MucSubjectChanged { account_jid, .. }
            | CoreEvent::SubscriptionRequested { account_jid, .. }
            | CoreEvent::MucInvitationReceived { account_jid, .. }
            | CoreEvent::IgnoredUsersUpdated { account_jid, .. }
            | CoreEvent::ServerCapabilitiesUpdated { account_jid, .. } => {
                let bare = canonical_bare_jid(account_jid);
                if let Ok(mut map) = self.fast_handles.lock() {
                    if let Some(handles) = map.get_mut(&bare) {
                        if ev_seq <= handles.synced_seq {
                            return;
                        }
                        handles.snapshot_meta.apply_event(event);
                    }
                }
            }
            _ => {}
        }
    }

    fn sync_unread_badge_if_changed(&self, app: &AppHandle, total: u32) {
        let next = u64::from(total);
        if self.last_synced_badge_total.swap(next, Ordering::Relaxed) != next {
            sync_unread_badge(app, total);
        }
    }

    fn handle_core_event(&self, app: &AppHandle, ev_seq: u64, event: &CoreEvent) {
        match event {
            CoreEvent::SnapshotReady { snapshot } => {
                // SnapshotReady may represent either a single-account refresh or a full
                // multi-account hydration: update per-account unread entries without clobbering
                // sibling accounts or overwriting `resident_accounts`.
                let total = self
                    .unread_tracker
                    .lock()
                    .map(|mut tracker| {
                        for acc in &snapshot.accounts {
                            let convs = acc
                                .conversations
                                .iter()
                                .map(|c| (c.record.jid.as_str(), c.record.unread_count));
                            let _ = tracker.apply_account_snapshot(
                                &acc.account_jid,
                                convs,
                                acc.unread_total,
                            );
                        }
                        tracker.total()
                    })
                    .unwrap_or(snapshot.unread_total);
                self.unread_total.store(total, Ordering::Relaxed);
                self.sync_unread_badge_if_changed(app, total);
            }
            CoreEvent::ConversationUpdated {
                account_jid,
                conversation,
            } => {
                let total = self
                    .unread_tracker
                    .lock()
                    .map(|mut tracker| {
                        tracker.update_conversation(
                            account_jid,
                            &conversation.record.jid,
                            conversation.record.unread_count,
                        )
                    })
                    .unwrap_or_else(|_| self.unread_total.load(Ordering::Relaxed));
                self.unread_total.store(total, Ordering::Relaxed);
                self.sync_unread_badge_if_changed(app, total);
            }
            CoreEvent::Notification(payload) => {
                let total = self
                    .unread_tracker
                    .lock()
                    .map(|mut tracker| {
                        tracker.update_account_notification(
                            &payload.account_jid,
                            payload.unread_total,
                        )
                    })
                    .unwrap_or(payload.unread_total);
                self.unread_total.store(total, Ordering::Relaxed);
                self.sync_unread_badge_if_changed(app, total);

                #[cfg(desktop)]
                {
                    let idle_hidden_or_destroyed = self
                        .idle
                        .lock()
                        .map(|ctrl| ctrl.is_destroyed() || ctrl.is_hidden_pending_destroy())
                        .unwrap_or(false);

                    let deliver_natively = match app.get_webview_window(MAIN_WINDOW_LABEL) {
                        None => should_post_native_notification(
                            false,
                            idle_hidden_or_destroyed,
                            false,
                            false,
                            false,
                        ),
                        Some(window) => {
                            let is_visible = window.is_visible().unwrap_or(false);
                            let is_minimized = window.is_minimized().unwrap_or(false);
                            let is_focused = window.is_focused().unwrap_or(false);
                            should_post_native_notification(
                                true,
                                idle_hidden_or_destroyed,
                                is_visible,
                                is_minimized,
                                is_focused,
                            )
                        }
                    };

                    if deliver_natively {
                        let payload_owned = payload.clone();
                        tauri::async_runtime::spawn_blocking(move || {
                            if let Err(err) =
                                crate::notifications::post_core_notification(&payload_owned)
                            {
                                tracing::warn!(
                                    error = %err,
                                    account = %payload_owned.account_jid,
                                    "yakyu-core: failed to post native OS notification"
                                );
                            }
                        });
                    }
                }
            }
            _ => {}
        }

        self.apply_event_to_fast_handles(ev_seq, event);

        if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
            if let Ok(json) = serde_json::to_string(event) {
                let _ = window.emit(CORE_EVENT_NAME, json);
            }
        }
    }

    /// Cancel any active reconnect backoff timers and trigger an immediate keepalive liveness
    /// check on live connections across ALL desired-connected accounts (called on OS sleep/wake,
    /// activation after wake, or system network change).
    pub fn nudge_reconnect(&self, reason: &str) {
        self.nudge_reconnect_inner(reason, true);
    }

    /// Wake a single account's sleeping reconnect backoff or (when `force_ping`) arm/clamp a
    /// fast [`VERIFY_PING_TIMEOUT`] liveness probe WITHOUT disrupting sibling accounts.
    pub fn nudge_single_account(&self, account_jid: &str, reason: &str, force_ping: bool) -> bool {
        let canonical = canonical_bare_jid(account_jid);
        let now = Instant::now();
        let mut nudged = false;

        if let Ok(mut map) = self.account_states.lock() {
            if let Some(state) = map.get_mut(&canonical) {
                if state.backoff.should_reconnect() {
                    if !state.live_connected {
                        state.in_flight_dial_gen = None;
                        state.next_retry_at = Some(now);
                        nudged = true;
                    } else if force_ping {
                        if let Some(dl) = state.pending_ping_deadline {
                            state.pending_ping_deadline = Some(dl.min(now + VERIFY_PING_TIMEOUT));
                        } else {
                            state.ping_due_now = true;
                        }
                        nudged = true;
                    }
                }
            }
        }

        if nudged {
            tracing::info!(
                account = %canonical,
                reason,
                force_ping,
                "yakyu-core: single-account verify/wake nudge triggered"
            );
            self.ensure_account_pump_running(&canonical);
        }
        nudged
    }

    fn nudge_reconnect_inner(&self, reason: &str, force_ping: bool) {
        let now = Instant::now();
        let mut nudged_reconnecting = 0usize;
        let mut nudged_connected = 0usize;
        let mut nudged_jids: Vec<String> = Vec::new();

        if let Ok(mut map) = self.account_states.lock() {
            for (jid, state) in map.iter_mut() {
                if !state.backoff.should_reconnect() {
                    continue;
                }
                if !state.live_connected {
                    // Cancel any stale dial on an old network interface so a fresh dial spawns now.
                    state.in_flight_dial_gen = None;
                    state.next_retry_at = Some(now);
                    nudged_reconnecting += 1;
                    nudged_jids.push(jid.clone());
                } else if force_ping {
                    if let Some(dl) = state.pending_ping_deadline {
                        state.pending_ping_deadline = Some(dl.min(now + VERIFY_PING_TIMEOUT));
                    } else {
                        state.ping_due_now = true;
                    }
                    nudged_connected += 1;
                    nudged_jids.push(jid.clone());
                }
            }
        }

        if nudged_reconnecting > 0 || nudged_connected > 0 {
            tracing::info!(
                reason,
                nudged_reconnecting,
                nudged_connected,
                "yakyu-core: wake/network nudge triggered immediate reconnect/keepalive check"
            );
            self.nudge_tx.send_modify(|seq| *seq = seq.wrapping_add(1));
            for jid in nudged_jids {
                self.ensure_account_pump_running(&jid);
            }
        }
    }

    /// Snapshot the pump schedule state for one account.
    fn snapshot_single_account_state(&self, account_jid: &str) -> Option<AccountPumpState> {
        let canonical = canonical_bare_jid(account_jid);
        self.account_states
            .lock()
            .ok()
            .and_then(|map| map.get(&canonical).cloned())
    }

    /// Process one already-polled XMPP event on `session` uncancellably.
    /// Returns `true` if the session remains connected, or `false` if reconnect was scheduled.
    async fn process_polled_event(
        &self,
        slot: &Arc<AccountSlot>,
        session: &mut AccountSession,
        account_jid: &str,
        res: CoreResult<Option<yakyu_core::runtime::XmppEvent>>,
    ) -> bool {
        match res {
            Ok(Some(xmpp_event)) => {
                let mutates_snapshot_meta = event_mutates_snapshot_meta(&xmpp_event);
                self.record_keepalive_activity(account_jid);
                let process_res = Box::pin(session.process_xmpp_event(xmpp_event)).await;
                match process_res {
                    Ok(()) => {
                        if mutates_snapshot_meta || !session.is_connected() {
                            self.refresh_fast_handles_from_session(slot, session);
                        }
                        if !session.is_connected() {
                            self.handle_unexpected_disconnect(
                                account_jid,
                                "XMPP session transitioned to disconnected",
                            );
                            return false;
                        }
                        true
                    }
                    Err(err) => {
                        tracing::warn!(
                            account = %account_jid,
                            error = %err,
                            "yakyu-core: process_xmpp_event failed"
                        );
                        self.refresh_fast_handles_from_session(slot, session);
                        if !session.is_connected() {
                            self.handle_unexpected_disconnect(account_jid, &err.to_string());
                            false
                        } else {
                            self.event_bus.emit(CoreEvent::Error {
                                account_jid: Some(account_jid.to_owned()),
                                code: err.code().to_owned(),
                                message: err.to_string(),
                            });
                            true
                        }
                    }
                }
            }
            Ok(None) => {
                session.drop_dead_connection_preserving_sm().await;
                self.refresh_fast_handles_from_session(slot, session);
                self.handle_unexpected_disconnect(account_jid, "XMPP stream closed (EOF)");
                false
            }
            Err(err) => {
                if session.is_connected() {
                    tracing::warn!(
                        account = %account_jid,
                        error = %err,
                        "yakyu-core: non-fatal poll_next_xmpp_event error while still connected"
                    );
                    self.event_bus.emit(CoreEvent::Error {
                        account_jid: Some(account_jid.to_owned()),
                        code: err.code().to_owned(),
                        message: err.to_string(),
                    });
                    true
                } else {
                    session.drop_dead_connection_preserving_sm().await;
                    self.refresh_fast_handles_from_session(slot, session);
                    self.handle_unexpected_disconnect(account_jid, &err.to_string());
                    false
                }
            }
        }
    }

    /// Execute one cooperative background bootstrap step on an already-locked `session`,
    /// closing any dead socket and persisting SM counters before scheduling exponential backoff
    /// reconnect if the session disconnected during the step.
    async fn run_background_bootstrap_step_for_session(
        &self,
        slot: &Arc<AccountSlot>,
        session: &mut AccountSession,
        account_jid: &str,
    ) -> BootstrapStepOutcome {
        let rx_before = session.inbound_frame_count();
        let step_res = session.run_next_background_bootstrap_step().await;
        let connected_after = session.is_connected();
        let rx_after = session.inbound_frame_count();
        if rx_after > rx_before {
            self.record_keepalive_activity(account_jid);
        }

        match step_res {
            Ok(did_step) => {
                if !connected_after {
                    session.drop_dead_connection_preserving_sm().await;
                    self.refresh_fast_handles_from_session(slot, session);
                    self.handle_unexpected_disconnect(
                        account_jid,
                        "XMPP session transitioned to disconnected during background bootstrap",
                    );
                    return BootstrapStepOutcome::Disconnected;
                }
                self.refresh_fast_handles_from_session(slot, session);
                if did_step {
                    BootstrapStepOutcome::Stepped
                } else {
                    BootstrapStepOutcome::Idle
                }
            }
            Err(err) => {
                tracing::warn!(
                    account = %account_jid,
                    error = %err,
                    "yakyu-core: background bootstrap step failed"
                );
                if !connected_after {
                    session.drop_dead_connection_preserving_sm().await;
                    self.refresh_fast_handles_from_session(slot, session);
                    self.handle_unexpected_disconnect(account_jid, &err.to_string());
                    return BootstrapStepOutcome::Disconnected;
                }
                self.refresh_fast_handles_from_session(slot, session);
                if session.has_pending_background_bootstrap() {
                    BootstrapStepOutcome::Stepped
                } else {
                    BootstrapStepOutcome::Idle
                }
            }
        }
    }

    #[cfg(test)]
    async fn run_background_bootstrap_step_for_account(
        &self,
        account_jid: &str,
    ) -> BootstrapStepOutcome {
        let Some(slot) = self.get_slot(account_jid) else {
            self.remove_account_state(account_jid);
            return BootstrapStepOutcome::Disconnected;
        };
        let mut session_guard = slot.session.lock().await;
        let Some(session) = session_guard.as_mut() else {
            self.remove_account_state(account_jid);
            return BootstrapStepOutcome::Disconnected;
        };
        self.run_background_bootstrap_step_for_session(&slot, session, account_jid)
            .await
    }

    /// Uncancellably send a fast `<r/>` + XEP-0199 ping write without blocking for the pong,
    /// arming `pending_ping_deadline` so the account's pump task checks liveness asynchronously
    /// via cancel-safe `poll_next_xmpp_event`.
    async fn send_keepalive_ping_for_slot(&self, slot: &Arc<AccountSlot>, timeout: Duration) {
        let account_jid = slot.jid.as_str();
        if slot.pending_commands.load(Ordering::SeqCst) > 0
            || !self.is_desired_connected(account_jid)
        {
            return;
        }

        let mut session_guard = slot.session.lock().await;
        if slot.pending_commands.load(Ordering::SeqCst) > 0
            || !self.is_desired_connected(account_jid)
        {
            return;
        }

        let Some(session) = session_guard.as_mut() else {
            self.remove_account_state(account_jid);
            return;
        };

        match session.send_keepalive_ping().await {
            Ok(()) => {
                self.arm_pending_ping_deadline(account_jid, Instant::now() + timeout);
            }
            Err(err) => {
                tracing::warn!(
                    account = %account_jid,
                    error = %err,
                    "yakyu-core: keepalive ping send failed; dropping dead socket and reconnecting"
                );
                session.drop_dead_connection_preserving_sm().await;
                self.refresh_fast_handles_from_session(slot, session);
                self.handle_unexpected_disconnect(account_jid, &err.to_string());
            }
        }
    }

    /// Tear down a socket whose non-blocking keepalive ping timed out (`drop_dead_connection_preserving_sm`
    /// persists the SM token and clears `is_connected()`) and schedule exponential backoff reconnect.
    async fn handle_keepalive_ping_timeout(&self, account_jid: &str) {
        if !self.is_desired_connected(account_jid) {
            return;
        }
        let Some(slot) = self.get_slot(account_jid) else {
            self.remove_account_state(account_jid);
            return;
        };

        let mut session_guard = slot.session.lock().await;
        if !self.is_desired_connected(account_jid) {
            return;
        }
        // Re-verify the ping deadline is still expired (inbound traffic could have cleared it).
        if !self.is_ping_deadline_expired(account_jid, Instant::now()) {
            return;
        }
        let Some(session) = session_guard.as_mut() else {
            self.remove_account_state(account_jid);
            return;
        };

        // Before declaring the socket dead, drain any already-buffered event or allow a short
        // 50ms grace window so a partial TLS/XML frame or queued pong finishes arriving cleanly.
        let poll_res = if session.has_buffered_events() {
            Some(session.poll_next_xmpp_event().await)
        } else {
            tokio::time::timeout(KEEPALIVE_TIMEOUT_GRACE, session.poll_next_xmpp_event())
                .await
                .ok()
        };
        match poll_res {
            Some(Ok(Some(event))) => {
                self.record_keepalive_activity(account_jid);
                let mutates_snapshot_meta = event_mutates_snapshot_meta(&event);
                let process_res = Box::pin(session.process_xmpp_event(event)).await;
                let still_connected = session.is_connected();
                if mutates_snapshot_meta || !still_connected || process_res.is_err() {
                    self.refresh_fast_handles_from_session(&slot, session);
                }
                if !still_connected {
                    self.handle_unexpected_disconnect(
                        account_jid,
                        &process_res
                            .err()
                            .map(|e| e.to_string())
                            .unwrap_or_else(|| "XMPP session transitioned to disconnected".into()),
                    );
                } else if let Err(err) = process_res {
                    tracing::warn!(
                        account = %account_jid,
                        error = %err,
                        "yakyu-core: keepalive grace poll process_xmpp_event failed"
                    );
                    self.event_bus.emit(CoreEvent::Error {
                        account_jid: Some(account_jid.to_owned()),
                        code: err.code().to_owned(),
                        message: err.to_string(),
                    });
                }
                return;
            }
            Some(Ok(None)) => {
                tracing::warn!(
                    account = %account_jid,
                    "yakyu-core: XMPP stream closed (EOF) during keepalive timeout grace poll; dropping socket and reconnecting"
                );
                session.drop_dead_connection_preserving_sm().await;
                self.refresh_fast_handles_from_session(&slot, session);
                self.handle_unexpected_disconnect(account_jid, "XMPP stream closed (EOF)");
                return;
            }
            Some(Err(err)) => {
                tracing::warn!(
                    account = %account_jid,
                    error = %err,
                    "yakyu-core: poll error during keepalive timeout grace poll; dropping socket and reconnecting"
                );
                session.drop_dead_connection_preserving_sm().await;
                self.refresh_fast_handles_from_session(&slot, session);
                self.handle_unexpected_disconnect(account_jid, &err.to_string());
                return;
            }
            None => {}
        }

        tracing::warn!(
            account = %account_jid,
            timeout_secs = KEEPALIVE_PING_TIMEOUT.as_secs(),
            "yakyu-core: keepalive ping timed out; dropping dead socket (preserving SM) and reconnecting"
        );
        session.drop_dead_connection_preserving_sm().await;
        self.refresh_fast_handles_from_session(&slot, session);
        self.handle_unexpected_disconnect(account_jid, "keepalive ping timed out");
    }

    /// Mark `account_jid` as having an active background TCP/TLS dial generation, returning the
    /// assigned `dial_gen` if the account is desired-connected, not live, and not already dialing.
    fn begin_in_flight_dial(&self, account_jid: &str) -> Option<u64> {
        let canonical = canonical_bare_jid(account_jid);
        let mut map = self.account_states.lock().ok()?;
        let state = map.get_mut(&canonical)?;
        if !state.backoff.should_reconnect()
            || state.live_connected
            || state.in_flight_dial_gen.is_some()
        {
            return None;
        }
        let gen = self.dial_gen_counter.fetch_add(1, Ordering::Relaxed);
        state.in_flight_dial_gen = Some(gen);
        Some(gen)
    }

    /// Consume and clear `in_flight_dial_gen` iff it still matches `expected_gen`.
    fn take_matching_in_flight_dial(&self, account_jid: &str, expected_gen: u64) -> bool {
        let canonical = canonical_bare_jid(account_jid);
        let Ok(mut map) = self.account_states.lock() else {
            return false;
        };
        let Some(state) = map.get_mut(&canonical) else {
            return false;
        };
        if state.in_flight_dial_gen == Some(expected_gen) {
            state.in_flight_dial_gen = None;
            true
        } else {
            false
        }
    }

    /// Spawn a non-blocking per-account TCP/TLS dial task for `slot` so dialing runs outside
    /// every session lock and never blocks sibling accounts or local commands.
    async fn spawn_background_dial_for_slot(
        &self,
        slot: &Arc<AccountSlot>,
        dial_tx: mpsc::UnboundedSender<DialResult>,
    ) {
        let account_jid = slot.jid.as_str();
        if slot.pending_commands.load(Ordering::SeqCst) > 0
            || !self.is_desired_connected(account_jid)
        {
            return;
        }

        let disconnect_gen = self.disconnect_generation(account_jid);
        // Phase 1: Prepare transport config under a brief per-account lock, then drop lock.
        let net_cfg = {
            let session_guard = slot.session.lock().await;
            if slot.pending_commands.load(Ordering::SeqCst) > 0
                || !self.is_desired_connected(account_jid)
                || self.disconnect_generation(account_jid) != disconnect_gen
            {
                return;
            }
            let Some(acc) = session_guard.as_ref() else {
                self.remove_account_state(account_jid);
                return;
            };
            if acc.is_connected() {
                let bound_jid = acc.bound_jid().map(str::to_owned);
                let connection_security = acc.connection_security();
                self.mark_reconnected(account_jid);
                self.event_bus.emit(CoreEvent::ConnectionChanged {
                    account_jid: account_jid.to_owned(),
                    status: ConnectionStatus::Connected,
                    bound_jid,
                    fast_token: None,
                    connection_security,
                });
                return;
            }

            match yakyu_core::runtime::build_native_transport_config(acc) {
                Ok(mut cfg) => {
                    self.attach_trust_context(&mut cfg, account_jid, MAIN_WINDOW_LABEL, None);
                    cfg
                }
                Err(err) => {
                    if err.is_fatal_security_error() {
                        self.mark_user_disconnected(account_jid);
                        self.event_bus.emit(CoreEvent::Error {
                            account_jid: Some(account_jid.to_owned()),
                            code: err.code().to_owned(),
                            message: err.to_string(),
                        });
                    } else {
                        self.record_reconnect_failure(account_jid, &err.to_string());
                    }
                    return;
                }
            }
        };

        let Some(dial_gen) = self.begin_in_flight_dial(account_jid) else {
            return;
        };
        let jid_owned = canonical_bare_jid(account_jid);
        let pump_notify = Arc::clone(&slot.pump_notify);

        tracing::info!(
            account = %jid_owned,
            dial_gen,
            "yakyu-core: spawning non-blocking background native XMPP dial task (preserving SM token)"
        );
        let dial_fut = async move {
            let outcome = tokio::select! {
                res = yakyu_core::NativeTcpTransport::connect(&net_cfg) => match res {
                    Ok(transport) => BackgroundDialOutcome::Connected(transport),
                    Err(err) => BackgroundDialOutcome::Failed(CoreError::from(err)),
                },
                _ = tokio::time::sleep(RECONNECT_ATTEMPT_TIMEOUT) => BackgroundDialOutcome::TimedOut,
            };
            let _ = dial_tx.send(DialResult {
                account_jid: jid_owned,
                dial_gen,
                disconnect_gen,
                outcome,
            });
            pump_notify.notify_waiters();
        };
        if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
            rt_handle.spawn(dial_fut);
        } else {
            tauri::async_runtime::spawn(dial_fut);
        }
    }

    /// Complete a background TCP/TLS dial result for `slot`: discards stale/superseded dials,
    /// records backoff on failure/timeout, or attaches & bootstraps uncancellably under ONLY
    /// this account's `slot.session` lock.
    async fn finish_background_dial_for_slot(&self, slot: &Arc<AccountSlot>, res: DialResult) {
        let account_jid = res.account_jid;
        if !self.take_matching_in_flight_dial(&account_jid, res.dial_gen) {
            return;
        }
        if self.disconnect_generation(&account_jid) != res.disconnect_gen
            || !self.is_desired_connected(&account_jid)
        {
            return;
        }

        let transport = match res.outcome {
            BackgroundDialOutcome::TimedOut => {
                let session_guard = slot.session.lock().await;
                if self.disconnect_generation(&account_jid) != res.disconnect_gen
                    || !self.is_desired_connected(&account_jid)
                {
                    return;
                }
                if let Some(acc) = session_guard.as_ref() {
                    if acc.is_connected() {
                        let bound_jid = acc.bound_jid().map(str::to_owned);
                        let connection_security = acc.connection_security();
                        self.mark_reconnected(&account_jid);
                        self.event_bus.emit(CoreEvent::ConnectionChanged {
                            account_jid: account_jid.clone(),
                            status: ConnectionStatus::Connected,
                            bound_jid,
                            fast_token: None,
                            connection_security,
                        });
                        return;
                    }
                }
                self.record_reconnect_failure(
                    &account_jid,
                    &format!(
                        "reconnect TCP/TLS dial timed out after {}s",
                        RECONNECT_ATTEMPT_TIMEOUT.as_secs()
                    ),
                );
                return;
            }
            BackgroundDialOutcome::Failed(err) => {
                let session_guard = slot.session.lock().await;
                if self.disconnect_generation(&account_jid) != res.disconnect_gen
                    || !self.is_desired_connected(&account_jid)
                {
                    return;
                }
                if let Some(acc) = session_guard.as_ref() {
                    if acc.is_connected() {
                        let bound_jid = acc.bound_jid().map(str::to_owned);
                        let connection_security = acc.connection_security();
                        self.mark_reconnected(&account_jid);
                        self.event_bus.emit(CoreEvent::ConnectionChanged {
                            account_jid: account_jid.clone(),
                            status: ConnectionStatus::Connected,
                            bound_jid,
                            fast_token: None,
                            connection_security,
                        });
                        return;
                    }
                }
                if err.is_fatal_security_error() {
                    self.mark_user_disconnected(&account_jid);
                    self.event_bus.emit(CoreEvent::Error {
                        account_jid: Some(account_jid.clone()),
                        code: err.code().to_owned(),
                        message: err.to_string(),
                    });
                } else {
                    self.record_reconnect_failure(&account_jid, &err.to_string());
                }
                return;
            }
            BackgroundDialOutcome::Connected(transport) => transport,
        };

        // Phase 3: Re-acquire ONLY this account's session lock and run XMPP/SM/MAM bootstrap.
        let mut session_guard = slot.session.lock().await;
        if self.disconnect_generation(&account_jid) != res.disconnect_gen
            || !self.is_desired_connected(&account_jid)
        {
            return;
        }
        let Some(session) = session_guard.as_mut() else {
            self.remove_account_state(&account_jid);
            return;
        };
        if session.is_connected() {
            let bound_jid = session.bound_jid().map(str::to_owned);
            let connection_security = session.connection_security();
            self.mark_reconnected(&account_jid);
            self.event_bus.emit(CoreEvent::ConnectionChanged {
                account_jid: account_jid.clone(),
                status: ConnectionStatus::Connected,
                bound_jid,
                fast_token: None,
                connection_security,
            });
            return;
        }

        match tokio::time::timeout(
            ATTACH_BOOTSTRAP_TIMEOUT,
            yakyu_core::runtime::attach_and_bootstrap_native_session(session, transport),
        )
        .await
        {
            Err(_elapsed) => {
                session.drop_dead_connection_preserving_sm().await;
                self.refresh_fast_handles_from_session(slot, session);
                self.record_reconnect_failure(
                    &account_jid,
                    &format!(
                        "attach/bootstrap timed out after {}s",
                        ATTACH_BOOTSTRAP_TIMEOUT.as_secs()
                    ),
                );
            }
            Ok(Ok(())) => {
                if self.disconnect_generation(&account_jid) != res.disconnect_gen
                    || !self.is_desired_connected(&account_jid)
                {
                    let _ = session.disconnect().await;
                    self.refresh_fast_handles_from_session(slot, session);
                    return;
                }
                self.refresh_fast_handles_from_session(slot, session);
                self.mark_reconnected(&account_jid);
                tracing::info!(
                    account = %account_jid,
                    "yakyu-core: automatic reconnect succeeded; backoff reset to 1s"
                );
            }
            Ok(Err(CoreError::AccountNotFound(_))) => {
                self.remove_account_state(&account_jid);
            }
            Ok(Err(err)) => {
                self.refresh_fast_handles_from_session(slot, session);
                if let Some(reason) = err.auth_refused_reason() {
                    self.mark_user_disconnected(&account_jid);
                    self.event_bus.emit(CoreEvent::Error {
                        account_jid: Some(account_jid.clone()),
                        code: "auth_refused".to_owned(),
                        message: reason.to_owned(),
                    });
                } else if err.is_fatal_security_error() {
                    self.mark_user_disconnected(&account_jid);
                    self.event_bus.emit(CoreEvent::Error {
                        account_jid: Some(account_jid.clone()),
                        code: err.code().to_owned(),
                        message: err.to_string(),
                    });
                } else {
                    self.record_reconnect_failure(&account_jid, &err.to_string());
                }
            }
        }
    }

    fn record_reconnect_failure(&self, account_jid: &str, reason: &str) {
        if let Some((delay, attempt)) = self.schedule_reconnect_if_desired(account_jid) {
            tracing::warn!(
                account = %account_jid,
                attempt,
                delay_ms = delay.as_millis() as u64,
                error = %reason,
                "yakyu-core: reconnect attempt failed; scheduling exponential backoff retry"
            );
            self.event_bus.emit(CoreEvent::ConnectionChanged {
                account_jid: account_jid.to_string(),
                status: ConnectionStatus::Reconnecting,
                bound_jid: None,
                fast_token: None,
                connection_security: None,
            });
        }
    }

    fn handle_unexpected_disconnect(&self, account_jid: &str, reason: &str) {
        if let Some((delay, attempt)) = self.schedule_reconnect_if_desired(account_jid) {
            tracing::warn!(
                account = %account_jid,
                attempt,
                delay_ms = delay.as_millis() as u64,
                reason,
                "yakyu-core: connection lost; preserving desired session and scheduling reconnect"
            );
            self.event_bus.emit(CoreEvent::ConnectionChanged {
                account_jid: account_jid.to_string(),
                status: ConnectionStatus::Reconnecting,
                bound_jid: None,
                fast_token: None,
                connection_security: None,
            });
        }
    }

    #[cfg(test)]
    fn snapshot_pump_schedule(
        &self,
        now: Instant,
    ) -> (
        Vec<String>,
        Option<Instant>,
        Option<Instant>,
        Vec<(String, Instant, bool, Option<Instant>)>,
        bool,
    ) {
        let Ok(map) = self.account_states.lock() else {
            return (Vec::new(), None, None, Vec::new(), false);
        };
        let mut due_reconnects = Vec::new();
        let mut earliest_retry: Option<Instant> = None;
        let mut earliest_ping_deadline: Option<Instant> = None;
        let mut live_accounts = Vec::new();
        let mut any_desired = false;

        let mut jids: Vec<&String> = map.keys().collect();
        jids.sort();
        for jid in jids {
            let state = &map[jid];
            if !state.backoff.should_reconnect() {
                continue;
            }
            any_desired = true;
            if state.live_connected {
                if let Some(dl) = state.pending_ping_deadline {
                    earliest_ping_deadline = Some(match earliest_ping_deadline {
                        Some(cur) => cur.min(dl),
                        None => dl,
                    });
                }
                live_accounts.push((
                    jid.clone(),
                    state.last_keepalive_at,
                    state.ping_due_now,
                    state.pending_ping_deadline,
                ));
            } else if state.in_flight_dial_gen.is_none() {
                let retry_at = state.next_retry_at.unwrap_or(now);
                if retry_at <= now {
                    due_reconnects.push(jid.clone());
                } else {
                    earliest_retry = Some(match earliest_retry {
                        Some(cur) => cur.min(retry_at),
                        None => retry_at,
                    });
                }
            }
        }

        (
            due_reconnects,
            earliest_retry,
            earliest_ping_deadline,
            live_accounts,
            any_desired,
        )
    }

    fn arm_pending_ping_deadline(&self, account_jid: &str, deadline: Instant) {
        let canonical = canonical_bare_jid(account_jid);
        if let Ok(mut map) = self.account_states.lock() {
            if let Some(state) = map.get_mut(&canonical) {
                if state.live_connected && state.backoff.should_reconnect() {
                    state.ping_due_now = false;
                    state.pending_ping_deadline = Some(deadline);
                }
            }
        }
    }

    fn is_ping_deadline_expired(&self, account_jid: &str, now: Instant) -> bool {
        let canonical = canonical_bare_jid(account_jid);
        self.account_states
            .lock()
            .ok()
            .and_then(|map| {
                map.get(&canonical)
                    .and_then(|s| s.pending_ping_deadline.map(|dl| now >= dl))
            })
            .unwrap_or(false)
    }

    fn next_jitter_seed(&self, account_jid: &str) -> u64 {
        let count = self.jitter_counter.fetch_add(1, Ordering::Relaxed);
        let jid_mix = account_jid
            .bytes()
            .fold(0x9e37_79b9_7f4a_7c15u64, |acc, b| {
                acc.wrapping_mul(31).wrapping_add(u64::from(b))
            });
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64)
            .unwrap_or(0);
        count
            .wrapping_mul(0x517c_c1b7_2722_0a95)
            .wrapping_add(jid_mix)
            ^ nanos
    }

    fn is_desired_connected(&self, account_jid: &str) -> bool {
        let canonical = canonical_bare_jid(account_jid);
        self.account_states
            .lock()
            .ok()
            .and_then(|map| map.get(&canonical).map(|s| s.backoff.should_reconnect()))
            .unwrap_or(false)
    }

    fn schedule_reconnect_if_desired(&self, account_jid: &str) -> Option<(Duration, u32)> {
        let canonical = canonical_bare_jid(account_jid);
        let now = Instant::now();
        let seed = self.next_jitter_seed(&canonical);
        let mut map = self.account_states.lock().ok()?;
        let state = map.get_mut(&canonical)?;
        state.live_connected = false;
        state.ping_due_now = false;
        state.pending_ping_deadline = None;
        state.in_flight_dial_gen = None;
        let delay = state.backoff.next_delay_with_jitter(seed)?;
        state.next_retry_at = Some(now + delay);
        Some((delay, state.backoff.attempts()))
    }

    fn record_keepalive_activity(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        let now = Instant::now();
        if let Ok(mut map) = self.account_states.lock() {
            if let Some(state) = map.get_mut(&canonical) {
                state.last_keepalive_at = now;
                state.ping_due_now = false;
                state.pending_ping_deadline = None;
            }
        }
    }

    fn mark_reconnected(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        let now = Instant::now();
        if let Ok(mut map) = self.account_states.lock() {
            if let Some(state) = map.get_mut(&canonical) {
                if state.backoff.should_reconnect() {
                    state.backoff.on_reconnect_success();
                    state.live_connected = true;
                    state.next_retry_at = None;
                    state.last_keepalive_at = now;
                    state.ping_due_now = false;
                    state.pending_ping_deadline = None;
                    state.in_flight_dial_gen = None;
                }
            }
        }
        self.ensure_account_pump_running(&canonical);
    }

    fn register_connected_account(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        let now = Instant::now();
        if let Ok(mut map) = self.account_states.lock() {
            let entry = map.entry(canonical.clone()).or_insert_with(|| AccountPumpState {
                backoff: ReconnectBackoff::new(),
                live_connected: false,
                next_retry_at: None,
                last_keepalive_at: now,
                ping_due_now: false,
                pending_ping_deadline: None,
                in_flight_dial_gen: None,
            });
            entry.backoff.mark_connected();
            entry.live_connected = true;
            entry.next_retry_at = None;
            entry.last_keepalive_at = now;
            entry.ping_due_now = false;
            entry.pending_ping_deadline = None;
            entry.in_flight_dial_gen = None;
        }
        self.ensure_account_pump_running(&canonical);
    }

    fn disconnect_generation(&self, account_jid: &str) -> u64 {
        let canonical = canonical_bare_jid(account_jid);
        self.disconnect_generations
            .lock()
            .ok()
            .and_then(|map| map.get(&canonical).copied())
            .unwrap_or(0)
    }

    fn mark_user_disconnected(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        if let Ok(mut gens) = self.disconnect_generations.lock() {
            let entry = gens.entry(canonical.clone()).or_insert(0);
            *entry = entry.wrapping_add(1);
        }
        if let Ok(mut map) = self.account_states.lock() {
            if let Some(state) = map.get_mut(&canonical) {
                state.backoff.mark_user_disconnected();
                state.live_connected = false;
                state.next_retry_at = None;
                state.ping_due_now = false;
                state.pending_ping_deadline = None;
                state.in_flight_dial_gen = None;
            }
        }
        if let Some(slot) = self.get_slot(&canonical) {
            slot.notify_pump();
        }
    }

    fn remove_account_state(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        if let Ok(mut map) = self.account_states.lock() {
            map.remove(&canonical);
        }
        if let Some(slot) = self.get_slot(&canonical) {
            slot.notify_pump();
        }
    }

    /// Build the current lifecycle status payload.
    pub fn idle_status(&self) -> CoreIdleStatus {
        let webview_alive = self
            .idle
            .lock()
            .map(|ctrl| ctrl.is_alive())
            .unwrap_or(true);
        CoreIdleStatus {
            idle_timeout_secs: IDLE_DESTROY_DELAY.as_secs(),
            webview_alive,
            resident_accounts: self.resident_accounts.load(Ordering::Relaxed),
            unread_total: self.unread_total.load(Ordering::Relaxed),
            key_vault_path: self.key_vault.vault_dir().to_string_lossy().into_owned(),
            keychain_backed: self.key_vault.is_keychain_backed(),
        }
    }

    /// Whether the main WebView window is currently alive (not idle-destroyed).
    #[cfg(desktop)]
    pub fn is_webview_alive(&self) -> bool {
        self.idle
            .lock()
            .map(|ctrl| ctrl.is_alive())
            .unwrap_or(true)
    }

    /// Whether the main WebView is currently tearing down (`Destroying`) or already `Destroyed`
    /// (returns `false` for `Alive`, `HiddenPendingDestroy`, and `Recreating`).
    #[cfg(desktop)]
    pub fn is_webview_destroying_or_destroyed(&self) -> bool {
        self.idle
            .lock()
            .map(|ctrl| ctrl.is_destroyed())
            .unwrap_or(false)
    }

    /// Consume the one-shot flag indicating that the current `RunEvent::ExitRequested` was
    /// emitted because [`YakyuCoreHost`] intentionally destroyed the idle WebView window
    /// (so `main.rs` calls `api.prevent_exit()` instead of quitting the resident process).
    #[cfg(any(desktop, test))]
    pub fn consume_idle_destroy_exit(&self) -> bool {
        self.idle_destroy_exit_pending
            .swap(false, Ordering::SeqCst)
    }

    /// Arm the cancellable 30-second desktop idle WebView destruction timer when the window
    /// hides on `CloseRequested`.
    ///
    /// Returns `false` (leaving the hidden WebView alive) when `resident_accounts == 0` and
    /// explicit opt-in is not set so unmigrated/Login sessions are never stranded.
    #[cfg(desktop)]
    pub fn schedule_idle_destroy(&self, app: &AppHandle) -> bool {
        self.abort_pending_idle_timer();

        if self.is_shutting_down() || !self.should_destroy_on_idle() {
            tracing::debug!(
                shutting_down = self.is_shutting_down(),
                resident_accounts = self.resident_accounts.load(Ordering::Relaxed),
                "yakyu-core: skipping 30s idle WebView destruction"
            );
            return false;
        }

        let generation = match self.idle.lock() {
            Ok(mut ctrl) => ctrl.on_hidden(),
            Err(_) => return false,
        };

        let app_handle = app.clone();
        let idle = Arc::clone(&self.idle);
        let exit_pending = Arc::clone(&self.idle_destroy_exit_pending);
        let timer_slot = Arc::clone(&self.idle_timer_abort);
        let resident_accounts = Arc::clone(&self.resident_accounts);
        let idle_destroy_opt_in = Arc::clone(&self.idle_destroy_opt_in);
        let shutting_down = Arc::clone(&self.shutting_down);
        let unread_total = Arc::clone(&self.unread_total);

        let handle = tauri::async_runtime::spawn(async move {
            tokio::time::sleep(IDLE_DESTROY_DELAY).await;

            // Re-check shutdown and resident-account gating after the 30s delay.
            if shutting_down.load(Ordering::SeqCst)
                || !should_destroy_idle_webview(
                    resident_accounts.load(Ordering::Relaxed),
                    idle_destroy_opt_in.load(Ordering::Relaxed),
                )
            {
                if let Ok(mut ctrl) = idle.lock() {
                    let _ = ctrl.cancel_if_generation(generation);
                }
                clear_idle_timer_if_generation(&timer_slot, generation);
                return;
            }

            // Perform window-presence and visibility checks BEFORE transitioning to `Destroying`
            // so a visible or already-gone window never transiently enters `Destroying`.
            let app_for_main = app_handle.clone();
            let _ = app_handle.run_on_main_thread(move || {
                if shutting_down.load(Ordering::SeqCst) {
                    if let Ok(mut ctrl) = idle.lock() {
                        let _ = ctrl.cancel_if_generation(generation);
                    }
                    clear_idle_timer_if_generation(&timer_slot, generation);
                    return;
                }

                let Some(window) = app_for_main.get_webview_window(MAIN_WINDOW_LABEL) else {
                    let transitioned_missing = idle
                        .lock()
                        .map(|mut ctrl| {
                            if ctrl.try_begin_destroy(generation) {
                                let _ = ctrl.on_window_destroyed();
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(false);
                    if transitioned_missing {
                        crate::notifications::reset_listener_ready();
                    }
                    clear_idle_timer_if_generation(&timer_slot, generation);
                    return;
                };

                // Defense-in-depth: never destroy a window that became visible again.
                if window.is_visible().unwrap_or(false) {
                    if let Ok(mut ctrl) = idle.lock() {
                        let _ = ctrl.cancel_if_generation(generation);
                    }
                    clear_idle_timer_if_generation(&timer_slot, generation);
                    return;
                }

                // Clear notification listener readiness BEFORE transitioning `idle` to `Destroying`
                // (never holding `ROUTING_STATE` and `idle` simultaneously) so any concurrent
                // `activate_target` cannot observe a stale `listener_ready == true` on a dying window.
                let was_listener_ready = crate::notifications::swap_listener_ready(false);
                let should_destroy = match idle.lock() {
                    Ok(mut ctrl) => ctrl.try_begin_destroy(generation),
                    Err(_) => false,
                };
                if !should_destroy {
                    crate::notifications::restore_listener_ready(&app_for_main, was_listener_ready);
                    clear_idle_timer_if_generation(&timer_slot, generation);
                    return;
                }

                // Signal `RunEvent::ExitRequested` that destroying the last window is intentional.
                exit_pending.store(true, Ordering::SeqCst);
                match window.destroy() {
                    Ok(()) => {
                        sync_unread_badge(&app_for_main, unread_total.load(Ordering::Relaxed));
                        tracing::info!(
                            delay_secs = IDLE_DESTROY_DELAY.as_secs(),
                            "yakyu-core: destroyed idle desktop WebView; runtime remains resident"
                        );
                    }
                    Err(err) => {
                        exit_pending.store(false, Ordering::SeqCst);
                        let reopen_requested = idle
                            .lock()
                            .map(|mut ctrl| ctrl.rollback_destroy_failure())
                            .unwrap_or(false);
                        tracing::warn!(
                            error = %err,
                            "yakyu-core: failed to destroy idle desktop WebView"
                        );
                        if reopen_requested {
                            let _ = window.unminimize();
                            let _ = window.show();
                            let _ = window.set_focus();
                            let _ = window.emit("tray-restore-focus", ());
                        }
                        crate::notifications::restore_listener_ready(
                            &app_for_main,
                            was_listener_ready,
                        );
                    }
                }

                clear_idle_timer_if_generation(&timer_slot, generation);
            });
        });

        if let Ok(mut slot) = self.idle_timer_abort.lock() {
            *slot = Some((generation, handle.inner().abort_handle()));
        }
        true
    }

    /// Cancel any armed 30-second idle timer when in `HiddenPendingDestroy` without
    /// clobbering `Destroying`, `Destroyed`, or `Recreating` states. Also clears any stale
    /// `idle_destroy_exit_pending` flag so a real user Quit is never swallowed.
    #[cfg(desktop)]
    pub fn cancel_idle_destroy(&self) {
        self.abort_pending_idle_timer();
        self.clear_idle_destroy_exit_pending();
        if let Ok(mut ctrl) = self.idle.lock() {
            let _ = ctrl.cancel_pending_destroy();
        }
    }

    /// Reconcile lifecycle and notification-listener state when `"main"` emits
    /// `WindowEvent::Destroyed`. Transitions `Destroying { reopen_requested } -> Destroyed`
    /// and, if a reopen was requested while async teardown was in flight (and shutdown has not
    /// started), spawns a worker thread to call [`ensure_main_window`] now that the old window
    /// is truly gone.
    #[cfg(desktop)]
    pub fn on_window_destroyed(&self, app: &AppHandle) {
        self.abort_pending_idle_timer();
        crate::notifications::reset_listener_ready();
        let should_reopen = self
            .idle
            .lock()
            .map(|mut ctrl| ctrl.on_window_destroyed())
            .unwrap_or(false);
        if should_reopen && !self.is_shutting_down() {
            let app_clone = app.clone();
            std::thread::spawn(move || {
                let _ = ensure_main_window(&app_clone);
            });
        }
    }

    #[cfg(desktop)]
    fn abort_pending_idle_timer(&self) {
        if let Ok(mut slot) = self.idle_timer_abort.lock() {
            if let Some((_gen, abort_handle)) = slot.take() {
                abort_handle.abort();
            }
        }
    }

    /// Gracefully disconnect all resident `yakyu-core` XMPP sessions concurrently (called on app quit).
    #[cfg(desktop)]
    pub async fn disconnect_all(&self) {
        let slots = self.sorted_slots();
        for (jid, _) in &slots {
            self.mark_user_disconnected(jid);
        }
        let futs = slots.into_iter().map(|(_, slot)| async move {
            let _guard = slot.enter_command();
            let mut session_guard = slot.session.lock().await;
            if let Some(session) = session_guard.as_mut() {
                let _ = session.disconnect().await;
            }
        });
        futures_util::future::join_all(futs).await;
    }

    /// Apply `snapshot`'s unread counts and resident account count ONLY if the account registry
    /// epoch has not changed since `epoch_before` and no account in `snapshot` was concurrently
    /// evicted from `fast_handles` by `RemoveAccount`. Prevents a slow lock-free snapshot from
    /// resurrecting a removed account into `unread_tracker` or `resident_accounts`.
    fn apply_snapshot_metrics_if_current(
        &self,
        epoch_before: u64,
        account_jid_filter: Option<&str>,
        snapshot: &UiSnapshot,
    ) -> Option<u32> {
        if self.account_registry_epoch.load(Ordering::SeqCst) != epoch_before {
            return None;
        }
        {
            let map = self.fast_handles.lock().ok()?;
            if self.account_registry_epoch.load(Ordering::SeqCst) != epoch_before {
                return None;
            }
            if account_jid_filter.is_none() && map.len() != snapshot.accounts.len() {
                return None;
            }
            for acc in &snapshot.accounts {
                let bare = canonical_bare_jid(&acc.account_jid);
                if !map.contains_key(&bare) {
                    return None;
                }
            }
        }
        if account_jid_filter.is_none() {
            let total = self
                .unread_tracker
                .lock()
                .map(|mut tracker| tracker.apply_full_snapshot(snapshot))
                .unwrap_or(snapshot.unread_total);
            self.unread_total.store(total, Ordering::Relaxed);
            self.resident_accounts
                .store(snapshot.accounts.len(), Ordering::Relaxed);
            Some(total)
        } else {
            let total = self
                .unread_tracker
                .lock()
                .map(|mut tracker| {
                    for acc in &snapshot.accounts {
                        let convs = acc
                            .conversations
                            .iter()
                            .map(|c| (c.record.jid.as_str(), c.record.unread_count));
                        let _ = tracker.apply_account_snapshot(
                            &acc.account_jid,
                            convs,
                            acc.unread_total,
                        );
                    }
                    tracker.total()
                })
                .unwrap_or_else(|_| self.unread_total.load(Ordering::Relaxed));
            self.unread_total.store(total, Ordering::Relaxed);
            Some(total)
        }
    }

    fn on_webview_ready_internal(&self, app: &AppHandle) -> CoreIdleStatus {
        #[cfg(desktop)]
        self.abort_pending_idle_timer();

        if let Ok(mut ctrl) = self.idle.lock() {
            ctrl.on_webview_ready();
        }

        let unread = self.unread_total.load(Ordering::Relaxed);
        self.last_synced_badge_total
            .store(u64::from(unread), Ordering::Relaxed);
        sync_unread_badge(app, unread);
        self.idle_status()
    }
}

/// Independent per-account XMPP pump task: drains inbound stanza bursts (up to 16 per yield)
/// with zero cross-account rotation throttling, defers Phase-B background bootstrap during the
/// MUC join priority window until `110` self-presence arrives (or its grace deadline expires),
/// manages per-account keepalive pings & non-blocking background reconnect dials, and yields
/// instantaneously when an IPC command targets THIS account (never pausing sibling accounts).
async fn run_single_account_pump_loop(
    host_weak: Weak<YakyuCoreHost>,
    slot: Arc<AccountSlot>,
    my_gen: u64,
) {
    let _exit_guard = PumpTaskExitGuard {
        slot: Arc::clone(&slot),
        my_gen,
    };
    let mut nudge_rx = match host_weak.upgrade() {
        Some(h) => h.nudge_tx.subscribe(),
        None => return,
    };
    let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<DialResult>();
    let account_jid = slot.jid.clone();

    loop {
        if slot.pump_task_gen.load(Ordering::Acquire) != my_gen {
            break;
        }
        let Some(host) = host_weak.upgrade() else {
            break;
        };

        // Enable `command_cleared` BEFORE reading `pending_commands` (SeqCst Dekker ordering)
        // so a concurrent `CommandPriorityGuard::drop` can never cause a lost wakeup deadlock.
        loop {
            let cleared = slot.command_cleared.notified();
            tokio::pin!(cleared);
            cleared.as_mut().enable();
            if slot.pending_commands.load(Ordering::SeqCst) == 0
                || slot.pump_task_gen.load(Ordering::Acquire) != my_gen
            {
                break;
            }
            cleared.await;
        }
        if slot.pump_task_gen.load(Ordering::Acquire) != my_gen {
            break;
        }

        // Drain any completed background TCP/TLS dial for THIS account immediately.
        let mut processed_dial = false;
        while let Ok(dial_res) = dial_rx.try_recv() {
            host.finish_background_dial_for_slot(&slot, dial_res).await;
            processed_dial = true;
            if slot.pending_commands.load(Ordering::SeqCst) > 0 {
                break;
            }
        }
        if processed_dial {
            tokio::task::yield_now().await;
            continue;
        }

        // Enable `pump_notify` BEFORE reading `account_states` so a concurrent state update
        // can never cause a lost wakeup deadlock.
        let pump_notified = slot.pump_notify.notified();
        tokio::pin!(pump_notified);
        pump_notified.as_mut().enable();
        let _ = nudge_rx.borrow_and_update();

        let now = Instant::now();
        let Some(state) = host.snapshot_single_account_state(&account_jid) else {
            break;
        };
        if !state.backoff.should_reconnect() {
            break;
        }

        // Disconnected & desired-connected: spawn a non-blocking dial when due, or sleep until
        // backoff retry / dial completion / wake nudge / command.
        if !state.live_connected {
            if state.in_flight_dial_gen.is_none() {
                let retry_at = state.next_retry_at.unwrap_or(now);
                if retry_at <= now {
                    host.spawn_background_dial_for_slot(&slot, dial_tx.clone())
                        .await;
                    continue;
                }
                let cmd_notified = slot.command_notify.notified();
                tokio::pin!(cmd_notified);
                cmd_notified.as_mut().enable();
                if slot.pending_commands.load(Ordering::SeqCst) > 0 {
                    continue;
                }
                tokio::select! {
                    biased;
                    _ = &mut cmd_notified => {}
                    Some(dial_res) = dial_rx.recv() => {
                        host.finish_background_dial_for_slot(&slot, dial_res).await;
                    }
                    _ = nudge_rx.changed() => {}
                    _ = &mut pump_notified => {}
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(retry_at)) => {}
                }
            } else {
                let cmd_notified = slot.command_notify.notified();
                tokio::pin!(cmd_notified);
                cmd_notified.as_mut().enable();
                if slot.pending_commands.load(Ordering::SeqCst) > 0 {
                    continue;
                }
                tokio::select! {
                    biased;
                    _ = &mut cmd_notified => {}
                    Some(dial_res) = dial_rx.recv() => {
                        host.finish_background_dial_for_slot(&slot, dial_res).await;
                    }
                    _ = nudge_rx.changed() => {}
                    _ = &mut pump_notified => {}
                }
            }
            continue;
        }

        // 1. If a non-blocking keepalive ping expired with zero inbound traffic, verify via
        //    buffered events / 50ms grace poll before tearing down the dead socket.
        if let Some(deadline) = state.pending_ping_deadline {
            if now >= deadline {
                host.handle_keepalive_ping_timeout(&account_jid).await;
                tokio::task::yield_now().await;
                continue;
            }
        } else {
            // 2. Otherwise, if keepalive interval elapsed (or wake nudge requested a probe),
            //    write `<r/>` + XEP-0199 ping uncancellably and arm `pending_ping_deadline`.
            let ping_due_at = state.last_keepalive_at + KEEPALIVE_PING_INTERVAL;
            if state.ping_due_now || now >= ping_due_at {
                let probe_timeout = if state.ping_due_now {
                    VERIFY_PING_TIMEOUT
                } else {
                    KEEPALIVE_PING_TIMEOUT
                };
                host.send_keepalive_ping_for_slot(&slot, probe_timeout)
                    .await;
                tokio::task::yield_now().await;
                continue;
            }
        }

        let mut session_guard = slot.session.lock().await;
        let cmd_notified = slot.command_notify.notified();
        tokio::pin!(cmd_notified);
        cmd_notified.as_mut().enable();
        if slot.pending_commands.load(Ordering::SeqCst) > 0 {
            drop(session_guard);
            continue;
        }
        let Some(session) = session_guard.as_mut() else {
            host.remove_account_state(&account_jid);
            break;
        };
        if !session.is_connected() {
            host.refresh_fast_handles_from_session(&slot, session);
            host.handle_unexpected_disconnect(
                &account_jid,
                "account session is no longer connected",
            );
            drop(session_guard);
            continue;
        }

        // Drain up to `MAX_BURST_EVENTS` immediately-ready inbound stanzas before running
        // Phase-B background bootstrap or parking in `tokio::select!`.
        let mut drained_any = false;
        let mut disconnected = false;
        for _ in 0..MAX_BURST_EVENTS {
            if slot.pending_commands.load(Ordering::SeqCst) > 0
                || slot.pump_task_gen.load(Ordering::Acquire) != my_gen
            {
                break;
            }
            let Some(immediate_res) =
                std::pin::pin!(session.poll_next_xmpp_event()).now_or_never()
            else {
                break;
            };
            drained_any = true;
            if !host
                .process_polled_event(&slot, session, &account_jid, immediate_res)
                .await
            {
                disconnected = true;
                break;
            }
        }
        if disconnected || drained_any {
            drop(session_guard);
            tokio::task::yield_now().await;
            continue;
        }

        // Cooperative Phase-B background bootstrap: run at most ONE step when no interactive
        // command is pending on THIS account AND no freshly-joined MUC room is waiting for
        // `110` self-presence (defers until `110` arrives or `next_joining_muc_grace_deadline_ms`).
        let mut muc_grace_wake_at: Option<Instant> = None;
        if session.has_pending_background_bootstrap()
            && slot.pending_commands.load(Ordering::SeqCst) == 0
        {
            if session.has_fresh_joining_mucs() {
                muc_grace_wake_at =
                    session.next_joining_muc_grace_deadline_ms().map(|deadline_ms| {
                        let now_ms = yakyu_core::runtime::current_timestamp_ms();
                        let remaining_ms = (deadline_ms - now_ms).max(1) as u64;
                        Instant::now() + Duration::from_millis(remaining_ms)
                    });
            } else {
                match host
                    .run_background_bootstrap_step_for_session(&slot, session, &account_jid)
                    .await
                {
                    BootstrapStepOutcome::Stepped | BootstrapStepOutcome::Disconnected => {
                        drop(session_guard);
                        tokio::task::yield_now().await;
                        continue;
                    }
                    BootstrapStepOutcome::Idle => {}
                }
            }
        }

        let mut wake_at = state
            .pending_ping_deadline
            .unwrap_or_else(|| state.last_keepalive_at + KEEPALIVE_PING_INTERVAL);
        if let Some(grace_dl) = muc_grace_wake_at {
            wake_at = wake_at.min(grace_dl);
        }

        // ONLY the cancel-safe `poll_next_xmpp_event` is polled inside `tokio::select!`.
        // `process_xmpp_event` executes completely outside `select!` so incoming messages,
        // OpenPGP decryption, SM counters, and SQLite writes can never be cancelled mid-flight.
        let mut completed_dial: Option<DialResult> = None;
        let polled = tokio::select! {
            biased;
            _ = &mut cmd_notified => None,
            Some(dial_res) = dial_rx.recv() => {
                completed_dial = Some(dial_res);
                None
            }
            _ = nudge_rx.changed() => None,
            _ = &mut pump_notified => None,
            res = session.poll_next_xmpp_event() => Some(res),
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake_at)) => None,
        };
        if let Some(dial_res) = completed_dial {
            drop(session_guard);
            host.finish_background_dial_for_slot(&slot, dial_res).await;
            tokio::task::yield_now().await;
            continue;
        }

        if let Some(res) = polled {
            if host
                .process_polled_event(&slot, session, &account_jid, res)
                .await
            {
                for _ in 1..MAX_BURST_EVENTS {
                    if slot.pending_commands.load(Ordering::SeqCst) > 0
                        || slot.pump_task_gen.load(Ordering::Acquire) != my_gen
                    {
                        break;
                    }
                    let Some(next_res) =
                        std::pin::pin!(session.poll_next_xmpp_event()).now_or_never()
                    else {
                        break;
                    };
                    if !host
                        .process_polled_event(&slot, session, &account_jid, next_res)
                        .await
                    {
                        break;
                    }
                }
            }
        }

        drop(session_guard);
        tokio::task::yield_now().await;
    }
}

/// Clear the stored idle-destroy timer handle ONLY if it still belongs to `expected_generation`,
/// ensuring a stale timer closure from an earlier hide cycle can never drop a newer timer handle.
#[cfg(desktop)]
fn clear_idle_timer_if_generation(
    slot: &StdMutex<Option<(u64, tokio::task::AbortHandle)>>,
    expected_generation: u64,
) {
    if let Ok(mut guard) = slot.lock() {
        if guard
            .as_ref()
            .is_some_and(|(gen, _)| *gen == expected_generation)
        {
            *guard = None;
        }
    }
}

/// Ensure the desktop `"main"` `WebviewWindow` exists, cancelling any armed 30-second idle
/// destruction timer. If the WebView was destroyed while idle, recreates it from
/// `app.config().app.windows[0]` using [`tauri::WebviewWindowBuilder::from_config`],
/// re-attaches desktop window hooks, and focuses it so React immediately rehydrates from
/// `UiSnapshot`.
#[cfg(desktop)]
pub fn ensure_main_window(app: &AppHandle) -> Result<tauri::WebviewWindow, String> {
    let host = app.try_state::<Arc<YakyuCoreHost>>();
    if let Some(ref host) = host {
        if host.is_shutting_down() {
            return Err("application is shutting down".to_string());
        }
        host.abort_pending_idle_timer();
        // Clear any stale `idle_destroy_exit_pending` on reopen so a missed `ExitRequested`
        // during idle destroy can never swallow a subsequent real user Quit / Cmd+Q.
        host.clear_idle_destroy_exit_pending();
    }

    // Decide lifecycle action under a brief nanosecond mutex lock and DROP IT BEFORE touching
    // any OS window API (`show`, `build`, etc.) — eliminating any AB-BA deadlock with main thread.
    let action = if let Some(ref host) = host {
        let window_exists = app.get_webview_window(MAIN_WINDOW_LABEL).is_some();
        host.idle
            .lock()
            .map(|mut ctrl| ctrl.begin_reopen(window_exists))
            .unwrap_or(if window_exists {
                ReopenAction::ShowExisting
            } else {
                ReopenAction::RecreateNow
            })
    } else if app.get_webview_window(MAIN_WINDOW_LABEL).is_some() {
        ReopenAction::ShowExisting
    } else {
        ReopenAction::RecreateNow
    };

    match action {
        ReopenAction::ShowExisting => {
            if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
                return Ok(window);
            }
            Err("main window disappeared while focusing".to_string())
        }
        ReopenAction::QueuedBehindDestroy => {
            tracing::debug!(
                "yakyu-core: reopen queued behind in-flight window.destroy(); will recreate on Destroyed"
            );
            Err("main window reopen queued behind async destroy".to_string())
        }
        ReopenAction::AlreadyRecreating => {
            if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
                return Ok(window);
            }
            Err("main window recreation already in progress".to_string())
        }
        ReopenAction::RecreateNow => {
            // Reset notification listener readiness ONLY when recreating a missing WebView so any
            // notification click waking the app from headless mode buffers `PENDING_TARGET`
            // until React mounts and drains it.
            crate::notifications::reset_listener_ready();

            let build_result: Result<tauri::WebviewWindow, String> = (|| {
                let window_cfg = app
                    .config()
                    .app
                    .windows
                    .first()
                    .cloned()
                    .ok_or_else(|| {
                        "missing primary window configuration in tauri.conf.json".to_string()
                    })?;

                tauri::WebviewWindowBuilder::from_config(app, &window_cfg)
                    .map_err(|e| format!("failed to prepare main window builder: {e}"))?
                    .build()
                    .map_err(|e| format!("failed to recreate main WebView window: {e}"))
            })();

            if let Some(ref host) = host {
                if let Ok(mut ctrl) = host.idle.lock() {
                    ctrl.finish_recreate(build_result.is_ok());
                }
            }

            let window = build_result?;

            if let Some(ref host) = host {
                let hook = host
                    .window_created_hook
                    .lock()
                    .ok()
                    .and_then(|guard| guard.clone());
                if let Some(hook) = hook {
                    hook(&window);
                }
            }

            let _ = window.show();
            let _ = window.set_focus();
            tracing::info!("yakyu-core: recreated desktop main WebView window on user reopen");
            Ok(window)
        }
    }
}

/// Format the macOS Dock tile badge label (`None` clears the badge when `unread_total == 0`).
#[cfg(any(target_os = "macos", test))]
fn format_dock_badge_label(unread_total: u32) -> Option<String> {
    (unread_total > 0).then(|| unread_total.to_string())
}

/// Format the desktop tray icon tooltip text showing the live unread count.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn format_tray_tooltip(unread_total: u32) -> String {
    if unread_total > 0 {
        format!("Yakyu Chat ({unread_total} unread)")
    } else {
        "Yakyu Chat".to_string()
    }
}

/// Update the macOS Dock tile badge directly via `NSApplication::sharedApplication().dockTile()`
/// on the main thread so unread counts remain accurate even after the `"main"` WebView is
/// destroyed in headless background mode.
#[cfg(target_os = "macos")]
fn set_macos_dock_badge(app: &AppHandle, unread_total: u32) {
    let label = format_dock_badge_label(unread_total);
    let _ = app.run_on_main_thread(move || {
        use objc2::MainThreadMarker;
        use objc2_app_kit::NSApplication;
        use objc2_foundation::NSString;

        if let Some(mtm) = MainThreadMarker::new() {
            let ns_app = NSApplication::sharedApplication(mtm);
            let dock_tile = ns_app.dockTile();
            let ns_label = label.as_deref().map(NSString::from_str);
            dock_tile.setBadgeLabel(ns_label.as_deref());
        }
    });
}

/// Synchronize OS Dock / taskbar badge count and desktop tray tooltip with `unread_total`,
/// including headless macOS Dock badge updates when the `"main"` WebView has been destroyed.
/// Gated to `#[cfg(desktop)]` because Tauri 2's `WebviewWindow::set_badge_count` is desktop-only.
fn sync_unread_badge(app: &AppHandle, unread_total: u32) {
    #[cfg(desktop)]
    {
        let badge = if unread_total > 0 {
            Some(i64::from(unread_total))
        } else {
            None
        };

        if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
            let _ = window.set_badge_count(badge);
        } else {
            #[cfg(target_os = "macos")]
            set_macos_dock_badge(app, unread_total);
        }

        #[cfg(any(target_os = "linux", target_os = "windows"))]
        if let Some(tray) = app.tray_by_id(MAIN_TRAY_ID) {
            let _ = tray.set_tooltip(Some(format_tray_tooltip(unread_total)));
        }
    }
    #[cfg(not(desktop))]
    {
        let _ = (app, unread_total);
    }
}

fn canonical_bare_jid(jid: &str) -> String {
    jid.split('/')
        .next()
        .unwrap_or(jid)
        .trim()
        .to_ascii_lowercase()
}

fn format_bridge_error(code: &str, message: impl Into<String>) -> String {
    json!({
        "code": code,
        "message": message.into(),
    })
    .to_string()
}

/// Dispatch any JSON-encoded `CoreCommand` to the resident `YakyuRuntime`.
#[tauri::command]
pub async fn yakyu_core_dispatch(
    app: AppHandle,
    window: tauri::WebviewWindow,
    host: State<'_, Arc<YakyuCoreHost>>,
    command_json: String,
) -> Result<String, String> {
    let cmd: CoreCommand = serde_json::from_str(&command_json).map_err(|e| {
        format_bridge_error("invalid_argument", format!("invalid CoreCommand JSON: {e}"))
    })?;
    let sync_badge_after = matches!(
        &cmd,
        CoreCommand::RemoveAccount { .. }
            | CoreCommand::DeleteConversation { .. }
            | CoreCommand::MarkConversationRead { .. }
            | CoreCommand::MarkAllRead { .. }
    );

    match host
        .dispatch_command_with_window(cmd, Some(window.label()))
        .await
    {
        Ok(value) => {
            if sync_badge_after {
                host.sync_unread_badge_if_changed(&app, host.unread_total.load(Ordering::Relaxed));
            }
            serde_json::to_string(&value).map_err(|e| {
                format_bridge_error("internal_error", format!("serialize dispatch result: {e}"))
            })
        }
        Err(err) => Err(format_bridge_error(err.code(), err.to_string())),
    }
}

/// Return the newest refused server certificate for `account` bound to the calling window.
#[tauri::command]
pub fn get_certificate_review(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<YakyuCoreHost>>,
    account: String,
) -> Result<Option<yakyu_core::trust::ReviewSummary>, String> {
    state.get_certificate_review(window.label(), &account)
}

/// Approve the refused certificate once when `challenge`, window, and SPKI `fingerprint` match.
/// Nothing is persisted here; the fresh retry handshake must prove the exact leaf first.
#[tauri::command]
pub fn trust_certificate(
    window: tauri::WebviewWindow,
    state: State<'_, Arc<YakyuCoreHost>>,
    account: String,
    challenge: String,
    fingerprint: String,
) -> Result<(), String> {
    state.trust_certificate(window.label(), &account, &challenge, &fingerprint)
}

/// Withdraw a pending certificate review/approval (specific `challenge` or all for `account`).
#[tauri::command]
pub fn withdraw_certificate_review(
    _window: tauri::WebviewWindow,
    state: State<'_, Arc<YakyuCoreHost>>,
    account: String,
    challenge: Option<String>,
) -> Result<(), String> {
    state.withdraw_certificate_review(&account, challenge.as_deref())
}

/// Return the account's persisted trusted certificate/SPKI pin, failing closed on storage errors.
#[tauri::command]
pub fn get_trusted_certificate(
    state: State<'_, Arc<YakyuCoreHost>>,
    account: String,
) -> Result<Option<yakyu_core::trust::TrustedSummary>, String> {
    state.get_trusted_certificate(&account)
}

/// Forget the account's persisted trusted server key and return it to standard WebPKI verification.
#[tauri::command]
pub fn forget_trusted_certificate(
    state: State<'_, Arc<YakyuCoreHost>>,
    account: String,
) -> Result<(), String> {
    state.forget_trusted_certificate(&account)
}

/// Fetch a complete JSON-serialized `UiSnapshot` (all accounts or one `account_jid`) for
/// instant WebView hydration.
#[tauri::command]
pub async fn yakyu_core_snapshot(
    app: AppHandle,
    host: State<'_, Arc<YakyuCoreHost>>,
    account_jid: Option<String>,
) -> Result<String, String> {
    let epoch_before = host.account_registry_epoch.load(Ordering::SeqCst);
    let snapshot = host
        .build_snapshot_preferring_live(
            account_jid.as_deref(),
            DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT,
        )
        .await
        .map_err(|err| format_bridge_error(err.code(), err.to_string()))?;

    if let Some(total) =
        host.apply_snapshot_metrics_if_current(epoch_before, account_jid.as_deref(), &snapshot)
    {
        host.sync_unread_badge_if_changed(&app, total);
    }

    serde_json::to_string(&snapshot)
        .map_err(|e| format_bridge_error("internal_error", format!("serialize UiSnapshot: {e}")))
}

/// Signal from `TauriCoreBridge.init()` that the React UI mounted, cancelling any pending
/// 30-second idle destruction timer and resynchronizing OS unread badges.
#[tauri::command]
pub fn yakyu_core_webview_ready(
    app: AppHandle,
    host: State<'_, Arc<YakyuCoreHost>>,
) -> Result<Value, String> {
    let status = host.on_webview_ready_internal(&app);
    serde_json::to_value(status).map_err(|e| format_bridge_error("internal_error", e.to_string()))
}

/// Report desktop idle WebView destruction status, resident account count, and unread total.
#[tauri::command]
pub fn yakyu_core_idle_status(host: State<'_, Arc<YakyuCoreHost>>) -> Result<Value, String> {
    let status = host.idle_status();
    serde_json::to_value(status).map_err(|e| format_bridge_error("internal_error", e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_controller_hide_and_cancel_before_30s_keeps_webview_alive() {
        let mut ctrl = IdleWebViewController::new();
        assert!(ctrl.is_alive());
        assert!(!ctrl.is_destroyed());

        let gen1 = ctrl.on_hidden();
        assert!(ctrl.is_hidden_pending_destroy());
        assert!(ctrl.is_alive());

        // User reopens window before 30s elapses -> timer is cancelled.
        assert_eq!(ctrl.begin_reopen(true), ReopenAction::ShowExisting);
        assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
        assert!(ctrl.is_alive());

        // If the old timer still wakes up later, its stale generation is ignored.
        assert!(!ctrl.try_begin_destroy(gen1));
        assert!(ctrl.is_alive());
        assert!(!ctrl.is_destroyed());
    }

    #[test]
    fn idle_controller_30s_elapsed_transitions_to_destroyed_and_reopen_restores_alive() {
        let mut ctrl = IdleWebViewController::new();
        assert_eq!(IDLE_DESTROY_DELAY, Duration::from_secs(30));

        let gen = ctrl.on_hidden();
        assert!(ctrl.try_begin_destroy(gen));
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::Destroying {
                reopen_requested: false
            }
        );
        assert!(ctrl.is_destroyed());
        assert!(!ctrl.is_alive());

        // WindowEvent::Destroyed completes teardown -> Destroyed (no reopen was queued).
        assert!(!ctrl.on_window_destroyed());
        assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);

        // Clicking Tray / Dock / Notification while destroyed requests RecreateNow.
        assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
        assert_eq!(ctrl.state(), WebViewLifecycleState::Recreating);
        // Concurrent second reopen while build is running must not build a duplicate.
        assert_eq!(ctrl.begin_reopen(false), ReopenAction::AlreadyRecreating);
        // Build finishes -> Alive.
        ctrl.finish_recreate(true);
        assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
        assert!(ctrl.is_alive());
        assert!(!ctrl.is_destroyed());
    }

    #[test]
    fn idle_controller_generation_prevents_stale_timer_from_destroying_reopened_or_rehidden_window() {
        let mut ctrl = IdleWebViewController::new();

        // Hide #1 arms generation 1.
        let gen1 = ctrl.on_hidden();
        // User reopens, then hides again -> arms generation 3.
        assert_eq!(ctrl.begin_reopen(true), ReopenAction::ShowExisting);
        let gen2 = ctrl.on_hidden();
        assert_ne!(gen1, gen2);
        assert_eq!(ctrl.current_generation(), gen2);

        // Stale timer from Hide #1 fires -> MUST NOT destroy the window!
        assert!(!ctrl.try_begin_destroy(gen1));
        assert!(ctrl.is_hidden_pending_destroy());
        assert!(ctrl.is_alive());

        // WebView ready cancels Hide #2 as well.
        ctrl.on_webview_ready();
        assert!(!ctrl.try_begin_destroy(gen2));
        assert!(ctrl.is_alive());
    }

    #[test]
    fn idle_controller_rollback_restores_alive_on_destroy_error() {
        let mut ctrl = IdleWebViewController::new();
        let gen = ctrl.on_hidden();
        assert!(ctrl.try_begin_destroy(gen));
        assert!(ctrl.is_destroyed());

        assert!(!ctrl.rollback_destroy_failure());
        assert!(ctrl.is_alive());
        assert!(!ctrl.is_destroyed());
    }

    #[test]
    fn idle_status_serializes_expected_camel_case_shape() {
        let status = CoreIdleStatus {
            idle_timeout_secs: 30,
            webview_alive: false,
            resident_accounts: 2,
            unread_total: 7,
            key_vault_path: "/tmp/app-data/openpgp".to_string(),
            keychain_backed: true,
        };
        let value = serde_json::to_value(&status).unwrap();
        assert_eq!(
            value,
            json!({
                "idleTimeoutSecs": 30,
                "webviewAlive": false,
                "residentAccounts": 2,
                "unreadTotal": 7,
                "keyVaultPath": "/tmp/app-data/openpgp",
                "keychainBacked": true,
            })
        );
    }

    fn fresh_tmp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::AtomicU64;
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("yakyu-core-host-{label}-{pid}-{n}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn tauri_key_vault_loads_legacy_pqc_key_with_zero_migration() {
        let app_data_dir = fresh_tmp_dir("pqc-vault");
        let jid = "alice@example.com";

        // Generate a real RFC 9980 post-quantum OpenPGP key and a legacy v4 secondary key,
        // then persist them using the exact legacy desktop/mobile `openpgp_storage::KeyStorage`.
        let pqc_bundle =
            yakyu_openpgp::generate_key("xmpp:alice@example.com", yakyu_openpgp::KeyProfile::V6Pqc)
                .unwrap();
        let legacy_v4 = yakyu_openpgp::generate_key(
            "xmpp:alice@example.com",
            yakyu_openpgp::KeyProfile::V4Cv25519,
        )
        .unwrap();
        let pqc_cert = Cert::from_bytes(pqc_bundle.secret_armored.as_bytes()).unwrap();
        let v4_cert = Cert::from_bytes(legacy_v4.secret_armored.as_bytes()).unwrap();

        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        legacy_storage.save(jid, &pqc_cert).unwrap();
        legacy_storage.save_secondary(jid, &[v4_cert]).unwrap();

        // Confirm the exact production file layout under `<app_data>/openpgp/<sanitized_jid>.tsk.asc`.
        let expected_primary_path = app_data_dir
            .join("openpgp")
            .join("alice@example.com.tsk.asc");
        let expected_secondary_path = app_data_dir
            .join("openpgp")
            .join("alice@example.com.decrypt-only.tsk.asc");
        assert!(
            expected_primary_path.exists(),
            "legacy primary TSK must exist at {}",
            expected_primary_path.display()
        );
        assert!(
            expected_secondary_path.exists(),
            "legacy secondary TSK must exist at {}",
            expected_secondary_path.display()
        );

        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            Arc::clone(&legacy_storage),
            app_data_dir.join("openpgp"),
        ));
        let mut runtime = YakyuRuntime::new();
        let config = yakyu_core::AccountConfig::new(jid, Some("secret".into()));
        let added_jid = runtime
            .add_native_account_with_vault(
                config,
                app_data_dir.join("yakyu-core"),
                Arc::clone(&vault) as Arc<dyn KeyVaultBackend>,
            )
            .await
            .unwrap();
        assert_eq!(added_jid, jid);

        let status = runtime.account(jid).unwrap().openpgp().account_status();
        assert!(status.has_key);
        let loaded_primary = status
            .primary_key
            .expect("YakyuRuntime must load legacy primary PQC key with zero migration");
        assert_eq!(loaded_primary.fingerprint, pqc_bundle.fingerprint);
        assert!(
            loaded_primary.is_post_quantum,
            "loaded primary key must preserve RFC 9980 post-quantum status"
        );
        assert_eq!(loaded_primary.version, 6);
        assert_eq!(status.secondary_keys.len(), 1);
        assert_eq!(status.secondary_keys[0].fingerprint, legacy_v4.fingerprint);

        // Verify forget removes the legacy TSK files cleanly.
        vault.forget(jid).unwrap();
        assert!(!expected_primary_path.exists());
        assert!(!expected_secondary_path.exists());
        assert!(vault.load_primary(jid).unwrap().is_none());

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[cfg(desktop)]
    #[tokio::test]
    async fn tauri_key_vault_preserves_keychain_backed_flag_with_secret_store() {
        struct MemorySecretStore {
            items: StdMutex<std::collections::HashMap<String, String>>,
        }

        impl crate::credentials::SecretStore for MemorySecretStore {
            fn get(&self, account: &str) -> Result<Option<String>, String> {
                Ok(self.items.lock().unwrap().get(account).cloned())
            }

            fn set(&self, account: &str, secret: &str) -> Result<(), String> {
                self.items
                    .lock()
                    .unwrap()
                    .insert(account.to_string(), secret.to_string());
                Ok(())
            }

            fn delete(&self, account: &str) -> Result<(), String> {
                self.items.lock().unwrap().remove(account);
                Ok(())
            }
        }

        let app_data_dir = fresh_tmp_dir("keychain-vault");
        let jid = "bob@example.com";
        let store = Arc::new(MemorySecretStore {
            items: StdMutex::new(std::collections::HashMap::new()),
        });
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing_with_store(
            app_data_dir.clone(),
            store,
        ));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            Arc::clone(&legacy_storage),
            app_data_dir.join("openpgp"),
        ));

        let pqc_bundle =
            yakyu_openpgp::generate_key("xmpp:bob@example.com", yakyu_openpgp::KeyProfile::V6Pqc)
                .unwrap();
        let saved_in_keychain = vault
            .save_primary(jid, pqc_bundle.secret_armored.as_str())
            .unwrap();
        assert!(saved_in_keychain);
        assert!(vault.is_keychain_backed());

        let mut runtime = YakyuRuntime::new();
        let config = yakyu_core::AccountConfig::new(jid, None);
        runtime
            .add_native_account_with_vault(
                config,
                app_data_dir.join("yakyu-core"),
                Arc::clone(&vault) as Arc<dyn KeyVaultBackend>,
            )
            .await
            .unwrap();

        let status = runtime.account(jid).unwrap().openpgp().account_status();
        assert!(status.keychain_backed);
        let primary = status.primary_key.expect("keychain-backed primary key loaded");
        assert_eq!(primary.fingerprint, pqc_bundle.fingerprint);
        assert!(primary.keychain_backed);
        assert!(primary.is_post_quantum);

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn idle_destroy_gating_requires_resident_account_or_explicit_opt_in() {
        assert!(!should_destroy_idle_webview(0, false));
        assert!(should_destroy_idle_webview(1, false));
        assert!(should_destroy_idle_webview(3, false));
        assert!(should_destroy_idle_webview(0, true));

        let app_data_dir = fresh_tmp_dir("idle-gating");
        let jid = "carol@example.com";
        let pqc_bundle = yakyu_openpgp::generate_key(
            "xmpp:carol@example.com",
            yakyu_openpgp::KeyProfile::V6Pqc,
        )
        .unwrap();
        let pqc_cert = Cert::from_bytes(pqc_bundle.secret_armored.as_bytes()).unwrap();
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        legacy_storage.save(jid, &pqc_cert).unwrap();

        let vault_path = app_data_dir.join("openpgp");
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            vault_path.clone(),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        // No resident accounts yet (e.g. Login screen or legacy mode) -> must NOT destroy WebView.
        assert!(!host.should_destroy_on_idle());
        let initial_status = host.idle_status();
        assert_eq!(initial_status.resident_accounts, 0);
        assert_eq!(
            initial_status.key_vault_path,
            vault_path.to_string_lossy().as_ref()
        );
        assert!(!initial_status.keychain_backed);

        // Explicit opt-in enables destruction even before an account is added.
        host.set_idle_destroy_opt_in(true);
        assert!(host.should_destroy_on_idle());
        host.set_idle_destroy_opt_in(false);
        assert!(!host.should_destroy_on_idle());

        // Adding a resident account through `dispatch_command` wires `TauriKeyVaultBackend`
        // AND enables 30s idle WebView destruction automatically.
        let config = yakyu_core::AccountConfig::new(jid, None);
        let added = host
            .dispatch_command(CoreCommand::AddAccount { config })
            .await
            .unwrap();
        assert_eq!(added["accountJid"], jid);
        assert_eq!(host.idle_status().resident_accounts, 1);
        assert!(host.should_destroy_on_idle());

        let pgp_status = host
            .dispatch_command(CoreCommand::GetOpenPgpStatus {
                account_jid: jid.to_string(),
            })
            .await
            .unwrap();
        assert_eq!(pgp_status["hasKey"], true);
        assert_eq!(pgp_status["primaryKey"]["fingerprint"], pqc_bundle.fingerprint);
        assert_eq!(pgp_status["primaryKey"]["isPostQuantum"], true);

        // Removing the last resident account disables idle WebView destruction again.
        host.dispatch_command(CoreCommand::RemoveAccount {
            account_jid: jid.to_string(),
            purge_data: false,
            preserve_openpgp_keys: true,
            invalidate_fast_token: false,
        })
        .await
        .unwrap();
        assert_eq!(host.idle_status().resident_accounts, 0);
        assert!(!host.should_destroy_on_idle());

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn reconnect_backoff_grows_exponentially_caps_at_60s_and_resets_on_success() {
        let mut backoff = ReconnectBackoff::new();
        assert!(!backoff.should_reconnect());
        assert_eq!(backoff.next_base_delay(), None);

        backoff.mark_connected();
        assert!(backoff.should_reconnect());
        assert_eq!(backoff.attempts(), 0);

        let expected = [1, 2, 4, 8, 16, 32, 60, 60, 60];
        for (idx, secs) in expected.iter().enumerate() {
            assert_eq!(
                backoff.next_base_delay(),
                Some(Duration::from_secs(*secs)),
                "step {idx}"
            );
            assert_eq!(backoff.attempts(), (idx + 1) as u32);
        }

        // Successful reconnect resets backoff back to the initial 1-second step.
        backoff.on_reconnect_success();
        assert_eq!(backoff.attempts(), 0);
        assert!(backoff.should_reconnect());
        assert_eq!(backoff.next_base_delay(), Some(Duration::from_secs(1)));
        assert_eq!(backoff.next_base_delay(), Some(Duration::from_secs(2)));
    }

    #[test]
    fn reconnect_backoff_jitter_stays_within_bounds_and_never_exceeds_60s() {
        let mut backoff = ReconnectBackoff::new();
        backoff.mark_connected();

        // Attempt 0: base 1s -> jitter 0..=200ms -> 1000..=1200ms
        let d0 = backoff.next_delay_with_jitter(u64::MAX).unwrap();
        assert!(d0 >= Duration::from_secs(1));
        assert!(d0 <= Duration::from_millis(1_200));

        // Exhaust attempts up to the 60s cap.
        for seed in [0u64, 1, 123_456, u64::MAX] {
            let capped = apply_reconnect_jitter(RECONNECT_MAX_DELAY, RECONNECT_MAX_DELAY, seed);
            assert_eq!(capped, RECONNECT_MAX_DELAY);
        }

        // Intermediate 32s step: jitter capped at +2s -> 32s..=34s.
        let mid = apply_reconnect_jitter(Duration::from_secs(32), RECONNECT_MAX_DELAY, 2_000);
        assert_eq!(mid, Duration::from_secs(34));
    }

    #[test]
    fn reconnect_backoff_suppressed_on_explicit_user_disconnect() {
        let mut backoff = ReconnectBackoff::new();
        backoff.mark_connected();
        assert_eq!(backoff.next_base_delay(), Some(Duration::from_secs(1)));
        assert_eq!(backoff.next_base_delay(), Some(Duration::from_secs(2)));

        // Explicit user Disconnect suppresses all automatic reconnect attempts.
        backoff.mark_user_disconnected();
        assert!(!backoff.should_reconnect());
        assert_eq!(backoff.attempts(), 0);
        assert_eq!(backoff.next_base_delay(), None);
        assert_eq!(backoff.next_delay_with_jitter(42), None);

        // User explicitly reconnects later -> auto-reconnect resumes fresh at 1s.
        backoff.mark_connected();
        assert!(backoff.should_reconnect());
        assert_eq!(backoff.next_base_delay(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn wake_nudge_cancels_backoff_timer_and_marks_live_sockets_for_ping_without_touching_disconnected() {
        let app_data_dir = fresh_tmp_dir("wake-nudge");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        host.register_connected_account("reconnecting@example.com");
        host.register_connected_account("live@example.com");
        host.register_connected_account("loggedout@example.com");
        host.mark_user_disconnected("loggedout@example.com");

        // Push reconnecting@example.com deep into backoff (~32s).
        for _ in 0..5 {
            assert!(host
                .schedule_reconnect_if_desired("reconnecting@example.com")
                .is_some());
        }
        // Before nudge, reconnecting@example.com is not due yet.
        let (due_before, earliest_before, ping_dl_before, live_before, any_desired) =
            host.snapshot_pump_schedule(Instant::now());
        assert!(any_desired);
        assert!(due_before.is_empty());
        assert!(earliest_before.is_some());
        assert!(ping_dl_before.is_none());
        assert_eq!(live_before.len(), 1);
        assert_eq!(live_before[0].0, "live@example.com");
        assert!(!live_before[0].2);
        assert!(live_before[0].3.is_none());

        // Laptop wakes from sleep -> nudge cancels backoff AND marks live socket for immediate ping.
        let rx = host.nudge_tx.subscribe();
        host.nudge_reconnect("test-wake");
        assert!(rx.has_changed().unwrap());

        let (due_after, _earliest_after, _ping_dl_after, live_after, _) =
            host.snapshot_pump_schedule(Instant::now());
        assert_eq!(due_after, vec!["reconnecting@example.com".to_string()]);
        assert_eq!(live_after.len(), 1);
        assert_eq!(live_after[0].0, "live@example.com");
        assert!(
            live_after[0].2,
            "live socket should be flagged for immediate keepalive ping on wake"
        );
        // Explicitly disconnected account MUST remain suppressed.
        assert!(!host.is_desired_connected("loggedout@example.com"));

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn native_notification_posts_when_unfocused_minimized_hidden_or_destroyed() {
        // Destroyed (headless mode) -> MUST post.
        assert!(should_post_native_notification(
            false, true, false, false, false
        ));
        assert!(should_post_native_notification(
            false, false, false, false, false
        ));
        // Hidden pending 30s destroy -> MUST post.
        assert!(should_post_native_notification(
            true, true, false, false, false
        ));
        // Window exists but invisible -> MUST post.
        assert!(should_post_native_notification(
            true, false, false, false, false
        ));
        // Window visible on screen but minimized -> MUST post.
        assert!(should_post_native_notification(
            true, false, true, true, false
        ));
        // Window visible & unminimized, but user switched to another app (unfocused) -> MUST post!
        assert!(should_post_native_notification(
            true, false, true, false, false
        ));
        // ONLY suppress native OS notification when main window exists, is visible,
        // is NOT minimized, AND is focused.
        assert!(!should_post_native_notification(
            true, false, true, false, true
        ));
    }

    #[test]
    fn badge_and_tray_label_formatting_handles_zero_and_nonzero_counts() {
        assert_eq!(format_dock_badge_label(0), None);
        assert_eq!(format_dock_badge_label(1).as_deref(), Some("1"));
        assert_eq!(format_dock_badge_label(42).as_deref(), Some("42"));

        assert_eq!(format_tray_tooltip(0), "Yakyu Chat");
        assert_eq!(format_tray_tooltip(3), "Yakyu Chat (3 unread)");
    }

    #[test]
    fn multi_account_unread_aggregation_tracks_reads_notifications_and_account_removal() {
        let mut tracker = UnreadTracker::new();
        assert_eq!(tracker.total(), 0);

        // Account A has 3 unread across two conversations; Account B has 1 unread -> total 4.
        assert_eq!(
            tracker.apply_account_snapshot(
                "alice@example.com",
                [("bob@example.com", 2), ("carol@example.com", 1)],
                3,
            ),
            3
        );
        assert_eq!(
            tracker.apply_account_snapshot(
                "work@corp.example",
                [("dev@rooms.corp.example", 1)],
                1,
            ),
            4
        );

        // User reads Account A's conversations -> Account A drops to 0, Account B stays 1 -> total 1!
        assert_eq!(
            tracker.update_conversation("ALICE@example.com/desktop", "bob@example.com", 0),
            2
        );
        assert_eq!(
            tracker.update_conversation("alice@example.com", "carol@example.com", 0),
            1
        );

        // Single-account snapshot refresh for Account A must NOT clobber Account B's unread count.
        assert_eq!(
            tracker.apply_account_snapshot("alice@example.com", [("bob@example.com", 0)], 0),
            1
        );

        // Notification on Account B updates Account B's total while preserving Account A's count.
        assert_eq!(tracker.update_account_notification("work@corp.example", 2), 2);

        // Deleting a conversation removes its unread count without touching sibling conversations.
        assert_eq!(
            tracker.apply_account_snapshot(
                "alice@example.com",
                [("bob@example.com", 3), ("carol@example.com", 2)],
                5,
            ),
            7
        );
        assert_eq!(
            tracker.remove_conversation("alice@example.com", "bob@example.com"),
            4
        );
        assert_eq!(
            tracker.remove_conversation("alice@example.com", "carol@example.com"),
            2
        );

        // Removing Account B clears its contribution cleanly.
        assert_eq!(tracker.remove_account("work@corp.example"), 0);
    }

    #[test]
    fn idle_destroy_destroying_reopen_requested_recreates_on_window_destroyed() {
        let mut ctrl = IdleWebViewController::new();

        // Hide arms generation G1; concurrent reopen cancels G1 before it fires.
        let gen1 = ctrl.on_hidden();
        assert_eq!(ctrl.begin_reopen(true), ReopenAction::ShowExisting);
        assert!(!ctrl.try_begin_destroy(gen1));
        assert!(ctrl.is_alive());

        // Hide #2 elapses -> enters `Destroying { reopen_requested: false }`.
        let gen2 = ctrl.on_hidden();
        assert!(ctrl.try_begin_destroy(gen2));
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::Destroying {
                reopen_requested: false
            }
        );

        // User clicks Dock/Tray/Notification while `window.destroy()` is still in flight ->
        // MUST NOT call show() on the dying window; latches `reopen_requested = true`.
        assert_eq!(ctrl.begin_reopen(true), ReopenAction::QueuedBehindDestroy);
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::Destroying {
                reopen_requested: true
            }
        );

        // `WindowEvent::Destroyed` arrives -> transitions to `Destroyed` and returns `true`
        // so the host spawns `ensure_main_window` now that teardown completed.
        assert!(ctrl.on_window_destroyed());
        assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);
        assert!(!ctrl.try_begin_destroy(gen2));

        // Recreate path: transitions `Destroyed -> Recreating`, failed build rolls back to
        // `Destroyed`, and successful retry transitions `Recreating -> Alive`.
        assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
        assert_eq!(ctrl.state(), WebViewLifecycleState::Recreating);
        ctrl.finish_recreate(false);
        assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);

        assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
        ctrl.finish_recreate(true);
        assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
        assert!(ctrl.is_alive());
        assert!(!ctrl.is_destroyed());
    }

    #[tokio::test]
    async fn pending_ping_deadline_timeout_drops_dead_connection_and_schedules_reconnect() {
        let app_data_dir = fresh_tmp_dir("ping-deadline");
        let jid = "pinger@example.com";
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        // Register account in runtime and mark it desired + live connected.
        host.dispatch_command(CoreCommand::AddAccount {
            config: yakyu_core::AccountConfig::new(jid, None),
        })
        .await
        .unwrap();
        host.register_connected_account(jid);

        // Arming a future ping deadline surfaces in `snapshot_pump_schedule` and is cleared
        // immediately by any inbound XMPP activity.
        let future_deadline = Instant::now() + Duration::from_secs(10);
        host.arm_pending_ping_deadline(jid, future_deadline);
        let (_, _, earliest_ping, live, _) = host.snapshot_pump_schedule(Instant::now());
        assert_eq!(earliest_ping, Some(future_deadline));
        assert_eq!(live[0].3, Some(future_deadline));
        assert!(!host.is_ping_deadline_expired(jid, Instant::now()));

        host.record_keepalive_activity(jid);
        let (_, _, earliest_after_activity, live_after_activity, _) =
            host.snapshot_pump_schedule(Instant::now());
        assert!(earliest_after_activity.is_none());
        assert!(live_after_activity[0].3.is_none());

        // Arm an already-expired deadline -> `handle_keepalive_ping_timeout` invokes
        // `drop_dead_connection_preserving_sm` (clearing `is_connected`), keeps account desired,
        // clears `pending_ping_deadline`, and schedules exponential-backoff reconnect!
        let mut sub = host.event_bus.subscribe();
        let expired = Instant::now() - Duration::from_millis(1);
        host.arm_pending_ping_deadline(jid, expired);
        assert!(host.is_ping_deadline_expired(jid, Instant::now()));

        host.handle_keepalive_ping_timeout(jid).await;

        let (_, earliest_retry, earliest_ping_after, live_after, any_desired) =
            host.snapshot_pump_schedule(Instant::now());
        assert!(any_desired, "account must remain desired-connected after ping timeout");
        assert!(live_after.is_empty(), "timed-out socket must leave live set");
        assert!(earliest_ping_after.is_none());
        assert!(
            earliest_retry.is_some(),
            "exponential backoff reconnect retry must be scheduled"
        );
        {
            let slot = host.require_slot(jid).unwrap();
            let guard = slot.session.lock().await;
            assert!(!guard.as_ref().unwrap().is_connected());
        }

        // Verify `ConnectionStatus::Reconnecting` was emitted on the event bus.
        let mut saw_reconnecting = false;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(20), sub.next()).await
        {
            if matches!(
                ev,
                CoreEvent::ConnectionChanged {
                    ref account_jid,
                    status: ConnectionStatus::Reconnecting,
                    ..
                } if account_jid == jid
            ) {
                saw_reconnecting = true;
                break;
            }
        }
        assert!(
            saw_reconnecting,
            "ping timeout must emit ConnectionStatus::Reconnecting"
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn tauri_key_vault_tracks_keychain_backing_per_account_without_bleeding() {
        let app_data_dir = fresh_tmp_dir("per-account-keychain");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = TauriKeyVaultBackend::from_storage(legacy_storage, app_data_dir.join("openpgp"));

        // Account A backed by keychain; Account B backed by file fallback.
        vault.record_account_keychain_backed("alice@example.com", true);
        vault.record_account_keychain_backed("bob@example.com", false);

        assert!(vault.is_account_keychain_backed("alice@example.com"));
        assert!(vault.is_account_keychain_backed("ALICE@example.com/resource"));
        assert!(!vault.is_account_keychain_backed("bob@example.com"));
        assert!(vault.is_keychain_backed());

        // Forgetting Alice removes only Alice's entry; Bob remains false.
        vault.forget("alice@example.com").unwrap();
        assert!(!vault.is_account_keychain_backed("alice@example.com"));
        assert!(!vault.is_account_keychain_backed("bob@example.com"));
        assert!(!vault.is_keychain_backed());

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn cancel_pending_destroy_only_cancels_hidden_pending_and_never_clobbers_other_states() {
        let mut ctrl = IdleWebViewController::new();
        // Alive -> no-op.
        assert!(!ctrl.cancel_pending_destroy());
        assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);

        // HiddenPendingDestroy -> cancelled back to Alive and generation advances.
        let gen1 = ctrl.on_hidden();
        assert!(ctrl.cancel_pending_destroy());
        assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
        assert!(!ctrl.try_begin_destroy(gen1));

        // Destroying -> MUST NOT be clobbered!
        let gen2 = ctrl.on_hidden();
        assert!(ctrl.try_begin_destroy(gen2));
        assert!(!ctrl.cancel_pending_destroy());
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::Destroying {
                reopen_requested: false
            }
        );

        // Destroyed -> MUST NOT be clobbered!
        assert!(!ctrl.on_window_destroyed());
        assert!(!ctrl.cancel_pending_destroy());
        assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);

        // Recreating -> MUST NOT be clobbered!
        assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
        assert!(!ctrl.cancel_pending_destroy());
        assert_eq!(ctrl.state(), WebViewLifecycleState::Recreating);
    }

    #[test]
    fn cancel_if_generation_only_cancels_exact_matching_generation() {
        let mut ctrl = IdleWebViewController::new();
        let gen1 = ctrl.on_hidden();
        let gen2 = ctrl.on_hidden();
        assert_ne!(gen1, gen2);

        // Stale gen1 must NOT cancel gen2.
        assert!(!ctrl.cancel_if_generation(gen1));
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::HiddenPendingDestroy { generation: gen2 }
        );

        // Exact gen2 cancels back to Alive and advances generation.
        assert!(ctrl.cancel_if_generation(gen2));
        assert_eq!(ctrl.state(), WebViewLifecycleState::Alive);
        assert!(!ctrl.try_begin_destroy(gen2));

        // Non-HiddenPendingDestroy states are untouched.
        let gen3 = ctrl.on_hidden();
        assert!(ctrl.try_begin_destroy(gen3));
        assert!(!ctrl.cancel_if_generation(gen3));
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::Destroying {
                reopen_requested: false
            }
        );
    }

    #[test]
    fn is_alive_is_true_only_for_alive_and_hidden_pending_destroy() {
        let mut ctrl = IdleWebViewController::new();
        assert!(ctrl.is_alive()); // Alive

        let gen = ctrl.on_hidden();
        assert!(ctrl.is_alive()); // HiddenPendingDestroy

        assert!(ctrl.try_begin_destroy(gen));
        assert!(!ctrl.is_alive()); // Destroying

        assert!(!ctrl.on_window_destroyed());
        assert!(!ctrl.is_alive()); // Destroyed

        assert_eq!(ctrl.begin_reopen(false), ReopenAction::RecreateNow);
        assert!(!ctrl.is_alive()); // Recreating

        ctrl.finish_recreate(true);
        assert!(ctrl.is_alive()); // Alive again
    }

    #[test]
    fn on_webview_ready_does_not_clobber_destroying_or_destroyed() {
        let mut ctrl = IdleWebViewController::new();

        // Hide -> Destroying with queued reopen: late `on_webview_ready()` from the dying
        // WebView MUST NOT overwrite `Destroying { reopen_requested: true }`.
        let gen = ctrl.on_hidden();
        assert!(ctrl.try_begin_destroy(gen));
        assert_eq!(ctrl.begin_reopen(true), ReopenAction::QueuedBehindDestroy);
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::Destroying {
                reopen_requested: true
            }
        );

        ctrl.on_webview_ready();
        assert_eq!(
            ctrl.state(),
            WebViewLifecycleState::Destroying {
                reopen_requested: true
            }
        );
        // `on_window_destroyed()` still observes `reopen_requested == true`.
        assert!(ctrl.on_window_destroyed());
        assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);

        // Late `on_webview_ready()` after `Destroyed` MUST NOT clobber `Destroyed`.
        ctrl.on_webview_ready();
        assert_eq!(ctrl.state(), WebViewLifecycleState::Destroyed);
        assert!(!ctrl.is_alive());
    }

    #[test]
    fn shutting_down_blocks_idle_destroy_and_reopen() {
        let app_data_dir = fresh_tmp_dir("shutting-down");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        host.set_idle_destroy_opt_in(true);
        assert!(!host.is_shutting_down());
        assert!(host.should_destroy_on_idle());

        host.begin_shutdown();
        assert!(host.is_shutting_down());
        assert!(
            !host.should_destroy_on_idle(),
            "begin_shutdown must disable idle destruction gating"
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn local_fast_path_commands_never_block_behind_runtime_mutex() {
        let app_data_dir = fresh_tmp_dir("fast-path-nonblocking");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = Arc::new(YakyuCoreHost::new_for_tests(
            app_data_dir.join("yakyu-core"),
            vault,
        ));

        let jid = "fastpath@example.com";
        let mut cfg = yakyu_core::AccountConfig::new(jid, None);
        cfg.auto_connect = false;
        host.dispatch_command(CoreCommand::AddAccount { config: cfg })
            .await
            .expect("add account");

        // Hold the account's session lock to simulate a slow in-flight network IQ
        // (such as `ListServerPublishedKeys` or `FetchMam`).
        let blocker_slot = host.require_slot(jid).unwrap();
        let _runtime_blocker = blocker_slot.session.lock().await;

        let started = Instant::now();
        let secondary = tokio::time::timeout(
            Duration::from_millis(200),
            host.dispatch_command(CoreCommand::ListSecondaryKeys {
                account_jid: jid.into(),
            }),
        )
        .await
        .expect("ListSecondaryKeys must NOT stall behind runtime mutex!")
        .expect("ListSecondaryKeys succeeded");
        assert!(secondary.is_array());

        let status = tokio::time::timeout(
            Duration::from_millis(200),
            host.dispatch_command(CoreCommand::GetOpenPgpStatus {
                account_jid: jid.into(),
            }),
        )
        .await
        .expect("GetOpenPgpStatus must NOT stall behind runtime mutex!")
        .expect("GetOpenPgpStatus succeeded");
        assert!(status.is_object());

        let msgs = tokio::time::timeout(
            Duration::from_millis(200),
            host.dispatch_command(CoreCommand::LoadMessages {
                account_jid: jid.into(),
                conversation_jid: "peer@example.com".into(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 50,
            }),
        )
        .await
        .expect("LoadMessages must NOT stall behind runtime mutex!")
        .expect("LoadMessages succeeded");
        assert!(msgs.is_array());

        let cached_avatar = tokio::time::timeout(
            Duration::from_millis(200),
            host.dispatch_command(CoreCommand::FetchAvatar {
                account_jid: jid.into(),
                jid: jid.into(),
                cache_only: true,
                force: false,
            }),
        )
        .await
        .expect("cache_only FetchAvatar must NOT stall behind runtime mutex!")
        .expect("FetchAvatar cache_only succeeded");
        assert!(cached_avatar.is_object());

        assert!(
            started.elapsed() < Duration::from_millis(200),
            "all local fast-path commands must complete immediately without blocking"
        );
        drop(_runtime_blocker);
        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn fast_path_snapshot_preserves_multi_resource_presence_muc_joined_and_batch_cached_avatars(
    ) {
        let app_data_dir = fresh_tmp_dir("fast-path-presence-muc-avatars");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = Arc::new(YakyuCoreHost::new_for_tests(
            app_data_dir.join("yakyu-core"),
            vault,
        ));

        let account_jid = "me@example.com";
        let room_jid = "dev@conference.example.com";
        let store = Arc::new(yakyu_store::InMemoryAccountStore::new(account_jid));

        // 1. Pre-populate InMemoryAccountStore with 2 cached avatars + 1 negative miss + 1 bookmark.
        let alice_avatar = json!({
            "jid": "alice@example.com",
            "id": "sha1-alice",
            "hash": "sha1-alice",
            "mediaType": "image/png",
            "bytes": 5,
            "dataBase64": "QUxJQ0U=",
            "dataUrl": "data:image/png;base64,QUxJQ0U=",
        });
        let bob_avatar = json!({
            "jid": "bob@example.com",
            "id": "sha1-bob",
            "hash": "sha1-bob",
            "mediaType": "image/png",
            "bytes": 3,
            "dataBase64": "Qk9C",
            "dataUrl": "data:image/png;base64,Qk9C",
        });
        let charlie_miss = json!({
            "jid": "charlie@example.com",
            "avatar": null,
            "cachedMissAtMs": 1_700_000_000_000i64,
        });
        store
            .put_kv(
                KV_NS_AVATAR_CACHE,
                "alice@example.com",
                &serde_json::to_vec(&alice_avatar).unwrap(),
            )
            .await
            .unwrap();
        store
            .put_kv(
                KV_NS_AVATAR_CACHE,
                "bob@example.com",
                &serde_json::to_vec(&bob_avatar).unwrap(),
            )
            .await
            .unwrap();
        store
            .put_kv(
                KV_NS_AVATAR_CACHE,
                "charlie@example.com",
                &serde_json::to_vec(&charlie_miss).unwrap(),
            )
            .await
            .unwrap();
        store
            .upsert_bookmark(&yakyu_store::MucBookmarkRecord {
                room_jid: room_jid.to_string(),
                name: Some("Dev".to_string()),
                nick: Some("me".to_string()),
                autojoin: true,
                password: None,
                notify_level: None,
            })
            .await
            .unwrap();

        {
            let cfg = yakyu_core::AccountConfig::new(account_jid, None);
            let mut session = AccountSession::new(
                cfg,
                Arc::clone(&store) as Arc<dyn AccountStore>,
                host.event_bus.clone(),
            );
            session.initialize().await.expect("initialize in-memory account");
            host.insert_slot(account_jid.to_string(), session);
        }

        // 2. Emit MucJoining, MucJoined, 3 MucOccupantUpdated, and multi-resource PresenceUpdated
        //    through the host's sequenced CoreEvent fast-handle synchronizer.
        let mut seq = host.event_bus.current_seq();
        let mut next_seq = || {
            seq += 1;
            seq
        };
        host.apply_event_to_fast_handles(
            next_seq(),
            &CoreEvent::MucJoining {
                account_jid: account_jid.into(),
                room_jid: room_jid.into(),
                nick: "me".into(),
            },
        );
        host.apply_event_to_fast_handles(
            next_seq(),
            &CoreEvent::MucJoined {
                account_jid: account_jid.into(),
                room_jid: room_jid.into(),
                nick: "me".into(),
            },
        );
        for nick in ["alice", "bob", "carol"] {
            host.apply_event_to_fast_handles(
                next_seq(),
                &CoreEvent::MucOccupantUpdated {
                    account_jid: account_jid.into(),
                    occupant: yakyu_core::MucOccupant {
                        room_jid: room_jid.into(),
                        nick: nick.into(),
                        affiliation: None,
                        role: None,
                        real_jid: Some(format!("{nick}@example.com")),
                        occupant_id: Some(format!("occ-{nick}")),
                        hats: Vec::new(),
                        online: true,
                        show: None,
                        status: None,
                        avatar_hash: None,
                    },
                },
            );
        }

        let presence_event = |from: &str, ptype: &str, show: Option<&str>, status: Option<&str>| -> CoreEvent {
            serde_json::from_value(json!({
                "type": "presenceUpdated",
                "account_jid": account_jid,
                "from": from,
                "presence_type": ptype,
                "show": show,
                "status": status,
            }))
            .expect("deserialize PresenceUpdated")
        };
        host.apply_event_to_fast_handles(
            next_seq(),
            &presence_event(
                "bob@example.com/phone",
                "available",
                Some("away"),
                Some("Mobile"),
            ),
        );
        host.apply_event_to_fast_handles(
            next_seq(),
            &presence_event(
                "bob@example.com/desktop",
                "available",
                None,
                Some("At desk"),
            ),
        );
        host.apply_event_to_fast_handles(
            next_seq(),
            &presence_event("bob@example.com/phone", "unavailable", None, None),
        );
        // Transient Reconnecting must NOT wipe MUC occupants in fast handles.
        host.apply_event_to_fast_handles(
            next_seq(),
            &CoreEvent::ConnectionChanged {
                account_jid: account_jid.into(),
                status: ConnectionStatus::Reconnecting,
                bound_jid: None,
                fast_token: None,
                connection_security: None,
            },
        );

        // 3. Hold the account's session lock to simulate a busy network IQ / 30s-idle recreate.
        let blocker_slot = host.require_slot(account_jid).unwrap();
        let _runtime_blocker = blocker_slot.session.lock().await;

        // 4a. Lock-free batch GetCachedAvatars returns both cached avatars in 1 call without blocking.
        let cached_avatars = tokio::time::timeout(
            Duration::from_millis(200),
            host.try_dispatch_local_fast_path(&CoreCommand::GetCachedAvatars {
                account_jid: account_jid.into(),
                jids: vec![
                    "alice@example.com".into(),
                    "bob@example.com".into(),
                    "charlie@example.com".into(),
                    "missing@example.com".into(),
                ],
            }),
        )
        .await
        .expect("GetCachedAvatars must not block on runtime.lock()")
        .expect("GetCachedAvatars must be served by local fast path")
        .expect("GetCachedAvatars must succeed");

        let extract_avatar = |val: &Value, target_jid: &str| -> Option<Value> {
            let container = val.get("avatars").unwrap_or(val);
            if let Some(obj) = container.as_object() {
                obj.get(target_jid).cloned()
            } else if let Some(arr) = container.as_array() {
                arr.iter()
                    .find(|item| item.get("jid").and_then(Value::as_str) == Some(target_jid))
                    .cloned()
            } else {
                None
            }
        };
        let alice_out = extract_avatar(&cached_avatars, "alice@example.com")
            .expect("alice@example.com cached avatar must be returned");
        assert_eq!(alice_out.get("hash").and_then(Value::as_str), Some("sha1-alice"));
        assert_eq!(
            alice_out.get("dataUrl").and_then(Value::as_str),
            Some("data:image/png;base64,QUxJQ0U=")
        );
        let bob_out = extract_avatar(&cached_avatars, "bob@example.com")
            .expect("bob@example.com cached avatar must be returned");
        assert_eq!(bob_out.get("hash").and_then(Value::as_str), Some("sha1-bob"));
        assert_eq!(
            bob_out.get("dataUrl").and_then(Value::as_str),
            Some("data:image/png;base64,Qk9C")
        );
        assert!(
            extract_avatar(&cached_avatars, "charlie@example.com")
                .is_none_or(|v| v.is_null() || v.get("dataUrl").is_none()),
            "negative-cached miss for charlie@example.com must not return an avatar"
        );

        // 4b. Lock-free snapshot via `build_account_snapshot_from_store` preserves joined_mucs,
        //     occupants_by_room (all 3), and multi-resource contact_presences (/desktop still online).
        let handles = host
            .fast_handles_for(account_jid)
            .expect("fast handles present");
        let snap = tokio::time::timeout(
            Duration::from_millis(200),
            build_account_snapshot_from_store(
                handles.store.as_ref(),
                handles.snapshot_meta,
                DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT,
            ),
        )
        .await
        .expect("build_account_snapshot_from_store must not block on runtime.lock()")
        .expect("snapshot build must succeed");

        assert_eq!(
            snap.joined_mucs.get(room_jid).map(String::as_str),
            Some("me"),
            "joined_mucs must preserve joined room and nick"
        );
        assert!(
            !snap.joining_mucs.iter().any(|r| r == room_jid),
            "joining_mucs must be cleared once MucJoined is observed"
        );
        let room_occupants = snap
            .occupants_by_room
            .get(room_jid)
            .expect("occupants_by_room must contain the joined room");
        assert_eq!(room_occupants.len(), 3, "all 3 MUC occupants must be preserved");
        for nick in ["alice", "bob", "carol"] {
            assert!(
                room_occupants.iter().any(|o| o.nick == nick && o.online),
                "occupant '{nick}' must be present and online"
            );
        }
        let bob_presences = snap
            .contact_presences
            .get("bob@example.com")
            .expect("contact_presences must contain bob@example.com");
        assert_eq!(
            bob_presences.len(),
            1,
            "only /desktop should remain online after /phone went unavailable"
        );
        assert_eq!(bob_presences[0].resource, "desktop");
        assert_eq!(bob_presences[0].status.as_deref(), Some("At desk"));

        // 5. ListBookmarks fast-path gating: `cache_only: false` returns `None` (must pass
        //    through to server PEP), while `cache_only: true` serves immediately from local store.
        let server_refresh_fast = host
            .try_dispatch_local_fast_path(&CoreCommand::ListBookmarks {
                account_jid: account_jid.into(),
                cache_only: false,
            })
            .await;
        assert!(
            server_refresh_fast.is_none(),
            "ListBookmarks(cache_only=false) must NOT short-circuit on local fast path"
        );

        let cache_only_fast = tokio::time::timeout(
            Duration::from_millis(200),
            host.try_dispatch_local_fast_path(&CoreCommand::ListBookmarks {
                account_jid: account_jid.into(),
                cache_only: true,
            }),
        )
        .await
        .expect("ListBookmarks(cache_only=true) must not block on runtime.lock()")
        .expect("ListBookmarks(cache_only=true) must be served by local fast path")
        .expect("ListBookmarks(cache_only=true) must succeed");
        let bms = cache_only_fast
            .as_array()
            .expect("bookmarks payload must be a JSON array");
        assert_eq!(bms.len(), 1);
        assert_eq!(bms[0]["room_jid"], room_jid);

        drop(_runtime_blocker);
        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn background_bootstrap_step_drops_dead_connection_and_schedules_backoff_without_spin() {
        let app_data_dir = fresh_tmp_dir("bootstrap-drop-dead");
        let jid = "bootstrap-err@example.com";
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        host.dispatch_command(CoreCommand::AddAccount {
            config: yakyu_core::AccountConfig::new(jid, None),
        })
        .await
        .expect("register account");
        // Mark the account as live-connected in pump state while the underlying session has no
        // live transport (simulating a socket drop during a background bootstrap step).
        host.register_connected_account(jid);

        let mut sub = host.event_bus.subscribe();
        let outcome = host.run_background_bootstrap_step_for_account(jid).await;
        assert_eq!(
            outcome,
            BootstrapStepOutcome::Disconnected,
            "bootstrap step on disconnected session must terminate stepping cleanly"
        );

        let (due_reconnects, earliest_retry, _, live_accounts, any_desired) =
            host.snapshot_pump_schedule(Instant::now());
        assert!(any_desired, "account must remain desired-connected for backoff retry");
        assert!(
            live_accounts.is_empty(),
            "dead session must be removed from live_accounts immediately so pump never spins"
        );
        assert!(
            due_reconnects.is_empty(),
            "reconnect retry must wait in exponential backoff instead of spinning immediately"
        );
        assert!(
            earliest_retry.is_some(),
            "exponential backoff retry deadline must be scheduled"
        );
        {
            let slot = host.require_slot(jid).unwrap();
            let guard = slot.session.lock().await;
            assert!(
                !guard.as_ref().unwrap().is_connected(),
                "dead connection must remain closed after drop_dead_connection_preserving_sm"
            );
        }

        let mut saw_reconnecting = false;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(20), sub.next()).await
        {
            if matches!(
                ev,
                CoreEvent::ConnectionChanged {
                    ref account_jid,
                    status: ConnectionStatus::Reconnecting,
                    ..
                } if account_jid == jid
            ) {
                saw_reconnecting = true;
                break;
            }
        }
        assert!(
            saw_reconnecting,
            "disconnect during background bootstrap must emit ConnectionStatus::Reconnecting"
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn background_bootstrap_step_for_missing_account_clears_pump_state_without_spin() {
        let app_data_dir = fresh_tmp_dir("bootstrap-missing-account");
        let jid = "removed-mid-bootstrap@example.com";
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        // Pump still tracks the account even though it was removed from the host.
        host.register_connected_account(jid);

        let outcome = host.run_background_bootstrap_step_for_account(jid).await;
        assert_eq!(outcome, BootstrapStepOutcome::Disconnected);

        let (due_reconnects, earliest_retry, earliest_ping, live_accounts, any_desired) =
            host.snapshot_pump_schedule(Instant::now());
        assert!(!any_desired, "AccountNotFound must remove stale pump state completely");
        assert!(live_accounts.is_empty());
        assert!(due_reconnects.is_empty());
        assert!(earliest_retry.is_none());
        assert!(earliest_ping.is_none());

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn stale_disconnected_event_does_not_clobber_refreshed_fast_handles_while_newer_event_does(
    ) {
        let app_data_dir = fresh_tmp_dir("stale-event-seq-guard");
        let account_jid = "alice@example.com";
        let room_jid = "team@conference.example.com";
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        let store = Arc::new(yakyu_store::InMemoryAccountStore::new(account_jid));
        {
            let cfg = yakyu_core::AccountConfig::new(account_jid, None);
            let mut session = AccountSession::new(
                cfg,
                Arc::clone(&store) as Arc<dyn AccountStore>,
                host.event_bus.clone(),
            );
            session.initialize().await.expect("add account");
            host.insert_slot(account_jid.to_string(), session);
        }

        // Subscribe to the sequenced EventBus just like `start_background_tasks` does.
        let mut sub = host.event_bus.subscribe_sequenced();

        // 1. A pre-reconnect Disconnected event is emitted BEFORE `refresh_fast_handles_for_account`
        //    (e.g. from `drop_dead_connection_preserving_sm`), sitting unread in the forwarder queue.
        host.event_bus.emit(CoreEvent::ConnectionChanged {
            account_jid: account_jid.into(),
            status: ConnectionStatus::Disconnected,
            bound_jid: None,
            fast_token: None,
            connection_security: Some(yakyu_core::ConnectionSecurityReport::disconnected()),
        });

        // 2. SM-resume reconnect succeeds and refreshes `fast_handles` from the session (capturing
        //    `synced_seq == current_seq()`, which is >= the queued Disconnected event's seq),
        //    with live joined_mucs / occupants_by_room / contact_presences intact.
        host.refresh_fast_handles_for_account(account_jid).await;
        let refreshed_seq = {
            let mut map = host.fast_handles.lock().unwrap();
            let handles = map.get_mut(account_jid).expect("fast handles refreshed");
            handles.snapshot_meta.status = ConnectionStatus::Connected;
            handles
                .snapshot_meta
                .joined_mucs
                .insert(room_jid.into(), "alice".into());
            handles.snapshot_meta.occupants_by_room.insert(
                room_jid.into(),
                vec![yakyu_core::MucOccupant {
                    room_jid: room_jid.into(),
                    nick: "bob".into(),
                    affiliation: None,
                    role: None,
                    real_jid: Some("bob@example.com".into()),
                    occupant_id: Some("occ-bob".into()),
                    hats: Vec::new(),
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                }],
            );
            let desktop_presence: yakyu_core::ContactResourcePresence = serde_json::from_value(
                json!({
                    "resource": "desktop",
                    "presenceType": "available",
                    "status": "Online",
                }),
            )
            .expect("deserialize ContactResourcePresence");
            handles
                .snapshot_meta
                .contact_presences
                .insert("bob@example.com".into(), vec![desktop_presence]);
            handles.synced_seq
        };

        // 3. The EventBus forwarder drains the stale pre-refresh Disconnected event AFTER refresh.
        //    Because `stale_seq <= handles.synced_seq`, it MUST NOT wipe `fast_handles`!
        let (stale_seq, stale_ev) = sub.next().await.expect("stale Disconnected event queued");
        assert!(
            stale_seq <= refreshed_seq,
            "stale event seq ({stale_seq}) must be <= refreshed synced_seq ({refreshed_seq})"
        );
        host.apply_event_to_fast_handles(stale_seq, &stale_ev);

        {
            let handles = host.fast_handles_for(account_jid).expect("handles present");
            assert_eq!(
                handles.snapshot_meta.status,
                ConnectionStatus::Connected,
                "stale Disconnected must not clobber refreshed Connected status"
            );
            assert_eq!(
                handles
                    .snapshot_meta
                    .joined_mucs
                    .get(room_jid)
                    .map(String::as_str),
                Some("alice"),
                "stale Disconnected must not wipe joined_mucs"
            );
            assert_eq!(
                handles
                    .snapshot_meta
                    .occupants_by_room
                    .get(room_jid)
                    .map(Vec::len),
                Some(1),
                "stale Disconnected must not wipe occupants_by_room"
            );
            assert_eq!(
                handles
                    .snapshot_meta
                    .contact_presences
                    .get("bob@example.com")
                    .map(Vec::len),
                Some(1),
                "stale Disconnected must not wipe contact_presences"
            );
        }

        // 4. A genuinely NEW Disconnected emitted AFTER `refresh_fast_handles_from_runtime` has
        //    `newer_seq > handles.synced_seq` and MUST wipe `fast_handles` cleanly!
        host.event_bus.emit(CoreEvent::ConnectionChanged {
            account_jid: account_jid.into(),
            status: ConnectionStatus::Disconnected,
            bound_jid: None,
            fast_token: None,
            connection_security: Some(yakyu_core::ConnectionSecurityReport::disconnected()),
        });
        let (newer_seq, newer_ev) = sub.next().await.expect("newer Disconnected event queued");
        assert!(
            newer_seq > refreshed_seq,
            "newer event seq ({newer_seq}) must be > refreshed synced_seq ({refreshed_seq})"
        );
        host.apply_event_to_fast_handles(newer_seq, &newer_ev);

        {
            let handles = host.fast_handles_for(account_jid).expect("handles present");
            assert_eq!(
                handles.snapshot_meta.status,
                ConnectionStatus::Disconnected,
                "newer Disconnected must transition status to Disconnected"
            );
            assert!(
                handles.snapshot_meta.joined_mucs.is_empty(),
                "newer Disconnected must clear joined_mucs"
            );
            assert!(
                handles.snapshot_meta.occupants_by_room.is_empty(),
                "newer Disconnected must clear occupants_by_room"
            );
            assert!(
                handles.snapshot_meta.contact_presences.is_empty(),
                "newer Disconnected must clear contact_presences"
            );
        }

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn tauri_key_vault_refused_secret_store_recovers_via_save_fresh_and_retry() {
        use crate::keychain_refusal::{RefusalState, RefusedRetry};

        struct RefusalMockSecretStore {
            items: StdMutex<HashMap<String, String>>,
            staged_fresh: StdMutex<HashMap<String, String>>,
            restored_accounts: StdMutex<std::collections::HashSet<String>>,
            refused: AtomicBool,
            fresh_commit_count: AtomicUsize,
        }

        impl crate::credentials::SecretStore for RefusalMockSecretStore {
            fn get(&self, account: &str) -> Result<Option<String>, String> {
                if self.refused.load(Ordering::SeqCst)
                    && !self.restored_accounts.lock().unwrap().contains(account)
                {
                    return Err("openpgp-keychain-refused: user denied keychain access".into());
                }
                Ok(self.items.lock().unwrap().get(account).cloned())
            }

            fn set(&self, account: &str, secret: &str) -> Result<(), String> {
                if self.refused.load(Ordering::SeqCst)
                    && !self.restored_accounts.lock().unwrap().contains(account)
                {
                    return Err("openpgp-keychain-refused: legacy item refused".into());
                }
                self.items
                    .lock()
                    .unwrap()
                    .insert(account.to_string(), secret.to_string());
                Ok(())
            }

            fn delete(&self, account: &str) -> Result<(), String> {
                self.items.lock().unwrap().remove(account);
                Ok(())
            }

            fn fresh_write(&self, account: &str, secret: &str) -> Result<(), String> {
                self.staged_fresh
                    .lock()
                    .unwrap()
                    .insert(account.to_string(), secret.to_string());
                Ok(())
            }

            fn restored(&self, account: &str) -> Result<bool, String> {
                Ok(self.restored_accounts.lock().unwrap().contains(account))
            }

            fn abort_fresh(&self, account: &str) -> Result<(), String> {
                self.staged_fresh.lock().unwrap().remove(account);
                Ok(())
            }

            fn commit_fresh(&self, account: &str) -> Result<(), String> {
                let staged = self
                    .staged_fresh
                    .lock()
                    .unwrap()
                    .remove(account)
                    .ok_or_else(|| "no staged fresh secret".to_string())?;
                self.items
                    .lock()
                    .unwrap()
                    .insert(account.to_string(), staged);
                self.restored_accounts
                    .lock()
                    .unwrap()
                    .insert(account.to_string());
                self.refused.store(false, Ordering::SeqCst);
                self.fresh_commit_count.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }

            fn refused_access(&self, account: &str) -> Result<RefusalState, String> {
                if self.refused.load(Ordering::SeqCst)
                    && !self.restored_accounts.lock().unwrap().contains(account)
                {
                    Ok(RefusalState::Held)
                } else {
                    Ok(RefusalState::NotHeld)
                }
            }

            fn retry_refused_access(&self, _account: &str) -> Result<RefusedRetry, String> {
                if self.refused.swap(false, Ordering::SeqCst) {
                    Ok(RefusedRetry::Read)
                } else {
                    Ok(RefusedRetry::NothingRefused)
                }
            }
        }

        let app_data_dir = fresh_tmp_dir("refusal-recovery");
        let jid = "refused@example.com";
        let secret_store = Arc::new(RefusalMockSecretStore {
            items: StdMutex::new(HashMap::new()),
            staged_fresh: StdMutex::new(HashMap::new()),
            restored_accounts: StdMutex::new(std::collections::HashSet::new()),
            refused: AtomicBool::new(false),
            fresh_commit_count: AtomicUsize::new(0),
        });
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing_with_store(
            app_data_dir.clone(),
            Arc::clone(&secret_store) as Arc<dyn crate::credentials::SecretStore + Send + Sync>,
        ));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            Arc::clone(&legacy_storage),
            app_data_dir.join("openpgp"),
        ));

        // Persist an initial key normally into the keychain store.
        let orig_bundle = yakyu_openpgp::generate_key(
            "xmpp:refused@example.com",
            yakyu_openpgp::KeyProfile::V6Pqc,
        )
        .unwrap();
        assert!(vault
            .save_primary(jid, orig_bundle.secret_armored.as_str())
            .unwrap());

        // Path 1: Simulate macOS keychain access refusal on launch -> load_from_store fails closed
        // with `recovery_needed = true`, then `unlock_with_passphrase` calls `retry_refused_access`
        // and recovers the original key cleanly!
        secret_store.refused.store(true, Ordering::SeqCst);
        let mem_store = yakyu_store::InMemoryAccountStore::new(jid);
        let mut provider = yakyu_core::OpenPgpProvider::new(jid)
            .with_key_vault(Arc::clone(&vault) as Arc<dyn KeyVaultBackend>);
        provider.load_from_store(&mem_store).await.unwrap();
        let locked_status = provider.account_status();
        assert!(!locked_status.has_key);
        assert!(locked_status.is_locked);
        assert!(
            locked_status.recovery_needed,
            "refused keychain load must set recovery_needed = true"
        );

        let unlocked = provider
            .unlock_with_passphrase("", &mem_store)
            .await
            .expect("unlock_with_passphrase must invoke retry_refused_access and recover");
        assert!(unlocked.has_key);
        assert!(!unlocked.is_locked);
        assert!(!unlocked.recovery_needed);
        assert_eq!(
            unlocked.primary_key.unwrap().fingerprint,
            orig_bundle.fingerprint
        );

        // Path 2: Simulate held refusal again and recover via `save_primary` (backup restore /
        // key import / fresh keygen) -> must route through `save_fresh` rather than failing on
        // the refused legacy `set()`!
        secret_store.refused.store(true, Ordering::SeqCst);
        let replacement = yakyu_openpgp::generate_key(
            "xmpp:refused@example.com",
            yakyu_openpgp::KeyProfile::V6Pqc,
        )
        .unwrap();
        assert!(vault
            .save_primary(jid, replacement.secret_armored.as_str())
            .expect("save_primary under held refusal must succeed via save_fresh"));
        assert_eq!(
            secret_store.fresh_commit_count.load(Ordering::SeqCst),
            1,
            "save_primary must commit a fresh keychain item when RefusalState::Held"
        );
        let reloaded = vault
            .load_primary(jid)
            .unwrap()
            .expect("fresh-saved primary key must reload cleanly");
        assert_eq!(reloaded.fingerprint, replacement.fingerprint);

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn tauri_key_vault_multi_account_mixed_keychain_and_fallback_isolation() {
        struct PerAccountBackingVault {
            keychain_vault: Arc<TauriKeyVaultBackend>,
            fallback_vault: Arc<TauriKeyVaultBackend>,
            keychain_account: String,
        }

        impl KeyVaultBackend for PerAccountBackingVault {
            fn load_primary(&self, jid: &str) -> anyhow::Result<Option<KeyBundle>> {
                if canonical_bare_jid(jid) == self.keychain_account {
                    self.keychain_vault.load_primary(jid)
                } else {
                    self.fallback_vault.load_primary(jid)
                }
            }

            fn save_primary(&self, jid: &str, secret_armored: &str) -> anyhow::Result<bool> {
                if canonical_bare_jid(jid) == self.keychain_account {
                    self.keychain_vault.save_primary(jid, secret_armored)
                } else {
                    self.fallback_vault.save_primary(jid, secret_armored)
                }
            }

            fn load_secondary(&self, jid: &str) -> anyhow::Result<Vec<KeyBundle>> {
                if canonical_bare_jid(jid) == self.keychain_account {
                    self.keychain_vault.load_secondary(jid)
                } else {
                    self.fallback_vault.load_secondary(jid)
                }
            }

            fn save_secondary(&self, jid: &str, secret_armoreds: &[&str]) -> anyhow::Result<()> {
                if canonical_bare_jid(jid) == self.keychain_account {
                    self.keychain_vault.save_secondary(jid, secret_armoreds)
                } else {
                    self.fallback_vault.save_secondary(jid, secret_armoreds)
                }
            }

            fn forget(&self, jid: &str) -> anyhow::Result<()> {
                if canonical_bare_jid(jid) == self.keychain_account {
                    self.keychain_vault.forget(jid)
                } else {
                    self.fallback_vault.forget(jid)
                }
            }

            fn is_keychain_backed(&self) -> bool {
                // Deliberately return `true` globally to verify `OpenPgpProvider` uses per-account
                // `is_account_keychain_backed(jid)` and `primary.keychain_backed` (no bleed!).
                true
            }

            fn is_account_keychain_backed(&self, jid: &str) -> bool {
                if canonical_bare_jid(jid) == self.keychain_account {
                    self.keychain_vault.is_account_keychain_backed(jid)
                } else {
                    self.fallback_vault.is_account_keychain_backed(jid)
                }
            }
        }

        struct SimpleMemoryStore(StdMutex<HashMap<String, String>>);
        impl crate::credentials::SecretStore for SimpleMemoryStore {
            fn get(&self, account: &str) -> Result<Option<String>, String> {
                Ok(self.0.lock().unwrap().get(account).cloned())
            }
            fn set(&self, account: &str, secret: &str) -> Result<(), String> {
                self.0
                    .lock()
                    .unwrap()
                    .insert(account.to_string(), secret.to_string());
                Ok(())
            }
            fn delete(&self, account: &str) -> Result<(), String> {
                self.0.lock().unwrap().remove(account);
                Ok(())
            }
        }

        let dir_kc = fresh_tmp_dir("mixed-kc");
        let dir_fb = fresh_tmp_dir("mixed-fb");
        let kc_storage = Arc::new(LegacyKeyStorage::for_testing_with_store(
            dir_kc.clone(),
            Arc::new(SimpleMemoryStore(StdMutex::new(HashMap::new()))),
        ));
        let fb_storage = Arc::new(LegacyKeyStorage::for_testing(dir_fb.clone()));

        let kc_vault = Arc::new(TauriKeyVaultBackend::from_storage(
            kc_storage,
            dir_kc.join("openpgp"),
        ));
        let fb_vault = Arc::new(TauriKeyVaultBackend::from_storage(
            fb_storage,
            dir_fb.join("openpgp"),
        ));

        let alice_jid = "alice@example.com";
        let bob_jid = "bob@example.com";
        let alice_key =
            yakyu_openpgp::generate_key("xmpp:alice@example.com", yakyu_openpgp::KeyProfile::V6Pqc)
                .unwrap();
        let bob_key =
            yakyu_openpgp::generate_key("xmpp:bob@example.com", yakyu_openpgp::KeyProfile::V6Pqc)
                .unwrap();

        let mixed_vault: Arc<dyn KeyVaultBackend> = Arc::new(PerAccountBackingVault {
            keychain_vault: Arc::clone(&kc_vault),
            fallback_vault: Arc::clone(&fb_vault),
            keychain_account: alice_jid.to_string(),
        });
        assert!(mixed_vault
            .save_primary(alice_jid, alice_key.secret_armored.as_str())
            .unwrap());
        assert!(!mixed_vault
            .save_primary(bob_jid, bob_key.secret_armored.as_str())
            .unwrap());

        let alice_store = yakyu_store::InMemoryAccountStore::new(alice_jid);
        let bob_store = yakyu_store::InMemoryAccountStore::new(bob_jid);
        let mut alice_provider =
            yakyu_core::OpenPgpProvider::new(alice_jid).with_key_vault(Arc::clone(&mixed_vault));
        let mut bob_provider =
            yakyu_core::OpenPgpProvider::new(bob_jid).with_key_vault(Arc::clone(&mixed_vault));

        alice_provider.load_from_store(&alice_store).await.unwrap();
        bob_provider.load_from_store(&bob_store).await.unwrap();

        assert!(
            alice_provider.account_status().keychain_backed,
            "keychain-backed account must report keychain_backed = true"
        );
        assert!(
            !bob_provider.account_status().keychain_backed,
            "file-fallback account must report keychain_backed = false without cross-account bleed"
        );

        let _ = std::fs::remove_dir_all(&dir_kc);
        let _ = std::fs::remove_dir_all(&dir_fb);
    }

    #[tokio::test]
    async fn snapshot_metrics_epoch_guard_prevents_concurrent_remove_account_resurrection() {
        let app_data_dir = fresh_tmp_dir("snapshot-remove-epoch");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        let jid = "ephemeral@example.com";
        let mut cfg = yakyu_core::AccountConfig::new(jid, None);
        cfg.auto_connect = false;
        host.dispatch_command(CoreCommand::AddAccount { config: cfg })
            .await
            .unwrap();
        assert_eq!(host.idle_status().resident_accounts, 1);

        // Capture epoch and build a lock-free snapshot BEFORE a concurrent `RemoveAccount`.
        let epoch_before = host.account_registry_epoch.load(Ordering::SeqCst);
        let stale_snapshot = host
            .build_snapshot_from_fast_handles(None, DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT)
            .await
            .unwrap();
        assert_eq!(stale_snapshot.accounts.len(), 1);

        // Concurrent `RemoveAccount` evicts the account and bumps `account_registry_epoch`.
        host.dispatch_command(CoreCommand::RemoveAccount {
            account_jid: jid.into(),
            purge_data: false,
            preserve_openpgp_keys: true,
            invalidate_fast_token: false,
        })
        .await
        .unwrap();
        assert_eq!(host.idle_status().resident_accounts, 0);

        // Applying metrics from the pre-remove snapshot MUST be skipped (`None`), so
        // `resident_accounts` stays 0 and `unread_tracker` never resurrects the removed account!
        let applied = host.apply_snapshot_metrics_if_current(epoch_before, None, &stale_snapshot);
        assert!(
            applied.is_none(),
            "stale snapshot spanning RemoveAccount must not overwrite resident_accounts/unread_tracker"
        );
        assert_eq!(host.idle_status().resident_accounts, 0);
        assert_eq!(host.idle_status().unread_total, 0);

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn idle_destroy_exit_pending_cleared_on_reopen_cancel_and_shutdown() {
        let app_data_dir = fresh_tmp_dir("idle-exit-pending");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        // Simulate idle WebView destroy arming `idle_destroy_exit_pending` when `ExitRequested`
        // was missed/not delivered by the platform.
        host.idle_destroy_exit_pending
            .store(true, Ordering::SeqCst);
        // Clearing on reopen / cancel prevents a future Cmd+Q from being swallowed.
        host.clear_idle_destroy_exit_pending();
        assert!(
            !host.consume_idle_destroy_exit(),
            "cleared idle_destroy_exit_pending must NOT swallow a subsequent real Quit"
        );

        // Same invariant when `begin_shutdown()` runs (tray Quit / exit_app / Cmd+Q):
        host.idle_destroy_exit_pending
            .store(true, Ordering::SeqCst);
        host.begin_shutdown();
        assert!(
            !host.consume_idle_destroy_exit(),
            "begin_shutdown must clear idle_destroy_exit_pending so Quit is never swallowed"
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn multi_account_in_flight_dial_never_starves_live_sibling_account() {
        let app_data_dir = fresh_tmp_dir("multi-account-dial");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        let dead_acct = "dead@example.com";
        let live_acct = "healthy@example.com";
        host.register_connected_account(dead_acct);
        host.register_connected_account(live_acct);

        // Dead account disconnects and becomes immediately due for reconnect.
        assert!(host.schedule_reconnect_if_desired(dead_acct).is_some());
        host.nudge_reconnect("make-dead-due");

        let (due_before, _, _, live_before, any_desired_before) =
            host.snapshot_pump_schedule(Instant::now());
        assert!(any_desired_before);
        assert_eq!(due_before, vec![dead_acct.to_string()]);
        assert_eq!(live_before.len(), 1);
        assert_eq!(live_before[0].0, live_acct);

        // Spawning a background dial marks `in_flight_dial_gen` for `dead_acct`:
        // `due_reconnects` is now empty so `run_pump_loop` immediately pumps `live_acct`
        // without blocking on or re-scheduling `dead_acct`, and a duplicate dial is rejected!
        let dial_gen = host
            .begin_in_flight_dial(dead_acct)
            .expect("first dial must acquire in_flight_dial_gen");
        assert!(
            host.begin_in_flight_dial(dead_acct).is_none(),
            "duplicate concurrent dial for the same account must be prevented"
        );
        let (due_during_dial, _, _, live_during_dial, any_desired_during_dial) =
            host.snapshot_pump_schedule(Instant::now());
        assert!(any_desired_during_dial);
        assert!(
            due_during_dial.is_empty(),
            "in-flight background dial must NOT block or repeatedly preempt live sibling pumping"
        );
        assert_eq!(live_during_dial.len(), 1);
        assert_eq!(live_during_dial[0].0, live_acct);

        // Stale dial generations are rejected; only the matching generation completes.
        assert!(!host.take_matching_in_flight_dial(dead_acct, dial_gen + 99));
        assert!(host.take_matching_in_flight_dial(dead_acct, dial_gen));
        assert!(!host.take_matching_in_flight_dial(dead_acct, dial_gen));

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    async fn connect_mock_account_for_test(
        host: &Arc<YakyuCoreHost>,
        jid: &str,
        resource: &str,
    ) -> yakyu_core::runtime::MockXmppServer {
        let localpart = jid.split('@').next().unwrap();
        let domain = jid.split('@').nth(1).unwrap();
        let bound = format!("{jid}/{resource}");
        let sm_id = format!("sm-{localpart}");
        let store: Arc<dyn AccountStore> = Arc::new(yakyu_store::InMemoryAccountStore::new(jid));
        let cfg = yakyu_core::AccountConfig::new(jid, Some("pw".into()));
        let (transport, mut server) = yakyu_core::runtime::MockXmppServer::pair();

        let client_fut = async {
            let mut session = AccountSession::new(cfg, store, host.event_bus.clone());
            session.initialize().await.expect("init session");
            session
                .connect_with_transport(Box::new(transport))
                .await
                .expect("connect mock transport");
            host.insert_slot(jid.to_string(), session);
        };
        let server_fut = async {
            server
                .accept_scram_session(
                    domain,
                    localpart,
                    "pw",
                    yakyu_core::runtime::ScramMechanism::ScramSha256,
                    &bound,
                    &sm_id,
                )
                .await
                .expect("accept SCRAM session");
        };
        futures_util::join!(client_fut, server_fut);
        host.register_connected_account(jid);
        server
    }

    #[tokio::test]
    async fn per_account_isolation_slow_operation_on_account_a_does_not_stall_account_b_commands_or_muc_110(
    ) {
        let app_data_dir = fresh_tmp_dir("per-account-isolation");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = Arc::new(YakyuCoreHost::new_for_tests(
            app_data_dir.join("yakyu-core"),
            vault,
        ));
        host.enable_pumps_for_tests();

        let alice = "alice@example.com";
        let bob = "bob@example.com";
        let room = "dev@conference.example.com";

        let _server_a = connect_mock_account_for_test(&host, alice, "desk").await;
        let mut server_b = connect_mock_account_for_test(&host, bob, "desk").await;
        let mut sub = host.event_bus.subscribe();

        // Hold Account A's session lock to simulate a slow in-flight FetchMam / Connect / FetchAvatar.
        let slot_a = host.require_slot(alice).unwrap();
        let _slow_a = slot_a.session.lock().await;

        // While Account A is blocked, Account B MUST still dispatch JoinMuc immediately!
        tokio::time::timeout(
            Duration::from_millis(250),
            host.dispatch_command(CoreCommand::JoinMuc {
                account_jid: bob.into(),
                room_jid: room.into(),
                nick: "bob".into(),
                password: None,
                max_stanzas: Some(0),
            }),
        )
        .await
        .expect("JoinMuc on Account B must not stall behind Account A")
        .expect("JoinMuc on Account B must succeed");

        let join_presence = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                let el = server_b
                    .expect_client_element()
                    .await
                    .expect("valid client stanza");
                if el.name() == "r" || el.name() == "a" {
                    continue;
                }
                break el;
            }
        })
        .await
        .expect("server B must receive MUC join presence");
        assert_eq!(join_presence.name(), "presence");

        // Server B sends MUC 110 self-presence; Account B's isolated pump MUST deliver MucJoined
        // immediately even while Account A's session lock is still held!
        server_b
            .send_raw(&format!(
                "<presence xmlns='jabber:client' from='{room}/bob' to='{bob}/desk'>\
                    <x xmlns='http://jabber.org/protocol/muc#user'>\
                        <item affiliation='member' role='participant'/>\
                        <status code='110'/>\
                    </x>\
                </presence>"
            ))
            .unwrap();

        let saw_muc_joined = tokio::time::timeout(Duration::from_millis(250), async {
            while let Some(ev) = sub.next().await {
                if matches!(
                    ev,
                    CoreEvent::MucJoined {
                        ref account_jid,
                        ref room_jid,
                        ..
                    } if account_jid == bob && room_jid == room
                ) {
                    return true;
                }
            }
            false
        })
        .await
        .expect("Account B must receive MucJoined within 250ms while Account A is blocked");
        assert!(saw_muc_joined);

        drop(_slow_a);
        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn two_account_burst_drains_50_stanzas_immediately_without_rotation_throttle() {
        let app_data_dir = fresh_tmp_dir("two-account-burst-drain");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = Arc::new(YakyuCoreHost::new_for_tests(
            app_data_dir.join("yakyu-core"),
            vault,
        ));
        host.enable_pumps_for_tests();

        let alice = "alice@example.com";
        let bob = "bob@example.com";
        let server_a = connect_mock_account_for_test(&host, alice, "desk").await;
        let _idle_server_b = connect_mock_account_for_test(&host, bob, "desk").await;
        let mut sub = host.event_bus.subscribe();

        // Push a burst of 50 inbound messages to Account A while Account B is completely idle.
        // Previously, 2-account round-robin with 200ms slice took 50 * 200ms = 10 seconds!
        let started = Instant::now();
        for i in 0..50usize {
            server_a
                .send_raw(&format!(
                    "<message xmlns='jabber:client' type='chat' id='burst-{i}' \
                        from='peer@example.com/res' to='{alice}/desk'>\
                        <body>burst message {i}</body>\
                    </message>"
                ))
                .unwrap();
        }

        let received = tokio::time::timeout(Duration::from_millis(250), async {
            let mut count = 0usize;
            while let Some(ev) = sub.next().await {
                if matches!(
                    ev,
                    CoreEvent::MessageReceived {
                        ref account_jid,
                        ..
                    } if account_jid == alice
                ) {
                    count += 1;
                    if count == 50 {
                        break;
                    }
                }
            }
            count
        })
        .await
        .expect("all 50 burst stanzas on Account A must drain within 250ms (not 10s!)");

        assert_eq!(received, 50);
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "50-stanza burst took {:?}, expected <250ms",
            started.elapsed()
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn muc_join_priority_window_defers_background_bootstrap_until_110_arrives() {
        let app_data_dir = fresh_tmp_dir("muc-join-priority-window");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = Arc::new(YakyuCoreHost::new_for_tests(
            app_data_dir.join("yakyu-core"),
            vault,
        ));
        host.enable_pumps_for_tests();

        let alice = "alice@example.com";
        let room = "team@conference.example.com";
        let store = Arc::new(yakyu_store::InMemoryAccountStore::new(alice));
        store
            .upsert_bookmark(&yakyu_store::MucBookmarkRecord {
                room_jid: room.to_string(),
                name: Some("Team".to_string()),
                nick: Some("alice".to_string()),
                autojoin: true,
                password: None,
                notify_level: None,
            })
            .await
            .unwrap();

        let cfg = yakyu_core::AccountConfig::new(alice, Some("pw".into()));
        let (transport, mut server) = yakyu_core::runtime::MockXmppServer::pair();

        // Run connect_and_bootstrap: Phase-A sends 4 pipelined IQs, initial presence, room
        // disco#info, and MUC join presence, then queues Phase-B background bootstrap tasks.
        let client_fut = async {
            let mut session = AccountSession::new(
                cfg,
                Arc::clone(&store) as Arc<dyn AccountStore>,
                host.event_bus.clone(),
            );
            session.initialize().await.expect("init session");
            session
                .connect_and_bootstrap(Box::new(transport))
                .await
                .expect("connect_and_bootstrap");
            assert!(
                session.has_pending_background_bootstrap(),
                "Phase-B background bootstrap queue must be populated after connect_and_bootstrap"
            );
            assert!(
                session.has_fresh_joining_mucs(),
                "autojoined MUC room must be in the fresh joining priority window"
            );
            host.insert_slot(alice.to_string(), session);
        };
        let server_fut = async {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    yakyu_core::runtime::ScramMechanism::ScramSha256,
                    "alice@example.com/desk",
                    "sm-prio-1",
                )
                .await
                .expect("accept SCRAM");

            // Handle Phase-A IQs & presences until we observe the MUC join presence to `room`.
            loop {
                let el = server.expect_client_element().await.expect("Phase-A stanza");
                if el.name() == "iq" {
                    let id = el.attr("id").unwrap_or("iq");
                    let to = el.attr("to").unwrap_or("");
                    if to == room {
                        // Room disco#info reply: semi-anonymous so autojoin proceeds.
                        server
                            .send_raw(&format!(
                                "<iq xmlns='jabber:client' type='result' id='{id}' from='{room}'>\
                                    <query xmlns='http://jabber.org/protocol/disco#info'>\
                                        <feature var='muc_semianonymous'/>\
                                    </query>\
                                </iq>"
                            ))
                            .unwrap();
                    } else if el.children().any(|c| c.name() == "pubsub") {
                        // Return item-not-found for PEP bookmarks so session falls back to stored bookmark.
                        server
                            .send_raw(&format!(
                                "<iq xmlns='jabber:client' type='error' id='{id}'>\
                                    <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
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
                } else if el.name() == "presence"
                    && el.attr("to").is_some_and(|t| t.starts_with(room))
                {
                    break;
                }
            }
        };
        futures_util::join!(client_fut, server_fut);

        let mut sub = host.event_bus.subscribe();
        // Start Alice's isolated pump loop now that Phase-A is done and MUC 110 is pending.
        host.register_connected_account(alice);

        // While MUC `110` has NOT arrived yet (inside the 2.5s priority window), Phase-B
        // background bootstrap MUST remain deferred — zero bootstrap `<iq>` sent for 120ms!
        let premature_iq = tokio::time::timeout(Duration::from_millis(120), async {
            loop {
                let el = server.expect_client_element().await.expect("client stanza");
                if el.name() == "r" || el.name() == "a" {
                    continue;
                }
                break el;
            }
        })
        .await;
        assert!(
            premature_iq.is_err(),
            "Phase-B background bootstrap must be deferred while awaiting MUC 110; got {:?}",
            premature_iq.ok()
        );

        // Deliver MUC `110` self-presence!
        server
            .send_raw(&format!(
                "<presence xmlns='jabber:client' from='{room}/alice' to='{alice}/desk'>\
                    <x xmlns='http://jabber.org/protocol/muc#user'>\
                        <item affiliation='member' role='participant'/>\
                        <status code='110'/>\
                    </x>\
                </presence>"
            ))
            .unwrap();

        // 1. MucJoined arrives immediately.
        let saw_joined = tokio::time::timeout(Duration::from_millis(250), async {
            while let Some(ev) = sub.next().await {
                if matches!(
                    ev,
                    CoreEvent::MucJoined {
                        ref account_jid,
                        ref room_jid,
                        ..
                    } if account_jid == alice && room_jid == room
                ) {
                    return true;
                }
            }
            false
        })
        .await
        .expect("MucJoined must arrive immediately upon 110 self-presence");
        assert!(saw_joined);

        // 2. Immediately after 110 clears `joining_mucs`, Phase-B background bootstrap resumes
        //    and sends its first IQ (server capabilities disco#info) without waiting 2.5s!
        let resumed_iq = tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                let el = server.expect_client_element().await.expect("Phase-B stanza");
                if el.name() == "r" || el.name() == "a" {
                    continue;
                }
                break el;
            }
        })
        .await
        .expect("Phase-B background bootstrap must resume immediately after MUC 110");
        assert_eq!(resumed_iq.name(), "iq");

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn prewarm_cache_rejects_stale_insert_on_epoch_change_and_expires_after_ttl() {
        let app_data_dir = fresh_tmp_dir("prewarm-epoch-ttl");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = TauriKeyVaultBackend::from_storage(legacy_storage, app_data_dir.join("openpgp"));
        let jid = "alice@example.com";

        let key_v1 = yakyu_openpgp::generate_key(
            "xmpp:alice@example.com",
            yakyu_openpgp::KeyProfile::V4Cv25519,
        )
        .expect("generate v1 key");
        let key_v2 = yakyu_openpgp::generate_key(
            "xmpp:alice@example.com",
            yakyu_openpgp::KeyProfile::V4Cv25519,
        )
        .expect("generate v2 key");
        assert_ne!(key_v1.fingerprint, key_v2.fingerprint);

        vault
            .save_primary(jid, key_v1.secret_armored.as_str())
            .expect("save v1");

        // 1. Race test: simulate `save_primary(key_v2)` completing while `prewarm` was reading `key_v1`.
        //    Because `mutation_epoch` advanced before insert, the stale `key_v1` must NOT be cached!
        vault.prewarm_account_if_persisted_inner(jid, || {
            vault
                .save_primary(jid, key_v2.secret_armored.as_str())
                .expect("concurrent save v2");
        });
        {
            let state = vault.prewarm_cache.lock().unwrap();
            assert!(
                !state.entries.contains_key(jid),
                "stale prewarm entry must not be inserted after concurrent mutation"
            );
        }
        let loaded = vault.load_primary(jid).expect("load primary").expect("some");
        assert_eq!(
            loaded.fingerprint, key_v2.fingerprint,
            "load_primary must return the newer key_v2, not stale prewarmed key_v1"
        );

        // 2. TTL expiry test: a cached entry older than PREWARM_CACHE_TTL must be pruned and
        //    never served from RAM.
        vault.prewarm_account_if_persisted(jid);
        {
            let mut state = vault.prewarm_cache.lock().unwrap();
            let entry = state.entries.get_mut(jid).expect("prewarmed entry present");
            entry.inserted_at = Instant::now() - PREWARM_CACHE_TTL - Duration::from_secs(1);
        }
        // Delete on disk so a cache hit would still return `Some`, whereas TTL expiry misses to `None`.
        // Note: use `inner.forget` directly to avoid `vault.forget` clearing the cache itself.
        vault.inner.forget(jid).expect("forget inner storage");
        let after_ttl = vault.load_primary(jid).expect("load after ttl");
        assert!(
            after_ttl.is_none(),
            "expired prewarm cache entry must not be served after PREWARM_CACHE_TTL"
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn verify_connection_nudges_only_target_account_and_clamps_pending_ping_deadline() {
        let app_data_dir = fresh_tmp_dir("verify-single-account");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);

        let alice = "alice@example.com";
        let bob = "bob@example.com";
        host.register_connected_account(alice);
        host.register_connected_account(bob);

        // Put Alice in live-connected state with a long 10s pending ping deadline,
        // and put Bob in reconnecting state with an in-flight dial and future retry timer.
        let far_deadline = Instant::now() + Duration::from_secs(10);
        let bob_retry = Instant::now() + Duration::from_secs(30);
        {
            let mut map = host.account_states.lock().unwrap();
            let st_a = map.get_mut(alice).unwrap();
            st_a.pending_ping_deadline = Some(far_deadline);
            let st_b = map.get_mut(bob).unwrap();
            st_b.live_connected = false;
            st_b.in_flight_dial_gen = Some(42);
            st_b.next_retry_at = Some(bob_retry);
        }

        // VerifyConnection(force_ping: true) on Alice must clamp Alice's pending_ping_deadline
        // to <= now + VERIFY_PING_TIMEOUT without disturbing Bob's in_flight_dial_gen or retry!
        let res = host
            .dispatch_command(CoreCommand::VerifyConnection {
                account_jid: alice.into(),
                force_ping: true,
            })
            .await
            .expect("VerifyConnection ok");
        assert_eq!(res["ok"], true);
        assert_eq!(res["nudged"], true);

        let st_a = host.snapshot_single_account_state(alice).unwrap();
        let clamped = st_a
            .pending_ping_deadline
            .expect("Alice pending_ping_deadline preserved & clamped");
        assert!(
            clamped < far_deadline,
            "Alice pending_ping_deadline must be clamped to <= now + VERIFY_PING_TIMEOUT"
        );
        assert!(
            clamped <= Instant::now() + VERIFY_PING_TIMEOUT + Duration::from_millis(50),
            "clamped deadline exceeds VERIFY_PING_TIMEOUT"
        );

        let st_b = host.snapshot_single_account_state(bob).unwrap();
        assert_eq!(
            st_b.in_flight_dial_gen,
            Some(42),
            "Verifying Alice must NOT cancel Bob's in-flight dial"
        );
        assert_eq!(
            st_b.next_retry_at,
            Some(bob_retry),
            "Verifying Alice must NOT disturb Bob's reconnect backoff timer"
        );
        assert!(
            !st_b.ping_due_now,
            "Verifying Alice must NOT arm a ping on Bob"
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[test]
    fn prewarm_cache_bails_when_write_in_flight_before_or_during_read() {
        let app_data_dir = fresh_tmp_dir("prewarm-inflight-write");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = TauriKeyVaultBackend::from_storage(legacy_storage, app_data_dir.join("openpgp"));
        let jid = "alice@example.com";

        let key_v1 = yakyu_openpgp::generate_key(
            "xmpp:alice@example.com",
            yakyu_openpgp::KeyProfile::V4Cv25519,
        )
        .expect("generate v1 key");
        let key_v2 = yakyu_openpgp::generate_key(
            "xmpp:alice@example.com",
            yakyu_openpgp::KeyProfile::V4Cv25519,
        )
        .expect("generate v2 key");

        vault
            .save_primary(jid, key_v1.secret_armored.as_str())
            .expect("save v1");
        {
            let state = vault.prewarm_cache.lock().unwrap();
            assert_eq!(state.in_flight_writes, 0);
        }

        // 1. Write already in flight BEFORE prewarm starts -> bail immediately without reading/inserting.
        let mut hook_ran = false;
        {
            let _guard = PrewarmWriteGuard::new(&vault.prewarm_cache, jid);
            {
                let state = vault.prewarm_cache.lock().unwrap();
                assert_eq!(state.in_flight_writes, 1);
            }
            vault.prewarm_account_if_persisted_inner(jid, || {
                hook_ran = true;
            });
            let state = vault.prewarm_cache.lock().unwrap();
            assert!(!hook_ran, "prewarm must bail before disk read when write is in flight");
            assert!(
                !state.entries.contains_key(jid),
                "prewarm must not populate cache while write is in flight"
            );
        }
        {
            let state = vault.prewarm_cache.lock().unwrap();
            assert_eq!(state.in_flight_writes, 0);
        }

        // 2. Write STARTS (and stays in flight!) between prewarm disk read and insert.
        //    Even before the writer drops its guard, prewarm must refuse to insert stale data.
        let active_guard: std::cell::RefCell<Option<PrewarmWriteGuard<'_>>> =
            std::cell::RefCell::new(None);
        vault.prewarm_account_if_persisted_inner(jid, || {
            *active_guard.borrow_mut() = Some(PrewarmWriteGuard::new(&vault.prewarm_cache, jid));
        });
        {
            let state = vault.prewarm_cache.lock().unwrap();
            assert_eq!(state.in_flight_writes, 1);
            assert!(
                !state.entries.contains_key(jid),
                "prewarm must refuse to insert stale data when a write started mid-read"
            );
        }
        drop(active_guard);
        {
            let state = vault.prewarm_cache.lock().unwrap();
            assert_eq!(state.in_flight_writes, 0);
        }

        // 3. `save_secondary` and `forget` both release `in_flight_writes` and clear cached entries.
        vault.prewarm_account_if_persisted(jid);
        assert!(vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));
        vault
            .save_secondary(jid, &[key_v2.secret_armored.as_str()])
            .expect("save secondary");
        {
            let state = vault.prewarm_cache.lock().unwrap();
            assert_eq!(state.in_flight_writes, 0);
            assert!(!state.entries.contains_key(jid));
        }

        vault.prewarm_account_if_persisted(jid);
        assert!(vault.prewarm_cache.lock().unwrap().entries.contains_key(jid));
        vault.forget(jid).expect("forget");
        {
            let state = vault.prewarm_cache.lock().unwrap();
            assert_eq!(state.in_flight_writes, 0);
            assert!(!state.entries.contains_key(jid));
        }

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }

    #[tokio::test]
    async fn stale_removed_or_replaced_slot_cannot_resurrect_or_overwrite_fast_handles() {
        let app_data_dir = fresh_tmp_dir("stale-slot-fast-handles");
        let legacy_storage = Arc::new(LegacyKeyStorage::for_testing(app_data_dir.clone()));
        let vault = Arc::new(TauriKeyVaultBackend::from_storage(
            legacy_storage,
            app_data_dir.join("openpgp"),
        ));
        let host = YakyuCoreHost::new_for_tests(app_data_dir.join("yakyu-core"), vault);
        let jid = "alice@example.com";

        // 1. Add account and keep a clone of the original `Arc<AccountSlot>` plus a standalone
        //    session simulating an in-flight task that still holds the old slot lock.
        let mut cfg1 = yakyu_core::AccountConfig::new(jid, None);
        cfg1.auto_connect = false;
        host.dispatch_command(CoreCommand::AddAccount { config: cfg1 })
            .await
            .expect("initial AddAccount ok");
        let old_slot = host.require_slot(jid).expect("old slot present");
        assert!(host.fast_handles_for(jid).is_some());

        // Construct a detached session for `jid` representing the old slot's session data.
        let stale_store: Arc<dyn yakyu_store::AccountStore> =
            Arc::new(yakyu_store::InMemoryAccountStore::new(jid));
        let mut stale_cfg = yakyu_core::AccountConfig::new(jid, None);
        stale_cfg.auto_connect = false;
        let stale_session = AccountSession::new(
            stale_cfg,
            Arc::clone(&stale_store),
            host.event_bus.clone(),
        );

        // 2. RemoveAccount removes the account and evicts `fast_handles`.
        host.dispatch_command(CoreCommand::RemoveAccount {
            account_jid: jid.into(),
            purge_data: false,
            preserve_openpgp_keys: true,
            invalidate_fast_token: false,
        })
        .await
        .expect("RemoveAccount ok");
        assert!(host.get_slot(jid).is_none());
        assert!(host.fast_handles_for(jid).is_none());

        // Stale old_slot trying to refresh MUST NOT resurrect `fast_handles`.
        host.refresh_fast_handles_from_session(&old_slot, &stale_session);
        assert!(
            host.fast_handles_for(jid).is_none(),
            "removed AccountSlot must never resurrect fast_handles after RemoveAccount"
        );

        // 3. Re-add account with a brand-new `AccountSlot` (and distinct OpenPGP key).
        let mut cfg2 = yakyu_core::AccountConfig::new(jid, None);
        cfg2.auto_connect = false;
        host.dispatch_command(CoreCommand::AddAccount { config: cfg2 })
            .await
            .expect("replacement AddAccount ok");
        let new_slot = host.require_slot(jid).expect("new slot present");
        assert!(!Arc::ptr_eq(&old_slot, &new_slot));

        // Mutate the new account's OpenPGP state so its `fast_handles` has `has_key == true`
        // whereas `stale_session` has `has_key == false`.
        host.dispatch_command(CoreCommand::GenerateOrUpgradeKey {
            account_jid: jid.into(),
            profile: yakyu_openpgp::KeyProfile::V4Cv25519,
            publish: false,
            passphrase: None,
        })
        .await
        .expect("generate key on replacement slot");
        assert!(
            host.fast_handles_for(jid)
                .expect("new fast handles")
                .snapshot_meta
                .openpgp
                .has_key
        );

        // Stale old_slot trying to refresh MUST NOT overwrite the replacement slot's `fast_handles`!
        host.refresh_fast_handles_from_session(&old_slot, &stale_session);
        let current_fh = host
            .fast_handles_for(jid)
            .expect("replacement fast handles must remain intact");
        assert!(
            current_fh.snapshot_meta.openpgp.has_key,
            "stale AccountSlot must never overwrite replacement slot's fast_handles"
        );

        let _ = std::fs::remove_dir_all(&app_data_dir);
    }
}

#[cfg(test)]
#[path = "core_host_e2e_tests.rs"]
mod core_host_e2e_tests;

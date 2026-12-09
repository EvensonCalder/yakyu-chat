// @scope.file tauri.core_host
// @hash sha256:2c2ae782b9102bb5
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core.runtime sha256:75482b46cb8a33b9
// @ref default yakyu_core.protocol sha256:fcdc7bdf236d3652
// @ref default tauri.notifications.mod sha256:6f36ff2ef3b22a13
// @ref default yakyu_core.error sha256:528cb4d47c1937b6
// @ref default yakyu_core.session sha256:62869c18fe881afc
// @ref default tauri.openpgp_storage sha256:65918b8d6c4d4204
// @ref default yakyu_openpgp.storage sha256:4418d79895443dee
// @ref default yakyu_openpgp.backup sha256:5d88354d9842a4bc
// @ref default yakyu_openpgp.crypto sha256:f153c2e29e9a381e
// @ref default yakyu_openpgp.lib sha256:dd93aa5482ce897c
// @ref default yakyu_xmpp.transport_native sha256:c35e3a5a3705dd91
// @ref default yakyu_store.memory sha256:ee722ceb4c5ac4d3
// @ref default yakyu_core.e2ee sha256:a343f7e139cf8a69
// @ref.ignore yakyu_cli.config : AtomicU64::load is std::sync::atomic, not yakyu_cli.config.
// @ref default yakyu_xmpp.transport sha256:ed0b9148ec504d36
// Native Tauri host managing the multi-account `YakyuRuntime`, zero-migration OpenPGP key vault bridge (`TauriKeyVaultBackend` over `<app_data>/openpgp/<sanitized_jid>.tsk.asc` + OS keychain), cancel-safe XMPP event polling with uncancellable event processing, periodic keepalive pings and exponential-backoff auto-reconnect with sleep/wake nudging, native OS notification delivery for unfocused/minimized/headless windows, headless macOS Dock & tray unread badge synchronization, IPC commands, and resident-account-gated desktop 30-second idle WebView destruction & on-demand recreation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use futures_util::{FutureExt, StreamExt};
use sequoia_openpgp::{parse::Parse, serialize::SerializeInto, Cert};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Notify};
use yakyu_core::{
    build_account_snapshot_from_store, prepare_upload_payload, AccountSnapshotMeta,
    ConnectionStatus, CoreCommand, CoreError, CoreEvent, CoreResult, EventBus,
    OpenPgpAccountStatus, UiSnapshot, YakyuRuntime, KV_NS_AVATAR_CACHE,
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

/// Multi-account round-robin slice used only when 2+ accounts are connected simultaneously.
const MULTI_ACCOUNT_PUMP_SLICE: Duration = Duration::from_millis(200);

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

/// Adapter implementing [`KeyVaultBackend`] over Tauri's production
/// [`crate::openpgp_storage::KeyStorage`] (`<app_data>/openpgp/<sanitized_jid>.tsk.asc` + OS
/// keychain), giving existing desktop and mobile users 100% zero-migration OpenPGP key continuity
/// when running `yakyu-core`. Tracks keychain backing per canonical bare JID so multi-account
/// vaults never bleed backing state across accounts.
pub struct TauriKeyVaultBackend {
    inner: Arc<LegacyKeyStorage>,
    vault_dir: PathBuf,
    default_keychain_backed: bool,
    keychain_backed_by_jid: StdMutex<HashMap<String, bool>>,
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
            write_lock: StdMutex::new(()),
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
    Failed(String),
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

/// RAII guard signalling an active IPC command so the background XMPP pump task yields the
/// runtime lock immediately and resumes once all pending commands finish.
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

/// Tauri managed state owning the resident `YakyuRuntime`, production OpenPGP [`TauriKeyVaultBackend`],
/// desktop 30s idle WebView lifecycle controller, background XMPP pump coordinator, and OS
/// badge/notification synchronization.
pub struct YakyuCoreHost {
    runtime: Arc<AsyncMutex<YakyuRuntime>>,
    event_bus: EventBus,
    fast_handles: Arc<StdMutex<HashMap<String, AccountFastHandles>>>,
    data_dir: PathBuf,
    key_vault: Arc<TauriKeyVaultBackend>,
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
    pump_notify: Arc<Notify>,
    command_notify: Arc<Notify>,
    command_cleared: Arc<Notify>,
    pending_commands: Arc<AtomicUsize>,
    background_started: AtomicBool,
}

impl YakyuCoreHost {
    /// Construct a new host storing per-account SQLite DBs under `data_dir` and sharing
    /// Tauri's production OpenPGP key vault under `<app_data_dir>/openpgp` + OS keychain.
    pub fn new(data_dir: PathBuf, app_data_dir: PathBuf) -> Self {
        Self::with_key_vault(data_dir, Arc::new(TauriKeyVaultBackend::new(app_data_dir)))
    }

    fn with_key_vault(data_dir: PathBuf, key_vault: Arc<TauriKeyVaultBackend>) -> Self {
        #[cfg(any(desktop, test))]
        let idle_destroy_opt_in = std::env::var("YAKYU_IDLE_WEBVIEW_DESTROY")
            .is_ok_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
        let (nudge_tx, _nudge_rx) = watch::channel(0u64);
        let mut runtime = YakyuRuntime::new();
        runtime.set_default_data_dir(&data_dir);
        let event_bus = runtime.event_bus().clone();
        Self {
            runtime: Arc::new(AsyncMutex::new(runtime)),
            event_bus,
            fast_handles: Arc::new(StdMutex::new(HashMap::new())),
            data_dir,
            key_vault,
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
            pump_notify: Arc::new(Notify::new()),
            command_notify: Arc::new(Notify::new()),
            command_cleared: Arc::new(Notify::new()),
            pending_commands: Arc::new(AtomicUsize::new(0)),
            background_started: AtomicBool::new(false),
        }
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

    fn refresh_fast_handles_from_runtime(&self, rt: &YakyuRuntime, account_jid: &str) {
        let bare = canonical_bare_jid(account_jid);
        if let Ok(session) = rt.account(&bare) {
            let synced_seq = rt.event_bus().current_seq();
            let snapshot_meta = session.export_snapshot_meta();
            let handles = AccountFastHandles {
                store: Arc::clone(session.store()),
                openpgp_status: Some(snapshot_meta.openpgp.clone()),
                snapshot_meta,
                synced_seq,
            };
            if let Ok(mut map) = self.fast_handles.lock() {
                map.insert(bare, handles);
            }
        }
    }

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

    fn fast_handles_for(&self, account_jid: &str) -> Option<AccountFastHandles> {
        let bare = canonical_bare_jid(account_jid);
        self.fast_handles
            .lock()
            .ok()
            .and_then(|map| map.get(&bare).cloned())
    }

    /// Execute pure-local vault & SQLite commands WITHOUT acquiring `self.runtime.lock().await`
    /// so UI reads (`ListSecondaryKeys`, `GetOpenPgpStatus`, `LoadMessages`, `SearchMessages`,
    /// `ListBookmarks { cache_only: true }`, `GetCachedAvatars`, `FetchAvatar { cache_only: true }`,
    /// `SetDraft`) never stall behind slow server IQs (`ListServerPublishedKeys`, `FetchMam`,
    /// `DiscoverPeerKeys`, `Connect`).
    async fn try_dispatch_local_fast_path(&self, cmd: &CoreCommand) -> Option<CoreResult<Value>> {
        match cmd {
            CoreCommand::ListSecondaryKeys { account_jid } => {
                let handles = self.fast_handles_for(account_jid)?;
                let status = handles.openpgp_status?;
                Some(serde_json::to_value(status.secondary_keys).map_err(CoreError::from))
            }
            CoreCommand::GetOpenPgpStatus { account_jid } => {
                let handles = self.fast_handles_for(account_jid)?;
                let status = handles.openpgp_status?;
                Some(serde_json::to_value(status).map_err(CoreError::from))
            }
            CoreCommand::LoadMessages {
                account_jid,
                conversation_jid,
                before_timestamp_ms,
                before_id,
                limit,
            } => {
                let handles = self.fast_handles_for(account_jid)?;
                let query = MessagePageQuery {
                    conversation_jid: canonical_bare_jid(conversation_jid),
                    before_timestamp_ms: *before_timestamp_ms,
                    before_id: before_id.clone(),
                    limit: *limit,
                };
                let res = handles
                    .store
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
                let handles = self.fast_handles_for(account_jid)?;
                let conv = conversation_jid.as_deref().map(canonical_bare_jid);
                let res = handles
                    .store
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
                let handles = self.fast_handles_for(account_jid)?;
                let res = handles
                    .store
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
                let handles = self.fast_handles_for(account_jid)?;
                let bare = canonical_bare_jid(conversation_jid);
                let normalized = draft_text.as_ref().filter(|s| !s.is_empty()).cloned();
                // `set_conversation_draft` only updates an existing conversation row; when no
                // row existed yet (`Ok(false)`), fall through to `YakyuRuntime` so `is_groupchat`
                // creates the row with the right `ConversationKind`.
                match handles
                    .store
                    .set_conversation_draft(&bare, normalized.as_deref())
                    .await
                {
                    Ok(true) => Some(Ok(json!({ "conversationJid": bare, "draftText": normalized }))),
                    Ok(false) => None,
                    Err(err) => Some(Err(CoreError::from(err))),
                }
            }
            CoreCommand::GetCachedAvatars { account_jid, jids } => {
                let handles = self.fast_handles_for(account_jid)?;
                let res = yakyu_core::session::get_cached_avatars_from_store(
                    handles.store.as_ref(),
                    jids,
                )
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
                let handles = self.fast_handles_for(account_jid)?;
                let target_key = jid.trim().to_ascii_lowercase();
                let bare = canonical_bare_jid(jid);
                let cache_key = if target_key.contains('/') {
                    target_key
                } else {
                    bare.clone()
                };
                let res: CoreResult<Value> = async {
                    if let Some(raw) = handles.store.get_kv(KV_NS_AVATAR_CACHE, &cache_key).await? {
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

    /// Dispatch a parsed `CoreCommand` to the resident `YakyuRuntime`, wiring
    /// `CoreCommand::AddAccount` to Tauri's [`TauriKeyVaultBackend`] for zero-migration
    /// OpenPGP key continuity (`<app_data>/openpgp/<sanitized_jid>.tsk.asc` + OS keychain).
    pub async fn dispatch_command(&self, cmd: CoreCommand) -> CoreResult<Value> {
        // Fast path: pure local vault & SQLite commands bypass `self.runtime.lock().await`
        // completely so UI reads/drafts never block behind slow network IQs!
        if let Some(fast_res) = self.try_dispatch_local_fast_path(&cmd).await {
            return fast_res;
        }

        // Lock-free connection verification / wake nudge: immediately wakes any sleeping
        // reconnect backoff and (when `force_ping`) arms a short-timeout liveness probe.
        if let CoreCommand::VerifyConnection {
            account_jid,
            force_ping,
        } = &cmd
        {
            let bare = canonical_bare_jid(account_jid);
            if *force_ping {
                self.nudge_reconnect("verify_connection");
            } else {
                self.nudge_reconnect_inner("verify_connection", false);
            }
            return Ok(json!({ "ok": true, "accountJid": bare, "nudged": true }));
        }

        let should_refresh_handles = command_mutates_snapshot_meta(&cmd);

        let connect_after = match &cmd {
            CoreCommand::AddAccount { config } if config.auto_connect => {
                Some(canonical_bare_jid(&config.jid))
            }
            CoreCommand::Connect { account_jid } => Some(canonical_bare_jid(account_jid)),
            _ => None,
        };
        let target_account_jid = yakyu_core::runtime::command_account_jid(&cmd)
            .map(|j| canonical_bare_jid(&j));
        let disconnect_before = match &cmd {
            CoreCommand::Disconnect { account_jid, .. }
            | CoreCommand::RemoveAccount { account_jid, .. } => {
                Some(canonical_bare_jid(account_jid))
            }
            _ => None,
        };
        let remove_state_after = match &cmd {
            CoreCommand::RemoveAccount { account_jid, .. } => Some(canonical_bare_jid(account_jid)),
            _ => None,
        };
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
        let forget_openpgp_after = match &cmd {
            CoreCommand::RemoveAccount {
                account_jid,
                purge_data: true,
                preserve_openpgp_keys: false,
                ..
            } => Some(canonical_bare_jid(account_jid)),
            _ => None,
        };

        // Suppress auto-reconnect BEFORE disconnecting so the pump loop can never race
        // to reconnect an account the user explicitly disconnected or removed.
        if let Some(ref bare) = disconnect_before {
            self.mark_user_disconnected(bare);
        }

        // 3-phase prepare + dial-outside-lock for `CoreCommand::AddAccount`:
        // Phase 1 opens SQLite (`spawn_blocking`) and unlocks OpenPGP keys outside `runtime.lock()`.
        // Phase 2 inserts the session and populates `fast_handles` immediately so local reads
        // (`ListSecondaryKeys`, `LoadMessages`, `GetOpenPgpStatus`) never block behind network dial.
        // Phase 3 (when `auto_connect`) dials TCP/TLS outside `runtime.lock()` before attaching.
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
                dir_buf.clone(),
                vault,
                self.event_bus.clone(),
            )
            .await?;

            if self.disconnect_generation(&bare) != gen_before {
                return Err(CoreError::NotConnected(format!(
                    "addAccount cancelled by disconnect/remove for {bare}"
                )));
            }
            let dial_cfg = {
                let _guard = self.enter_command();
                let mut rt = self.runtime.lock().await;
                if self.disconnect_generation(&bare) != gen_before {
                    return Err(CoreError::NotConnected(format!(
                        "addAccount cancelled by disconnect/remove for {bare}"
                    )));
                }
                rt.insert_prepared_session(bare.clone(), dir_buf, session);
                self.account_registry_epoch.fetch_add(1, Ordering::SeqCst);
                self.refresh_fast_handles_from_runtime(&rt, &bare);
                self.resident_accounts
                    .store(rt.list_accounts().len(), Ordering::Relaxed);
                if auto_connect {
                    Some(rt.prepare_native_transport_config(&bare)?)
                } else {
                    None
                }
            };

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
            let _guard = self.enter_command();
            let result = {
                let mut rt = self.runtime.lock().await;
                if self.disconnect_generation(&bare) != gen_before {
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                if rt
                    .account(&bare)
                    .map(|acc| acc.is_connected())
                    .unwrap_or(false)
                {
                    self.refresh_fast_handles_from_runtime(&rt, &bare);
                    return Ok(json!({ "accountJid": bare }));
                }
                let attach_res = tokio::time::timeout(
                    ATTACH_BOOTSTRAP_TIMEOUT,
                    rt.attach_and_bootstrap_native_account(&bare, transport),
                )
                .await;
                let res = match attach_res {
                    Ok(inner) => inner.map(|()| json!({ "accountJid": bare })),
                    Err(_elapsed) => {
                        if let Ok(acc) = rt.account_mut(&bare) {
                            acc.drop_dead_connection_preserving_sm().await;
                        }
                        Err(CoreError::Internal(format!(
                            "attach/bootstrap timed out after {}s for {bare}",
                            ATTACH_BOOTSTRAP_TIMEOUT.as_secs()
                        )))
                    }
                };
                if self.disconnect_generation(&bare) != gen_before {
                    let _ = rt
                        .dispatch(CoreCommand::Disconnect {
                            account_jid: bare.clone(),
                            invalidate_fast_token: false,
                        })
                        .await;
                    self.refresh_fast_handles_from_runtime(&rt, &bare);
                    self.resident_accounts
                        .store(rt.list_accounts().len(), Ordering::Relaxed);
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                self.refresh_fast_handles_from_runtime(&rt, &bare);
                self.resident_accounts
                    .store(rt.list_accounts().len(), Ordering::Relaxed);
                if res.is_ok() {
                    self.register_connected_account(&bare);
                }
                res
            };
            return result;
        }

        // 3-phase upload-outside-lock for `CoreCommand::UploadFile`:
        // Phase 1 base64-decodes and (optionally) AES-GCM encrypts on `spawn_blocking`.
        // Phase 2 acquires `runtime.lock()` ONLY for the short XEP-0363 `RequestUploadSlot` IQ.
        // Phase 3 performs the HTTP PUT transfer completely outside `runtime.lock()`.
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

            let (slot_val, allow_loopback) = {
                let _guard = self.enter_command();
                let mut rt = self.runtime.lock().await;
                let allow_loopback = rt.account(&bare)?.allows_loopback_upload();
                let rx_before = rt
                    .account(&bare)
                    .ok()
                    .map(|acc| acc.inbound_frame_count())
                    .unwrap_or(0);
                let out = rt
                    .dispatch(CoreCommand::RequestUploadSlot {
                        account_jid: bare.clone(),
                        filename: prepared.filename.clone(),
                        size,
                        content_type: upload_ct,
                        upload_service_jid,
                        suggested_retention_seconds: None,
                    })
                    .await?;
                let advanced = rt
                    .account(&bare)
                    .ok()
                    .map(|acc| acc.is_connected() && acc.inbound_frame_count() > rx_before)
                    .unwrap_or(false);
                if advanced {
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
        // NEVER stalls other accounts or local IPC commands!
        // Crucially, do NOT call `register_connected_account(&bare)` before dialing —
        // otherwise the pump loop wakes mid-dial, sees `!is_connected()`, emits a spurious
        // `Reconnecting`, and loops forever on dial/auth errors. Instead, snapshot
        // `disconnect_generation(&bare)` to detect any Disconnect/RemoveAccount during Phase 2.
        if let CoreCommand::Connect { ref account_jid } = cmd {
            enum ConnectPlan {
                AlreadyConnected(Value),
                Dial(yakyu_core::NativeTransportConfig),
            }
            let bare = canonical_bare_jid(account_jid);
            let gen_before = self.disconnect_generation(&bare);
            let plan = {
                let _guard = self.enter_command();
                let rt = self.runtime.lock().await;
                let acc = rt.account(&bare)?;
                if acc.is_connected() {
                    self.refresh_fast_handles_from_runtime(&rt, &bare);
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
                    ConnectPlan::Dial(rt.prepare_native_transport_config(&bare)?)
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
            let _guard = self.enter_command();
            let result = {
                let mut rt = self.runtime.lock().await;
                if self.disconnect_generation(&bare) != gen_before {
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                if rt
                    .account(&bare)
                    .map(|acc| acc.is_connected())
                    .unwrap_or(false)
                {
                    // Concurrent Connect already succeeded; drop duplicate transport cleanly.
                    self.refresh_fast_handles_from_runtime(&rt, &bare);
                    return Ok(json!({ "connected": true, "accountJid": bare }));
                }
                let attach_res = tokio::time::timeout(
                    ATTACH_BOOTSTRAP_TIMEOUT,
                    rt.attach_and_bootstrap_native_account(&bare, transport),
                )
                .await;
                let res = match attach_res {
                    Ok(inner) => inner.map(|()| json!({ "connected": true, "accountJid": bare })),
                    Err(_elapsed) => {
                        if let Ok(acc) = rt.account_mut(&bare) {
                            acc.drop_dead_connection_preserving_sm().await;
                        }
                        Err(CoreError::Internal(format!(
                            "attach/bootstrap timed out after {}s for {bare}",
                            ATTACH_BOOTSTRAP_TIMEOUT.as_secs()
                        )))
                    }
                };
                if self.disconnect_generation(&bare) != gen_before {
                    let _ = rt
                        .dispatch(CoreCommand::Disconnect {
                            account_jid: bare.clone(),
                            invalidate_fast_token: false,
                        })
                        .await;
                    self.refresh_fast_handles_from_runtime(&rt, &bare);
                    self.resident_accounts
                        .store(rt.list_accounts().len(), Ordering::Relaxed);
                    return Err(CoreError::NotConnected(format!(
                        "connect cancelled by disconnect for {bare}"
                    )));
                }
                self.refresh_fast_handles_from_runtime(&rt, &bare);
                self.resident_accounts
                    .store(rt.list_accounts().len(), Ordering::Relaxed);
                if res.is_ok() {
                    self.register_connected_account(&bare);
                }
                res
            };
            return result;
        }

        let connect_after_gen = connect_after
            .as_deref()
            .map(|bare| self.disconnect_generation(bare));
        let track_activity_for = if disconnect_before.is_none()
            && remove_state_after.is_none()
            && connect_after.is_none()
        {
            yakyu_core::runtime::command_account_jid(&cmd).map(|j| canonical_bare_jid(&j))
        } else {
            None
        };

        let _guard = self.enter_command();
        let result = {
            let mut rt = self.runtime.lock().await;
            // Evict `fast_handles` and bump `account_registry_epoch` BEFORE awaiting
            // `RemoveAccount` (which disconnects & purges SQLite) so no concurrent lock-free
            // `yakyu_core_snapshot` can read a half-purged store or resurrect the deleted account
            // into `unread_tracker` / `resident_accounts`.
            if let Some(ref bare) = remove_state_after {
                if let Ok(mut map) = self.fast_handles.lock() {
                    map.remove(bare);
                }
                self.account_registry_epoch.fetch_add(1, Ordering::SeqCst);
            }
            let rx_before = track_activity_for
                .as_deref()
                .and_then(|bare| rt.account(bare).ok())
                .map(|acc| acc.inbound_frame_count())
                .unwrap_or(0);
            let out = rt.dispatch(cmd).await;
            if let Some(ref bare) = target_account_jid {
                if (should_refresh_handles && remove_state_after.is_none()) || out.is_err() {
                    self.refresh_fast_handles_from_runtime(&rt, bare);
                }
            }
            self.resident_accounts
                .store(rt.list_accounts().len(), Ordering::Relaxed);
            // Synchronize pump/disconnect state INSIDE `rt.lock()` so Disconnect/RemoveAccount
            // can never race with Connect/AddAccount(auto_connect=true)!
            if out.is_ok() {
                if let Some(ref bare) = track_activity_for {
                    let advanced = rt
                        .account(bare)
                        .ok()
                        .map(|acc| acc.is_connected() && acc.inbound_frame_count() > rx_before)
                        .unwrap_or(false);
                    if advanced {
                        self.record_keepalive_activity(bare);
                    }
                }
                if let (Some(ref bare), Some(gen_before)) = (&connect_after, connect_after_gen) {
                    if self.disconnect_generation(bare) == gen_before {
                        self.register_connected_account(bare);
                    }
                }
                if let Some(ref bare) = disconnect_before {
                    self.mark_user_disconnected(bare);
                }
                if let Some(ref bare) = remove_state_after {
                    self.remove_account_state(bare);
                }
            }
            out
        };

        if result.is_ok() {
            if let Some(bare) = remove_state_after {
                let new_total = self
                    .unread_tracker
                    .lock()
                    .map(|mut tracker| tracker.remove_account(&bare))
                    .unwrap_or(0);
                self.unread_total.store(new_total, Ordering::Relaxed);
            }
            if let Some((acc, conv)) = delete_conv_after {
                let new_total = self
                    .unread_tracker
                    .lock()
                    .map(|mut tracker| tracker.remove_conversation(&acc, &conv))
                    .unwrap_or_else(|_| self.unread_total.load(Ordering::Relaxed));
                self.unread_total.store(new_total, Ordering::Relaxed);
            }
            if let Some(bare) = forget_openpgp_after {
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

    /// Spawn the background `CoreEvent` forwarder and cooperative XMPP account pump loop.
    /// Idempotent — calling more than once is a no-op.
    pub fn start_background_tasks(self: &Arc<Self>, app: AppHandle) {
        if self.background_started.swap(true, Ordering::AcqRel) {
            return;
        }

        // 1. EventBus consumer: streams JSON `CoreEvent`s to the active WebView, keeps
        //    unread counters + Dock/Tray badges synchronized, and posts native desktop OS
        //    notifications with already-decrypted OpenPGP previews while hidden or headless.
        let host_for_events = Arc::clone(self);
        let app_for_events = app.clone();
        tauri::async_runtime::spawn(async move {
            let mut sub = {
                let rt = host_for_events.runtime.lock().await;
                rt.event_bus().subscribe_sequenced()
            };

            while let Some((ev_seq, event)) = sub.next().await {
                host_for_events.handle_core_event(&app_for_events, ev_seq, &event);
            }
        });

        // 2. Cooperative multi-account XMPP pump loop: sleeps at 0% CPU when no accounts
        //    are connected and yields instantaneously whenever a Tauri IPC command arrives.
        let host_for_pump = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            host_for_pump.run_pump_loop().await;
        });
    }

    fn enter_command(&self) -> CommandPriorityGuard {
        self.pending_commands.fetch_add(1, Ordering::SeqCst);
        self.command_notify.notify_waiters();
        CommandPriorityGuard {
            pending_commands: Arc::clone(&self.pending_commands),
            command_cleared: Arc::clone(&self.command_cleared),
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
            | CoreEvent::IgnoredUsersUpdated { account_jid, .. } => {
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
                        if let Err(err) = crate::notifications::post_core_notification(payload) {
                            tracing::warn!(
                                error = %err,
                                account = %payload.account_jid,
                                "yakyu-core: failed to post native OS notification"
                            );
                        }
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
    /// check on live connections (called on OS sleep/wake, activation after wake, network
    /// change, or `CoreCommand::VerifyConnection` on Desktop & Mobile).
    pub fn nudge_reconnect(&self, reason: &str) {
        self.nudge_reconnect_inner(reason, true);
    }

    fn nudge_reconnect_inner(&self, reason: &str, force_ping: bool) {
        let now = Instant::now();
        let mut nudged_reconnecting = 0usize;
        let mut nudged_connected = 0usize;

        if let Ok(mut map) = self.account_states.lock() {
            for state in map.values_mut() {
                if !state.backoff.should_reconnect() {
                    continue;
                }
                if !state.live_connected {
                    // Cancel any stale dial on an old network interface so a fresh dial spawns now.
                    state.in_flight_dial_gen = None;
                    state.next_retry_at = Some(now);
                    nudged_reconnecting += 1;
                } else if force_ping {
                    state.ping_due_now = true;
                    nudged_connected += 1;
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
            self.pump_notify.notify_waiters();
        }
    }

    async fn run_pump_loop(&self) {
        let mut cursor: usize = 0;
        let mut nudge_rx = self.nudge_tx.subscribe();
        let (dial_tx, mut dial_rx) = mpsc::unbounded_channel::<DialResult>();

        loop {
            // Enable `command_cleared` BEFORE reading `pending_commands` (SeqCst Dekker ordering)
            // so a concurrent `CommandPriorityGuard::drop` can never cause a lost wakeup deadlock.
            loop {
                let cleared = self.command_cleared.notified();
                tokio::pin!(cleared);
                cleared.as_mut().enable();
                if self.pending_commands.load(Ordering::SeqCst) == 0 {
                    break;
                }
                cleared.await;
            }

            // Drain any completed background TCP/TLS dials immediately before inspecting schedules.
            let mut processed_dial = false;
            while let Ok(dial_res) = dial_rx.try_recv() {
                self.finish_background_dial(dial_res).await;
                processed_dial = true;
                if self.pending_commands.load(Ordering::SeqCst) > 0 {
                    break;
                }
            }
            if processed_dial {
                tokio::task::yield_now().await;
                continue;
            }

            // Enable `pump_notify` BEFORE reading `account_states` so a concurrent
            // `register_connected_account` / `mark_reconnected` / `nudge_reconnect` can never
            // cause a lost wakeup deadlock.
            let pump_notified = self.pump_notify.notified();
            tokio::pin!(pump_notified);
            pump_notified.as_mut().enable();

            // Mark the latest wake/network nudge generation as observed before reading schedules.
            let _ = nudge_rx.borrow_and_update();

            let now = Instant::now();
            let (
                due_reconnects,
                earliest_retry,
                earliest_ping_deadline,
                live_accounts,
                any_desired,
            ) = self.snapshot_pump_schedule(now);

            if !any_desired {
                tokio::select! {
                    _ = &mut pump_notified => {}
                    _ = nudge_rx.changed() => {}
                    Some(dial_res) = dial_rx.recv() => {
                        self.finish_background_dial(dial_res).await;
                    }
                }
                continue;
            }

            // Spawn non-blocking background TCP/TLS dial tasks for all due reconnecting accounts
            // without stalling `run_pump_loop` or starving healthy live sibling accounts!
            for account_jid in due_reconnects {
                if self.pending_commands.load(Ordering::SeqCst) > 0 {
                    break;
                }
                self.spawn_background_dial(&account_jid, dial_tx.clone())
                    .await;
            }

            // When all desired accounts are currently waiting in backoff or dialing in background,
            // sleep without holding the runtime lock so IPC commands, completed dials, and wake
            // nudges interrupt instantaneously.
            if live_accounts.is_empty() {
                let cmd_notified = self.command_notify.notified();
                tokio::pin!(cmd_notified);
                cmd_notified.as_mut().enable();
                if self.pending_commands.load(Ordering::SeqCst) > 0 {
                    continue;
                }

                if let Some(retry_at) = earliest_retry {
                    tokio::select! {
                        biased;
                        _ = &mut cmd_notified => {}
                        Some(dial_res) = dial_rx.recv() => {
                            self.finish_background_dial(dial_res).await;
                        }
                        _ = nudge_rx.changed() => {}
                        _ = &mut pump_notified => {}
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(retry_at)) => {}
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = &mut cmd_notified => {}
                        Some(dial_res) = dial_rx.recv() => {
                            self.finish_background_dial(dial_res).await;
                        }
                        _ = nudge_rx.changed() => {}
                        _ = &mut pump_notified => {}
                    }
                }
                continue;
            }

            let account_count = live_accounts.len();
            let (account_jid, last_keepalive_at, ping_due_now, pending_ping_deadline) =
                live_accounts[cursor % account_count].clone();
            cursor = cursor.wrapping_add(1);

            // 1. If a non-blocking keepalive ping expired with zero inbound traffic, tear down
            //    the dead socket cleanly via `drop_dead_connection` (preserving SM) and reconnect.
            if let Some(deadline) = pending_ping_deadline {
                if now >= deadline {
                    self.handle_keepalive_ping_timeout(&account_jid).await;
                    tokio::task::yield_now().await;
                    continue;
                }
            } else {
                // 2. Otherwise, if keepalive interval elapsed (or wake nudge requested a probe),
                //    write `<r/>` + XEP-0199 ping uncancellably and arm `pending_ping_deadline`
                //    without blocking for the pong inside `tokio::select!`.
                let ping_due_at = last_keepalive_at + KEEPALIVE_PING_INTERVAL;
                if ping_due_now || now >= ping_due_at {
                    let probe_timeout = if ping_due_now {
                        VERIFY_PING_TIMEOUT
                    } else {
                        KEEPALIVE_PING_TIMEOUT
                    };
                    self.send_keepalive_ping_for_account(&account_jid, probe_timeout)
                        .await;
                    tokio::task::yield_now().await;
                    continue;
                }
            }

            let mut rt = self.runtime.lock().await;
            let cmd_notified = self.command_notify.notified();
            tokio::pin!(cmd_notified);
            cmd_notified.as_mut().enable();
            if self.pending_commands.load(Ordering::SeqCst) > 0 {
                drop(rt);
                continue;
            }

            let still_connected = rt
                .account(&account_jid)
                .map(|acc| acc.is_connected())
                .unwrap_or(false);
            if !still_connected {
                self.handle_unexpected_disconnect(
                    &rt,
                    &account_jid,
                    "account session is no longer connected",
                );
                drop(rt);
                continue;
            }

            // Run at most ONE cooperative background bootstrap step per pump iteration when no
            // interactive IPC commands are pending and no inbound XMPP event is already buffered,
            // refreshing `fast_handles` immediately before dropping `runtime.lock()` and yielding.
            let has_pending_bootstrap = rt
                .account(&account_jid)
                .map(|acc| acc.has_pending_background_bootstrap())
                .unwrap_or(false);
            let mut polled = None;
            let mut handled_before_select = false;
            if has_pending_bootstrap && self.pending_commands.load(Ordering::SeqCst) == 0 {
                let immediate = { std::pin::pin!(rt.poll_account_event(&account_jid)).now_or_never() };
                if let Some(immediate_res) = immediate {
                    polled = Some(immediate_res);
                    handled_before_select = true;
                } else {
                    match self
                        .run_background_bootstrap_step_for_account(&mut rt, &account_jid)
                        .await
                    {
                        BootstrapStepOutcome::Stepped | BootstrapStepOutcome::Disconnected => {
                            drop(rt);
                            tokio::task::yield_now().await;
                            continue;
                        }
                        BootstrapStepOutcome::Idle => {}
                    }
                }
            }

            if !handled_before_select {
                let mut wake_at = pending_ping_deadline
                    .unwrap_or_else(|| last_keepalive_at + KEEPALIVE_PING_INTERVAL);
                if let Some(ping_dl) = earliest_ping_deadline {
                    wake_at = wake_at.min(ping_dl);
                }
                if let Some(retry_at) = earliest_retry {
                    wake_at = wake_at.min(retry_at);
                }
                if account_count > 1 {
                    wake_at = wake_at.min(Instant::now() + MULTI_ACCOUNT_PUMP_SLICE);
                }

                // ONLY the cancel-safe `poll_account_event` is polled inside `tokio::select!`.
                // `process_account_event` executes completely outside `select!` so incoming messages,
                // OpenPGP decryption, SM counters, and SQLite writes can never be cancelled mid-flight.
                let mut completed_dial: Option<DialResult> = None;
                polled = tokio::select! {
                    biased;
                    _ = &mut cmd_notified => None,
                    Some(dial_res) = dial_rx.recv() => {
                        completed_dial = Some(dial_res);
                        None
                    }
                    _ = nudge_rx.changed() => None,
                    res = rt.poll_account_event(&account_jid) => Some(res),
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake_at)) => None,
                };
                if let Some(dial_res) = completed_dial {
                    drop(rt);
                    self.finish_background_dial(dial_res).await;
                    tokio::task::yield_now().await;
                    continue;
                }
            }

            if let Some(res) = polled {
                match res {
                    Ok(Some(xmpp_event)) => {
                        self.record_keepalive_activity(&account_jid);
                        let process_res = rt.process_account_event(&account_jid, xmpp_event).await;
                        match process_res {
                            Ok(()) => {
                                let disconnected = !rt
                                    .account(&account_jid)
                                    .map(|acc| acc.is_connected())
                                    .unwrap_or(false);
                                if disconnected {
                                    self.handle_unexpected_disconnect(
                                        &rt,
                                        &account_jid,
                                        "XMPP session transitioned to disconnected",
                                    );
                                }
                            }
                            Err(err) => {
                                tracing::warn!(
                                    account = %account_jid,
                                    error = %err,
                                    "yakyu-core: process_account_event failed"
                                );
                                let disconnected = !rt
                                    .account(&account_jid)
                                    .map(|acc| acc.is_connected())
                                    .unwrap_or(false);
                                if disconnected {
                                    self.handle_unexpected_disconnect(
                                        &rt,
                                        &account_jid,
                                        &err.to_string(),
                                    );
                                } else {
                                    rt.event_bus().emit(CoreEvent::Error {
                                        account_jid: Some(account_jid.clone()),
                                        code: err.code().to_owned(),
                                        message: err.to_string(),
                                    });
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        let _ = rt.drop_dead_connection(&account_jid).await;
                        self.handle_unexpected_disconnect(
                            &rt,
                            &account_jid,
                            "XMPP stream closed (EOF)",
                        );
                    }
                    Err(err) => {
                        let still_connected = rt
                            .account(&account_jid)
                            .map(|acc| acc.is_connected())
                            .unwrap_or(false);
                        if still_connected {
                            tracing::warn!(
                                account = %account_jid,
                                error = %err,
                                "yakyu-core: non-fatal poll_account_event error while still connected"
                            );
                            rt.event_bus().emit(CoreEvent::Error {
                                account_jid: Some(account_jid.clone()),
                                code: err.code().to_owned(),
                                message: err.to_string(),
                            });
                        } else {
                            let _ = rt.drop_dead_connection(&account_jid).await;
                            self.handle_unexpected_disconnect(
                                &rt,
                                &account_jid,
                                &err.to_string(),
                            );
                        }
                    }
                }
            }

            drop(rt);
            tokio::task::yield_now().await;
        }
    }

    /// Execute one cooperative background bootstrap step for `account_jid`, closing any dead
    /// socket and persisting SM counters (`drop_dead_connection`) before scheduling exponential
    /// backoff reconnect if the session disconnected during the step.
    async fn run_background_bootstrap_step_for_account(
        &self,
        rt: &mut YakyuRuntime,
        account_jid: &str,
    ) -> BootstrapStepOutcome {
        let rx_before = rt
            .account(account_jid)
            .map(|acc| acc.inbound_frame_count())
            .unwrap_or(0);
        let step_res = match rt.account_mut(account_jid) {
            Ok(session) => session.run_next_background_bootstrap_step().await,
            Err(err) => Err(err),
        };
        let (connected_after, rx_after) = rt
            .account(account_jid)
            .map(|acc| (acc.is_connected(), acc.inbound_frame_count()))
            .unwrap_or((false, rx_before));
        if rx_after > rx_before {
            self.record_keepalive_activity(account_jid);
        }

        match step_res {
            Ok(did_step) => {
                if !connected_after {
                    let _ = rt.drop_dead_connection(account_jid).await;
                    self.refresh_fast_handles_from_runtime(rt, account_jid);
                    self.handle_unexpected_disconnect(
                        rt,
                        account_jid,
                        "XMPP session transitioned to disconnected during background bootstrap",
                    );
                    return BootstrapStepOutcome::Disconnected;
                }
                self.refresh_fast_handles_from_runtime(rt, account_jid);
                if did_step {
                    BootstrapStepOutcome::Stepped
                } else {
                    BootstrapStepOutcome::Idle
                }
            }
            Err(CoreError::AccountNotFound(_)) => {
                self.remove_account_state(account_jid);
                BootstrapStepOutcome::Disconnected
            }
            Err(err) => {
                tracing::warn!(
                    account = %account_jid,
                    error = %err,
                    "yakyu-core: background bootstrap step failed"
                );
                if !connected_after {
                    let _ = rt.drop_dead_connection(account_jid).await;
                    self.refresh_fast_handles_from_runtime(rt, account_jid);
                    self.handle_unexpected_disconnect(rt, account_jid, &err.to_string());
                    return BootstrapStepOutcome::Disconnected;
                }
                self.refresh_fast_handles_from_runtime(rt, account_jid);
                let still_pending = rt
                    .account(account_jid)
                    .map(|acc| acc.has_pending_background_bootstrap())
                    .unwrap_or(false);
                if still_pending {
                    BootstrapStepOutcome::Stepped
                } else {
                    BootstrapStepOutcome::Idle
                }
            }
        }
    }

    /// Uncancellably send a fast `<r/>` + XEP-0199 ping write without blocking for the pong,
    /// arming `pending_ping_deadline` so `run_pump_loop` checks liveness asynchronously via
    /// cancel-safe `poll_account_event`.
    async fn send_keepalive_ping_for_account(&self, account_jid: &str, timeout: Duration) {
        if self.pending_commands.load(Ordering::SeqCst) > 0
            || !self.is_desired_connected(account_jid)
        {
            return;
        }

        let mut rt = self.runtime.lock().await;
        if self.pending_commands.load(Ordering::SeqCst) > 0
            || !self.is_desired_connected(account_jid)
        {
            return;
        }

        match rt.send_keepalive_ping(account_jid).await {
            Ok(()) => {
                self.arm_pending_ping_deadline(account_jid, Instant::now() + timeout);
            }
            Err(CoreError::AccountNotFound(_)) => {
                self.remove_account_state(account_jid);
            }
            Err(err) => {
                tracing::warn!(
                    account = %account_jid,
                    error = %err,
                    "yakyu-core: keepalive ping send failed; dropping dead socket and reconnecting"
                );
                let _ = rt.drop_dead_connection(account_jid).await;
                self.handle_unexpected_disconnect(&rt, account_jid, &err.to_string());
            }
        }
    }

    /// Tear down a socket whose non-blocking keepalive ping timed out (`drop_dead_connection`
    /// persists the SM token and clears `is_connected()`) and schedule exponential backoff reconnect.
    async fn handle_keepalive_ping_timeout(&self, account_jid: &str) {
        if !self.is_desired_connected(account_jid) {
            return;
        }

        let mut rt = self.runtime.lock().await;
        if !self.is_desired_connected(account_jid) {
            return;
        }
        // Re-verify the ping deadline is still expired (inbound traffic could have cleared it).
        if !self.is_ping_deadline_expired(account_jid, Instant::now()) {
            return;
        }

        // Before declaring the socket dead, perform a non-blocking poll: the server's pong or
        // SM `<a/>` may already be waiting in `buffered_events` or the TCP receive buffer after
        // a long command (`UploadFile` / `FetchMam`) held `runtime.lock()`.
        let immediate = std::pin::pin!(rt.poll_account_event(account_jid)).now_or_never();
        if let Some(Ok(Some(event))) = immediate {
            self.record_keepalive_activity(account_jid);
            let process_res = rt.process_account_event(account_jid, event).await;
            let still_connected = rt
                .account(account_jid)
                .map(|acc| acc.is_connected())
                .unwrap_or(false);
            if still_connected && process_res.is_ok() {
                return;
            }
            if !still_connected {
                self.handle_unexpected_disconnect(
                    &rt,
                    account_jid,
                    &process_res
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "XMPP session transitioned to disconnected".into()),
                );
                return;
            }
            return;
        }

        tracing::warn!(
            account = %account_jid,
            timeout_secs = KEEPALIVE_PING_TIMEOUT.as_secs(),
            "yakyu-core: keepalive ping timed out; dropping dead socket (preserving SM) and reconnecting"
        );
        match rt.drop_dead_connection(account_jid).await {
            Ok(()) => {
                self.handle_unexpected_disconnect(&rt, account_jid, "keepalive ping timed out");
            }
            Err(CoreError::AccountNotFound(_)) => {
                self.remove_account_state(account_jid);
            }
            Err(err) => {
                self.handle_unexpected_disconnect(&rt, account_jid, &err.to_string());
            }
        }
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

    /// Spawn a non-blocking per-account TCP/TLS dial task outside `run_pump_loop` so a dead or
    /// blackholed Account A can NEVER stall or starve healthy Account B's inbound XMPP pumping
    /// (even under heavy IPC).
    async fn spawn_background_dial(
        &self,
        account_jid: &str,
        dial_tx: mpsc::UnboundedSender<DialResult>,
    ) {
        if self.pending_commands.load(Ordering::SeqCst) > 0
            || !self.is_desired_connected(account_jid)
        {
            return;
        }

        let disconnect_gen = self.disconnect_generation(account_jid);
        // Phase 1: Prepare transport config under a brief lock, then drop lock before dialing.
        let net_cfg = {
            let rt = self.runtime.lock().await;
            if self.pending_commands.load(Ordering::SeqCst) > 0
                || !self.is_desired_connected(account_jid)
                || self.disconnect_generation(account_jid) != disconnect_gen
            {
                return;
            }

            if rt
                .account(account_jid)
                .map(|acc| acc.is_connected())
                .unwrap_or(false)
            {
                let bound_jid = rt
                    .account(account_jid)
                    .ok()
                    .and_then(|acc| acc.bound_jid().map(str::to_owned));
                let connection_security = rt
                    .account(account_jid)
                    .ok()
                    .and_then(|acc| acc.connection_security());
                self.mark_reconnected(account_jid);
                rt.event_bus().emit(CoreEvent::ConnectionChanged {
                    account_jid: account_jid.to_string(),
                    status: ConnectionStatus::Connected,
                    bound_jid,
                    fast_token: None,
                    connection_security,
                });
                return;
            }

            match rt.prepare_native_transport_config(account_jid) {
                Ok(cfg) => cfg,
                Err(CoreError::AccountNotFound(_)) => {
                    self.remove_account_state(account_jid);
                    return;
                }
                Err(err) => {
                    self.record_reconnect_failure(&rt, account_jid, &err.to_string());
                    return;
                }
            }
        };

        let Some(dial_gen) = self.begin_in_flight_dial(account_jid) else {
            return;
        };
        let jid_owned = canonical_bare_jid(account_jid);
        let pump_notify = Arc::clone(&self.pump_notify);

        tracing::info!(
            account = %jid_owned,
            dial_gen,
            "yakyu-core: spawning non-blocking background native XMPP dial task (preserving SM token)"
        );
        tauri::async_runtime::spawn(async move {
            let outcome = tokio::select! {
                res = yakyu_core::NativeTcpTransport::connect(&net_cfg) => match res {
                    Ok(transport) => BackgroundDialOutcome::Connected(transport),
                    Err(err) => BackgroundDialOutcome::Failed(err.to_string()),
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
        });
    }

    /// Complete a background TCP/TLS dial result received from a spawned dial task:
    /// discards stale/superseded dials cleanly, records backoff on failure/timeout, or
    /// attaches & bootstraps the transport uncancellably under `runtime.lock()`.
    async fn finish_background_dial(&self, res: DialResult) {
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
                let rt = self.runtime.lock().await;
                if self.disconnect_generation(&account_jid) != res.disconnect_gen
                    || !self.is_desired_connected(&account_jid)
                {
                    return;
                }
                if rt
                    .account(&account_jid)
                    .map(|acc| acc.is_connected())
                    .unwrap_or(false)
                {
                    let bound_jid = rt
                        .account(&account_jid)
                        .ok()
                        .and_then(|acc| acc.bound_jid().map(str::to_owned));
                    let connection_security = rt
                        .account(&account_jid)
                        .ok()
                        .and_then(|acc| acc.connection_security());
                    self.mark_reconnected(&account_jid);
                    rt.event_bus().emit(CoreEvent::ConnectionChanged {
                        account_jid: account_jid.clone(),
                        status: ConnectionStatus::Connected,
                        bound_jid,
                        fast_token: None,
                        connection_security,
                    });
                    return;
                }
                self.record_reconnect_failure(
                    &rt,
                    &account_jid,
                    &format!(
                        "reconnect TCP/TLS dial timed out after {}s",
                        RECONNECT_ATTEMPT_TIMEOUT.as_secs()
                    ),
                );
                return;
            }
            BackgroundDialOutcome::Failed(err_msg) => {
                let rt = self.runtime.lock().await;
                if self.disconnect_generation(&account_jid) != res.disconnect_gen
                    || !self.is_desired_connected(&account_jid)
                {
                    return;
                }
                if rt
                    .account(&account_jid)
                    .map(|acc| acc.is_connected())
                    .unwrap_or(false)
                {
                    let bound_jid = rt
                        .account(&account_jid)
                        .ok()
                        .and_then(|acc| acc.bound_jid().map(str::to_owned));
                    let connection_security = rt
                        .account(&account_jid)
                        .ok()
                        .and_then(|acc| acc.connection_security());
                    self.mark_reconnected(&account_jid);
                    rt.event_bus().emit(CoreEvent::ConnectionChanged {
                        account_jid: account_jid.clone(),
                        status: ConnectionStatus::Connected,
                        bound_jid,
                        fast_token: None,
                        connection_security,
                    });
                    return;
                }
                self.record_reconnect_failure(&rt, &account_jid, &err_msg);
                return;
            }
            BackgroundDialOutcome::Connected(transport) => transport,
        };

        // Phase 3: Re-acquire runtime lock and run XMPP/SM/MAM bootstrap UNCANCELLABLY.
        let mut rt = self.runtime.lock().await;
        if self.disconnect_generation(&account_jid) != res.disconnect_gen
            || !self.is_desired_connected(&account_jid)
        {
            return;
        }
        if rt
            .account(&account_jid)
            .map(|acc| acc.is_connected())
            .unwrap_or(false)
        {
            let bound_jid = rt
                .account(&account_jid)
                .ok()
                .and_then(|acc| acc.bound_jid().map(str::to_owned));
            let connection_security = rt
                .account(&account_jid)
                .ok()
                .and_then(|acc| acc.connection_security());
            self.mark_reconnected(&account_jid);
            rt.event_bus().emit(CoreEvent::ConnectionChanged {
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
            rt.attach_and_bootstrap_native_account(&account_jid, transport),
        )
        .await
        {
            Err(_elapsed) => {
                if let Ok(acc) = rt.account_mut(&account_jid) {
                    acc.drop_dead_connection_preserving_sm().await;
                }
                self.refresh_fast_handles_from_runtime(&rt, &account_jid);
                self.record_reconnect_failure(
                    &rt,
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
                    let _ = rt
                        .dispatch(CoreCommand::Disconnect {
                            account_jid: account_jid.clone(),
                            invalidate_fast_token: false,
                        })
                        .await;
                    self.refresh_fast_handles_from_runtime(&rt, &account_jid);
                    return;
                }
                self.refresh_fast_handles_from_runtime(&rt, &account_jid);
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
                if let Some(reason) = err.auth_refused_reason() {
                    self.mark_user_disconnected(&account_jid);
                    rt.event_bus().emit(CoreEvent::Error {
                        account_jid: Some(account_jid.clone()),
                        code: "auth_refused".to_owned(),
                        message: reason.to_owned(),
                    });
                } else if err.is_fatal_security_error() {
                    self.mark_user_disconnected(&account_jid);
                    rt.event_bus().emit(CoreEvent::Error {
                        account_jid: Some(account_jid.clone()),
                        code: err.code().to_owned(),
                        message: err.to_string(),
                    });
                } else {
                    self.record_reconnect_failure(&rt, &account_jid, &err.to_string());
                }
            }
        }
    }

    fn record_reconnect_failure(&self, rt: &YakyuRuntime, account_jid: &str, reason: &str) {
        if let Some((delay, attempt)) = self.schedule_reconnect_if_desired(account_jid) {
            tracing::warn!(
                account = %account_jid,
                attempt,
                delay_ms = delay.as_millis() as u64,
                error = %reason,
                "yakyu-core: reconnect attempt failed; scheduling exponential backoff retry"
            );
            rt.event_bus().emit(CoreEvent::ConnectionChanged {
                account_jid: account_jid.to_string(),
                status: ConnectionStatus::Reconnecting,
                bound_jid: None,
                fast_token: None,
                connection_security: None,
            });
        }
    }

    fn handle_unexpected_disconnect(&self, rt: &YakyuRuntime, account_jid: &str, reason: &str) {
        if let Some((delay, attempt)) = self.schedule_reconnect_if_desired(account_jid) {
            tracing::warn!(
                account = %account_jid,
                attempt,
                delay_ms = delay.as_millis() as u64,
                reason,
                "yakyu-core: connection lost; preserving desired session and scheduling reconnect"
            );
            rt.event_bus().emit(CoreEvent::ConnectionChanged {
                account_jid: account_jid.to_string(),
                status: ConnectionStatus::Reconnecting,
                bound_jid: None,
                fast_token: None,
                connection_security: None,
            });
        }
    }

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
        self.pump_notify.notify_waiters();
    }

    fn register_connected_account(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        let now = Instant::now();
        if let Ok(mut map) = self.account_states.lock() {
            let entry = map.entry(canonical).or_insert_with(|| AccountPumpState {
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
        self.pump_notify.notify_waiters();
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
        self.pump_notify.notify_waiters();
    }

    fn remove_account_state(&self, account_jid: &str) {
        let canonical = canonical_bare_jid(account_jid);
        if let Ok(mut map) = self.account_states.lock() {
            map.remove(&canonical);
        }
        self.pump_notify.notify_waiters();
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

    /// Gracefully disconnect all resident `yakyu-core` XMPP sessions (called on app quit).
    #[cfg(desktop)]
    pub async fn disconnect_all(&self) {
        let _guard = self.enter_command();
        let jids = {
            let rt = self.runtime.lock().await;
            rt.list_accounts()
        };
        for jid in &jids {
            self.mark_user_disconnected(jid);
        }
        for jid in jids {
            let mut rt = self.runtime.lock().await;
            let _ = rt
                .dispatch(CoreCommand::Disconnect {
                    account_jid: jid,
                    invalidate_fast_token: false,
                })
                .await;
        }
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

    match host.dispatch_command(cmd).await {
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

/// Fetch a complete JSON-serialized `UiSnapshot` (all accounts or one `account_jid`) for
/// instant WebView hydration.
#[tauri::command]
pub async fn yakyu_core_snapshot(
    app: AppHandle,
    host: State<'_, Arc<YakyuCoreHost>>,
    account_jid: Option<String>,
) -> Result<String, String> {
    let _guard = host.enter_command();
    let epoch_before = host.account_registry_epoch.load(Ordering::SeqCst);
    // Allow an idle background pump loop (woken immediately by `enter_command()`) up to 10ms
    // to hand over `runtime.lock()` for an authoritative live snapshot; if a slow network IQ
    // (bootstrap, MAM, avatar fetch) holds the lock longer, serve a lock-free snapshot directly
    // from SQLite + live cached session metadata without stalling the WebView!
    let snapshot = match tokio::time::timeout(Duration::from_millis(10), host.runtime.lock()).await {
        Ok(rt) => {
            let snap = rt
                .snapshot(account_jid.as_deref(), DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT)
                .await
                .map_err(|err| format_bridge_error(err.code(), err.to_string()))?;
            for acc in &snap.accounts {
                host.refresh_fast_handles_from_runtime(&rt, &acc.account_jid);
            }
            snap
        }
        Err(_) => {
            host.build_snapshot_from_fast_handles(
                account_jid.as_deref(),
                DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT,
            )
            .await
            .map_err(|err| format_bridge_error(err.code(), err.to_string()))?
        }
    };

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
        // `rt.drop_dead_connection(jid)` (clearing `is_connected`), keeps account desired,
        // clears `pending_ping_deadline`, and schedules exponential-backoff reconnect!
        let mut sub = {
            let rt = host.runtime.lock().await;
            rt.subscribe()
        };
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
            let rt = host.runtime.lock().await;
            assert!(!rt.account(jid).unwrap().is_connected());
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

        // Hold `host.runtime.lock()` to simulate a slow in-flight network IQ
        // (such as `ListServerPublishedKeys` or `FetchMam`).
        let _runtime_blocker = host.runtime.lock().await;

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
            let mut rt = host.runtime.lock().await;
            let cfg = yakyu_core::AccountConfig::new(account_jid, None);
            rt.add_account_with_store(cfg, Arc::clone(&store) as Arc<dyn AccountStore>)
                .await
                .expect("add in-memory account");
            host.refresh_fast_handles_from_runtime(&rt, account_jid);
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

        // 3. Hold `host.runtime.lock().await` to simulate a busy network IQ / 30s-idle recreate.
        let _runtime_blocker = host.runtime.lock().await;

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
        let outcome = {
            let mut rt = host.runtime.lock().await;
            host.run_background_bootstrap_step_for_account(&mut rt, jid)
                .await
        };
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
            let rt = host.runtime.lock().await;
            assert!(
                !rt.account(jid).unwrap().is_connected(),
                "dead connection must remain closed after drop_dead_connection"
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

        // Pump still tracks the account even though it was removed from YakyuRuntime.
        host.register_connected_account(jid);

        let outcome = {
            let mut rt = host.runtime.lock().await;
            host.run_background_bootstrap_step_for_account(&mut rt, jid)
                .await
        };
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
            let mut rt = host.runtime.lock().await;
            let cfg = yakyu_core::AccountConfig::new(account_jid, None);
            rt.add_account_with_store(cfg, Arc::clone(&store) as Arc<dyn AccountStore>)
                .await
                .expect("add account");
        }

        // Subscribe to the sequenced EventBus just like `start_background_tasks` does.
        let mut sub = host.event_bus.subscribe_sequenced();

        // 1. A pre-reconnect Disconnected event is emitted BEFORE `refresh_fast_handles_from_runtime`
        //    (e.g. from `drop_dead_connection_preserving_sm`), sitting unread in the forwarder queue.
        host.event_bus.emit(CoreEvent::ConnectionChanged {
            account_jid: account_jid.into(),
            status: ConnectionStatus::Disconnected,
            bound_jid: None,
            fast_token: None,
            connection_security: Some(yakyu_core::ConnectionSecurityReport::disconnected()),
        });

        // 2. SM-resume reconnect succeeds and refreshes `fast_handles` from runtime (capturing
        //    `synced_seq == current_seq()`, which is >= the queued Disconnected event's seq),
        //    with live joined_mucs / occupants_by_room / contact_presences intact.
        {
            let rt = host.runtime.lock().await;
            host.refresh_fast_handles_from_runtime(&rt, account_jid);
        }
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
}

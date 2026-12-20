// @scope.file yakyu_core_wasm.lib
// @hash sha256:d41390f4b4a2ac0a
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core_wasm.crypto sha256:e547fa7d277e6594
// @ref default yakyu_core_wasm.error sha256:1bcbe7385f34d4fa
// @ref default yakyu_core_wasm.pump sha256:f1c7204218ef198d
// @ref default yakyu_core.protocol sha256:d6e143b43f1a13a6
// @ref default yakyu_core.runtime sha256:3bc9d7a087455320
// @ref default yakyu_store.indexeddb sha256:a14a73dba692f748
// @ref default yakyu_store.memory sha256:23afb688f629281a
// @ref default yakyu_xmpp.transport_wasm sha256:324bd24e9d570ce0
// @ref default yakyu_core.error sha256:9e4fb8da1c8a73d8
// @ref default yakyu_core.session sha256:1373f37626796b03
// @ref.ignore yakyu_openpgp.crypto : Vec::as_slice name collision with ZeroizingBytes::as_slice
// @ref.ignore yakyu_xmpp.mock : test-only MockXmppServer used in #[cfg(test)]
// @ref.ignore yakyu_xmpp.transport_native : #[cfg(not(target_arch = "wasm32"))] native fallback connect only
// WebAssembly Web Worker CoreBridge wrapper around per-account isolated `AccountSession` instances with independent pump loops, multi-account IndexedDB/InMemory registration, read-only legacy key-slot inspection, RFC 7395 WebSocket connection with cooperative `CoreEvent` streaming, unified `CoreCommand` RPC dispatch, lock-free `UiSnapshot` hydration, and pure-crypto parity helpers. Intentionally omits plaintext chat-history export (CLI-only per architecture contract).

pub mod crypto;
pub mod error;
mod pump;

#[cfg(target_arch = "wasm32")]
use std::cell::Cell;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;
#[cfg(target_arch = "wasm32")]
use std::task::{Poll, Waker};

use futures::lock::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use yakyu_core::{
    build_account_snapshot_from_store, AccountConfig, AccountSession, AccountSnapshotMeta,
    CoreCommand, CoreError, CoreEvent, EventBus, OpenPgpAccountStatus, UiSnapshot,
    KV_NS_AVATAR_CACHE,
};
use yakyu_store::{AccountStore, InMemoryAccountStore, MessagePageQuery};

#[cfg(target_arch = "wasm32")]
use yakyu_store::IndexedDbAccountStore;
#[cfg(target_arch = "wasm32")]
use yakyu_xmpp::transport_wasm::WasmWebSocketTransport;

use crate::error::{to_js_error, WasmErrorPayload};
#[cfg(target_arch = "wasm32")]
use crate::pump::{sleep_ms, InterruptibleWasmTransport, ATTACH_BOOTSTRAP_TIMEOUT_MS};
use crate::pump::PumpControl;

pub use crypto::{
    decrypt_media_aesgcm, encrypt_media_aesgcm, format_aesgcm_url, inspect_key_fingerprint,
    parse_aesgcm_url_json, validate_cert_json, verify_trust_seal_json, WasmEncryptedMedia,
    WasmParsedAesgcmUrl,
};
pub use error::WasmErrorPayload as BridgeErrorPayload;

/// Default per-conversation message count included in `snapshot()` hydration payloads.
const DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT: usize = 50;

/// Supported WebAssembly runtime capabilities (note: plaintext history `export` is strictly CLI-only).
const WASM_CAPABILITIES: &[&str] = &[
    "openpgp-pqc",
    "xep-0373",
    "xep-0374",
    "xep-0454",
    "rfc-7395-ws",
    "indexeddb",
];

/// Legacy Web `IndexedDBStorageBackend` slot keys probed read-only during `add_account`
/// so existing Passkey/passphrase-protected private keys can be migrated seamlessly.
#[cfg(target_arch = "wasm32")]
fn extract_legacy_armored_key(raw_bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(raw_bytes).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    if text.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(text) {
            for field in ["privateKeyArmored", "secretArmored", "armored"] {
                if let Some(s) = val.get(field).and_then(Value::as_str) {
                    let trimmed = s.trim();
                    if trimmed.contains("-----BEGIN PGP ") {
                        return Some(trimmed.to_owned());
                    }
                }
            }
        }
    }
    if text.contains("-----BEGIN PGP ") {
        Some(text.to_owned())
    } else {
        None
    }
}

/// Cryptographically verify that an ambiguous `_`-colliding legacy `fluux-e2ee-*` slot contains
/// exactly one armored private key whose policy-valid self-signed User ID exclusively matches
/// `xmpp:<account_jid>`, preventing cross-account key claiming across JIDs like `a_b@` vs `a+b@`.
#[cfg(target_arch = "wasm32")]
fn verify_ambiguous_legacy_key_owner(raw_bytes: &[u8], account_jid: &str) -> bool {
    let Some(armored) = extract_legacy_armored_key(raw_bytes) else {
        return false;
    };
    let expected_uid = format!("xmpp:{}", canonical_bare_jid(account_jid));
    yakyu_openpgp::verify_exclusive_tsk_uid(&armored, &expected_uid)
}

/// Cryptographically verify that `armored_tsk` contains exactly one OpenPGP secret key
/// (including RFC 9980 v6 post-quantum keys) whose policy-valid self-signed User ID
/// exclusively matches `xmpp:<canonical_bare_jid(account_jid)>`. Used by Web/PWA legacy
/// IndexedDB migration to safely disambiguate `_`-colliding `fluux-e2ee-*` databases.
#[wasm_bindgen]
pub fn verify_exclusive_tsk_uid(armored_tsk: &str, account_jid: &str) -> bool {
    let bare = canonical_bare_jid(account_jid);
    if bare.is_empty() || !bare.contains('@') {
        return false;
    }
    let expected_uid = format!("xmpp:{bare}");
    yakyu_openpgp::verify_exclusive_tsk_uid(armored_tsk, &expected_uid)
}

#[cfg(target_arch = "wasm32")]
const LEGACY_PRIVATE_KEY_SLOTS: &[&str] = &["e2ee/openpgp\0private-key", "private-key"];

/// JSON payload returned by [`YakyuCoreWasm::add_account`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddAccountResponse {
    pub account_jid: String,
    pub storage: String,
    pub has_legacy_key_slot: bool,
}

/// JSON payload returned by [`YakyuCoreWasm::version`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionInfo {
    pub version: String,
    pub capabilities: Vec<String>,
}

fn canonical_bare_jid(jid: &str) -> String {
    jid.split('/')
        .next()
        .unwrap_or(jid)
        .trim()
        .to_ascii_lowercase()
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

/// Per-account isolated session container with its own async mutex and command-priority
/// coordination so commands or slow IQs on Account A NEVER stall Account B's pump or commands.
pub(crate) struct WasmAccountSlot {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) jid: String,
    pub(crate) session: Rc<Mutex<Option<AccountSession>>>,
    #[cfg(target_arch = "wasm32")]
    pub(crate) pending_commands: Rc<Cell<usize>>,
    #[cfg(target_arch = "wasm32")]
    yield_waker: Rc<RefCell<Option<Waker>>>,
    #[cfg(target_arch = "wasm32")]
    resume_waker: Rc<RefCell<Option<Waker>>>,
    #[cfg(target_arch = "wasm32")]
    pub(crate) wake_requested: Rc<Cell<bool>>,
}

pub(crate) struct SlotCommandGuard {
    #[cfg(target_arch = "wasm32")]
    pending_commands: Rc<Cell<usize>>,
    #[cfg(target_arch = "wasm32")]
    resume_waker: Rc<RefCell<Option<Waker>>>,
}

impl Drop for SlotCommandGuard {
    fn drop(&mut self) {
        #[cfg(target_arch = "wasm32")]
        {
            let remaining = self.pending_commands.get().saturating_sub(1);
            self.pending_commands.set(remaining);
            if remaining == 0 {
                if let Some(w) = self.resume_waker.borrow_mut().take() {
                    w.wake();
                }
            }
        }
    }
}

impl WasmAccountSlot {
    fn new(jid: String, session: AccountSession) -> Self {
        Self {
            jid,
            session: Rc::new(Mutex::new(Some(session))),
            #[cfg(target_arch = "wasm32")]
            pending_commands: Rc::new(Cell::new(0)),
            #[cfg(target_arch = "wasm32")]
            yield_waker: Rc::new(RefCell::new(None)),
            #[cfg(target_arch = "wasm32")]
            resume_waker: Rc::new(RefCell::new(None)),
            #[cfg(target_arch = "wasm32")]
            wake_requested: Rc::new(Cell::new(false)),
        }
    }

    pub(crate) fn enter_command(&self) -> SlotCommandGuard {
        #[cfg(target_arch = "wasm32")]
        {
            self.pending_commands
                .set(self.pending_commands.get().saturating_add(1));
            self.wake_yield();
            SlotCommandGuard {
                pending_commands: Rc::clone(&self.pending_commands),
                resume_waker: Rc::clone(&self.resume_waker),
            }
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            SlotCommandGuard {}
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn register_yield_waker(&self, waker: &Waker) {
        *self.yield_waker.borrow_mut() = Some(waker.clone());
    }

    #[cfg(target_arch = "wasm32")]
    fn wake_yield(&self) {
        if let Some(w) = self.yield_waker.borrow_mut().take() {
            w.wake();
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn wake_resume(&self) {
        if let Some(w) = self.resume_waker.borrow_mut().take() {
            w.wake();
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn request_wake(&self) {
        self.wake_requested.set(true);
        self.wake_yield();
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn wait_until_commands_clear(&self, control: &PumpControl) {
        futures::future::poll_fn(|cx| {
            if !control.is_alive() || self.pending_commands.get() == 0 {
                Poll::Ready(())
            } else {
                *self.resume_waker.borrow_mut() = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}

#[derive(Clone)]
pub(crate) struct WasmFastHandles {
    pub(crate) store: Arc<dyn AccountStore>,
    pub(crate) openpgp_status: Option<OpenPgpAccountStatus>,
    pub(crate) snapshot_meta: AccountSnapshotMeta,
    /// Monotonic `EventBus` sequence captured when `snapshot_meta` was exported from the session,
    /// so stale pre-refresh events queued in the forwarder cannot clobber refreshed state.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) synced_seq: u64,
}

/// WebAssembly Web Worker bridge managing isolated per-account [`AccountSession`] slots with
/// independent cooperative event pumps and per-account IndexedDB / in-memory persistence.
#[wasm_bindgen]
pub struct YakyuCoreWasm {
    accounts: Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
    event_bus: EventBus,
    fast_handles: Rc<RefCell<HashMap<String, WasmFastHandles>>>,
    event_callback: Rc<RefCell<Option<js_sys::Function>>>,
    pump: PumpControl,
}

impl Default for YakyuCoreWasm {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for YakyuCoreWasm {
    fn drop(&mut self) {
        self.pump.shutdown();
        self.event_callback.borrow_mut().take();
    }
}

impl YakyuCoreWasm {
    fn get_slot(&self, account_jid: &str) -> Option<Rc<WasmAccountSlot>> {
        let bare = canonical_bare_jid(account_jid);
        self.accounts.borrow().get(&bare).cloned()
    }

    fn require_slot(&self, account_jid: &str) -> Result<Rc<WasmAccountSlot>, WasmErrorPayload> {
        let bare = canonical_bare_jid(account_jid);
        self.accounts
            .borrow()
            .get(&bare)
            .cloned()
            .ok_or_else(|| WasmErrorPayload::from_core(&CoreError::AccountNotFound(bare)))
    }

    fn sorted_slots(&self) -> Vec<(String, Rc<WasmAccountSlot>)> {
        let mut pairs: Vec<(String, Rc<WasmAccountSlot>)> = self
            .accounts
            .borrow()
            .iter()
            .map(|(k, v)| (k.clone(), Rc::clone(v)))
            .collect();
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        pairs
    }

    fn insert_slot(&self, bare: String, session: AccountSession) -> Rc<WasmAccountSlot> {
        let synced_seq = self.event_bus.current_seq();
        let snapshot_meta = session.export_snapshot_meta();
        let handles = WasmFastHandles {
            store: Arc::clone(session.store()),
            openpgp_status: Some(snapshot_meta.openpgp.clone()),
            snapshot_meta,
            synced_seq,
        };
        let slot = Rc::new(WasmAccountSlot::new(bare.clone(), session));
        self.accounts
            .borrow_mut()
            .insert(bare.clone(), Rc::clone(&slot));
        self.fast_handles.borrow_mut().insert(bare, handles);
        slot
    }

    async fn add_account_inner(
        &self,
        config_json: &str,
        use_indexeddb: bool,
    ) -> Result<AddAccountResponse, WasmErrorPayload> {
        let config: AccountConfig = serde_json::from_str(config_json).map_err(|e| {
            WasmErrorPayload::new("invalid_argument", format!("invalid AccountConfig JSON: {e}"))
        })?;
        let bare = canonical_bare_jid(&config.jid);
        if bare.is_empty() || !bare.contains('@') {
            return Err(WasmErrorPayload::new(
                "invalid_argument",
                format!("invalid account JID '{}'", config.jid),
            ));
        }

        // Open IndexedDB and probe legacy key slots WITHOUT holding any command priority guard
        // so sibling accounts' WebSocket pumps keep running at full speed.
        #[cfg(target_arch = "wasm32")]
        let (store, storage_label, has_legacy_key_slot): (Arc<dyn AccountStore>, &'static str, bool) =
            if use_indexeddb {
                let idb_store = IndexedDbAccountStore::open(&bare)
                    .await
                    .map_err(|e| WasmErrorPayload::new("store_error", e.to_string()))?;
                let mut has_legacy = false;
                'probe_legacy: for (db_name, is_ambiguous) in idb_store.legacy_e2ee_db_candidates()
                {
                    for &slot_key in LEGACY_PRIVATE_KEY_SLOTS {
                        if let Ok(Some(bytes)) =
                            IndexedDbAccountStore::read_legacy_db_slot(&db_name, "kv", slot_key)
                                .await
                        {
                            if bytes.is_empty() {
                                continue;
                            }
                            if !is_ambiguous || verify_ambiguous_legacy_key_owner(&bytes, &bare) {
                                has_legacy = true;
                                break 'probe_legacy;
                            }
                        }
                    }
                }
                (Arc::new(idb_store), "indexeddb", has_legacy)
            } else {
                (Arc::new(InMemoryAccountStore::new(&bare)), "memory", false)
            };

        #[cfg(not(target_arch = "wasm32"))]
        let (store, storage_label, has_legacy_key_slot): (Arc<dyn AccountStore>, &'static str, bool) = {
            let _ = use_indexeddb;
            (Arc::new(InMemoryAccountStore::new(&bare)), "memory", false)
        };

        let mut session = AccountSession::new(config, store, self.event_bus.clone());
        session
            .initialize()
            .await
            .map_err(|e| WasmErrorPayload::from_core(&e))?;

        self.pump.prepare_account_replace(&bare);
        self.insert_slot(bare.clone(), session);

        Ok(AddAccountResponse {
            account_jid: bare,
            storage: storage_label.to_owned(),
            has_legacy_key_slot,
        })
    }

    async fn connect_account_inner(&self, account_jid: &str) -> Result<Value, WasmErrorPayload> {
        let bare = canonical_bare_jid(account_jid);
        let slot = self.require_slot(&bare)?;

        #[cfg(target_arch = "wasm32")]
        {
            let gen_before = self.pump.disconnect_generation(&bare);
            let ws_url = {
                let _guard = slot.enter_command();
                let session_guard = slot.session.lock().await;
                let session = session_guard
                    .as_ref()
                    .ok_or_else(|| WasmErrorPayload::from_core(&CoreError::AccountNotFound(bare.clone())))?;
                if session.is_connected() {
                    return Ok(serde_json::json!({
                        "accountJid": session.account_jid(),
                        "boundJid": session.bound_jid(),
                        "status": session.status(),
                    }));
                }
                let cfg = session.config();
                cfg.ws_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        WasmErrorPayload::new(
                            "invalid_argument",
                            format!(
                                "account '{bare}' requires wsUrl for WebSocket connection on WASM"
                            ),
                        )
                    })?
            };

            let raw_transport = WasmWebSocketTransport::connect(&ws_url)
                .await
                .map_err(|e| WasmErrorPayload::from_core(&CoreError::Xmpp(e)))?;
            if self.pump.disconnect_generation(&bare) != gen_before {
                return Err(WasmErrorPayload::from_core(&CoreError::NotConnected(bare)));
            }
            let transport = InterruptibleWasmTransport::new(raw_transport, self.pump.clone());

            let payload = {
                let _guard = slot.enter_command();
                let mut session_guard = slot.session.lock().await;
                if self.pump.disconnect_generation(&bare) != gen_before {
                    return Err(WasmErrorPayload::from_core(&CoreError::NotConnected(bare)));
                }
                let session = session_guard
                    .as_mut()
                    .ok_or_else(|| WasmErrorPayload::from_core(&CoreError::AccountNotFound(bare.clone())))?;
                if session.is_connected() {
                    return Ok(serde_json::json!({
                        "accountJid": session.account_jid(),
                        "boundJid": session.bound_jid(),
                        "status": session.status(),
                    }));
                }
                let connect_timed_out_or_res = {
                    let connect_fut =
                        std::pin::pin!(session.connect_and_bootstrap(Box::new(transport)));
                    let timeout_fut = std::pin::pin!(sleep_ms(ATTACH_BOOTSTRAP_TIMEOUT_MS));
                    match futures::future::select(connect_fut, timeout_fut).await {
                        futures::future::Either::Left((r, _)) => Ok(r),
                        futures::future::Either::Right(((), _)) => Err(()),
                    }
                };
                let connect_res = match connect_timed_out_or_res {
                    Ok(r) => r,
                    Err(()) => {
                        session.drop_dead_connection_preserving_sm().await;
                        self.refresh_fast_handles_from_session(&slot, session);
                        Err(CoreError::Internal(
                            "connect/bootstrap timed out after 25s".into(),
                        ))
                    }
                };
                if let Err(e) = connect_res {
                    self.refresh_fast_handles_from_session(&slot, session);
                    return Err(WasmErrorPayload::from_core(&e));
                }
                if self.pump.disconnect_generation(&bare) != gen_before {
                    let _ = session.disconnect().await;
                    self.refresh_fast_handles_from_session(&slot, session);
                    return Err(WasmErrorPayload::from_core(&CoreError::NotConnected(bare)));
                }
                let out = serde_json::json!({
                    "accountJid": session.account_jid(),
                    "boundJid": session.bound_jid(),
                    "status": session.status(),
                });
                self.refresh_fast_handles_from_session(&slot, session);
                self.pump.register_connected_account(
                    &bare,
                    &slot,
                    &self.accounts,
                    &self.event_bus,
                    &self.fast_handles,
                );
                out
            };

            Ok(payload)
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let _guard = slot.enter_command();
            let net_cfg = {
                let session_guard = slot.session.lock().await;
                let session = session_guard.as_ref().ok_or_else(|| {
                    WasmErrorPayload::from_core(&CoreError::AccountNotFound(bare.clone()))
                })?;
                yakyu_core::runtime::build_native_transport_config(session)
                    .map_err(|e| WasmErrorPayload::from_core(&e))?
            };
            let transport = yakyu_core::NativeTcpTransport::connect(&net_cfg)
                .await
                .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))?;
            let mut session_guard = slot.session.lock().await;
            let session = session_guard.as_mut().ok_or_else(|| {
                WasmErrorPayload::from_core(&CoreError::AccountNotFound(bare.clone()))
            })?;
            yakyu_core::runtime::attach_and_bootstrap_native_session(session, transport)
                .await
                .map_err(|e| WasmErrorPayload::from_core(&e))?;
            self.refresh_fast_handles_from_session(&slot, session);
            Ok(json!({
                "accountJid": session.account_jid(),
                "boundJid": session.bound_jid(),
                "status": session.status(),
            }))
        }
    }

    fn refresh_fast_handles_from_session(
        &self,
        slot: &Rc<WasmAccountSlot>,
        session: &AccountSession,
    ) {
        let bare = canonical_bare_jid(session.account_jid());
        if !self
            .accounts
            .borrow()
            .get(&bare)
            .is_some_and(|cur| Rc::ptr_eq(cur, slot))
        {
            return;
        }
        let synced_seq = self.event_bus.current_seq();
        let snapshot_meta = session.export_snapshot_meta();
        let handles = WasmFastHandles {
            store: Arc::clone(session.store()),
            openpgp_status: Some(snapshot_meta.openpgp.clone()),
            snapshot_meta,
            synced_seq,
        };
        self.fast_handles.borrow_mut().insert(bare, handles);
    }

    fn store_for(&self, account_jid: &str) -> Option<Arc<dyn AccountStore>> {
        let bare = canonical_bare_jid(account_jid);
        self.fast_handles
            .borrow()
            .get(&bare)
            .map(|h| Arc::clone(&h.store))
    }

    fn openpgp_status_for(&self, account_jid: &str) -> Option<OpenPgpAccountStatus> {
        let bare = canonical_bare_jid(account_jid);
        self.fast_handles
            .borrow()
            .get(&bare)
            .and_then(|h| h.openpgp_status.clone())
    }

    /// Execute pure local IndexedDB / in-memory commands WITHOUT acquiring any account session
    /// mutex or cloning `AccountSnapshotMeta`, so UI reads (`ListSecondaryKeys`,
    /// `GetOpenPgpStatus`, `LoadMessages`, `SearchMessages`, `ListBookmarks { cache_only: true }`,
    /// `GetCachedAvatars`, `FetchAvatar { cache_only: true }`, `SetDraft`) never stall behind
    /// slow WebSocket IQs (`ProbeRemoteIdentity`, `FetchMam`, `DiscoverPeerKeys`, `Connect`).
    async fn try_dispatch_local_fast_path(
        &self,
        cmd: &CoreCommand,
    ) -> Option<Result<Value, WasmErrorPayload>> {
        match cmd {
            CoreCommand::ListSecondaryKeys { account_jid } => {
                let status = self.openpgp_status_for(account_jid)?;
                Some(
                    serde_json::to_value(status.secondary_keys)
                        .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e))),
                )
            }
            CoreCommand::GetOpenPgpStatus { account_jid } => {
                let status = self.openpgp_status_for(account_jid)?;
                Some(
                    serde_json::to_value(status)
                        .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e))),
                )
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
                    .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))
                    .and_then(|msgs| {
                        serde_json::to_value(msgs)
                            .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))
                    });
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
                    .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))
                    .and_then(|msgs| {
                        serde_json::to_value(msgs)
                            .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))
                    });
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
                    .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))
                    .and_then(|bms| {
                        serde_json::to_value(bms)
                            .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))
                    });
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
                    Err(e) => Some(Err(WasmErrorPayload::from_core(&CoreError::from(e)))),
                }
            }
            CoreCommand::GetCachedAvatars { account_jid, jids } => {
                let store = self.store_for(account_jid)?;
                let res =
                    yakyu_core::session::get_cached_avatars_from_store(store.as_ref(), jids)
                        .await
                        .and_then(|val| serde_json::to_value(val).map_err(CoreError::from))
                        .map_err(|e| WasmErrorPayload::from_core(&e));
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
                    bare
                };
                let res: Result<Value, WasmErrorPayload> = async {
                    if let Some(raw) = store
                        .get_kv(KV_NS_AVATAR_CACHE, &cache_key)
                        .await
                        .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))?
                    {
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

    async fn dispatch_inner(&self, command_json: &str) -> Result<Value, WasmErrorPayload> {
        let cmd: CoreCommand = serde_json::from_str(command_json).map_err(|e| {
            WasmErrorPayload::new("invalid_argument", format!("invalid CoreCommand JSON: {e}"))
        })?;

        if let Some(fast_res) = self.try_dispatch_local_fast_path(&cmd).await {
            return fast_res;
        }

        #[cfg(target_arch = "wasm32")]
        if let CoreCommand::VerifyConnection {
            account_jid,
            force_ping,
        } = &cmd
        {
            let bare = canonical_bare_jid(account_jid);
            self.pump.nudge_account(&bare, *force_ping);
            return Ok(json!({ "ok": true, "accountJid": bare, "nudged": true }));
        }

        match cmd {
            CoreCommand::AddAccount { config } => {
                let bare = canonical_bare_jid(&config.jid);
                if bare.is_empty() || !bare.contains('@') {
                    return Err(WasmErrorPayload::from_core(&CoreError::InvalidArgument(
                        format!("invalid account JID '{}'", config.jid),
                    )));
                }
                #[cfg(target_arch = "wasm32")]
                let store: Arc<dyn AccountStore> = Arc::new(
                    IndexedDbAccountStore::open(&bare)
                        .await
                        .map_err(|e| WasmErrorPayload::new("store_error", e.to_string()))?,
                );
                #[cfg(not(target_arch = "wasm32"))]
                let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new(&bare));
                let mut session = AccountSession::new(config, store, self.event_bus.clone());
                session
                    .initialize()
                    .await
                    .map_err(|e| WasmErrorPayload::from_core(&e))?;
                self.pump.prepare_account_replace(&bare);
                self.insert_slot(bare.clone(), session);
                Ok(json!({ "accountJid": bare }))
            }
            CoreCommand::Connect { account_jid, .. } => self.connect_account_inner(&account_jid).await,
            CoreCommand::RemoveAccount {
                account_jid,
                purge_data,
                preserve_openpgp_keys,
                invalidate_fast_token,
            } => {
                let bare = canonical_bare_jid(&account_jid);
                // Bump disconnect generation and stop this account's pump BEFORE awaiting
                // session lock so any in-flight `connect_account_inner` aborts cleanly.
                self.pump.remove_connected_account(&bare);
                // Evict slot and `fast_handles` BEFORE purging IndexedDB so no concurrent
                // lock-free `snapshot()` can observe a half-purged store.
                let removed_slot = self.accounts.borrow_mut().remove(&bare);
                self.fast_handles.borrow_mut().remove(&bare);

                let result = if let Some(slot) = removed_slot {
                    let _guard = slot.enter_command();
                    let owned_sess = {
                        let mut session_guard = slot.session.lock().await;
                        session_guard.take()
                    };
                    // Re-evict `fast_handles` after taking `owned_sess` (unless a replacement slot
                    // was installed in the meantime) so any `Arc<dyn AccountStore>` clone is
                    // dropped before purging IndexedDB/store data.
                    if !self
                        .accounts
                        .borrow()
                        .get(&bare)
                        .is_some_and(|cur| !Rc::ptr_eq(cur, &slot))
                    {
                        self.fast_handles.borrow_mut().remove(&bare);
                    }
                    if let Some(sess) = owned_sess {
                        #[cfg(not(target_arch = "wasm32"))]
                        let res = yakyu_core::runtime::remove_and_purge_session(
                            sess,
                            None,
                            purge_data,
                            preserve_openpgp_keys,
                            invalidate_fast_token,
                        )
                        .await;
                        #[cfg(target_arch = "wasm32")]
                        let res = yakyu_core::runtime::remove_and_purge_session(
                            sess,
                            purge_data,
                            preserve_openpgp_keys,
                            invalidate_fast_token,
                        )
                        .await;
                        res.map_err(|e| WasmErrorPayload::from_core(&e))
                    } else if purge_data {
                        #[cfg(not(target_arch = "wasm32"))]
                        let res = yakyu_core::runtime::purge_orphaned_account_data(
                            &bare,
                            None,
                            preserve_openpgp_keys,
                        )
                        .await;
                        #[cfg(target_arch = "wasm32")]
                        let res = yakyu_core::runtime::purge_orphaned_account_data(
                            &bare,
                            preserve_openpgp_keys,
                        )
                        .await;
                        res.map_err(|e| WasmErrorPayload::from_core(&e))
                    } else {
                        Err(WasmErrorPayload::from_core(&CoreError::AccountNotFound(
                            bare.clone(),
                        )))
                    }
                } else if purge_data {
                    #[cfg(not(target_arch = "wasm32"))]
                    let res = yakyu_core::runtime::purge_orphaned_account_data(
                        &bare,
                        None,
                        preserve_openpgp_keys,
                    )
                    .await;
                    #[cfg(target_arch = "wasm32")]
                    let res = yakyu_core::runtime::purge_orphaned_account_data(
                        &bare,
                        preserve_openpgp_keys,
                    )
                    .await;
                    res.map_err(|e| WasmErrorPayload::from_core(&e))
                } else {
                    Err(WasmErrorPayload::from_core(&CoreError::AccountNotFound(
                        bare.clone(),
                    )))
                };

                if result.is_ok() {
                    self.pump.prune_removed_account(&bare);
                }
                result
            }
            CoreCommand::ListAccounts => {
                let slots = self.sorted_slots();
                let mut items = Vec::with_capacity(slots.len());
                for (jid, slot) in slots {
                    if let Some(guard) = slot.session.try_lock() {
                        if let Some(sess) = guard.as_ref() {
                            items.push(json!({
                                "accountJid": sess.account_jid(),
                                "boundJid": sess.bound_jid(),
                                "status": sess.status(),
                            }));
                            continue;
                        }
                    }
                    if let Some(h) = self.fast_handles.borrow().get(&jid) {
                        items.push(json!({
                            "accountJid": h.snapshot_meta.account_jid,
                            "boundJid": h.snapshot_meta.bound_jid,
                            "status": h.snapshot_meta.status,
                        }));
                    }
                }
                Ok(Value::Array(items))
            }
            CoreCommand::GetSnapshot {
                account_jid,
                recent_messages_limit,
            } => {
                let snap = self
                    .snapshot_with_limit(
                        account_jid.as_deref(),
                        recent_messages_limit.unwrap_or(DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT),
                    )
                    .await?;
                self.event_bus.emit(CoreEvent::SnapshotReady {
                    snapshot: snap.clone(),
                });
                serde_json::to_value(snap)
                    .map_err(|e| WasmErrorPayload::from_core(&CoreError::from(e)))
            }
            other => {
                let should_refresh_handles = command_mutates_snapshot_meta(&other);
                let is_disconnect = matches!(&other, CoreCommand::Disconnect { .. });
                let raw_jid = yakyu_core::runtime::command_account_jid(&other).ok_or_else(|| {
                    WasmErrorPayload::from_core(&CoreError::InvalidArgument(
                        "command missing accountJid".into(),
                    ))
                })?;
                let bare = canonical_bare_jid(&raw_jid);
                let track_activity = command_account_jid(&other).is_some();

                if is_disconnect {
                    self.pump.remove_connected_account(&bare);
                }

                let slot = self.require_slot(&bare)?;
                let _guard = slot.enter_command();
                let (result, observed_inbound) = {
                    let mut session_guard = slot.session.lock().await;
                    let session = session_guard.as_mut().ok_or_else(|| {
                        WasmErrorPayload::from_core(&CoreError::AccountNotFound(bare.clone()))
                    })?;
                    let rx_before = session.inbound_frame_count();
                    let res = Box::pin(session.execute_command(other)).await;
                    if let Err(ref err) = res {
                        self.event_bus.emit(CoreEvent::Error {
                            account_jid: Some(bare.clone()),
                            code: err.code().to_string(),
                            message: err.to_string(),
                        });
                    }
                    if should_refresh_handles || res.is_err() {
                        self.refresh_fast_handles_from_session(&slot, session);
                    }
                    let advanced =
                        session.is_connected() && session.inbound_frame_count() > rx_before;
                    (res.map_err(|e| WasmErrorPayload::from_core(&e)), advanced)
                };

                if !is_disconnect && track_activity && result.is_ok() && observed_inbound {
                    self.pump.touch_activity(&bare);
                }
                result
            }
        }
    }

    async fn snapshot_inner(
        &self,
        account_jid: Option<&str>,
    ) -> Result<UiSnapshot, WasmErrorPayload> {
        self.snapshot_with_limit(account_jid, DEFAULT_SNAPSHOT_RECENT_MESSAGES_LIMIT)
            .await
    }

    async fn snapshot_with_limit(
        &self,
        account_jid: Option<&str>,
        recent_limit: usize,
    ) -> Result<UiSnapshot, WasmErrorPayload> {
        let targets: Vec<(String, Option<Rc<WasmAccountSlot>>)> = if let Some(target) = account_jid
        {
            let bare = canonical_bare_jid(target);
            let slot = self.get_slot(&bare);
            if slot.is_none() && !self.fast_handles.borrow().contains_key(&bare) {
                return Err(WasmErrorPayload::from_core(&CoreError::AccountNotFound(
                    bare,
                )));
            }
            vec![(bare, slot)]
        } else {
            let slots = self.sorted_slots();
            slots
                .into_iter()
                .map(|(jid, slot)| (jid, Some(slot)))
                .collect()
        };

        let mut accounts = Vec::with_capacity(targets.len());
        let mut unread_total: u32 = 0;

        for (bare, slot_opt) in targets {
            let live_inputs = if let Some(slot) = slot_opt {
                let guard = slot.enter_command();
                // Yield one microtask turn so an idle WebSocket pump on THIS account drops
                // `slot.session.lock()` before we inspect `try_lock()`.
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(
                        &JsValue::UNDEFINED,
                    ))
                    .await;
                }
                // Acquire `try_lock()` ONLY to refresh fast handles and clone `(store, snapshot_meta)`,
                // immediately dropping `session_guard` & `guard` BEFORE IndexedDB I/O!
                let extracted = if let Some(session_guard) = slot.session.try_lock() {
                    let pair = session_guard.as_ref().map(|session| {
                        self.refresh_fast_handles_from_session(&slot, session);
                        (Arc::clone(session.store()), session.export_snapshot_meta())
                    });
                    drop(session_guard);
                    pair
                } else {
                    None
                };
                drop(guard);
                extracted
            } else {
                None
            };

            let (store, meta) = match live_inputs {
                Some(pair) => pair,
                None => {
                    let handles = self
                        .fast_handles
                        .borrow()
                        .get(&bare)
                        .cloned()
                        .ok_or_else(|| {
                            WasmErrorPayload::from_core(&CoreError::AccountNotFound(bare.clone()))
                        })?;
                    (handles.store, handles.snapshot_meta)
                }
            };
            let snap = build_account_snapshot_from_store(store.as_ref(), meta, recent_limit)
                .await
                .map_err(|e| WasmErrorPayload::from_core(&e))?;
            unread_total = unread_total.saturating_add(snap.unread_total);
            accounts.push(snap);
        }

        let generated_at_ms = {
            #[cfg(target_arch = "wasm32")]
            {
                js_sys::Date::now() as i64
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            }
        };
        Ok(UiSnapshot {
            generated_at_ms,
            unread_total,
            accounts,
        })
    }
}

#[wasm_bindgen]
impl YakyuCoreWasm {
    /// Create a fresh multi-account `yakyu-core` WebAssembly bridge instance.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        let event_bus = EventBus::new();
        let fast_handles = Rc::new(RefCell::new(HashMap::new()));
        #[cfg(target_arch = "wasm32")]
        let sub = event_bus.subscribe_sequenced();
        let event_callback = Rc::new(RefCell::new(None));
        let pump = PumpControl::new();
        #[cfg(target_arch = "wasm32")]
        pump::spawn_event_forwarder(
            sub,
            Rc::clone(&event_callback),
            Rc::clone(&fast_handles),
            pump.clone(),
        );
        Self {
            accounts: Rc::new(RefCell::new(HashMap::new())),
            event_bus,
            fast_handles,
            event_callback,
            pump,
        }
    }

    /// Register (or replace) the JS callback invoked with JSON-serialized `CoreEvent` strings
    /// as background pump loops and dispatched commands emit events.
    pub fn set_event_callback(&self, cb: js_sys::Function) {
        *self.event_callback.borrow_mut() = Some(cb);
    }

    /// Clear the registered JS event callback without disturbing active XMPP sessions.
    pub fn clear_event_callback(&self) {
        self.event_callback.borrow_mut().take();
    }

    /// Cooperatively stop background event forwarding, pump loops, and reconnect timers so
    /// callers (`worker.ts`) can drain in-flight promises safely before calling `.free()`.
    pub fn shutdown(&self) {
        self.pump.shutdown();
        self.event_callback.borrow_mut().take();
    }

    /// Register an account in the runtime backed by per-account `yakyu-core:<jid>` IndexedDB
    /// (when `use_indexeddb` is `true` on `wasm32`) or an ephemeral in-memory store.
    ///
    /// Probes legacy `fluux-e2ee-*` / `fluux-e2ee:v2:*` IndexedDB key slots read-only and
    /// returns JSON `{ accountJid, storage, hasLegacyKeySlot }`.
    pub async fn add_account(
        &self,
        config_json: String,
        use_indexeddb: bool,
    ) -> Result<JsValue, JsValue> {
        let response = self
            .add_account_inner(&config_json, use_indexeddb)
            .await
            .map_err(|e| to_js_error(&e.code, e.message))?;
        let json = serde_json::to_string(&response)
            .map_err(|e| to_js_error("internal_error", format!("serialize addAccount: {e}")))?;
        Ok(JsValue::from_str(&json))
    }

    /// Connect a registered account over RFC 7395 XMPP WebSocket (`wss://`) and start its
    /// isolated cooperative background pump loop forwarding all incoming events to `set_event_callback`.
    pub async fn connect_account(&self, account_jid: String) -> Result<JsValue, JsValue> {
        let payload = self
            .connect_account_inner(&account_jid)
            .await
            .map_err(|e| to_js_error(&e.code, e.message))?;
        let json = serde_json::to_string(&payload).map_err(|e| {
            to_js_error("internal_error", format!("serialize connectAccount: {e}"))
        })?;
        Ok(JsValue::from_str(&json))
    }

    /// Parse a JSON-encoded `CoreCommand`, execute it on the target account's isolated session,
    /// and return the JSON-serialized result payload (or reject with JSON `{ code, message }`).
    pub async fn dispatch(&self, command_json: String) -> Result<JsValue, JsValue> {
        let value = self
            .dispatch_inner(&command_json)
            .await
            .map_err(|e| to_js_error(&e.code, e.message))?;
        let json = serde_json::to_string(&value)
            .map_err(|e| to_js_error("internal_error", format!("serialize dispatch result: {e}")))?;
        Ok(JsValue::from_str(&json))
    }

    /// Return a JSON-serialized `UiSnapshot` for all accounts (or a single `account_jid`)
    /// to hydrate the Web/PWA UI in one round-trip.
    pub async fn snapshot(&self, account_jid: Option<String>) -> Result<JsValue, JsValue> {
        let snap = self
            .snapshot_inner(account_jid.as_deref())
            .await
            .map_err(|e| to_js_error(&e.code, e.message))?;
        let json = serde_json::to_string(&snap)
            .map_err(|e| to_js_error("internal_error", format!("serialize snapshot: {e}")))?;
        Ok(JsValue::from_str(&json))
    }

    /// Read-only helper reading a raw `Uint8Array` slot from a legacy IndexedDB database
    /// (e.g. `fluux-e2ee-*` / `fluux-e2ee:v2:*`) without creating or modifying that database.
    /// Returns `Uint8Array` when present, or `null` when absent.
    pub async fn read_legacy_key_slot(
        &self,
        db_name: String,
        store_name: String,
        key: String,
    ) -> Result<JsValue, JsValue> {
        #[cfg(target_arch = "wasm32")]
        {
            let slot = IndexedDbAccountStore::read_legacy_db_slot(&db_name, &store_name, &key)
                .await
                .map_err(|e| to_js_error("store_error", e.to_string()))?;
            match slot {
                Some(bytes) => Ok(js_sys::Uint8Array::from(bytes.as_slice()).into()),
                None => Ok(JsValue::NULL),
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (db_name, store_name, key);
            Err(to_js_error(
                "unsupported_target",
                "IndexedDB legacy key slots are only available on wasm32 targets",
            ))
        }
    }

    /// Return JSON `{ version, capabilities }` describing this WASM bridge build.
    pub fn version() -> String {
        let info = VersionInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities: WASM_CAPABILITIES.iter().map(|&cap| cap.to_owned()).collect(),
        };
        serde_json::to_string(&info).unwrap_or_else(|_| {
            format!(
                r#"{{"version":"{}","capabilities":[]}}"#,
                env!("CARGO_PKG_VERSION")
            )
        })
    }
}

/// Return the canonical bare account JID targeted by a command (excluding lifecycle
/// teardown/creation commands), used to check whether `inbound_frame_count` actually
/// advanced during dispatch before resetting keepalive activity.
fn command_account_jid(cmd: &CoreCommand) -> Option<String> {
    match cmd {
        CoreCommand::AddAccount { .. }
        | CoreCommand::RemoveAccount { .. }
        | CoreCommand::Connect { .. }
        | CoreCommand::Disconnect { .. }
        | CoreCommand::GetSnapshot { .. }
        | CoreCommand::ListAccounts => None,
        _ => yakyu_core::runtime::command_account_jid(cmd).map(|jid| canonical_bare_jid(&jid)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn inbound_frame_count_distinguishes_outbound_only_from_server_roundtrip() {
        // Disconnect/RemoveAccount/AddAccount never return a target for activity tracking.
        assert_eq!(
            command_account_jid(&CoreCommand::Disconnect {
                account_jid: "alice@example.com".into(),
                invalidate_fast_token: false,
            }),
            None
        );
        assert_eq!(
            command_account_jid(&CoreCommand::FetchMam {
                account_jid: "Alice@Example.com/web".into(),
                archive_jid: None,
                with: None,
                start: None,
                end: None,
                before: None,
                after: None,
                max: Some(10),
            })
            .as_deref(),
            Some("alice@example.com")
        );

        // Verify on a live MockXmppServer session that:
        // 1. Fire-and-forget outbound commands (`SendChatState`) do NOT increment `inbound_frame_count`.
        // 2. Server-roundtrip IQ commands (`SendRawIq`) DO increment `inbound_frame_count`.
        let core = YakyuCoreWasm::new();
        let store = std::sync::Arc::new(yakyu_store::InMemoryAccountStore::new(
            "alice@example.com",
        ));
        let cfg = yakyu_core::AccountConfig::new("alice@example.com", Some("pw".into()));
        let (transport, mut server) = yakyu_xmpp::MockXmppServer::pair();

        let client_connect = async {
            let mut session = AccountSession::new(cfg, store, core.event_bus.clone());
            session.initialize().await.unwrap();
            session
                .connect_with_transport(Box::new(transport))
                .await
                .unwrap();
            core.insert_slot("alice@example.com".into(), session);
        };
        let server_connect = async {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    yakyu_xmpp::ScramMechanism::ScramSha256,
                    "alice@example.com/web",
                    "sm-rx-1",
                )
                .await
                .unwrap();
        };
        futures::join!(client_connect, server_connect);

        let rx0 = {
            let slot = core.require_slot("alice@example.com").unwrap();
            let guard = slot.session.lock().await;
            guard.as_ref().unwrap().inbound_frame_count()
        };
        assert!(rx0 > 0, "handshake must have observed inbound frames");

        // 1. Fire-and-forget outbound command (`SendChatState`) -> NO inbound frame!
        let chat_state_json = serde_json::to_string(&CoreCommand::SendChatState {
            account_jid: "alice@example.com".into(),
            to: "bob@example.com".into(),
            state: yakyu_xmpp::stanza::message::ChatState::Composing,
            is_groupchat: false,
        })
        .unwrap();
        core.dispatch_inner(&chat_state_json).await.unwrap();
        let _out_stanza = server.expect_client_element().await.unwrap();
        let rx1 = {
            let slot = core.require_slot("alice@example.com").unwrap();
            let guard = slot.session.lock().await;
            guard.as_ref().unwrap().inbound_frame_count()
        };
        assert_eq!(
            rx1, rx0,
            "fire-and-forget outbound command must NOT advance inbound_frame_count"
        );

        // 2. Server-roundtrip IQ command (`SendRawIq`) -> server replies, advancing `inbound_frame_count`!
        let ping_json = serde_json::to_string(&CoreCommand::SendRawIq {
            account_jid: "alice@example.com".into(),
            iq_xml: "<iq type='get' to='example.com' id='rx-ping-1'><ping xmlns='urn:xmpp:ping'/></iq>".into(),
        })
        .unwrap();
        let client_iq = async {
            core.dispatch_inner(&ping_json).await.unwrap();
        };
        let server_iq = async {
            let iq = server.expect_client_element().await.unwrap();
            let id = iq.attr("id").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{id}' from='example.com'/>"
                ))
                .unwrap();
        };
        futures::join!(client_iq, server_iq);

        let rx2 = {
            let slot = core.require_slot("alice@example.com").unwrap();
            let guard = slot.session.lock().await;
            guard.as_ref().unwrap().inbound_frame_count()
        };
        assert!(
            rx2 > rx1,
            "server-roundtrip IQ response MUST advance inbound_frame_count ({rx2} > {rx1})"
        );
    }

    #[test]
    fn version_reports_expected_capabilities_without_export() {
        let raw = YakyuCoreWasm::version();
        let info: VersionInfo = serde_json::from_str(&raw).unwrap();
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            info.capabilities,
            vec![
                "openpgp-pqc",
                "xep-0373",
                "xep-0374",
                "xep-0454",
                "rfc-7395-ws",
                "indexeddb",
            ]
        );
        assert!(
            !info.capabilities.iter().any(|c| c.contains("export")),
            "plaintext history export must never be advertised in WASM"
        );
    }

    #[test]
    fn add_account_dispatch_and_snapshot_roundtrip_on_native() {
        block_on(async {
            let core = YakyuCoreWasm::new();
            let cfg = serde_json::json!({
                "jid": "Alice@Example.com/web",
                "wsUrl": "wss://example.com/xmpp-websocket"
            })
            .to_string();

            let added = core.add_account_inner(&cfg, true).await.unwrap();
            assert_eq!(added.account_jid, "alice@example.com");
            assert_eq!(added.storage, "memory");
            assert!(!added.has_legacy_key_slot);

            // Generate a v6 PQC key via JSON CoreCommand dispatch (no network required with publish=false).
            let gen_cmd = serde_json::json!({
                "type": "generateOrUpgradeKey",
                "account_jid": "alice@example.com",
                "profile": "v6-pqc",
                "publish": false
            })
            .to_string();
            let gen_out = core.dispatch_inner(&gen_cmd).await.unwrap();
            assert_eq!(gen_out["isPostQuantum"], true);
            assert_eq!(gen_out["version"], 6);

            let snap = core.snapshot_inner(Some("alice@example.com")).await.unwrap();
            assert_eq!(snap.accounts.len(), 1);
            assert_eq!(snap.accounts[0].account_jid, "alice@example.com");
            assert!(snap.accounts[0].openpgp.has_key);

            // Unknown or CLI-only history export commands must be rejected with invalid_argument.
            let bad_cmd = serde_json::json!({
                "type": "exportHistory",
                "account_jid": "alice@example.com"
            })
            .to_string();
            let err = core
                .dispatch_inner(&bad_cmd)
                .await
                .expect_err("CLI-only export command must not exist in CoreCommand");
            assert_eq!(err.code, "invalid_argument");
        });
    }

    #[test]
    fn verify_exclusive_tsk_uid_validates_v6_pqc_key_owner() {
        let pqc = yakyu_openpgp::generate_key(
            "xmpp:a_b@example.com",
            yakyu_openpgp::KeyProfile::V6Pqc,
        )
        .unwrap();
        assert!(verify_exclusive_tsk_uid(
            pqc.secret_armored.as_str(),
            "A_B@Example.com/web"
        ));
        assert!(!verify_exclusive_tsk_uid(
            pqc.secret_armored.as_str(),
            "a+b@example.com"
        ));
        assert!(!verify_exclusive_tsk_uid(pqc.secret_armored.as_str(), ""));
    }

    #[test]
    fn stale_removed_or_replaced_wasm_slot_cannot_resurrect_or_overwrite_fast_handles() {
        block_on(async {
            let core = YakyuCoreWasm::new();
            let jid = "alice@example.com";
            let cfg = serde_json::json!({
                "jid": jid,
                "wsUrl": "wss://example.com/xmpp-websocket"
            })
            .to_string();

            core.add_account_inner(&cfg, false).await.unwrap();
            let old_slot = core.require_slot(jid).unwrap();
            assert!(core.fast_handles.borrow().contains_key(jid));

            let stale_store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new(jid));
            let stale_session = AccountSession::new(
                AccountConfig::new(jid, None),
                stale_store,
                core.event_bus.clone(),
            );

            // 1. RemoveAccount must evict `fast_handles`, and `old_slot` must not resurrect it.
            let remove_cmd = serde_json::json!({
                "type": "removeAccount",
                "account_jid": jid,
                "purge_data": false,
                "preserve_openpgp_keys": true,
                "invalidate_fast_token": false
            })
            .to_string();
            core.dispatch_inner(&remove_cmd).await.unwrap();
            assert!(core.get_slot(jid).is_none());
            assert!(!core.fast_handles.borrow().contains_key(jid));

            core.refresh_fast_handles_from_session(&old_slot, &stale_session);
            assert!(
                !core.fast_handles.borrow().contains_key(jid),
                "removed WasmAccountSlot must never resurrect fast_handles"
            );

            // 2. Re-add account, mutate its OpenPGP status, and verify `old_slot` cannot overwrite it.
            core.add_account_inner(&cfg, false).await.unwrap();
            let new_slot = core.require_slot(jid).unwrap();
            assert!(!Rc::ptr_eq(&old_slot, &new_slot));

            let gen_cmd = serde_json::json!({
                "type": "generateOrUpgradeKey",
                "account_jid": jid,
                "profile": "v4-cv25519",
                "publish": false
            })
            .to_string();
            core.dispatch_inner(&gen_cmd).await.unwrap();
            assert!(core.openpgp_status_for(jid).unwrap().has_key);

            core.refresh_fast_handles_from_session(&old_slot, &stale_session);
            assert!(
                core.openpgp_status_for(jid).unwrap().has_key,
                "stale WasmAccountSlot must never overwrite replacement slot's fast_handles"
            );
        });
    }
}

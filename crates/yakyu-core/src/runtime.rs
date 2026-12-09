// @scope.file yakyu_core.runtime
// @hash sha256:75482b46cb8a33b9
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_core.error sha256:528cb4d47c1937b6
// @ref default yakyu_core.protocol sha256:fcdc7bdf236d3652
// @ref default yakyu_core.e2ee sha256:a343f7e139cf8a69
// @ref default yakyu_core.session sha256:62869c18fe881afc
// @ref default yakyu_store.memory sha256:ee722ceb4c5ac4d3
// @ref default yakyu_xmpp.transport sha256:ed0b9148ec504d36
// @ref default yakyu_openpgp.storage sha256:4418d79895443dee
// @ref default yakyu_store.sqlite sha256:3c30c1c38a51f2a8
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.transport_native sha256:c35e3a5a3705dd91
// @ref default yakyu_xmpp.transport_wasm sha256:2650f577bf1926c6
// @ref default yakyu_core.lib sha256:f80f6e279b8d5cf6
// @ref default yakyu_store.indexeddb sha256:bf8e003ccdb6ce5a
// Multi-account coordinator managing isolated `AccountSession` instances behind one unified `CoreCommand` dispatcher, `EventBus`, and `UiSnapshot` aggregator across Native and WebAssembly targets.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value};

use yakyu_store::{AccountStore, InMemoryAccountStore};
use yakyu_xmpp::client::XmppEvent;
use yakyu_xmpp::transport::XmppTransport;

#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use yakyu_openpgp::{KeyStorage, KeyVaultBackend};
#[cfg(not(target_arch = "wasm32"))]
use yakyu_store::{sanitize_jid_filename, SqliteAccountStore};
#[cfg(not(target_arch = "wasm32"))]
use yakyu_xmpp::stanza::jid_domain;
#[cfg(not(target_arch = "wasm32"))]
use yakyu_xmpp::transport_native::{NativeTcpTransport, NativeTransportConfig};

#[cfg(target_arch = "wasm32")]
use yakyu_store::IndexedDbAccountStore;
#[cfg(target_arch = "wasm32")]
use yakyu_xmpp::transport_wasm::WasmWebSocketTransport;

#[cfg(not(target_arch = "wasm32"))]
use crate::e2ee::OpenPgpProvider;
use crate::error::{CoreError, CoreResult};
#[cfg(not(target_arch = "wasm32"))]
use crate::protocol::AccountTransportMode;
use crate::protocol::{AccountConfig, CoreCommand, CoreEvent, UiSnapshot};
use crate::session::{AccountSession, EventBus, EventSubscription};
use crate::{canonical_bare_jid, now_ms};

/// Multi-account XMPP + post-quantum OpenPGP client runtime shared across CLI/TUI, Tauri, and WASM.
#[derive(Default)]
pub struct YakyuRuntime {
    accounts: HashMap<String, AccountSession>,
    events: EventBus,
    #[cfg(not(target_arch = "wasm32"))]
    default_data_dir: Option<PathBuf>,
}

impl YakyuRuntime {
    /// Create an empty multi-account runtime.
    pub fn new() -> Self {
        Self {
            accounts: HashMap::new(),
            events: EventBus::new(),
            #[cfg(not(target_arch = "wasm32"))]
            default_data_dir: None,
        }
    }

    /// Record the default native data directory so `RemoveAccount { purge_data: true }` can
    /// also clean up orphaned `<data_dir>/accounts/<jid>.db` files for previously logged-out accounts.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_default_data_dir(&mut self, dir: impl AsRef<Path>) {
        self.default_data_dir = Some(dir.as_ref().to_path_buf());
    }

    /// Subscribe to the unified multi-account [`CoreEvent`] stream.
    pub fn subscribe(&self) -> EventSubscription {
        self.events.subscribe()
    }

    /// Access the shared [`EventBus`].
    pub fn event_bus(&self) -> &EventBus {
        &self.events
    }

    /// Register a disconnected account backed by a caller-provided [`AccountStore`] (WASM IndexedDB, SQLite, or InMemory).
    pub async fn add_account_with_store(
        &mut self,
        config: AccountConfig,
        store: Arc<dyn AccountStore>,
    ) -> CoreResult<String> {
        let bare = canonical_bare_jid(&config.jid);
        if bare.is_empty() || !bare.contains('@') {
            return Err(CoreError::InvalidArgument(format!(
                "invalid account JID '{}'",
                config.jid
            )));
        }
        let mut session = AccountSession::new(config, store, self.events.clone());
        session.initialize().await?;
        self.accounts.insert(bare.clone(), session);
        Ok(bare)
    }

    /// Register an account with explicit store and transport (ideal for offline tests and custom transports)
    /// and immediately connect (optionally running XEP bootstrap).
    pub async fn add_account_with_transport_and_store(
        &mut self,
        config: AccountConfig,
        store: Arc<dyn AccountStore>,
        transport: Box<dyn XmppTransport>,
        auto_bootstrap: bool,
    ) -> CoreResult<String> {
        let bare = self.add_account_with_store(config, store).await?;
        let session = self.account_mut(&bare)?;
        if auto_bootstrap {
            session.connect_and_bootstrap(transport).await?;
        } else {
            session.connect_with_transport(transport).await?;
        }
        Ok(bare)
    }

    /// Native convenience constructor: opens per-account SQLite WAL+FTS5 DB under `data_dir`
    /// and attaches byte-compatible on-disk OpenPGP [`KeyStorage`] (`<data_dir>/keys/<jid>.key`).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn add_native_account(
        &mut self,
        config: AccountConfig,
        data_dir: impl AsRef<Path>,
    ) -> CoreResult<String> {
        let dir = data_dir.as_ref();
        let vault: Arc<dyn KeyVaultBackend> =
            Arc::new(KeyStorage::with_file_fallback(dir.join("keys")));
        self.add_native_account_with_vault(config, dir, vault).await
    }

    /// Open SQLite + initialize OpenPGP keys for a native account WITHOUT holding a lock on
    /// `YakyuRuntime`, so callers (like Tauri `core_host.rs`) can perform disk I/O and Argon2id
    /// unlock off the runtime mutex and then attach the session via [`Self::insert_prepared_session`].
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn prepare_native_session_with_vault(
        config: AccountConfig,
        data_dir: PathBuf,
        vault: Arc<dyn KeyVaultBackend>,
        events: EventBus,
    ) -> CoreResult<(String, AccountSession)> {
        let bare = canonical_bare_jid(&config.jid);
        if bare.is_empty() || !bare.contains('@') {
            return Err(CoreError::InvalidArgument(format!(
                "invalid account JID '{}'",
                config.jid
            )));
        }
        let dir_clone = data_dir.clone();
        let bare_clone = bare.clone();
        let sqlite = tokio::task::spawn_blocking(move || {
            SqliteAccountStore::open_in_dir(&dir_clone, &bare_clone)
        })
        .await
        .map_err(|e| CoreError::Internal(format!("sqlite open task failed: {e}")))??;
        let store: Arc<dyn AccountStore> = Arc::new(sqlite);
        let openpgp = OpenPgpProvider::new(&bare).with_key_vault(vault);
        let mut session = AccountSession::new(config, store, events).with_openpgp(openpgp);
        session.initialize().await?;
        Ok((bare, session))
    }

    /// Insert a session prepared via [`Self::prepare_native_session_with_vault`] into the runtime.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn insert_prepared_session(
        &mut self,
        bare: String,
        data_dir: PathBuf,
        session: AccountSession,
    ) -> String {
        self.default_data_dir = Some(data_dir);
        self.accounts.insert(bare.clone(), session);
        bare
    }

    /// Native constructor allowing callers (such as Tauri `core_host.rs`) to plug in a custom
    /// [`KeyVaultBackend`] (e.g. existing `<app_data>/openpgp/<jid>.tsk.asc` + OS Keychain)
    /// for zero-migration continuity alongside per-account SQLite persistence under `data_dir`.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn add_native_account_with_vault(
        &mut self,
        config: AccountConfig,
        data_dir: impl AsRef<Path>,
        vault: Arc<dyn KeyVaultBackend>,
    ) -> CoreResult<String> {
        let auto_connect = config.auto_connect;
        let dir_buf = data_dir.as_ref().to_path_buf();
        let (bare, session) = Self::prepare_native_session_with_vault(
            config,
            dir_buf.clone(),
            vault,
            self.events.clone(),
        )
        .await?;
        self.insert_prepared_session(bare.clone(), dir_buf, session);

        if auto_connect {
            self.connect_native_account(&bare).await?;
        }
        Ok(bare)
    }

    /// Extract the [`NativeTransportConfig`] for `account_jid` without holding a mutable lock
    /// or dialing the network (allows hosts to dial TCP/TLS outside the global runtime mutex).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn prepare_native_transport_config(
        &self,
        account_jid: &str,
    ) -> CoreResult<NativeTransportConfig> {
        let bare = canonical_bare_jid(account_jid);
        let cfg = self.account(&bare)?.config().clone();
        let domain = jid_domain(&bare).to_owned();
        let mut net_cfg = NativeTransportConfig::for_domain(domain);
        net_cfg.host_override = cfg.host_override;
        net_cfg.port_override = cfg.port_override;
        net_cfg.tls_insecure = cfg.tls_insecure;
        net_cfg.min_security_level = cfg.min_security_level.unwrap_or(0);
        net_cfg.direct_tls = match cfg.transport_mode {
            AccountTransportMode::Auto => None,
            AccountTransportMode::DirectTls => Some(true),
            AccountTransportMode::StartTls => Some(false),
            AccountTransportMode::WebSocket => {
                return Err(CoreError::InvalidArgument(
                    "WebSocket transport mode is not supported by NativeTcpTransport".into(),
                ));
            }
        };
        Ok(net_cfg)
    }

    /// Drop any dead client on `account_jid` preserving XEP-0198 SM state, attach a pre-dialed
    /// [`NativeTcpTransport`], and run the XMPP handshake + session bootstrap.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn attach_and_bootstrap_native_account(
        &mut self,
        account_jid: &str,
        transport: NativeTcpTransport,
    ) -> CoreResult<()> {
        let bare = canonical_bare_jid(account_jid);
        let session = self.account_mut(&bare)?;
        if session.has_client()
            || session.is_connected()
            || matches!(
                session.status(),
                crate::protocol::ConnectionStatus::Reconnecting
                    | crate::protocol::ConnectionStatus::Error(_)
            )
        {
            session.drop_dead_connection_preserving_sm().await;
        }
        session.connect_and_bootstrap(Box::new(transport)).await
    }

    /// Connect a registered native account via [`NativeTcpTransport`] (DNS SRV / Direct TLS / STARTTLS).
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn connect_native_account(&mut self, account_jid: &str) -> CoreResult<()> {
        let bare = canonical_bare_jid(account_jid);
        let net_cfg = self.prepare_native_transport_config(&bare)?;
        let transport = NativeTcpTransport::connect(&net_cfg).await?;
        self.attach_and_bootstrap_native_account(&bare, transport)
            .await
    }

    /// Reconnect a native account after an unexpected disconnect, preserving XEP-0198 SM resume state.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn reconnect_native_account(&mut self, account_jid: &str) -> CoreResult<()> {
        let bare = canonical_bare_jid(account_jid);
        self.drop_dead_connection(&bare).await?;
        self.connect_native_account(&bare).await
    }

    /// Connect a registered WASM account via [`WasmWebSocketTransport`] (RFC 7395).
    #[cfg(target_arch = "wasm32")]
    pub async fn connect_wasm_account(&mut self, account_jid: &str) -> CoreResult<()> {
        let bare = canonical_bare_jid(account_jid);
        let ws_url = self
            .account(&bare)?
            .config()
            .ws_url
            .clone()
            .ok_or_else(|| {
                CoreError::InvalidArgument(format!(
                    "account '{bare}' requires wsUrl for WebSocket connection on WASM"
                ))
            })?;
        let transport = WasmWebSocketTransport::connect(&ws_url).await?;
        self.account_mut(&bare)?
            .connect_and_bootstrap(Box::new(transport))
            .await
    }

    /// Reconnect a WASM account after an unexpected WebSocket drop, preserving XEP-0198 SM resume state.
    #[cfg(target_arch = "wasm32")]
    pub async fn reconnect_wasm_account(&mut self, account_jid: &str) -> CoreResult<()> {
        let bare = canonical_bare_jid(account_jid);
        self.account_mut(&bare)?
            .drop_dead_connection_preserving_sm()
            .await;
        self.connect_wasm_account(&bare).await
    }

    /// Borrow a registered account session by bare JID.
    pub fn account(&self, account_jid: &str) -> CoreResult<&AccountSession> {
        let bare = canonical_bare_jid(account_jid);
        self.accounts
            .get(&bare)
            .ok_or(CoreError::AccountNotFound(bare))
    }

    /// Mutably borrow a registered account session by bare JID.
    pub fn account_mut(&mut self, account_jid: &str) -> CoreResult<&mut AccountSession> {
        let bare = canonical_bare_jid(account_jid);
        self.accounts
            .get_mut(&bare)
            .ok_or(CoreError::AccountNotFound(bare))
    }

    /// List all registered bare account JIDs in sorted order.
    pub fn list_accounts(&self) -> Vec<String> {
        let mut jids: Vec<String> = self.accounts.keys().cloned().collect();
        jids.sort();
        jids
    }

    /// Poll a single incoming XMPP event on `account_jid` (cancel-safe read + uncancellable process).
    pub async fn pump_account(&mut self, account_jid: &str) -> CoreResult<Option<XmppEvent>> {
        Box::pin(self.account_mut(account_jid)?.pump_once()).await
    }

    /// Cancel-safe poll of the next raw [`XmppEvent`] on `account_jid` without processing it yet.
    /// Safe to place inside `tokio::select!` / `futures::select!`.
    pub async fn poll_account_event(
        &mut self,
        account_jid: &str,
    ) -> CoreResult<Option<XmppEvent>> {
        self.account_mut(account_jid)?.poll_next_xmpp_event().await
    }

    /// Uncancellable processing of an already-dequeued [`XmppEvent`] on `account_jid`.
    pub async fn process_account_event(
        &mut self,
        account_jid: &str,
        event: XmppEvent,
    ) -> CoreResult<()> {
        Box::pin(self.account_mut(account_jid)?.process_xmpp_event(event)).await
    }

    /// Fire-and-forget keepalive probe (SM `<r/>` + XEP-0199 `<ping/>`) returning immediately
    /// after writing so the cancel-safe poll loop observes the pong/SM-ack without blocking.
    pub async fn send_keepalive_ping(&mut self, account_jid: &str) -> CoreResult<()> {
        self.account_mut(account_jid)?.send_keepalive_ping().await
    }

    /// Tear down a dead connection on `account_jid` while preserving XEP-0198 SM resume state
    /// and emitting `ConnectionStatus::Disconnected`.
    pub async fn drop_dead_connection(&mut self, account_jid: &str) -> CoreResult<()> {
        self.account_mut(account_jid)?
            .drop_dead_connection_preserving_sm()
            .await;
        Ok(())
    }

    /// Send a bounded XEP-0199 ping keepalive on `account_jid`, disconnecting the dead socket on failure.
    pub async fn ping_account(&mut self, account_jid: &str) -> CoreResult<()> {
        self.account_mut(account_jid)?.ping_keepalive().await
    }

    /// Build a complete multi-account (or single-account) [`UiSnapshot`] for instant hydration.
    pub async fn snapshot(
        &self,
        account_jid: Option<&str>,
        recent_messages_limit: usize,
    ) -> CoreResult<UiSnapshot> {
        let mut snapshots = Vec::new();
        let mut unread_total: u32 = 0;

        if let Some(target) = account_jid {
            let sess = self.account(target)?;
            let snap = sess.build_snapshot(recent_messages_limit).await?;
            unread_total = unread_total.saturating_add(snap.unread_total);
            snapshots.push(snap);
        } else {
            let jids = self.list_accounts();
            for jid in jids {
                if let Some(sess) = self.accounts.get(&jid) {
                    let snap = sess.build_snapshot(recent_messages_limit).await?;
                    unread_total = unread_total.saturating_add(snap.unread_total);
                    snapshots.push(snap);
                }
            }
        }

        Ok(UiSnapshot {
            generated_at_ms: now_ms(),
            accounts: snapshots,
            unread_total,
        })
    }

    /// Unified RPC dispatcher for every [`CoreCommand`] variant.
    pub async fn dispatch(&mut self, cmd: CoreCommand) -> CoreResult<Value> {
        match cmd {
            CoreCommand::AddAccount { config } => {
                #[cfg(not(target_arch = "wasm32"))]
                if let Some(ref dir) = config.data_dir {
                    let jid = self.add_native_account(config.clone(), dir).await?;
                    return Ok(json!({ "accountJid": jid }));
                }
                let bare = canonical_bare_jid(&config.jid);
                let store: Arc<dyn AccountStore> = Arc::new(InMemoryAccountStore::new(&bare));
                let jid = self.add_account_with_store(config, store).await?;
                Ok(json!({ "accountJid": jid }))
            }
            CoreCommand::RemoveAccount {
                account_jid,
                purge_data,
                preserve_openpgp_keys,
                invalidate_fast_token,
            } => {
                let bare = canonical_bare_jid(&account_jid);
                if let Some(mut sess) = self.accounts.remove(&bare) {
                    #[cfg(not(target_arch = "wasm32"))]
                    let data_dir_opt = sess
                        .config()
                        .data_dir
                        .as_deref()
                        .map(PathBuf::from)
                        .or_else(|| self.default_data_dir.clone());
                    let fast_pair = if invalidate_fast_token {
                        sess.take_and_clear_fast_token().await.ok().flatten()
                    } else {
                        None
                    };
                    let _ = sess.disconnect().await;
                    let mut invalidated_on_server = false;
                    if let Some((tok, ua_id)) = fast_pair {
                        invalidated_on_server =
                            sess.invalidate_fast_token_best_effort(tok, ua_id).await;
                    }
                    let _ = sess.clear_auth_tokens().await;
                    if purge_data {
                        sess.store()
                            .purge_account_data(preserve_openpgp_keys)
                            .await?;
                    }
                    // Drop the session (and its SQLite connection handle) BEFORE deleting
                    // on-disk `.db`/`.db-wal`/`.db-shm` files during full account purge.
                    drop(sess);
                    #[cfg(not(target_arch = "wasm32"))]
                    if purge_data && !preserve_openpgp_keys {
                        if let Some(dir) = data_dir_opt {
                            if let Ok(stem) = sanitize_jid_filename(&bare) {
                                let accounts_dir = dir.join("accounts");
                                for suffix in [".db", ".db-wal", ".db-shm"] {
                                    let path = accounts_dir.join(format!("{stem}{suffix}"));
                                    if path.exists() {
                                        let _ = std::fs::remove_file(&path);
                                    }
                                }
                            }
                        }
                    }
                    return Ok(json!({
                        "removed": true,
                        "purged": purge_data,
                        "accountJid": bare,
                        "fastTokenInvalidated": invalidated_on_server,
                    }));
                }
                if purge_data {
                    #[cfg(not(target_arch = "wasm32"))]
                    if let Some(ref dir) = self.default_data_dir {
                        if let Ok(stem) = sanitize_jid_filename(&bare) {
                            let db_path = dir.join("accounts").join(format!("{stem}.db"));
                            if db_path.exists() {
                                if preserve_openpgp_keys {
                                    if let Ok(store) = SqliteAccountStore::open_path(&db_path, &bare) {
                                        let _ = store.purge_account_data(true).await;
                                    }
                                } else {
                                    let _ = std::fs::remove_file(&db_path);
                                    let _ = std::fs::remove_file(
                                        dir.join("accounts").join(format!("{stem}.db-wal")),
                                    );
                                    let _ = std::fs::remove_file(
                                        dir.join("accounts").join(format!("{stem}.db-shm")),
                                    );
                                }
                            }
                        }
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        let _ = IndexedDbAccountStore::purge_existing(&bare, preserve_openpgp_keys)
                            .await?;
                    }
                    return Ok(json!({ "removed": false, "purged": true, "accountJid": bare }));
                }
                Err(CoreError::AccountNotFound(bare))
            }
            CoreCommand::Connect { account_jid } => {
                #[cfg(not(target_arch = "wasm32"))]
                {
                    Box::pin(self.connect_native_account(&account_jid)).await?;
                }
                #[cfg(target_arch = "wasm32")]
                {
                    Box::pin(self.connect_wasm_account(&account_jid)).await?;
                }
                let sess = self.account(&account_jid)?;
                Ok(json!({
                    "accountJid": sess.account_jid(),
                    "boundJid": sess.bound_jid(),
                    "status": sess.status(),
                }))
            }
            CoreCommand::ListAccounts => {
                let mut items = Vec::new();
                for jid in self.list_accounts() {
                    if let Some(sess) = self.accounts.get(&jid) {
                        items.push(json!({
                            "accountJid": sess.account_jid(),
                            "boundJid": sess.bound_jid(),
                            "status": sess.status(),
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
                    .snapshot(account_jid.as_deref(), recent_messages_limit.unwrap_or(50))
                    .await?;
                self.events.emit(CoreEvent::SnapshotReady {
                    snapshot: snap.clone(),
                });
                Ok(serde_json::to_value(snap)?)
            }
            other => {
                let account_jid = command_account_jid(&other).ok_or_else(|| {
                    CoreError::InvalidArgument("command missing accountJid".into())
                })?;
                let result =
                    Box::pin(self.account_mut(&account_jid)?.execute_command(other)).await;
                if let Err(ref err) = result {
                    self.events.emit(CoreEvent::Error {
                        account_jid: Some(canonical_bare_jid(&account_jid)),
                        code: err.code().to_string(),
                        message: err.to_string(),
                    });
                }
                result
            }
        }
    }
}

pub fn command_account_jid(cmd: &CoreCommand) -> Option<String> {
    match cmd {
        CoreCommand::AddAccount { config } => Some(config.jid.clone()),
        CoreCommand::RemoveAccount { account_jid, .. }
        | CoreCommand::Connect { account_jid }
        | CoreCommand::Disconnect { account_jid, .. }
        | CoreCommand::SetPresence { account_jid, .. }
        | CoreCommand::SetCsi { account_jid, .. }
        | CoreCommand::VerifyConnection { account_jid, .. }
        | CoreCommand::SetRawStanzaCapture { account_jid, .. }
        | CoreCommand::SendMessage { account_jid, .. }
        | CoreCommand::EditMessage { account_jid, .. }
        | CoreCommand::RetractMessage { account_jid, .. }
        | CoreCommand::SendReaction { account_jid, .. }
        | CoreCommand::SendChatState { account_jid, .. }
        | CoreCommand::MarkDisplayed { account_jid, .. }
        | CoreCommand::LoadMessages { account_jid, .. }
        | CoreCommand::SearchMessages { account_jid, .. }
        | CoreCommand::FetchMam { account_jid, .. }
        | CoreCommand::DeleteConversation { account_jid, .. }
        | CoreCommand::RefreshRoster { account_jid }
        | CoreCommand::AddContact { account_jid, .. }
        | CoreCommand::RemoveContact { account_jid, .. }
        | CoreCommand::RespondSubscription { account_jid, .. }
        | CoreCommand::BlockJid { account_jid, .. }
        | CoreCommand::UnblockJid { account_jid, .. }
        | CoreCommand::FetchAvatar { account_jid, .. }
        | CoreCommand::GetCachedAvatars { account_jid, .. }
        | CoreCommand::FetchAvatarsBatch { account_jid, .. }
        | CoreCommand::FetchVcard { account_jid, .. }
        | CoreCommand::JoinMuc { account_jid, .. }
        | CoreCommand::LeaveMuc { account_jid, .. }
        | CoreCommand::SendMucWhisper { account_jid, .. }
        | CoreCommand::SendWhisperChatState { account_jid, .. }
        | CoreCommand::DeclineMucInvitation { account_jid, .. }
        | CoreCommand::SetMucSubject { account_jid, .. }
        | CoreCommand::ModerateMessage { account_jid, .. }
        | CoreCommand::ListBookmarks { account_jid, .. }
        | CoreCommand::SaveBookmark { account_jid, .. }
        | CoreCommand::RemoveBookmark { account_jid, .. }
        | CoreCommand::GetOpenPgpStatus { account_jid }
        | CoreCommand::GenerateOrUpgradeKey { account_jid, .. }
        | CoreCommand::RotateEncryptionSubkey { account_jid, .. }
        | CoreCommand::PublishPublicKey { account_jid }
        | CoreCommand::DiscoverPeerKeys { account_jid, .. }
        | CoreCommand::ExportPublicKey { account_jid }
        | CoreCommand::ImportSecretKey { account_jid, .. }
        | CoreCommand::CreateBackup { account_jid, .. }
        | CoreCommand::RestoreBackup { account_jid, .. }
        | CoreCommand::SetKeyTrust { account_jid, .. }
        | CoreCommand::GetTrustState { account_jid, .. }
        | CoreCommand::SyncVerifications { account_jid, .. }
        | CoreCommand::ListSecondaryKeys { account_jid }
        | CoreCommand::UploadFile { account_jid, .. }
        | CoreCommand::SaveMessage { account_jid, .. }
        | CoreCommand::RemoveSavedMessage { account_jid, .. }
        | CoreCommand::ListSavedMessages { account_jid }
        | CoreCommand::UpdateConversationPrefs { account_jid, .. }
        | CoreCommand::SetDraft { account_jid, .. }
        | CoreCommand::SetForcedPlaintext { account_jid, .. }
        | CoreCommand::MarkConversationRead { account_jid, .. }
        | CoreCommand::MarkAllRead { account_jid }
        | CoreCommand::SetOwnNickname { account_jid, .. }
        | CoreCommand::SetOwnAvatar { account_jid, .. }
        | CoreCommand::ClearOwnAvatar { account_jid }
        | CoreCommand::SetOwnVcard { account_jid, .. }
        | CoreCommand::ChangePassword { account_jid, .. }
        | CoreCommand::GetArchivingPreferences { account_jid }
        | CoreCommand::SetArchivingPreferences { account_jid, .. }
        | CoreCommand::QueryLastActivity { account_jid, .. }
        | CoreCommand::QueryEntityTime { account_jid, .. }
        | CoreCommand::QueryDiscoInfo { account_jid, .. }
        | CoreCommand::RenameContact { account_jid, .. }
        | CoreCommand::RequestUploadSlot { account_jid, .. }
        | CoreCommand::SendLinkPreview { account_jid, .. }
        | CoreCommand::SendPoll { account_jid, .. }
        | CoreCommand::VotePoll { account_jid, .. }
        | CoreCommand::ClosePoll { account_jid, .. }
        | CoreCommand::SendRawXml { account_jid, .. }
        | CoreCommand::SendRawIq { account_jid, .. }
        | CoreCommand::SendRawIqs { account_jid, .. }
        | CoreCommand::UnlockOpenPgp { account_jid, .. }
        | CoreCommand::LockOpenPgp { account_jid }
        | CoreCommand::DeleteOpenPgpIdentity { account_jid }
        | CoreCommand::VerifyBackupCode { account_jid, .. }
        | CoreCommand::ResealTrustState { account_jid }
        | CoreCommand::RotatePrimaryKey { account_jid, .. }
        | CoreCommand::RemoveSecondaryKey { account_jid, .. }
        | CoreCommand::PromoteSecondaryKey { account_jid, .. }
        | CoreCommand::ExportSecretKey { account_jid, .. }
        | CoreCommand::ListServerPublishedKeys { account_jid }
        | CoreCommand::RetractServerPublishedKey { account_jid, .. }
        | CoreCommand::ProbeRemoteIdentity { account_jid }
        | CoreCommand::ResolveOwnKeyConflict { account_jid, .. }
        | CoreCommand::ImportLegacyTrustState { account_jid, .. }
        | CoreCommand::CreateRoom { account_jid, .. }
        | CoreCommand::DestroyRoom { account_jid, .. }
        | CoreCommand::GetRoomInfo { account_jid, .. }
        | CoreCommand::BrowsePublicRooms { account_jid, .. }
        | CoreCommand::InviteToRoom { account_jid, .. }
        | CoreCommand::ChangeMucNick { account_jid, .. }
        | CoreCommand::SetMucAffiliation { account_jid, .. }
        | CoreCommand::SetMucRole { account_jid, .. }
        | CoreCommand::QueryMucAffiliations { account_jid, .. }
        | CoreCommand::GetIgnoredUsers { account_jid }
        | CoreCommand::SetIgnoredUsers { account_jid, .. } => Some(account_jid.clone()),
        CoreCommand::GetSnapshot { account_jid, .. } => account_jid.clone(),
        CoreCommand::ListAccounts => None,
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use yakyu_store::{DeliveryState, MessageRecord};

    #[tokio::test]
    async fn remove_account_purge_without_preserving_keys_deletes_sqlite_db_wal_and_shm() {
        let dir = std::env::temp_dir().join(format!(
            "yakyu-runtime-purge-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let jid = "purge-me@example.com";
        let mut rt = YakyuRuntime::new();
        let mut cfg = AccountConfig::new(jid, None);
        cfg.data_dir = Some(dir.to_string_lossy().into_owned());
        rt.add_native_account(cfg, &dir).await.unwrap();

        // Persist a message so SQLite creates the `.db` (and WAL sidecar files).
        rt.account(jid)
            .unwrap()
            .store()
            .upsert_message(&MessageRecord {
                id: "m-purge-1".into(),
                stanza_id: None,
                origin_id: None,
                conversation_jid: "peer@example.com".into(),
                account_jid: jid.into(),
                outgoing: false,
                sender_jid: "peer@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                body: "forensic-delete-me".into(),
                timestamp_ms: 1_700_000_000_000,
                edited_at_ms: None,
                retracted: false,
                delivery_state: DeliveryState::Delivered,
                reply_to_id: None,
                reply_to_sender: None,
                security: None,
                attachments: Vec::new(),
                reactions: Vec::new(),
                extras: None,
                raw_xml: None,
            })
            .await
            .unwrap();

        let stem = sanitize_jid_filename(jid).unwrap();
        let accounts_dir = dir.join("accounts");
        let db_path = accounts_dir.join(format!("{stem}.db"));
        let wal_path = accounts_dir.join(format!("{stem}.db-wal"));
        let shm_path = accounts_dir.join(format!("{stem}.db-shm"));
        assert!(db_path.exists(), "SQLite DB must exist before purge");

        rt.dispatch(CoreCommand::RemoveAccount {
            account_jid: jid.into(),
            purge_data: true,
            preserve_openpgp_keys: false,
            invalidate_fast_token: false,
        })
        .await
        .unwrap();

        assert!(!db_path.exists(), ".db must be deleted on full account purge");
        assert!(!wal_path.exists(), ".db-wal must be deleted on full account purge");
        assert!(!shm_path.exists(), ".db-shm must be deleted on full account purge");

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// @scope.file yakyu_cli.tui_actor
// @hash sha256:8533dbd2a9298d7a
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_cli.config sha256:afb86021d15dd616
// @ref default yakyu_cli.media sha256:94b1fec2e15e3eb9
// @ref default yakyu_core.runtime sha256:3bc9d7a087455320
// @ref default yakyu_core.error sha256:9e4fb8da1c8a73d8
// @ref default yakyu_core.session sha256:1373f37626796b03
// @ref default yakyu_core.protocol sha256:d6e143b43f1a13a6
// @ref default yakyu_core.export sha256:9c9643b8acbe27c0
// @ref default yakyu_core.lib sha256:e8dcb231749dfbdb
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.stanza.iq sha256:b501f0e2eb86c04d
// @ref default yakyu_xmpp.transport_native sha256:d36576d6a41edeee
// Dedicated background Tokio actor owning `YakyuRuntime` for the ratatui TUI. Keeps the main UI loop 100% non-blocking, runs cancel-safe multi-account XMPP pumping (`poll_account_event` -> uncancellable `process_account_event`), manages XEP-0199 keepalive pings and exponential-backoff auto-reconnect, enforces restore-first PEP identity probing during login, and offloads media/clipboard/export I/O to independent worker tasks.

use std::collections::{BTreeMap, HashMap};
use std::io::Read as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures::{FutureExt, StreamExt};
use ratatui::text::Line;
use tokio::sync::mpsc;
use yakyu_core::session::complete_native_upload_put_with_options;
use yakyu_core::{
    export_messages_to_file, prepare_upload_payload, AccountConfig, AccountSnapshot,
    BackupDestination, BackupSource, ConnectionStatus, CoreCommand, CoreEvent, ExportFilter,
    ExportFormat, NativeTcpTransport, PreparedUploadPayload, TrustAction, UploadFileResult,
    YakyuRuntime,
};
use yakyu_openpgp::{KeyProfile, ZeroizingString};
use yakyu_store::{AttachmentRecord, MessageRecord, MucBookmarkRecord};
use yakyu_xmpp::client::XmppEvent;
use yakyu_xmpp::stanza::iq::PresenceShow;
use yakyu_xmpp::stanza::message::ReplyTo;

use crate::config::{
    build_account_config, canonical_bare_jid, resolve_password, save_account_password,
    AccountRegistry, ConnectionOverrides, SavedAccount,
};
use crate::media::{
    copy_text_to_os_clipboard, decode_and_render_preview_for_protocol,
    download_and_decrypt_attachment, format_osc52_sequence, media_cache_dir, open_in_system_viewer,
    sanitize_terminal_text, save_attachment_to_downloads, TerminalImageProtocol,
    DEFAULT_MEDIA_MAX_BYTES,
};

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(45);
/// Strictly greater than `YakyuRuntime::ping_account`'s internal 15s timeout so the runtime
/// always gets a chance to cleanly tear down its stream; if this safety timeout still trips,
/// we explicitly call `drop_dead_connection` (preserving the XEP-0198 SM resume token) before
/// scheduling reconnect.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(25);
const MULTI_ACCOUNT_POLL_SLICE: Duration = Duration::from_millis(40);
const MAX_BURST_EVENTS_PER_SLICE: usize = 16;
const MAX_BACKOFF_SECS: u64 = 60;
const DIAL_TIMEOUT: Duration = Duration::from_secs(12);
const ATTACH_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(25);

/// Dial a native TCP/TLS XMPP transport bounded by [`DIAL_TIMEOUT`] so a blackholed
/// socket can never stall a background dial task indefinitely.
async fn connect_native_with_timeout(
    net_cfg: &yakyu_core::NativeTransportConfig,
) -> Result<Box<NativeTcpTransport>, String> {
    match tokio::time::timeout(DIAL_TIMEOUT, NativeTcpTransport::connect(net_cfg)).await {
        Ok(Ok(transport)) => Ok(Box::new(transport)),
        Ok(Err(err)) => Err(err.to_string()),
        Err(_elapsed) => Err(format!(
            "TCP/TLS dial timed out after {}s",
            DIAL_TIMEOUT.as_secs()
        )),
    }
}

/// Whether `err` is a permanent auth or security-policy refusal that must disable
/// automatic reconnection instead of retrying in a loop.
fn should_disable_reconnect_on_error(err: &yakyu_core::CoreError) -> bool {
    err.auth_refused_reason().is_some() || err.is_fatal_security_error()
}

/// Whether a background bootstrap error indicates a broken or timed-out transport that
/// requires dropping the dead connection and scheduling reconnect instead of spinning.
fn is_transport_or_timeout_bootstrap_error(err: &yakyu_core::CoreError) -> bool {
    matches!(
        err,
        yakyu_core::CoreError::NotConnected(_)
            | yakyu_core::CoreError::Xmpp(
                yakyu_xmpp::XmppError::Transport(_)
                    | yakyu_xmpp::XmppError::Disconnected(_)
                    | yakyu_xmpp::XmppError::Timeout(_)
            )
    )
}

/// Key & trust actions dispatched from the TUI `Ctrl+K` modal.
#[derive(Debug, Clone)]
pub enum TuiKeyAction {
    Verify {
        peer_jid: String,
        fingerprint: String,
    },
    Distrust {
        peer_jid: String,
        fingerprint: String,
    },
    ResetTofu {
        peer_jid: String,
        fingerprint: String,
    },
    GeneratePqc,
    PublishPublicKey,
    DiscoverPeer {
        peer_jid: String,
    },
    SyncVerifications,
}

/// Discovered XEP-0050 / XEP-0133 server administration command.
#[derive(Debug, Clone)]
pub struct TuiAdminCommand {
    pub node: String,
    pub name: String,
    pub category: String,
}

/// One field inside an XEP-0050 Data Form (`jabber:x:data`).
/// Redacts `text-private` values in `Debug` output and zeroizes `value` on drop.
#[derive(Clone)]
pub struct TuiAdminFormField {
    pub var: String,
    pub label: String,
    pub field_type: String,
    pub value: String,
    pub required: bool,
    pub options: Vec<(String, String)>,
}

impl std::fmt::Debug for TuiAdminFormField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let displayed_value: &dyn std::fmt::Debug = if self.field_type == "text-private" {
            &"<redacted>"
        } else {
            &self.value
        };
        f.debug_struct("TuiAdminFormField")
            .field("var", &self.var)
            .field("label", &self.label)
            .field("field_type", &self.field_type)
            .field("value", displayed_value)
            .field("required", &self.required)
            .field("options", &self.options)
            .finish()
    }
}

impl Drop for TuiAdminFormField {
    fn drop(&mut self) {
        // Transfer ownership into `ZeroizingString` so its `Drop` securely wipes the heap buffer.
        let _ = ZeroizingString::from(std::mem::take(&mut self.value));
    }
}

/// Active XEP-0050 Ad-Hoc Command execution session in the TUI Server Admin modal.
#[derive(Debug, Clone)]
pub struct TuiAdminSession {
    pub domain: String,
    pub node: String,
    pub session_id: String,
    pub status: String,
    pub note: Option<(String, String)>,
    pub form_title: Option<String>,
    pub form_instructions: Option<String>,
    pub fields: Vec<TuiAdminFormField>,
    pub actions: Vec<String>,
}

/// Affiliated MUC room member entry fetched via XEP-0045 `muc#admin` affiliation lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomMemberRecord {
    pub jid: String,
    pub nick: Option<String>,
    pub affiliation: String,
}

/// Decoded image preview payload sent from background worker to TUI.
#[derive(Debug, Clone)]
pub struct ImagePreviewPayload {
    pub attachment: AttachmentRecord,
    pub filename: String,
    pub local_path: PathBuf,
    pub orig_width: u32,
    pub orig_height: u32,
    pub bytes: usize,
    pub decrypted_aesgcm: bool,
    pub from_cache: bool,
    pub lines: Vec<Line<'static>>,
    pub png_bytes: Option<Vec<u8>>,
}

/// Requests sent from the TUI main loop to the background runtime actor.
#[derive(Debug)]
pub enum ActorRequest {
    InitializeAndConnect {
        accounts: Vec<SavedAccount>,
        overrides: ConnectionOverrides,
        data_dir: PathBuf,
    },
    ConnectAccount {
        account_jid: String,
    },
    ReconnectAccount {
        account_jid: String,
    },
    LoginAndConnect {
        saved: SavedAccount,
        overrides: ConnectionOverrides,
        password: ZeroizingString,
        generate_pqc: bool,
        data_dir: PathBuf,
    },
    SendMessage {
        account_jid: String,
        to: String,
        body: String,
        is_groupchat: bool,
        encrypt: bool,
        reply_to: Option<ReplyTo>,
        allow_pqc_downgrade: bool,
    },
    EditMessage {
        account_jid: String,
        to: String,
        target_id: String,
        new_body: String,
        is_groupchat: bool,
        encrypt: bool,
    },
    RetractMessage {
        account_jid: String,
        to: String,
        target_id: String,
        is_groupchat: bool,
        encrypt: bool,
    },
    SendReaction {
        account_jid: String,
        to: String,
        target_id: String,
        emojis: Vec<String>,
        is_groupchat: bool,
        encrypt: bool,
    },
    LoadOlderMessages {
        account_jid: String,
        conversation_jid: String,
        is_groupchat: bool,
        oldest_ts: Option<i64>,
        oldest_stanza_id: Option<String>,
        mam_cursor: Option<String>,
    },
    SyncAccountMam {
        account_jid: String,
    },
    SyncConversationMam {
        account_jid: String,
        conversation_jid: String,
        is_groupchat: bool,
    },
    DiscoverPeerKeys {
        account_jid: String,
        peer_jid: String,
        silent: bool,
    },
    MarkRead {
        account_jid: String,
        conversation_jid: String,
        latest_stanza_id: Option<String>,
        is_groupchat: bool,
    },
    JoinRoom {
        account_jid: String,
        room_jid: String,
        nick: Option<String>,
        password: Option<ZeroizingString>,
        save_bookmark: bool,
    },
    LeaveRoom {
        account_jid: String,
        room_jid: String,
        status: Option<String>,
    },
    ChangeMucNick {
        account_jid: String,
        room_jid: String,
        new_nick: String,
    },
    InviteToRoom {
        account_jid: String,
        room_jid: String,
        invitee_jid: String,
    },
    QueryRoomAffiliations {
        account_jid: String,
        room_jid: String,
    },
    RespondMucInvitation {
        account_jid: String,
        room_jid: String,
        nick: Option<String>,
        password: Option<ZeroizingString>,
        accept: bool,
    },
    AddContact {
        account_jid: String,
        jid: String,
        name: Option<String>,
    },
    RemoveContact {
        account_jid: String,
        jid: String,
    },
    RespondSubscription {
        account_jid: String,
        jid: String,
        approve: bool,
    },
    SetPresence {
        account_jid: String,
        show: Option<PresenceShow>,
        status: Option<String>,
    },
    SetForcedPlaintext {
        account_jid: String,
        conversation_jid: String,
        forced: bool,
    },
    BackupCreate {
        account_jid: String,
        passphrase: ZeroizingString,
    },
    BackupRestore {
        account_jid: String,
        passphrase: ZeroizingString,
    },
    KeyAction {
        account_jid: String,
        action: TuiKeyAction,
    },
    SearchMessages {
        account_jid: String,
        query: String,
    },
    JumpToDate {
        account_jid: String,
        conversation_jid: String,
        is_groupchat: bool,
        day_start_ms: i64,
        day_end_ms: i64,
        date_label: String,
    },
    DiscoverAdminCommands {
        account_jid: String,
        request_gen: u64,
    },
    ExecuteAdminCommand {
        account_jid: String,
        domain: String,
        node: String,
        action: String,
        session_id: Option<String>,
        form_values: Vec<(String, ZeroizingString)>,
        request_gen: u64,
    },
    UploadAndSendFile {
        account_jid: String,
        to: String,
        file_path: PathBuf,
        is_groupchat: bool,
        encrypt: bool,
    },
    Export {
        account_jid: String,
        filter: ExportFilter,
        format: ExportFormat,
        output_path: PathBuf,
    },
    PreviewImage {
        attachment: AttachmentRecord,
        data_dir: PathBuf,
        max_w: u16,
        max_h: u16,
        protocol: TerminalImageProtocol,
    },
    OpenAttachment {
        attachment: AttachmentRecord,
        data_dir: PathBuf,
    },
    SaveAttachment {
        attachment: AttachmentRecord,
        data_dir: PathBuf,
    },
    CopyText {
        text: String,
        label: String,
    },
    Shutdown,
}

/// Messages pushed from the background actor (and its workers) to the TUI render loop.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum UiMessage {
    CoreEvent(CoreEvent),
    SnapshotReplaced {
        accounts: Vec<AccountSnapshot>,
        select_account_jid: Option<String>,
    },
    AccountSnapshotUpdated(AccountSnapshot),
    OlderMessagesPrepended {
        account_jid: String,
        conversation_jid: String,
        messages: Vec<MessageRecord>,
        mam_first_cursor: Option<String>,
        complete: bool,
        notice: Option<String>,
    },
    SearchResults {
        query: String,
        results: Vec<MessageRecord>,
    },
    DateJumpLoaded {
        account_jid: String,
        conversation_jid: String,
        messages: Vec<MessageRecord>,
        target_msg_id: Option<String>,
        date_label: String,
    },
    AdminCommandsLoaded {
        account_jid: String,
        domain: String,
        is_admin: bool,
        commands: Vec<TuiAdminCommand>,
        server_version: Option<String>,
        uptime_secs: Option<u64>,
        error: Option<String>,
        request_gen: u64,
    },
    AdminSessionUpdated {
        session: Option<TuiAdminSession>,
        error: Option<String>,
        request_gen: u64,
    },
    LoginProgress {
        status: String,
        is_error: bool,
    },
    LoginSucceeded {
        account_jid: String,
        notice: String,
    },
    LoginProbeNeedsRestore {
        account_jid: String,
        has_backup: bool,
        key_count: usize,
    },
    BackupResult {
        ok: bool,
        message: String,
    },
    RoomAffiliationsLoaded {
        account_jid: String,
        room_jid: String,
        members: Vec<RoomMemberRecord>,
    },
    ImagePreviewReady(ImagePreviewPayload),
    EmitOsc52(String),
    MucJoinFailed {
        account_jid: String,
        room_jid: String,
    },
    Flash {
        message: String,
        is_error: bool,
    },
    Activity {
        busy_count: usize,
        label: Option<String>,
    },
    ShutdownAck,
}

#[derive(Debug, Clone)]
struct ReconnectState {
    enabled: bool,
    backoff_secs: u64,
    next_attempt: Option<Instant>,
}

impl Default for ReconnectState {
    fn default() -> Self {
        Self {
            enabled: false,
            backoff_secs: 1,
            next_attempt: None,
        }
    }
}

struct ActivityGuard {
    counter: Arc<AtomicUsize>,
    ui_tx: mpsc::UnboundedSender<UiMessage>,
}

impl ActivityGuard {
    fn start(
        counter: &Arc<AtomicUsize>,
        ui_tx: &mpsc::UnboundedSender<UiMessage>,
        label: impl Into<String>,
    ) -> Self {
        let count = counter.fetch_add(1, Ordering::SeqCst) + 1;
        let _ = ui_tx.send(UiMessage::Activity {
            busy_count: count,
            label: Some(label.into()),
        });
        Self {
            counter: counter.clone(),
            ui_tx: ui_tx.clone(),
        }
    }
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::SeqCst);
        let next = prev.saturating_sub(1);
        let _ = self.ui_tx.send(UiMessage::Activity {
            busy_count: next,
            label: None,
        });
    }
}

/// Strip noisy documentation URLs (e.g. `https://docs.rs/rustls/...`) and multiline dumps from
/// transport/TLS error messages so TUI status lines stay clean and readable.
pub fn sanitize_error_for_ui(raw: &str) -> String {
    let safe_raw = sanitize_terminal_text(raw, false);
    let mut cleaned = String::with_capacity(safe_raw.len());
    for word in safe_raw.split_whitespace() {
        let trimmed = word.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | '.' | ';' | '<' | '>'));
        if trimmed.starts_with("https://docs.rs/")
            || trimmed.starts_with("http://docs.rs/")
            || trimmed.starts_with("https://github.com/rustls/")
        {
            continue;
        }
        if !cleaned.is_empty() {
            cleaned.push(' ');
        }
        cleaned.push_str(word);
    }
    let cleaned = cleaned
        .replace("; see for more information", "")
        .replace("for more information see", "")
        .trim()
        .to_owned();
    if cleaned.chars().count() > 140 {
        let prefix: String = cleaned.chars().take(137).collect();
        format!("{prefix}...")
    } else if cleaned.is_empty() {
        "connection error".to_string()
    } else {
        cleaned
    }
}

/// Spawn the background Tokio actor owning `YakyuRuntime` and return `(actor_tx, ui_rx)`.
pub fn spawn_tui_actor() -> (
    mpsc::UnboundedSender<ActorRequest>,
    mpsc::UnboundedReceiver<UiMessage>,
) {
    let (req_tx, req_rx) = mpsc::unbounded_channel();
    let (ui_tx, ui_rx) = mpsc::unbounded_channel();
    tokio::spawn(run_actor_loop(req_rx, ui_tx));
    (req_tx, ui_rx)
}

async fn run_actor_loop(
    mut req_rx: mpsc::UnboundedReceiver<ActorRequest>,
    ui_tx: mpsc::UnboundedSender<UiMessage>,
) {
    let mut runtime = YakyuRuntime::new();
    let mut core_events = runtime.subscribe();
    let mut reconnect_states: HashMap<String, ReconnectState> = HashMap::new();
    let busy_counter = Arc::new(AtomicUsize::new(0));
    let mut pump_rr_idx: usize = 0;
    let mut bootstrap_rr_idx: usize = 0;

    let mut reconnect_tick = tokio::time::interval(Duration::from_secs(1));
    reconnect_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut bootstrap_tick = tokio::time::interval(Duration::from_millis(40));
    bootstrap_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut keepalive_tick = tokio::time::interval(KEEPALIVE_INTERVAL);
    keepalive_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip immediate first tick at t=0.
    keepalive_tick.tick().await;
    let mut pending_keepalive_deadlines: HashMap<String, Instant> = HashMap::new();

    let (internal_tx, mut internal_rx) = mpsc::unbounded_channel::<InternalActorEvent>();
    let mut dial_generations: HashMap<String, u64> = HashMap::new();
    let mut in_flight_dials: HashMap<String, u64> = HashMap::new();

    enum InternalActorEvent {
        TransportDialed {
            jid: String,
            generation: u64,
            is_reconnect: bool,
            result: Result<Box<NativeTcpTransport>, String>,
        },
        LoginTransportDialed {
            bare: String,
            generation: u64,
            saved: SavedAccount,
            password: ZeroizingString,
            generate_pqc: bool,
            data_dir: PathBuf,
            already_existed: bool,
            result: Result<Box<NativeTcpTransport>, String>,
        },
        UploadPrepared {
            account_jid: String,
            to: String,
            is_groupchat: bool,
            encrypt: bool,
            prepared: Result<PreparedUploadPayload, String>,
        },
        UploadPutCompleted {
            account_jid: String,
            to: String,
            is_groupchat: bool,
            encrypt: bool,
            result: Result<UploadFileResult, String>,
        },
    }

    enum ActorTick {
        Request(Option<Box<ActorRequest>>),
        Internal(Box<InternalActorEvent>),
        Core(Option<Box<CoreEvent>>),
        Polled {
            jid: String,
            result: Box<yakyu_core::CoreResult<Option<XmppEvent>>>,
        },
        PollSliceTimeout,
        BackgroundBootstrapStep(String),
        ReconnectCheck,
        Keepalive,
    }

    loop {
        drain_core_events(&mut core_events, &ui_tx);

        let connected_jids: Vec<String> = runtime
            .list_accounts()
            .into_iter()
            .filter(|jid| {
                runtime
                    .account(jid)
                    .map(|s| s.is_connected())
                    .unwrap_or(false)
            })
            .collect();

        let any_fresh_joining = connected_jids
            .iter()
            .any(|jid| runtime.account(jid).is_ok_and(|s| s.has_fresh_joining_mucs()));
        let bootstrap_jid: Option<String> = if connected_jids.is_empty() || any_fresh_joining {
            None
        } else {
            let n = connected_jids.len();
            let mut found = None;
            for offset in 0..n {
                let idx = (bootstrap_rr_idx + offset) % n;
                let cand = &connected_jids[idx];
                if runtime
                    .account(cand)
                    .is_ok_and(|s| s.has_pending_background_bootstrap() && !s.has_fresh_joining_mucs())
                {
                    bootstrap_rr_idx = (idx + 1) % n;
                    found = Some(cand.clone());
                    break;
                }
            }
            found
        };

        let next_action = if connected_jids.is_empty() {
            tokio::select! {
                req = req_rx.recv() => ActorTick::Request(req.map(Box::new)),
                Some(int_ev) = internal_rx.recv() => ActorTick::Internal(Box::new(int_ev)),
                ev = core_events.next() => ActorTick::Core(ev.map(Box::new)),
                _ = reconnect_tick.tick() => ActorTick::ReconnectCheck,
                _ = keepalive_tick.tick() => ActorTick::Keepalive,
            }
        } else if connected_jids.len() == 1 {
            let jid = connected_jids[0].clone();
            tokio::select! {
                req = req_rx.recv() => ActorTick::Request(req.map(Box::new)),
                Some(int_ev) = internal_rx.recv() => ActorTick::Internal(Box::new(int_ev)),
                ev = core_events.next() => ActorTick::Core(ev.map(Box::new)),
                res = runtime.poll_account_event(&jid) => ActorTick::Polled { jid, result: Box::new(res) },
                _ = bootstrap_tick.tick(), if bootstrap_jid.is_some() => {
                    ActorTick::BackgroundBootstrapStep(bootstrap_jid.clone().unwrap())
                }
                _ = reconnect_tick.tick() => ActorTick::ReconnectCheck,
                _ = keepalive_tick.tick() => ActorTick::Keepalive,
            }
        } else {
            let idx = pump_rr_idx % connected_jids.len();
            pump_rr_idx = pump_rr_idx.wrapping_add(1);
            let jid = connected_jids[idx].clone();
            tokio::select! {
                req = req_rx.recv() => ActorTick::Request(req.map(Box::new)),
                Some(int_ev) = internal_rx.recv() => ActorTick::Internal(Box::new(int_ev)),
                ev = core_events.next() => ActorTick::Core(ev.map(Box::new)),
                sliced = tokio::time::timeout(
                    MULTI_ACCOUNT_POLL_SLICE,
                    runtime.poll_account_event(&jid),
                ) => match sliced {
                    Ok(res) => ActorTick::Polled { jid, result: Box::new(res) },
                    Err(_) => ActorTick::PollSliceTimeout,
                },
                _ = bootstrap_tick.tick(), if bootstrap_jid.is_some() => {
                    ActorTick::BackgroundBootstrapStep(bootstrap_jid.clone().unwrap())
                }
                _ = reconnect_tick.tick() => ActorTick::ReconnectCheck,
                _ = keepalive_tick.tick() => ActorTick::Keepalive,
            }
        };

        match next_action {
            ActorTick::Request(None) => break,
            ActorTick::Request(Some(req)) if matches!(*req, ActorRequest::Shutdown) => {
                for jid in runtime.list_accounts() {
                    if runtime
                        .account(&jid)
                        .map(|s| s.is_connected())
                        .unwrap_or(false)
                    {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(120),
                            runtime.dispatch(CoreCommand::Disconnect {
                                account_jid: jid,
                                invalidate_fast_token: false,
                            }),
                        )
                        .await;
                    }
                }
                let _ = ui_tx.send(UiMessage::ShutdownAck);
                break;
            }
            ActorTick::Request(Some(req)) => {
                // Snapshot inbound frame counts for any account with a pending keepalive ping:
                // if an IQ command consumes frames internally (`await_iq_response`), that proves
                // the stream is alive and clears the pending keepalive deadline!
                let rx_before: Vec<(String, u64)> = pending_keepalive_deadlines
                    .keys()
                    .filter_map(|jid| {
                        runtime
                            .account(jid)
                            .ok()
                            .map(|acc| (jid.clone(), acc.inbound_frame_count()))
                    })
                    .collect();

                // Intercept non-blocking dial & 3-phase upload requests so DNS/TCP/TLS dial
                // and HTTP PUT transfers NEVER freeze the actor loop across accounts.
                match *req {
                    ActorRequest::ConnectAccount { account_jid } => {
                        pending_keepalive_deadlines.remove(&account_jid);
                        let gen_next = dial_generations
                            .entry(account_jid.clone())
                            .and_modify(|g| *g = g.wrapping_add(1))
                            .or_insert(1);
                        let generation = *gen_next;
                        let _ = ui_tx.send(UiMessage::CoreEvent(CoreEvent::ConnectionChanged {
                            account_jid: account_jid.clone(),
                            status: ConnectionStatus::Connecting,
                            bound_jid: None,
                            fast_token: None,
                            connection_security: None,
                        }));
                        match runtime.prepare_native_transport_config(&account_jid) {
                            Ok(net_cfg) => {
                                in_flight_dials.insert(account_jid.clone(), generation);
                                let tx = internal_tx.clone();
                                let busy = Arc::clone(&busy_counter);
                                let ui = ui_tx.clone();
                                let jid_c = account_jid.clone();
                                tokio::spawn(async move {
                                    let _guard = ActivityGuard::start(
                                        &busy,
                                        &ui,
                                        format!("Connecting {jid_c}..."),
                                    );
                                    let res = connect_native_with_timeout(&net_cfg).await;
                                    let _ = tx.send(InternalActorEvent::TransportDialed {
                                        jid: jid_c,
                                        generation,
                                        is_reconnect: false,
                                        result: res,
                                    });
                                });
                            }
                            Err(err) => {
                                let clean = sanitize_error_for_ui(&err.to_string());
                                schedule_reconnect(&account_jid, &mut reconnect_states, &ui_tx, &clean);
                            }
                        }
                    }
                    ActorRequest::ReconnectAccount { account_jid } => {
                        pending_keepalive_deadlines.remove(&account_jid);
                        let st = reconnect_states.entry(account_jid.clone()).or_default();
                        st.enabled = true;
                        st.backoff_secs = 1;
                        st.next_attempt = None;
                        let gen_next = dial_generations
                            .entry(account_jid.clone())
                            .and_modify(|g| *g = g.wrapping_add(1))
                            .or_insert(1);
                        let generation = *gen_next;
                        let _ = runtime.drop_dead_connection(&account_jid).await;
                        let _ = ui_tx.send(UiMessage::CoreEvent(CoreEvent::ConnectionChanged {
                            account_jid: account_jid.clone(),
                            status: ConnectionStatus::Reconnecting,
                            bound_jid: None,
                            fast_token: None,
                            connection_security: None,
                        }));
                        match runtime.prepare_native_transport_config(&account_jid) {
                            Ok(net_cfg) => {
                                in_flight_dials.insert(account_jid.clone(), generation);
                                let tx = internal_tx.clone();
                                let busy = Arc::clone(&busy_counter);
                                let ui = ui_tx.clone();
                                let jid_c = account_jid.clone();
                                tokio::spawn(async move {
                                    let _guard = ActivityGuard::start(
                                        &busy,
                                        &ui,
                                        format!("Reconnecting {jid_c}..."),
                                    );
                                    let res = connect_native_with_timeout(&net_cfg).await;
                                    let _ = tx.send(InternalActorEvent::TransportDialed {
                                        jid: jid_c,
                                        generation,
                                        is_reconnect: true,
                                        result: res,
                                    });
                                });
                            }
                            Err(err) => {
                                let clean = sanitize_error_for_ui(&err.to_string());
                                schedule_reconnect(&account_jid, &mut reconnect_states, &ui_tx, &clean);
                            }
                        }
                    }
                    ActorRequest::UploadAndSendFile {
                        account_jid,
                        to,
                        file_path,
                        is_groupchat,
                        encrypt,
                    } => {
                        let tx = internal_tx.clone();
                        let busy = Arc::clone(&busy_counter);
                        let ui = ui_tx.clone();
                        tokio::spawn(async move {
                            let _guard = ActivityGuard::start(&busy, &ui, "Preparing attachment...");
                            let expanded = expand_tilde(&file_path);
                            let filename = expanded
                                .file_name()
                                .and_then(|s| s.to_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("upload.bin")
                                .to_owned();
                            let content_type = guess_mime(&filename).to_owned();
                            let read_path = expanded.clone();
                            let fname_c = filename.clone();
                            let ct_c = content_type.clone();
                            let prepared = tokio::task::spawn_blocking(move || -> Result<PreparedUploadPayload, String> {
                                // Check metadata BEFORE `File::open` so FIFOs/pipes cannot block open(),
                                // then re-check the opened FD and read with `.take(MAX + 1)` to eliminate TOCTOU.
                                let pre_meta = std::fs::metadata(&read_path)
                                    .map_err(|e| format!("Read file failed ({}): {e}", read_path.display()))?;
                                if !pre_meta.is_file() {
                                    return Err("path is not a regular file".into());
                                }
                                let file = std::fs::File::open(&read_path)
                                    .map_err(|e| format!("Read file failed ({}): {e}", read_path.display()))?;
                                let meta = file
                                    .metadata()
                                    .map_err(|e| format!("Read file failed ({}): {e}", read_path.display()))?;
                                if !meta.is_file() {
                                    return Err("path is not a regular file".into());
                                }
                                if meta.len() > DEFAULT_MEDIA_MAX_BYTES as u64 {
                                    return Err(format!(
                                        "file size ({} bytes) exceeds {} byte limit",
                                        meta.len(),
                                        DEFAULT_MEDIA_MAX_BYTES
                                    ));
                                }
                                let mut bytes = Vec::with_capacity(
                                    (meta.len() as usize).min(DEFAULT_MEDIA_MAX_BYTES),
                                );
                                file.take(DEFAULT_MEDIA_MAX_BYTES as u64 + 1)
                                    .read_to_end(&mut bytes)
                                    .map_err(|e| format!("Read file failed ({}): {e}", read_path.display()))?;
                                if bytes.len() > DEFAULT_MEDIA_MAX_BYTES {
                                    return Err(format!(
                                        "file size exceeds {} byte limit",
                                        DEFAULT_MEDIA_MAX_BYTES
                                    ));
                                }
                                let b64 = B64.encode(&bytes);
                                prepare_upload_payload(&fname_c, &ct_c, &b64, encrypt)
                                    .map_err(|e| e.to_string())
                            })
                            .await
                            .unwrap_or_else(|e| Err(format!("Upload prepare worker failed: {e}")));
                            let _ = tx.send(InternalActorEvent::UploadPrepared {
                                account_jid,
                                to,
                                is_groupchat,
                                encrypt,
                                prepared,
                            });
                        });
                    }
                    ActorRequest::LoginAndConnect {
                        saved,
                        overrides,
                        password,
                        generate_pqc,
                        data_dir,
                    } => {
                        let bare = canonical_bare_jid(&saved.jid);
                        let gen_next = dial_generations
                            .entry(bare.clone())
                            .and_modify(|g| *g = g.wrapping_add(1))
                            .or_insert(1);
                        let generation = *gen_next;
                        in_flight_dials.remove(&bare);
                        pending_keepalive_deadlines.remove(&bare);

                        let _ = ui_tx.send(UiMessage::LoginProgress {
                            status: format!("Connecting as {bare}..."),
                            is_error: false,
                        });

                        let already_existed = runtime.account(&bare).is_ok();
                        let cfg = build_account_config(
                            &saved,
                            &overrides,
                            &data_dir,
                            Some(password.clone()),
                        );
                        if let Err(err) = runtime.add_native_account(cfg, &data_dir).await {
                            let _ = ui_tx.send(UiMessage::LoginProgress {
                                status: format!(
                                    "Init failed: {}",
                                    sanitize_error_for_ui(&err.to_string())
                                ),
                                is_error: true,
                            });
                        } else {
                            match runtime.prepare_native_transport_config(&bare) {
                                Ok(net_cfg) => {
                                    in_flight_dials.insert(bare.clone(), generation);
                                    let tx = internal_tx.clone();
                                    let busy = Arc::clone(&busy_counter);
                                    let ui = ui_tx.clone();
                                    let bare_c = bare.clone();
                                    tokio::spawn(async move {
                                        let _guard = ActivityGuard::start(
                                            &busy,
                                            &ui,
                                            format!("Signing in {bare_c}..."),
                                        );
                                        let res = connect_native_with_timeout(&net_cfg).await;
                                        let _ = tx.send(InternalActorEvent::LoginTransportDialed {
                                            bare: bare_c,
                                            generation,
                                            saved,
                                            password,
                                            generate_pqc,
                                            data_dir,
                                            already_existed,
                                            result: res,
                                        });
                                    });
                                }
                                Err(err) => {
                                    if !already_existed {
                                        let _ = runtime
                                            .dispatch(CoreCommand::RemoveAccount {
                                                account_jid: bare.clone(),
                                                purge_data: false,
                                                preserve_openpgp_keys: true,
                                                invalidate_fast_token: false,
                                            })
                                            .await;
                                    }
                                    let _ = ui_tx.send(UiMessage::LoginProgress {
                                        status: format!(
                                            "Login failed: {}",
                                            sanitize_error_for_ui(&err.to_string())
                                        ),
                                        is_error: true,
                                    });
                                }
                            }
                        }
                    }
                    other => {
                        let mut to_dial_after: Vec<String> = Vec::new();
                        handle_actor_request(
                            other,
                            &mut runtime,
                            &mut core_events,
                            &mut reconnect_states,
                            &mut to_dial_after,
                            &busy_counter,
                            &ui_tx,
                        )
                        .await;
                        for jid in to_dial_after {
                            pending_keepalive_deadlines.remove(&jid);
                            let gen_next = dial_generations
                                .entry(jid.clone())
                                .and_modify(|g| *g = g.wrapping_add(1))
                                .or_insert(1);
                            let generation = *gen_next;
                            match runtime.prepare_native_transport_config(&jid) {
                                Ok(net_cfg) => {
                                    in_flight_dials.insert(jid.clone(), generation);
                                    let tx = internal_tx.clone();
                                    let busy = Arc::clone(&busy_counter);
                                    let ui = ui_tx.clone();
                                    let jid_c = jid.clone();
                                    tokio::spawn(async move {
                                        let _guard = ActivityGuard::start(
                                            &busy,
                                            &ui,
                                            format!("Connecting {jid_c}..."),
                                        );
                                        let res = connect_native_with_timeout(&net_cfg).await;
                                        let _ = tx.send(InternalActorEvent::TransportDialed {
                                            jid: jid_c,
                                            generation,
                                            is_reconnect: false,
                                            result: res,
                                        });
                                    });
                                }
                                Err(err) => {
                                    let clean = sanitize_error_for_ui(&err.to_string());
                                    schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, &clean);
                                }
                            }
                        }
                    }
                }

                for (jid, before_cnt) in rx_before {
                    let clear = match runtime.account(&jid) {
                        Ok(acc) => !acc.is_connected() || acc.inbound_frame_count() > before_cnt,
                        Err(_) => true,
                    };
                    if clear {
                        pending_keepalive_deadlines.remove(&jid);
                    }
                }
                drain_core_events(&mut core_events, &ui_tx);
                // If any command hit a fatal transport drop, ensure auto-reconnect is armed.
                let newly_dropped: Vec<String> = reconnect_states
                    .iter()
                    .filter(|(jid, st)| {
                        st.enabled
                            && st.next_attempt.is_none()
                            && !in_flight_dials.contains_key(*jid)
                            && runtime.account(jid).is_ok_and(|s| !s.is_connected())
                    })
                    .map(|(jid, _)| jid.clone())
                    .collect();
                for jid in newly_dropped {
                    pending_keepalive_deadlines.remove(&jid);
                    schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, "Connection lost");
                }
            }
            ActorTick::Internal(int_ev) => match *int_ev {
                InternalActorEvent::TransportDialed {
                    jid,
                    generation,
                    is_reconnect,
                    result,
                } => {
                    if dial_generations.get(&jid).copied().unwrap_or(0) != generation {
                        // Stale dial superseded by a newer connect/disconnect/login; do NOT
                        // clear a newer generation's `in_flight_dials` entry!
                        if in_flight_dials.get(&jid).copied() == Some(generation) {
                            in_flight_dials.remove(&jid);
                        }
                        continue;
                    }
                    if in_flight_dials.get(&jid).copied() == Some(generation) {
                        in_flight_dials.remove(&jid);
                    }
                    pending_keepalive_deadlines.remove(&jid);
                    match result {
                        Ok(transport) => {
                            let label = if is_reconnect {
                                format!("Authenticating {jid}...")
                            } else {
                                format!("Connecting {jid}...")
                            };
                            let _guard = ActivityGuard::start(&busy_counter, &ui_tx, label);
                            let attach_res = match tokio::time::timeout(
                                ATTACH_BOOTSTRAP_TIMEOUT,
                                runtime.attach_and_bootstrap_native_account(&jid, *transport),
                            )
                            .await
                            {
                                Ok(inner) => inner,
                                Err(_elapsed) => {
                                    let _ = runtime.drop_dead_connection(&jid).await;
                                    Err(yakyu_core::CoreError::Internal(format!(
                                        "attach/bootstrap timed out after {}s",
                                        ATTACH_BOOTSTRAP_TIMEOUT.as_secs()
                                    )))
                                }
                            };
                            match attach_res {
                                Ok(()) => {
                                    let st = reconnect_states.entry(jid.clone()).or_default();
                                    st.enabled = true;
                                    st.backoff_secs = 1;
                                    st.next_attempt = None;
                                    drain_core_events(&mut core_events, &ui_tx);
                                    if let Ok(snap) = runtime.snapshot(Some(&jid), 100).await {
                                        if let Some(acc) = snap.accounts.into_iter().next() {
                                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                                        }
                                    }
                                    let msg = if is_reconnect {
                                        format!("Reconnected as {jid}")
                                    } else {
                                        format!("Connected as {jid}")
                                    };
                                    let _ = ui_tx.send(UiMessage::Flash {
                                        message: msg,
                                        is_error: false,
                                    });
                                }
                                Err(err) if should_disable_reconnect_on_error(&err) => {
                                    if let Some(st) = reconnect_states.get_mut(&jid) {
                                        st.enabled = false;
                                        st.next_attempt = None;
                                    }
                                    drain_core_events(&mut core_events, &ui_tx);
                                    let message = if let Some(reason) = err.auth_refused_reason() {
                                        format!(
                                            "Authentication refused for {jid}: {}",
                                            sanitize_error_for_ui(reason)
                                        )
                                    } else {
                                        format!(
                                            "Connection security refused for {jid}: {}",
                                            sanitize_error_for_ui(&err.to_string())
                                        )
                                    };
                                    let _ = ui_tx.send(UiMessage::Flash {
                                        message,
                                        is_error: true,
                                    });
                                }
                                Err(err) => {
                                    let clean = sanitize_error_for_ui(&err.to_string());
                                    schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, &clean);
                                }
                            }
                        }
                        Err(err_str) => {
                            let clean = sanitize_error_for_ui(&err_str);
                            schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, &clean);
                        }
                    }
                }
                InternalActorEvent::LoginTransportDialed {
                    bare,
                    generation,
                    saved,
                    password,
                    generate_pqc,
                    data_dir,
                    already_existed,
                    result,
                } => {
                    if dial_generations.get(&bare).copied().unwrap_or(0) != generation {
                        if in_flight_dials.get(&bare).copied() == Some(generation) {
                            in_flight_dials.remove(&bare);
                        }
                        continue;
                    }
                    if in_flight_dials.get(&bare).copied() == Some(generation) {
                        in_flight_dials.remove(&bare);
                    }
                    pending_keepalive_deadlines.remove(&bare);
                    complete_login_after_dial(
                        bare,
                        saved,
                        password,
                        generate_pqc,
                        data_dir,
                        already_existed,
                        result,
                        &mut runtime,
                        &mut core_events,
                        &mut reconnect_states,
                        &busy_counter,
                        &ui_tx,
                    )
                    .await;
                }
                InternalActorEvent::UploadPrepared {
                    account_jid,
                    to,
                    is_groupchat,
                    encrypt,
                    prepared,
                } => {
                    let prepared = match prepared {
                        Ok(p) => p,
                        Err(err) => {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: sanitize_error_for_ui(&err),
                                is_error: true,
                            });
                            continue;
                        }
                    };
                    let size = prepared.size();
                    let upload_ct = prepared.upload_content_type.clone();
                    let fname = prepared.filename.clone();
                    let slot_val = match runtime
                        .dispatch(CoreCommand::RequestUploadSlot {
                            account_jid: account_jid.clone(),
                            filename: fname,
                            size,
                            content_type: upload_ct,
                            upload_service_jid: None,
                            suggested_retention_seconds: None,
                        })
                        .await
                    {
                        Ok(v) => v,
                        Err(err) => {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: format!(
                                    "Upload slot failed: {}",
                                    sanitize_error_for_ui(&err.to_string())
                                ),
                                is_error: true,
                            });
                            continue;
                        }
                    };
                    let put_url = match slot_val.get("putUrl").and_then(serde_json::Value::as_str) {
                        Some(u) => u.to_owned(),
                        None => {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: "Upload slot missing putUrl".into(),
                                is_error: true,
                            });
                            continue;
                        }
                    };
                    let get_url = match slot_val.get("getUrl").and_then(serde_json::Value::as_str) {
                        Some(u) => u.to_owned(),
                        None => {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: "Upload slot missing getUrl".into(),
                                is_error: true,
                            });
                            continue;
                        }
                    };
                    let put_headers: HashMap<String, String> = slot_val
                        .get("headers")
                        .and_then(serde_json::Value::as_object)
                        .map(|obj| {
                            obj.iter()
                                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                                .collect()
                        })
                        .unwrap_or_default();

                    let allow_loopback = runtime
                        .account(&account_jid)
                        .map(|sess| account_allows_loopback_upload(sess.config()))
                        .unwrap_or(false);
                    let tx = internal_tx.clone();
                    let busy = Arc::clone(&busy_counter);
                    let ui = ui_tx.clone();
                    tokio::spawn(async move {
                        let _guard = ActivityGuard::start(&busy, &ui, "Uploading attachment...");
                        let res = complete_native_upload_put_with_options(
                            prepared,
                            &put_url,
                            &get_url,
                            &put_headers,
                            allow_loopback,
                        )
                        .await
                        .map_err(|e| e.to_string());
                        let _ = tx.send(InternalActorEvent::UploadPutCompleted {
                            account_jid,
                            to,
                            is_groupchat,
                            encrypt,
                            result: res,
                        });
                    });
                }
                InternalActorEvent::UploadPutCompleted {
                    account_jid,
                    to,
                    is_groupchat,
                    encrypt,
                    result,
                } => {
                    let uploaded = match result {
                        Ok(u) => u,
                        Err(err) => {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: format!("Upload failed: {}", sanitize_error_for_ui(&err)),
                                is_error: true,
                            });
                            continue;
                        }
                    };
                    if encrypt && !is_groupchat {
                        let target_bare = canonical_bare_jid(&to);
                        let has_cached_key = runtime
                            .account(&account_jid)
                            .ok()
                            .map(|acc| acc.openpgp().has_cached_active_peer_key(&target_bare))
                            .unwrap_or(false);
                        if !has_cached_key {
                            let _ = runtime
                                .dispatch(CoreCommand::DiscoverPeerKeys {
                                    account_jid: account_jid.clone(),
                                    peer_jid: to.clone(),
                                })
                                .await;
                        }
                    }
                    let att = AttachmentRecord {
                        url: uploaded.url.clone(),
                        media_type: Some(uploaded.media_type.clone()),
                        name: Some(uploaded.filename.clone()),
                        size: Some(uploaded.size),
                        aesgcm_url: uploaded.aesgcm_url.clone(),
                        ..AttachmentRecord::default()
                    };
                    match runtime
                        .dispatch(CoreCommand::SendMessage {
                            account_jid,
                            to,
                            body: String::new(),
                            is_groupchat,
                            encrypt,
                            reply_to: None,
                            reply_fallback_author: None,
                            reply_fallback_body: None,
                            reply_from_encrypted: false,
                            attachments: vec![att],
                            forwarded: None,
                            references: Vec::new(),
                            mention_all: false,
                            thread: None,
                            allow_pqc_downgrade: false,
                            existing_id: None,
                        })
                        .await
                    {
                        Ok(_) => {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: format!(
                                    "Sent attachment '{}'{}",
                                    uploaded.filename,
                                    if uploaded.encrypted {
                                        " [AES-GCM]"
                                    } else {
                                        ""
                                    }
                                ),
                                is_error: false,
                            });
                        }
                        Err(err) => {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: format!(
                                    "Send attachment failed: {}",
                                    sanitize_error_for_ui(&err.to_string())
                                ),
                                is_error: true,
                            });
                        }
                    }
                }
            },
            ActorTick::Core(Some(ev)) => {
                let _ = ui_tx.send(UiMessage::CoreEvent(*ev));
            }
            ActorTick::Core(None) | ActorTick::PollSliceTimeout => {}
            ActorTick::BackgroundBootstrapStep(jid) => {
                let rx_before = runtime
                    .account(&jid)
                    .ok()
                    .map(|acc| acc.inbound_frame_count());
                let had_pending = runtime
                    .account(&jid)
                    .is_ok_and(|s| s.is_connected() && s.has_pending_background_bootstrap());
                if had_pending {
                    let step_res = if let Ok(sess) = runtime.account_mut(&jid) {
                        Some(sess.run_next_background_bootstrap_step().await)
                    } else {
                        None
                    };
                    if let Some(before_cnt) = rx_before {
                        if runtime
                            .account(&jid)
                            .is_ok_and(|acc| acc.inbound_frame_count() > before_cnt)
                        {
                            pending_keepalive_deadlines.remove(&jid);
                        }
                    }
                    drain_core_events(&mut core_events, &ui_tx);
                    let still_connected = runtime
                        .account(&jid)
                        .map(|s| s.is_connected())
                        .unwrap_or(false);
                    let fatal_step_err = match step_res {
                        Some(Err(ref err))
                            if !still_connected || is_transport_or_timeout_bootstrap_error(err) =>
                        {
                            Some(sanitize_error_for_ui(&err.to_string()))
                        }
                        Some(Err(ref err)) => {
                            tracing::warn!(
                                account = %jid,
                                error = %err,
                                "background bootstrap step failed while connected"
                            );
                            None
                        }
                        _ => None,
                    };
                    if !still_connected || fatal_step_err.is_some() {
                        pending_keepalive_deadlines.remove(&jid);
                        let _ = runtime.drop_dead_connection(&jid).await;
                        drain_core_events(&mut core_events, &ui_tx);
                        let reason = fatal_step_err
                            .as_deref()
                            .unwrap_or("Connection lost during background sync");
                        schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, reason);
                    } else if runtime
                        .account(&jid)
                        .is_ok_and(|s| !s.has_pending_background_bootstrap())
                    {
                        if let Ok(snap) = runtime.snapshot(Some(&jid), 100).await {
                            if let Some(acc) = snap.accounts.into_iter().next() {
                                let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                            }
                        }
                    }
                }
            }
            ActorTick::Polled { jid, result } => match *result {
                Ok(Some(xmpp_ev)) => {
                    // Any incoming frame proves the TCP stream is alive -> clear pending ping deadline.
                    pending_keepalive_deadlines.remove(&jid);
                    let is_disconnected = matches!(xmpp_ev, XmppEvent::Disconnected { .. });
                    // Uncancellable processing of the already-read XMPP event so no message is ever dropped.
                    let mut fatal_reason: Option<String> = None;
                    if let Err(err) = runtime.process_account_event(&jid, xmpp_ev).await {
                        let clean = sanitize_error_for_ui(&err.to_string());
                        let still_connected = runtime
                            .account(&jid)
                            .map(|s| s.is_connected())
                            .unwrap_or(false);
                        if still_connected {
                            let _ = ui_tx.send(UiMessage::Flash {
                                message: format!("Event processing warning ({jid}): {clean}"),
                                is_error: true,
                            });
                        } else {
                            fatal_reason = Some(clean);
                        }
                    }
                    drain_core_events(&mut core_events, &ui_tx);
                    let still_connected = runtime
                        .account(&jid)
                        .map(|s| s.is_connected())
                        .unwrap_or(false);
                    if is_disconnected || !still_connected {
                        schedule_reconnect(
                            &jid,
                            &mut reconnect_states,
                            &ui_tx,
                            fatal_reason.as_deref().unwrap_or("Disconnected from server"),
                        );
                    } else {
                        // Drain additional immediately-ready stanzas (up to MAX_BURST_EVENTS_PER_SLICE)
                        // before rotating to an idle sibling account so MUC join / presence bursts
                        // are not throttled to 1 stanza per `MULTI_ACCOUNT_POLL_SLICE`.
                        for _ in 1..MAX_BURST_EVENTS_PER_SLICE {
                            let Some(next_res) =
                                std::pin::pin!(runtime.poll_account_event(&jid)).now_or_never()
                            else {
                                break;
                            };
                            match next_res {
                                Ok(Some(next_ev)) => {
                                    pending_keepalive_deadlines.remove(&jid);
                                    let next_disc = matches!(next_ev, XmppEvent::Disconnected { .. });
                                    let mut next_fatal: Option<String> = None;
                                    if let Err(err) =
                                        runtime.process_account_event(&jid, next_ev).await
                                    {
                                        let clean = sanitize_error_for_ui(&err.to_string());
                                        if runtime
                                            .account(&jid)
                                            .map(|s| s.is_connected())
                                            .unwrap_or(false)
                                        {
                                            let _ = ui_tx.send(UiMessage::Flash {
                                                message: format!(
                                                    "Event processing warning ({jid}): {clean}"
                                                ),
                                                is_error: true,
                                            });
                                        } else {
                                            next_fatal = Some(clean);
                                        }
                                    }
                                    drain_core_events(&mut core_events, &ui_tx);
                                    let still_up = runtime
                                        .account(&jid)
                                        .map(|s| s.is_connected())
                                        .unwrap_or(false);
                                    if next_disc || !still_up {
                                        schedule_reconnect(
                                            &jid,
                                            &mut reconnect_states,
                                            &ui_tx,
                                            next_fatal
                                                .as_deref()
                                                .unwrap_or("Disconnected from server"),
                                        );
                                        break;
                                    }
                                }
                                Ok(None) => {
                                    schedule_reconnect(
                                        &jid,
                                        &mut reconnect_states,
                                        &ui_tx,
                                        "Connection closed",
                                    );
                                    break;
                                }
                                Err(err) => {
                                    let clean = sanitize_error_for_ui(&err.to_string());
                                    if runtime
                                        .account(&jid)
                                        .map(|s| s.is_connected())
                                        .unwrap_or(false)
                                    {
                                        let _ = ui_tx.send(UiMessage::Flash {
                                            message: format!("Stream warning ({jid}): {clean}"),
                                            is_error: true,
                                        });
                                    } else {
                                        schedule_reconnect(
                                            &jid,
                                            &mut reconnect_states,
                                            &ui_tx,
                                            &clean,
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(None) => {
                    schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, "Connection closed");
                }
                Err(err) => {
                    let clean = sanitize_error_for_ui(&err.to_string());
                    let still_connected = runtime
                        .account(&jid)
                        .map(|s| s.is_connected())
                        .unwrap_or(false);
                    if still_connected {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!("Stream warning ({jid}): {clean}"),
                            is_error: true,
                        });
                    } else {
                        schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, &clean);
                    }
                }
            },
            ActorTick::Keepalive => {
                // Non-blocking fire-and-forget keepalive probe (matching Tauri core_host):
                // writes `<r/>` + XEP-0199 ping immediately without stalling UI commands,
                // and arms `pending_keepalive_deadlines` checked on `ReconnectCheck`.
                let now = Instant::now();
                for jid in connected_jids {
                    if pending_keepalive_deadlines.contains_key(&jid) {
                        continue;
                    }
                    match runtime.send_keepalive_ping(&jid).await {
                        Ok(()) => {
                            pending_keepalive_deadlines
                                .insert(jid, now + KEEPALIVE_TIMEOUT);
                        }
                        Err(err) => {
                            if runtime
                                .account(&jid)
                                .map(|s| s.is_connected())
                                .unwrap_or(false)
                            {
                                let _ = runtime.drop_dead_connection(&jid).await;
                                drain_core_events(&mut core_events, &ui_tx);
                            }
                            let clean = sanitize_error_for_ui(&err.to_string());
                            schedule_reconnect(
                                &jid,
                                &mut reconnect_states,
                                &ui_tx,
                                &format!("Keepalive ping failed: {clean}"),
                            );
                        }
                    }
                }
            }
            ActorTick::ReconnectCheck => {
                let now = Instant::now();
                let timed_out_pings: Vec<String> = pending_keepalive_deadlines
                    .iter()
                    .filter_map(|(jid, dl)| if now >= *dl { Some(jid.clone()) } else { None })
                    .collect();
                for jid in timed_out_pings {
                    pending_keepalive_deadlines.remove(&jid);
                    let was_connected = runtime
                        .account(&jid)
                        .map(|s| s.is_connected())
                        .unwrap_or(false);
                    if !was_connected {
                        continue;
                    }
                    let mut alive_from_buffered = false;
                    let mut saw_disconnected = false;
                    let buffered = {
                        let poll_fut = runtime.poll_account_event(&jid);
                        tokio::pin!(poll_fut);
                        poll_fut.now_or_never()
                    };
                    match buffered {
                        Some(Ok(Some(xmpp_ev))) => {
                            let is_disc = matches!(xmpp_ev, XmppEvent::Disconnected { .. });
                            if is_disc {
                                saw_disconnected = true;
                            }
                            let _ = runtime.process_account_event(&jid, xmpp_ev).await;
                            drain_core_events(&mut core_events, &ui_tx);
                            if !is_disc
                                && runtime
                                    .account(&jid)
                                    .map(|s| s.is_connected())
                                    .unwrap_or(false)
                            {
                                alive_from_buffered = true;
                            }
                        }
                        Some(Ok(None)) => {
                            saw_disconnected = true;
                        }
                        Some(Err(_)) | None => {}
                    }
                    let still_connected = runtime
                        .account(&jid)
                        .map(|s| s.is_connected())
                        .unwrap_or(false);
                    if let Some((needs_drop, reason)) = decide_keepalive_timeout_recovery(
                        was_connected,
                        alive_from_buffered,
                        still_connected,
                        saw_disconnected,
                    ) {
                        if needs_drop {
                            let _ = runtime.drop_dead_connection(&jid).await;
                            drain_core_events(&mut core_events, &ui_tx);
                        }
                        schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, reason);
                    }
                }
                let due: Vec<String> = reconnect_states
                    .iter()
                    .filter_map(|(jid, st)| {
                        if st.enabled && st.next_attempt.is_some_and(|t| t <= now) {
                            Some(jid.clone())
                        } else {
                            None
                        }
                    })
                    .collect();

                for jid in due {
                    if in_flight_dials.contains_key(&jid) {
                        continue;
                    }
                    if runtime
                        .account(&jid)
                        .map(|s| s.is_connected())
                        .unwrap_or(false)
                    {
                        if let Some(st) = reconnect_states.get_mut(&jid) {
                            st.backoff_secs = 1;
                            st.next_attempt = None;
                        }
                        continue;
                    }
                    pending_keepalive_deadlines.remove(&jid);
                    let gen_next = dial_generations
                        .entry(jid.clone())
                        .and_modify(|g| *g = g.wrapping_add(1))
                        .or_insert(1);
                    let generation = *gen_next;
                    let _ = runtime.drop_dead_connection(&jid).await;
                    let _ = ui_tx.send(UiMessage::CoreEvent(CoreEvent::ConnectionChanged {
                        account_jid: jid.clone(),
                        status: ConnectionStatus::Reconnecting,
                        bound_jid: None,
                        fast_token: None,
                        connection_security: None,
                    }));
                    match runtime.prepare_native_transport_config(&jid) {
                        Ok(net_cfg) => {
                            in_flight_dials.insert(jid.clone(), generation);
                            let tx = internal_tx.clone();
                            let busy = Arc::clone(&busy_counter);
                            let ui = ui_tx.clone();
                            let jid_c = jid.clone();
                            tokio::spawn(async move {
                                let _guard = ActivityGuard::start(
                                    &busy,
                                    &ui,
                                    format!("Reconnecting {jid_c}..."),
                                );
                                let res = connect_native_with_timeout(&net_cfg).await;
                                let _ = tx.send(InternalActorEvent::TransportDialed {
                                    jid: jid_c,
                                    generation,
                                    is_reconnect: true,
                                    result: res,
                                });
                            });
                        }
                        Err(err) => {
                            let clean = sanitize_error_for_ui(&err.to_string());
                            schedule_reconnect(&jid, &mut reconnect_states, &ui_tx, &clean);
                        }
                    }
                }
            }
        }

        drain_core_events(&mut core_events, &ui_tx);
    }
}

fn drain_core_events(
    core_events: &mut yakyu_core::EventSubscription,
    ui_tx: &mpsc::UnboundedSender<UiMessage>,
) {
    while let Ok(ev) = core_events.try_recv() {
        let _ = ui_tx.send(UiMessage::CoreEvent(ev));
    }
}

/// Decide recovery action when a keepalive deadline expires.
/// Returns `Some((should_drop_dead_connection, reconnect_reason))` whenever the account was
/// connected before checking buffered frames and did not prove alive — guaranteeing reconnect
/// is STILL scheduled even if processing a buffered `Disconnected` event already flipped
/// `is_connected()` to `false`.
fn decide_keepalive_timeout_recovery(
    was_connected: bool,
    alive_from_buffered: bool,
    still_connected: bool,
    saw_disconnected: bool,
) -> Option<(bool, &'static str)> {
    if !was_connected || alive_from_buffered {
        return None;
    }
    let reason = if saw_disconnected {
        "Disconnected from server"
    } else {
        "Keepalive ping timed out"
    };
    Some((still_connected, reason))
}

fn schedule_reconnect(
    jid: &str,
    reconnect_states: &mut HashMap<String, ReconnectState>,
    ui_tx: &mpsc::UnboundedSender<UiMessage>,
    reason: &str,
) {
    let st = reconnect_states.entry(jid.to_owned()).or_default();
    if !st.enabled {
        return;
    }
    let base_secs = st.backoff_secs.clamp(1, MAX_BACKOFF_SECS);
    let base_ms = base_secs.saturating_mul(1_000);
    let max_jitter_ms = (base_ms / 5).min(2_000);
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0)
        ^ jid.bytes().fold(0x9e37_79b9_7f4a_7c15u64, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(u64::from(b))
        });
    let jitter_ms = if max_jitter_ms > 0 {
        seed % (max_jitter_ms + 1)
    } else {
        0
    };
    let delay_dur = Duration::from_millis(base_ms.saturating_add(jitter_ms))
        .min(Duration::from_secs(MAX_BACKOFF_SECS));
    st.next_attempt = Some(Instant::now() + delay_dur);
    st.backoff_secs = (base_secs.saturating_mul(2)).min(MAX_BACKOFF_SECS);

    let _ = ui_tx.send(UiMessage::CoreEvent(CoreEvent::ConnectionChanged {
        account_jid: jid.to_owned(),
        status: ConnectionStatus::Reconnecting,
        bound_jid: None,
        fast_token: None,
        connection_security: None,
    }));
    let _ = ui_tx.send(UiMessage::Flash {
        message: format!("Reconnecting {jid} in {base_secs}s ({reason})"),
        is_error: true,
    });
}

#[allow(clippy::too_many_arguments)]
async fn complete_login_after_dial(
    bare: String,
    saved: SavedAccount,
    password: ZeroizingString,
    generate_pqc: bool,
    data_dir: PathBuf,
    already_existed: bool,
    result: Result<Box<NativeTcpTransport>, String>,
    runtime: &mut YakyuRuntime,
    core_events: &mut yakyu_core::EventSubscription,
    reconnect_states: &mut HashMap<String, ReconnectState>,
    busy_counter: &Arc<AtomicUsize>,
    ui_tx: &mpsc::UnboundedSender<UiMessage>,
) {
    let _guard = ActivityGuard::start(busy_counter, ui_tx, format!("Authenticating {bare}..."));
    let transport = match result {
        Ok(t) => t,
        Err(err_str) => {
            if !already_existed {
                let _ = runtime
                    .dispatch(CoreCommand::RemoveAccount {
                        account_jid: bare.clone(),
                        purge_data: false,
                        preserve_openpgp_keys: true,
                        invalidate_fast_token: false,
                    })
                    .await;
            }
            let _ = ui_tx.send(UiMessage::LoginProgress {
                status: format!("Login failed: {}", sanitize_error_for_ui(&err_str)),
                is_error: true,
            });
            return;
        }
    };

    let login_attach_res = match tokio::time::timeout(
        ATTACH_BOOTSTRAP_TIMEOUT,
        runtime.attach_and_bootstrap_native_account(&bare, *transport),
    )
    .await
    {
        Ok(inner) => inner,
        Err(_elapsed) => {
            let _ = runtime.drop_dead_connection(&bare).await;
            Err(yakyu_core::CoreError::Internal(format!(
                "attach/bootstrap timed out after {}s",
                ATTACH_BOOTSTRAP_TIMEOUT.as_secs()
            )))
        }
    };
    if let Err(err) = login_attach_res {
        if !already_existed {
            let _ = runtime
                .dispatch(CoreCommand::RemoveAccount {
                    account_jid: bare.clone(),
                    purge_data: false,
                    preserve_openpgp_keys: true,
                    invalidate_fast_token: false,
                })
                .await;
        }
        let _ = ui_tx.send(UiMessage::LoginProgress {
            status: format!("Login failed: {}", sanitize_error_for_ui(&err.to_string())),
            is_error: true,
        });
        return;
    }

    // Persist password (0o600) and update registry ONLY AFTER live XMPP auth succeeds.
    if let Err(err) = save_account_password(&data_dir, &bare, password.as_str()) {
        let _ = ui_tx.send(UiMessage::LoginProgress {
            status: format!("Save credentials failed: {err}"),
            is_error: true,
        });
        return;
    }
    match AccountRegistry::load(&data_dir) {
        Ok(mut reg) => {
            reg.upsert(saved, true);
            if let Err(err) = reg.save(&data_dir) {
                let _ = ui_tx.send(UiMessage::LoginProgress {
                    status: format!("Save registry failed: {err}"),
                    is_error: true,
                });
                return;
            }
        }
        Err(err) => {
            let _ = ui_tx.send(UiMessage::LoginProgress {
                status: format!("Load registry failed: {err}"),
                is_error: true,
            });
            return;
        }
    }

    let st = reconnect_states.entry(bare.clone()).or_default();
    st.enabled = true;
    st.backoff_secs = 1;
    st.next_attempt = None;

    // P0-1: ALWAYS probe remote PEP identity FIRST before any key generation so we NEVER
    // overwrite an existing server OpenPGP identity or backup!
    let _ = ui_tx.send(UiMessage::LoginProgress {
        status: "Checking server OpenPGP identity...".into(),
        is_error: false,
    });

    let has_local_key = runtime
        .account(&bare)
        .ok()
        .map(|s| s.openpgp().account_status().has_key)
        .unwrap_or(false);

    let probe_res = runtime
        .dispatch(CoreCommand::ProbeRemoteIdentity {
            account_jid: bare.clone(),
        })
        .await;

    let (has_backup, remote_key_count, probe_ok) = match probe_res {
        Ok(val) => {
            let backup = val
                .get("hasSecretKeyBackup")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pub_count = val
                .get("publicKeys")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            (backup, pub_count, true)
        }
        Err(_) => (false, 0, false),
    };

    if !has_local_key && (has_backup || remote_key_count > 0) {
        // Server already has an OpenPGP identity/backup -- preserve it and prompt restore!
        drain_core_events(core_events, ui_tx);
        if let Ok(snap) = runtime.snapshot(None, 100).await {
            let _ = ui_tx.send(UiMessage::SnapshotReplaced {
                accounts: snap.accounts,
                select_account_jid: Some(bare.clone()),
            });
        }
        let _ = ui_tx.send(UiMessage::LoginProbeNeedsRestore {
            account_jid: bare,
            has_backup,
            key_count: remote_key_count,
        });
        return;
    }

    let mut key_note = String::new();
    if generate_pqc && !has_local_key && !probe_ok {
        key_note =
            " (PEP identity probe failed -- skipped auto keygen to avoid key fork; use ^K or ^B)"
                .into();
    } else if generate_pqc && !has_local_key && probe_ok && !has_backup && remote_key_count == 0 {
        let _ = ui_tx.send(UiMessage::LoginProgress {
            status: "Generating & publishing RFC 9980 Post-Quantum key...".into(),
            is_error: false,
        });
        match runtime
            .dispatch(CoreCommand::GenerateOrUpgradeKey {
                account_jid: bare.clone(),
                profile: KeyProfile::V6Pqc,
                publish: true,
                passphrase: None,
            })
            .await
        {
            Ok(_) => key_note = " [PQC key published]".into(),
            Err(err) => {
                key_note = format!(
                    " (keygen warning: {})",
                    sanitize_error_for_ui(&err.to_string())
                );
            }
        }
    }

    drain_core_events(core_events, ui_tx);
    if let Ok(snap) = runtime.snapshot(None, 100).await {
        let _ = ui_tx.send(UiMessage::SnapshotReplaced {
            accounts: snap.accounts,
            select_account_jid: Some(bare.clone()),
        });
    }
    let _ = ui_tx.send(UiMessage::LoginSucceeded {
        account_jid: bare.clone(),
        notice: format!("Signed in as {bare}{key_note}"),
    });
}

async fn handle_actor_request(
    req: ActorRequest,
    runtime: &mut YakyuRuntime,
    core_events: &mut yakyu_core::EventSubscription,
    reconnect_states: &mut HashMap<String, ReconnectState>,
    deferred_dials: &mut Vec<String>,
    busy_counter: &Arc<AtomicUsize>,
    ui_tx: &mpsc::UnboundedSender<UiMessage>,
) {
    match req {
        ActorRequest::InitializeAndConnect {
            accounts,
            overrides,
            data_dir,
        } => {
            let mut to_connect: Vec<String> = Vec::new();
            let mut load_err: Option<String> = None;

            for saved in &accounts {
                let pw =
                    resolve_password(&data_dir, &saved.jid, overrides.password.as_deref(), false)
                        .ok()
                        .flatten();
                let has_pw = pw.is_some();
                let cfg = build_account_config(saved, &overrides, &data_dir, pw);
                match runtime.add_native_account(cfg, &data_dir).await {
                    Ok(bare) => {
                        if has_pw {
                            to_connect.push(bare.clone());
                            let st = reconnect_states.entry(bare).or_default();
                            st.enabled = true;
                            st.backoff_secs = 1;
                            st.next_attempt = None;
                        }
                    }
                    Err(err) => {
                        load_err = Some(format!(
                            "Failed loading {}: {}",
                            saved.jid,
                            sanitize_error_for_ui(&err.to_string())
                        ));
                    }
                }
            }

            // Immediately push local SQLite cache snapshot so Frame 1 renders real chats in <30ms.
            if let Ok(mut snap) = runtime.snapshot(None, 100).await {
                // Preserve configured account order (default account first).
                let order: Vec<String> = accounts.iter().map(|a| a.jid.clone()).collect();
                snap.accounts.sort_by_key(|a| {
                    order
                        .iter()
                        .position(|j| j == &a.account_jid)
                        .unwrap_or(usize::MAX)
                });
                for acc in &mut snap.accounts {
                    if to_connect.contains(&acc.account_jid) {
                        acc.status = ConnectionStatus::Connecting;
                    }
                }
                let _ = ui_tx.send(UiMessage::SnapshotReplaced {
                    accounts: snap.accounts,
                    select_account_jid: accounts.first().map(|a| a.jid.clone()),
                });
            }

            if let Some(err_msg) = load_err {
                let _ = ui_tx.send(UiMessage::Flash {
                    message: err_msg,
                    is_error: true,
                });
            } else if to_connect.is_empty() && !accounts.is_empty() {
                let _ = ui_tx.send(UiMessage::Flash {
                    message: format!(
                        "Offline mode ({}) -- press Ctrl+L to sign in",
                        accounts[0].jid
                    ),
                    is_error: false,
                });
            }

            // Return configured accounts with credentials so the actor spawns non-blocking
            // background TCP/TLS dials for ALL of them without stalling the actor loop!
            deferred_dials.extend(to_connect);
        }

        ActorRequest::ConnectAccount { .. }
        | ActorRequest::ReconnectAccount { .. }
        | ActorRequest::LoginAndConnect { .. }
        | ActorRequest::UploadAndSendFile { .. } => {
            // Handled asynchronously in `run_actor_loop` outside the actor loop.
        }

        ActorRequest::SendMessage {
            account_jid,
            to,
            body,
            is_groupchat,
            encrypt,
            reply_to,
            allow_pqc_downgrade,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Sending message...");
            if encrypt && !is_groupchat {
                let target_bare = canonical_bare_jid(&to);
                let has_cached = runtime
                    .account(&account_jid)
                    .ok()
                    .map(|s| {
                        s.openpgp()
                            .cached_peer_key_summaries_map()
                            .get(&target_bare)
                            .is_some_and(|ks| ks.iter().any(|k| k.is_active))
                    })
                    .unwrap_or(false);
                if !has_cached {
                    let _ = runtime
                        .dispatch(CoreCommand::DiscoverPeerKeys {
                            account_jid: account_jid.clone(),
                            peer_jid: to.clone(),
                        })
                        .await;
                }
            }
            if let Err(err) = runtime
                .dispatch(CoreCommand::SendMessage {
                    account_jid,
                    to,
                    body,
                    is_groupchat,
                    encrypt,
                    reply_to,
                    reply_fallback_author: None,
                    reply_fallback_body: None,
                    reply_from_encrypted: false,
                    attachments: Vec::new(),
                    forwarded: None,
                    references: Vec::new(),
                    mention_all: false,
                    thread: None,
                    allow_pqc_downgrade,
                    existing_id: None,
                })
                .await
            {
                let _ = ui_tx.send(UiMessage::Flash {
                    message: format!("Send failed: {}", sanitize_error_for_ui(&err.to_string())),
                    is_error: true,
                });
            }
        }

        ActorRequest::EditMessage {
            account_jid,
            to,
            target_id,
            new_body,
            is_groupchat,
            encrypt,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Editing message...");
            match runtime
                .dispatch(CoreCommand::EditMessage {
                    account_jid,
                    to,
                    target_id,
                    new_body,
                    is_groupchat,
                    encrypt,
                    attachments: Vec::new(),
                    references: Vec::new(),
                    forwarded: None,
                })
                .await
            {
                Ok(_) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: "Message edited".into(),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Edit failed: {}", sanitize_error_for_ui(&err.to_string())),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::RetractMessage {
            account_jid,
            to,
            target_id,
            is_groupchat,
            encrypt,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Retracting message...");
            match runtime
                .dispatch(CoreCommand::RetractMessage {
                    account_jid,
                    to,
                    target_id,
                    is_groupchat,
                    encrypt,
                })
                .await
            {
                Ok(_) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: "Message retracted".into(),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Retract failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::SendReaction {
            account_jid,
            to,
            target_id,
            emojis,
            is_groupchat,
            encrypt,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Sending reaction...");
            match runtime
                .dispatch(CoreCommand::SendReaction {
                    account_jid,
                    to,
                    target_id,
                    emojis,
                    is_groupchat,
                    encrypt,
                })
                .await
            {
                Ok(_) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: "Reaction sent".into(),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Reaction failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::LoadOlderMessages {
            account_jid,
            conversation_jid,
            is_groupchat,
            oldest_ts,
            oldest_stanza_id,
            mam_cursor,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Loading older messages...");
            // 1. Try local SQLite first (instant, zero network).
            if let Some(before_ts) = oldest_ts {
                if let Ok(val) = runtime
                    .dispatch(CoreCommand::LoadMessages {
                        account_jid: account_jid.clone(),
                        conversation_jid: conversation_jid.clone(),
                        before_timestamp_ms: Some(before_ts),
                        before_id: None,
                        limit: 50,
                    })
                    .await
                {
                    if let Ok(older) = serde_json::from_value::<Vec<MessageRecord>>(val) {
                        if !older.is_empty() {
                            let count = older.len();
                            let _ = ui_tx.send(UiMessage::OlderMessagesPrepended {
                                account_jid,
                                conversation_jid,
                                messages: older,
                                mam_first_cursor: None,
                                complete: false,
                                notice: Some(format!("Loaded {count} older messages from cache")),
                            });
                            return;
                        }
                    }
                }
            }

            // 2. Local SQLite exhausted -- fetch older page from server MAM using RSM `before`.
            // P1-6: Prefer tracked `mam_cursor` (from prior `fin.rsm.first`), then oldest message
            // with `stanza_id.is_some()`. Only pass `Some("")` if we have no messages yet.
            let before_cursor = mam_cursor
                .or(oldest_stanza_id)
                .or_else(|| if oldest_ts.is_none() { Some(String::new()) } else { None });

            if before_cursor.is_none() && oldest_ts.is_some() {
                let _ = ui_tx.send(UiMessage::OlderMessagesPrepended {
                    account_jid,
                    conversation_jid,
                    messages: Vec::new(),
                    mam_first_cursor: None,
                    complete: true,
                    notice: Some("Reached beginning of local/server history".into()),
                });
                return;
            }

            let (archive_jid, with) = if is_groupchat {
                (Some(conversation_jid.clone()), None)
            } else {
                (None, Some(conversation_jid.clone()))
            };

            match runtime
                .dispatch(CoreCommand::FetchMam {
                    account_jid: account_jid.clone(),
                    archive_jid,
                    with,
                    start: None,
                    end: None,
                    before: before_cursor,
                    after: None,
                    max: Some(50),
                })
                .await
            {
                Ok(fin_val) => {
                    let complete = fin_val
                        .get("complete")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let first_cursor = fin_val
                        .pointer("/rsm/first")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let mut older_msgs = Vec::new();
                    if let Ok(val) = runtime
                        .dispatch(CoreCommand::LoadMessages {
                            account_jid: account_jid.clone(),
                            conversation_jid: conversation_jid.clone(),
                            before_timestamp_ms: oldest_ts,
                            before_id: None,
                            limit: 50,
                        })
                        .await
                    {
                        if let Ok(parsed) = serde_json::from_value::<Vec<MessageRecord>>(val) {
                            older_msgs = parsed;
                        }
                    }
                    let notice = if !older_msgs.is_empty() {
                        Some(format!(
                            "Loaded {} older messages from server MAM",
                            older_msgs.len()
                        ))
                    } else if complete {
                        Some("Reached the beginning of conversation history".into())
                    } else {
                        Some("MAM page synced".into())
                    };
                    let _ = ui_tx.send(UiMessage::OlderMessagesPrepended {
                        account_jid,
                        conversation_jid,
                        messages: older_msgs,
                        mam_first_cursor: first_cursor,
                        complete,
                        notice,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "MAM history fetch failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::SyncAccountMam { account_jid } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Syncing server MAM...");
            match runtime
                .dispatch(CoreCommand::FetchMam {
                    account_jid: account_jid.clone(),
                    archive_jid: None,
                    with: None,
                    start: None,
                    end: None,
                    before: Some(String::new()),
                    after: None,
                    max: Some(50),
                })
                .await
            {
                Ok(_) => {
                    drain_core_events(core_events, ui_tx);
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: "Synced latest MAM history from server".into(),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "MAM sync failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::SyncConversationMam {
            account_jid,
            conversation_jid,
            is_groupchat,
        } => {
            let _guard = ActivityGuard::start(
                busy_counter,
                ui_tx,
                format!("Syncing {conversation_jid}..."),
            );
            let (archive_jid, with) = if is_groupchat {
                (Some(conversation_jid.clone()), None)
            } else {
                (None, Some(conversation_jid.clone()))
            };
            if let Ok(fin_val) = runtime
                .dispatch(CoreCommand::FetchMam {
                    account_jid: account_jid.clone(),
                    archive_jid,
                    with,
                    start: None,
                    end: None,
                    before: Some(String::new()),
                    after: None,
                    max: Some(50),
                })
                .await
            {
                let complete = fin_val
                    .get("complete")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let first_cursor = fin_val
                    .pointer("/rsm/first")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                if let Ok(val) = runtime
                    .dispatch(CoreCommand::LoadMessages {
                        account_jid: account_jid.clone(),
                        conversation_jid: conversation_jid.clone(),
                        before_timestamp_ms: None,
                        before_id: None,
                        limit: 50,
                    })
                    .await
                {
                    if let Ok(msgs) = serde_json::from_value::<Vec<MessageRecord>>(val) {
                        let _ = ui_tx.send(UiMessage::OlderMessagesPrepended {
                            account_jid,
                            conversation_jid,
                            messages: msgs,
                            mam_first_cursor: first_cursor,
                            complete,
                            notice: None,
                        });
                    }
                }
            }
        }

        ActorRequest::DiscoverPeerKeys {
            account_jid,
            peer_jid,
            silent,
        } => {
            let _guard = ActivityGuard::start(
                busy_counter,
                ui_tx,
                format!("Fetching keys for {peer_jid}..."),
            );
            match runtime
                .dispatch(CoreCommand::DiscoverPeerKeys {
                    account_jid,
                    peer_jid: peer_jid.clone(),
                })
                .await
            {
                Ok(_) if !silent => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Refreshed OpenPGP keys for {peer_jid}"),
                        is_error: false,
                    });
                }
                Err(err) if !silent => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Key discovery failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
                _ => {}
            }
        }

        ActorRequest::MarkRead {
            account_jid,
            conversation_jid,
            latest_stanza_id,
            is_groupchat,
        } => {
            let _ = runtime
                .dispatch(CoreCommand::MarkConversationRead {
                    account_jid: account_jid.clone(),
                    conversation_jid: conversation_jid.clone(),
                })
                .await;
            if let Some(stanza_id) = latest_stanza_id {
                let _ = runtime
                    .dispatch(CoreCommand::MarkDisplayed {
                        account_jid,
                        conversation_jid,
                        stanza_id,
                        is_groupchat,
                    })
                    .await;
            }
        }

        ActorRequest::JoinRoom {
            account_jid,
            room_jid,
            nick,
            password,
            save_bookmark,
        } => {
            let _guard =
                ActivityGuard::start(busy_counter, ui_tx, format!("Joining {room_jid}..."));
            let chosen_nick = nick
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| account_jid.split('@').next().unwrap_or("yakyu").to_owned());
            let bare_room = canonical_bare_jid(&room_jid);
            let pw_opt = password.as_ref().map(|p| p.as_str().to_owned());
            match runtime
                .dispatch(CoreCommand::JoinMuc {
                    account_jid: account_jid.clone(),
                    room_jid: bare_room.clone(),
                    nick: chosen_nick.clone(),
                    password: pw_opt.clone(),
                    max_stanzas: Some(50),
                })
                .await
            {
                Ok(_) => {
                    if save_bookmark {
                        let _ = runtime
                            .dispatch(CoreCommand::SaveBookmark {
                                account_jid: account_jid.clone(),
                                bookmark: MucBookmarkRecord {
                                    room_jid: bare_room.clone(),
                                    name: None,
                                    nick: Some(chosen_nick),
                                    autojoin: true,
                                    password: pw_opt,
                                    notify_level: None,
                                },
                            })
                            .await;
                    }
                    drain_core_events(core_events, ui_tx);
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Joined room {bare_room}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::MucJoinFailed {
                        account_jid: account_jid.clone(),
                        room_jid: bare_room,
                    });
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Join room failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::LeaveRoom {
            account_jid,
            room_jid,
            status,
        } => {
            let _guard =
                ActivityGuard::start(busy_counter, ui_tx, format!("Leaving {room_jid}..."));
            match runtime
                .dispatch(CoreCommand::LeaveMuc {
                    account_jid: account_jid.clone(),
                    room_jid: room_jid.clone(),
                    status,
                })
                .await
            {
                Ok(_) => {
                    drain_core_events(core_events, ui_tx);
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Left room {room_jid}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Leave room failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::ChangeMucNick {
            account_jid,
            room_jid,
            new_nick,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Changing MUC nick...");
            match runtime
                .dispatch(CoreCommand::ChangeMucNick {
                    account_jid,
                    room_jid,
                    new_nick: new_nick.clone(),
                })
                .await
            {
                Ok(_) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Changed room nick to {new_nick}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Nick change failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::InviteToRoom {
            account_jid,
            room_jid,
            invitee_jid,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Sending room invite...");
            match runtime
                .dispatch(CoreCommand::InviteToRoom {
                    account_jid,
                    room_jid: room_jid.clone(),
                    invitee_jid: invitee_jid.clone(),
                    reason: None,
                    password: None,
                    is_quick_chat: false,
                })
                .await
            {
                Ok(_) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Invited {invitee_jid} to {room_jid}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Invite failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::QueryRoomAffiliations {
            account_jid,
            room_jid,
        } => {
            let bare_room = canonical_bare_jid(&room_jid);
            if bare_room.is_empty()
                || !runtime
                    .account(&account_jid)
                    .map(|s| s.is_connected())
                    .unwrap_or(false)
            {
                return;
            }
            let mut by_jid: BTreeMap<String, RoomMemberRecord> = BTreeMap::new();
            for aff in ["owner", "admin", "member"] {
                if let Ok(val) = runtime
                    .dispatch(CoreCommand::QueryMucAffiliations {
                        account_jid: account_jid.clone(),
                        room_jid: bare_room.clone(),
                        affiliation: aff.to_owned(),
                    })
                    .await
                {
                    if let Some(items) = val.as_array() {
                        for item in items {
                            if let Some(raw_jid) = item.get("jid").and_then(|v| v.as_str()) {
                                let jid = canonical_bare_jid(raw_jid);
                                if !jid.is_empty() {
                                    let nick = item
                                        .get("nick")
                                        .and_then(|v| v.as_str())
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_owned);
                                    let affiliation = item
                                        .get("affiliation")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or(aff)
                                        .to_owned();
                                    by_jid.entry(jid.clone()).or_insert(RoomMemberRecord {
                                        jid,
                                        nick,
                                        affiliation,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            // Always send the result (even empty on `<forbidden/>`) while still connected so TUI
            // caches the negative result and avoids repeating 3-IQ storms on non-admin rooms.
            if runtime
                .account(&account_jid)
                .map(|s| s.is_connected())
                .unwrap_or(false)
            {
                let _ = ui_tx.send(UiMessage::RoomAffiliationsLoaded {
                    account_jid,
                    room_jid: bare_room,
                    members: by_jid.into_values().collect(),
                });
            }
        }

        ActorRequest::RespondMucInvitation {
            account_jid,
            room_jid,
            nick,
            password,
            accept,
        } => {
            if accept {
                let chosen_nick = nick
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| account_jid.split('@').next().unwrap_or("yakyu").to_owned());
                let pw_opt = password.as_ref().map(|p| p.as_str().to_owned());
                match runtime
                    .dispatch(CoreCommand::JoinMuc {
                        account_jid: account_jid.clone(),
                        room_jid: room_jid.clone(),
                        nick: chosen_nick,
                        password: pw_opt,
                        max_stanzas: Some(50),
                    })
                    .await
                {
                    Ok(_) => {
                        drain_core_events(core_events, ui_tx);
                        if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                            if let Some(acc) = snap.accounts.into_iter().next() {
                                let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                            }
                        }
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!("Accepted room invite to {room_jid}"),
                            is_error: false,
                        });
                    }
                    Err(err) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!(
                                "Join invited room failed: {}",
                                sanitize_error_for_ui(&err.to_string())
                            ),
                            is_error: true,
                        });
                    }
                }
            } else {
                let bare_room = canonical_bare_jid(&room_jid);
                let _ = runtime
                    .dispatch(CoreCommand::DeclineMucInvitation {
                        account_jid: account_jid.clone(),
                        room_jid: bare_room,
                    })
                    .await;
                drain_core_events(core_events, ui_tx);
                let _ = ui_tx.send(UiMessage::Flash {
                    message: format!("Declined room invite to {room_jid}"),
                    is_error: false,
                });
            }
        }

        ActorRequest::AddContact {
            account_jid,
            jid,
            name,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, format!("Adding {jid}..."));
            match runtime
                .dispatch(CoreCommand::AddContact {
                    account_jid: account_jid.clone(),
                    jid: jid.clone(),
                    name,
                    groups: Vec::new(),
                })
                .await
            {
                Ok(_) => {
                    let _ = runtime
                        .dispatch(CoreCommand::RefreshRoster {
                            account_jid: account_jid.clone(),
                        })
                        .await;
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Added contact {jid}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Add contact failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::RemoveContact { account_jid, jid } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, format!("Removing {jid}..."));
            match runtime
                .dispatch(CoreCommand::RemoveContact {
                    account_jid: account_jid.clone(),
                    jid: jid.clone(),
                })
                .await
            {
                Ok(_) => {
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Removed contact {jid}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Remove contact failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::RespondSubscription {
            account_jid,
            jid,
            approve,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Updating subscription...");
            match runtime
                .dispatch(CoreCommand::RespondSubscription {
                    account_jid: account_jid.clone(),
                    jid: jid.clone(),
                    approve,
                })
                .await
            {
                Ok(_) => {
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let verb = if approve { "Accepted" } else { "Declined" };
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("{verb} contact request from {jid}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Subscription response failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::SetPresence {
            account_jid,
            show,
            status,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Updating status...");
            match runtime
                .dispatch(CoreCommand::SetPresence {
                    account_jid,
                    show,
                    status: status.clone(),
                    priority: None,
                })
                .await
            {
                Ok(_) => {
                    let label = show.map(|s| s.as_str()).unwrap_or("online");
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Presence updated: {label}"),
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Presence update failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::SetForcedPlaintext {
            account_jid,
            conversation_jid,
            forced,
        } => {
            let _ = runtime
                .dispatch(CoreCommand::SetForcedPlaintext {
                    account_jid,
                    conversation_jid,
                    forced,
                })
                .await;
        }

        ActorRequest::BackupCreate {
            account_jid,
            passphrase,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Publishing PEP backup...");
            match runtime
                .dispatch(CoreCommand::CreateBackup {
                    account_jid,
                    passphrase: passphrase.as_str().to_owned(),
                    use_aead: true,
                    destination: BackupDestination::Pep,
                })
                .await
            {
                Ok(_) => {
                    let _ = ui_tx.send(UiMessage::BackupResult {
                        ok: true,
                        message: "Published encrypted OpenPGP backup to PEP".into(),
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::BackupResult {
                        ok: false,
                        message: format!("Backup failed: {}", sanitize_error_for_ui(&err.to_string())),
                    });
                }
            }
        }

        ActorRequest::BackupRestore {
            account_jid,
            passphrase,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Restoring PEP backup...");
            match runtime
                .dispatch(CoreCommand::RestoreBackup {
                    account_jid: account_jid.clone(),
                    passphrase: passphrase.as_str().to_owned(),
                    source: BackupSource::Pep,
                })
                .await
            {
                Ok(val) => {
                    drain_core_events(core_events, ui_tx);
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let fp = val["primaryKey"]["fingerprint"]
                        .as_str()
                        .map(short_fp_ascii)
                        .unwrap_or_else(|| "primary key".into());
                    let sec = val["secondaryKeysRestored"].as_u64().unwrap_or(0);
                    let _ = ui_tx.send(UiMessage::BackupResult {
                        ok: true,
                        message: format!("Restored {fp} (+{sec} secondary) from PEP"),
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::BackupResult {
                        ok: false,
                        message: format!("Restore failed: {}", sanitize_error_for_ui(&err.to_string())),
                    });
                }
            }
        }

        ActorRequest::KeyAction {
            account_jid,
            action,
        } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Updating OpenPGP keys...");
            let res = match action {
                TuiKeyAction::Verify {
                    peer_jid,
                    fingerprint,
                } => runtime
                    .dispatch(CoreCommand::SetKeyTrust {
                        account_jid: account_jid.clone(),
                        peer_jid,
                        fingerprint: fingerprint.clone(),
                        trust: TrustAction::Verified,
                    })
                    .await
                    .map(|_| format!("Verified key {}", short_fp_ascii(&fingerprint))),
                TuiKeyAction::Distrust {
                    peer_jid,
                    fingerprint,
                } => runtime
                    .dispatch(CoreCommand::SetKeyTrust {
                        account_jid: account_jid.clone(),
                        peer_jid,
                        fingerprint: fingerprint.clone(),
                        trust: TrustAction::Distrusted,
                    })
                    .await
                    .map(|_| format!("Distrusted key {}", short_fp_ascii(&fingerprint))),
                TuiKeyAction::ResetTofu {
                    peer_jid,
                    fingerprint,
                } => runtime
                    .dispatch(CoreCommand::SetKeyTrust {
                        account_jid: account_jid.clone(),
                        peer_jid,
                        fingerprint: fingerprint.clone(),
                        trust: TrustAction::Tofu,
                    })
                    .await
                    .map(|_| format!("Reset key {} to TOFU", short_fp_ascii(&fingerprint))),
                TuiKeyAction::GeneratePqc => runtime
                    .dispatch(CoreCommand::GenerateOrUpgradeKey {
                        account_jid: account_jid.clone(),
                        profile: KeyProfile::V6Pqc,
                        publish: true,
                        passphrase: None,
                    })
                    .await
                    .map(|_| "Generated RFC 9980 PQC OpenPGP key".to_string()),
                TuiKeyAction::PublishPublicKey => runtime
                    .dispatch(CoreCommand::PublishPublicKey {
                        account_jid: account_jid.clone(),
                    })
                    .await
                    .map(|_| "Published OpenPGP public key to PEP".to_string()),
                TuiKeyAction::DiscoverPeer { peer_jid } => runtime
                    .dispatch(CoreCommand::DiscoverPeerKeys {
                        account_jid: account_jid.clone(),
                        peer_jid: peer_jid.clone(),
                    })
                    .await
                    .map(|_| format!("Refreshed OpenPGP keys for {peer_jid}")),
                TuiKeyAction::SyncVerifications => runtime
                    .dispatch(CoreCommand::SyncVerifications {
                        account_jid: account_jid.clone(),
                        push: false,
                    })
                    .await
                    .map(|_| "Synced verification sets from PEP".to_string()),
            };
            match res {
                Ok(msg) => {
                    drain_core_events(core_events, ui_tx);
                    if let Ok(snap) = runtime.snapshot(Some(&account_jid), 100).await {
                        if let Some(acc) = snap.accounts.into_iter().next() {
                            let _ = ui_tx.send(UiMessage::AccountSnapshotUpdated(acc));
                        }
                    }
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: msg,
                        is_error: false,
                    });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Key action failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::SearchMessages { account_jid, query } => {
            let _guard = ActivityGuard::start(busy_counter, ui_tx, "Searching messages...");
            match runtime
                .dispatch(CoreCommand::SearchMessages {
                    account_jid,
                    query: query.clone(),
                    conversation_jid: None,
                    limit: 50,
                })
                .await
            {
                Ok(val) => {
                    let results: Vec<MessageRecord> =
                        serde_json::from_value(val).unwrap_or_default();
                    let _ = ui_tx.send(UiMessage::SearchResults { query, results });
                }
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!(
                            "Search failed: {}",
                            sanitize_error_for_ui(&err.to_string())
                        ),
                        is_error: true,
                    });
                }
            }
        }

        ActorRequest::JumpToDate {
            account_jid,
            conversation_jid,
            is_groupchat,
            day_start_ms,
            day_end_ms,
            date_label,
        } => {
            let _guard = ActivityGuard::start(
                busy_counter,
                ui_tx,
                format!("Jumping to {date_label}..."),
            );
            let mut loaded: Vec<MessageRecord> = runtime
                .dispatch(CoreCommand::LoadMessages {
                    account_jid: account_jid.clone(),
                    conversation_jid: conversation_jid.clone(),
                    before_timestamp_ms: Some(day_end_ms.saturating_add(1)),
                    before_id: None,
                    limit: 100,
                })
                .await
                .ok()
                .and_then(|v| serde_json::from_value::<Vec<MessageRecord>>(v).ok())
                .unwrap_or_default();

            let has_day_locally = loaded
                .iter()
                .any(|m| m.timestamp_ms >= day_start_ms && m.timestamp_ms <= day_end_ms);

            if !has_day_locally
                && runtime
                    .account(&account_jid)
                    .map(|s| s.is_connected())
                    .unwrap_or(false)
            {
                let start_iso = chrono::DateTime::from_timestamp_millis(day_start_ms)
                    .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
                let end_iso = chrono::DateTime::from_timestamp_millis(day_end_ms)
                    .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
                let (archive_jid, with) = if is_groupchat {
                    (Some(conversation_jid.clone()), None)
                } else {
                    (None, Some(conversation_jid.clone()))
                };
                let _ = runtime
                    .dispatch(CoreCommand::FetchMam {
                        account_jid: account_jid.clone(),
                        archive_jid: archive_jid.clone(),
                        with: with.clone(),
                        start: start_iso.clone(),
                        end: end_iso,
                        before: None,
                        after: None,
                        max: Some(50),
                    })
                    .await;
                drain_core_events(core_events, ui_tx);

                loaded = runtime
                    .dispatch(CoreCommand::LoadMessages {
                        account_jid: account_jid.clone(),
                        conversation_jid: conversation_jid.clone(),
                        before_timestamp_ms: Some(day_end_ms.saturating_add(1)),
                        before_id: None,
                        limit: 100,
                    })
                    .await
                    .ok()
                    .and_then(|v| serde_json::from_value::<Vec<MessageRecord>>(v).ok())
                    .unwrap_or_default();

                // If exact day was empty on server, try nearest messages on or after `start_iso`.
                if !loaded
                    .iter()
                    .any(|m| m.timestamp_ms >= day_start_ms && m.timestamp_ms <= day_end_ms)
                {
                    let _ = runtime
                        .dispatch(CoreCommand::FetchMam {
                            account_jid: account_jid.clone(),
                            archive_jid,
                            with,
                            start: start_iso,
                            end: None,
                            before: None,
                            after: None,
                            max: Some(50),
                        })
                        .await;
                    drain_core_events(core_events, ui_tx);
                    let window_end_ms = day_end_ms.saturating_add(30 * 86_400_000);
                    loaded = runtime
                        .dispatch(CoreCommand::LoadMessages {
                            account_jid: account_jid.clone(),
                            conversation_jid: conversation_jid.clone(),
                            before_timestamp_ms: Some(window_end_ms),
                            before_id: None,
                            limit: 200,
                        })
                        .await
                        .ok()
                        .and_then(|v| serde_json::from_value::<Vec<MessageRecord>>(v).ok())
                        .unwrap_or_default();
                    if !loaded.iter().any(|m| m.timestamp_ms >= day_start_ms) {
                        loaded = runtime
                            .dispatch(CoreCommand::LoadMessages {
                                account_jid: account_jid.clone(),
                                conversation_jid: conversation_jid.clone(),
                                before_timestamp_ms: None,
                                before_id: None,
                                limit: 200,
                            })
                            .await
                            .ok()
                            .and_then(|v| serde_json::from_value::<Vec<MessageRecord>>(v).ok())
                            .unwrap_or_default();
                    }
                }
            }

            let target_msg_id = loaded
                .iter()
                .find(|m| m.timestamp_ms >= day_start_ms && m.timestamp_ms <= day_end_ms)
                .or_else(|| loaded.iter().find(|m| m.timestamp_ms >= day_start_ms))
                .or_else(|| loaded.last())
                .map(|m| m.id.clone());

            let _ = ui_tx.send(UiMessage::DateJumpLoaded {
                account_jid,
                conversation_jid,
                messages: loaded,
                target_msg_id,
                date_label,
            });
        }

        ActorRequest::DiscoverAdminCommands {
            account_jid,
            request_gen,
        } => {
            let domain = account_jid
                .split('@')
                .nth(1)
                .unwrap_or("")
                .trim()
                .to_owned();
            if domain.is_empty() {
                let _ = ui_tx.send(UiMessage::AdminCommandsLoaded {
                    account_jid,
                    domain: String::new(),
                    is_admin: false,
                    commands: Vec::new(),
                    server_version: None,
                    uptime_secs: None,
                    error: Some("Invalid account domain".into()),
                    request_gen,
                });
                return;
            }
            let _guard = ActivityGuard::start(
                busy_counter,
                ui_tx,
                format!("Discovering admin commands on {domain}..."),
            );
            let iq_xml = format!(
                "<iq xmlns='jabber:client' type='get' to='{}' id='adm_disco'>\
                 <query xmlns='http://jabber.org/protocol/disco#items' node='http://jabber.org/protocol/commands'/>\
                 </iq>",
                escape_xml_attr(&domain)
            );
            let disco_res = runtime
                .dispatch(CoreCommand::SendRawIq {
                    account_jid: account_jid.clone(),
                    iq_xml,
                })
                .await;

            let mut commands = Vec::new();
            let mut is_admin = false;
            let mut err_msg: Option<String> = None;

            match disco_res {
                Ok(val) => {
                    if let Some(reply_xml) = val
                        .get("xml")
                        .or_else(|| val.get("replyXml"))
                        .and_then(|v| v.as_str())
                    {
                        if let Ok(el) = yakyu_xmpp::stanza::parse_stanza_xml(reply_xml) {
                            if let Ok(items) = yakyu_xmpp::stanza::iq::parse_disco_items(&el) {
                                for item in items {
                                    let Some(node) = item.node else {
                                        continue;
                                    };
                                    let is_xep133 = node.starts_with("http://jabber.org/protocol/admin#");
                                    let is_ejabberd_api = node.starts_with("api-commands/");
                                    if !is_xep133 && !is_ejabberd_api {
                                        continue;
                                    }
                                    if is_xep133 {
                                        is_admin = true;
                                    }
                                    let short = node
                                        .strip_prefix("api-commands/")
                                        .or_else(|| node.rsplit('#').next())
                                        .unwrap_or(&node);
                                    let category = categorize_admin_command(short).to_owned();
                                    let name = item.name.unwrap_or_else(|| short.to_owned());
                                    commands.push(TuiAdminCommand {
                                        node,
                                        name,
                                        category,
                                    });
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    err_msg = Some(sanitize_error_for_ui(&err.to_string()));
                }
            }

            // Best-effort server version (XEP-0092) & uptime (XEP-0012).
            let ver_iq = format!(
                "<iq xmlns='jabber:client' type='get' to='{}' id='adm_ver'>\
                 <query xmlns='jabber:iq:version'/></iq>",
                escape_xml_attr(&domain)
            );
            let server_version = runtime
                .dispatch(CoreCommand::SendRawIq {
                    account_jid: account_jid.clone(),
                    iq_xml: ver_iq,
                })
                .await
                .ok()
                .and_then(|v| {
                    v.get("xml")
                        .or_else(|| v.get("replyXml"))
                        .and_then(|s| s.as_str())
                        .map(str::to_owned)
                })
                .and_then(|xml| yakyu_xmpp::stanza::parse_stanza_xml(&xml).ok())
                .and_then(|el| {
                    let q = el.get_child("query", "jabber:iq:version")?;
                    let name = q.get_child("name", "jabber:iq:version").map(|e| e.text()).unwrap_or_default();
                    let ver = q.get_child("version", "jabber:iq:version").map(|e| e.text()).unwrap_or_default();
                    let combined = format!("{name} {ver}").trim().to_owned();
                    if combined.is_empty() { None } else { Some(combined) }
                });

            let uptime_secs = runtime
                .dispatch(CoreCommand::QueryLastActivity {
                    account_jid: account_jid.clone(),
                    target_jid: domain.clone(),
                })
                .await
                .ok()
                .and_then(|v| v.get("seconds").and_then(|s| s.as_u64()));

            let _ = ui_tx.send(UiMessage::AdminCommandsLoaded {
                account_jid,
                domain,
                is_admin,
                commands,
                server_version,
                uptime_secs,
                error: err_msg,
                request_gen,
            });
        }

        ActorRequest::ExecuteAdminCommand {
            account_jid,
            domain,
            node,
            action,
            session_id,
            form_values,
            request_gen,
        } => {
            let _guard = ActivityGuard::start(
                busy_counter,
                ui_tx,
                format!("Running admin command ({action})..."),
            );
            let sid_attr = session_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(|s| format!(" sessionid='{}'", escape_xml_attr(s)))
                .unwrap_or_default();
            let form_xml = if form_values.is_empty() {
                String::new()
            } else {
                let mut fields_xml = String::new();
                for (var, val) in &form_values {
                    fields_xml.push_str(&format!(
                        "<field var='{}'><value>{}</value></field>",
                        escape_xml_attr(var),
                        escape_xml_text(val.as_str())
                    ));
                }
                format!("<x xmlns='jabber:x:data' type='submit'>{fields_xml}</x>")
            };
            let iq_xml = format!(
                "<iq xmlns='jabber:client' type='set' to='{}' id='adm_exec'>\
                 <command xmlns='http://jabber.org/protocol/commands' node='{}' action='{}'{sid_attr}>{form_xml}</command>\
                 </iq>",
                escape_xml_attr(&domain),
                escape_xml_attr(&node),
                escape_xml_attr(&action),
            );
            match runtime
                .dispatch(CoreCommand::SendRawIq {
                    account_jid,
                    iq_xml,
                })
                .await
            {
                Ok(val) => {
                    if action == "cancel" {
                        // TUI already cleared `adm.session` synchronously on Esc; do NOT emit an
                        // uncorrelated `AdminSessionUpdated` that could wipe a newly launched command!
                        return;
                    }
                    let reply_xml = val
                        .get("xml")
                        .or_else(|| val.get("replyXml"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    match parse_tui_admin_session(reply_xml, &domain, &node, session_id.as_deref()) {
                        Some(session) => {
                            let _ = ui_tx.send(UiMessage::AdminSessionUpdated {
                                session: Some(session),
                                error: None,
                                request_gen,
                            });
                        }
                        None => {
                            let _ = ui_tx.send(UiMessage::AdminSessionUpdated {
                                session: None,
                                error: Some("Server returned invalid XEP-0050 command response".into()),
                                request_gen,
                            });
                        }
                    }
                }
                Err(err) => {
                    if action == "cancel" {
                        return;
                    }
                    let _ = ui_tx.send(UiMessage::AdminSessionUpdated {
                        session: None,
                        error: Some(sanitize_error_for_ui(&err.to_string())),
                        request_gen,
                    });
                }
            }
        }

        // Offload independent I/O tasks to spawned workers so XMPP pumping is never delayed!
        ActorRequest::Export {
            account_jid,
            filter,
            format,
            output_path,
        } => {
            let store = match runtime.account(&account_jid) {
                Ok(sess) => sess.store().clone(),
                Err(err) => {
                    let _ = ui_tx.send(UiMessage::Flash {
                        message: format!("Export failed: {err}"),
                        is_error: true,
                    });
                    return;
                }
            };
            let ui_tx = ui_tx.clone();
            let busy = busy_counter.clone();
            tokio::spawn(async move {
                let _guard = ActivityGuard::start(&busy, &ui_tx, "Exporting history...");
                if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    let _ = std::fs::create_dir_all(parent);
                }
                match export_messages_to_file(
                    store.as_ref(),
                    &account_jid,
                    &filter,
                    format,
                    &output_path,
                )
                .await
                {
                    Ok(summary) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!(
                                "Exported {} msgs ({}) -> {} (0600)",
                                summary.messages_exported,
                                format.as_str(),
                                output_path.display()
                            ),
                            is_error: false,
                        });
                    }
                    Err(err) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!("Export failed: {err}"),
                            is_error: true,
                        });
                    }
                }
            });
        }

        ActorRequest::PreviewImage {
            attachment,
            data_dir,
            max_w,
            max_h,
            protocol,
        } => {
            let ui_tx = ui_tx.clone();
            let busy = busy_counter.clone();
            tokio::spawn(async move {
                let _guard = ActivityGuard::start(&busy, &ui_tx, "Downloading image preview...");
                let cache_dir = media_cache_dir(&data_dir);
                let downloaded = match download_and_decrypt_attachment(
                    &attachment,
                    &cache_dir,
                    DEFAULT_MEDIA_MAX_BYTES,
                )
                .await
                {
                    Ok(d) => d,
                    Err(err) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!(
                                "Attachment download failed: {}",
                                sanitize_error_for_ui(&err.to_string())
                            ),
                            is_error: true,
                        });
                        return;
                    }
                };
                let preview_path = downloaded.path.clone();
                let rendered = tokio::task::spawn_blocking(move || {
                    let bytes = std::fs::read(&preview_path)
                        .map_err(|e| format!("Read cached attachment failed: {e}"))?;
                    let (lines, png_bytes, dims) = decode_and_render_preview_for_protocol(
                        &bytes, protocol, max_w, max_h, 1600,
                    )
                    .map_err(|e| e.to_string())?;
                    Ok::<_, String>((lines, dims, png_bytes))
                })
                .await
                .unwrap_or_else(|e| Err(format!("Image decode worker failed: {e}")));
                match rendered {
                    Ok((lines, (orig_width, orig_height), png_bytes)) => {
                        let _ = ui_tx.send(UiMessage::ImagePreviewReady(ImagePreviewPayload {
                            attachment,
                            filename: downloaded.filename,
                            local_path: downloaded.path,
                            orig_width,
                            orig_height,
                            bytes: downloaded.bytes,
                            decrypted_aesgcm: downloaded.decrypted_aesgcm,
                            from_cache: downloaded.from_cache,
                            lines,
                            png_bytes,
                        }));
                    }
                    Err(err) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!(
                                "Cannot preview '{}' ({err}) -- press o/Ctrl+O to open externally",
                                downloaded.filename
                            ),
                            is_error: true,
                        });
                    }
                }
            });
        }

        ActorRequest::OpenAttachment {
            attachment,
            data_dir,
        } => {
            let ui_tx = ui_tx.clone();
            let busy = busy_counter.clone();
            tokio::spawn(async move {
                let _guard = ActivityGuard::start(&busy, &ui_tx, "Downloading attachment...");
                let cache_dir = media_cache_dir(&data_dir);
                let downloaded = match download_and_decrypt_attachment(
                    &attachment,
                    &cache_dir,
                    DEFAULT_MEDIA_MAX_BYTES,
                )
                .await
                {
                    Ok(d) => d,
                    Err(err) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!(
                                "Attachment download failed: {}",
                                sanitize_error_for_ui(&err.to_string())
                            ),
                            is_error: true,
                        });
                        return;
                    }
                };
                match open_in_system_viewer(&downloaded.path) {
                    Ok(()) => {
                        let enc = if downloaded.decrypted_aesgcm {
                            " [E2EE decrypted]"
                        } else {
                            ""
                        };
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!("Opened {}{enc} in system viewer", downloaded.filename),
                            is_error: false,
                        });
                    }
                    Err(err) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!("Failed to open viewer: {err}"),
                            is_error: true,
                        });
                    }
                }
            });
        }

        ActorRequest::SaveAttachment {
            attachment,
            data_dir,
        } => {
            let ui_tx = ui_tx.clone();
            let busy = busy_counter.clone();
            tokio::spawn(async move {
                let _guard = ActivityGuard::start(&busy, &ui_tx, "Saving attachment...");
                match save_attachment_to_downloads(&attachment, &data_dir, DEFAULT_MEDIA_MAX_BYTES)
                    .await
                {
                    Ok(saved) => {
                        let enc = if saved.decrypted_aesgcm {
                            " (decrypted)"
                        } else {
                            ""
                        };
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!("Saved{enc} to {}", saved.path.display()),
                            is_error: false,
                        });
                    }
                    Err(err) => {
                        let _ = ui_tx.send(UiMessage::Flash {
                            message: format!(
                                "Save attachment failed: {}",
                                sanitize_error_for_ui(&err.to_string())
                            ),
                            is_error: true,
                        });
                    }
                }
            });
        }

        ActorRequest::CopyText { text, label } => {
            // P2-12: Emit OSC 52 on the TUI render thread (capped at 100 KiB) so it never races stdout.
            if let Some(osc52) = format_osc52_sequence(&text) {
                let _ = ui_tx.send(UiMessage::EmitOsc52(osc52));
            }
            let ui_tx = ui_tx.clone();
            tokio::task::spawn_blocking(move || {
                let _ = copy_text_to_os_clipboard(&text);
                let _ = ui_tx.send(UiMessage::Flash {
                    message: format!("Copied {label} to clipboard"),
                    is_error: false,
                });
            });
        }

        ActorRequest::Shutdown => {}
    }
}

fn short_fp_ascii(fp: &str) -> String {
    let char_count = fp.chars().count();
    if char_count <= 16 {
        fp.to_owned()
    } else {
        let head: String = fp.chars().take(8).collect();
        let tail: String = fp.chars().skip(char_count - 8).collect();
        format!("{head}..{tail}")
    }
}

fn account_allows_loopback_upload(cfg: &AccountConfig) -> bool {
    let domain = cfg.jid.split('@').nth(1).unwrap_or(&cfg.jid);
    let host = cfg
        .host_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(domain);
    let trimmed = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    trimmed == "localhost"
        || trimmed.ends_with(".localhost")
        || trimmed
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn expand_tilde(path: &std::path::Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    path.to_path_buf()
}

fn guess_mime(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".mp4") {
        "video/mp4"
    } else if lower.ends_with(".ogg") || lower.ends_with(".opus") {
        "audio/ogg"
    } else if lower.ends_with(".txt") || lower.ends_with(".md") {
        "text/plain"
    } else if lower.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

fn escape_xml_attr(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn escape_xml_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn categorize_admin_command(cmd: &str) -> &'static str {
    match cmd {
        "add-user"
        | "delete-user"
        | "disable-user"
        | "reenable-user"
        | "end-user-session"
        | "change-user-password"
        | "get-user-roster"
        | "get-user-lastlogin"
        | "user-stats"
        | "get-user-statistics"
        | "get-registered-users-list"
        | "get-online-users-list"
        | "ban_account"
        | "unban_account"
        | "registered_users" => "user",
        "get-online-users-num"
        | "get-registered-users-num"
        | "num-active-users"
        | "server-stats"
        | "stats"
        | "status"
        | "uptime" => "stats",
        "announce"
        | "set-motd"
        | "edit-motd"
        | "delete-motd"
        | "set-welcome"
        | "delete-welcome" => "announce",
        _ => "other",
    }
}

fn parse_tui_admin_session(
    reply_xml: &str,
    domain: &str,
    node: &str,
    fallback_sid: Option<&str>,
) -> Option<TuiAdminSession> {
    const NS_COMMANDS: &str = "http://jabber.org/protocol/commands";
    const NS_DATA_FORMS: &str = "jabber:x:data";
    let el = yakyu_xmpp::stanza::parse_stanza_xml(reply_xml).ok()?;
    let cmd = el.get_child("command", NS_COMMANDS)?;
    let session_id = cmd
        .attr("sessionid")
        .or(fallback_sid)
        .unwrap_or("")
        .to_owned();
    let status = cmd.attr("status").unwrap_or("completed").to_owned();
    let actions = cmd
        .get_child("actions", NS_COMMANDS)
        .map(|a| a.children().map(|c| c.name().to_owned()).collect())
        .unwrap_or_default();
    let note = cmd.get_child("note", NS_COMMANDS).map(|n| {
        (
            n.attr("type").unwrap_or("info").to_owned(),
            n.text().trim().to_owned(),
        )
    });
    let mut form_title = None;
    let mut form_instructions = None;
    let mut fields = Vec::new();
    if let Some(form) = cmd.get_child("x", NS_DATA_FORMS) {
        form_title = form
            .get_child("title", NS_DATA_FORMS)
            .map(|t| t.text().trim().to_owned())
            .filter(|s| !s.is_empty());
        form_instructions = form
            .get_child("instructions", NS_DATA_FORMS)
            .map(|t| t.text().trim().to_owned())
            .filter(|s| !s.is_empty());
        for f in form.children().filter(|c| c.name() == "field") {
            let var = f.attr("var").unwrap_or("").to_owned();
            let field_type = f.attr("type").unwrap_or("text-single").to_owned();
            let label = f
                .attr("label")
                .filter(|s| !s.is_empty())
                .unwrap_or(if var.is_empty() { "Info" } else { var.as_str() })
                .to_owned();
            let required = f.get_child("required", NS_DATA_FORMS).is_some();
            let values: Vec<String> = f
                .children()
                .filter(|c| c.name() == "value")
                .map(|v| v.text())
                .collect();
            let options: Vec<(String, String)> = f
                .children()
                .filter(|c| c.name() == "option")
                .filter_map(|o| {
                    let v = o.get_child("value", NS_DATA_FORMS)?.text();
                    let l = o.attr("label").unwrap_or(&v).to_owned();
                    Some((l, v))
                })
                .collect();
            fields.push(TuiAdminFormField {
                var,
                label,
                field_type,
                value: values.join(", "),
                required,
                options,
            });
        }
    }
    Some(TuiAdminSession {
        domain: domain.to_owned(),
        node: node.to_owned(),
        session_id,
        status,
        note,
        form_title,
        form_instructions,
        fields,
        actions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_error_for_ui_strips_rustls_docs_urls_and_newlines() {
        let raw = "TLS error: \x1b[31minvalid\x1b[0m \x1b]52;c;AAAA\x07\u{202e}peer certificate: UnknownIssuer\n(see https://docs.rs/rustls/latest/rustls/enum.Error.html for more details)";
        let clean = sanitize_error_for_ui(raw);
        assert!(!clean.contains("https://docs.rs/"));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202e}'));
        assert!(clean.contains("UnknownIssuer"));
    }

    #[test]
    fn tui_admin_form_field_and_execute_admin_command_debug_redact_secrets() {
        let secret_field = TuiAdminFormField {
            var: "password".into(),
            label: "New Password".into(),
            field_type: "text-private".into(),
            value: "hunter2-super-secret".into(),
            required: true,
            options: Vec::new(),
        };
        let secret_dbg = format!("{secret_field:?}");
        assert!(!secret_dbg.contains("hunter2-super-secret"));
        assert!(secret_dbg.contains("<redacted>"));

        let public_field = TuiAdminFormField {
            var: "accountjid".into(),
            label: "Account JID".into(),
            field_type: "jid-single".into(),
            value: "bob@example.com".into(),
            required: true,
            options: Vec::new(),
        };
        let public_dbg = format!("{public_field:?}");
        assert!(public_dbg.contains("bob@example.com"));

        let req = ActorRequest::ExecuteAdminCommand {
            account_jid: "admin@example.com".into(),
            domain: "example.com".into(),
            node: "http://jabber.org/protocol/admin#change-user-password".into(),
            action: "execute".into(),
            session_id: Some("sid-1".into()),
            form_values: vec![(
                "password".into(),
                ZeroizingString::from("admin-secret-pw-99".to_string()),
            )],
            request_gen: 1,
        };
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("admin-secret-pw-99"));
        assert!(req_dbg.contains("<redacted>"));
    }

    #[test]
    fn short_fp_ascii_is_char_safe_on_multibyte_cjk() {
        let cjk = "这是一个非常长的中文指纹测试字符串超过十六个字符";
        let out = short_fp_ascii(cjk);
        assert_eq!(out.chars().count(), 18); // 8 + ".." + 8
        assert!(out.contains(".."));
    }

    #[test]
    fn actor_request_debug_redacts_room_passwords() {
        let req = ActorRequest::JoinRoom {
            account_jid: "alice@example.com".into(),
            room_jid: "secret@muc.example.com".into(),
            nick: Some("alice".into()),
            password: Some(ZeroizingString::from("top-secret-room-pw".to_string())),
            save_bookmark: true,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("top-secret-room-pw"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn keepalive_timeout_schedules_reconnect_even_after_buffered_disconnect_flips_connected_false() {
        // 1. Account was connected, buffered `XmppEvent::Disconnected` already transitioned
        //    `is_connected()` to `false`: must NOT double-drop, MUST still schedule reconnect!
        let decision = decide_keepalive_timeout_recovery(true, false, false, true);
        assert_eq!(decision, Some((false, "Disconnected from server")));

        let (ui_tx, mut ui_rx) = mpsc::unbounded_channel();
        let mut reconnect_states: HashMap<String, ReconnectState> = HashMap::new();
        reconnect_states.insert(
            "alice@example.com".into(),
            ReconnectState {
                enabled: true,
                backoff_secs: 1,
                next_attempt: None,
            },
        );
        if let Some((needs_drop, reason)) = decision {
            assert!(!needs_drop);
            schedule_reconnect("alice@example.com", &mut reconnect_states, &ui_tx, reason);
        }
        assert!(
            reconnect_states["alice@example.com"].next_attempt.is_some(),
            "reconnect must be scheduled when buffered disconnect flipped is_connected() false"
        );
        let first_ev = ui_rx.try_recv().expect("ConnectionChanged::Reconnecting emitted");
        assert!(matches!(
            first_ev,
            UiMessage::CoreEvent(CoreEvent::ConnectionChanged {
                status: ConnectionStatus::Reconnecting,
                ..
            })
        ));
        let flash_ev = ui_rx.try_recv().expect("Flash notice emitted");
        assert!(matches!(
            flash_ev,
            UiMessage::Flash { ref message, is_error: true }
                if message.contains("Disconnected from server")
        ));

        // 2. Buffered `Err` transitioned `is_connected()` to `false` without explicit Disconnected event:
        assert_eq!(
            decide_keepalive_timeout_recovery(true, false, false, false),
            Some((false, "Keepalive ping timed out"))
        );

        // 3. Socket still marked connected after ping timeout: must drop AND schedule reconnect.
        assert_eq!(
            decide_keepalive_timeout_recovery(true, false, true, false),
            Some((true, "Keepalive ping timed out"))
        );

        // 4. Buffered pong/SM-ack proved stream alive: no drop, no reconnect.
        assert_eq!(decide_keepalive_timeout_recovery(true, true, true, false), None);

        // 5. Already disconnected before check: no-op.
        assert_eq!(decide_keepalive_timeout_recovery(false, false, false, false), None);
    }

    #[test]
    fn fatal_security_and_auth_errors_stop_auto_reconnect_while_transport_errors_retry() {
        let auth_refused =
            yakyu_core::CoreError::Xmpp(yakyu_xmpp::XmppError::AuthRefused("bad password".into()));
        let fast_proof_failed = yakyu_core::CoreError::Xmpp(
            yakyu_xmpp::XmppError::FastServerProofFailed("mismatch".into()),
        );
        let conn_policy = yakyu_core::CoreError::Xmpp(
            yakyu_xmpp::XmppError::ConnectionPolicy("minimum TLS level not met".into()),
        );
        let transient_transport =
            yakyu_core::CoreError::Xmpp(yakyu_xmpp::XmppError::Transport("reset by peer".into()));
        let transient_timeout =
            yakyu_core::CoreError::Xmpp(yakyu_xmpp::XmppError::Timeout("timed out".into()));

        assert!(should_disable_reconnect_on_error(&auth_refused));
        assert!(should_disable_reconnect_on_error(&fast_proof_failed));
        assert!(should_disable_reconnect_on_error(&conn_policy));
        assert!(!should_disable_reconnect_on_error(&transient_transport));
        assert!(!should_disable_reconnect_on_error(&transient_timeout));

        assert!(is_transport_or_timeout_bootstrap_error(&transient_transport));
        assert!(is_transport_or_timeout_bootstrap_error(&transient_timeout));
        assert!(is_transport_or_timeout_bootstrap_error(
            &yakyu_core::CoreError::NotConnected("alice@example.com".into())
        ));
        assert!(!is_transport_or_timeout_bootstrap_error(
            &yakyu_core::CoreError::InvalidArgument("bad".into())
        ));
    }
}

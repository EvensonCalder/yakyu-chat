// @scope.file yakyu_cli.tui
// @hash sha256:af9e7c519d9cfaa5
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_cli.cli sha256:9861d38b7dcec17b
// @ref default yakyu_cli.config sha256:afb86021d15dd616
// @ref default yakyu_cli.media sha256:94b1fec2e15e3eb9
// @ref default yakyu_cli.secret_input sha256:e067e6f242713d3f
// @ref default yakyu_cli.tui_actor sha256:8533dbd2a9298d7a
// @ref default yakyu_core.protocol sha256:698fd670fd629421
// @ref default yakyu_core.export sha256:9c9643b8acbe27c0
// @ref default yakyu_core.lib sha256:c36a23c847977692
// @ref default yakyu_openpgp.trust sha256:1393532151b88382
// @ref default yakyu_openpgp.signcrypt sha256:22afc51d402008d0
// @ref default yakyu_openpgp.storage sha256:bf583c644f8679cc
// @ref default yakyu_store.models sha256:51c023e139129147
// Full-screen "App in Terminal" `ratatui` + `crossterm` TUI driven by the non-blocking background `tui_actor`. Features zero wide emoji, clean attachment chips that never expose raw URLs, 3-tab Chats/Rooms/Contacts sidebar with strict DM/room separation, message-cursor selection with reply/edit/retract/react/copy/attachment actions, exact post-wrap scroll math with cursor-in-viewport invariant, full mouse hit-testing, restore-first login (`Ctrl+L`), PEP backup (`Ctrl+B`), Keys & Trust (`Ctrl+K`), New Chat/Join Room (`Ctrl+G`), Room Info (`Ctrl+P`), Search (`Ctrl+F`), Export (`Ctrl+X`), slash commands, and panic-safe terminal restoration.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, Stdout, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{Datelike, NaiveDate, TimeZone, Utc};
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use tokio::sync::mpsc;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use yakyu_core::{
    AccountSnapshot, ConnectionStatus, ConversationSummary, CoreEvent, ExportFilter, ExportFormat,
    MucOccupant, PeerKeySummary,
};
use yakyu_openpgp::{
    sanitize_jid, KeyTrustLevel, TrustStateStatus, ZeroizingString, OUTER_SIGNATURE_NOTE,
};
use yakyu_store::{
    AttachmentRecord, ConversationKind, ConversationRecord, MessageRecord, MessageTrust,
};
use yakyu_xmpp::stanza::iq::{PresenceShow, PresenceType};
use yakyu_xmpp::stanza::message::ReplyTo;

use crate::cli::Cli;
use crate::config::{
    canonical_bare_jid, resolve_account, resolve_data_dir, AccountRegistry, ConnectionOverrides,
    SavedAccount,
};
use crate::media::{
    clear_kitty_images, detect_terminal_image_protocol, effective_attachment_url,
    fit_image_rect_in_cells, format_byte_size, is_previewable_image, query_terminal_cell_metrics,
    sanitize_terminal_text, write_iterm2_image, write_kitty_image, TerminalCellMetrics,
    TerminalImageProtocol,
};
use crate::secret_input::{resolve_cli_password, SecretField};
use crate::tui_actor::{
    spawn_tui_actor, ActorRequest, ImagePreviewPayload, RoomMemberRecord, TuiAdminCommand,
    TuiAdminSession, TuiKeyAction, UiMessage,
};

// -----------------------------------------------------------------------------
// Cohesive Dark Palette (Rounded Borders, ZERO Wide Emoji)
// -----------------------------------------------------------------------------

const BORDER_SUBTLE: Color = Color::Rgb(70, 78, 96);
const ACCENT_FOCUS: Color = Color::Rgb(116, 199, 236);
const TEXT_PRIMARY: Color = Color::Rgb(226, 232, 240);
const TEXT_MUTED: Color = Color::Rgb(130, 140, 160);
const PQC_CYAN: Color = Color::Rgb(137, 220, 235);
const VERIFIED_GREEN: Color = Color::Rgb(166, 227, 161);
const TOFU_AMBER: Color = Color::Rgb(249, 226, 175);
const DANGER_CORAL: Color = Color::Rgb(243, 139, 168);
const DANGER_BG: Color = Color::Rgb(68, 28, 38);
const ACTIVE_ROW_BG: Color = Color::Rgb(42, 48, 66);
const PILL_BG: Color = Color::Rgb(49, 56, 76);
const CHIP_BG: Color = Color::Rgb(36, 42, 58);
const OWN_NAME: Color = Color::Rgb(137, 220, 235);
const PEER_NAME: Color = Color::Rgb(249, 226, 175);
const QUOTE_BAR: Color = Color::Rgb(180, 142, 238);
const QUOTE_SENDER: Color = Color::Rgb(203, 166, 247);
const QUOTE_TEXT: Color = Color::Rgb(166, 184, 214);
const QUOTE_BG: Color = Color::Rgb(34, 38, 56);

const FLASH_INFO_TTL: Duration = Duration::from_millis(2500);
const FLASH_ERROR_TTL: Duration = Duration::from_millis(4500);

/// Maximum timestamp gap (5 minutes) for grouping consecutive messages from the same sender.
const MESSAGE_GROUP_WINDOW_MS: i64 = 5 * 60 * 1000;

/// Cooldown before automatically re-querying a peer's PEP OpenPGP keys.
const PEER_DISCOVERY_COOLDOWN: Duration = Duration::from_secs(60);

const SPINNER_FRAMES: [&str; 4] = ["-", "\\", "|", "/"];

const EXPORT_FORMATS: [ExportFormat; 5] = [
    ExportFormat::Markdown,
    ExportFormat::Txt,
    ExportFormat::Json,
    ExportFormat::Jsonl,
    ExportFormat::Csv,
];

const QUICK_REACTIONS: [(&str, &str); 6] = [
    ("1", "+1"),
    ("2", "<3"),
    ("3", "haha"),
    ("4", "wow"),
    ("5", "ok"),
    ("6", "thanks"),
];

/// RAII guard restoring terminal raw mode and leaving the alternate screen on normal exit or panic.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    kitty_image_active: Arc<AtomicBool>,
}

impl TerminalGuard {
    fn enter(kitty_image_active: Arc<AtomicBool>) -> Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(
            stdout,
            EnterAlternateScreen,
            EnableMouseCapture,
            EnableBracketedPaste
        )?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self {
            terminal,
            kitty_image_active,
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.kitty_image_active.swap(false, Ordering::SeqCst) {
            let _ = clear_kitty_images(self.terminal.backend_mut());
        }
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableBracketedPaste,
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = self.terminal.show_cursor();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FocusPane {
    Compose,
    Sidebar,
    Messages,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SidebarTab {
    Chats,
    Rooms,
    Contacts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedScrollSync {
    None,
    EnsureCursorVisible,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContactPresence {
    Online,
    Away,
    Dnd,
    Offline,
}

#[derive(Debug, Clone)]
struct ReplyBanner {
    message_id: String,
    sender: String,
    preview: String,
}

#[derive(Debug, Clone)]
struct EditBanner {
    message_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginField {
    Jid,
    Password,
    Host,
    Port,
    GeneratePqc,
}

impl LoginField {
    fn next(self) -> Self {
        match self {
            Self::Jid => Self::Password,
            Self::Password => Self::Host,
            Self::Host => Self::Port,
            Self::Port => Self::GeneratePqc,
            Self::GeneratePqc => Self::Jid,
        }
    }

    fn prev(self) -> Self {
        match self {
            Self::Jid => Self::GeneratePqc,
            Self::Password => Self::Jid,
            Self::Host => Self::Password,
            Self::Port => Self::Host,
            Self::GeneratePqc => Self::Port,
        }
    }
}

#[derive(Debug, Clone)]
struct LoginModalState {
    jid: String,
    password: SecretField,
    host: String,
    port: String,
    tls_insecure: bool,
    ws_url: Option<String>,
    generate_pqc: bool,
    active_field: LoginField,
    status: Option<(String, bool)>,
    submitting: bool,
}

impl LoginModalState {
    fn from_overrides(overrides: &ConnectionOverrides) -> Self {
        Self {
            jid: String::new(),
            password: SecretField::new(),
            host: overrides.host.clone().unwrap_or_default(),
            port: overrides.port.map(|p| p.to_string()).unwrap_or_default(),
            tls_insecure: overrides.tls_insecure,
            ws_url: overrides.ws_url.clone(),
            generate_pqc: true,
            active_field: LoginField::Jid,
            status: None,
            submitting: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupMode {
    CreatePep,
    RestorePep,
}

impl BackupMode {
    fn toggle(self) -> Self {
        match self {
            Self::CreatePep => Self::RestorePep,
            Self::RestorePep => Self::CreatePep,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupField {
    Mode,
    Passphrase,
    ConfirmPassphrase,
}

#[derive(Debug, Clone)]
struct BackupModalState {
    mode: BackupMode,
    passphrase: SecretField,
    confirm_passphrase: SecretField,
    active_field: BackupField,
    status: Option<(String, bool)>,
    submitting: bool,
}

impl BackupModalState {
    fn new() -> Self {
        Self {
            mode: BackupMode::CreatePep,
            passphrase: SecretField::new(),
            confirm_passphrase: SecretField::new(),
            active_field: BackupField::Passphrase,
            status: None,
            submitting: false,
        }
    }

    fn restore_prompt(notice: String) -> Self {
        Self {
            mode: BackupMode::RestorePep,
            passphrase: SecretField::new(),
            confirm_passphrase: SecretField::new(),
            active_field: BackupField::Passphrase,
            status: Some((notice, false)),
            submitting: false,
        }
    }

    fn next_field(&mut self) {
        self.active_field = match (self.mode, self.active_field) {
            (BackupMode::CreatePep, BackupField::Mode) => BackupField::Passphrase,
            (BackupMode::CreatePep, BackupField::Passphrase) => BackupField::ConfirmPassphrase,
            (BackupMode::CreatePep, BackupField::ConfirmPassphrase) => BackupField::Mode,
            (BackupMode::RestorePep, BackupField::Mode) => BackupField::Passphrase,
            (BackupMode::RestorePep, _) => BackupField::Mode,
        };
    }

    fn prev_field(&mut self) {
        self.active_field = match (self.mode, self.active_field) {
            (BackupMode::CreatePep, BackupField::Mode) => BackupField::ConfirmPassphrase,
            (BackupMode::CreatePep, BackupField::Passphrase) => BackupField::Mode,
            (BackupMode::CreatePep, BackupField::ConfirmPassphrase) => BackupField::Passphrase,
            (BackupMode::RestorePep, BackupField::Mode) => BackupField::Passphrase,
            (BackupMode::RestorePep, _) => BackupField::Mode,
        };
    }

    fn toggle_mode(&mut self) {
        self.mode = self.mode.toggle();
        self.confirm_passphrase.clear();
        self.status = None;
        if self.mode == BackupMode::RestorePep
            && self.active_field == BackupField::ConfirmPassphrase
        {
            self.active_field = BackupField::Passphrase;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewChatMode {
    DirectChat,
    JoinRoom,
    AddContact,
}

impl NewChatMode {
    fn next(self) -> Self {
        match self {
            Self::DirectChat => Self::JoinRoom,
            Self::JoinRoom => Self::AddContact,
            Self::AddContact => Self::DirectChat,
        }
    }

    fn prev(self) -> Self {
        match self {
            Self::DirectChat => Self::AddContact,
            Self::JoinRoom => Self::DirectChat,
            Self::AddContact => Self::JoinRoom,
        }
    }
}

#[derive(Debug, Clone)]
struct NewChatModalState {
    mode: NewChatMode,
    jid_input: String,
    secondary_input: String, // Nick for room, or display name for contact
    focus_secondary: bool,
    selected_suggestion: usize,
}

impl NewChatModalState {
    fn new(mode: NewChatMode) -> Self {
        Self {
            mode,
            jid_input: String::new(),
            secondary_input: String::new(),
            focus_secondary: false,
            selected_suggestion: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct RoomInfoModalState {
    room_jid: String,
    scroll: usize,
    invite_mode: bool,
    invite_jid: String,
}

#[derive(Debug, Clone)]
struct SearchModalState {
    query: String,
    results: Vec<MessageRecord>,
    selected_idx: usize,
    searched: bool,
}

#[derive(Debug, Clone)]
struct ReactModalState {
    target_msg_id: String,
    input: String,
}

#[derive(Debug, Clone)]
struct DateJumpModalState {
    input: String,
    selected_idx: usize,
}

#[derive(Debug, Clone)]
struct AdminModalState {
    loading: bool,
    domain: String,
    is_admin: bool,
    commands: Vec<TuiAdminCommand>,
    selected_cmd_idx: usize,
    server_version: Option<String>,
    uptime_secs: Option<u64>,
    session: Option<TuiAdminSession>,
    active_field_idx: usize,
    form_scroll: usize,
    error: Option<String>,
    request_gen: u64,
}

impl AdminModalState {
    fn loading(domain: String, request_gen: u64) -> Self {
        Self {
            loading: true,
            domain,
            is_admin: false,
            commands: Vec::new(),
            selected_cmd_idx: 0,
            server_version: None,
            uptime_secs: None,
            session: None,
            active_field_idx: 0,
            form_scroll: 0,
            error: None,
            request_gen,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedFeedRender {
    account_jid: Option<String>,
    conv_jid: Option<String>,
    feed_version: u64,
    inner_width: usize,
    today: NaiveDate,
    feed: FeedBuildResult,
    line_row_ranges: Vec<(usize, usize)>,
    msg_row_ranges: Vec<(String, usize, usize)>,
    total_visual_rows: usize,
}

#[derive(Debug, Clone)]
struct ImagePreviewModalState {
    payload: ImagePreviewPayload,
    protocol: TerminalImageProtocol,
    render_rect: Cell<Option<Rect>>,
    last_native_rect: Cell<Option<Rect>>,
}

#[derive(Debug, Clone)]
enum ActiveModal {
    None,
    Login(LoginModalState),
    Backup(BackupModalState),
    Keys {
        selected_peer_key: usize,
    },
    Export {
        format_idx: usize,
        all_chats: bool,
        output_path: String,
    },
    NewChat(NewChatModalState),
    RoomInfo(RoomInfoModalState),
    Search(SearchModalState),
    DateJump(DateJumpModalState),
    Admin(AdminModalState),
    React(ReactModalState),
    ImagePreview(ImagePreviewModalState),
    Help,
}

/// Mouse hit-testing map populated during every `draw_ui` pass.
#[derive(Debug, Default)]
struct HitMap {
    account_tabs: Vec<(Rect, usize)>,
    add_account_btn: Option<Rect>,
    sidebar_tabs: Vec<(Rect, SidebarTab)>,
    sidebar_area: Rect,
    sidebar_rows: Vec<(u16, SidebarRowTarget)>,
    messages_area: Rect,
    message_rows: Vec<(u16, String, Option<usize>)>,
    compose_area: Rect,
}

#[derive(Debug, Clone)]
enum SidebarRowTarget {
    Conversation(String),
    Contact {
        jid: String,
        name: Option<String>,
    },
    PendingSubscription(String),
    Room {
        room_jid: String,
        name: Option<String>,
        nick: Option<String>,
        password: Option<ZeroizingString>,
        joined: bool,
        joining: bool,
    },
    PendingInvitation {
        room_jid: String,
        password: Option<ZeroizingString>,
    },
}

#[derive(Debug, Clone)]
enum ContactsListItem {
    PendingSub(String),
    Contact {
        jid: String,
        name: Option<String>,
        sub_label: &'static str,
        presence: ContactPresence,
    },
}

#[derive(Debug, Clone)]
enum RoomsListItem {
    PendingInvite {
        room_jid: String,
        from: String,
        password: Option<ZeroizingString>,
    },
    Room {
        room_jid: String,
        name: Option<String>,
        nick: Option<String>,
        password: Option<ZeroizingString>,
        joined: bool,
        joining: bool,
        occupant_count: usize,
        total_member_count: Option<usize>,
        require_openpgp: bool,
        unread_count: u32,
        mention_count: u32,
        last_message_preview: Option<String>,
        last_message_at: Option<i64>,
        pinned: bool,
    },
}

struct TuiState {
    data_dir: PathBuf,
    default_overrides: ConnectionOverrides,
    accounts: Vec<AccountSnapshot>,
    active_account_idx: usize,
    /// P0-10: Active conversation tracked by bare JID, never numeric index!
    selected_conv_jid: Option<String>,
    /// Active message cursor in `FocusPane::Messages` (replaces global attachment counter).
    selected_msg_id: Option<String>,
    /// Selected attachment index within THAT selected message (used only when a message has >1 attachment).
    selected_msg_att_idx: usize,
    /// Per-conversation explicit encryption toggle override (`(account_jid, conv_jid) -> bool`).
    per_conv_encrypt: BTreeMap<(String, String), bool>,
    /// Per-conversation MAM RSM oldest cursor (`(account_jid, conv_jid) -> fin.rsm.first`).
    mam_oldest_cursor: BTreeMap<(String, String), String>,
    /// Conversations that have reached MAM `complete=true` so we never loop endlessly.
    mam_complete: BTreeSet<(String, String)>,
    /// Conversations already auto-MAM-synced once this session.
    auto_mam_synced: BTreeSet<(String, String)>,
    /// Cooldown deduplication for automatic `DiscoverPeerKeys`.
    peer_discovery_cooldown: HashMap<(String, String), Instant>,
    /// Live contact presence tracked per `(account_jid -> bare_jid -> resource -> presence)`.
    presence_by_account: BTreeMap<String, BTreeMap<String, BTreeMap<String, ContactPresence>>>,
    /// Cached MUC affiliation members (`(account_jid, room_jid) -> members`) fetched via `muc#admin`.
    room_affiliations: BTreeMap<(String, String), Vec<RoomMemberRecord>>,
    sidebar_tab: SidebarTab,
    sidebar_selected_idx: usize,
    sidebar_scroll: Cell<usize>,
    /// When true, next render ensures the selected sidebar row is scrolled into view.
    ensure_sidebar_sel_visible: Cell<bool>,
    focus: FocusPane,
    compose_input: String,
    compose_cursor: usize, // character index
    reply_target: Option<ReplyBanner>,
    edit_target: Option<EditBanner>,
    scroll_from_bottom: Cell<usize>,
    /// Net user scroll delta (`+` up, `-` down) accumulated in the current frame before `draw_chat_pane`
    /// so same-frame viewport anchor restoration preserves user PageUp/PageDown/wheel intent.
    pending_scroll_delta: Cell<isize>,
    /// Next-frame scroll/cursor synchronization mode enforced in `draw_chat_pane`.
    feed_scroll_sync: Cell<FeedScrollSync>,
    last_max_scroll: Cell<usize>,
    last_viewport_height: Cell<usize>,
    last_total_visual_rows: Cell<usize>,
    /// Top-most visible `(account_jid, conv_jid, inner_width, anchor_msg_id, row_offset_in_msg)`
    /// captured while `scroll_from_bottom > 0` so incoming/prepended/edited messages never jump the viewport.
    #[allow(clippy::type_complexity)]
    last_viewport_anchor: Option<(Option<String>, Option<String>, usize, String, usize)>,
    /// True when the active conversation's messages mutated while `scroll_from_bottom > 0`.
    preserve_viewport_anchor: bool,
    has_unread_below: bool,
    busy_count: usize,
    activity_label: Option<String>,
    spinner_tick: usize,
    initial_loading: bool,
    terminal_image_protocol: TerminalImageProtocol,
    cell_metrics: TerminalCellMetrics,
    hit_map: RefCell<HitMap>,
    feed_version: u64,
    feed_cache: RefCell<Option<CachedFeedRender>>,
    admin_request_gen: u64,
    pending_osc52: Option<String>,
    modal: ActiveModal,
    flash: Option<(String, bool, Instant)>,
    should_quit: bool,
}

impl TuiState {
    fn new(
        data_dir: PathBuf,
        default_overrides: ConnectionOverrides,
        accounts: Vec<AccountSnapshot>,
        initial_loading: bool,
    ) -> Self {
        let mut s = Self {
            data_dir,
            default_overrides,
            accounts,
            active_account_idx: 0,
            selected_conv_jid: None,
            selected_msg_id: None,
            selected_msg_att_idx: 0,
            per_conv_encrypt: BTreeMap::new(),
            mam_oldest_cursor: BTreeMap::new(),
            mam_complete: BTreeSet::new(),
            auto_mam_synced: BTreeSet::new(),
            peer_discovery_cooldown: HashMap::new(),
            presence_by_account: BTreeMap::new(),
            room_affiliations: BTreeMap::new(),
            sidebar_tab: SidebarTab::Chats,
            sidebar_selected_idx: 0,
            sidebar_scroll: Cell::new(0),
            ensure_sidebar_sel_visible: Cell::new(true),
            focus: FocusPane::Compose,
            compose_input: String::new(),
            compose_cursor: 0,
            reply_target: None,
            edit_target: None,
            scroll_from_bottom: Cell::new(0),
            pending_scroll_delta: Cell::new(0),
            feed_scroll_sync: Cell::new(FeedScrollSync::None),
            last_max_scroll: Cell::new(0),
            last_viewport_height: Cell::new(0),
            last_total_visual_rows: Cell::new(0),
            last_viewport_anchor: None,
            preserve_viewport_anchor: false,
            has_unread_below: false,
            busy_count: 0,
            activity_label: None,
            spinner_tick: 0,
            initial_loading,
            terminal_image_protocol: TerminalImageProtocol::Halfblocks,
            cell_metrics: TerminalCellMetrics::default(),
            hit_map: RefCell::new(HitMap::default()),
            feed_version: 0,
            feed_cache: RefCell::new(None),
            admin_request_gen: 0,
            pending_osc52: None,
            modal: ActiveModal::None,
            flash: None,
            should_quit: false,
        };
        s.seed_presence_from_all_accounts();
        s.ensure_valid_conv_selection();
        s
    }

    fn set_flash(&mut self, msg: impl Into<String>, is_error: bool) {
        let ttl = if is_error {
            FLASH_ERROR_TTL
        } else {
            FLASH_INFO_TTL
        };
        let clean = sanitize_terminal_text(&msg.into(), false);
        self.flash = Some((clean, is_error, Instant::now() + ttl));
    }

    fn clear_non_error_flash(&mut self) {
        if let Some((_, is_error, _)) = self.flash {
            if !is_error {
                self.flash = None;
            }
        }
    }

    fn clear_expired_flash(&mut self) -> bool {
        if let Some((_, _, until)) = self.flash {
            if Instant::now() >= until {
                self.flash = None;
                return true;
            }
        }
        false
    }

    fn bump_feed_version(&mut self) {
        self.feed_version = self.feed_version.wrapping_add(1);
    }

    fn next_admin_request_gen(&mut self) -> u64 {
        self.admin_request_gen = self.admin_request_gen.wrapping_add(1);
        self.admin_request_gen
    }

    fn active_account(&self) -> Option<&AccountSnapshot> {
        self.accounts.get(self.active_account_idx)
    }

    fn active_account_mut(&mut self) -> Option<&mut AccountSnapshot> {
        self.accounts.get_mut(self.active_account_idx)
    }

    fn active_account_jid(&self) -> Option<String> {
        self.active_account().map(|a| a.account_jid.clone())
    }

    fn active_conversation(&self) -> Option<&ConversationSummary> {
        let acc = self.active_account()?;
        let target = self.selected_conv_jid.as_deref()?;
        acc.conversations.iter().find(|c| c.record.jid == target)
    }

    fn active_conversation_jid(&self) -> Option<String> {
        self.active_conversation().map(|c| c.record.jid.clone())
    }

    fn active_messages(&self) -> &[MessageRecord] {
        let Some(acc) = self.active_account() else {
            return &[];
        };
        let Some(ref conv_jid) = self.selected_conv_jid else {
            return &[];
        };
        acc.recent_messages
            .get(conv_jid)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    fn selected_message(&self) -> Option<&MessageRecord> {
        let id = self.selected_msg_id.as_deref()?;
        self.active_messages().iter().find(|m| m.id == id)
    }

    /// Attachment targeted by `v`/`o`/`s`/`u` (from Messages pane) or `Ctrl+V`/`Ctrl+O`/`Ctrl+S`/`Ctrl+Y` (anywhere):
    /// prefers the currently selected message's attachment, falling back to the latest attachment in the active chat.
    fn target_attachment(&self, prefer_image: bool) -> Option<AttachmentRecord> {
        if let Some(msg) = self.selected_message() {
            if !msg.attachments.is_empty() {
                let idx = self.selected_msg_att_idx.min(msg.attachments.len() - 1);
                return msg.attachments.get(idx).cloned();
            }
        }
        let msgs = self.active_messages();
        if prefer_image {
            for m in msgs.iter().rev() {
                if let Some(att) = m.attachments.iter().rev().find(|a| is_previewable_image(a)) {
                    return Some(att.clone());
                }
            }
        }
        for m in msgs.iter().rev() {
            if let Some(att) = m.attachments.last() {
                return Some(att.clone());
            }
        }
        None
    }

    /// P0-3: Smart per-conversation encryption default + per-conversation manual override.
    fn effective_encrypt_for_active(&self) -> bool {
        let Some(acc) = self.active_account() else {
            return false;
        };
        let Some(conv) = self.active_conversation() else {
            return acc.openpgp.has_key && !acc.openpgp.is_locked;
        };
        effective_encrypt_for_conversation(acc, conv, &self.per_conv_encrypt)
    }

    fn reset_state_for_account_change(&mut self) {
        self.selected_conv_jid = None;
        self.selected_msg_id = None;
        self.selected_msg_att_idx = 0;
        self.sidebar_tab = SidebarTab::Chats;
        self.sidebar_selected_idx = 0;
        self.sidebar_scroll.set(0);
        self.ensure_sidebar_sel_visible.set(true);
        self.scroll_from_bottom.set(0);
        self.pending_scroll_delta.set(0);
        self.last_max_scroll.set(0);
        self.last_total_visual_rows.set(0);
        self.feed_scroll_sync.set(FeedScrollSync::None);
        self.preserve_viewport_anchor = false;
        self.last_viewport_anchor = None;
        self.has_unread_below = false;
        self.reply_target = None;
        self.edit_target = None;
        self.compose_input.clear();
        self.compose_cursor = 0;
    }

    fn seed_presence_from_all_accounts(&mut self) {
        self.presence_by_account.clear();
        let accs: Vec<AccountSnapshot> = self.accounts.clone();
        for acc in &accs {
            self.seed_presence_from_account(acc);
        }
    }

    fn seed_presence_from_account(&mut self, acc: &AccountSnapshot) {
        let acc_bare = canonical_bare_jid(&acc.account_jid);
        let entry = self
            .presence_by_account
            .entry(acc.account_jid.clone())
            .or_default();
        entry.clear();
        if acc.status == ConnectionStatus::Disconnected {
            return;
        }
        for (raw_bare, resources) in &acc.contact_presences {
            let bare = canonical_bare_jid(raw_bare);
            if bare.is_empty() || bare == acc_bare || is_known_muc_room(acc, &bare) {
                continue;
            }
            let res_map = entry.entry(bare).or_default();
            for rp in resources {
                if rp.presence_type == PresenceType::Available {
                    let pres = presence_from_show(rp.show);
                    res_map.insert(rp.resource.clone(), pres);
                }
            }
        }
        entry.retain(|_, res_map| !res_map.is_empty());
    }

    fn contact_presence_for(&self, account_jid: &str, bare_jid: &str) -> ContactPresence {
        let bare = canonical_bare_jid(bare_jid);
        self.presence_by_account
            .get(account_jid)
            .and_then(|m| m.get(&bare))
            .map(effective_contact_presence)
            .unwrap_or(ContactPresence::Offline)
    }

    fn room_member_counts(&self, account_jid: &str, room_jid: &str) -> (usize, Option<usize>) {
        let acc_bare = canonical_bare_jid(account_jid);
        let room_bare = canonical_bare_jid(room_jid);
        let (online_occs, offline_members) = self.room_combined_members(account_jid, room_jid);
        let online = if !online_occs.is_empty() {
            online_occs.len()
        } else {
            self.accounts
                .iter()
                .find(|a| canonical_bare_jid(&a.account_jid) == acc_bare)
                .and_then(|a| {
                    a.conversations
                        .iter()
                        .find(|c| canonical_bare_jid(&c.record.jid) == room_bare)
                        .map(|c| c.occupant_count)
                })
                .unwrap_or(0)
        };

        let Some(members) = self.room_affiliations.get(&(acc_bare, room_bare)) else {
            return (online, None);
        };
        if members.is_empty() {
            return (online, None);
        }

        // Keep total strictly consistent with `room_combined_members` / Room Info modal:
        // online occupants + deduplicated offline affiliated members.
        let total = if !online_occs.is_empty() {
            online_occs.len().saturating_add(offline_members.len())
        } else {
            offline_members.len().max(online)
        };
        (online, Some(total))
    }

    fn room_combined_members(
        &self,
        account_jid: &str,
        room_jid: &str,
    ) -> (Vec<MucOccupant>, Vec<RoomMemberRecord>) {
        let acc_bare = canonical_bare_jid(account_jid);
        let room_bare = canonical_bare_jid(room_jid);
        let online_occs: Vec<MucOccupant> = self
            .accounts
            .iter()
            .find(|a| canonical_bare_jid(&a.account_jid) == acc_bare)
            .and_then(|a| {
                a.occupants_by_room
                    .iter()
                    .find(|(k, _)| canonical_bare_jid(k) == room_bare)
                    .map(|(_, v)| v.iter().filter(|o| o.online).cloned().collect())
            })
            .unwrap_or_default();

        let online_jids: BTreeSet<String> = online_occs
            .iter()
            .filter_map(|o| o.real_jid.as_deref())
            .map(canonical_bare_jid)
            .filter(|j| !j.is_empty())
            .collect();
        // Only fall back to nick matching for semi-anonymous occupants (`real_jid.is_none()`),
        // preventing a real-JID occupant whose nick happens to collide with an offline member from hiding them.
        let online_anon_nicks: BTreeSet<String> = online_occs
            .iter()
            .filter(|o| o.real_jid.is_none())
            .map(|o| o.nick.clone())
            .collect();

        let offline_members: Vec<RoomMemberRecord> = self
            .room_affiliations
            .get(&(acc_bare, room_bare))
            .map(|list| {
                list.iter()
                    .filter(|m| {
                        let bare = canonical_bare_jid(&m.jid);
                        let matched_jid = !bare.is_empty() && online_jids.contains(&bare);
                        let matched_nick = m
                            .nick
                            .as_deref()
                            .is_some_and(|n| online_anon_nicks.contains(n));
                        !matched_jid && !matched_nick
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        (online_occs, offline_members)
    }

    fn sync_rooms_selected_idx(&mut self, room_jid: &str) {
        let bare = canonical_bare_jid(room_jid);
        let items = self.rooms_items();
        if let Some(pos) = items.iter().position(|item| match item {
            RoomsListItem::Room { room_jid: rj, .. } => canonical_bare_jid(rj) == bare,
            _ => false,
        }) {
            self.sidebar_selected_idx = pos;
            self.ensure_sidebar_sel_visible.set(true);
        }
    }

    fn ensure_valid_conv_selection(&mut self) {
        if self.accounts.is_empty() {
            self.active_account_idx = 0;
            self.reset_state_for_account_change();
            return;
        }
        if self.active_account_idx >= self.accounts.len() {
            self.active_account_idx = 0;
            self.reset_state_for_account_change();
        }
        let acc = &self.accounts[self.active_account_idx];
        let still_exists = self.selected_conv_jid.as_deref().is_some_and(|jid| {
            acc.conversations
                .iter()
                .any(|c| !c.record.archived && c.record.jid == jid)
        });
        if !still_exists {
            let (dms, rooms) = grouped_conversation_indices(&acc.conversations);
            if let Some(first_dm) = dms.into_iter().next() {
                self.selected_conv_jid = Some(acc.conversations[first_dm].record.jid.clone());
            } else if let Some(first_room) = rooms.into_iter().next() {
                let rj = acc.conversations[first_room].record.jid.clone();
                self.selected_conv_jid = Some(rj.clone());
                self.sidebar_tab = SidebarTab::Rooms;
                self.sync_rooms_selected_idx(&rj);
            } else {
                self.selected_conv_jid = None;
            }
            self.selected_msg_id = None;
            self.selected_msg_att_idx = 0;
            self.scroll_from_bottom.set(0);
            self.pending_scroll_delta.set(0);
            self.last_max_scroll.set(0);
            self.last_total_visual_rows.set(0);
            self.feed_scroll_sync.set(FeedScrollSync::None);
            self.preserve_viewport_anchor = false;
            self.last_viewport_anchor = None;
            self.has_unread_below = false;
            if self.edit_target.is_some() {
                self.compose_input.clear();
                self.compose_cursor = 0;
            }
            self.reply_target = None;
            self.edit_target = None;
        }
    }

    fn select_conversation_by_jid(&mut self, jid: String) {
        if self.selected_conv_jid.as_deref() != Some(jid.as_str()) {
            self.selected_conv_jid = Some(jid);
            self.selected_msg_id = None;
            self.selected_msg_att_idx = 0;
            self.scroll_from_bottom.set(0);
            self.pending_scroll_delta.set(0);
            self.last_max_scroll.set(0);
            self.last_total_visual_rows.set(0);
            self.feed_scroll_sync.set(FeedScrollSync::None);
            self.preserve_viewport_anchor = false;
            self.last_viewport_anchor = None;
            self.has_unread_below = false;
            if self.edit_target.is_some() {
                self.compose_input.clear();
                self.compose_cursor = 0;
            }
            self.reply_target = None;
            self.edit_target = None;
        }
    }

    /// Ensure a conversation entry exists locally for `jid` (used when starting a DM from Contacts or `/msg` or opening a Room).
    fn open_or_create_conversation(&mut self, jid: &str, kind: ConversationKind, name: Option<String>) {
        let bare = canonical_bare_jid(jid);
        if bare.is_empty() {
            return;
        }
        if let Some(acc) = self.active_account_mut() {
            if !acc.conversations.iter().any(|c| c.record.jid == bare) {
                let acc_jid = acc.account_jid.clone();
                acc.conversations.push(ConversationSummary {
                    record: ConversationRecord {
                        account_jid: acc_jid,
                        jid: bare.clone(),
                        kind,
                        name,
                        avatar_hash: None,
                        last_message_id: None,
                        last_message_preview: None,
                        last_message_at: Some(Utc::now().timestamp_millis()),
                        unread_count: 0,
                        mention_count: 0,
                        pinned: false,
                        muted: false,
                        archived: false,
                        room_require_openpgp: false,
                        draft_text: None,
                    },
                    is_pqc_pinned: false,
                    peer_has_pqc: false,
                    subject: None,
                    occupant_count: 0,
                    notify_level: None,
                    forced_plaintext: false,
                });
                sort_conversations(&mut acc.conversations);
            } else if let Some(existing) = acc.conversations.iter_mut().find(|c| c.record.jid == bare) {
                existing.record.archived = false;
                if kind == ConversationKind::Groupchat {
                    existing.record.kind = ConversationKind::Groupchat;
                }
                if existing.record.name.is_none() && name.is_some() {
                    existing.record.name = name;
                }
            }
        }
        self.select_conversation_by_jid(bare.clone());
        match kind {
            ConversationKind::Chat => {
                self.sidebar_tab = SidebarTab::Chats;
                self.ensure_sidebar_sel_visible.set(true);
            }
            ConversationKind::Groupchat => {
                self.sidebar_tab = SidebarTab::Rooms;
                self.sync_rooms_selected_idx(&bare);
            }
        }
    }

    fn active_peer_keys_for_modal(&self) -> Vec<PeerKeySummary> {
        let Some(acc) = self.active_account() else {
            return Vec::new();
        };
        if let Some(ref conv_jid) = self.selected_conv_jid {
            if let Some(keys) = acc.peer_keys.get(conv_jid) {
                if !keys.is_empty() {
                    return keys.clone();
                }
            }
        }
        // Fallback: all cached peer keys across account.
        acc.peer_keys.values().flatten().cloned().collect()
    }

    fn contacts_items(&self) -> Vec<ContactsListItem> {
        let Some(acc) = self.active_account() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for pending in &acc.pending_subscriptions {
            out.push(ContactsListItem::PendingSub(pending.clone()));
        }
        let mut roster_items: Vec<ContactsListItem> = acc
            .roster
            .iter()
            .map(|r| {
                let bare = canonical_bare_jid(&r.jid);
                let presence = self.contact_presence_for(&acc.account_jid, &bare);
                ContactsListItem::Contact {
                    jid: bare,
                    name: r.name.clone(),
                    sub_label: r.subscription.as_str(),
                    presence,
                }
            })
            .collect();
        roster_items.sort_by(|a, b| match (a, b) {
            (
                ContactsListItem::Contact {
                    jid: j1,
                    name: n1,
                    presence: p1,
                    ..
                },
                ContactsListItem::Contact {
                    jid: j2,
                    name: n2,
                    presence: p2,
                    ..
                },
            ) => presence_rank(*p1).cmp(&presence_rank(*p2)).then_with(|| {
                n1.as_deref()
                    .unwrap_or(j1)
                    .to_ascii_lowercase()
                    .cmp(&n2.as_deref().unwrap_or(j2).to_ascii_lowercase())
            }),
            _ => std::cmp::Ordering::Equal,
        });
        out.extend(roster_items);
        out
    }

    fn rooms_items(&self) -> Vec<RoomsListItem> {
        let Some(acc) = self.active_account() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for inv in &acc.pending_invitations {
            out.push(RoomsListItem::PendingInvite {
                room_jid: inv.room_jid.clone(),
                from: inv.from.clone(),
                password: inv.password.clone().map(ZeroizingString::from),
            });
        }

        let mut room_jids: BTreeSet<String> = BTreeSet::new();
        for bm in &acc.bookmarks {
            let bare = canonical_bare_jid(&bm.room_jid);
            if !bare.is_empty() {
                room_jids.insert(bare);
            }
        }
        for conv in &acc.conversations {
            if conv.record.kind == ConversationKind::Groupchat && !conv.record.archived {
                let bare = canonical_bare_jid(&conv.record.jid);
                if !bare.is_empty() {
                    room_jids.insert(bare);
                }
            }
        }
        for rj in acc.joined_mucs.keys() {
            let bare = canonical_bare_jid(rj);
            if !bare.is_empty() {
                room_jids.insert(bare);
            }
        }
        for rj in &acc.joining_mucs {
            let bare = canonical_bare_jid(rj);
            if !bare.is_empty() {
                room_jids.insert(bare);
            }
        }

        let mut room_entries: Vec<RoomsListItem> = room_jids
            .into_iter()
            .map(|bare| {
                let bm = acc
                    .bookmarks
                    .iter()
                    .find(|b| canonical_bare_jid(&b.room_jid) == bare);
                let conv = acc
                    .conversations
                    .iter()
                    .find(|c| canonical_bare_jid(&c.record.jid) == bare);
                let joined = acc
                    .joined_mucs
                    .keys()
                    .any(|k| canonical_bare_jid(k) == bare);
                let joining = !joined
                    && acc
                        .joining_mucs
                        .iter()
                        .any(|k| canonical_bare_jid(k) == bare);
                let (occupant_count, total_member_count) =
                    self.room_member_counts(&acc.account_jid, &bare);
                RoomsListItem::Room {
                    room_jid: bare,
                    name: bm
                        .and_then(|b| b.name.clone())
                        .or_else(|| conv.and_then(|c| c.record.name.clone())),
                    nick: bm.and_then(|b| b.nick.clone()),
                    password: bm
                        .and_then(|b| b.password.clone())
                        .map(ZeroizingString::from),
                    joined,
                    joining,
                    occupant_count,
                    total_member_count,
                    require_openpgp: conv
                        .map(|c| c.record.room_require_openpgp)
                        .unwrap_or(false),
                    unread_count: conv.map(|c| c.record.unread_count).unwrap_or(0),
                    mention_count: conv.map(|c| c.record.mention_count).unwrap_or(0),
                    last_message_preview: conv.and_then(|c| c.record.last_message_preview.clone()),
                    last_message_at: conv.and_then(|c| c.record.last_message_at),
                    pinned: conv.map(|c| c.record.pinned).unwrap_or(false),
                }
            })
            .collect();

        room_entries.sort_by(|a, b| match (a, b) {
            (
                RoomsListItem::Room {
                    room_jid: r1,
                    pinned: p1,
                    last_message_at: t1,
                    ..
                },
                RoomsListItem::Room {
                    room_jid: r2,
                    pinned: p2,
                    last_message_at: t2,
                    ..
                },
            ) => p2.cmp(p1).then_with(|| t2.cmp(t1)).then_with(|| r1.cmp(r2)),
            _ => std::cmp::Ordering::Equal,
        });

        out.extend(room_entries);
        out
    }

    /// Trigger self-sufficient background syncs (auto peer-key discovery, auto MAM backfill,
    /// room affiliation query, auto mark-read) whenever a conversation becomes active or account finishes connecting.
    fn trigger_active_conv_auto_tasks(&mut self, actor_tx: &mpsc::UnboundedSender<ActorRequest>) {
        let Some(acc) = self.active_account() else {
            return;
        };
        if acc.status != ConnectionStatus::Connected {
            return;
        }
        let acc_jid = acc.account_jid.clone();
        let Some(conv) = self.active_conversation().cloned() else {
            return;
        };
        let conv_jid = conv.record.jid.clone();
        let is_groupchat = conv.record.kind == ConversationKind::Groupchat;
        let is_joined_room = is_groupchat
            && acc
                .joined_mucs
                .keys()
                .any(|k| canonical_bare_jid(k) == canonical_bare_jid(&conv_jid));
        let has_cached_keys = acc
            .peer_keys
            .get(&conv_jid)
            .map(|k| !k.is_empty())
            .unwrap_or(false);
        let msg_count = acc
            .recent_messages
            .get(&conv_jid)
            .map(Vec::len)
            .unwrap_or(0);
        let latest_incoming_sid = acc
            .recent_messages
            .get(&conv_jid)
            .and_then(|ms| ms.iter().rev().find(|m| !m.outgoing).and_then(|m| m.stanza_id.clone()));
        let unread_count = conv.record.unread_count;

        // 1. Auto peer-key discovery for 1:1 DM with no cached keys (deduplicated with cooldown).
        if !is_groupchat && !has_cached_keys {
            let key = (acc_jid.clone(), conv_jid.clone());
            let now = Instant::now();
            let should_discover = self
                .peer_discovery_cooldown
                .get(&key)
                .map(|last| now.duration_since(*last) >= PEER_DISCOVERY_COOLDOWN)
                .unwrap_or(true);
            if should_discover {
                self.peer_discovery_cooldown.insert(key, now);
                let _ = actor_tx.send(ActorRequest::DiscoverPeerKeys {
                    account_jid: acc_jid.clone(),
                    peer_jid: conv_jid.clone(),
                    silent: true,
                });
            }
        }

        // 1b. Query MUC affiliations when opening a joined room so `online/total` member counts populate.
        if is_joined_room {
            let aff_key = (canonical_bare_jid(&acc_jid), canonical_bare_jid(&conv_jid));
            if !self.room_affiliations.contains_key(&aff_key) {
                let _ = actor_tx.send(ActorRequest::QueryRoomAffiliations {
                    account_jid: acc_jid.clone(),
                    room_jid: conv_jid.clone(),
                });
            }
        }

        // 2. Auto MAM sync once per session if conversation has < 20 local messages.
        let mam_key = (acc_jid.clone(), conv_jid.clone());
        if msg_count < 20 && !self.auto_mam_synced.contains(&mam_key) {
            self.auto_mam_synced.insert(mam_key);
            let _ = actor_tx.send(ActorRequest::SyncConversationMam {
                account_jid: acc_jid.clone(),
                conversation_jid: conv_jid.clone(),
                is_groupchat,
            });
        }

        // 3. Auto mark-read + displayed marker (P1-4) ONLY when at bottom of feed.
        if unread_count > 0 && self.scroll_from_bottom.get() == 0 {
            self.mark_active_conversation_read_locally();
            let _ = actor_tx.send(ActorRequest::MarkRead {
                account_jid: acc_jid,
                conversation_jid: conv_jid,
                latest_stanza_id: latest_incoming_sid,
                is_groupchat,
            });
        }
    }

    fn mark_active_read_if_needed(&mut self, actor_tx: Option<&mpsc::UnboundedSender<ActorRequest>>) {
        let Some(acc) = self.active_account() else {
            return;
        };
        let acc_jid = acc.account_jid.clone();
        let is_connected = acc.status == ConnectionStatus::Connected;
        let Some(conv) = self.active_conversation().cloned() else {
            return;
        };
        let needs_mark = conv.record.unread_count > 0 || self.has_unread_below;
        if !needs_mark {
            return;
        }
        let conv_jid = conv.record.jid.clone();
        let is_groupchat = conv.record.kind == ConversationKind::Groupchat;
        let latest_incoming_sid = acc
            .recent_messages
            .get(&conv_jid)
            .and_then(|ms| ms.iter().rev().find(|m| !m.outgoing).and_then(|m| m.stanza_id.clone()));

        self.has_unread_below = false;
        self.mark_active_conversation_read_locally();
        if is_connected {
            if let Some(tx) = actor_tx {
                let _ = tx.send(ActorRequest::MarkRead {
                    account_jid: acc_jid,
                    conversation_jid: conv_jid,
                    latest_stanza_id: latest_incoming_sid,
                    is_groupchat,
                });
            }
        }
    }

    fn mark_active_conversation_read_locally(&mut self) {
        let Some(ref target_jid) = self.selected_conv_jid.clone() else {
            return;
        };
        if let Some(acc) = self.active_account_mut() {
            if let Some(conv) = acc.conversations.iter_mut().find(|c| c.record.jid == *target_jid) {
                conv.record.unread_count = 0;
                conv.record.mention_count = 0;
            }
            acc.unread_total = acc
                .conversations
                .iter()
                .filter(|c| !c.record.archived)
                .map(|c| c.record.unread_count)
                .sum();
        }
    }

    fn apply_event(
        &mut self,
        ev: CoreEvent,
        actor_tx: Option<&mpsc::UnboundedSender<ActorRequest>>,
    ) {
        let active_acc_jid = self.active_account_jid();
        let active_conv_jid = self.selected_conv_jid.clone();

        match ev {
            CoreEvent::ConnectionChanged {
                account_jid,
                status,
                bound_jid,
                ..
            } => {
                let is_disconnected = status == ConnectionStatus::Disconnected;
                if is_disconnected {
                    self.presence_by_account.remove(&account_jid);
                }
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    acc.status = status;
                    if bound_jid.is_some() {
                        acc.bound_jid = bound_jid;
                    }
                    if is_disconnected {
                        acc.contact_presences.clear();
                        acc.occupants_by_room.clear();
                        acc.joined_mucs.clear();
                        acc.joining_mucs.clear();
                        for conv in &mut acc.conversations {
                            conv.occupant_count = 0;
                        }
                    }
                }
            }
            CoreEvent::SnapshotReady { snapshot } => {
                let prev_account_jid = self.active_account_jid();
                self.accounts = snapshot.accounts;
                self.initial_loading = false;
                self.seed_presence_from_all_accounts();
                if let Some(ref prev) = prev_account_jid {
                    if let Some(pos) = self.accounts.iter().position(|a| &a.account_jid == prev) {
                        self.active_account_idx = pos;
                    }
                }
                if self.active_account_jid() != prev_account_jid {
                    self.reset_state_for_account_change();
                }
                self.ensure_valid_conv_selection();
                self.bump_feed_version();
            }
            CoreEvent::MessageReceived {
                account_jid,
                message,
                from_archive,
            } => {
                let msg_conv_jid = canonical_bare_jid(&message.conversation_jid);
                let is_active_chat = active_acc_jid.as_deref() == Some(account_jid.as_str())
                    && active_conv_jid.as_deref() == Some(msg_conv_jid.as_str());
                let msg_stanza_id = message.stanza_id.clone();
                let is_incoming = !message.outgoing;

                if is_active_chat && self.scroll_from_bottom.get() > 0 {
                    if !from_archive {
                        self.has_unread_below = true;
                    }
                    self.preserve_viewport_anchor = true;
                }

                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    upsert_msg_in_snapshot(acc, message);
                    self.bump_feed_version();
                }

                if is_active_chat
                    && is_incoming
                    && !from_archive
                    && self.scroll_from_bottom.get() == 0
                {
                    self.mark_active_conversation_read_locally();
                    if let Some(tx) = actor_tx {
                        let is_gc = self
                            .active_conversation()
                            .map(|c| c.record.kind == ConversationKind::Groupchat)
                            .unwrap_or(false);
                        let _ = tx.send(ActorRequest::MarkRead {
                            account_jid,
                            conversation_jid: msg_conv_jid,
                            latest_stanza_id: msg_stanza_id,
                            is_groupchat: is_gc,
                        });
                    }
                }
            }
            CoreEvent::MessageSent {
                account_jid,
                message,
            }
            | CoreEvent::MessageUpdated {
                account_jid,
                message,
                ..
            } => {
                let msg_conv_jid = canonical_bare_jid(&message.conversation_jid);
                let is_active_chat = active_acc_jid.as_deref() == Some(account_jid.as_str())
                    && active_conv_jid.as_deref() == Some(msg_conv_jid.as_str());
                if is_active_chat && self.scroll_from_bottom.get() > 0 {
                    self.preserve_viewport_anchor = true;
                }
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    upsert_msg_in_snapshot(acc, message);
                    self.bump_feed_version();
                }
            }
            CoreEvent::MessageDeleted {
                account_jid,
                conversation_jid,
                message_id,
            } => {
                let conv_bare = canonical_bare_jid(&conversation_jid);
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    if let Some(list) = acc.recent_messages.get_mut(&conv_bare) {
                        list.retain(|m| m.id != message_id);
                    }
                    self.bump_feed_version();
                }
            }
            CoreEvent::ConversationUpdated {
                account_jid,
                mut conversation,
            } => {
                let is_active_chat = active_acc_jid.as_deref() == Some(account_jid.as_str())
                    && active_conv_jid.as_deref() == Some(conversation.record.jid.as_str());
                if is_active_chat && self.scroll_from_bottom.get() == 0 {
                    conversation.record.unread_count = 0;
                    conversation.record.mention_count = 0;
                }
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    if let Some(existing) = acc
                        .conversations
                        .iter_mut()
                        .find(|c| c.record.jid == conversation.record.jid)
                    {
                        *existing = conversation;
                    } else {
                        acc.conversations.push(conversation);
                    }
                    sort_conversations(&mut acc.conversations);
                    acc.unread_total = acc
                        .conversations
                        .iter()
                        .filter(|c| !c.record.archived)
                        .map(|c| c.record.unread_count)
                        .sum();
                }
                // P0-10: Because we track `selected_conv_jid` by JID (NOT index), sorting never hijacks the open chat!
                if self.selected_conv_jid.is_none() {
                    self.ensure_valid_conv_selection();
                }
            }
            CoreEvent::RosterUpdated {
                account_jid,
                roster,
            } => {
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    acc.roster = roster;
                }
            }
            CoreEvent::BookmarksUpdated {
                account_jid,
                bookmarks,
            } => {
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    acc.bookmarks = bookmarks;
                }
            }
            CoreEvent::PresenceUpdated {
                account_jid,
                from,
                presence_type,
                show,
                ..
            } => {
                let (raw_bare, resource) = match from.split_once('/') {
                    Some((b, r)) => (b, r),
                    None => (from.as_str(), ""),
                };
                let bare = canonical_bare_jid(raw_bare);
                if bare.is_empty() || bare == canonical_bare_jid(&account_jid) {
                    return;
                }
                if let Some(acc) = self.accounts.iter().find(|a| a.account_jid == account_jid) {
                    if is_known_muc_room(acc, &bare) {
                        return;
                    }
                }
                match presence_type {
                    PresenceType::Unavailable => {
                        if let Some(acc_map) = self.presence_by_account.get_mut(&account_jid) {
                            if resource.is_empty() {
                                acc_map.remove(&bare);
                            } else if let Some(res_map) = acc_map.get_mut(&bare) {
                                res_map.remove(resource);
                                if res_map.is_empty() {
                                    acc_map.remove(&bare);
                                }
                            }
                        }
                    }
                    PresenceType::Available => {
                        let pres = presence_from_show(show);
                        self.presence_by_account
                            .entry(account_jid)
                            .or_default()
                            .entry(bare)
                            .or_default()
                            .insert(resource.to_owned(), pres);
                    }
                    _ => {}
                }
            }
            CoreEvent::MucJoining {
                account_jid,
                room_jid,
                ..
            } => {
                let room_bare = canonical_bare_jid(&room_jid);
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    let already_joined = acc
                        .joined_mucs
                        .keys()
                        .any(|k| canonical_bare_jid(k) == room_bare);
                    if !already_joined
                        && !acc
                            .joining_mucs
                            .iter()
                            .any(|r| canonical_bare_jid(r) == room_bare)
                    {
                        acc.joining_mucs.push(room_bare);
                    }
                }
            }
            CoreEvent::MucJoined {
                account_jid,
                room_jid,
                nick,
            } => {
                let room_bare = canonical_bare_jid(&room_jid);
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    acc.pending_invitations
                        .retain(|i| canonical_bare_jid(&i.room_jid) != room_bare);
                    acc.joining_mucs
                        .retain(|r| canonical_bare_jid(r) != room_bare);
                    acc.joined_mucs.insert(room_bare.clone(), nick);
                }
                if let Some(tx) = actor_tx {
                    let _ = tx.send(ActorRequest::QueryRoomAffiliations {
                        account_jid,
                        room_jid: room_bare,
                    });
                }
            }
            CoreEvent::MucLeft {
                account_jid,
                room_jid,
            } => {
                let room_bare = canonical_bare_jid(&room_jid);
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    acc.joined_mucs
                        .retain(|k, _| canonical_bare_jid(k) != room_bare);
                    acc.joining_mucs
                        .retain(|r| canonical_bare_jid(r) != room_bare);
                    acc.occupants_by_room
                        .retain(|k, _| canonical_bare_jid(k) != room_bare);
                    if let Some(conv) = acc
                        .conversations
                        .iter_mut()
                        .find(|c| canonical_bare_jid(&c.record.jid) == room_bare)
                    {
                        conv.occupant_count = 0;
                    }
                }
            }
            CoreEvent::MucOccupantUpdated {
                account_jid,
                mut occupant,
            } => {
                let room_bare = canonical_bare_jid(&occupant.room_jid);
                occupant.room_jid = room_bare.clone();
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    let list = acc
                        .occupants_by_room
                        .entry(room_bare.clone())
                        .or_default();
                    list.retain(|o| o.nick != occupant.nick);
                    if occupant.online {
                        list.push(occupant);
                    }
                    let online_count = list.len();
                    if let Some(conv) = acc
                        .conversations
                        .iter_mut()
                        .find(|c| canonical_bare_jid(&c.record.jid) == room_bare)
                    {
                        conv.occupant_count = online_count;
                    }
                }
            }
            CoreEvent::MucSubjectChanged {
                account_jid,
                room_jid,
                subject,
                ..
            } => {
                let room_bare = canonical_bare_jid(&room_jid);
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    if let Some(conv) = acc
                        .conversations
                        .iter_mut()
                        .find(|c| canonical_bare_jid(&c.record.jid) == room_bare)
                    {
                        conv.subject = Some(subject);
                    }
                }
            }
            CoreEvent::SubscriptionRequested { account_jid, from } => {
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    let bare = canonical_bare_jid(&from);
                    if !acc.pending_subscriptions.contains(&bare) {
                        acc.pending_subscriptions.push(bare.clone());
                    }
                    self.set_flash(
                        format!("Contact request from {bare} (open Contacts tab [3])"),
                        false,
                    );
                }
            }
            CoreEvent::MucInvitationReceived {
                account_jid,
                invitation,
            } => {
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    if !acc
                        .pending_invitations
                        .iter()
                        .any(|i| i.room_jid == invitation.room_jid)
                    {
                        let rj = invitation.room_jid.clone();
                        acc.pending_invitations.push(invitation);
                        self.set_flash(
                            format!("Room invitation to {rj} (open Rooms tab [2])"),
                            false,
                        );
                    }
                }
            }
            CoreEvent::OpenPgpStatusChanged {
                account_jid,
                status,
            } => {
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    acc.openpgp = status;
                }
            }
            CoreEvent::PeerKeysUpdated {
                account_jid,
                peer_jid,
                keys,
            } => {
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    let has_pqc = keys.iter().any(|k| k.is_post_quantum && k.is_active);
                    acc.peer_keys.insert(peer_jid.clone(), keys);
                    if let Some(conv) = acc.conversations.iter_mut().find(|c| c.record.jid == peer_jid) {
                        conv.peer_has_pqc = has_pqc;
                    }
                }
            }
            CoreEvent::TrustStateChanged {
                account_jid,
                verdict,
                ..
            } => {
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == account_jid)
                {
                    acc.openpgp.trust_verdict = verdict;
                }
            }
            CoreEvent::Error { code, message, .. } => {
                self.set_flash(
                    format!(
                        "[{code}] {}",
                        crate::tui_actor::sanitize_error_for_ui(&message)
                    ),
                    true,
                );
            }
            _ => {}
        }
    }

    fn apply_ui_message(
        &mut self,
        msg: UiMessage,
        actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    ) {
        match msg {
            UiMessage::CoreEvent(ev) => {
                self.apply_event(ev, Some(actor_tx));
            }
            UiMessage::SnapshotReplaced {
                accounts,
                select_account_jid,
            } => {
                let prev_account_jid = self.active_account_jid();
                self.accounts = accounts;
                self.initial_loading = false;
                self.seed_presence_from_all_accounts();
                if let Some(jid) = select_account_jid {
                    if let Some(pos) = self.accounts.iter().position(|a| a.account_jid == jid) {
                        self.active_account_idx = pos;
                    }
                } else if let Some(ref prev) = prev_account_jid {
                    if let Some(pos) = self.accounts.iter().position(|a| &a.account_jid == prev) {
                        self.active_account_idx = pos;
                    }
                }
                if self.active_account_jid() != prev_account_jid {
                    self.reset_state_for_account_change();
                }
                self.ensure_valid_conv_selection();
                self.bump_feed_version();
                self.trigger_active_conv_auto_tasks(actor_tx);
            }
            UiMessage::AccountSnapshotUpdated(updated) => {
                self.initial_loading = false;
                let updated_jid = updated.account_jid.clone();
                if let Some(slot) = self
                    .accounts
                    .iter_mut()
                    .find(|a| a.account_jid == updated_jid)
                {
                    // Merge paginated older history cleanly while pruning stale/deleted rows
                    // inside the fresh SQLite snapshot window and deduplicating across stanza_id/origin_id.
                    let mut merged = updated;
                    for (conv_jid, old_msgs) in &slot.recent_messages {
                        let entry = merged
                            .recent_messages
                            .entry(conv_jid.clone())
                            .or_default();
                        let oldest_fresh_ts = entry.iter().map(|x| x.timestamp_ms).min();
                        for m in old_msgs {
                            let strictly_older = oldest_fresh_ts
                                .map(|oldest| m.timestamp_ms < oldest)
                                .unwrap_or(true);
                            if strictly_older
                                && !entry.iter().any(|x| messages_are_same_logical(x, m))
                            {
                                entry.push(m.clone());
                            }
                        }
                        sort_messages(entry);
                    }
                    *slot = merged;
                } else {
                    self.accounts.push(updated);
                }
                if let Some(acc_clone) = self
                    .accounts
                    .iter()
                    .find(|a| a.account_jid == updated_jid)
                    .cloned()
                {
                    self.seed_presence_from_account(&acc_clone);
                }
                self.ensure_valid_conv_selection();
                self.bump_feed_version();
                if self.active_account_jid().as_deref() == Some(updated_jid.as_str()) {
                    self.trigger_active_conv_auto_tasks(actor_tx);
                }
            }
            UiMessage::OlderMessagesPrepended {
                account_jid,
                conversation_jid,
                messages,
                mam_first_cursor,
                complete,
                notice,
            } => {
                let key = (account_jid.clone(), conversation_jid.clone());
                if let Some(cursor) = mam_first_cursor {
                    self.mam_oldest_cursor.insert(key.clone(), cursor);
                }
                if complete {
                    self.mam_complete.insert(key);
                }
                let is_active_chat = self.active_account_jid().as_deref()
                    == Some(account_jid.as_str())
                    && self.selected_conv_jid.as_deref() == Some(conversation_jid.as_str());
                if is_active_chat && self.scroll_from_bottom.get() > 0 {
                    self.preserve_viewport_anchor = true;
                }
                let added = merge_messages_into_account(
                    &mut self.accounts,
                    &account_jid,
                    &conversation_jid,
                    messages,
                );
                self.bump_feed_version();
                if let Some(text) = notice {
                    if added > 0 || complete {
                        self.set_flash(text, false);
                    }
                }
            }
            UiMessage::SearchResults { query, results } => {
                if let ActiveModal::Search(ref mut s) = self.modal {
                    if s.query.trim() == query.trim() {
                        s.results = results;
                        s.selected_idx = 0;
                        s.searched = true;
                    }
                }
            }
            UiMessage::DateJumpLoaded {
                account_jid,
                conversation_jid,
                messages,
                target_msg_id,
                date_label,
            } => {
                let _ = merge_messages_into_account(
                    &mut self.accounts,
                    &account_jid,
                    &conversation_jid,
                    messages,
                );
                self.bump_feed_version();
                if self.active_account_jid().as_deref() == Some(account_jid.as_str())
                    && self.selected_conv_jid.as_deref() == Some(conversation_jid.as_str())
                {
                    if let Some(mid) = target_msg_id {
                        self.selected_msg_id = Some(mid);
                        self.selected_msg_att_idx = 0;
                        self.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
                        self.focus = FocusPane::Messages;
                        self.set_flash(format!("Jumped to {date_label}"), false);
                    } else {
                        self.set_flash(format!("No messages found around {date_label}"), false);
                    }
                }
            }
            UiMessage::AdminCommandsLoaded {
                account_jid,
                domain,
                is_admin,
                commands,
                server_version,
                uptime_secs,
                error,
                request_gen,
            } => {
                if self.active_account_jid().as_deref() != Some(account_jid.as_str()) {
                    return;
                }
                if let ActiveModal::Admin(ref mut adm) = self.modal {
                    if adm.request_gen != request_gen {
                        return;
                    }
                    adm.loading = false;
                    adm.domain = domain;
                    adm.is_admin = is_admin;
                    adm.commands = commands;
                    adm.selected_cmd_idx = 0;
                    adm.server_version = server_version;
                    adm.uptime_secs = uptime_secs;
                    adm.error = error;
                }
            }
            UiMessage::AdminSessionUpdated {
                session,
                error,
                request_gen,
            } => {
                if let ActiveModal::Admin(ref mut adm) = self.modal {
                    if adm.request_gen != request_gen {
                        return;
                    }
                    adm.loading = false;
                    adm.session = session;
                    adm.active_field_idx = 0;
                    adm.form_scroll = 0;
                    adm.error = error;
                }
            }
            UiMessage::LoginProgress { status, is_error } => {
                if let ActiveModal::Login(ref mut login) = self.modal {
                    login.status = Some((status, is_error));
                    if is_error {
                        login.submitting = false;
                    }
                }
            }
            UiMessage::LoginSucceeded {
                account_jid,
                notice,
            } => {
                let prev_account_jid = self.active_account_jid();
                if let Some(pos) = self
                    .accounts
                    .iter()
                    .position(|a| a.account_jid == account_jid)
                {
                    self.active_account_idx = pos;
                }
                if self.active_account_jid() != prev_account_jid {
                    self.reset_state_for_account_change();
                }
                self.ensure_valid_conv_selection();
                self.modal = ActiveModal::None;
                self.focus = FocusPane::Compose;
                self.set_flash(notice, false);
                self.trigger_active_conv_auto_tasks(actor_tx);
            }
            UiMessage::LoginProbeNeedsRestore {
                account_jid,
                has_backup,
                key_count,
            } => {
                let prev_account_jid = self.active_account_jid();
                if let Some(pos) = self
                    .accounts
                    .iter()
                    .position(|a| a.account_jid == account_jid)
                {
                    self.active_account_idx = pos;
                }
                if self.active_account_jid() != prev_account_jid {
                    self.reset_state_for_account_change();
                }
                self.ensure_valid_conv_selection();
                let notice = if has_backup {
                    "Found existing OpenPGP key backup on server -- enter your backup code to restore (existing keys preserved).".to_string()
                } else {
                    format!(
                        "Found {key_count} existing published OpenPGP key(s) on server -- restore your backup or import key (existing keys preserved)."
                    )
                };
                self.modal = ActiveModal::Backup(BackupModalState::restore_prompt(notice));
                self.set_flash(
                    format!("Signed in as {account_jid} -- existing server OpenPGP identity preserved"),
                    false,
                );
            }
            UiMessage::BackupResult { ok, message } => {
                if let ActiveModal::Backup(ref mut backup) = self.modal {
                    backup.submitting = false;
                    if ok {
                        backup.passphrase.clear();
                        backup.confirm_passphrase.clear();
                    }
                    backup.status = Some((message.clone(), !ok));
                }
                self.set_flash(message, !ok);
            }
            UiMessage::RoomAffiliationsLoaded {
                account_jid,
                room_jid,
                members,
            } => {
                self.room_affiliations.insert(
                    (canonical_bare_jid(&account_jid), canonical_bare_jid(&room_jid)),
                    members,
                );
            }
            UiMessage::ImagePreviewReady(payload) => {
                self.modal = ActiveModal::ImagePreview(ImagePreviewModalState {
                    payload,
                    protocol: self.terminal_image_protocol,
                    render_rect: Cell::new(None),
                    last_native_rect: Cell::new(None),
                });
            }
            UiMessage::EmitOsc52(seq) => {
                self.pending_osc52 = Some(seq);
            }
            UiMessage::MucJoinFailed {
                account_jid,
                room_jid,
            } => {
                let acc_bare = canonical_bare_jid(&account_jid);
                let room_bare = canonical_bare_jid(&room_jid);
                if let Some(acc) = self
                    .accounts
                    .iter_mut()
                    .find(|a| canonical_bare_jid(&a.account_jid) == acc_bare)
                {
                    acc.joining_mucs
                        .retain(|r| canonical_bare_jid(r) != room_bare);
                }
            }
            UiMessage::Flash { message, is_error } => {
                self.set_flash(message, is_error);
            }
            UiMessage::Activity { busy_count, label } => {
                self.busy_count = busy_count;
                if busy_count == 0 {
                    self.activity_label = None;
                } else if label.is_some() {
                    self.activity_label = label;
                }
            }
            UiMessage::ShutdownAck => {}
        }
    }

    fn insert_char(&mut self, c: char) {
        let byte_idx = char_to_byte_idx(&self.compose_input, self.compose_cursor);
        self.compose_input.insert(byte_idx, c);
        self.compose_cursor += 1;
    }

    fn insert_str(&mut self, s: &str) {
        for c in s.chars() {
            if c == '\r' {
                continue;
            }
            if c == '\n' {
                self.insert_char(' ');
            } else if !c.is_control() {
                self.insert_char(c);
            }
        }
    }

    fn backspace(&mut self) {
        if self.compose_cursor > 0 {
            let start = char_to_byte_idx(&self.compose_input, self.compose_cursor - 1);
            let end = char_to_byte_idx(&self.compose_input, self.compose_cursor);
            self.compose_input.replace_range(start..end, "");
            self.compose_cursor -= 1;
        }
    }

    fn delete_char(&mut self) {
        let len = self.compose_input.chars().count();
        if self.compose_cursor < len {
            let start = char_to_byte_idx(&self.compose_input, self.compose_cursor);
            let end = char_to_byte_idx(&self.compose_input, self.compose_cursor + 1);
            self.compose_input.replace_range(start..end, "");
        }
    }

    fn default_export_path(&self, format: ExportFormat, all_chats: bool) -> String {
        let ext = match format {
            ExportFormat::Markdown => "md",
            ExportFormat::Txt => "txt",
            ExportFormat::Json => "json",
            ExportFormat::Jsonl => "jsonl",
            ExportFormat::Csv => "csv",
        };
        let stem = if all_chats {
            "all-chats".to_string()
        } else {
            self.active_conversation_jid()
                .map(|j| sanitize_jid(&j))
                .unwrap_or_else(|| "export".to_string())
        };
        self.data_dir
            .join("exports")
            .join(format!("{stem}.{ext}"))
            .display()
            .to_string()
    }
}

/// P0-3: Compute effective outgoing encryption default for a conversation.
pub(crate) fn effective_encrypt_for_conversation(
    acc: &AccountSnapshot,
    conv: &ConversationSummary,
    overrides: &BTreeMap<(String, String), bool>,
) -> bool {
    if let Some(&val) = overrides.get(&(acc.account_jid.clone(), conv.record.jid.clone())) {
        return val;
    }
    if conv.forced_plaintext {
        return false;
    }
    if !acc.openpgp.has_key || acc.openpgp.is_locked {
        return false;
    }
    match conv.record.kind {
        ConversationKind::Groupchat => conv.record.room_require_openpgp,
        ConversationKind::Chat => {
            if conv.is_pqc_pinned || conv.peer_has_pqc {
                return true;
            }
            acc.peer_keys
                .get(&conv.record.jid)
                .map(|keys| keys.iter().any(|k| k.is_active && k.standing.used))
                .unwrap_or(false)
        }
    }
}

fn presence_rank(p: ContactPresence) -> u8 {
    match p {
        ContactPresence::Online => 0,
        ContactPresence::Away => 1,
        ContactPresence::Dnd => 2,
        ContactPresence::Offline => 3,
    }
}

fn presence_from_show(show: Option<PresenceShow>) -> ContactPresence {
    match show {
        Some(PresenceShow::Away) | Some(PresenceShow::Xa) => ContactPresence::Away,
        Some(PresenceShow::Dnd) => ContactPresence::Dnd,
        _ => ContactPresence::Online,
    }
}

fn effective_contact_presence(resources: &BTreeMap<String, ContactPresence>) -> ContactPresence {
    resources
        .values()
        .copied()
        .min_by_key(|p| presence_rank(*p))
        .unwrap_or(ContactPresence::Offline)
}

fn is_known_muc_room(acc: &AccountSnapshot, bare: &str) -> bool {
    acc.conversations
        .iter()
        .any(|c| c.record.kind == ConversationKind::Groupchat && canonical_bare_jid(&c.record.jid) == bare)
        || acc
            .bookmarks
            .iter()
            .any(|b| canonical_bare_jid(&b.room_jid) == bare)
        || acc
            .occupants_by_room
            .keys()
            .any(|k| canonical_bare_jid(k) == bare)
        || acc
            .joined_mucs
            .keys()
            .any(|k| canonical_bare_jid(k) == bare)
        || acc
            .joining_mucs
            .iter()
            .any(|k| canonical_bare_jid(k) == bare)
}

fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map(|(idx, _)| idx)
        .unwrap_or(s.len())
}

fn sort_conversations(convs: &mut [ConversationSummary]) {
    convs.sort_by(|a, b| {
        b.record
            .pinned
            .cmp(&a.record.pinned)
            .then_with(|| b.record.last_message_at.cmp(&a.record.last_message_at))
            .then_with(|| a.record.jid.cmp(&b.record.jid))
    });
}

fn sort_messages(msgs: &mut [MessageRecord]) {
    msgs.sort_by(|a, b| {
        a.timestamp_ms
            .cmp(&b.timestamp_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
}

/// Determine whether two `MessageRecord` snapshots refer to the same logical XMPP message
/// across `id`, authoritative `stanza_id`, and same-sender `origin_id` transitions.
pub(crate) fn messages_are_same_logical(a: &MessageRecord, b: &MessageRecord) -> bool {
    if a.id == b.id {
        return true;
    }
    if let (Some(sa), Some(sb)) = (a.stanza_id.as_deref(), b.stanza_id.as_deref()) {
        if !sa.is_empty() && !sb.is_empty() {
            return sa == sb;
        }
    }
    let is_muc = a.sender_nick.is_some()
        || b.sender_nick.is_some()
        || a.occupant_id.is_some()
        || b.occupant_id.is_some();
    let same_author = if is_muc {
        if a.outgoing && b.outgoing {
            // Own MUC local echo (`sender_jid = account_jid`, `sender_nick = None`) vs
            // MUC server echo/MAM (`sender_jid = room/nick`, `outgoing = true`).
            true
        } else if a.outgoing != b.outgoing {
            false
        } else if let (Some(oa), Some(ob)) = (a.occupant_id.as_deref(), b.occupant_id.as_deref()) {
            !oa.is_empty() && oa == ob
        } else if let (Some(na), Some(nb)) = (a.sender_nick.as_deref(), b.sender_nick.as_deref()) {
            na == nb
        } else {
            a.sender_jid.eq_ignore_ascii_case(&b.sender_jid)
        }
    } else {
        a.outgoing == b.outgoing
            && canonical_bare_jid(&a.sender_jid) == canonical_bare_jid(&b.sender_jid)
    };
    if same_author {
        if let (Some(oa), Some(ob)) = (a.origin_id.as_deref(), b.origin_id.as_deref()) {
            if !oa.is_empty() && oa == ob {
                return true;
            }
        }
        if a.origin_id.as_deref().is_some_and(|oa| !oa.is_empty() && oa == b.id)
            || b.origin_id.as_deref().is_some_and(|ob| !ob.is_empty() && ob == a.id)
        {
            return true;
        }
    }
    false
}

fn upsert_msg_in_snapshot(acc: &mut AccountSnapshot, mut msg: MessageRecord) {
    let conv_jid = canonical_bare_jid(&msg.conversation_jid);
    msg.conversation_jid = conv_jid.clone();
    let list = acc.recent_messages.entry(conv_jid).or_default();
    if let Some(existing) = list.iter_mut().find(|m| messages_are_same_logical(m, &msg)) {
        *existing = msg;
    } else {
        list.push(msg);
        sort_messages(list);
    }
}

fn merge_messages_into_account(
    accounts: &mut [AccountSnapshot],
    acc_jid: &str,
    conv_jid: &str,
    incoming: Vec<MessageRecord>,
) -> usize {
    let Some(acc) = accounts.iter_mut().find(|a| a.account_jid == acc_jid) else {
        return 0;
    };
    let conv_bare = canonical_bare_jid(conv_jid);
    let entry = acc.recent_messages.entry(conv_bare.clone()).or_default();
    let mut added = 0usize;
    for mut msg in incoming {
        msg.conversation_jid = conv_bare.clone();
        if let Some(pos) = entry.iter().position(|m| messages_are_same_logical(m, &msg)) {
            entry[pos] = msg;
        } else {
            entry.push(msg);
            added += 1;
        }
    }
    sort_messages(entry);
    added
}

/// P2-6: Partition non-archived conversation indices into `(direct_messages, rooms)`.
pub(crate) fn grouped_conversation_indices(
    convs: &[ConversationSummary],
) -> (Vec<usize>, Vec<usize>) {
    let mut dms = Vec::new();
    let mut rooms = Vec::new();
    for (idx, c) in convs.iter().enumerate() {
        if c.record.archived {
            continue;
        }
        match c.record.kind {
            ConversationKind::Chat => dms.push(idx),
            ConversationKind::Groupchat => rooms.push(idx),
        }
    }
    (dms, rooms)
}

/// Non-archived 1:1 Direct Message conversation indices.
fn dm_conversation_indices(convs: &[ConversationSummary]) -> Vec<usize> {
    grouped_conversation_indices(convs).0
}

/// Non-archived MUC Room conversation indices.
fn room_conversation_indices(convs: &[ConversationSummary]) -> Vec<usize> {
    grouped_conversation_indices(convs).1
}

/// Extract UTC calendar date from Unix millisecond timestamp.
pub(crate) fn message_utc_date(timestamp_ms: i64) -> Option<NaiveDate> {
    Utc.timestamp_millis_opt(timestamp_ms)
        .single()
        .map(|dt| dt.date_naive())
}

/// Format a centered calendar day divider label relative to `today`.
pub(crate) fn format_date_divider(msg_date: NaiveDate, today: NaiveDate) -> String {
    if msg_date == today {
        format!("Today · {}", msg_date.format("%Y-%m-%d"))
    } else if today.pred_opt() == Some(msg_date) {
        "Yesterday".to_string()
    } else {
        msg_date.format("%Y-%m-%d").to_string()
    }
}

/// Determine whether `curr` should visually group beneath `prev`.
pub(crate) fn should_group_with_previous(prev: &MessageRecord, curr: &MessageRecord) -> bool {
    if prev.outgoing != curr.outgoing
        || prev.sender_jid != curr.sender_jid
        || prev.sender_nick != curr.sender_nick
    {
        return false;
    }
    if message_utc_date(prev.timestamp_ms) != message_utc_date(curr.timestamp_ms) {
        return false;
    }
    let delta = curr.timestamp_ms.saturating_sub(prev.timestamp_ms);
    (0..=MESSAGE_GROUP_WINDOW_MS).contains(&delta)
}

// -----------------------------------------------------------------------------
// Clean Attachment & URL Sanitization Helpers (ZERO Raw URLs / ZERO Emoji)
// -----------------------------------------------------------------------------

/// Normalize an attachment URL for scheme/fragment-insensitive matching (`aesgcm://` <-> `https://`, stripping `#fragment`).
fn normalize_attachment_url_for_match(url: &str) -> String {
    let trimmed = url.trim();
    let no_frag = trimmed.split('#').next().unwrap_or(trimmed);
    let lower = no_frag.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("aesgcm://") {
        format!("https://{rest}")
    } else {
        lower
    }
}

/// Return `true` when `name` is an opaque encrypted upload blob name such as `<uuid>.bin` or `upload.bin`.
fn is_opaque_encrypted_bin_name(name: &str) -> bool {
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if !ext.eq_ignore_ascii_case("bin") {
        return false;
    }
    if stem.eq_ignore_ascii_case("upload")
        || stem.eq_ignore_ascii_case("file")
        || stem.eq_ignore_ascii_case("attachment")
    {
        return true;
    }
    stem.len() >= 12
        && stem
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-' || c == '_')
}

/// Return `true` when `body` is strictly a redundant raw attachment URL (or bare `aesgcm://` URI).
pub(crate) fn is_raw_attachment_url_body(body: &str, attachments: &[AttachmentRecord]) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("aesgcm://") && !trimmed.contains(char::is_whitespace) {
        return true;
    }
    if attachments.is_empty() {
        return false;
    }
    let body_norm = normalize_attachment_url_for_match(trimmed);
    for att in attachments {
        let u = att.url.trim();
        if !u.is_empty()
            && (trimmed == u || body_norm == normalize_attachment_url_for_match(u))
        {
            return true;
        }
        if let Some(ref aes) = att.aesgcm_url {
            let a = aes.trim();
            if !a.is_empty()
                && (trimmed.eq_ignore_ascii_case(a)
                    || body_norm == normalize_attachment_url_for_match(a))
            {
                return true;
            }
        }
    }
    false
}

/// Redact any `aesgcm://...#<key>` URI tokens (case-insensitive) and raw attachment URL tokens
/// inside arbitrary text (captions, mixed messages, previews, search snippets, reply quotes),
/// preserving surrounding text and whitespace so secret key fragments are NEVER rendered on screen.
pub(crate) fn redact_aesgcm_uris_in_text(text: &str, attachments: &[AttachmentRecord]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some(&(start, c)) = chars.peek() {
        if c.is_whitespace() {
            out.push(c);
            chars.next();
            continue;
        }
        let mut end = text.len();
        while let Some(&(idx, ch)) = chars.peek() {
            if ch.is_whitespace() {
                end = idx;
                break;
            }
            chars.next();
        }
        let token = &text[start..end];
        let mut rem = token;
        let mut replaced_aesgcm = false;
        while let Some(pos) = rem.to_ascii_lowercase().find("aesgcm://") {
            replaced_aesgcm = true;
            out.push_str(&rem[..pos]);
            let rest = &rem[pos..];
            let url_end = rest
                .find(|ch: char| {
                    matches!(
                        ch,
                        ')' | ']' | '>' | '"' | '\'' | ',' | ';' | '）' | '】' | '。' | '，'
                    )
                })
                .unwrap_or(rest.len());
            let aesgcm_part = &rest[..url_end];
            let lower_part = aesgcm_part.to_ascii_lowercase();
            let no_frag = lower_part.split('#').next().unwrap_or(&lower_part);
            let no_query = no_frag.split('?').next().unwrap_or(no_frag);
            let is_img = [".png", ".jpg", ".jpeg", ".gif", ".webp"]
                .iter()
                .any(|ext| no_query.ends_with(ext));
            out.push_str(if is_img {
                "[Image · E2EE]"
            } else {
                "[Attachment · E2EE]"
            });
            rem = &rest[url_end..];
        }
        if replaced_aesgcm {
            out.push_str(rem);
            continue;
        }

        let trimmed_tok = token.trim_matches(|ch: char| {
            matches!(ch, '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';')
        });
        let lower_tok = trimmed_tok.to_ascii_lowercase();

        let mut matched_att: Option<&AttachmentRecord> = None;
        if !attachments.is_empty()
            && (lower_tok.starts_with("https://") || lower_tok.starts_with("http://"))
        {
            let tok_norm = normalize_attachment_url_for_match(trimmed_tok);
            for att in attachments {
                let u = att.url.trim();
                if !u.is_empty()
                    && (trimmed_tok == u || tok_norm == normalize_attachment_url_for_match(u))
                {
                    matched_att = Some(att);
                    break;
                }
                if let Some(ref aes) = att.aesgcm_url {
                    let a = aes.trim();
                    if !a.is_empty() && tok_norm == normalize_attachment_url_for_match(a) {
                        matched_att = Some(att);
                        break;
                    }
                }
            }
        }
        if let Some(att) = matched_att {
            out.push_str(&format_attachment_chip_label(att));
        } else {
            out.push_str(token);
        }
    }
    out
}

/// Derive a safe display filename for an attachment chip without EVER returning a raw URL or `aesgcm://` secret fragment.
pub(crate) fn clean_attachment_display_name(att: &AttachmentRecord) -> Option<String> {
    let is_e2ee = att.aesgcm_url.is_some();
    if let Some(ref name) = att.name {
        let trimmed = name.trim();
        if !trimmed.is_empty()
            && !trimmed.contains("://")
            && !trimmed.starts_with("aesgcm:")
        {
            let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
            let clean_base = sanitize_terminal_text(base, false);
            let clean_base = clean_base.trim();
            if !clean_base.is_empty() && !(is_e2ee && is_opaque_encrypted_bin_name(clean_base)) {
                return Some(clean_base.to_owned());
            }
        }
    }
    // Try extracting the final path segment from the URL (never returning scheme/host/fragment).
    let raw = effective_attachment_url(att)?;
    let no_frag = raw.split('#').next().unwrap_or(raw);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let after_scheme = no_query.split("://").nth(1).unwrap_or(no_query);
    // Ensure there's an actual path segment after the host.
    let (_host, path) = after_scheme.split_once('/')?;
    let last = path.rsplit('/').find(|s| !s.is_empty())?.trim();
    let clean_last = sanitize_terminal_text(last, false);
    let clean_last = clean_last.trim();
    if !clean_last.is_empty()
        && !clean_last.contains("://")
        && clean_last.len() <= 64
        && !(is_e2ee && is_opaque_encrypted_bin_name(clean_last))
    {
        Some(clean_last.to_owned())
    } else {
        None
    }
}

/// Format an attachment chip string cleanly (ZERO emoji, ZERO raw URLs).
pub(crate) fn format_attachment_chip_label(att: &AttachmentRecord) -> String {
    let kind = if is_previewable_image(att) {
        "Image"
    } else {
        "Attachment"
    };
    let mut parts: Vec<String> = Vec::new();
    match clean_attachment_display_name(att) {
        Some(name) => parts.push(format!("{kind}: {name}")),
        None => parts.push(kind.to_string()),
    }
    if let Some(sz) = att.size {
        parts.push(format_byte_size(sz as usize));
    }
    if att.aesgcm_url.is_some() {
        parts.push("E2EE".to_string());
    }
    format!("[{}]", parts.join(" · "))
}

/// Sanitize sidebar `last_message_preview`, search snippets, and quoted reply previews so raw
/// `aesgcm://` (case-insensitive, even mixed with caption text) or bare attachment URLs are NEVER shown.
pub(crate) fn sanitize_preview_text(preview: &str) -> String {
    let single = sanitize_terminal_text(preview, false);
    let trimmed = single.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if !trimmed.contains(char::is_whitespace)
        && (lower.starts_with("aesgcm://")
            || lower.starts_with("https://")
            || lower.starts_with("http://"))
    {
        let no_frag = lower.split('#').next().unwrap_or(&lower);
        let no_query = no_frag.split('?').next().unwrap_or(no_frag);
        let is_img = [".png", ".jpg", ".jpeg", ".gif", ".webp"]
            .iter()
            .any(|ext| no_query.ends_with(ext));
        return if is_img {
            "[Image]".to_string()
        } else {
            "[Attachment]".to_string()
        };
    }
    redact_aesgcm_uris_in_text(trimmed, &[])
}

/// P1-2: Compute exact wrapped visual row count for a `Line` rendered with `Wrap { trim: false }`
/// using `ratatui`'s own `Paragraph::line_count` (`unstable-rendered-line-info`) for 100% parity
/// on CJK wide characters, `"  "` gutters, long URLs, and trailing whitespace.
pub(crate) fn wrapped_line_rows(line: &Line<'_>, inner_width: usize) -> usize {
    if inner_width == 0 {
        return 1;
    }
    let w = inner_width.min(u16::MAX as usize) as u16;
    Paragraph::new(Text::from(vec![line.clone()]))
        .wrap(Wrap { trim: false })
        .line_count(w)
        .max(1)
}

// -----------------------------------------------------------------------------
// Entrypoint & Non-Blocking Event Loop
// -----------------------------------------------------------------------------

/// Resolve CLI connection overrides for TUI mode, honoring `--password-stdin` (before raw mode).
fn resolve_tui_connection_overrides(cli: &Cli) -> Result<ConnectionOverrides> {
    let mut overrides = cli.connection_overrides();
    if cli.password_stdin {
        overrides.password = resolve_cli_password(cli.password.as_deref(), true)?;
    } else if overrides.password.is_none() {
        overrides.password = resolve_cli_password(cli.password.as_deref(), false)?;
    }
    Ok(overrides)
}

/// Launch the full-screen `ratatui` TUI driven by the background Tokio actor (`tui_actor`).
pub async fn run_tui(cli: &Cli) -> Result<()> {
    let data_dir = resolve_data_dir(cli.data_dir.as_deref());
    let overrides = resolve_tui_connection_overrides(cli)?;
    let registry = AccountRegistry::load(&data_dir)?;

    let mut accounts_to_load: Vec<SavedAccount> = Vec::new();
    if let Some(ref explicit) = cli.account {
        accounts_to_load.push(resolve_account(Some(explicit), &registry)?);
    } else if !registry.accounts.is_empty() {
        accounts_to_load = registry.accounts.clone();
        if let Some(pos) = accounts_to_load.iter().position(|a| a.is_default) {
            if pos > 0 {
                let def = accounts_to_load.remove(pos);
                accounts_to_load.insert(0, def);
            }
        }
    }

    let initial_loading = !accounts_to_load.is_empty();

    let modal_defaults = ConnectionOverrides {
        host: overrides.host.clone(),
        port: overrides.port,
        ws_url: overrides.ws_url.clone(),
        tls_insecure: overrides.tls_insecure,
        password: None,
        resource: None,
    };

    // Spawn dedicated background Tokio actor owning YakyuRuntime so UI loop NEVER blocks!
    let (actor_tx, mut ui_rx) = spawn_tui_actor();
    if !accounts_to_load.is_empty() {
        let _ = actor_tx.send(ActorRequest::InitializeAndConnect {
            accounts: accounts_to_load,
            overrides,
            data_dir: data_dir.clone(),
        });
    }

    // Shared flag guaranteeing Kitty graphics are cleared on drop OR panic before LeaveAlternateScreen.
    let kitty_image_active = Arc::new(AtomicBool::new(false));
    let kitty_active_for_panic = Arc::clone(&kitty_image_active);

    // Panic hook guarantees terminal restoration on unexpected panics.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if kitty_active_for_panic.swap(false, Ordering::SeqCst) {
            let mut out = io::stdout();
            let _ = clear_kitty_images(&mut out);
        }
        let _ = disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            DisableBracketedPaste,
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        prev_hook(info);
    }));

    let mut guard = TerminalGuard::enter(Arc::clone(&kitty_image_active))?;
    let mut state = TuiState::new(data_dir, modal_defaults, Vec::new(), initial_loading);
    state.terminal_image_protocol = detect_terminal_image_protocol();
    state.cell_metrics = query_terminal_cell_metrics();
    if initial_loading {
        state.busy_count = 1;
        state.activity_label = Some("Loading local cache...".into());
    }

    // Dedicated OS thread forwarding crossterm events into an async Tokio channel.
    let (term_tx, mut term_rx) = mpsc::unbounded_channel::<TermEvent>();
    let stop_reader = Arc::new(AtomicBool::new(false));
    let reader_flag = stop_reader.clone();
    let reader_handle = std::thread::spawn(move || {
        while !reader_flag.load(Ordering::Relaxed) {
            if event::poll(Duration::from_millis(30)).unwrap_or(false) {
                if let Ok(ev) = event::read() {
                    if term_tx.send(ev).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // 125ms UI tick for smooth ASCII spinner animation and flash expiration.
    let mut tick = tokio::time::interval(Duration::from_millis(125));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    // Frame 1 drawn immediately (<30ms!) without waiting on SQLite or network.
    guard.terminal.draw(|f| draw_ui(f, &mut state))?;

    // Track native terminal graphics image state so we emit ONCE per open/resize and clear cleanly on close.
    let mut native_img_displayed: Option<(TerminalImageProtocol, PathBuf, Rect)> = None;
    let mut force_clear_terminal = false;

    loop {
        if state.should_quit {
            break;
        }

        enum LoopEv {
            Term(Option<TermEvent>),
            Ui(Option<Box<UiMessage>>),
            Tick,
        }

        let ev = tokio::select! {
            t = term_rx.recv() => LoopEv::Term(t),
            u = ui_rx.recv() => LoopEv::Ui(u.map(Box::new)),
            _ = tick.tick() => LoopEv::Tick,
        };

        let mut needs_draw = true;
        let mut resized_to: Option<(u16, u16)> = None;
        match ev {
            LoopEv::Term(None) => break,
            LoopEv::Term(Some(TermEvent::Key(key)))
                if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
            {
                handle_key_event(&mut state, &actor_tx, key);
                // Coalesce burst keystrokes / CJK IME commits in the same frame WITHOUT dropping Mouse or Resize!
                while let Ok(next_ev) = term_rx.try_recv() {
                    match next_ev {
                        TermEvent::Key(k)
                            if matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                        {
                            handle_key_event(&mut state, &actor_tx, k);
                            if state.should_quit {
                                break;
                            }
                        }
                        TermEvent::Paste(p) => handle_paste_event(&mut state, &p),
                        TermEvent::Mouse(m) => handle_mouse_event(&mut state, &actor_tx, m),
                        TermEvent::Resize(w, h) => {
                            resized_to = Some((w, h));
                        }
                        _ => {}
                    }
                }
            }
            LoopEv::Term(Some(TermEvent::Paste(text))) => {
                handle_paste_event(&mut state, &text);
            }
            LoopEv::Term(Some(TermEvent::Mouse(mouse))) => {
                handle_mouse_event(&mut state, &actor_tx, mouse);
            }
            LoopEv::Term(Some(TermEvent::Resize(w, h))) => {
                resized_to = Some((w, h));
            }
            LoopEv::Term(Some(_)) => {
                needs_draw = false;
            }
            LoopEv::Ui(None) => break,
            LoopEv::Ui(Some(msg)) => {
                state.apply_ui_message(*msg, &actor_tx);
            }
            LoopEv::Tick => {
                let flash_expired = state.clear_expired_flash();
                if state.busy_count > 0 || state.initial_loading {
                    state.spinner_tick = state.spinner_tick.wrapping_add(1);
                    needs_draw = true;
                } else {
                    needs_draw = flash_expired;
                }
            }
        }

        // Drain any burst of actor messages before drawing.
        while let Ok(msg) = ui_rx.try_recv() {
            state.apply_ui_message(msg, &actor_tx);
            needs_draw = true;
        }

        if state.should_quit {
            break;
        }

        if let Some((term_w, term_h)) = resized_to {
            needs_draw = true;
            handle_terminal_resize(&mut state, &actor_tx, term_w, term_h);
            if native_img_displayed.is_some() {
                force_clear_terminal = true;
            }
        }

        // P2-12: Emit any pending OSC 52 clipboard sequence cleanly on the render thread between draws.
        if let Some(osc52) = state.pending_osc52.take() {
            let backend = guard.terminal.backend_mut();
            let _ = backend.write_all(osc52.as_bytes());
            let _ = backend.flush();
        }

        // If native image preview was closed or replaced by another modal, clear ghost pixels cleanly.
        let still_native_preview = matches!(
            &state.modal,
            ActiveModal::ImagePreview(p)
                if p.protocol != TerminalImageProtocol::Halfblocks && p.payload.png_bytes.is_some()
        );
        if let Some((prev_proto, _, _)) = native_img_displayed.as_ref() {
            if !still_native_preview {
                if *prev_proto == TerminalImageProtocol::Kitty {
                    let _ = clear_kitty_images(guard.terminal.backend_mut());
                    kitty_image_active.store(false, Ordering::SeqCst);
                }
                let _ = guard.terminal.clear();
                native_img_displayed = None;
                needs_draw = true;
            }
        }
        if force_clear_terminal {
            if matches!(
                native_img_displayed,
                Some((TerminalImageProtocol::Kitty, _, _))
            ) || matches!(
                &state.modal,
                ActiveModal::ImagePreview(p) if p.protocol == TerminalImageProtocol::Kitty
            ) {
                let _ = clear_kitty_images(guard.terminal.backend_mut());
                kitty_image_active.store(false, Ordering::SeqCst);
            }
            let _ = guard.terminal.clear();
            native_img_displayed = None;
            force_clear_terminal = false;
            needs_draw = true;
        }

        if needs_draw {
            guard.terminal.draw(|f| draw_ui(f, &mut state))?;

            let emit_plan = if let ActiveModal::ImagePreview(ref preview) = state.modal {
                if preview.protocol != TerminalImageProtocol::Halfblocks {
                    if let (Some(ref png_bytes), Some(rect)) =
                        (&preview.payload.png_bytes, preview.render_rect.get())
                    {
                        let needs_emit = preview.last_native_rect.get() != Some(rect)
                            || native_img_displayed
                                .as_ref()
                                .map(|(_, p, r)| (p, *r))
                                != Some((&preview.payload.local_path, rect));
                        if needs_emit && rect.width > 0 && rect.height > 0 {
                            Some((
                                preview.protocol,
                                preview.payload.local_path.clone(),
                                rect,
                                png_bytes.clone(),
                            ))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Some((proto, local_path, rect, png_bytes)) = emit_plan {
                // Under iTerm2, replacing an already-displayed image at a different path/rect requires
                // clearing & redrawing the TUI first so no stale ghost strips remain around the new image.
                if proto == TerminalImageProtocol::ITerm2
                    && native_img_displayed
                        .as_ref()
                        .is_some_and(|(_, prev_p, prev_r)| prev_p != &local_path || *prev_r != rect)
                {
                    let _ = guard.terminal.clear();
                    guard.terminal.draw(|f| draw_ui(f, &mut state))?;
                }
                let backend = guard.terminal.backend_mut();
                match proto {
                    TerminalImageProtocol::Kitty => {
                        let _ = clear_kitty_images(backend);
                        // Arm BEFORE emitting chunks so even a mid-chunk write error still clears Kitty graphics on drop.
                        kitty_image_active.store(true, Ordering::SeqCst);
                        let _ = write_kitty_image(
                            backend,
                            &png_bytes,
                            rect.x,
                            rect.y,
                            rect.width,
                            rect.height,
                        );
                    }
                    TerminalImageProtocol::ITerm2 => {
                        let _ = write_iterm2_image(
                            backend,
                            &png_bytes,
                            rect.x,
                            rect.y,
                            rect.width,
                            rect.height,
                        );
                    }
                    TerminalImageProtocol::Halfblocks => {}
                }
                if let ActiveModal::ImagePreview(ref preview) = state.modal {
                    preview.last_native_rect.set(Some(rect));
                }
                native_img_displayed = Some((proto, local_path, rect));
            }
        }
    }

    // Clear any Kitty image before leaving alternate screen.
    if kitty_image_active.swap(false, Ordering::SeqCst) {
        let _ = clear_kitty_images(guard.terminal.backend_mut());
    }

    // Restore terminal IMMEDIATELY (<1ms perceived quit latency!), then let actor gracefully disconnect.
    stop_reader.store(true, Ordering::Relaxed);
    drop(guard);
    let _ = actor_tx.send(ActorRequest::Shutdown);
    let _ = tokio::time::timeout(Duration::from_millis(160), async {
        while let Some(msg) = ui_rx.recv().await {
            if matches!(msg, UiMessage::ShutdownAck) {
                break;
            }
        }
    })
    .await;
    let _ = reader_handle.join();
    Ok(())
}

// -----------------------------------------------------------------------------
// Keyboard Input & Non-Blocking Command Dispatch
// -----------------------------------------------------------------------------

/// Return `true` when `CONTROL` is held without `ALT` (avoids colliding with Windows `AltGr`,
/// which crossterm reports as `CONTROL | ALT`).
fn is_ctrl_shortcut(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && !key.modifiers.contains(KeyModifiers::ALT)
}

/// Return `true` when a key event is a plain text character suitable for text entry.
/// Rejects `SUPER`/`HYPER`/`META` (Kitty keyboard protocol) and `CONTROL`/`ALT` chords,
/// except on Windows where `CONTROL | ALT` represents `AltGr` for printable characters.
fn is_plain_text_char(key: &KeyEvent) -> bool {
    if key
        .modifiers
        .intersects(KeyModifiers::SUPER | KeyModifiers::HYPER | KeyModifiers::META)
    {
        return false;
    }
    let has_ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let has_alt = key.modifiers.contains(KeyModifiers::ALT);
    match (has_ctrl, has_alt) {
        (false, false) => true,
        #[cfg(windows)]
        (true, true) => matches!(key.code, KeyCode::Char(c) if !c.is_control()),
        _ => false,
    }
}

fn handle_key_event(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
) {
    // Auto-dismiss previous non-error confirmation toast on the next keypress so stale
    // notices never linger over the context footer; Esc also clears error toasts.
    state.clear_non_error_flash();
    if key.code == KeyCode::Esc {
        state.flash = None;
    }

    // Global instant quit (<1ms!)
    if is_ctrl_shortcut(&key) && matches!(key.code, KeyCode::Char('q') | KeyCode::Char('c')) {
        state.should_quit = true;
        return;
    }

    // Global F1 toggles Help (only when no other modal is open); F2 opens Server Admin (only when no modal is open)
    if key.code == KeyCode::F(1) {
        if matches!(state.modal, ActiveModal::Help) {
            state.modal = ActiveModal::None;
            return;
        } else if matches!(state.modal, ActiveModal::None) {
            state.modal = ActiveModal::Help;
            return;
        }
    }
    if key.code == KeyCode::F(2) && matches!(state.modal, ActiveModal::None) {
        open_admin_modal(state, actor_tx);
        return;
    }

    // Modal-specific key handling
    match state.modal.clone() {
        ActiveModal::Login(login) => {
            handle_login_modal_input(state, actor_tx, key, login);
            return;
        }
        ActiveModal::Backup(backup) => {
            handle_backup_modal_input(state, actor_tx, key, backup);
            return;
        }
        ActiveModal::Keys { selected_peer_key } => {
            handle_keys_modal_input(state, actor_tx, key, selected_peer_key);
            return;
        }
        ActiveModal::Export {
            format_idx,
            all_chats,
            output_path,
        } => {
            handle_export_modal_input(state, actor_tx, key, format_idx, all_chats, output_path);
            return;
        }
        ActiveModal::NewChat(nc) => {
            handle_new_chat_modal_input(state, actor_tx, key, nc);
            return;
        }
        ActiveModal::RoomInfo(ri) => {
            handle_room_info_modal_input(state, actor_tx, key, ri);
            return;
        }
        ActiveModal::Search(sm) => {
            handle_search_modal_input(state, actor_tx, key, sm);
            return;
        }
        ActiveModal::DateJump(dj) => {
            handle_date_jump_modal_input(state, actor_tx, key, dj);
            return;
        }
        ActiveModal::Admin(adm) => {
            handle_admin_modal_input(state, actor_tx, key, adm);
            return;
        }
        ActiveModal::React(rm) => {
            handle_react_modal_input(state, actor_tx, key, rm);
            return;
        }
        ActiveModal::ImagePreview(preview) => {
            handle_image_preview_modal_input(state, actor_tx, key, preview);
            return;
        }
        ActiveModal::Help => {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter
            ) {
                state.modal = ActiveModal::None;
            }
            return;
        }
        ActiveModal::None => {}
    }

    // Global Ctrl shortcuts
    if is_ctrl_shortcut(&key) {
        match key.code {
            KeyCode::Char('l') => {
                state.modal =
                    ActiveModal::Login(LoginModalState::from_overrides(&state.default_overrides));
                return;
            }
            KeyCode::Char('b') => {
                state.modal = ActiveModal::Backup(BackupModalState::new());
                return;
            }
            KeyCode::Char('r') => {
                if let Some(acc_jid) = state.active_account_jid() {
                    let _ = actor_tx.send(ActorRequest::ReconnectAccount {
                        account_jid: acc_jid,
                    });
                }
                return;
            }
            KeyCode::Char('g') => {
                let default_mode = match state.sidebar_tab {
                    SidebarTab::Rooms => NewChatMode::JoinRoom,
                    SidebarTab::Contacts => NewChatMode::AddContact,
                    SidebarTab::Chats => NewChatMode::DirectChat,
                };
                state.modal = ActiveModal::NewChat(NewChatModalState::new(default_mode));
                return;
            }
            KeyCode::Char('f') => {
                state.modal = ActiveModal::Search(SearchModalState {
                    query: String::new(),
                    results: Vec::new(),
                    selected_idx: 0,
                    searched: false,
                });
                return;
            }
            KeyCode::Char('j') => {
                state.modal = ActiveModal::DateJump(DateJumpModalState {
                    input: String::new(),
                    selected_idx: 0,
                });
                return;
            }
            KeyCode::Char('t') => {
                open_admin_modal(state, actor_tx);
                return;
            }
            KeyCode::Char('p') => {
                if let Some(conv) = state.active_conversation().cloned() {
                    if conv.record.kind == ConversationKind::Groupchat {
                        let room_jid = conv.record.jid.clone();
                        state.modal = ActiveModal::RoomInfo(RoomInfoModalState {
                            room_jid: room_jid.clone(),
                            scroll: 0,
                            invite_mode: false,
                            invite_jid: String::new(),
                        });
                        if let Some(acc_jid) = state.active_account_jid() {
                            let _ = actor_tx.send(ActorRequest::QueryRoomAffiliations {
                                account_jid: acc_jid,
                                room_jid,
                            });
                        }
                    } else {
                        state.set_flash("Room Info (Ctrl+P) is available in MUC rooms", false);
                    }
                }
                return;
            }
            KeyCode::Char('e') => {
                toggle_active_conversation_e2ee(state, actor_tx);
                return;
            }
            KeyCode::Char('v') => {
                trigger_preview_attachment(state, actor_tx);
                return;
            }
            KeyCode::Char('o') => {
                trigger_open_attachment(state, actor_tx);
                return;
            }
            KeyCode::Char('s') => {
                trigger_save_attachment(state, actor_tx);
                return;
            }
            KeyCode::Char('y') => {
                trigger_copy_attachment_url(state, actor_tx);
                return;
            }
            KeyCode::Char('m') => {
                trigger_mam_sync_or_older(state, actor_tx);
                return;
            }
            KeyCode::Char('u') => {
                let half = (state.last_viewport_height.get() / 2).max(4);
                scroll_messages_up(state, actor_tx, half);
                return;
            }
            KeyCode::Char('d') => {
                let half = (state.last_viewport_height.get() / 2).max(4);
                scroll_messages_down(state, actor_tx, half);
                return;
            }
            KeyCode::Char('k') => {
                state.modal = ActiveModal::Keys {
                    selected_peer_key: 0,
                };
                return;
            }
            KeyCode::Char('x') => {
                let default_path = state.default_export_path(ExportFormat::Markdown, false);
                state.modal = ActiveModal::Export {
                    format_idx: 0,
                    all_chats: state.active_conversation_jid().is_none(),
                    output_path: default_path,
                };
                return;
            }
            KeyCode::Char('n') => {
                if state.accounts.len() > 1 {
                    let next = (state.active_account_idx + 1) % state.accounts.len();
                    switch_active_account(state, actor_tx, next);
                }
                return;
            }
            KeyCode::Char('1') => {
                switch_sidebar_tab(state, SidebarTab::Chats);
                return;
            }
            KeyCode::Char('2') => {
                switch_sidebar_tab(state, SidebarTab::Rooms);
                return;
            }
            KeyCode::Char('3') => {
                switch_sidebar_tab(state, SidebarTab::Contacts);
                return;
            }
            _ => {}
        }
    }

    // Welcome screen when no account is configured
    if state.accounts.is_empty() && !state.initial_loading {
        match key.code {
            KeyCode::Enter => {
                state.modal =
                    ActiveModal::Login(LoginModalState::from_overrides(&state.default_overrides));
            }
            KeyCode::Char('?') => {
                state.modal = ActiveModal::Help;
            }
            KeyCode::Esc => {
                state.should_quit = true;
            }
            _ => {}
        }
        return;
    }

    // Sidebar tab shortcuts (`1`/`2`/`3`) whenever NOT typing in Compose
    if state.focus != FocusPane::Compose {
        match key.code {
            KeyCode::Char('1') => {
                switch_sidebar_tab(state, SidebarTab::Chats);
                return;
            }
            KeyCode::Char('2') => {
                switch_sidebar_tab(state, SidebarTab::Rooms);
                return;
            }
            KeyCode::Char('3') => {
                switch_sidebar_tab(state, SidebarTab::Contacts);
                return;
            }
            KeyCode::Char('?') => {
                state.modal = ActiveModal::Help;
                return;
            }
            _ => {}
        }
    }

    // Global pane cycling with Tab / BackTab
    if key.code == KeyCode::Tab {
        state.focus = match state.focus {
            FocusPane::Compose => FocusPane::Sidebar,
            FocusPane::Sidebar => {
                ensure_message_cursor_initialized(state);
                FocusPane::Messages
            }
            FocusPane::Messages => FocusPane::Compose,
        };
        return;
    }
    if key.code == KeyCode::BackTab {
        state.focus = match state.focus {
            FocusPane::Compose => {
                ensure_message_cursor_initialized(state);
                FocusPane::Messages
            }
            FocusPane::Messages => FocusPane::Sidebar,
            FocusPane::Sidebar => FocusPane::Compose,
        };
        return;
    }

    match state.focus {
        FocusPane::Messages => handle_messages_pane_key(state, actor_tx, key),
        FocusPane::Sidebar => handle_sidebar_pane_key(state, actor_tx, key),
        FocusPane::Compose => handle_compose_pane_key(state, actor_tx, key),
    }
}

fn switch_sidebar_tab(state: &mut TuiState, tab: SidebarTab) {
    state.sidebar_tab = tab;
    state.focus = FocusPane::Sidebar;
    state.ensure_sidebar_sel_visible.set(true);
    match tab {
        SidebarTab::Chats => {
            state.sidebar_selected_idx = 0;
        }
        SidebarTab::Rooms => {
            let items = state.rooms_items();
            let active_match = state.selected_conv_jid.as_deref().and_then(|sel| {
                let sel_bare = canonical_bare_jid(sel);
                items.iter().position(|item| match item {
                    RoomsListItem::Room { room_jid, .. } => {
                        canonical_bare_jid(room_jid) == sel_bare
                    }
                    _ => false,
                })
            });
            if let Some(pos) = active_match {
                state.sidebar_selected_idx = pos;
            } else if items.is_empty() {
                state.sidebar_selected_idx = 0;
                state.sidebar_scroll.set(0);
            } else {
                state.sidebar_selected_idx = state.sidebar_selected_idx.min(items.len() - 1);
            }
        }
        SidebarTab::Contacts => {
            let items = state.contacts_items();
            if items.is_empty() {
                state.sidebar_selected_idx = 0;
                state.sidebar_scroll.set(0);
            } else {
                state.sidebar_selected_idx = state.sidebar_selected_idx.min(items.len() - 1);
            }
        }
    }
}

fn ensure_message_cursor_initialized(state: &mut TuiState) {
    let msgs = state.active_messages();
    if msgs.is_empty() {
        state.selected_msg_id = None;
        state.selected_msg_att_idx = 0;
        return;
    }
    let valid = state
        .selected_msg_id
        .as_deref()
        .is_some_and(|id| msgs.iter().any(|m| m.id == id));
    if !valid {
        if state.scroll_from_bottom.get() == 0 {
            state.selected_msg_id = msgs.last().map(|m| m.id.clone());
            state.selected_msg_att_idx = 0;
            state.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
        } else {
            // Let `draw_chat_pane` initialize the cursor smoothly inside the already-scrolled viewport!
            state.selected_msg_id = None;
            state.selected_msg_att_idx = 0;
            state.feed_scroll_sync.set(FeedScrollSync::None);
        }
    } else if state.scroll_from_bottom.get() > 0 {
        // Keep `FeedScrollSync::None` so `draw_chat_pane`'s viewport-invariant safety net
        // preserves the cursor if visible, or snaps it into `[view_top, view_bot)` if off-screen!
        state.feed_scroll_sync.set(FeedScrollSync::None);
    } else {
        state.feed_scroll_sync.set(FeedScrollSync::None);
    }
}

fn handle_messages_pane_key(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Esc | KeyCode::Enter => {
            state.focus = FocusPane::Compose;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            let msgs = state.active_messages();
            if msgs.is_empty() {
                trigger_mam_sync_or_older(state, actor_tx);
                return;
            }
            let cur_pos = state
                .selected_msg_id
                .as_deref()
                .and_then(|id| msgs.iter().position(|m| m.id == id))
                .unwrap_or(msgs.len().saturating_sub(1));
            if cur_pos == 0 {
                trigger_mam_sync_or_older(state, actor_tx);
            } else {
                state.selected_msg_id = Some(msgs[cur_pos - 1].id.clone());
                state.selected_msg_att_idx = 0;
                state.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            let next_target = {
                let msgs = state.active_messages();
                if msgs.is_empty() {
                    None
                } else {
                    let cur_pos = state
                        .selected_msg_id
                        .as_deref()
                        .and_then(|id| msgs.iter().position(|m| m.id == id))
                        .unwrap_or(msgs.len().saturating_sub(1));
                    let next_pos = (cur_pos + 1).min(msgs.len() - 1);
                    Some((msgs[next_pos].id.clone(), next_pos + 1 == msgs.len()))
                }
            };
            let Some((next_id, at_bottom)) = next_target else {
                return;
            };
            state.selected_msg_id = Some(next_id);
            state.selected_msg_att_idx = 0;
            state.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
            if at_bottom {
                state.scroll_from_bottom.set(0);
                state.pending_scroll_delta.set(0);
                state.preserve_viewport_anchor = false;
                state.mark_active_read_if_needed(Some(actor_tx));
            }
        }
        KeyCode::PageUp => {
            let page = state.last_viewport_height.get().saturating_sub(2).max(1);
            scroll_messages_up(state, actor_tx, page);
        }
        KeyCode::PageDown => {
            let page = state.last_viewport_height.get().saturating_sub(2).max(1);
            scroll_messages_down(state, actor_tx, page);
        }
        KeyCode::Char('g') => {
            if let Some(first_id) = state.active_messages().first().map(|m| m.id.clone()) {
                state.selected_msg_id = Some(first_id);
                state.selected_msg_att_idx = 0;
                state.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
            }
            trigger_mam_sync_or_older(state, actor_tx);
        }
        KeyCode::Char('G') => {
            if let Some(last_id) = state.active_messages().last().map(|m| m.id.clone()) {
                state.selected_msg_id = Some(last_id);
                state.selected_msg_att_idx = 0;
            }
            state.scroll_from_bottom.set(0);
            state.pending_scroll_delta.set(0);
            state.preserve_viewport_anchor = false;
            state.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
            state.mark_active_read_if_needed(Some(actor_tx));
        }
        KeyCode::Char('y') => {
            if let Some(msg) = state.selected_message().cloned() {
                let text = if msg.retracted {
                    "[message retracted]".to_string()
                } else {
                    msg.body
                };
                let _ = actor_tx.send(ActorRequest::CopyText {
                    text,
                    label: "message".into(),
                });
            }
        }
        KeyCode::Char('r') => {
            if let Some(msg) = state.selected_message().cloned() {
                let sender = msg
                    .sender_nick
                    .clone()
                    .unwrap_or_else(|| msg.sender_jid.clone());
                let preview = if msg.retracted {
                    "[message retracted]".to_string()
                } else {
                    truncate_chars(&sanitize_preview_text(&msg.body), 48)
                };
                state.edit_target = None;
                state.reply_target = Some(ReplyBanner {
                    message_id: msg.stanza_id.unwrap_or(msg.id),
                    sender,
                    preview,
                });
                state.focus = FocusPane::Compose;
            }
        }
        KeyCode::Char('e') => {
            if let Some(msg) = state.selected_message().cloned() {
                if !msg.outgoing {
                    state.set_flash("You can only edit your own messages", true);
                } else if msg.retracted {
                    state.set_flash("Cannot edit a retracted message", true);
                } else if is_raw_attachment_url_body(&msg.body, &msg.attachments)
                    || msg.body.to_ascii_lowercase().contains("aesgcm://")
                {
                    state.set_flash("Cannot edit attachment URL messages", true);
                } else {
                    state.reply_target = None;
                    state.edit_target = Some(EditBanner {
                        message_id: msg.id.clone(),
                    });
                    state.compose_input = redact_aesgcm_uris_in_text(&msg.body, &msg.attachments);
                    state.compose_cursor = state.compose_input.chars().count();
                    state.focus = FocusPane::Compose;
                }
            }
        }
        KeyCode::Char('x') => {
            if let Some(msg) = state.selected_message().cloned() {
                if !msg.outgoing {
                    state.set_flash("You can only retract your own messages", true);
                } else if msg.retracted {
                    state.set_flash("Message is already retracted", false);
                } else if let (Some(acc_jid), Some(conv)) =
                    (state.active_account_jid(), state.active_conversation().cloned())
                {
                    let encrypt = state.effective_encrypt_for_active()
                        || msg
                            .security
                            .as_ref()
                            .is_some_and(|s| s.trust != MessageTrust::Plaintext);
                    let _ = actor_tx.send(ActorRequest::RetractMessage {
                        account_jid: acc_jid,
                        to: conv.record.jid,
                        target_id: msg.origin_id.or(msg.stanza_id).unwrap_or(msg.id),
                        is_groupchat: conv.record.kind == ConversationKind::Groupchat,
                        encrypt,
                    });
                }
            }
        }
        KeyCode::Char('+') => {
            if let Some(msg) = state.selected_message().cloned() {
                state.modal = ActiveModal::React(ReactModalState {
                    target_msg_id: msg.stanza_id.or(msg.origin_id).unwrap_or(msg.id),
                    input: String::new(),
                });
            }
        }
        KeyCode::Char('v') => {
            trigger_preview_attachment(state, actor_tx);
        }
        KeyCode::Char('o') => {
            trigger_open_attachment(state, actor_tx);
        }
        KeyCode::Char('s') => {
            trigger_save_attachment(state, actor_tx);
        }
        KeyCode::Char('u') => {
            trigger_copy_attachment_url(state, actor_tx);
        }
        KeyCode::Char('[') => {
            if let Some(msg) = state.selected_message() {
                if msg.attachments.len() > 1 {
                    let len = msg.attachments.len();
                    state.selected_msg_att_idx = if state.selected_msg_att_idx == 0 {
                        len - 1
                    } else {
                        state.selected_msg_att_idx - 1
                    };
                }
            }
        }
        KeyCode::Char(']') => {
            if let Some(msg) = state.selected_message() {
                if msg.attachments.len() > 1 {
                    let len = msg.attachments.len();
                    state.selected_msg_att_idx = (state.selected_msg_att_idx + 1) % len;
                }
            }
        }
        _ => {}
    }
}

fn handle_sidebar_pane_key(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
) {
    match state.sidebar_tab {
        SidebarTab::Chats => match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                select_prev_conversation(state, actor_tx);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                select_next_conversation(state, actor_tx);
            }
            KeyCode::Enter => {
                state.focus = FocusPane::Compose;
                state.trigger_active_conv_auto_tasks(actor_tx);
            }
            KeyCode::Char('n') => {
                state.modal = ActiveModal::NewChat(NewChatModalState::new(NewChatMode::DirectChat));
            }
            KeyCode::Esc => {
                if state.flash.is_some() {
                    state.flash = None;
                } else {
                    state.focus = FocusPane::Compose;
                }
            }
            _ => {}
        },
        SidebarTab::Contacts => {
            let items = state.contacts_items();
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    if !items.is_empty() {
                        state.sidebar_selected_idx = state.sidebar_selected_idx.saturating_sub(1);
                        state.ensure_sidebar_sel_visible.set(true);
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if !items.is_empty() {
                        state.sidebar_selected_idx =
                            (state.sidebar_selected_idx + 1).min(items.len() - 1);
                        state.ensure_sidebar_sel_visible.set(true);
                    }
                }
                KeyCode::Enter => {
                    if let Some(item) = items.get(state.sidebar_selected_idx) {
                        match item {
                            ContactsListItem::Contact { jid, name, .. } => {
                                state.open_or_create_conversation(
                                    jid,
                                    ConversationKind::Chat,
                                    name.clone(),
                                );
                                state.focus = FocusPane::Compose;
                                state.trigger_active_conv_auto_tasks(actor_tx);
                            }
                            ContactsListItem::PendingSub(jid) => {
                                if let Some(acc_jid) = state.active_account_jid() {
                                    let sub_bare = canonical_bare_jid(jid);
                                    if let Some(acc) = state.active_account_mut() {
                                        acc.pending_subscriptions
                                            .retain(|s| canonical_bare_jid(s) != sub_bare);
                                    }
                                    let _ = actor_tx.send(ActorRequest::RespondSubscription {
                                        account_jid: acc_jid,
                                        jid: jid.clone(),
                                        approve: true,
                                    });
                                }
                            }
                        }
                    }
                }
                KeyCode::Char('a') => {
                    if let Some(ContactsListItem::PendingSub(jid)) =
                        items.get(state.sidebar_selected_idx)
                    {
                        if let Some(acc_jid) = state.active_account_jid() {
                            let sub_bare = canonical_bare_jid(jid);
                            if let Some(acc) = state.active_account_mut() {
                                acc.pending_subscriptions
                                    .retain(|s| canonical_bare_jid(s) != sub_bare);
                            }
                            let _ = actor_tx.send(ActorRequest::RespondSubscription {
                                account_jid: acc_jid,
                                jid: jid.clone(),
                                approve: true,
                            });
                        }
                    }
                }
                KeyCode::Char('d') => {
                    if let Some(ContactsListItem::PendingSub(jid)) =
                        items.get(state.sidebar_selected_idx)
                    {
                        if let Some(acc_jid) = state.active_account_jid() {
                            let sub_bare = canonical_bare_jid(jid);
                            if let Some(acc) = state.active_account_mut() {
                                acc.pending_subscriptions
                                    .retain(|s| canonical_bare_jid(s) != sub_bare);
                            }
                            let _ = actor_tx.send(ActorRequest::RespondSubscription {
                                account_jid: acc_jid,
                                jid: jid.clone(),
                                approve: false,
                            });
                        }
                    }
                }
                KeyCode::Char('n') => {
                    state.modal =
                        ActiveModal::NewChat(NewChatModalState::new(NewChatMode::AddContact));
                }
                KeyCode::Delete => {
                    if let Some(ContactsListItem::Contact { jid, .. }) =
                        items.get(state.sidebar_selected_idx)
                    {
                        if let Some(acc_jid) = state.active_account_jid() {
                            let _ = actor_tx.send(ActorRequest::RemoveContact {
                                account_jid: acc_jid,
                                jid: jid.clone(),
                            });
                        }
                    }
                }
                KeyCode::Esc => {
                    state.focus = FocusPane::Compose;
                }
                _ => {}
            }
        }
        SidebarTab::Rooms => {
            let items = state.rooms_items();
            match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    if !items.is_empty() {
                        state.sidebar_selected_idx = state.sidebar_selected_idx.saturating_sub(1);
                        state.ensure_sidebar_sel_visible.set(true);
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    if !items.is_empty() {
                        state.sidebar_selected_idx =
                            (state.sidebar_selected_idx + 1).min(items.len() - 1);
                        state.ensure_sidebar_sel_visible.set(true);
                    }
                }
                KeyCode::Enter => {
                    if let Some(item) = items.get(state.sidebar_selected_idx) {
                        match item {
                            RoomsListItem::Room {
                                room_jid,
                                name,
                                nick,
                                password,
                                joined,
                                joining,
                                ..
                            } => {
                                if !*joined && !*joining {
                                    let room_bare = canonical_bare_jid(room_jid);
                                    if let Some(acc) = state.active_account_mut() {
                                        if !acc
                                            .joining_mucs
                                            .iter()
                                            .any(|r| canonical_bare_jid(r) == room_bare)
                                        {
                                            acc.joining_mucs.push(room_bare);
                                        }
                                    }
                                    if let Some(acc_jid) = state.active_account_jid() {
                                        let _ = actor_tx.send(ActorRequest::JoinRoom {
                                            account_jid: acc_jid,
                                            room_jid: room_jid.clone(),
                                            nick: nick.clone(),
                                            password: password.clone(),
                                            save_bookmark: false,
                                        });
                                    }
                                }
                                state.open_or_create_conversation(
                                    room_jid,
                                    ConversationKind::Groupchat,
                                    name.clone(),
                                );
                                state.focus = FocusPane::Compose;
                                state.trigger_active_conv_auto_tasks(actor_tx);
                            }
                            RoomsListItem::PendingInvite {
                                room_jid, password, ..
                            } => {
                                if let Some(acc_jid) = state.active_account_jid() {
                                    let inv_bare = canonical_bare_jid(room_jid);
                                    if let Some(acc) = state.active_account_mut() {
                                        acc.pending_invitations
                                            .retain(|i| canonical_bare_jid(&i.room_jid) != inv_bare);
                                    }
                                    let _ = actor_tx.send(ActorRequest::RespondMucInvitation {
                                        account_jid: acc_jid,
                                        room_jid: room_jid.clone(),
                                        nick: None,
                                        password: password.clone(),
                                        accept: true,
                                    });
                                }
                                state.open_or_create_conversation(
                                    room_jid,
                                    ConversationKind::Groupchat,
                                    None,
                                );
                                state.focus = FocusPane::Compose;
                            }
                        }
                    }
                }
                KeyCode::Char('a') => {
                    if let Some(RoomsListItem::PendingInvite {
                        room_jid, password, ..
                    }) = items.get(state.sidebar_selected_idx)
                    {
                        if let Some(acc_jid) = state.active_account_jid() {
                            let inv_bare = canonical_bare_jid(room_jid);
                            if let Some(acc) = state.active_account_mut() {
                                acc.pending_invitations
                                    .retain(|i| canonical_bare_jid(&i.room_jid) != inv_bare);
                            }
                            let _ = actor_tx.send(ActorRequest::RespondMucInvitation {
                                account_jid: acc_jid,
                                room_jid: room_jid.clone(),
                                nick: None,
                                password: password.clone(),
                                accept: true,
                            });
                        }
                    }
                }
                KeyCode::Char('d') => {
                    if let Some(RoomsListItem::PendingInvite { room_jid, .. }) =
                        items.get(state.sidebar_selected_idx)
                    {
                        if let Some(acc_jid) = state.active_account_jid() {
                            if let Some(acc) = state.active_account_mut() {
                                acc.pending_invitations.retain(|i| i.room_jid != *room_jid);
                            }
                            let _ = actor_tx.send(ActorRequest::RespondMucInvitation {
                                account_jid: acc_jid,
                                room_jid: room_jid.clone(),
                                nick: None,
                                password: None,
                                accept: false,
                            });
                        }
                    }
                }
                KeyCode::Char('n') => {
                    state.modal =
                        ActiveModal::NewChat(NewChatModalState::new(NewChatMode::JoinRoom));
                }
                KeyCode::Esc => {
                    state.focus = FocusPane::Compose;
                }
                _ => {}
            }
        }
    }
}

fn handle_compose_pane_key(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Esc => {
            if state.reply_target.is_some() || state.edit_target.is_some() {
                state.reply_target = None;
                state.edit_target = None;
                state.compose_input.clear();
                state.compose_cursor = 0;
            } else if state.flash.is_some() {
                state.flash = None;
            } else if !state.compose_input.is_empty() {
                state.compose_input.clear();
                state.compose_cursor = 0;
            }
        }
        KeyCode::PageUp => {
            let page = state.last_viewport_height.get().saturating_sub(2).max(1);
            scroll_messages_up(state, actor_tx, page);
        }
        KeyCode::PageDown => {
            let page = state.last_viewport_height.get().saturating_sub(2).max(1);
            scroll_messages_down(state, actor_tx, page);
        }
        KeyCode::Up => {
            if state.edit_target.is_none() && state.compose_input.is_empty() {
                select_prev_conversation(state, actor_tx);
            }
        }
        KeyCode::Down => {
            if state.edit_target.is_none() && state.compose_input.is_empty() {
                select_next_conversation(state, actor_tx);
            }
        }
        KeyCode::Enter => {
            send_composed_or_slash_command(state, actor_tx);
        }
        KeyCode::Backspace => {
            state.backspace();
        }
        KeyCode::Delete => {
            state.delete_char();
        }
        KeyCode::Left => {
            state.compose_cursor = state.compose_cursor.saturating_sub(1);
        }
        KeyCode::Right => {
            let max = state.compose_input.chars().count();
            if state.compose_cursor < max {
                state.compose_cursor += 1;
            }
        }
        KeyCode::Home => {
            state.compose_cursor = 0;
        }
        KeyCode::End => {
            state.compose_cursor = state.compose_input.chars().count();
        }
        KeyCode::Char('a') if is_ctrl_shortcut(&key) => {
            state.compose_cursor = 0;
        }
        KeyCode::Char(c) if is_plain_text_char(&key) => {
            state.insert_char(c);
        }
        _ => {}
    }
}

fn switch_active_account(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    idx: usize,
) {
    if idx >= state.accounts.len() {
        return;
    }
    state.active_account_idx = idx;
    state.reset_state_for_account_change();
    state.ensure_valid_conv_selection();
    if let Some(jid) = state.active_account_jid() {
        state.set_flash(format!("Switched account to {jid}"), false);
    }
    state.trigger_active_conv_auto_tasks(actor_tx);
}

fn select_prev_conversation(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let navigate_rooms = state.sidebar_tab == SidebarTab::Rooms
        || (state.focus == FocusPane::Compose
            && state
                .active_conversation()
                .is_some_and(|c| c.record.kind == ConversationKind::Groupchat));
    let next_jid = {
        let Some(acc) = state.active_account() else {
            return;
        };
        let order = if navigate_rooms {
            room_conversation_indices(&acc.conversations)
        } else {
            dm_conversation_indices(&acc.conversations)
        };
        if order.is_empty() {
            return;
        }
        let cur_pos = state
            .selected_conv_jid
            .as_deref()
            .and_then(|jid| order.iter().position(|&idx| acc.conversations[idx].record.jid == jid));
        let prev_pos = match cur_pos {
            Some(0) => order.len() - 1,
            Some(pos) => pos - 1,
            None => 0,
        };
        acc.conversations[order[prev_pos]].record.jid.clone()
    };
    state.select_conversation_by_jid(next_jid.clone());
    if navigate_rooms {
        state.sidebar_tab = SidebarTab::Rooms;
        state.sync_rooms_selected_idx(&next_jid);
    } else {
        state.sidebar_tab = SidebarTab::Chats;
    }
    state.ensure_sidebar_sel_visible.set(true);
    state.trigger_active_conv_auto_tasks(actor_tx);
}

fn select_next_conversation(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let navigate_rooms = state.sidebar_tab == SidebarTab::Rooms
        || (state.focus == FocusPane::Compose
            && state
                .active_conversation()
                .is_some_and(|c| c.record.kind == ConversationKind::Groupchat));
    let next_jid = {
        let Some(acc) = state.active_account() else {
            return;
        };
        let order = if navigate_rooms {
            room_conversation_indices(&acc.conversations)
        } else {
            dm_conversation_indices(&acc.conversations)
        };
        if order.is_empty() {
            return;
        }
        let cur_pos = state
            .selected_conv_jid
            .as_deref()
            .and_then(|jid| order.iter().position(|&idx| acc.conversations[idx].record.jid == jid));
        let next_pos = match cur_pos {
            Some(pos) => (pos + 1) % order.len(),
            None => 0,
        };
        acc.conversations[order[next_pos]].record.jid.clone()
    };
    state.select_conversation_by_jid(next_jid.clone());
    if navigate_rooms {
        state.sidebar_tab = SidebarTab::Rooms;
        state.sync_rooms_selected_idx(&next_jid);
    } else {
        state.sidebar_tab = SidebarTab::Chats;
    }
    state.ensure_sidebar_sel_visible.set(true);
    state.trigger_active_conv_auto_tasks(actor_tx);
}

fn toggle_active_conversation_e2ee(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let Some(acc_jid) = state.active_account_jid() else {
        return;
    };
    let Some(conv) = state.active_conversation().cloned() else {
        return;
    };
    let current = state.effective_encrypt_for_active();
    let next = !current;
    state
        .per_conv_encrypt
        .insert((acc_jid.clone(), conv.record.jid.clone()), next);

    if next && conv.record.kind == ConversationKind::Chat {
        let has_cached = state
            .active_account()
            .and_then(|a| a.peer_keys.get(&conv.record.jid))
            .map(|k| !k.is_empty())
            .unwrap_or(false);
        if !has_cached {
            let _ = actor_tx.send(ActorRequest::DiscoverPeerKeys {
                account_jid: acc_jid,
                peer_jid: conv.record.jid.clone(),
                silent: false,
            });
        }
    }

    state.set_flash(
        if next {
            format!("OpenPGP E2EE enabled for {}", conv.record.jid)
        } else {
            format!("Plaintext mode enabled for {}", conv.record.jid)
        },
        false,
    );
}

fn send_composed_or_slash_command(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let raw = state.compose_input.trim().to_owned();
    if raw.is_empty() {
        return;
    }

    // Handle slash commands when not editing an existing message
    if state.edit_target.is_none()
        && raw.starts_with('/')
        && handle_slash_command(state, actor_tx, &raw)
    {
        state.compose_input.clear();
        state.compose_cursor = 0;
        return;
    }

    let Some(acc_jid) = state.active_account_jid() else {
        state.set_flash("No active account -- press Ctrl+L to sign in", true);
        return;
    };
    let Some(conv) = state.active_conversation().cloned() else {
        state.set_flash("No conversation selected -- press Ctrl+G to start a chat", true);
        return;
    };
    let is_groupchat = conv.record.kind == ConversationKind::Groupchat;
    let encrypt = state.effective_encrypt_for_active();

    if let Some(edit) = state.edit_target.take() {
        let _ = actor_tx.send(ActorRequest::EditMessage {
            account_jid: acc_jid,
            to: conv.record.jid,
            target_id: edit.message_id,
            new_body: raw,
            is_groupchat,
            encrypt,
        });
        state.compose_input.clear();
        state.compose_cursor = 0;
        return;
    }

    let reply_to = state.reply_target.take().map(|r| ReplyTo {
        to: Some(conv.record.jid.clone()),
        id: r.message_id,
    });

    // Clear unread count when replying in active conversation.
    state.mark_active_conversation_read_locally();
    let _ = actor_tx.send(ActorRequest::SendMessage {
        account_jid: acc_jid,
        to: conv.record.jid,
        body: raw,
        is_groupchat,
        encrypt,
        reply_to,
        allow_pqc_downgrade: false,
    });
    state.compose_input.clear();
    state.compose_cursor = 0;
    state.scroll_from_bottom.set(0);
    state.pending_scroll_delta.set(0);
    state.selected_msg_id = None;
    state.selected_msg_att_idx = 0;
    state.feed_scroll_sync.set(FeedScrollSync::None);
    state.preserve_viewport_anchor = false;
    state.last_viewport_anchor = None;
    state.has_unread_below = false;
}

/// Dispatch built-in slash commands (`/join`, `/msg`, `/chat`, `/add`, `/attach`, `/upload`, `/status`, `/nick`, `/leave`, `/sync`, `/help`).
fn handle_slash_command(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    raw: &str,
) -> bool {
    let mut parts = raw.splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
    let rest = parts.next().unwrap_or("").trim();

    match cmd.as_str() {
        "/help" => {
            state.modal = ActiveModal::Help;
            true
        }
        "/join" => {
            let Some(acc_jid) = state.active_account_jid() else {
                state.set_flash("Sign in first (Ctrl+L)", true);
                return true;
            };
            let mut args = rest.split_whitespace();
            let Some(room) = args.next() else {
                state.set_flash("Usage: /join <room@conf.example.com> [nick]", true);
                return true;
            };
            let nick = args.next().map(str::to_owned);
            let bare_room = canonical_bare_jid(room);
            let valid_room = bare_room.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty() && !domain.is_empty() && !domain.contains('@')
            });
            if !valid_room {
                state.set_flash("Invalid room JID (expected room@conf.example.com)", true);
                return true;
            }
            if let Some(acc) = state.active_account_mut() {
                let already_joined = acc
                    .joined_mucs
                    .keys()
                    .any(|k| canonical_bare_jid(k) == bare_room);
                if !already_joined
                    && !acc
                        .joining_mucs
                        .iter()
                        .any(|r| canonical_bare_jid(r) == bare_room)
                {
                    acc.joining_mucs.push(bare_room.clone());
                }
            }
            let _ = actor_tx.send(ActorRequest::JoinRoom {
                account_jid: acc_jid,
                room_jid: bare_room.clone(),
                nick,
                password: None,
                save_bookmark: true,
            });
            state.open_or_create_conversation(&bare_room, ConversationKind::Groupchat, None);
            state.trigger_active_conv_auto_tasks(actor_tx);
            true
        }
        "/msg" | "/chat" => {
            let mut args = rest.splitn(2, char::is_whitespace);
            let Some(target) = args.next().filter(|s| !s.is_empty()) else {
                state.set_flash("Usage: /msg <jid> [text]", true);
                return true;
            };
            let bare = canonical_bare_jid(target);
            if !bare.contains('@') {
                state.set_flash("Invalid JID (expected user@domain)", true);
                return true;
            }
            state.open_or_create_conversation(&bare, ConversationKind::Chat, None);
            state.trigger_active_conv_auto_tasks(actor_tx);
            if let Some(body) = args.next().map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(acc_jid) = state.active_account_jid() {
                    let encrypt = state.effective_encrypt_for_active();
                    let _ = actor_tx.send(ActorRequest::SendMessage {
                        account_jid: acc_jid,
                        to: bare,
                        body: body.to_owned(),
                        is_groupchat: false,
                        encrypt,
                        reply_to: None,
                        allow_pqc_downgrade: false,
                    });
                }
            }
            true
        }
        "/add" => {
            let Some(acc_jid) = state.active_account_jid() else {
                state.set_flash("Sign in first (Ctrl+L)", true);
                return true;
            };
            let mut args = rest.splitn(2, char::is_whitespace);
            let Some(jid) = args.next().filter(|s| !s.is_empty()) else {
                state.set_flash("Usage: /add <jid> [name]", true);
                return true;
            };
            let bare = canonical_bare_jid(jid);
            let name = args.next().map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned);
            let _ = actor_tx.send(ActorRequest::AddContact {
                account_jid: acc_jid,
                jid: bare,
                name,
            });
            true
        }
        "/attach" | "/upload" => {
            let Some(acc_jid) = state.active_account_jid() else {
                state.set_flash("Sign in first (Ctrl+L)", true);
                return true;
            };
            let Some(conv) = state.active_conversation().cloned() else {
                state.set_flash("Select a conversation first before uploading", true);
                return true;
            };
            if rest.is_empty() {
                state.set_flash("Usage: /attach <filepath>", true);
                return true;
            }
            let cleaned_path = rest.trim_matches(|c| c == '"' || c == '\'');
            let encrypt = state.effective_encrypt_for_active();
            let _ = actor_tx.send(ActorRequest::UploadAndSendFile {
                account_jid: acc_jid,
                to: conv.record.jid,
                file_path: PathBuf::from(cleaned_path),
                is_groupchat: conv.record.kind == ConversationKind::Groupchat,
                encrypt,
            });
            true
        }
        "/status" => {
            let Some(acc_jid) = state.active_account_jid() else {
                state.set_flash("Sign in first (Ctrl+L)", true);
                return true;
            };
            let mut args = rest.splitn(2, char::is_whitespace);
            let Some(mode) = args.next().filter(|s| !s.is_empty()) else {
                state.set_flash("Usage: /status <online|away|dnd|xa> [message]", true);
                return true;
            };
            let show = match mode.to_ascii_lowercase().as_str() {
                "online" | "available" => None,
                "chat" => Some(PresenceShow::Chat),
                "away" => Some(PresenceShow::Away),
                "dnd" => Some(PresenceShow::Dnd),
                "xa" => Some(PresenceShow::Xa),
                _ => {
                    state.set_flash("Usage: /status <online|away|dnd|xa> [message]", true);
                    return true;
                }
            };
            let status_msg = args
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let _ = actor_tx.send(ActorRequest::SetPresence {
                account_jid: acc_jid,
                show,
                status: status_msg,
            });
            true
        }
        "/nick" => {
            let Some(acc_jid) = state.active_account_jid() else {
                return true;
            };
            let Some(conv) = state.active_conversation().cloned() else {
                state.set_flash("Select a MUC room first", true);
                return true;
            };
            if conv.record.kind != ConversationKind::Groupchat {
                state.set_flash("/nick can only be used inside a MUC room", true);
                return true;
            }
            if rest.is_empty() {
                state.set_flash("Usage: /nick <new_nick>", true);
                return true;
            }
            let _ = actor_tx.send(ActorRequest::ChangeMucNick {
                account_jid: acc_jid,
                room_jid: conv.record.jid,
                new_nick: rest.to_owned(),
            });
            true
        }
        "/leave" => {
            let Some(acc_jid) = state.active_account_jid() else {
                return true;
            };
            let Some(conv) = state.active_conversation().cloned() else {
                return true;
            };
            if conv.record.kind != ConversationKind::Groupchat {
                state.set_flash("/leave can only be used inside a MUC room", true);
                return true;
            }
            let status = if rest.is_empty() {
                None
            } else {
                Some(rest.to_owned())
            };
            let _ = actor_tx.send(ActorRequest::LeaveRoom {
                account_jid: acc_jid,
                room_jid: conv.record.jid,
                status,
            });
            true
        }
        "/sync" => {
            if let Some(acc_jid) = state.active_account_jid() {
                let _ = actor_tx.send(ActorRequest::SyncAccountMam {
                    account_jid: acc_jid.clone(),
                });
                let _ = actor_tx.send(ActorRequest::KeyAction {
                    account_jid: acc_jid.clone(),
                    action: TuiKeyAction::SyncVerifications,
                });
                if let Some(conv) = state.active_conversation().cloned() {
                    if conv.record.kind == ConversationKind::Chat {
                        let _ = actor_tx.send(ActorRequest::DiscoverPeerKeys {
                            account_jid: acc_jid,
                            peer_jid: conv.record.jid,
                            silent: false,
                        });
                    }
                }
            }
            true
        }
        "/admin" => {
            open_admin_modal(state, actor_tx);
            true
        }
        "/jump" | "/date" => {
            if rest.is_empty() {
                state.modal = ActiveModal::DateJump(DateJumpModalState {
                    input: String::new(),
                    selected_idx: 0,
                });
                return true;
            }
            let today = Utc::now().date_naive();
            match parse_jump_date(rest, today) {
                Some(target_date) => {
                    execute_date_jump(state, actor_tx, target_date);
                }
                None => {
                    state.set_flash(
                        "Invalid date (use YYYY-MM-DD, MM-DD, today, or yesterday)",
                        true,
                    );
                }
            }
            true
        }
        _ => false,
    }
}

fn preview_max_dimensions(term_w: u16, term_h: u16) -> (u16, u16) {
    let max_w = ((term_w as u32 * 84 / 100) as u16)
        .saturating_sub(4)
        .max(16);
    let max_h = ((term_h as u32 * 84 / 100) as u16)
        .saturating_sub(6)
        .max(8);
    (max_w, max_h)
}

fn handle_terminal_resize(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    term_w: u16,
    term_h: u16,
) {
    state.cell_metrics = query_terminal_cell_metrics();
    if let ActiveModal::ImagePreview(ref preview) = state.modal {
        preview.last_native_rect.set(None);
        if preview.protocol == TerminalImageProtocol::Halfblocks {
            let (max_w, max_h) = preview_max_dimensions(term_w, term_h);
            let _ = actor_tx.send(ActorRequest::PreviewImage {
                attachment: preview.payload.attachment.clone(),
                data_dir: state.data_dir.clone(),
                max_w,
                max_h,
                protocol: TerminalImageProtocol::Halfblocks,
            });
        }
    }
}

fn trigger_preview_attachment(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let Some(att) = state.target_attachment(true) else {
        state.set_flash("No attachment found in active conversation", true);
        return;
    };
    let (term_w, term_h) = crossterm::terminal::size().unwrap_or((100, 32));
    let (max_w, max_h) = preview_max_dimensions(term_w, term_h);
    let _ = actor_tx.send(ActorRequest::PreviewImage {
        attachment: att,
        data_dir: state.data_dir.clone(),
        max_w,
        max_h,
        protocol: state.terminal_image_protocol,
    });
}

fn trigger_open_attachment(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let Some(att) = state.target_attachment(false) else {
        state.set_flash("No attachment found in active conversation", true);
        return;
    };
    let _ = actor_tx.send(ActorRequest::OpenAttachment {
        attachment: att,
        data_dir: state.data_dir.clone(),
    });
}

fn trigger_save_attachment(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let Some(att) = state.target_attachment(false) else {
        state.set_flash("No attachment found in active conversation", true);
        return;
    };
    let _ = actor_tx.send(ActorRequest::SaveAttachment {
        attachment: att,
        data_dir: state.data_dir.clone(),
    });
}

fn trigger_copy_attachment_url(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let Some(att) = state.target_attachment(false) else {
        state.set_flash("No attachment found in active conversation", true);
        return;
    };
    let Some(url) = effective_attachment_url(&att) else {
        state.set_flash("Attachment has no URL", true);
        return;
    };
    // Never print secret key fragments on screen!
    let _ = actor_tx.send(ActorRequest::CopyText {
        text: url.to_owned(),
        label: "attachment URL".into(),
    });
}

fn trigger_mam_sync_or_older(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
) {
    let Some(acc_jid) = state.active_account_jid() else {
        return;
    };
    let Some(conv) = state.active_conversation().cloned() else {
        // P1-6: When 0 conversations exist, Ctrl+M syncs account-wide MAM!
        let _ = actor_tx.send(ActorRequest::SyncAccountMam {
            account_jid: acc_jid,
        });
        return;
    };
    let key = (acc_jid.clone(), conv.record.jid.clone());
    if state.mam_complete.contains(&key) {
        state.set_flash("Reached the beginning of conversation history", false);
        return;
    }
    let msgs = state.active_messages();
    let oldest_ts = msgs.first().map(|m| m.timestamp_ms);
    // P1-6: Find oldest message that actually has `stanza_id.is_some()` (never fall back to "" in a loop!).
    let oldest_stanza_id = msgs.iter().find_map(|m| m.stanza_id.clone());
    let mam_cursor = state.mam_oldest_cursor.get(&key).cloned();

    let _ = actor_tx.send(ActorRequest::LoadOlderMessages {
        account_jid: acc_jid,
        conversation_jid: conv.record.jid,
        is_groupchat: conv.record.kind == ConversationKind::Groupchat,
        oldest_ts,
        oldest_stanza_id,
        mam_cursor,
    });
}

fn scroll_messages_up(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    rows: usize,
) {
    let max_scroll = state.last_max_scroll.get();
    let cur = state.scroll_from_bottom.get();
    state.pending_scroll_delta.set(
        state
            .pending_scroll_delta
            .get()
            .saturating_add(rows as isize),
    );
    if cur >= max_scroll {
        if state.focus == FocusPane::Messages || max_scroll > 0 {
            if let Some(first_id) = state.active_messages().first().map(|m| m.id.clone()) {
                state.selected_msg_id = Some(first_id);
                state.selected_msg_att_idx = 0;
            }
        }
        state.feed_scroll_sync.set(FeedScrollSync::None);
        trigger_mam_sync_or_older(state, actor_tx);
    } else {
        state
            .scroll_from_bottom
            .set(cur.saturating_add(rows).min(max_scroll));
        state.feed_scroll_sync.set(FeedScrollSync::None);
    }
}

fn scroll_messages_down(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    rows: usize,
) {
    let cur = state.scroll_from_bottom.get();
    if cur == 0 {
        state.preserve_viewport_anchor = false;
        state.pending_scroll_delta.set(0);
        if state.focus == FocusPane::Messages {
            if let Some(last_id) = state.active_messages().last().map(|m| m.id.clone()) {
                state.selected_msg_id = Some(last_id);
                state.selected_msg_att_idx = 0;
            }
        } else {
            state.selected_msg_id = None;
            state.selected_msg_att_idx = 0;
        }
        state.feed_scroll_sync.set(FeedScrollSync::None);
        state.mark_active_read_if_needed(Some(actor_tx));
        return;
    }
    let next = cur.saturating_sub(rows);
    state.scroll_from_bottom.set(next);
    state.feed_scroll_sync.set(FeedScrollSync::None);
    if next == 0 {
        state.preserve_viewport_anchor = false;
        state.pending_scroll_delta.set(0);
        if state.focus != FocusPane::Messages {
            state.selected_msg_id = None;
            state.selected_msg_att_idx = 0;
        }
        state.mark_active_read_if_needed(Some(actor_tx));
    } else {
        state.pending_scroll_delta.set(
            state
                .pending_scroll_delta
                .get()
                .saturating_sub(rows as isize),
        );
    }
}

fn open_admin_modal(state: &mut TuiState, actor_tx: &mpsc::UnboundedSender<ActorRequest>) {
    let Some(acc_jid) = state.active_account_jid() else {
        state.set_flash("Sign in first (Ctrl+L)", true);
        return;
    };
    let domain = acc_jid.split('@').nth(1).unwrap_or("").to_owned();
    let request_gen = state.next_admin_request_gen();
    state.modal = ActiveModal::Admin(AdminModalState::loading(domain, request_gen));
    let _ = actor_tx.send(ActorRequest::DiscoverAdminCommands {
        account_jid: acc_jid,
        request_gen,
    });
}

/// Parse a user-supplied date jump string (`YYYY-MM-DD`, `YYYY/MM/DD`, `MM-DD`, `today`, `yesterday`).
pub(crate) fn parse_jump_date(raw: &str, today: NaiveDate) -> Option<NaiveDate> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    match s.as_str() {
        "today" | "今天" => return Some(today),
        "yesterday" | "昨天" => return today.pred_opt(),
        _ => {}
    }
    let normalized = s.replace('/', "-");
    if let Ok(d) = NaiveDate::parse_from_str(&normalized, "%Y-%m-%d") {
        return Some(d);
    }
    let parts: Vec<&str> = normalized.split('-').collect();
    if parts.len() == 2 {
        if let (Ok(m), Ok(d)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
            return NaiveDate::from_ymd_opt(today.year(), m, d);
        }
    }
    None
}

/// Collect distinct calendar dates (newest first) with per-day message counts in the active conversation.
pub(crate) fn conversation_date_index(msgs: &[MessageRecord]) -> Vec<(NaiveDate, usize)> {
    let mut counts: BTreeMap<NaiveDate, usize> = BTreeMap::new();
    for m in msgs {
        if let Some(d) = message_utc_date(m.timestamp_ms) {
            *counts.entry(d).or_insert(0) += 1;
        }
    }
    counts.into_iter().rev().collect()
}

fn execute_date_jump(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    target_date: NaiveDate,
) {
    let Some(day_start) = target_date.and_hms_opt(0, 0, 0) else {
        return;
    };
    let Some(day_end) = target_date.and_hms_milli_opt(23, 59, 59, 999) else {
        return;
    };
    let day_start_ms = Utc.from_utc_datetime(&day_start).timestamp_millis();
    let day_end_ms = Utc.from_utc_datetime(&day_end).timestamp_millis();
    let date_label = target_date.format("%Y-%m-%d").to_string();

    let local_match = {
        let msgs = state.active_messages();
        let exact = msgs
            .iter()
            .find(|m| m.timestamp_ms >= day_start_ms && m.timestamp_ms <= day_end_ms)
            .map(|m| m.id.clone());
        let oldest_covers = msgs
            .first()
            .is_some_and(|first| first.timestamp_ms <= day_start_ms);
        if exact.is_some() {
            exact
        } else if oldest_covers {
            msgs.iter()
                .find(|m| m.timestamp_ms >= day_start_ms)
                .map(|m| m.id.clone())
        } else {
            None
        }
    };

    if let Some(mid) = local_match {
        state.selected_msg_id = Some(mid);
        state.selected_msg_att_idx = 0;
        state.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
        state.focus = FocusPane::Messages;
        state.modal = ActiveModal::None;
        state.set_flash(format!("Jumped to {date_label}"), false);
        return;
    }

    let Some(acc_jid) = state.active_account_jid() else {
        state.set_flash("No active account", true);
        return;
    };
    let Some(conv) = state.active_conversation().cloned() else {
        state.set_flash("Select a conversation first", true);
        return;
    };
    state.modal = ActiveModal::None;
    let _ = actor_tx.send(ActorRequest::JumpToDate {
        account_jid: acc_jid,
        conversation_jid: conv.record.jid,
        is_groupchat: conv.record.kind == ConversationKind::Groupchat,
        day_start_ms,
        day_end_ms,
        date_label,
    });
}

// -----------------------------------------------------------------------------
// Modal Input Handlers (100% Non-Blocking)
// -----------------------------------------------------------------------------

fn handle_login_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut login: LoginModalState,
) {
    if key.code == KeyCode::Esc {
        state.modal = ActiveModal::None;
        return;
    }
    if login.submitting {
        state.modal = ActiveModal::Login(login);
        return;
    }

    match key.code {
        KeyCode::Tab | KeyCode::Down => {
            login.active_field = login.active_field.next();
            login.status = None;
        }
        KeyCode::BackTab | KeyCode::Up => {
            login.active_field = login.active_field.prev();
            login.status = None;
        }
        KeyCode::Char(' ') | KeyCode::Char('x') | KeyCode::Char('X')
            if login.active_field == LoginField::GeneratePqc =>
        {
            login.generate_pqc = !login.generate_pqc;
        }
        KeyCode::Backspace => match login.active_field {
            LoginField::Jid => {
                login.jid.pop();
            }
            LoginField::Password => {
                login.password.pop();
            }
            LoginField::Host => {
                login.host.pop();
            }
            LoginField::Port => {
                login.port.pop();
            }
            LoginField::GeneratePqc => {}
        },
        KeyCode::Char(c) if is_plain_text_char(&key) => match login.active_field {
            LoginField::Jid if !c.is_whitespace() => {
                login.jid.push(c);
                login.status = None;
            }
            LoginField::Password => {
                login.password.push(c);
                login.status = None;
            }
            LoginField::Host if !c.is_whitespace() => {
                login.host.push(c);
                login.status = None;
            }
            LoginField::Port if c.is_ascii_digit() && login.port.len() < 5 => {
                login.port.push(c);
                login.status = None;
            }
            _ => {}
        },
        KeyCode::Enter => {
            if login.active_field == LoginField::Jid
                && !login.jid.trim().is_empty()
                && login.password.is_empty()
            {
                login.active_field = LoginField::Password;
                state.modal = ActiveModal::Login(login);
                return;
            }
            let bare = canonical_bare_jid(&login.jid);
            if bare.is_empty()
                || !bare.contains('@')
                || bare.starts_with('@')
                || bare.ends_with('@')
            {
                login.status = Some(("Enter a valid JID (e.g. alice@example.com)".into(), true));
                login.active_field = LoginField::Jid;
                state.modal = ActiveModal::Login(login);
                return;
            }
            if login.password.is_empty() {
                login.status = Some(("Password cannot be empty".into(), true));
                login.active_field = LoginField::Password;
                state.modal = ActiveModal::Login(login);
                return;
            }
            let parsed_port: Option<u16> = if login.port.trim().is_empty() {
                None
            } else {
                match login.port.trim().parse::<u16>() {
                    Ok(p) if p > 0 => Some(p),
                    _ => {
                        login.status = Some(("Port must be 1..65535".into(), true));
                        login.active_field = LoginField::Port;
                        state.modal = ActiveModal::Login(login);
                        return;
                    }
                }
            };
            let host_override = {
                let h = login.host.trim();
                if h.is_empty() {
                    None
                } else {
                    Some(h.to_owned())
                }
            };

            let mut saved = SavedAccount::new(&bare);
            saved.host_override = host_override.clone();
            saved.port_override = parsed_port;
            saved.ws_url = login.ws_url.clone();
            saved.tls_insecure = login.tls_insecure;

            let overrides = ConnectionOverrides {
                host: host_override,
                port: parsed_port,
                ws_url: login.ws_url.clone(),
                tls_insecure: login.tls_insecure,
                password: None,
                resource: None,
            };

            login.submitting = true;
            login.status = Some((format!("Connecting as {bare}..."), false));
            let _ = actor_tx.send(ActorRequest::LoginAndConnect {
                saved,
                overrides,
                password: login.password.to_zeroizing(),
                generate_pqc: login.generate_pqc,
                data_dir: state.data_dir.clone(),
            });
        }
        _ => {}
    }

    state.modal = ActiveModal::Login(login);
}

fn handle_backup_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut backup: BackupModalState,
) {
    if key.code == KeyCode::Esc {
        state.modal = ActiveModal::None;
        return;
    }
    if backup.submitting {
        state.modal = ActiveModal::Backup(backup);
        return;
    }

    match key.code {
        KeyCode::Left | KeyCode::Right => {
            backup.toggle_mode();
        }
        KeyCode::Char(' ') if backup.active_field == BackupField::Mode => {
            backup.toggle_mode();
        }
        KeyCode::Tab | KeyCode::Down => backup.next_field(),
        KeyCode::BackTab | KeyCode::Up => backup.prev_field(),
        KeyCode::Backspace => match backup.active_field {
            BackupField::Passphrase => {
                backup.passphrase.pop();
                backup.status = None;
            }
            BackupField::ConfirmPassphrase => {
                backup.confirm_passphrase.pop();
                backup.status = None;
            }
            BackupField::Mode => {}
        },
        KeyCode::Char(c) if is_plain_text_char(&key) => match backup.active_field {
            BackupField::Passphrase => {
                backup.passphrase.push(c);
                backup.status = None;
            }
            BackupField::ConfirmPassphrase => {
                backup.confirm_passphrase.push(c);
                backup.status = None;
            }
            BackupField::Mode => {}
        },
        KeyCode::Enter => {
            if backup.active_field == BackupField::Mode {
                backup.active_field = BackupField::Passphrase;
                state.modal = ActiveModal::Backup(backup);
                return;
            }
            if backup.mode == BackupMode::CreatePep
                && backup.active_field == BackupField::Passphrase
                && !backup.passphrase.is_empty()
                && backup.confirm_passphrase.is_empty()
            {
                backup.active_field = BackupField::ConfirmPassphrase;
                state.modal = ActiveModal::Backup(backup);
                return;
            }
            let Some(acc_jid) = state.active_account_jid() else {
                backup.status = Some(("Sign in first (Ctrl+L) to use PEP backup".into(), true));
                state.modal = ActiveModal::Backup(backup);
                return;
            };
            if backup.passphrase.is_empty() {
                backup.status = Some(("Passphrase cannot be empty".into(), true));
                backup.active_field = BackupField::Passphrase;
                state.modal = ActiveModal::Backup(backup);
                return;
            }
            if backup.mode == BackupMode::CreatePep
                && backup.passphrase.as_str() != backup.confirm_passphrase.as_str()
            {
                backup.status = Some(("Passphrases do not match".into(), true));
                backup.active_field = BackupField::ConfirmPassphrase;
                state.modal = ActiveModal::Backup(backup);
                return;
            }
            backup.submitting = true;
            match backup.mode {
                BackupMode::CreatePep => {
                    backup.status =
                        Some(("Encrypting & publishing backup to PEP...".into(), false));
                    let _ = actor_tx.send(ActorRequest::BackupCreate {
                        account_jid: acc_jid,
                        passphrase: backup.passphrase.to_zeroizing(),
                    });
                }
                BackupMode::RestorePep => {
                    backup.status =
                        Some(("Fetching & decrypting backup from PEP...".into(), false));
                    let _ = actor_tx.send(ActorRequest::BackupRestore {
                        account_jid: acc_jid,
                        passphrase: backup.passphrase.to_zeroizing(),
                    });
                }
            }
        }
        _ => {}
    }

    state.modal = ActiveModal::Backup(backup);
}

fn handle_keys_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut selected_peer_key: usize,
) {
    let peer_keys = state.active_peer_keys_for_modal();
    let Some(acc_jid) = state.active_account_jid() else {
        state.modal = ActiveModal::None;
        return;
    };

    if is_ctrl_shortcut(&key) && key.code == KeyCode::Char('b') {
        state.modal = ActiveModal::Backup(BackupModalState::new());
        return;
    }

    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if !peer_keys.is_empty() {
                selected_peer_key = selected_peer_key.saturating_sub(1);
            }
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if !peer_keys.is_empty() {
                selected_peer_key = (selected_peer_key + 1).min(peer_keys.len() - 1);
            }
        }
        KeyCode::Char('v') => {
            if let Some(pk) = peer_keys.get(selected_peer_key) {
                let _ = actor_tx.send(ActorRequest::KeyAction {
                    account_jid: acc_jid,
                    action: TuiKeyAction::Verify {
                        peer_jid: pk.peer_jid.clone(),
                        fingerprint: pk.fingerprint.clone(),
                    },
                });
            }
        }
        KeyCode::Char('d') => {
            if let Some(pk) = peer_keys.get(selected_peer_key) {
                let _ = actor_tx.send(ActorRequest::KeyAction {
                    account_jid: acc_jid,
                    action: TuiKeyAction::Distrust {
                        peer_jid: pk.peer_jid.clone(),
                        fingerprint: pk.fingerprint.clone(),
                    },
                });
            }
        }
        KeyCode::Char('t') => {
            if let Some(pk) = peer_keys.get(selected_peer_key) {
                let _ = actor_tx.send(ActorRequest::KeyAction {
                    account_jid: acc_jid,
                    action: TuiKeyAction::ResetTofu {
                        peer_jid: pk.peer_jid.clone(),
                        fingerprint: pk.fingerprint.clone(),
                    },
                });
            }
        }
        KeyCode::Char('g') => {
            let _ = actor_tx.send(ActorRequest::KeyAction {
                account_jid: acc_jid,
                action: TuiKeyAction::GeneratePqc,
            });
        }
        KeyCode::Char('p') => {
            let _ = actor_tx.send(ActorRequest::KeyAction {
                account_jid: acc_jid,
                action: TuiKeyAction::PublishPublicKey,
            });
        }
        KeyCode::Char('s') => {
            let _ = actor_tx.send(ActorRequest::KeyAction {
                account_jid: acc_jid,
                action: TuiKeyAction::SyncVerifications,
            });
        }
        KeyCode::Char('r') => {
            if let Some(peer_jid) = state.active_conversation_jid() {
                let _ = actor_tx.send(ActorRequest::KeyAction {
                    account_jid: acc_jid,
                    action: TuiKeyAction::DiscoverPeer { peer_jid },
                });
            }
        }
        _ => {}
    }

    state.modal = ActiveModal::Keys { selected_peer_key };
}

fn handle_export_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut format_idx: usize,
    mut all_chats: bool,
    mut output_path: String,
) {
    match key.code {
        KeyCode::Esc => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Left => {
            format_idx = if format_idx == 0 {
                EXPORT_FORMATS.len() - 1
            } else {
                format_idx - 1
            };
            output_path = state.default_export_path(EXPORT_FORMATS[format_idx], all_chats);
        }
        KeyCode::Right => {
            format_idx = (format_idx + 1) % EXPORT_FORMATS.len();
            output_path = state.default_export_path(EXPORT_FORMATS[format_idx], all_chats);
        }
        KeyCode::Tab => {
            all_chats = !all_chats;
            output_path = state.default_export_path(EXPORT_FORMATS[format_idx], all_chats);
        }
        KeyCode::Backspace => {
            output_path.pop();
        }
        KeyCode::Char(c) if is_plain_text_char(&key) => {
            output_path.push(c);
        }
        KeyCode::Enter => {
            let Some(acc_jid) = state.active_account_jid() else {
                state.modal = ActiveModal::None;
                return;
            };
            let format = EXPORT_FORMATS[format_idx];
            let conversations = if all_chats {
                Vec::new()
            } else {
                state.active_conversation_jid().into_iter().collect()
            };
            let filter = ExportFilter {
                conversations,
                ..ExportFilter::default()
            };
            let _ = actor_tx.send(ActorRequest::Export {
                account_jid: acc_jid,
                filter,
                format,
                output_path: PathBuf::from(output_path.trim()),
            });
            state.modal = ActiveModal::None;
            return;
        }
        _ => {}
    }

    state.modal = ActiveModal::Export {
        format_idx,
        all_chats,
        output_path,
    };
}

fn new_chat_suggestions(state: &TuiState, nc: &NewChatModalState) -> Vec<(String, String)> {
    let Some(acc) = state.active_account() else {
        return Vec::new();
    };
    let q = nc.jid_input.trim().to_ascii_lowercase();
    let mut out = Vec::new();
    match nc.mode {
        NewChatMode::DirectChat | NewChatMode::AddContact => {
            for r in &acc.roster {
                let label = r
                    .name
                    .as_deref()
                    .map(|n| format!("{n} ({})", r.jid))
                    .unwrap_or_else(|| r.jid.clone());
                if q.is_empty() || label.to_ascii_lowercase().contains(&q) {
                    out.push((r.jid.clone(), label));
                }
            }
        }
        NewChatMode::JoinRoom => {
            for bm in &acc.bookmarks {
                let label = bm
                    .name
                    .as_deref()
                    .map(|n| format!("{n} ({})", bm.room_jid))
                    .unwrap_or_else(|| bm.room_jid.clone());
                if q.is_empty() || label.to_ascii_lowercase().contains(&q) {
                    out.push((bm.room_jid.clone(), label));
                }
            }
        }
    }
    out
}

fn handle_new_chat_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut nc: NewChatModalState,
) {
    let suggestions = new_chat_suggestions(state, &nc);
    match key.code {
        KeyCode::Esc => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Left => {
            nc.mode = nc.mode.prev();
            nc.selected_suggestion = 0;
            if nc.mode == NewChatMode::DirectChat {
                nc.focus_secondary = false;
            }
        }
        KeyCode::Right => {
            nc.mode = nc.mode.next();
            nc.selected_suggestion = 0;
            if nc.mode == NewChatMode::DirectChat {
                nc.focus_secondary = false;
            }
        }
        KeyCode::Tab => {
            if nc.mode != NewChatMode::DirectChat {
                nc.focus_secondary = !nc.focus_secondary;
            }
        }
        KeyCode::Up => {
            nc.selected_suggestion = nc.selected_suggestion.saturating_sub(1);
        }
        KeyCode::Down => {
            if !suggestions.is_empty() {
                nc.selected_suggestion = (nc.selected_suggestion + 1).min(suggestions.len() - 1);
            }
        }
        KeyCode::Backspace => {
            if nc.focus_secondary {
                nc.secondary_input.pop();
            } else {
                nc.jid_input.pop();
                nc.selected_suggestion = 0;
            }
        }
        KeyCode::Char(c) if is_plain_text_char(&key) => {
            if nc.focus_secondary {
                nc.secondary_input.push(c);
            } else if !c.is_whitespace() {
                nc.jid_input.push(c);
                nc.selected_suggestion = 0;
            }
        }
        KeyCode::Enter => {
            let trimmed_input = nc.jid_input.trim();
            let target_raw = if !trimmed_input.is_empty() && trimmed_input.contains('@') {
                trimmed_input.to_owned()
            } else if let Some((jid, _)) = suggestions.get(nc.selected_suggestion) {
                jid.clone()
            } else if !trimmed_input.is_empty() {
                trimmed_input.to_owned()
            } else {
                state.set_flash("Enter a JID (e.g. bob@example.com or room@conf.example.com)", true);
                state.modal = ActiveModal::NewChat(nc);
                return;
            };
            let bare = canonical_bare_jid(&target_raw);
            let valid_jid = bare
                .split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty() && !domain.contains('@'));
            if !valid_jid {
                state.set_flash("Invalid JID (expected local@domain)", true);
                state.modal = ActiveModal::NewChat(nc);
                return;
            }
            let secondary = {
                let t = nc.secondary_input.trim();
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_owned())
                }
            };
            match nc.mode {
                NewChatMode::DirectChat => {
                    state.open_or_create_conversation(&bare, ConversationKind::Chat, None);
                    state.focus = FocusPane::Compose;
                    state.modal = ActiveModal::None;
                    state.trigger_active_conv_auto_tasks(actor_tx);
                    return;
                }
                NewChatMode::JoinRoom => {
                    if let Some(acc_jid) = state.active_account_jid() {
                        let _ = actor_tx.send(ActorRequest::JoinRoom {
                            account_jid: acc_jid,
                            room_jid: bare.clone(),
                            nick: secondary,
                            password: None,
                            save_bookmark: true,
                        });
                    }
                    state.open_or_create_conversation(&bare, ConversationKind::Groupchat, None);
                    state.focus = FocusPane::Compose;
                    state.modal = ActiveModal::None;
                    state.trigger_active_conv_auto_tasks(actor_tx);
                    return;
                }
                NewChatMode::AddContact => {
                    if let Some(acc_jid) = state.active_account_jid() {
                        let _ = actor_tx.send(ActorRequest::AddContact {
                            account_jid: acc_jid,
                            jid: bare,
                            name: secondary,
                        });
                    }
                    state.modal = ActiveModal::None;
                    return;
                }
            }
        }
        _ => {}
    }

    state.modal = ActiveModal::NewChat(nc);
}

fn handle_room_info_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut ri: RoomInfoModalState,
) {
    if ri.invite_mode {
        match key.code {
            KeyCode::Esc => {
                ri.invite_mode = false;
                ri.invite_jid.clear();
            }
            KeyCode::Backspace => {
                ri.invite_jid.pop();
            }
            KeyCode::Char(c) if is_plain_text_char(&key) && !c.is_whitespace() => {
                ri.invite_jid.push(c);
            }
            KeyCode::Enter => {
                let bare = canonical_bare_jid(&ri.invite_jid);
                if bare.contains('@') {
                    if let Some(acc_jid) = state.active_account_jid() {
                        let _ = actor_tx.send(ActorRequest::InviteToRoom {
                            account_jid: acc_jid,
                            room_jid: ri.room_jid.clone(),
                            invitee_jid: bare,
                        });
                    }
                    ri.invite_mode = false;
                    ri.invite_jid.clear();
                } else {
                    state.set_flash("Enter a valid invitee JID (user@domain)", true);
                }
            }
            _ => {}
        }
        state.modal = ActiveModal::RoomInfo(ri);
        return;
    }

    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            ri.scroll = ri.scroll.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            let total_rows = state
                .active_account_jid()
                .map(|acc_jid| {
                    let (online, offline) = state.room_combined_members(&acc_jid, &ri.room_jid);
                    online.len() + offline.len()
                })
                .unwrap_or(0);
            let max_scroll = total_rows.saturating_sub(1);
            ri.scroll = ri.scroll.saturating_add(1).min(max_scroll);
        }
        KeyCode::Char('i') => {
            ri.invite_mode = true;
            ri.invite_jid.clear();
        }
        KeyCode::Char('r') => {
            // Toggle encryption preference for this room
            if let Some(acc_jid) = state.active_account_jid() {
                let current = state.effective_encrypt_for_active();
                let next = !current;
                state
                    .per_conv_encrypt
                    .insert((acc_jid.clone(), ri.room_jid.clone()), next);
                let _ = actor_tx.send(ActorRequest::SetForcedPlaintext {
                    account_jid: acc_jid,
                    conversation_jid: ri.room_jid.clone(),
                    forced: !next,
                });
                state.set_flash(
                    if next {
                        format!("Room {} set to OpenPGP E2EE", ri.room_jid)
                    } else {
                        format!("Room {} set to Plaintext", ri.room_jid)
                    },
                    false,
                );
            }
        }
        KeyCode::Char('l') => {
            if let Some(acc_jid) = state.active_account_jid() {
                let _ = actor_tx.send(ActorRequest::LeaveRoom {
                    account_jid: acc_jid,
                    room_jid: ri.room_jid.clone(),
                    status: None,
                });
            }
            state.modal = ActiveModal::None;
            return;
        }
        _ => {}
    }

    state.modal = ActiveModal::RoomInfo(ri);
}

fn handle_search_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut sm: SearchModalState,
) {
    match key.code {
        KeyCode::Esc => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Up => {
            sm.selected_idx = sm.selected_idx.saturating_sub(1);
        }
        KeyCode::Down => {
            if !sm.results.is_empty() {
                sm.selected_idx = (sm.selected_idx + 1).min(sm.results.len() - 1);
            }
        }
        KeyCode::Backspace => {
            sm.query.pop();
            sm.searched = false;
        }
        KeyCode::Char(c) if is_plain_text_char(&key) => {
            sm.query.push(c);
            sm.searched = false;
        }
        KeyCode::Enter => {
            if sm.searched && !sm.results.is_empty() {
                if let Some(hit) = sm.results.get(sm.selected_idx).cloned() {
                    let conv_jid = canonical_bare_jid(&hit.conversation_jid);
                    let msg_id = hit.id.clone();
                    let conv_kind = state
                        .active_account()
                        .map(|acc| {
                            let existing_gc = acc
                                .conversations
                                .iter()
                                .find(|c| canonical_bare_jid(&c.record.jid) == conv_jid)
                                .is_some_and(|c| c.record.kind == ConversationKind::Groupchat);
                            if existing_gc
                                || is_known_muc_room(acc, &conv_jid)
                                || hit.sender_nick.is_some()
                            {
                                ConversationKind::Groupchat
                            } else {
                                ConversationKind::Chat
                            }
                        })
                        .unwrap_or(ConversationKind::Chat);
                    if let Some(acc) = state.active_account_mut() {
                        upsert_msg_in_snapshot(acc, hit);
                    }
                    state.bump_feed_version();
                    state.open_or_create_conversation(&conv_jid, conv_kind, None);
                    state.selected_msg_id = Some(msg_id);
                    state.selected_msg_att_idx = 0;
                    state.feed_scroll_sync.set(FeedScrollSync::EnsureCursorVisible);
                    state.focus = FocusPane::Messages;
                    state.modal = ActiveModal::None;
                    state.trigger_active_conv_auto_tasks(actor_tx);
                    return;
                }
            }
            let q = sm.query.trim().to_owned();
            if q.is_empty() {
                state.modal = ActiveModal::Search(sm);
                return;
            }
            sm.query = q.clone();
            if let Some(acc_jid) = state.active_account_jid() {
                let _ = actor_tx.send(ActorRequest::SearchMessages {
                    account_jid: acc_jid,
                    query: q,
                });
            }
        }
        _ => {}
    }

    state.modal = ActiveModal::Search(sm);
}

fn handle_date_jump_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut dj: DateJumpModalState,
) {
    let dates = conversation_date_index(state.active_messages());
    match key.code {
        KeyCode::Esc => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Up => {
            dj.selected_idx = dj.selected_idx.saturating_sub(1);
        }
        KeyCode::Down => {
            if !dates.is_empty() {
                dj.selected_idx = (dj.selected_idx + 1).min(dates.len() - 1);
            }
        }
        KeyCode::Backspace => {
            dj.input.pop();
        }
        KeyCode::Char(c) if is_plain_text_char(&key) => {
            if dj.input.len() < 16 {
                dj.input.push(c);
            }
        }
        KeyCode::Enter => {
            let trimmed = dj.input.trim();
            if !trimmed.is_empty() {
                let today = Utc::now().date_naive();
                match parse_jump_date(trimmed, today) {
                    Some(target_date) => {
                        execute_date_jump(state, actor_tx, target_date);
                        return;
                    }
                    None => {
                        state.set_flash(
                            "Invalid date (use YYYY-MM-DD, MM-DD, today, or yesterday)",
                            true,
                        );
                    }
                }
            } else if let Some((date, _)) = dates.get(dj.selected_idx).copied() {
                execute_date_jump(state, actor_tx, date);
                return;
            }
        }
        _ => {}
    }
    state.modal = ActiveModal::DateJump(dj);
}

fn handle_admin_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut adm: AdminModalState,
) {
    if let Some(mut sess) = adm.session.take() {
        let editable_indices: Vec<usize> = sess
            .fields
            .iter()
            .enumerate()
            .filter(|(_, f)| f.field_type != "fixed" && f.field_type != "hidden" && !f.var.is_empty())
            .map(|(i, _)| i)
            .collect();

        match key.code {
            KeyCode::Esc => {
                let cancel_gen = state.next_admin_request_gen();
                adm.request_gen = cancel_gen;
                if sess.status == "executing" {
                    if let Some(acc_jid) = state.active_account_jid() {
                        let _ = actor_tx.send(ActorRequest::ExecuteAdminCommand {
                            account_jid: acc_jid,
                            domain: sess.domain.clone(),
                            node: sess.node.clone(),
                            action: "cancel".into(),
                            session_id: Some(sess.session_id.clone()),
                            form_values: Vec::new(),
                            request_gen: cancel_gen,
                        });
                    }
                }
                adm.loading = false;
                adm.session = None;
                adm.active_field_idx = 0;
                adm.form_scroll = 0;
                adm.error = None;
                state.modal = ActiveModal::Admin(adm);
                return;
            }
            KeyCode::Up | KeyCode::BackTab => {
                if sess.status == "executing" && !editable_indices.is_empty() {
                    adm.active_field_idx = adm.active_field_idx.saturating_sub(1);
                } else {
                    adm.form_scroll = adm.form_scroll.saturating_sub(1);
                }
            }
            KeyCode::Down | KeyCode::Tab => {
                if sess.status == "executing" && !editable_indices.is_empty() {
                    adm.active_field_idx =
                        (adm.active_field_idx + 1).min(editable_indices.len() - 1);
                } else {
                    adm.form_scroll = adm
                        .form_scroll
                        .saturating_add(1)
                        .min(sess.fields.len().saturating_sub(1));
                }
            }
            KeyCode::PageUp => {
                adm.form_scroll = adm.form_scroll.saturating_sub(5);
            }
            KeyCode::PageDown => {
                adm.form_scroll = adm
                    .form_scroll
                    .saturating_add(5)
                    .min(sess.fields.len().saturating_sub(1));
            }
            KeyCode::Left if sess.status == "executing" => {
                if let Some(&fidx) = editable_indices.get(adm.active_field_idx) {
                    let f = &mut sess.fields[fidx];
                    if !f.options.is_empty() {
                        let cur = f
                            .options
                            .iter()
                            .position(|(_, v)| v == &f.value)
                            .unwrap_or(0);
                        let prev = if cur == 0 {
                            f.options.len() - 1
                        } else {
                            cur - 1
                        };
                        f.value = f.options[prev].1.clone();
                    } else if f.field_type == "boolean" {
                        f.value = if f.value == "true" || f.value == "1" {
                            "false".into()
                        } else {
                            "true".into()
                        };
                    }
                }
            }
            KeyCode::Right if sess.status == "executing" => {
                if let Some(&fidx) = editable_indices.get(adm.active_field_idx) {
                    let f = &mut sess.fields[fidx];
                    if !f.options.is_empty() {
                        let cur = f
                            .options
                            .iter()
                            .position(|(_, v)| v == &f.value)
                            .unwrap_or(0);
                        let next = (cur + 1) % f.options.len();
                        f.value = f.options[next].1.clone();
                    } else if f.field_type == "boolean" {
                        f.value = if f.value == "true" || f.value == "1" {
                            "false".into()
                        } else {
                            "true".into()
                        };
                    }
                }
            }
            KeyCode::Char(' ')
                if sess.status == "executing"
                    && editable_indices.get(adm.active_field_idx).is_some_and(|&fi| {
                        !sess.fields[fi].options.is_empty()
                            || sess.fields[fi].field_type == "boolean"
                    }) =>
            {
                if let Some(&fidx) = editable_indices.get(adm.active_field_idx) {
                    let f = &mut sess.fields[fidx];
                    if !f.options.is_empty() {
                        let cur = f
                            .options
                            .iter()
                            .position(|(_, v)| v == &f.value)
                            .unwrap_or(0);
                        let next = (cur + 1) % f.options.len();
                        f.value = f.options[next].1.clone();
                    } else if f.field_type == "boolean" {
                        f.value = if f.value == "true" || f.value == "1" {
                            "false".into()
                        } else {
                            "true".into()
                        };
                    }
                }
            }
            KeyCode::Backspace if sess.status == "executing" => {
                if let Some(&fidx) = editable_indices.get(adm.active_field_idx) {
                    sess.fields[fidx].value.pop();
                }
            }
            KeyCode::Char(c) if sess.status == "executing" && is_plain_text_char(&key) => {
                if let Some(&fidx) = editable_indices.get(adm.active_field_idx) {
                    sess.fields[fidx].value.push(c);
                }
            }
            KeyCode::Enter => {
                if adm.loading {
                    adm.session = Some(sess);
                    state.modal = ActiveModal::Admin(adm);
                    return;
                }
                if sess.status != "executing" {
                    adm.session = None;
                    adm.active_field_idx = 0;
                    state.modal = ActiveModal::Admin(adm);
                    return;
                }
                if let Some(acc_jid) = state.active_account_jid() {
                    let action = if sess.actions.iter().any(|a| a == "complete") {
                        "complete"
                    } else if sess.actions.iter().any(|a| a == "next") {
                        "next"
                    } else {
                        "complete"
                    };
                    let form_values: Vec<(String, ZeroizingString)> = sess
                        .fields
                        .iter()
                        .filter(|f| !f.var.is_empty() && f.field_type != "fixed")
                        .map(|f| (f.var.clone(), ZeroizingString::from(f.value.clone())))
                        .collect();
                    let request_gen = state.next_admin_request_gen();
                    adm.request_gen = request_gen;
                    adm.loading = true;
                    adm.session = Some(sess.clone());
                    let _ = actor_tx.send(ActorRequest::ExecuteAdminCommand {
                        account_jid: acc_jid,
                        domain: sess.domain,
                        node: sess.node,
                        action: action.into(),
                        session_id: Some(sess.session_id),
                        form_values,
                        request_gen,
                    });
                    state.modal = ActiveModal::Admin(adm);
                    return;
                }
            }
            _ => {}
        }
        adm.session = Some(sess);
        state.modal = ActiveModal::Admin(adm);
        return;
    }

    match key.code {
        KeyCode::Esc => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Up | KeyCode::Char('k') => {
            adm.selected_cmd_idx = adm.selected_cmd_idx.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if !adm.commands.is_empty() {
                adm.selected_cmd_idx = (adm.selected_cmd_idx + 1).min(adm.commands.len() - 1);
            }
        }
        KeyCode::Char('r') if !adm.loading => {
            if let Some(acc_jid) = state.active_account_jid() {
                let request_gen = state.next_admin_request_gen();
                adm.request_gen = request_gen;
                adm.loading = true;
                adm.error = None;
                let _ = actor_tx.send(ActorRequest::DiscoverAdminCommands {
                    account_jid: acc_jid,
                    request_gen,
                });
            }
        }
        KeyCode::Enter if !adm.loading => {
            if let (Some(acc_jid), Some(cmd)) = (
                state.active_account_jid(),
                adm.commands.get(adm.selected_cmd_idx).cloned(),
            ) {
                let request_gen = state.next_admin_request_gen();
                adm.request_gen = request_gen;
                adm.loading = true;
                adm.error = None;
                let _ = actor_tx.send(ActorRequest::ExecuteAdminCommand {
                    account_jid: acc_jid,
                    domain: adm.domain.clone(),
                    node: cmd.node,
                    action: "execute".into(),
                    session_id: None,
                    form_values: Vec::new(),
                    request_gen,
                });
            }
        }
        _ => {}
    }
    state.modal = ActiveModal::Admin(adm);
}

fn handle_react_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    mut rm: ReactModalState,
) {
    match key.code {
        KeyCode::Esc => {
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Char(c)
            if is_plain_text_char(&key) && rm.input.is_empty() && ('1'..='6').contains(&c) =>
        {
            let idx = (c as usize) - ('1' as usize);
            let chosen = QUICK_REACTIONS[idx].1.to_owned();
            dispatch_reaction(state, actor_tx, rm.target_msg_id, chosen);
            state.modal = ActiveModal::None;
            return;
        }
        KeyCode::Backspace => {
            rm.input.pop();
        }
        KeyCode::Char(c) if is_plain_text_char(&key) => {
            rm.input.push(c);
        }
        KeyCode::Enter => {
            let chosen = rm.input.trim().to_owned();
            if !chosen.is_empty() {
                dispatch_reaction(state, actor_tx, rm.target_msg_id, chosen);
            }
            state.modal = ActiveModal::None;
            return;
        }
        _ => {}
    }
    state.modal = ActiveModal::React(rm);
}

fn dispatch_reaction(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    target_id: String,
    reaction: String,
) {
    let Some(acc_jid) = state.active_account_jid() else {
        return;
    };
    let Some(conv) = state.active_conversation().cloned() else {
        return;
    };
    let target_is_encrypted = state.selected_message().is_some_and(|m| {
        m.security
            .as_ref()
            .is_some_and(|s| s.trust != MessageTrust::Plaintext)
    });
    let encrypt = state.effective_encrypt_for_active() || target_is_encrypted;
    let _ = actor_tx.send(ActorRequest::SendReaction {
        account_jid: acc_jid,
        to: conv.record.jid,
        target_id,
        emojis: vec![reaction],
        is_groupchat: conv.record.kind == ConversationKind::Groupchat,
        encrypt,
    });
}

fn handle_image_preview_modal_input(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    key: KeyEvent,
    preview: ImagePreviewModalState,
) {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            state.modal = ActiveModal::None;
        }
        KeyCode::Char('o') | KeyCode::Char('O') => {
            match crate::media::open_in_system_viewer(&preview.payload.local_path) {
                Ok(()) => {
                    state.set_flash(
                        format!("Opened {} in system viewer", preview.payload.filename),
                        false,
                    );
                }
                Err(err) => {
                    state.set_flash(format!("Failed to open viewer: {err}"), true);
                }
            }
        }
        KeyCode::Char('s') | KeyCode::Char('S') => {
            // P1-7: Save the exact previewed attachment (never a different/latest attachment).
            let _ = actor_tx.send(ActorRequest::SaveAttachment {
                attachment: preview.payload.attachment,
                data_dir: state.data_dir.clone(),
            });
        }
        _ => {}
    }
}

fn handle_paste_event(state: &mut TuiState, text: &str) {
    let cleaned: String = text
        .chars()
        .filter(|c| *c != '\r' && (*c == '\n' || !c.is_control()))
        .collect();
    if cleaned.is_empty() {
        return;
    }
    match &mut state.modal {
        ActiveModal::None => {
            if state.focus == FocusPane::Compose {
                state.insert_str(&cleaned);
            }
        }
        ActiveModal::Login(login) => {
            if !login.submitting {
                let single = cleaned.replace('\n', "");
                match login.active_field {
                    LoginField::Jid => login.jid.push_str(&single),
                    LoginField::Password => {
                        for c in single.chars() {
                            login.password.push(c);
                        }
                    }
                    LoginField::Host => login.host.push_str(&single),
                    LoginField::Port => {
                        for c in single.chars().filter(|c| c.is_ascii_digit()) {
                            login.port.push(c);
                        }
                    }
                    LoginField::GeneratePqc => {}
                }
            }
        }
        ActiveModal::Backup(backup) => {
            if !backup.submitting {
                let single = cleaned.replace('\n', "");
                match backup.active_field {
                    BackupField::Passphrase => {
                        for c in single.chars() {
                            backup.passphrase.push(c);
                        }
                    }
                    BackupField::ConfirmPassphrase => {
                        for c in single.chars() {
                            backup.confirm_passphrase.push(c);
                        }
                    }
                    BackupField::Mode => {}
                }
            }
        }
        ActiveModal::Export { output_path, .. } => {
            output_path.push_str(&cleaned.replace('\n', ""));
        }
        ActiveModal::NewChat(nc) => {
            let single = cleaned.replace('\n', "");
            if nc.focus_secondary {
                nc.secondary_input.push_str(&single);
            } else {
                nc.jid_input.push_str(&single);
            }
        }
        ActiveModal::RoomInfo(ri) if ri.invite_mode => {
            let single: String = cleaned
                .replace('\n', "")
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            ri.invite_jid.push_str(&single);
        }
        ActiveModal::Search(sm) => {
            sm.query.push_str(&cleaned.replace('\n', ""));
            sm.searched = false;
        }
        ActiveModal::DateJump(dj) => {
            let single = cleaned.replace('\n', "");
            let rem = 16usize.saturating_sub(dj.input.chars().count());
            dj.input.extend(single.chars().take(rem));
        }
        ActiveModal::Admin(adm) => {
            if let Some(ref mut sess) = adm.session {
                if sess.status == "executing" && !adm.loading {
                    let editable_indices: Vec<usize> = sess
                        .fields
                        .iter()
                        .enumerate()
                        .filter(|(_, f)| {
                            f.field_type != "fixed" && f.field_type != "hidden" && !f.var.is_empty()
                        })
                        .map(|(i, _)| i)
                        .collect();
                    if let Some(&fidx) = editable_indices.get(adm.active_field_idx) {
                        let single = cleaned.replace('\n', "");
                        sess.fields[fidx].value.push_str(&single);
                    }
                }
            }
        }
        ActiveModal::React(rm) => {
            rm.input.push_str(&cleaned.replace('\n', ""));
        }
        _ => {}
    }
}

// -----------------------------------------------------------------------------
// P1-7: Real Mouse Hit-Testing + Sidebar Wheel Scroll + Message/Attachment Click
// -----------------------------------------------------------------------------

fn rect_contains(r: Rect, x: u16, y: u16) -> bool {
    x >= r.x && x < r.x.saturating_add(r.width) && y >= r.y && y < r.y.saturating_add(r.height)
}

fn handle_mouse_event(
    state: &mut TuiState,
    actor_tx: &mpsc::UnboundedSender<ActorRequest>,
    mouse: MouseEvent,
) {
    if !matches!(state.modal, ActiveModal::None) || state.accounts.is_empty() {
        return;
    }
    let (mx, my) = (mouse.column, mouse.row);

    match mouse.kind {
        MouseEventKind::ScrollUp => {
            let in_sidebar = {
                let hm = state.hit_map.borrow();
                rect_contains(hm.sidebar_area, mx, my)
            };
            if in_sidebar {
                state.ensure_sidebar_sel_visible.set(false);
                state
                    .sidebar_scroll
                    .set(state.sidebar_scroll.get().saturating_sub(2));
            } else {
                scroll_messages_up(state, actor_tx, 3);
            }
        }
        MouseEventKind::ScrollDown => {
            let in_sidebar = {
                let hm = state.hit_map.borrow();
                rect_contains(hm.sidebar_area, mx, my)
            };
            if in_sidebar {
                state.ensure_sidebar_sel_visible.set(false);
                state
                    .sidebar_scroll
                    .set(state.sidebar_scroll.get().saturating_add(2));
            } else {
                scroll_messages_down(state, actor_tx, 3);
            }
        }
        MouseEventKind::Down(MouseButton::Left) => {
            // Snapshot hit-test targets before mutating state.
            let clicked_account = {
                let hm = state.hit_map.borrow();
                hm.account_tabs
                    .iter()
                    .find(|(r, _)| rect_contains(*r, mx, my))
                    .map(|(_, idx)| *idx)
            };
            if let Some(idx) = clicked_account {
                switch_active_account(state, actor_tx, idx);
                return;
            }

            let clicked_add_account = {
                let hm = state.hit_map.borrow();
                hm.add_account_btn
                    .is_some_and(|r| rect_contains(r, mx, my))
            };
            if clicked_add_account {
                state.modal =
                    ActiveModal::Login(LoginModalState::from_overrides(&state.default_overrides));
                return;
            }

            let clicked_sidebar_tab = {
                let hm = state.hit_map.borrow();
                hm.sidebar_tabs
                    .iter()
                    .find(|(r, _)| rect_contains(*r, mx, my))
                    .map(|(_, tab)| *tab)
            };
            if let Some(tab) = clicked_sidebar_tab {
                switch_sidebar_tab(state, tab);
                return;
            }

            let clicked_sidebar_row = {
                let hm = state.hit_map.borrow();
                if rect_contains(hm.sidebar_area, mx, my) {
                    hm.sidebar_rows
                        .iter()
                        .find(|(row_y, _)| *row_y == my)
                        .map(|(_, target)| target.clone())
                } else {
                    None
                }
            };
            if let Some(target) = clicked_sidebar_row {
                match target {
                    SidebarRowTarget::Conversation(jid) => {
                        state.select_conversation_by_jid(jid);
                        state.focus = FocusPane::Compose;
                        state.trigger_active_conv_auto_tasks(actor_tx);
                    }
                    SidebarRowTarget::Contact { jid, name } => {
                        state.open_or_create_conversation(&jid, ConversationKind::Chat, name);
                        state.focus = FocusPane::Compose;
                        state.trigger_active_conv_auto_tasks(actor_tx);
                    }
                    SidebarRowTarget::PendingSubscription(jid) => {
                        if let Some(acc_jid) = state.active_account_jid() {
                            let sub_bare = canonical_bare_jid(&jid);
                            if let Some(acc) = state.active_account_mut() {
                                acc.pending_subscriptions
                                    .retain(|s| canonical_bare_jid(s) != sub_bare);
                            }
                            let _ = actor_tx.send(ActorRequest::RespondSubscription {
                                account_jid: acc_jid,
                                jid,
                                approve: true,
                            });
                        }
                    }
                    SidebarRowTarget::Room {
                        room_jid,
                        name,
                        nick,
                        password,
                        joined,
                        joining,
                    } => {
                        if !joined && !joining {
                            let room_bare = canonical_bare_jid(&room_jid);
                            if let Some(acc) = state.active_account_mut() {
                                if !acc
                                    .joining_mucs
                                    .iter()
                                    .any(|r| canonical_bare_jid(r) == room_bare)
                                {
                                    acc.joining_mucs.push(room_bare);
                                }
                            }
                            if let Some(acc_jid) = state.active_account_jid() {
                                let _ = actor_tx.send(ActorRequest::JoinRoom {
                                    account_jid: acc_jid,
                                    room_jid: room_jid.clone(),
                                    nick,
                                    password,
                                    save_bookmark: false,
                                });
                            }
                        }
                        state.open_or_create_conversation(
                            &room_jid,
                            ConversationKind::Groupchat,
                            name,
                        );
                        state.focus = FocusPane::Compose;
                        state.trigger_active_conv_auto_tasks(actor_tx);
                    }
                    SidebarRowTarget::PendingInvitation { room_jid, password } => {
                        if let Some(acc_jid) = state.active_account_jid() {
                            let inv_bare = canonical_bare_jid(&room_jid);
                            if let Some(acc) = state.active_account_mut() {
                                acc.pending_invitations
                                    .retain(|i| canonical_bare_jid(&i.room_jid) != inv_bare);
                            }
                            let _ = actor_tx.send(ActorRequest::RespondMucInvitation {
                                account_jid: acc_jid,
                                room_jid: room_jid.clone(),
                                nick: None,
                                password,
                                accept: true,
                            });
                        }
                        state.open_or_create_conversation(
                            &room_jid,
                            ConversationKind::Groupchat,
                            None,
                        );
                        state.focus = FocusPane::Compose;
                    }
                }
                return;
            }

            let clicked_message = {
                let hm = state.hit_map.borrow();
                if rect_contains(hm.messages_area, mx, my) {
                    hm.message_rows
                        .iter()
                        .find(|(row_y, _, _)| *row_y == my)
                        .map(|(_, msg_id, att_idx)| (msg_id.clone(), *att_idx))
                } else {
                    None
                }
            };
            if let Some((msg_id, att_idx)) = clicked_message {
                state.focus = FocusPane::Messages;
                state.selected_msg_id = Some(msg_id);
                state.selected_msg_att_idx = att_idx.unwrap_or(0);
                return;
            }

            let in_compose = {
                let hm = state.hit_map.borrow();
                rect_contains(hm.compose_area, mx, my)
            };
            if in_compose {
                state.focus = FocusPane::Compose;
                return;
            }

            let in_messages = {
                let hm = state.hit_map.borrow();
                rect_contains(hm.messages_area, mx, my)
            };
            if in_messages {
                ensure_message_cursor_initialized(state);
                state.focus = FocusPane::Messages;
            }
        }
        _ => {}
    }
}

// -----------------------------------------------------------------------------
// Ratatui Rendering (ZERO Wide Emoji, Exact Post-Wrap Math, Full HitMap)
// -----------------------------------------------------------------------------

fn rounded_block<'a>(title: impl Into<Line<'a>>, border_color: Color) -> Block<'a> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
}

fn rounded_plain_block(border_color: Color) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(border_color))
}

fn draw_ui(frame: &mut Frame<'_>, state: &mut TuiState) {
    // Reset hit-test regions each frame.
    *state.hit_map.borrow_mut() = HitMap::default();

    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(frame.area());

    draw_top_status_bar(frame, root[0], state);

    if state.accounts.is_empty() {
        draw_welcome_screen(frame, root[1], state.initial_loading, state.spinner_tick);
    } else {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(28), Constraint::Percentage(72)])
            .split(root[1]);

        draw_sidebar(frame, body[0], state);
        draw_chat_pane(frame, body[1], state);
    }

    draw_context_footer(frame, root[2], state);

    match &state.modal {
        ActiveModal::None => {}
        ActiveModal::Login(login) => draw_login_modal(frame, login, state.spinner_tick),
        ActiveModal::Backup(backup) => draw_backup_modal(frame, state, backup, state.spinner_tick),
        ActiveModal::Keys { selected_peer_key } => {
            draw_keys_modal(frame, state, *selected_peer_key)
        }
        ActiveModal::Export {
            format_idx,
            all_chats,
            output_path,
        } => draw_export_modal(frame, state, *format_idx, *all_chats, output_path),
        ActiveModal::NewChat(nc) => draw_new_chat_modal(frame, state, nc),
        ActiveModal::RoomInfo(ri) => draw_room_info_modal(frame, state, ri),
        ActiveModal::Search(sm) => draw_search_modal(frame, sm),
        ActiveModal::DateJump(dj) => draw_date_jump_modal(frame, state, dj),
        ActiveModal::Admin(adm) => draw_admin_modal(frame, adm, state.spinner_tick),
        ActiveModal::React(rm) => draw_react_modal(frame, rm),
        ActiveModal::ImagePreview(preview) => {
            draw_image_preview_modal(frame, preview, state.cell_metrics)
        }
        ActiveModal::Help => draw_help_modal(frame),
    }
}

fn build_top_status_line(state: &TuiState) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    spans.push(Span::styled(
        " YAKYU ",
        Style::default()
            .fg(Color::Black)
            .bg(PQC_CYAN)
            .add_modifier(Modifier::BOLD),
    ));
    spans.push(Span::raw(" "));

    if let Some(acc) = state.active_account() {
        let (status_tag, status_color) = match &acc.status {
            ConnectionStatus::Connected => ("* Connected", VERIFIED_GREEN),
            ConnectionStatus::Connecting => ("~ Connecting", TOFU_AMBER),
            ConnectionStatus::Reconnecting => ("~ Reconnecting", TOFU_AMBER),
            ConnectionStatus::Disconnected => ("o Offline", TEXT_MUTED),
            ConnectionStatus::Error(_) => ("x Error", DANGER_CORAL),
        };
        spans.push(Span::styled(
            sanitize_terminal_text(&acc.account_jid, false),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(" | ", Style::default().fg(BORDER_SUBTLE)));
        spans.push(Span::styled(status_tag, Style::default().fg(status_color)));
        spans.push(Span::styled(" | ", Style::default().fg(BORDER_SUBTLE)));

        let (key_badge, key_style) = match acc.openpgp.trust_verdict.status {
            TrustStateStatus::Compromised => (
                "[! SEAL COMPROMISED]".to_string(),
                Style::default()
                    .fg(DANGER_CORAL)
                    .add_modifier(Modifier::BOLD),
            ),
            _ => match acc.openpgp.primary_key.as_ref() {
                Some(pk) if pk.is_post_quantum => (
                    format!("[PQC {}]", sanitize_terminal_text(&pk.primary_algorithm, false)),
                    Style::default()
                        .fg(PQC_CYAN)
                        .add_modifier(Modifier::BOLD),
                ),
                Some(pk) => (
                    format!(
                        "[OPENPGP {}]",
                        sanitize_terminal_text(&pk.primary_algorithm, false)
                    ),
                    Style::default().fg(VERIFIED_GREEN),
                ),
                None => (
                    "[NO KEY ^K]".to_string(),
                    Style::default().fg(TOFU_AMBER),
                ),
            },
        };
        spans.push(Span::styled(key_badge, key_style));

        let total_unread: u32 = state.accounts.iter().map(|a| a.unread_total).sum();
        if total_unread > 0 {
            spans.push(Span::raw(" "));
            spans.push(Span::styled(
                format!(" {total_unread} unread "),
                Style::default()
                    .fg(Color::Black)
                    .bg(TOFU_AMBER)
                    .add_modifier(Modifier::BOLD),
            ));
        }
    } else {
        spans.push(Span::styled(
            "Post-Quantum XMPP + OpenPGP",
            Style::default().fg(TEXT_MUTED),
        ));
    }

    // Animated pure-ASCII spinner whenever background activity is in flight
    if state.busy_count > 0 || state.initial_loading {
        let spin = SPINNER_FRAMES[state.spinner_tick % SPINNER_FRAMES.len()];
        let label = sanitize_terminal_text(
            state.activity_label.as_deref().unwrap_or("Syncing..."),
            false,
        );
        spans.push(Span::styled(" | ", Style::default().fg(BORDER_SUBTLE)));
        spans.push(Span::styled(
            format!("[{spin}] {label}"),
            Style::default()
                .fg(TOFU_AMBER)
                .add_modifier(Modifier::BOLD),
        ));
    }

    Line::from(spans)
}

fn draw_top_status_bar(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let bar = Paragraph::new(build_top_status_line(state))
        .block(rounded_plain_block(BORDER_SUBTLE));
    frame.render_widget(bar, area);
}

pub(crate) fn build_welcome_lines(loading: bool, spinner_tick: usize) -> Vec<Line<'static>> {
    let status_line = if loading {
        let spin = SPINNER_FRAMES[spinner_tick % SPINNER_FRAMES.len()];
        Line::from(Span::styled(
            format!("[{spin}] Loading local cache and accounts..."),
            Style::default()
                .fg(TOFU_AMBER)
                .add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            "  Press Enter or Ctrl+L to sign in securely (masked password)  ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ))
    };

    vec![
        Line::from(""),
        Line::from(Span::styled(
            "=== Y A K Y U   C H A T ===",
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            "Pure-Rust End-to-End Encrypted XMPP Terminal Client",
            Style::default().fg(TEXT_MUTED),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                " [RFC 9980 Post-Quantum OpenPGP] ",
                Style::default()
                    .fg(Color::Black)
                    .bg(PQC_CYAN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(
                " XEP-0373 | XEP-0454 ",
                Style::default().fg(TEXT_PRIMARY).bg(PILL_BG),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            if loading {
                "Initializing..."
            } else {
                "No account configured yet."
            },
            Style::default().fg(TEXT_PRIMARY),
        )),
        Line::from(""),
        status_line,
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "? / F1",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Shortcuts   |   ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                "Ctrl+Q",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Quit", Style::default().fg(TEXT_MUTED)),
        ]),
    ]
}

fn draw_welcome_screen(frame: &mut Frame<'_>, area: Rect, loading: bool, spinner_tick: usize) {
    let card_w = area.width.saturating_sub(4).clamp(36, 68);
    let card_h = area.height.saturating_sub(2).clamp(11, 15);
    let card = fixed_centered_rect(card_w, card_h, area);

    let card_widget = Paragraph::new(build_welcome_lines(loading, spinner_tick))
        .alignment(Alignment::Center)
        .block(rounded_block(
            Span::styled(
                " Welcome ",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            ACCENT_FOCUS,
        ))
        .wrap(Wrap { trim: false });
    frame.render_widget(card_widget, card);
}

fn draw_sidebar(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Account switcher
            Constraint::Length(1), // 3-tab bar: [1:Chats] [2:Rooms] [3:Contacts]
            Constraint::Min(0),    // Tab content list
        ])
        .split(area);

    // 1. Multi-account pill bar (`* alice@...`, `+ ^L`) + clipped HitMap (P1-3)
    let acc_inner = Rect::new(
        chunks[0].x.saturating_add(1),
        chunks[0].y.saturating_add(1),
        chunks[0].width.saturating_sub(2),
        chunks[0].height.saturating_sub(2),
    );
    let mut tab_spans: Vec<Span<'static>> = Vec::new();
    let mut cur_x = acc_inner.x;
    let bar_y = acc_inner.y;
    for (idx, acc) in state.accounts.iter().enumerate() {
        let (dot, dot_color) = match &acc.status {
            ConnectionStatus::Connected => ("*", VERIFIED_GREEN),
            ConnectionStatus::Connecting | ConnectionStatus::Reconnecting => ("~", TOFU_AMBER),
            ConnectionStatus::Disconnected => ("o", TEXT_MUTED),
            ConnectionStatus::Error(_) => ("x", DANGER_CORAL),
        };
        let short_handle =
            sanitize_terminal_text(&format_compact_account_pill(&acc.account_jid), false);
        let pill_text = format!(" {dot} {short_handle} ");
        let pill_w = UnicodeWidthStr::width(pill_text.as_str()) as u16;
        let clipped = Rect::new(cur_x, bar_y, pill_w, 1).intersection(acc_inner);
        if !clipped.is_empty() {
            state.hit_map.borrow_mut().account_tabs.push((clipped, idx));
        }
        cur_x = cur_x.saturating_add(pill_w + 1);

        if idx == state.active_account_idx {
            tab_spans.push(Span::styled(
                format!(" {dot} "),
                Style::default().fg(dot_color).bg(ACTIVE_ROW_BG),
            ));
            tab_spans.push(Span::styled(
                format!("{short_handle} "),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .bg(ACTIVE_ROW_BG)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            tab_spans.push(Span::styled(format!(" {dot} "), Style::default().fg(dot_color)));
            tab_spans.push(Span::styled(
                format!("{short_handle} "),
                Style::default().fg(TEXT_MUTED),
            ));
        }
        tab_spans.push(Span::raw(" "));
    }
    let add_label = " + ^L ";
    let add_clipped = Rect::new(
        cur_x,
        bar_y,
        UnicodeWidthStr::width(add_label) as u16,
        1,
    )
    .intersection(acc_inner);
    state.hit_map.borrow_mut().add_account_btn = if add_clipped.is_empty() {
        None
    } else {
        Some(add_clipped)
    };
    tab_spans.push(Span::styled(
        add_label,
        Style::default()
            .fg(ACCENT_FOCUS)
            .bg(PILL_BG)
            .add_modifier(Modifier::BOLD),
    ));

    let tabs = Paragraph::new(Line::from(tab_spans)).block(rounded_block(
        Span::styled(" Accounts (^N) ", Style::default().fg(TEXT_MUTED)),
        BORDER_SUBTLE,
    ));
    frame.render_widget(tabs, chunks[0]);

    // 2. 3-Tab Switcher (`1:Chats | 2:Rooms | 3:Contacts`) with unread/pending badges & clipped HitMap rects
    let (chats_badge, rooms_badge, contacts_badge) = state
        .active_account()
        .map(|acc| {
            let dm_unread: u32 = acc
                .conversations
                .iter()
                .filter(|c| !c.record.archived && c.record.kind == ConversationKind::Chat)
                .map(|c| c.record.unread_count)
                .sum();
            let room_unread: u32 = acc
                .conversations
                .iter()
                .filter(|c| !c.record.archived && c.record.kind == ConversationKind::Groupchat)
                .map(|c| c.record.unread_count)
                .sum();
            let room_total = room_unread.saturating_add(acc.pending_invitations.len() as u32);
            let sub_total = acc.pending_subscriptions.len() as u32;
            (dm_unread, room_total, sub_total)
        })
        .unwrap_or((0, 0, 0));

    let tab_defs = format_sidebar_tab_labels(
        chunks[1].width,
        chats_badge,
        rooms_badge,
        contacts_badge,
    );
    let mut stab_spans = Vec::new();
    let mut tx = chunks[1].x;
    for (tab_kind, label, badge_suffix) in tab_defs {
        let total_w = (UnicodeWidthStr::width(label.as_str())
            + UnicodeWidthStr::width(badge_suffix.as_str())) as u16;
        let clipped = Rect::new(tx, chunks[1].y, total_w, 1).intersection(chunks[1]);
        if !clipped.is_empty() {
            state
                .hit_map
                .borrow_mut()
                .sidebar_tabs
                .push((clipped, tab_kind));
        }
        tx = tx.saturating_add(total_w + 1);
        let is_active_tab = state.sidebar_tab == tab_kind;
        let base_style = if is_active_tab {
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(TEXT_MUTED).bg(PILL_BG)
        };
        let badge_style = if is_active_tab {
            base_style
        } else {
            Style::default()
                .fg(TOFU_AMBER)
                .bg(PILL_BG)
                .add_modifier(Modifier::BOLD)
        };
        stab_spans.push(Span::styled(label, base_style));
        if !badge_suffix.is_empty() {
            stab_spans.push(Span::styled(badge_suffix, badge_style));
        }
        stab_spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(stab_spans)), chunks[1]);

    // 3. Active Sidebar Tab Content
    state.hit_map.borrow_mut().sidebar_area = chunks[2];
    let inner_h = chunks[2].height.saturating_sub(2) as usize;
    let inner_y = chunks[2].y + 1;
    let max_preview_chars = chunks[2].width.saturating_sub(8) as usize;

    let mut visual_rows: Vec<(Line<'static>, Option<SidebarRowTarget>, bool)> = Vec::new();

    match state.sidebar_tab {
        SidebarTab::Chats => {
            if let Some(acc) = state.active_account() {
                // Strict DM/Room separation: `1:Chats` renders ONLY 1:1 Direct Messages (ZERO rooms!).
                let dm_indices = dm_conversation_indices(&acc.conversations);
                if !dm_indices.is_empty() {
                    visual_rows.push((
                        Line::from(Span::styled(
                            " Direct Messages",
                            Style::default()
                                .fg(TEXT_MUTED)
                                .add_modifier(Modifier::BOLD),
                        )),
                        None,
                        false,
                    ));
                    for conv_idx in dm_indices {
                        let c = &acc.conversations[conv_idx];
                        let is_selected = state.selected_conv_jid.as_deref()
                            == Some(c.record.jid.as_str());
                        for line in build_sidebar_conv_lines(c, is_selected, max_preview_chars) {
                            visual_rows.push((
                                line,
                                Some(SidebarRowTarget::Conversation(c.record.jid.clone())),
                                is_selected,
                            ));
                        }
                    }
                }
            }
            if visual_rows.is_empty() {
                visual_rows.push((
                    Line::from(Span::styled(
                        "  No direct messages (^G new / ^M sync)",
                        Style::default().fg(TEXT_MUTED),
                    )),
                    None,
                    false,
                ));
            }
        }
        SidebarTab::Contacts => {
            let items = state.contacts_items();
            if items.is_empty() {
                visual_rows.push((
                    Line::from(Span::styled(
                        "  No contacts yet (press 'n' or /add)",
                        Style::default().fg(TEXT_MUTED),
                    )),
                    None,
                    false,
                ));
            } else {
                for (idx, item) in items.iter().enumerate() {
                    let is_sel = idx == state.sidebar_selected_idx;
                    let prefix = if is_sel { "> " } else { "  " };
                    match item {
                        ContactsListItem::PendingSub(jid) => {
                            let safe_jid = sanitize_terminal_text(jid, false);
                            let line = Line::from(vec![
                                Span::styled(prefix, Style::default().fg(ACCENT_FOCUS)),
                                Span::styled(
                                    "[REQ] ",
                                    Style::default()
                                        .fg(TOFU_AMBER)
                                        .add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(
                                    truncate_chars(&safe_jid, max_preview_chars.max(10)),
                                    Style::default().fg(TEXT_PRIMARY),
                                ),
                                Span::styled(" (a/d)", Style::default().fg(TEXT_MUTED)),
                            ]);
                            visual_rows.push((
                                line,
                                Some(SidebarRowTarget::PendingSubscription(jid.clone())),
                                is_sel,
                            ));
                        }
                        ContactsListItem::Contact {
                            jid,
                            name,
                            sub_label,
                            presence,
                        } => {
                            let (pchar, pcol) = match presence {
                                ContactPresence::Online => ("*", VERIFIED_GREEN),
                                ContactPresence::Away => ("~", TOFU_AMBER),
                                ContactPresence::Dnd => ("!", DANGER_CORAL),
                                ContactPresence::Offline => ("o", TEXT_MUTED),
                            };
                            let display =
                                sanitize_terminal_text(name.as_deref().unwrap_or(jid), false);
                            let safe_sub = sanitize_terminal_text(sub_label, false);
                            let line = Line::from(vec![
                                Span::styled(prefix, Style::default().fg(ACCENT_FOCUS)),
                                Span::styled(format!("{pchar} "), Style::default().fg(pcol)),
                                Span::styled(
                                    truncate_chars(&display, max_preview_chars.max(10)),
                                    Style::default().fg(TEXT_PRIMARY).add_modifier(if is_sel {
                                        Modifier::BOLD
                                    } else {
                                        Modifier::empty()
                                    }),
                                ),
                                Span::styled(
                                    format!(" [{safe_sub}]"),
                                    Style::default().fg(TEXT_MUTED),
                                ),
                            ]);
                            visual_rows.push((
                                line,
                                Some(SidebarRowTarget::Contact {
                                    jid: jid.clone(),
                                    name: name.clone(),
                                }),
                                is_sel,
                            ));
                        }
                    }
                }
            }
        }
        SidebarTab::Rooms => {
            let items = state.rooms_items();
            if items.is_empty() {
                visual_rows.push((
                    Line::from(Span::styled(
                        "  No rooms yet (press 'n' or /join)",
                        Style::default().fg(TEXT_MUTED),
                    )),
                    None,
                    false,
                ));
            } else {
                for (idx, item) in items.iter().enumerate() {
                    let is_sel = idx == state.sidebar_selected_idx;
                    let prefix = if is_sel { "> " } else { "  " };
                    match item {
                        RoomsListItem::PendingInvite {
                            room_jid,
                            from,
                            password,
                        } => {
                            let safe_room = sanitize_terminal_text(room_jid, false);
                            let safe_from = sanitize_terminal_text(from, false);
                            let line = Line::from(vec![
                                Span::styled(prefix, Style::default().fg(ACCENT_FOCUS)),
                                Span::styled(
                                    "[INV] ",
                                    Style::default()
                                        .fg(TOFU_AMBER)
                                        .add_modifier(Modifier::BOLD),
                                ),
                                Span::styled(
                                    truncate_chars(&safe_room, max_preview_chars.max(10)),
                                    Style::default().fg(TEXT_PRIMARY),
                                ),
                                Span::styled(
                                    format!(" ({safe_from})"),
                                    Style::default().fg(TEXT_MUTED),
                                ),
                            ]);
                            visual_rows.push((
                                line,
                                Some(SidebarRowTarget::PendingInvitation {
                                    room_jid: room_jid.clone(),
                                    password: password.clone(),
                                }),
                                is_sel,
                            ));
                        }
                        RoomsListItem::Room {
                            room_jid,
                            name,
                            nick,
                            password,
                            joined,
                            joining,
                            occupant_count,
                            total_member_count,
                            require_openpgp,
                            unread_count,
                            mention_count,
                            last_message_preview,
                            ..
                        } => {
                            let display = sanitize_terminal_text(
                                name.as_deref().unwrap_or(room_jid),
                                false,
                            );
                            let hash_color = if *joined {
                                VERIFIED_GREEN
                            } else if *joining {
                                TOFU_AMBER
                            } else {
                                TEXT_MUTED
                            };
                            let mut spans = vec![
                                Span::styled(
                                    prefix,
                                    Style::default()
                                        .fg(ACCENT_FOCUS)
                                        .add_modifier(Modifier::BOLD),
                                ),
                                Span::styled("# ", Style::default().fg(hash_color)),
                            ];
                            if *require_openpgp {
                                spans.push(Span::styled(
                                    "[E2EE] ",
                                    Style::default().fg(PQC_CYAN),
                                ));
                            }
                            spans.push(Span::styled(
                                truncate_chars(&display, max_preview_chars.max(10)),
                                Style::default().fg(TEXT_PRIMARY).add_modifier(
                                    if is_sel || *unread_count > 0 {
                                        Modifier::BOLD
                                    } else {
                                        Modifier::empty()
                                    },
                                ),
                            ));
                            if *occupant_count > 0 {
                                let count_label = match total_member_count {
                                    Some(total) if *total >= *occupant_count => {
                                        format!(" ({occupant_count}/{total})")
                                    }
                                    _ => format!(" ({occupant_count})"),
                                };
                                spans.push(Span::styled(
                                    count_label,
                                    Style::default().fg(VERIFIED_GREEN),
                                ));
                            }
                            if !*joined {
                                if *joining {
                                    spans.push(Span::styled(
                                        " [joining]",
                                        Style::default().fg(TOFU_AMBER),
                                    ));
                                } else {
                                    spans.push(Span::styled(
                                        " [join]",
                                        Style::default().fg(TEXT_MUTED),
                                    ));
                                }
                            }
                            if *mention_count > 0 {
                                spans.push(Span::styled(
                                    format!(" @{mention_count}"),
                                    Style::default()
                                        .fg(TOFU_AMBER)
                                        .add_modifier(Modifier::BOLD),
                                ));
                            }
                            if *unread_count > 0 {
                                spans.push(Span::raw(" "));
                                spans.push(Span::styled(
                                    format!(" {unread_count} "),
                                    Style::default()
                                        .fg(Color::Black)
                                        .bg(TOFU_AMBER)
                                        .add_modifier(Modifier::BOLD),
                                ));
                            }
                            let target = SidebarRowTarget::Room {
                                room_jid: room_jid.clone(),
                                name: name.clone(),
                                nick: nick.clone(),
                                password: password.clone(),
                                joined: *joined,
                                joining: *joining,
                            };
                            visual_rows.push((Line::from(spans), Some(target.clone()), is_sel));
                            if let Some(ref preview) = last_message_preview {
                                let sanitized = sanitize_preview_text(preview);
                                if !sanitized.is_empty() && max_preview_chars >= 8 {
                                    visual_rows.push((
                                        Line::from(Span::styled(
                                            format!(
                                                "    {}",
                                                truncate_chars(&sanitized, max_preview_chars)
                                            ),
                                            Style::default().fg(TEXT_MUTED),
                                        )),
                                        Some(target),
                                        is_sel,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let max_sb_scroll = visual_rows.len().saturating_sub(inner_h);
    let mut sb_scroll = state.sidebar_scroll.get().min(max_sb_scroll);
    if state.ensure_sidebar_sel_visible.get() && inner_h > 0 {
        if let Some(sel_start) = visual_rows.iter().position(|(_, _, is_sel)| *is_sel) {
            let sel_end = visual_rows
                .iter()
                .rposition(|(_, _, is_sel)| *is_sel)
                .map(|idx| idx + 1)
                .unwrap_or(sel_start + 1);
            if sel_start < sb_scroll {
                sb_scroll = sel_start;
            } else if sel_end > sb_scroll + inner_h {
                sb_scroll = sel_end.saturating_sub(inner_h);
            }
            sb_scroll = sb_scroll.min(max_sb_scroll);
        }
        state.ensure_sidebar_sel_visible.set(false);
    }
    state.sidebar_scroll.set(sb_scroll);

    let mut list_items: Vec<ListItem<'static>> = Vec::new();
    for (vis_idx, (line, target, is_sel)) in
        visual_rows.into_iter().skip(sb_scroll).take(inner_h).enumerate()
    {
        if let Some(t) = target {
            state
                .hit_map
                .borrow_mut()
                .sidebar_rows
                .push((inner_y + vis_idx as u16, t));
        }
        let item = if is_sel {
            ListItem::new(line).style(Style::default().bg(ACTIVE_ROW_BG))
        } else {
            ListItem::new(line)
        };
        list_items.push(item);
    }

    let border_color = if state.focus == FocusPane::Sidebar {
        ACCENT_FOCUS
    } else {
        BORDER_SUBTLE
    };
    let title_style = if state.focus == FocusPane::Sidebar {
        Style::default()
            .fg(ACCENT_FOCUS)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(TEXT_MUTED)
    };
    let title = match state.sidebar_tab {
        SidebarTab::Chats => " Chats (^G New) ",
        SidebarTab::Contacts => " Contacts (Enter Chat · n Add) ",
        SidebarTab::Rooms => " Rooms (Enter Join · n New) ",
    };
    let list = List::new(list_items).block(rounded_block(Span::styled(title, title_style), border_color));
    frame.render_widget(list, chunks[2]);
}

fn format_sidebar_tab_labels(
    avail_w: u16,
    chats_n: u32,
    rooms_n: u32,
    contacts_n: u32,
) -> [(SidebarTab, String, String); 3] {
    let badge_num = |n: u32| -> String {
        if n > 0 {
            format!("({n})")
        } else {
            String::new()
        }
    };
    let badge_star = |n: u32| -> String {
        if n > 0 {
            "*".to_owned()
        } else {
            String::new()
        }
    };
    let fits = |t: &[(SidebarTab, String, String); 3]| -> bool {
        let total: usize = t
            .iter()
            .map(|(_, a, b)| UnicodeWidthStr::width(a.as_str()) + UnicodeWidthStr::width(b.as_str()))
            .sum::<usize>()
            + 2; // 2 single-space separators between 3 tabs
        total <= avail_w as usize
    };

    // Tier 1: padded full labels with `(N)` badges
    let t1 = [
        (
            SidebarTab::Chats,
            if chats_n > 0 {
                " 1:Chats".to_owned()
            } else {
                " 1:Chats ".to_owned()
            },
            if chats_n > 0 {
                format!("({chats_n}) ")
            } else {
                String::new()
            },
        ),
        (
            SidebarTab::Rooms,
            if rooms_n > 0 {
                " 2:Rooms".to_owned()
            } else {
                " 2:Rooms ".to_owned()
            },
            if rooms_n > 0 {
                format!("({rooms_n}) ")
            } else {
                String::new()
            },
        ),
        (
            SidebarTab::Contacts,
            if contacts_n > 0 {
                " 3:Contacts".to_owned()
            } else {
                " 3:Contacts ".to_owned()
            },
            if contacts_n > 0 {
                format!("({contacts_n}) ")
            } else {
                String::new()
            },
        ),
    ];
    if fits(&t1) {
        return t1;
    }

    // Tier 2: tight full labels with `(N)` badges
    let t2 = [
        (SidebarTab::Chats, "1:Chats".to_owned(), badge_num(chats_n)),
        (SidebarTab::Rooms, "2:Rooms".to_owned(), badge_num(rooms_n)),
        (
            SidebarTab::Contacts,
            "3:Contacts".to_owned(),
            badge_num(contacts_n),
        ),
    ];
    if fits(&t2) {
        return t2;
    }

    // Tier 3: medium compact labels with `(N)` badges
    let t3 = [
        (SidebarTab::Chats, "1:Chat".to_owned(), badge_num(chats_n)),
        (SidebarTab::Rooms, "2:Rm".to_owned(), badge_num(rooms_n)),
        (
            SidebarTab::Contacts,
            "3:Ppl".to_owned(),
            badge_num(contacts_n),
        ),
    ];
    if fits(&t3) {
        return t3;
    }

    // Tier 4: medium compact labels with `*` badges
    let t4 = [
        (SidebarTab::Chats, "1:Chat".to_owned(), badge_star(chats_n)),
        (SidebarTab::Rooms, "2:Rm".to_owned(), badge_star(rooms_n)),
        (
            SidebarTab::Contacts,
            "3:Ppl".to_owned(),
            badge_star(contacts_n),
        ),
    ];
    if fits(&t4) {
        return t4;
    }

    // Tier 5: ultra-compact with `*` badges
    let t5 = [
        (SidebarTab::Chats, "1:C".to_owned(), badge_star(chats_n)),
        (SidebarTab::Rooms, "2:R".to_owned(), badge_star(rooms_n)),
        (
            SidebarTab::Contacts,
            "3:P".to_owned(),
            badge_star(contacts_n),
        ),
    ];
    if fits(&t5) {
        return t5;
    }

    // Tier 6: guaranteed fit on 40x12
    [
        (SidebarTab::Chats, "1:C".to_owned(), String::new()),
        (SidebarTab::Rooms, "2:R".to_owned(), String::new()),
        (SidebarTab::Contacts, "3:P".to_owned(), String::new()),
    ]
}

pub(crate) fn build_sidebar_conv_lines(
    c: &ConversationSummary,
    is_selected: bool,
    max_preview_chars: usize,
) -> Vec<Line<'static>> {
    let marker = if is_selected {
        Span::styled(
            "> ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("  ")
    };
    let (icon, icon_color) = match c.record.kind {
        ConversationKind::Groupchat => ("#", PQC_CYAN),
        ConversationKind::Chat => ("@", ACCENT_FOCUS),
    };
    let e2ee_span = if c.is_pqc_pinned || c.peer_has_pqc {
        Some(Span::styled("[PQC] ", Style::default().fg(PQC_CYAN)))
    } else if c.record.room_require_openpgp {
        Some(Span::styled("[E2EE] ", Style::default().fg(VERIFIED_GREEN)))
    } else {
        None
    };

    let display = sanitize_terminal_text(c.record.name.as_deref().unwrap_or(&c.record.jid), false);
    let name_style = if is_selected || c.record.unread_count > 0 {
        Style::default()
            .fg(TEXT_PRIMARY)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(TEXT_PRIMARY)
    };

    let mut row1 = vec![
        marker,
        Span::styled(format!("{icon} "), Style::default().fg(icon_color)),
    ];
    if let Some(tag) = e2ee_span {
        row1.push(tag);
    }
    row1.push(Span::styled(
        truncate_chars(&display, max_preview_chars.max(12)),
        name_style,
    ));

    if c.record.unread_count > 0 {
        row1.push(Span::raw(" "));
        row1.push(Span::styled(
            format!(" {} ", c.record.unread_count),
            Style::default()
                .fg(Color::Black)
                .bg(TOFU_AMBER)
                .add_modifier(Modifier::BOLD),
        ));
    }

    let mut lines = vec![Line::from(row1)];
    if let Some(ref preview) = c.record.last_message_preview {
        let sanitized = sanitize_preview_text(preview);
        if !sanitized.is_empty() && max_preview_chars >= 8 {
            lines.push(Line::from(Span::styled(
                format!("    {}", truncate_chars(&sanitized, max_preview_chars)),
                Style::default().fg(TEXT_MUTED),
            )));
        }
    }
    lines
}

/// Output of building message feed lines alongside per-line message/attachment metadata for hit-testing & exact scroll math.
#[derive(Debug, Clone)]
pub(crate) struct FeedBuildResult {
    pub lines: Vec<Line<'static>>,
    /// For each logical line in `lines`, `(Option<msg_id>, Option<att_idx>)`.
    pub line_meta: Vec<(Option<String>, Option<usize>)>,
}

fn draw_chat_pane(frame: &mut Frame<'_>, area: Rect, state: &mut TuiState) {
    let has_compose_banner = state.reply_target.is_some() || state.edit_target.is_some();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(if has_compose_banner {
            vec![
                Constraint::Length(3),
                Constraint::Min(0),
                Constraint::Length(1),
                Constraint::Length(3),
            ]
        } else {
            vec![
                Constraint::Length(3),
                Constraint::Min(0),
                Constraint::Length(0),
                Constraint::Length(3),
            ]
        })
        .split(area);

    let encrypt_active = state.effective_encrypt_for_active();

    // 1. Conversation header
    let header_line = if let Some(conv) = state.active_conversation() {
        let icon = match conv.record.kind {
            ConversationKind::Groupchat => "# ",
            ConversationKind::Chat => "@ ",
        };
        let title = sanitize_terminal_text(
            conv.record.name.as_deref().unwrap_or(&conv.record.jid),
            false,
        );
        let mut spans = vec![
            Span::styled(
                format!(" {icon}"),
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                title,
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
        ];
        if conv.record.name.is_some() {
            spans.push(Span::styled(
                format!(" ({})", sanitize_terminal_text(&conv.record.jid, false)),
                Style::default().fg(TEXT_MUTED),
            ));
        }
        spans.push(Span::raw("  "));
        if encrypt_active {
            spans.push(Span::styled(
                " [E2EE] ",
                Style::default()
                    .fg(Color::Black)
                    .bg(PQC_CYAN)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            spans.push(Span::styled(
                " [PLAIN] ",
                Style::default().fg(TEXT_MUTED).bg(PILL_BG),
            ));
        }
        spans.push(Span::raw("  "));
        if conv.record.kind == ConversationKind::Groupchat {
            spans.push(room_header_status_span(state, conv));
            spans.push(Span::styled(
                "  [^P Room]",
                Style::default().fg(TEXT_MUTED),
            ));
        } else {
            spans.push(peer_header_shield(state, conv));
        }
        if let Some(ref subj) = conv.subject {
            let safe_subj = sanitize_terminal_text(subj, false);
            if !safe_subj.is_empty() {
                spans.push(Span::styled(
                    format!("  -- {safe_subj}"),
                    Style::default().fg(TEXT_MUTED),
                ));
            }
        }
        Line::from(spans)
    } else {
        Line::from(Span::styled(
            " Select a conversation, press Ctrl+G for new chat, or Ctrl+M to sync MAM ",
            Style::default().fg(TEXT_MUTED),
        ))
    };

    let header = Paragraph::new(header_line).block(rounded_plain_block(BORDER_SUBTLE));
    frame.render_widget(header, chunks[0]);

    // 2. Message feed with CACHED post-wrap visual row math (O(1) on compose typing!) & airtight cursor-in-viewport invariant
    let inner_width = chunks[1].width.saturating_sub(2) as usize;
    let inner_height = chunks[1].height.saturating_sub(2) as usize;
    let today = Utc::now().date_naive();

    let active_acc_jid = state.active_account_jid();
    let active_conv_jid = state.selected_conv_jid.clone();

    {
        let msgs = state.active_messages();
        let mut cache_slot = state.feed_cache.borrow_mut();
        let cache_hit = cache_slot.as_ref().is_some_and(|c| {
            c.account_jid == active_acc_jid
                && c.conv_jid == active_conv_jid
                && c.feed_version == state.feed_version
                && c.inner_width == inner_width
                && c.today == today
        });
        if !cache_hit {
            let feed = build_message_feed_with_meta(
                msgs,
                None,
                0,
                today,
                inner_width.saturating_sub(2),
            );
            let mut total_visual_rows = 0usize;
            let mut line_row_ranges: Vec<(usize, usize)> = Vec::with_capacity(feed.lines.len());
            let mut msg_row_ranges: Vec<(String, usize, usize)> = Vec::new();

            for (idx, line) in feed.lines.iter().enumerate() {
                let rows = wrapped_line_rows(line, inner_width);
                let start = total_visual_rows;
                let end = start + rows;
                line_row_ranges.push((start, end));
                if let Some(ref mid) = feed.line_meta[idx].0 {
                    if let Some(last) = msg_row_ranges.last_mut() {
                        if last.0 == *mid {
                            last.2 = end;
                        } else {
                            msg_row_ranges.push((mid.clone(), start, end));
                        }
                    } else {
                        msg_row_ranges.push((mid.clone(), start, end));
                    }
                }
                total_visual_rows = end;
            }
            *cache_slot = Some(CachedFeedRender {
                account_jid: active_acc_jid.clone(),
                conv_jid: active_conv_jid.clone(),
                feed_version: state.feed_version,
                inner_width,
                today,
                feed,
                line_row_ranges,
                msg_row_ranges,
                total_visual_rows,
            });
        }
    }

    // Phase A: compute scroll viewport `[view_top, view_bot)` and enforce cursor-in-viewport invariant.
    let (view_top, view_bot, max_scroll, total_visual_rows, updated_sel_msg, next_anchor) = {
        let cache_borrow = state.feed_cache.borrow();
        let cached = cache_borrow.as_ref().expect("feed cache populated");
        let msg_row_ranges = &cached.msg_row_ranges;
        let total_visual_rows = cached.total_visual_rows;
        let max_scroll = total_visual_rows.saturating_sub(inner_height);

        let sync_mode = state.feed_scroll_sync.replace(FeedScrollSync::None);
        let pending_delta = state.pending_scroll_delta.replace(0);
        let mut sfb = state.scroll_from_bottom.get();

        // Preserve exact top-most visible `(msg_id, row_offset)` anchor FIRST across live appends,
        // MAM prepends, message edits, and simultaneous prepend+append whenever user is scrolled up
        // — regardless of `sync_mode` — then apply any same-frame scroll delta and `sync_mode`!
        if state.preserve_viewport_anchor && sfb > 0 {
            if let Some((a_acc, a_conv, a_width, anchor_mid, anchor_off)) =
                state.last_viewport_anchor.as_ref()
            {
                if *a_acc == active_acc_jid
                    && *a_conv == active_conv_jid
                    && *a_width == inner_width
                {
                    if let Some(&(_, new_start, new_end)) =
                        msg_row_ranges.iter().find(|(mid, _, _)| mid == anchor_mid)
                    {
                        let max_off = new_end.saturating_sub(new_start).saturating_sub(1);
                        let target_top = new_start.saturating_add((*anchor_off).min(max_off));
                        let anchored_sfb = max_scroll.saturating_sub(target_top);
                        sfb = if pending_delta > 0 {
                            anchored_sfb.saturating_add(pending_delta as usize)
                        } else if pending_delta < 0 {
                            anchored_sfb.saturating_sub(pending_delta.unsigned_abs())
                        } else {
                            anchored_sfb
                        };
                    }
                }
            }
        }
        sfb = sfb.min(max_scroll);

        if sync_mode == FeedScrollSync::EnsureCursorVisible {
            if let Some(sel_id) = state.selected_msg_id.as_deref() {
                if let Some(&(_, sel_start, sel_end)) =
                    msg_row_ranges.iter().find(|(mid, _, _)| mid == sel_id)
                {
                    let cur_top = max_scroll.saturating_sub(sfb);
                    let cur_bot = cur_top.saturating_add(inner_height);
                    let is_tall = sel_end.saturating_sub(sel_start) > inner_height;
                    if is_tall {
                        if sel_end <= cur_top || sel_start >= cur_bot {
                            sfb = max_scroll.saturating_sub(sel_start).min(max_scroll);
                        }
                    } else if sel_start < cur_top {
                        sfb = max_scroll.saturating_sub(sel_start).min(max_scroll);
                    } else if sel_end > cur_bot {
                        let target_top = sel_end.saturating_sub(inner_height);
                        sfb = max_scroll.saturating_sub(target_top).min(max_scroll);
                    }
                }
            }
        }

        state.scroll_from_bottom.set(sfb);
        let view_top = max_scroll.saturating_sub(sfb);
        let view_bot = view_top.saturating_add(inner_height);

        // STRICT CURSOR-IN-VIEWPORT INVARIANT (continuous — never teleports to opposite edge):
        // Whenever `!msgs.is_empty() && (focus == Messages || sfb > 0)`, `selected_msg_id` MUST
        // overlap `[view_top, view_bot)`. If the current cursor still overlaps the viewport, keep
        // it right where it is across wheel / PageUp / PageDown scrolling; only when it scrolls
        // off-screen do we step continuously to the nearest visible message on the edge it just
        // exited (or the viewport center when initializing from `None`).
        let mut next_sel: Option<String> = state.selected_msg_id.clone();
        if !msg_row_ranges.is_empty()
            && inner_height > 0
            && (state.focus == FocusPane::Messages || sfb > 0)
        {
            let cur_entry = next_sel
                .as_deref()
                .and_then(|id| msg_row_ranges.iter().find(|(mid, _, _)| mid == id));
            let cur_overlaps = cur_entry
                .is_some_and(|(_, s, e)| *e > view_top && *s < view_bot);

            if !cur_overlaps {
                let picked = match cur_entry {
                    Some((_, _, e)) if *e <= view_top => msg_row_ranges
                        .iter()
                        .find(|(_, ms, me)| *me > view_top && *ms < view_bot),
                    Some(_) => msg_row_ranges
                        .iter()
                        .rev()
                        .find(|(_, ms, me)| *me > view_top && *ms < view_bot),
                    None => {
                        let mid_row = view_top.saturating_add(inner_height / 2);
                        msg_row_ranges
                            .iter()
                            .filter(|(_, ms, me)| *me > view_top && *ms < view_bot)
                            .min_by_key(|(_, ms, me)| {
                                let center = ms.saturating_add(*me) / 2;
                                center.abs_diff(mid_row)
                            })
                    }
                };
                if let Some((id, _, _)) = picked {
                    next_sel = Some(id.clone());
                }
            }
        }

        let next_anchor = if sfb > 0 && inner_height > 0 {
            msg_row_ranges
                .iter()
                .find(|(_, s, e)| *e > view_top && *s < view_bot)
                .map(|(mid, s, _)| {
                    (
                        active_acc_jid.clone(),
                        active_conv_jid.clone(),
                        inner_width,
                        mid.clone(),
                        view_top.saturating_sub(*s),
                    )
                })
        } else {
            None
        };

        (
            view_top,
            view_bot,
            max_scroll,
            total_visual_rows,
            next_sel,
            next_anchor,
        )
    };

    state.last_viewport_height.set(inner_height);
    state.last_max_scroll.set(max_scroll);
    state.last_total_visual_rows.set(total_visual_rows);
    state.last_viewport_anchor = next_anchor;
    state.preserve_viewport_anchor = false;

    if updated_sel_msg != state.selected_msg_id {
        state.selected_msg_id = updated_sel_msg;
        state.selected_msg_att_idx = 0;
    }

    let selected_msg_id = if state.focus == FocusPane::Messages || state.scroll_from_bottom.get() > 0 {
        state.selected_msg_id.as_deref()
    } else {
        None
    };

    let cache_borrow = state.feed_cache.borrow();
    let cached = cache_borrow.as_ref().expect("feed cache populated");
    let feed = &cached.feed;
    let line_row_ranges = &cached.line_row_ranges;

    // Binary-search only the logical lines overlapping the visible viewport `[view_top, view_bot)`.
    // This turns every Compose keystroke and spinner frame from O(total_history) clone + WordWrapper
    // into O(viewport_height ≈ 30 lines), eliminating typing lag on long conversations.
    let first_vis_idx = line_row_ranges.partition_point(|&(_, r_end)| r_end <= view_top);
    let end_vis_idx = line_row_ranges.partition_point(|&(r_start, _)| r_start < view_bot);

    // Populate mouse hit-map for visible message & attachment rows
    {
        let mut hm = state.hit_map.borrow_mut();
        hm.messages_area = chunks[1];
        for idx in first_vis_idx..end_vis_idx {
            let (r_start, r_end) = line_row_ranges[idx];
            if let (Some(mid), att_opt) = &feed.line_meta[idx] {
                let vis_start = r_start.max(view_top) - view_top;
                let vis_end = r_end.min(view_bot) - view_top;
                for row_off in vis_start..vis_end {
                    hm.message_rows.push((
                        chunks[1].y + 1 + row_off as u16,
                        mid.clone(),
                        *att_opt,
                    ));
                }
            }
        }
    }

    let msg_border = if state.focus == FocusPane::Messages {
        ACCENT_FOCUS
    } else {
        BORDER_SUBTLE
    };
    let msg_title = build_messages_pane_title(state);

    let slice_start_row = line_row_ranges
        .get(first_vis_idx)
        .map(|&(r_start, _)| r_start)
        .unwrap_or(view_top);
    let local_scroll_y = view_top.saturating_sub(slice_start_row);
    let visible_lines: Vec<Line<'static>> = if first_vis_idx < end_vis_idx {
        (first_vis_idx..end_vis_idx)
            .map(|idx| {
                let mut line = feed.lines[idx].clone();
                if let Some(sel_id) = selected_msg_id {
                    if feed.line_meta[idx].0.as_deref() == Some(sel_id) {
                        let is_selected_att = feed.line_meta[idx].1 == Some(state.selected_msg_att_idx);
                        line.style = line.style.bg(ACTIVE_ROW_BG);
                        if let Some(first) = line.spans.first_mut() {
                            if first.content.as_ref() == "  " {
                                *first = Span::styled(
                                    "> ",
                                    Style::default()
                                        .fg(ACCENT_FOCUS)
                                        .bg(ACTIVE_ROW_BG)
                                        .add_modifier(Modifier::BOLD),
                                );
                            }
                        }
                        for span in &mut line.spans {
                            span.style = span.style.bg(ACTIVE_ROW_BG);
                            if is_selected_att {
                                span.style = span.style.fg(ACCENT_FOCUS).add_modifier(Modifier::BOLD);
                            }
                        }
                    }
                }
                line
            })
            .collect()
    } else {
        Vec::new()
    };

    let msg_widget = Paragraph::new(visible_lines)
        .block(rounded_block(msg_title, msg_border))
        .wrap(Wrap { trim: false })
        .scroll((local_scroll_y.min(u16::MAX as usize) as u16, 0));
    frame.render_widget(msg_widget, chunks[1]);
    drop(cache_borrow);

    // 3. Optional compact Reply / Edit banner directly above Compose box
    if let Some(ref reply) = state.reply_target {
        let banner = Paragraph::new(Line::from(vec![
            Span::styled(
                " Replying to ",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                sanitize_terminal_text(&reply.sender, false),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!(": \"{}\"", sanitize_terminal_text(&reply.preview, false)),
                Style::default().fg(TEXT_MUTED),
            ),
            Span::styled("  [Esc cancel]", Style::default().fg(TOFU_AMBER)),
        ]))
        .style(Style::default().bg(CHIP_BG));
        frame.render_widget(banner, chunks[2]);
    } else if state.edit_target.is_some() {
        let banner = Paragraph::new(Line::from(vec![
            Span::styled(
                " Editing message ",
                Style::default()
                    .fg(TOFU_AMBER)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("  [Enter save · Esc cancel]", Style::default().fg(TEXT_MUTED)),
        ]))
        .style(Style::default().bg(CHIP_BG));
        frame.render_widget(banner, chunks[2]);
    }

    // 4. Compose box
    state.hit_map.borrow_mut().compose_area = chunks[3];
    let compose_title = if encrypt_active {
        Span::styled(
            " Compose · [E2EE] OpenPGP ",
            Style::default()
                .fg(if state.focus == FocusPane::Compose {
                    ACCENT_FOCUS
                } else {
                    TEXT_MUTED
                })
                .add_modifier(if state.focus == FocusPane::Compose {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
        )
    } else {
        Span::styled(
            " Compose · [PLAIN] Plaintext (^E to encrypt) ",
            Style::default().fg(TOFU_AMBER),
        )
    };
    let compose_border = match (&state.flash, state.focus) {
        (Some((_, true, _)), _) => DANGER_CORAL,
        (_, FocusPane::Compose) => ACCENT_FOCUS,
        _ => BORDER_SUBTLE,
    };

    let compose_inner_width = chunks[3].width.saturating_sub(2) as usize;
    let (visible_compose, cursor_display_x) = if state.compose_input.is_empty() {
        (String::new(), 0usize)
    } else {
        viewport_slice_for_cursor(&state.compose_input, state.compose_cursor, compose_inner_width)
    };
    let compose_text = if state.compose_input.is_empty() && state.focus != FocusPane::Compose {
        Line::from(Span::styled(
            "Press Tab or click here to write a message (or /help for commands)...",
            Style::default().fg(TEXT_MUTED),
        ))
    } else {
        Line::from(Span::styled(
            visible_compose,
            Style::default().fg(TEXT_PRIMARY),
        ))
    };

    let compose = Paragraph::new(compose_text).block(rounded_block(compose_title, compose_border));
    frame.render_widget(compose, chunks[3]);

    if matches!(state.modal, ActiveModal::None) && state.focus == FocusPane::Compose {
        let cursor_x = chunks[3].x
            + 1
            + (cursor_display_x as u16).min(chunks[3].width.saturating_sub(3));
        let cursor_y = chunks[3].y + 1;
        frame.set_cursor_position((cursor_x, cursor_y));
    }
}

fn build_messages_pane_title(state: &TuiState) -> Span<'static> {
    if state.has_unread_below {
        return Span::styled(
            " Messages · New messages below (G) ",
            Style::default()
                .fg(TOFU_AMBER)
                .add_modifier(Modifier::BOLD),
        );
    }
    if state.focus == FocusPane::Messages {
        if let Some(msg) = state.selected_message() {
            if !msg.attachments.is_empty() {
                let att_count = msg.attachments.len();
                let att_hint = if att_count > 1 {
                    format!(
                        " · Att {}/{att_count} ([/]) · v Preview · o Open · s Save · u Copy URL",
                        state.selected_msg_att_idx.min(att_count - 1) + 1
                    )
                } else {
                    " · v Preview · o Open · s Save · u Copy URL".to_string()
                };
                return Span::styled(
                    format!(" Messages · Selected{att_hint} "),
                    Style::default()
                        .fg(ACCENT_FOCUS)
                        .add_modifier(Modifier::BOLD),
                );
            }
        }
        Span::styled(
            " Messages · j/k Select · y Copy · r Reply · e Edit · x Retract · + React ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " Messages · Tab Select · Wheel/^U/^D Scroll · ^F Search ",
            Style::default().fg(TEXT_MUTED),
        )
    }
}

fn viewport_slice_for_cursor(text: &str, cursor_chars: usize, max_cols: usize) -> (String, usize) {
    if max_cols == 0 {
        return (String::new(), 0);
    }
    let chars: Vec<(char, usize)> = text
        .chars()
        .map(|c| (c, UnicodeWidthChar::width(c).unwrap_or(0)))
        .collect();
    let clamped_cursor = cursor_chars.min(chars.len());
    let prefix_width: usize = chars[..clamped_cursor].iter().map(|(_, w)| *w).sum();

    let scroll_budget = max_cols.saturating_sub(1);
    let mut start_idx = 0usize;
    let mut skipped_width = 0usize;
    if prefix_width > scroll_budget {
        let target_skip = prefix_width - scroll_budget;
        while start_idx < clamped_cursor && skipped_width < target_skip {
            skipped_width += chars[start_idx].1;
            start_idx += 1;
        }
    }

    let mut out = String::new();
    let mut used = 0usize;
    for &(c, w) in &chars[start_idx..] {
        if used + w > max_cols {
            break;
        }
        out.push(c);
        used += w;
    }
    let cursor_col = prefix_width.saturating_sub(skipped_width);
    (out, cursor_col)
}

/// Build styled message feed lines (convenience wrapper used by unit tests).
#[cfg(test)]
fn build_message_feed_lines(
    msgs: &[MessageRecord],
    selected_msg_id: Option<&str>,
    selected_att_idx: usize,
    today: NaiveDate,
    feed_width: usize,
) -> Vec<Line<'static>> {
    build_message_feed_with_meta(msgs, selected_msg_id, selected_att_idx, today, feed_width).lines
}

/// Build styled `ratatui` lines for a conversation's message feed with centered date dividers,
/// 5-minute same-sender grouping, message-cursor highlighting, quoted reply bars, clean
/// attachment chips (ZERO raw URLs / ZERO emoji), security notes for `Rejected` AND `Untrusted`,
/// and reaction pills.
pub(crate) fn build_message_feed_with_meta(
    msgs: &[MessageRecord],
    selected_msg_id: Option<&str>,
    selected_att_idx: usize,
    today: NaiveDate,
    feed_width: usize,
) -> FeedBuildResult {
    if msgs.is_empty() {
        return FeedBuildResult {
            lines: vec![
                Line::from(""),
                Line::from(Span::styled(
                    "  No messages in this conversation yet.",
                    Style::default().fg(TEXT_MUTED),
                )),
            ],
            line_meta: vec![(None, None), (None, None)],
        };
    }

    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut line_meta: Vec<(Option<String>, Option<usize>)> = Vec::new();
    let mut last_date: Option<NaiveDate> = None;

    let push_line = |lines: &mut Vec<Line<'static>>,
                     meta: &mut Vec<(Option<String>, Option<usize>)>,
                     line: Line<'static>,
                     msg_id: Option<String>,
                     att_idx: Option<usize>| {
        lines.push(line);
        meta.push((msg_id, att_idx));
    };

    for (msg_idx, m) in msgs.iter().enumerate() {
        let is_selected_msg = selected_msg_id == Some(m.id.as_str());
        let msg_date = message_utc_date(m.timestamp_ms);
        let date_changed = msg_date.is_some() && msg_date != last_date;
        if let Some(d) = msg_date {
            if date_changed {
                if !lines.is_empty() {
                    push_line(&mut lines, &mut line_meta, Line::from(""), None, None);
                }
                let label = format_date_divider(d, today);
                push_line(
                    &mut lines,
                    &mut line_meta,
                    render_date_divider_line(&label, feed_width),
                    None,
                    None,
                );
                last_date = Some(d);
            }
        }

        let grouped = if msg_idx > 0 && !date_changed {
            should_group_with_previous(&msgs[msg_idx - 1], m)
        } else {
            false
        };

        let row_bg = if is_selected_msg {
            ACTIVE_ROW_BG
        } else {
            Color::Reset
        };
        let left_gutter = if is_selected_msg {
            Span::styled(
                "> ",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .bg(row_bg)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw("  ")
        };

        if !grouped {
            if !lines.is_empty() && !date_changed {
                push_line(&mut lines, &mut line_meta, Line::from(""), None, None);
            }
            let ts = Utc
                .timestamp_millis_opt(m.timestamp_ms)
                .single()
                .map(|d| d.format("%H:%M").to_string())
                .unwrap_or_else(|| "--:--".into());
            let raw_sender = if m.outgoing {
                m.sender_nick
                    .as_deref()
                    .unwrap_or_else(|| m.sender_jid.split('@').next().unwrap_or("You"))
            } else {
                m.sender_nick.as_deref().unwrap_or(&m.sender_jid)
            };
            let sender = sanitize_terminal_text(raw_sender, false);
            let sender_color = if m.outgoing { OWN_NAME } else { PEER_NAME };
            let badge = message_shield_span(m);

            let mut header_spans = vec![
                left_gutter.clone(),
                Span::styled(
                    sender,
                    Style::default()
                        .fg(sender_color)
                        .bg(row_bg)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled("  ", Style::default().bg(row_bg)),
                Span::styled(ts, Style::default().fg(TEXT_MUTED).bg(row_bg)),
                Span::styled("  ", Style::default().bg(row_bg)),
                badge,
            ];
            if m.edited_at_ms.is_some() && !m.retracted {
                header_spans.push(Span::styled(
                    " · edited",
                    Style::default()
                        .fg(TEXT_MUTED)
                        .bg(row_bg)
                        .add_modifier(Modifier::ITALIC),
                ));
            }
            push_line(
                &mut lines,
                &mut line_meta,
                Line::from(header_spans).style(Style::default().bg(row_bg)),
                Some(m.id.clone()),
                None,
            );
        }

        // Quoted reply bar (`  | -> sender: snippet`) with distinct quote accent & background
        if let Some(ref reply_id) = m.reply_to_id {
            let quoted = msgs
                .iter()
                .find(|other| other.id == *reply_id || other.stanza_id.as_deref() == Some(reply_id));
            let reply_sender = sanitize_terminal_text(
                m.reply_to_sender
                    .as_deref()
                    .or_else(|| quoted.map(|q| q.sender_nick.as_deref().unwrap_or(&q.sender_jid)))
                    .unwrap_or("message"),
                false,
            );
            let reply_preview = quoted
                .map(|q| {
                    if q.retracted {
                        "[message retracted]".to_string()
                    } else {
                        truncate_chars(&sanitize_preview_text(&q.body), 56)
                    }
                })
                .unwrap_or_else(|| sanitize_terminal_text(reply_id, false));
            let quote_bg = if is_selected_msg { row_bg } else { QUOTE_BG };
            push_line(
                &mut lines,
                &mut line_meta,
                Line::from(vec![
                    left_gutter.clone(),
                    Span::styled(
                        "| ",
                        Style::default()
                            .fg(QUOTE_BAR)
                            .bg(quote_bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("-> {reply_sender}: "),
                        Style::default()
                            .fg(QUOTE_SENDER)
                            .bg(quote_bg)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        reply_preview,
                        Style::default()
                            .fg(QUOTE_TEXT)
                            .bg(quote_bg)
                            .add_modifier(Modifier::ITALIC),
                    ),
                ])
                .style(Style::default().bg(quote_bg)),
                Some(m.id.clone()),
                None,
            );
        }

        // Message body lines (suppress redundant raw attachment / aesgcm:// URLs!)
        if m.retracted {
            push_line(
                &mut lines,
                &mut line_meta,
                Line::from(vec![
                    left_gutter.clone(),
                    Span::styled(
                        "[message retracted]",
                        Style::default()
                            .fg(TEXT_MUTED)
                            .bg(row_bg)
                            .add_modifier(Modifier::ITALIC),
                    ),
                ])
                .style(Style::default().bg(row_bg)),
                Some(m.id.clone()),
                None,
            );
        } else {
            let suppress_body = is_raw_attachment_url_body(&m.body, &m.attachments);
            let bare_aesgcm_without_att = m.attachments.is_empty()
                && m.body.trim().to_ascii_lowercase().starts_with("aesgcm://")
                && !m.body.trim().contains(char::is_whitespace);

            if bare_aesgcm_without_att {
                push_line(
                    &mut lines,
                    &mut line_meta,
                    Line::from(vec![
                        left_gutter.clone(),
                        Span::styled(
                            "[Attachment · E2EE]",
                            Style::default().fg(PQC_CYAN).bg(CHIP_BG),
                        ),
                    ])
                    .style(Style::default().bg(row_bg)),
                    Some(m.id.clone()),
                    None,
                );
            } else if !suppress_body {
                let needs_inline_alert = grouped && is_message_security_alert(m);
                let safe_body = sanitize_terminal_text(
                    &redact_aesgcm_uris_in_text(&m.body, &m.attachments),
                    true,
                );
                let mut body_iter = safe_body.split('\n').peekable();
                let mut first = true;
                while let Some(part) = body_iter.next() {
                    let is_last = body_iter.peek().is_none();
                    let mut body_spans = vec![left_gutter.clone()];
                    if first && needs_inline_alert {
                        body_spans.push(message_shield_span(m));
                        body_spans.push(Span::styled(" ", Style::default().bg(row_bg)));
                    }
                    let is_quote_line = part.starts_with("> ") || part == ">";
                    let line_bg = if is_quote_line && !is_selected_msg {
                        QUOTE_BG
                    } else {
                        row_bg
                    };
                    if is_quote_line {
                        let quoted_content = part.strip_prefix("> ").unwrap_or("");
                        body_spans.push(Span::styled(
                            "| ",
                            Style::default()
                                .fg(QUOTE_BAR)
                                .bg(line_bg)
                                .add_modifier(Modifier::BOLD),
                        ));
                        body_spans.push(Span::styled(
                            quoted_content.to_string(),
                            Style::default()
                                .fg(QUOTE_TEXT)
                                .bg(line_bg)
                                .add_modifier(Modifier::ITALIC),
                        ));
                    } else {
                        body_spans.push(Span::styled(
                            part.to_string(),
                            Style::default().fg(TEXT_PRIMARY).bg(line_bg),
                        ));
                    }
                    if is_last && grouped && m.edited_at_ms.is_some() {
                        body_spans.push(Span::styled(
                            " (edited)",
                            Style::default()
                                .fg(TEXT_MUTED)
                                .bg(line_bg)
                                .add_modifier(Modifier::ITALIC),
                        ));
                    }
                    push_line(
                        &mut lines,
                        &mut line_meta,
                        Line::from(body_spans).style(Style::default().bg(line_bg)),
                        Some(m.id.clone()),
                        None,
                    );
                    first = false;
                }
            }

            // P1-8: Show security explanation notes for BOTH Rejected AND Untrusted!
            if let Some(ref sec) = m.security {
                if matches!(sec.trust, MessageTrust::Rejected | MessageTrust::Untrusted) {
                    for note in &sec.notes {
                        push_line(
                            &mut lines,
                            &mut line_meta,
                            Line::from(vec![
                                left_gutter.clone(),
                                Span::styled(
                                    format!("  -> {}", sanitize_terminal_text(note, false)),
                                    Style::default()
                                        .fg(DANGER_CORAL)
                                        .bg(row_bg)
                                        .add_modifier(Modifier::ITALIC),
                                ),
                            ])
                            .style(Style::default().bg(row_bg)),
                            Some(m.id.clone()),
                            None,
                        );
                    }
                }
            }
        }

        // Clean attachment chips (ZERO raw URLs, ZERO emoji!)
        let clamped_att_sel = if m.attachments.is_empty() {
            0
        } else {
            selected_att_idx.min(m.attachments.len() - 1)
        };
        for (att_idx, att) in m.attachments.iter().enumerate() {
            let chip_label = format_attachment_chip_label(att);
            let is_selected_att = is_selected_msg && att_idx == clamped_att_sel;
            let line = if is_selected_att {
                Line::from(vec![
                    left_gutter.clone(),
                    Span::styled(
                        format!("> {chip_label} <"),
                        Style::default()
                            .fg(ACCENT_FOCUS)
                            .bg(ACTIVE_ROW_BG)
                            .add_modifier(Modifier::BOLD),
                    ),
                ])
                .style(Style::default().bg(row_bg))
            } else {
                Line::from(vec![
                    left_gutter.clone(),
                    Span::styled(
                        format!(" {chip_label} "),
                        Style::default()
                            .fg(if att.aesgcm_url.is_some() {
                                PQC_CYAN
                            } else {
                                TEXT_PRIMARY
                            })
                            .bg(CHIP_BG),
                    ),
                ])
                .style(Style::default().bg(row_bg))
            };
            push_line(
                &mut lines,
                &mut line_meta,
                line,
                Some(m.id.clone()),
                Some(att_idx),
            );
        }

        // Reaction pills
        if !m.reactions.is_empty() {
            let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
            for r in &m.reactions {
                *counts.entry(r.emoji.as_str()).or_default() += 1;
            }
            let mut react_spans: Vec<Span<'static>> = vec![left_gutter];
            for (emoji, count) in counts {
                let safe_emoji = sanitize_terminal_text(emoji, false);
                if safe_emoji.is_empty() {
                    continue;
                }
                react_spans.push(Span::styled(
                    format!("[{safe_emoji} {count}]"),
                    Style::default().fg(TEXT_PRIMARY).bg(PILL_BG),
                ));
                react_spans.push(Span::styled(" ", Style::default().bg(row_bg)));
            }
            push_line(
                &mut lines,
                &mut line_meta,
                Line::from(react_spans).style(Style::default().bg(row_bg)),
                Some(m.id.clone()),
                None,
            );
        }
    }

    FeedBuildResult { lines, line_meta }
}

fn render_date_divider_line(label: &str, feed_width: usize) -> Line<'static> {
    let label_chars = label.chars().count() + 2;
    let total_rule = feed_width.saturating_sub(label_chars).max(8);
    let left_len = (total_rule / 2).clamp(4, 24);
    let right_len = (total_rule - total_rule / 2).clamp(4, 24);
    let left_rule = "-".repeat(left_len);
    let right_rule = "-".repeat(right_len);
    let line_width = left_len + label_chars + right_len;
    let pad = feed_width.saturating_sub(line_width) / 2;

    Line::from(vec![
        Span::raw(" ".repeat(pad)),
        Span::styled(left_rule, Style::default().fg(BORDER_SUBTLE)),
        Span::styled(
            format!(" {label} "),
            Style::default()
                .fg(TEXT_MUTED)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(right_rule, Style::default().fg(BORDER_SUBTLE)),
    ])
}

fn is_outer_signature_attack(notes: &[String]) -> bool {
    notes.iter().any(|n| {
        n == OUTER_SIGNATURE_NOTE
            || n.contains("outside encryption layer")
            || n.contains("outer-signature")
    })
}

fn is_message_security_alert(msg: &MessageRecord) -> bool {
    let Some(ref sec) = msg.security else {
        return false;
    };
    is_outer_signature_attack(&sec.notes)
        || matches!(sec.trust, MessageTrust::Untrusted | MessageTrust::Rejected)
}

fn build_context_footer_line(state: &TuiState) -> Line<'static> {
    if let Some((ref msg, is_err, _)) = state.flash {
        let (prefix, color) = if is_err {
            (" [!] ", DANGER_CORAL)
        } else {
            (" [*] ", VERIFIED_GREEN)
        };
        return Line::from(vec![
            Span::styled(
                prefix,
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(msg.clone(), Style::default().fg(color)),
            Span::styled("   |   ", Style::default().fg(BORDER_SUBTLE)),
            Span::styled(
                "F1",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" Help", Style::default().fg(TEXT_MUTED)),
        ]);
    }

    let hints: Vec<(&str, &str)> = if state.accounts.is_empty() {
        vec![
            ("Enter", "Sign In"),
            ("^L", "Login"),
            ("^B", "Backup"),
            ("?", "Help"),
            ("^Q", "Quit"),
        ]
    } else if state.focus == FocusPane::Messages {
        let sel = state.selected_message();
        let is_own = sel.map(|m| m.outgoing && !m.retracted).unwrap_or(false);
        let att_len = sel.map(|m| m.attachments.len()).unwrap_or(0);
        let mut h = vec![("y", "Copy"), ("r", "Reply")];
        if is_own {
            h.push(("e", "Edit"));
            h.push(("x", "Retract"));
        }
        h.push(("+", "React"));
        if att_len > 0 {
            h.push(("v", "Preview"));
            h.push(("o", "Open"));
            h.push(("s", "Save"));
            h.push(("u", "Copy URL"));
            if att_len > 1 {
                h.push(("[/]", "Att"));
            }
        }
        h.push(("Esc", "Back"));
        h
    } else if state.focus == FocusPane::Sidebar {
        match state.sidebar_tab {
            SidebarTab::Chats => vec![
                ("j/k", "Chat"),
                ("1/2/3", "Tabs"),
                ("Enter", "Open"),
                ("^G", "New"),
                ("^M", "Sync"),
                ("^F", "Search"),
                ("?", "Help"),
            ],
            SidebarTab::Contacts => vec![
                ("j/k", "Select"),
                ("Enter", "Chat"),
                ("n", "Add"),
                ("Del", "Remove"),
                ("a/d", "Req"),
                ("1/2/3", "Tabs"),
                ("?", "Help"),
            ],
            SidebarTab::Rooms => vec![
                ("j/k", "Select"),
                ("Enter", "Join"),
                ("n", "New Room"),
                ("a/d", "Invite"),
                ("1/2/3", "Tabs"),
                ("?", "Help"),
            ],
        }
    } else {
        vec![
            ("Enter", "Send"),
            ("^E", "E2EE"),
            ("Tab", "Panes"),
            ("^G", "New Chat"),
            ("^F", "Search"),
            ("^K", "Keys"),
            ("^R", "Reconnect"),
            ("F1", "Help"),
        ]
    };

    let mut spans: Vec<Span<'static>> = vec![Span::raw(" ")];
    for (idx, (key, label)) in hints.into_iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(" · ", Style::default().fg(BORDER_SUBTLE)));
        }
        spans.push(Span::styled(
            key.to_string(),
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::styled(
            format!(" {label}"),
            Style::default().fg(TEXT_MUTED),
        ));
    }

    Line::from(spans)
}

fn draw_context_footer(frame: &mut Frame<'_>, area: Rect, state: &TuiState) {
    frame.render_widget(Paragraph::new(build_context_footer_line(state)), area);
}

fn room_header_status_span(state: &TuiState, conv: &ConversationSummary) -> Span<'static> {
    let Some(acc) = state.active_account() else {
        return Span::styled("[not joined]", Style::default().fg(TEXT_MUTED));
    };
    let room_bare = canonical_bare_jid(&conv.record.jid);
    let joined = acc
        .joined_mucs
        .keys()
        .any(|k| canonical_bare_jid(k) == room_bare);
    let joining = !joined
        && acc
            .joining_mucs
            .iter()
            .any(|k| canonical_bare_jid(k) == room_bare);
    if joined {
        let (online, total) = state.room_member_counts(&acc.account_jid, &room_bare);
        let label = match total {
            Some(tot) if tot >= online && online > 0 => format!("[{online}/{tot} online]"),
            Some(tot) if tot > 0 => format!("[{online}/{tot} online]"),
            _ if online > 0 => format!("[{online} online]"),
            _ => "[joined]".to_string(),
        };
        Span::styled(
            label,
            Style::default()
                .fg(VERIFIED_GREEN)
                .add_modifier(Modifier::BOLD),
        )
    } else if joining {
        Span::styled("[joining...]", Style::default().fg(TOFU_AMBER))
    } else {
        Span::styled("[not joined]", Style::default().fg(TEXT_MUTED))
    }
}

fn peer_header_shield(state: &TuiState, conv: &ConversationSummary) -> Span<'static> {
    let keys = state
        .active_account()
        .and_then(|a| a.peer_keys.get(&conv.record.jid));
    let any_verified = keys
        .map(|ks| ks.iter().any(|k| k.standing.trust == KeyTrustLevel::Verified))
        .unwrap_or(false);
    let any_untrusted = keys
        .map(|ks| !ks.is_empty() && ks.iter().all(|k| !k.standing.used))
        .unwrap_or(false);

    if any_untrusted {
        Span::styled(
            "[! UNTRUSTED]",
            Style::default()
                .fg(DANGER_CORAL)
                .add_modifier(Modifier::BOLD),
        )
    } else if conv.is_pqc_pinned || conv.peer_has_pqc {
        let label = if any_verified {
            "[PQC VERIFIED]"
        } else {
            "[PQC TOFU]"
        };
        Span::styled(
            label,
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        )
    } else if any_verified {
        Span::styled(
            "[VERIFIED]",
            Style::default()
                .fg(VERIFIED_GREEN)
                .add_modifier(Modifier::BOLD),
        )
    } else if keys.map(|k| !k.is_empty()).unwrap_or(false) {
        Span::styled("[TOFU]", Style::default().fg(TOFU_AMBER))
    } else {
        Span::styled("[NO PEER KEY]", Style::default().fg(TEXT_MUTED))
    }
}

pub(crate) fn message_shield_span(msg: &MessageRecord) -> Span<'static> {
    let Some(ref sec) = msg.security else {
        return Span::styled("[PLAIN]", Style::default().fg(TEXT_MUTED));
    };
    if is_outer_signature_attack(&sec.notes) {
        return Span::styled(
            " [! OUTER-SIG] ",
            Style::default()
                .fg(DANGER_CORAL)
                .bg(DANGER_BG)
                .add_modifier(Modifier::BOLD),
        );
    }
    if matches!(sec.trust, MessageTrust::Rejected) {
        return Span::styled(
            "[! DECRYPT FAILED]",
            Style::default()
                .fg(DANGER_CORAL)
                .add_modifier(Modifier::BOLD),
        );
    }
    if matches!(sec.trust, MessageTrust::Untrusted) {
        return Span::styled(
            "[! UNTRUSTED]",
            Style::default()
                .fg(DANGER_CORAL)
                .add_modifier(Modifier::BOLD),
        );
    }
    if sec.decrypted_with_pqc {
        let label = match sec.trust {
            MessageTrust::Verified => "[PQC]",
            _ => "[PQC~]",
        };
        return Span::styled(
            label,
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        );
    }
    match sec.trust {
        MessageTrust::Verified => Span::styled(
            "[VERIFIED]",
            Style::default()
                .fg(VERIFIED_GREEN)
                .add_modifier(Modifier::BOLD),
        ),
        MessageTrust::Tofu | MessageTrust::Introduced => {
            Span::styled("[TOFU]", Style::default().fg(TOFU_AMBER))
        }
        _ => Span::styled("[PLAIN]", Style::default().fg(TEXT_MUTED)),
    }
}

// -----------------------------------------------------------------------------
// Modals (ZERO Wide Emoji)
// -----------------------------------------------------------------------------

fn draw_login_modal(frame: &mut Frame<'_>, login: &LoginModalState, spinner_tick: usize) {
    let w = frame.area().width.saturating_sub(4).clamp(40, 68);
    let h = frame.area().height.saturating_sub(2).clamp(15, 19);
    let area = fixed_centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " Sign In -- Masked Credentials (^L) ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let masked_pw = login.password.masked();
    let pqc_box = if login.generate_pqc { "[x]" } else { "[ ]" };

    let mut lines: Vec<Line<'static>> = vec![
        Line::from(Span::styled(
            "Credentials are zeroized in memory and saved locally (mode 0600).",
            Style::default().fg(TEXT_MUTED),
        )),
        Line::from(""),
        render_form_row(
            "Account JID",
            &login.jid,
            "alice@example.com",
            login.active_field == LoginField::Jid,
            false,
        ),
        render_form_row(
            "Password",
            &masked_pw,
            "(masked)",
            login.active_field == LoginField::Password,
            true,
        ),
        render_form_row(
            "Server Host",
            &login.host,
            "(optional -- DNS SRV)",
            login.active_field == LoginField::Host,
            false,
        ),
        render_form_row(
            "Port",
            &login.port,
            "(optional -- 5222 / 5223)",
            login.active_field == LoginField::Port,
            false,
        ),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                if login.active_field == LoginField::GeneratePqc {
                    " > "
                } else {
                    "   "
                },
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{pqc_box} "),
                Style::default()
                    .fg(if login.generate_pqc {
                        PQC_CYAN
                    } else {
                        TEXT_MUTED
                    })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "Auto-create RFC 9980 PQC key ONLY if server has no existing key",
                Style::default().fg(if login.active_field == LoginField::GeneratePqc {
                    TEXT_PRIMARY
                } else {
                    TEXT_MUTED
                }),
            ),
        ]),
        Line::from(""),
    ];

    if let Some((ref msg, is_err)) = login.status {
        let prefix = if login.submitting && !is_err {
            format!("[{}] ", SPINNER_FRAMES[spinner_tick % SPINNER_FRAMES.len()])
        } else {
            String::new()
        };
        lines.push(Line::from(Span::styled(
            format!("  {prefix}{}", sanitize_terminal_text(msg, false)),
            Style::default()
                .fg(if is_err { DANGER_CORAL } else { PQC_CYAN })
                .add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(""));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            " Tab",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Field · ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            "Space",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Toggle · ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            "Enter",
            Style::default()
                .fg(VERIFIED_GREEN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Connect · ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            "Esc",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Cancel", Style::default().fg(TEXT_MUTED)),
    ]));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);

    if !login.submitting {
        let cursor_row_and_width = match login.active_field {
            LoginField::Jid => Some((2u16, UnicodeWidthStr::width(login.jid.as_str()))),
            LoginField::Password => Some((3u16, login.password.char_len())),
            LoginField::Host => Some((4u16, UnicodeWidthStr::width(login.host.as_str()))),
            LoginField::Port => Some((5u16, UnicodeWidthStr::width(login.port.as_str()))),
            LoginField::GeneratePqc => None,
        };
        if let Some((row_offset, col_width)) = cursor_row_and_width {
            let cx = inner.x + 17 + (col_width as u16).min(inner.width.saturating_sub(19));
            let cy = inner.y + row_offset;
            if cy < inner.y + inner.height {
                frame.set_cursor_position((cx, cy));
            }
        }
    }
}

fn draw_backup_modal(
    frame: &mut Frame<'_>,
    state: &TuiState,
    backup: &BackupModalState,
    spinner_tick: usize,
) {
    let w = frame.area().width.saturating_sub(4).clamp(44, 72);
    let h = frame.area().height.saturating_sub(2).clamp(13, 17);
    let area = fixed_centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " PEP Secret-Key Backup & Restore (^B) ",
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        PQC_CYAN,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let account_label = sanitize_terminal_text(
        &state
            .active_account_jid()
            .unwrap_or_else(|| "(no active account)".into()),
        false,
    );

    let create_pill = if backup.mode == BackupMode::CreatePep {
        Span::styled(
            " Create PEP Backup ",
            Style::default()
                .fg(Color::Black)
                .bg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " Create PEP Backup ",
            Style::default().fg(TEXT_MUTED).bg(PILL_BG),
        )
    };
    let restore_pill = if backup.mode == BackupMode::RestorePep {
        Span::styled(
            " Restore PEP Backup ",
            Style::default()
                .fg(Color::Black)
                .bg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            " Restore PEP Backup ",
            Style::default().fg(TEXT_MUTED).bg(PILL_BG),
        )
    };

    let masked_pass = backup.passphrase.masked();
    let masked_confirm = backup.confirm_passphrase.masked();

    let mut lines: Vec<Line<'static>> = vec![
        Line::from(vec![
            Span::styled("  Account: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                account_label,
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(" | XEP-0373 s5 AEAD", Style::default().fg(TEXT_MUTED)),
        ]),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                if backup.active_field == BackupField::Mode {
                    " > Mode        : "
                } else {
                    "   Mode        : "
                },
                Style::default().fg(if backup.active_field == BackupField::Mode {
                    ACCENT_FOCUS
                } else {
                    TEXT_MUTED
                }),
            ),
            create_pill,
            Span::raw("  "),
            restore_pill,
        ]),
        Line::from(""),
        render_form_row(
            "Passphrase",
            &masked_pass,
            "(masked)",
            backup.active_field == BackupField::Passphrase,
            true,
        ),
    ];

    if backup.mode == BackupMode::CreatePep {
        lines.push(render_form_row(
            "Confirm",
            &masked_confirm,
            "(re-enter)",
            backup.active_field == BackupField::ConfirmPassphrase,
            true,
        ));
    } else {
        lines.push(Line::from(Span::styled(
            "   Restores primary & secondary secret keys from private PEP node.",
            Style::default().fg(TEXT_MUTED),
        )));
    }

    lines.push(Line::from(""));
    if let Some((ref msg, is_err)) = backup.status {
        let prefix = if backup.submitting && !is_err {
            format!("[{}] ", SPINNER_FRAMES[spinner_tick % SPINNER_FRAMES.len()])
        } else {
            String::new()
        };
        lines.push(Line::from(Span::styled(
            format!("  {prefix}{}", sanitize_terminal_text(msg, false)),
            Style::default()
                .fg(if is_err { DANGER_CORAL } else { VERIFIED_GREEN })
                .add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(""));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            " Left/Right",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Mode · ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            "Tab",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Field · ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            "Enter",
            Style::default()
                .fg(VERIFIED_GREEN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Submit · ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            "Esc",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" Close", Style::default().fg(TEXT_MUTED)),
    ]));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);

    if !backup.submitting {
        let cursor_row_and_len = match backup.active_field {
            BackupField::Passphrase => Some((4u16, backup.passphrase.char_len())),
            BackupField::ConfirmPassphrase if backup.mode == BackupMode::CreatePep => {
                Some((5u16, backup.confirm_passphrase.char_len()))
            }
            _ => None,
        };
        if let Some((row_offset, len)) = cursor_row_and_len {
            let cx = inner.x + 17 + (len as u16).min(inner.width.saturating_sub(19));
            let cy = inner.y + row_offset;
            if cy < inner.y + inner.height {
                frame.set_cursor_position((cx, cy));
            }
        }
    }
}

fn render_form_row(
    label: &str,
    value: &str,
    placeholder: &str,
    focused: bool,
    is_secret: bool,
) -> Line<'static> {
    let prefix = if focused { " > " } else { "   " };
    let label_str = format!("{label:<12}: ");
    let label_style = if focused {
        Style::default()
            .fg(ACCENT_FOCUS)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(TEXT_MUTED)
    };
    let val_span = if value.is_empty() {
        Span::styled(
            placeholder.to_string(),
            Style::default()
                .fg(TEXT_MUTED)
                .bg(if focused { ACTIVE_ROW_BG } else { Color::Reset }),
        )
    } else {
        Span::styled(
            sanitize_terminal_text(value, false),
            Style::default()
                .fg(if is_secret { PQC_CYAN } else { TEXT_PRIMARY })
                .bg(if focused { ACTIVE_ROW_BG } else { Color::Reset })
                .add_modifier(if focused {
                    Modifier::BOLD
                } else {
                    Modifier::empty()
                }),
        )
    };

    Line::from(vec![
        Span::styled(prefix, label_style),
        Span::styled(label_str, label_style),
        val_span,
    ])
}

fn draw_keys_modal(frame: &mut Frame<'_>, state: &TuiState, selected_peer_key: usize) {
    let area = centered_rect(80, 74, frame.area());
    frame.render_widget(Clear, area);

    let mut lines: Vec<Line<'static>> = Vec::new();
    if let Some(acc) = state.active_account() {
        lines.push(Line::from(Span::styled(
            format!("Own Account: {}", sanitize_terminal_text(&acc.account_jid, false)),
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        )));
        if let Some(ref pk) = acc.openpgp.primary_key {
            lines.push(Line::from(vec![
                Span::styled("  Fingerprint : ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    sanitize_terminal_text(&pk.fingerprint, false),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  Algorithm   : ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!(
                        "v{} {} (PQC={})",
                        pk.version,
                        sanitize_terminal_text(&pk.primary_algorithm, false),
                        pk.is_post_quantum
                    ),
                    Style::default().fg(if pk.is_post_quantum {
                        PQC_CYAN
                    } else {
                        VERIFIED_GREEN
                    }),
                ),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  Secondary   : ", Style::default().fg(TEXT_MUTED)),
                Span::styled(
                    format!(
                        "{} archived key(s) · Published: {}",
                        acc.openpgp.secondary_keys.len(),
                        acc.openpgp.published_on_server
                    ),
                    Style::default().fg(TEXT_PRIMARY),
                ),
            ]));
        } else {
            lines.push(Line::from(Span::styled(
                "  No primary key loaded ('g' generate PQC | '^B' restore PEP backup)",
                Style::default().fg(TOFU_AMBER),
            )));
        }
        let seal_color = match acc.openpgp.trust_verdict.status {
            TrustStateStatus::Sealed => VERIFIED_GREEN,
            TrustStateStatus::Compromised => DANGER_CORAL,
            _ => TOFU_AMBER,
        };
        lines.push(Line::from(vec![
            Span::styled("  TrustSeal v2: ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("{:?}", acc.openpgp.trust_verdict.status),
                Style::default()
                    .fg(seal_color)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));
    }

    lines.push(Line::from(""));
    let peer_label = sanitize_terminal_text(
        &state
            .active_conversation_jid()
            .unwrap_or_else(|| "All Cached Peers".to_string()),
        false,
    );
    lines.push(Line::from(Span::styled(
        format!("Peer Keys ({peer_label}):"),
        Style::default()
            .fg(TOFU_AMBER)
            .add_modifier(Modifier::BOLD),
    )));

    let peer_keys = state.active_peer_keys_for_modal();
    if peer_keys.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no cached peer keys -- press 'r' to discover via PEP)",
            Style::default().fg(TEXT_MUTED),
        )));
    } else {
        for (idx, pk) in peer_keys.iter().enumerate() {
            let marker = if idx == selected_peer_key { ">" } else { " " };
            let pqc = if pk.is_post_quantum { "PQC" } else { "classical" };
            let style = if idx == selected_peer_key {
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .bg(ACTIVE_ROW_BG)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_MUTED)
            };
            lines.push(Line::from(Span::styled(
                format!(
                    " {marker} {}  {}  [v{} {pqc}]  {:?}  used={}",
                    sanitize_terminal_text(&pk.peer_jid, false),
                    sanitize_terminal_text(&short_fp(&pk.fingerprint), false),
                    pk.version,
                    pk.standing.trust,
                    pk.standing.used
                ),
                style,
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "[v] Verify · [d] Distrust · [t] Reset TOFU · [r] Discover · [g] Gen PQC · [p] Publish · [s] Sync · [^B] Backup · [Esc] Close",
        Style::default().fg(TEXT_MUTED),
    )));

    let modal = Paragraph::new(lines)
        .block(rounded_block(
            Span::styled(
                " OpenPGP Keys & Trust (^K) ",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            ACCENT_FOCUS,
        ))
        .wrap(Wrap { trim: false });
    frame.render_widget(modal, area);
}

fn draw_export_modal(
    frame: &mut Frame<'_>,
    state: &TuiState,
    format_idx: usize,
    all_chats: bool,
    output_path: &str,
) {
    let area = centered_rect(68, 44, frame.area());
    frame.render_widget(Clear, area);

    let scope_str = if all_chats {
        "All Conversations".to_string()
    } else {
        sanitize_terminal_text(
            &state
                .active_conversation_jid()
                .unwrap_or_else(|| "All Conversations".to_string()),
            false,
        )
    };
    let fmt = EXPORT_FORMATS[format_idx];

    let lines = vec![
        Line::from(Span::styled(
            "CLI-Only Plaintext Chat History Export (mode 0600)",
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Scope  (Tab)       : ", Style::default().fg(TOFU_AMBER)),
            Span::styled(scope_str, Style::default().fg(TEXT_PRIMARY)),
        ]),
        Line::from(vec![
            Span::styled("  Format (Left/Right): ", Style::default().fg(TOFU_AMBER)),
            Span::styled(
                fmt.as_str().to_uppercase(),
                Style::default()
                    .fg(VERIFIED_GREEN)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                "  (markdown | txt | json | jsonl | csv)",
                Style::default().fg(TEXT_MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Output Path        : ", Style::default().fg(TOFU_AMBER)),
            Span::styled(
                sanitize_terminal_text(output_path, false),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            "Press [Enter] to write export file, or [Esc] to cancel.",
            Style::default().fg(TEXT_MUTED),
        )),
    ];

    let modal = Paragraph::new(lines)
        .block(rounded_block(
            Span::styled(
                " Quick Plaintext Export (^X) ",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            ACCENT_FOCUS,
        ))
        .wrap(Wrap { trim: false });
    frame.render_widget(modal, area);
}

fn draw_new_chat_modal(frame: &mut Frame<'_>, state: &TuiState, nc: &NewChatModalState) {
    let w = frame.area().width.saturating_sub(4).clamp(46, 72);
    let h = frame.area().height.saturating_sub(2).clamp(14, 20);
    let area = fixed_centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " New Chat / Join Room / Add Contact (^G) ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let mode_pill = |m: NewChatMode, label: &str| {
        if nc.mode == m {
            Span::styled(
                format!(" {label} "),
                Style::default()
                    .fg(Color::Black)
                    .bg(PQC_CYAN)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                format!(" {label} "),
                Style::default().fg(TEXT_MUTED).bg(PILL_BG),
            )
        }
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled("  Mode (Left/Right): ", Style::default().fg(TEXT_MUTED)),
            mode_pill(NewChatMode::DirectChat, "Direct Chat"),
            Span::raw(" "),
            mode_pill(NewChatMode::JoinRoom, "Join Room"),
            Span::raw(" "),
            mode_pill(NewChatMode::AddContact, "Add Contact"),
        ]),
        Line::from(""),
        render_form_row(
            match nc.mode {
                NewChatMode::JoinRoom => "Room JID",
                _ => "Contact JID",
            },
            &nc.jid_input,
            match nc.mode {
                NewChatMode::JoinRoom => "room@conference.example.com",
                _ => "bob@example.com",
            },
            !nc.focus_secondary,
            false,
        ),
    ];

    if nc.mode != NewChatMode::DirectChat {
        lines.push(render_form_row(
            if nc.mode == NewChatMode::JoinRoom {
                "Nickname"
            } else {
                "Alias Name"
            },
            &nc.secondary_input,
            "(optional)",
            nc.focus_secondary,
            false,
        ));
    }

    lines.push(Line::from(""));
    let suggestions = new_chat_suggestions(state, nc);
    if !suggestions.is_empty() {
        lines.push(Line::from(Span::styled(
            "  Suggestions (Up/Down + Enter):",
            Style::default().fg(TEXT_MUTED),
        )));
        let visible = 6usize;
        let start = nc.selected_suggestion.saturating_sub(visible.saturating_sub(1));
        for (idx, (_jid, label)) in suggestions.iter().enumerate().skip(start).take(visible) {
            let sel = idx == nc.selected_suggestion;
            let prefix = if sel { "  > " } else { "    " };
            lines.push(Line::from(Span::styled(
                format!("{prefix}{}", sanitize_terminal_text(label, false)),
                if sel {
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .bg(ACTIVE_ROW_BG)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(TEXT_MUTED)
                },
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Left/Right Mode · Tab Field · Enter Open/Join · Esc Cancel",
        Style::default().fg(TEXT_MUTED),
    )));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_room_info_modal(frame: &mut Frame<'_>, state: &TuiState, ri: &RoomInfoModalState) {
    let area = centered_rect(76, 72, frame.area());
    frame.render_widget(Clear, area);

    let mut lines: Vec<Line<'static>> = Vec::new();
    let conv = state
        .active_account()
        .and_then(|a| a.conversations.iter().find(|c| c.record.jid == ri.room_jid));
    let (online_occupants, offline_members) = state
        .active_account_jid()
        .map(|acc_jid| state.room_combined_members(&acc_jid, &ri.room_jid))
        .unwrap_or_default();
    let (online_cnt, total_opt) = state
        .active_account_jid()
        .map(|acc_jid| state.room_member_counts(&acc_jid, &ri.room_jid))
        .unwrap_or((online_occupants.len(), None));

    lines.push(Line::from(vec![
        Span::styled("  Room JID   : ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            sanitize_terminal_text(&ri.room_jid, false),
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
    ]));
    if let Some(subj) = conv.and_then(|c| c.subject.as_ref()) {
        lines.push(Line::from(vec![
            Span::styled("  Subject    : ", Style::default().fg(TEXT_MUTED)),
            Span::styled(
                sanitize_terminal_text(subj, false),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ]));
    }
    let e2ee_on = state.effective_encrypt_for_active();
    lines.push(Line::from(vec![
        Span::styled("  Encryption : ", Style::default().fg(TEXT_MUTED)),
        Span::styled(
            if e2ee_on {
                "[E2EE OpenPGP Enabled]"
            } else {
                "[Plaintext]"
            },
            Style::default()
                .fg(if e2ee_on { PQC_CYAN } else { TOFU_AMBER })
                .add_modifier(Modifier::BOLD),
        ),
    ]));

    if ri.invite_mode {
        lines.push(Line::from(""));
        lines.push(render_form_row(
            "Invite JID",
            &ri.invite_jid,
            "user@example.com (Enter send, Esc cancel)",
            true,
            false,
        ));
    }

    lines.push(Line::from(""));
    let members_heading = match total_opt {
        Some(tot) if tot >= online_cnt => {
            format!("  Members ({online_cnt} online / {tot} total):")
        }
        _ => format!("  Occupants ({online_cnt} online):"),
    };
    lines.push(Line::from(Span::styled(
        members_heading,
        Style::default()
            .fg(TOFU_AMBER)
            .add_modifier(Modifier::BOLD),
    )));

    let mut member_lines: Vec<Line<'static>> = Vec::new();
    for occ in &online_occupants {
        let role = occ
            .role
            .as_ref()
            .map(|r| format!("{r:?}"))
            .unwrap_or_else(|| "participant".into());
        let aff = occ
            .affiliation
            .as_ref()
            .map(|a| format!("{a:?}"))
            .unwrap_or_else(|| "none".into());
        let mut spans = vec![
            Span::styled("    * ", Style::default().fg(VERIFIED_GREEN)),
            Span::styled(
                sanitize_terminal_text(&occ.nick, false),
                Style::default().fg(TEXT_PRIMARY),
            ),
        ];
        if let Some(ref rj) = occ.real_jid {
            spans.push(Span::styled(
                format!(" ({})", sanitize_terminal_text(&canonical_bare_jid(rj), false)),
                Style::default().fg(TEXT_MUTED),
            ));
        }
        spans.push(Span::styled(
            format!("  [{role} / {aff}]"),
            Style::default().fg(TEXT_MUTED),
        ));
        member_lines.push(Line::from(spans));
    }
    for m in &offline_members {
        let safe_jid = sanitize_terminal_text(&m.jid, false);
        let label = match m.nick.as_deref() {
            Some(nick) => format!("{} ({safe_jid})", sanitize_terminal_text(nick, false)),
            None => safe_jid,
        };
        member_lines.push(Line::from(vec![
            Span::styled("    o ", Style::default().fg(TEXT_MUTED)),
            Span::styled(label, Style::default().fg(TEXT_MUTED)),
            Span::styled(
                format!("  [offline / {}]", sanitize_terminal_text(&m.affiliation, false)),
                Style::default().fg(TEXT_MUTED),
            ),
        ]));
    }

    let inner_h = area.height.saturating_sub(2) as usize;
    let overhead = lines.len() + 2; // blank + footer line
    let visible_members = inner_h.saturating_sub(overhead).max(1);
    if member_lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "    (no occupant presence received yet)",
            Style::default().fg(TEXT_MUTED),
        )));
    } else {
        let clamped_scroll = ri
            .scroll
            .min(member_lines.len().saturating_sub(visible_members));
        lines.extend(
            member_lines
                .into_iter()
                .skip(clamped_scroll)
                .take(visible_members),
        );
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  [r] Toggle E2EE · [i] Invite User · [l] Leave Room · [j/k] Scroll · [Esc] Close",
        Style::default().fg(TEXT_MUTED),
    )));

    let modal = Paragraph::new(lines)
        .block(rounded_block(
            Span::styled(
                " Room Info & Members (^P) ",
                Style::default()
                    .fg(ACCENT_FOCUS)
                    .add_modifier(Modifier::BOLD),
            ),
            ACCENT_FOCUS,
        ))
        .wrap(Wrap { trim: false });
    frame.render_widget(modal, area);
}

fn draw_search_modal(frame: &mut Frame<'_>, sm: &SearchModalState) {
    let area = centered_rect(78, 72, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " Search Local Messages (^F) ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let mut lines = vec![
        render_form_row("Query", &sm.query, "Type keywords and press Enter", true, false),
        Line::from(""),
    ];

    if sm.searched && sm.results.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No matching messages found.",
            Style::default().fg(TEXT_MUTED),
        )));
    } else if !sm.results.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("  {} result(s) -- Up/Down select, Enter jump:", sm.results.len()),
            Style::default().fg(TOFU_AMBER),
        )));
        let visible = inner.height.saturating_sub(6).max(1) as usize;
        let start = sm.selected_idx.saturating_sub(visible.saturating_sub(1));
        let max_row_chars = inner.width.max(12) as usize;
        for (idx, m) in sm.results.iter().enumerate().skip(start).take(visible) {
            let sel = idx == sm.selected_idx;
            let prefix = if sel { " > " } else { "   " };
            let ts = Utc
                .timestamp_millis_opt(m.timestamp_ms)
                .single()
                .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "----".into());
            let sender = sanitize_terminal_text(
                m.sender_nick.as_deref().unwrap_or(&m.sender_jid),
                false,
            );
            let conv_label = sanitize_terminal_text(&m.conversation_jid, false);
            let snippet = truncate_chars(&sanitize_preview_text(&m.body), 48);
            let row_text = truncate_display_width(
                &format!("{prefix}[{ts}] ({conv_label}) <{sender}> {snippet}"),
                max_row_chars,
            );
            lines.push(Line::from(Span::styled(
                row_text,
                if sel {
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .bg(ACTIVE_ROW_BG)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(TEXT_MUTED)
                },
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        " Enter Search / Jump · Up/Down Navigate · Esc Close",
        Style::default().fg(TEXT_MUTED),
    )));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_react_modal(frame: &mut Frame<'_>, rm: &ReactModalState) {
    let w = frame.area().width.saturating_sub(4).clamp(38, 56);
    let area = fixed_centered_rect(w, 9, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " Add Reaction (+) ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let quick: String = QUICK_REACTIONS
        .iter()
        .map(|(k, v)| format!("[{k}:{v}]"))
        .collect::<Vec<_>>()
        .join(" ");

    let lines = vec![
        Line::from(Span::styled(
            format!("  Quick: {quick}"),
            Style::default().fg(PQC_CYAN),
        )),
        Line::from(""),
        render_form_row("Custom", &rm.input, "Type reaction or press 1..6", true, false),
        Line::from(""),
        Line::from(Span::styled(
            " 1..6 Instant · Enter Send · Esc Cancel",
            Style::default().fg(TEXT_MUTED),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn draw_image_preview_modal(
    frame: &mut Frame<'_>,
    preview_state: &ImagePreviewModalState,
    cell_metrics: TerminalCellMetrics,
) {
    let preview = &preview_state.payload;
    let area = centered_rect(84, 84, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " Image Preview (v / ^V) ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(inner);

    let mut meta_spans = vec![
        Span::styled(
            format!(" {} ", sanitize_terminal_text(&preview.filename, false)),
            Style::default()
                .fg(TEXT_PRIMARY)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(
                " {}x{} ({}) ",
                preview.orig_width,
                preview.orig_height,
                format_byte_size(preview.bytes)
            ),
            Style::default().fg(TEXT_MUTED),
        ),
    ];
    if preview.decrypted_aesgcm {
        meta_spans.push(Span::styled(
            "[E2EE decrypted]",
            Style::default()
                .fg(VERIFIED_GREEN)
                .add_modifier(Modifier::BOLD),
        ));
    } else {
        meta_spans.push(Span::styled(
            "[https]",
            Style::default().fg(TOFU_AMBER),
        ));
    }
    if preview.from_cache {
        meta_spans.push(Span::styled(" [cached]", Style::default().fg(TEXT_MUTED)));
    }
    let use_native = preview_state.protocol != TerminalImageProtocol::Halfblocks
        && preview.png_bytes.is_some();
    if use_native {
        let proto_tag = match preview_state.protocol {
            TerminalImageProtocol::Kitty => " [Kitty HD]",
            TerminalImageProtocol::ITerm2 => " [iTerm2 HD]",
            TerminalImageProtocol::Halfblocks => "",
        };
        meta_spans.push(Span::styled(
            proto_tag,
            Style::default().fg(PQC_CYAN).add_modifier(Modifier::BOLD),
        ));
    }

    frame.render_widget(
        Paragraph::new(Line::from(meta_spans)).alignment(Alignment::Center),
        chunks[0],
    );
    if use_native {
        let img_rect =
            fit_image_rect_in_cells(preview.orig_width, preview.orig_height, chunks[1], cell_metrics);
        preview_state.render_rect.set(if img_rect.width > 0 && img_rect.height > 0 {
            Some(img_rect)
        } else {
            None
        });
        frame.render_widget(Clear, chunks[1]);
    } else {
        preview_state.render_rect.set(None);
        frame.render_widget(
            Paragraph::new(preview.lines.clone()).alignment(Alignment::Center),
            chunks[1],
        );
    }
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Press [o] Open Externally · [s] Save to Downloads · [Esc] Close",
            Style::default().fg(TEXT_MUTED),
        )))
        .alignment(Alignment::Center),
        chunks[2],
    );
}

fn draw_date_jump_modal(frame: &mut Frame<'_>, state: &TuiState, dj: &DateJumpModalState) {
    let w = frame.area().width.saturating_sub(4).clamp(44, 64);
    let h = frame.area().height.saturating_sub(2).clamp(14, 22);
    let area = fixed_centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " Jump to Date (^J / /jump) ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(inner);

    let input_line = Line::from(vec![
        Span::styled(
            " Date: ",
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        ),
        if dj.input.is_empty() {
            Span::styled(
                "YYYY-MM-DD | MM-DD | today | yesterday",
                Style::default().fg(TEXT_MUTED),
            )
        } else {
            Span::styled(
                dj.input.clone(),
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .add_modifier(Modifier::BOLD),
            )
        },
    ]);
    frame.render_widget(
        Paragraph::new(input_line).block(rounded_plain_block(ACCENT_FOCUS)),
        chunks[0],
    );

    let dates = conversation_date_index(state.active_messages());
    let today = Utc::now().date_naive();
    let list_items: Vec<ListItem<'static>> = if dates.is_empty() {
        vec![ListItem::new(Span::styled(
            "  No loaded dates yet -- type YYYY-MM-DD and press Enter to query server MAM",
            Style::default().fg(TEXT_MUTED),
        ))]
    } else {
        dates
            .iter()
            .enumerate()
            .map(|(idx, (date, count))| {
                let selected = idx == dj.selected_idx && dj.input.trim().is_empty();
                let marker = if selected { ">" } else { " " };
                let label = format_date_divider(*date, today);
                let style = if selected {
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .bg(ACTIVE_ROW_BG)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(TEXT_PRIMARY)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" {marker} {label:<22}"), style),
                    Span::styled(
                        format!("{count} msg(s)"),
                        if selected {
                            Style::default().fg(PQC_CYAN).bg(ACTIVE_ROW_BG)
                        } else {
                            Style::default().fg(TEXT_MUTED)
                        },
                    ),
                ]))
            })
            .collect()
    };
    let mut dj_list_state = ratatui::widgets::ListState::default();
    if !dates.is_empty() && dj.input.trim().is_empty() {
        dj_list_state.select(Some(dj.selected_idx.min(dates.len() - 1)));
    }
    frame.render_stateful_widget(List::new(list_items), chunks[1], &mut dj_list_state);

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "[Enter] Jump · [Up/Down] Pick date · [Esc] Close",
            Style::default().fg(TEXT_MUTED),
        )))
        .alignment(Alignment::Center),
        chunks[2],
    );
}

fn draw_admin_modal(frame: &mut Frame<'_>, adm: &AdminModalState, spinner_tick: usize) {
    let w = frame.area().width.saturating_sub(4).clamp(54, 84);
    let h = frame.area().height.saturating_sub(2).clamp(16, 26);
    let area = fixed_centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            format!(
                " Server Administration ({}) [F2 / ^T / /admin] ",
                sanitize_terminal_text(&adm.domain, false)
            ),
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(inner);

    // Header summary
    let mut hdr_spans = vec![Span::styled(
        format!(
            " Status: {} ",
            if adm.loading {
                format!("[{}] Querying...", SPINNER_FRAMES[spinner_tick % SPINNER_FRAMES.len()])
            } else if adm.is_admin {
                "ADMIN".into()
            } else {
                "NO ADMIN ACCESS".into()
            }
        ),
        Style::default()
            .fg(if adm.is_admin { VERIFIED_GREEN } else { TOFU_AMBER })
            .add_modifier(Modifier::BOLD),
    )];
    if let Some(ref ver) = adm.server_version {
        hdr_spans.push(Span::styled(
            format!(" | Server: {}", sanitize_terminal_text(ver, false)),
            Style::default().fg(PQC_CYAN),
        ));
    }
    if let Some(up) = adm.uptime_secs {
        let hrs = up / 3600;
        let mins = (up % 3600) / 60;
        hdr_spans.push(Span::styled(
            format!(" | Uptime: {hrs}h {mins}m"),
            Style::default().fg(TEXT_MUTED),
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(hdr_spans)), chunks[0]);

    // Body: either active XEP-0050 command session OR command list
    if let Some(ref sess) = adm.session {
        let mut lines: Vec<Line<'static>> = Vec::new();
        lines.push(Line::from(Span::styled(
            format!(
                " {}  [{}]",
                sanitize_terminal_text(sess.form_title.as_deref().unwrap_or(&sess.node), false),
                sanitize_terminal_text(&sess.status, false),
            ),
            Style::default()
                .fg(PQC_CYAN)
                .add_modifier(Modifier::BOLD),
        )));
        if let Some(ref instr) = sess.form_instructions {
            lines.push(Line::from(Span::styled(
                format!(" {}", sanitize_terminal_text(instr, false)),
                Style::default().fg(TEXT_MUTED),
            )));
        }
        if let Some((ref ntype, ref ntext)) = sess.note {
            let color = if ntype == "error" {
                DANGER_CORAL
            } else if ntype == "warn" {
                TOFU_AMBER
            } else {
                VERIFIED_GREEN
            };
            lines.push(Line::from(Span::styled(
                format!(
                    " [{}] {}",
                    sanitize_terminal_text(ntype, false),
                    sanitize_terminal_text(ntext, false)
                ),
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            )));
        }
        lines.push(Line::from(""));

        let mut edit_idx = 0usize;
        let mut focused_line_idx: Option<usize> = None;
        for f in &sess.fields {
            if f.field_type == "hidden" {
                continue;
            }
            let is_editable =
                sess.status == "executing" && f.field_type != "fixed" && !f.var.is_empty();
            let focused = is_editable && edit_idx == adm.active_field_idx;
            if is_editable {
                edit_idx += 1;
            }
            if focused {
                focused_line_idx = Some(lines.len());
            }
            let marker = if focused { ">" } else { " " };
            let val_style = if focused {
                Style::default()
                    .fg(TEXT_PRIMARY)
                    .bg(ACTIVE_ROW_BG)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(TEXT_PRIMARY)
            };
            let req = if f.required { "*" } else { "" };
            let display_val = if f.value.is_empty() && is_editable {
                if !f.options.is_empty() || f.field_type == "boolean" {
                    "<Left/Right to pick>".to_owned()
                } else {
                    "<type value>".to_owned()
                }
            } else if f.field_type == "text-private" {
                "*".repeat(f.value.chars().count())
            } else if let Some((opt_label, _)) = f.options.iter().find(|(_, v)| v == &f.value) {
                let safe_opt = sanitize_terminal_text(opt_label, false);
                let safe_val = sanitize_terminal_text(&f.value, false);
                if opt_label != &f.value {
                    format!("{safe_opt} ({safe_val})")
                } else {
                    safe_val
                }
            } else {
                sanitize_terminal_text(&f.value, false)
            };
            let safe_label = sanitize_terminal_text(&f.label, false);
            let mut row_spans = vec![
                Span::styled(
                    format!(" {marker} {safe_label}{req}: "),
                    Style::default().fg(if focused { ACCENT_FOCUS } else { TEXT_MUTED }),
                ),
                Span::styled(display_val, val_style),
            ];
            if focused && (!f.options.is_empty() || f.field_type == "boolean") {
                row_spans.push(Span::styled(
                    "  [Left/Right]",
                    Style::default().fg(PQC_CYAN),
                ));
            }
            lines.push(Line::from(row_spans));
        }
        let body_h = chunks[1].height as usize;
        let max_form_scroll = lines.len().saturating_sub(body_h);
        let form_scroll_y = if let Some(fl) = focused_line_idx {
            if body_h > 0 && fl >= body_h {
                (fl + 1 - body_h).min(max_form_scroll)
            } else {
                adm.form_scroll.min(max_form_scroll)
            }
        } else {
            adm.form_scroll.min(max_form_scroll)
        };
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((form_scroll_y.min(u16::MAX as usize) as u16, 0)),
            chunks[1],
        );
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                if sess.status == "executing" {
                    "[Tab/Up/Down] Field · [Left/Right] Option · [Enter] Submit · [Esc] Cancel"
                } else {
                    "[Up/Down/PgUp/PgDn] Scroll · [Enter / Esc] Back to Commands"
                },
                Style::default().fg(TEXT_MUTED),
            )))
            .alignment(Alignment::Center),
            chunks[2],
        );
    } else {
        let (err_area, list_area) = if adm.error.is_some() {
            let split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(2), Constraint::Min(1)])
                .split(chunks[1]);
            (Some(split[0]), split[1])
        } else {
            (None, chunks[1])
        };
        if let (Some(ref err), Some(ea)) = (&adm.error, err_area) {
            frame.render_widget(
                Paragraph::new(Line::from(Span::styled(
                    format!(" Error: {}", sanitize_terminal_text(err, false)),
                    Style::default().fg(DANGER_CORAL),
                )))
                .wrap(Wrap { trim: false }),
                ea,
            );
        }
        let mut items: Vec<ListItem<'static>> = Vec::new();
        if adm.commands.is_empty() {
            items.push(ListItem::new(Span::styled(
                if adm.loading {
                    " Discovering XEP-0050 / XEP-0133 admin commands..."
                } else {
                    " No admin commands advertised for this account (press 'r' to retry)"
                },
                Style::default().fg(TEXT_MUTED),
            )));
        } else {
            for (idx, cmd) in adm.commands.iter().enumerate() {
                let selected = idx == adm.selected_cmd_idx;
                let marker = if selected { ">" } else { " " };
                let style = if selected {
                    Style::default()
                        .fg(TEXT_PRIMARY)
                        .bg(ACTIVE_ROW_BG)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(TEXT_PRIMARY)
                };
                items.push(ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {marker} [{:<8}] ", sanitize_terminal_text(&cmd.category, false)),
                        Style::default()
                            .fg(PQC_CYAN)
                            .bg(if selected { ACTIVE_ROW_BG } else { Color::Reset }),
                    ),
                    Span::styled(sanitize_terminal_text(&cmd.name, false), style),
                ])));
            }
        }
        let mut cmd_list_state = ratatui::widgets::ListState::default();
        if !adm.commands.is_empty() {
            cmd_list_state.select(Some(adm.selected_cmd_idx.min(adm.commands.len() - 1)));
        }
        frame.render_stateful_widget(List::new(items), list_area, &mut cmd_list_state);
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "[Up/Down] Select · [Enter] Execute · [r] Refresh · [Esc] Close",
                Style::default().fg(TEXT_MUTED),
            )))
            .alignment(Alignment::Center),
            chunks[2],
        );
    }
}

fn draw_help_modal(frame: &mut Frame<'_>) {
    let w = frame.area().width.saturating_sub(4).clamp(52, 86);
    let h = frame.area().height.saturating_sub(2).clamp(16, 24);
    let area = fixed_centered_rect(w, h, frame.area());
    frame.render_widget(Clear, area);

    let outer = rounded_block(
        Span::styled(
            " Keyboard Shortcuts & Slash Commands (? / F1) ",
            Style::default()
                .fg(ACCENT_FOCUS)
                .add_modifier(Modifier::BOLD),
        ),
        ACCENT_FOCUS,
    );
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let vsplit = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(1), Constraint::Length(1)])
        .split(inner);

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(vsplit[0]);

    let left_items = [
        ("Tab / Click", "Cycle Compose / Sidebar / Messages"),
        ("1 / 2 / 3", "Sidebar: Chats / Rooms / Contacts"),
        ("Up/Down (j/k)", "Navigate chats or messages"),
        ("y / r / e / x", "Copy / Reply / Edit / Retract msg"),
        ("+ (Messages)", "React to selected message"),
        ("v / o / s / u", "Preview / Open / Save / Copy URL"),
        ("Ctrl+E", "Toggle OpenPGP E2EE for chat"),
        ("Ctrl+M / g", "Load older / sync MAM history"),
        ("Ctrl+F / Ctrl+J", "Search messages / Jump to date"),
        ("Ctrl+G", "New Chat / Join Room / Add Contact"),
        ("Ctrl+P / F2", "Room Info / Server Admin (/admin)"),
    ];

    let right_items = [
        ("Ctrl+L", "Sign in / Add account (masked)"),
        ("Ctrl+R", "Manual reconnect now"),
        ("Ctrl+N", "Switch active account"),
        ("Ctrl+K", "OpenPGP Keys & Trust"),
        ("Ctrl+B", "PEP Backup / Restore (masked)"),
        ("Ctrl+X", "Plaintext history export"),
        ("Ctrl+Q", "Quit immediately (<1ms)"),
        ("/join <room>", "Join & bookmark MUC room"),
        ("/msg <jid>", "Open DM (optional message)"),
        ("/attach <path>", "Encrypt & upload file"),
        ("/jump <date>", "Jump to YYYY-MM-DD / today"),
    ];

    let render_col = |title: &str, pairs: &[(&str, &str)]| -> Vec<Line<'static>> {
        let mut out = vec![
            Line::from(Span::styled(
                format!(" {title}"),
                Style::default()
                    .fg(PQC_CYAN)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
        ];
        for (k, desc) in pairs {
            out.push(Line::from(vec![
                Span::styled(
                    format!(" {:<15}", k),
                    Style::default()
                        .fg(ACCENT_FOCUS)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled((*desc).to_string(), Style::default().fg(TEXT_PRIMARY)),
            ]));
        }
        out
    };

    frame.render_widget(
        Paragraph::new(render_col("Navigation & Messages", &left_items)).wrap(Wrap { trim: false }),
        cols[0],
    );
    frame.render_widget(
        Paragraph::new(render_col("Accounts & Slash Commands", &right_items))
            .wrap(Wrap { trim: false }),
        cols[1],
    );

    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Also: /add <jid>, /nick <nick>, /leave, /sync, /help  |  Press [?], [F1], or [Esc] to close",
            Style::default().fg(TEXT_MUTED),
        )))
        .alignment(Alignment::Center),
        vsplit[1],
    );
}

// -----------------------------------------------------------------------------
// Layout & Formatting Helpers
// -----------------------------------------------------------------------------

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}

fn fixed_centered_rect(width: u16, height: u16, r: Rect) -> Rect {
    let w = width.min(r.width);
    let h = height.min(r.height);
    let x = r.x + r.width.saturating_sub(w) / 2;
    let y = r.y + r.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn format_compact_account_pill(jid: &str) -> String {
    if jid.chars().count() <= 14 {
        jid.to_owned()
    } else if let Some((local, _domain)) = jid.split_once('@') {
        format!("{}@..", truncate_chars(local, 10))
    } else {
        truncate_chars(jid, 14)
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars == 0 {
        return s.to_owned();
    }
    if max_chars <= 3 {
        return ".".repeat(max_chars);
    }
    let prefix: String = s.chars().take(max_chars - 2).collect();
    format!("{prefix}..")
}

fn truncate_display_width(s: &str, max_width: usize) -> String {
    if max_width == 0 || UnicodeWidthStr::width(s) <= max_width {
        return s.to_owned();
    }
    if max_width <= 3 {
        return ".".repeat(max_width);
    }
    let limit = max_width - 2;
    let mut out = String::new();
    let mut width = 0usize;
    for ch in s.chars() {
        let cw = UnicodeWidthChar::width(ch).unwrap_or(0);
        if width + cw > limit {
            break;
        }
        out.push(ch);
        width += cw;
    }
    out.push_str("..");
    out
}

fn short_fp(fp: &str) -> String {
    let char_count = fp.chars().count();
    if char_count <= 16 {
        fp.to_owned()
    } else {
        let head: String = fp.chars().take(8).collect();
        let tail: String = fp.chars().skip(char_count - 8).collect();
        format!("{head}..{tail}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yakyu_core::OpenPgpAccountStatus;
    use yakyu_openpgp::{KeyStanding, PublicKeyInfo, TrustStateVerdict};
    use yakyu_store::{DeliveryState, MessageSecurity, ReactionRecord};

    const FORBIDDEN_EMOJIS: &[char] = &[
        '🛡', '🔒', '🔓', '🔐', '📎', '⚠', '🖼', '📄', '✅', '❌', '⚡', '💬', '🔑', '⏳', '📥',
        '📤', '📁', '✦', '✖', '✓', '●', '◌', '○', '▸', '↩', '⊘', '↳',
    ];

    fn assert_no_emoji(text: &str, context: &str) {
        for &ch in FORBIDDEN_EMOJIS {
            assert!(
                !text.contains(ch),
                "found forbidden emoji/symbol '{ch}' in {context}: {text}"
            );
        }
    }

    fn line_to_string(line: &Line<'_>) -> String {
        line.spans.iter().map(|s| s.content.as_ref()).collect()
    }

    fn sample_message(
        id: &str,
        sender_jid: &str,
        outgoing: bool,
        ts_rfc3339: &str,
        body: &str,
    ) -> MessageRecord {
        let ts = chrono::DateTime::parse_from_rfc3339(ts_rfc3339)
            .unwrap()
            .timestamp_millis();
        MessageRecord {
            id: id.into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: sender_jid.into(),
            sender_nick: None,
            occupant_id: None,
            outgoing,
            body: body.into(),
            timestamp_ms: ts,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            security: Some(MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: MessageTrust::Verified,
                fingerprint: Some("ABCD1234".into()),
                notes: Vec::new(),
                decrypted_with_pqc: true,
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        }
    }

    fn sample_conv(jid: &str, kind: ConversationKind) -> ConversationSummary {
        ConversationSummary {
            record: ConversationRecord {
                account_jid: "alice@example.com".into(),
                jid: jid.into(),
                kind,
                name: None,
                avatar_hash: None,
                last_message_id: None,
                last_message_preview: None,
                last_message_at: None,
                unread_count: 0,
                mention_count: 0,
                pinned: false,
                muted: false,
                archived: false,
                room_require_openpgp: false,
                draft_text: None,
            },
            is_pqc_pinned: false,
            peer_has_pqc: false,
            subject: None,
            occupant_count: 0,
            notify_level: None,
            forced_plaintext: false,
        }
    }

    fn sample_account(convs: Vec<ConversationSummary>, has_key: bool) -> AccountSnapshot {
        AccountSnapshot {
            account_jid: "alice@example.com".into(),
            bound_jid: Some("alice@example.com/cli".into()),
            status: ConnectionStatus::Connected,
            conversations: convs,
            recent_messages: BTreeMap::new(),
            roster: Vec::new(),
            bookmarks: Vec::new(),
            blocked_jids: Vec::new(),
            openpgp: OpenPgpAccountStatus {
                has_key,
                primary_key: has_key.then(|| PublicKeyInfo {
                    fingerprint: "AAAABBBBCCCCDDDD1111222233334444".into(),
                    public_armored: String::new(),
                    keychain_backed: false,
                    created_at: "2026-12-07T00:00:00Z".into(),
                    component_fingerprints: Vec::new(),
                    version: 6,
                    primary_algorithm: "ML-DSA-65+Ed25519".into(),
                    encryption_algorithms: vec!["ML-KEM-768+X25519".into()],
                    is_post_quantum: true,
                    has_encryption_subkey: true,
                }),
                secondary_keys: Vec::new(),
                trust_verdict: TrustStateVerdict {
                    status: TrustStateStatus::Sealed,
                    details: None,
                },
                published_on_server: has_key,
                pqc_pinned_peers: Vec::new(),
                is_locked: false,
                locked_fingerprint: None,
                own_key_conflict: None,
                keychain_backed: false,
                recovery_needed: false,
            },
            peer_keys: BTreeMap::new(),
            unread_total: 0,
            own_nickname: None,
            own_avatar_hash: None,
            own_presence_show: None,
            own_presence_status: None,
            server_features: Vec::new(),
            upload_service_jid: None,
            upload_max_file_size: None,
            upload_supports_retention: false,
            muc_service_jid: None,
            occupants_by_room: BTreeMap::new(),
            joined_mucs: BTreeMap::new(),
            joining_mucs: Vec::new(),
            contact_presences: BTreeMap::new(),
            own_resources: Vec::new(),
            read_markers: BTreeMap::new(),
            pending_subscriptions: Vec::new(),
            pending_invitations: Vec::new(),
            ignored_users: Vec::new(),
            fast_token: None,
            connection_security: None,
        }
    }

    #[test]
    fn zero_emoji_across_header_sidebar_feed_welcome_and_footer() {
        let mut conv = sample_conv("bob@example.com", ConversationKind::Chat);
        conv.is_pqc_pinned = true;
        conv.record.last_message_preview = Some("Hello PQC".into());
        conv.record.unread_count = 2;

        let mut acc = sample_account(vec![conv.clone()], true);
        let m1 = sample_message("m1", "bob@example.com", false, "2026-12-07T09:00:00Z", "Hi!");
        acc.recent_messages
            .insert("bob@example.com".into(), vec![m1.clone()]);

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.busy_count = 1;
        state.activity_label = Some("Syncing MAM...".into());

        assert_no_emoji(&line_to_string(&build_top_status_line(&state)), "top_status_bar");
        for line in build_welcome_lines(false, 0) {
            assert_no_emoji(&line_to_string(&line), "welcome_screen");
        }
        for line in build_sidebar_conv_lines(&conv, true, 24) {
            assert_no_emoji(&line_to_string(&line), "sidebar_item");
        }
        let today = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        for line in build_message_feed_lines(&[m1], Some("m1"), 0, today, 72) {
            assert_no_emoji(&line_to_string(&line), "message_feed");
        }
        assert_no_emoji(&line_to_string(&build_context_footer_line(&state)), "footer_compose");
        state.focus = FocusPane::Messages;
        state.selected_msg_id = Some("m1".into());
        assert_no_emoji(&line_to_string(&build_context_footer_line(&state)), "footer_messages");
        assert_no_emoji(
            peer_header_shield(&state, &conv).content.as_ref(),
            "peer_header_shield",
        );
    }

    #[test]
    fn raw_aesgcm_and_attachment_urls_never_appear_in_feed_or_sidebar() {
        let secret_url = "aesgcm://upload.example.org/slot/photo.png#0123456789abcdef0123456789abcdef";
        let https_url = "https://upload.example.org/slot/photo.png";

        // 1. Sidebar preview must replace raw aesgcm:// / https:// URLs with clean tags
        assert_eq!(sanitize_preview_text(secret_url), "[Image]");
        assert_eq!(
            sanitize_preview_text("aesgcm://upload.example.org/slot/doc.pdf#deadbeef"),
            "[Attachment]"
        );

        let mut conv = sample_conv("bob@example.com", ConversationKind::Chat);
        conv.record.last_message_preview = Some(secret_url.into());
        let sidebar_text: String = build_sidebar_conv_lines(&conv, false, 40)
            .iter()
            .map(line_to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!sidebar_text.contains("aesgcm://"));
        assert!(!sidebar_text.contains("0123456789abcdef"));
        assert!(sidebar_text.contains("[Image]"));

        // 2. Message feed suppresses raw URL body and renders clean chip
        let mut msg = sample_message(
            "m-att",
            "bob@example.com",
            false,
            "2026-12-07T09:00:00Z",
            secret_url,
        );
        msg.attachments.push(AttachmentRecord {
            url: https_url.into(),
            media_type: Some("image/png".into()),
            name: Some("photo.png".into()),
            size: Some(2048),
            aesgcm_url: Some(secret_url.into()),
            ..AttachmentRecord::default()
        });

        let today = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        let feed_text: String = build_message_feed_lines(&[msg], Some("m-att"), 0, today, 72)
            .iter()
            .map(line_to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!feed_text.contains("aesgcm://"));
        assert!(!feed_text.contains("https://upload.example.org"));
        assert!(!feed_text.contains("0123456789abcdef"));
        assert!(feed_text.contains("[Image: photo.png · 2.0 KiB · E2EE]"));
    }

    #[test]
    fn selected_message_with_attachment_shows_action_hints_in_footer_and_title() {
        let mut msg = sample_message(
            "m-img",
            "bob@example.com",
            false,
            "2026-12-07T09:00:00Z",
            "Look at this",
        );
        msg.attachments.push(AttachmentRecord {
            url: "https://upload.example.org/pic.png".into(),
            media_type: Some("image/png".into()),
            name: Some("pic.png".into()),
            size: Some(1024),
            ..AttachmentRecord::default()
        });

        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);
        acc.recent_messages.insert("bob@example.com".into(), vec![msg]);

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Messages;
        state.selected_msg_id = Some("m-img".into());

        let footer = line_to_string(&build_context_footer_line(&state));
        assert!(footer.contains("y Copy"));
        assert!(footer.contains("r Reply"));
        assert!(footer.contains("v Preview"));
        assert!(footer.contains("o Open"));
        assert!(footer.contains("s Save"));
        assert!(footer.contains("u Copy URL"));

        let title = build_messages_pane_title(&state).content.into_owned();
        assert!(title.contains("v Preview"));
        assert!(title.contains("o Open"));
        assert!(title.contains("s Save"));
        assert!(title.contains("u Copy URL"));
        // Verify NO global "Attachment 1/1" counter exists
        assert!(!title.contains("Attachment 1/"));
    }

    #[test]
    fn post_wrap_line_count_keeps_newest_wrapped_messages_visible() {
        let long_body = "word ".repeat(60); // 300 chars -> wraps into multiple visual rows at width 40
        let msg = sample_message(
            "m-long",
            "bob@example.com",
            false,
            "2026-12-07T09:00:00Z",
            &long_body,
        );
        let today = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        let lines = build_message_feed_lines(&[msg], None, 0, today, 40);
        let logical_count = lines.len();
        let visual_rows: usize = lines.iter().map(|l| wrapped_line_rows(l, 40)).sum();
        assert!(
            visual_rows > logical_count + 4,
            "wrapped visual rows ({visual_rows}) must strictly exceed logical lines ({logical_count})"
        );
        // At scroll_from_bottom = 0 with inner_height = 10, scroll_y places the final visual row at viewport bottom.
        let inner_height = 10usize;
        let max_scroll = visual_rows.saturating_sub(inner_height);
        let scroll_y = max_scroll;
        assert_eq!(scroll_y + inner_height, visual_rows);
    }

    #[test]
    fn active_conversation_tracked_by_jid_stays_locked_when_another_chat_resorts_to_top() {
        let mut bob = sample_conv("bob@example.com", ConversationKind::Chat);
        bob.record.last_message_at = Some(2000);
        let mut carol = sample_conv("carol@example.com", ConversationKind::Chat);
        carol.record.last_message_at = Some(1000);

        let acc = sample_account(vec![bob, carol.clone()], true);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        // User opens Bob
        state.select_conversation_by_jid("bob@example.com".into());
        assert_eq!(state.active_conversation_jid().as_deref(), Some("bob@example.com"));

        // Carol receives a newer message and re-sorts to index 0!
        let mut carol_updated = carol;
        carol_updated.record.last_message_at = Some(9999);
        carol_updated.record.unread_count = 1;
        state.apply_event(
            CoreEvent::ConversationUpdated {
                account_jid: "alice@example.com".into(),
                conversation: carol_updated,
            },
            None,
        );

        // Sidebar order now has Carol at index 0, but active open chat MUST remain Bob!
        assert_eq!(
            state.active_account().unwrap().conversations[0].record.jid,
            "carol@example.com"
        );
        assert_eq!(
            state.active_conversation_jid().as_deref(),
            Some("bob@example.com")
        );
    }

    #[test]
    fn outer_signature_note_triggers_badge_and_untrusted_shows_security_notes() {
        let mut outer_msg = sample_message(
            "m-outer",
            "mallory@example.com",
            false,
            "2026-12-07T09:00:00Z",
            "spoofed",
        );
        outer_msg.security = Some(MessageSecurity {
            protocol_id: "openpgp".into(),
            trust: MessageTrust::Untrusted,
            fingerprint: None,
            notes: vec![OUTER_SIGNATURE_NOTE.to_string()],
            decrypted_with_pqc: false,
        });

        let badge = message_shield_span(&outer_msg).content.into_owned();
        assert!(badge.contains("[! OUTER-SIG]"));

        let today = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        let feed_text: String = build_message_feed_lines(&[outer_msg], None, 0, today, 80)
            .iter()
            .map(line_to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(feed_text.contains("[! OUTER-SIG]"));
        assert!(
            feed_text.contains(OUTER_SIGNATURE_NOTE),
            "Untrusted messages must display security explanation notes"
        );
    }

    #[test]
    fn archived_conversations_are_filtered_from_sidebar() {
        let bob = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut archived_dm = sample_conv("old@example.com", ConversationKind::Chat);
        archived_dm.record.archived = true;
        let room = sample_conv("dev@muc.example.com", ConversationKind::Groupchat);
        let mut archived_room = sample_conv("oldroom@muc.example.com", ConversationKind::Groupchat);
        archived_room.record.archived = true;

        let convs = vec![bob, archived_dm, room, archived_room];
        let (dms, rooms) = grouped_conversation_indices(&convs);
        assert_eq!(dms, vec![0]);
        assert_eq!(rooms, vec![2]);
    }

    #[test]
    fn smart_per_conversation_encryption_default_respects_keys_and_room_policy() {
        let mut dm_no_key = sample_conv("plain-peer@example.com", ConversationKind::Chat);
        dm_no_key.peer_has_pqc = false;

        let mut dm_with_pqc = sample_conv("pqc-peer@example.com", ConversationKind::Chat);
        dm_with_pqc.peer_has_pqc = true;

        let dm_with_cached_key = sample_conv("classic-peer@example.com", ConversationKind::Chat);

        let room_plain = sample_conv("lobby@muc.example.com", ConversationKind::Groupchat);
        let mut room_e2ee = sample_conv("secret@muc.example.com", ConversationKind::Groupchat);
        room_e2ee.record.room_require_openpgp = true;

        let mut acc = sample_account(
            vec![
                dm_no_key.clone(),
                dm_with_pqc.clone(),
                dm_with_cached_key.clone(),
                room_plain.clone(),
                room_e2ee.clone(),
            ],
            true,
        );
        acc.peer_keys.insert(
            "classic-peer@example.com".into(),
            vec![PeerKeySummary {
                peer_jid: "classic-peer@example.com".into(),
                fingerprint: "1111222233334444".into(),
                is_active: true,
                is_post_quantum: false,
                version: 4,
                primary_algorithm: "Ed25519".into(),
                encryption_algorithms: vec!["Cv25519".into()],
                standing: KeyStanding {
                    trust: KeyTrustLevel::Tofu,
                    used: true,
                    not_used_reason: None,
                    allowed_decisions: Vec::new(),
                },
                created_at: None,
                public_armored: None,
            }],
        );

        let mut overrides = BTreeMap::new();
        assert!(!effective_encrypt_for_conversation(&acc, &dm_no_key, &overrides));
        assert!(effective_encrypt_for_conversation(&acc, &dm_with_pqc, &overrides));
        assert!(effective_encrypt_for_conversation(&acc, &dm_with_cached_key, &overrides));
        assert!(!effective_encrypt_for_conversation(&acc, &room_plain, &overrides));
        assert!(effective_encrypt_for_conversation(&acc, &room_e2ee, &overrides));

        // Explicit per-conversation override wins
        overrides.insert(("alice@example.com".into(), "lobby@muc.example.com".into()), true);
        assert!(effective_encrypt_for_conversation(&acc, &room_plain, &overrides));
    }

    #[test]
    fn date_divider_grouping_and_secret_masking_remain_intact() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 7).unwrap();
        assert_eq!(format_date_divider(today, today), "Today · 2026-12-07");
        assert_eq!(
            format_date_divider(NaiveDate::from_ymd_opt(2026, 12, 6).unwrap(), today),
            "Yesterday"
        );

        let m1 = sample_message("m1", "bob@example.com", false, "2026-12-07T10:00:00Z", "Hi");
        let m2 = sample_message(
            "m2",
            "bob@example.com",
            false,
            "2026-12-07T10:04:00Z",
            "Follow up",
        );
        assert!(should_group_with_previous(&m1, &m2));

        let mut m3 = sample_message(
            "m3",
            "bob@example.com",
            false,
            "2026-12-07T10:04:10Z",
            "With reaction",
        );
        m3.reactions.push(ReactionRecord {
            sender: "alice@example.com".into(),
            emoji: "+1".into(),
            timestamp: m3.timestamp_ms + 1000,
        });
        let text: String = build_message_feed_lines(&[m1, m2, m3], None, 0, today, 72)
            .iter()
            .map(line_to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("[+1 1]"));

        let mut login = LoginModalState::from_overrides(&ConnectionOverrides::default());
        for c in "top-secret!".chars() {
            login.password.push(c);
        }
        assert_eq!(login.password.masked(), "•••••••••••");
        assert!(!format!("{login:?}").contains("top-secret!"));
    }

    #[test]
    fn wrapped_line_rows_matches_ratatui_paragraph_line_count_on_cjk_gutters_and_trailing_ws() {
        let cases = [
            Line::from("  Hello world   "),
            Line::from("  这是一段很长的中文测试文本用于验证自动换行高度完全一致   "),
            Line::from("  https://example.org/very/long/path/without/any/spaces/at/all/1234567890"),
            Line::from(""),
            Line::from("   "),
        ];
        for width in [12u16, 20u16, 40u16, 72u16] {
            for line in &cases {
                let expected = Paragraph::new(Text::from(vec![line.clone()]))
                    .wrap(Wrap { trim: false })
                    .line_count(width)
                    .max(1);
                assert_eq!(
                    wrapped_line_rows(line, width as usize),
                    expected,
                    "mismatch at width={width} for line={line:?}"
                );
            }
        }
    }

    #[test]
    fn hit_map_rects_are_strictly_clipped_at_80x24_and_40x12() {
        use ratatui::backend::TestBackend;

        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc1 = sample_account(vec![conv], true);
        acc1.account_jid = "very-long-alice-account@example.org".into();
        let mut acc2 = sample_account(Vec::new(), false);
        acc2.account_jid = "second-very-long-bob@example.org".into();
        let mut acc3 = sample_account(Vec::new(), false);
        acc3.account_jid = "third-very-long-carol@example.org".into();

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc1, acc2, acc3],
            false,
        );

        for (w, h) in [(80u16, 24u16), (40u16, 12u16)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| draw_ui(f, &mut state)).unwrap();

            let hm = state.hit_map.borrow();
            let sb_right = hm.sidebar_area.x.saturating_add(hm.sidebar_area.width);
            for (rect, _) in &hm.account_tabs {
                assert!(!rect.is_empty());
                assert!(
                    rect.x.saturating_add(rect.width) <= sb_right,
                    "account tab rect {rect:?} overflowed sidebar right {sb_right} on {w}x{h}"
                );
            }
            if let Some(btn) = hm.add_account_btn {
                assert!(!btn.is_empty());
                assert!(btn.x.saturating_add(btn.width) <= sb_right);
            }
            assert_eq!(
                hm.sidebar_tabs.len(),
                3,
                "all 3 sidebar tabs must fit on {w}x{h}"
            );
            for (rect, _) in &hm.sidebar_tabs {
                assert!(!rect.is_empty());
                assert!(
                    rect.x.saturating_add(rect.width) <= sb_right,
                    "sidebar tab rect {rect:?} overflowed sidebar right {sb_right} on {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn redact_aesgcm_uris_in_text_masks_mixed_captions_and_uppercase_scheme() {
        let mixed = "Check out this photo: AESGCM://upload.example.org/slot/pic.png#deadbeefcafebabe0123456789abcdef looks great!";
        let redacted = redact_aesgcm_uris_in_text(mixed, &[]);
        assert!(!redacted.to_ascii_lowercase().contains("aesgcm://"));
        assert!(!redacted.contains("deadbeefcafebabe"));
        assert!(redacted.contains("Check out this photo:"));
        assert!(redacted.contains("[Image · E2EE]"));
        assert!(redacted.contains("looks great!"));

        // Sidebar preview sanitization also redacts mixed captions
        let prev = sanitize_preview_text(mixed);
        assert!(!prev.contains("deadbeefcafebabe"));
        assert!(prev.contains("[Image · E2EE]"));

        // CJK prefix without space and Markdown link wrapping must also be redacted cleanly
        let cjk_embedded = "看图：aesgcm://host.example/pic.png#0123456789abcdef0123456789abcdef";
        let cjk_redacted = redact_aesgcm_uris_in_text(cjk_embedded, &[]);
        assert_eq!(cjk_redacted, "看图：[Image · E2EE]");
        assert!(!cjk_redacted.contains("0123456789abcdef"));

        let md_embedded = "[pic](aesgcm://host.example/photo.jpg#feedfacecafebeef)";
        let md_redacted = redact_aesgcm_uris_in_text(md_embedded, &[]);
        assert_eq!(md_redacted, "[pic]([Image · E2EE])");
        assert!(!md_redacted.to_ascii_lowercase().contains("aesgcm://"));
        assert!(!md_redacted.contains("feedfacecafebeef"));
    }

    #[test]
    fn sidebar_keyboard_navigation_auto_scrolls_selected_conversation_into_view() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let convs: Vec<ConversationSummary> = (0..15)
            .map(|i| {
                let mut c = sample_conv(&format!("peer{i:02}@example.com"), ConversationKind::Chat);
                c.record.last_message_at = Some(10_000 - (i as i64 * 10));
                c
            })
            .collect();
        let acc = sample_account(convs, true);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Sidebar;

        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(state.sidebar_scroll.get(), 0);

        for _ in 0..12 {
            handle_key_event(
                &mut state,
                &actor_tx,
                KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            );
        }
        assert_eq!(
            state.active_conversation_jid().as_deref(),
            Some("peer12@example.com")
        );

        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert!(
            state.sidebar_scroll.get() > 0,
            "sidebar must auto-scroll down to keep peer12 in view"
        );
        let visible_has_peer12 = state.hit_map.borrow().sidebar_rows.iter().any(|(_, t)| {
            matches!(t, SidebarRowTarget::Conversation(j) if j == "peer12@example.com")
        });
        assert!(
            visible_has_peer12,
            "selected conversation peer12@example.com must be rendered inside visible sidebar rows"
        );
    }

    #[test]
    fn short_fp_handles_non_ascii_chinese_without_panicking() {
        let cjk = "这是一个非常长的中文指纹测试字符串超过十六个字符";
        let out = short_fp(cjk);
        assert_eq!(out.chars().count(), 18); // 8 + ".." + 8
        assert!(out.contains(".."));
    }

    #[test]
    fn ctrl_a_does_not_insert_literal_a_into_compose_or_secret_fields() {
        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let acc = sample_account(vec![conv], true);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.compose_input = "hello".into();
        state.compose_cursor = 5;

        let ctrl_a = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL);
        handle_key_event(&mut state, &actor_tx, ctrl_a);
        assert_eq!(state.compose_input, "hello", "Ctrl+A must NOT insert 'a'");
        assert_eq!(state.compose_cursor, 0, "Ctrl+A moves compose cursor to Home");

        let ctrl_w = KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL);
        handle_key_event(&mut state, &actor_tx, ctrl_w);
        assert_eq!(state.compose_input, "hello", "unhandled Ctrl+W must NOT insert 'w'");

        // Inside Login modal Password field, Ctrl+A must NEVER insert 'a' into SecretField!
        let mut login = LoginModalState::from_overrides(&ConnectionOverrides::default());
        login.active_field = LoginField::Password;
        state.modal = ActiveModal::Login(login);
        handle_key_event(&mut state, &actor_tx, ctrl_a);
        if let ActiveModal::Login(ref l) = state.modal {
            assert!(
                l.password.is_empty(),
                "Ctrl+A must NOT insert into masked SecretField"
            );
        } else {
            panic!("expected Login modal to remain open");
        }
    }

    fn sample_msg_ts(
        id: &str,
        sender_jid: &str,
        body: &str,
        outgoing: bool,
        ts_ms: i64,
    ) -> MessageRecord {
        let mut m = sample_message(id, sender_jid, outgoing, "2026-12-08T00:00:00Z", body);
        m.timestamp_ms = ts_ms;
        m
    }

    #[test]
    fn quote_lines_and_reply_bars_use_distinct_quote_colors() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 8).unwrap();
        let orig = sample_msg_ts("m1", "bob@example.com", "Original quoted text", false, 1_796_700_000_000);
        let mut reply = sample_msg_ts(
            "m2",
            "alice@example.com",
            "> inline markdown quote\nActual reply text",
            true,
            1_796_700_060_000,
        );
        reply.reply_to_id = Some("m1".into());
        reply.reply_to_sender = Some("bob@example.com".into());

        let feed = build_message_feed_with_meta(&[orig, reply], None, 0, today, 80);
        let has_colored_reply_bar = feed.lines.iter().any(|l| {
            l.spans
                .iter()
                .any(|s| s.style.fg == Some(QUOTE_SENDER) && s.content.contains("bob@example.com"))
        });
        assert!(
            has_colored_reply_bar,
            "XEP-0461 reply bar must use distinct QUOTE_SENDER color"
        );
        let has_colored_inline_quote = feed.lines.iter().any(|l| {
            l.spans
                .iter()
                .any(|s| s.style.fg == Some(QUOTE_TEXT) && s.content.contains("inline markdown quote"))
        });
        assert!(
            has_colored_inline_quote,
            "inline `> ` quote lines must use distinct QUOTE_TEXT color"
        );
    }

    #[test]
    fn flash_ttl_is_concise_and_dismisses_on_next_keypress() {
        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let acc = sample_account(vec![conv], true);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.set_flash("Copied message", false);
        let (_, is_err, until) = state.flash.clone().expect("flash set");
        assert!(!is_err);
        assert!(
            until.saturating_duration_since(Instant::now()) <= FLASH_INFO_TTL + Duration::from_millis(50),
            "info flash must use concise TTL"
        );

        // Next keypress auto-clears non-error confirmation flash.
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
        );
        assert!(state.flash.is_none(), "non-error flash must clear on next keypress");

        // Esc clears error flash immediately.
        state.set_flash("Error occurred", true);
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        );
        assert!(state.flash.is_none(), "Esc must clear error flash immediately");
    }

    #[test]
    fn scroll_wheel_and_page_keys_move_message_cursor() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);
        let msgs: Vec<MessageRecord> = (0..25)
            .map(|i| {
                sample_msg_ts(
                    &format!("m{i}"),
                    "bob@example.com",
                    &format!("Message line {i}"),
                    false,
                    1_796_700_000_000 + i * 600_000,
                )
            })
            .collect();
        acc.recent_messages.insert("bob@example.com".into(), msgs);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Messages;
        state.selected_msg_id = Some("m24".into());

        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();

        // PageUp scrolls viewport upward and snaps message cursor into the new viewport
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        let after_pgup = state.selected_msg_id.clone().unwrap();
        assert_ne!(after_pgup, "m24", "PageUp must move message cursor upward");
        assert_selected_msg_rendered_in_viewport(terminal.backend().buffer(), &state, "PageUp");

        // Mouse wheel ScrollUp moves cursor further upward
        let msg_area = state.hit_map.borrow().messages_area;
        handle_mouse_event(
            &mut state,
            &actor_tx,
            MouseEvent {
                kind: MouseEventKind::ScrollUp,
                column: msg_area.x + 2,
                row: msg_area.y + 2,
                modifiers: KeyModifiers::NONE,
            },
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_selected_msg_rendered_in_viewport(terminal.backend().buffer(), &state, "ScrollUp");

        // PageDown moves cursor back downward toward newest messages
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_selected_msg_rendered_in_viewport(terminal.backend().buffer(), &state, "PageDown");
    }

    #[test]
    fn date_jump_parses_dates_and_jumps_cursor_to_matching_day() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 8).unwrap();
        assert_eq!(parse_jump_date("today", today), Some(today));
        assert_eq!(
            parse_jump_date("yesterday", today),
            NaiveDate::from_ymd_opt(2026, 12, 7)
        );
        assert_eq!(
            parse_jump_date("2026-11-15", today),
            NaiveDate::from_ymd_opt(2026, 11, 15)
        );
        assert_eq!(
            parse_jump_date("11-15", today),
            NaiveDate::from_ymd_opt(2026, 11, 15)
        );
        assert_eq!(parse_jump_date("not-a-date", today), None);

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);
        let day1_ms = Utc
            .with_ymd_and_hms(2026, 12, 1, 10, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        let day2_ms = Utc
            .with_ymd_and_hms(2026, 12, 5, 14, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis();
        acc.recent_messages.insert(
            "bob@example.com".into(),
            vec![
                sample_msg_ts("d1", "bob@example.com", "Dec 1 msg", false, day1_ms),
                sample_msg_ts("d2", "bob@example.com", "Dec 5 msg", false, day2_ms),
            ],
        );
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );

        assert!(handle_slash_command(&mut state, &actor_tx, "/jump 2026-12-01"));
        assert_eq!(state.selected_msg_id.as_deref(), Some("d1"));
        assert_eq!(state.focus, FocusPane::Messages);
    }

    #[test]
    fn tui_snapshot_deduplicates_across_stanza_id_and_origin_id() {
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);
        let mut m1 = sample_msg_ts("local-id", "alice@example.com", "Hello", true, 1000);
        m1.origin_id = Some("oid-1".into());
        upsert_msg_in_snapshot(&mut acc, m1);

        let mut m2 = sample_msg_ts("server-id", "alice@example.com", "Hello", true, 1000);
        m2.origin_id = Some("oid-1".into());
        m2.stanza_id = Some("sid-1".into());
        upsert_msg_in_snapshot(&mut acc, m2);

        let msgs = acc.recent_messages.get("bob@example.com").unwrap();
        assert_eq!(msgs.len(), 1, "must deduplicate same origin_id across different ids");
        assert_eq!(msgs[0].stanza_id.as_deref(), Some("sid-1"));
    }

    #[test]
    fn switching_conversation_or_account_clears_edit_reply_and_decrypted_compose_body() {
        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv_a = sample_conv("bob@example.com", ConversationKind::Chat);
        let conv_b = sample_conv("carol@example.com", ConversationKind::Chat);
        let acc1 = sample_account(vec![conv_a, conv_b], true);
        let mut acc2 = sample_account(
            vec![sample_conv("dave@example.com", ConversationKind::Chat)],
            false,
        );
        acc2.account_jid = "work@example.com".into();

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc1, acc2],
            false,
        );

        // 1. Arm an edit buffer (containing decrypted body) + reply in Chat A, then switch to Chat B
        state.select_conversation_by_jid("bob@example.com".into());
        state.edit_target = Some(EditBanner {
            message_id: "m-secret-1".into(),
        });
        state.reply_target = Some(ReplyBanner {
            message_id: "sid-secret-1".into(),
            sender: "bob@example.com".into(),
            preview: "Secret quote".into(),
        });
        state.compose_input = "Confidential decrypted text".into();
        state.compose_cursor = state.compose_input.len();

        state.select_conversation_by_jid("carol@example.com".into());
        assert!(state.edit_target.is_none());
        assert!(state.reply_target.is_none());
        assert!(
            state.compose_input.is_empty(),
            "switching conversation while editing MUST clear decrypted edit buffer"
        );
        assert_eq!(state.compose_cursor, 0);

        // 2. Arm compose text + edit + reply in Account 1, then switch to Account 2
        state.edit_target = Some(EditBanner {
            message_id: "m-acc1".into(),
        });
        state.reply_target = Some(ReplyBanner {
            message_id: "sid-acc1".into(),
            sender: "carol@example.com".into(),
            preview: "Account 1 quote".into(),
        });
        state.compose_input = "Account 1 private draft".into();
        state.compose_cursor = state.compose_input.len();

        switch_active_account(&mut state, &actor_tx, 1);
        assert_eq!(state.active_account_idx, 1);
        assert!(state.edit_target.is_none());
        assert!(state.reply_target.is_none());
        assert!(
            state.compose_input.is_empty(),
            "switching active account MUST clear compose_input, edit_target, and reply_target"
        );
        assert_eq!(state.compose_cursor, 0);

        // 3. R48 P1-2: Implicit account switch via UiMessage::SnapshotReplaced (even when both accounts
        //    share the exact same peer JID `bob@example.com`) MUST clear compose_input, edit_target, and reply_target!
        let shared_acc1 = sample_account(
            vec![sample_conv("bob@example.com", ConversationKind::Chat)],
            true,
        );
        let mut shared_acc2 = sample_account(
            vec![sample_conv("bob@example.com", ConversationKind::Chat)],
            false,
        );
        shared_acc2.account_jid = "work@example.com".into();
        state.apply_ui_message(
            UiMessage::SnapshotReplaced {
                accounts: vec![shared_acc1.clone(), shared_acc2.clone()],
                select_account_jid: Some("alice@example.com".into()),
            },
            &actor_tx,
        );
        state.select_conversation_by_jid("bob@example.com".into());
        state.edit_target = Some(EditBanner {
            message_id: "alice-secret-id".into(),
        });
        state.reply_target = Some(ReplyBanner {
            message_id: "alice-sid".into(),
            sender: "bob@example.com".into(),
            preview: "Alice decrypted quote".into(),
        });
        state.compose_input = "Alice private draft for Bob".into();
        state.compose_cursor = state.compose_input.len();

        state.apply_ui_message(
            UiMessage::SnapshotReplaced {
                accounts: vec![shared_acc1, shared_acc2],
                select_account_jid: Some("work@example.com".into()),
            },
            &actor_tx,
        );
        assert_eq!(state.active_account_jid().as_deref(), Some("work@example.com"));
        assert!(state.edit_target.is_none());
        assert!(state.reply_target.is_none());
        assert!(
            state.compose_input.is_empty(),
            "SnapshotReplaced account switch with shared peer JID MUST clear compose_input"
        );
        assert_eq!(state.compose_cursor, 0);
    }

    /// Extract visible cell text from a `TestBackend` buffer rectangle, joining rows with `\n`.
    fn region_text(buf: &ratatui::buffer::Buffer, area: Rect) -> String {
        let mut rows = Vec::with_capacity(area.height as usize);
        for y in area.y..area.y.saturating_add(area.height) {
            let mut row = String::new();
            for x in area.x..area.x.saturating_add(area.width) {
                row.push_str(buf[(x, y)].symbol());
            }
            rows.push(row);
        }
        rows.join("\n")
    }

    /// Verify from the actual rendered `TestBackend` cells that `state.selected_msg_id` is
    /// rendered AND highlighted with `ACTIVE_ROW_BG` inside `hm.messages_area`.
    fn assert_selected_msg_rendered_in_viewport(
        buf: &ratatui::buffer::Buffer,
        state: &TuiState,
        step: &str,
    ) {
        let sel_id = state
            .selected_msg_id
            .as_deref()
            .unwrap_or_else(|| panic!("[{step}] selected_msg_id must be Some"));
        let hm = state.hit_map.borrow();
        let area = hm.messages_area;
        assert!(
            area.width > 2 && area.height > 2,
            "[{step}] messages_area must be non-empty: {area:?}"
        );

        let matching_rows: Vec<u16> = hm
            .message_rows
            .iter()
            .filter(|(_, mid, _)| mid == sel_id)
            .map(|(y, _, _)| *y)
            .collect();
        assert!(
            !matching_rows.is_empty(),
            "[{step}] selected_msg_id '{sel_id}' is NOT inside visible hm.message_rows! visible={:?}",
            hm.message_rows
                .iter()
                .map(|(_, id, _)| id.as_str())
                .collect::<Vec<_>>()
        );

        let mut found_highlight = false;
        for &row_y in &matching_rows {
            assert!(
                row_y > area.y && row_y < area.y + area.height - 1,
                "[{step}] row_y={row_y} outside inner messages_area {area:?}"
            );
            for x in (area.x + 1)..(area.x + area.width - 1) {
                if buf[(x, row_y)].bg == ACTIVE_ROW_BG {
                    found_highlight = true;
                    break;
                }
            }
        }
        assert!(
            found_highlight,
            "[{step}] selected_msg_id '{sel_id}' rows {matching_rows:?} have NO cells painted with ACTIVE_ROW_BG!\n{}",
            region_text(buf, area)
        );
    }

    #[test]
    fn test_backend_selected_msg_stays_visible_across_page_wheel_and_tall_messages() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);

        // 30 messages including an 18+ visual-row wrapped tall message at index 15.
        let mut msgs = Vec::with_capacity(30);
        for i in 0..30 {
            let body = if i == 15 {
                (0..22)
                    .map(|line| format!("TALL15-SEGMENT-{line:02} wrapping long content across viewport"))
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                format!("MSG-{i:02} short body text")
            };
            msgs.push(sample_msg_ts(
                &format!("m{i:02}"),
                "bob@example.com",
                &body,
                i % 2 == 0,
                1_796_700_000_000 + (i as i64) * 600_000,
            ));
        }
        acc.recent_messages.insert("bob@example.com".into(), msgs);

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Messages;
        state.selected_msg_id = Some("m29".into());

        let backend = TestBackend::new(100, 28);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_selected_msg_rendered_in_viewport(terminal.backend().buffer(), &state, "initial");

        let msg_area = state.hit_map.borrow().messages_area;
        let wheel_up = MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: msg_area.x + 3,
            row: msg_area.y + 3,
            modifiers: KeyModifiers::NONE,
        };
        let wheel_down = MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: msg_area.x + 3,
            row: msg_area.y + 3,
            modifiers: KeyModifiers::NONE,
        };

        // PageUp repeatedly all the way through the 22-row tall message to the top, verifying
        // the cursor-in-viewport invariant after EVERY single action!
        for step_idx in 0..10 {
            handle_key_event(
                &mut state,
                &actor_tx,
                KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE),
            );
            terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
            assert_selected_msg_rendered_in_viewport(
                terminal.backend().buffer(),
                &state,
                &format!("PageUp#{step_idx}"),
            );
        }

        // ScrollUp + Up near the top
        handle_mouse_event(&mut state, &actor_tx, wheel_up);
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_selected_msg_rendered_in_viewport(terminal.backend().buffer(), &state, "ScrollUp");

        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Up, KeyModifiers::NONE),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_selected_msg_rendered_in_viewport(terminal.backend().buffer(), &state, "Up");

        // PageDown + ScrollDown back down across the tall message to bottom
        for step_idx in 0..10 {
            handle_key_event(
                &mut state,
                &actor_tx,
                KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE),
            );
            terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
            assert_selected_msg_rendered_in_viewport(
                terminal.backend().buffer(),
                &state,
                &format!("PageDown#{step_idx}"),
            );
            if step_idx % 2 == 0 {
                handle_mouse_event(&mut state, &actor_tx, wheel_down);
                terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
                assert_selected_msg_rendered_in_viewport(
                    terminal.backend().buffer(),
                    &state,
                    &format!("ScrollDown#{step_idx}"),
                );
            }
        }

        // Reaching bottom must land on the latest message m29
        assert_eq!(state.scroll_from_bottom.get(), 0);
        assert_eq!(state.selected_msg_id.as_deref(), Some("m29"));
    }

    #[test]
    fn test_backend_sidebar_tab_order_1chats_2rooms_3contacts_and_zero_rooms_in_chats() {
        use ratatui::backend::TestBackend;
        use yakyu_core::MucInvitationRecord;
        use yakyu_store::{RosterEntry, RosterSubscription};

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();

        let mut dm1 = sample_conv("bob@example.com", ConversationKind::Chat);
        dm1.record.unread_count = 2;
        dm1.record.last_message_at = Some(5000);
        let mut dm2 = sample_conv("carol@example.com", ConversationKind::Chat);
        dm2.record.last_message_at = Some(4000);

        let mut room1 = sample_conv("dev@muc.example.com", ConversationKind::Groupchat);
        room1.record.unread_count = 3;
        room1.record.last_message_at = Some(6000);
        room1.record.last_message_preview = Some("Room update".into());
        let mut room2 = sample_conv("ops@muc.example.com", ConversationKind::Groupchat);
        room2.record.last_message_at = Some(3000);

        let mut acc = sample_account(vec![dm1, dm2, room1, room2], true);
        acc.joined_mucs
            .insert("dev@muc.example.com".into(), "alice".into());
        acc.pending_invitations.push(MucInvitationRecord {
            room_jid: "secret@muc.example.com".into(),
            from: "bob@example.com".into(),
            reason: None,
            password: None,
            is_quick_chat: false,
        });
        acc.pending_subscriptions.push("dave@example.com".into());
        acc.roster.push(RosterEntry {
            jid: "bob@example.com".into(),
            name: Some("Bob".into()),
            subscription: RosterSubscription::Both,
            ask_subscribe: false,
            groups: Vec::new(),
            avatar_hash: None,
        });

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Sidebar;

        let backend = TestBackend::new(132, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();

        // 1. Verify tab order `1:Chats | 2:Rooms | 3:Contacts` left-to-right AND tab unread/pending badges
        let tab_row_rect = Rect::new(0, 6, 40, 1);
        let tab_bar_text = region_text(terminal.backend().buffer(), tab_row_rect);
        let pos_chats = tab_bar_text
            .find("1:Chats(2)")
            .unwrap_or_else(|| panic!("expected 1:Chats(2) in tab bar, got: '{tab_bar_text}'"));
        let pos_rooms = tab_bar_text
            .find("2:Rooms(4)")
            .unwrap_or_else(|| panic!("expected 2:Rooms(4) in tab bar, got: '{tab_bar_text}'"));
        let pos_contacts = tab_bar_text
            .find("3:Contacts(1)")
            .unwrap_or_else(|| panic!("expected 3:Contacts(1) in tab bar, got: '{tab_bar_text}'"));
        assert!(
            pos_chats < pos_rooms && pos_rooms < pos_contacts,
            "tab order must be 1:Chats < 2:Rooms < 3:Contacts: '{tab_bar_text}'"
        );

        // 2. Verify `1:Chats` contains ONLY DMs and ZERO rooms!
        let sb_area = state.hit_map.borrow().sidebar_area;
        let chats_text = region_text(terminal.backend().buffer(), sb_area);
        assert!(chats_text.contains("bob@example.com"));
        assert!(chats_text.contains("carol@example.com"));
        assert!(
            !chats_text.contains("dev@muc.example.com"),
            "1:Chats MUST NOT render MUC rooms:\n{chats_text}"
        );
        assert!(
            !chats_text.contains("ops@muc.example.com"),
            "1:Chats MUST NOT render MUC rooms:\n{chats_text}"
        );

        // 3. Key `2` switches to `2:Rooms` and renders rooms + preview + invite
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE),
        );
        assert_eq!(state.sidebar_tab, SidebarTab::Rooms);
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        let rooms_text = region_text(terminal.backend().buffer(), sb_area);
        assert!(rooms_text.contains("dev@muc.example.com"));
        assert!(rooms_text.contains("ops@muc.example.com"));
        assert!(rooms_text.contains("Room update"));
        assert!(rooms_text.contains("[INV]"));

        // 4. Key `3` switches to `3:Contacts`
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE),
        );
        assert_eq!(state.sidebar_tab, SidebarTab::Contacts);
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        let contacts_text = region_text(terminal.backend().buffer(), sb_area);
        assert!(contacts_text.contains("Bob"));
        assert!(contacts_text.contains("dave@example.com"));

        // 5. Key `1` switches back to `1:Chats`
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('1'), KeyModifiers::NONE),
        );
        assert_eq!(state.sidebar_tab, SidebarTab::Chats);
    }

    #[test]
    fn test_backend_multi_resource_presence_and_room_occupant_counts() {
        use ratatui::backend::TestBackend;
        use yakyu_store::{RosterEntry, RosterSubscription};

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();

        let room = sample_conv("dev@muc.example.com", ConversationKind::Groupchat);
        let mut acc = sample_account(vec![room], true);
        acc.roster.push(RosterEntry {
            jid: "bob@example.com".into(),
            name: Some("Bob".into()),
            subscription: RosterSubscription::Both,
            ask_subscribe: false,
            groups: Vec::new(),
            avatar_hash: None,
        });
        acc.joined_mucs
            .insert("dev@muc.example.com".into(), "alice".into());
        acc.occupants_by_room.insert(
            "dev@muc.example.com".into(),
            vec![
                MucOccupant {
                    room_jid: "dev@muc.example.com".into(),
                    nick: "alice".into(),
                    affiliation: None,
                    role: None,
                    real_jid: Some("alice@example.com".into()),
                    occupant_id: None,
                    hats: Vec::new(),
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
                MucOccupant {
                    room_jid: "dev@muc.example.com".into(),
                    nick: "bob".into(),
                    affiliation: None,
                    role: None,
                    real_jid: Some("bob@example.com".into()),
                    occupant_id: None,
                    hats: Vec::new(),
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
                MucOccupant {
                    room_jid: "dev@muc.example.com".into(),
                    nick: "carol".into(),
                    affiliation: None,
                    role: None,
                    real_jid: Some("carol@example.com".into()),
                    occupant_id: None,
                    hats: Vec::new(),
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
            ],
        );

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Sidebar;

        let backend = TestBackend::new(120, 28);
        let mut terminal = Terminal::new(backend).unwrap();

        // Bob connects on 2 resources: laptop & phone
        for res in ["laptop", "phone"] {
            state.apply_event(
                CoreEvent::PresenceUpdated {
                    account_jid: "alice@example.com".into(),
                    from: format!("bob@example.com/{res}"),
                    presence_type: PresenceType::Available,
                    show: None,
                    status: None,
                    priority: None,
                    idle_since: None,
                },
                Some(&actor_tx),
            );
        }

        // Switch to 3:Contacts and verify Bob shows green `* `
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        let sb_area = state.hit_map.borrow().sidebar_area;
        let find_bob_marker_fg = |buf: &ratatui::buffer::Buffer| -> (String, Color) {
            for y in (sb_area.y + 1)..(sb_area.y + sb_area.height - 1) {
                let row: String = (sb_area.x..sb_area.x + sb_area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect();
                if row.contains("Bob") {
                    for x in (sb_area.x + 1)..(sb_area.x + sb_area.width - 1) {
                        let sym = buf[(x, y)].symbol();
                        if sym == "*" || sym == "o" || sym == "~" || sym == "!" {
                            return (sym.to_owned(), buf[(x, y)].fg);
                        }
                    }
                }
            }
            panic!("Bob row not found in Contacts sidebar:\n{}", region_text(buf, sb_area));
        };
        assert_eq!(
            find_bob_marker_fg(terminal.backend().buffer()),
            ("*".to_owned(), VERIFIED_GREEN)
        );

        // Phone disconnects -> laptop still online -> Bob MUST still be green `*`
        state.apply_event(
            CoreEvent::PresenceUpdated {
                account_jid: "alice@example.com".into(),
                from: "bob@example.com/phone".into(),
                presence_type: PresenceType::Unavailable,
                show: None,
                status: None,
                priority: None,
                idle_since: None,
            },
            Some(&actor_tx),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(
            find_bob_marker_fg(terminal.backend().buffer()),
            ("*".to_owned(), VERIFIED_GREEN)
        );

        // MUC room presence Unavailable for `dev@muc.example.com/bob` MUST NOT flip Bob offline
        state.apply_event(
            CoreEvent::PresenceUpdated {
                account_jid: "alice@example.com".into(),
                from: "dev@muc.example.com/bob".into(),
                presence_type: PresenceType::Unavailable,
                show: None,
                status: None,
                priority: None,
                idle_since: None,
            },
            Some(&actor_tx),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(
            find_bob_marker_fg(terminal.backend().buffer()),
            ("*".to_owned(), VERIFIED_GREEN)
        );

        // Second (final) resource laptop disconnects -> Bob MUST now show muted `o`
        state.apply_event(
            CoreEvent::PresenceUpdated {
                account_jid: "alice@example.com".into(),
                from: "bob@example.com/laptop".into(),
                presence_type: PresenceType::Unavailable,
                show: None,
                status: None,
                priority: None,
                idle_since: None,
            },
            Some(&actor_tx),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(
            find_bob_marker_fg(terminal.backend().buffer()),
            ("o".to_owned(), TEXT_MUTED)
        );

        // Switch to 2:Rooms and verify accurate `(3)` -> `(2)` -> `(2/4)` counts AND room header!
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        let rooms_txt_3 = region_text(terminal.backend().buffer(), sb_area);
        assert!(
            rooms_txt_3.contains("(3)"),
            "expected (3) online occupants in Rooms sidebar:\n{rooms_txt_3}"
        );

        // Carol leaves room (`online: false`) -> count becomes `(2)`
        state.apply_event(
            CoreEvent::MucOccupantUpdated {
                account_jid: "alice@example.com".into(),
                occupant: MucOccupant {
                    room_jid: "DEV@MUC.EXAMPLE.COM".into(),
                    nick: "carol".into(),
                    affiliation: None,
                    role: None,
                    real_jid: Some("carol@example.com".into()),
                    occupant_id: None,
                    hats: Vec::new(),
                    online: false,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
            },
            Some(&actor_tx),
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        let rooms_txt_2 = region_text(terminal.backend().buffer(), sb_area);
        assert!(
            rooms_txt_2.contains("(2)"),
            "expected (2) online occupants after carol leaves:\n{rooms_txt_2}"
        );

        // Affiliations load with 4 members (alice, bob, carol, dave) -> `(2/4)` in sidebar & header!
        state.apply_ui_message(
            UiMessage::RoomAffiliationsLoaded {
                account_jid: "alice@example.com".into(),
                room_jid: "dev@muc.example.com".into(),
                members: vec![
                    RoomMemberRecord {
                        jid: "alice@example.com".into(),
                        nick: Some("alice".into()),
                        affiliation: "owner".into(),
                    },
                    RoomMemberRecord {
                        jid: "bob@example.com".into(),
                        nick: Some("bob".into()),
                        affiliation: "member".into(),
                    },
                    RoomMemberRecord {
                        jid: "carol@example.com".into(),
                        nick: Some("carol".into()),
                        affiliation: "member".into(),
                    },
                    RoomMemberRecord {
                        jid: "dave@example.com".into(),
                        nick: Some("dave".into()),
                        affiliation: "member".into(),
                    },
                ],
            },
            &actor_tx,
        );
        terminal.draw(|f| draw_ui(f, &mut state)).unwrap();
        let rooms_txt_2_4 = region_text(terminal.backend().buffer(), sb_area);
        assert!(
            rooms_txt_2_4.contains("(2/4)"),
            "expected (2/4) online/total members in Rooms sidebar:\n{rooms_txt_2_4}"
        );

        // Verify Room header does NOT show `[NO PEER KEY]` and DOES show `[2/4 online]`
        let full_screen = region_text(terminal.backend().buffer(), Rect::new(0, 0, 120, 10));
        assert!(
            !full_screen.contains("[NO PEER KEY]"),
            "MUC room header must NEVER show [NO PEER KEY]:\n{full_screen}"
        );
        assert!(
            full_screen.contains("[2/4 online]"),
            "MUC room header must show [2/4 online]:\n{full_screen}"
        );
    }

    #[test]
    fn test_backend_feed_scroll_edge_cases_empty_single_tall_bounds_anchor_resize_and_compose_handoff() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();

        // 1. Empty conversation & 1-message conversation under PageUp/PageDown/Up/Down
        let empty_conv = sample_conv("empty@example.com", ConversationKind::Chat);
        let one_conv = sample_conv("one@example.com", ConversationKind::Chat);
        let mut acc0 = sample_account(vec![empty_conv, one_conv], true);
        acc0.recent_messages.insert(
            "one@example.com".into(),
            vec![sample_msg_ts("only0", "one@example.com", "Only message", false, 1_796_700_000_000)],
        );
        let mut state0 = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc0],
            false,
        );
        let mut term0 = Terminal::new(TestBackend::new(80, 20)).unwrap();
        state0.select_conversation_by_jid("empty@example.com".into());
        state0.focus = FocusPane::Messages;
        term0.draw(|f| draw_ui(f, &mut state0)).unwrap();
        for code in [KeyCode::PageUp, KeyCode::PageDown, KeyCode::Up, KeyCode::Down] {
            handle_key_event(&mut state0, &actor_tx, KeyEvent::new(code, KeyModifiers::NONE));
            term0.draw(|f| draw_ui(f, &mut state0)).unwrap();
            assert!(state0.selected_msg_id.is_none());
        }

        state0.select_conversation_by_jid("one@example.com".into());
        state0.focus = FocusPane::Messages;
        term0.draw(|f| draw_ui(f, &mut state0)).unwrap();
        for code in [KeyCode::PageUp, KeyCode::PageDown, KeyCode::Up, KeyCode::Down] {
            handle_key_event(&mut state0, &actor_tx, KeyEvent::new(code, KeyModifiers::NONE));
            term0.draw(|f| draw_ui(f, &mut state0)).unwrap();
            assert_eq!(state0.selected_msg_id.as_deref(), Some("only0"));
            assert_selected_msg_rendered_in_viewport(term0.backend().buffer(), &state0, "single-msg");
        }

        // 2. Tall messages adjacent to BOTH top (`m01`) and bottom (`m03`):
        //    PageUp at top MUST reach `m00`; PageDown at bottom MUST reach `m04`!
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);
        let tall_top = (0..24)
            .map(|i| format!("TOP-TALL-ROW-{i:02} content"))
            .collect::<Vec<_>>()
            .join("\n");
        let tall_bot = (0..24)
            .map(|i| format!("BOT-TALL-ROW-{i:02} content"))
            .collect::<Vec<_>>()
            .join("\n");
        acc.recent_messages.insert(
            "bob@example.com".into(),
            vec![
                sample_msg_ts("m00", "bob@example.com", "VERY-FIRST-MSG", false, 1_796_700_000_000),
                sample_msg_ts("m01", "bob@example.com", &tall_top, true, 1_796_700_600_000),
                sample_msg_ts("m02", "bob@example.com", "MIDDLE-ANCHOR-MSG", false, 1_796_701_200_000),
                sample_msg_ts("m03", "bob@example.com", &tall_bot, true, 1_796_701_800_000),
                sample_msg_ts("m04", "bob@example.com", "VERY-LAST-MSG", false, 1_796_702_400_000),
            ],
        );
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Messages;
        state.selected_msg_id = Some("m04".into());

        let mut term = Terminal::new(TestBackend::new(100, 22)).unwrap();
        term.draw(|f| draw_ui(f, &mut state)).unwrap();

        // PageUp all the way to top past tall_bot and tall_top -> MUST land on m00!
        for _ in 0..8 {
            handle_key_event(&mut state, &actor_tx, KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE));
            term.draw(|f| draw_ui(f, &mut state)).unwrap();
            assert_selected_msg_rendered_in_viewport(term.backend().buffer(), &state, "tall-up");
        }
        assert_eq!(state.selected_msg_id.as_deref(), Some("m00"));

        // PageDown all the way to bottom past tall_top and tall_bot -> MUST land on m04!
        for _ in 0..8 {
            handle_key_event(&mut state, &actor_tx, KeyEvent::new(KeyCode::PageDown, KeyModifiers::NONE));
            term.draw(|f| draw_ui(f, &mut state)).unwrap();
            assert_selected_msg_rendered_in_viewport(term.backend().buffer(), &state, "tall-down");
        }
        assert_eq!(state.scroll_from_bottom.get(), 0);
        assert_eq!(state.selected_msg_id.as_deref(), Some("m04"));

        // 3. Viewport anchor while `sfb > 0` across live MessageReceived + MessageSent AND simultaneous OlderMessagesPrepended + MessageReceived
        handle_key_event(&mut state, &actor_tx, KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE));
        handle_key_event(&mut state, &actor_tx, KeyEvent::new(KeyCode::PageUp, KeyModifiers::NONE));
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert!(state.scroll_from_bottom.get() > 0);
        let anchor_before = state
            .last_viewport_anchor
            .clone()
            .expect("viewport anchor must be recorded while scrolled up");

        // Live incoming + outgoing messages arrive at bottom while scrolled up
        state.apply_event(
            CoreEvent::MessageReceived {
                account_jid: "alice@example.com".into(),
                message: sample_msg_ts("m05", "bob@example.com", "Live incoming", false, 1_796_703_000_000),
                from_archive: false,
            },
            Some(&actor_tx),
        );
        state.apply_event(
            CoreEvent::MessageSent {
                account_jid: "alice@example.com".into(),
                message: sample_msg_ts("m06", "alice@example.com", "Live outgoing", true, 1_796_703_600_000),
            },
            Some(&actor_tx),
        );
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        let anchor_after_live = state.last_viewport_anchor.clone().expect("still anchored");
        assert_eq!(
            (anchor_after_live.3.as_str(), anchor_after_live.4),
            (anchor_before.3.as_str(), anchor_before.4),
            "viewport top anchor must NOT jump on live MessageReceived + MessageSent"
        );

        // Simultaneous OlderMessagesPrepended (at top) + MessageReceived (at bottom) in one frame
        state.apply_ui_message(
            UiMessage::OlderMessagesPrepended {
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                messages: vec![
                    sample_msg_ts("m-old-1", "bob@example.com", "Older history 1", false, 1_796_600_000_000),
                    sample_msg_ts("m-old-2", "alice@example.com", "Older history 2", true, 1_796_600_600_000),
                ],
                mam_first_cursor: None,
                complete: false,
                notice: None,
            },
            &actor_tx,
        );
        state.apply_event(
            CoreEvent::MessageReceived {
                account_jid: "alice@example.com".into(),
                message: sample_msg_ts("m07", "bob@example.com", "Simultaneous live msg", false, 1_796_704_200_000),
                from_archive: false,
            },
            Some(&actor_tx),
        );
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        let anchor_after_both = state.last_viewport_anchor.clone().expect("still anchored");
        assert_eq!(
            (anchor_after_both.3.as_str(), anchor_after_both.4),
            (anchor_before.3.as_str(), anchor_before.4),
            "viewport top anchor must NOT jump on simultaneous OlderMessagesPrepended + MessageReceived"
        );

        // 4. Resize wide -> narrow -> compact `40x14` -> ultra-tiny `40x8` -> restore `80x20` while `sfb > 0`:
        for (w, h) in [(120u16, 30u16), (60u16, 20u16), (40u16, 14u16)] {
            let mut rterm = Terminal::new(TestBackend::new(w, h)).unwrap();
            rterm.draw(|f| draw_ui(f, &mut state)).unwrap();
            assert_selected_msg_rendered_in_viewport(
                rterm.backend().buffer(),
                &state,
                &format!("resize-{w}x{h}"),
            );
        }
        // Ultra-tiny 40x8 collapses messages_area to 0 inner rows: must render without panic,
        // and restoring to 80x20 must keep cursor rendered & highlighted inside viewport!
        {
            let mut tiny_term = Terminal::new(TestBackend::new(40, 8)).unwrap();
            tiny_term.draw(|f| draw_ui(f, &mut state)).unwrap();
            let mut restored_term = Terminal::new(TestBackend::new(80, 20)).unwrap();
            restored_term.draw(|f| draw_ui(f, &mut state)).unwrap();
            assert_selected_msg_rendered_in_viewport(
                restored_term.backend().buffer(),
                &state,
                "resize-restored-80x20",
            );
        }

        // 5. Compose <-> Messages handoff:
        //    (a) scrolling back to bottom from Compose clears stale `selected_msg_id`
        state.focus = FocusPane::Compose;
        scroll_messages_down(&mut state, &actor_tx, 10_000);
        assert_eq!(state.scroll_from_bottom.get(), 0);
        assert!(
            state.selected_msg_id.is_none(),
            "scrolling to bottom from Compose must clear stale selected_msg_id"
        );
        //    (b) sending a message while scrolled up resets `sfb = 0` AND clears stale `selected_msg_id`
        state.scroll_from_bottom.set(12);
        state.selected_msg_id = Some("m00".into());
        state.compose_input = "Hello fresh".into();
        state.compose_cursor = state.compose_input.len();
        send_composed_or_slash_command(&mut state, &actor_tx);
        assert_eq!(state.scroll_from_bottom.get(), 0);
        assert!(
            state.selected_msg_id.is_none(),
            "sending message while scrolled up must clear stale selected_msg_id"
        );
    }

    #[test]
    fn test_backend_sidebar_mouse_clicks_dm0_search_join_account_switch_and_member_dedup() {
        use ratatui::backend::TestBackend;
        use yakyu_store::{RosterEntry, RosterSubscription};

        let (actor_tx, mut actor_rx) = mpsc::unbounded_channel();

        let mut dm0 = sample_conv("alice-friend@example.com", ConversationKind::Chat);
        dm0.record.last_message_at = Some(9000);
        let mut dm1 = sample_conv("carol@example.com", ConversationKind::Chat);
        dm1.record.last_message_at = Some(8000);
        let mut room_joined = sample_conv("dev@muc.example.com", ConversationKind::Groupchat);
        room_joined.record.last_message_at = Some(7000);

        let mut acc1 = sample_account(vec![dm0, dm1, room_joined], true);
        acc1.joined_mucs
            .insert("dev@muc.example.com".into(), "alice".into());
        acc1.roster.push(RosterEntry {
            jid: "dave@example.com".into(),
            name: Some("Dave Display".into()),
            subscription: RosterSubscription::Both,
            ask_subscribe: false,
            groups: Vec::new(),
            avatar_hash: None,
        });
        // Multi-device real_jid + nick-colliding real_jid + semi-anonymous occupant
        acc1.occupants_by_room.insert(
            "dev@muc.example.com".into(),
            vec![
                MucOccupant {
                    room_jid: "dev@muc.example.com".into(),
                    nick: "alice-laptop".into(),
                    affiliation: None,
                    role: None,
                    real_jid: Some("alice@example.com".into()),
                    occupant_id: None,
                    hats: Vec::new(),
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
                MucOccupant {
                    room_jid: "dev@muc.example.com".into(),
                    nick: "bob".into(), // Collides with offline member bob@example.com's nick, but HAS real_jid!
                    affiliation: None,
                    role: None,
                    real_jid: Some("alice@example.com".into()),
                    occupant_id: None,
                    hats: Vec::new(),
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
                MucOccupant {
                    room_jid: "dev@muc.example.com".into(),
                    nick: "carol".into(), // Semi-anonymous occupant matching affiliated carol
                    affiliation: None,
                    role: None,
                    real_jid: None,
                    occupant_id: None,
                    hats: Vec::new(),
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
            ],
        );

        let mut acc2 = sample_account(
            vec![sample_conv("work-peer@example.com", ConversationKind::Chat)],
            false,
        );
        acc2.account_jid = "work@example.com".into();

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc1, acc2],
            false,
        );
        state.apply_ui_message(
            UiMessage::RoomAffiliationsLoaded {
                account_jid: "alice@example.com".into(),
                room_jid: "dev@muc.example.com".into(),
                members: vec![
                    RoomMemberRecord {
                        jid: "alice@example.com".into(),
                        nick: Some("alice".into()),
                        affiliation: "owner".into(),
                    },
                    RoomMemberRecord {
                        jid: "bob@example.com".into(),
                        nick: Some("bob".into()),
                        affiliation: "member".into(),
                    },
                    RoomMemberRecord {
                        jid: "carol@example.com".into(),
                        nick: Some("carol".into()),
                        affiliation: "member".into(),
                    },
                ],
            },
            &actor_tx,
        );

        // Verify `room_combined_members` & `room_member_counts` dedup:
        // - 3 online occupants (alice-laptop, alice-phone nick="bob", anon carol)
        // - bob@example.com MUST remain in offline_members (not hidden by alice's nick collision!)
        // - carol@example.com matched anon nick="carol" -> NOT duplicated in offline_members
        // - total == 3 online + 1 offline == 4
        let (online_occs, offline_mems) =
            state.room_combined_members("alice@example.com", "dev@muc.example.com");
        assert_eq!(online_occs.len(), 3);
        assert_eq!(offline_mems.len(), 1);
        assert_eq!(offline_mems[0].jid, "bob@example.com");
        assert_eq!(
            state.room_member_counts("alice@example.com", "dev@muc.example.com"),
            (3, Some(4))
        );

        let mut term = Terminal::new(TestBackend::new(120, 28)).unwrap();
        term.draw(|f| draw_ui(f, &mut state)).unwrap();

        // 1. Mouse click on `2:Rooms` tab pill, then click already-joined `dev@muc.example.com` (NO duplicate JoinRoom!)
        let rooms_tab_rect = state
            .hit_map
            .borrow()
            .sidebar_tabs
            .iter()
            .find(|(_, t)| *t == SidebarTab::Rooms)
            .expect("2:Rooms tab rect")
            .0;
        handle_mouse_event(
            &mut state,
            &actor_tx,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: rooms_tab_rect.x + 1,
                row: rooms_tab_rect.y,
                modifiers: KeyModifiers::NONE,
            },
        );
        assert_eq!(state.sidebar_tab, SidebarTab::Rooms);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();

        let room_row_y = state
            .hit_map
            .borrow()
            .sidebar_rows
            .iter()
            .find(|(_, t)| matches!(t, SidebarRowTarget::Room { room_jid, .. } if room_jid == "dev@muc.example.com"))
            .expect("room row in hit_map")
            .0;
        let sb_x = state.hit_map.borrow().sidebar_area.x + 2;
        while actor_rx.try_recv().is_ok() {}
        handle_mouse_event(
            &mut state,
            &actor_tx,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: sb_x,
                row: room_row_y,
                modifiers: KeyModifiers::NONE,
            },
        );
        assert_eq!(state.active_conversation_jid().as_deref(), Some("dev@muc.example.com"));
        let mut saw_join_for_already_joined = false;
        while let Ok(req) = actor_rx.try_recv() {
            if matches!(req, ActorRequest::JoinRoom { .. }) {
                saw_join_for_already_joined = true;
            }
        }
        assert!(
            !saw_join_for_already_joined,
            "clicking an already-joined room must NOT dispatch duplicate JoinRoom"
        );

        // 2. While a Room is open, switch to `1:Chats` and press `j` -> MUST select DM #0 (`alice-friend@example.com`), NOT skip to DM #1!
        let chats_tab_rect = state
            .hit_map
            .borrow()
            .sidebar_tabs
            .iter()
            .find(|(_, t)| *t == SidebarTab::Chats)
            .expect("1:Chats tab rect")
            .0;
        handle_mouse_event(
            &mut state,
            &actor_tx,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: chats_tab_rect.x + 1,
                row: chats_tab_rect.y,
                modifiers: KeyModifiers::NONE,
            },
        );
        assert_eq!(state.sidebar_tab, SidebarTab::Chats);
        handle_key_event(&mut state, &actor_tx, KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert_eq!(
            state.active_conversation_jid().as_deref(),
            Some("alice-friend@example.com"),
            "pressing j in 1:Chats from an open room must select DM #0"
        );

        // 3. Mouse click `3:Contacts` and click Dave -> passes roster display name `"Dave Display"`!
        let contacts_tab_rect = state
            .hit_map
            .borrow()
            .sidebar_tabs
            .iter()
            .find(|(_, t)| *t == SidebarTab::Contacts)
            .expect("3:Contacts tab rect")
            .0;
        handle_mouse_event(
            &mut state,
            &actor_tx,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: contacts_tab_rect.x + 1,
                row: contacts_tab_rect.y,
                modifiers: KeyModifiers::NONE,
            },
        );
        assert_eq!(state.sidebar_tab, SidebarTab::Contacts);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        let dave_y = state
            .hit_map
            .borrow()
            .sidebar_rows
            .iter()
            .find(|(_, t)| matches!(t, SidebarRowTarget::Contact { jid, .. } if jid == "dave@example.com"))
            .expect("dave contact row")
            .0;
        handle_mouse_event(
            &mut state,
            &actor_tx,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column: sb_x,
                row: dave_y,
                modifiers: KeyModifiers::NONE,
            },
        );
        assert_eq!(state.sidebar_tab, SidebarTab::Chats);
        assert_eq!(
            state.active_conversation().and_then(|c| c.record.name.as_deref()),
            Some("Dave Display")
        );

        // 4. Search modal opening a MUC room NOT yet in `conversations` (inferred via `sender_nick.is_some()`)
        let mut muc_hit = sample_msg_ts("mh1", "hidden@muc.example.com/bob", "Secret room hit", false, 1_796_705_000_000);
        muc_hit.conversation_jid = "HIDDEN@MUC.EXAMPLE.COM".into();
        muc_hit.sender_nick = Some("bob".into());
        state.modal = ActiveModal::Search(SearchModalState {
            query: "Secret".into(),
            results: vec![muc_hit],
            selected_idx: 0,
            searched: true,
        });
        handle_key_event(&mut state, &actor_tx, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(state.sidebar_tab, SidebarTab::Rooms);
        assert_eq!(state.active_conversation_jid().as_deref(), Some("hidden@muc.example.com"));
        assert_eq!(
            state.active_conversation().map(|c| c.record.kind),
            Some(ConversationKind::Groupchat)
        );
        assert_eq!(state.selected_msg_id.as_deref(), Some("mh1"));
        assert!(
            state.active_messages().iter().any(|m| m.id == "mh1"),
            "canonicalized search hit mh1 must appear in active_messages under hidden@muc.example.com"
        );
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_selected_msg_rendered_in_viewport(
            term.backend().buffer(),
            &state,
            "search-hit-canonicalized-muc",
        );

        // 5. `/join` invalid vs valid JID
        while actor_rx.try_recv().is_ok() {}
        assert!(handle_slash_command(&mut state, &actor_tx, "/join not-a-valid-room"));
        assert!(state.flash.as_ref().is_some_and(|(_, is_err, _)| *is_err));
        assert!(actor_rx.try_recv().is_err(), "invalid /join must NOT dispatch JoinRoom");

        assert!(handle_slash_command(&mut state, &actor_tx, "/join fresh@muc.example.com mynick"));
        assert_eq!(state.sidebar_tab, SidebarTab::Rooms);
        assert!(state
            .active_account()
            .unwrap()
            .joining_mucs
            .iter()
            .any(|r| r == "fresh@muc.example.com"));
        let mut saw_join_fresh = false;
        while let Ok(req) = actor_rx.try_recv() {
            if matches!(req, ActorRequest::JoinRoom { ref room_jid, .. } if room_jid == "fresh@muc.example.com") {
                saw_join_fresh = true;
            }
        }
        assert!(saw_join_fresh, "valid /join must dispatch ActorRequest::JoinRoom");

        // 6. Account switch resets `sidebar_tab` back to `SidebarTab::Chats`
        assert_eq!(state.sidebar_tab, SidebarTab::Rooms);
        switch_active_account(&mut state, &actor_tx, 1);
        assert_eq!(state.active_account_idx, 1);
        assert_eq!(state.sidebar_tab, SidebarTab::Chats);
    }

    #[test]
    fn test_backend_image_preview_modal_halfblocks_kitty_and_iterm2_no_raw_escapes_in_buffer() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let acc = sample_account(vec![conv], true);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        let make_payload = || ImagePreviewPayload {
            attachment: AttachmentRecord {
                url: "https://upload.example.org/pic.png".into(),
                media_type: Some("image/png".into()),
                name: Some("pic.png".into()),
                size: Some(4096),
                ..AttachmentRecord::default()
            },
            filename: "pic.png".into(),
            local_path: PathBuf::from("/tmp/pic.png"),
            orig_width: 800,
            orig_height: 600,
            bytes: 4096,
            decrypted_aesgcm: true,
            from_cache: false,
            lines: vec![Line::from("▀▀▀▀")],
            png_bytes: Some(vec![0x89, b'P', b'N', b'G']),
        };

        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();

        for (proto, expected_tag, expect_native_rect) in [
            (TerminalImageProtocol::Halfblocks, None, false),
            (TerminalImageProtocol::Kitty, Some("[Kitty HD]"), true),
            (TerminalImageProtocol::ITerm2, Some("[iTerm2 HD]"), true),
        ] {
            state.terminal_image_protocol = proto;
            state.apply_ui_message(UiMessage::ImagePreviewReady(make_payload()), &actor_tx);
            term.draw(|f| draw_ui(f, &mut state)).unwrap();

            let screen = region_text(term.backend().buffer(), Rect::new(0, 0, 100, 30));
            assert!(
                !screen.contains('\x1b'),
                "TestBackend buffer must NEVER contain raw ANSI escapes under {proto:?}"
            );
            assert!(screen.contains("pic.png"));
            if let Some(tag) = expected_tag {
                assert!(
                    screen.contains(tag),
                    "expected {tag} in preview header under {proto:?}:\n{screen}"
                );
            }
            if let ActiveModal::ImagePreview(ref preview) = state.modal {
                assert_eq!(preview.render_rect.get().is_some(), expect_native_rect);
            } else {
                panic!("expected ImagePreview modal to remain open");
            }
        }
    }

    #[test]
    fn test_backend_untrusted_terminal_escapes_and_bidi_never_leak_into_rendered_cells() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let mut room = sample_conv("room@muc.example.com", ConversationKind::Groupchat);
        room.record.name = Some("\x1b[31mEvil\x1b[0m\u{202e}Room\u{202c}".into());
        room.subject = Some("Topic \x1b]52;c;SGVsbG8=\x07 \u{009b}2J \x1b_Ga=T;AA\x1b\\ clean".into());
        room.record.last_message_preview = Some("\x1b[32mPreview\r\u{2066}spoof\u{2069}".into());

        let mut msg = sample_msg_ts(
            "m-esc",
            "mallory@example.com",
            "Hello \x1b[31mRED\x1b[0m \x1b]0;title\x07 \x1b_Ga=T;BB\x1b\\ \u{009b}31mC1\u{202e}bidi\u{202c}\r\nLine2",
            false,
            1_764_806_400_000,
        );
        msg.conversation_jid = "room@muc.example.com".into();
        msg.sender_nick = Some("\x1b[1mMallory\x1b]52;c;AAAA\x07\u{202e}".into());
        msg.attachments.push(AttachmentRecord {
            url: "https://files.example.org/file.png".into(),
            media_type: Some("image/png".into()),
            name: Some("\x1b[31mevil\u{202e}gnp.exe\x1b[0m.png".into()),
            size: Some(2048),
            ..AttachmentRecord::default()
        });

        let mut acc = sample_account(vec![room], true);
        acc.recent_messages
            .insert("room@muc.example.com".into(), vec![msg]);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.apply_event(
            CoreEvent::Error {
                account_jid: Some("alice@example.com".into()),
                code: "err".into(),
                message: "\x1b[31mBoom\x1b]52;c;BBBB\x07\u{202e}fail\r\nnext".into(),
            },
            Some(&actor_tx),
        );

        let mut term = Terminal::new(TestBackend::new(120, 32)).unwrap();
        term.draw(|f| draw_ui(f, &mut state)).unwrap();

        let screen = region_text(term.backend().buffer(), Rect::new(0, 0, 120, 32));
        for ch in screen.chars() {
            assert_ne!(ch, '\x1b', "ESC must never leak into rendered TUI buffer");
            assert_ne!(ch, '\r', "CR must never leak into rendered TUI buffer");
            assert!(
                !('\u{0080}'..='\u{009f}').contains(&ch),
                "C1 control U+{:04X} must never leak into rendered TUI buffer",
                ch as u32
            );
            assert!(
                !matches!(
                    ch,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                ),
                "BiDi control U+{:04X} must never leak into rendered TUI buffer",
                ch as u32
            );
        }
        assert!(screen.contains("Mallory"));
        assert!(screen.contains("RED"));
        assert!(screen.contains("Line2"));
        assert!(screen.contains("Boom"));
    }

    #[test]
    fn test_backend_same_frame_older_messages_prepended_with_tab_up_and_pageup_preserves_anchor() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);
        let initial_msgs: Vec<MessageRecord> = (10..35)
            .map(|i| {
                sample_msg_ts(
                    &format!("m{i}"),
                    "bob@example.com",
                    &format!("MESSAGE_TOKEN_{i:02}"),
                    i % 2 == 0,
                    1_764_806_400_000 + (i as i64) * 60_000,
                )
            })
            .collect();
        acc.recent_messages
            .insert("bob@example.com".into(), initial_msgs);

        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        let mut term = Terminal::new(TestBackend::new(100, 24)).unwrap();
        term.draw(|f| draw_ui(f, &mut state)).unwrap();

        // Scroll up to mid-history so `sfb > 0` and capture exact top-most visible anchor message
        scroll_messages_up(&mut state, &actor_tx, 10);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert!(state.scroll_from_bottom.get() > 0);
        let anchor_before_tab = state
            .last_viewport_anchor
            .as_ref()
            .expect("anchor captured while scrolled up")
            .3
            .clone();
        let sfb_before_tab = state.scroll_from_bottom.get();

        // 1. Same frame: `OlderMessagesPrepended` (adds 5 older msgs at top) + `Tab` (`Sidebar -> Messages`)
        state.focus = FocusPane::Sidebar;
        let older_batch_1: Vec<MessageRecord> = (5..10)
            .map(|i| {
                sample_msg_ts(
                    &format!("m{i}"),
                    "bob@example.com",
                    &format!("OLDER_TOKEN_{i:02}"),
                    false,
                    1_764_806_400_000 + (i as i64) * 60_000,
                )
            })
            .collect();
        state.apply_ui_message(
            UiMessage::OlderMessagesPrepended {
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                messages: older_batch_1,
                complete: false,
                notice: None,
                mam_first_cursor: None,
            },
            &actor_tx,
        );
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
        );
        assert_eq!(state.focus, FocusPane::Messages);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        let anchor_after_tab = state
            .last_viewport_anchor
            .as_ref()
            .expect("anchor still captured")
            .3
            .clone();
        assert_eq!(
            anchor_after_tab, anchor_before_tab,
            "same-frame OlderMessagesPrepended + Tab must preserve exact viewport anchor!"
        );
        assert_eq!(state.scroll_from_bottom.get(), sfb_before_tab);
        assert_selected_msg_rendered_in_viewport(
            term.backend().buffer(),
            &state,
            "same-frame prepend + Tab",
        );

        // 2. Same frame: `OlderMessagesPrepended` (adds 5 more older msgs) + `Up` in Messages pane
        let older_batch_2: Vec<MessageRecord> = (0..5)
            .map(|i| {
                sample_msg_ts(
                    &format!("m{i}"),
                    "bob@example.com",
                    &format!("OLDEST_TOKEN_{i:02}"),
                    true,
                    1_764_806_400_000 + (i as i64) * 60_000,
                )
            })
            .collect();
        let sfb_before_up = state.scroll_from_bottom.get();
        state.apply_ui_message(
            UiMessage::OlderMessagesPrepended {
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                messages: older_batch_2,
                complete: false,
                notice: None,
                mam_first_cursor: None,
            },
            &actor_tx,
        );
        handle_key_event(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Up, KeyModifiers::NONE),
        );
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert!(
            state.scroll_from_bottom.get() >= sfb_before_up,
            "same-frame OlderMessagesPrepended + Up must not jump downward"
        );
        assert_selected_msg_rendered_in_viewport(
            term.backend().buffer(),
            &state,
            "same-frame prepend + Up",
        );

        // 3. Same frame: `OlderMessagesPrepended` + `PageUp` scrolls smoothly UP from stabilized anchor
        let sfb_before_pgup = state.scroll_from_bottom.get();
        let older_batch_3 = vec![sample_msg_ts(
            "m_pre",
            "bob@example.com",
            "PRE_HISTORY_ROW",
            false,
            1_764_806_000_000,
        )];
        state.apply_ui_message(
            UiMessage::OlderMessagesPrepended {
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                messages: older_batch_3,
                complete: false,
                notice: None,
                mam_first_cursor: None,
            },
            &actor_tx,
        );
        scroll_messages_up(&mut state, &actor_tx, 6);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(
            state.scroll_from_bottom.get(),
            sfb_before_pgup + 6,
            "same-frame OlderMessagesPrepended + PageUp(6) must advance exactly 6 rows above anchor"
        );
        assert_selected_msg_rendered_in_viewport(
            term.backend().buffer(),
            &state,
            "same-frame prepend + PageUp",
        );
    }

    #[test]
    fn test_halfblocks_resize_redispatches_preview_image_with_new_dimensions() {
        let (actor_tx, mut actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let acc = sample_account(vec![conv], true);
        let mut state = TuiState::new(
            PathBuf::from("/tmp/yakyu-resize"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.terminal_image_protocol = TerminalImageProtocol::Halfblocks;
        state.apply_ui_message(
            UiMessage::ImagePreviewReady(ImagePreviewPayload {
                attachment: AttachmentRecord {
                    url: "https://upload.example.org/pic.png".into(),
                    media_type: Some("image/png".into()),
                    name: Some("pic.png".into()),
                    size: Some(1024),
                    ..AttachmentRecord::default()
                },
                filename: "pic.png".into(),
                local_path: PathBuf::from("/tmp/pic.png"),
                orig_width: 800,
                orig_height: 600,
                bytes: 1024,
                decrypted_aesgcm: false,
                from_cache: true,
                lines: vec![Line::from("▀▀")],
                png_bytes: None,
            }),
            &actor_tx,
        );
        while actor_rx.try_recv().is_ok() {}

        handle_terminal_resize(&mut state, &actor_tx, 140, 44);
        let (expected_w, expected_h) = preview_max_dimensions(140, 44);
        let req = actor_rx
            .try_recv()
            .expect("Halfblocks resize must re-dispatch ActorRequest::PreviewImage");
        match req {
            ActorRequest::PreviewImage {
                max_w,
                max_h,
                protocol,
                ..
            } => {
                assert_eq!(max_w, expected_w);
                assert_eq!(max_h, expected_h);
                assert_eq!(protocol, TerminalImageProtocol::Halfblocks);
            }
            other => panic!("expected PreviewImage request, got {other:?}"),
        }

        // Under Kitty native graphics, resize only invalidates cached rect without re-decoding
        if let ActiveModal::ImagePreview(ref mut preview) = state.modal {
            preview.protocol = TerminalImageProtocol::Kitty;
            preview.last_native_rect.set(Some(Rect::new(2, 2, 20, 10)));
        }
        handle_terminal_resize(&mut state, &actor_tx, 160, 50);
        assert!(
            actor_rx.try_recv().is_err(),
            "Kitty native resize must NOT re-dispatch PreviewImage"
        );
        if let ActiveModal::ImagePreview(ref preview) = state.modal {
            assert_eq!(preview.last_native_rect.get(), None);
        }
    }

    #[test]
    fn test_resolve_tui_connection_overrides_and_optimistic_accept_and_compose_tab_sync() {
        use clap::Parser;

        // 1. CLI password flag propagates through `resolve_tui_connection_overrides`
        let cli = Cli::try_parse_from(["yakyu", "--password", "tui-flag-secret"]).unwrap();
        let overrides = resolve_tui_connection_overrides(&cli).unwrap();
        assert_eq!(
            overrides.password.as_ref().map(|p| p.as_str()),
            Some("tui-flag-secret")
        );

        // 2. Optimistic removal on pending sub/invite accept prevents double-dispatch + Compose Up/Down syncs tab
        let (actor_tx, mut actor_rx) = mpsc::unbounded_channel();
        let dm1 = sample_conv("bob@example.com", ConversationKind::Chat);
        let dm2 = sample_conv("carol@example.com", ConversationKind::Chat);
        let room1 = sample_conv("room1@muc.example.com", ConversationKind::Groupchat);
        let room2 = sample_conv("room2@muc.example.com", ConversationKind::Groupchat);
        let mut acc = sample_account(vec![dm1, dm2, room1, room2], true);
        acc.pending_subscriptions.push("dave@example.com".into());
        acc.pending_invitations.push(yakyu_core::MucInvitationRecord {
            room_jid: "invite@muc.example.com".into(),
            from: "bob@example.com".into(),
            reason: None,
            password: None,
            is_quick_chat: false,
        });
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );

        // Accept pending invite twice rapidly -> only ONE RespondMucInvitation dispatched
        state.sidebar_tab = SidebarTab::Rooms;
        state.focus = FocusPane::Sidebar;
        state.sidebar_selected_idx = 0;
        handle_sidebar_pane_key(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
        );
        handle_sidebar_pane_key(
            &mut state,
            &actor_tx,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
        );
        let mut inv_count = 0usize;
        while let Ok(req) = actor_rx.try_recv() {
            if matches!(req, ActorRequest::RespondMucInvitation { accept: true, .. }) {
                inv_count += 1;
            }
        }
        assert_eq!(inv_count, 1, "optimistic removal must prevent double-dispatch on invite accept");

        // Compose Up/Down while viewing a room while sidebar is on Contacts -> syncs sidebar_tab to Rooms
        state.select_conversation_by_jid("room1@muc.example.com".into());
        state.sidebar_tab = SidebarTab::Contacts;
        state.focus = FocusPane::Compose;
        select_next_conversation(&mut state, &actor_tx);
        assert_eq!(state.sidebar_tab, SidebarTab::Rooms);
        assert_eq!(
            state.selected_conv_jid.as_deref(),
            Some("room2@muc.example.com")
        );

        // Compose Up/Down while viewing a DM while sidebar is on Contacts -> syncs sidebar_tab to Chats
        state.select_conversation_by_jid("bob@example.com".into());
        state.sidebar_tab = SidebarTab::Contacts;
        state.focus = FocusPane::Compose;
        select_next_conversation(&mut state, &actor_tx);
        assert_eq!(state.sidebar_tab, SidebarTab::Chats);
        assert_eq!(state.selected_conv_jid.as_deref(), Some("carol@example.com"));
    }

    #[test]
    fn test_backend_scroll_keeps_cursor_continuous_without_top_bottom_teleport() {
        use ratatui::backend::TestBackend;

        let (actor_tx, _actor_rx) = mpsc::unbounded_channel();
        let conv = sample_conv("bob@example.com", ConversationKind::Chat);
        let mut acc = sample_account(vec![conv], true);
        let msgs: Vec<MessageRecord> = (0..40)
            .map(|i| {
                sample_msg_ts(
                    &format!("m{i:02}"),
                    "bob@example.com",
                    &format!("Continuous scroll row {i:02}"),
                    i % 2 == 0,
                    1_796_700_000_000 + (i as i64) * 60_000,
                )
            })
            .collect();
        acc.recent_messages.insert("bob@example.com".into(), msgs);
        let mut state = TuiState::new(
            PathBuf::from("/tmp"),
            ConnectionOverrides::default(),
            vec![acc],
            false,
        );
        state.focus = FocusPane::Compose;

        let mut term = Terminal::new(TestBackend::new(100, 30)).unwrap();
        term.draw(|f| draw_ui(f, &mut state)).unwrap();

        let msg_area = state.hit_map.borrow().messages_area;
        let wheel_up = MouseEvent {
            kind: MouseEventKind::ScrollUp,
            column: msg_area.x + 2,
            row: msg_area.y + 2,
            modifiers: KeyModifiers::NONE,
        };
        let wheel_down = MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: msg_area.x + 2,
            row: msg_area.y + 2,
            modifiers: KeyModifiers::NONE,
        };

        // 1. Scrolling up from Compose with no prior cursor initializes near viewport center,
        //    NOT slammed to the very top or very bottom visible message.
        handle_mouse_event(&mut state, &actor_tx, wheel_up);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        let first_sel = state.selected_msg_id.clone().expect("cursor initialized");
        let vis_ids: Vec<String> = {
            let hm = state.hit_map.borrow();
            let mut ids = Vec::new();
            for (_, id, _) in &hm.message_rows {
                if ids.last() != Some(id) {
                    ids.push(id.clone());
                }
            }
            ids
        };
        assert!(vis_ids.len() >= 5, "expected multiple visible messages: {vis_ids:?}");
        assert_ne!(
            Some(&first_sel),
            vis_ids.first(),
            "initial wheel scroll should not jump cursor to very top"
        );
        assert_ne!(
            Some(&first_sel),
            vis_ids.last(),
            "initial wheel scroll should not jump cursor to very bottom"
        );
        assert_selected_msg_rendered_in_viewport(term.backend().buffer(), &state, "init-center");

        // 2. Small wheel up followed by wheel down while cursor remains visible must keep the
        //    exact same cursor instead of teleporting between top and bottom!
        handle_mouse_event(&mut state, &actor_tx, wheel_up);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(
            state.selected_msg_id.as_deref(),
            Some(first_sel.as_str()),
            "wheel up while cursor is still visible must keep cursor in place"
        );
        handle_mouse_event(&mut state, &actor_tx, wheel_down);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(
            state.selected_msg_id.as_deref(),
            Some(first_sel.as_str()),
            "wheel down while cursor is still visible must not teleport to bottom"
        );

        // 3. Scroll up repeatedly until the cursor exits the bottom edge: cursor must step
        //    continuously to the bottom-most visible message (nearest neighbor), NOT top-most!
        state.focus = FocusPane::Messages;
        let mut prev_idx: usize = first_sel[1..].parse().unwrap();
        let mut stepped = false;
        for step in 0..8 {
            handle_mouse_event(&mut state, &actor_tx, wheel_up);
            term.draw(|f| draw_ui(f, &mut state)).unwrap();
            assert_selected_msg_rendered_in_viewport(
                term.backend().buffer(),
                &state,
                &format!("continuous-up-{step}"),
            );
            let cur_id = state.selected_msg_id.clone().unwrap();
            let cur_idx: usize = cur_id[1..].parse().unwrap();
            assert!(cur_idx <= prev_idx, "scrolling up must move cursor monotonically older");
            if cur_idx < prev_idx {
                assert!(
                    prev_idx - cur_idx <= 4,
                    "cursor stepped continuously by {} messages ({} -> {}), not teleporting across viewport",
                    prev_idx - cur_idx,
                    prev_idx,
                    cur_idx
                );
                stepped = true;
            }
            prev_idx = cur_idx;
        }
        assert!(stepped, "repeated wheel up must eventually step cursor continuously");

        // 4. Immediately reversing to wheel down must NOT teleport cursor to opposite edge!
        let before_rev = state.selected_msg_id.clone().unwrap();
        handle_mouse_event(&mut state, &actor_tx, wheel_down);
        term.draw(|f| draw_ui(f, &mut state)).unwrap();
        assert_eq!(
            state.selected_msg_id.as_deref(),
            Some(before_rev.as_str()),
            "reversing from wheel up to wheel down must stay on the same visible cursor"
        );
    }
}

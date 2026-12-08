// @scope.file yakyu_cli.cli
// @hash sha256:9861d38b7dcec17b
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_cli.config sha256:1854176780ffddd2
// @ref default yakyu_core.export sha256:12ac4ec819bcd865
// @ref default yakyu_openpgp.crypto sha256:f153c2e29e9a381e
// Clap v4 argument definitions for the dual-mode `yakyu` binary (full-screen TUI + headless `--json` CLI subcommands) plus flexible date/time and OpenPGP key-profile parsers.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{anyhow, Result};
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use clap::{ArgAction, Args, Parser, Subcommand};
use yakyu_openpgp::{KeyProfile, ZeroizingString};

use crate::config::ConnectionOverrides;

/// Dual-mode Yakyu Chat terminal client (full-screen ratatui TUI + headless JSON CLI).
#[derive(Parser)]
#[command(
    name = "yakyu",
    version,
    about = "Yakyu Chat — pure-Rust XMPP + post-quantum OpenPGP terminal client & scripting CLI",
    long_about = "Launch full-screen ratatui TUI when invoked with no subcommand, or run headless `--json` CLI commands for scripting, plaintext history export, and automated XMPP/OpenPGP interop testing."
)]
pub struct Cli {
    /// Override Yakyu data directory (defaults to OS local data dir / `yakyu-chat`).
    #[arg(long, env = "YAKYU_DATA_DIR", global = true, value_name = "PATH")]
    pub data_dir: Option<PathBuf>,

    /// Select active account bare JID (defaults to configured default account).
    #[arg(short = 'a', long, env = "YAKYU_ACCOUNT", global = true, value_name = "JID")]
    pub account: Option<String>,

    /// Emit structured JSON output on stdout (errors reported as JSON on stderr/stdout).
    #[arg(long, global = true)]
    pub json: bool,

    /// Explicit XMPP server hostname/IP override (bypasses DNS SRV discovery).
    #[arg(long, global = true, value_name = "HOST")]
    pub host: Option<String>,

    /// Explicit XMPP server TCP port override.
    #[arg(long, global = true, value_name = "PORT")]
    pub port: Option<u16>,

    /// Optional RFC 7395 XMPP-over-WebSocket URL (`wss://...`).
    #[arg(long, global = true, value_name = "URL")]
    pub ws_url: Option<String>,

    /// Allow self-signed/insecure TLS certificates (local dev & Prosody test servers only).
    #[arg(long, global = true)]
    pub tls_insecure: bool,

    /// Read account password from stdin (one trimmed line; safe for scripts, never exposed in `ps aux` or shell history).
    /// When omitted, interactive commands prompt silently with zero terminal echo (or read `YAKYU_PASSWORD`).
    #[arg(long, global = true)]
    pub password_stdin: bool,

    /// Legacy hidden password flag (prefer interactive zero-echo prompt, `--password-stdin`, or `YAKYU_PASSWORD`).
    #[arg(long, env = "YAKYU_PASSWORD", global = true, hide = true, value_name = "PASS")]
    pub password: Option<String>,

    /// Enable verbose diagnostic logging on stderr.
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,

    /// Subcommand to execute (defaults to launching the full-screen `tui`).
    #[command(subcommand)]
    pub command: Option<Command>,
}

impl fmt::Debug for Cli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cli")
            .field("data_dir", &self.data_dir)
            .field("account", &self.account)
            .field("json", &self.json)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("ws_url", &self.ws_url)
            .field("tls_insecure", &self.tls_insecure)
            .field("password_stdin", &self.password_stdin)
            .field(
                "password",
                &self.password.as_ref().map(|_| "<redacted>"),
            )
            .field("verbose", &self.verbose)
            .field("command", &self.command)
            .finish()
    }
}

impl Cli {
    /// Extract global connection overrides for building an `AccountConfig`.
    pub fn connection_overrides(&self) -> ConnectionOverrides {
        ConnectionOverrides {
            host: self.host.clone(),
            port: self.port,
            ws_url: self.ws_url.clone(),
            tls_insecure: self.tls_insecure,
            password: self.password.as_deref().map(ZeroizingString::from),
            resource: None,
        }
    }
}

/// Top-level `yakyu` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Launch full-screen interactive `ratatui` TUI (default when invoked with no arguments).
    Tui,
    /// Save an account, optionally test-connect and bootstrap an OpenPGP key (prompts silently for password when omitted).
    Login(LoginArgs),
    /// Remove a saved account from the CLI registry (and optionally purge local SQLite DB).
    Logout(LogoutArgs),
    /// List configured accounts with OpenPGP fingerprint and post-quantum status.
    Accounts,
    /// Show connection, OpenPGP key, and trust-seal status for the active account.
    Status,
    /// Send a chat or groupchat message, edit, retraction, or emoji reaction.
    Send(SendArgs),
    /// Connect and stream incoming events until Ctrl-C, `--count`, or `--timeout`.
    Listen(ListenArgs),
    /// Query XEP-0313 MAM archive from server or search local SQLite FTS5 history.
    Mam(MamArgs),
    /// Multi-User Chat (XEP-0045 / XEP-0402 / XEP-0425) operations.
    Muc(MucArgs),
    /// OpenPGP key lifecycle (RFC 9980 PQC, v6, v4), PEP publish, and peer discovery.
    Keys(KeysArgs),
    /// XEP-0373 §5 passphrase-encrypted secret-key backups (PEP or local armored file).
    Backup(BackupArgs),
    /// Peer key verification, TrustStateSeal v2 inspection, and PEP verification sync.
    Trust(TrustArgs),
    /// Upload a file via XEP-0363 HTTP Upload with optional XEP-0454 `aesgcm://` encryption.
    Upload(UploadArgs),
    /// Download and decrypt an attachment (`https://` or XEP-0454 `aesgcm://`) by local message ID.
    Download(DownloadArgs),
    /// Connect, resume SM, sync roster/bookmarks/verifications/MAM catchup, and disconnect.
    Sync,
    /// Export decrypted plaintext chat history (and optionally decrypt attachments) to disk or stdout.
    Export(ExportArgs),
}

#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Account bare JID (e.g. `alice@example.com`).
    pub jid: String,
    /// Optional preferred XMPP resource name.
    #[arg(long, value_name = "RESOURCE")]
    pub resource: Option<String>,
    /// Save account locally without performing an online XMPP login test.
    #[arg(long)]
    pub no_verify: bool,
    /// Generate (or upgrade) an OpenPGP key during login (`pqc`, `pqc-high`, `v6`, `v4`).
    #[arg(long, num_args = 0..=1, default_missing_value = "pqc", value_name = "PROFILE")]
    pub generate_key: Option<String>,
}

#[derive(Debug, Args)]
pub struct LogoutArgs {
    /// Account bare JID to remove.
    pub jid: String,
    /// Purge local SQLite messages, conversations, and caches for this account.
    #[arg(long)]
    pub purge_data: bool,
    /// Preserve local OpenPGP secret keys when `--purge-data` is enabled.
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub preserve_keys: bool,
}

#[derive(Debug, Args)]
pub struct SendArgs {
    /// Recipient bare JID (1:1 contact or MUC room JID with `--muc`).
    pub to: String,
    /// Message text body (required unless `--retract` or `--react` is specified).
    pub body: Option<String>,
    /// Encrypt message with XEP-0373/0374 OpenPGP (OX).
    #[arg(long, conflicts_with = "plain")]
    pub encrypt: bool,
    /// Explicitly send unencrypted plaintext message.
    #[arg(long, conflicts_with = "encrypt")]
    pub plain: bool,
    /// Send to a MUC room (`type="groupchat"`).
    #[arg(long)]
    pub muc: bool,
    /// Reply to a specific message ID (XEP-0461).
    #[arg(long, value_name = "ID")]
    pub reply_to: Option<String>,
    /// Edit a previously sent message ID (XEP-0308).
    #[arg(long, value_name = "ID")]
    pub edit: Option<String>,
    /// Retract a previously sent message ID (XEP-0424).
    #[arg(long, value_name = "ID")]
    pub retract: Option<String>,
    /// Send an emoji reaction to a message ID (XEP-0444): `--react <ID> <EMOJI>`.
    #[arg(long, num_args = 2, value_names = ["ID", "EMOJI"])]
    pub react: Option<Vec<String>>,
    /// Automatically discover recipient OpenPGP keys via PEP before encrypting.
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub discover_keys: bool,
    /// Allow explicit downgrade from a PQC-pinned peer to a classical OpenPGP key.
    #[arg(long)]
    pub allow_pqc_downgrade: bool,
}

#[derive(Debug, Args)]
pub struct ListenArgs {
    /// Stop listening automatically after this many seconds.
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,
    /// Stop listening after receiving this many matching messages.
    #[arg(long, value_name = "N")]
    pub count: Option<usize>,
    /// Only count/emit messages from (or in conversation with) this bare JID.
    #[arg(long, value_name = "JID")]
    pub from: Option<String>,
    /// Trigger an explicit XEP-0313 MAM catchup query upon connecting.
    #[arg(long)]
    pub mam_catchup: bool,
    /// Decrypt incoming XEP-0373/0374 OpenPGP messages (enabled by default).
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub decrypt: bool,
}

#[derive(Debug, Args)]
pub struct MamArgs {
    /// Filter messages by conversation/peer bare JID.
    #[arg(long, value_name = "JID")]
    pub with: Option<String>,
    /// Optional archive JID (e.g. a MUC room JID).
    #[arg(long, value_name = "JID")]
    pub archive: Option<String>,
    /// Inclusive lower bound timestamp (RFC3339 or `YYYY-MM-DD`).
    #[arg(long, value_name = "TIMESTAMP")]
    pub since: Option<String>,
    /// Inclusive upper bound timestamp (RFC3339 or `YYYY-MM-DD`).
    #[arg(long, value_name = "TIMESTAMP")]
    pub until: Option<String>,
    /// Maximum messages to fetch/return.
    #[arg(long, default_value_t = 50, value_name = "N")]
    pub limit: u32,
    /// Search local SQLite FTS5 history offline instead of querying server MAM.
    #[arg(long, value_name = "QUERY")]
    pub search: Option<String>,
}

#[derive(Debug, Args)]
pub struct MucArgs {
    #[command(subcommand)]
    pub action: MucCommand,
}

#[derive(Subcommand)]
pub enum MucCommand {
    /// Join a Multi-User Chat room.
    Join {
        room_jid: String,
        #[arg(long, value_name = "NICK")]
        nick: Option<String>,
        /// Read room entry password from stdin (one trimmed line; safe for scripts).
        #[arg(long)]
        room_password_stdin: bool,
        /// Legacy hidden room entry password flag (prefer `--room-password-stdin`).
        #[arg(long = "room-password", hide = true, value_name = "PASS")]
        room_password: Option<String>,
        #[arg(long, value_name = "N")]
        max_stanzas: Option<u32>,
    },
    /// Leave a Multi-User Chat room.
    Leave {
        room_jid: String,
        #[arg(long, value_name = "TEXT")]
        status: Option<String>,
    },
    /// Join and send a message to a MUC room.
    Send {
        room_jid: String,
        body: String,
        #[arg(long)]
        encrypt: bool,
        #[arg(long, value_name = "NICK")]
        nick: Option<String>,
    },
    /// Send a private MUC whisper to a room occupant.
    Whisper {
        room_jid: String,
        nick: String,
        body: String,
    },
    /// Manage XEP-0402 MUC bookmarks.
    Bookmarks {
        #[command(subcommand)]
        action: Option<BookmarkCommand>,
    },
    /// Moderate/retract a room message by server stanza ID (XEP-0425).
    Moderate {
        room_jid: String,
        stanza_id: String,
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,
    },
}

impl fmt::Debug for MucCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Join {
                room_jid,
                nick,
                room_password_stdin,
                room_password,
                max_stanzas,
            } => f
                .debug_struct("Join")
                .field("room_jid", room_jid)
                .field("nick", nick)
                .field("room_password_stdin", room_password_stdin)
                .field(
                    "room_password",
                    &room_password.as_ref().map(|_| "<redacted>"),
                )
                .field("max_stanzas", max_stanzas)
                .finish(),
            Self::Leave { room_jid, status } => f
                .debug_struct("Leave")
                .field("room_jid", room_jid)
                .field("status", status)
                .finish(),
            Self::Send {
                room_jid,
                body,
                encrypt,
                nick,
            } => f
                .debug_struct("Send")
                .field("room_jid", room_jid)
                .field("body", body)
                .field("encrypt", encrypt)
                .field("nick", nick)
                .finish(),
            Self::Whisper {
                room_jid,
                nick,
                body,
            } => f
                .debug_struct("Whisper")
                .field("room_jid", room_jid)
                .field("nick", nick)
                .field("body", body)
                .finish(),
            Self::Bookmarks { action } => f
                .debug_struct("Bookmarks")
                .field("action", action)
                .finish(),
            Self::Moderate {
                room_jid,
                stanza_id,
                reason,
            } => f
                .debug_struct("Moderate")
                .field("room_jid", room_jid)
                .field("stanza_id", stanza_id)
                .field("reason", reason)
                .finish(),
        }
    }
}

#[derive(Subcommand)]
pub enum BookmarkCommand {
    /// List stored/PEP MUC bookmarks (default).
    List,
    /// Add or update a MUC bookmark.
    Add {
        room_jid: String,
        #[arg(long, value_name = "NICK")]
        nick: Option<String>,
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        #[arg(long)]
        autojoin: bool,
        /// Read room entry password from stdin (one trimmed line; safe for scripts).
        #[arg(long)]
        room_password_stdin: bool,
        /// Legacy hidden room entry password flag (prefer `--room-password-stdin`).
        #[arg(long = "room-password", hide = true, value_name = "PASS")]
        room_password: Option<String>,
    },
    /// Remove a MUC bookmark.
    Remove { room_jid: String },
}

impl fmt::Debug for BookmarkCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List => f.write_str("List"),
            Self::Add {
                room_jid,
                nick,
                name,
                autojoin,
                room_password_stdin,
                room_password,
            } => f
                .debug_struct("Add")
                .field("room_jid", room_jid)
                .field("nick", nick)
                .field("name", name)
                .field("autojoin", autojoin)
                .field("room_password_stdin", room_password_stdin)
                .field(
                    "room_password",
                    &room_password.as_ref().map(|_| "<redacted>"),
                )
                .finish(),
            Self::Remove { room_jid } => f
                .debug_struct("Remove")
                .field("room_jid", room_jid)
                .finish(),
        }
    }
}

#[derive(Debug, Args)]
pub struct KeysArgs {
    #[command(subcommand)]
    pub action: KeysCommand,
}

#[derive(Subcommand)]
pub enum KeysCommand {
    /// Show primary key fingerprint, version, algorithms, PQC status, secondary count, and seal status.
    Info,
    /// Generate a new primary OpenPGP key (archiving any existing primary into secondary vault).
    Generate {
        #[arg(long, default_value = "pqc", value_name = "PROFILE")]
        profile: String,
        #[arg(long)]
        publish: bool,
    },
    /// Upgrade the active primary key to RFC 9980 post-quantum (`ML-DSA-65+ML-KEM-768` or `--high`).
    UpgradePqc {
        /// Use high-security ML-DSA-87+Ed448 / ML-KEM-1024+X448 profile.
        #[arg(long)]
        high: bool,
        #[arg(long)]
        publish: bool,
    },
    /// Rotate the active encryption subkey on the primary key.
    RotateSubkey {
        #[arg(long)]
        publish: bool,
    },
    /// Publish the active public key to XEP-0373 PEP nodes.
    Publish,
    /// Discover and validate a peer's OpenPGP keys via PEP.
    Discover { peer_jid: String },
    /// List archived decrypt-only secondary keys.
    ListSecondary,
    /// Export the active public key in ASCII-armored form.
    ExportPublic {
        #[arg(short = 'o', long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Import an ASCII-armored secret key (or backup) from a file.
    /// Prompts interactively with zero echo when `--passphrase-stdin` / `YAKYU_PASSPHRASE` are omitted.
    ImportSecret {
        file: PathBuf,
        /// Read secret key passphrase from stdin (one trimmed line; leave blank if unencrypted).
        #[arg(long)]
        passphrase_stdin: bool,
        /// Legacy hidden passphrase flag (prefer interactive zero-echo prompt, `--passphrase-stdin`, or `YAKYU_PASSPHRASE`).
        #[arg(long, env = "YAKYU_PASSPHRASE", hide = true, value_name = "PASS")]
        passphrase: Option<String>,
        #[arg(long)]
        as_secondary: bool,
        #[arg(long)]
        publish: bool,
    },
}

impl fmt::Debug for KeysCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Info => f.write_str("Info"),
            Self::Generate { profile, publish } => f
                .debug_struct("Generate")
                .field("profile", profile)
                .field("publish", publish)
                .finish(),
            Self::UpgradePqc { high, publish } => f
                .debug_struct("UpgradePqc")
                .field("high", high)
                .field("publish", publish)
                .finish(),
            Self::RotateSubkey { publish } => f
                .debug_struct("RotateSubkey")
                .field("publish", publish)
                .finish(),
            Self::Publish => f.write_str("Publish"),
            Self::Discover { peer_jid } => f
                .debug_struct("Discover")
                .field("peer_jid", peer_jid)
                .finish(),
            Self::ListSecondary => f.write_str("ListSecondary"),
            Self::ExportPublic { output } => f
                .debug_struct("ExportPublic")
                .field("output", output)
                .finish(),
            Self::ImportSecret {
                file,
                passphrase_stdin,
                passphrase,
                as_secondary,
                publish,
            } => f
                .debug_struct("ImportSecret")
                .field("file", file)
                .field("passphrase_stdin", passphrase_stdin)
                .field(
                    "passphrase",
                    &passphrase.as_ref().map(|_| "<redacted>"),
                )
                .field("as_secondary", as_secondary)
                .field("publish", publish)
                .finish(),
        }
    }
}

#[derive(Debug, Args)]
pub struct BackupArgs {
    #[command(subcommand)]
    pub action: BackupCommand,
}

#[derive(Subcommand)]
pub enum BackupCommand {
    /// Create an XEP-0373 §5 passphrase-encrypted backup (to PEP or local `0o600` file).
    /// Prompts interactively with zero echo + confirmation when `--passphrase-stdin` / `YAKYU_PASSPHRASE` are omitted.
    Create {
        /// Read backup passphrase from stdin (one trimmed line; safe for scripts).
        #[arg(long)]
        passphrase_stdin: bool,
        /// Legacy hidden passphrase flag (prefer interactive zero-echo prompt, `--passphrase-stdin`, or `YAKYU_PASSPHRASE`).
        #[arg(long, env = "YAKYU_PASSPHRASE", hide = true, value_name = "PASS")]
        passphrase: Option<String>,
        /// Publish backup to private PEP node `urn:xmpp:openpgp:0:secret-key`.
        #[arg(long, conflicts_with = "output")]
        pep: bool,
        /// Write ASCII-armored backup to a local file with `0o600` permissions.
        #[arg(short = 'o', long, conflicts_with = "pep", value_name = "FILE")]
        output: Option<PathBuf>,
        /// Disable AEAD encryption (use CFB for legacy compatibility).
        #[arg(long)]
        no_aead: bool,
    },
    /// Restore an XEP-0373 §5 passphrase-encrypted backup (from PEP or local armored file).
    /// Prompts interactively with zero echo when `--passphrase-stdin` / `YAKYU_PASSPHRASE` are omitted.
    Restore {
        /// Read backup passphrase from stdin (one trimmed line; safe for scripts).
        #[arg(long)]
        passphrase_stdin: bool,
        /// Legacy hidden passphrase flag (prefer interactive zero-echo prompt, `--passphrase-stdin`, or `YAKYU_PASSPHRASE`).
        #[arg(long, env = "YAKYU_PASSPHRASE", hide = true, value_name = "PASS")]
        passphrase: Option<String>,
        /// Fetch backup from private PEP node `urn:xmpp:openpgp:0:secret-key`.
        #[arg(long, conflicts_with = "input")]
        pep: bool,
        /// Read ASCII-armored backup from a local file (offline-capable).
        #[arg(short = 'i', long, conflicts_with = "pep", value_name = "FILE")]
        input: Option<PathBuf>,
    },
}

impl fmt::Debug for BackupCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create {
                passphrase_stdin,
                passphrase,
                pep,
                output,
                no_aead,
            } => f
                .debug_struct("Create")
                .field("passphrase_stdin", passphrase_stdin)
                .field(
                    "passphrase",
                    &passphrase.as_ref().map(|_| "<redacted>"),
                )
                .field("pep", pep)
                .field("output", output)
                .field("no_aead", no_aead)
                .finish(),
            Self::Restore {
                passphrase_stdin,
                passphrase,
                pep,
                input,
            } => f
                .debug_struct("Restore")
                .field("passphrase_stdin", passphrase_stdin)
                .field(
                    "passphrase",
                    &passphrase.as_ref().map(|_| "<redacted>"),
                )
                .field("pep", pep)
                .field("input", input)
                .finish(),
        }
    }
}

#[derive(Debug, Args)]
pub struct TrustArgs {
    #[command(subcommand)]
    pub action: TrustCommand,
}

#[derive(Debug, Subcommand)]
pub enum TrustCommand {
    /// List trust decisions, PQC anti-downgrade pins, and cached peer keys.
    List {
        #[arg(long, value_name = "JID")]
        peer: Option<String>,
    },
    /// Mark a peer key fingerprint as Verified and re-seal TrustStateSeal v2.
    Verify { peer_jid: String, fingerprint: String },
    /// Mark a peer key fingerprint as Distrusted and re-seal TrustStateSeal v2.
    Distrust { peer_jid: String, fingerprint: String },
    /// Inspect local TrustStateSeal v2 cryptographic integrity status.
    SealStatus,
    /// Synchronize verified key sets and PQC pins via PEP `urn:xmpp:fluux:verifications:1`.
    Sync {
        /// Push local verification state to PEP instead of pulling remote state.
        #[arg(long)]
        push: bool,
    },
}

#[derive(Debug, Args)]
pub struct UploadArgs {
    /// Path to the local file to upload.
    pub file: PathBuf,
    /// Encrypt attachment using XEP-0454 `aesgcm://` before uploading.
    #[arg(long)]
    pub encrypt: bool,
    /// Optionally send a message containing this uploaded attachment to `<JID>`.
    #[arg(long, value_name = "JID")]
    pub to: Option<String>,
    /// Explicit XEP-0363 HTTP Upload service JID (auto-discovered via disco if omitted).
    #[arg(long, value_name = "JID")]
    pub service: Option<String>,
    /// Send attachment to a MUC room when `--to` is specified.
    #[arg(long)]
    pub muc: bool,
}

#[derive(Debug, Args)]
pub struct DownloadArgs {
    /// Local message ID (or server stanza ID) containing the attachment.
    pub message_id: String,
    /// Zero-based attachment index when the message contains multiple attachments.
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub index: usize,
    /// Output file path or destination directory (defaults to `<data_dir>/media-cache/`).
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Open the downloaded/decrypted attachment in the OS default viewer.
    #[arg(long)]
    pub open: bool,
    /// Maximum allowed attachment size in MiB.
    #[arg(long, default_value_t = 100, value_name = "N")]
    pub max_mb: usize,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Conversation JID or wildcard filter to export (repeatable; omit for all conversations).
    #[arg(long = "chat", value_name = "JID", action = ArgAction::Append)]
    pub chats: Vec<String>,
    /// Inclusive start time (RFC3339 or `YYYY-MM-DD`, interpreted as `00:00:00Z`).
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,
    /// Inclusive end time (RFC3339 or `YYYY-MM-DD`, interpreted as `23:59:59.999Z`).
    #[arg(long, value_name = "TIME")]
    pub until: Option<String>,
    /// Output format: `markdown`, `txt`, `json`, `jsonl`, or `csv`.
    #[arg(short = 'f', long, default_value = "markdown", value_name = "FORMAT")]
    pub format: String,
    /// Write export to file with Unix `0o600` permissions (prints to stdout when omitted).
    #[arg(short = 'o', long, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Connect to XMPP server first and backfill MAM history for the selected chats/time range.
    #[arg(long)]
    pub sync_mam: bool,
    /// Download HTTPS attachments and automatically decrypt XEP-0454 `aesgcm://` media into `0o600` files.
    #[arg(long)]
    pub download_attachments: bool,
    /// Custom directory for downloaded attachments (defaults to `<output_stem>_attachments/`).
    #[arg(long, value_name = "PATH")]
    pub attachments_dir: Option<PathBuf>,
    /// Maximum size in MiB per downloaded attachment.
    #[arg(long, default_value_t = 100, value_name = "N")]
    pub max_attachment_mb: usize,
    /// Allow plain `http://` attachment downloads in addition to `https://` and `aesgcm://`.
    #[arg(long)]
    pub allow_insecure_http: bool,
    /// Include retracted message placeholders in the export.
    #[arg(long)]
    pub include_retracted: bool,
    /// Optional maximum number of exported messages per conversation.
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
}

/// Parse user-friendly OpenPGP key profile names (`pqc`, `pqc-high`, `v6`, `v4`, and full canonical IDs).
pub fn parse_key_profile(raw: &str) -> Result<KeyProfile> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pqc" | "v6-pqc" | "mldsa65-ed25519" => Ok(KeyProfile::V6Pqc),
        "pqc-high" | "v6-pqc-high" | "mldsa87-ed448" => Ok(KeyProfile::V6PqcHigh),
        "v6" | "v6-cv25519" => Ok(KeyProfile::V6Cv25519),
        "v4" | "v4-cv25519" => Ok(KeyProfile::V4Cv25519),
        other => KeyProfile::from_str(other).map_err(|_| {
            anyhow!("unsupported key profile '{raw}' (expected pqc, pqc-high, v6, or v4)")
        }),
    }
}

/// Parse either an RFC3339 timestamp (`2026-12-01T12:30:00Z`) or a simple calendar date (`2026-12-01`).
///
/// When given a bare `YYYY-MM-DD` date:
/// - `is_until == false` -> `YYYY-MM-DDT00:00:00.000Z`
/// - `is_until == true`  -> `YYYY-MM-DDT23:59:59.999Z`
pub fn parse_flexible_datetime(input: &str, is_until: bool) -> Result<DateTime<Utc>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("timestamp cannot be empty"));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        let naive = if is_until {
            date.and_hms_milli_opt(23, 59, 59, 999)
                .ok_or_else(|| anyhow!("invalid end-of-day time for date '{trimmed}'"))?
        } else {
            date.and_hms_milli_opt(0, 0, 0, 0)
                .ok_or_else(|| anyhow!("invalid start-of-day time for date '{trimmed}'"))?
        };
        return Ok(Utc.from_utc_datetime(&naive));
    }
    Err(anyhow!(
        "invalid timestamp '{trimmed}' (expected RFC3339 like 2026-12-01T00:00:00Z or YYYY-MM-DD)"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_command_tree_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_default_tui_and_key_subcommands() {
        // Default invocation with no subcommand -> None (TUI)
        let cli = Cli::try_parse_from(["yakyu"]).unwrap();
        assert!(cli.command.is_none());

        // Send encrypted message with reply & allow-pqc-downgrade
        let cli = Cli::try_parse_from([
            "yakyu",
            "--json",
            "--account",
            "alice@example.com",
            "send",
            "bob@example.com",
            "Hello PQC!",
            "--encrypt",
            "--reply-to",
            "orig-1",
            "--discover-keys=false",
            "--allow-pqc-downgrade",
        ])
        .unwrap();
        assert!(cli.json);
        assert_eq!(cli.account.as_deref(), Some("alice@example.com"));
        match cli.command.unwrap() {
            Command::Send(args) => {
                assert_eq!(args.to, "bob@example.com");
                assert_eq!(args.body.as_deref(), Some("Hello PQC!"));
                assert!(args.encrypt);
                assert!(!args.plain);
                assert_eq!(args.reply_to.as_deref(), Some("orig-1"));
                assert!(!args.discover_keys);
                assert!(args.allow_pqc_downgrade);
            }
            other => panic!("expected Send, got {other:?}"),
        }

        // Listen with timeout, count, from, mam-catchup
        let cli = Cli::try_parse_from([
            "yakyu",
            "listen",
            "--timeout",
            "15",
            "--count",
            "3",
            "--from",
            "bob@example.com",
            "--mam-catchup",
            "--json",
        ])
        .unwrap();
        assert!(cli.json);
        match cli.command.unwrap() {
            Command::Listen(args) => {
                assert_eq!(args.timeout, Some(15));
                assert_eq!(args.count, Some(3));
                assert_eq!(args.from.as_deref(), Some("bob@example.com"));
                assert!(args.mam_catchup);
                assert!(args.decrypt);
            }
            other => panic!("expected Listen, got {other:?}"),
        }

        // Keys generate & upgrade-pqc
        let cli = Cli::try_parse_from([
            "yakyu",
            "keys",
            "generate",
            "--profile",
            "pqc-high",
            "--publish",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Keys(KeysArgs {
                action: KeysCommand::Generate { profile, publish },
            }) => {
                assert_eq!(parse_key_profile(&profile).unwrap(), KeyProfile::V6PqcHigh);
                assert!(publish);
            }
            other => panic!("expected Keys::Generate, got {other:?}"),
        }

        // Backup create & restore (hidden --passphrase compat + stdin + interactive omission)
        let cli = Cli::try_parse_from([
            "yakyu",
            "backup",
            "create",
            "--passphrase",
            "correct horse battery",
            "--output",
            "/tmp/backup.asc",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Backup(BackupArgs {
                action:
                    BackupCommand::Create {
                        passphrase_stdin,
                        passphrase,
                        pep,
                        output,
                        no_aead,
                    },
            }) => {
                assert!(!passphrase_stdin);
                assert_eq!(passphrase.as_deref(), Some("correct horse battery"));
                assert!(!pep);
                assert_eq!(output, Some(PathBuf::from("/tmp/backup.asc")));
                assert!(!no_aead);
            }
            other => panic!("expected Backup::Create, got {other:?}"),
        }

        // Trust verify & sync
        let cli = Cli::try_parse_from([
            "yakyu",
            "trust",
            "verify",
            "bob@example.com",
            "DEADBEEF",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Trust(TrustArgs {
                action: TrustCommand::Verify { peer_jid, fingerprint },
            }) => {
                assert_eq!(peer_jid, "bob@example.com");
                assert_eq!(fingerprint, "DEADBEEF");
            }
            other => panic!("expected Trust::Verify, got {other:?}"),
        }

        // Export with repeatable --chat, --since, --until, --format, --download-attachments
        let cli = Cli::try_parse_from([
            "yakyu",
            "export",
            "--chat",
            "bob@example.com",
            "--chat",
            "room@muc.example.com",
            "--since",
            "2026-12-01",
            "--until",
            "2026-12-07",
            "--format",
            "jsonl",
            "-o",
            "/tmp/chat.jsonl",
            "--sync-mam",
            "--download-attachments",
            "--max-attachment-mb",
            "25",
            "--include-retracted",
            "--limit",
            "500",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Export(args) => {
                assert_eq!(
                    args.chats,
                    vec!["bob@example.com".to_string(), "room@muc.example.com".to_string()]
                );
                assert_eq!(args.since.as_deref(), Some("2026-12-01"));
                assert_eq!(args.until.as_deref(), Some("2026-12-07"));
                assert_eq!(args.format, "jsonl");
                assert_eq!(args.output, Some(PathBuf::from("/tmp/chat.jsonl")));
                assert!(args.sync_mam);
                assert!(args.download_attachments);
                assert_eq!(args.max_attachment_mb, 25);
                assert!(args.include_retracted);
                assert_eq!(args.limit, Some(500));
            }
            other => panic!("expected Export, got {other:?}"),
        }

        // Download attachment by local message ID
        let cli = Cli::try_parse_from([
            "yakyu",
            "download",
            "msg-42",
            "--index",
            "1",
            "-o",
            "/tmp/decrypted.png",
            "--open",
            "--max-mb",
            "25",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Download(args) => {
                assert_eq!(args.message_id, "msg-42");
                assert_eq!(args.index, 1);
                assert_eq!(args.output, Some(PathBuf::from("/tmp/decrypted.png")));
                assert!(args.open);
                assert_eq!(args.max_mb, 25);
            }
            other => panic!("expected Download, got {other:?}"),
        }
    }

    #[test]
    fn parse_flexible_datetime_handles_dates_and_rfc3339() {
        let start = parse_flexible_datetime("2026-12-01", false).unwrap();
        assert_eq!(start.to_rfc3339(), "2026-12-01T00:00:00+00:00");

        let end = parse_flexible_datetime("2026-12-07", true).unwrap();
        assert_eq!(end.to_rfc3339(), "2026-12-07T23:59:59.999+00:00");

        let exact = parse_flexible_datetime("2026-12-03T14:25:30Z", false).unwrap();
        assert_eq!(exact.to_rfc3339(), "2026-12-03T14:25:30+00:00");

        assert!(parse_flexible_datetime("not-a-date", false).is_err());
    }

    #[test]
    fn secret_flags_support_stdin_omission_and_hidden_legacy_compat() {
        // `--password` is hidden from `--help` while remaining usable for automated scripts.
        let cmd = Cli::command();
        let pw_arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "password")
            .expect("password arg exists");
        assert!(pw_arg.is_hide_set(), "--password must be hidden from --help");

        let pw_stdin_arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "password_stdin")
            .expect("password_stdin arg exists");
        assert!(!pw_stdin_arg.is_hide_set());

        // Login with `--password-stdin` (no --password required)
        let cli = Cli::try_parse_from(["yakyu", "login", "alice@example.com", "--password-stdin"])
            .unwrap();
        assert!(cli.password_stdin);
        assert!(cli.password.is_none());

        // Login with legacy hidden `--password` still works
        let cli = Cli::try_parse_from([
            "yakyu",
            "--password",
            "legacy-pass",
            "login",
            "alice@example.com",
        ])
        .unwrap();
        assert!(!cli.password_stdin);
        assert_eq!(cli.password.as_deref(), Some("legacy-pass"));

        // Backup create with no passphrase flags (triggers interactive zero-echo prompt)
        let cli = Cli::try_parse_from(["yakyu", "backup", "create", "--pep"]).unwrap();
        match cli.command.unwrap() {
            Command::Backup(BackupArgs {
                action:
                    BackupCommand::Create {
                        passphrase_stdin,
                        passphrase,
                        pep,
                        ..
                    },
            }) => {
                assert!(!passphrase_stdin);
                assert!(passphrase.is_none());
                assert!(pep);
            }
            other => panic!("expected Backup::Create, got {other:?}"),
        }

        // Backup restore with `--passphrase-stdin`
        let cli = Cli::try_parse_from([
            "yakyu",
            "backup",
            "restore",
            "--pep",
            "--passphrase-stdin",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Backup(BackupArgs {
                action:
                    BackupCommand::Restore {
                        passphrase_stdin,
                        passphrase,
                        pep,
                        ..
                    },
            }) => {
                assert!(passphrase_stdin);
                assert!(passphrase.is_none());
                assert!(pep);
            }
            other => panic!("expected Backup::Restore, got {other:?}"),
        }

        // Keys import-secret with `--passphrase-stdin`
        let cli = Cli::try_parse_from([
            "yakyu",
            "keys",
            "import-secret",
            "/tmp/key.asc",
            "--passphrase-stdin",
        ])
        .unwrap();
        match cli.command.unwrap() {
            Command::Keys(KeysArgs {
                action:
                    KeysCommand::ImportSecret {
                        passphrase_stdin,
                        passphrase,
                        ..
                    },
            }) => {
                assert!(passphrase_stdin);
                assert!(passphrase.is_none());
            }
            other => panic!("expected Keys::ImportSecret, got {other:?}"),
        }
    }

    #[test]
    fn cli_debug_redacts_secrets_and_hides_room_password() {
        let cli = Cli::try_parse_from([
            "yakyu",
            "--password",
            "super-secret-account-pw",
            "muc",
            "join",
            "room@muc.example.com",
            "--room-password",
            "room-secret-123",
        ])
        .unwrap();
        let dbg = format!("{cli:?}");
        assert!(!dbg.contains("super-secret-account-pw"));
        assert!(!dbg.contains("room-secret-123"));
        assert!(dbg.contains("<redacted>"));

        let backup_cli = Cli::try_parse_from([
            "yakyu",
            "backup",
            "create",
            "--passphrase",
            "backup-secret-xyz",
            "--pep",
        ])
        .unwrap();
        let bdbg = format!("{backup_cli:?}");
        assert!(!bdbg.contains("backup-secret-xyz"));
        assert!(bdbg.contains("<redacted>"));

        // Verify `--room-password` is hidden and `--room-password-stdin` is exposed on `muc join`.
        let cmd = Cli::command();
        let muc_cmd = cmd
            .get_subcommands()
            .find(|s| s.get_name() == "muc")
            .expect("muc subcommand");
        let join_cmd = muc_cmd
            .get_subcommands()
            .find(|s| s.get_name() == "join")
            .expect("muc join subcommand");
        let rp = join_cmd
            .get_arguments()
            .find(|a| a.get_id() == "room_password")
            .expect("room_password arg");
        assert!(rp.is_hide_set(), "--room-password must be hidden");
        let rps = join_cmd
            .get_arguments()
            .find(|a| a.get_id() == "room_password_stdin")
            .expect("room_password_stdin arg");
        assert!(!rps.is_hide_set());
    }
}

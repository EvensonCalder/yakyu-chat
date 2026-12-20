// @scope.file yakyu_core.protocol
// @hash sha256:d6e143b43f1a13a6
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_openpgp.lib sha256:1928cdde3cda95a4
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_xmpp.stanza.iq sha256:b501f0e2eb86c04d
// @ref default yakyu_xmpp.stanza.message sha256:094a1e946b4b13e3
// @ref default yakyu_xmpp.stanza.muc sha256:3e589319cf9021b9
// Canonical serde-serializable bridge protocol (`CoreCommand`, `CoreEvent`, `UiSnapshot`, `AccountConfig`) shared identically across yakyu-cli, yakyu-core-wasm, and Tauri desktop/mobile frontends.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use yakyu_openpgp::{
    KeyDecision, KeyProfile, KeyStanding, PublicKeyInfo, SecondaryKeyInfo, TrustStateVerdict,
};
use yakyu_store::{
    AttachmentRecord, ConversationKind, ConversationRecord, ForwardedCopyRecord,
    MessageRecord, MessageReferenceRecord, MucBookmarkRecord, ReadMarkerRecord,
    RosterEntry,
};
use yakyu_xmpp::stanza::iq::{PresenceShow, PresenceType};
use yakyu_xmpp::stanza::message::{ChatState, ReplyTo};
use yakyu_xmpp::stanza::muc::{MucAffiliation, MucHat, MucRole};
pub use yakyu_xmpp::transport::{ConnectionSecurityReport, TlsAlgorithmInfo, TlsObsoleteWarning};

/// Preferred transport negotiation strategy for an account connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccountTransportMode {
    /// Auto-discover via DNS SRV on native (`_xmpps-client._tcp` then `_xmpp-client._tcp`), or WebSocket on WASM.
    #[default]
    Auto,
    /// Force XEP-0368 Direct TLS (default port 5223).
    DirectTls,
    /// Force RFC 6120 STARTTLS (default port 5222).
    StartTls,
    /// Force RFC 7395 XMPP over WebSocket (`ws_url`).
    WebSocket,
}

/// Account connection and local storage configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountConfig {
    /// Bare account JID (e.g. `alice@example.com`).
    pub jid: String,
    /// Account password (optional when authenticating with a persisted XEP-0484 FAST token).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Optional explicit server hostname override (bypasses DNS SRV lookup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_override: Option<String>,
    /// Optional explicit TCP port override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_override: Option<u16>,
    /// Optional RFC 7395 WebSocket endpoint URL (`wss://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_url: Option<String>,
    /// Optional preferred XMPP resource name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Transport selection mode.
    #[serde(default)]
    pub transport_mode: AccountTransportMode,
    /// Allow self-signed / insecure TLS certificates (local dev & test servers only).
    #[serde(default)]
    pub tls_insecure: bool,
    /// Automatically connect when the account is added to the runtime.
    #[serde(default)]
    pub auto_connect: bool,
    /// Optional per-account data directory override (native SQLite + OpenPGP key files).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    /// Optional OpenPGP key unlock / backup passphrase hint (never logged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    /// Optional migrated XEP-0484 FAST token (e.g. from legacy Web `localStorage`, never logged).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_token: Option<String>,
    /// Optional ISO-8601 expiry timestamp paired with `fast_token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_token_expiry: Option<String>,
    /// Optional XEP-0388 SASL2 `<user-agent id="..."/>` UUID bound to `fast_token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent_id: Option<String>,
    /// Optional per-account minimum TLS security level (`0` = none, `1` = TLS 1.2+, `2` = TLS 1.3, `3` = Hybrid PQ TLS 1.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_security_level: Option<u8>,
}

impl std::fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountConfig")
            .field("jid", &self.jid)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("host_override", &self.host_override)
            .field("port_override", &self.port_override)
            .field("ws_url", &self.ws_url)
            .field("resource", &self.resource)
            .field("transport_mode", &self.transport_mode)
            .field("tls_insecure", &self.tls_insecure)
            .field("auto_connect", &self.auto_connect)
            .field("data_dir", &self.data_dir)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "fast_token",
                &self.fast_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("fast_token_expiry", &self.fast_token_expiry)
            .field("user_agent_id", &self.user_agent_id)
            .field("min_security_level", &self.min_security_level)
            .finish()
    }
}

impl AccountConfig {
    /// Construct a minimal account configuration with sensible defaults.
    pub fn new(jid: impl Into<String>, password: Option<String>) -> Self {
        Self {
            jid: jid.into(),
            password,
            host_override: None,
            port_override: None,
            ws_url: None,
            resource: None,
            transport_mode: AccountTransportMode::Auto,
            tls_insecure: false,
            auto_connect: false,
            data_dir: None,
            passphrase: None,
            fast_token: None,
            fast_token_expiry: None,
            user_agent_id: None,
            min_security_level: None,
        }
    }
}

/// Live connection lifecycle state for a single XMPP account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "detail", rename_all = "camelCase")]
pub enum ConnectionStatus {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error(String),
}

/// User-facing trust decision action for a peer OpenPGP key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TrustAction {
    Verified,
    Distrusted,
    Tofu,
}

impl From<TrustAction> for KeyDecision {
    fn from(action: TrustAction) -> Self {
        match action {
            TrustAction::Verified => KeyDecision::Verified,
            TrustAction::Distrusted => KeyDecision::Untrusted,
            TrustAction::Tofu => KeyDecision::Tofu,
        }
    }
}

/// Destination for XEP-0373 §5 passphrase-encrypted OpenPGP secret-key backups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BackupDestination {
    /// Publish to the private PEP node `urn:xmpp:openpgp:0:secret-key`.
    #[default]
    Pep,
    /// Return the ASCII-armored backup string directly without publishing.
    Armored,
}

/// Source for restoring an XEP-0373 §5 OpenPGP secret-key backup.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BackupSource {
    /// Fetch from the account's private PEP node `urn:xmpp:openpgp:0:secret-key`.
    Pep,
    /// Restore from a caller-supplied ASCII-armored backup message.
    Armored { armored: String },
}

impl std::fmt::Debug for BackupSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pep => write!(f, "BackupSource::Pep"),
            Self::Armored { .. } => f
                .debug_struct("BackupSource::Armored")
                .field("armored", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Conflict detected between the local primary OpenPGP key and keys published on own PEP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnKeyConflictInfo {
    /// Conflict classification: `"primary-mismatch"` or `"subkey-mismatch"`.
    pub kind: String,
    pub local_fingerprint: String,
    pub published_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_date: Option<String>,
}

/// Public OpenPGP key, secondary vault, and trust-seal summary for an account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenPgpAccountStatus {
    pub has_key: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_key: Option<PublicKeyInfo>,
    pub secondary_keys: Vec<SecondaryKeyInfo>,
    pub trust_verdict: TrustStateVerdict,
    pub published_on_server: bool,
    pub pqc_pinned_peers: Vec<String>,
    #[serde(default)]
    pub is_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_key_conflict: Option<OwnKeyConflictInfo>,
    #[serde(default)]
    pub keychain_backed: bool,
    #[serde(default)]
    pub recovery_needed: bool,
}

/// UI-ready summary of a discovered peer OpenPGP certificate and its derived trust standing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerKeySummary {
    pub peer_jid: String,
    pub fingerprint: String,
    pub is_active: bool,
    pub is_post_quantum: bool,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub standing: KeyStanding,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_armored: Option<String>,
}

/// Per-resource online presence state tracked for roster contacts and own sibling resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContactResourcePresence {
    pub resource: String,
    pub presence_type: PresenceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show: Option<PresenceShow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_interaction: Option<String>,
}

/// Live MUC occupant state tracked per room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MucOccupant {
    pub room_jid: String,
    pub nick: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affiliation: Option<MucAffiliation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<MucRole>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub real_jid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occupant_id: Option<String>,
    pub hats: Vec<MucHat>,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_hash: Option<String>,
}

/// Pending incoming MUC room invitation (XEP-0045 mediated or XEP-0249 direct).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MucInvitationRecord {
    pub room_jid: String,
    pub from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub is_quick_chat: bool,
}

/// Enriched conversation metadata combining persisted store state with live E2EE/MUC indicators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationSummary {
    #[serde(flatten)]
    pub record: ConversationRecord,
    pub is_pqc_pinned: bool,
    pub peer_has_pqc: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub occupant_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_level: Option<String>,
    #[serde(default)]
    pub forced_plaintext: bool,
}

/// OS / desktop notification payload emitted on new incoming unread messages (including headless background mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationPayload {
    pub account_jid: String,
    pub conversation_jid: String,
    #[serde(default)]
    pub conversation_kind: ConversationKind,
    pub message_id: String,
    pub title: String,
    pub body: String,
    pub sender: String,
    pub is_encrypted: bool,
    pub is_pqc: bool,
    pub unread_total: u32,
    pub timestamp_ms: i64,
}

/// Redacted XEP-0484 FAST token snapshot exported on Web/WASM so browser
/// `AccountRuntimeRegistry` cold-start recovery mirrors rotated tokens into `localStorage`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastTokenSnapshot {
    pub mechanism: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent_id: Option<String>,
}

impl std::fmt::Debug for FastTokenSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastTokenSnapshot")
            .field("mechanism", &self.mechanism)
            .field("token", &"[REDACTED]")
            .field("expiry", &self.expiry)
            .field("user_agent_id", &self.user_agent_id)
            .finish()
    }
}

/// Complete serializable hydration state for one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSnapshot {
    pub account_jid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_jid: Option<String>,
    pub status: ConnectionStatus,
    pub conversations: Vec<ConversationSummary>,
    pub recent_messages: BTreeMap<String, Vec<MessageRecord>>,
    pub roster: Vec<RosterEntry>,
    pub bookmarks: Vec<MucBookmarkRecord>,
    pub blocked_jids: Vec<String>,
    pub openpgp: OpenPgpAccountStatus,
    pub peer_keys: BTreeMap<String, Vec<PeerKeySummary>>,
    pub unread_total: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_nickname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_avatar_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_presence_show: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_presence_status: Option<String>,
    #[serde(default)]
    pub server_features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_service_jid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_max_file_size: Option<u64>,
    #[serde(default)]
    pub upload_supports_retention: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub muc_service_jid: Option<String>,
    #[serde(default)]
    pub occupants_by_room: BTreeMap<String, Vec<MucOccupant>>,
    #[serde(default)]
    pub joined_mucs: BTreeMap<String, String>,
    #[serde(default)]
    pub joining_mucs: Vec<String>,
    #[serde(default)]
    pub contact_presences: BTreeMap<String, Vec<ContactResourcePresence>>,
    #[serde(default)]
    pub own_resources: Vec<ContactResourcePresence>,
    #[serde(default)]
    pub read_markers: BTreeMap<String, String>,
    #[serde(default)]
    pub pending_subscriptions: Vec<String>,
    #[serde(default)]
    pub pending_invitations: Vec<MucInvitationRecord>,
    #[serde(default)]
    pub ignored_users: Vec<String>,
    /// Populated on Web/WASM so browser `localStorage` mirrors rotated XEP-0484 FAST tokens
    /// across tab closes and reloads. Always `None` on native desktop/CLI targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_token: Option<FastTokenSnapshot>,
    /// Live transport TLS security level report matching `@fluux/sdk`'s `ConnectionSecurity`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_security: Option<ConnectionSecurityReport>,
}

/// Complete multi-account UI hydration snapshot enabling instant WebView / TUI rehydration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UiSnapshot {
    pub generated_at_ms: i64,
    pub accounts: Vec<AccountSnapshot>,
    pub unread_total: u32,
}

/// Saved message item returned by `ListSavedMessages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedMessageItem {
    pub item_id: String,
    pub stamp: String,
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub body: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub encrypted: bool,
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stanza_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occupant_id: Option<String>,
    #[serde(default)]
    pub unverified: bool,
}

/// Pinned conversation entry serialized across the bridge (`urn:xmpp:fluux:pinned-conversations:0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedConversationItem {
    pub jid: String,
    #[serde(rename = "type")]
    pub kind: String,
}

/// Result returned by `UploadFile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadFileResult {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aesgcm_url: Option<String>,
    pub filename: String,
    pub media_type: String,
    pub size: u64,
    pub encrypted: bool,
    /// On WASM (where HTTP PUT is executed by the Web Worker's `fetch`), contains the PUT slot URL and headers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_put_url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_put_headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_payload_base64: Option<String>,
}

/// Canonical command enum dispatched from Tauri IPC, WASM Web Worker RPC, or `yakyu-cli`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CoreCommand {
    // --- Account lifecycle ---
    AddAccount {
        config: AccountConfig,
    },
    RemoveAccount {
        account_jid: String,
        #[serde(default)]
        purge_data: bool,
        #[serde(default = "default_true")]
        preserve_openpgp_keys: bool,
        #[serde(default)]
        invalidate_fast_token: bool,
    },
    Connect {
        account_jid: String,
        /// Ephemeral single-use native certificate approval challenge (never persisted).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_approval: Option<String>,
    },
    Disconnect {
        account_jid: String,
        #[serde(default)]
        invalidate_fast_token: bool,
    },
    SetPresence {
        account_jid: String,
        #[serde(default)]
        show: Option<PresenceShow>,
        #[serde(default)]
        status: Option<String>,
        #[serde(default)]
        priority: Option<i8>,
    },
    SetCsi {
        account_jid: String,
        active: bool,
    },
    VerifyConnection {
        account_jid: String,
        #[serde(default)]
        force_ping: bool,
    },
    SetRawStanzaCapture {
        account_jid: String,
        enabled: bool,
    },
    GetSnapshot {
        #[serde(default)]
        account_jid: Option<String>,
        #[serde(default)]
        recent_messages_limit: Option<usize>,
    },
    ListAccounts,

    // --- Messaging ---
    SendMessage {
        account_jid: String,
        to: String,
        body: String,
        #[serde(default)]
        is_groupchat: bool,
        #[serde(default)]
        encrypt: bool,
        #[serde(default)]
        reply_to: Option<ReplyTo>,
        #[serde(default)]
        reply_fallback_author: Option<String>,
        #[serde(default)]
        reply_fallback_body: Option<String>,
        #[serde(default)]
        reply_from_encrypted: bool,
        #[serde(default)]
        attachments: Vec<AttachmentRecord>,
        #[serde(default)]
        forwarded: Option<ForwardedCopyRecord>,
        #[serde(default)]
        references: Vec<MessageReferenceRecord>,
        #[serde(default)]
        mention_all: bool,
        #[serde(default)]
        thread: Option<String>,
        #[serde(default)]
        allow_pqc_downgrade: bool,
        #[serde(default)]
        existing_id: Option<String>,
    },
    EditMessage {
        account_jid: String,
        to: String,
        target_id: String,
        new_body: String,
        #[serde(default)]
        is_groupchat: bool,
        #[serde(default)]
        encrypt: bool,
        #[serde(default)]
        attachments: Vec<AttachmentRecord>,
        #[serde(default)]
        references: Vec<MessageReferenceRecord>,
        #[serde(default)]
        forwarded: Option<ForwardedCopyRecord>,
    },
    RetractMessage {
        account_jid: String,
        to: String,
        target_id: String,
        #[serde(default)]
        is_groupchat: bool,
        #[serde(default)]
        encrypt: bool,
    },
    SendReaction {
        account_jid: String,
        to: String,
        target_id: String,
        emojis: Vec<String>,
        #[serde(default)]
        is_groupchat: bool,
        #[serde(default)]
        encrypt: bool,
    },
    SendChatState {
        account_jid: String,
        to: String,
        state: ChatState,
        #[serde(default)]
        is_groupchat: bool,
    },
    MarkDisplayed {
        account_jid: String,
        conversation_jid: String,
        stanza_id: String,
        #[serde(default)]
        is_groupchat: bool,
    },
    SendRoomReadMarker {
        account_jid: String,
        room_jid: String,
        stanza_id: String,
    },
    LoadMessages {
        account_jid: String,
        conversation_jid: String,
        #[serde(default)]
        before_timestamp_ms: Option<i64>,
        #[serde(default)]
        before_id: Option<String>,
        #[serde(default = "default_page_limit")]
        limit: usize,
    },
    SearchMessages {
        account_jid: String,
        query: String,
        #[serde(default)]
        conversation_jid: Option<String>,
        #[serde(default = "default_page_limit")]
        limit: usize,
    },
    FetchMam {
        account_jid: String,
        #[serde(default)]
        archive_jid: Option<String>,
        #[serde(default)]
        with: Option<String>,
        #[serde(default)]
        start: Option<String>,
        #[serde(default)]
        end: Option<String>,
        #[serde(default)]
        before: Option<String>,
        #[serde(default)]
        after: Option<String>,
        #[serde(default)]
        max: Option<u32>,
    },
    DeleteConversation {
        account_jid: String,
        conversation_jid: String,
    },

    // --- Roster & Blocking & Profile ---
    RefreshRoster {
        account_jid: String,
    },
    AddContact {
        account_jid: String,
        jid: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        groups: Vec<String>,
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
    BlockJid {
        account_jid: String,
        jid: String,
    },
    UnblockJid {
        account_jid: String,
        jid: String,
    },
    FetchAvatar {
        account_jid: String,
        jid: String,
        #[serde(default)]
        cache_only: bool,
        #[serde(default)]
        force: bool,
    },
    GetCachedAvatars {
        account_jid: String,
        #[serde(default)]
        jids: Vec<String>,
    },
    FetchAvatarsBatch {
        account_jid: String,
        jids: Vec<String>,
        #[serde(default)]
        force: bool,
    },
    FetchVcard {
        account_jid: String,
        jid: String,
    },

    // --- MUC ---
    JoinMuc {
        account_jid: String,
        room_jid: String,
        nick: String,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        max_stanzas: Option<u32>,
    },
    LeaveMuc {
        account_jid: String,
        room_jid: String,
        #[serde(default)]
        status: Option<String>,
    },
    SendMucWhisper {
        account_jid: String,
        room_jid: String,
        nick: String,
        body: String,
        #[serde(default)]
        attachments: Vec<AttachmentRecord>,
    },
    SendWhisperChatState {
        account_jid: String,
        room_jid: String,
        nick: String,
        state: ChatState,
    },
    DeclineMucInvitation {
        account_jid: String,
        room_jid: String,
    },
    SetMucSubject {
        account_jid: String,
        room_jid: String,
        subject: String,
    },
    ModerateMessage {
        account_jid: String,
        room_jid: String,
        stanza_id: String,
        #[serde(default)]
        reason: Option<String>,
    },
    ListBookmarks {
        account_jid: String,
        #[serde(default)]
        cache_only: bool,
    },
    SaveBookmark {
        account_jid: String,
        bookmark: MucBookmarkRecord,
    },
    RemoveBookmark {
        account_jid: String,
        room_jid: String,
    },

    // --- OpenPGP, Trust & Backup ---
    GetOpenPgpStatus {
        account_jid: String,
    },
    GenerateOrUpgradeKey {
        account_jid: String,
        #[serde(default)]
        profile: KeyProfile,
        #[serde(default = "default_true")]
        publish: bool,
        #[serde(default)]
        passphrase: Option<String>,
    },
    RotateEncryptionSubkey {
        account_jid: String,
        #[serde(default = "default_true")]
        publish: bool,
    },
    PublishPublicKey {
        account_jid: String,
    },
    DiscoverPeerKeys {
        account_jid: String,
        peer_jid: String,
    },
    ExportPublicKey {
        account_jid: String,
    },
    ImportSecretKey {
        account_jid: String,
        armored: String,
        #[serde(default)]
        passphrase: String,
        #[serde(default)]
        as_secondary: bool,
    },
    CreateBackup {
        account_jid: String,
        passphrase: String,
        #[serde(default = "default_true")]
        use_aead: bool,
        #[serde(default)]
        destination: BackupDestination,
    },
    RestoreBackup {
        account_jid: String,
        passphrase: String,
        source: BackupSource,
    },
    SetKeyTrust {
        account_jid: String,
        peer_jid: String,
        fingerprint: String,
        trust: TrustAction,
    },
    GetTrustState {
        account_jid: String,
        #[serde(default)]
        peer_jid: Option<String>,
    },
    SyncVerifications {
        account_jid: String,
        #[serde(default)]
        push: bool,
    },
    ListSecondaryKeys {
        account_jid: String,
    },

    // --- Media ---
    UploadFile {
        account_jid: String,
        #[serde(default)]
        upload_service_jid: Option<String>,
        filename: String,
        content_type: String,
        data_base64: String,
        #[serde(default)]
        encrypt_aesgcm: bool,
    },

    // --- Saved Messages ---
    SaveMessage {
        account_jid: String,
        conversation_jid: String,
        message_id: String,
        body: String,
        sender: String,
        #[serde(default = "default_true")]
        encrypt: bool,
        #[serde(default)]
        to: Option<String>,
        #[serde(default)]
        is_groupchat: Option<bool>,
        #[serde(default)]
        sent_at_ms: Option<i64>,
        #[serde(default)]
        stanza_id: Option<String>,
        #[serde(default)]
        origin_id: Option<String>,
        #[serde(default)]
        occupant_id: Option<String>,
        #[serde(default)]
        source_encrypted: bool,
    },
    RemoveSavedMessage {
        account_jid: String,
        item_id: String,
    },
    ListSavedMessages {
        account_jid: String,
    },
    FetchPinnedConversations {
        account_jid: String,
    },
    PublishPinnedConversations {
        account_jid: String,
        items: Vec<PinnedConversationItem>,
    },

    // --- Conversation UX ---
    UpdateConversationPrefs {
        account_jid: String,
        conversation_jid: String,
        #[serde(default)]
        pinned: Option<bool>,
        #[serde(default)]
        muted: Option<bool>,
        #[serde(default)]
        archived: Option<bool>,
        #[serde(default)]
        notify_level: Option<String>,
        #[serde(default)]
        room_require_openpgp: Option<bool>,
        #[serde(default)]
        is_groupchat: Option<bool>,
    },
    SetDraft {
        account_jid: String,
        conversation_jid: String,
        #[serde(default)]
        draft_text: Option<String>,
        #[serde(default)]
        is_groupchat: Option<bool>,
    },
    SetForcedPlaintext {
        account_jid: String,
        conversation_jid: String,
        forced: bool,
    },
    MarkConversationRead {
        account_jid: String,
        conversation_jid: String,
    },
    MarkAllRead {
        account_jid: String,
    },

    // --- Profile, Account & Server Queries ---
    SetOwnNickname {
        account_jid: String,
        #[serde(default)]
        nickname: Option<String>,
    },
    SetOwnAvatar {
        account_jid: String,
        data_base64: String,
        content_type: String,
        #[serde(default)]
        width: Option<u32>,
        #[serde(default)]
        height: Option<u32>,
    },
    ClearOwnAvatar {
        account_jid: String,
    },
    SetOwnVcard {
        account_jid: String,
        #[serde(default)]
        full_name: Option<String>,
        #[serde(default)]
        nickname: Option<String>,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        org: Option<String>,
        #[serde(default)]
        country: Option<String>,
    },
    ChangePassword {
        account_jid: String,
        new_password: String,
    },
    GetArchivingPreferences {
        account_jid: String,
    },
    SetArchivingPreferences {
        account_jid: String,
        default_policy: String,
        #[serde(default)]
        always: Vec<String>,
        #[serde(default)]
        never: Vec<String>,
    },
    QueryLastActivity {
        account_jid: String,
        target_jid: String,
    },
    QueryEntityTime {
        account_jid: String,
        target_jid: String,
    },
    QueryDiscoInfo {
        account_jid: String,
        target_jid: String,
        #[serde(default)]
        node: Option<String>,
    },
    RenameContact {
        account_jid: String,
        jid: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        groups: Vec<String>,
    },

    // --- Large Uploads, Link Previews, Polls & Raw Console ---
    RequestUploadSlot {
        account_jid: String,
        filename: String,
        size: u64,
        content_type: String,
        #[serde(default)]
        upload_service_jid: Option<String>,
        #[serde(default)]
        suggested_retention_seconds: Option<u64>,
    },
    SendLinkPreview {
        account_jid: String,
        to: String,
        target_id: String,
        url: String,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        image_url: Option<String>,
        #[serde(default)]
        site_name: Option<String>,
        #[serde(default)]
        is_groupchat: bool,
        #[serde(default)]
        encrypt: bool,
    },
    SendPoll {
        account_jid: String,
        to: String,
        question: String,
        options: Vec<String>,
        #[serde(default)]
        multiple: bool,
        #[serde(default)]
        is_groupchat: bool,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        deadline: Option<String>,
        #[serde(default)]
        hide_results: bool,
        #[serde(default)]
        custom_emojis: Vec<String>,
    },
    VotePoll {
        account_jid: String,
        to: String,
        poll_id: String,
        option_ids: Vec<String>,
        #[serde(default)]
        is_groupchat: bool,
    },
    ClosePoll {
        account_jid: String,
        to: String,
        poll_id: String,
        #[serde(default)]
        is_groupchat: bool,
    },
    SendRawXml {
        account_jid: String,
        xml: String,
    },
    SendRawIq {
        account_jid: String,
        iq_xml: String,
    },
    SendRawIqs {
        account_jid: String,
        iq_xmls: Vec<String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },

    // --- OpenPGP Full UI Lifecycle ---
    UnlockOpenPgp {
        account_jid: String,
        passphrase: String,
    },
    LockOpenPgp {
        account_jid: String,
    },
    DeleteOpenPgpIdentity {
        account_jid: String,
    },
    VerifyBackupCode {
        account_jid: String,
        passphrase: String,
        #[serde(default)]
        armored: Option<String>,
    },
    ResealTrustState {
        account_jid: String,
    },
    RotatePrimaryKey {
        account_jid: String,
        #[serde(default)]
        profile: Option<KeyProfile>,
        #[serde(default = "default_true")]
        publish: bool,
    },
    RemoveSecondaryKey {
        account_jid: String,
        fingerprint: String,
    },
    PromoteSecondaryKey {
        account_jid: String,
        fingerprint: String,
        #[serde(default = "default_true")]
        publish: bool,
    },
    ExportSecretKey {
        account_jid: String,
        #[serde(default)]
        fingerprint: Option<String>,
        passphrase: String,
    },
    ListServerPublishedKeys {
        account_jid: String,
    },
    RetractServerPublishedKey {
        account_jid: String,
        fingerprint: String,
    },
    ProbeRemoteIdentity {
        account_jid: String,
    },
    ResolveOwnKeyConflict {
        account_jid: String,
        strategy: String,
        #[serde(default)]
        passphrase: Option<String>,
    },
    ImportLegacyTrustState {
        account_jid: String,
        #[serde(default)]
        trust_records_json: Option<String>,
        #[serde(default)]
        trust_seal_json: Option<String>,
        #[serde(default)]
        trust_seal_written: bool,
    },

    // --- MUC Management, Moderation & Ignored Users ---
    CreateRoom {
        account_jid: String,
        room_jid: String,
        nick: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        members_only: bool,
        #[serde(default = "default_true")]
        persistent: bool,
        #[serde(default)]
        is_public: Option<bool>,
        #[serde(default)]
        allow_invites: bool,
    },
    DestroyRoom {
        account_jid: String,
        room_jid: String,
        #[serde(default)]
        reason: Option<String>,
    },
    GetRoomInfo {
        account_jid: String,
        room_jid: String,
    },
    BrowsePublicRooms {
        account_jid: String,
        #[serde(default)]
        service_jid: Option<String>,
    },
    InviteToRoom {
        account_jid: String,
        room_jid: String,
        invitee_jid: String,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        is_quick_chat: bool,
    },
    ChangeMucNick {
        account_jid: String,
        room_jid: String,
        new_nick: String,
    },
    SetMucAffiliation {
        account_jid: String,
        room_jid: String,
        target_jid: String,
        affiliation: String,
        #[serde(default)]
        reason: Option<String>,
    },
    SetMucRole {
        account_jid: String,
        room_jid: String,
        nick: String,
        role: String,
        #[serde(default)]
        reason: Option<String>,
    },
    QueryMucAffiliations {
        account_jid: String,
        room_jid: String,
        affiliation: String,
    },
    GetIgnoredUsers {
        account_jid: String,
    },
    SetIgnoredUsers {
        account_jid: String,
        jids: Vec<String>,
    },
}

impl std::fmt::Debug for CoreCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AddAccount { config } => f
                .debug_struct("AddAccount")
                .field("config", config)
                .finish(),
            Self::ImportSecretKey {
                account_jid,
                as_secondary,
                ..
            } => f
                .debug_struct("ImportSecretKey")
                .field("account_jid", account_jid)
                .field("armored", &"[REDACTED]")
                .field("passphrase", &"[REDACTED]")
                .field("as_secondary", as_secondary)
                .finish(),
            Self::CreateBackup {
                account_jid,
                use_aead,
                destination,
                ..
            } => f
                .debug_struct("CreateBackup")
                .field("account_jid", account_jid)
                .field("passphrase", &"[REDACTED]")
                .field("use_aead", use_aead)
                .field("destination", destination)
                .finish(),
            Self::RestoreBackup {
                account_jid,
                source,
                ..
            } => f
                .debug_struct("RestoreBackup")
                .field("account_jid", account_jid)
                .field("passphrase", &"[REDACTED]")
                .field("source", source)
                .finish(),
            Self::ChangePassword { account_jid, .. } => f
                .debug_struct("ChangePassword")
                .field("account_jid", account_jid)
                .field("new_password", &"[REDACTED]")
                .finish(),
            Self::UnlockOpenPgp { account_jid, .. } => f
                .debug_struct("UnlockOpenPgp")
                .field("account_jid", account_jid)
                .field("passphrase", &"[REDACTED]")
                .finish(),
            Self::ExportSecretKey {
                account_jid,
                fingerprint,
                ..
            } => f
                .debug_struct("ExportSecretKey")
                .field("account_jid", account_jid)
                .field("fingerprint", fingerprint)
                .field("passphrase", &"[REDACTED]")
                .finish(),
            Self::ResolveOwnKeyConflict {
                account_jid,
                strategy,
                passphrase,
            } => f
                .debug_struct("ResolveOwnKeyConflict")
                .field("account_jid", account_jid)
                .field("strategy", strategy)
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::JoinMuc {
                account_jid,
                room_jid,
                nick,
                password,
                max_stanzas,
            } => f
                .debug_struct("JoinMuc")
                .field("account_jid", account_jid)
                .field("room_jid", room_jid)
                .field("nick", nick)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .field("max_stanzas", max_stanzas)
                .finish(),
            Self::SaveBookmark {
                account_jid,
                bookmark,
            } => f
                .debug_struct("SaveBookmark")
                .field("account_jid", account_jid)
                .field("room_jid", &bookmark.room_jid)
                .field("password", &bookmark.password.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::InviteToRoom {
                account_jid,
                room_jid,
                invitee_jid,
                reason,
                password,
                is_quick_chat,
            } => f
                .debug_struct("InviteToRoom")
                .field("account_jid", account_jid)
                .field("room_jid", room_jid)
                .field("invitee_jid", invitee_jid)
                .field("reason", reason)
                .field("password", &password.as_ref().map(|_| "[REDACTED]"))
                .field("is_quick_chat", is_quick_chat)
                .finish(),
            Self::GenerateOrUpgradeKey {
                account_jid,
                profile,
                publish,
                passphrase,
            } => f
                .debug_struct("GenerateOrUpgradeKey")
                .field("account_jid", account_jid)
                .field("profile", profile)
                .field("publish", publish)
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            Self::VerifyBackupCode { account_jid, .. } => f
                .debug_struct("VerifyBackupCode")
                .field("account_jid", account_jid)
                .field("passphrase", &"[REDACTED]")
                .finish(),
            Self::ImportLegacyTrustState {
                account_jid,
                trust_records_json,
                trust_seal_json,
                trust_seal_written,
            } => f
                .debug_struct("ImportLegacyTrustState")
                .field("account_jid", account_jid)
                .field("has_records", &trust_records_json.is_some())
                .field("has_seal", &trust_seal_json.is_some())
                .field("trust_seal_written", trust_seal_written)
                .finish(),
            Self::UploadFile {
                account_jid,
                filename,
                content_type,
                encrypt_aesgcm,
                ..
            } => f
                .debug_struct("UploadFile")
                .field("account_jid", account_jid)
                .field("filename", filename)
                .field("content_type", content_type)
                .field("encrypt_aesgcm", encrypt_aesgcm)
                .finish(),
            Self::SetOwnAvatar {
                account_jid,
                content_type,
                ..
            } => f
                .debug_struct("SetOwnAvatar")
                .field("account_jid", account_jid)
                .field("content_type", content_type)
                .finish(),
            other => {
                // Non-secret variants: map directly to their camelCase tag without serde_json allocation.
                let tag = match other {
                    Self::AddAccount { .. }
                    | Self::ImportSecretKey { .. }
                    | Self::CreateBackup { .. }
                    | Self::RestoreBackup { .. }
                    | Self::ChangePassword { .. }
                    | Self::UnlockOpenPgp { .. }
                    | Self::ExportSecretKey { .. }
                    | Self::ResolveOwnKeyConflict { .. }
                    | Self::JoinMuc { .. }
                    | Self::SaveBookmark { .. }
                    | Self::InviteToRoom { .. }
                    | Self::GenerateOrUpgradeKey { .. }
                    | Self::VerifyBackupCode { .. }
                    | Self::ImportLegacyTrustState { .. }
                    | Self::UploadFile { .. }
                    | Self::SetOwnAvatar { .. } => unreachable!(),
                    Self::RemoveAccount { .. } => "removeAccount",
                    Self::Connect { .. } => "connect",
                    Self::Disconnect { .. } => "disconnect",
                    Self::SetPresence { .. } => "setPresence",
                    Self::SetCsi { .. } => "setCsi",
                    Self::VerifyConnection { .. } => "verifyConnection",
                    Self::SetRawStanzaCapture { .. } => "setRawStanzaCapture",
                    Self::GetSnapshot { .. } => "getSnapshot",
                    Self::ListAccounts => "listAccounts",
                    Self::SendMessage { .. } => "sendMessage",
                    Self::EditMessage { .. } => "editMessage",
                    Self::RetractMessage { .. } => "retractMessage",
                    Self::SendReaction { .. } => "sendReaction",
                    Self::SendChatState { .. } => "sendChatState",
                    Self::MarkDisplayed { .. } => "markDisplayed",
                    Self::SendRoomReadMarker { .. } => "sendRoomReadMarker",
                    Self::LoadMessages { .. } => "loadMessages",
                    Self::SearchMessages { .. } => "searchMessages",
                    Self::FetchMam { .. } => "fetchMam",
                    Self::DeleteConversation { .. } => "deleteConversation",
                    Self::RefreshRoster { .. } => "refreshRoster",
                    Self::AddContact { .. } => "addContact",
                    Self::RemoveContact { .. } => "removeContact",
                    Self::RespondSubscription { .. } => "respondSubscription",
                    Self::BlockJid { .. } => "blockJid",
                    Self::UnblockJid { .. } => "unblockJid",
                    Self::FetchAvatar { .. } => "fetchAvatar",
                    Self::GetCachedAvatars { .. } => "getCachedAvatars",
                    Self::FetchAvatarsBatch { .. } => "fetchAvatarsBatch",
                    Self::FetchVcard { .. } => "fetchVcard",
                    Self::LeaveMuc { .. } => "leaveMuc",
                    Self::SendMucWhisper { .. } => "sendMucWhisper",
                    Self::SendWhisperChatState { .. } => "sendWhisperChatState",
                    Self::DeclineMucInvitation { .. } => "declineMucInvitation",
                    Self::SetMucSubject { .. } => "setMucSubject",
                    Self::ModerateMessage { .. } => "moderateMessage",
                    Self::ListBookmarks { .. } => "listBookmarks",
                    Self::RemoveBookmark { .. } => "removeBookmark",
                    Self::GetOpenPgpStatus { .. } => "getOpenPgpStatus",
                    Self::RotateEncryptionSubkey { .. } => "rotateEncryptionSubkey",
                    Self::PublishPublicKey { .. } => "publishPublicKey",
                    Self::DiscoverPeerKeys { .. } => "discoverPeerKeys",
                    Self::ExportPublicKey { .. } => "exportPublicKey",
                    Self::SetKeyTrust { .. } => "setKeyTrust",
                    Self::GetTrustState { .. } => "getTrustState",
                    Self::SyncVerifications { .. } => "syncVerifications",
                    Self::ListSecondaryKeys { .. } => "listSecondaryKeys",
                    Self::SaveMessage { .. } => "saveMessage",
                    Self::RemoveSavedMessage { .. } => "removeSavedMessage",
                    Self::ListSavedMessages { .. } => "listSavedMessages",
                    Self::FetchPinnedConversations { .. } => "fetchPinnedConversations",
                    Self::PublishPinnedConversations { .. } => "publishPinnedConversations",
                    Self::UpdateConversationPrefs { .. } => "updateConversationPrefs",
                    Self::SetDraft { .. } => "setDraft",
                    Self::SetForcedPlaintext { .. } => "setForcedPlaintext",
                    Self::MarkConversationRead { .. } => "markConversationRead",
                    Self::MarkAllRead { .. } => "markAllRead",
                    Self::SetOwnNickname { .. } => "setOwnNickname",
                    Self::ClearOwnAvatar { .. } => "clearOwnAvatar",
                    Self::SetOwnVcard { .. } => "setOwnVcard",
                    Self::GetArchivingPreferences { .. } => "getArchivingPreferences",
                    Self::SetArchivingPreferences { .. } => "setArchivingPreferences",
                    Self::QueryLastActivity { .. } => "queryLastActivity",
                    Self::QueryEntityTime { .. } => "queryEntityTime",
                    Self::QueryDiscoInfo { .. } => "queryDiscoInfo",
                    Self::RenameContact { .. } => "renameContact",
                    Self::RequestUploadSlot { .. } => "requestUploadSlot",
                    Self::SendLinkPreview { .. } => "sendLinkPreview",
                    Self::SendPoll { .. } => "sendPoll",
                    Self::VotePoll { .. } => "votePoll",
                    Self::ClosePoll { .. } => "closePoll",
                    Self::SendRawXml { .. } => "sendRawXml",
                    Self::SendRawIq { .. } => "sendRawIq",
                    Self::SendRawIqs { .. } => "sendRawIqs",
                    Self::LockOpenPgp { .. } => "lockOpenPgp",
                    Self::DeleteOpenPgpIdentity { .. } => "deleteOpenPgpIdentity",
                    Self::ResealTrustState { .. } => "resealTrustState",
                    Self::RotatePrimaryKey { .. } => "rotatePrimaryKey",
                    Self::RemoveSecondaryKey { .. } => "removeSecondaryKey",
                    Self::PromoteSecondaryKey { .. } => "promoteSecondaryKey",
                    Self::ListServerPublishedKeys { .. } => "listServerPublishedKeys",
                    Self::RetractServerPublishedKey { .. } => "retractServerPublishedKey",
                    Self::ProbeRemoteIdentity { .. } => "probeRemoteIdentity",
                    Self::CreateRoom { .. } => "createRoom",
                    Self::DestroyRoom { .. } => "destroyRoom",
                    Self::GetRoomInfo { .. } => "getRoomInfo",
                    Self::BrowsePublicRooms { .. } => "browsePublicRooms",
                    Self::ChangeMucNick { .. } => "changeMucNick",
                    Self::SetMucAffiliation { .. } => "setMucAffiliation",
                    Self::SetMucRole { .. } => "setMucRole",
                    Self::QueryMucAffiliations { .. } => "queryMucAffiliations",
                    Self::GetIgnoredUsers { .. } => "getIgnoredUsers",
                    Self::SetIgnoredUsers { .. } => "setIgnoredUsers",
                };
                write!(f, "CoreCommand::{tag}(..)")
            }
        }
    }
}

/// Incremental runtime events streamed to Tauri, WASM Web Workers, and CLI/TUI listeners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum CoreEvent {
    ConnectionChanged {
        account_jid: String,
        status: ConnectionStatus,
        #[serde(skip_serializing_if = "Option::is_none")]
        bound_jid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fast_token: Option<FastTokenSnapshot>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        connection_security: Option<ConnectionSecurityReport>,
    },
    SnapshotReady {
        snapshot: UiSnapshot,
    },
    MessageReceived {
        account_jid: String,
        message: MessageRecord,
        #[serde(default)]
        from_archive: bool,
    },
    MessageUpdated {
        account_jid: String,
        conversation_jid: String,
        message: MessageRecord,
    },
    MessageDeleted {
        account_jid: String,
        conversation_jid: String,
        message_id: String,
    },
    MessageSent {
        account_jid: String,
        message: MessageRecord,
    },
    ChatStateReceived {
        account_jid: String,
        conversation_jid: String,
        sender_jid: String,
        state: ChatState,
    },
    ReceiptReceived {
        account_jid: String,
        conversation_jid: String,
        message_id: String,
    },
    ReadMarkerUpdated {
        account_jid: String,
        marker: ReadMarkerRecord,
    },
    ConversationUpdated {
        account_jid: String,
        conversation: ConversationSummary,
    },
    RosterUpdated {
        account_jid: String,
        roster: Vec<RosterEntry>,
    },
    PresenceUpdated {
        account_jid: String,
        from: String,
        presence_type: PresenceType,
        #[serde(skip_serializing_if = "Option::is_none")]
        show: Option<PresenceShow>,
        #[serde(skip_serializing_if = "Option::is_none")]
        status: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        priority: Option<i8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        idle_since: Option<String>,
    },
    MucJoining {
        account_jid: String,
        room_jid: String,
        nick: String,
    },
    MucJoined {
        account_jid: String,
        room_jid: String,
        nick: String,
    },
    MucOccupantUpdated {
        account_jid: String,
        occupant: MucOccupant,
    },
    MucModerated {
        account_jid: String,
        room_jid: String,
        target_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        moderated_by: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    BookmarksUpdated {
        account_jid: String,
        bookmarks: Vec<MucBookmarkRecord>,
    },
    BlockingUpdated {
        account_jid: String,
        blocked_jids: Vec<String>,
    },
    OpenPgpStatusChanged {
        account_jid: String,
        status: OpenPgpAccountStatus,
    },
    PeerKeysUpdated {
        account_jid: String,
        peer_jid: String,
        keys: Vec<PeerKeySummary>,
    },
    TrustStateChanged {
        account_jid: String,
        verdict: TrustStateVerdict,
        #[serde(skip_serializing_if = "Option::is_none")]
        peer_jid: Option<String>,
    },
    Notification(NotificationPayload),
    SubscriptionRequested {
        account_jid: String,
        from: String,
    },
    MucInvitationReceived {
        account_jid: String,
        invitation: MucInvitationRecord,
    },
    MucVoiceRequestReceived {
        account_jid: String,
        room_jid: String,
        request_id: String,
        user_jid: String,
        user_nick: String,
        role: String,
    },
    MucSubjectChanged {
        account_jid: String,
        room_jid: String,
        subject: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
    MucLeft {
        account_jid: String,
        room_jid: String,
    },
    IgnoredUsersUpdated {
        account_jid: String,
        jids: Vec<String>,
    },
    SavedMessagesUpdated {
        account_jid: String,
        #[serde(default)]
        upserts: Vec<SavedMessageItem>,
        #[serde(default)]
        removed_ids: Vec<String>,
    },
    PinnedConversationsUpdated {
        account_jid: String,
        #[serde(default)]
        items: Vec<PinnedConversationItem>,
    },
    ServerCapabilitiesUpdated {
        account_jid: String,
        server_features: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upload_service_jid: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upload_max_file_size: Option<u64>,
        #[serde(default)]
        upload_supports_retention: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        muc_service_jid: Option<String>,
    },
    RawStanza {
        account_jid: String,
        direction: String,
        xml: String,
        timestamp_ms: i64,
    },
    Error {
        #[serde(skip_serializing_if = "Option::is_none")]
        account_jid: Option<String>,
        code: String,
        message: String,
    },
}

fn default_true() -> bool {
    true
}

fn default_page_limit() -> usize {
    50
}

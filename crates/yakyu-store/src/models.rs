// @scope.file yakyu_store.models
// @hash sha256:51c023e139129147
// Serializable per-account domain models for Yakyu Chat persistence across native SQLite, browser IndexedDB, and in-memory backends.

use serde::{Deserialize, Serialize};

/// Persisted account connection and profile metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Bare JID identifying this account (e.g. `alice@example.com`).
    pub jid: String,
    /// Optional XMPP resource identifier.
    pub resource: Option<String>,
    /// Optional user display name / nickname.
    pub display_name: Option<String>,
    /// Optional SHA-1 / SHA-256 avatar content hash.
    pub avatar_hash: Option<String>,
    /// Optional explicit server hostname override (bypassing SRV lookup).
    pub host_override: Option<String>,
    /// Optional explicit TCP port override.
    pub port_override: Option<u16>,
    /// Whether to connect via Direct TLS (XEP-0368) rather than STARTTLS.
    pub use_direct_tls: bool,
    /// Optional RFC 7395 WebSocket endpoint URL (used on WASM or forced WS transport).
    pub ws_url: Option<String>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at: i64,
}

/// Conversation type distinguishing 1:1 chats from Multi-User Chat rooms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    #[default]
    Chat,
    Groupchat,
}

impl ConversationKind {
    /// Canonical storage string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Groupchat => "groupchat",
        }
    }

    /// Parse from canonical storage string representation.
    pub fn from_storage_str(value: &str) -> Option<Self> {
        match value {
            "chat" => Some(Self::Chat),
            "groupchat" => Some(Self::Groupchat),
            _ => None,
        }
    }
}

/// Persisted summary and user-preference metadata for a conversation (1:1 or MUC).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationRecord {
    pub account_jid: String,
    pub jid: String,
    pub kind: ConversationKind,
    pub name: Option<String>,
    pub avatar_hash: Option<String>,
    pub last_message_id: Option<String>,
    pub last_message_preview: Option<String>,
    /// Timestamp of the latest message in Unix epoch milliseconds.
    pub last_message_at: Option<i64>,
    pub unread_count: u32,
    pub mention_count: u32,
    pub pinned: bool,
    pub muted: bool,
    pub archived: bool,
    pub room_require_openpgp: bool,
    pub draft_text: Option<String>,
}

/// Trust classification recorded for a message's E2EE verification state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageTrust {
    Verified,
    Tofu,
    Introduced,
    Untrusted,
    Rejected,
    Plaintext,
}

/// End-to-end encryption metadata baked onto a persisted message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageSecurity {
    /// Protocol identifier (e.g. `"openpgp"` or `"omemo"`).
    pub protocol_id: String,
    pub trust: MessageTrust,
    /// Signing/sender key fingerprint in canonical uppercase hex, when available.
    pub fingerprint: Option<String>,
    pub notes: Vec<String>,
    pub decrypted_with_pqc: bool,
}

/// File/media attachment metadata (XEP-0066 OOB, XEP-0447 SFS, XEP-0454 aesgcm).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRecord {
    pub url: String,
    pub media_type: Option<String>,
    pub name: Option<String>,
    pub size: Option<u64>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub thumbnail_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub aesgcm_url: Option<String>,
    /// List of `(algorithm, digest)` file integrity hashes (XEP-0300).
    pub hashes: Vec<(String, String)>,
}

/// XEP-0422 / OpenGraph link preview attached to a message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkPreviewRecord {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_name: Option<String>,
}

/// XEP-0372 message reference (mention, room message link, or forward fallback range).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageReferenceRecord {
    #[serde(rename = "type")]
    pub ref_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub begin: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
}

/// XEP-0297 forwarded copy embedded in a message.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ForwardedCopyRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msg_type: Option<String>,
    #[serde(default)]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stanza_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stanza_id_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occupant_id: Option<String>,
    #[serde(default)]
    pub from_encrypted: bool,
}

/// Extensible per-message metadata stored in `metadata_json` without breaking schema compatibility.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageExtras {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_fallback_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_body: Option<String>,
    #[serde(default)]
    pub is_moderated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moderated_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moderation_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_closed_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_preview: Option<LinkPreviewRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded: Option<ForwardedCopyRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<MessageReferenceRecord>,
    #[serde(default)]
    pub no_styling: bool,
    #[serde(default)]
    pub is_private: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whisper_target_nick: Option<String>,
    #[serde(default)]
    pub is_mention: bool,
    #[serde(default)]
    pub is_mention_all: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correction_stanza_ids: Vec<String>,
}

/// Emoji reaction entry (XEP-0444) attached to a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactionRecord {
    pub sender: String,
    pub emoji: String,
    /// Reaction timestamp in Unix epoch milliseconds.
    pub timestamp: i64,
}

/// Delivery lifecycle state of an outgoing (or synced) message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    #[default]
    Sending,
    Sent,
    Delivered,
    Displayed,
    Failed,
}

impl DeliveryState {
    /// Canonical storage string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sending => "sending",
            Self::Sent => "sent",
            Self::Delivered => "delivered",
            Self::Displayed => "displayed",
            Self::Failed => "failed",
        }
    }

    /// Parse from canonical storage string representation.
    pub fn from_storage_str(value: &str) -> Option<Self> {
        match value {
            "sending" => Some(Self::Sending),
            "sent" => Some(Self::Sent),
            "delivered" => Some(Self::Delivered),
            "displayed" => Some(Self::Displayed),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// Persisted chat or groupchat message record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    /// Primary local, origin, or stanza identifier unique within this account store.
    pub id: String,
    pub account_jid: String,
    pub conversation_jid: String,
    /// Server-assigned XEP-0359 `<stanza-id>` unique per archive/conversation.
    pub stanza_id: Option<String>,
    /// Client-assigned XEP-0359 `<origin-id>`.
    pub origin_id: Option<String>,
    pub sender_jid: String,
    pub sender_nick: Option<String>,
    /// XEP-0421 anonymous MUC occupant identifier.
    pub occupant_id: Option<String>,
    pub outgoing: bool,
    pub body: String,
    pub timestamp_ms: i64,
    pub edited_at_ms: Option<i64>,
    pub retracted: bool,
    pub reply_to_id: Option<String>,
    pub reply_to_sender: Option<String>,
    pub attachments: Vec<AttachmentRecord>,
    pub reactions: Vec<ReactionRecord>,
    pub security: Option<MessageSecurity>,
    pub delivery_state: DeliveryState,
    pub raw_xml: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extras: Option<MessageExtras>,
}

/// RFC 6121 roster presence subscription state.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RosterSubscription {
    #[default]
    None,
    To,
    From,
    Both,
}

impl RosterSubscription {
    /// Canonical storage string representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::To => "to",
            Self::From => "from",
            Self::Both => "both",
        }
    }

    /// Parse from canonical storage string representation.
    pub fn from_storage_str(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "to" => Some(Self::To),
            "from" => Some(Self::From),
            "both" => Some(Self::Both),
            _ => None,
        }
    }
}

/// Persisted XMPP roster contact entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterEntry {
    pub jid: String,
    pub name: Option<String>,
    pub subscription: RosterSubscription,
    pub ask_subscribe: bool,
    pub groups: Vec<String>,
    pub avatar_hash: Option<String>,
}

/// Persisted XEP-0402 MUC bookmark entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MucBookmarkRecord {
    pub room_jid: String,
    pub name: Option<String>,
    pub nick: Option<String>,
    pub autojoin: bool,
    pub password: Option<String>,
    /// Optional room notification level (`"all"`, `"mentions"`, `"none"`).
    pub notify_level: Option<String>,
}

/// Cached validated peer OpenPGP certificate (XEP-0373 OX).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCertCacheRecord {
    pub peer_jid: String,
    pub fingerprint: String,
    pub public_armored: String,
    /// Optional RFC 3339 / ISO-8601 key creation timestamp.
    pub created_at: Option<String>,
    pub is_active: bool,
    /// Optional Unix epoch milliseconds timestamp when this cached certificate transitioned from
    /// active to inactive (`is_active: true -> false`). `None` while active or for legacy rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive_at: Option<i64>,
    pub is_post_quantum: bool,
    pub version: u8,
    pub primary_algorithm: String,
    pub encryption_algorithms: Vec<String>,
    pub fetched_at_ms: i64,
}

/// XEP-0198 Stream Management resumption state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmResumeRecord {
    pub account_jid: String,
    pub resume_id: String,
    pub location: Option<String>,
    pub inbound_h: u32,
    pub outbound_h: u32,
    pub updated_at_ms: i64,
}

/// XEP-0313 Message Archive Management (MAM) sync watermark per archive JID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MamCursorRecord {
    pub account_jid: String,
    pub archive_jid: String,
    pub oldest_id: Option<String>,
    pub newest_id: Option<String>,
    pub complete: bool,
    pub updated_at_ms: i64,
}

/// XEP-0333 / XEP-0490 per-conversation read marker watermark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadMarkerRecord {
    pub account_jid: String,
    pub conversation_jid: String,
    pub last_read_stanza_id: String,
    pub last_read_at_ms: i64,
}

/// Backward pagination query for loading messages in a conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagePageQuery {
    pub conversation_jid: String,
    /// When `Some(ts)`, only messages with `timestamp_ms < ts` (or, if `before_id` is also set,
    /// `(timestamp_ms < ts OR (timestamp_ms = ts AND id < before_id))`) are returned.
    pub before_timestamp_ms: Option<i64>,
    /// Optional tie-breaker message ID for exact keyset pagination across same-millisecond messages.
    #[serde(default)]
    pub before_id: Option<String>,
    /// Maximum number of messages to return in chronological order.
    pub limit: usize,
}

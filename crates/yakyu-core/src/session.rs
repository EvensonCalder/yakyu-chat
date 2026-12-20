// @scope.file yakyu_core.session
// @hash sha256:1373f37626796b03
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @implements spec.connection sha256:695901b5840f8b1c
// @ref default yakyu_core.error sha256:9e4fb8da1c8a73d8
// @ref default yakyu_core.protocol sha256:d6e143b43f1a13a6
// @ref default yakyu_core.e2ee sha256:33d599a9f519f583
// @ref default yakyu_store.memory sha256:23afb688f629281a
// @ref default yakyu_xmpp.mock sha256:11f5177f0a026374
// @ref default yakyu_openpgp.crypto sha256:369aae0fe31def72
// @ref default yakyu_openpgp.lib sha256:1928cdde3cda95a4
// @ref default yakyu_store.traits sha256:fb7da10b35e61d2c
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_xmpp.client sha256:4a6f121e9f3b730b
// @ref default yakyu_xmpp.stanza.iq sha256:b501f0e2eb86c04d
// @ref default yakyu_xmpp.stanza.mam sha256:b710b2a06cfdcec6
// @ref default yakyu_xmpp.stanza.message sha256:094a1e946b4b13e3
// @ref default yakyu_xmpp.stanza.muc sha256:3e589319cf9021b9
// @ref default yakyu_xmpp.stanza.pep sha256:09facb4ad63a842f
// @ref default yakyu_openpgp.media sha256:bc6ba9eab0a336af
// @ref default yakyu_xmpp.sm sha256:3b10852f7f41893c
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// @ref default yakyu_xmpp.transport_native sha256:d36576d6a41edeee
// @ref default yakyu_xmpp.transport_wasm sha256:324bd24e9d570ce0
// @ref.ignore tauri.openpgp : OpenPgpProvider::rotate_encryption_subkey name collision with legacy Tauri command
// @ref default yakyu_core.lib sha256:e8dcb231749dfbdb
// @ref default yakyu_openpgp.trust sha256:1393532151b88382
// Per-account XMPP + E2EE session controller driving connection lifecycle, XEP-0198 SM persistence, MAM catchup, full XEP message/PEP/MUC event ingestion, OpenPGP encryption/decryption/key discovery/verification sync, headless OS notification emission, and UiSnapshot hydration.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, SecondsFormat, Utc};
use futures::channel::mpsc;
use minidom::Element;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use yakyu_openpgp::{
    base64_decode_openpgp_block, decrypt_and_verify, encrypt_and_sign, fingerprints_equal,
    format_aesgcm_url, is_aesgcm_uri, parse_aesgcm_url, to_xep0373_fingerprint, AesgcmFragment,
    OpenPgpBlockKind, SignatureStatus, SigncryptValidationContext, LEGACY_VERIFICATIONS_NODE,
    VERIFICATION_SETS_NODE,
};
use yakyu_store::{
    AccountRecord, AccountStore, AttachmentRecord, ConversationKind, ConversationRecord,
    DeliveryState, ForwardedCopyRecord, LinkPreviewRecord, MamCursorRecord, MessageExtras,
    MessagePageQuery, MessageRecord, MessageReferenceRecord, MessageSecurity, MessageTrust,
    MucBookmarkRecord, ReactionRecord, ReadMarkerRecord, RosterEntry, RosterSubscription,
    SmResumeRecord,
};
use yakyu_xmpp::client::{XmppClient, XmppClientConfig, XmppEvent};
use yakyu_xmpp::ns;
use yakyu_xmpp::sasl::FastToken;
use yakyu_xmpp::sm::SmResumeToken;
use yakyu_xmpp::stanza::iq::{
    build_block_iq, build_blocklist_get_iq, build_caps_element, build_change_password_iq,
    build_disco_info_get_iq, build_disco_info_result_iq, build_disco_items_get_iq,
    build_entity_time_get_iq, build_entity_time_result_iq, build_iq_error, build_last_activity_iq,
    build_ping_pong_iq, build_presence, build_roster_get_iq, build_roster_remove_iq,
    build_roster_set_iq, build_service_unavailable_iq_error, build_subscription_presence,
    build_unblock_iq, build_upload_slot_request_iq, build_vcard4_element, build_vcard_temp_get_iq,
    build_vcard_temp_set_iq, calculate_caps_hash, is_ping_iq, parse_blocklist_iq,
    parse_disco_info, parse_disco_items, parse_entity_time, parse_last_activity, parse_roster_iq,
    parse_upload_slot_response, parse_vcard4_element, parse_vcard_temp_element, BlockingPush,
    DiscoIdentity, DiscoInfo, EntityTime, PresenceShow, PresenceType, RosterItem,
    SubscriptionState, VCard4,
};
use yakyu_xmpp::stanza::mam::{
    build_mam_prefs_get_iq, build_mam_prefs_set_iq, build_mam_query_iq, parse_mam_fin,
    parse_mam_prefs, MamPrefs, MamQuery, MamResult, RsmRequest,
};
use yakyu_xmpp::stanza::message::{
    build_carbons_enable_iq, build_file_metadata_element, build_forwarded_copy,
    build_link_preview_fastening, build_link_preview_message, build_message, build_oob_element,
    build_ox_fastening_message, build_ox_message, build_ox_signal_message,
    build_reference_element, build_sfs_element, parse_message, parse_oob_element,
    parse_sfs_element, CarbonDirection, ChatMarker, ChatMessage, ChatState, FallbackIndication,
    FileAttachment, FileEncryption, ForwardedCopy, MessageReference, MessageUpdate, PollClosed,
    PollDefinition, PollOption, PollTally, Receipt, ReplyTo, ThumbnailInfo,
};
use yakyu_xmpp::stanza::muc::{
    build_bookmark_conference, build_moderate_iq, build_muc_affiliation_get_iq,
    build_muc_affiliation_set_iq, build_muc_config_get_iq, build_muc_config_set_iq,
    build_muc_destroy_iq, build_muc_join_presence, build_muc_leave_presence,
    build_muc_mediated_invite_message_with_quick_chat, build_muc_nick_change_presence,
    build_muc_role_set_iq, build_muc_subject_message, is_quick_chat_jid, parse_bookmark_item,
    parse_moderation_signal, parse_moderation_tombstone, parse_muc_admin_items,
    parse_muc_invitation, parse_muc_voice_request, Bookmark, MucAffiliation, MucJoinOptions,
    MucRole,
};
use yakyu_xmpp::stanza::pep::{
    build_avatar_data, build_avatar_metadata, build_ignored_users_element, build_mds_displayed,
    build_nick, build_pep_configure_node_iq, build_pep_delete_node_iq, build_pep_publish_iq,
    build_pep_query_iq, build_pep_retract_iq, build_pinned_conversations_element,
    build_saved_message, compute_avatar_sha1_hex, ox_public_key_node, parse_avatar_data,
    parse_avatar_metadata, parse_ignored_users_element, parse_mds_item, parse_nick,
    parse_ox_pubkey, parse_ox_public_keys_list, parse_ox_secretkey, parse_pep_items_iq,
    parse_pinned_conversations_element, parse_saved_message, AccessModel, AvatarInfo, MaxItems,
    OxPublicKeyMetadata, PepEventKind, PepItem, PinnedConversationEntry, PublishOptions,
    SavedMessagePayload, SendLastPublished,
};
use yakyu_xmpp::stanza::{
    bare_jid, jid_domain, jid_localpart, jid_resource, next_id, parse_stanza_error, parse_xml,
    DataForm, DataFormField, IqType, MessageType,
};
use yakyu_xmpp::transport::{element_to_xml, XmppTransport};

use crate::e2ee::{
    build_ox_body_element, build_ox_reply_element, E2eeProvider, OpenPgpProvider,
    PQC_DOWNGRADE_NOTE,
};
use crate::error::{CoreError, CoreResult};
use crate::protocol::{
    AccountConfig, AccountSnapshot, BackupDestination, BackupSource, ConnectionSecurityReport,
    ConnectionStatus, ContactResourcePresence, ConversationSummary, CoreCommand, CoreEvent,
    FastTokenSnapshot, MucInvitationRecord, MucOccupant, NotificationPayload, OpenPgpAccountStatus,
    PeerKeySummary, PinnedConversationItem, SavedMessageItem, UploadFileResult,
};
use crate::{canonical_bare_jid, nc, now_ms, now_utc};

const KV_NS_XMPP_SYNC: &str = "xmpp-sync";
const KV_SM_TOKEN_JSON: &str = "sm-resume-token";
const KV_SM_SESSION_STATE_JSON: &str = "sm-session-state";
const KV_SERVER_CAPS_CACHE_JSON: &str = "server-caps-cache";
const KV_IGNORED_USERS_JSON: &str = "ignored-users";
const KV_NS_AUTH: &str = "auth";
const KV_FAST_TOKEN_JSON: &str = "fast_token";
const KV_USER_AGENT_ID: &str = "user_agent_id";
/// Budget (ms) for best-effort XEP-0484 §6 server-side FAST token invalidation on logout.
pub const FAST_TOKEN_INVALIDATION_TIMEOUT_MS: u64 = 5_000;
const KV_NS_CONV_PREFS: &str = "conversation-prefs";
const KV_CONV_NOTIFY_PREFIX: &str = "notify:";
const KV_CONV_PLAINTEXT_PREFIX: &str = "plaintext:";
const KV_CONV_NONANON_ACK_PREFIX: &str = "nonanon-ack:";
const OMEMO_LEGACY_NS: &str = "eu.siacs.conversations.axolotl";
const OMEMO_V2_NS: &str = "urn:xmpp:omemo:2";
pub const KV_NS_AVATAR_CACHE: &str = "avatar-cache";
const KV_NS_PENDING_OX_UPDATES: &str = "pending-ox-updates";
const KV_NS_ARCHIVED_OX_MESSAGES: &str = "archived-ox-messages";
const YAKYU_CAPS_NODE: &str = "https://yakyu.chat/caps";
const PEER_DISCOVERY_COOLDOWN_MS: i64 = 60_000;
const AVATAR_NEGATIVE_CACHE_TTL_MS: i64 = 6 * 60 * 60 * 1000;
const SERVER_CAPS_CACHE_TTL_MS: i64 = 24 * 60 * 60 * 1000;
const SM_RESUME_STALE_MS: i64 = 120_000;
const MAX_BOOTSTRAP_PEER_DISCOVERIES: usize = 16;
const MAX_MUC_CONFLICT_RETRIES: u8 = 3;
const MUC_JOIN_PRIORITY_WINDOW_MS: i64 = 2_500;
const MAX_CACHED_POLLS: usize = 512;
const MAX_PENDING_INVITATIONS: usize = 128;
const MAX_PENDING_SUBSCRIPTIONS: usize = 256;
const PENDING_OX_UPDATE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const MAX_REACTIONS_PER_SENDER: usize = 20;
const MAX_REACTION_EMOJI_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MessageUpdateOutcome {
    Applied,
    Rejected,
    TargetNotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BgBootstrapTask {
    DiscoverCapabilities,
    SyncAccountPepMetadata,
    CheckOwnKeyAndSyncVerifications,
    FetchMamCatchup {
        pages_remaining: u8,
    },
    FetchMucMamCatchup {
        room_jid: String,
        pages_remaining: u8,
    },
    DiscoverMissingPeerKeys {
        remaining_peers: Option<VecDeque<String>>,
    },
    RefreshRosterAndBookmarks,
    RedecryptPendingMessages,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SmSessionState {
    #[serde(default)]
    joined_mucs: BTreeSet<String>,
    #[serde(default)]
    muc_nicks: BTreeMap<String, String>,
    #[serde(default)]
    muc_subjects: BTreeMap<String, String>,
    #[serde(default)]
    contact_presences: BTreeMap<String, BTreeMap<String, ContactResourcePresence>>,
    #[serde(default)]
    server_features: Vec<String>,
    #[serde(default)]
    upload_service_jid: Option<String>,
    #[serde(default)]
    upload_max_file_size: Option<u64>,
    #[serde(default)]
    upload_supports_retention: bool,
    #[serde(default)]
    muc_service_jid: Option<String>,
    #[serde(default)]
    last_connected_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerCapsCache {
    #[serde(default)]
    server_features: Vec<String>,
    #[serde(default)]
    upload_service_jid: Option<String>,
    #[serde(default)]
    upload_max_file_size: Option<u64>,
    #[serde(default)]
    upload_supports_retention: bool,
    #[serde(default)]
    muc_service_jid: Option<String>,
    #[serde(default)]
    cached_at_ms: i64,
    /// True once XEP-0313 §3 account bare-JID `disco#info` has been merged alongside domain
    /// features. Defaults to `false` on legacy caches so upgrades immediately re-probe Prosody
    /// bare-JID MAM / fulltext / push features.
    #[serde(default)]
    account_disco_probed: bool,
}

#[derive(Debug, Clone)]
struct ActiveMamQuery {
    archive_jid: String,
    stored_message_count: usize,
}

/// Subscription stream returned by [`EventBus::subscribe`], compatible with both Native and WASM.
pub type EventSubscription = mpsc::UnboundedReceiver<CoreEvent>;

/// Sequenced subscription stream returned by [`EventBus::subscribe_sequenced`], tagging each event
/// with a monotonically increasing sequence number so lock-free snapshot caches can drop stale
/// pre-refresh events (e.g. a queued `Disconnected` arriving after an SM-resume reconnect).
pub type SequencedEventSubscription = mpsc::UnboundedReceiver<(u64, CoreEvent)>;
type SequencedEventSender = mpsc::UnboundedSender<(u64, CoreEvent)>;

/// Multi-subscriber broadcast bus for [`CoreEvent`]s backed by `futures::channel::mpsc`.
#[derive(Clone, Default)]
pub struct EventBus {
    seq: Arc<AtomicU64>,
    subscribers: Arc<Mutex<Vec<mpsc::UnboundedSender<CoreEvent>>>>,
    sequenced_subscribers: Arc<Mutex<Vec<SequencedEventSender>>>,
}

impl EventBus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Latest monotonically increasing sequence number emitted on this bus.
    pub fn current_seq(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Subscribe to all future [`CoreEvent`]s emitted on this bus.
    pub fn subscribe(&self) -> EventSubscription {
        let (tx, rx) = mpsc::unbounded();
        if let Ok(mut list) = self.subscribers.lock() {
            list.push(tx);
        }
        rx
    }

    /// Subscribe to all future `(seq, CoreEvent)` pairs emitted on this bus.
    pub fn subscribe_sequenced(&self) -> SequencedEventSubscription {
        let (tx, rx) = mpsc::unbounded();
        if let Ok(mut list) = self.sequenced_subscribers.lock() {
            list.push(tx);
        }
        rx
    }

    /// Emit `event` to all live subscribers, pruning any dropped receivers.
    pub fn emit(&self, event: CoreEvent) {
        let seq = {
            if let Ok(mut seq_list) = self.sequenced_subscribers.lock() {
                let next_seq = self.seq.fetch_add(1, Ordering::AcqRel) + 1;
                seq_list.retain(|tx| tx.unbounded_send((next_seq, event.clone())).is_ok());
                next_seq
            } else {
                self.seq.fetch_add(1, Ordering::AcqRel) + 1
            }
        };
        let _ = seq;
        if let Ok(mut list) = self.subscribers.lock() {
            list.retain(|tx| tx.unbounded_send(event.clone()).is_ok());
        }
    }
}

/// Complete per-account XMPP + E2EE session controller.
pub struct AccountSession {
    config: AccountConfig,
    account_jid: String,
    store: Arc<dyn AccountStore>,
    client: Option<XmppClient>,
    openpgp: OpenPgpProvider,
    extra_e2ee: Vec<Box<dyn E2eeProvider>>,
    status: ConnectionStatus,
    events: EventBus,
    initialized: bool,
    has_bootstrapped_in_process: bool,
    muc_occupants: BTreeMap<String, BTreeMap<String, MucOccupant>>,
    muc_subjects: BTreeMap<String, String>,
    muc_nicks: BTreeMap<String, String>,
    muc_base_nicks: BTreeMap<String, String>,
    joined_mucs: BTreeSet<String>,
    joining_mucs: BTreeSet<String>,
    joining_mucs_started_at_ms: BTreeMap<String, i64>,
    sm_resumed_mucs: BTreeSet<String>,
    known_muc_jids: BTreeSet<String>,
    muc_configured_rooms: BTreeSet<String>,
    muc_room_features: BTreeMap<String, Vec<String>>,
    contact_presences: BTreeMap<String, BTreeMap<String, ContactResourcePresence>>,
    own_resources: BTreeMap<String, ContactResourcePresence>,
    own_nickname: Option<String>,
    own_avatar_hash: Option<String>,
    own_presence_show: Option<String>,
    own_presence_status: Option<String>,
    server_features: Vec<String>,
    upload_service_jid: Option<String>,
    upload_max_file_size: Option<u64>,
    upload_supports_retention: bool,
    muc_service_jid: Option<String>,
    server_caps_cached_at_ms: Option<i64>,
    server_caps_account_disco_probed: bool,
    pending_subscriptions: BTreeSet<String>,
    pending_invitations: Vec<MucInvitationRecord>,
    ignored_users: Vec<String>,
    conv_notify_levels: BTreeMap<String, String>,
    conv_forced_plaintext: BTreeSet<String>,
    polls: BTreeMap<String, PollDefinition>,
    peer_discovery_cooldown_ms: BTreeMap<String, i64>,
    pending_discovery_peers: BTreeSet<String>,
    stale_peer_keys_needing_refresh: BTreeSet<String>,
    active_mam_queries: BTreeMap<String, ActiveMamQuery>,
    muc_join_retries: BTreeMap<String, u8>,
    muc_join_passwords: BTreeMap<String, String>,
    bookmark_foreign_extensions: BTreeMap<String, Vec<String>>,
    bg_bootstrap_queue: VecDeque<BgBootstrapTask>,
    fast_invalidation_transport: Mutex<Option<Box<dyn XmppTransport>>>,
    /// Cached canonical bare JIDs of roster entries with `To` or `Both` presence subscription
    /// so `SendChatState` checks presence subscription in O(1) RAM without scanning the store.
    roster_bare_jids: HashSet<String>,
    /// Latest trusted server `stanza-id` observed on live personal messages, flushed into
    /// `mam_cursors` periodically and before disconnect / MAM catchup.
    live_mam_newest_id: Option<String>,
    mam_cursor_dirty: bool,
    /// Debounce tracking for hot-path XEP-0198 SM state persistence.
    sm_last_persisted_ms: i64,
    sm_stanzas_since_persist: u32,
    sm_session_dirty: bool,
    /// Gate for verbose `CoreEvent::RawStanza` emissions (XML console opt-in).
    raw_stanza_capture: bool,
    /// Optional native SPKI certificate-pinning store + pending reviews shared by the host
    /// (used for best-effort FAST token invalidation connections on logout).
    #[cfg(not(target_arch = "wasm32"))]
    tls_trust: Option<(
        Arc<yakyu_xmpp::trust::TrustedStore>,
        Arc<yakyu_xmpp::trust::PendingReviews>,
    )>,
}

impl AccountSession {
    /// Construct a new disconnected session for `config` backed by `store` and `events`.
    pub fn new(config: AccountConfig, store: Arc<dyn AccountStore>, events: EventBus) -> Self {
        let account_jid = canonical_bare_jid(&config.jid);
        let openpgp = OpenPgpProvider::new(&account_jid);
        Self {
            config,
            account_jid,
            store,
            client: None,
            openpgp,
            extra_e2ee: Vec::new(),
            status: ConnectionStatus::Disconnected,
            events,
            initialized: false,
            has_bootstrapped_in_process: false,
            muc_occupants: BTreeMap::new(),
            muc_subjects: BTreeMap::new(),
            muc_nicks: BTreeMap::new(),
            muc_base_nicks: BTreeMap::new(),
            joined_mucs: BTreeSet::new(),
            joining_mucs: BTreeSet::new(),
            joining_mucs_started_at_ms: BTreeMap::new(),
            sm_resumed_mucs: BTreeSet::new(),
            known_muc_jids: BTreeSet::new(),
            muc_configured_rooms: BTreeSet::new(),
            muc_room_features: BTreeMap::new(),
            contact_presences: BTreeMap::new(),
            own_resources: BTreeMap::new(),
            own_nickname: None,
            own_avatar_hash: None,
            own_presence_show: None,
            own_presence_status: None,
            server_features: Vec::new(),
            upload_service_jid: None,
            upload_max_file_size: None,
            upload_supports_retention: false,
            muc_service_jid: None,
            server_caps_cached_at_ms: None,
            server_caps_account_disco_probed: false,
            pending_subscriptions: BTreeSet::new(),
            pending_invitations: Vec::new(),
            ignored_users: Vec::new(),
            conv_notify_levels: BTreeMap::new(),
            conv_forced_plaintext: BTreeSet::new(),
            polls: BTreeMap::new(),
            peer_discovery_cooldown_ms: BTreeMap::new(),
            pending_discovery_peers: BTreeSet::new(),
            stale_peer_keys_needing_refresh: BTreeSet::new(),
            active_mam_queries: BTreeMap::new(),
            muc_join_retries: BTreeMap::new(),
            muc_join_passwords: BTreeMap::new(),
            bookmark_foreign_extensions: BTreeMap::new(),
            bg_bootstrap_queue: VecDeque::new(),
            fast_invalidation_transport: Mutex::new(None),
            roster_bare_jids: HashSet::new(),
            live_mam_newest_id: None,
            mam_cursor_dirty: false,
            sm_last_persisted_ms: 0,
            sm_stanzas_since_persist: 0,
            sm_session_dirty: false,
            raw_stanza_capture: false,
            #[cfg(not(target_arch = "wasm32"))]
            tls_trust: None,
        }
    }

    /// Attach the host's native SPKI certificate-pinning store and pending review state so
    /// out-of-band connections (such as logout FAST token invalidation) honor saved server pins.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_tls_trust(
        &mut self,
        store: Arc<yakyu_xmpp::trust::TrustedStore>,
        reviews: Arc<yakyu_xmpp::trust::PendingReviews>,
    ) {
        self.tls_trust = Some((store, reviews));
    }

    /// Stage a one-shot custom transport for XEP-0484 §6 server-side FAST token invalidation
    /// (used by deterministic tests and custom transport hosts).
    pub fn set_fast_invalidation_transport(&self, transport: Box<dyn XmppTransport>) {
        if let Ok(mut guard) = self.fast_invalidation_transport.lock() {
            *guard = Some(transport);
        }
    }

    /// Replace the default [`OpenPgpProvider`] (e.g. to attach native on-disk `KeyStorage`).
    pub fn with_openpgp(mut self, openpgp: OpenPgpProvider) -> Self {
        self.openpgp = openpgp;
        self
    }

    /// Register an additional pluggable [`E2eeProvider`] (e.g. OMEMO) alongside OpenPGP.
    pub fn register_e2ee_provider(&mut self, provider: Box<dyn E2eeProvider>) {
        self.extra_e2ee.push(provider);
    }

    pub fn config(&self) -> &AccountConfig {
        &self.config
    }

    /// Update the per-account minimum TLS security level enforced on future connections.
    pub fn set_min_security_level(&mut self, level: Option<u8>) {
        self.config.min_security_level = level;
    }

    /// Return the live TLS/transport security report when connected,
    /// `Some(ConnectionSecurityReport::disconnected())` when disconnected or errored, or `None` while connecting/reconnecting.
    pub fn connection_security(&self) -> Option<ConnectionSecurityReport> {
        match self.status {
            ConnectionStatus::Connected => {
                self.client.as_ref().and_then(|c| c.connection_security())
            }
            ConnectionStatus::Disconnected | ConnectionStatus::Error(_) => {
                Some(ConnectionSecurityReport::disconnected())
            }
            ConnectionStatus::Connecting | ConnectionStatus::Reconnecting => None,
        }
    }

    pub fn account_jid(&self) -> &str {
        &self.account_jid
    }

    pub fn bound_jid(&self) -> Option<&str> {
        self.client.as_ref().and_then(|c| c.bound_jid())
    }

    pub fn status(&self) -> &ConnectionStatus {
        &self.status
    }

    pub fn is_connected(&self) -> bool {
        self.client
            .as_ref()
            .map(|c| c.is_connected())
            .unwrap_or(false)
    }

    /// Whether the active XMPP stream was resumed via XEP-0198 Stream Management.
    pub fn is_resumed(&self) -> bool {
        self.client
            .as_ref()
            .map(|c| c.sm_state().is_resumed())
            .unwrap_or(false)
    }

    pub fn has_client(&self) -> bool {
        self.client.is_some()
    }

    /// Monotonic count of inbound XMPP transport frames observed on the active stream.
    pub fn inbound_frame_count(&self) -> u64 {
        self.client
            .as_ref()
            .map(|c| c.inbound_frame_count())
            .unwrap_or(0)
    }

    pub fn store(&self) -> &Arc<dyn AccountStore> {
        &self.store
    }

    pub fn openpgp(&self) -> &OpenPgpProvider {
        &self.openpgp
    }

    pub fn openpgp_mut(&mut self) -> &mut OpenPgpProvider {
        &mut self.openpgp
    }

    pub fn extra_e2ee_providers(&self) -> &[Box<dyn E2eeProvider>] {
        &self.extra_e2ee
    }

    /// Load OpenPGP keys & trust state from `AccountStore` (safe to call before connecting).
    pub async fn initialize(&mut self) -> CoreResult<()> {
        if self.initialized {
            return Ok(());
        }
        self.openpgp.ensure_loaded(self.store.as_ref()).await?;
        let existing = self.store.get_account().await?;
        if let Some(acc) = existing {
            if self.own_nickname.is_none() {
                self.own_nickname = acc.display_name;
            }
            if self.own_avatar_hash.is_none() {
                self.own_avatar_hash = acc.avatar_hash;
            }
        } else {
            self.store
                .put_account(&AccountRecord {
                    jid: self.account_jid.clone(),
                    resource: self.config.resource.clone(),
                    display_name: None,
                    avatar_hash: None,
                    host_override: self.config.host_override.clone(),
                    port_override: self.config.port_override,
                    use_direct_tls: matches!(
                        self.config.transport_mode,
                        crate::protocol::AccountTransportMode::DirectTls
                    ),
                    ws_url: self.config.ws_url.clone(),
                    created_at: now_ms(),
                })
                .await?;
        }
        if self.conv_notify_levels.is_empty() {
            for (k, v) in self
                .store
                .list_kv_prefix(KV_NS_CONV_PREFS, KV_CONV_NOTIFY_PREFIX)
                .await?
            {
                if let Some(conv_jid) = k.strip_prefix(KV_CONV_NOTIFY_PREFIX) {
                    if let Ok(level) = String::from_utf8(v) {
                        if !level.is_empty() {
                            self.conv_notify_levels.insert(conv_jid.to_owned(), level);
                        }
                    }
                }
            }
        }
        if self.conv_forced_plaintext.is_empty() {
            for (k, v) in self
                .store
                .list_kv_prefix(KV_NS_CONV_PREFS, KV_CONV_PLAINTEXT_PREFIX)
                .await?
            {
                if let Some(conv_jid) = k.strip_prefix(KV_CONV_PLAINTEXT_PREFIX) {
                    if v == b"1" {
                        self.conv_forced_plaintext.insert(conv_jid.to_owned());
                    }
                }
            }
        }
        if self.ignored_users.is_empty() {
            if let Some(bytes) = self
                .store
                .get_kv(KV_NS_XMPP_SYNC, KV_IGNORED_USERS_JSON)
                .await?
            {
                if let Ok(list) = serde_json::from_slice::<Vec<String>>(&bytes) {
                    self.ignored_users = list;
                }
            }
        }
        // Hydrate cached server capabilities (24h TTL) so upload / MUC service JIDs and
        // feature flags are known immediately at startup before network discovery runs.
        if let Some(bytes) = self
            .store
            .get_kv(KV_NS_XMPP_SYNC, KV_SERVER_CAPS_CACHE_JSON)
            .await?
        {
            if let Ok(cache) = serde_json::from_slice::<ServerCapsCache>(&bytes) {
                if now_ms().saturating_sub(cache.cached_at_ms) < SERVER_CAPS_CACHE_TTL_MS {
                    if self.server_features.is_empty() {
                        self.server_features = cache.server_features;
                    }
                    if self.upload_service_jid.is_none() {
                        self.upload_service_jid = cache.upload_service_jid;
                    }
                    if self.upload_max_file_size.is_none() {
                        self.upload_max_file_size = cache.upload_max_file_size;
                    }
                    if cache.upload_supports_retention {
                        self.upload_supports_retention = true;
                    }
                    if self.muc_service_jid.is_none() {
                        self.muc_service_jid = cache.muc_service_jid;
                    }
                    self.server_caps_cached_at_ms = Some(cache.cached_at_ms);
                    self.server_caps_account_disco_probed = cache.account_disco_probed;
                }
            }
        }
        // Ensure every persisted MUC bookmark has a Groupchat conversation row immediately
        // so Rooms appear in `snapshot.conversations` from Frame 1 even while offline.
        let persisted_bookmarks = self.store.list_bookmarks().await?;
        for bm in &persisted_bookmarks {
            let room = canonical_bare_jid(&bm.room_jid);
            if !room.is_empty() {
                self.known_muc_jids.insert(room.clone());
                if let Some(ref nick) = bm.nick {
                    if !nick.trim().is_empty() {
                        self.muc_nicks
                            .entry(room.clone())
                            .or_insert_with(|| nick.clone());
                    }
                }
                if let Some(ref level) = bm.notify_level {
                    if !level.trim().is_empty() {
                        self.conv_notify_levels
                            .entry(room)
                            .or_insert_with(|| level.clone());
                    }
                }
            }
        }
        for conv in self.store.list_conversations().await? {
            if conv.kind == ConversationKind::Groupchat {
                let room = canonical_bare_jid(&conv.jid);
                if !room.is_empty() {
                    self.known_muc_jids.insert(room);
                }
            }
        }
        self.ensure_bookmark_conversations(&persisted_bookmarks)
            .await?;
        let persisted_roster = self.store.list_roster().await?;
        self.sync_roster_bare_jids(&persisted_roster);
        self.initialized = true;
        Ok(())
    }

    /// Clear persisted authentication credentials such as XEP-0484 FAST tokens on explicit logout/removal.
    pub async fn clear_auth_tokens(&self) -> CoreResult<()> {
        let _ = self.store.delete_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await?;
        Ok(())
    }

    /// Read any persisted (or legacy-configured) XEP-0484 FAST token and its bound `user_agent_id`,
    /// then IMMEDIATELY delete `KV_FAST_TOKEN_JSON` from local storage and clear in-memory config
    /// fields so local logout state is always clean even if server-side invalidation fails.
    pub async fn take_and_clear_fast_token(
        &mut self,
    ) -> CoreResult<Option<(FastToken, Option<String>)>> {
        let mut token = self.load_persisted_fast_token().await?;
        if token.is_none() {
            if let Some(ref raw) = self.config.fast_token {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    token = Some(FastToken {
                        token: trimmed.to_owned(),
                        expiry: self.config.fast_token_expiry.clone(),
                    });
                }
            }
        }
        let user_agent_id = match self.store.get_kv(KV_NS_AUTH, KV_USER_AGENT_ID).await? {
            Some(bytes) => String::from_utf8(bytes)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    self.config
                        .user_agent_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                }),
            None => self
                .config
                .user_agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        };

        let _ = self.store.delete_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await?;
        self.config.fast_token = None;
        self.config.fast_token_expiry = None;

        Ok(token.map(|t| (t, user_agent_id)))
    }

    /// Run a bounded best-effort XEP-0484 §6 server-side FAST token invalidation over a
    /// caller-supplied [`XmppTransport`]. Returns `true` iff the server confirmed `<success/>`.
    pub async fn invalidate_fast_token_with_transport(
        &self,
        transport: Box<dyn XmppTransport>,
        token: FastToken,
        user_agent_id: Option<String>,
    ) -> bool {
        let mut cfg = XmppClientConfig::new(self.account_jid.clone(), String::new());
        cfg.fast_token = Some(token);
        cfg.user_agent_id = user_agent_id;
        cfg.prefer_sasl2 = true;
        let mut client = XmppClient::new(cfg, transport);
        client
            .invalidate_fast_token(FAST_TOKEN_INVALIDATION_TIMEOUT_MS)
            .await
            .is_ok()
    }

    /// Perform best-effort XEP-0484 §6 server-side FAST token invalidation using either a staged
    /// transport (for tests/custom hosts) or a short-lived dial to the configured XMPP server,
    /// bounded by [`FAST_TOKEN_INVALIDATION_TIMEOUT_MS`] so logout never hangs.
    pub async fn invalidate_fast_token_best_effort(
        &mut self,
        token: FastToken,
        user_agent_id: Option<String>,
    ) -> bool {
        let staged = self
            .fast_invalidation_transport
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        if let Some(transport) = staged {
            return self
                .invalidate_fast_token_with_transport(transport, token, user_agent_id)
                .await;
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use crate::protocol::AccountTransportMode;
            use yakyu_xmpp::transport_native::{NativeTcpTransport, NativeTransportConfig};

            if self.config.transport_mode == AccountTransportMode::WebSocket {
                return false;
            }
            let domain = jid_domain(&self.account_jid).to_owned();
            let mut net_cfg = NativeTransportConfig::for_domain(domain);
            net_cfg.host_override = self.config.host_override.clone();
            net_cfg.port_override = self.config.port_override;
            net_cfg.tls_insecure = self.config.tls_insecure;
            net_cfg.min_security_level = self.config.min_security_level.unwrap_or(0);
            net_cfg.connect_timeout =
                std::time::Duration::from_millis(FAST_TOKEN_INVALIDATION_TIMEOUT_MS);
            net_cfg.direct_tls = match self.config.transport_mode {
                AccountTransportMode::Auto => None,
                AccountTransportMode::DirectTls => Some(true),
                AccountTransportMode::StartTls => Some(false),
                AccountTransportMode::WebSocket => return false,
            };
            if let Some((ref store, ref reviews)) = self.tls_trust {
                net_cfg.trust_context = Some(yakyu_xmpp::trust::NativeTlsTrustContext {
                    account_jid: self.account_jid.clone(),
                    domain: net_cfg.domain.clone(),
                    window_label: "main".to_owned(),
                    approval_challenge: None,
                    store: Arc::clone(store),
                    reviews: Arc::clone(reviews),
                });
            }
            let jid = self.account_jid.clone();
            let fut = async move {
                let transport = NativeTcpTransport::connect(&net_cfg).await?;
                let mut cfg = XmppClientConfig::new(jid, String::new());
                cfg.fast_token = Some(token);
                cfg.user_agent_id = user_agent_id;
                cfg.prefer_sasl2 = true;
                let mut client = XmppClient::new(cfg, Box::new(transport));
                client
                    .invalidate_fast_token(FAST_TOKEN_INVALIDATION_TIMEOUT_MS)
                    .await
            };
            matches!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(FAST_TOKEN_INVALIDATION_TIMEOUT_MS),
                    fut,
                )
                .await,
                Ok(Ok(()))
            )
        }

        #[cfg(target_arch = "wasm32")]
        {
            use yakyu_xmpp::transport_wasm::WasmWebSocketTransport;

            let Some(ws_url) = self.config.ws_url.clone().filter(|u| !u.trim().is_empty()) else {
                return false;
            };
            let Ok(transport) = WasmWebSocketTransport::connect(&ws_url).await else {
                return false;
            };
            self.invalidate_fast_token_with_transport(Box::new(transport), token, user_agent_id)
                .await
        }
    }

    /// Perform the XMPP stream handshake (SASL/Bind/XEP-0198 SM resume or enable) over `transport`,
    /// persist SM & FAST state, and emit `ConnectionChanged`.
    pub async fn connect_with_transport(
        &mut self,
        transport: Box<dyn XmppTransport>,
    ) -> CoreResult<()> {
        self.initialize().await?;
        let was_reconnecting = matches!(self.status, ConnectionStatus::Reconnecting);
        if !was_reconnecting {
            self.set_status(ConnectionStatus::Connecting);
        }

        let sm_resume_token = self.load_persisted_sm_token().await?;
        let had_sm_token = sm_resume_token.is_some();
        let mut fast_token = self.load_persisted_fast_token().await?;
        let mut seeded_legacy_fast = false;
        if fast_token.is_none() {
            if let Some(ref legacy_tok) = self.config.fast_token {
                let trimmed = legacy_tok.trim();
                if !trimmed.is_empty() {
                    let seeded = FastToken {
                        token: trimmed.to_owned(),
                        expiry: self.config.fast_token_expiry.clone(),
                    };
                    let _ = self.persist_fast_token(&seeded).await;
                    fast_token = Some(seeded);
                    seeded_legacy_fast = true;
                }
            }
        }
        let user_agent_id = self
            .load_or_create_user_agent_id_with_hint(
                self.config.user_agent_id.as_deref(),
                seeded_legacy_fast,
            )
            .await?;

        let mut cfg = XmppClientConfig::new(
            self.account_jid.clone(),
            self.config.password.clone().unwrap_or_default(),
        );
        cfg.resource = self.config.resource.clone();
        cfg.sm_resume_token = sm_resume_token;
        cfg.fast_token = fast_token;
        cfg.user_agent_id = Some(user_agent_id);

        let mut client = XmppClient::new(cfg, transport);
        let connect_event = match client.connect().await {
            Ok(ev) => ev,
            Err(err) => {
                if had_sm_token
                    && matches!(
                        err,
                        yakyu_xmpp::XmppError::Protocol(_)
                            | yakyu_xmpp::XmppError::StreamError { .. }
                    )
                {
                    let _ = self.clear_sm_state().await;
                }
                let is_auth_refused = matches!(err, yakyu_xmpp::XmppError::AuthRefused(_));
                let is_fast_proof_failed =
                    matches!(err, yakyu_xmpp::XmppError::FastServerProofFailed(_));
                let is_connection_policy =
                    matches!(err, yakyu_xmpp::XmppError::ConnectionPolicy(_));
                if is_fast_proof_failed
                    || (is_auth_refused && self.config.password.as_deref().unwrap_or("").is_empty())
                {
                    let _ = self
                        .store
                        .delete_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
                        .await;
                    self.config.fast_token = None;
                    self.config.fast_token_expiry = None;
                }
                if is_auth_refused
                    || is_fast_proof_failed
                    || is_connection_policy
                    || !was_reconnecting
                {
                    self.set_status(ConnectionStatus::Error(err.to_string()));
                } else {
                    self.set_status(ConnectionStatus::Reconnecting);
                }
                return Err(CoreError::Xmpp(err));
            }
        };

        if let Some(tok) = client.fast_token() {
            let _ = self.persist_fast_token(tok).await;
        }
        if let XmppEvent::Connected {
            fast_token: Some(ref tok),
            ..
        } = connect_event
        {
            let _ = self.persist_fast_token(tok).await;
        }

        let has_active_sm = client.sm_resume_token().is_some();
        self.client = Some(client);
        if has_active_sm {
            self.persist_sm_state().await?;
        } else if had_sm_token {
            let _ = self.clear_sm_state().await;
        }

        let bound_jid = match &connect_event {
            XmppEvent::Connected { bound_jid, .. } | XmppEvent::Resumed { bound_jid, .. } => {
                Some(bound_jid.clone())
            }
            _ => self.bound_jid().map(str::to_owned),
        };

        let fast_token = self.build_connection_fast_token_snapshot().await;
        self.status = ConnectionStatus::Connected;
        let connection_security = self.connection_security();
        self.events.emit(CoreEvent::ConnectionChanged {
            account_jid: self.account_jid.clone(),
            status: ConnectionStatus::Connected,
            bound_jid,
            fast_token,
            connection_security,
        });
        Ok(())
    }

    /// Fast Phase-A post-connect XEP session bootstrap:
    /// 1) Pipeline Carbons + Roster + Bookmarks + Blocklist in ONE round-trip.
    /// 2) Send Initial Presence carrying XEP-0115 Entity Capabilities FIRST (before MUC joins).
    /// 3) Auto-join all bookmarked rooms marked `autojoin: true`.
    /// 4) Drain any buffered inbound events (presences / MUC self-presences).
    /// 5) Enqueue non-blocking Phase-B background tasks (Capabilities, Own-Key/Verifications,
    ///    MAM catchup, Missing Peer Key Discovery) for cooperative execution by hosts via
    ///    [`Self::run_next_background_bootstrap_step`] or [`Self::flush_background_bootstrap`].
    pub async fn bootstrap_session(&mut self) -> CoreResult<()> {
        self.bootstrap_session_with_rejoin(Vec::new()).await
    }

    async fn bootstrap_session_with_rejoin(
        &mut self,
        previously_joined_rooms: Vec<(String, String, Option<String>)>,
    ) -> CoreResult<()> {
        // 1. Pipeline Carbons + Roster + Bookmarks + Blocklist in ONE round-trip (1 RTT vs 4).
        let batch = vec![
            build_carbons_enable_iq(None),
            build_roster_get_iq(None),
            build_pep_query_iq(None, ns::BOOKMARKS, None, None, None),
            build_blocklist_get_iq(None),
        ];
        let mut bookmarks_loaded: Option<Vec<MucBookmarkRecord>> = None;
        match self
            .require_client_mut()?
            .send_iqs_pipelined(batch, Some(6_000))
            .await
        {
            Ok(replies) => {
                let mut it = replies.into_iter();
                let _carbons = it.next();
                if let Some(Ok(roster_reply)) = it.next() {
                    if let Some(items) = parse_roster_iq(&roster_reply) {
                        let _ = self.apply_roster_items(&items, true).await;
                    }
                }
                if let Some(Ok(bm_reply)) = it.next() {
                    // Only prune stale local bookmarks on an authoritative `Ok(reply)` with `<pubsub>`;
                    // if PEP bookmarks returned `item-not-found` or error, preserve local bookmarks.
                    if let Ok(bms) = self.apply_bookmarks_pep_reply(&bm_reply).await {
                        bookmarks_loaded = Some(bms);
                    }
                }
                if let Some(Ok(blk_reply)) = it.next() {
                    if let Ok(jids) = parse_blocklist_iq(&blk_reply) {
                        let normalized: Vec<String> =
                            jids.into_iter().map(|j| canonical_bare_jid(&j)).collect();
                        let _ = self.store.set_blocked_jids(&normalized).await;
                        self.events.emit(CoreEvent::BlockingUpdated {
                            account_jid: self.account_jid.clone(),
                            blocked_jids: normalized,
                        });
                    }
                }
            }
            Err(err) => {
                if !self.is_connected() {
                    self.drop_dead_connection_preserving_sm().await;
                    return Err(CoreError::Xmpp(err));
                }
                tracing::warn!(
                    "Phase-A bootstrap IQ batch failed for {} while still connected: {err}",
                    self.account_jid
                );
            }
        }
        let bookmarks = match bookmarks_loaded {
            Some(b) => b,
            None => self.store.list_bookmarks().await.unwrap_or_default(),
        };

        // 2. Send Initial Presence carrying XEP-0115 Entity Capabilities FIRST (before MUC joins).
        let (caps_node, caps_ver) = self.client_caps_pair();
        let show = self
            .own_presence_show
            .as_deref()
            .and_then(PresenceShow::parse);
        let status = self.own_presence_status.clone();
        if let Err(err) = self
            .require_client_mut()?
            .send_stanza(build_presence(
                show,
                status.as_deref(),
                None,
                Some((caps_node, caps_ver)),
                None,
            ))
            .await
        {
            if !self.is_connected() {
                self.drop_dead_connection_preserving_sm().await;
                return Err(CoreError::Xmpp(err));
            }
            tracing::warn!(
                "Initial presence send failed for {}: {err}",
                self.account_jid
            );
        }

        // 3. Auto-join rooms marked `autojoin: true`, respecting the non-anonymous public room
        //    privacy gate so unacknowledged public non-anonymous rooms never leak the user's real JID.
        //    Pipeline all uncached autojoin `disco#info` queries + `nonanon-ack:` checks upfront
        //    in ONE round-trip instead of N serial IQs.
        let autojoin_candidates: Vec<String> = bookmarks
            .iter()
            .filter(|bm| bm.autojoin)
            .map(|bm| canonical_bare_jid(&bm.room_jid))
            .filter(|room| !room.is_empty())
            .collect();
        let acked_nonanon = self
            .prefetch_autojoin_non_anonymous_disco(&autojoin_candidates)
            .await;

        let mut autojoined_rooms: Vec<String> = Vec::new();
        let mut bm_by_room: BTreeMap<String, &MucBookmarkRecord> = BTreeMap::new();
        for bm in &bookmarks {
            let room = canonical_bare_jid(&bm.room_jid);
            if !room.is_empty() {
                bm_by_room.insert(room.clone(), bm);
            }
            if bm.autojoin {
                if room.is_empty() {
                    continue;
                }
                if self.should_skip_autojoin_from_cached_features(&room, &acked_nonanon) {
                    tracing::info!(
                        account = %self.account_jid,
                        room = %room,
                        "skipping autojoin of unacknowledged public non-anonymous MUC room"
                    );
                    continue;
                }
                let nick = bm
                    .nick
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| self.own_nickname.clone())
                    .unwrap_or_else(|| self.default_nick());
                let room_supports_mam = self
                    .muc_room_features
                    .get(&room)
                    .is_some_and(|feats| feats.iter().any(|f| f == ns::MAM));
                let join_max_stanzas = if room_supports_mam { Some(0) } else { Some(50) };
                if let Err(err) = self
                    .send_muc_join_internal(&room, &nick, bm.password.clone(), join_max_stanzas)
                    .await
                {
                    if !self.is_connected() {
                        self.drop_dead_connection_preserving_sm().await;
                        return Err(err);
                    }
                    tracing::warn!("autojoin MUC '{room}' failed: {err}");
                } else {
                    autojoined_rooms.push(room);
                }
            }
        }

        // 3b. On an in-process reconnect where XEP-0198 SM expired (`!resumed`), also rejoin
        //     any non-quickchat rooms the user was actively joined in before the drop so an open
        //     room never flips back to "Join to participate" after a transient network outage.
        for (room, prev_nick, prev_pw) in previously_joined_rooms {
            if room.is_empty()
                || is_quick_chat_jid(&room)
                || autojoined_rooms.iter().any(|r| r == &room)
                || self.joined_mucs.contains(&room)
                || self.joining_mucs.contains(&room)
            {
                continue;
            }
            let bm = bm_by_room.get(&room).copied();
            let nick = if !prev_nick.trim().is_empty() {
                prev_nick
            } else {
                bm.and_then(|b| b.nick.clone())
                    .filter(|s| !s.trim().is_empty())
                    .or_else(|| self.own_nickname.clone())
                    .unwrap_or_else(|| self.default_nick())
            };
            let password = prev_pw.or_else(|| bm.and_then(|b| b.password.clone()));
            let room_supports_mam = self
                .muc_room_features
                .get(&room)
                .is_some_and(|feats| feats.iter().any(|f| f == ns::MAM));
            let join_max_stanzas = if room_supports_mam { Some(0) } else { Some(50) };
            if let Err(err) = self
                .send_muc_join_internal(&room, &nick, password, join_max_stanzas)
                .await
            {
                if !self.is_connected() {
                    self.drop_dead_connection_preserving_sm().await;
                    return Err(err);
                }
                tracing::warn!("reconnect rejoin MUC '{room}' failed: {err}");
            } else {
                autojoined_rooms.push(room);
            }
        }

        // 4. Drain buffered inbound events (presences / MUC self-presences) immediately.
        self.drain_buffered_events().await?;

        // 5. Mark in-process bootstrap done, persist SM state, and enqueue Phase-B tasks.
        self.has_bootstrapped_in_process = true;
        self.sm_session_dirty = true;
        self.persist_sm_state().await?;

        self.bg_bootstrap_queue.clear();
        if !self.is_server_caps_cache_fresh() {
            self.bg_bootstrap_queue
                .push_back(BgBootstrapTask::DiscoverCapabilities);
        }
        self.bg_bootstrap_queue
            .push_back(BgBootstrapTask::SyncAccountPepMetadata);
        self.bg_bootstrap_queue
            .push_back(BgBootstrapTask::CheckOwnKeyAndSyncVerifications);
        self.bg_bootstrap_queue
            .push_back(BgBootstrapTask::FetchMamCatchup {
                pages_remaining: 10,
            });
        for room_jid in autojoined_rooms {
            self.bg_bootstrap_queue
                .push_back(BgBootstrapTask::FetchMucMamCatchup {
                    room_jid,
                    pages_remaining: 4,
                });
        }
        self.bg_bootstrap_queue
            .push_back(BgBootstrapTask::DiscoverMissingPeerKeys {
                remaining_peers: None,
            });
        self.bg_bootstrap_queue
            .push_back(BgBootstrapTask::RedecryptPendingMessages);
        Ok(())
    }

    /// Connect over `transport` and run [`Self::bootstrap_session`] on fresh (non-resumed) sessions,
    /// or perform cold-process / stale SM-resume state hydration (presence probe + MUC rejoin)
    /// when XEP-0198 resumption succeeds across a process restart or long sleep.
    pub async fn connect_and_bootstrap(
        &mut self,
        transport: Box<dyn XmppTransport>,
    ) -> CoreResult<()> {
        self.connect_with_transport(transport).await?;
        let resumed = self
            .client
            .as_ref()
            .map(|c| c.sm_state().is_resumed())
            .unwrap_or(false);
        if !resumed {
            // Preserve actively joined non-quickchat rooms from this running process before
            // clearing stale session maps so an SM-expired network drop rejoins them cleanly
            // without forcing the user to click "Join" again.
            let previously_joined_rooms: Vec<(String, String, Option<String>)> =
                if self.has_bootstrapped_in_process {
                    self.joined_mucs
                        .union(&self.joining_mucs)
                        .filter(|room| !is_quick_chat_jid(room))
                        .map(|room| {
                            let nick = self
                                .muc_nicks
                                .get(room)
                                .cloned()
                                .or_else(|| self.own_nickname.clone())
                                .unwrap_or_else(|| self.default_nick());
                            let pw = self.muc_join_passwords.get(room).cloned();
                            (room.clone(), nick, pw)
                        })
                        .collect()
                } else {
                    Vec::new()
                };
            self.joined_mucs.clear();
            self.joining_mucs.clear();
            self.joining_mucs_started_at_ms.clear();
            self.sm_resumed_mucs.clear();
            self.muc_configured_rooms.clear();
            self.muc_occupants.clear();
            self.muc_base_nicks.clear();
            self.muc_join_passwords.clear();
            self.contact_presences.clear();
            self.own_resources.clear();
            self.bg_bootstrap_queue.clear();
            self.openpgp.invalidate_all_peer_key_freshness();
            self.peer_discovery_cooldown_ms.clear();
            self.stale_peer_keys_needing_refresh.clear();
            for peer in self.openpgp.cached_peer_jids() {
                if peer != self.account_jid {
                    self.stale_peer_keys_needing_refresh.insert(peer);
                }
            }
            let _ = self.clear_sm_session_state().await;
            Box::pin(self.bootstrap_session_with_rejoin(previously_joined_rooms)).await?;
        } else {
            let persisted_sm = self
                .load_persisted_sm_session_state()
                .await
                .ok()
                .flatten();
            let elapsed_ms = persisted_sm
                .as_ref()
                .map(|s| now_ms().saturating_sub(s.last_connected_at_ms))
                .unwrap_or(i64::MAX);
            let persisted_rooms_missing_occupants = persisted_sm.as_ref().is_some_and(|s| {
                s.joined_mucs
                    .iter()
                    .any(|r| self.muc_occupants.get(r).is_none_or(|m| m.is_empty()))
            });
            let need_resume_rehydration = !self.has_bootstrapped_in_process
                || elapsed_ms > SM_RESUME_STALE_MS
                || persisted_rooms_missing_occupants;

            if need_resume_rehydration {
                // 1. Restore persisted capabilities, subjects, and nicks into RAM.
                let mut persisted_joined = BTreeSet::new();
                let mut persisted_nicks = BTreeMap::new();
                if let Some(st) = persisted_sm {
                    if self.server_features.is_empty() {
                        self.server_features = st.server_features;
                    }
                    if self.upload_service_jid.is_none() {
                        self.upload_service_jid = st.upload_service_jid;
                    }
                    if self.upload_max_file_size.is_none() {
                        self.upload_max_file_size = st.upload_max_file_size;
                    }
                    if st.upload_supports_retention {
                        self.upload_supports_retention = true;
                    }
                    if self.muc_service_jid.is_none() {
                        self.muc_service_jid = st.muc_service_jid;
                    }
                    for (room, subj) in st.muc_subjects {
                        self.muc_subjects.entry(room).or_insert(subj);
                    }
                    for (room, nick) in &st.muc_nicks {
                        self.muc_nicks
                            .entry(room.clone())
                            .or_insert_with(|| nick.clone());
                    }
                    // Restore last-known roster contact presences on cold XEP-0198 SM resume
                    // (RFC 6121 §4.3.1 forbids c2s `<presence type='probe'/>`, and Prosody
                    // preserves online status across SM resume without re-broadcasting roster
                    // presences; any changes during disconnect arrive via the SM replay queue
                    // drained right below).
                    if self.contact_presences.is_empty() && !st.contact_presences.is_empty() {
                        self.contact_presences = st.contact_presences;
                    }
                    persisted_joined = st.joined_mucs;
                    persisted_nicks = st.muc_nicks;
                    self.sm_resumed_mucs = persisted_joined.clone();
                }

                // 2. Send Initial Presence with XEP-0115 Caps (RFC 6121 §4.3.1 forbids clients
                //    from sending `<presence type='probe'/>` over c2s; the server pushes roster
                //    presences automatically upon initial presence).
                let (caps_node, caps_ver) = self.client_caps_pair();
                let show = self
                    .own_presence_show
                    .as_deref()
                    .and_then(PresenceShow::parse);
                let status = self.own_presence_status.clone();
                if let Err(err) = self
                    .require_client_mut()?
                    .send_stanza(build_presence(
                        show,
                        status.as_deref(),
                        None,
                        Some((caps_node, caps_ver)),
                        None,
                    ))
                    .await
                {
                    if !self.is_connected() {
                        self.drop_dead_connection_preserving_sm().await;
                        return Err(CoreError::Xmpp(err));
                    }
                    tracing::warn!(
                        "SM-resume initial presence send failed for {}: {err}",
                        self.account_jid
                    );
                }

                // 3. Re-join every room in persisted `joined_mucs` union `autojoin` bookmarks.
                let bookmarks = self.store.list_bookmarks().await.unwrap_or_default();
                let mut bm_by_room: BTreeMap<String, MucBookmarkRecord> = BTreeMap::new();
                let mut rooms_to_join: BTreeSet<String> = persisted_joined.clone();
                for r in &self.joined_mucs {
                    rooms_to_join.insert(r.clone());
                }
                for bm in bookmarks {
                    let room = canonical_bare_jid(&bm.room_jid);
                    if !room.is_empty() {
                        if bm.autojoin {
                            rooms_to_join.insert(room.clone());
                        }
                        bm_by_room.insert(room, bm);
                    }
                }
                let mut rejoined_rooms: Vec<String> = Vec::new();
                for room in rooms_to_join {
                    let bm = bm_by_room.get(&room);
                    let nick = persisted_nicks
                        .get(&room)
                        .cloned()
                        .or_else(|| self.muc_nicks.get(&room).cloned())
                        .or_else(|| {
                            bm.and_then(|b| b.nick.clone())
                                .filter(|s| !s.trim().is_empty())
                        })
                        .or_else(|| self.own_nickname.clone())
                        .unwrap_or_else(|| self.default_nick());
                    let password = self
                        .muc_join_passwords
                        .get(&room)
                        .cloned()
                        .or_else(|| bm.and_then(|b| b.password.clone()));
                    let max_stanzas = Some(50);
                    self.muc_occupants.remove(&room);
                    if let Err(err) = self
                        .send_muc_join_internal(&room, &nick, password, max_stanzas)
                        .await
                    {
                        if !self.is_connected() {
                            self.drop_dead_connection_preserving_sm().await;
                            return Err(err);
                        }
                        tracing::warn!("SM-resume MUC rejoin '{room}' failed: {err}");
                    } else {
                        rejoined_rooms.push(room);
                    }
                }

                // 4. Drain buffered events, mark bootstrapped, and enqueue background refresh.
                self.drain_buffered_events().await?;
                self.has_bootstrapped_in_process = true;
                self.sm_session_dirty = true;
                self.persist_sm_state().await?;

                self.bg_bootstrap_queue.clear();
                self.bg_bootstrap_queue
                    .push_back(BgBootstrapTask::RefreshRosterAndBookmarks);
                if self.server_features.is_empty() || !self.is_server_caps_cache_fresh() {
                    self.bg_bootstrap_queue
                        .push_back(BgBootstrapTask::DiscoverCapabilities);
                }
                self.bg_bootstrap_queue
                    .push_back(BgBootstrapTask::FetchMamCatchup {
                        pages_remaining: 10,
                    });
                for room_jid in rejoined_rooms {
                    self.bg_bootstrap_queue
                        .push_back(BgBootstrapTask::FetchMucMamCatchup {
                            room_jid,
                            pages_remaining: 4,
                        });
                }
                self.bg_bootstrap_queue
                    .push_back(BgBootstrapTask::DiscoverMissingPeerKeys {
                        remaining_peers: None,
                    });
                self.bg_bootstrap_queue
                    .push_back(BgBootstrapTask::RedecryptPendingMessages);
            } else {
                self.drain_buffered_events().await?;
                self.persist_sm_state().await?;
            }
        }
        Ok(())
    }

    /// Returns `true` while Phase-B background bootstrap tasks remain queued.
    pub fn has_pending_background_bootstrap(&self) -> bool {
        !self.bg_bootstrap_queue.is_empty()
    }

    /// Returns `true` when any room in `joining_mucs` was sent a join presence within the last
    /// `2_500ms` (`MUC_JOIN_PRIORITY_WINDOW_MS`), signaling pump loops to prioritize draining
    /// inbound MUC `110` self-presences before running low-priority Phase-B tasks.
    pub fn has_fresh_joining_mucs(&self) -> bool {
        self.next_joining_muc_grace_deadline_ms().is_some()
    }

    /// Returns the earliest remaining grace deadline (`started_at_ms + MUC_JOIN_PRIORITY_WINDOW_MS`)
    /// among currently fresh joining MUCs, or `None` when no fresh joining MUCs remain.
    pub fn next_joining_muc_grace_deadline_ms(&self) -> Option<i64> {
        if self.joining_mucs.is_empty() {
            return None;
        }
        let now = now_ms();
        self.joining_mucs
            .iter()
            .filter_map(|room| self.joining_mucs_started_at_ms.get(room).copied())
            .map(|started_at| started_at.saturating_add(MUC_JOIN_PRIORITY_WINDOW_MS))
            .filter(|&deadline| deadline > now)
            .min()
    }

    /// Returns `true` when the active XMPP client has buffered inbound events awaiting drain.
    pub fn has_buffered_events(&self) -> bool {
        self.client.as_ref().is_some_and(|c| c.has_buffered_events())
    }

    /// Pop and execute ONE queued Phase-B background bootstrap task, drain buffered events,
    /// and return `Ok(true)` if additional steps remain queued.
    pub async fn run_next_background_bootstrap_step(&mut self) -> CoreResult<bool> {
        let Some(task) = self.bg_bootstrap_queue.pop_front() else {
            return Ok(false);
        };
        if !self.is_connected() {
            self.bg_bootstrap_queue.clear();
            return Ok(false);
        }
        match task {
            BgBootstrapTask::DiscoverCapabilities => {
                let _ = self.discover_server_capabilities().await;
            }
            BgBootstrapTask::SyncAccountPepMetadata => {
                let _ = self.sync_account_pep_metadata_internal().await;
            }
            BgBootstrapTask::CheckOwnKeyAndSyncVerifications => {
                if self.openpgp.primary_key().is_some() {
                    let _ = self.check_own_key_consistency_internal().await;
                    let _ = self.sync_verifications_pull_internal().await;
                }
            }
            BgBootstrapTask::FetchMamCatchup { pages_remaining } => {
                let _ = self.flush_live_mam_cursor().await;
                let cursor = self.store.get_mam_cursor(&self.account_jid).await?;
                let after = cursor.and_then(|c| c.newest_id);
                let before = if after.is_none() {
                    Some(String::new())
                } else {
                    None
                };
                match self
                    .fetch_mam_internal_with_timeout(
                        None,
                        None,
                        None,
                        None,
                        before,
                        after.clone(),
                        Some(50),
                        Some(5_000),
                    )
                    .await
                {
                    Ok(fin) => {
                        let advanced = fin
                            .rsm
                            .last
                            .as_deref()
                            .is_some_and(|last| after.as_deref() != Some(last));
                        if after.is_some() && !fin.complete && pages_remaining > 1 && advanced {
                            self.bg_bootstrap_queue
                                .push_front(BgBootstrapTask::FetchMamCatchup {
                                    pages_remaining: pages_remaining - 1,
                                });
                        }
                    }
                    Err(CoreError::Xmpp(yakyu_xmpp::XmppError::StanzaError(ref info)))
                        if after.is_some() && info.condition == "item-not-found" =>
                    {
                        tracing::warn!(
                            account = %self.account_jid,
                            "personal MAM cursor expired (<item-not-found/>); resetting via newest-50 <before/> query"
                        );
                        let _ = self
                            .fetch_mam_internal_with_timeout(
                                None,
                                None,
                                None,
                                None,
                                Some(String::new()),
                                None,
                                Some(50),
                                Some(5_000),
                            )
                            .await;
                    }
                    Err(err) => {
                        tracing::warn!(
                            account = %self.account_jid,
                            "background MAM catchup failed: {err}"
                        );
                    }
                }
            }
            BgBootstrapTask::FetchMucMamCatchup {
                room_jid,
                pages_remaining,
            } => {
                if self
                    .muc_room_features
                    .get(&room_jid)
                    .is_some_and(|feats| !feats.iter().any(|f| f == ns::MAM))
                {
                    // Room already advertised its features without XEP-0313 MAM; skip immediately.
                } else {
                    let cursor = self.store.get_mam_cursor(&room_jid).await?;
                    let after = cursor.and_then(|c| c.newest_id);
                    let before = if after.is_none() {
                        Some(String::new())
                    } else {
                        None
                    };
                    match self
                        .fetch_mam_internal_with_timeout(
                            Some(room_jid.clone()),
                            None,
                            None,
                            None,
                            before,
                            after.clone(),
                            Some(50),
                            Some(5_000),
                        )
                        .await
                    {
                        Ok(fin) => {
                            let advanced = fin
                                .rsm
                                .last
                                .as_deref()
                                .is_some_and(|last| after.as_deref() != Some(last));
                            if after.is_some() && !fin.complete && pages_remaining > 1 && advanced {
                                self.bg_bootstrap_queue
                                    .push_front(BgBootstrapTask::FetchMucMamCatchup {
                                        room_jid,
                                        pages_remaining: pages_remaining - 1,
                                    });
                            }
                        }
                        Err(CoreError::Xmpp(yakyu_xmpp::XmppError::StanzaError(ref info)))
                            if after.is_some() && info.condition == "item-not-found" =>
                        {
                            tracing::warn!(
                                account = %self.account_jid,
                                room = %room_jid,
                                "MUC MAM cursor expired (<item-not-found/>); resetting via newest-50 <before/> query"
                            );
                            let _ = self
                                .fetch_mam_internal_with_timeout(
                                    Some(room_jid),
                                    None,
                                    None,
                                    None,
                                    Some(String::new()),
                                    None,
                                    Some(50),
                                    Some(5_000),
                                )
                                .await;
                        }
                        Err(_) => {}
                    }
                }
            }
            BgBootstrapTask::DiscoverMissingPeerKeys { remaining_peers } => {
                let mut queue = match remaining_peers {
                    Some(q) => q,
                    None => self.collect_missing_peer_key_candidates().await,
                };
                if let Some(peer) = queue.pop_front() {
                    if self.discover_peer_keys_if_needed(&peer).await {
                        let _ = self
                            .redecrypt_pending_messages_scoped(Some(&peer), false)
                            .await;
                    }
                }
                if !queue.is_empty() && self.is_connected() {
                    self.bg_bootstrap_queue
                        .push_back(BgBootstrapTask::DiscoverMissingPeerKeys {
                            remaining_peers: Some(queue),
                        });
                }
            }
            BgBootstrapTask::RefreshRosterAndBookmarks => {
                let batch = vec![
                    build_roster_get_iq(None),
                    build_pep_query_iq(None, ns::BOOKMARKS, None, None, None),
                ];
                let mut bookmarks_loaded: Option<Vec<MucBookmarkRecord>> = None;
                if let Ok(replies) = self
                    .require_client_mut()?
                    .send_iqs_pipelined(batch, Some(5_000))
                    .await
                {
                    let mut it = replies.into_iter();
                    if let Some(Ok(roster_reply)) = it.next() {
                        if let Some(items) = parse_roster_iq(&roster_reply) {
                            let _ = self.apply_roster_items(&items, true).await;
                        }
                    }
                    if let Some(bm_res) = it.next() {
                        match bm_res {
                            Ok(bm_reply) => {
                                if let Ok(bms) = self.apply_bookmarks_pep_reply(&bm_reply).await {
                                    bookmarks_loaded = Some(bms);
                                }
                            }
                            Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                                if info.condition == "item-not-found" =>
                            {
                                if let Ok(bms) = self.store.list_bookmarks().await {
                                    let _ = self.ensure_bookmark_conversations(&bms).await;
                                    bookmarks_loaded = Some(bms);
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
                if let Some(bms) = bookmarks_loaded {
                    let candidates: Vec<String> = bms
                        .iter()
                        .filter(|bm| bm.autojoin)
                        .map(|bm| canonical_bare_jid(&bm.room_jid))
                        .filter(|room| {
                            !room.is_empty()
                                && !self.joined_mucs.contains(room)
                                && !self.joining_mucs.contains(room)
                        })
                        .collect();
                    let acked_nonanon = self
                        .prefetch_autojoin_non_anonymous_disco(&candidates)
                        .await;
                    for bm in bms {
                        if bm.autojoin {
                            let room = canonical_bare_jid(&bm.room_jid);
                            if !room.is_empty()
                                && !self.joined_mucs.contains(&room)
                                && !self.joining_mucs.contains(&room)
                                && !self
                                    .should_skip_autojoin_from_cached_features(&room, &acked_nonanon)
                            {
                                let nick = bm
                                    .nick
                                    .clone()
                                    .filter(|s| !s.trim().is_empty())
                                    .or_else(|| self.own_nickname.clone())
                                    .unwrap_or_else(|| self.default_nick());
                                let room_supports_mam = self
                                    .muc_room_features
                                    .get(&room)
                                    .is_some_and(|feats| feats.iter().any(|f| f == ns::MAM));
                                let join_max = if room_supports_mam { Some(0) } else { Some(50) };
                                let _ = self
                                    .send_muc_join_internal(
                                        &room,
                                        &nick,
                                        bm.password.clone(),
                                        join_max,
                                    )
                                    .await;
                            }
                        }
                    }
                }
            }
            BgBootstrapTask::RedecryptPendingMessages => {
                let _ = self.redecrypt_pending_messages_scoped(None, false).await;
            }
        }
        let _ = self.drain_buffered_events().await;
        let _ = self.persist_sm_state().await;
        Ok(!self.bg_bootstrap_queue.is_empty())
    }

    /// Execute all remaining queued Phase-B background bootstrap steps to completion
    /// (convenient for CLI one-shot commands and tests).
    pub async fn flush_background_bootstrap(&mut self) -> CoreResult<()> {
        while self.run_next_background_bootstrap_step().await? {}
        Ok(())
    }

    async fn drain_buffered_events(&mut self) -> CoreResult<()> {
        #[cfg(target_arch = "wasm32")]
        let mut drained_count: usize = 0;
        while let Some(ev) = self.client.as_mut().and_then(|c| c.pop_buffered_event()) {
            if let Err(err) = Box::pin(self.handle_xmpp_event(ev)).await {
                tracing::warn!(
                    account = %self.account_jid,
                    "error handling buffered XMPP event (continuing drain): {err}"
                );
            }
            #[cfg(target_arch = "wasm32")]
            {
                drained_count += 1;
                if drained_count % 8 == 0 {
                    wasm_yield_now().await;
                }
            }
        }
        Ok(())
    }

    async fn send_muc_join_internal(
        &mut self,
        room: &str,
        nick: &str,
        password: Option<String>,
        max_stanzas: Option<u32>,
    ) -> CoreResult<()> {
        let room_bare = canonical_bare_jid(room);
        let effective_max_stanzas = match max_stanzas {
            Some(v) => Some(v),
            None => {
                let room_supports_mam = self
                    .muc_room_features
                    .get(&room_bare)
                    .is_some_and(|feats| feats.iter().any(|f| f == ns::MAM));
                if room_supports_mam {
                    Some(0)
                } else {
                    None
                }
            }
        };
        let opts = MucJoinOptions {
            password: password.clone(),
            max_stanzas: effective_max_stanzas,
            since: None,
        };
        let mut presence = build_muc_join_presence(&room_bare, nick, &opts);
        if let Some(ref show_str) = self.own_presence_show {
            if !show_str.is_empty() {
                presence.append_child(
                    Element::builder("show", ns::JABBER_CLIENT)
                        .append(show_str.as_str())
                        .build(),
                );
            }
        }
        if let Some(ref status_str) = self.own_presence_status {
            if !status_str.is_empty() {
                presence.append_child(
                    Element::builder("status", ns::JABBER_CLIENT)
                        .append(status_str.as_str())
                        .build(),
                );
            }
        }
        self.require_client_mut()?.send_stanza(presence).await?;
        self.joining_mucs.insert(room_bare.clone());
        self.joining_mucs_started_at_ms
            .insert(room_bare.clone(), now_ms());
        self.muc_nicks.insert(room_bare.clone(), nick.to_owned());
        self.muc_base_nicks
            .insert(room_bare.clone(), nick.to_owned());
        self.muc_join_retries.insert(room_bare.clone(), 0);
        self.known_muc_jids.insert(room_bare.clone());
        if let Some(pw) = password.filter(|p| !p.is_empty()) {
            self.muc_join_passwords.insert(room_bare.clone(), pw);
        } else {
            self.muc_join_passwords.remove(&room_bare);
        }
        self.events.emit(CoreEvent::MucJoining {
            account_jid: self.account_jid.clone(),
            room_jid: room_bare,
            nick: nick.to_owned(),
        });
        Ok(())
    }

    /// Gracefully disconnect the XMPP stream (`</stream:stream>`) and clear persisted XEP-0198
    /// SM resume tokens so the next login opens a fresh stream cleanly.
    pub async fn disconnect(&mut self) -> CoreResult<()> {
        let _ = self.flush_live_mam_cursor().await;
        if let Some(mut client) = self.client.take() {
            let _ = client.disconnect().await;
        }
        self.joined_mucs.clear();
        self.joining_mucs.clear();
        self.joining_mucs_started_at_ms.clear();
        self.sm_resumed_mucs.clear();
        self.muc_configured_rooms.clear();
        self.muc_occupants.clear();
        self.muc_base_nicks.clear();
        self.muc_join_retries.clear();
        self.muc_join_passwords.clear();
        self.contact_presences.clear();
        self.own_resources.clear();
        self.bg_bootstrap_queue.clear();
        self.has_bootstrapped_in_process = false;
        self.sm_session_dirty = false;
        let _ = self.clear_sm_state().await;
        self.set_status(ConnectionStatus::Disconnected);
        Ok(())
    }

    /// Tear down a dead/broken connection WITHOUT sending `</stream:stream>` and WITHOUT clearing
    /// the persisted XEP-0198 SM resume token, transitioning status directly to
    /// [`ConnectionStatus::Reconnecting`] (NEVER `Disconnected`) so UI hosts keep `<ChatLayout />`
    /// mounted with an inline reconnecting indicator instead of flashing `<LoginScreen />`.
    pub async fn drop_dead_connection_preserving_sm(&mut self) {
        let _ = self.drain_buffered_events().await;
        self.sm_session_dirty = true;
        let _ = self.persist_sm_state().await;
        self.client = None;
        self.set_status(ConnectionStatus::Reconnecting);
    }

    /// Strictly cancel-safe read of the next raw [`XmppEvent`] from the XMPP client.
    ///
    /// Safe to cancel inside `tokio::select!` / `futures::select!`: performs NO store mutations
    /// or event processing until [`Self::process_xmpp_event`] is called. On stream EOF or error,
    /// transitions connection status to `Reconnecting` (or `Error` only on `AuthRefused`) and
    /// emits `CoreEvent::ConnectionChanged`.
    pub async fn poll_next_xmpp_event(&mut self) -> CoreResult<Option<XmppEvent>> {
        let res = {
            let client = self.require_client_mut()?;
            client.poll_next_raw_event().await
        };
        match res {
            Ok(Some(event)) => Ok(Some(event)),
            Ok(None) => {
                let _ = self.persist_sm_state().await;
                self.set_status(ConnectionStatus::Reconnecting);
                Ok(None)
            }
            Err(err) => {
                let _ = self.persist_sm_state().await;
                if !self.is_connected() {
                    if matches!(err, yakyu_xmpp::XmppError::AuthRefused(_)) {
                        self.set_status(ConnectionStatus::Error(err.to_string()));
                    } else {
                        self.set_status(ConnectionStatus::Reconnecting);
                    }
                }
                Err(CoreError::Xmpp(err))
            }
        }
    }

    async fn dispatch_and_handle_xmpp_event(
        &mut self,
        event: XmppEvent,
        return_event: bool,
    ) -> CoreResult<Option<XmppEvent>> {
        let resolved = match event {
            XmppEvent::RawElement(_) => {
                let dispatch_res = {
                    let client = self.require_client_mut()?;
                    client.dispatch_polled_event(event).await
                };
                match dispatch_res {
                    Ok(Some(ev)) => ev,
                    Ok(None) => {
                        let _ = self.persist_sm_state_debounced().await;
                        return Ok(None);
                    }
                    Err(err) => {
                        let _ = self.persist_sm_state().await;
                        if !self.is_connected() {
                            if matches!(err, yakyu_xmpp::XmppError::AuthRefused(_)) {
                                self.set_status(ConnectionStatus::Error(err.to_string()));
                            } else {
                                self.set_status(ConnectionStatus::Reconnecting);
                            }
                        }
                        return Err(CoreError::Xmpp(err));
                    }
                }
            }
            other => other,
        };
        if return_event {
            let ret = resolved.clone();
            self.handle_xmpp_event(resolved).await?;
            let _ = self.persist_sm_state_debounced().await;
            Ok(Some(ret))
        } else {
            self.handle_xmpp_event(resolved).await?;
            let _ = self.persist_sm_state_debounced().await;
            Ok(None)
        }
    }

    /// Uncancellable processing of an already-dequeued [`XmppEvent`] (SM counting, auto-ack/pong
    /// replies, OpenPGP decrypt, SQLite persistence, PEP discovery, SM state persistence, and
    /// [`CoreEvent`] emission).
    pub async fn process_xmpp_event(&mut self, event: XmppEvent) -> CoreResult<()> {
        let _ = self.dispatch_and_handle_xmpp_event(event, false).await?;
        Ok(())
    }

    /// Fire-and-forget keepalive probe: requests an XEP-0198 SM `<r/>` ack (best-effort if SM
    /// is enabled) and writes an XEP-0199 `<iq type='get' id='ka-...'><ping xmlns='urn:xmpp:ping'/></iq>`
    /// WITHOUT waiting for the pong. The incoming pong/SM-ack is observed cleanly by the
    /// cancel-safe [`Self::poll_next_xmpp_event`] loop without blocking or cancelling writes.
    pub async fn send_keepalive_ping(&mut self) -> CoreResult<()> {
        let domain = jid_domain(&self.account_jid).to_owned();
        let ping_iq = yakyu_xmpp::stanza::iq::build_ping_iq(Some(&domain), Some(&next_id("ka")));
        let client = self.require_client_mut()?;
        let _ = client.request_sm_ack().await;
        client.send_stanza(ping_iq).await?;
        Ok(())
    }

    /// Send a bounded XEP-0199 server ping (and SM `<r/>` if enabled). Uses the client's internal
    /// read-side IQ timeout so writes are never cancelled mid-frame; if the ping fails or times out,
    /// tears down the dead socket while preserving the SM resume token and marks the session disconnected.
    pub async fn ping_keepalive(&mut self) -> CoreResult<()> {
        let domain = jid_domain(&self.account_jid).to_owned();
        let ping_iq = yakyu_xmpp::stanza::iq::build_ping_iq(Some(&domain), None);
        let ping_res: CoreResult<()> = {
            let client = self.require_client_mut()?;
            let _ = client.request_sm_ack().await;
            client
                .send_iq_with_timeout(ping_iq, 15_000)
                .await
                .map(|_| ())
                .map_err(CoreError::Xmpp)
        };

        if let Err(err) = ping_res {
            self.drop_dead_connection_preserving_sm().await;
            return Err(err);
        }

        // Drain any events buffered while awaiting the pong IQ.
        self.drain_buffered_events().await?;
        Ok(())
    }

    /// Poll a single incoming [`XmppEvent`] from the XMPP client, apply state & store updates,
    /// and emit corresponding [`CoreEvent`]s. Returns `Ok(None)` when the transport reaches EOF.
    pub async fn pump_once(&mut self) -> CoreResult<Option<XmppEvent>> {
        loop {
            let Some(event) = self.poll_next_xmpp_event().await? else {
                return Ok(None);
            };
            if let Some(resolved) = self.dispatch_and_handle_xmpp_event(event, true).await? {
                return Ok(Some(resolved));
            }
        }
    }

    /// Continuously pump incoming XMPP events until clean stream closure or error.
    pub async fn run_loop(&mut self) -> CoreResult<()> {
        while let Some(ev) = self.pump_once().await? {
            if matches!(ev, XmppEvent::Disconnected { .. }) {
                break;
            }
        }
        Ok(())
    }

    /// Process an [`XmppEvent`] into `AccountStore` mutations, OpenPGP updates, and [`CoreEvent`] broadcasts.
    pub async fn handle_xmpp_event(&mut self, event: XmppEvent) -> CoreResult<()> {
        match event {
            XmppEvent::Connected {
                bound_jid,
                fast_token,
                ..
            } => {
                if let Some(ref tok) = fast_token {
                    let _ = self.persist_fast_token(tok).await;
                }
                let fast_token_snap = self.build_connection_fast_token_snapshot().await;
                self.status = ConnectionStatus::Connected;
                let connection_security = self.connection_security();
                self.events.emit(CoreEvent::ConnectionChanged {
                    account_jid: self.account_jid.clone(),
                    status: ConnectionStatus::Connected,
                    bound_jid: Some(bound_jid),
                    fast_token: fast_token_snap,
                    connection_security,
                });
            }
            XmppEvent::Resumed { bound_jid, .. } => {
                let fast_token_snap = self.build_connection_fast_token_snapshot().await;
                self.status = ConnectionStatus::Connected;
                let connection_security = self.connection_security();
                self.events.emit(CoreEvent::ConnectionChanged {
                    account_jid: self.account_jid.clone(),
                    status: ConnectionStatus::Connected,
                    bound_jid: Some(bound_jid),
                    fast_token: fast_token_snap,
                    connection_security,
                });
            }
            XmppEvent::Disconnected { .. } => {
                self.sm_session_dirty = true;
                let _ = self.persist_sm_state().await;
                self.set_status(ConnectionStatus::Reconnecting);
            }
            XmppEvent::Message { message, raw } => {
                if self.should_emit_inbound_raw_stanza(&raw) {
                    if let Ok(xml) = element_to_xml(&raw) {
                        self.events.emit(CoreEvent::RawStanza {
                            account_jid: self.account_jid.clone(),
                            direction: "in".into(),
                            xml,
                            timestamp_ms: now_ms(),
                        });
                    }
                }
                if let Some(vr) = parse_muc_voice_request(&raw) {
                    self.events.emit(CoreEvent::MucVoiceRequestReceived {
                        account_jid: self.account_jid.clone(),
                        room_jid: canonical_bare_jid(&vr.room_jid),
                        request_id: vr.request_id,
                        user_jid: vr.user_jid,
                        user_nick: vr.user_nick,
                        role: vr.role,
                    });
                    return Ok(());
                }
                if let Some(inv) = parse_muc_invitation(&raw) {
                    let rec = MucInvitationRecord {
                        room_jid: canonical_bare_jid(&inv.room_jid),
                        from: canonical_bare_jid(&inv.from),
                        reason: inv.reason,
                        password: inv.password,
                        is_quick_chat: inv.is_quick_chat,
                    };
                    let from_domain = jid_domain(&rec.from).to_ascii_lowercase();
                    let blocked_jids = self.store.list_blocked_jids().await.unwrap_or_default();
                    let is_blocked = blocked_jids.iter().any(|b| {
                        let b_norm = canonical_bare_jid(b);
                        b_norm == rec.from || b_norm == from_domain || b_norm == rec.room_jid
                    });
                    let is_ignored = self
                        .ignored_users
                        .iter()
                        .any(|u| canonical_bare_jid(u) == rec.from);
                    if !is_blocked && !is_ignored {
                        if !self
                            .pending_invitations
                            .iter()
                            .any(|i| i.room_jid == rec.room_jid && i.from == rec.from)
                        {
                            if self.pending_invitations.len() >= MAX_PENDING_INVITATIONS {
                                self.pending_invitations.remove(0);
                            }
                            self.pending_invitations.push(rec.clone());
                        }
                        self.events.emit(CoreEvent::MucInvitationReceived {
                            account_jid: self.account_jid.clone(),
                            invitation: rec,
                        });
                    }
                    // XEP-0045 §7.8.2 mediated invitations carry a human-readable fallback `<body>`
                    // for legacy clients; NEVER fall through to 1:1 message storage!
                    return Ok(());
                }
                Box::pin(self.handle_incoming_message(message, raw, false, None, None, None))
                    .await?;
                self.emit_openpgp_status_if_pqc_pins_changed();
            }
            XmppEvent::MamResult(mam) => {
                Box::pin(self.handle_mam_result(mam)).await?;
                self.emit_openpgp_status_if_pqc_pins_changed();
            }
            XmppEvent::PepEvent(pep) => {
                Box::pin(self.handle_pep_event(pep)).await?;
                self.emit_openpgp_status_if_pqc_pins_changed();
            }
            XmppEvent::RosterPush { items, .. } => {
                self.apply_roster_items(&items, false).await?;
            }
            XmppEvent::Presence { presence, muc, raw } => {
                if self.should_emit_inbound_raw_stanza(&raw) {
                    if let Ok(xml) = element_to_xml(&raw) {
                        self.events.emit(CoreEvent::RawStanza {
                            account_jid: self.account_jid.clone(),
                            direction: "in".into(),
                            xml,
                            timestamp_ms: now_ms(),
                        });
                    }
                }
                if presence.presence_type == PresenceType::Error {
                    if let Some(ref from_str) = presence.from {
                        let room_bare = canonical_bare_jid(from_str);
                        let is_muc_room = self.joined_mucs.contains(&room_bare)
                            || self.joining_mucs.contains(&room_bare)
                            || self.muc_nicks.contains_key(&room_bare);
                        if is_muc_room {
                            let err_info = parse_stanza_error(&raw);
                            let cond = err_info
                                .as_ref()
                                .map(|e| e.condition.as_str())
                                .unwrap_or("undefined-condition");
                            let already_joined = self.joined_mucs.contains(&room_bare);
                            let is_joining = self.joining_mucs.contains(&room_bare);
                            if !already_joined {
                                // Join-time error: retry nick conflict ONLY while actively joining
                                // this room (`joining_mucs`), using `muc_base_nicks`, otherwise
                                // abort the pending join cleanly.
                                let retries = self
                                    .muc_join_retries
                                    .get(&room_bare)
                                    .copied()
                                    .unwrap_or(0);
                                if is_joining && cond == "conflict" && retries < MAX_MUC_CONFLICT_RETRIES {
                                    let next_attempt = retries + 1;
                                    self.muc_join_retries
                                        .insert(room_bare.clone(), next_attempt);
                                    let base_nick = self
                                        .muc_base_nicks
                                        .get(&room_bare)
                                        .or_else(|| self.muc_nicks.get(&room_bare))
                                        .cloned()
                                        .unwrap_or_else(|| self.default_nick());
                                    let suffixed = format!("{base_nick}_{next_attempt}");
                                    let pw = match self.muc_join_passwords.get(&room_bare).cloned() {
                                        Some(p) => Some(p),
                                        None => self
                                            .store
                                            .list_bookmarks()
                                            .await
                                            .ok()
                                            .and_then(|bms| {
                                                bms.into_iter()
                                                    .find(|b| {
                                                        canonical_bare_jid(&b.room_jid) == room_bare
                                                    })
                                                    .and_then(|b| b.password)
                                            }),
                                    };
                                    let mut retry_presence = build_muc_join_presence(
                                        &room_bare,
                                        &suffixed,
                                        &MucJoinOptions {
                                            password: pw,
                                            max_stanzas: Some(50),
                                            since: None,
                                        },
                                    );
                                    if let Some(ref show_str) = self.own_presence_show {
                                        if !show_str.is_empty() {
                                            retry_presence.append_child(
                                                Element::builder("show", ns::JABBER_CLIENT)
                                                    .append(show_str.as_str())
                                                    .build(),
                                            );
                                        }
                                    }
                                    if let Some(ref status_str) = self.own_presence_status {
                                        if !status_str.is_empty() {
                                            retry_presence.append_child(
                                                Element::builder("status", ns::JABBER_CLIENT)
                                                    .append(status_str.as_str())
                                                    .build(),
                                            );
                                        }
                                    }
                                    let sent_retry = match self.require_client_mut() {
                                        Ok(client) => client.send_stanza(retry_presence).await.is_ok(),
                                        Err(_) => false,
                                    };
                                    if sent_retry {
                                        self.muc_nicks
                                            .insert(room_bare.clone(), suffixed.clone());
                                        self.joining_mucs.insert(room_bare.clone());
                                        self.joining_mucs_started_at_ms
                                            .insert(room_bare.clone(), now_ms());
                                        self.events.emit(CoreEvent::MucJoining {
                                            account_jid: self.account_jid.clone(),
                                            room_jid: room_bare,
                                            nick: suffixed,
                                        });
                                    } else {
                                        self.joined_mucs.remove(&room_bare);
                                        self.joining_mucs.remove(&room_bare);
                                        self.joining_mucs_started_at_ms.remove(&room_bare);
                                        self.sm_resumed_mucs.remove(&room_bare);
                                        self.muc_occupants.remove(&room_bare);
                                        self.muc_join_passwords.remove(&room_bare);
                                        self.events.emit(CoreEvent::Error {
                                            account_jid: Some(self.account_jid.clone()),
                                            code: format!("muc_presence_{cond}"),
                                            message: format!(
                                                "MUC nick-conflict retry failed to send for {room_bare}"
                                            ),
                                        });
                                        self.events.emit(CoreEvent::MucLeft {
                                            account_jid: self.account_jid.clone(),
                                            room_jid: room_bare,
                                        });
                                    }
                                } else {
                                    self.joined_mucs.remove(&room_bare);
                                    self.joining_mucs.remove(&room_bare);
                                    self.joining_mucs_started_at_ms.remove(&room_bare);
                                    self.sm_resumed_mucs.remove(&room_bare);
                                    self.muc_occupants.remove(&room_bare);
                                    self.muc_join_passwords.remove(&room_bare);
                                    let detail = err_info
                                        .as_ref()
                                        .and_then(|e| e.text.clone())
                                        .unwrap_or_else(|| cond.to_owned());
                                    self.events.emit(CoreEvent::Error {
                                        account_jid: Some(self.account_jid.clone()),
                                        code: format!("muc_presence_{cond}"),
                                        message: format!("MUC error in {room_bare}: {detail}"),
                                    });
                                    self.events.emit(CoreEvent::MucLeft {
                                        account_jid: self.account_jid.clone(),
                                        room_jid: room_bare,
                                    });
                                }
                            } else {
                                // Mid-room error (e.g. failed nick change while already in room):
                                // keep room membership and live occupants intact, emit error only.
                                let detail = err_info
                                    .as_ref()
                                    .and_then(|e| e.text.clone())
                                    .unwrap_or_else(|| cond.to_owned());
                                self.events.emit(CoreEvent::Error {
                                    account_jid: Some(self.account_jid.clone()),
                                    code: format!("muc_presence_{cond}"),
                                    message: format!("MUC error in {room_bare}: {detail}"),
                                });
                            }
                            return Ok(());
                        }
                    }
                }
                if let Some(muc_p) = muc {
                    let room_bare = canonical_bare_jid(&muc_p.room_jid);
                    if !self.muc_nicks.contains_key(&room_bare)
                        && !self.joined_mucs.contains(&room_bare)
                        && !self.joining_mucs.contains(&room_bare)
                    {
                        tracing::warn!(
                            "dropping unsolicited MUC presence from unjoined JID '{}'",
                            room_bare
                        );
                    } else {
                        // XEP-0153 vCard-temp avatar update for MUC occupant (`room@conf/nick`).
                        if let Some(ref from_str) = presence.from {
                            self.invalidate_avatar_cache_if_photo_changed(
                                &raw,
                                &from_str.trim().to_ascii_lowercase(),
                            )
                            .await;
                        }
                        let is_self_by_real_jid = muc_p.real_jid.as_deref().is_some_and(|rj| {
                            self.bound_jid()
                                .is_some_and(|bj| rj.trim().eq_ignore_ascii_case(bj.trim()))
                        });
                        let is_other_resource_by_real_jid =
                            muc_p.real_jid.as_deref().is_some_and(|rj| {
                                self.bound_jid()
                                    .is_some_and(|bj| !rj.trim().eq_ignore_ascii_case(bj.trim()))
                            });
                        let is_self_by_resumed_nick = self.joining_mucs.contains(&room_bare)
                            && self.sm_resumed_mucs.contains(&room_bare)
                            && self.muc_nicks.get(&room_bare).map(String::as_str)
                                == Some(muc_p.nick.as_str());
                        let is_self = muc_p.status_codes.contains(&110)
                            || (self.joining_mucs.contains(&room_bare)
                                && (is_self_by_real_jid || is_self_by_resumed_nick));
                        let is_self_join = !muc_p.unavailable && is_self;
                        let is_nick_change = muc_p.unavailable && muc_p.status_codes.contains(&303);
                        let is_forced_removal = muc_p
                            .status_codes
                            .iter()
                            .any(|c| matches!(c, 301 | 307 | 321 | 322 | 332));
                        // XEP-0045 §7.14: a self-leave MUST carry `<status code='110'/>`, match
                        // our own bound full JID, indicate room/service shutdown (`332`), or be a
                        // forced removal (`301`/`307`/`321`/`322`) not attributed to another
                        // resource. Never treat a sibling device disconnecting with the same nick
                        // (no `110`, different resource) as our own leave!
                        let is_self_leave = muc_p.unavailable
                            && !is_nick_change
                            && (muc_p.status_codes.contains(&110)
                                || is_self_by_real_jid
                                || muc_p.status_codes.contains(&332)
                                || (is_forced_removal
                                    && !is_other_resource_by_real_jid
                                    && self.muc_nicks.get(&room_bare).map(String::as_str)
                                        == Some(muc_p.nick.as_str())));
                        let is_sibling_same_nick_leave = muc_p.unavailable
                            && !is_self_leave
                            && !is_nick_change
                            && self.joined_mucs.contains(&room_bare)
                            && self.muc_nicks.get(&room_bare).map(String::as_str)
                                == Some(muc_p.nick.as_str());
                        let occupant = MucOccupant {
                            room_jid: room_bare.clone(),
                            nick: muc_p.nick.clone(),
                            affiliation: muc_p.affiliation,
                            role: muc_p.role,
                            real_jid: muc_p.real_jid.clone(),
                            occupant_id: muc_p.occupant_id.clone(),
                            hats: muc_p.hats.clone(),
                            online: !muc_p.unavailable,
                            show: presence.show.map(|s| s.as_str().to_owned()),
                            status: presence.status.clone(),
                            avatar_hash: presence.vcard_photo_hash.clone(),
                        };
                        if !is_sibling_same_nick_leave {
                            let room_map = self
                                .muc_occupants
                                .entry(room_bare.clone())
                                .or_default();
                            if muc_p.unavailable {
                                room_map.remove(&muc_p.nick);
                            } else {
                                room_map.insert(muc_p.nick.clone(), occupant.clone());
                            }
                            self.events.emit(CoreEvent::MucOccupantUpdated {
                                account_jid: self.account_jid.clone(),
                                occupant,
                            });
                        }
                        if is_self_join {
                            let was_already_joined = self.joined_mucs.contains(&room_bare);
                            self.joining_mucs.remove(&room_bare);
                            self.joining_mucs_started_at_ms.remove(&room_bare);
                            self.sm_resumed_mucs.remove(&room_bare);
                            self.muc_join_passwords.remove(&room_bare);
                            self.joined_mucs.insert(room_bare.clone());
                            self.muc_nicks.insert(room_bare.clone(), muc_p.nick.clone());
                            self.pending_invitations
                                .retain(|i| i.room_jid != room_bare);
                            if muc_p.status_codes.contains(&201)
                                && !was_already_joined
                                && !self.muc_configured_rooms.contains(&room_bare)
                            {
                                // XEP-0045 §10.1.2 Instant Room: unlock newly created room ONLY when
                                // not explicitly configured via `CreateRoom`, so other participants
                                // can join without hitting `404 item-not-found` on Prosody/ejabberd.
                                let unlock_iq = Element::builder("iq", ns::JABBER_CLIENT)
                                    .attr(nc("type"), "set")
                                    .attr(nc("to"), room_bare.as_str())
                                    .attr(nc("id"), next_id("muc_unlock").as_str())
                                    .append(
                                        Element::builder("query", ns::MUC_OWNER)
                                            .append(
                                                Element::builder("x", ns::DATA_FORMS)
                                                    .attr(nc("type"), "submit")
                                                    .build(),
                                            )
                                            .build(),
                                    )
                                    .build();
                                if let Ok(client) = self.require_client_mut() {
                                    let _ = client.send_stanza(unlock_iq).await;
                                }
                            }
                            self.events.emit(CoreEvent::MucJoined {
                                account_jid: self.account_jid.clone(),
                                room_jid: room_bare.clone(),
                                nick: muc_p.nick,
                            });
                            self.sm_session_dirty = true;
                            if !was_already_joined
                                && !is_quick_chat_jid(&room_bare)
                                && self.persist_sm_session_state().await.is_ok()
                            {
                                self.sm_session_dirty = false;
                            }
                        } else if is_nick_change && is_self {
                            if let Some(ref next_nick) = muc_p.new_nick {
                                self.muc_nicks.insert(room_bare.clone(), next_nick.clone());
                                self.muc_base_nicks
                                    .insert(room_bare.clone(), next_nick.clone());
                                self.events.emit(CoreEvent::MucJoined {
                                    account_jid: self.account_jid.clone(),
                                    room_jid: room_bare,
                                    nick: next_nick.clone(),
                                });
                                self.sm_session_dirty = true;
                            }
                        } else if is_self_leave {
                            self.joining_mucs.remove(&room_bare);
                            self.joining_mucs_started_at_ms.remove(&room_bare);
                            self.sm_resumed_mucs.remove(&room_bare);
                            self.muc_join_passwords.remove(&room_bare);
                            self.joined_mucs.remove(&room_bare);
                            self.muc_configured_rooms.remove(&room_bare);
                            self.muc_nicks.remove(&room_bare);
                            self.muc_base_nicks.remove(&room_bare);
                            self.muc_occupants.remove(&room_bare);
                            self.events.emit(CoreEvent::MucLeft {
                                account_jid: self.account_jid.clone(),
                                room_jid: room_bare,
                            });
                            self.sm_session_dirty = true;
                            if self.persist_sm_session_state().await.is_ok() {
                                self.sm_session_dirty = false;
                            }
                        }
                    }
                } else if let Some(from) = presence.from {
                    let from_bare = canonical_bare_jid(&from);
                    // XEP-0153 vCard-temp avatar update for contact or MUC bare JID.
                    self.invalidate_avatar_cache_if_photo_changed(&raw, &from_bare)
                        .await;
                    let is_known_muc = self.joined_mucs.contains(&from_bare)
                        || self.joining_mucs.contains(&from_bare)
                        || self.muc_nicks.contains_key(&from_bare)
                        || self.muc_occupants.contains_key(&from_bare)
                        || self.known_muc_jids.contains(&from_bare)
                        || self.muc_service_jid.as_deref().is_some_and(|svc| {
                            jid_domain(&from_bare).eq_ignore_ascii_case(svc)
                        });
                    if is_known_muc {
                        // Servers such as ejabberd may emit bare room presences (e.g.
                        // room vCard/avatar broadcasts) or non-`muc#user` room stanzas.
                        // Never allow a MUC room JID to pollute 1:1 `contact_presences`,
                        // `pending_subscriptions`, or emit `PresenceUpdated`.
                        tracing::debug!(
                            "ignoring non-muc#user presence from known MUC room '{from}'"
                        );
                        return Ok(());
                    }
                    if presence.presence_type == PresenceType::Subscribe {
                        if self.pending_subscriptions.len() < MAX_PENDING_SUBSCRIPTIONS {
                            self.pending_subscriptions.insert(from_bare.clone());
                        }
                        self.events.emit(CoreEvent::SubscriptionRequested {
                            account_jid: self.account_jid.clone(),
                            from: from_bare.clone(),
                        });
                    } else if presence.presence_type == PresenceType::Unsubscribed {
                        let _ = self.remove_roster_ghost_if_none(&from_bare).await;
                    }
                    // Track per-resource contact / own-sibling presence in RAM.
                    let res_opt = jid_resource(&from).map(str::to_owned);
                    match presence.presence_type {
                        PresenceType::Available => {
                            let res_key = res_opt.unwrap_or_default();
                            let entry = ContactResourcePresence {
                                resource: res_key.clone(),
                                presence_type: presence.presence_type,
                                show: presence.show,
                                status: presence.status.clone(),
                                priority: presence.priority,
                                last_interaction: presence.idle_since.clone(),
                            };
                            if from_bare == self.account_jid {
                                self.own_resources.insert(res_key, entry);
                            } else {
                                let res_map =
                                    self.contact_presences.entry(from_bare).or_default();
                                if res_map.get(&res_key) != Some(&entry) {
                                    res_map.insert(res_key, entry);
                                    self.sm_session_dirty = true;
                                }
                            }
                        }
                        PresenceType::Unavailable => {
                            if from_bare == self.account_jid {
                                if let Some(res) = res_opt {
                                    self.own_resources.remove(&res);
                                } else {
                                    self.own_resources.clear();
                                }
                            } else if let Some(res) = res_opt {
                                if let Some(map) = self.contact_presences.get_mut(&from_bare) {
                                    if map.remove(&res).is_some() {
                                        self.sm_session_dirty = true;
                                    }
                                    if map.is_empty() {
                                        self.contact_presences.remove(&from_bare);
                                    }
                                }
                            } else if self.contact_presences.remove(&from_bare).is_some() {
                                self.sm_session_dirty = true;
                            }
                        }
                        _ => {}
                    }
                    self.events.emit(CoreEvent::PresenceUpdated {
                        account_jid: self.account_jid.clone(),
                        from,
                        presence_type: presence.presence_type,
                        show: presence.show,
                        status: presence.status,
                        priority: presence.priority,
                        idle_since: presence.idle_since,
                    });
                }
            }
            XmppEvent::BlockingPush { push, .. } => {
                let mut current: BTreeSet<String> = self
                    .store
                    .list_blocked_jids()
                    .await?
                    .into_iter()
                    .collect();
                match push {
                    BlockingPush::Block(jids) => {
                        for j in jids {
                            current.insert(canonical_bare_jid(&j));
                        }
                    }
                    BlockingPush::Unblock(jids) => {
                        for j in jids {
                            current.remove(&canonical_bare_jid(&j));
                        }
                    }
                    BlockingPush::UnblockAll => {
                        current.clear();
                    }
                }
                let updated: Vec<String> = current.into_iter().collect();
                self.store.set_blocked_jids(&updated).await?;
                self.events.emit(CoreEvent::BlockingUpdated {
                    account_jid: self.account_jid.clone(),
                    blocked_jids: updated,
                });
            }
            XmppEvent::SmAcked { .. } => {
                let _ = self.persist_sm_state_debounced().await;
            }
            XmppEvent::RawElement(_) => {}
            XmppEvent::Iq {
                id,
                iq_type,
                from,
                raw,
            } => {
                if self.should_emit_inbound_raw_stanza(&raw) {
                    if let Ok(xml) = element_to_xml(&raw) {
                        self.events.emit(CoreEvent::RawStanza {
                            account_jid: self.account_jid.clone(),
                            direction: "in".into(),
                            xml,
                            timestamp_ms: now_ms(),
                        });
                    }
                }
                if iq_type == IqType::Get {
                    if is_ping_iq(&raw) {
                        let reply = build_ping_pong_iq(from.as_deref(), &id);
                        if let Ok(client) = self.require_client_mut() {
                            let _ = client.send_stanza(reply).await;
                        }
                        return Ok(());
                    }
                    if raw.get_child("time", ns::TIME).is_some() {
                        let target = from
                            .as_deref()
                            .unwrap_or_else(|| jid_domain(&self.account_jid));
                        let tzo = current_local_tzo();
                        let utc = now_utc().to_rfc3339_opts(SecondsFormat::Secs, true);
                        let reply =
                            build_entity_time_result_iq(target, &id, &EntityTime { tzo, utc });
                        if let Ok(client) = self.require_client_mut() {
                            let _ = client.send_stanza(reply).await;
                        }
                        return Ok(());
                    }
                    if let Some(query) = raw.get_child("query", ns::DISCO_INFO) {
                        let target = from
                            .as_deref()
                            .unwrap_or_else(|| jid_domain(&self.account_jid));
                        let requested_node = query.attr("node");
                        let (caps_node, caps_ver) = self.client_caps_pair();
                        let expected_caps_node = format!("{caps_node}#{caps_ver}");
                        let reply = if requested_node
                            .is_some_and(|n| !n.is_empty() && n != expected_caps_node)
                        {
                            build_iq_error(from.as_deref(), &id, "cancel", "item-not-found", None)
                        } else {
                            let info = self.client_disco_info();
                            build_disco_info_result_iq(target, &id, requested_node, &info)
                        };
                        if let Ok(client) = self.require_client_mut() {
                            let _ = client.send_stanza(reply).await;
                        }
                        return Ok(());
                    }
                    if let Some(pr_req) = raw.get_child("poll-results", ns::FLUUX_POLL) {
                        let msg_id = pr_req.attr("message-id").unwrap_or("").trim();
                        let room_attr = pr_req
                            .attr("room")
                            .map(canonical_bare_jid)
                            .filter(|s| !s.is_empty());
                        let from_raw = from.as_deref().map(str::trim).filter(|s| !s.is_empty());
                        let from_bare = from_raw
                            .map(canonical_bare_jid)
                            .filter(|s| !s.is_empty());
                        let conv_opt = room_attr.clone().or_else(|| from_bare.clone());
                        let authorized = match (&conv_opt, &from_bare, from_raw) {
                            (Some(conv), Some(fb), Some(raw_from)) => {
                                let is_muc_poll = self.joined_mucs.contains(conv)
                                    || self.joining_mucs.contains(conv)
                                    || self.muc_nicks.contains_key(conv)
                                    || self.muc_occupants.contains_key(conv)
                                    || self.known_muc_jids.contains(conv);
                                if is_muc_poll {
                                    if fb == &self.account_jid {
                                        true
                                    } else if let Some(occupants) = self.muc_occupants.get(conv) {
                                        let by_nick = fb == conv
                                            && jid_resource(raw_from)
                                                .is_some_and(|nick| occupants.contains_key(nick));
                                        let by_real_jid = occupants.values().any(|occ| {
                                            occ.real_jid
                                                .as_deref()
                                                .map(canonical_bare_jid)
                                                .as_deref()
                                                == Some(fb.as_str())
                                        });
                                        by_nick || by_real_jid
                                    } else {
                                        false
                                    }
                                } else {
                                    // 1:1 DM poll (with optional `room='{peer_bare}'` or omitted):
                                    // only the conversation peer or our own other device may query.
                                    fb == conv || fb == &self.account_jid
                                }
                            }
                            _ => false,
                        };
                        let poll_msg = if authorized && !msg_id.is_empty() {
                            if let Some(ref conv) = conv_opt {
                                let resolved_id = self
                                    .resolve_message_id(conv, msg_id)
                                    .await
                                    .ok()
                                    .flatten()
                                    .unwrap_or_else(|| msg_id.to_owned());
                                match self
                                    .store
                                    .get_message_in_conversation(conv, &resolved_id)
                                    .await
                                    .ok()
                                    .flatten()
                                {
                                    Some(m) => Some(m),
                                    None => self
                                        .store
                                        .get_message_by_stanza_id(conv, msg_id)
                                        .await
                                        .ok()
                                        .flatten(),
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let poll_def_opt = poll_msg
                            .as_ref()
                            .and_then(|m| self.polls.get(&m.id))
                            .or_else(|| self.polls.get(msg_id))
                            .cloned()
                            .or_else(|| {
                                poll_msg
                                    .as_ref()
                                    .and_then(|m| m.raw_xml.as_deref())
                                    .and_then(|xml| parse_xml(xml).ok())
                                    .and_then(|el| parse_message(&el).ok())
                                    .and_then(|parsed| parsed.poll)
                            });
                        let reply = if let (Some(poll_msg), Some(poll_def)) =
                            (poll_msg, poll_def_opt)
                        {
                            let is_closed = poll_msg
                                .extras
                                .as_ref()
                                .and_then(|e| e.poll_closed_at_ms)
                                .is_some()
                                || poll_def.deadline.as_deref().is_some_and(|dl| {
                                    DateTime::parse_from_rfc3339(dl)
                                        .map(|dt| dt.with_timezone(&Utc) <= now_utc())
                                        .unwrap_or(false)
                                });
                            let mut pr_el = Element::builder("poll-results", ns::FLUUX_POLL)
                                .attr(nc("message-id"), msg_id)
                                .attr(nc("closed"), if is_closed { "true" } else { "false" });
                            for opt in &poll_def.options {
                                let voters: Vec<String> = poll_msg
                                    .reactions
                                    .iter()
                                    .filter(|r| r.emoji == opt.emoji)
                                    .map(|r| r.sender.clone())
                                    .collect();
                                let mut tally_el = Element::builder("tally", ns::FLUUX_POLL)
                                    .attr(nc("emoji"), opt.emoji.as_str())
                                    .attr(nc("label"), opt.label.as_str())
                                    .attr(nc("count"), voters.len().to_string());
                                if !voters.is_empty() {
                                    tally_el = tally_el.attr(nc("voters"), voters.join(","));
                                }
                                pr_el = pr_el.append(tally_el.build());
                            }
                            let mut iq_res = Element::builder("iq", ns::JABBER_CLIENT)
                                .attr(nc("type"), "result")
                                .attr(nc("id"), id.as_str());
                            if let Some(ref target) = from {
                                iq_res = iq_res.attr(nc("to"), target.as_str());
                            }
                            iq_res.append(pr_el.build()).build()
                        } else {
                            build_iq_error(from.as_deref(), &id, "cancel", "item-not-found", None)
                        };
                        if let Ok(client) = self.require_client_mut() {
                            let _ = client.send_stanza(reply).await;
                        }
                        return Ok(());
                    }
                }
                if matches!(iq_type, IqType::Get | IqType::Set) && !id.is_empty() {
                    let err_reply = build_service_unavailable_iq_error(from.as_deref(), &id);
                    if let Ok(client) = self.require_client_mut() {
                        let _ = client.send_stanza(err_reply).await;
                    }
                }
            }
        }
        Ok(())
    }

    fn command_dispatch_bucket(cmd: &CoreCommand) -> u8 {
        match cmd {
            CoreCommand::Disconnect { .. }
            | CoreCommand::SetPresence { .. }
            | CoreCommand::SetCsi { .. }
            | CoreCommand::VerifyConnection { .. }
            | CoreCommand::SetRawStanzaCapture { .. }
            | CoreCommand::GetSnapshot { .. }
            | CoreCommand::SendMessage { .. }
            | CoreCommand::EditMessage { .. }
            | CoreCommand::RetractMessage { .. }
            | CoreCommand::SendReaction { .. }
            | CoreCommand::SendChatState { .. }
            | CoreCommand::MarkDisplayed { .. }
            | CoreCommand::SendRoomReadMarker { .. }
            | CoreCommand::LoadMessages { .. }
            | CoreCommand::SearchMessages { .. }
            | CoreCommand::FetchMam { .. }
            | CoreCommand::DeleteConversation { .. }
            | CoreCommand::RefreshRoster { .. }
            | CoreCommand::AddContact { .. }
            | CoreCommand::RemoveContact { .. }
            | CoreCommand::RespondSubscription { .. }
            | CoreCommand::BlockJid { .. }
            | CoreCommand::UnblockJid { .. }
            | CoreCommand::FetchAvatar { .. }
            | CoreCommand::GetCachedAvatars { .. }
            | CoreCommand::FetchAvatarsBatch { .. }
            | CoreCommand::FetchVcard { .. }
            | CoreCommand::JoinMuc { .. }
            | CoreCommand::LeaveMuc { .. }
            | CoreCommand::SendMucWhisper { .. }
            | CoreCommand::SendWhisperChatState { .. }
            | CoreCommand::DeclineMucInvitation { .. }
            | CoreCommand::SetMucSubject { .. }
            | CoreCommand::ModerateMessage { .. } => 1,
            CoreCommand::ListBookmarks { .. }
            | CoreCommand::SaveBookmark { .. }
            | CoreCommand::RemoveBookmark { .. }
            | CoreCommand::GetOpenPgpStatus { .. }
            | CoreCommand::GenerateOrUpgradeKey { .. }
            | CoreCommand::RotateEncryptionSubkey { .. }
            | CoreCommand::PublishPublicKey { .. }
            | CoreCommand::DiscoverPeerKeys { .. }
            | CoreCommand::ExportPublicKey { .. }
            | CoreCommand::ImportSecretKey { .. }
            | CoreCommand::CreateBackup { .. }
            | CoreCommand::RestoreBackup { .. }
            | CoreCommand::SetKeyTrust { .. }
            | CoreCommand::GetTrustState { .. }
            | CoreCommand::SyncVerifications { .. }
            | CoreCommand::ListSecondaryKeys { .. }
            | CoreCommand::UploadFile { .. }
            | CoreCommand::SaveMessage { .. }
            | CoreCommand::RemoveSavedMessage { .. }
            | CoreCommand::ListSavedMessages { .. }
            | CoreCommand::FetchPinnedConversations { .. }
            | CoreCommand::PublishPinnedConversations { .. }
            | CoreCommand::UpdateConversationPrefs { .. }
            | CoreCommand::SetDraft { .. }
            | CoreCommand::SetForcedPlaintext { .. }
            | CoreCommand::MarkConversationRead { .. }
            | CoreCommand::MarkAllRead { .. }
            | CoreCommand::SetOwnNickname { .. }
            | CoreCommand::SetOwnAvatar { .. }
            | CoreCommand::ClearOwnAvatar { .. }
            | CoreCommand::SetOwnVcard { .. }
            | CoreCommand::ChangePassword { .. }
            | CoreCommand::GetArchivingPreferences { .. }
            | CoreCommand::SetArchivingPreferences { .. }
            | CoreCommand::QueryLastActivity { .. }
            | CoreCommand::QueryEntityTime { .. }
            | CoreCommand::QueryDiscoInfo { .. }
            | CoreCommand::RenameContact { .. }
            | CoreCommand::RequestUploadSlot { .. }
            | CoreCommand::SendLinkPreview { .. } => 2,
            _ => 3,
        }
    }

    /// Execute any per-account [`CoreCommand`] and return its JSON result payload.
    pub async fn execute_command(&mut self, cmd: CoreCommand) -> CoreResult<Value> {
        let was_connected = self.is_connected();
        let is_disconnect = matches!(cmd, CoreCommand::Disconnect { .. });
        let res = match Self::command_dispatch_bucket(&cmd) {
            1 => Box::pin(self.execute_command_inner(cmd)).await,
            2 => Box::pin(self.execute_command_inner_part2(cmd)).await,
            _ => Box::pin(self.execute_command_inner_part3(cmd)).await,
        };
        self.emit_openpgp_status_if_pqc_pins_changed();
        if was_connected && !is_disconnect && !self.is_connected() {
            // A transport error inside a command broke the stream: immediately persist XEP-0198
            // SM counters/unacked stanzas and emit `ConnectionChanged::Disconnected` so TUI,
            // Desktop, and WASM pump loops reliably enter reconnect without losing unacked stanzas.
            self.drop_dead_connection_preserving_sm().await;
        } else if !is_disconnect && self.is_connected() && self.has_buffered_events() {
            // Immediately drain unrelated stanzas (such as MUC 110 self-presences or live
            // messages) buffered while awaiting this command's IQ round-trip.
            let _ = Box::pin(self.drain_buffered_events()).await;
        }
        res
    }

    #[inline(never)]
    async fn execute_command_inner(&mut self, cmd: CoreCommand) -> CoreResult<Value> {
        self.initialize().await?;
        match cmd {
            CoreCommand::Disconnect {
                invalidate_fast_token,
                ..
            } => {
                let fast_pair = if invalidate_fast_token {
                    self.take_and_clear_fast_token().await.ok().flatten()
                } else {
                    None
                };
                self.disconnect().await?;
                let mut invalidated_on_server = false;
                if let Some((tok, ua_id)) = fast_pair {
                    invalidated_on_server =
                        self.invalidate_fast_token_best_effort(tok, ua_id).await;
                }
                Ok(json!({
                    "disconnected": true,
                    "fastTokenInvalidated": invalidated_on_server,
                }))
            }
            CoreCommand::SetPresence {
                show,
                status,
                priority,
                ..
            } => {
                let (caps_node, caps_ver) = self.client_caps_pair();
                let stanza = build_presence(
                    show,
                    status.as_deref(),
                    priority,
                    Some((caps_node, caps_ver)),
                    None,
                );
                self.require_client_mut()?.send_stanza(stanza).await?;
                self.own_presence_show = show.map(|s| s.as_str().to_owned());
                self.own_presence_status = status.filter(|s| !s.is_empty());
                let joined_targets: Vec<String> = self
                    .joined_mucs
                    .iter()
                    .filter_map(|room| {
                        self.muc_nicks
                            .get(room)
                            .map(|nick| format!("{room}/{nick}"))
                    })
                    .collect();
                for target in joined_targets {
                    let mut b = Element::builder("presence", ns::JABBER_CLIENT)
                        .attr(nc("to"), target.as_str());
                    if let Some(sh) = show {
                        b = b.append(
                            Element::builder("show", ns::JABBER_CLIENT)
                                .append(sh.as_str())
                                .build(),
                        );
                    }
                    if let Some(st) = self.own_presence_status.as_deref() {
                        b = b.append(
                            Element::builder("status", ns::JABBER_CLIENT)
                                .append(st)
                                .build(),
                        );
                    }
                    if let Some(p) = priority {
                        b = b.append(
                            Element::builder("priority", ns::JABBER_CLIENT)
                                .append(p.to_string())
                                .build(),
                        );
                    }
                    b = b.append(build_caps_element(caps_node, caps_ver));
                    if let Err(err) = self.require_client_mut()?.send_stanza(b.build()).await {
                        tracing::warn!("directed MUC presence to '{target}' failed: {err}");
                    }
                }
                Ok(json!({ "ok": true }))
            }
            CoreCommand::SetCsi { active, .. } => {
                self.require_client_mut()?.set_csi(active).await?;
                Ok(json!({ "active": active }))
            }
            CoreCommand::VerifyConnection { force_ping, .. } => {
                if self.is_connected() && force_ping {
                    if let Err(err) = self.send_keepalive_ping().await {
                        self.drop_dead_connection_preserving_sm().await;
                        return Ok(json!({
                            "accountJid": self.account_jid,
                            "connected": false,
                            "status": self.status,
                            "pingError": err.to_string(),
                        }));
                    }
                }
                Ok(json!({
                    "accountJid": self.account_jid,
                    "connected": self.is_connected(),
                    "status": self.status,
                }))
            }
            CoreCommand::SetRawStanzaCapture { enabled, .. } => {
                self.raw_stanza_capture = enabled;
                Ok(json!({ "ok": true, "enabled": enabled }))
            }
            CoreCommand::GetSnapshot {
                recent_messages_limit,
                ..
            } => {
                let snap = self
                    .build_snapshot(recent_messages_limit.unwrap_or(50))
                    .await?;
                Ok(serde_json::to_value(snap)?)
            }
            CoreCommand::SendMessage {
                to,
                body,
                is_groupchat,
                encrypt,
                reply_to,
                reply_fallback_author,
                reply_fallback_body,
                reply_from_encrypted,
                attachments,
                forwarded,
                references,
                mention_all,
                thread,
                allow_pqc_downgrade,
                existing_id,
                ..
            } => {
                let rec = self
                    .send_message_internal(
                        &to,
                        &body,
                        is_groupchat,
                        encrypt,
                        reply_to,
                        reply_fallback_author,
                        reply_fallback_body,
                        reply_from_encrypted,
                        attachments,
                        forwarded,
                        references,
                        mention_all,
                        thread,
                        allow_pqc_downgrade,
                        existing_id,
                    )
                    .await?;
                Ok(serde_json::to_value(strip_raw_xml_for_event(rec))?)
            }
            CoreCommand::EditMessage {
                to,
                target_id,
                new_body,
                is_groupchat,
                encrypt,
                attachments,
                references,
                forwarded,
                ..
            } => {
                let updated = self
                    .edit_message_internal(
                        &to,
                        &target_id,
                        &new_body,
                        is_groupchat,
                        encrypt,
                        attachments,
                        references,
                        forwarded,
                    )
                    .await?;
                Ok(serde_json::to_value(updated)?)
            }
            CoreCommand::RetractMessage {
                to,
                target_id,
                is_groupchat,
                encrypt,
                ..
            } => {
                let conv_bare = canonical_bare_jid(&to);
                let resolved_opt = match self
                    .store
                    .get_message_in_conversation(&conv_bare, &target_id)
                    .await?
                {
                    Some(m) => Some(m),
                    None => match self.resolve_message_id(&conv_bare, &target_id).await? {
                        Some(real_id) => {
                            self.store
                                .get_message_in_conversation(&conv_bare, &real_id)
                                .await?
                        }
                        None => None,
                    },
                };
                if let Some(ref target_rec) = resolved_opt {
                    if !target_rec.outgoing {
                        return Err(CoreError::InvalidArgument(
                            "cannot retract another user's message".into(),
                        ));
                    }
                }
                let target_is_whisper = is_groupchat
                    && resolved_opt
                        .as_ref()
                        .is_some_and(message_record_is_muc_whisper);
                let whisper_peer_nick = if target_is_whisper {
                    if encrypt {
                        return Err(CoreError::InvalidArgument(
                            "MUC whispers do not support OpenPGP encryption".into(),
                        ));
                    }
                    let target_rec = resolved_opt.as_ref().expect("checked is_some_and");
                    Some(self.resolve_live_whisper_counterpart_nick(&conv_bare, target_rec)?)
                } else {
                    None
                };
                if !encrypt {
                    if let Some(conv) = self.store.get_conversation(&conv_bare).await? {
                        if conv.room_require_openpgp {
                            return Err(CoreError::EncryptionRequired(
                                "cannot send plaintext retraction in an OpenPGP-required room"
                                    .into(),
                            ));
                        }
                    }
                    if self
                        .openpgp
                        .trust_records()
                        .pqc_peers_map()
                        .contains_key(&conv_bare)
                    {
                        return Err(CoreError::EncryptionRequired(
                            "cannot send plaintext retraction to a PQC-pinned peer".into(),
                        ));
                    }
                    if let Some(ref existing) = resolved_opt {
                        if existing
                            .security
                            .as_ref()
                            .is_some_and(|s| s.trust != MessageTrust::Plaintext)
                        {
                            return Err(CoreError::EncryptionRequired(
                                "cannot send plaintext retraction for an encrypted message".into(),
                            ));
                        }
                    }
                }
                let wire_target_id = resolved_opt
                    .as_ref()
                    .and_then(|m| {
                        if is_groupchat && !target_is_whisper {
                            m.stanza_id.clone().or_else(|| m.origin_id.clone())
                        } else {
                            m.origin_id.clone().or_else(|| m.stanza_id.clone())
                        }
                    })
                    .unwrap_or_else(|| target_id.clone());
                let retract_id = next_id("retract");
                let stanza = if encrypt {
                    let retract_el = Element::builder("retract", ns::MESSAGE_RETRACT)
                        .attr(nc("id"), wire_target_id.as_str())
                        .build();
                    let children = vec![retract_el];
                    let (enc_recipients, envelope_to) = self
                        .resolve_encryption_recipients(&conv_bare, is_groupchat)
                        .await?;
                    let encrypted = self
                        .openpgp
                        .encrypt_ox_message_with_addressees(
                            &enc_recipients,
                            &envelope_to,
                            &children,
                            false,
                            self.store.as_ref(),
                        )
                        .await?;
                    build_ox_signal_message(
                        &conv_bare,
                        &retract_id,
                        &encrypted.raw_bytes,
                        is_groupchat,
                    )
                } else {
                    let (wire_to, wire_type) = if let Some(ref peer_nick) = whisper_peer_nick {
                        (format!("{conv_bare}/{peer_nick}"), MessageType::Chat)
                    } else if is_groupchat {
                        (conv_bare.clone(), MessageType::Groupchat)
                    } else {
                        (conv_bare.clone(), MessageType::Chat)
                    };
                    build_message(&ChatMessage {
                        id: Some(retract_id.clone()),
                        to: Some(wire_to),
                        msg_type: wire_type,
                        body: Some(
                            "This person attempted to retract a previous message, but it's unsupported by your client."
                                .into(),
                        ),
                        origin_id: Some(retract_id),
                        update: Some(MessageUpdate::Retract {
                            target_id: wire_target_id,
                        }),
                        fallbacks: vec![FallbackIndication {
                            for_ns: ns::MESSAGE_RETRACT.to_owned(),
                            body_start: None,
                            body_end: None,
                        }],
                        has_muc_user: target_is_whisper,
                        hint_store: !target_is_whisper,
                        hint_no_store: target_is_whisper,
                        ..ChatMessage::default()
                    })
                };
                self.require_client_mut()?.send_stanza(stanza).await?;
                let mut retracted = false;
                if let Some(mut updated) = resolved_opt {
                    if updated.outgoing {
                        updated.retracted = true;
                        updated.body.clear();
                        updated.attachments.clear();
                        updated.raw_xml = None;
                        self.store.upsert_message(&updated).await?;
                        self.refresh_conversation_preview_if_latest(&updated).await?;
                        retracted = true;
                        self.events.emit(CoreEvent::MessageUpdated {
                            account_jid: self.account_jid.clone(),
                            conversation_jid: updated.conversation_jid.clone(),
                            message: updated,
                        });
                    }
                }
                Ok(json!({ "retracted": retracted, "targetId": target_id }))
            }
            CoreCommand::SendReaction {
                to,
                target_id,
                emojis,
                is_groupchat,
                encrypt,
                ..
            } => {
                let conv_bare = canonical_bare_jid(&to);
                let resolved_opt = match self
                    .store
                    .get_message_in_conversation(&conv_bare, &target_id)
                    .await?
                {
                    Some(m) => Some(m),
                    None => match self.resolve_message_id(&conv_bare, &target_id).await? {
                        Some(real_id) => {
                            self.store
                                .get_message_in_conversation(&conv_bare, &real_id)
                                .await?
                        }
                        None => None,
                    },
                };
                let target_is_whisper = is_groupchat
                    && resolved_opt
                        .as_ref()
                        .is_some_and(message_record_is_muc_whisper);
                let whisper_peer_nick = if target_is_whisper {
                    if encrypt {
                        return Err(CoreError::InvalidArgument(
                            "MUC whispers do not support OpenPGP encryption".into(),
                        ));
                    }
                    let target_rec = resolved_opt.as_ref().expect("checked is_some_and");
                    Some(self.resolve_live_whisper_counterpart_nick(&conv_bare, target_rec)?)
                } else {
                    None
                };
                if !encrypt {
                    if let Some(conv) = self.store.get_conversation(&conv_bare).await? {
                        if conv.room_require_openpgp {
                            return Err(CoreError::EncryptionRequired(
                                "cannot send plaintext reaction in an OpenPGP-required room".into(),
                            ));
                        }
                    }
                    if self
                        .openpgp
                        .trust_records()
                        .pqc_peers_map()
                        .contains_key(&conv_bare)
                    {
                        return Err(CoreError::EncryptionRequired(
                            "cannot send plaintext reaction to a PQC-pinned peer".into(),
                        ));
                    }
                    if let Some(ref existing) = resolved_opt {
                        if existing
                            .security
                            .as_ref()
                            .is_some_and(|s| s.trust != MessageTrust::Plaintext)
                        {
                            return Err(CoreError::EncryptionRequired(
                                "cannot send plaintext reaction for an encrypted message".into(),
                            ));
                        }
                    }
                }
                let wire_target_id = resolved_opt
                    .as_ref()
                    .and_then(|m| {
                        if is_groupchat && !target_is_whisper {
                            m.stanza_id.clone().or_else(|| m.origin_id.clone())
                        } else {
                            m.origin_id.clone().or_else(|| m.stanza_id.clone())
                        }
                    })
                    .unwrap_or_else(|| target_id.clone());
                let react_id = next_id("react");
                let stanza = if encrypt {
                    let mut rx_builder = Element::builder("reactions", ns::REACTIONS)
                        .attr(nc("id"), wire_target_id.as_str());
                    for emoji in &emojis {
                        rx_builder = rx_builder.append(
                            Element::builder("reaction", ns::REACTIONS)
                                .append(emoji.as_str())
                                .build(),
                        );
                    }
                    let children = vec![rx_builder.build()];
                    let (enc_recipients, envelope_to) = self
                        .resolve_encryption_recipients(&conv_bare, is_groupchat)
                        .await?;
                    let encrypted = self
                        .openpgp
                        .encrypt_ox_message_with_addressees(
                            &enc_recipients,
                            &envelope_to,
                            &children,
                            false,
                            self.store.as_ref(),
                        )
                        .await?;
                    build_ox_signal_message(
                        &conv_bare,
                        &react_id,
                        &encrypted.raw_bytes,
                        is_groupchat,
                    )
                } else {
                    let (wire_to, wire_type) = if let Some(ref peer_nick) = whisper_peer_nick {
                        (format!("{conv_bare}/{peer_nick}"), MessageType::Chat)
                    } else if is_groupchat {
                        (conv_bare.clone(), MessageType::Groupchat)
                    } else {
                        (conv_bare.clone(), MessageType::Chat)
                    };
                    build_message(&ChatMessage {
                        id: Some(react_id.clone()),
                        to: Some(wire_to),
                        msg_type: wire_type,
                        origin_id: Some(react_id),
                        update: Some(MessageUpdate::Reactions {
                            target_id: wire_target_id,
                            emojis: emojis.clone(),
                        }),
                        has_muc_user: target_is_whisper,
                        hint_store: !target_is_whisper,
                        hint_no_store: target_is_whisper,
                        ..ChatMessage::default()
                    })
                };
                self.require_client_mut()?.send_stanza(stanza).await?;
                let reactor_id = self.own_reaction_sender_id(&to, is_groupchat);
                self.apply_reactions_update(&conv_bare, &target_id, &reactor_id, &emojis, now_ms())
                    .await?;
                Ok(json!({ "ok": true }))
            }
            CoreCommand::SendChatState {
                to,
                state,
                is_groupchat,
                ..
            } => {
                if !is_groupchat && self.has_bootstrapped_in_process {
                    let to_bare = canonical_bare_jid(&to);
                    let peer_has_presence_sub = self.roster_bare_jids.contains(&to_bare);
                    if peer_has_presence_sub
                        && self
                            .contact_presences
                            .get(&to_bare)
                            .is_none_or(|m| m.is_empty())
                    {
                        return Ok(json!({ "ok": true, "skipped": true }));
                    }
                }
                let msg = ChatMessage {
                    id: Some(next_id("cs")),
                    to: Some(to),
                    msg_type: if is_groupchat {
                        MessageType::Groupchat
                    } else {
                        MessageType::Chat
                    },
                    chat_state: Some(state),
                    hint_no_store: true,
                    ..ChatMessage::default()
                };
                self.require_client_mut()?
                    .send_stanza(build_message(&msg))
                    .await?;
                Ok(json!({ "ok": true }))
            }
            CoreCommand::MarkDisplayed {
                conversation_jid,
                stanza_id,
                is_groupchat,
                ..
            } => {
                let conv_bare = canonical_bare_jid(&conversation_jid);
                // XEP-0333 chat marker stanza
                let marker_msg = ChatMessage {
                    id: Some(next_id("disp")),
                    to: Some(conv_bare.clone()),
                    msg_type: if is_groupchat {
                        MessageType::Groupchat
                    } else {
                        MessageType::Chat
                    },
                    chat_marker: Some(ChatMarker::Displayed(stanza_id.clone())),
                    ..ChatMessage::default()
                };
                if self.is_connected() {
                    if !is_groupchat {
                        let _ = self
                            .require_client_mut()?
                            .send_stanza(build_message(&marker_msg))
                            .await;
                    }
                    // XEP-0490 MDS PEP publish (private cross-device read state for both 1:1 & MUC)
                    let mds_by = if is_groupchat {
                        conv_bare.as_str()
                    } else {
                        self.account_jid.as_str()
                    };
                    let mds_opts = PublishOptions {
                        persist_items: Some(true),
                        access_model: Some(AccessModel::Whitelist),
                        max_items: Some(MaxItems::Max),
                        send_last_published_item: Some(SendLastPublished::Never),
                        ..PublishOptions::default()
                    };
                    let _ = self
                        .send_pep_publish_with_reconfigure(
                            ns::MDS_DISPLAYED,
                            Some(&conv_bare),
                            build_mds_displayed(&stanza_id, mds_by),
                            Some(&mds_opts),
                        )
                        .await;
                }
                let marker = ReadMarkerRecord {
                    account_jid: self.account_jid.clone(),
                    conversation_jid: conv_bare.clone(),
                    last_read_stanza_id: stanza_id,
                    last_read_at_ms: now_ms(),
                };
                self.store.put_read_marker(&marker).await?;
                self.clear_unread_and_emit_conversation(&conv_bare).await?;
                self.events.emit(CoreEvent::ReadMarkerUpdated {
                    account_jid: self.account_jid.clone(),
                    marker: marker.clone(),
                });
                Ok(serde_json::to_value(marker)?)
            }
            CoreCommand::SendRoomReadMarker {
                room_jid,
                stanza_id,
                ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                if room.is_empty() || stanza_id.trim().is_empty() {
                    return Err(CoreError::InvalidArgument(
                        "roomJid and stanzaId must be non-empty".into(),
                    ));
                }
                let marker_el = Element::builder("message", ns::JABBER_CLIENT)
                    .attr(nc("type"), "groupchat")
                    .attr(nc("to"), room.as_str())
                    .attr(nc("id"), next_id("disp").as_str())
                    .append(
                        Element::builder("displayed", ns::CHAT_MARKERS)
                            .attr(nc("id"), stanza_id.as_str())
                            .build(),
                    )
                    .append(Element::builder("store", ns::HINTS).build())
                    .build();
                self.require_client_mut()?.send_stanza(marker_el).await?;
                Ok(json!({
                    "sent": true,
                    "roomJid": room,
                    "stanzaId": stanza_id,
                }))
            }
            CoreCommand::LoadMessages {
                conversation_jid,
                before_timestamp_ms,
                before_id,
                limit,
                ..
            } => {
                let msgs = self
                    .store
                    .list_messages(&MessagePageQuery {
                        conversation_jid: canonical_bare_jid(&conversation_jid),
                        before_timestamp_ms,
                        before_id,
                        limit,
                    })
                    .await?;
                Ok(serde_json::to_value(msgs)?)
            }
            CoreCommand::SearchMessages {
                query,
                conversation_jid,
                limit,
                ..
            } => {
                let conv = conversation_jid.as_deref().map(canonical_bare_jid);
                if self.is_connected()
                    && !query.trim().is_empty()
                    && self.server_features.iter().any(|f| f == ns::FULLTEXT)
                {
                    let is_muc_conv = match conv.as_deref() {
                        Some(c) => {
                            self.joined_mucs.contains(c)
                                || self.muc_nicks.contains_key(c)
                                || self
                                    .store
                                    .get_conversation(c)
                                    .await
                                    .ok()
                                    .flatten()
                                    .is_some_and(|rec| rec.kind == ConversationKind::Groupchat)
                        }
                        None => false,
                    };
                    let (mam_to, mam_with) = if is_muc_conv {
                        (conv.clone(), None)
                    } else {
                        (None, conv.clone())
                    };
                    let target_archive = mam_to
                        .clone()
                        .unwrap_or_else(|| self.account_jid.clone());
                    let mam_q = MamQuery {
                        to: mam_to,
                        iq_id: None,
                        query_id: None,
                        with: mam_with,
                        start: None,
                        end: None,
                        fulltext: Some(query.clone()),
                        rsm: Some(RsmRequest {
                            max: Some(limit.clamp(1, 100) as u32),
                            before: Some(String::new()),
                            after: None,
                            index: None,
                        }),
                    };
                    let (iq, _iq_id, query_id) = build_mam_query_iq(&mam_q);
                    self.active_mam_queries.insert(
                        query_id.clone(),
                        ActiveMamQuery {
                            archive_jid: target_archive,
                            stored_message_count: 0,
                        },
                    );
                    let iq_res = self.require_client_mut()?.send_iq_with_timeout(iq, 3_500).await;
                    let _ = self.drain_buffered_events().await;
                    self.active_mam_queries.remove(&query_id);
                    if let Err(err) = iq_res {
                        tracing::warn!(
                            "server-side MAM fulltext search failed (using local hits): {err}"
                        );
                    }
                }
                let hits = self
                    .store
                    .search_messages(&query, conv.as_deref(), limit)
                    .await?;
                Ok(serde_json::to_value(hits)?)
            }
            CoreCommand::FetchMam {
                archive_jid,
                with,
                start,
                end,
                before,
                after,
                max,
                ..
            } => {
                let (fin, received_count) = self
                    .fetch_mam_internal_counted(archive_jid, with, start, end, before, after, max)
                    .await?;
                Ok(json!({
                    "complete": fin.complete,
                    "stable": fin.stable,
                    "rsm": fin.rsm,
                    "receivedCount": received_count,
                }))
            }
            CoreCommand::DeleteConversation {
                conversation_jid, ..
            } => {
                let bare = canonical_bare_jid(&conversation_jid);
                let existing_conv = self.store.get_conversation(&bare).await?;
                let is_direct = existing_conv
                    .as_ref()
                    .map(|c| c.kind == ConversationKind::Chat)
                    .unwrap_or(
                        !self.joined_mucs.contains(&bare) && !self.muc_nicks.contains_key(&bare),
                    );
                let deleted = self.store.delete_conversation(&bare).await?;
                if deleted
                    && self
                        .store
                        .list_bookmarks()
                        .await
                        .ok()
                        .is_none_or(|bms| !bms.iter().any(|b| canonical_bare_jid(&b.room_jid) == bare))
                {
                    self.known_muc_jids.remove(&bare);
                }
                if is_direct && self.is_connected() {
                    let retract_iq = build_pep_retract_iq(ns::MDS_DISPLAYED, &bare, true, None);
                    if let Err(err) = self.require_client_mut()?.send_iq(retract_iq).await {
                        tracing::warn!("MDS retract for '{bare}' failed: {err}");
                    }
                    if let Err(err) = self.publish_conversation_list_pep_internal().await {
                        tracing::warn!("conversation list PEP publish after delete failed: {err}");
                    }
                }
                Ok(json!({ "deleted": deleted }))
            }
            CoreCommand::RefreshRoster { .. } => {
                let entries = self.refresh_roster_internal().await?;
                Ok(serde_json::to_value(entries)?)
            }
            CoreCommand::AddContact {
                jid, name, groups, ..
            } => {
                let bare = canonical_bare_jid(&jid);
                let iq = build_roster_set_iq(&bare, name.as_deref(), &groups, None);
                self.require_client_mut()?.send_iq(iq).await?;
                let sub = build_subscription_presence(&bare, PresenceType::Subscribe);
                self.require_client_mut()?.send_stanza(sub).await?;
                let entry = RosterEntry {
                    jid: bare,
                    name,
                    subscription: RosterSubscription::None,
                    ask_subscribe: true,
                    groups,
                    avatar_hash: None,
                };
                self.store.upsert_roster_entry(&entry).await?;
                let roster = self.store.list_roster().await?;
                self.sync_roster_bare_jids(&roster);
                self.events.emit(CoreEvent::RosterUpdated {
                    account_jid: self.account_jid.clone(),
                    roster,
                });
                Ok(serde_json::to_value(entry)?)
            }
            CoreCommand::RemoveContact { jid, .. } => {
                let bare = canonical_bare_jid(&jid);
                let iq = build_roster_remove_iq(&bare, None);
                self.require_client_mut()?.send_iq(iq).await?;
                let removed = self.store.remove_roster_entry(&bare).await?;
                let roster = self.store.list_roster().await?;
                self.sync_roster_bare_jids(&roster);
                self.events.emit(CoreEvent::RosterUpdated {
                    account_jid: self.account_jid.clone(),
                    roster,
                });
                Ok(json!({ "removed": removed }))
            }
            CoreCommand::RespondSubscription { jid, approve, .. } => {
                let bare = canonical_bare_jid(&jid);
                let pt = if approve {
                    PresenceType::Subscribed
                } else {
                    PresenceType::Unsubscribed
                };
                self.require_client_mut()?
                    .send_stanza(build_subscription_presence(&bare, pt))
                    .await?;
                if approve {
                    // Send reciprocal `<presence type="subscribe"/>` unless we already hold an
                    // outbound presence subscription (`To` or `Both`).
                    let already_subscribed_to_contact = self
                        .store
                        .list_roster()
                        .await
                        .ok()
                        .and_then(|roster| {
                            roster
                                .into_iter()
                                .find(|entry| canonical_bare_jid(&entry.jid) == bare)
                        })
                        .map(|entry| {
                            matches!(
                                entry.subscription,
                                RosterSubscription::To | RosterSubscription::Both
                            )
                        })
                        .unwrap_or(false);
                    if !already_subscribed_to_contact {
                        self.require_client_mut()?
                            .send_stanza(build_subscription_presence(
                                &bare,
                                PresenceType::Subscribe,
                            ))
                            .await?;
                    }
                } else {
                    let _ = self.remove_roster_ghost_if_none(&bare).await;
                }
                self.pending_subscriptions.remove(&bare);
                Ok(json!({ "ok": true, "approved": approve }))
            }
            CoreCommand::BlockJid { jid, .. } => {
                let bare = canonical_bare_jid(&jid);
                self.require_client_mut()?
                    .send_iq(build_block_iq(std::slice::from_ref(&bare), None))
                    .await?;
                let mut list: BTreeSet<String> = self
                    .store
                    .list_blocked_jids()
                    .await?
                    .into_iter()
                    .collect();
                list.insert(bare);
                let updated: Vec<String> = list.into_iter().collect();
                self.store.set_blocked_jids(&updated).await?;
                self.events.emit(CoreEvent::BlockingUpdated {
                    account_jid: self.account_jid.clone(),
                    blocked_jids: updated.clone(),
                });
                Ok(serde_json::to_value(updated)?)
            }
            CoreCommand::UnblockJid { jid, .. } => {
                let bare = canonical_bare_jid(&jid);
                self.require_client_mut()?
                    .send_iq(build_unblock_iq(std::slice::from_ref(&bare), None))
                    .await?;
                let mut list: BTreeSet<String> = self
                    .store
                    .list_blocked_jids()
                    .await?
                    .into_iter()
                    .collect();
                list.remove(&bare);
                let updated: Vec<String> = list.into_iter().collect();
                self.store.set_blocked_jids(&updated).await?;
                self.events.emit(CoreEvent::BlockingUpdated {
                    account_jid: self.account_jid.clone(),
                    blocked_jids: updated.clone(),
                });
                Ok(serde_json::to_value(updated)?)
            }
            CoreCommand::FetchAvatar {
                jid,
                cache_only,
                force,
                ..
            } => {
                let target_key = jid.trim().to_ascii_lowercase();
                let bare = canonical_bare_jid(&jid);
                let cache_key = if target_key.contains('/') {
                    target_key.clone()
                } else {
                    bare.clone()
                };

                // 1. Serve from local SQLite/IndexedDB avatar cache when available and not forced.
                // Never fall back from a full MUC occupant JID (`room@conf/nick`) to the room's bare JID
                // (`room@conf`), or the room avatar would poison every occupant's avatar!
                if !force {
                    if let Some(raw_cached) = self.store.get_kv(KV_NS_AVATAR_CACHE, &cache_key).await? {
                        if let Ok(cached_val) = serde_json::from_slice::<Value>(&raw_cached) {
                            if let Some(miss_ts) =
                                cached_val.get("cachedMissAtMs").and_then(Value::as_i64)
                            {
                                if cache_only
                                    || now_ms().saturating_sub(miss_ts) < AVATAR_NEGATIVE_CACHE_TTL_MS
                                {
                                    return Ok(json!({ "jid": cache_key, "avatar": null }));
                                }
                            } else if let Some(dto) = extract_cached_avatar_dto(&cached_val) {
                                let mut out = cached_val;
                                if let Some(obj) = out.as_object_mut() {
                                    if let Some(data_url) = dto.get("dataUrl").and_then(Value::as_str) {
                                        obj.insert("dataUrl".to_owned(), Value::String(data_url.to_owned()));
                                        if !obj.contains_key("dataBase64") {
                                            if let Some((_, b64)) = data_url.split_once(";base64,") {
                                                obj.insert("dataBase64".to_owned(), Value::String(b64.to_owned()));
                                            }
                                        }
                                    }
                                    if let Some(mt) = dto.get("mediaType").and_then(Value::as_str) {
                                        obj.insert("mediaType".to_owned(), Value::String(mt.to_owned()));
                                    }
                                }
                                return Ok(out);
                            }
                        }
                    }
                }
                if cache_only {
                    return Ok(json!({ "jid": cache_key, "avatar": null }));
                }

                // 2. Try XEP-0084 PEP avatar (metadata + data) on bare JID (not full MUC occupant JID).
                let mut resolved: Option<(String, String, u64, String)> = None;
                let mut had_transient_error = false;
                if !target_key.contains('/') {
                    let meta_iq = build_pep_query_iq(
                        Some(&bare),
                        ns::AVATAR_METADATA,
                        None,
                        Some(1),
                        None,
                    );
                    match self.require_client_mut()?.send_iq(meta_iq).await {
                        Ok(meta_reply) => {
                            if let Ok(items) = parse_pep_items_iq(&meta_reply) {
                                if let Some(info) = items
                                    .first()
                                    .and_then(|i| i.payload.as_ref())
                                    .and_then(parse_avatar_metadata)
                                    .flatten()
                                {
                                    let data_iq = build_pep_query_iq(
                                        Some(&bare),
                                        ns::AVATAR_DATA,
                                        Some(&info.id),
                                        None,
                                        None,
                                    );
                                    match self.require_client_mut()?.send_iq(data_iq).await {
                                        Ok(data_reply) => {
                                            if let Ok(data_items) = parse_pep_items_iq(&data_reply)
                                            {
                                                if let Some(bytes) = data_items
                                                    .first()
                                                    .and_then(|i| i.payload.as_ref())
                                                    .and_then(|el| parse_avatar_data(el).ok())
                                                {
                                                    let raw_media_type =
                                                        if info.media_type.trim().is_empty() {
                                                            "image/png"
                                                        } else {
                                                            info.media_type.as_str()
                                                        };
                                                    if let Some(safe_media_type) =
                                                        sanitize_avatar_media_type(raw_media_type)
                                                    {
                                                        resolved = Some((
                                                            info.id,
                                                            safe_media_type.to_owned(),
                                                            bytes.len() as u64,
                                                            B64.encode(&bytes),
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                        Err(ref err) if !is_definitive_avatar_miss(err) => {
                                            tracing::warn!("PEP avatar data fetch failed for '{bare}': {err}");
                                            had_transient_error = true;
                                        }
                                        Err(_) => {}
                                    }
                                }
                            }
                        }
                        Err(ref err) if !is_definitive_avatar_miss(err) => {
                            had_transient_error = true;
                        }
                        Err(_) => {}
                    }
                }

                // 3. Fallback to XEP-0153 vCard-temp `<vCard xmlns='vcard-temp'><PHOTO>` (supports MUC room avatars,
                //    MUC occupant full-JID avatars, and servers/clients without XEP-0084 PEP avatars).
                if resolved.is_none() {
                    let vcard_target = if target_key.contains('/') {
                        jid.trim()
                    } else {
                        bare.as_str()
                    };
                    let vcard_iq = Element::builder("iq", ns::JABBER_CLIENT)
                        .attr(nc("type"), "get")
                        .attr(nc("to"), vcard_target)
                        .attr(nc("id"), next_id("vcard_avatar"))
                        .append(Element::builder("vCard", ns::VCARD_TEMP).build())
                        .build();
                    match self.require_client_mut()?.send_iq(vcard_iq).await {
                        Ok(reply) => {
                            if let Some(vcard) = reply.get_child("vCard", ns::VCARD_TEMP) {
                                if let Some(photo) = vcard.get_child("PHOTO", ns::VCARD_TEMP) {
                                    let binval_raw = photo
                                        .get_child("BINVAL", ns::VCARD_TEMP)
                                        .map(|e| e.text())
                                        .unwrap_or_default();
                                    let cleaned: String = binval_raw
                                        .chars()
                                        .filter(|c| !c.is_whitespace())
                                        .collect();
                                    if let Ok(bytes) = B64.decode(&cleaned) {
                                        if !bytes.is_empty() {
                                            let raw_media_type = photo
                                                .get_child("TYPE", ns::VCARD_TEMP)
                                                .map(|e| e.text().trim().to_owned())
                                                .filter(|s| !s.is_empty())
                                                .unwrap_or_else(|| "image/png".to_owned());
                                            if let Some(safe_media_type) =
                                                sanitize_avatar_media_type(&raw_media_type)
                                            {
                                                let hash = compute_avatar_sha1_hex(&bytes);
                                                resolved = Some((
                                                    hash,
                                                    safe_media_type.to_owned(),
                                                    bytes.len() as u64,
                                                    B64.encode(&bytes),
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        Err(ref err) if !is_definitive_avatar_miss(err) => {
                            had_transient_error = true;
                        }
                        Err(_) => {}
                    }
                }

                let Some((id, media_type, bytes, data_b64)) = resolved else {
                    if !had_transient_error {
                        let miss_entry = json!({
                            "jid": cache_key,
                            "avatar": null,
                            "cachedMissAtMs": now_ms(),
                        });
                        if let Ok(encoded) = serde_json::to_vec(&miss_entry) {
                            let _ = self
                                .store
                                .put_kv(KV_NS_AVATAR_CACHE, &cache_key, &encoded)
                                .await;
                        }
                    } else if force {
                        let _ = self.store.delete_kv(KV_NS_AVATAR_CACHE, &cache_key).await;
                    }
                    return Ok(json!({ "jid": cache_key, "avatar": null }));
                };
                let data_url = format!("data:{media_type};base64,{data_b64}");
                // Store compact avatar entry (never duplicate `dataBase64` + `dataUrl` in KV).
                let cache_entry = json!({
                    "jid": cache_key,
                    "id": id,
                    "hash": id,
                    "mediaType": media_type,
                    "bytes": bytes,
                    "dataUrl": data_url,
                });
                if let Ok(encoded) = serde_json::to_vec(&cache_entry) {
                    let _ = self
                        .store
                        .put_kv(KV_NS_AVATAR_CACHE, &cache_key, &encoded)
                        .await;
                }
                if !target_key.contains('/') && bare == self.account_jid {
                    self.own_avatar_hash = Some(id.clone());
                    let _ = self.update_account_profile(None, Some(Some(id.clone()))).await;
                }
                Ok(json!({
                    "jid": cache_key,
                    "id": id,
                    "hash": id,
                    "mediaType": media_type,
                    "bytes": bytes,
                    "dataBase64": data_b64,
                    "dataUrl": data_url,
                }))
            }
            CoreCommand::GetCachedAvatars { jids, .. } => {
                get_cached_avatars_from_store(self.store.as_ref(), &jids).await
            }
            CoreCommand::FetchAvatarsBatch { jids, force, .. } => {
                Box::pin(self.fetch_avatars_batch_internal(&jids, force)).await
            }
            CoreCommand::FetchVcard { jid, .. } => {
                let bare = canonical_bare_jid(&jid);
                // Prefer XEP-0054 `vcard-temp` (universal across Prosody/ejabberd and preserves
                // FN/ORG/EMAIL/ADR/PHOTO), falling back to XEP-0292 PEP `vcard4` when empty/absent.
                let vcard_temp_iq = build_vcard_temp_get_iq(Some(&bare), None);
                let vcard_temp = match self.require_client_mut()?.send_iq(vcard_temp_iq).await {
                    Ok(reply) => reply
                        .get_child("vCard", ns::VCARD_TEMP)
                        .and_then(parse_vcard_temp_element),
                    Err(_) => None,
                };
                if let Some(vcard) = vcard_temp {
                    return Ok(serde_json::to_value(vcard)?);
                }
                let iq = build_pep_query_iq(Some(&bare), ns::VCARD4, Some("current"), None, None);
                let vcard4 = match self.require_client_mut()?.send_iq(iq).await {
                    Ok(reply) => parse_pep_items_iq(&reply)
                        .ok()
                        .and_then(|items| {
                            items
                                .first()
                                .and_then(|i| i.payload.as_ref())
                                .and_then(parse_vcard4_element)
                        }),
                    Err(err) => {
                        tracing::warn!("PEP vCard4 fetch failed for '{bare}': {err}");
                        None
                    }
                };
                Ok(serde_json::to_value(vcard4)?)
            }
            CoreCommand::JoinMuc {
                room_jid,
                nick,
                password,
                max_stanzas,
                ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                let ack_key = format!("{KV_CONV_NONANON_ACK_PREFIX}{room}");
                let _ = self.store.put_kv(KV_NS_CONV_PREFS, &ack_key, b"1").await;
                self.send_muc_join_internal(&room, &nick, password, max_stanzas)
                    .await?;
                self.ensure_groupchat_conversation_exists(&room).await?;
                Ok(json!({ "roomJid": room, "nick": nick }))
            }
            CoreCommand::LeaveMuc {
                room_jid, status, ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                let nick = self
                    .muc_nicks
                    .get(&room)
                    .cloned()
                    .unwrap_or_else(|| self.default_nick());
                let presence = build_muc_leave_presence(&room, &nick, status.as_deref());
                self.require_client_mut()?.send_stanza(presence).await?;
                self.muc_nicks.remove(&room);
                self.muc_base_nicks.remove(&room);
                self.muc_join_retries.remove(&room);
                self.muc_join_passwords.remove(&room);
                self.joining_mucs.remove(&room);
                self.joining_mucs_started_at_ms.remove(&room);
                self.sm_resumed_mucs.remove(&room);
                self.joined_mucs.remove(&room);
                self.muc_configured_rooms.remove(&room);
                self.muc_occupants.remove(&room);
                self.events.emit(CoreEvent::MucLeft {
                    account_jid: self.account_jid.clone(),
                    room_jid: room.clone(),
                });
                self.sm_session_dirty = true;
                if self.persist_sm_session_state().await.is_ok() {
                    self.sm_session_dirty = false;
                }
                Ok(json!({ "roomJid": room, "left": true }))
            }
            CoreCommand::SendMucWhisper {
                room_jid,
                nick,
                body,
                attachments,
                ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                self.ensure_room_allows_plaintext(&room, true, "MUC whisper")
                    .await?;
                if attachments.iter().any(attachment_has_encryption) {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send encrypted aesgcm:// attachment or thumbnail in a plaintext MUC whisper"
                            .into(),
                    ));
                }
                let id = next_id("whisper");
                let ts_ms = now_ms();
                let target_full = format!("{room}/{nick}");
                let (local_body, wire_body, att_fallbacks) =
                    format_body_with_attachments(&body, &attachments);
                let mut stanza_builder = Element::builder("message", ns::JABBER_CLIENT)
                    .attr(nc("to"), target_full.as_str())
                    .attr(nc("type"), "chat")
                    .attr(nc("id"), id.as_str())
                    .append(
                        Element::builder("origin-id", ns::SID)
                            .attr(nc("id"), id.as_str())
                            .build(),
                    );
                if !wire_body.is_empty() {
                    stanza_builder = stanza_builder.append(
                        Element::builder("body", ns::JABBER_CLIENT)
                            .append(wire_body.as_str())
                            .build(),
                    );
                }
                for fb in &att_fallbacks {
                    stanza_builder = stanza_builder.append(build_fallback_element(fb));
                }
                for att in &attachments {
                    let fa = attachment_record_to_file_attachment(att);
                    stanza_builder = stanza_builder.append(build_oob_element(&fa));
                    stanza_builder = stanza_builder.append(build_sfs_element(&fa));
                    stanza_builder = stanza_builder.append(build_file_metadata_element(&fa));
                }
                let stanza = stanza_builder
                    .append(Element::builder("x", ns::MUC_USER).build())
                    .append(Element::builder("no-store", ns::HINTS).build())
                    .build();
                let raw_xml = element_to_xml(&stanza).ok();
                self.require_client_mut()?.send_stanza(stanza).await?;

                let target_occupant_id = self
                    .muc_occupants
                    .get(&room)
                    .and_then(|m| m.get(&nick))
                    .and_then(|o| o.occupant_id.clone());
                self.ensure_conversation_exists(&room, ConversationKind::Groupchat)
                    .await?;
                let record = MessageRecord {
                    id: id.clone(),
                    account_jid: self.account_jid.clone(),
                    conversation_jid: room.clone(),
                    stanza_id: None,
                    origin_id: Some(id.clone()),
                    sender_jid: target_full,
                    sender_nick: Some(nick.clone()),
                    occupant_id: target_occupant_id,
                    outgoing: true,
                    body: local_body,
                    timestamp_ms: ts_ms,
                    edited_at_ms: None,
                    retracted: false,
                    reply_to_id: None,
                    reply_to_sender: None,
                    attachments,
                    reactions: Vec::new(),
                    security: None,
                    delivery_state: DeliveryState::Sent,
                    raw_xml,
                    extras: Some(MessageExtras {
                        is_private: true,
                        whisper_target_nick: Some(nick.clone()),
                        ..MessageExtras::default()
                    }),
                };
                self.store.upsert_message(&record).await?;
                self.events.emit(CoreEvent::MessageSent {
                    account_jid: self.account_jid.clone(),
                    message: strip_raw_xml_for_event(record),
                });
                Ok(json!({ "id": id, "roomJid": room, "nick": nick }))
            }
            CoreCommand::SendWhisperChatState {
                room_jid,
                nick,
                state,
                ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                let msg = ChatMessage {
                    id: Some(next_id("wcs")),
                    to: Some(format!("{room}/{nick}")),
                    msg_type: MessageType::Chat,
                    chat_state: Some(state),
                    has_muc_user: true,
                    hint_no_store: true,
                    ..ChatMessage::default()
                };
                self.require_client_mut()?
                    .send_stanza(build_message(&msg))
                    .await?;
                Ok(json!({ "ok": true }))
            }
            CoreCommand::DeclineMucInvitation { room_jid, .. } => {
                let room = canonical_bare_jid(&room_jid);
                let before = self.pending_invitations.len();
                self.pending_invitations.retain(|i| i.room_jid != room);
                let declined = self.pending_invitations.len() < before;
                Ok(json!({ "roomJid": room, "declined": declined }))
            }
            CoreCommand::SetMucSubject {
                room_jid, subject, ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                let stanza = build_muc_subject_message(&room, &subject);
                self.require_client_mut()?.send_stanza(stanza).await?;
                self.muc_subjects.insert(room.clone(), subject.clone());
                self.sm_session_dirty = true;
                if self.persist_sm_session_state().await.is_ok() {
                    self.sm_session_dirty = false;
                }
                Ok(json!({ "roomJid": room, "subject": subject }))
            }
            CoreCommand::ModerateMessage {
                room_jid,
                stanza_id,
                reason,
                ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                let iq = build_moderate_iq(&room, &stanza_id, reason.as_deref(), None);
                self.require_client_mut()?.send_iq(iq).await?;
                if let Some(mut msg) = self.store.get_message_by_stanza_id(&room, &stanza_id).await? {
                    msg.retracted = true;
                    msg.body.clear();
                    msg.attachments.clear();
                    msg.raw_xml = None;
                    let extras = msg.extras.get_or_insert_with(MessageExtras::default);
                    extras.is_moderated = true;
                    extras.moderated_by = self
                        .muc_nicks
                        .get(&room)
                        .cloned()
                        .or_else(|| Some(self.account_jid.clone()));
                    extras.moderation_reason = reason.clone();
                    self.store.upsert_message(&msg).await?;
                    self.refresh_conversation_preview_if_latest(&msg).await?;
                    self.events.emit(CoreEvent::MessageUpdated {
                        account_jid: self.account_jid.clone(),
                        conversation_jid: room.clone(),
                        message: msg,
                    });
                }
                Ok(json!({ "moderated": true, "roomJid": room, "stanzaId": stanza_id }))
            }
            _ => unreachable!("command variant dispatched to another bucket"),
        }
    }

    #[inline(never)]
    async fn execute_command_inner_part2(&mut self, cmd: CoreCommand) -> CoreResult<Value> {
        self.initialize().await?;
        match cmd {
            CoreCommand::ListBookmarks { cache_only, .. } => {
                let bookmarks = if !cache_only && self.is_connected() {
                    self.fetch_bookmarks_internal().await?
                } else {
                    self.store.list_bookmarks().await?
                };
                Ok(serde_json::to_value(bookmarks)?)
            }
            CoreCommand::SaveBookmark { bookmark, .. } => {
                let room_bare = canonical_bare_jid(&bookmark.room_jid);
                let foreign_extensions = self
                    .bookmark_foreign_extensions
                    .get(&room_bare)
                    .cloned()
                    .unwrap_or_default();
                let bm = Bookmark {
                    jid: room_bare.clone(),
                    name: bookmark.name.clone(),
                    nick: bookmark.nick.clone(),
                    autojoin: bookmark.autojoin,
                    password: bookmark.password.clone(),
                    notify_level: bookmark.notify_level.clone(),
                    foreign_extensions,
                };
                if self.is_connected() {
                    let opts = PublishOptions {
                        persist_items: Some(true),
                        access_model: Some(AccessModel::Whitelist),
                        max_items: Some(MaxItems::Max),
                        send_last_published_item: Some(SendLastPublished::Never),
                        ..PublishOptions::default()
                    };
                    self.send_pep_publish_with_reconfigure(
                        ns::BOOKMARKS,
                        Some(&bm.jid),
                        build_bookmark_conference(&bm),
                        Some(&opts),
                    )
                    .await?;
                }
                let mut rec = bookmark;
                rec.room_jid = bm.jid.clone();
                self.known_muc_jids.insert(bm.jid.clone());
                self.store.upsert_bookmark(&rec).await?;
                self.sync_room_notify_level_from_bookmark(&bm.jid, rec.notify_level.as_deref())
                    .await?;
                self.ensure_bookmark_conversations(&[rec.clone()]).await?;
                let all = self.store.list_bookmarks().await?;
                self.events.emit(CoreEvent::BookmarksUpdated {
                    account_jid: self.account_jid.clone(),
                    bookmarks: all,
                });
                Ok(serde_json::to_value(rec)?)
            }
            CoreCommand::RemoveBookmark { room_jid, .. } => {
                let room = canonical_bare_jid(&room_jid);
                if self.is_connected() {
                    let iq = build_pep_retract_iq(ns::BOOKMARKS, &room, true, None);
                    self.require_client_mut()?.send_iq(iq).await?;
                }
                let removed = self.store.remove_bookmark(&room).await?;
                if removed
                    && self
                        .store
                        .get_conversation(&room)
                        .await
                        .ok()
                        .flatten()
                        .is_none_or(|c| c.kind != ConversationKind::Groupchat)
                {
                    self.known_muc_jids.remove(&room);
                }
                let all = self.store.list_bookmarks().await?;
                self.events.emit(CoreEvent::BookmarksUpdated {
                    account_jid: self.account_jid.clone(),
                    bookmarks: all,
                });
                Ok(json!({ "removed": removed }))
            }
            CoreCommand::GetOpenPgpStatus { .. } => {
                let status = self.openpgp.account_status();
                Ok(serde_json::to_value(status)?)
            }
            CoreCommand::GenerateOrUpgradeKey {
                profile,
                publish,
                passphrase,
                ..
            } => {
                let prev_primary_fp = self.openpgp.primary_key().map(|k| k.fingerprint.clone());
                let info = self
                    .openpgp
                    .generate_or_upgrade_key_with_passphrase(
                        profile,
                        passphrase.as_deref(),
                        self.store.as_ref(),
                    )
                    .await?;
                if publish && self.is_connected() {
                    let retract_fps: Vec<String> = prev_primary_fp.into_iter().collect();
                    self.publish_public_key_replacing(&retract_fps).await?;
                }
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                let _ = self.redecrypt_pending_messages_scoped(None, false).await;
                Ok(serde_json::to_value(info)?)
            }
            CoreCommand::RotateEncryptionSubkey { publish, .. } => {
                let info = self
                    .openpgp
                    .rotate_encryption_subkey(self.store.as_ref())
                    .await?;
                if publish && self.is_connected() {
                    self.publish_public_key_internal().await?;
                }
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                let _ = self.redecrypt_pending_messages_scoped(None, false).await;
                Ok(serde_json::to_value(info)?)
            }
            CoreCommand::PublishPublicKey { .. } => {
                self.publish_public_key_internal().await?;
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status: status.clone(),
                });
                Ok(serde_json::to_value(status)?)
            }
            CoreCommand::DiscoverPeerKeys { peer_jid, .. } => {
                let peer = canonical_bare_jid(&peer_jid);
                let keys = self.discover_peer_keys_internal(&peer).await?;
                let _ = self
                    .redecrypt_pending_messages_scoped(Some(&peer), false)
                    .await;
                Ok(serde_json::to_value(keys)?)
            }
            CoreCommand::ExportPublicKey { .. } => {
                let armored = self.openpgp.export_public_key()?;
                Ok(json!({ "publicArmored": armored }))
            }
            CoreCommand::ImportSecretKey {
                armored,
                passphrase,
                as_secondary,
                ..
            } => {
                let info = self
                    .openpgp
                    .import_secret_key(&armored, &passphrase, as_secondary, self.store.as_ref())
                    .await?;
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                let _ = self.redecrypt_pending_messages_scoped(None, !as_secondary).await;
                Ok(serde_json::to_value(info)?)
            }
            CoreCommand::CreateBackup {
                passphrase,
                use_aead,
                destination,
                ..
            } => match destination {
                BackupDestination::Armored => {
                    let armored = self
                        .openpgp
                        .create_backup_armored_async(&passphrase, use_aead)
                        .await?;
                    Ok(json!({ "armored": armored, "published": false }))
                }
                BackupDestination::Pep => {
                    let (payload, opts) = self
                        .openpgp
                        .build_backup_pep_item_async(&passphrase, use_aead)
                        .await?;
                    self.send_pep_publish_with_reconfigure(
                        ns::OPENPGP_SECRET_KEY,
                        Some("current"),
                        payload,
                        Some(&opts),
                    )
                    .await?;
                    Ok(json!({ "published": true, "node": ns::OPENPGP_SECRET_KEY }))
                }
            },
            CoreCommand::RestoreBackup {
                passphrase, source, ..
            } => {
                let prev_primary_fp = self.openpgp.primary_key().map(|k| k.fingerprint.clone());
                let is_pep_source = matches!(source, BackupSource::Pep);
                let result = match source {
                    BackupSource::Armored { armored } => {
                        self.openpgp
                            .restore_backup_armored(&armored, &passphrase, self.store.as_ref())
                            .await?
                    }
                    BackupSource::Pep => {
                        let iq = build_pep_query_iq(
                            None,
                            ns::OPENPGP_SECRET_KEY,
                            None,
                            Some(1),
                            None,
                        );
                        let reply = self.require_client_mut()?.send_iq(iq).await?;
                        let items = parse_pep_items_iq(&reply)?;
                        let payload = items
                            .first()
                            .and_then(|i| i.payload.as_ref())
                            .ok_or_else(|| {
                                CoreError::OpenPgp(
                                    "no secret-key backup found on PEP node".into(),
                                )
                            })?;
                        self.openpgp
                            .restore_backup_from_pep_element(
                                payload,
                                &passphrase,
                                self.store.as_ref(),
                            )
                            .await?
                    }
                };
                if is_pep_source && result.used_legacy_normalization && self.is_connected() {
                    match self
                        .openpgp
                        .build_backup_pep_item_async(&passphrase, true)
                        .await
                    {
                        Ok((healed_payload, healed_opts)) => {
                            if let Err(err) = self
                                .send_pep_publish_with_reconfigure(
                                    ns::OPENPGP_SECRET_KEY,
                                    Some("current"),
                                    healed_payload,
                                    Some(&healed_opts),
                                )
                                .await
                            {
                                tracing::warn!(
                                    "failed to heal legacy NFKD server backup on PEP: {err}"
                                );
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                "failed to build healed server backup payload: {err}"
                            );
                        }
                    }
                }
                if let Some(old_fp) = prev_primary_fp {
                    if self.is_connected()
                        && !fingerprints_equal(&old_fp, &result.primary_key.fingerprint)
                    {
                        let _ = self.publish_public_key_replacing(&[old_fp]).await;
                    }
                }
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                if self.is_connected() {
                    let _ = self.sync_verifications_pull_internal().await;
                }
                let _ = self.redecrypt_pending_messages_scoped(None, true).await;
                Ok(serde_json::to_value(result)?)
            }
            CoreCommand::SetKeyTrust {
                peer_jid,
                fingerprint,
                trust,
                ..
            } => {
                let peer = canonical_bare_jid(&peer_jid);
                let verdict = self
                    .openpgp
                    .set_key_trust(&peer, &fingerprint, trust, self.store.as_ref())
                    .await?;
                let keys = self
                    .openpgp
                    .peer_key_summaries(&peer, self.store.as_ref())
                    .await?;
                self.events.emit(CoreEvent::PeerKeysUpdated {
                    account_jid: self.account_jid.clone(),
                    peer_jid: peer.clone(),
                    keys: keys.clone(),
                });
                self.events.emit(CoreEvent::TrustStateChanged {
                    account_jid: self.account_jid.clone(),
                    verdict: verdict.clone(),
                    peer_jid: Some(peer.clone()),
                });
                let _ = self
                    .redecrypt_pending_messages_scoped(Some(&peer), true)
                    .await;
                if self.is_connected()
                    && self.openpgp.primary_key().is_some()
                    && !self.openpgp.is_trust_state_compromised()
                {
                    let _ = self.sync_verifications_push_internal().await;
                }
                Ok(json!({ "verdict": verdict, "keys": keys }))
            }
            CoreCommand::GetTrustState { peer_jid, .. } => {
                let verdict = self.openpgp.verify_trust_seal(self.store.as_ref()).await?;
                let keys = match peer_jid {
                    Some(peer) => Some(
                        self.openpgp
                            .peer_key_summaries(&peer, self.store.as_ref())
                            .await?,
                    ),
                    None => None,
                };
                Ok(json!({
                    "verdict": verdict,
                    "pqcPeers": self.openpgp.trust_records().pqc_peers_map(),
                    "peerKeys": keys,
                }))
            }
            CoreCommand::SyncVerifications { push, .. } => {
                if push {
                    self.sync_verifications_push_internal().await?;
                    Ok(json!({
                        "pushed": true,
                        "syncVersion": self.openpgp.trust_records().sync_version,
                    }))
                } else {
                    match self.sync_verifications_pull_internal().await? {
                        Some(outcome) => Ok(serde_json::to_value(outcome)?),
                        None => {
                            Ok(json!({ "applied": false, "reason": "no remote verification snapshot" }))
                        }
                    }
                }
            }
            CoreCommand::ListSecondaryKeys { .. } => {
                let status = self.openpgp.account_status();
                Ok(serde_json::to_value(status.secondary_keys)?)
            }
            CoreCommand::UploadFile {
                upload_service_jid,
                filename,
                content_type,
                data_base64,
                encrypt_aesgcm,
                ..
            } => {
                let res = self
                    .upload_file_internal(
                        upload_service_jid,
                        &filename,
                        &content_type,
                        &data_base64,
                        encrypt_aesgcm,
                    )
                    .await?;
                Ok(serde_json::to_value(res)?)
            }
            CoreCommand::SaveMessage {
                conversation_jid,
                message_id,
                body,
                sender,
                encrypt,
                to,
                is_groupchat: is_groupchat_opt,
                sent_at_ms,
                stanza_id,
                origin_id,
                occupant_id,
                source_encrypted,
                ..
            } => {
                let conv_bare = canonical_bare_jid(&conversation_jid);
                let item_id = if encrypt {
                    uuid::Uuid::new_v4().to_string()
                } else {
                    format!("{conv_bare}_{message_id}")
                };
                let saved_at_ms = now_ms();
                let stamp = now_utc().to_rfc3339_opts(SecondsFormat::Secs, true);
                let conv_opt = self.store.get_conversation(&conv_bare).await.ok().flatten();
                let is_groupchat = is_groupchat_opt.unwrap_or_else(|| {
                    conv_opt
                        .as_ref()
                        .is_some_and(|c| c.kind == ConversationKind::Groupchat)
                });
                let existing_saved_target = match self
                    .store
                    .get_message_in_conversation(&conv_bare, &message_id)
                    .await?
                {
                    Some(m) => Some(m),
                    None => match self.resolve_message_id(&conv_bare, &message_id).await? {
                        Some(real_id) => {
                            self.store
                                .get_message_in_conversation(&conv_bare, &real_id)
                                .await?
                        }
                        None => None,
                    },
                };
                let effective_source_encrypted = source_encrypted
                    || existing_saved_target.as_ref().is_some_and(|m| {
                        m.security
                            .as_ref()
                            .is_some_and(|s| s.trust != MessageTrust::Plaintext)
                    });
                if !encrypt {
                    if conv_opt.as_ref().is_some_and(|c| c.room_require_openpgp) {
                        return Err(CoreError::EncryptionRequired(
                            "cannot save unencrypted copy of a message from an OpenPGP-required room"
                                .into(),
                        ));
                    }
                    if self
                        .openpgp
                        .trust_records()
                        .pqc_peers_map()
                        .contains_key(&conv_bare)
                    {
                        return Err(CoreError::EncryptionRequired(
                            "cannot save unencrypted copy of a message from a PQC-pinned peer"
                                .into(),
                        ));
                    }
                    if effective_source_encrypted {
                        return Err(CoreError::EncryptionRequired(
                            "cannot save unencrypted copy of an encrypted message".into(),
                        ));
                    }
                }
                let msg_type_str = if is_groupchat { "groupchat" } else { "chat" };
                let effective_to = to.or_else(|| Some(conv_bare.clone()));
                let effective_sent_at_ms =
                    sent_at_ms.or_else(|| existing_saved_target.as_ref().map(|m| m.timestamp_ms));
                let effective_stanza_id = stanza_id.or_else(|| {
                    existing_saved_target
                        .as_ref()
                        .and_then(|m| m.stanza_id.clone())
                });
                let effective_origin_id = origin_id.or_else(|| {
                    existing_saved_target
                        .as_ref()
                        .and_then(|m| m.origin_id.clone())
                });
                let effective_occupant_id = occupant_id.or_else(|| {
                    existing_saved_target
                        .as_ref()
                        .and_then(|m| m.occupant_id.clone())
                });
                let payload = if encrypt {
                    if self.openpgp.own_key_conflict().is_some() {
                        return Err(CoreError::EncryptionRequired(
                            "cannot seal saved message while own-key conflict is unresolved".into(),
                        ));
                    }
                    let primary = self.openpgp.primary_key().ok_or_else(|| {
                        CoreError::EncryptionRequired(
                            "no primary OpenPGP key to seal saved message".into(),
                        )
                    })?;
                    let mut entry_obj = serde_json::Map::new();
                    entry_obj.insert("conversationJid".into(), json!(conv_bare));
                    entry_obj.insert("type".into(), json!(msg_type_str));
                    entry_obj.insert("from".into(), json!(sender));
                    if let Some(ref t) = effective_to {
                        entry_obj.insert("to".into(), json!(t));
                    }
                    entry_obj.insert("text".into(), json!(body));
                    entry_obj.insert("savedAt".into(), json!(saved_at_ms));
                    if let Some(sent_ms) = effective_sent_at_ms {
                        entry_obj.insert("sentAt".into(), json!(sent_ms));
                    }
                    entry_obj.insert("messageId".into(), json!(message_id));
                    if let Some(ref sid) = effective_stanza_id {
                        entry_obj.insert("stanzaId".into(), json!(sid));
                    }
                    if let Some(ref oid) = effective_origin_id {
                        entry_obj.insert("originId".into(), json!(oid));
                    }
                    if let Some(ref occ) = effective_occupant_id {
                        entry_obj.insert("occupantId".into(), json!(occ));
                    }
                    entry_obj.insert("encrypted".into(), json!(effective_source_encrypted));
                    let plain_json = json!({
                        "v": 1,
                        "entry": Value::Object(entry_obj),
                    })
                    .to_string();
                    let secret_clone = primary.secret_armored.clone();
                    let public_clone = primary.public_armored.clone();
                    let armored = crate::e2ee::run_blocking_crypto("seal_saved_message", move || {
                        encrypt_and_sign(
                            secret_clone.as_str(),
                            std::slice::from_ref(&public_clone),
                            &plain_json,
                        )
                    })
                    .await??;
                    SavedMessagePayload::Sealed {
                        base64_armored: B64.encode(armored.as_bytes()),
                    }
                } else {
                    let sent_stamp = effective_sent_at_ms
                        .and_then(DateTime::from_timestamp_millis)
                        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
                    let stanza_id_by = effective_stanza_id.as_ref().map(|_| {
                        if is_groupchat {
                            conv_bare.clone()
                        } else {
                            self.account_jid.clone()
                        }
                    });
                    SavedMessagePayload::Plain {
                        stamp,
                        from: sender,
                        to: effective_to,
                        body,
                        message_id: Some(message_id),
                        encrypted: effective_source_encrypted,
                        deleted: false,
                        msg_type: Some(msg_type_str.to_owned()),
                        sent_stamp,
                        stanza_id: effective_stanza_id,
                        stanza_id_by,
                        origin_id: effective_origin_id,
                        occupant_id: effective_occupant_id,
                    }
                };
                let opts = PublishOptions {
                    persist_items: Some(true),
                    access_model: Some(AccessModel::Whitelist),
                    max_items: Some(MaxItems::Max),
                    ..PublishOptions::default()
                };
                self.send_pep_publish_with_reconfigure(
                    ns::FLUUX_SAVED_MESSAGES,
                    Some(&item_id),
                    build_saved_message(&payload),
                    Some(&opts),
                )
                .await?;
                Ok(json!({ "itemId": item_id, "saved": true }))
            }
            CoreCommand::RemoveSavedMessage { item_id, .. } => {
                let iq = build_pep_retract_iq(ns::FLUUX_SAVED_MESSAGES, &item_id, true, None);
                self.require_client_mut()?.send_iq(iq).await?;
                Ok(json!({ "itemId": item_id, "removed": true }))
            }
            CoreCommand::ListSavedMessages { .. } => {
                let iq = build_pep_query_iq(None, ns::FLUUX_SAVED_MESSAGES, None, None, None);
                let reply = self.require_client_mut()?.send_iq(iq).await?;
                let items = parse_pep_items_iq(&reply)?;
                let out = self.decode_saved_message_items(items).await?;
                Ok(serde_json::to_value(out)?)
            }
            CoreCommand::FetchPinnedConversations { .. } => {
                if !self.is_connected() {
                    return Ok(json!({ "status": "unavailable", "found": false, "items": [] }));
                }
                let iq = build_pep_query_iq(
                    None,
                    ns::FLUUX_PINNED_CONVERSATIONS,
                    Some("current"),
                    None,
                    None,
                );
                match self.require_client_mut()?.send_iq(iq).await {
                    Ok(reply) => {
                        let pep_items = parse_pep_items_iq(&reply)?;
                        let parsed = pep_items
                            .first()
                            .and_then(|item| item.payload.as_ref())
                            .and_then(parse_pinned_conversations_element);
                        match parsed {
                            Some(entries) => {
                                let mut seen = HashSet::new();
                                let mut items = Vec::with_capacity(entries.len());
                                for entry in entries {
                                    let jid = canonical_bare_jid(&entry.jid);
                                    if jid.is_empty() || !seen.insert(jid.clone()) {
                                        continue;
                                    }
                                    items.push(PinnedConversationItem {
                                        jid,
                                        kind: entry.kind,
                                    });
                                }
                                Ok(json!({ "status": "ok", "found": true, "items": items }))
                            }
                            None => Ok(json!({ "status": "absent", "found": false, "items": [] })),
                        }
                    }
                    Err(yakyu_xmpp::XmppError::StanzaError(info)) => {
                        if info.condition == "item-not-found" {
                            Ok(json!({ "status": "absent", "found": false, "items": [] }))
                        } else if matches!(
                            info.condition.as_str(),
                            "forbidden"
                                | "service-unavailable"
                                | "feature-not-implemented"
                                | "not-allowed"
                                | "not-authorized"
                        ) {
                            Ok(json!({
                                "status": "refused",
                                "found": false,
                                "items": [],
                                "condition": info.condition,
                            }))
                        } else {
                            Ok(json!({ "status": "unavailable", "found": false, "items": [] }))
                        }
                    }
                    Err(_) => Ok(json!({ "status": "unavailable", "found": false, "items": [] })),
                }
            }
            CoreCommand::PublishPinnedConversations { items, .. } => {
                let mut seen = HashSet::new();
                let mut entries = Vec::with_capacity(items.len());
                for item in items {
                    if item.kind != "chat" && item.kind != "room" {
                        continue;
                    }
                    let jid = canonical_bare_jid(&item.jid);
                    if jid.is_empty() || !seen.insert(jid.clone()) {
                        continue;
                    }
                    entries.push(PinnedConversationEntry {
                        jid,
                        kind: item.kind,
                    });
                }
                let opts = PublishOptions {
                    persist_items: Some(true),
                    access_model: Some(AccessModel::Whitelist),
                    ..PublishOptions::default()
                };
                match self
                    .send_pep_publish_with_reconfigure(
                        ns::FLUUX_PINNED_CONVERSATIONS,
                        Some("current"),
                        build_pinned_conversations_element(&entries),
                        Some(&opts),
                    )
                    .await
                {
                    Ok(_) => Ok(json!({ "published": true })),
                    Err(CoreError::Xmpp(yakyu_xmpp::XmppError::StanzaError(info))) => Ok(json!({
                        "published": false,
                        "refused": true,
                        "condition": info.condition,
                    })),
                    Err(err) => Err(err),
                }
            }

            // --- Conversation UX ---
            CoreCommand::UpdateConversationPrefs {
                conversation_jid,
                pinned,
                muted,
                archived,
                notify_level,
                room_require_openpgp,
                is_groupchat,
                ..
            } => {
                let bare = canonical_bare_jid(&conversation_jid);
                let bookmarks = self.store.list_bookmarks().await?;
                let resolved_kind = self
                    .resolve_conversation_kind(&bare, is_groupchat, Some(&bookmarks))
                    .await?;
                let mut conv = self
                    .ensure_conversation_exists(&bare, resolved_kind)
                    .await?;
                if let Some(v) = pinned {
                    conv.pinned = v;
                }
                if let Some(v) = muted {
                    conv.muted = v;
                }
                if let Some(v) = archived {
                    conv.archived = v;
                }
                if let Some(v) = room_require_openpgp {
                    conv.room_require_openpgp = v;
                }
                self.store.upsert_conversation(&conv).await?;
                if archived.is_some() && conv.kind == ConversationKind::Chat && self.is_connected()
                {
                    if let Err(err) = self.publish_conversation_list_pep_internal().await {
                        tracing::warn!(
                            "conversation list PEP publish after archive change failed: {err}"
                        );
                    }
                }

                if let Some(level) = notify_level {
                    let kv_key = format!("{KV_CONV_NOTIFY_PREFIX}{bare}");
                    let trimmed = level.trim();
                    if trimmed.is_empty() {
                        self.conv_notify_levels.remove(&bare);
                        let _ = self.store.delete_kv(KV_NS_CONV_PREFS, &kv_key).await?;
                    } else {
                        self.conv_notify_levels
                            .insert(bare.clone(), trimmed.to_owned());
                        self.store
                            .put_kv(KV_NS_CONV_PREFS, &kv_key, trimmed.as_bytes())
                            .await?;
                    }
                    // Keep matching bookmark's notify_level in sync locally and on PEP.
                    if let Some(mut bm) = bookmarks
                        .into_iter()
                        .find(|b| canonical_bare_jid(&b.room_jid) == bare)
                    {
                        bm.notify_level = if trimmed.is_empty() {
                            None
                        } else {
                            Some(trimmed.to_owned())
                        };
                        self.store.upsert_bookmark(&bm).await?;
                        if self.is_connected() {
                            let foreign_extensions = self
                                .bookmark_foreign_extensions
                                .get(&bare)
                                .cloned()
                                .unwrap_or_default();
                            let pep_bm = Bookmark {
                                jid: bare.clone(),
                                name: bm.name.clone(),
                                nick: bm.nick.clone(),
                                autojoin: bm.autojoin,
                                password: bm.password.clone(),
                                notify_level: bm.notify_level.clone(),
                                foreign_extensions,
                            };
                            let opts = PublishOptions {
                                persist_items: Some(true),
                                access_model: Some(AccessModel::Whitelist),
                                max_items: Some(MaxItems::Max),
                                send_last_published_item: Some(SendLastPublished::Never),
                                ..PublishOptions::default()
                            };
                            let _ = self
                                .send_pep_publish_with_reconfigure(
                                    ns::BOOKMARKS,
                                    Some(&pep_bm.jid),
                                    build_bookmark_conference(&pep_bm),
                                    Some(&opts),
                                )
                                .await;
                        }
                    }
                }

                let summary = self.enrich_conversation(conv);
                self.events.emit(CoreEvent::ConversationUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation: summary.clone(),
                });
                Ok(serde_json::to_value(summary)?)
            }
            CoreCommand::SetDraft {
                conversation_jid,
                draft_text,
                is_groupchat,
                ..
            } => {
                let bare = canonical_bare_jid(&conversation_jid);
                let normalized = draft_text.filter(|s| !s.is_empty());
                let conv = if self
                    .store
                    .set_conversation_draft(&bare, normalized.as_deref())
                    .await?
                {
                    match self.store.get_conversation(&bare).await? {
                        Some(existing) => existing,
                        None => {
                            let resolved_kind = self
                                .resolve_conversation_kind(&bare, is_groupchat, None)
                                .await?;
                            let mut c = self
                                .ensure_conversation_exists(&bare, resolved_kind)
                                .await?;
                            c.draft_text = normalized.clone();
                            self.store.upsert_conversation(&c).await?;
                            c
                        }
                    }
                } else {
                    let resolved_kind = self
                        .resolve_conversation_kind(&bare, is_groupchat, None)
                        .await?;
                    if resolved_kind == ConversationKind::Groupchat {
                        self.known_muc_jids.insert(bare.clone());
                    }
                    let mut c = self
                        .ensure_conversation_exists(&bare, resolved_kind)
                        .await?;
                    c.draft_text = normalized.clone();
                    self.store.upsert_conversation(&c).await?;
                    c
                };
                let summary = self.enrich_conversation(conv);
                self.events.emit(CoreEvent::ConversationUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation: summary,
                });
                Ok(json!({ "conversationJid": bare, "draftText": normalized }))
            }
            CoreCommand::SetForcedPlaintext {
                conversation_jid,
                forced,
                ..
            } => {
                let bare = canonical_bare_jid(&conversation_jid);
                let kv_key = format!("{KV_CONV_PLAINTEXT_PREFIX}{bare}");
                if forced {
                    self.conv_forced_plaintext.insert(bare.clone());
                    self.store.put_kv(KV_NS_CONV_PREFS, &kv_key, b"1").await?;
                } else {
                    self.conv_forced_plaintext.remove(&bare);
                    let _ = self.store.delete_kv(KV_NS_CONV_PREFS, &kv_key).await?;
                }
                if let Some(conv) = self.store.get_conversation(&bare).await? {
                    self.events.emit(CoreEvent::ConversationUpdated {
                        account_jid: self.account_jid.clone(),
                        conversation: self.enrich_conversation(conv),
                    });
                }
                Ok(json!({ "conversationJid": bare, "forced": forced }))
            }
            CoreCommand::MarkConversationRead {
                conversation_jid, ..
            } => {
                let bare = canonical_bare_jid(&conversation_jid);
                let updated = self.store.set_unread_count(&bare, 0, 0).await?;
                if let Some(conv) = self.store.get_conversation(&bare).await? {
                    self.events.emit(CoreEvent::ConversationUpdated {
                        account_jid: self.account_jid.clone(),
                        conversation: self.enrich_conversation(conv),
                    });
                }
                Ok(json!({ "conversationJid": bare, "updated": updated }))
            }
            CoreCommand::MarkAllRead { .. } => {
                let convs = self.store.list_conversations().await?;
                let mut updated_count: usize = 0;
                for mut conv in convs {
                    if conv.unread_count > 0 || conv.mention_count > 0 {
                        let _ = self.store.set_unread_count(&conv.jid, 0, 0).await?;
                        conv.unread_count = 0;
                        conv.mention_count = 0;
                        self.events.emit(CoreEvent::ConversationUpdated {
                            account_jid: self.account_jid.clone(),
                            conversation: self.enrich_conversation(conv),
                        });
                        updated_count += 1;
                    }
                }
                Ok(json!({ "updatedCount": updated_count }))
            }

            // --- Profile, Account & Server Queries ---
            CoreCommand::SetOwnNickname { nickname, .. } => {
                let nick = nickname
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                if self.is_connected() {
                    if let Some(ref n) = nick {
                        let opts = PublishOptions {
                            persist_items: Some(true),
                            access_model: Some(AccessModel::Presence),
                            max_items: Some(MaxItems::Count(1)),
                            ..PublishOptions::default()
                        };
                        self.send_pep_publish_with_reconfigure(
                            ns::NICK,
                            Some("current"),
                            build_nick(n),
                            Some(&opts),
                        )
                        .await?;
                    } else {
                        let iq = build_pep_retract_iq(ns::NICK, "current", true, None);
                        let _ = self.require_client_mut()?.send_iq(iq).await;
                    }
                }
                self.own_nickname = nick.clone();
                self.update_account_profile(Some(nick.clone()), None).await?;
                Ok(json!({ "nickname": nick }))
            }
            CoreCommand::SetOwnAvatar {
                data_base64,
                content_type,
                width,
                height,
                ..
            } => {
                let safe_content_type = sanitize_avatar_media_type(&content_type)
                    .ok_or_else(|| {
                        CoreError::InvalidArgument(format!(
                            "unsupported or unsafe avatar contentType '{content_type}'"
                        ))
                    })?
                    .to_owned();
                let bytes = B64.decode(data_base64.trim()).map_err(|e| {
                    CoreError::InvalidArgument(format!("invalid avatar dataBase64: {e}"))
                })?;
                let hash = compute_avatar_sha1_hex(&bytes);
                let info = AvatarInfo {
                    id: hash.clone(),
                    media_type: safe_content_type.clone(),
                    bytes: bytes.len() as u64,
                    width,
                    height,
                };
                let opts = PublishOptions {
                    persist_items: Some(true),
                    access_model: Some(AccessModel::Presence),
                    max_items: Some(MaxItems::Count(1)),
                    ..PublishOptions::default()
                };
                self.send_pep_publish_with_reconfigure(
                    ns::AVATAR_DATA,
                    Some(&hash),
                    build_avatar_data(&bytes),
                    Some(&opts),
                )
                .await?;
                self.send_pep_publish_with_reconfigure(
                    ns::AVATAR_METADATA,
                    Some(&hash),
                    build_avatar_metadata(Some(&info)),
                    Some(&opts),
                )
                .await?;
                self.own_avatar_hash = Some(hash.clone());
                self.update_account_profile(None, Some(Some(hash.clone())))
                    .await?;
                let clean_b64 = B64.encode(&bytes);
                let data_url = format!("data:{safe_content_type};base64,{clean_b64}");
                let cache_payload = json!({
                    "jid": self.account_jid,
                    "id": hash,
                    "hash": hash,
                    "mediaType": safe_content_type,
                    "bytes": info.bytes,
                    "dataUrl": data_url,
                });
                if let Ok(encoded) = serde_json::to_vec(&cache_payload) {
                    let _ = self
                        .store
                        .put_kv(KV_NS_AVATAR_CACHE, &self.account_jid, &encoded)
                        .await;
                }
                Ok(json!({
                    "hash": hash,
                    "bytes": info.bytes,
                    "contentType": safe_content_type,
                    "dataUrl": data_url,
                }))
            }
            CoreCommand::ClearOwnAvatar { .. } => {
                if self.is_connected() {
                    let opts = PublishOptions {
                        persist_items: Some(true),
                        access_model: Some(AccessModel::Presence),
                        max_items: Some(MaxItems::Count(1)),
                        ..PublishOptions::default()
                    };
                    self.send_pep_publish_with_reconfigure(
                        ns::AVATAR_METADATA,
                        Some("current"),
                        build_avatar_metadata(None),
                        Some(&opts),
                    )
                    .await?;
                }
                self.own_avatar_hash = None;
                let _ = self
                    .store
                    .delete_kv(KV_NS_AVATAR_CACHE, &self.account_jid)
                    .await;
                self.update_account_profile(None, Some(None)).await?;
                Ok(json!({ "cleared": true }))
            }
            CoreCommand::SetOwnVcard {
                full_name,
                nickname,
                note,
                email,
                org,
                country,
                ..
            } => {
                let vcard = VCard4 {
                    full_name,
                    nickname: nickname.clone(),
                    email,
                    note,
                    org,
                    country,
                };
                // Fetch current XEP-0054 `vcard-temp` first so existing `<PHOTO>` and unmanaged
                // children are preserved when replacing FN/ORG/EMAIL/ADR.
                let get_iq = build_vcard_temp_get_iq(Some(&self.account_jid), None);
                let existing_vcard = match self.require_client_mut()?.send_iq(get_iq).await {
                    Ok(reply) => reply.get_child("vCard", ns::VCARD_TEMP).cloned(),
                    Err(_) => None,
                };
                let set_iq = build_vcard_temp_set_iq(&vcard, existing_vcard.as_ref(), None);
                if let Err(vcard_temp_err) = self.require_client_mut()?.send_iq(set_iq).await {
                    // Fall back to XEP-0292 PEP vCard4 if the server does not support vcard-temp.
                    let opts = PublishOptions {
                        persist_items: Some(true),
                        access_model: Some(AccessModel::Open),
                        max_items: Some(MaxItems::Count(1)),
                        ..PublishOptions::default()
                    };
                    self.send_pep_publish_with_reconfigure(
                        ns::VCARD4,
                        Some("current"),
                        build_vcard4_element(&vcard),
                        Some(&opts),
                    )
                    .await
                    .map_err(|_| CoreError::from(vcard_temp_err))?;
                }
                if let Some(nick) = nickname.filter(|s| !s.trim().is_empty()) {
                    self.own_nickname = Some(nick.clone());
                    self.update_account_profile(Some(Some(nick)), None).await?;
                }
                Ok(serde_json::to_value(vcard)?)
            }
            CoreCommand::ChangePassword { new_password, .. } => {
                if new_password.is_empty() {
                    return Err(CoreError::InvalidArgument(
                        "new password must not be empty".into(),
                    ));
                }
                let username = jid_localpart(&self.account_jid)
                    .ok_or_else(|| {
                        CoreError::InvalidArgument("account JID missing localpart".into())
                    })?
                    .to_owned();
                let domain = jid_domain(&self.account_jid).to_owned();
                let iq = build_change_password_iq(&username, &new_password, &domain, None);
                self.require_client_mut()?.send_iq(iq).await?;
                self.config.password = Some(new_password);
                Ok(json!({ "ok": true }))
            }
            CoreCommand::GetArchivingPreferences { .. } => {
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_mam_prefs_get_iq(None))
                    .await?;
                let prefs = parse_mam_prefs(&reply)?;
                Ok(serde_json::to_value(prefs)?)
            }
            CoreCommand::SetArchivingPreferences {
                default_policy,
                always,
                never,
                ..
            } => {
                if !matches!(default_policy.as_str(), "always" | "never" | "roster") {
                    return Err(CoreError::InvalidArgument(format!(
                        "invalid MAM default policy '{default_policy}' (expected 'always', 'never', or 'roster')"
                    )));
                }
                let req = MamPrefs {
                    default_policy,
                    always,
                    never,
                };
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_mam_prefs_set_iq(&req, None))
                    .await?;
                let effective = parse_mam_prefs(&reply).unwrap_or(req);
                Ok(serde_json::to_value(effective)?)
            }
            CoreCommand::QueryLastActivity { target_jid, .. } => {
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_last_activity_iq(&target_jid, None))
                    .await?;
                let last = parse_last_activity(&reply)?;
                Ok(serde_json::to_value(last)?)
            }
            CoreCommand::QueryEntityTime { target_jid, .. } => {
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_entity_time_get_iq(&target_jid, None))
                    .await?;
                let et = parse_entity_time(&reply)?;
                Ok(serde_json::to_value(et)?)
            }
            CoreCommand::QueryDiscoInfo {
                target_jid, node, ..
            } => {
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_disco_info_get_iq(&target_jid, node.as_deref(), None))
                    .await?;
                let info = parse_disco_info(&reply)?;
                Ok(serde_json::to_value(info)?)
            }
            CoreCommand::RenameContact {
                jid, name, groups, ..
            } => {
                let bare = canonical_bare_jid(&jid);
                let iq = build_roster_set_iq(&bare, name.as_deref(), &groups, None);
                self.require_client_mut()?.send_iq(iq).await?;
                let existing = self
                    .store
                    .list_roster()
                    .await?
                    .into_iter()
                    .find(|e| e.jid == bare);
                let entry = RosterEntry {
                    jid: bare,
                    name,
                    subscription: existing
                        .as_ref()
                        .map(|e| e.subscription)
                        .unwrap_or(RosterSubscription::None),
                    ask_subscribe: existing.as_ref().map(|e| e.ask_subscribe).unwrap_or(false),
                    groups,
                    avatar_hash: existing.and_then(|e| e.avatar_hash),
                };
                self.store.upsert_roster_entry(&entry).await?;
                let roster = self.store.list_roster().await?;
                self.sync_roster_bare_jids(&roster);
                self.events.emit(CoreEvent::RosterUpdated {
                    account_jid: self.account_jid.clone(),
                    roster,
                });
                Ok(serde_json::to_value(entry)?)
            }

            // --- Large Uploads, Link Previews, Polls & Raw Console ---
            CoreCommand::RequestUploadSlot {
                filename,
                size,
                content_type,
                upload_service_jid,
                suggested_retention_seconds,
                ..
            } => {
                let service = match upload_service_jid {
                    Some(s) if !s.trim().is_empty() => s,
                    _ => self.discover_upload_service().await?,
                };
                let slot_iq = build_upload_slot_request_iq(
                    &service,
                    &filename,
                    size,
                    &content_type,
                    suggested_retention_seconds,
                    None,
                );
                let slot_reply = self.require_client_mut()?.send_iq(slot_iq).await?;
                let slot = parse_upload_slot_response(&slot_reply)?;
                Ok(json!({
                    "putUrl": slot.put_url,
                    "getUrl": slot.get_url,
                    "headers": slot.put_headers,
                    "uploadServiceJid": service,
                    "appliedRetentionSeconds": slot.applied_retention_seconds,
                }))
            }
            CoreCommand::SendLinkPreview {
                to,
                target_id,
                url,
                title,
                description,
                image_url,
                site_name,
                is_groupchat,
                encrypt,
                ..
            } => {
                let to_bare = canonical_bare_jid(&to);
                if !is_safe_http_url(&url) {
                    return Err(CoreError::InvalidArgument(format!(
                        "link preview url must use http:// or https:// (got '{url}')"
                    )));
                }
                let safe_image_url = image_url.filter(|img| is_safe_http_url(img));
                let resolved_opt = match self
                    .store
                    .get_message_in_conversation(&to_bare, &target_id)
                    .await?
                {
                    Some(m) => Some(m),
                    None => match self.resolve_message_id(&to_bare, &target_id).await? {
                        Some(real_id) => {
                            self.store
                                .get_message_in_conversation(&to_bare, &real_id)
                                .await?
                        }
                        None => None,
                    },
                };
                let target_is_whisper = is_groupchat
                    && resolved_opt
                        .as_ref()
                        .is_some_and(message_record_is_muc_whisper);
                let whisper_peer_nick = if target_is_whisper {
                    if encrypt {
                        return Err(CoreError::EncryptionRequired(
                            "cannot send OpenPGP-encrypted link preview for a plaintext MUC whisper"
                                .into(),
                        ));
                    }
                    let target_rec = resolved_opt.as_ref().expect("target_is_whisper implies Some");
                    Some(self.resolve_live_whisper_counterpart_nick(&to_bare, target_rec)?)
                } else {
                    None
                };
                let wire_target_id = resolved_opt
                    .as_ref()
                    .and_then(|m| {
                        if is_groupchat && !target_is_whisper {
                            m.stanza_id.clone().or_else(|| m.origin_id.clone())
                        } else {
                            m.origin_id.clone().or_else(|| m.stanza_id.clone())
                        }
                    })
                    .unwrap_or_else(|| target_id.clone());

                let stanza = if encrypt {
                    let fasten = build_link_preview_fastening(
                        &wire_target_id,
                        &url,
                        title.as_deref(),
                        description.as_deref(),
                        safe_image_url.as_deref(),
                        site_name.as_deref(),
                    );
                    let (enc_recipients, envelope_to) = self
                        .resolve_encryption_recipients(&to_bare, is_groupchat)
                        .await?;
                    let encrypted = self
                        .openpgp
                        .encrypt_ox_message_with_addressees(
                            &enc_recipients,
                            &envelope_to,
                            &[fasten],
                            false,
                            self.store.as_ref(),
                        )
                        .await?;
                    build_ox_fastening_message(
                        &to_bare,
                        &next_id("preview"),
                        &encrypted.raw_bytes,
                        is_groupchat,
                    )
                } else {
                    self.ensure_room_allows_plaintext(&to_bare, is_groupchat, "link preview")
                        .await?;
                    if resolved_opt.as_ref().is_some_and(|m| {
                        m.security
                            .as_ref()
                            .is_some_and(|s| s.trust != MessageTrust::Plaintext)
                    }) {
                        return Err(CoreError::EncryptionRequired(
                            "cannot send plaintext link preview for an encrypted message".into(),
                        ));
                    }
                    if !is_groupchat
                        && self
                            .openpgp
                            .trust_records()
                            .pqc_peers_map()
                            .contains_key(&to_bare)
                    {
                        return Err(CoreError::EncryptionRequired(
                            "cannot send plaintext link preview to a PQC-pinned peer".into(),
                        ));
                    }
                    if let Some(ref peer_nick) = whisper_peer_nick {
                        let mut whisper_lp = build_link_preview_message(
                            &format!("{to_bare}/{peer_nick}"),
                            &wire_target_id,
                            &url,
                            title.as_deref(),
                            description.as_deref(),
                            safe_image_url.as_deref(),
                            site_name.as_deref(),
                            false,
                        );
                        whisper_lp.append_child(Element::builder("x", ns::MUC_USER).build());
                        whisper_lp
                    } else {
                        build_link_preview_message(
                            &to_bare,
                            &wire_target_id,
                            &url,
                            title.as_deref(),
                            description.as_deref(),
                            safe_image_url.as_deref(),
                            site_name.as_deref(),
                            is_groupchat,
                        )
                    }
                };
                self.require_client_mut()?.send_stanza(stanza).await?;
                if let Some(mut target_msg) = resolved_opt {
                    let extras = target_msg.extras.get_or_insert_with(MessageExtras::default);
                    extras.link_preview = Some(LinkPreviewRecord {
                        url: url.clone(),
                        title,
                        description,
                        image: safe_image_url,
                        site_name,
                    });
                    self.store.upsert_message(&target_msg).await?;
                    self.events.emit(CoreEvent::MessageUpdated {
                        account_jid: self.account_jid.clone(),
                        conversation_jid: target_msg.conversation_jid.clone(),
                        message: strip_raw_xml_for_event(target_msg),
                    });
                }
                Ok(json!({ "ok": true, "targetId": target_id, "url": url }))
            }
            _ => unreachable!("command variant dispatched to another bucket"),
        }
    }

    #[inline(never)]
    async fn execute_command_inner_part3(&mut self, cmd: CoreCommand) -> CoreResult<Value> {
        self.initialize().await?;
        match cmd {
            CoreCommand::SendPoll {
                to,
                question,
                options,
                multiple,
                is_groupchat,
                description,
                deadline,
                hide_results,
                custom_emojis,
                ..
            } => {
                if question.trim().is_empty() || options.is_empty() {
                    return Err(CoreError::InvalidArgument(
                        "poll requires a non-empty question and at least one option".into(),
                    ));
                }
                let to_bare = canonical_bare_jid(&to);
                self.ensure_room_allows_plaintext(&to_bare, is_groupchat, "poll")
                    .await?;
                if self
                    .openpgp
                    .trust_records()
                    .pqc_peers_map()
                    .contains_key(&to_bare)
                {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send plaintext poll to a PQC-pinned peer".into(),
                    ));
                }
                let kind = if is_groupchat {
                    ConversationKind::Groupchat
                } else {
                    ConversationKind::Chat
                };
                self.ensure_conversation_exists(&to_bare, kind).await?;

                let poll_options: Vec<PollOption> = options
                    .iter()
                    .enumerate()
                    .map(|(idx, label)| {
                        let emoji = custom_emojis
                            .get(idx)
                            .map(|e| e.trim())
                            .filter(|e| !e.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| poll_emoji_for_index(idx));
                        PollOption {
                            emoji,
                            label: label.clone(),
                        }
                    })
                    .collect();
                let fallback_lines: Vec<String> = poll_options
                    .iter()
                    .map(|o| format!("{} {}", o.emoji, o.label))
                    .collect();
                let clean_description = description
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let clean_deadline = deadline
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let fallback_body = format!("📊 {question}\n{}", fallback_lines.join("\n"));

                let poll_def = PollDefinition {
                    title: question,
                    description: clean_description,
                    options: poll_options,
                    allow_multiple: multiple,
                    hide_results,
                    deadline: clean_deadline,
                };
                let msg_id = next_id("poll");
                let ts_ms = now_ms();
                let stanza = build_message(&ChatMessage {
                    id: Some(msg_id.clone()),
                    to: Some(to_bare.clone()),
                    msg_type: if is_groupchat {
                        MessageType::Groupchat
                    } else {
                        MessageType::Chat
                    },
                    body: Some(fallback_body),
                    origin_id: Some(msg_id.clone()),
                    fallbacks: vec![FallbackIndication {
                        for_ns: ns::FLUUX_POLL.to_owned(),
                        body_start: None,
                        body_end: None,
                    }],
                    poll: Some(poll_def.clone()),
                    hint_store: true,
                    ..ChatMessage::default()
                });
                let raw_xml = element_to_xml(&stanza).ok();
                self.require_client_mut()?.send_stanza(stanza).await?;
                self.insert_poll_capped(msg_id.clone(), poll_def);

                let own_nick = if is_groupchat {
                    self.muc_nicks.get(&to_bare).cloned()
                } else {
                    None
                };
                let own_occ_id = own_nick.as_deref().and_then(|nick| {
                    self.muc_occupants
                        .get(&to_bare)
                        .and_then(|m| m.get(nick))
                        .and_then(|o| o.occupant_id.clone())
                });
                let record = MessageRecord {
                    id: msg_id.clone(),
                    account_jid: self.account_jid.clone(),
                    conversation_jid: to_bare.clone(),
                    stanza_id: None,
                    origin_id: Some(msg_id),
                    sender_jid: if let Some(ref nick) = own_nick {
                        format!("{to_bare}/{nick}")
                    } else {
                        self.account_jid.clone()
                    },
                    sender_nick: own_nick,
                    occupant_id: own_occ_id,
                    outgoing: true,
                    body: String::new(),
                    timestamp_ms: ts_ms,
                    edited_at_ms: None,
                    retracted: false,
                    reply_to_id: None,
                    reply_to_sender: None,
                    attachments: Vec::new(),
                    reactions: Vec::new(),
                    security: None,
                    delivery_state: DeliveryState::Sent,
                    raw_xml,
                    extras: None,
                };
                self.store.upsert_message(&record).await?;
                let updated_conv = self
                    .update_conversation_last_message(&to_bare, kind, &record, false)
                    .await?;
                self.events.emit(CoreEvent::MessageSent {
                    account_jid: self.account_jid.clone(),
                    message: strip_raw_xml_for_event(record.clone()),
                });
                self.events.emit(CoreEvent::ConversationUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation: self.enrich_conversation(updated_conv),
                });
                Ok(serde_json::to_value(strip_raw_xml_for_event(record))?)
            }
            CoreCommand::VotePoll {
                to,
                poll_id,
                option_ids,
                is_groupchat,
                ..
            } => {
                let to_bare = canonical_bare_jid(&to);
                self.ensure_room_allows_plaintext(&to_bare, is_groupchat, "poll vote")
                    .await?;
                if self
                    .openpgp
                    .trust_records()
                    .pqc_peers_map()
                    .contains_key(&to_bare)
                {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send plaintext poll vote to a PQC-pinned peer".into(),
                    ));
                }
                let resolved_vote_id = self
                    .resolve_message_id(&to_bare, &poll_id)
                    .await?
                    .unwrap_or_else(|| poll_id.clone());
                let target_poll_msg = match self
                    .store
                    .get_message_in_conversation(&to_bare, &resolved_vote_id)
                    .await?
                {
                    Some(m) => Some(m),
                    None => self.store.get_message_by_stanza_id(&to_bare, &poll_id).await?,
                };
                if target_poll_msg.as_ref().is_some_and(|m| {
                    m.security
                        .as_ref()
                        .is_some_and(|s| s.trust != MessageTrust::Plaintext)
                }) {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send plaintext poll vote for an encrypted poll".into(),
                    ));
                }
                let wire_target_id = target_poll_msg
                    .as_ref()
                    .and_then(|m| {
                        if is_groupchat {
                            m.stanza_id.clone().or_else(|| m.origin_id.clone())
                        } else {
                            m.origin_id.clone().or_else(|| m.stanza_id.clone())
                        }
                    })
                    .unwrap_or_else(|| poll_id.clone());
                let poll_def_opt = self
                    .polls
                    .get(&resolved_vote_id)
                    .or_else(|| self.polls.get(&poll_id))
                    .cloned()
                    .or_else(|| {
                        target_poll_msg
                            .as_ref()
                            .and_then(|m| m.raw_xml.as_deref())
                            .and_then(|xml| parse_xml(xml).ok())
                            .and_then(|el| parse_message(&el).ok())
                            .and_then(|parsed| parsed.poll)
                    });
                let emojis: Vec<String> = option_ids
                    .iter()
                    .map(|opt| {
                        if let Some(ref poll) = poll_def_opt {
                            if let Ok(idx) = opt.parse::<usize>() {
                                if let Some(found) = poll.options.get(idx) {
                                    return found.emoji.clone();
                                }
                            }
                        }
                        opt.clone()
                    })
                    .collect();
                if let Some(ref poll) = poll_def_opt {
                    if target_poll_msg
                        .as_ref()
                        .and_then(|m| m.extras.as_ref())
                        .and_then(|e| e.poll_closed_at_ms)
                        .is_some()
                    {
                        return Err(CoreError::InvalidArgument("poll is already closed".into()));
                    }
                    if let Some(ref dl) = poll.deadline {
                        if let Ok(dl_dt) = DateTime::parse_from_rfc3339(dl) {
                            if dl_dt.with_timezone(&Utc) <= now_utc() {
                                return Err(CoreError::InvalidArgument(
                                    "poll deadline has already passed".into(),
                                ));
                            }
                        }
                    }
                    for emoji in &emojis {
                        if !poll.options.iter().any(|o| o.emoji == *emoji) {
                            return Err(CoreError::InvalidArgument(format!(
                                "unknown poll option '{emoji}'"
                            )));
                        }
                    }
                    if !poll.allow_multiple && emojis.len() > 1 {
                        return Err(CoreError::InvalidArgument(
                            "poll does not allow multiple selections".into(),
                        ));
                    }
                }
                let vote_id = next_id("vote");
                let msg = ChatMessage {
                    id: Some(vote_id.clone()),
                    to: Some(to_bare.clone()),
                    msg_type: if is_groupchat {
                        MessageType::Groupchat
                    } else {
                        MessageType::Chat
                    },
                    origin_id: Some(vote_id),
                    update: Some(MessageUpdate::Reactions {
                        target_id: wire_target_id,
                        emojis: emojis.clone(),
                    }),
                    hint_store: true,
                    ..ChatMessage::default()
                };
                self.require_client_mut()?
                    .send_stanza(build_message(&msg))
                    .await?;
                let voter_id = self.own_reaction_sender_id(&to, is_groupchat);
                self.apply_reactions_update(&to_bare, &poll_id, &voter_id, &emojis, now_ms())
                    .await?;
                Ok(json!({ "ok": true, "pollId": poll_id, "emojis": emojis }))
            }
            CoreCommand::ClosePoll {
                to,
                poll_id,
                is_groupchat,
                ..
            } => {
                let to_bare = canonical_bare_jid(&to);
                self.ensure_room_allows_plaintext(&to_bare, is_groupchat, "poll close")
                    .await?;
                if self
                    .openpgp
                    .trust_records()
                    .pqc_peers_map()
                    .contains_key(&to_bare)
                {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send plaintext poll close to a PQC-pinned peer".into(),
                    ));
                }
                let resolved_id = self
                    .resolve_message_id(&to_bare, &poll_id)
                    .await?
                    .unwrap_or_else(|| poll_id.clone());
                let existing_msg = match self
                    .store
                    .get_message_in_conversation(&to_bare, &resolved_id)
                    .await?
                {
                    Some(m) => Some(m),
                    None => self.store.get_message_by_stanza_id(&to_bare, &poll_id).await?,
                };
                if existing_msg.as_ref().is_some_and(|m| {
                    m.security
                        .as_ref()
                        .is_some_and(|s| s.trust != MessageTrust::Plaintext)
                }) {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send plaintext poll close for an encrypted poll".into(),
                    ));
                }
                if existing_msg.as_ref().is_some_and(|m| !m.outgoing) {
                    return Err(CoreError::InvalidArgument(
                        "only the poll creator can close this poll".into(),
                    ));
                }
                let wire_poll_id = existing_msg
                    .as_ref()
                    .and_then(|m| {
                        if is_groupchat {
                            m.stanza_id.clone().or_else(|| m.origin_id.clone())
                        } else {
                            m.origin_id.clone().or_else(|| m.stanza_id.clone())
                        }
                    })
                    .unwrap_or_else(|| poll_id.clone());
                let poll_def_opt = self
                    .polls
                    .get(&resolved_id)
                    .or_else(|| self.polls.get(&poll_id))
                    .cloned()
                    .or_else(|| {
                        existing_msg
                            .as_ref()
                            .and_then(|m| m.raw_xml.as_deref())
                            .and_then(|xml| parse_xml(xml).ok())
                            .and_then(|el| parse_message(&el).ok())
                            .and_then(|parsed| parsed.poll)
                    });
                let (title, description, tallies) = if let Some(poll) = poll_def_opt {
                    let reactions = existing_msg
                        .as_ref()
                        .map(|m| m.reactions.as_slice())
                        .unwrap_or(&[]);
                    let tallies = poll
                        .options
                        .iter()
                        .map(|opt| {
                            let voters: Vec<String> = reactions
                                .iter()
                                .filter(|r| r.emoji == opt.emoji)
                                .map(|r| r.sender.clone())
                                .collect();
                            PollTally {
                                emoji: opt.emoji.clone(),
                                label: opt.label.clone(),
                                count: voters.len() as u32,
                                voters,
                            }
                        })
                        .collect();
                    (poll.title.clone(), poll.description.clone(), tallies)
                } else {
                    ("Poll".to_owned(), None, Vec::new())
                };
                let closed = PollClosed {
                    message_id: wire_poll_id,
                    title: title.clone(),
                    description,
                    tallies,
                };
                let close_msg_id = next_id("poll_close");
                let close_body = format!("Poll closed: {title}");
                let stanza = build_message(&ChatMessage {
                    id: Some(close_msg_id.clone()),
                    to: Some(to_bare.clone()),
                    msg_type: if is_groupchat {
                        MessageType::Groupchat
                    } else {
                        MessageType::Chat
                    },
                    body: Some(close_body.clone()),
                    origin_id: Some(close_msg_id.clone()),
                    fallbacks: vec![FallbackIndication {
                        for_ns: ns::FLUUX_POLL.to_owned(),
                        body_start: None,
                        body_end: None,
                    }],
                    poll_closed: Some(closed),
                    hint_store: true,
                    ..ChatMessage::default()
                });
                let raw_xml = element_to_xml(&stanza).ok();
                self.require_client_mut()?.send_stanza(stanza).await?;
                let closed_ts = now_ms();
                if let Some(mut orig_poll) = existing_msg {
                    let extras = orig_poll.extras.get_or_insert_with(MessageExtras::default);
                    extras.poll_closed_at_ms = Some(closed_ts);
                    self.store.upsert_message(&orig_poll).await?;
                    self.events.emit(CoreEvent::MessageUpdated {
                        account_jid: self.account_jid.clone(),
                        conversation_jid: orig_poll.conversation_jid.clone(),
                        message: strip_raw_xml_for_event(orig_poll),
                    });
                }
                if !is_groupchat {
                    let record = MessageRecord {
                        id: close_msg_id.clone(),
                        account_jid: self.account_jid.clone(),
                        conversation_jid: to_bare.clone(),
                        stanza_id: None,
                        origin_id: Some(close_msg_id.clone()),
                        sender_jid: self.account_jid.clone(),
                        sender_nick: None,
                        occupant_id: None,
                        outgoing: true,
                        body: close_body,
                        timestamp_ms: closed_ts,
                        edited_at_ms: None,
                        retracted: false,
                        reply_to_id: None,
                        reply_to_sender: None,
                        attachments: Vec::new(),
                        reactions: Vec::new(),
                        security: None,
                        delivery_state: DeliveryState::Sent,
                        raw_xml,
                        extras: None,
                    };
                    self.store.upsert_message(&record).await?;
                    self.events.emit(CoreEvent::MessageSent {
                        account_jid: self.account_jid.clone(),
                        message: strip_raw_xml_for_event(record),
                    });
                }
                Ok(json!({ "ok": true, "pollId": poll_id, "closeMsgId": close_msg_id }))
            }
            CoreCommand::SendRawXml { xml, .. } => {
                let el = parse_stanza_xml(&xml)?;
                let out_xml = element_to_xml(&el).unwrap_or(xml);
                self.events.emit(CoreEvent::RawStanza {
                    account_jid: self.account_jid.clone(),
                    direction: "out".into(),
                    xml: out_xml,
                    timestamp_ms: now_ms(),
                });
                self.require_client_mut()?.send_stanza(el).await?;
                Ok(json!({ "ok": true }))
            }
            CoreCommand::SendRawIq { iq_xml, .. } => {
                let mut el = parse_stanza_xml(&iq_xml)?;
                if el.name() != "iq" {
                    return Err(CoreError::InvalidArgument(format!(
                        "SendRawIq expects an <iq> root element, got <{}>",
                        el.name()
                    )));
                }
                let iq_id = match el.attr("id").filter(|s| !s.is_empty()) {
                    Some(existing) => existing.to_owned(),
                    None => {
                        let generated = next_id("raw_iq");
                        let raw = element_to_xml(&el).map_err(|e| {
                            CoreError::Internal(format!("serialize raw IQ XML: {e}"))
                        })?;
                        let injected = if let Some(rest) = raw.strip_prefix("<iq") {
                            format!("<iq id=\"{generated}\"{rest}")
                        } else {
                            return Err(CoreError::InvalidArgument(
                                "raw IQ XML must start with <iq".into(),
                            ));
                        };
                        el = parse_stanza_xml(&injected)?;
                        generated
                    }
                };
                if let Ok(out_xml) = element_to_xml(&el) {
                    self.events.emit(CoreEvent::RawStanza {
                        account_jid: self.account_jid.clone(),
                        direction: "out".into(),
                        xml: out_xml,
                        timestamp_ms: now_ms(),
                    });
                }
                let reply = self.require_client_mut()?.send_iq(el).await?;
                let reply_xml = element_to_xml(&reply).map_err(|e| {
                    CoreError::Internal(format!("serialize IQ reply XML: {e}"))
                })?;
                self.events.emit(CoreEvent::RawStanza {
                    account_jid: self.account_jid.clone(),
                    direction: "in".into(),
                    xml: reply_xml.clone(),
                    timestamp_ms: now_ms(),
                });
                Ok(json!({ "id": iq_id, "xml": reply_xml }))
            }
            CoreCommand::SendRawIqs {
                iq_xmls,
                timeout_ms,
                ..
            } => {
                if iq_xmls.is_empty() {
                    return Ok(json!({ "results": [] }));
                }
                let mut els = Vec::with_capacity(iq_xmls.len());
                let mut iq_ids = Vec::with_capacity(iq_xmls.len());
                for iq_xml in &iq_xmls {
                    let mut el = parse_stanza_xml(iq_xml)?;
                    if el.name() != "iq" {
                        return Err(CoreError::InvalidArgument(format!(
                            "SendRawIqs expects <iq> root elements, got <{}>",
                            el.name()
                        )));
                    }
                    let iq_id = match el.attr("id").filter(|s| !s.is_empty()) {
                        Some(existing) => existing.to_owned(),
                        None => {
                            let generated = next_id("raw_iq");
                            let raw = element_to_xml(&el).map_err(|e| {
                                CoreError::Internal(format!("serialize raw IQ XML: {e}"))
                            })?;
                            let injected = if let Some(rest) = raw.strip_prefix("<iq") {
                                format!("<iq id=\"{generated}\"{rest}")
                            } else {
                                return Err(CoreError::InvalidArgument(
                                    "raw IQ XML must start with <iq".into(),
                                ));
                            };
                            el = parse_stanza_xml(&injected)?;
                            generated
                        }
                    };
                    if self.raw_stanza_capture {
                        if let Ok(out_xml) = element_to_xml(&el) {
                            self.events.emit(CoreEvent::RawStanza {
                                account_jid: self.account_jid.clone(),
                                direction: "out".into(),
                                xml: out_xml,
                                timestamp_ms: now_ms(),
                            });
                        }
                    }
                    iq_ids.push(iq_id);
                    els.push(el);
                }
                let clamped_timeout = timeout_ms.map(|ms| ms.clamp(500, 60_000));
                let outcomes = self
                    .require_client_mut()?
                    .send_iqs_pipelined(els, clamped_timeout)
                    .await?;
                let mut results = Vec::with_capacity(outcomes.len());
                for (iq_id, outcome) in iq_ids.into_iter().zip(outcomes) {
                    match outcome {
                        Ok(reply) => {
                            let reply_xml = element_to_xml(&reply).map_err(|e| {
                                CoreError::Internal(format!("serialize IQ reply XML: {e}"))
                            })?;
                            if self.raw_stanza_capture {
                                self.events.emit(CoreEvent::RawStanza {
                                    account_jid: self.account_jid.clone(),
                                    direction: "in".into(),
                                    xml: reply_xml.clone(),
                                    timestamp_ms: now_ms(),
                                });
                            }
                            results.push(json!({
                                "id": iq_id,
                                "ok": true,
                                "xml": reply_xml,
                            }));
                        }
                        Err(err) => {
                            results.push(json!({
                                "id": iq_id,
                                "ok": false,
                                "error": err.to_string(),
                            }));
                        }
                    }
                }
                Ok(json!({ "results": results }))
            }

            // --- OpenPGP Full UI Lifecycle ---
            CoreCommand::UnlockOpenPgp { passphrase, .. } => {
                let status = self
                    .openpgp
                    .unlock_with_passphrase(&passphrase, self.store.as_ref())
                    .await?;
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status: status.clone(),
                });
                if self.is_connected() {
                    let _ = self.sync_verifications_pull_internal().await;
                }
                let _ = self.redecrypt_pending_messages_scoped(None, true).await;
                Ok(serde_json::to_value(status)?)
            }
            CoreCommand::LockOpenPgp { .. } => {
                let status = self.openpgp.lock(self.store.as_ref()).await?;
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status: status.clone(),
                });
                Ok(serde_json::to_value(status)?)
            }
            CoreCommand::DeleteOpenPgpIdentity { .. } => {
                let status = self.openpgp.delete_identity(self.store.as_ref()).await?;
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status: status.clone(),
                });
                Ok(serde_json::to_value(status)?)
            }
            CoreCommand::VerifyBackupCode {
                passphrase,
                armored,
                ..
            } => {
                let candidates = if let Some(armored_text) = armored {
                    OpenPgpProvider::verify_backup_armored(&armored_text, &passphrase).await?
                } else {
                    let iq = build_pep_query_iq(
                        None,
                        ns::OPENPGP_SECRET_KEY,
                        None,
                        Some(1),
                        None,
                    );
                    let reply = match self.require_client_mut()?.send_iq(iq).await {
                        Ok(r) => r,
                        Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                            if info.condition == "item-not-found" =>
                        {
                            return Err(CoreError::OpenPgp(
                                "no secret-key backup found on PEP node".into(),
                            ));
                        }
                        Err(err) => return Err(CoreError::Xmpp(err)),
                    };
                    let items = parse_pep_items_iq(&reply)?;
                    let payload = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .ok_or_else(|| {
                            CoreError::OpenPgp("no secret-key backup found on PEP node".into())
                        })?;
                    OpenPgpProvider::verify_backup_from_pep_element(payload, &passphrase).await?
                };
                let fingerprints: Vec<String> =
                    candidates.iter().map(|c| c.fingerprint.clone()).collect();
                Ok(json!({
                    "primaryFingerprint": fingerprints[0],
                    "fingerprints": fingerprints,
                    "candidates": candidates,
                }))
            }
            CoreCommand::ResealTrustState { .. } => {
                let verdict = self
                    .openpgp
                    .reseal_trust_state(self.store.as_ref())
                    .await?;
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::TrustStateChanged {
                    account_jid: self.account_jid.clone(),
                    verdict: verdict.clone(),
                    peer_jid: None,
                });
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                Ok(serde_json::to_value(verdict)?)
            }
            CoreCommand::RotatePrimaryKey {
                profile, publish, ..
            } => {
                let prev_primary_fp = self.openpgp.primary_key().map(|k| k.fingerprint.clone());
                let info = self
                    .openpgp
                    .rotate_primary_key(profile.unwrap_or_default(), self.store.as_ref())
                    .await?;
                if publish && self.is_connected() {
                    let retract_fps: Vec<String> = prev_primary_fp.into_iter().collect();
                    self.publish_public_key_replacing(&retract_fps).await?;
                }
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                let _ = self.redecrypt_pending_messages_scoped(None, false).await;
                Ok(serde_json::to_value(info)?)
            }
            CoreCommand::RemoveSecondaryKey { fingerprint, .. } => {
                let removed = self
                    .openpgp
                    .remove_secondary_key(&fingerprint, self.store.as_ref())
                    .await?;
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                Ok(json!({ "removed": removed, "fingerprint": fingerprint }))
            }
            CoreCommand::PromoteSecondaryKey {
                fingerprint,
                publish,
                ..
            } => {
                let prev_primary_fp = self.openpgp.primary_key().map(|k| k.fingerprint.clone());
                let info = self
                    .openpgp
                    .promote_secondary_key(&fingerprint, self.store.as_ref())
                    .await?;
                if publish && self.is_connected() {
                    let retract_fps: Vec<String> = prev_primary_fp.into_iter().collect();
                    self.publish_public_key_replacing(&retract_fps).await?;
                }
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                if self.is_connected() {
                    let _ = self.sync_verifications_pull_internal().await;
                }
                let _ = self.redecrypt_pending_messages_scoped(None, true).await;
                Ok(serde_json::to_value(info)?)
            }
            CoreCommand::ExportSecretKey {
                fingerprint,
                passphrase,
                ..
            } => {
                let secret_armored = self
                    .openpgp
                    .export_secret_key_async(fingerprint.as_deref(), &passphrase)
                    .await?;
                Ok(json!({ "secretArmored": secret_armored }))
            }
            CoreCommand::ListServerPublishedKeys { .. } => {
                let entries = self.query_own_published_keys().await?;
                let prev_status = self.openpgp.account_status();
                let _ = self.openpgp.evaluate_own_key_conflict(&entries, None);
                let next_status = self.openpgp.account_status();
                if next_status.published_on_server != prev_status.published_on_server
                    || next_status.own_key_conflict != prev_status.own_key_conflict
                {
                    self.events.emit(CoreEvent::OpenPgpStatusChanged {
                        account_jid: self.account_jid.clone(),
                        status: next_status,
                    });
                }
                Ok(serde_json::to_value(entries)?)
            }
            CoreCommand::RetractServerPublishedKey { fingerprint, .. } => {
                let target_fp = to_xep0373_fingerprint(&fingerprint);
                if self
                    .openpgp
                    .primary_key()
                    .is_some_and(|p| fingerprints_equal(&p.fingerprint, &target_fp))
                {
                    return Err(CoreError::OpenPgp(
                        "cannot retract active local primary key".into(),
                    ));
                }
                let node = ox_public_key_node(&target_fp);
                let _ = self
                    .require_client_mut()?
                    .send_iq(build_pep_delete_node_iq(&node, None))
                    .await;
                let existing = self.query_own_published_keys().await?;
                let remaining: Vec<OxPublicKeyMetadata> = existing
                    .into_iter()
                    .filter(|e| !fingerprints_equal(&e.fingerprint, &target_fp))
                    .collect();
                let list_opts = crate::e2ee::public_keys_list_publish_options();
                self.send_pep_publish_with_reconfigure(
                    ns::OPENPGP_PUBLIC_KEYS,
                    Some("current"),
                    yakyu_xmpp::stanza::pep::build_ox_public_keys_list(&remaining),
                    Some(&list_opts),
                )
                .await?;
                let own_jid = self.account_jid.clone();
                let _ = self
                    .openpgp
                    .ingest_peer_key_list(&own_jid, &remaining, self.store.as_ref())
                    .await;
                let _ = self.openpgp.evaluate_own_key_conflict(&remaining, None);
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                Ok(json!({
                    "retracted": true,
                    "fingerprint": target_fp,
                    "remaining": remaining,
                }))
            }
            CoreCommand::ProbeRemoteIdentity { .. } => {
                let public_keys = self.query_own_published_keys().await?;
                let mut server_pub_armored: Option<String> = None;
                if let Some(local_fp) = self
                    .openpgp
                    .primary_key()
                    .map(|p| to_xep0373_fingerprint(&p.fingerprint))
                {
                    if public_keys
                        .iter()
                        .any(|e| fingerprints_equal(&e.fingerprint, &local_fp))
                    {
                        let node = ox_public_key_node(&local_fp);
                        let key_iq = build_pep_query_iq(None, &node, None, Some(1), None);
                        if let Ok(reply) = self.require_client_mut()?.send_iq(key_iq).await {
                            if let Ok(items) = parse_pep_items_iq(&reply) {
                                if let Some(el) = items.first().and_then(|i| i.payload.as_ref()) {
                                    if let Ok(raw) = parse_ox_pubkey(el) {
                                        server_pub_armored = base64_decode_openpgp_block(
                                            &B64.encode(&raw),
                                            OpenPgpBlockKind::PublicKey,
                                        )
                                        .ok();
                                    }
                                }
                            }
                        }
                    }
                }
                let secret_iq =
                    build_pep_query_iq(None, ns::OPENPGP_SECRET_KEY, None, Some(1), None);
                let has_secret_key_backup = match self.require_client_mut()?.send_iq(secret_iq).await
                {
                    Ok(reply) => {
                        let items = parse_pep_items_iq(&reply)?;
                        items
                            .first()
                            .and_then(|i| i.payload.as_ref())
                            .and_then(|el| parse_ox_secretkey(el).ok())
                            .is_some_and(|raw| !raw.is_empty())
                    }
                    Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                        if info.condition == "item-not-found" =>
                    {
                        false
                    }
                    Err(err) => return Err(CoreError::Xmpp(err)),
                };
                let conflict = self
                    .openpgp
                    .evaluate_own_key_conflict(&public_keys, server_pub_armored.as_deref());
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                Ok(json!({
                    "publicKeys": public_keys,
                    "hasSecretKeyBackup": has_secret_key_backup,
                    "ownKeyConflict": conflict,
                }))
            }
            CoreCommand::ResolveOwnKeyConflict {
                strategy,
                passphrase,
                ..
            } => match strategy.as_str() {
                "overwriteServer" => {
                    let existing = self.query_own_published_keys().await.unwrap_or_default();
                    let retract_fps: Vec<String> = existing
                        .iter()
                        .map(|e| e.fingerprint.clone())
                        .collect();
                    self.publish_public_key_replacing(&retract_fps).await?;
                    self.openpgp.set_own_key_conflict(None);
                    let status = self.openpgp.account_status();
                    self.events.emit(CoreEvent::OpenPgpStatusChanged {
                        account_jid: self.account_jid.clone(),
                        status: status.clone(),
                    });
                    Ok(serde_json::to_value(status)?)
                }
                "importFromServer" => {
                    let pass = passphrase
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            CoreError::InvalidArgument(
                                "passphrase is required for importFromServer conflict resolution"
                                    .into(),
                            )
                        })?;
                    let iq =
                        build_pep_query_iq(None, ns::OPENPGP_SECRET_KEY, None, Some(1), None);
                    let reply = self.require_client_mut()?.send_iq(iq).await?;
                    let items = parse_pep_items_iq(&reply)?;
                    let payload = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .ok_or_else(|| {
                            CoreError::OpenPgp("no secret-key backup found on PEP node".into())
                        })?;
                    let res = self
                        .openpgp
                        .restore_backup_from_pep_element(payload, pass, self.store.as_ref())
                        .await?;
                    if res.used_legacy_normalization && self.is_connected() {
                        if let Ok((healed_payload, healed_opts)) =
                            self.openpgp.build_backup_pep_item_async(pass, true).await
                        {
                            let _ = self
                                .send_pep_publish_with_reconfigure(
                                    ns::OPENPGP_SECRET_KEY,
                                    Some("current"),
                                    healed_payload,
                                    Some(&healed_opts),
                                )
                                .await;
                        }
                    }
                    self.openpgp.set_own_key_conflict(None);
                    let status = self.openpgp.account_status();
                    self.events.emit(CoreEvent::OpenPgpStatusChanged {
                        account_jid: self.account_jid.clone(),
                        status,
                    });
                    if self.is_connected() {
                        let _ = self.sync_verifications_pull_internal().await;
                    }
                    let _ = self.redecrypt_pending_messages_scoped(None, true).await;
                    Ok(serde_json::to_value(res)?)
                }
                other => Err(CoreError::InvalidArgument(format!(
                    "unknown own-key conflict strategy '{other}' (expected 'overwriteServer' or 'importFromServer')"
                ))),
            },
            CoreCommand::ImportLegacyTrustState {
                trust_records_json,
                trust_seal_json,
                trust_seal_written,
                ..
            } => {
                let verdict = self
                    .openpgp
                    .import_legacy_trust_state(
                        trust_records_json.as_deref(),
                        trust_seal_json.as_deref(),
                        trust_seal_written,
                        self.store.as_ref(),
                    )
                    .await?;
                let status = self.openpgp.account_status();
                self.events.emit(CoreEvent::TrustStateChanged {
                    account_jid: self.account_jid.clone(),
                    verdict: verdict.clone(),
                    peer_jid: None,
                });
                self.events.emit(CoreEvent::OpenPgpStatusChanged {
                    account_jid: self.account_jid.clone(),
                    status,
                });
                self.emit_all_peer_keys_updated();
                let upgraded = self.redecrypt_pending_messages().await.unwrap_or(0);
                Ok(json!({
                    "verdict": verdict,
                    "upgradedMessages": upgraded,
                }))
            }

            // --- MUC Management, Moderation & Ignored Users ---
            CoreCommand::CreateRoom {
                room_jid,
                nick,
                name,
                members_only,
                persistent,
                is_public,
                allow_invites,
                ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                // Mark as explicitly configured BEFORE joining so any buffered or late
                // XEP-0045 status `201` presence NEVER overwrites room config with an
                // empty instant-room `<x type='submit'/>`.
                self.muc_configured_rooms.insert(room.clone());
                self.known_muc_jids.insert(room.clone());
                let ack_key = format!("{KV_CONV_NONANON_ACK_PREFIX}{room}");
                let _ = self.store.put_kv(KV_NS_CONV_PREFS, &ack_key, b"1").await;
                let presence = build_muc_join_presence(&room, &nick, &MucJoinOptions::default());
                if let Err(err) = self.require_client_mut()?.send_stanza(presence).await {
                    self.muc_configured_rooms.remove(&room);
                    return Err(CoreError::Xmpp(err));
                }
                self.joining_mucs.insert(room.clone());
                self.joining_mucs_started_at_ms
                    .insert(room.clone(), now_ms());
                self.muc_nicks.insert(room.clone(), nick.clone());
                self.muc_base_nicks.insert(room.clone(), nick.clone());
                let config_reply = self
                    .require_client_mut()?
                    .send_iq(build_muc_config_get_iq(&room, None))
                    .await;
                let mut fields: Vec<DataFormField> = config_reply
                    .ok()
                    .and_then(|reply| {
                        reply
                            .get_child("query", ns::MUC_OWNER)
                            .and_then(|q| q.get_child("x", ns::DATA_FORMS))
                            .and_then(DataForm::from_element)
                    })
                    .map(|form| {
                        form.fields
                            .into_iter()
                            .filter(|f| f.field_type.as_deref() != Some("fixed"))
                            .map(|mut f| {
                                if f.var != "FORM_TYPE" {
                                    f.field_type = None;
                                }
                                f.label = None;
                                f
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let upsert_field =
                    |list: &mut Vec<DataFormField>, var: &str, value: &str, hidden: bool| {
                        if let Some(existing) = list.iter_mut().find(|f| f.var == var) {
                            existing.values = vec![value.to_owned()];
                            if hidden {
                                existing.field_type = Some("hidden".into());
                            }
                        } else if hidden {
                            list.insert(0, DataFormField::hidden(var, value));
                        } else {
                            list.push(DataFormField::single(var, value));
                        }
                    };
                upsert_field(&mut fields, "FORM_TYPE", ns::MUC_ROOMCONFIG, true);
                upsert_field(
                    &mut fields,
                    "muc#roomconfig_membersonly",
                    if members_only { "1" } else { "0" },
                    false,
                );
                upsert_field(
                    &mut fields,
                    "muc#roomconfig_persistentroom",
                    if persistent { "1" } else { "0" },
                    false,
                );
                if let Some(public_flag) = is_public {
                    upsert_field(
                        &mut fields,
                        "muc#roomconfig_publicroom",
                        if public_flag { "1" } else { "0" },
                        false,
                    );
                }
                if allow_invites {
                    for field in &mut fields {
                        let local = field
                            .var
                            .rsplit_once('}')
                            .map(|(_, rest)| rest)
                            .unwrap_or(&field.var)
                            .to_ascii_lowercase();
                        if local == "muc#roomconfig_allowinvites"
                            || local == "allowinvites"
                            || local == "allow_invites"
                            || local == "allow_member_invites"
                            || local == "muc#roomconfig_allowmemberinvites"
                        {
                            field.values = vec!["1".to_owned()];
                        }
                    }
                }
                if let Some(ref room_name) = name {
                    upsert_field(&mut fields, "muc#roomconfig_roomname", room_name, false);
                }
                let form = DataForm::submit(fields);
                if let Err(err) = self
                    .require_client_mut()?
                    .send_iq(build_muc_config_set_iq(&room, &form, None))
                    .await
                {
                    self.muc_configured_rooms.remove(&room);
                    self.joining_mucs.remove(&room);
                    self.joining_mucs_started_at_ms.remove(&room);
                    return Err(CoreError::Xmpp(err));
                }
                self.drain_buffered_events().await?;
                if !self.joined_mucs.contains(&room) {
                    self.joined_mucs.insert(room.clone());
                    self.joining_mucs.remove(&room);
                    self.joining_mucs_started_at_ms.remove(&room);
                    self.muc_nicks.insert(room.clone(), nick.clone());
                    self.muc_base_nicks.insert(room.clone(), nick.clone());
                    self.events.emit(CoreEvent::MucJoined {
                        account_jid: self.account_jid.clone(),
                        room_jid: room.clone(),
                        nick: nick.clone(),
                    });
                }
                self.sm_session_dirty = true;
                if self.persist_sm_session_state().await.is_ok() {
                    self.sm_session_dirty = false;
                }
                let mut conv = self.ensure_groupchat_conversation_exists(&room).await?;
                if name.is_some() {
                    conv.name = name;
                    self.store.upsert_conversation(&conv).await?;
                }
                self.events.emit(CoreEvent::ConversationUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation: self.enrich_conversation(conv),
                });
                Ok(json!({ "roomJid": room, "nick": nick, "created": true }))
            }
            CoreCommand::DestroyRoom {
                room_jid, reason, ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                self.require_client_mut()?
                    .send_iq(build_muc_destroy_iq(&room, reason.as_deref(), None))
                    .await?;
                self.joined_mucs.remove(&room);
                self.joining_mucs.remove(&room);
                self.joining_mucs_started_at_ms.remove(&room);
                self.sm_resumed_mucs.remove(&room);
                self.muc_configured_rooms.remove(&room);
                self.muc_nicks.remove(&room);
                self.muc_base_nicks.remove(&room);
                self.muc_join_retries.remove(&room);
                self.muc_join_passwords.remove(&room);
                self.muc_occupants.remove(&room);
                self.muc_subjects.remove(&room);
                self.events.emit(CoreEvent::MucLeft {
                    account_jid: self.account_jid.clone(),
                    room_jid: room.clone(),
                });
                self.sm_session_dirty = true;
                if self.persist_sm_session_state().await.is_ok() {
                    self.sm_session_dirty = false;
                }
                Ok(json!({ "roomJid": room, "destroyed": true }))
            }
            CoreCommand::GetRoomInfo { room_jid, .. } => {
                let room = canonical_bare_jid(&room_jid);
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_disco_info_get_iq(&room, None, None))
                    .await?;
                let info = parse_disco_info(&reply)?;
                self.muc_room_features
                    .insert(room.clone(), info.features.clone());
                let room_name = info
                    .identities
                    .first()
                    .and_then(|id| id.name.clone());
                Ok(json!({
                    "roomJid": room,
                    "name": room_name,
                    "identities": info.identities,
                    "features": info.features,
                    "extensions": info.extensions,
                }))
            }
            CoreCommand::BrowsePublicRooms { service_jid, .. } => {
                let service = match service_jid.filter(|s| !s.trim().is_empty()) {
                    Some(s) => s,
                    None => {
                        if self.muc_service_jid.is_none() {
                            let _ = self.discover_server_capabilities().await;
                        }
                        self.muc_service_jid
                            .clone()
                            .unwrap_or_else(|| format!("conference.{}", jid_domain(&self.account_jid)))
                    }
                };
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_disco_items_get_iq(&service, None, None))
                    .await?;
                let rooms = parse_disco_items(&reply)?;
                Ok(json!({ "serviceJid": service, "rooms": rooms }))
            }
            CoreCommand::InviteToRoom {
                room_jid,
                invitee_jid,
                reason,
                password,
                is_quick_chat,
                ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                let invitee = canonical_bare_jid(&invitee_jid);
                let quick_chat = is_quick_chat || is_quick_chat_jid(&room);
                let stanza = build_muc_mediated_invite_message_with_quick_chat(
                    &room,
                    &invitee,
                    reason.as_deref(),
                    password.as_deref(),
                    quick_chat,
                );
                self.require_client_mut()?.send_stanza(stanza).await?;
                Ok(json!({ "ok": true, "roomJid": room, "inviteeJid": invitee }))
            }
            CoreCommand::ChangeMucNick {
                room_jid, new_nick, ..
            } => {
                let room = canonical_bare_jid(&room_jid);
                let stanza = build_muc_nick_change_presence(&room, &new_nick);
                self.require_client_mut()?.send_stanza(stanza).await?;
                // Do NOT optimistically mutate `muc_nicks` before server confirmation:
                // the confirmed `303+110` presence echo updates `muc_nicks`, so a
                // `<conflict/>` bounce never corrupts self-nick or triggers false `MucLeft`.
                Ok(json!({ "roomJid": room, "nick": new_nick }))
            }
            CoreCommand::SetMucAffiliation {
                room_jid,
                target_jid,
                affiliation,
                reason,
                ..
            } => {
                let aff = MucAffiliation::parse(&affiliation).ok_or_else(|| {
                    CoreError::InvalidArgument(format!("invalid MUC affiliation '{affiliation}'"))
                })?;
                let room = canonical_bare_jid(&room_jid);
                let target = canonical_bare_jid(&target_jid);
                let iq = build_muc_affiliation_set_iq(&room, &target, aff, reason.as_deref(), None);
                self.require_client_mut()?.send_iq(iq).await?;
                Ok(json!({
                    "ok": true,
                    "roomJid": room,
                    "targetJid": target,
                    "affiliation": aff,
                }))
            }
            CoreCommand::SetMucRole {
                room_jid,
                nick,
                role,
                reason,
                ..
            } => {
                let parsed_role = MucRole::parse(&role).ok_or_else(|| {
                    CoreError::InvalidArgument(format!("invalid MUC role '{role}'"))
                })?;
                let room = canonical_bare_jid(&room_jid);
                let iq = build_muc_role_set_iq(&room, &nick, parsed_role, reason.as_deref(), None);
                self.require_client_mut()?.send_iq(iq).await?;
                Ok(json!({
                    "ok": true,
                    "roomJid": room,
                    "nick": nick,
                    "role": parsed_role,
                }))
            }
            CoreCommand::QueryMucAffiliations {
                room_jid,
                affiliation,
                ..
            } => {
                let aff = MucAffiliation::parse(&affiliation).ok_or_else(|| {
                    CoreError::InvalidArgument(format!("invalid MUC affiliation '{affiliation}'"))
                })?;
                let room = canonical_bare_jid(&room_jid);
                let reply = self
                    .require_client_mut()?
                    .send_iq(build_muc_affiliation_get_iq(&room, aff, None))
                    .await?;
                let items = parse_muc_admin_items(&reply)?;
                Ok(serde_json::to_value(items)?)
            }
            CoreCommand::GetIgnoredUsers { .. } => {
                if self.is_connected() {
                    let iq = build_pep_query_iq(None, ns::FLUUX_IGNORED, None, Some(1), None);
                    if let Ok(reply) = self.require_client_mut()?.send_iq(iq).await {
                        if let Ok(items) = parse_pep_items_iq(&reply) {
                            if let Some(jids) = items
                                .first()
                                .and_then(|i| i.payload.as_ref())
                                .and_then(parse_ignored_users_element)
                            {
                                let normalized: Vec<String> = jids
                                    .into_iter()
                                    .map(|j| canonical_bare_jid(&j))
                                    .collect::<BTreeSet<_>>()
                                    .into_iter()
                                    .collect();
                                self.ignored_users = normalized.clone();
                                let serialized = serde_json::to_vec(&normalized)?;
                                self.store
                                    .put_kv(KV_NS_XMPP_SYNC, KV_IGNORED_USERS_JSON, &serialized)
                                    .await?;
                                self.events.emit(CoreEvent::IgnoredUsersUpdated {
                                    account_jid: self.account_jid.clone(),
                                    jids: normalized,
                                });
                            }
                        }
                    }
                }
                Ok(serde_json::to_value(&self.ignored_users)?)
            }
            CoreCommand::SetIgnoredUsers { jids, .. } => {
                let normalized: Vec<String> = jids
                    .into_iter()
                    .map(|j| canonical_bare_jid(&j))
                    .filter(|j| !j.is_empty())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if self.is_connected() {
                    let opts = PublishOptions {
                        persist_items: Some(true),
                        access_model: Some(AccessModel::Whitelist),
                        max_items: Some(MaxItems::Count(1)),
                        ..PublishOptions::default()
                    };
                    self.send_pep_publish_with_reconfigure(
                        ns::FLUUX_IGNORED,
                        Some("current"),
                        build_ignored_users_element(&normalized),
                        Some(&opts),
                    )
                    .await?;
                }
                let serialized = serde_json::to_vec(&normalized)?;
                self.store
                    .put_kv(KV_NS_XMPP_SYNC, KV_IGNORED_USERS_JSON, &serialized)
                    .await?;
                self.ignored_users = normalized.clone();
                self.events.emit(CoreEvent::IgnoredUsersUpdated {
                    account_jid: self.account_jid.clone(),
                    jids: normalized.clone(),
                });
                Ok(serde_json::to_value(normalized)?)
            }
            CoreCommand::AddAccount { .. }
            | CoreCommand::RemoveAccount { .. }
            | CoreCommand::Connect { .. }
            | CoreCommand::ListAccounts => Err(CoreError::InvalidArgument(
                "account-registry command must be dispatched through YakyuRuntime".into(),
            )),
            _ => unreachable!("command variant already matched in execute_command_inner"),
        }
    }

    /// Export lightweight in-memory session metadata so host bridges (Tauri / WASM) can build
    /// a lock-free [`AccountSnapshot`] directly from [`AccountStore`] whenever the runtime mutex
    /// is occupied by a slow network IQ.
    pub fn export_snapshot_meta(&self) -> AccountSnapshotMeta {
        let occupants_by_room: BTreeMap<String, Vec<MucOccupant>> = self
            .muc_occupants
            .iter()
            .map(|(room, map)| (room.clone(), map.values().cloned().collect()))
            .collect();
        let joined_mucs: BTreeMap<String, String> = self
            .joined_mucs
            .iter()
            .map(|room| {
                let nick = self
                    .muc_nicks
                    .get(room)
                    .cloned()
                    .unwrap_or_else(|| self.default_nick());
                (room.clone(), nick)
            })
            .collect();
        let joining_mucs: Vec<String> = self.joining_mucs.iter().cloned().collect();
        let contact_presences: BTreeMap<String, Vec<ContactResourcePresence>> = self
            .contact_presences
            .iter()
            .map(|(jid, map)| (jid.clone(), map.values().cloned().collect()))
            .collect();
        let own_resources: Vec<ContactResourcePresence> =
            self.own_resources.values().cloned().collect();
        AccountSnapshotMeta {
            account_jid: self.account_jid.clone(),
            bound_jid: self.bound_jid().map(str::to_owned),
            status: self.status.clone(),
            openpgp: self.openpgp.account_status(),
            peer_keys: self.openpgp.cached_peer_key_summaries_map(),
            own_nickname: self.own_nickname.clone(),
            own_avatar_hash: self.own_avatar_hash.clone(),
            own_presence_show: self.own_presence_show.clone(),
            own_presence_status: self.own_presence_status.clone(),
            server_features: self.server_features.clone(),
            upload_service_jid: self.upload_service_jid.clone(),
            upload_max_file_size: self.upload_max_file_size,
            upload_supports_retention: self.upload_supports_retention,
            muc_service_jid: self.muc_service_jid.clone(),
            occupants_by_room,
            joined_mucs,
            joining_mucs,
            contact_presences,
            own_resources,
            muc_subjects: self.muc_subjects.clone(),
            conv_notify_levels: self.conv_notify_levels.clone(),
            conv_forced_plaintext: self.conv_forced_plaintext.clone(),
            pending_subscriptions: self.pending_subscriptions.iter().cloned().collect(),
            pending_invitations: self.pending_invitations.clone(),
            ignored_users: self.ignored_users.clone(),
            connection_security: self.connection_security(),
        }
    }

    /// Build a complete [`AccountSnapshot`] for one-shot UI / WebView / TUI hydration.
    pub async fn build_snapshot(&self, recent_limit: usize) -> CoreResult<AccountSnapshot> {
        build_account_snapshot_from_store(
            self.store.as_ref(),
            self.export_snapshot_meta(),
            recent_limit,
        )
        .await
    }

    // --- Internal protocol handlers ---

    fn require_client_mut(&mut self) -> CoreResult<&mut XmppClient> {
        self.client
            .as_mut()
            .ok_or_else(|| CoreError::NotConnected(self.account_jid.clone()))
    }

    fn set_status(&mut self, status: ConnectionStatus) {
        self.status = status.clone();
        let connection_security = self.connection_security();
        self.events.emit(CoreEvent::ConnectionChanged {
            account_jid: self.account_jid.clone(),
            status,
            bound_jid: self.bound_jid().map(str::to_owned),
            fast_token: None,
            connection_security,
        });
    }

    async fn build_connection_fast_token_snapshot(&self) -> Option<FastTokenSnapshot> {
        #[cfg(target_arch = "wasm32")]
        {
            let tok_opt = self
                .store
                .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
                .await
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<FastToken>(&bytes).ok());
            let ua_opt = self
                .store
                .get_kv(KV_NS_AUTH, KV_USER_AGENT_ID)
                .await
                .ok()
                .flatten()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .filter(|s| !s.trim().is_empty());
            tok_opt.map(|t| FastTokenSnapshot {
                mechanism: yakyu_xmpp::sasl::FAST_MECHANISM_SHA256_NONE.to_owned(),
                token: t.token,
                expiry: t.expiry,
                user_agent_id: ua_opt,
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            None
        }
    }

    fn should_emit_inbound_raw_stanza(&self, el: &Element) -> bool {
        if self.raw_stanza_capture {
            return true;
        }
        if el.name() == "message" {
            if el.get_child("easter-egg", "urn:fluux:easter-egg:0").is_some()
                || el.get_child("displayed", ns::CHAT_MARKERS).is_some()
            {
                return true;
            }
            if el.attr("type") == Some("error") && el.get_child("x", ns::MUC_USER).is_some() {
                return true;
            }
        }
        false
    }

    fn sync_roster_bare_jids(&mut self, roster: &[RosterEntry]) {
        self.roster_bare_jids.clear();
        for entry in roster {
            if matches!(
                entry.subscription,
                RosterSubscription::To | RosterSubscription::Both
            ) {
                let bare = canonical_bare_jid(&entry.jid);
                if !bare.is_empty() {
                    self.roster_bare_jids.insert(bare);
                }
            }
        }
    }

    async fn flush_live_mam_cursor(&mut self) -> CoreResult<()> {
        if !self.mam_cursor_dirty {
            return Ok(());
        }
        let Some(newest_id) = self.live_mam_newest_id.clone() else {
            self.mam_cursor_dirty = false;
            return Ok(());
        };
        let existing = self.store.get_mam_cursor(&self.account_jid).await?;
        let cursor = MamCursorRecord {
            account_jid: self.account_jid.clone(),
            archive_jid: self.account_jid.clone(),
            oldest_id: existing
                .as_ref()
                .and_then(|c| c.oldest_id.clone())
                .or_else(|| Some(newest_id.clone())),
            newest_id: Some(newest_id),
            complete: existing.as_ref().map(|c| c.complete).unwrap_or(false),
            updated_at_ms: now_ms(),
        };
        self.store.put_mam_cursor(&cursor).await?;
        self.mam_cursor_dirty = false;
        Ok(())
    }

    fn default_nick(&self) -> String {
        self.account_jid
            .split('@')
            .next()
            .unwrap_or("yakyu")
            .to_owned()
    }

    async fn load_persisted_sm_token(&self) -> CoreResult<Option<SmResumeToken>> {
        if let Some(bytes) = self.store.get_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON).await? {
            if let Ok(token) = serde_json::from_slice::<SmResumeToken>(&bytes) {
                return Ok(Some(token));
            }
        }
        if let Some(rec) = self.store.get_sm_resume().await? {
            return Ok(Some(SmResumeToken {
                resume_id: rec.resume_id,
                resume_location: rec.location,
                bound_jid: None,
                inbound_h: rec.inbound_h,
                outbound_h: rec.outbound_h,
                acked_outbound_h: rec.outbound_h,
                max_resumption_time: Some(300),
                unacked_xml: Vec::new(),
            }));
        }
        Ok(None)
    }

    async fn clear_sm_state(&self) -> CoreResult<()> {
        let _ = self.store.clear_sm_resume().await;
        let _ = self
            .store
            .delete_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON)
            .await;
        let _ = self.clear_sm_session_state().await;
        Ok(())
    }

    async fn load_persisted_sm_session_state(&self) -> CoreResult<Option<SmSessionState>> {
        if let Some(bytes) = self
            .store
            .get_kv(KV_NS_XMPP_SYNC, KV_SM_SESSION_STATE_JSON)
            .await?
        {
            if let Ok(state) = serde_json::from_slice::<SmSessionState>(&bytes) {
                return Ok(Some(state));
            }
        }
        Ok(None)
    }

    async fn persist_sm_session_state(&self) -> CoreResult<()> {
        // Never overwrite persisted cold-start SM session state before the current process
        // finishes hydrating from it (e.g. `connect()` persisting the SM token before
        // `connect_and_bootstrap()` reads `KV_SM_SESSION_STATE_JSON`).
        if !self.has_bootstrapped_in_process {
            return Ok(());
        }
        let state = SmSessionState {
            joined_mucs: self
                .joined_mucs
                .union(&self.joining_mucs)
                .filter(|r| !is_quick_chat_jid(r))
                .cloned()
                .collect(),
            muc_nicks: self.muc_nicks.clone(),
            muc_subjects: self.muc_subjects.clone(),
            contact_presences: self.contact_presences.clone(),
            server_features: self.server_features.clone(),
            upload_service_jid: self.upload_service_jid.clone(),
            upload_max_file_size: self.upload_max_file_size,
            upload_supports_retention: self.upload_supports_retention,
            muc_service_jid: self.muc_service_jid.clone(),
            last_connected_at_ms: now_ms(),
        };
        let bytes = serde_json::to_vec(&state)?;
        self.store
            .put_kv(KV_NS_XMPP_SYNC, KV_SM_SESSION_STATE_JSON, &bytes)
            .await?;
        Ok(())
    }

    async fn clear_sm_session_state(&self) -> CoreResult<()> {
        let _ = self
            .store
            .delete_kv(KV_NS_XMPP_SYNC, KV_SM_SESSION_STATE_JSON)
            .await;
        Ok(())
    }

    fn is_server_caps_cache_fresh(&self) -> bool {
        self.server_caps_account_disco_probed
            && !self.server_features.is_empty()
            && self
                .server_caps_cached_at_ms
                .is_some_and(|ts| now_ms().saturating_sub(ts) < SERVER_CAPS_CACHE_TTL_MS)
    }

    async fn persist_server_caps_cache(&mut self) -> CoreResult<()> {
        let ts = now_ms();
        self.server_caps_cached_at_ms = Some(ts);
        let cache = ServerCapsCache {
            server_features: self.server_features.clone(),
            upload_service_jid: self.upload_service_jid.clone(),
            upload_max_file_size: self.upload_max_file_size,
            upload_supports_retention: self.upload_supports_retention,
            muc_service_jid: self.muc_service_jid.clone(),
            cached_at_ms: ts,
            account_disco_probed: self.server_caps_account_disco_probed,
        };
        let bytes = serde_json::to_vec(&cache)?;
        self.store
            .put_kv(KV_NS_XMPP_SYNC, KV_SERVER_CAPS_CACHE_JSON, &bytes)
            .await?;
        Ok(())
    }

    async fn invalidate_avatar_cache_if_hash_changed(
        &self,
        cache_key: &str,
        announced_hash: Option<&str>,
    ) {
        let announced = announced_hash.unwrap_or("").trim();
        if let Ok(Some(raw_cached)) = self.store.get_kv(KV_NS_AVATAR_CACHE, cache_key).await {
            let should_invalidate = serde_json::from_slice::<Value>(&raw_cached)
                .map(|val| {
                    if val.get("cachedMissAtMs").is_some() {
                        !announced.is_empty()
                    } else if announced.is_empty() {
                        true
                    } else {
                        val.get("hash")
                            .or_else(|| val.get("id"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            != announced
                    }
                })
                .unwrap_or(true);
            if should_invalidate {
                let _ = self.store.delete_kv(KV_NS_AVATAR_CACHE, cache_key).await;
            }
        }
    }

    async fn invalidate_avatar_cache_if_photo_changed(&self, raw: &Element, cache_key: &str) {
        let Some(photo_el) = raw
            .get_child("x", ns::VCARD_UPDATE)
            .and_then(|x| x.get_child("photo", ns::VCARD_UPDATE))
        else {
            return;
        };
        let announced_hash = photo_el.text();
        self.invalidate_avatar_cache_if_hash_changed(cache_key, Some(announced_hash.as_str()))
            .await;
    }

    async fn resolve_conversation_kind(
        &self,
        bare: &str,
        hint_is_groupchat: Option<bool>,
        bookmarks_opt: Option<&[MucBookmarkRecord]>,
    ) -> CoreResult<ConversationKind> {
        if hint_is_groupchat == Some(true) {
            return Ok(ConversationKind::Groupchat);
        }
        if let Some(existing) = self.store.get_conversation(bare).await? {
            return Ok(existing.kind);
        }
        if self.joined_mucs.contains(bare)
            || self.joining_mucs.contains(bare)
            || self.muc_nicks.contains_key(bare)
            || self.muc_occupants.contains_key(bare)
        {
            return Ok(ConversationKind::Groupchat);
        }
        if let Some(ref muc_svc) = self.muc_service_jid {
            if jid_domain(bare).eq_ignore_ascii_case(muc_svc) {
                return Ok(ConversationKind::Groupchat);
            }
        }
        let has_bm = if let Some(bms) = bookmarks_opt {
            bms.iter()
                .any(|b| canonical_bare_jid(&b.room_jid) == bare)
        } else {
            self.store
                .list_bookmarks()
                .await?
                .iter()
                .any(|b| canonical_bare_jid(&b.room_jid) == bare)
        };
        if has_bm {
            return Ok(ConversationKind::Groupchat);
        }
        Ok(ConversationKind::Chat)
    }

    fn resolve_live_whisper_counterpart_nick(
        &self,
        room_bare: &str,
        target: &MessageRecord,
    ) -> CoreResult<String> {
        let peer_nick = target
            .extras
            .as_ref()
            .and_then(|e| e.whisper_target_nick.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| target.sender_nick.clone().filter(|s| !s.is_empty()))
            .or_else(|| jid_resource(&target.sender_jid).map(str::to_owned))
            .ok_or_else(|| {
                CoreError::InvalidArgument(format!(
                    "cannot determine MUC whisper recipient in {room_bare}"
                ))
            })?;
        let is_present = self
            .muc_occupants
            .get(room_bare)
            .is_some_and(|occ| occ.contains_key(&peer_nick));
        if !is_present {
            return Err(CoreError::InvalidArgument(format!(
                "whisper counterpart '{peer_nick}' is not currently present in {room_bare}"
            )));
        }
        Ok(peer_nick)
    }

    async fn fetch_avatars_batch_internal(
        &mut self,
        jids: &[String],
        force: bool,
    ) -> CoreResult<Value> {
        let mut avatars = serde_json::Map::new();
        let mut seen_keys = BTreeSet::new();
        let mut requested: Vec<(String, String)> = Vec::new();
        for raw_jid in jids {
            let trimmed = raw_jid.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let cache_key = if lower.contains('/') {
                lower
            } else {
                canonical_bare_jid(trimmed)
            };
            if seen_keys.insert(cache_key.clone()) {
                requested.push((cache_key, trimmed.to_owned()));
            }
        }

        let mut cached_map: BTreeMap<String, Value> = BTreeMap::new();
        if !force && !requested.is_empty() {
            let keys: Vec<String> = requested.iter().map(|(k, _)| k.clone()).collect();
            for (k, bytes) in self.store.get_kv_many(KV_NS_AVATAR_CACHE, &keys).await? {
                if let Ok(val) = serde_json::from_slice::<Value>(&bytes) {
                    cached_map.insert(k, val);
                }
            }
        }

        let now = now_ms();
        let mut to_fetch: Vec<(String, String)> = Vec::new();
        for (cache_key, raw_jid) in requested {
            if !force {
                if let Some(val) = cached_map.get(&cache_key) {
                    if let Some(miss_ts) = val.get("cachedMissAtMs").and_then(Value::as_i64) {
                        if now.saturating_sub(miss_ts) < AVATAR_NEGATIVE_CACHE_TTL_MS {
                            continue;
                        }
                    } else if let Some(entry) = extract_cached_avatar_dto(val) {
                        avatars.insert(cache_key, entry);
                        continue;
                    }
                }
            }
            to_fetch.push((cache_key, raw_jid));
        }

        if to_fetch.is_empty() || !self.is_connected() {
            return Ok(json!({ "avatars": avatars }));
        }

        enum Round2Req {
            PepData {
                cache_key: String,
                bare: String,
                info: AvatarInfo,
            },
            Vcard {
                cache_key: String,
                bare: String,
                had_transient_error: bool,
            },
        }

        for chunk in to_fetch.chunks(8) {
            let mut bare_batch: Vec<(String, String)> = Vec::new();
            let mut round2_meta: Vec<Round2Req> = Vec::new();
            let mut round2_iqs: Vec<Element> = Vec::new();

            for (cache_key, raw_jid) in chunk {
                if cache_key.contains('/') {
                    let iq = Element::builder("iq", ns::JABBER_CLIENT)
                        .attr(nc("type"), "get")
                        .attr(nc("to"), raw_jid.as_str())
                        .attr(nc("id"), next_id("vcard_av"))
                        .append(Element::builder("vCard", ns::VCARD_TEMP).build())
                        .build();
                    round2_meta.push(Round2Req::Vcard {
                        cache_key: cache_key.clone(),
                        bare: canonical_bare_jid(raw_jid),
                        had_transient_error: false,
                    });
                    round2_iqs.push(iq);
                } else {
                    bare_batch.push((cache_key.clone(), canonical_bare_jid(raw_jid)));
                }
            }

            // Round 1: Pipeline up to 8 XEP-0084 AVATAR_METADATA IQs.
            if !bare_batch.is_empty() {
                let meta_iqs: Vec<Element> = bare_batch
                    .iter()
                    .map(|(_, bare)| {
                        build_pep_query_iq(Some(bare), ns::AVATAR_METADATA, None, Some(1), None)
                    })
                    .collect();
                let replies = match self
                    .require_client_mut()?
                    .send_iqs_pipelined(meta_iqs, Some(3_500))
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        let _ = self.drain_buffered_events().await;
                        return Err(CoreError::Xmpp(err));
                    }
                };
                for ((cache_key, bare), reply_res) in bare_batch.into_iter().zip(replies) {
                    let mut pep_info: Option<AvatarInfo> = None;
                    let mut transient = false;
                    match reply_res {
                        Ok(meta_reply) => {
                            if let Ok(items) = parse_pep_items_iq(&meta_reply) {
                                pep_info = items
                                    .first()
                                    .and_then(|i| i.payload.as_ref())
                                    .and_then(parse_avatar_metadata)
                                    .flatten();
                            }
                        }
                        Err(ref err) if !is_definitive_avatar_miss(err) => {
                            transient = true;
                        }
                        Err(_) => {}
                    }
                    if let Some(info) = pep_info {
                        let iq = build_pep_query_iq(
                            Some(&bare),
                            ns::AVATAR_DATA,
                            Some(&info.id),
                            None,
                            None,
                        );
                        round2_meta.push(Round2Req::PepData {
                            cache_key,
                            bare,
                            info,
                        });
                        round2_iqs.push(iq);
                    } else {
                        let iq = Element::builder("iq", ns::JABBER_CLIENT)
                            .attr(nc("type"), "get")
                            .attr(nc("to"), bare.as_str())
                            .attr(nc("id"), next_id("vcard_av"))
                            .append(Element::builder("vCard", ns::VCARD_TEMP).build())
                            .build();
                        round2_meta.push(Round2Req::Vcard {
                            cache_key,
                            bare,
                            had_transient_error: transient,
                        });
                        round2_iqs.push(iq);
                    }
                }
            }

            // Round 2: Pipeline AVATAR_DATA hits and vCard-temp fallbacks together.
            let mut round3_meta: Vec<(String, String, bool)> = Vec::new();
            let mut round3_iqs: Vec<Element> = Vec::new();
            if !round2_iqs.is_empty() {
                let replies = match self
                    .require_client_mut()?
                    .send_iqs_pipelined(round2_iqs, Some(3_500))
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        let _ = self.drain_buffered_events().await;
                        return Err(CoreError::Xmpp(err));
                    }
                };
                for (req, reply_res) in round2_meta.into_iter().zip(replies) {
                    match req {
                        Round2Req::PepData {
                            cache_key,
                            bare,
                            info,
                        } => {
                            let mut resolved: Option<(String, String, u64, String)> = None;
                            let mut transient = false;
                            match reply_res {
                                Ok(data_reply) => {
                                    if let Ok(items) = parse_pep_items_iq(&data_reply) {
                                        if let Some(bytes) = items
                                            .first()
                                            .and_then(|i| i.payload.as_ref())
                                            .and_then(|el| parse_avatar_data(el).ok())
                                        {
                                            let mt = if info.media_type.trim().is_empty() {
                                                "image/png".to_owned()
                                            } else {
                                                info.media_type.clone()
                                            };
                                            if let Some(safe_mt) = sanitize_avatar_media_type(&mt) {
                                                resolved = Some((
                                                    info.id,
                                                    safe_mt.to_owned(),
                                                    bytes.len() as u64,
                                                    B64.encode(&bytes),
                                                ));
                                            }
                                        }
                                    }
                                }
                                Err(ref err) if !is_definitive_avatar_miss(err) => {
                                    transient = true;
                                }
                                Err(_) => {}
                            }
                            if resolved.is_some() {
                                self.finish_batch_avatar_entry(
                                    &cache_key,
                                    &bare,
                                    resolved,
                                    transient,
                                    force,
                                    &mut avatars,
                                )
                                .await;
                            } else {
                                // PEP AVATAR_DATA missed/failed -> fall back to vCard-temp `<PHOTO>` in Round 3.
                                let iq = Element::builder("iq", ns::JABBER_CLIENT)
                                    .attr(nc("type"), "get")
                                    .attr(nc("to"), bare.as_str())
                                    .attr(nc("id"), next_id("vcard_av"))
                                    .append(Element::builder("vCard", ns::VCARD_TEMP).build())
                                    .build();
                                round3_meta.push((cache_key, bare, transient));
                                round3_iqs.push(iq);
                            }
                        }
                        Round2Req::Vcard {
                            cache_key,
                            bare,
                            mut had_transient_error,
                        } => {
                            let mut resolved: Option<(String, String, u64, String)> = None;
                            match reply_res {
                                Ok(reply) => {
                                    resolved = parse_vcard_photo_avatar(&reply);
                                }
                                Err(ref err) if !is_definitive_avatar_miss(err) => {
                                    had_transient_error = true;
                                }
                                Err(_) => {}
                            }
                            self.finish_batch_avatar_entry(
                                &cache_key,
                                &bare,
                                resolved,
                                had_transient_error,
                                force,
                                &mut avatars,
                            )
                            .await;
                        }
                    }
                }
            }

            // Round 3: Pipelined vCard-temp fallback for any Round 2 PEP AVATAR_DATA misses.
            if !round3_iqs.is_empty() {
                let replies = match self
                    .require_client_mut()?
                    .send_iqs_pipelined(round3_iqs, Some(3_500))
                    .await
                {
                    Ok(r) => r,
                    Err(err) => {
                        let _ = self.drain_buffered_events().await;
                        return Err(CoreError::Xmpp(err));
                    }
                };
                for ((cache_key, bare, mut had_transient_error), reply_res) in
                    round3_meta.into_iter().zip(replies)
                {
                    let mut resolved: Option<(String, String, u64, String)> = None;
                    match reply_res {
                        Ok(reply) => {
                            resolved = parse_vcard_photo_avatar(&reply);
                        }
                        Err(ref err) if !is_definitive_avatar_miss(err) => {
                            had_transient_error = true;
                        }
                        Err(_) => {}
                    }
                    self.finish_batch_avatar_entry(
                        &cache_key,
                        &bare,
                        resolved,
                        had_transient_error,
                        force,
                        &mut avatars,
                    )
                    .await;
                }
            }
        }

        let _ = self.drain_buffered_events().await;
        Ok(json!({ "avatars": avatars }))
    }

    async fn finish_batch_avatar_entry(
        &mut self,
        cache_key: &str,
        bare: &str,
        resolved: Option<(String, String, u64, String)>,
        had_transient_error: bool,
        force: bool,
        avatars: &mut serde_json::Map<String, Value>,
    ) {
        let Some((id, media_type, bytes, data_b64)) = resolved else {
            if !had_transient_error {
                let miss_entry = json!({
                    "jid": cache_key,
                    "avatar": null,
                    "cachedMissAtMs": now_ms(),
                });
                if let Ok(encoded) = serde_json::to_vec(&miss_entry) {
                    let _ = self
                        .store
                        .put_kv(KV_NS_AVATAR_CACHE, cache_key, &encoded)
                        .await;
                }
            } else if force {
                let _ = self.store.delete_kv(KV_NS_AVATAR_CACHE, cache_key).await;
            }
            return;
        };
        let Some(safe_media_type) = sanitize_avatar_media_type(&media_type) else {
            return;
        };
        let data_url = format!("data:{safe_media_type};base64,{data_b64}");
        let cache_entry = json!({
            "jid": cache_key,
            "id": id,
            "hash": id,
            "mediaType": safe_media_type,
            "bytes": bytes,
            "dataUrl": data_url,
        });
        if let Ok(encoded) = serde_json::to_vec(&cache_entry) {
            let _ = self
                .store
                .put_kv(KV_NS_AVATAR_CACHE, cache_key, &encoded)
                .await;
        }
        if !cache_key.contains('/') && bare == self.account_jid {
            self.own_avatar_hash = Some(id.clone());
            let _ = self
                .update_account_profile(None, Some(Some(id.clone())))
                .await;
        }
        avatars.insert(
            cache_key.to_owned(),
            json!({
                "dataUrl": data_url,
                "hash": id,
                "mediaType": safe_media_type,
            }),
        );
    }

    async fn decode_saved_message_items(
        &self,
        items: Vec<PepItem>,
    ) -> CoreResult<Vec<SavedMessageItem>> {
        let mut out = Vec::new();
        let mut sealed_inputs: Vec<(String, Vec<u8>)> = Vec::new();
        for item in items {
            let Some(el) = item.payload.as_ref() else {
                continue;
            };
            let Some(parsed) = parse_saved_message(el) else {
                continue;
            };
            match parsed {
                SavedMessagePayload::Plain {
                    stamp,
                    from,
                    to,
                    body,
                    message_id,
                    encrypted,
                    deleted,
                    msg_type,
                    sent_stamp,
                    stanza_id,
                    origin_id,
                    occupant_id,
                    ..
                } => {
                    if !deleted {
                        let sent_at_ms = sent_stamp
                            .as_deref()
                            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                            .map(|dt| dt.timestamp_millis());
                        out.push(SavedMessageItem {
                            item_id: item.id,
                            stamp,
                            from,
                            to,
                            body,
                            message_id,
                            encrypted,
                            sealed: false,
                            msg_type,
                            sent_at_ms,
                            stanza_id,
                            origin_id,
                            occupant_id,
                            unverified: false,
                        });
                    }
                }
                SavedMessagePayload::Sealed { base64_armored } => {
                    if let Ok(raw) = B64.decode(&base64_armored) {
                        sealed_inputs.push((item.id, raw));
                    }
                }
            }
        }
        if !sealed_inputs.is_empty() {
            if let Some(primary) = self.openpgp.primary_key() {
                let mut secrets_owned = vec![primary.secret_armored.clone()];
                let mut verify_pubs = vec![primary.public_armored.clone()];
                let mut own_fps = vec![primary.fingerprint.clone()];
                for sec in self.openpgp.secondary_keys() {
                    secrets_owned.push(sec.secret_armored.clone());
                    verify_pubs.push(sec.public_armored.clone());
                    own_fps.push(sec.fingerprint.clone());
                }
                let decrypted_batch =
                    crate::e2ee::run_blocking_crypto("decrypt_saved_messages", move || {
                        let secret_refs: Vec<&str> =
                            secrets_owned.iter().map(|s| s.as_str()).collect();
                        let mut results = Vec::with_capacity(sealed_inputs.len());
                        for (item_id, raw) in sealed_inputs {
                            if let Ok(dec) = decrypt_and_verify(&raw, &secret_refs, &verify_pubs) {
                                let own_signed = dec.signature_verified
                                    && dec.signer_fingerprint.as_deref().is_some_and(|fp| {
                                        own_fps.iter().any(|own| fingerprints_equal(fp, own))
                                    });
                                if own_signed {
                                    results.push((item_id, dec.plaintext));
                                } else {
                                    tracing::warn!(
                                        "skipping saved message '{}' not signed by own key",
                                        item_id
                                    );
                                }
                            }
                        }
                        results
                    })
                    .await?;
                for (item_id, plaintext) in decrypted_batch {
                    if let Ok(v) = serde_json::from_str::<Value>(&plaintext) {
                        let entry = v.get("entry").unwrap_or(&v);
                        let stamp = entry
                            .get("savedAt")
                            .or_else(|| entry.get("stamp"))
                            .and_then(|val| {
                                if let Some(s) = val.as_str() {
                                    Some(s.to_owned())
                                } else {
                                    val.as_i64()
                                        .and_then(DateTime::from_timestamp_millis)
                                        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
                                }
                            })
                            .unwrap_or_default();
                        let from = entry
                            .get("from")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        let to = entry
                            .get("conversationJid")
                            .or_else(|| entry.get("to"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let body = entry
                            .get("text")
                            .or_else(|| entry.get("body"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        let message_id = entry
                            .get("messageId")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let source_encrypted = entry
                            .get("encrypted")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let msg_type = entry
                            .get("type")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let sent_at_ms = entry.get("sentAt").and_then(|val| {
                            val.as_i64().or_else(|| {
                                val.as_str()
                                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                                    .map(|dt| dt.timestamp_millis())
                            })
                        });
                        let stanza_id = entry
                            .get("stanzaId")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let origin_id = entry
                            .get("originId")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        let occupant_id = entry
                            .get("occupantId")
                            .and_then(Value::as_str)
                            .map(str::to_owned);
                        out.push(SavedMessageItem {
                            item_id,
                            stamp,
                            from,
                            to,
                            body,
                            message_id,
                            encrypted: source_encrypted,
                            sealed: true,
                            msg_type,
                            sent_at_ms,
                            stanza_id,
                            origin_id,
                            occupant_id,
                            unverified: false,
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    async fn load_persisted_fast_token(&self) -> CoreResult<Option<FastToken>> {
        if let Some(bytes) = self.store.get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON).await? {
            if let Ok(tok) = serde_json::from_slice::<FastToken>(&bytes) {
                return Ok(Some(tok));
            }
        }
        Ok(None)
    }

    async fn persist_fast_token(&self, tok: &FastToken) -> CoreResult<()> {
        let bytes = serde_json::to_vec(tok)?;
        self.store
            .put_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON, &bytes)
            .await?;
        Ok(())
    }

    async fn load_or_create_user_agent_id_with_hint(
        &self,
        hint: Option<&str>,
        prefer_hint: bool,
    ) -> CoreResult<String> {
        let clean_hint = hint.map(str::trim).filter(|s| !s.is_empty());
        if prefer_hint {
            if let Some(id) = clean_hint {
                self.store
                    .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, id.as_bytes())
                    .await?;
                return Ok(id.to_owned());
            }
        }
        if let Some(bytes) = self.store.get_kv(KV_NS_AUTH, KV_USER_AGENT_ID).await? {
            if let Ok(id) = String::from_utf8(bytes) {
                if !id.trim().is_empty() {
                    return Ok(id);
                }
            }
        }
        let chosen = clean_hint
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        self.store
            .put_kv(KV_NS_AUTH, KV_USER_AGENT_ID, chosen.as_bytes())
            .await?;
        Ok(chosen)
    }

    fn client_disco_info(&self) -> DiscoInfo {
        let identities = vec![DiscoIdentity {
            category: "client".into(),
            identity_type: "pc".into(),
            name: Some("Yakyu".into()),
            lang: None,
        }];
        let features = vec![
            ns::DISCO_INFO.to_owned(),
            ns::CAPS.to_owned(),
            ns::PING.to_owned(),
            ns::TIME.to_owned(),
            ns::MUC.to_owned(),
            ns::RECEIPTS.to_owned(),
            ns::CHATSTATES.to_owned(),
            ns::CHAT_MARKERS.to_owned(),
            ns::MESSAGE_CORRECT.to_owned(),
            ns::MESSAGE_RETRACT.to_owned(),
            ns::REACTIONS.to_owned(),
            ns::REPLY.to_owned(),
            ns::FALLBACK.to_owned(),
            ns::OPENPGP.to_owned(),
            ns::OPENPGP_PUBLIC_KEYS_NOTIFY.to_owned(),
            ns::BOOKMARKS_NOTIFY.to_owned(),
            ns::MDS_DISPLAYED_NOTIFY.to_owned(),
            ns::FLUUX_VERIFICATIONS_NOTIFY.to_owned(),
            ns::AVATAR_METADATA_NOTIFY.to_owned(),
            ns::FLUUX_SAVED_MESSAGES_NOTIFY.to_owned(),
            ns::FLUUX_CONVERSATIONS_NOTIFY.to_owned(),
            ns::FLUUX_PINNED_CONVERSATIONS_NOTIFY.to_owned(),
            ns::FLUUX_IGNORED_NOTIFY.to_owned(),
        ];
        DiscoInfo {
            identities,
            features,
            extensions: Vec::new(),
        }
    }

    fn client_caps_pair(&self) -> (&'static str, &'static str) {
        static CACHED_VER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let ver = CACHED_VER.get_or_init(|| {
            let info = self.client_disco_info();
            calculate_caps_hash(&info.identities, &info.features)
        });
        (YAKYU_CAPS_NODE, ver.as_str())
    }

    /// Publish a PEP item with `<publish-options>`, automatically recovering from XEP-0060
    /// `conflict` or `precondition-not-met` by reconfiguring the node via `pubsub#owner`
    /// with the exact required options (NEVER downgrading private `Whitelist` nodes) and
    /// retrying the publish once.
    async fn send_pep_publish_with_reconfigure(
        &mut self,
        node: &str,
        item_id: Option<&str>,
        payload: Element,
        options: Option<&PublishOptions>,
    ) -> CoreResult<Element> {
        let iq = build_pep_publish_iq(node, item_id, payload.clone(), options, None);
        match self.require_client_mut()?.send_iq(iq).await {
            Ok(reply) => Ok(reply),
            Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                if (info.condition == "conflict" || info.condition == "precondition-not-met")
                    && options.is_some() =>
            {
                let opts = options.expect("checked is_some");
                let cfg_iq = build_pep_configure_node_iq(node, opts, None);
                self.require_client_mut()?.send_iq(cfg_iq).await?;
                let retry_iq = build_pep_publish_iq(node, item_id, payload, options, None);
                Ok(self.require_client_mut()?.send_iq(retry_iq).await?)
            }
            Err(err) => Err(CoreError::Xmpp(err)),
        }
    }

    async fn ensure_bookmark_conversations(&self, bookmarks: &[MucBookmarkRecord]) -> CoreResult<()> {
        for bm in bookmarks {
            let room = canonical_bare_jid(&bm.room_jid);
            if room.is_empty() {
                continue;
            }
            let mut conv = self
                .ensure_conversation_exists(&room, ConversationKind::Groupchat)
                .await?;
            let mut changed = false;
            if conv.kind != ConversationKind::Groupchat {
                conv.kind = ConversationKind::Groupchat;
                changed = true;
            }
            if conv.name.is_none() {
                if let Some(ref name) = bm.name {
                    if !name.trim().is_empty() {
                        conv.name = Some(name.clone());
                        changed = true;
                    }
                }
            }
            if changed {
                self.store.upsert_conversation(&conv).await?;
            }
        }
        Ok(())
    }

    fn own_reaction_sender_id(&self, to: &str, is_groupchat: bool) -> String {
        if is_groupchat {
            let room = canonical_bare_jid(to);
            if let Some(own_nick) = self.muc_nicks.get(&room) {
                if let Some(occ_id) = self
                    .muc_occupants
                    .get(&room)
                    .and_then(|m| m.get(own_nick))
                    .and_then(|o| o.occupant_id.as_deref())
                    .filter(|s| !s.is_empty())
                {
                    return occ_id.to_owned();
                }
                return own_nick.clone();
            }
        }
        self.account_jid.clone()
    }

    async fn check_own_key_consistency_internal(&mut self) -> CoreResult<()> {
        let entries = match self.query_own_published_keys().await {
            Ok(e) => e,
            Err(_) => return Ok(()),
        };
        let own_jid = self.account_jid.clone();
        let local_fp_opt = self
            .openpgp
            .primary_key()
            .map(|p| to_xep0373_fingerprint(&p.fingerprint));
        let mut server_pub_armored: Option<String> = None;
        // Cache own announced keys (including sibling devices) for multi-device PKESK fan-out.
        // Fetch missing keys BEFORE committing `is_active` transitions so transient fetch failures
        // never deactivate previously cached keys.
        if let Ok(missing_fps) = self
            .openpgp
            .missing_peer_key_fingerprints(&own_jid, &entries, false, self.store.as_ref())
            .await
        {
            let capped_fps: Vec<String> = missing_fps
                .into_iter()
                .take(yakyu_xmpp::stanza::pep::MAX_OX_PUBLIC_KEYS_PER_PEER)
                .collect();
            let mut fetch_aborted = false;
            let mut rejected_fps = BTreeSet::new();
            if !capped_fps.is_empty() {
                let upper_items: Vec<(String, String, String)> = capped_fps
                    .into_iter()
                    .map(|fp| {
                        let upper_fp = to_xep0373_fingerprint(&fp);
                        let node = ox_public_key_node(&upper_fp);
                        (fp, upper_fp, node)
                    })
                    .collect();
                let key_iqs: Vec<Element> = upper_items
                    .iter()
                    .map(|(_, _, node)| build_pep_query_iq(None, node, None, Some(1), None))
                    .collect();
                match self
                    .require_client_mut()?
                    .send_iqs_pipelined(key_iqs, Some(5_000))
                    .await
                {
                    Ok(mut replies) => {
                        // #528 interop: batch lowercase fallbacks for `<item-not-found/>` or empty misses.
                        let mut lower_indices: Vec<usize> = Vec::new();
                        let mut lower_iqs: Vec<Element> = Vec::new();
                        for (idx, (_, upper_fp, node)) in upper_items.iter().enumerate() {
                            let should_try_lowercase = match &replies[idx] {
                                Err(yakyu_xmpp::XmppError::StanzaError(info))
                                    if info.condition == "item-not-found" =>
                                {
                                    true
                                }
                                Ok(reply) => parse_pep_items_iq(reply)
                                    .map(|items| {
                                        items.first().and_then(|i| i.payload.as_ref()).is_none()
                                    })
                                    .unwrap_or(false),
                                _ => false,
                            };
                            if should_try_lowercase {
                                let lower_node = format!(
                                    "{}:{}",
                                    ns::OPENPGP_PUBLIC_KEYS,
                                    upper_fp.to_ascii_lowercase()
                                );
                                if lower_node != *node {
                                    lower_indices.push(idx);
                                    lower_iqs.push(build_pep_query_iq(
                                        None,
                                        &lower_node,
                                        None,
                                        Some(1),
                                        None,
                                    ));
                                }
                            }
                        }
                        if !lower_iqs.is_empty() {
                            if let Ok(lower_replies) = self
                                .require_client_mut()?
                                .send_iqs_pipelined(lower_iqs, Some(5_000))
                                .await
                            {
                                for (slot_idx, lower_res) in
                                    lower_indices.into_iter().zip(lower_replies)
                                {
                                    replies[slot_idx] = lower_res;
                                }
                            }
                        }
                        for ((fp, upper_fp, _), reply_res) in
                            upper_items.into_iter().zip(replies)
                        {
                            match reply_res {
                                Ok(key_reply) => {
                                    if let Ok(key_items) = parse_pep_items_iq(&key_reply) {
                                        if let Some(el) =
                                            key_items.first().and_then(|i| i.payload.as_ref())
                                        {
                                            if let Ok(raw) = parse_ox_pubkey(el) {
                                                if local_fp_opt.as_deref().is_some_and(|lfp| {
                                                    fingerprints_equal(lfp, &fp)
                                                }) {
                                                    server_pub_armored =
                                                        base64_decode_openpgp_block(
                                                            &B64.encode(&raw),
                                                            OpenPgpBlockKind::PublicKey,
                                                        )
                                                        .ok();
                                                }
                                                if self
                                                    .openpgp
                                                    .ingest_peer_pubkey(
                                                        &own_jid,
                                                        Some(&fp),
                                                        &raw,
                                                        self.store.as_ref(),
                                                    )
                                                    .await
                                                    .is_err()
                                                {
                                                    rejected_fps.insert(upper_fp);
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(
                                    yakyu_xmpp::XmppError::Timeout(_)
                                    | yakyu_xmpp::XmppError::Disconnected(_)
                                    | yakyu_xmpp::XmppError::Transport(_),
                                ) => {
                                    fetch_aborted = true;
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    Err(_) => {
                        fetch_aborted = true;
                    }
                }
            }
            let effective_entries: Vec<_> = entries
                .iter()
                .filter(|e| {
                    !rejected_fps.contains(&yakyu_openpgp::to_xep0373_fingerprint(&e.fingerprint))
                })
                .cloned()
                .collect();
            if !fetch_aborted
                && (effective_entries.is_empty()
                    || self
                        .openpgp
                        .has_any_cached_key_for_entries(
                            &own_jid,
                            &effective_entries,
                            self.store.as_ref(),
                        )
                        .await
                        .unwrap_or(false))
            {
                let _ = self
                    .openpgp
                    .ingest_peer_key_list(&own_jid, &effective_entries, self.store.as_ref())
                    .await;
            }
        }
        if server_pub_armored.is_none() {
            if let Some(local_fp) = local_fp_opt {
                if entries
                    .iter()
                    .any(|e| fingerprints_equal(&e.fingerprint, &local_fp))
                {
                    let node = ox_public_key_node(&local_fp);
                    let key_iq = build_pep_query_iq(None, &node, None, Some(1), None);
                    let mut reply_res = self
                        .require_client_mut()?
                        .send_iq_with_timeout(key_iq, 5_000)
                        .await;
                    let should_try_lowercase = match &reply_res {
                        Err(yakyu_xmpp::XmppError::StanzaError(info))
                            if info.condition == "item-not-found" =>
                        {
                            true
                        }
                        Ok(reply) => parse_pep_items_iq(reply)
                            .map(|items| items.first().and_then(|i| i.payload.as_ref()).is_none())
                            .unwrap_or(false),
                        _ => false,
                    };
                    if should_try_lowercase {
                        let lower_node = format!(
                            "{}:{}",
                            ns::OPENPGP_PUBLIC_KEYS,
                            local_fp.to_ascii_lowercase()
                        );
                        if lower_node != node {
                            let lower_iq =
                                build_pep_query_iq(None, &lower_node, None, Some(1), None);
                            reply_res = self
                                .require_client_mut()?
                                .send_iq_with_timeout(lower_iq, 5_000)
                                .await;
                        }
                    }
                    if let Ok(reply) = reply_res {
                        if let Ok(items) = parse_pep_items_iq(&reply) {
                            if let Some(el) = items.first().and_then(|i| i.payload.as_ref()) {
                                if let Ok(raw) = parse_ox_pubkey(el) {
                                    server_pub_armored = base64_decode_openpgp_block(
                                        &B64.encode(&raw),
                                        OpenPgpBlockKind::PublicKey,
                                    )
                                    .ok();
                                }
                            }
                        }
                    }
                }
            }
        }
        let prev_status = self.openpgp.account_status();
        let conflict = self
            .openpgp
            .evaluate_own_key_conflict(&entries, server_pub_armored.as_deref());
        let next_status = self.openpgp.account_status();
        if conflict.is_some()
            || next_status.published_on_server != prev_status.published_on_server
            || next_status.own_key_conflict != prev_status.own_key_conflict
        {
            self.events.emit(CoreEvent::OpenPgpStatusChanged {
                account_jid: self.account_jid.clone(),
                status: next_status,
            });
        }
        Ok(())
    }

    async fn sync_verifications_push_internal(&mut self) -> CoreResult<()> {
        if self.openpgp.is_trust_state_compromised() {
            return Err(CoreError::OpenPgp(
                "refusing to publish verification sync while trust state is compromised".into(),
            ));
        }
        let (payload, opts) = self
            .openpgp
            .build_verification_sync_pep_item(self.store.as_ref())
            .await?;
        self.send_pep_publish_with_reconfigure(
            VERIFICATION_SETS_NODE,
            Some("current"),
            payload,
            Some(&opts),
        )
        .await?;
        Ok(())
    }

    async fn sync_verifications_pull_internal(
        &mut self,
    ) -> CoreResult<Option<crate::e2ee::VerificationSyncOutcome>> {
        let nodes: &[&str] = if self.openpgp.is_sets_adopted() {
            &[VERIFICATION_SETS_NODE]
        } else {
            &[VERIFICATION_SETS_NODE, LEGACY_VERIFICATIONS_NODE]
        };
        let mut payload: Option<Element> = None;
        for &node in nodes {
            let iq = build_pep_query_iq(None, node, Some("current"), None, None);
            let reply = match self.require_client_mut()?.send_iq(iq).await {
                Ok(r) => r,
                Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                    if info.condition == "item-not-found" =>
                {
                    continue;
                }
                Err(err) => {
                    tracing::warn!("verification sync pull on '{node}' failed: {err}");
                    return Err(CoreError::Xmpp(err));
                }
            };
            let items = parse_pep_items_iq(&reply)?;
            if let Some(el) = items.into_iter().next().and_then(|i| i.payload) {
                payload = Some(el);
                break;
            }
        }
        if let Some(ref payload) = payload {
            let outcome = self
                .openpgp
                .apply_verification_sync_element(payload, self.store.as_ref())
                .await?;
            self.emit_openpgp_status_if_pqc_pins_changed();
            if outcome.applied
                && (outcome.changed_decisions > 0 || !outcome.changed_peers.is_empty())
            {
                self.events.emit(CoreEvent::TrustStateChanged {
                    account_jid: self.account_jid.clone(),
                    verdict: self.openpgp.trust_verdict().clone(),
                    peer_jid: None,
                });
                self.emit_all_peer_keys_updated();
                let _ = self.redecrypt_pending_messages_scoped(None, true).await;
            }
            Ok(Some(outcome))
        } else {
            Ok(None)
        }
    }

    fn emit_all_peer_keys_updated(&self) {
        for (peer_jid, keys) in self.openpgp.cached_peer_key_summaries_map() {
            self.events.emit(CoreEvent::PeerKeysUpdated {
                account_jid: self.account_jid.clone(),
                peer_jid,
                keys,
            });
        }
    }

    /// Deduplicated, cooldown-gated peer OpenPGP key discovery so live traffic and MAM
    /// never spam PEP IQs on every message. Returns `true` if a PEP fetch succeeded.
    fn record_peer_discovery_cooldown(&mut self, peer: String, now: i64) {
        self.peer_discovery_cooldown_ms
            .retain(|_, last_ms| now.saturating_sub(*last_ms) < PEER_DISCOVERY_COOLDOWN_MS);
        self.peer_discovery_cooldown_ms.insert(peer, now);
    }

    async fn discover_peer_keys_if_needed(&mut self, peer_jid: &str) -> bool {
        let peer = canonical_bare_jid(peer_jid);
        if peer.is_empty() || !peer.contains('@') || !self.is_connected() {
            return false;
        }
        let now = now_ms();
        if let Some(&last_ms) = self.peer_discovery_cooldown_ms.get(&peer) {
            if now.saturating_sub(last_ms) < PEER_DISCOVERY_COOLDOWN_MS {
                return false;
            }
        }
        self.record_peer_discovery_cooldown(peer.clone(), now);
        self.discover_peer_keys_internal(&peer).await.is_ok()
    }

    async fn collect_missing_peer_key_candidates(&mut self) -> VecDeque<String> {
        if !self.is_connected() {
            return VecDeque::new();
        }
        let mut candidates: BTreeSet<String> = std::mem::take(&mut self.pending_discovery_peers);
        let mut groupchat_convs: BTreeSet<String> = BTreeSet::new();

        if let Ok(convs) = self.store.list_conversations().await {
            for conv in convs {
                if conv.kind == ConversationKind::Groupchat {
                    groupchat_convs.insert(conv.jid);
                } else if candidates.len() < MAX_BOOTSTRAP_PEER_DISCOVERIES
                    && !self.openpgp.has_cached_active_peer_key(&conv.jid)
                {
                    candidates.insert(conv.jid);
                }
            }
        }

        if candidates.len() < MAX_BOOTSTRAP_PEER_DISCOVERIES {
            if let Ok(pending) = self.store.list_pending_openpgp_messages(None).await {
                for m in pending {
                    if candidates.len() >= MAX_BOOTSTRAP_PEER_DISCOVERIES {
                        break;
                    }
                    let needs_key = m.security.as_ref().is_some_and(|s| {
                        matches!(s.trust, MessageTrust::Untrusted | MessageTrust::Rejected)
                    });
                    if !needs_key {
                        continue;
                    }
                    if !groupchat_convs.contains(&m.conversation_jid) {
                        if !m.outgoing {
                            candidates.insert(canonical_bare_jid(&m.sender_jid));
                        }
                    } else if let Some(ref raw_xml) = m.raw_xml {
                        if let Ok(raw_el) = raw_xml.parse::<Element>() {
                            if let Ok(parsed) = parse_message(&raw_el) {
                                if let Some(real_jid) = parsed.muc_sender_jid {
                                    let bare = canonical_bare_jid(&real_jid);
                                    if bare != self.account_jid {
                                        candidates.insert(bare);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        candidates
            .into_iter()
            .filter(|peer| peer != &self.account_jid)
            .take(MAX_BOOTSTRAP_PEER_DISCOVERIES)
            .collect()
    }

    async fn persist_sm_state(&mut self) -> CoreResult<()> {
        let _ = self.flush_live_mam_cursor().await;
        let Some(ref client) = self.client else {
            return Ok(());
        };
        if let Some(token) = client.sm_resume_token() {
            let rec = SmResumeRecord {
                account_jid: self.account_jid.clone(),
                resume_id: token.resume_id.clone(),
                location: token.resume_location.clone(),
                inbound_h: token.inbound_h,
                outbound_h: token.outbound_h,
                updated_at_ms: now_ms(),
            };
            self.store.put_sm_resume(&rec).await?;
            let json_bytes = serde_json::to_vec(&token)?;
            self.store
                .put_kv(KV_NS_XMPP_SYNC, KV_SM_TOKEN_JSON, &json_bytes)
                .await?;
            if self.sm_session_dirty
                && self.has_bootstrapped_in_process
                && self.persist_sm_session_state().await.is_ok()
            {
                self.sm_session_dirty = false;
            }
            self.sm_last_persisted_ms = now_ms();
            self.sm_stanzas_since_persist = 0;
        }
        Ok(())
    }

    async fn persist_sm_state_debounced(&mut self) -> CoreResult<()> {
        self.sm_stanzas_since_persist = self.sm_stanzas_since_persist.saturating_add(1);
        let now = now_ms();
        if self.sm_session_dirty
            || self.sm_stanzas_since_persist >= 25
            || now.saturating_sub(self.sm_last_persisted_ms) >= 500
        {
            self.persist_sm_state().await?;
        }
        Ok(())
    }

    fn enrich_conversation(&self, record: ConversationRecord) -> ConversationSummary {
        let is_pqc_pinned = self.openpgp.is_peer_pqc_pinned(&record.jid);
        let peer_has_pqc = self.openpgp.peer_has_active_pqc_key(&record.jid);
        let subject = self.muc_subjects.get(&record.jid).cloned();
        let occupant_count = self
            .muc_occupants
            .get(&record.jid)
            .map(|m| m.len())
            .unwrap_or(0);
        let notify_level = self.conv_notify_levels.get(&record.jid).cloned();
        let forced_plaintext = self.conv_forced_plaintext.contains(&record.jid);
        ConversationSummary {
            record,
            is_pqc_pinned,
            peer_has_pqc,
            subject,
            occupant_count,
            notify_level,
            forced_plaintext,
        }
    }

    async fn ensure_conversation_exists(
        &self,
        jid: &str,
        kind: ConversationKind,
    ) -> CoreResult<ConversationRecord> {
        let bare = canonical_bare_jid(jid);
        if let Some(existing) = self.store.get_conversation(&bare).await? {
            return Ok(existing);
        }
        let rec = ConversationRecord {
            account_jid: self.account_jid.clone(),
            jid: bare,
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
        };
        self.store.upsert_conversation(&rec).await?;
        Ok(rec)
    }

    async fn ensure_groupchat_conversation_exists(
        &self,
        jid: &str,
    ) -> CoreResult<ConversationRecord> {
        let mut conv = self
            .ensure_conversation_exists(jid, ConversationKind::Groupchat)
            .await?;
        if conv.kind != ConversationKind::Groupchat {
            conv.kind = ConversationKind::Groupchat;
            self.store.upsert_conversation(&conv).await?;
        }
        Ok(conv)
    }

    async fn refresh_roster_internal(&mut self) -> CoreResult<Vec<RosterEntry>> {
        let reply = self
            .require_client_mut()?
            .send_iq(build_roster_get_iq(None))
            .await?;
        let items = parse_roster_iq(&reply).unwrap_or_default();
        self.apply_roster_items(&items, true).await
    }

    async fn apply_roster_items(
        &mut self,
        items: &[RosterItem],
        replace_all: bool,
    ) -> CoreResult<Vec<RosterEntry>> {
        if replace_all {
            let entries: Vec<RosterEntry> = items
                .iter()
                .filter(|i| i.subscription != SubscriptionState::Remove)
                .map(roster_item_to_entry)
                .collect();
            self.store.replace_roster(&entries).await?;
        } else {
            for item in items {
                let bare = canonical_bare_jid(&item.jid);
                if item.subscription == SubscriptionState::Remove {
                    let _ = self.store.remove_roster_entry(&bare).await?;
                } else {
                    self.store
                        .upsert_roster_entry(&roster_item_to_entry(item))
                        .await?;
                }
            }
        }
        let roster = self.store.list_roster().await?;
        self.sync_roster_bare_jids(&roster);
        self.events.emit(CoreEvent::RosterUpdated {
            account_jid: self.account_jid.clone(),
            roster: roster.clone(),
        });
        Ok(roster)
    }

    async fn apply_bookmarks_pep_reply(
        &mut self,
        reply: &Element,
    ) -> CoreResult<Vec<MucBookmarkRecord>> {
        let items = parse_pep_items_iq(reply)?;
        let mut remote_jids: BTreeSet<String> = BTreeSet::new();
        for item in items {
            let Some(el) = item.payload else {
                continue;
            };
            let wrapper = Element::builder("item", ns::PUBSUB)
                .attr(nc("id"), item.id.as_str())
                .append(el)
                .build();
            if let Some(bm) = parse_bookmark_item(&wrapper) {
                let room_bare = canonical_bare_jid(&bm.jid);
                remote_jids.insert(room_bare.clone());
                self.known_muc_jids.insert(room_bare.clone());
                if !bm.foreign_extensions.is_empty() {
                    self.bookmark_foreign_extensions
                        .insert(room_bare.clone(), bm.foreign_extensions);
                }
                let rec = MucBookmarkRecord {
                    room_jid: room_bare.clone(),
                    name: bm.name,
                    nick: bm.nick,
                    autojoin: bm.autojoin,
                    password: bm.password,
                    notify_level: bm.notify_level.clone(),
                };
                self.store.upsert_bookmark(&rec).await?;
                self.sync_room_notify_level_from_bookmark(&room_bare, bm.notify_level.as_deref())
                    .await?;
            }
        }
        // Reconcile against authoritative server PEP list: prune any stale local bookmarks
        // deleted from another client so removed rooms never auto-rejoin on reconnect.
        for existing in self.store.list_bookmarks().await? {
            let room_bare = canonical_bare_jid(&existing.room_jid);
            if !remote_jids.contains(&room_bare) {
                self.bookmark_foreign_extensions.remove(&room_bare);
                let _ = self.store.remove_bookmark(&existing.room_jid).await;
            }
        }
        let bookmarks = self.store.list_bookmarks().await?;
        self.ensure_bookmark_conversations(&bookmarks).await?;
        self.events.emit(CoreEvent::BookmarksUpdated {
            account_jid: self.account_jid.clone(),
            bookmarks: bookmarks.clone(),
        });
        Ok(bookmarks)
    }

    async fn fetch_bookmarks_internal(&mut self) -> CoreResult<Vec<MucBookmarkRecord>> {
        let iq = build_pep_query_iq(None, ns::BOOKMARKS, None, None, None);
        match self.require_client_mut()?.send_iq(iq).await {
            Ok(reply) => self.apply_bookmarks_pep_reply(&reply).await,
            Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                if info.condition == "item-not-found" =>
            {
                // PEP bookmarks node missing (`item-not-found`): do NOT wipe local bookmarks!
                let bookmarks = self.store.list_bookmarks().await?;
                self.ensure_bookmark_conversations(&bookmarks).await?;
                Ok(bookmarks)
            }
            Err(err) => Err(CoreError::Xmpp(err)),
        }
    }

    async fn publish_public_key_internal(&mut self) -> CoreResult<()> {
        self.publish_public_key_replacing(&[]).await
    }

    async fn publish_public_key_replacing(&mut self, retract_fps: &[String]) -> CoreResult<()> {
        let existing = self.query_own_published_keys().await.unwrap_or_default();
        let new_primary_fp = self
            .openpgp
            .primary_key()
            .map(|k| to_xep0373_fingerprint(&k.fingerprint));
        let fps_to_retract: Vec<String> = retract_fps
            .iter()
            .map(|fp| to_xep0373_fingerprint(fp))
            .filter(|fp| {
                !fp.is_empty()
                    && new_primary_fp
                        .as_deref()
                        .is_none_or(|cur| !fingerprints_equal(cur, fp))
            })
            .collect();
        let filtered_existing: Vec<OxPublicKeyMetadata> = existing
            .into_iter()
            .filter(|e| {
                !fps_to_retract
                    .iter()
                    .any(|r| fingerprints_equal(&e.fingerprint, r))
            })
            .collect();
        let items = self
            .openpgp
            .publish_public_key_items_with_existing(&filtered_existing)?;
        for (node, item_id, payload, opts) in items {
            self.send_pep_publish_with_reconfigure(
                &node,
                item_id.as_deref(),
                payload,
                Some(&opts),
            )
            .await?;
        }
        for old_fp in &fps_to_retract {
            let old_node = ox_public_key_node(old_fp);
            let _ = self
                .require_client_mut()?
                .send_iq(build_pep_delete_node_iq(&old_node, None))
                .await;
        }
        let mut remaining: Vec<OxPublicKeyMetadata> = filtered_existing
            .into_iter()
            .filter(|e| {
                new_primary_fp
                    .as_deref()
                    .is_none_or(|cur| !fingerprints_equal(&e.fingerprint, cur))
            })
            .collect();
        if let Some(primary) = self.openpgp.primary_key() {
            let date = if primary.created_at.trim().is_empty() {
                now_utc().to_rfc3339_opts(SecondsFormat::Secs, true)
            } else {
                primary.created_at.clone()
            };
            remaining.push(OxPublicKeyMetadata {
                fingerprint: to_xep0373_fingerprint(&primary.fingerprint),
                date,
                is_v6: primary.version >= 6,
            });
        }
        let own_jid = self.account_jid.clone();
        let _ = self
            .openpgp
            .ingest_peer_key_list(&own_jid, &remaining, self.store.as_ref())
            .await;
        self.openpgp.mark_published_on_server(true);
        Ok(())
    }

    async fn prefetch_autojoin_non_anonymous_disco(&mut self, rooms: &[String]) -> BTreeSet<String> {
        let mut acked_rooms = BTreeSet::new();
        if rooms.is_empty() {
            return acked_rooms;
        }
        if let Ok(rows) = self
            .store
            .list_kv_prefix(KV_NS_CONV_PREFS, KV_CONV_NONANON_ACK_PREFIX)
            .await
        {
            for (k, _) in rows {
                if let Some(room) = k.strip_prefix(KV_CONV_NONANON_ACK_PREFIX) {
                    acked_rooms.insert(room.to_owned());
                }
            }
        }
        if !self.is_connected() {
            return acked_rooms;
        }
        let mut to_query: Vec<String> = Vec::new();
        let mut seen = BTreeSet::new();
        for room in rooms {
            if room.is_empty()
                || acked_rooms.contains(room)
                || self.muc_room_features.contains_key(room)
                || !seen.insert(room.clone())
            {
                continue;
            }
            to_query.push(room.clone());
        }
        if to_query.is_empty() {
            return acked_rooms;
        }
        let iqs: Vec<Element> = to_query
            .iter()
            .map(|room| build_disco_info_get_iq(room, None, None))
            .collect();
        if let Ok(client) = self.require_client_mut() {
            if let Ok(replies) = client.send_iqs_pipelined(iqs, Some(1_500)).await {
                for (room, reply_res) in to_query.into_iter().zip(replies) {
                    if let Ok(reply) = reply_res {
                        if let Ok(info) = parse_disco_info(&reply) {
                            self.muc_room_features.insert(room, info.features);
                        }
                    }
                }
            }
        }
        acked_rooms
    }

    fn should_skip_autojoin_from_cached_features(
        &self,
        room: &str,
        acked_rooms: &BTreeSet<String>,
    ) -> bool {
        if acked_rooms.contains(room) {
            return false;
        }
        let Some(features) = self.muc_room_features.get(room) else {
            return false;
        };
        let is_non_anonymous = features.iter().any(|f| f == "muc_nonanonymous");
        let is_members_only = features.iter().any(|f| f == "muc_membersonly");
        let is_hidden = features.iter().any(|f| f == "muc_hidden");
        is_non_anonymous && !is_members_only && !is_hidden
    }

    async fn sync_account_pep_metadata_internal(&mut self) -> CoreResult<()> {
        let iqs = vec![
            build_pep_query_iq(None, ns::MDS_DISPLAYED, None, None, None),
            build_pep_query_iq(None, ns::FLUUX_CONVERSATIONS, None, None, None),
        ];
        let replies = match self
            .require_client_mut()?
            .send_iqs_pipelined(iqs, Some(4_000))
            .await
        {
            Ok(r) => r,
            Err(err) => {
                tracing::warn!("account PEP metadata sync batch failed: {err}");
                return Ok(());
            }
        };
        let mut it = replies.into_iter();
        if let Some(mds_res) = it.next() {
            match mds_res {
                Ok(reply) => {
                    self.apply_mds_displayed_reply(&reply).await?;
                }
                Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                    if matches!(
                        info.condition.as_str(),
                        "item-not-found" | "feature-not-implemented" | "service-unavailable"
                    ) => {}
                Err(err) => {
                    tracing::warn!("MDS displayed PEP fetch failed: {err}");
                }
            }
        }
        if let Some(conv_res) = it.next() {
            match conv_res {
                Ok(reply) => {
                    self.apply_conversation_list_pep_reply(&reply).await?;
                }
                Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                    if matches!(
                        info.condition.as_str(),
                        "item-not-found" | "feature-not-implemented" | "service-unavailable"
                    ) => {}
                Err(err) => {
                    tracing::warn!("conversation list PEP fetch failed: {err}");
                }
            }
        }
        Ok(())
    }

    async fn apply_mds_displayed_reply(&mut self, reply: &Element) -> CoreResult<()> {
        if let Ok(items) = parse_pep_items_iq(reply) {
            for item in items {
                if let Some(m) = parse_mds_item(&item) {
                    let conv = canonical_bare_jid(&m.conversation_jid);
                    let rec = ReadMarkerRecord {
                        account_jid: self.account_jid.clone(),
                        conversation_jid: conv.clone(),
                        last_read_stanza_id: m.stanza_id,
                        last_read_at_ms: now_ms(),
                    };
                    self.store.put_read_marker(&rec).await?;
                    self.clear_unread_and_emit_conversation(&conv).await?;
                    self.events.emit(CoreEvent::ReadMarkerUpdated {
                        account_jid: self.account_jid.clone(),
                        marker: rec,
                    });
                }
            }
        }
        Ok(())
    }

    async fn apply_conversation_list_pep_reply(&mut self, reply: &Element) -> CoreResult<()> {
        if let Ok(items) = parse_pep_items_iq(reply) {
            if let Some(entries) = items
                .first()
                .and_then(|i| i.payload.as_ref())
                .and_then(parse_conversation_list_element)
            {
                self.apply_conversation_list_pep(&entries).await?;
            }
        }
        Ok(())
    }

    async fn apply_conversation_list_pep(&mut self, entries: &[(String, bool)]) -> CoreResult<()> {
        for (jid, archived) in entries {
            let bare = canonical_bare_jid(jid);
            if bare.is_empty() {
                continue;
            }
            let existing_opt = self.store.get_conversation(&bare).await?;
            let (mut conv, is_new) = match existing_opt {
                Some(c) => (c, false),
                None => (
                    self.ensure_conversation_exists(&bare, ConversationKind::Chat)
                        .await?,
                    true,
                ),
            };
            if is_new || conv.archived != *archived {
                conv.archived = *archived;
                self.store.upsert_conversation(&conv).await?;
                let summary = self.enrich_conversation(conv);
                self.events.emit(CoreEvent::ConversationUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation: summary,
                });
            }
        }
        Ok(())
    }

    async fn publish_conversation_list_pep_internal(&mut self) -> CoreResult<()> {
        let convs = self.store.list_conversations().await?;
        let mut entries: Vec<(String, bool)> = convs
            .into_iter()
            .filter(|c| c.kind == ConversationKind::Chat)
            .map(|c| (canonical_bare_jid(&c.jid), c.archived))
            .filter(|(j, _)| !j.is_empty())
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let payload = build_conversation_list_element(&entries);
        let opts = PublishOptions {
            persist_items: Some(true),
            access_model: Some(AccessModel::Whitelist),
            max_items: Some(MaxItems::Count(1)),
            ..PublishOptions::default()
        };
        self.send_pep_publish_with_reconfigure(
            ns::FLUUX_CONVERSATIONS,
            Some("current"),
            payload,
            Some(&opts),
        )
        .await?;
        Ok(())
    }

    async fn remove_roster_ghost_if_none(&mut self, bare: &str) -> CoreResult<()> {
        let is_none_ghost = self
            .store
            .list_roster()
            .await
            .ok()
            .and_then(|roster| {
                roster
                    .into_iter()
                    .find(|entry| canonical_bare_jid(&entry.jid) == bare)
            })
            .is_some_and(|entry| entry.subscription == RosterSubscription::None);
        if is_none_ghost {
            if self.is_connected() {
                let iq = build_roster_remove_iq(bare, None);
                let _ = self.require_client_mut()?.send_iq(iq).await;
            }
            let _ = self.store.remove_roster_entry(bare).await?;
            let roster = self.store.list_roster().await?;
            self.sync_roster_bare_jids(&roster);
            self.events.emit(CoreEvent::RosterUpdated {
                account_jid: self.account_jid.clone(),
                roster,
            });
        }
        Ok(())
    }

    async fn store_has_active_peer_cert(&mut self, peer_bare: &str) -> bool {
        self.openpgp
            .has_active_peer_cert_cached_or_store(peer_bare, self.store.as_ref())
            .await
    }

    async fn discover_peer_keys_internal(
        &mut self,
        peer_jid: &str,
    ) -> CoreResult<Vec<crate::protocol::PeerKeySummary>> {
        let peer = canonical_bare_jid(peer_jid);
        let list_iq = build_pep_query_iq(
            Some(&peer),
            ns::OPENPGP_PUBLIC_KEYS,
            None,
            Some(1),
            None,
        );
        let (entries, confirmed_no_keys) = match self.require_client_mut()?.send_iq(list_iq).await {
            Ok(reply) => {
                let items = parse_pep_items_iq(&reply)?;
                let parsed = items
                    .first()
                    .and_then(|i| i.payload.as_ref())
                    .and_then(parse_ox_public_keys_list)
                    .unwrap_or_default();
                let empty = parsed.is_empty();
                (parsed, empty)
            }
            Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                if matches!(
                    info.condition.as_str(),
                    "item-not-found" | "feature-not-implemented" | "service-unavailable"
                ) =>
            {
                (Vec::new(), true)
            }
            Err(err) => {
                self.openpgp.mark_peer_keyset_incomplete(&peer);
                return Err(CoreError::Xmpp(err));
            }
        };

        if confirmed_no_keys {
            self.openpgp.mark_peer_confirmed_no_keys(&peer);
            self.openpgp.clear_peer_keyset_incomplete(&peer);
            self.openpgp.mark_peer_key_fresh(&peer);
            self.stale_peer_keys_needing_refresh.remove(&peer);
        } else {
            self.openpgp.clear_peer_confirmed_no_keys(&peer);
        }

        // Phase 1: always refresh all announced fingerprints on explicit DiscoverPeerKeys
        // WITHOUT deactivating previously cached certs until fetching succeeds, so subkey
        // rotations, expiry renewals, and revocations under the same primary fingerprint are
        // picked up reliably. Pipeline all `<public-keys:FP>` fetches in ONE batch (1 RTT).
        let fetch_fps: Vec<String> = self
            .openpgp
            .missing_peer_key_fingerprints(&peer, &entries, true, self.store.as_ref())
            .await?
            .into_iter()
            .take(yakyu_xmpp::stanza::pep::MAX_OX_PUBLIC_KEYS_PER_PEER)
            .collect();

        let mut rejected_fps = BTreeSet::new();
        let mut any_fetch_incomplete = false;

        if !fetch_fps.is_empty() {
            let upper_items: Vec<(String, String, String)> = fetch_fps
                .into_iter()
                .map(|fp| {
                    let upper_fp = to_xep0373_fingerprint(&fp);
                    let node = ox_public_key_node(&upper_fp);
                    (fp, upper_fp, node)
                })
                .collect();
            let upper_iqs: Vec<Element> = upper_items
                .iter()
                .map(|(_, _, node)| build_pep_query_iq(Some(&peer), node, None, Some(1), None))
                .collect();
            let mut key_results = match self
                .require_client_mut()?
                .send_iqs_pipelined(upper_iqs, Some(10_000))
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    self.openpgp.mark_peer_keyset_incomplete(&peer);
                    return Err(CoreError::Xmpp(err));
                }
            };

            // #528 interop: batch lowercase fallbacks ONLY for `<item-not-found/>` (or empty) misses.
            let mut lower_fallback_indices: Vec<usize> = Vec::new();
            let mut lower_fallback_iqs: Vec<Element> = Vec::new();
            for (idx, (_, upper_fp, node)) in upper_items.iter().enumerate() {
                let should_try_lowercase = match &key_results[idx] {
                    Err(yakyu_xmpp::XmppError::StanzaError(info))
                        if info.condition == "item-not-found" =>
                    {
                        true
                    }
                    Ok(reply) => parse_pep_items_iq(reply)
                        .map(|items| items.first().and_then(|i| i.payload.as_ref()).is_none())
                        .unwrap_or(false),
                    _ => false,
                };
                if should_try_lowercase {
                    let lower_node = format!(
                        "{}:{}",
                        ns::OPENPGP_PUBLIC_KEYS,
                        upper_fp.to_ascii_lowercase()
                    );
                    if lower_node != *node {
                        lower_fallback_indices.push(idx);
                        lower_fallback_iqs.push(build_pep_query_iq(
                            Some(&peer),
                            &lower_node,
                            None,
                            Some(1),
                            None,
                        ));
                    }
                }
            }
            if !lower_fallback_iqs.is_empty() {
                match self
                    .require_client_mut()?
                    .send_iqs_pipelined(lower_fallback_iqs, Some(10_000))
                    .await
                {
                    Ok(lower_replies) => {
                        for (slot_idx, lower_res) in
                            lower_fallback_indices.into_iter().zip(lower_replies)
                        {
                            key_results[slot_idx] = lower_res;
                        }
                    }
                    Err(err) => {
                        self.openpgp.mark_peer_keyset_incomplete(&peer);
                        return Err(CoreError::Xmpp(err));
                    }
                }
            }

            for ((fp, upper_fp, _), key_res) in upper_items.into_iter().zip(key_results) {
                match key_res {
                    Ok(key_reply) => {
                        let parsed_raw = parse_pep_items_iq(&key_reply)
                            .ok()
                            .and_then(|key_items| {
                                key_items
                                    .first()
                                    .and_then(|i| i.payload.as_ref())
                                    .and_then(|el| parse_ox_pubkey(el).ok())
                            });
                        if let Some(raw) = parsed_raw {
                            if self
                                .openpgp
                                .ingest_peer_pubkey(&peer, Some(&fp), &raw, self.store.as_ref())
                                .await
                                .is_err()
                            {
                                rejected_fps.insert(upper_fp);
                            }
                        } else {
                            // Server definitively returned an empty/unparseable key node payload
                            // (matching upstream `OpenPGPPluginBase`: exclude this orphaned fp
                            // rather than poisoning valid sibling keys with `incomplete`).
                            rejected_fps.insert(upper_fp);
                        }
                    }
                    Err(
                        err @ (yakyu_xmpp::XmppError::Timeout(_)
                        | yakyu_xmpp::XmppError::Disconnected(_)
                        | yakyu_xmpp::XmppError::Transport(_)),
                    ) => {
                        // Reuse already-cached validated cert across transient blips (matching
                        // upstream `OpenPGPPluginBase`); only fail closed when an uncached
                        // newly-announced fingerprint cannot be fetched transiently.
                        if matches!(err, yakyu_xmpp::XmppError::Timeout(_))
                            && self.openpgp.has_cached_cert_for_fp(&peer, &upper_fp)
                        {
                            continue;
                        }
                        self.openpgp.mark_peer_keyset_incomplete(&peer);
                        return Err(CoreError::Xmpp(err));
                    }
                    Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                        if matches!(
                            info.condition.as_str(),
                            "item-not-found"
                                | "feature-not-implemented"
                                | "service-unavailable"
                                | "forbidden"
                                | "not-authorized"
                                | "subscription-required"
                                | "bad-request"
                                | "malformed-xml"
                        ) =>
                    {
                        // Definitive server-side absence/denial on a single orphaned `<public-keys:FP>`
                        // node: exclude it cleanly without blocking encryption to remaining valid keys.
                        rejected_fps.insert(upper_fp);
                    }
                    Err(err) => {
                        tracing::warn!(
                            peer = %peer,
                            fingerprint = %upper_fp,
                            "peer OpenPGP key node fetch failed transiently: {err}"
                        );
                        if !self.openpgp.has_cached_cert_for_fp(&peer, &upper_fp) {
                            any_fetch_incomplete = true;
                        }
                    }
                }
            }
        }

        if any_fetch_incomplete {
            self.openpgp.mark_peer_keyset_incomplete(&peer);
            return Err(CoreError::OpenPgp(format!(
                "peer {peer} advertised {} OpenPGP key(s) on PEP but one or more key fetches failed",
                entries.len()
            )));
        }

        // Phase 2: only commit `is_active` transitions if entries is empty, at least one cert
        // was explicitly fetched & rejected by validation (e.g. revoked), OR at least one
        // announced key is cached/validated.
        let effective_entries: Vec<_> = entries
            .iter()
            .filter(|e| {
                !rejected_fps.contains(&yakyu_openpgp::to_xep0373_fingerprint(&e.fingerprint))
            })
            .cloned()
            .collect();
        if !entries.is_empty()
            && rejected_fps.is_empty()
            && !self
                .openpgp
                .has_any_cached_key_for_entries(&peer, &effective_entries, self.store.as_ref())
                .await?
        {
            self.openpgp.mark_peer_keyset_incomplete(&peer);
            return Err(CoreError::OpenPgp(format!(
                "peer {peer} advertised {} OpenPGP key(s) on PEP but none could be fetched",
                entries.len()
            )));
        }
        let _ = self
            .openpgp
            .ingest_peer_key_list(&peer, &effective_entries, self.store.as_ref())
            .await?;
        self.openpgp.clear_peer_keyset_incomplete(&peer);
        self.openpgp.mark_peer_key_fresh(&peer);
        self.stale_peer_keys_needing_refresh.remove(&peer);

        let summaries = self
            .openpgp
            .peer_key_summaries(&peer, self.store.as_ref())
            .await?;
        self.emit_openpgp_status_if_pqc_pins_changed();
        self.events.emit(CoreEvent::PeerKeysUpdated {
            account_jid: self.account_jid.clone(),
            peer_jid: peer,
            keys: summaries.clone(),
        });
        Ok(summaries)
    }

    /// Discover/refresh OpenPGP keys for multiple peers in 2 pipelined RTTs:
    /// 1) ONE pipelined batch of `<public-keys>` list IQs for all `peers`.
    /// 2) ONE pipelined batch of `<public-keys:FP>` node IQs across all announced fingerprints
    ///    (plus one optional lowercase fallback batch for `#528` misses).
    async fn discover_multiple_peer_keys_pipelined(&mut self, peers: &[String]) -> CoreResult<()> {
        if peers.is_empty() || !self.is_connected() {
            return Ok(());
        }
        let list_iqs: Vec<Element> = peers
            .iter()
            .map(|peer| {
                build_pep_query_iq(Some(peer), ns::OPENPGP_PUBLIC_KEYS, None, Some(1), None)
            })
            .collect();
        let list_replies = match self
            .require_client_mut()?
            .send_iqs_pipelined(list_iqs, Some(10_000))
            .await
        {
            Ok(r) => r,
            Err(err) => {
                for peer in peers {
                    self.openpgp.mark_peer_keyset_incomplete(peer);
                }
                return Err(CoreError::Xmpp(err));
            }
        };

        struct PendingPeer {
            peer: String,
            entries: Vec<OxPublicKeyMetadata>,
            rejected_fps: BTreeSet<String>,
            any_fetch_incomplete: bool,
        }

        let mut active_peers: Vec<PendingPeer> = Vec::new();
        let mut key_fetch_meta: Vec<(usize, String, String, String)> = Vec::new();
        let mut key_fetch_iqs: Vec<Element> = Vec::new();

        for (peer, list_res) in peers.iter().zip(list_replies) {
            let (entries, confirmed_no_keys) = match list_res {
                Ok(reply) => match parse_pep_items_iq(&reply) {
                    Ok(items) => {
                        let parsed = items
                            .first()
                            .and_then(|i| i.payload.as_ref())
                            .and_then(parse_ox_public_keys_list)
                            .unwrap_or_default();
                        let empty = parsed.is_empty();
                        (parsed, empty)
                    }
                    Err(_) => {
                        self.openpgp.mark_peer_keyset_incomplete(peer);
                        continue;
                    }
                },
                Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                    if matches!(
                        info.condition.as_str(),
                        "item-not-found" | "feature-not-implemented" | "service-unavailable"
                    ) =>
                {
                    (Vec::new(), true)
                }
                Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                    if matches!(
                        info.condition.as_str(),
                        "forbidden" | "not-authorized" | "subscription-required"
                    ) =>
                {
                    // XEP-0163 PEP defaults to `access_model=presence`: non-subscribed MUC members
                    // often return `<forbidden/>` / `<subscription-required/>`. If we already hold
                    // cached keys for them, preserve those; otherwise treat as confirmed keyless
                    // rather than poisoning encryption for the entire MUC room.
                    if self.openpgp.has_cached_active_peer_key(peer) {
                        self.openpgp.clear_peer_keyset_incomplete(peer);
                        self.openpgp.mark_peer_key_fresh(peer);
                        self.stale_peer_keys_needing_refresh.remove(peer);
                        continue;
                    }
                    (Vec::new(), true)
                }
                Err(_) => {
                    self.openpgp.mark_peer_keyset_incomplete(peer);
                    continue;
                }
            };

            if confirmed_no_keys {
                self.openpgp.mark_peer_confirmed_no_keys(peer);
                self.openpgp.clear_peer_keyset_incomplete(peer);
                self.openpgp.mark_peer_key_fresh(peer);
                self.stale_peer_keys_needing_refresh.remove(peer);
                let _ = self
                    .openpgp
                    .ingest_peer_key_list(peer, &entries, self.store.as_ref())
                    .await;
                if let Ok(summaries) = self
                    .openpgp
                    .peer_key_summaries(peer, self.store.as_ref())
                    .await
                {
                    self.events.emit(CoreEvent::PeerKeysUpdated {
                        account_jid: self.account_jid.clone(),
                        peer_jid: peer.clone(),
                        keys: summaries,
                    });
                }
                continue;
            }
            self.openpgp.clear_peer_confirmed_no_keys(peer);

            let Ok(fetch_fps) = self
                .openpgp
                .missing_peer_key_fingerprints(peer, &entries, true, self.store.as_ref())
                .await
            else {
                self.openpgp.mark_peer_keyset_incomplete(peer);
                continue;
            };
            let peer_idx = active_peers.len();
            active_peers.push(PendingPeer {
                peer: peer.clone(),
                entries,
                rejected_fps: BTreeSet::new(),
                any_fetch_incomplete: false,
            });
            for fp in fetch_fps
                .into_iter()
                .take(yakyu_xmpp::stanza::pep::MAX_OX_PUBLIC_KEYS_PER_PEER)
            {
                let upper_fp = to_xep0373_fingerprint(&fp);
                let node = ox_public_key_node(&upper_fp);
                key_fetch_iqs.push(build_pep_query_iq(Some(peer), &node, None, Some(1), None));
                key_fetch_meta.push((peer_idx, fp, upper_fp, node));
            }
        }

        if !key_fetch_iqs.is_empty() {
            let mut key_results = match self
                .require_client_mut()?
                .send_iqs_pipelined(key_fetch_iqs, Some(10_000))
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    for p in &active_peers {
                        self.openpgp.mark_peer_keyset_incomplete(&p.peer);
                    }
                    return Err(CoreError::Xmpp(err));
                }
            };

            let mut lower_indices: Vec<usize> = Vec::new();
            let mut lower_iqs: Vec<Element> = Vec::new();
            for (idx, (peer_idx, _, upper_fp, node)) in key_fetch_meta.iter().enumerate() {
                let should_try_lowercase = match &key_results[idx] {
                    Err(yakyu_xmpp::XmppError::StanzaError(info))
                        if info.condition == "item-not-found" =>
                    {
                        true
                    }
                    Ok(reply) => parse_pep_items_iq(reply)
                        .map(|items| items.first().and_then(|i| i.payload.as_ref()).is_none())
                        .unwrap_or(false),
                    _ => false,
                };
                if should_try_lowercase {
                    let lower_node = format!(
                        "{}:{}",
                        ns::OPENPGP_PUBLIC_KEYS,
                        upper_fp.to_ascii_lowercase()
                    );
                    if lower_node != *node {
                        lower_indices.push(idx);
                        lower_iqs.push(build_pep_query_iq(
                            Some(&active_peers[*peer_idx].peer),
                            &lower_node,
                            None,
                            Some(1),
                            None,
                        ));
                    }
                }
            }
            if !lower_iqs.is_empty() {
                match self
                    .require_client_mut()?
                    .send_iqs_pipelined(lower_iqs, Some(10_000))
                    .await
                {
                    Ok(lower_replies) => {
                        for (slot_idx, res) in lower_indices.into_iter().zip(lower_replies) {
                            key_results[slot_idx] = res;
                        }
                    }
                    Err(err) => {
                        for p in &active_peers {
                            self.openpgp.mark_peer_keyset_incomplete(&p.peer);
                        }
                        return Err(CoreError::Xmpp(err));
                    }
                }
            }

            for ((peer_idx, fp, upper_fp, _), key_res) in
                key_fetch_meta.into_iter().zip(key_results)
            {
                let peer_jid = active_peers[peer_idx].peer.clone();
                match key_res {
                    Ok(key_reply) => {
                        let parsed_raw = parse_pep_items_iq(&key_reply)
                            .ok()
                            .and_then(|key_items| {
                                key_items
                                    .first()
                                    .and_then(|i| i.payload.as_ref())
                                    .and_then(|el| parse_ox_pubkey(el).ok())
                            });
                        if let Some(raw) = parsed_raw {
                            if self
                                .openpgp
                                .ingest_peer_pubkey(
                                    &peer_jid,
                                    Some(&fp),
                                    &raw,
                                    self.store.as_ref(),
                                )
                                .await
                                .is_err()
                            {
                                active_peers[peer_idx].rejected_fps.insert(upper_fp);
                            }
                        } else {
                            active_peers[peer_idx].rejected_fps.insert(upper_fp);
                        }
                    }
                    Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                        if matches!(
                            info.condition.as_str(),
                            "item-not-found"
                                | "feature-not-implemented"
                                | "service-unavailable"
                                | "forbidden"
                                | "not-authorized"
                                | "subscription-required"
                                | "bad-request"
                                | "malformed-xml"
                        ) =>
                    {
                        active_peers[peer_idx].rejected_fps.insert(upper_fp);
                    }
                    Err(_) => {
                        if !self.openpgp.has_cached_cert_for_fp(&peer_jid, &upper_fp) {
                            active_peers[peer_idx].any_fetch_incomplete = true;
                        }
                    }
                }
            }
        }

        for p in active_peers {
            if p.any_fetch_incomplete {
                self.openpgp.mark_peer_keyset_incomplete(&p.peer);
                continue;
            }
            let effective_entries: Vec<_> = p
                .entries
                .iter()
                .filter(|e| {
                    !p.rejected_fps
                        .contains(&yakyu_openpgp::to_xep0373_fingerprint(&e.fingerprint))
                })
                .cloned()
                .collect();
            if !p.entries.is_empty()
                && p.rejected_fps.is_empty()
                && !self
                    .openpgp
                    .has_any_cached_key_for_entries(&p.peer, &effective_entries, self.store.as_ref())
                    .await
                    .unwrap_or(false)
            {
                self.openpgp.mark_peer_keyset_incomplete(&p.peer);
                continue;
            }
            let _ = self
                .openpgp
                .ingest_peer_key_list(&p.peer, &effective_entries, self.store.as_ref())
                .await;
            self.openpgp.clear_peer_keyset_incomplete(&p.peer);
            self.openpgp.mark_peer_key_fresh(&p.peer);
            self.stale_peer_keys_needing_refresh.remove(&p.peer);
            if let Ok(summaries) = self
                .openpgp
                .peer_key_summaries(&p.peer, self.store.as_ref())
                .await
            {
                self.events.emit(CoreEvent::PeerKeysUpdated {
                    account_jid: self.account_jid.clone(),
                    peer_jid: p.peer,
                    keys: summaries,
                });
            }
        }
        self.emit_openpgp_status_if_pqc_pins_changed();
        Ok(())
    }

    async fn ensure_room_allows_plaintext(
        &self,
        to_bare: &str,
        is_groupchat: bool,
        action: &str,
    ) -> CoreResult<()> {
        if is_groupchat
            && self
                .store
                .get_conversation(to_bare)
                .await?
                .is_some_and(|c| c.room_require_openpgp)
        {
            return Err(CoreError::EncryptionRequired(format!(
                "cannot send plaintext {action} in OpenPGP-required room {to_bare}"
            )));
        }
        Ok(())
    }

    async fn resolve_encryption_recipients(
        &mut self,
        to_bare: &str,
        is_groupchat: bool,
    ) -> CoreResult<(Vec<String>, Vec<String>)> {
        if is_groupchat {
            if !self.joined_mucs.contains(to_bare) {
                return Err(CoreError::EncryptionRequired(format!(
                    "join the room before using OpenPGP in {to_bare}"
                )));
            }
            // Always verify live room eligibility via XEP-0030 disco#info: members-only,
            // non-anonymous, non-IRC gateway (never cached so config downgrades fail closed).
            // When cached features already indicate eligibility, pipeline disco#info + all 3
            // affiliation queries in ONE round-trip (1 RTT instead of 2) while still validating
            // live disco#info fail-closed before trusting the affiliation replies.
            let known_eligible = self.muc_room_features.get(to_bare).is_some_and(|feats| {
                feats.iter().any(|f| f == "muc_membersonly")
                    && !feats.iter().any(|f| f == "muc_open")
                    && feats.iter().any(|f| f == "muc_nonanonymous")
            });

            let aff_replies = if known_eligible {
                let batch = vec![
                    build_disco_info_get_iq(to_bare, None, None),
                    build_muc_affiliation_get_iq(to_bare, MucAffiliation::Owner, None),
                    build_muc_affiliation_get_iq(to_bare, MucAffiliation::Admin, None),
                    build_muc_affiliation_get_iq(to_bare, MucAffiliation::Member, None),
                ];
                let mut replies = self
                    .require_client_mut()?
                    .send_iqs_pipelined(batch, Some(10_000))
                    .await?;
                let _ = Box::pin(self.drain_buffered_events()).await;
                let info_reply = replies.remove(0)?;
                let disco = parse_disco_info(&info_reply)?;
                self.muc_room_features
                    .insert(to_bare.to_owned(), disco.features.clone());
                let is_members_only = disco.features.iter().any(|f| f == "muc_membersonly")
                    && !disco.features.iter().any(|f| f == "muc_open");
                let is_non_anonymous = disco.features.iter().any(|f| f == "muc_nonanonymous");
                let is_irc_gateway = disco
                    .identities
                    .iter()
                    .any(|i| i.category == "conference" && i.identity_type == "irc");
                if !is_members_only || !is_non_anonymous || is_irc_gateway {
                    return Err(CoreError::EncryptionRequired(format!(
                        "OpenPGP requires a members-only non-anonymous non-gateway room ({to_bare})"
                    )));
                }
                replies
            } else {
                let info_reply = self
                    .require_client_mut()?
                    .send_iq_with_timeout(build_disco_info_get_iq(to_bare, None, None), 10_000)
                    .await?;
                let _ = Box::pin(self.drain_buffered_events()).await;
                let disco = parse_disco_info(&info_reply)?;
                self.muc_room_features
                    .insert(to_bare.to_owned(), disco.features.clone());
                let is_members_only = disco.features.iter().any(|f| f == "muc_membersonly")
                    && !disco.features.iter().any(|f| f == "muc_open");
                let is_non_anonymous = disco.features.iter().any(|f| f == "muc_nonanonymous");
                let is_irc_gateway = disco
                    .identities
                    .iter()
                    .any(|i| i.category == "conference" && i.identity_type == "irc");
                if !is_members_only || !is_non_anonymous || is_irc_gateway {
                    return Err(CoreError::EncryptionRequired(format!(
                        "OpenPGP requires a members-only non-anonymous non-gateway room ({to_bare})"
                    )));
                }
                let aff_iqs = vec![
                    build_muc_affiliation_get_iq(to_bare, MucAffiliation::Owner, None),
                    build_muc_affiliation_get_iq(to_bare, MucAffiliation::Admin, None),
                    build_muc_affiliation_get_iq(to_bare, MucAffiliation::Member, None),
                ];
                let aff_replies = self
                    .require_client_mut()?
                    .send_iqs_pipelined(aff_iqs, Some(10_000))
                    .await?;
                let _ = Box::pin(self.drain_buffered_events()).await;
                aff_replies
            };

            let mut recipient_set: BTreeSet<String> = BTreeSet::new();
            for reply_res in aff_replies {
                let reply = reply_res?;
                for item in parse_muc_admin_items(&reply)? {
                    if let Some(jid) = item.jid.as_deref() {
                        let bare = canonical_bare_jid(jid);
                        if !bare.is_empty() {
                            recipient_set.insert(bare);
                        }
                    }
                }
            }

            if !self.joined_mucs.contains(to_bare) {
                return Err(CoreError::EncryptionRequired(format!(
                    "left room {to_bare} during OpenPGP membership discovery"
                )));
            }
            if !recipient_set.contains(&self.account_jid) {
                return Err(CoreError::EncryptionRequired(format!(
                    "room {to_bare} OpenPGP recipient list is incomplete (own JID missing)"
                )));
            }
            let Some(occupants) = self.muc_occupants.get(to_bare).filter(|m| !m.is_empty()) else {
                return Err(CoreError::EncryptionRequired(format!(
                    "room {to_bare} live occupant roster is unavailable for OpenPGP verification"
                )));
            };
            for occ in occupants.values() {
                let Some(real_bare) = occ
                    .real_jid
                    .as_deref()
                    .map(canonical_bare_jid)
                    .filter(|j| !j.is_empty())
                else {
                    return Err(CoreError::EncryptionRequired(format!(
                        "cannot encrypt to MUC room {to_bare} with anonymous occupant '{}'",
                        occ.nick
                    )));
                };
                if !recipient_set.contains(&real_bare) {
                    return Err(CoreError::EncryptionRequired(format!(
                        "room {to_bare} OpenPGP recipient list is incomplete (live occupant '{real_bare}' missing from affiliations)"
                    )));
                }
            }

            let enc_recipients: Vec<String> = recipient_set.into_iter().collect();
            // Auto-discover any missing, stale-after-reconnect, or previously incomplete
            // affiliated member keys before encrypting (skipping members confirmed keyless),
            // pipelining all needed `<public-keys>` list + key-node fetches across recipients.
            if self.is_connected() {
                let mut peers_to_refresh: Vec<String> = Vec::new();
                let now = now_ms();
                for peer in &enc_recipients {
                    if peer == &self.account_jid || self.openpgp.is_peer_confirmed_no_keys(peer) {
                        continue;
                    }
                    let is_incomplete = self.openpgp.is_peer_keyset_incomplete(peer);
                    let needs_refresh = self.stale_peer_keys_needing_refresh.contains(peer)
                        || is_incomplete
                        || (!self.openpgp.has_cached_active_peer_key(peer)
                            && !self.store_has_active_peer_cert(peer).await);
                    if needs_refresh {
                        if !is_incomplete {
                            if let Some(&last_ms) = self.peer_discovery_cooldown_ms.get(peer) {
                                if now.saturating_sub(last_ms) < PEER_DISCOVERY_COOLDOWN_MS {
                                    continue;
                                }
                            }
                        }
                        peers_to_refresh.push(peer.clone());
                    }
                }
                if !peers_to_refresh.is_empty() {
                    let _ = Box::pin(self.discover_multiple_peer_keys_pipelined(&peers_to_refresh))
                        .await;
                }
                let after_ms = now_ms();
                for peer in &peers_to_refresh {
                    if !self.openpgp.is_peer_keyset_incomplete(peer) {
                        self.record_peer_discovery_cooldown(peer.clone(), after_ms);
                    }
                }
            }
            // XEP-0373 MUC wire parity: `<signcrypt><to jid='room@conf'/>` addresses the room JID
            // (not leaking the full member list inside `<to>` while encrypting PKESKs to all members).
            let envelope_to = vec![to_bare.to_owned()];
            Ok((enc_recipients, envelope_to))
        } else {
            if to_bare != self.account_jid && self.is_connected() {
                let needs_refresh = self.stale_peer_keys_needing_refresh.contains(to_bare)
                    || self.openpgp.is_peer_keyset_incomplete(to_bare)
                    || (!self.openpgp.has_cached_active_peer_key(to_bare)
                        && !self.store_has_active_peer_cert(to_bare).await);
                if needs_refresh {
                    let _ = Box::pin(self.discover_peer_keys_internal(to_bare)).await;
                }
            }
            Ok((vec![to_bare.to_owned()], vec![to_bare.to_owned()]))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_message_internal(
        &mut self,
        to: &str,
        body: &str,
        is_groupchat: bool,
        encrypt: bool,
        reply_to: Option<ReplyTo>,
        reply_fallback_author: Option<String>,
        reply_fallback_body: Option<String>,
        reply_from_encrypted: bool,
        attachments: Vec<AttachmentRecord>,
        forwarded: Option<ForwardedCopyRecord>,
        references: Vec<MessageReferenceRecord>,
        mention_all: bool,
        thread: Option<String>,
        allow_pqc_downgrade: bool,
        existing_id: Option<String>,
    ) -> CoreResult<MessageRecord> {
        let to_bare = canonical_bare_jid(to);
        let kind = if is_groupchat {
            self.known_muc_jids.insert(to_bare.clone());
            ConversationKind::Groupchat
        } else {
            ConversationKind::Chat
        };
        let conv = self.ensure_conversation_exists(&to_bare, kind).await?;
        if !encrypt && conv.room_require_openpgp {
            return Err(CoreError::EncryptionRequired(format!(
                "conversation {to_bare} requires OpenPGP encryption"
            )));
        }
        if !encrypt && forwarded.as_ref().is_some_and(|f| f.from_encrypted) {
            return Err(CoreError::EncryptionRequired(
                "cannot forward an encrypted message in plaintext".into(),
            ));
        }
        if is_groupchat
            && conv.room_require_openpgp
            && attachments
                .iter()
                .any(|att| !attachment_is_fully_encrypted(att))
        {
            return Err(CoreError::EncryptionRequired(
                "OpenPGP rooms require encrypted aesgcm:// attachments and thumbnails".into(),
            ));
        }
        if !encrypt && !allow_pqc_downgrade {
            if let Some(pinned_since) = self
                .openpgp
                .trust_records()
                .pqc_peers_map()
                .get(&to_bare)
                .cloned()
            {
                return Err(CoreError::PqcDowngradeBlocked {
                    peer_jid: to_bare,
                    pinned_since,
                });
            }
        }

        let msg_id = existing_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| next_id("msg"));
        let ts_ms = now_ms();

        // Format attachment URLs + fallbacks cleanly (handling attachment-only `body == url`
        // and caption + attachment with ranged XEP-0428 fallbacks for both OOB and SFS).
        let (local_body, att_wire_body, att_fallbacks) =
            format_body_with_attachments(body, &attachments);

        // Resolve reply target (if present) to enforce MUC whisper privacy and
        // prevent plaintext quote leakage from encrypted messages even when the
        // caller omits `reply_from_encrypted: true`.
        let reply_target_msg = if let Some(ref rep) = reply_to {
            let resolved_reply_id = self
                .resolve_message_id(&to_bare, &rep.id)
                .await?
                .unwrap_or_else(|| rep.id.clone());
            match self
                .store
                .get_message_in_conversation(&to_bare, &resolved_reply_id)
                .await?
            {
                Some(m) => Some(m),
                None => {
                    self.store
                        .get_message_by_stanza_id(&to_bare, &rep.id)
                        .await?
                }
            }
        } else {
            None
        };
        if is_groupchat
            && reply_target_msg
                .as_ref()
                .is_some_and(message_record_is_muc_whisper)
        {
            return Err(CoreError::InvalidArgument(
                "cannot send public groupchat reply to a private MUC whisper".into(),
            ));
        }
        let effective_reply_from_encrypted = reply_from_encrypted
            || reply_target_msg.as_ref().is_some_and(|m| {
                m.security
                    .as_ref()
                    .is_some_and(|s| s.trust != MessageTrust::Plaintext)
            });

        // Per XEP-0461 §3.1: groupchat replies MUST target the MUC archive's `<stanza-id>`
        // (falling back to `origin_id` / caller id), while 1:1 replies target `origin_id`
        // (falling back to `stanza_id` / caller id).
        let reply_to = reply_to.map(|mut rep| {
            if let Some(ref target) = reply_target_msg {
                let wire_id = if is_groupchat {
                    target
                        .stanza_id
                        .clone()
                        .or_else(|| target.origin_id.clone())
                } else {
                    target
                        .origin_id
                        .clone()
                        .or_else(|| target.stanza_id.clone())
                };
                if let Some(id) = wire_id.filter(|s| !s.trim().is_empty()) {
                    rep.id = id;
                }
            }
            rep
        });

        // Build clean single-level XEP-0461 reply quote prefix (never leaking encrypted quotes
        // into plaintext, and never accumulating nested `> > >` layers when replying to a reply).
        let can_quote_reply = reply_to.is_some() && (!effective_reply_from_encrypted || encrypt);
        let cleaned_reply_fallback = if can_quote_reply {
            reply_fallback_body
                .as_deref()
                .and_then(clean_outgoing_reply_fallback_body)
        } else {
            None
        };
        let reply_prefix = if can_quote_reply {
            cleaned_reply_fallback.as_deref().and_then(|fb| {
                format_reply_quote_prefix(reply_fallback_author.as_deref(), fb)
            })
        } else {
            None
        };

        let (wire_body, all_fallbacks) = if let Some(ref prefix) = reply_prefix {
            let prefix_len = prefix.chars().count();
            let combined = format!("{prefix}{att_wire_body}");
            let total_len = combined.chars().count();
            let mut fbs = vec![FallbackIndication {
                for_ns: ns::REPLY.to_owned(),
                body_start: Some(0),
                body_end: Some(prefix_len),
            }];
            for fb in att_fallbacks {
                let start = fb.body_start.map(|s| s + prefix_len).unwrap_or(prefix_len);
                let end = fb.body_end.map(|e| e + prefix_len).unwrap_or(total_len);
                if start < end {
                    fbs.push(FallbackIndication {
                        for_ns: fb.for_ns,
                        body_start: Some(start),
                        body_end: Some(end),
                    });
                }
            }
            (combined, fbs)
        } else {
            (att_wire_body, att_fallbacks)
        };

        let wire_references: Vec<MessageReference> = references
            .iter()
            .map(reference_record_to_xmpp)
            .collect();
        let wire_forwarded = forwarded.as_ref().map(forwarded_record_to_xmpp);

        let (stanza, security) = if encrypt {
            let mut payload_children = Vec::new();
            if !wire_body.is_empty() {
                payload_children.push(build_ox_body_element(&wire_body));
            }
            for fb in &all_fallbacks {
                payload_children.push(build_fallback_element(fb));
            }
            if let Some(ref rep) = reply_to {
                payload_children.push(build_ox_reply_element(rep.to.as_deref(), &rep.id));
            }
            if let Some(ref th) = thread {
                payload_children.push(
                    Element::builder("thread", ns::JABBER_CLIENT)
                        .append(th.as_str())
                        .build(),
                );
            }
            for att in &attachments {
                let fa = attachment_record_to_file_attachment(att);
                payload_children.push(build_sfs_element(&fa));
                payload_children.push(build_oob_element(&FileAttachment {
                    url: att.aesgcm_url.clone().unwrap_or_else(|| att.url.clone()),
                    encryption: None,
                    ..fa.clone()
                }));
                payload_children.push(build_file_metadata_element(&fa));
            }
            if let Some(ref fwd) = wire_forwarded {
                payload_children.push(build_forwarded_copy(fwd));
            }
            for r in &wire_references {
                payload_children.push(build_reference_element(r));
            }
            if mention_all {
                payload_children.push(Element::builder("mention-all", ns::MENTION_ALL).build());
            }
            payload_children.push(Element::builder("active", ns::CHATSTATES).build());

            let (enc_recipients, envelope_to) = self
                .resolve_encryption_recipients(&to_bare, is_groupchat)
                .await?;

            let encrypted = self
                .openpgp
                .encrypt_ox_message_with_addressees(
                    &enc_recipients,
                    &envelope_to,
                    &payload_children,
                    allow_pqc_downgrade,
                    self.store.as_ref(),
                )
                .await?;

            let stanza = if is_groupchat {
                build_ox_groupchat_message(&to_bare, &msg_id, &encrypted.raw_bytes)
            } else {
                build_ox_message(&to_bare, &msg_id, &encrypted.raw_bytes)
            };

            let sec = MessageSecurity {
                protocol_id: encrypted.protocol_id.to_string(),
                trust: MessageTrust::Verified,
                fingerprint: Some(encrypted.sender_fingerprint),
                notes: Vec::new(),
                decrypted_with_pqc: encrypted.used_pqc,
            };
            (stanza, Some(sec))
        } else {
            if attachments.iter().any(attachment_has_encryption) {
                return Err(CoreError::EncryptionRequired(
                    "cannot send encrypted aesgcm:// attachment or thumbnail in a plaintext message"
                        .into(),
                ));
            }
            let primary_attachment = attachments
                .first()
                .map(attachment_record_to_file_attachment);
            let mut stanza = build_message(&ChatMessage {
                id: Some(msg_id.clone()),
                to: Some(to_bare.clone()),
                msg_type: if is_groupchat {
                    MessageType::Groupchat
                } else {
                    MessageType::Chat
                },
                body: Some(wire_body),
                thread,
                origin_id: Some(msg_id.clone()),
                reply: reply_to.clone(),
                fallbacks: all_fallbacks,
                receipt: if is_groupchat {
                    None
                } else {
                    Some(Receipt::Request)
                },
                chat_state: Some(ChatState::Active),
                chat_marker: Some(ChatMarker::Markable),
                attachment: primary_attachment,
                forwarded_copy: wire_forwarded,
                references: wire_references,
                mention_all,
                ..ChatMessage::default()
            });
            for (idx, att) in attachments.iter().enumerate() {
                let fa = attachment_record_to_file_attachment(att);
                if idx > 0 {
                    stanza.append_child(build_sfs_element(&fa));
                    stanza.append_child(build_oob_element(&fa));
                }
                stanza.append_child(build_file_metadata_element(&fa));
            }
            (stanza, None)
        };

        let raw_xml = element_to_xml(&stanza).ok();
        self.require_client_mut()?.send_stanza(stanza).await?;

        let own_nick = if is_groupchat {
            self.muc_nicks.get(&to_bare).cloned()
        } else {
            None
        };
        let own_occ_id = own_nick.as_deref().and_then(|nick| {
            self.muc_occupants
                .get(&to_bare)
                .and_then(|m| m.get(nick))
                .and_then(|o| o.occupant_id.clone())
        });
        let extras = build_optional_message_extras(MessageExtras {
            reply_to_fallback_body: cleaned_reply_fallback,
            forwarded,
            references,
            is_mention_all: mention_all,
            ..MessageExtras::default()
        });
        let record = MessageRecord {
            id: msg_id.clone(),
            account_jid: self.account_jid.clone(),
            conversation_jid: to_bare.clone(),
            stanza_id: None,
            origin_id: Some(msg_id),
            sender_jid: if let Some(ref nick) = own_nick {
                format!("{to_bare}/{nick}")
            } else {
                self.account_jid.clone()
            },
            sender_nick: own_nick,
            occupant_id: own_occ_id,
            outgoing: true,
            body: local_body,
            timestamp_ms: ts_ms,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: reply_to.as_ref().map(|r| r.id.clone()),
            reply_to_sender: reply_to.and_then(|r| r.to),
            attachments,
            reactions: Vec::new(),
            security,
            delivery_state: DeliveryState::Sent,
            raw_xml,
            extras,
        };

        self.store.upsert_message(&record).await?;
        let updated_conv = self
            .update_conversation_last_message(&to_bare, kind, &record, false)
            .await?;

        self.events.emit(CoreEvent::MessageSent {
            account_jid: self.account_jid.clone(),
            message: strip_raw_xml_for_event(record.clone()),
        });
        self.events.emit(CoreEvent::ConversationUpdated {
            account_jid: self.account_jid.clone(),
            conversation: self.enrich_conversation(updated_conv),
        });
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    async fn edit_message_internal(
        &mut self,
        to: &str,
        target_id: &str,
        new_body: &str,
        is_groupchat: bool,
        encrypt: bool,
        attachments: Vec<AttachmentRecord>,
        references: Vec<MessageReferenceRecord>,
        forwarded: Option<ForwardedCopyRecord>,
    ) -> CoreResult<Option<MessageRecord>> {
        let to_bare = canonical_bare_jid(to);
        let edit_id = next_id("edit");

        let target_msg = match self
            .store
            .get_message_in_conversation(&to_bare, target_id)
            .await?
        {
            Some(m) => Some(m),
            None => match self.resolve_message_id(&to_bare, target_id).await? {
                Some(local_id) => {
                    self.store
                        .get_message_in_conversation(&to_bare, &local_id)
                        .await?
                }
                None => None,
            },
        };

        if let Some(ref target_rec) = target_msg {
            if !target_rec.outgoing {
                return Err(CoreError::InvalidArgument(
                    "cannot edit another user's message".into(),
                ));
            }
            if target_rec.retracted {
                return Err(CoreError::InvalidArgument(
                    "cannot edit a retracted message".into(),
                ));
            }
        }

        let target_is_whisper = is_groupchat
            && target_msg
                .as_ref()
                .is_some_and(message_record_is_muc_whisper);
        let whisper_peer_nick = if target_is_whisper {
            if encrypt {
                return Err(CoreError::InvalidArgument(
                    "MUC whispers do not support OpenPGP encryption".into(),
                ));
            }
            let target_rec = target_msg.as_ref().expect("checked is_some_and");
            Some(self.resolve_live_whisper_counterpart_nick(&to_bare, target_rec)?)
        } else {
            None
        };

        if !encrypt {
            if let Some(conv) = self.store.get_conversation(&to_bare).await? {
                if conv.room_require_openpgp {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send plaintext edit in an OpenPGP-required room".into(),
                    ));
                }
            }
            if self
                .openpgp
                .trust_records()
                .pqc_peers_map()
                .contains_key(&to_bare)
            {
                return Err(CoreError::EncryptionRequired(
                    "cannot send plaintext edit to a PQC-pinned peer".into(),
                ));
            }
            if let Some(ref existing) = target_msg {
                if existing
                    .security
                    .as_ref()
                    .is_some_and(|s| s.trust != MessageTrust::Plaintext)
                {
                    return Err(CoreError::EncryptionRequired(
                        "cannot send plaintext edit for an encrypted message".into(),
                    ));
                }
            }
            if attachments.iter().any(attachment_has_encryption) {
                return Err(CoreError::EncryptionRequired(
                    "cannot send encrypted aesgcm:// attachment or thumbnail in a plaintext edit"
                        .into(),
                ));
            }
            if forwarded.as_ref().is_some_and(|f| f.from_encrypted) {
                return Err(CoreError::EncryptionRequired(
                    "cannot forward an encrypted message in a plaintext edit".into(),
                ));
            }
        } else if is_groupchat
            && self
                .store
                .get_conversation(&to_bare)
                .await?
                .is_some_and(|c| c.room_require_openpgp)
            && attachments
                .iter()
                .any(|att| !attachment_is_fully_encrypted(att))
        {
            return Err(CoreError::EncryptionRequired(
                "OpenPGP rooms require encrypted aesgcm:// attachments and thumbnails".into(),
            ));
        }

        let wire_target_id = target_msg
            .as_ref()
            .and_then(|m| m.origin_id.as_deref())
            .filter(|s| !s.is_empty())
            .or_else(|| target_msg.as_ref().map(|m| m.id.as_str()))
            .unwrap_or(target_id);

        let (local_body, wire_body, att_fallbacks) =
            format_body_with_attachments(new_body, &attachments);
        let wire_references: Vec<MessageReference> = references
            .iter()
            .map(reference_record_to_xmpp)
            .collect();
        let wire_forwarded = forwarded.as_ref().map(forwarded_record_to_xmpp);

        let stanza = if encrypt {
            let replace_el = Element::builder("replace", ns::MESSAGE_CORRECT)
                .attr(nc("id"), wire_target_id)
                .build();
            let mut children = vec![build_ox_body_element(&wire_body), replace_el];
            for fb in &att_fallbacks {
                children.push(build_fallback_element(fb));
            }
            for att in &attachments {
                let fa = attachment_record_to_file_attachment(att);
                children.push(build_sfs_element(&fa));
                children.push(build_oob_element(&FileAttachment {
                    url: att.aesgcm_url.clone().unwrap_or_else(|| att.url.clone()),
                    encryption: None,
                    ..fa.clone()
                }));
                children.push(build_file_metadata_element(&fa));
            }
            if let Some(ref fwd) = wire_forwarded {
                children.push(build_forwarded_copy(fwd));
            }
            for r in &wire_references {
                children.push(build_reference_element(r));
            }
            let (enc_recipients, envelope_to) = self
                .resolve_encryption_recipients(&to_bare, is_groupchat)
                .await?;
            let encrypted = self
                .openpgp
                .encrypt_ox_message_with_addressees(
                    &enc_recipients,
                    &envelope_to,
                    &children,
                    false,
                    self.store.as_ref(),
                )
                .await?;
            if is_groupchat {
                build_ox_groupchat_message(&to_bare, &edit_id, &encrypted.raw_bytes)
            } else {
                build_ox_message(&to_bare, &edit_id, &encrypted.raw_bytes)
            }
        } else {
            let (wire_to, wire_type) = if let Some(ref peer_nick) = whisper_peer_nick {
                (format!("{to_bare}/{peer_nick}"), MessageType::Chat)
            } else if is_groupchat {
                (to_bare.clone(), MessageType::Groupchat)
            } else {
                (to_bare.clone(), MessageType::Chat)
            };
            let primary_attachment = attachments
                .first()
                .map(attachment_record_to_file_attachment);
            let mut stanza = build_message(&ChatMessage {
                id: Some(edit_id.clone()),
                to: Some(wire_to),
                msg_type: wire_type,
                body: Some(wire_body),
                origin_id: Some(edit_id.clone()),
                update: Some(MessageUpdate::Edit {
                    target_id: wire_target_id.to_owned(),
                }),
                fallbacks: att_fallbacks,
                attachment: primary_attachment,
                forwarded_copy: wire_forwarded,
                references: wire_references,
                has_muc_user: target_is_whisper,
                hint_store: !target_is_whisper,
                hint_no_store: target_is_whisper,
                ..ChatMessage::default()
            });
            for (idx, att) in attachments.iter().enumerate() {
                let fa = attachment_record_to_file_attachment(att);
                if idx > 0 {
                    stanza.append_child(build_sfs_element(&fa));
                    stanza.append_child(build_oob_element(&fa));
                }
                stanza.append_child(build_file_metadata_element(&fa));
            }
            stanza
        };

        self.require_client_mut()?.send_stanza(stanza).await?;

        let ts = now_ms();
        if let Some(mut updated) = target_msg {
            let extras = updated.extras.get_or_insert_with(MessageExtras::default);
            if extras.original_body.is_none() {
                extras.original_body = Some(updated.body.clone());
            }
            if !extras.correction_stanza_ids.contains(&edit_id) {
                extras.correction_stanza_ids.push(edit_id);
            }
            if !references.is_empty() {
                extras.references = references;
            }
            if forwarded.is_some() {
                extras.forwarded = forwarded;
            }
            updated.body = local_body;
            updated.edited_at_ms = Some(ts);
            if !attachments.is_empty() {
                updated.attachments = attachments;
            }
            self.store.upsert_message(&updated).await?;
            self.refresh_conversation_preview_if_latest(&updated).await?;
            self.events.emit(CoreEvent::MessageUpdated {
                account_jid: self.account_jid.clone(),
                conversation_jid: updated.conversation_jid.clone(),
                message: strip_raw_xml_for_event(updated.clone()),
            });
            return Ok(Some(updated));
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_mam_internal_counted(
        &mut self,
        archive_jid: Option<String>,
        with: Option<String>,
        start: Option<String>,
        end: Option<String>,
        before: Option<String>,
        after: Option<String>,
        max: Option<u32>,
    ) -> CoreResult<(yakyu_xmpp::stanza::mam::MamFin, usize)> {
        self.fetch_mam_internal_with_timeout_counted(
            archive_jid,
            with,
            start,
            end,
            before,
            after,
            max,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_mam_internal_with_timeout(
        &mut self,
        archive_jid: Option<String>,
        with: Option<String>,
        start: Option<String>,
        end: Option<String>,
        before: Option<String>,
        after: Option<String>,
        max: Option<u32>,
        timeout_ms: Option<u64>,
    ) -> CoreResult<yakyu_xmpp::stanza::mam::MamFin> {
        self.fetch_mam_internal_with_timeout_counted(
            archive_jid,
            with,
            start,
            end,
            before,
            after,
            max,
            timeout_ms,
        )
        .await
        .map(|(fin, _)| fin)
    }

    #[allow(clippy::too_many_arguments)]
    async fn fetch_mam_internal_with_timeout_counted(
        &mut self,
        archive_jid: Option<String>,
        with: Option<String>,
        start: Option<String>,
        end: Option<String>,
        before: Option<String>,
        after: Option<String>,
        max: Option<u32>,
        timeout_ms: Option<u64>,
    ) -> CoreResult<(yakyu_xmpp::stanza::mam::MamFin, usize)> {
        let target_archive = archive_jid
            .as_deref()
            .map(canonical_bare_jid)
            .unwrap_or_else(|| self.account_jid.clone());
        let is_unfiltered = with.is_none() && start.is_none() && end.is_none();
        let is_backward_page = before.as_deref().is_some_and(|b| !b.is_empty());
        let rsm = if before.is_some() || after.is_some() || max.is_some() {
            Some(RsmRequest {
                max,
                before,
                after,
                index: None,
            })
        } else {
            None
        };
        let canonical_to = archive_jid
            .as_deref()
            .map(canonical_bare_jid)
            .filter(|s| !s.is_empty());
        let query = MamQuery {
            to: canonical_to,
            iq_id: None,
            query_id: None,
            with,
            start,
            end,
            fulltext: None,
            rsm,
        };
        let (iq, _iq_id, query_id) = build_mam_query_iq(&query);
        self.active_mam_queries.insert(
            query_id.clone(),
            ActiveMamQuery {
                archive_jid: target_archive.clone(),
                stored_message_count: 0,
            },
        );
        let reply_res = match timeout_ms {
            Some(ms) => self.require_client_mut()?.send_iq_with_timeout(iq, ms).await,
            None => self.require_client_mut()?.send_iq(iq).await,
        };
        let reply = match reply_res {
            Ok(r) => r,
            Err(err) => {
                let _ = self.drain_buffered_events().await;
                self.active_mam_queries.remove(&query_id);
                return Err(CoreError::Xmpp(err));
            }
        };
        let fin_res = parse_mam_fin(&reply);

        // Always drain any MamResult / stanza events buffered while awaiting the MAM `<fin>` IQ
        // (even if `<fin>` parsing fails) so streamed messages are never stranded in the buffer.
        self.drain_buffered_events().await?;
        let received_count = self
            .active_mam_queries
            .remove(&query_id)
            .map(|entry| entry.stored_message_count)
            .unwrap_or(0);
        let fin = fin_res?;

        // Update MAM cursor watermark ONLY for unfiltered archive queries, preserving directionality:
        // backward pagination (`before` non-empty) updates `oldest_id` ONLY and NEVER overwrites `newest_id`!
        if is_unfiltered {
            let existing = self.store.get_mam_cursor(&target_archive).await?;
            let (oldest_id, newest_id, complete) = if is_backward_page {
                (
                    fin.rsm
                        .first
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|c| c.oldest_id.clone())),
                    existing.as_ref().and_then(|c| c.newest_id.clone()),
                    existing.as_ref().map(|c| c.complete).unwrap_or(false) || fin.complete,
                )
            } else {
                (
                    existing
                        .as_ref()
                        .and_then(|c| c.oldest_id.clone())
                        .or_else(|| fin.rsm.first.clone()),
                    fin.rsm
                        .last
                        .clone()
                        .or_else(|| existing.as_ref().and_then(|c| c.newest_id.clone())),
                    fin.complete,
                )
            };
            let cursor = MamCursorRecord {
                account_jid: self.account_jid.clone(),
                archive_jid: target_archive.clone(),
                oldest_id,
                newest_id: newest_id.clone(),
                complete,
                updated_at_ms: now_ms(),
            };
            self.store.put_mam_cursor(&cursor).await?;
            if target_archive == self.account_jid && !is_backward_page {
                self.live_mam_newest_id = newest_id;
                self.mam_cursor_dirty = false;
            }
        }
        Ok((fin, received_count))
    }

    /// Re-attempt OpenPGP decryption & trust classification across ALL locally persisted
    /// encrypted messages (paginated with keyset cursor — no 500-message cap) whose keys or
    /// trust decisions have changed since initial delivery/MAM sync.
    ///
    /// - Re-decrypts `Rejected` and `Untrusted` rows from `raw_xml` (dispatches decrypted
    ///   `Edit`/`Retract`/`Reactions` updates and deletes their placeholder row).
    /// - Re-evaluates trust standing in O(1) on already-decrypted rows carrying a signer
    ///   fingerprint (`Tofu`, `Verified`, `Untrusted`) after `SetKeyTrust`, `SyncVerifications`,
    ///   or `ImportLegacyTrustState`.
    /// - Preserves original MAM `<delay>` timestamps and only refreshes `conv.last_message_preview`
    ///   when `conv.last_message_id == Some(existing.id)`.
    pub async fn redecrypt_pending_messages(&mut self) -> CoreResult<usize> {
        self.redecrypt_pending_messages_scoped(None, true).await
    }

    async fn redecrypt_pending_messages_scoped(
        &mut self,
        peer_filter: Option<&str>,
        reevaluate_verified: bool,
    ) -> CoreResult<usize> {
        let res = Box::pin(self.redecrypt_pending_messages_inner(peer_filter, reevaluate_verified))
            .await;
        self.emit_openpgp_status_if_pqc_pins_changed();
        res
    }

    async fn redecrypt_pending_messages_inner(
        &mut self,
        peer_filter: Option<&str>,
        reevaluate_verified: bool,
    ) -> CoreResult<usize> {
        let status = self.openpgp.account_status();
        if !status.has_key || status.is_locked {
            return Ok(0);
        }

        let mut upgraded_count = 0usize;

        // Fast indexed path: when we only need to retry pending/unverified OX messages (not
        // re-evaluate trust on already-verified rows), query ONLY pending rows via the partial
        // SQLite index (`idx_messages_pending_ox`) instead of scanning 100% of message history!
        let all_convs = self.store.list_conversations().await?;
        let mut work_iter: Vec<(ConversationRecord, Option<Vec<MessageRecord>>)> =
            if !reevaluate_verified {
                let pending = self.store.list_pending_openpgp_messages(None).await?;
                let mut conv_records: BTreeMap<String, ConversationRecord> = all_convs
                    .into_iter()
                    .map(|c| (c.jid.clone(), c))
                    .collect();
                let mut by_conv: BTreeMap<String, Vec<MessageRecord>> = BTreeMap::new();
                for msg in pending {
                    if !conv_records.contains_key(&msg.conversation_jid) {
                        conv_records.insert(
                            msg.conversation_jid.clone(),
                            ConversationRecord {
                                account_jid: self.account_jid.clone(),
                                jid: msg.conversation_jid.clone(),
                                kind: ConversationKind::Chat,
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
                        );
                    }
                    if let Some(target_peer) = peer_filter {
                        let kind = conv_records
                            .get(&msg.conversation_jid)
                            .map(|c| c.kind)
                            .unwrap_or(ConversationKind::Chat);
                        if kind != ConversationKind::Groupchat && msg.conversation_jid != target_peer
                        {
                            continue;
                        }
                    }
                    by_conv
                        .entry(msg.conversation_jid.clone())
                        .or_default()
                        .push(msg);
                }
                by_conv
                    .into_iter()
                    .filter_map(|(jid, msgs)| conv_records.remove(&jid).map(|c| (c, Some(msgs))))
                    .collect()
            } else {
                all_convs.into_iter().map(|c| (c, None)).collect()
            };

        struct DeferredOxUpdate {
            existing_id: String,
            timestamp_ms: i64,
            archive_kv_key: String,
            was_from_archive: bool,
            update: MessageUpdate,
            new_body: String,
            new_attachments: Vec<AttachmentRecord>,
            inner_refs: Vec<MessageReferenceRecord>,
            inner_fwd: Option<ForwardedCopyRecord>,
            correction_id: Option<String>,
            is_groupchat: bool,
            incoming_is_whisper: bool,
            incoming_is_outgoing_whisper: bool,
            from_full: String,
            from_bare: String,
            to_full: String,
            occupant_id: Option<String>,
            muc_sender_jid: Option<String>,
            sender_identity: String,
            signer_fp: Option<String>,
            sender_for_verify: String,
        }

        for (conv, preloaded_msgs) in work_iter.drain(..) {
            if let Some(target_peer) = peer_filter {
                if conv.kind != ConversationKind::Groupchat && conv.jid != target_peer {
                    continue;
                }
            }
            let mut deferred_updates: Vec<DeferredOxUpdate> = Vec::new();
            let mut before_ts: Option<i64> = None;
            let mut before_id: Option<String> = None;
            let mut preloaded = preloaded_msgs;
            const PAGE_SIZE: usize = 500;

            loop {
                let (msgs, is_preloaded_batch) = if let Some(batch) = preloaded.take() {
                    (batch, true)
                } else {
                    (
                        self.store
                            .list_messages(&MessagePageQuery {
                                conversation_jid: conv.jid.clone(),
                                before_timestamp_ms: before_ts,
                                before_id: before_id.clone(),
                                limit: PAGE_SIZE,
                            })
                            .await?,
                        false,
                    )
                };
                if msgs.is_empty() {
                    break;
                }
                let page_len = msgs.len();
                let next_cursor = msgs.first().map(|m| (m.timestamp_ms, m.id.clone()));

                let archive_keys: Vec<String> = msgs
                    .iter()
                    .filter(|m| {
                        !m.retracted
                            && m.security.as_ref().is_some_and(|s| {
                                s.protocol_id == "openpgp"
                                    && (s.trust == MessageTrust::Rejected
                                        || (s.trust == MessageTrust::Untrusted
                                            && s.fingerprint.is_none()))
                            })
                    })
                    .map(|m| format!("{}\0{}", conv.jid, m.id))
                    .collect();
                let mut archive_kv_map: BTreeMap<String, Vec<u8>> = if archive_keys.is_empty() {
                    BTreeMap::new()
                } else {
                    self.store
                        .get_kv_many(KV_NS_ARCHIVED_OX_MESSAGES, &archive_keys)
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .collect()
                };

                for mut existing in msgs {
                    if existing.retracted {
                        continue;
                    }
                    let Some(ref sec) = existing.security else {
                        continue;
                    };
                    if sec.protocol_id != "openpgp" || sec.trust == MessageTrust::Plaintext {
                        continue;
                    }

                    // Never silently clear live PQC downgrade warnings or outer-signature warnings,
                    // and never retry permanent cryptographic rejections (stale/replayed `<time/>`,
                    // addressee reflection, unsigned, or forged inner signatures).
                    if sec.notes.iter().any(|n| {
                        n == PQC_DOWNGRADE_NOTE || n == yakyu_openpgp::OUTER_SIGNATURE_NOTE
                    }) {
                        continue;
                    }
                    let needs_full_decrypt = sec.trust == MessageTrust::Rejected
                        || (sec.trust == MessageTrust::Untrusted && sec.fingerprint.is_none());
                    let is_permanent_rejection = sec.trust == MessageTrust::Rejected
                        && is_permanent_ox_rejection_notes(&sec.notes);
                    let maybe_poisoned_timestamp = is_permanent_rejection
                        && existing.raw_xml.is_some()
                        && sec
                            .notes
                            .iter()
                            .any(|n| n.contains("off the recorded timestamp"));
                    if is_permanent_rejection && !maybe_poisoned_timestamp {
                        continue;
                    }

                    let archive_kv_key = format!("{}\0{}", conv.jid, existing.id);
                    let archive_kv_raw = if needs_full_decrypt {
                        archive_kv_map.remove(&archive_kv_key)
                    } else {
                        None
                    };
                    let is_self_healable_poisoned_timestamp = maybe_poisoned_timestamp
                        && (archive_kv_raw.is_some()
                            || conv.kind == ConversationKind::Groupchat);
                    if is_permanent_rejection && !is_self_healable_poisoned_timestamp {
                        continue;
                    }

                    // Fast O(1) trust re-evaluation for already-decrypted messages carrying a
                    // verified signer fingerprint (e.g. Tofu -> Verified, Verified -> Untrusted,
                    // or user-distrusted Untrusted -> Verified after SetKeyTrust / SyncVerifications).
                    if !needs_full_decrypt {
                        if !reevaluate_verified {
                            continue;
                        }
                        if let Some(ref signer_fp) = sec.fingerprint {
                            let is_groupchat = conv.kind == ConversationKind::Groupchat;
                            let sender_for_trust = if is_groupchat {
                                let nick = existing
                                    .sender_nick
                                    .as_deref()
                                    .or_else(|| jid_resource(&existing.sender_jid))
                                    .unwrap_or("");
                                self.muc_occupants
                                    .get(&conv.jid)
                                    .and_then(|m| m.get(nick))
                                    .and_then(|o| o.real_jid.as_deref().map(canonical_bare_jid))
                                    .or_else(|| {
                                        existing
                                            .raw_xml
                                            .as_deref()
                                            .and_then(|xml| xml.parse::<Element>().ok())
                                            .and_then(|el| parse_message(&el).ok())
                                            .and_then(|m| m.muc_sender_jid)
                                            .map(|j| canonical_bare_jid(&j))
                                    })
                                    .unwrap_or_else(|| canonical_bare_jid(&existing.sender_jid))
                            } else {
                                canonical_bare_jid(&existing.sender_jid)
                            };
                            if let Some(target_peer) = peer_filter {
                                if sender_for_trust != target_peer {
                                    continue;
                                }
                            }
                            let (new_trust, new_notes) = self
                                .openpgp
                                .trust_for_verified_signer(&sender_for_trust, signer_fp);
                            if new_trust != sec.trust || new_notes != sec.notes {
                                if let Some(ref mut s) = existing.security {
                                    s.trust = new_trust;
                                    s.notes = new_notes;
                                }
                                self.store.upsert_message(&existing).await?;
                                self.events.emit(CoreEvent::MessageUpdated {
                                    account_jid: self.account_jid.clone(),
                                    conversation_jid: conv.jid.clone(),
                                    message: strip_raw_xml_for_event(existing),
                                });
                                upgraded_count += 1;
                            }
                        }
                        continue;
                    }

                    let Some(ref raw_xml) = existing.raw_xml else {
                        continue;
                    };
                    let Ok(raw_el) = raw_xml.parse::<Element>() else {
                        continue;
                    };
                    let Ok(msg) = parse_message(&raw_el) else {
                        continue;
                    };
                    let Some(ref ox_bytes) = msg.openpgp_payload else {
                        continue;
                    };

                    let is_groupchat = conv.kind == ConversationKind::Groupchat
                        || msg.msg_type == MessageType::Groupchat;
                    let from_full = msg.from.clone().unwrap_or_else(|| existing.sender_jid.clone());
                    let to_full = msg.to.clone().unwrap_or_else(|| conv.jid.clone());
                    let from_bare = canonical_bare_jid(&from_full);
                    let to_bare = canonical_bare_jid(&to_full);
                    let is_carbon_sent = msg.carbon == Some(CarbonDirection::Sent);

                    let expected_addressees: Vec<&str> = if is_groupchat {
                        vec![conv.jid.as_str()]
                    } else if is_carbon_sent || from_bare == self.account_jid {
                        vec![to_bare.as_str()]
                    } else {
                        vec![self.account_jid.as_str()]
                    };

                    let sender_for_verify = if is_groupchat {
                        msg.muc_sender_jid
                            .as_deref()
                            .map(canonical_bare_jid)
                            .or_else(|| {
                                let nick = jid_resource(&from_full).unwrap_or("");
                                self.muc_occupants
                                    .get(&conv.jid)
                                    .and_then(|m| m.get(nick))
                                    .and_then(|o| o.real_jid.as_deref().map(canonical_bare_jid))
                            })
                            .unwrap_or_else(|| from_bare.clone())
                    } else {
                        from_bare.clone()
                    };
                    if let Some(target_peer) = peer_filter {
                        if sender_for_verify != target_peer {
                            continue;
                        }
                    }

                    let (was_from_archive, retry_archive_ts) = match archive_kv_raw.as_deref() {
                        Some(b"none") => (true, None),
                        Some(b"1") => (true, DateTime::from_timestamp_millis(existing.timestamp_ms)),
                        Some(bytes) => {
                            let parsed_ts = std::str::from_utf8(bytes)
                                .ok()
                                .and_then(|s| s.trim().parse::<i64>().ok())
                                .and_then(DateTime::from_timestamp_millis);
                            (true, parsed_ts)
                        }
                        None if is_groupchat && msg.delay_stamp.is_some() => {
                            let parsed = msg
                                .delay_stamp
                                .as_deref()
                                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                                .map(|dt| dt.with_timezone(&Utc));
                            (true, parsed)
                        }
                        None => (false, DateTime::from_timestamp_millis(existing.timestamp_ms)),
                    };

                    let val_ctx = SigncryptValidationContext {
                        from_retry: true,
                        from_archive: was_from_archive,
                        archive_timestamp: retry_archive_ts,
                    };

                    match self
                        .openpgp
                        .decrypt_ox_message_with_addressees(
                            &sender_for_verify,
                            &expected_addressees,
                            ox_bytes,
                            &val_ctx,
                            self.store.as_ref(),
                        )
                        .await
                    {
                        Ok(dec) => {
                        let filtered_children: Vec<Element> = dec
                            .children
                            .iter()
                            .filter(|el| is_allowed_ox_payload_child(el))
                            .cloned()
                            .collect();
                        let mut synth = Element::builder("message", ns::JABBER_CLIENT)
                            .attr(nc("type"), msg.msg_type.as_str());
                        for child in &filtered_children {
                            synth = synth.append(child.clone());
                        }
                        let mut new_body = String::new();
                        let mut new_reply_fb: Option<String> = None;
                        let mut inner_update: Option<MessageUpdate> = None;
                        let mut inner_refs: Vec<MessageReferenceRecord> = Vec::new();
                        let mut inner_fwd: Option<ForwardedCopyRecord> = None;
                        let new_attachments =
                            extract_attachments_from_elements(&filtered_children);
                        if let Ok(inner) = parse_message(&synth.build()) {
                            inner_update = inner.update;
                            if let Some(b) = inner.body {
                                let (stripped, rep_fb) =
                                    strip_xep0428_fallbacks_with_reply(&b, &inner.fallbacks);
                                new_body =
                                    strip_redundant_attachment_url(&stripped, &new_attachments);
                                new_reply_fb = rep_fb;
                            }
                            if let Some(reply) = inner.reply {
                                existing.reply_to_id = Some(reply.id);
                                existing.reply_to_sender = reply.to;
                            }
                            inner_refs = inner
                                .references
                                .iter()
                                .map(xmpp_reference_to_record)
                                .collect();
                            inner_fwd = inner.forwarded_copy.as_ref().map(xmpp_forwarded_to_record);
                        }

                        // If the previously undecryptable placeholder was actually an authenticated
                        // inner `<payload/>` Edit, Retract, or Reactions update, apply it and delete
                        // the placeholder ONLY when the decrypted OX signature is cryptographically
                        // verified & trusted! Never apply unauthenticated outer cleartext mutations.
                        let effective_update = inner_update;
                        let dec_is_verified_encrypted = dec.signature_verified
                            && matches!(
                                dec.security.trust,
                                MessageTrust::Verified | MessageTrust::Tofu
                            );
                        if let Some(upd) = effective_update {
                            if !matches!(upd, MessageUpdate::RetractedTombstone { .. }) {
                                if !dec_is_verified_encrypted {
                                    tracing::warn!(
                                        "rejecting unverified/untrusted OX message update during redecrypt in '{}' (trust={:?}, verified={})",
                                        conv.jid,
                                        dec.security.trust,
                                        dec.signature_verified
                                    );
                                    continue;
                                }
                                let incoming_is_whisper =
                                    is_groupchat && msg.msg_type != MessageType::Groupchat;
                                let incoming_is_outgoing_whisper = incoming_is_whisper
                                    && (is_carbon_sent || from_bare == self.account_jid);
                                let sender_identity = if is_groupchat {
                                    if incoming_is_outgoing_whisper {
                                        self.own_reaction_sender_id(&conv.jid, true)
                                    } else {
                                        msg.occupant_id
                                            .clone()
                                            .or_else(|| jid_resource(&from_full).map(str::to_owned))
                                            .unwrap_or_else(|| from_full.clone())
                                    }
                                } else {
                                    from_bare.clone()
                                };
                                // Defer applying verified edits/reactions/retractions until Pass 2
                                // (after ALL regular messages in this conversation have been
                                // decrypted and persisted with their verified signer fingerprints).
                                // This prevents same-second MAM timestamps or reverse pagination
                                // order from applying an edit before its target message is unlocked.
                                deferred_updates.push(DeferredOxUpdate {
                                    existing_id: existing.id.clone(),
                                    timestamp_ms: existing.timestamp_ms,
                                    archive_kv_key,
                                    was_from_archive,
                                    update: upd,
                                    new_body,
                                    new_attachments,
                                    inner_refs,
                                    inner_fwd,
                                    correction_id: msg.id.or(msg.origin_id),
                                    is_groupchat,
                                    incoming_is_whisper,
                                    incoming_is_outgoing_whisper,
                                    from_full,
                                    from_bare,
                                    to_full,
                                    occupant_id: msg.occupant_id,
                                    muc_sender_jid: msg.muc_sender_jid,
                                    sender_identity,
                                    signer_fp: dec.security.fingerprint,
                                    sender_for_verify,
                                });
                                continue;
                            }
                        }

                        let was_rejected = existing
                            .security
                            .as_ref()
                            .is_some_and(|s| s.trust == MessageTrust::Rejected);
                        let preserve_edited_body =
                            !was_rejected && existing.edited_at_ms.is_some();
                        let security_changed = existing.security.as_ref() != Some(&dec.security);
                        let body_changed =
                            !preserve_edited_body && (was_rejected || existing.body != new_body);
                        let att_changed = was_rejected || existing.attachments != new_attachments;

                        if !security_changed && !body_changed && !att_changed {
                            continue;
                        }

                        if !preserve_edited_body {
                            existing.body = new_body;
                        }
                        existing.attachments = new_attachments;
                        if new_reply_fb.is_some() || !inner_refs.is_empty() || inner_fwd.is_some() {
                            let ex = existing.extras.get_or_insert_with(MessageExtras::default);
                            if new_reply_fb.is_some() {
                                ex.reply_to_fallback_body = new_reply_fb;
                            }
                            if !inner_refs.is_empty() {
                                ex.references = inner_refs;
                            }
                            if inner_fwd.is_some() {
                                ex.forwarded = inner_fwd;
                            }
                        }
                        let upgraded_to_trusted = matches!(
                            dec.security.trust,
                            MessageTrust::Verified | MessageTrust::Tofu
                        );
                        existing.security = Some(dec.security);
                        // Preserve `existing.timestamp_ms` (from MAM `<delay>` or initial arrival)
                        // rather than clobbering it with `dec.envelope_timestamp`.

                        self.store.upsert_message(&existing).await?;
                        if was_from_archive && upgraded_to_trusted {
                            let _ = self
                                .store
                                .delete_kv(KV_NS_ARCHIVED_OX_MESSAGES, &archive_kv_key)
                                .await;
                        }
                        self.refresh_conversation_preview_if_latest(&existing).await?;
                        self.events.emit(CoreEvent::MessageUpdated {
                            account_jid: self.account_jid.clone(),
                            conversation_jid: conv.jid.clone(),
                            message: strip_raw_xml_for_event(existing),
                        });
                        upgraded_count += 1;
                        }
                        Err(err) => {
                            if is_permanent_ox_rejection(&err) {
                                existing.body =
                                    "[Encrypted OpenPGP message could not be decrypted]".into();
                                existing.attachments.clear();
                                existing.reply_to_id = None;
                                existing.reply_to_sender = None;
                                existing.raw_xml = None;
                                existing.security = Some(MessageSecurity {
                                    protocol_id: "openpgp".into(),
                                    trust: MessageTrust::Rejected,
                                    fingerprint: None,
                                    notes: vec![err.to_string()],
                                    decrypted_with_pqc: false,
                                });
                                self.store.upsert_message(&existing).await?;
                                self.refresh_conversation_preview_if_latest(&existing)
                                    .await?;
                                if was_from_archive {
                                    let _ = self
                                        .store
                                        .delete_kv(KV_NS_ARCHIVED_OX_MESSAGES, &archive_kv_key)
                                        .await;
                                }
                                self.events.emit(CoreEvent::MessageUpdated {
                                    account_jid: self.account_jid.clone(),
                                    conversation_jid: conv.jid.clone(),
                                    message: existing,
                                });
                            }
                        }
                    }
                }

                if is_preloaded_batch || page_len < PAGE_SIZE {
                    break;
                }
                if let Some((ts, id)) = next_cursor {
                    before_ts = Some(ts);
                    before_id = Some(id);
                } else {
                    break;
                }
            }

            // Pass 2: apply deferred verified encrypted edits, reactions, and retractions
            // chronologically now that every regular target message in `conv` is decrypted.
            deferred_updates.sort_by(|a, b| {
                a.timestamp_ms
                    .cmp(&b.timestamp_ms)
                    .then_with(|| a.existing_id.cmp(&b.existing_id))
            });
            for item in deferred_updates {
                let sender_ctx = MutationSenderContext {
                    is_room_message: item.is_groupchat,
                    is_whisper: item.incoming_is_whisper,
                    is_outgoing_whisper: item.incoming_is_outgoing_whisper,
                    from_full: &item.from_full,
                    from_bare: &item.from_bare,
                    to_full: &item.to_full,
                    occupant_id: item.occupant_id.as_deref(),
                    muc_sender_jid: item.muc_sender_jid.as_deref(),
                    own_account_jid: &self.account_jid,
                    own_muc_nick: self.muc_nicks.get(&conv.jid).map(String::as_str),
                };
                let incoming_ox_signer = item
                    .signer_fp
                    .as_deref()
                    .map(|fp| (fp, item.sender_for_verify.as_str()));
                let _ = self
                    .apply_authorized_message_update(
                        &conv.jid,
                        &item.update,
                        Some(item.new_body.as_str()),
                        &item.new_attachments,
                        &item.inner_refs,
                        item.inner_fwd.as_ref(),
                        item.correction_id.as_deref(),
                        item.timestamp_ms,
                        &sender_ctx,
                        &item.sender_identity,
                        true,
                        incoming_ox_signer,
                    )
                    .await;
                let _ = self
                    .store
                    .delete_message_in_conversation(&conv.jid, &item.existing_id)
                    .await;
                if item.was_from_archive {
                    let _ = self
                        .store
                        .delete_kv(KV_NS_ARCHIVED_OX_MESSAGES, &item.archive_kv_key)
                        .await;
                }
                self.events.emit(CoreEvent::MessageDeleted {
                    account_jid: self.account_jid.clone(),
                    conversation_jid: conv.jid.clone(),
                    message_id: item.existing_id.clone(),
                });
                self.repair_conversation_last_message_if_deleted(&conv.jid, &item.existing_id)
                    .await?;
                upgraded_count += 1;
            }
        }

        // Also replay any authenticated OX message mutations (edit/retract/reactions) that arrived
        // during archive sync before the peer's public key was discovered or trusted. Storing them
        // in `KV_NS_PENDING_OX_UPDATES` keeps them completely out of the user-visible `messages`
        // table so failed/untrusted updates never leak phantom error bubbles.
        if let Ok(pending_updates) = self
            .store
            .list_kv_prefix(KV_NS_PENDING_OX_UPDATES, "")
            .await
        {
            for (kv_key, kv_bytes) in pending_updates {
                let Ok(val) = serde_json::from_slice::<Value>(&kv_bytes) else {
                    let _ = self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                    continue;
                };
                let (Some(conv_jid), Some(ts_ms), Some(raw_xml)) = (
                    val.get("conversationJid").and_then(Value::as_str),
                    val.get("timestampMs").and_then(Value::as_i64),
                    val.get("rawXml").and_then(Value::as_str),
                ) else {
                    let _ = self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                    continue;
                };
                let is_groupchat = val
                    .get("isGroupchat")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let Ok(raw_el) = raw_xml.parse::<Element>() else {
                    let _ = self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                    continue;
                };
                let Ok(msg) = parse_message(&raw_el) else {
                    let _ = self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                    continue;
                };
                let Some(ref ox_bytes) = msg.openpgp_payload else {
                    let _ = self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                    continue;
                };

                let from_full = msg.from.clone().unwrap_or_else(|| conv_jid.to_string());
                let to_full = msg.to.clone().unwrap_or_else(|| conv_jid.to_string());
                let from_bare = canonical_bare_jid(&from_full);
                let to_bare = canonical_bare_jid(&to_full);
                let is_carbon_sent = msg.carbon == Some(CarbonDirection::Sent);
                let is_muc_pm = !is_groupchat
                    && (self.joined_mucs.contains(conv_jid)
                        || self.muc_nicks.contains_key(conv_jid)
                        || self.muc_occupants.contains_key(conv_jid)
                        || self
                            .store
                            .get_conversation(conv_jid)
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|c| c.kind == ConversationKind::Groupchat));
                let is_room_message = is_groupchat || is_muc_pm;

                let expected_addressees: Vec<&str> = if is_groupchat {
                    vec![conv_jid]
                } else if is_carbon_sent || from_bare == self.account_jid {
                    vec![to_bare.as_str()]
                } else {
                    vec![self.account_jid.as_str()]
                };

                let sender_for_verify = if is_room_message {
                    msg.muc_sender_jid
                        .as_deref()
                        .map(canonical_bare_jid)
                        .or_else(|| {
                            let nick = jid_resource(&from_full).unwrap_or("");
                            self.muc_occupants
                                .get(conv_jid)
                                .and_then(|m| m.get(nick))
                                .and_then(|o| o.real_jid.as_deref().map(canonical_bare_jid))
                        })
                        .unwrap_or_else(|| from_bare.clone())
                } else {
                    from_bare.clone()
                };

                let val_ctx = SigncryptValidationContext {
                    from_retry: true,
                    from_archive: true,
                    archive_timestamp: DateTime::from_timestamp_millis(ts_ms),
                };
                let queued_at_ms = val
                    .get("queuedAtMs")
                    .and_then(Value::as_i64)
                    .unwrap_or(ts_ms);
                let is_expired = now_ms().saturating_sub(queued_at_ms) > PENDING_OX_UPDATE_TTL_MS;

                match self
                    .openpgp
                    .decrypt_ox_message_with_addressees(
                        &sender_for_verify,
                        &expected_addressees,
                        ox_bytes,
                        &val_ctx,
                        self.store.as_ref(),
                    )
                    .await
                {
                    Ok(dec) => {
                        if dec.signature_status == SignatureStatus::MissingKey {
                            if is_expired {
                                let _ =
                                    self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                            }
                            continue;
                        }
                        let dec_is_verified_encrypted = dec.signature_verified
                            && matches!(
                                dec.security.trust,
                                MessageTrust::Verified | MessageTrust::Tofu
                            );
                        if !dec_is_verified_encrypted {
                            if !dec.signature_verified
                                || dec.security.trust == MessageTrust::Rejected
                                || is_expired
                            {
                                let _ =
                                    self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                            }
                            continue;
                        }

                        let filtered_children: Vec<Element> = dec
                            .children
                            .iter()
                            .filter(|el| is_allowed_ox_payload_child(el))
                            .cloned()
                            .collect();
                        let mut synth = Element::builder("message", ns::JABBER_CLIENT)
                            .attr(nc("type"), msg.msg_type.as_str());
                        for child in &filtered_children {
                            synth = synth.append(child.clone());
                        }
                        let mut should_delete = true;
                        if let Ok(inner) = parse_message(&synth.build()) {
                            if let Some(ref upd) = inner.update {
                                if !matches!(upd, MessageUpdate::RetractedTombstone { .. }) {
                                    let new_attachments =
                                        extract_attachments_from_elements(&filtered_children);
                                    let new_body = inner.body.as_deref().map(|b| {
                                        let (stripped, _) =
                                            strip_xep0428_fallbacks_with_reply(b, &inner.fallbacks);
                                        strip_redundant_attachment_url(&stripped, &new_attachments)
                                    });
                                    let inner_refs: Vec<MessageReferenceRecord> = inner
                                        .references
                                        .iter()
                                        .map(xmpp_reference_to_record)
                                        .collect();
                                    let inner_fwd =
                                        inner.forwarded_copy.as_ref().map(xmpp_forwarded_to_record);
                                    let incoming_is_outgoing_whisper = is_muc_pm
                                        && (is_carbon_sent || from_bare == self.account_jid);
                                    let sender_identity = if is_room_message {
                                        if incoming_is_outgoing_whisper {
                                            self.own_reaction_sender_id(conv_jid, true)
                                        } else {
                                            msg.occupant_id
                                                .clone()
                                                .or_else(|| {
                                                    jid_resource(&from_full).map(str::to_owned)
                                                })
                                                .unwrap_or_else(|| from_full.clone())
                                        }
                                    } else {
                                        from_bare.clone()
                                    };
                                    let sender_ctx = MutationSenderContext {
                                        is_room_message,
                                        is_whisper: is_muc_pm,
                                        is_outgoing_whisper: incoming_is_outgoing_whisper,
                                        from_full: &from_full,
                                        from_bare: &from_bare,
                                        to_full: &to_full,
                                        occupant_id: msg.occupant_id.as_deref(),
                                        muc_sender_jid: msg.muc_sender_jid.as_deref(),
                                        own_account_jid: &self.account_jid,
                                        own_muc_nick: self
                                            .muc_nicks
                                            .get(conv_jid)
                                            .map(String::as_str),
                                    };
                                    let incoming_ox_signer = dec
                                        .security
                                        .fingerprint
                                        .as_deref()
                                        .map(|fp| (fp, sender_for_verify.as_str()));
                                    let correction_id =
                                        msg.id.as_deref().or(msg.origin_id.as_deref());
                                    match self
                                        .apply_authorized_message_update(
                                            conv_jid,
                                            upd,
                                            new_body.as_deref(),
                                            &new_attachments,
                                            &inner_refs,
                                            inner_fwd.as_ref(),
                                            correction_id,
                                            ts_ms,
                                            &sender_ctx,
                                            &sender_identity,
                                            true,
                                            incoming_ox_signer,
                                        )
                                        .await
                                    {
                                        Ok(MessageUpdateOutcome::Applied) => {
                                            upgraded_count += 1;
                                        }
                                        Ok(MessageUpdateOutcome::Rejected) => {}
                                        Ok(MessageUpdateOutcome::TargetNotFound) | Err(_) => {
                                            if !is_expired {
                                                should_delete = false;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if should_delete {
                            let _ = self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                        }
                    }
                    Err(err) => {
                        if is_permanent_ox_rejection(&err) || is_expired {
                            let _ = self.store.delete_kv(KV_NS_PENDING_OX_UPDATES, &kv_key).await;
                        }
                    }
                }
            }
        }

        Ok(upgraded_count)
    }

    async fn handle_mam_result(&mut self, mam: MamResult) -> CoreResult<()> {
        // XEP-0313 §5 / security: reject any MAM `<result>` sent from a full JID carrying a resource
        // (e.g. a MUC occupant PM `room@conf/evil` or sibling resource `me@ex/evil`).
        if let Some(raw_from) = mam.outer_from.as_deref() {
            if jid_resource(raw_from).is_some() {
                tracing::warn!(
                    "dropping spoofed MAM <result> from full JID with resource '{raw_from}'"
                );
                return Ok(());
            }
        }
        // Verify outer bare `from`, active `query_id`, and MUC archive scoping to prevent
        // cross-archive MAM injection from federated MUC servers (XEP-0313 §5).
        let outer_bare = mam.outer_from.as_deref().map(canonical_bare_jid);
        let muc_archive_matches_inner = |room_bare: &str| -> bool {
            mam.message.msg_type == MessageType::Groupchat
                && mam.message.carbon.is_none()
                && mam
                    .message
                    .from
                    .as_deref()
                    .map(canonical_bare_jid)
                    .as_deref()
                    == Some(room_bare)
        };
        if let Some(ref qid) = mam.query_id {
            if let Some(active_query) = self.active_mam_queries.get(qid) {
                let expected_archive = &active_query.archive_jid;
                let sender_ok = match outer_bare.as_deref() {
                    None => expected_archive == &self.account_jid,
                    Some(from_b) => from_b == expected_archive.as_str(),
                };
                let inner_scope_ok = expected_archive == &self.account_jid
                    || muc_archive_matches_inner(expected_archive.as_str());
                if !sender_ok || !inner_scope_ok {
                    tracing::warn!(
                        "dropping spoofed/cross-archive MAM <result> for query '{qid}' from {:?} (expected archive '{expected_archive}', inner from={:?}, type={:?})",
                        mam.outer_from,
                        mam.message.from,
                        mam.message.msg_type
                    );
                    return Ok(());
                }
            } else {
                // Unknown/unsolicited queryid: only accept if outer `from` is absent / own bare JID
                // or a joined MUC room strictly matching the inner groupchat message's room JID.
                let allowed_unsolicited = match outer_bare.as_deref() {
                    None => true,
                    Some(from_b) if from_b == self.account_jid => true,
                    Some(from_b) => {
                        muc_archive_matches_inner(from_b) && self.muc_nicks.contains_key(from_b)
                    }
                };
                if !allowed_unsolicited {
                    tracing::warn!(
                        "dropping unsolicited/spoofed MAM <result> from unauthorized sender {:?}",
                        mam.outer_from
                    );
                    return Ok(());
                }
            }
        } else {
            let allowed_no_qid = match outer_bare.as_deref() {
                None => true,
                Some(from_b) if from_b == self.account_jid => true,
                Some(from_b) => {
                    muc_archive_matches_inner(from_b) && self.muc_nicks.contains_key(from_b)
                }
            };
            if !allowed_no_qid {
                tracing::warn!(
                    "dropping spoofed MAM <result> (no queryid) from unauthorized sender {:?}",
                    mam.outer_from
                );
                return Ok(());
            }
        }

        let archive_ts = mam
            .delay_stamp
            .as_deref()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc));
        Box::pin(self.handle_incoming_message(
            mam.message,
            mam.raw_message,
            true,
            Some(mam.archive_id),
            archive_ts,
            mam.query_id.as_deref(),
        ))
        .await
    }

    async fn handle_incoming_message(
        &mut self,
        mut msg: ChatMessage,
        raw: Element,
        from_archive: bool,
        archive_id: Option<String>,
        archive_timestamp: Option<DateTime<Utc>>,
        active_mam_query_id: Option<&str>,
    ) -> CoreResult<()> {
        // 0a. Handle `<message type='error'>` bounces without storing them as chat messages.
        if msg.msg_type == MessageType::Error {
            let err_info = parse_stanza_error(&raw);
            let is_benign_recipient_unavailable = err_info
                .as_ref()
                .is_some_and(|e| e.condition == "recipient-unavailable");
            let target_id = msg.id.as_deref().or(msg.origin_id.as_deref());
            let err_conv = msg.from.as_deref().map(canonical_bare_jid);
            if !is_benign_recipient_unavailable {
                if let Some(tid) = target_id {
                    let target_msg = match err_conv.as_deref().filter(|s| !s.is_empty()) {
                        Some(c) => self.store.get_message_in_conversation(c, tid).await?,
                        None => self.store.get_message(tid).await?,
                    };
                    if let Some(mut updated) = target_msg {
                        let target_is_whisper = message_record_is_muc_whisper(&updated);
                        let conv_is_room = self.joined_mucs.contains(&updated.conversation_jid)
                            || self.joining_mucs.contains(&updated.conversation_jid)
                            || self.muc_nicks.contains_key(&updated.conversation_jid)
                            || self
                                .store
                                .get_conversation(&updated.conversation_jid)
                                .await
                                .ok()
                                .flatten()
                                .is_some_and(|c| c.kind == ConversationKind::Groupchat);
                        let room_error_source_ok = !conv_is_room
                            || target_is_whisper
                            || msg.from.as_deref().and_then(jid_resource).is_none();
                        if updated.outgoing
                            && updated.delivery_state == DeliveryState::Sent
                            && room_error_source_ok
                        {
                            updated.delivery_state = DeliveryState::Failed;
                            self.store.upsert_message(&updated).await?;
                            self.events.emit(CoreEvent::MessageUpdated {
                                account_jid: self.account_jid.clone(),
                                conversation_jid: updated.conversation_jid.clone(),
                                message: strip_raw_xml_for_event(updated),
                            });
                        }
                    }
                }
            }
            let cond = err_info
                .as_ref()
                .map(|e| e.condition.clone())
                .unwrap_or_else(|| "message-error".into());
            let detail = err_info
                .as_ref()
                .and_then(|e| e.text.clone())
                .unwrap_or_else(|| format!("message delivery error: {cond}"));
            self.events.emit(CoreEvent::Error {
                account_jid: Some(self.account_jid.clone()),
                code: format!("message_error_{cond}"),
                message: detail,
            });
            return Ok(());
        }

        // 0b. XEP-0280 §9 Carbons spoofing protection: outer `from` MUST be absent or our own bare JID (no resource!).
        if msg.carbon.is_some() {
            if let Some(ref outer_from) = msg.carbon_outer_from {
                if jid_resource(outer_from).is_some()
                    || canonical_bare_jid(outer_from) != self.account_jid
                {
                    tracing::warn!(
                        "dropping spoofed XEP-0280 Carbon message from unauthorized outer sender '{outer_from}'"
                    );
                    return Ok(());
                }
            }
        }

        // 0c. Never store XEP-0045 mediated or XEP-0249 direct MUC invitations as 1:1 chat
        //     messages (servers like Prosody attach a legacy fallback `<body>... invited you to
        //     the room ...</body>` and archive mediated invites in personal MAM).
        if parse_muc_invitation(&raw).is_some() {
            return Ok(());
        }

        let is_groupchat = msg.msg_type == MessageType::Groupchat;
        let is_carbon_sent = msg.carbon == Some(CarbonDirection::Sent);

        let from_full = msg.from.clone().unwrap_or_default();
        let to_full = msg.to.clone().unwrap_or_default();
        let from_bare = canonical_bare_jid(&from_full);
        let from_bare = if is_carbon_sent && from_bare.is_empty() {
            self.account_jid.clone()
        } else {
            from_bare
        };
        let to_bare = canonical_bare_jid(&to_full);

        let conversation_jid = if is_groupchat {
            from_bare.clone()
        } else if is_carbon_sent || from_bare == self.account_jid {
            to_bare.clone()
        } else {
            from_bare.clone()
        };

        if conversation_jid.is_empty() {
            return Ok(());
        }

        let existing_conv = self
            .store
            .get_conversation(&conversation_jid)
            .await
            .ok()
            .flatten();
        let existing_conv_kind = existing_conv.as_ref().map(|c| c.kind);
        let is_pqc_pinned_direct = self
            .openpgp
            .trust_records()
            .pqc_peers_map()
            .contains_key(&conversation_jid);
        let is_existing_direct_chat =
            existing_conv_kind == Some(ConversationKind::Chat) || is_pqc_pinned_direct;
        let is_known_live_muc = |jid: &str| {
            self.joined_mucs.contains(jid)
                || self.joining_mucs.contains(jid)
                || self.muc_nicks.contains_key(jid)
                || self.muc_occupants.contains_key(jid)
        };
        let is_known_muc = if is_existing_direct_chat {
            false
        } else if is_known_live_muc(&conversation_jid) {
            true
        } else if from_archive {
            existing_conv_kind == Some(ConversationKind::Groupchat)
                || self
                    .store
                    .list_bookmarks()
                    .await
                    .ok()
                    .is_some_and(|bms| {
                        bms.iter()
                            .any(|b| canonical_bare_jid(&b.room_jid) == conversation_jid)
                    })
        } else {
            false
        };

        if is_groupchat && (is_existing_direct_chat || (!from_archive && !is_known_live_muc(&conversation_jid))) {
            tracing::warn!(
                "dropping unsolicited or direct-chat-hijacking groupchat stanza from '{}' (conv='{}')",
                from_full,
                conversation_jid
            );
            return Ok(());
        }

        let is_muc_whisper = !is_groupchat
            && jid_resource(&from_full).is_some()
            && !is_carbon_sent
            && from_bare != self.account_jid
            && is_known_muc;
        let is_outgoing_muc_whisper = !is_groupchat
            && (is_carbon_sent || from_bare == self.account_jid)
            && jid_resource(&to_full).is_some()
            && is_known_muc;
        let is_room_message = is_groupchat || is_muc_whisper || is_outgoing_muc_whisper;

        // 1. Check XEP-0425 MUC Moderation live signal (strictly `type='groupchat'` from bare room JID!)
        //    Any spoofed moderation stanza (non-groupchat or full-JID occupant sender) MUST be
        //    dropped outright so it can never fall through into XEP-0424 `<retract/>` handling.
        let has_moderation_payload = raw
            .get_child("retract", ns::MESSAGE_RETRACT)
            .and_then(|r| r.get_child("moderated", ns::MESSAGE_MODERATE))
            .is_some()
            || raw
                .get_child("apply-to", ns::FASTEN)
                .and_then(|a| a.get_child("moderated", ns::MESSAGE_MODERATE_V0))
                .is_some();
        if has_moderation_payload {
            let Some(mod_info) = parse_moderation_signal(&raw) else {
                tracing::warn!(
                    "rejecting spoofed XEP-0425 moderation signal from '{}' in '{}' (is_groupchat={})",
                    from_full,
                    conversation_jid,
                    is_groupchat
                );
                return Ok(());
            };
            if !is_groupchat
                || jid_resource(&from_full).is_some()
                || from_bare != conversation_jid
            {
                tracing::warn!(
                    "rejecting spoofed XEP-0425 moderation signal from '{}' in '{}' (is_groupchat={})",
                    from_full,
                    conversation_jid,
                    is_groupchat
                );
                return Ok(());
            }
            if let Some(target_id) = mod_info.target_id.clone() {
                let retracted_id = self
                    .retract_by_id_or_stanza_id(
                        &conversation_jid,
                        &target_id,
                        Some(&mod_info),
                    )
                    .await?;
                self.events.emit(CoreEvent::MucModerated {
                    account_jid: self.account_jid.clone(),
                    room_jid: conversation_jid.clone(),
                    target_id: target_id.clone(),
                    moderated_by: mod_info.moderated_by,
                    reason: mod_info.reason,
                });
                if let Some(id) = retracted_id {
                    if let Some(updated) = self
                        .store
                        .get_message_in_conversation(&conversation_jid, &id)
                        .await?
                    {
                        self.events.emit(CoreEvent::MessageUpdated {
                            account_jid: self.account_jid.clone(),
                            conversation_jid,
                            message: strip_raw_xml_for_event(updated),
                        });
                    }
                }
            }
            return Ok(());
        }
        let moderation_tombstone = if from_archive && is_groupchat {
            parse_moderation_tombstone(&raw)
        } else {
            None
        };
        let is_moderation_tombstone = moderation_tombstone.is_some();

        // 2. XEP-0085 Chat state notifications.
        if let Some(state) = msg.chat_state {
            if !from_archive && !is_carbon_sent {
                self.events.emit(CoreEvent::ChatStateReceived {
                    account_jid: self.account_jid.clone(),
                    conversation_jid: conversation_jid.clone(),
                    sender_jid: from_full.clone(),
                    state,
                });
            }
        }

        // 3. XEP-0184 Delivery receipts (strictly scoped to `conversation_jid` + outgoing messages).
        if let Some(Receipt::Received(ref acked_id)) = msg.receipt {
            if let Some(mut target) = self
                .store
                .get_message_in_conversation(&conversation_jid, acked_id)
                .await?
            {
                if target.outgoing && target.delivery_state != DeliveryState::Displayed {
                    target.delivery_state = DeliveryState::Delivered;
                    self.store.upsert_message(&target).await?;
                }
            }
            self.events.emit(CoreEvent::ReceiptReceived {
                account_jid: self.account_jid.clone(),
                conversation_jid: conversation_jid.clone(),
                message_id: acked_id.clone(),
            });
        }

        // 4. XEP-0333 Chat markers:
        //    - Own (`is_carbon_sent || from_bare == self.account_jid`) `<displayed>` updates our ReadMarkerRecord.
        //    - Peer `<displayed>` updates delivery state ONLY on our outgoing message in THIS conversation.
        if let Some(ChatMarker::Displayed(ref displayed_id)) = msg.chat_marker {
            if is_carbon_sent || from_bare == self.account_jid {
                if !from_archive {
                    let marker = ReadMarkerRecord {
                        account_jid: self.account_jid.clone(),
                        conversation_jid: conversation_jid.clone(),
                        last_read_stanza_id: displayed_id.clone(),
                        last_read_at_ms: now_ms(),
                    };
                    self.store.put_read_marker(&marker).await?;
                    self.clear_unread_and_emit_conversation(&conversation_jid)
                        .await?;
                    self.events.emit(CoreEvent::ReadMarkerUpdated {
                        account_jid: self.account_jid.clone(),
                        marker,
                    });
                }
            } else {
                let target_opt = match self
                    .store
                    .get_message_in_conversation(&conversation_jid, displayed_id)
                    .await?
                {
                    Some(m) => Some(m),
                    None => {
                        self.store
                            .get_message_by_stanza_id(&conversation_jid, displayed_id)
                            .await?
                    }
                };
                if let Some(mut target) = target_opt {
                    if target.outgoing {
                        target.delivery_state = DeliveryState::Displayed;
                        self.store.upsert_message(&target).await?;
                    }
                }
            }
        }

        // 5. MUC subject updates (no body).
        if is_groupchat && msg.subject.is_some() && msg.body.is_none() && msg.openpgp_payload.is_none() {
            if let Some(subj) = msg.subject {
                self.muc_subjects.insert(conversation_jid.clone(), subj.clone());
                self.sm_session_dirty = true;
                let from_nick = jid_resource(&from_full).map(str::to_owned);
                self.events.emit(CoreEvent::MucSubjectChanged {
                    account_jid: self.account_jid.clone(),
                    room_jid: conversation_jid.clone(),
                    subject: subj,
                    from: from_nick,
                });
                let conv = match existing_conv {
                    Some(c) => c,
                    None => {
                        self.ensure_conversation_exists(
                            &conversation_jid,
                            ConversationKind::Groupchat,
                        )
                        .await?
                    }
                };
                self.events.emit(CoreEvent::ConversationUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation: self.enrich_conversation(conv),
                });
            }
            return Ok(());
        }

        // 6. XEP-0373 / XEP-0374 OpenPGP decryption (and unsupported OMEMO / EME detection).
        // Treat XEP-0045 MUC join history (`is_groupchat && msg.delay_stamp.is_some()`) as
        // archived for OX timestamp validation, while LIVE 1:1 messages (`!from_archive && !is_groupchat`)
        // strictly ignore unauthenticated outer `<delay/>`!
        let muc_delay_timestamp = if !from_archive && is_groupchat {
            msg.delay_stamp
                .as_deref()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc))
        } else {
            None
        };
        let effective_from_archive = from_archive || muc_delay_timestamp.is_some();
        let effective_archive_timestamp = archive_timestamp.or(muc_delay_timestamp);

        let mut security: Option<MessageSecurity> = None;
        let mut attachments: Vec<AttachmentRecord> = Vec::new();
        let mut decrypted_ts_ms: Option<i64> = None;
        let mut reply_to_fallback_body: Option<String> = None;
        let incoming_is_encrypted = msg.openpgp_payload.is_some();
        let mut incoming_is_verified_encrypted = false;
        let mut incoming_missing_key = false;
        let mut permanent_ox_rejection = false;
        let mut incoming_ox_signer: Option<(String, String)> = None;

        if let Some(ox_bytes) = msg.openpgp_payload.clone() {
            // Security (P0-2): ALWAYS strip outer cleartext fields (including `<replace>`,
            // `<retract>`, `<reactions>`, `<apply-to>`, `<body>`) on an OX stanza before decrypting
            // so a malicious server or MITM can NEVER forge a mutation against an earlier encrypted
            // message by attaching an unauthenticated outer tag to a validly signed OX message.
            msg.body = None;
            msg.update = None;
            msg.reply = None;
            msg.fallbacks.clear();
            msg.thread = None;
            msg.attachment = None;
            msg.forwarded_copy = None;
            msg.poll = None;
            msg.poll_closed = None;
            msg.chat_marker = None;
            msg.link_preview = None;
            msg.references.clear();
            msg.mention_all = false;
            msg.no_styling = false;
            // Preserve XEP-0184 `<request/>` delivery receipt request from the outer stanza
            // (XEP-0373 + XEP-0184 standard), while stripping any outer `<received/>` forgery.
            if !matches!(msg.receipt, Some(Receipt::Request)) {
                msg.receipt = None;
            }

            let expected_addressees: Vec<String> = if is_groupchat {
                vec![conversation_jid.clone()]
            } else if is_carbon_sent || from_bare == self.account_jid {
                vec![to_bare.clone()]
            } else {
                vec![self.account_jid.clone()]
            };

            let sender_for_verify = if is_groupchat {
                msg.muc_sender_jid
                    .as_deref()
                    .map(canonical_bare_jid)
                    .or_else(|| {
                        let nick = jid_resource(&from_full).unwrap_or("");
                        self.muc_occupants
                            .get(&conversation_jid)
                            .and_then(|m| m.get(nick))
                            .and_then(|o| o.real_jid.as_deref().map(canonical_bare_jid))
                    })
                    .unwrap_or_else(|| from_bare.clone())
            } else {
                from_bare.clone()
            };

            let val_ctx = SigncryptValidationContext {
                from_retry: false,
                from_archive: effective_from_archive,
                archive_timestamp: effective_archive_timestamp,
            };

            let expected_refs: Vec<&str> = expected_addressees.iter().map(String::as_str).collect();
            let mut dec_res = self
                .openpgp
                .decrypt_ox_message_with_addressees(
                    &sender_for_verify,
                    &expected_refs,
                    &ox_bytes,
                    &val_ctx,
                    self.store.as_ref(),
                )
                .await;

            // If verification returned MissingKey, queue peer for discovery; on live messages
            // attempt bounded/cooldown-gated discovery immediately and retry once!
            if let Ok(ref dec) = dec_res {
                if dec.signature_status == SignatureStatus::MissingKey
                    && sender_for_verify != self.account_jid
                {
                    if from_archive {
                        self.pending_discovery_peers
                            .insert(sender_for_verify.clone());
                    } else if self.discover_peer_keys_if_needed(&sender_for_verify).await {
                        let expected_refs: Vec<&str> =
                            expected_addressees.iter().map(String::as_str).collect();
                        dec_res = self
                            .openpgp
                            .decrypt_ox_message_with_addressees(
                                &sender_for_verify,
                                &expected_refs,
                                &ox_bytes,
                                &val_ctx,
                                self.store.as_ref(),
                            )
                            .await;
                    }
                }
            }

            match dec_res {
                Ok(dec) => {
                    incoming_missing_key = dec.signature_status == SignatureStatus::MissingKey;
                    incoming_is_verified_encrypted = dec.signature_verified
                        && matches!(
                            dec.security.trust,
                            MessageTrust::Verified | MessageTrust::Tofu
                        );
                    if incoming_is_verified_encrypted {
                        incoming_ox_signer = dec
                            .security
                            .fingerprint
                            .as_ref()
                            .map(|fp| (fp.clone(), sender_for_verify.clone()));
                    }
                    decrypted_ts_ms = Some(dec.envelope_timestamp.timestamp_millis());
                    security = Some(dec.security);
                    // Allowlist decrypted OX `<payload/>` children (dropping any forged inner
                    // `<delay>`, `<stanza-id>`, `<origin-id>`, `<x xmlns='muc#user'>`, carbons).
                    let filtered_children: Vec<Element> = dec
                        .children
                        .iter()
                        .filter(|el| is_allowed_ox_payload_child(el))
                        .cloned()
                        .collect();
                    attachments = extract_attachments_from_elements(&filtered_children);
                    let mut synth = Element::builder("message", ns::JABBER_CLIENT)
                        .attr(nc("type"), msg.msg_type.as_str());
                    for child in &filtered_children {
                        synth = synth.append(child.clone());
                    }
                    if let Ok(inner) = parse_message(&synth.build()) {
                        if let Some(b) = inner.body {
                            let (stripped, rep_fb) =
                                strip_xep0428_fallbacks_with_reply(&b, &inner.fallbacks);
                            reply_to_fallback_body = rep_fb;
                            msg.body = Some(strip_redundant_attachment_url(&stripped, &attachments));
                        }
                        msg.update = inner.update;
                        msg.reply = inner.reply;
                        msg.fallbacks = inner.fallbacks;
                        msg.thread = inner.thread;
                        msg.attachment = inner.attachment;
                        msg.forwarded_copy = inner.forwarded_copy;
                        msg.poll = inner.poll;
                        msg.poll_closed = inner.poll_closed;
                        msg.link_preview = inner.link_preview;
                        msg.references = inner.references;
                        msg.mention_all = inner.mention_all;
                        msg.no_styling = inner.no_styling;
                    }
                }
                Err(err) => {
                    permanent_ox_rejection = is_permanent_ox_rejection(&err);
                    msg.body = Some("[Encrypted OpenPGP message could not be decrypted]".into());
                    security = Some(MessageSecurity {
                        protocol_id: "openpgp".into(),
                        trust: MessageTrust::Rejected,
                        fingerprint: None,
                        notes: vec![err.to_string()],
                        decrypted_with_pqc: false,
                    });
                }
            }
        } else {
            let inner_el = inner_message_element(&raw);
            let omemo_el = inner_el
                .get_child("encrypted", OMEMO_LEGACY_NS)
                .or_else(|| inner_el.get_child("encrypted", OMEMO_V2_NS));
            let unsupported_eme_ns = msg
                .eme_namespace
                .as_deref()
                .filter(|n| !n.is_empty() && *n != ns::OPENPGP);

            if omemo_el.is_some() || unsupported_eme_ns.is_some() {
                // Empty payload-less OMEMO key-transport stanzas carry only `<header>` and no
                // `<payload>` or `<body>` — silently drop them without creating ghost messages
                // or bumping unread counts.
                if let Some(enc_el) = omemo_el {
                    let has_payload = enc_el
                        .children()
                        .any(|c| c.name() == "payload" && !c.text().trim().is_empty());
                    let has_body = msg.body.as_deref().is_some_and(|b| !b.trim().is_empty());
                    if !has_payload && !has_body {
                        return Ok(());
                    }
                }
                let enc_ns: String = unsupported_eme_ns
                    .map(str::to_owned)
                    .or_else(|| omemo_el.map(|e| e.ns().to_string()))
                    .unwrap_or_else(|| "unknown".to_owned());
                let eme_name = inner_el
                    .get_child("encryption", ns::EME)
                    .and_then(|e| e.attr("name"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let (protocol_id, display_name) = match enc_ns.as_str() {
                    OMEMO_LEGACY_NS => ("omemo".to_owned(), eme_name.unwrap_or("OMEMO")),
                    OMEMO_V2_NS => ("omemo2".to_owned(), eme_name.unwrap_or("OMEMO 2")),
                    other => (format!("unsupported:{other}"), eme_name.unwrap_or(other)),
                };
                msg.body = Some(format!(
                    "[Encrypted with unsupported protocol ({display_name})]"
                ));
                security = Some(MessageSecurity {
                    protocol_id,
                    trust: MessageTrust::Rejected,
                    fingerprint: None,
                    notes: vec![format!("Unsupported encryption namespace: {enc_ns}")],
                    decrypted_with_pqc: false,
                });
            } else {
                let inner_children: Vec<Element> = inner_el.children().cloned().collect();
                let extracted = extract_attachments_from_elements(&inner_children);
                if !extracted.is_empty() {
                    attachments = extracted;
                } else if let Some(ref att) = msg.attachment {
                    attachments.push(file_attachment_to_record(att));
                }
                if let Some(ref b) = msg.body {
                    let (stripped, rep_fb) = strip_xep0428_fallbacks_with_reply(b, &msg.fallbacks);
                    reply_to_fallback_body = rep_fb;
                    msg.body = Some(strip_redundant_attachment_url(&stripped, &attachments));
                }
            }
        }

        // 7. Handle authorized message mutations (Edit, Retract, Reactions, LinkPreview, PollClosed)
        //    — works for both plain & decrypted OX!
        // Security: for ALL live 1:1 (`!effective_from_archive`) OX messages, NEVER let an unauthenticated outer
        // `<delay/>` override the signed `<signcrypt><time/>` (`decrypted_ts_ms`) or local receipt
        // time (`now_ms()`), so relays cannot backdate verified messages or poison retry validation!
        let ignore_outer_delay = incoming_is_encrypted && !effective_from_archive;
        let ts_ms = effective_archive_timestamp
            .map(|dt| dt.timestamp_millis())
            .or_else(|| {
                if ignore_outer_delay {
                    None
                } else {
                    msg.delay_stamp
                        .as_deref()
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.timestamp_millis())
                }
            })
            .or(decrypted_ts_ms)
            .unwrap_or_else(now_ms);

        let incoming_is_whisper = is_muc_whisper || is_outgoing_muc_whisper;
        let sender_identity = if is_room_message {
            if is_outgoing_muc_whisper {
                self.own_reaction_sender_id(&conversation_jid, true)
            } else {
                msg.occupant_id
                    .clone()
                    .or_else(|| jid_resource(&from_full).map(str::to_owned))
                    .unwrap_or_else(|| from_full.clone())
            }
        } else {
            from_bare.clone()
        };

        let incoming_refs: Vec<MessageReferenceRecord> = msg
            .references
            .iter()
            .map(xmpp_reference_to_record)
            .collect();
        let incoming_fwd = msg.forwarded_copy.as_ref().map(xmpp_forwarded_to_record);

        // 7a. Incoming XEP-0422 Link preview fastening (`<apply-to>`).
        if let Some(ref lp) = msg.link_preview {
            if incoming_is_encrypted && !incoming_is_verified_encrypted {
                return Ok(());
            }
            if !is_safe_http_url(&lp.url) {
                tracing::warn!(
                    "dropping incoming link preview with unsafe URL '{}' in '{}'",
                    lp.url,
                    conversation_jid
                );
                return Ok(());
            }
            let safe_image = lp.image.clone().filter(|img| is_safe_http_url(img));
            if let Some(local_id) = self
                .resolve_message_id(&conversation_jid, &lp.target_id)
                .await?
            {
                if let Some(mut target) = self
                    .store
                    .get_message_in_conversation(&conversation_jid, &local_id)
                    .await?
                {
                    if target.retracted {
                        return Ok(());
                    }
                    if is_room_message && message_record_is_muc_whisper(&target) != incoming_is_whisper {
                        tracing::warn!(
                            "rejecting cross-scope link preview targeting '{}' in '{}'",
                            local_id,
                            conversation_jid
                        );
                        return Ok(());
                    }
                    let sender_ctx = MutationSenderContext {
                        is_room_message,
                        is_whisper: incoming_is_whisper,
                        is_outgoing_whisper: is_outgoing_muc_whisper,
                        from_full: &from_full,
                        from_bare: &from_bare,
                        to_full: &to_full,
                        occupant_id: msg.occupant_id.as_deref(),
                        muc_sender_jid: msg.muc_sender_jid.as_deref(),
                        own_account_jid: &self.account_jid,
                        own_muc_nick: self.muc_nicks.get(&conversation_jid).map(String::as_str),
                    };
                    if !is_sender_authorized_for_mutation(&target, &sender_ctx) {
                        tracing::warn!(
                            "rejecting unauthorized link preview targeting '{}' from '{}'",
                            local_id,
                            from_full
                        );
                        return Ok(());
                    }
                    let target_is_encrypted = target
                        .security
                        .as_ref()
                        .is_some_and(|s| s.trust != MessageTrust::Plaintext);
                    let incoming_ox_signer_ref = incoming_ox_signer
                        .as_ref()
                        .map(|(fp, jid)| (fp.as_str(), jid.as_str()));
                    if target_is_encrypted
                        && !self.is_ox_signer_authorized_for_encrypted_target(
                            &target,
                            &sender_ctx,
                            incoming_is_verified_encrypted,
                            incoming_ox_signer_ref,
                        )
                    {
                        tracing::warn!(
                            "rejecting unverified/mismatched OX link preview targeting encrypted message '{local_id}'"
                        );
                        return Ok(());
                    }
                    let extras = target.extras.get_or_insert_with(MessageExtras::default);
                    extras.link_preview = Some(LinkPreviewRecord {
                        url: lp.url.clone(),
                        title: lp.title.clone(),
                        description: lp.description.clone(),
                        image: safe_image,
                        site_name: lp.site_name.clone(),
                    });
                    self.store.upsert_message(&target).await?;
                    self.events.emit(CoreEvent::MessageUpdated {
                        account_jid: self.account_jid.clone(),
                        conversation_jid: target.conversation_jid.clone(),
                        message: strip_raw_xml_for_event(target),
                    });
                }
            }
            return Ok(());
        }

        if let Some(ref update) = msg.update {
            if !matches!(update, MessageUpdate::RetractedTombstone { .. }) {
                if incoming_is_encrypted && !incoming_is_verified_encrypted {
                    if from_archive && incoming_missing_key {
                        // During cold bootstrap Step 8 MAM, peer keys may not have been discovered
                        // yet (Step 9). Stash the raw stanza in the internal `KV_NS_PENDING_OX_UPDATES`
                        // table (never in user-visible `messages`!) so `redecrypt_pending_messages()`
                        // replays the authenticated mutation once the peer key arrives without ever
                        // leaking phantom error bubbles if discovery fails.
                        if let Ok(raw_xml) = element_to_xml(&raw) {
                            let pending_id = msg
                                .id
                                .clone()
                                .or_else(|| archive_id.clone())
                                .unwrap_or_else(|| next_id("ox_upd"));
                            let kv_key =
                                format!("{}:{:020}:{}", conversation_jid, ts_ms.max(0), pending_id);
                            let payload = json!({
                                "conversationJid": conversation_jid,
                                "timestampMs": ts_ms,
                                "queuedAtMs": now_ms(),
                                "isGroupchat": is_groupchat,
                                "rawXml": raw_xml,
                            });
                            if let Ok(bytes) = serde_json::to_vec(&payload) {
                                let _ = self
                                    .store
                                    .put_kv(KV_NS_PENDING_OX_UPDATES, &kv_key, &bytes)
                                    .await;
                            }
                        }
                        return Ok(());
                    }
                    tracing::warn!(
                        "rejecting unverified/untrusted OX message update in '{}' from '{}'",
                        conversation_jid,
                        from_full
                    );
                    return Ok(());
                }
                let sender_ctx = MutationSenderContext {
                    is_room_message,
                    is_whisper: incoming_is_whisper,
                    is_outgoing_whisper: is_outgoing_muc_whisper,
                    from_full: &from_full,
                    from_bare: &from_bare,
                    to_full: &to_full,
                    occupant_id: msg.occupant_id.as_deref(),
                    muc_sender_jid: msg.muc_sender_jid.as_deref(),
                    own_account_jid: &self.account_jid,
                    own_muc_nick: self.muc_nicks.get(&conversation_jid).map(String::as_str),
                };
                let correction_id = msg.id.as_deref().or(msg.origin_id.as_deref());
                let _ = self
                    .apply_authorized_message_update(
                        &conversation_jid,
                        update,
                        msg.body.as_deref(),
                        &attachments,
                        &incoming_refs,
                        incoming_fwd.as_ref(),
                        correction_id,
                        ts_ms,
                        &sender_ctx,
                        &sender_identity,
                        incoming_is_verified_encrypted,
                        incoming_ox_signer
                            .as_ref()
                            .map(|(fp, jid)| (fp.as_str(), jid.as_str())),
                    )
                    .await?;
                return Ok(());
            }
        }

        // 7b. Incoming `<poll-closed>` updates the original poll's `extras.poll_closed_at_ms`
        //     ONLY when strictly authorized as the original poll creator (both live and MAM).
        //     Unauthorized/forged `<poll-closed>` stanzas are cleared so they NEVER persist into
        //     the timeline or dismiss live polls in the UI.
        let mut unauthorized_poll_closed = false;
        if let Some(ref closed) = msg.poll_closed {
            if incoming_is_encrypted && !incoming_is_verified_encrypted {
                unauthorized_poll_closed = true;
            } else if let Some(local_id) = self
                .resolve_message_id(&conversation_jid, &closed.message_id)
                .await?
            {
                if let Some(mut orig_poll) = self
                    .store
                    .get_message_in_conversation(&conversation_jid, &local_id)
                    .await?
                {
                    let same_whisper_scope = !is_room_message
                        || message_record_is_muc_whisper(&orig_poll) == incoming_is_whisper;
                    let sender_ctx = MutationSenderContext {
                        is_room_message,
                        is_whisper: incoming_is_whisper,
                        is_outgoing_whisper: is_outgoing_muc_whisper,
                        from_full: &from_full,
                        from_bare: &from_bare,
                        to_full: &to_full,
                        occupant_id: msg.occupant_id.as_deref(),
                        muc_sender_jid: msg.muc_sender_jid.as_deref(),
                        own_account_jid: &self.account_jid,
                        own_muc_nick: self.muc_nicks.get(&conversation_jid).map(String::as_str),
                    };
                    let poll_is_encrypted = orig_poll
                        .security
                        .as_ref()
                        .is_some_and(|s| s.trust != MessageTrust::Plaintext);
                    let incoming_ox_signer_ref = incoming_ox_signer
                        .as_ref()
                        .map(|(fp, jid)| (fp.as_str(), jid.as_str()));
                    let crypto_ok = !poll_is_encrypted
                        || self.is_ox_signer_authorized_for_encrypted_target(
                            &orig_poll,
                            &sender_ctx,
                            incoming_is_verified_encrypted,
                            incoming_ox_signer_ref,
                        );
                    if same_whisper_scope
                        && crypto_ok
                        && is_sender_authorized_for_mutation(&orig_poll, &sender_ctx)
                    {
                        let extras = orig_poll.extras.get_or_insert_with(MessageExtras::default);
                        extras.poll_closed_at_ms = Some(ts_ms);
                        self.store.upsert_message(&orig_poll).await?;
                        self.events.emit(CoreEvent::MessageUpdated {
                            account_jid: self.account_jid.clone(),
                            conversation_jid: orig_poll.conversation_jid.clone(),
                            message: strip_raw_xml_for_event(orig_poll),
                        });
                    } else {
                        unauthorized_poll_closed = true;
                    }
                } else {
                    unauthorized_poll_closed = true;
                }
            } else {
                unauthorized_poll_closed = true;
            }
        }
        if unauthorized_poll_closed {
            msg.poll_closed = None;
        }

        // Skip pure signaling stanzas (chat states / receipts / markers with no content).
        // Security (P0-2): Retraction/moderation tombstones are ONLY valid from server MAM archives!
        let is_retracted = from_archive
            && (is_moderation_tombstone
                || matches!(msg.update, Some(MessageUpdate::RetractedTombstone { .. })));
        let has_content = msg
            .body
            .as_deref()
            .map(|b| !b.is_empty())
            .unwrap_or(false)
            || !attachments.is_empty()
            || msg.poll.is_some()
            || msg.poll_closed.is_some()
            || incoming_fwd.is_some()
            || is_retracted;
        if !has_content {
            return Ok(());
        }

        // 8. Deduplication across trusted XEP-0359 §4 stanza_id / origin_id / id.
        //    NEVER trust a `<stanza-id>` whose `by` attribute does not match the authoritative
        //    archive entity (conversation_jid for MUC, self.account_jid for 1:1)!
        let stanza_id = archive_id.or_else(|| {
            msg.stanza_ids
                .iter()
                .find(|s| {
                    let by = canonical_bare_jid(&s.by);
                    if is_groupchat {
                        by == conversation_jid
                    } else {
                        by == self.account_jid
                    }
                })
                .map(|s| s.id.clone())
        });

        let mut primary_id = msg
            .origin_id
            .clone()
            .or_else(|| msg.id.clone())
            .or_else(|| stanza_id.clone())
            .unwrap_or_else(|| next_id("in"));

        let newly_decrypted = security
            .as_ref()
            .map(|s| s.trust != MessageTrust::Rejected)
            .unwrap_or(false);

        // If we already stored this message (e.g. echoed MUC message, Carbon `<sent>`, or MAM duplicate),
        // look up across ALL three XEP-0359 identifiers (`stanza_id`, `origin_id`, `msg.id`) in ONE
        // store query, update stanza_id/origin_id/occupant_id cleanly, and upgrade a previously
        // undecryptable (`Rejected`) placeholder when keys have since been restored.
        let lookup_id = msg.id.as_deref().or(Some(primary_id.as_str()));
        let mut existing_opt = self
            .store
            .find_existing_message(
                &conversation_jid,
                stanza_id.as_deref(),
                msg.origin_id.as_deref(),
                lookup_id,
            )
            .await?;
        let matched_by_stanza_id = stanza_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .is_some_and(|sid| {
                existing_opt
                    .as_ref()
                    .and_then(|e| e.stanza_id.as_deref())
                    == Some(sid)
            });

        // Security (P0-2 / P0-A): If fallback lookup matched on client ID (not `stanza_id`),
        // verify BOTH that no distinct authoritative `stanza_id`s conflict AND that sender identity
        // matches before treating it as a duplicate (prevents a MUC occupant from reusing another
        // participant's `<message id>` to overwrite their `Rejected` OX message or poison `stanza_id`).
        let own_muc_nick = self.muc_nicks.get(&conversation_jid).map(String::as_str);
        let dedup_sender_ctx = MutationSenderContext {
            is_room_message,
            is_whisper: incoming_is_whisper,
            is_outgoing_whisper: is_outgoing_muc_whisper,
            from_full: &from_full,
            from_bare: &from_bare,
            to_full: &to_full,
            occupant_id: if is_room_message {
                msg.occupant_id.as_deref()
            } else {
                None
            },
            muc_sender_jid: msg.muc_sender_jid.as_deref(),
            own_account_jid: &self.account_jid,
            own_muc_nick,
        };
        let mut same_sender = false;
        if let Some(ref existing) = existing_opt {
            let scope_matches =
                !is_room_message || message_record_is_muc_whisper(existing) == incoming_is_whisper;
            let echo_sender_compatible = if is_groupchat {
                let no_nick_known = existing.sender_nick.is_none() && own_muc_nick.is_none();
                let no_occ_conflict = existing.occupant_id.is_none()
                    || msg.occupant_id.is_none()
                    || existing.occupant_id == msg.occupant_id;
                let no_real_jid_conflict = msg
                    .muc_sender_jid
                    .as_deref()
                    .map(canonical_bare_jid)
                    .as_deref()
                    .is_none_or(|b| b == self.account_jid);
                let ox_signer_is_self = !incoming_is_encrypted
                    || security
                        .as_ref()
                        .and_then(|s| s.fingerprint.as_deref())
                        .zip(self.openpgp.primary_key().map(|k| k.fingerprint.as_str()))
                        .is_some_and(|(sig_fp, own_fp)| {
                            yakyu_openpgp::fingerprints_equal(sig_fp, own_fp)
                        });
                no_nick_known && no_occ_conflict && no_real_jid_conflict && ox_signer_is_self
            } else {
                is_carbon_sent || from_bare == self.account_jid
            };
            let own_echo_origin_match = scope_matches
                && !is_muc_whisper
                && echo_sender_compatible
                && existing.outgoing
                && existing.delivery_state == DeliveryState::Sent
                && existing.stanza_id.is_none()
                && msg.origin_id.is_some()
                && existing.origin_id == msg.origin_id
                && (existing.body == msg.body.as_deref().unwrap_or("")
                    || existing.edited_at_ms.is_some());
            same_sender =
                is_sender_authorized_for_mutation(existing, &dedup_sender_ctx)
                    || own_echo_origin_match;
        }
        if !matched_by_stanza_id {
            let distinct_stanza_id = matches!(
                (&existing_opt, &stanza_id),
                (Some(existing), Some(incoming_sid))
                    if existing
                        .stanza_id
                        .as_deref()
                        .is_some_and(|existing_sid| existing_sid != incoming_sid.as_str())
            );
            if existing_opt.is_some() && (distinct_stanza_id || !same_sender) {
                existing_opt = None;
                primary_id = stanza_id.clone().unwrap_or_else(|| next_id("in"));
            }
        }

        if let Some(mut existing) = existing_opt {
            let mut changed = false;
            if is_retracted && !existing.retracted {
                let authorized_retract = (from_archive && matched_by_stanza_id)
                    || is_sender_authorized_for_mutation(&existing, &dedup_sender_ctx);
                if authorized_retract {
                    existing.retracted = true;
                    existing.body.clear();
                    existing.attachments.clear();
                    existing.raw_xml = None;
                    if let Some(ref mod_info) = moderation_tombstone {
                        let ex = existing.extras.get_or_insert_with(MessageExtras::default);
                        ex.is_moderated = true;
                        ex.moderated_by = mod_info.moderated_by.clone();
                        ex.moderation_reason = mod_info.reason.clone();
                    }
                    changed = true;
                } else {
                    tracing::warn!(
                        "rejecting unauthorized archive tombstone retract targeting '{}' from '{}'",
                        existing.id,
                        from_full
                    );
                }
            }
            if stanza_id.is_some() && existing.stanza_id.is_none() {
                existing.stanza_id = stanza_id.clone();
                changed = true;
            }
            if msg.origin_id.is_some() && existing.origin_id.is_none() {
                existing.origin_id = msg.origin_id.clone();
                changed = true;
            }
            if is_room_message && msg.occupant_id.is_some() && existing.occupant_id.is_none() {
                existing.occupant_id = msg.occupant_id.clone();
                changed = true;
            }
            if is_groupchat && existing.sender_nick.is_none() {
                if let Some(nick) = jid_resource(&from_full) {
                    if !from_full.is_empty() {
                        existing.sender_jid = from_full.clone();
                    }
                    existing.sender_nick = Some(nick.to_owned());
                    changed = true;
                }
            }
            if existing.outgoing && existing.delivery_state == DeliveryState::Sent && is_groupchat {
                existing.delivery_state = DeliveryState::Delivered;
                changed = true;
            }
            let was_rejected = existing
                .security
                .as_ref()
                .map(|s| s.trust == MessageTrust::Rejected)
                .unwrap_or(false);
            let existing_still_pending_or_poisoned = existing.security.as_ref().is_some_and(|s| {
                s.protocol_id == "openpgp"
                    && (s.trust == MessageTrust::Rejected
                        || (s.trust == MessageTrust::Untrusted && s.fingerprint.is_none())
                        || s.notes.iter().any(|n| n.contains("off the recorded timestamp")))
            });
            if from_archive
                && incoming_is_encrypted
                && !is_retracted
                && !existing.retracted
                && existing_still_pending_or_poisoned
                && (matched_by_stanza_id || same_sender)
            {
                if let Some(arch_dt) = effective_archive_timestamp {
                    let arch_ms = arch_dt.timestamp_millis();
                    if existing.timestamp_ms != arch_ms {
                        existing.timestamp_ms = arch_ms;
                        changed = true;
                    }
                }
                if existing.raw_xml.is_none() && !permanent_ox_rejection {
                    existing.raw_xml = element_to_xml(&raw).ok();
                    changed = true;
                }
                let archive_kv_key = format!("{}\0{}", conversation_jid, existing.id);
                let kv_val = match effective_archive_timestamp {
                    Some(dt) => dt.timestamp_millis().to_string(),
                    None => "none".to_owned(),
                };
                let _ = self
                    .store
                    .put_kv(
                        KV_NS_ARCHIVED_OX_MESSAGES,
                        &archive_kv_key,
                        kv_val.as_bytes(),
                    )
                    .await;
            }
            if was_rejected
                && newly_decrypted
                && !is_retracted
                && !existing.retracted
                && (matched_by_stanza_id || same_sender)
            {
                let upgraded_body = msg.body.clone().unwrap_or_default();
                let upgraded_is_mention_all = is_groupchat
                    && (msg.mention_all || body_has_mention_all(&upgraded_body));
                let upgraded_is_mention_self = !existing.outgoing
                    && (is_muc_whisper
                        || (is_groupchat
                            && (upgraded_is_mention_all
                                || body_mentions_self(
                                    &upgraded_body,
                                    self.muc_nicks.get(&conversation_jid).map(String::as_str),
                                    &self.account_jid,
                                ))));
                let upgraded_whisper_target = if is_outgoing_muc_whisper {
                    jid_resource(&to_full).map(str::to_owned)
                } else if is_muc_whisper {
                    jid_resource(&from_full).map(str::to_owned)
                } else {
                    None
                };
                let upgraded_extras = build_optional_message_extras(MessageExtras {
                    reply_to_fallback_body: reply_to_fallback_body.clone(),
                    forwarded: incoming_fwd.clone(),
                    references: incoming_refs.clone(),
                    no_styling: msg.no_styling,
                    is_private: incoming_is_whisper,
                    whisper_target_nick: upgraded_whisper_target,
                    is_mention: upgraded_is_mention_self,
                    is_mention_all: upgraded_is_mention_all,
                    ..existing.extras.clone().unwrap_or_default()
                });
                existing.body = upgraded_body;
                existing.attachments = attachments;
                existing.reply_to_id = msg.reply.as_ref().map(|r| r.id.clone());
                existing.reply_to_sender = msg.reply.as_ref().and_then(|r| r.to.clone());
                existing.extras = upgraded_extras;
                let upgraded_trusted = security.as_ref().is_some_and(|s| {
                    matches!(s.trust, MessageTrust::Verified | MessageTrust::Tofu)
                });
                existing.security = security;
                if let Some(ts) = effective_archive_timestamp
                    .map(|dt| dt.timestamp_millis())
                    .or(decrypted_ts_ms)
                {
                    existing.timestamp_ms = ts;
                }
                if upgraded_trusted {
                    let archive_kv_key = format!("{}\0{}", conversation_jid, existing.id);
                    let _ = self
                        .store
                        .delete_kv(KV_NS_ARCHIVED_OX_MESSAGES, &archive_kv_key)
                        .await;
                }
                changed = true;
            }
            if changed {
                self.store.upsert_message(&existing).await?;
                self.refresh_conversation_preview_if_latest(&existing).await?;
                self.events.emit(CoreEvent::MessageUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation_jid: conversation_jid.clone(),
                    message: strip_raw_xml_for_event(existing),
                });
            }
            if !from_archive
                && !is_groupchat
                && !is_room_message
                && !self.joined_mucs.contains(&conversation_jid)
                && !self.joining_mucs.contains(&conversation_jid)
            {
                if let Some(sid) = stanza_id {
                    self.live_mam_newest_id = Some(sid);
                    self.mam_cursor_dirty = true;
                }
            }
            return Ok(());
        }

        if let Some(ref poll) = msg.poll {
            self.insert_poll_capped(primary_id.clone(), poll.clone());
        }

        let outgoing = if is_groupchat {
            let own_nick = self.muc_nicks.get(&conversation_jid).map(String::as_str);
            (own_nick.is_some() && jid_resource(&from_full) == own_nick)
                || msg
                    .muc_sender_jid
                    .as_deref()
                    .map(canonical_bare_jid)
                    .as_deref()
                    == Some(self.account_jid.as_str())
        } else {
            is_carbon_sent || from_bare == self.account_jid
        };

        let body_text = if is_retracted {
            String::new()
        } else {
            msg.body.clone().unwrap_or_default()
        };

        let is_mention_all =
            is_groupchat && !is_retracted && (msg.mention_all || body_has_mention_all(&body_text));
        let is_mention_self = !outgoing
            && !is_retracted
            && (is_muc_whisper
                || (is_groupchat
                    && (is_mention_all
                        || body_mentions_self(
                            &body_text,
                            self.muc_nicks.get(&conversation_jid).map(String::as_str),
                            &self.account_jid,
                        ))));
        let whisper_target_nick = if is_outgoing_muc_whisper {
            jid_resource(&to_full).map(str::to_owned)
        } else if is_muc_whisper {
            jid_resource(&from_full).map(str::to_owned)
        } else {
            None
        };
        let record_extras = build_optional_message_extras(MessageExtras {
            reply_to_fallback_body,
            is_moderated: is_moderation_tombstone,
            moderated_by: moderation_tombstone
                .as_ref()
                .and_then(|m| m.moderated_by.clone()),
            moderation_reason: moderation_tombstone
                .as_ref()
                .and_then(|m| m.reason.clone()),
            forwarded: if is_retracted { None } else { incoming_fwd },
            references: if is_retracted {
                Vec::new()
            } else {
                incoming_refs
            },
            no_styling: msg.no_styling,
            is_private: incoming_is_whisper,
            whisper_target_nick,
            is_mention: is_mention_self,
            is_mention_all,
            ..MessageExtras::default()
        });

        let record = MessageRecord {
            id: primary_id.clone(),
            account_jid: self.account_jid.clone(),
            conversation_jid: conversation_jid.clone(),
            stanza_id,
            origin_id: msg.origin_id.clone(),
            sender_jid: if is_outgoing_muc_whisper {
                to_full.clone()
            } else if is_room_message {
                from_full.clone()
            } else {
                from_bare.clone()
            },
            sender_nick: if is_outgoing_muc_whisper {
                jid_resource(&to_full).map(str::to_owned)
            } else if is_room_message {
                jid_resource(&from_full).map(str::to_owned)
            } else {
                None
            },
            occupant_id: if is_room_message {
                msg.occupant_id.clone()
            } else {
                None
            },
            outgoing,
            body: body_text,
            timestamp_ms: ts_ms,
            edited_at_ms: None,
            retracted: is_retracted,
            reply_to_id: msg.reply.as_ref().map(|r| r.id.clone()),
            reply_to_sender: msg.reply.as_ref().and_then(|r| r.to.clone()),
            attachments: if is_retracted {
                Vec::new()
            } else {
                attachments
            },
            reactions: Vec::new(),
            security,
            delivery_state: if outgoing {
                DeliveryState::Sent
            } else {
                DeliveryState::Delivered
            },
            raw_xml: if is_retracted || permanent_ox_rejection || unauthorized_poll_closed {
                None
            } else {
                element_to_xml(&raw).ok()
            },
            extras: record_extras,
        };

        let conv_kind = if is_room_message {
            self.known_muc_jids.insert(conversation_jid.clone());
            ConversationKind::Groupchat
        } else {
            ConversationKind::Chat
        };
        // Only MAM archive replays (`from_archive`) and MUC join history replays (`is_groupchat`
        // with XEP-0203 `<delay/>`) are historical. 1:1 offline messages stamped with `<delay/>`
        // on reconnect are live unread deliveries and MUST increment unread & trigger notifications!
        let is_historical = from_archive || (is_groupchat && msg.delay_stamp.is_some());
        let increment_unread = !outgoing && !is_historical && !is_retracted;
        let mentioned = increment_unread && is_mention_self;
        self.store.upsert_message(&record).await?;
        if !from_archive
            && !is_groupchat
            && !is_room_message
            && !self.joined_mucs.contains(&conversation_jid)
            && !self.joining_mucs.contains(&conversation_jid)
        {
            if let Some(ref sid) = record.stanza_id {
                self.live_mam_newest_id = Some(sid.clone());
                self.mam_cursor_dirty = true;
            }
        }
        if effective_from_archive
            && incoming_is_encrypted
            && !permanent_ox_rejection
            && !is_retracted
            && record
                .security
                .as_ref()
                .is_some_and(|s| matches!(s.trust, MessageTrust::Rejected | MessageTrust::Untrusted))
        {
            let archive_kv_key = format!("{}\0{}", conversation_jid, record.id);
            let kv_val = match effective_archive_timestamp {
                Some(dt) => dt.timestamp_millis().to_string(),
                None => "none".to_owned(),
            };
            let _ = self
                .store
                .put_kv(
                    KV_NS_ARCHIVED_OX_MESSAGES,
                    &archive_kv_key,
                    kv_val.as_bytes(),
                )
                .await;
        }
        let updated_conv = self
            .update_conversation_last_message_with_existing(
                &conversation_jid,
                conv_kind,
                &record,
                increment_unread,
                mentioned,
                existing_conv,
            )
            .await?;

        if let Some(qid) = active_mam_query_id {
            if let Some(entry) = self.active_mam_queries.get_mut(qid) {
                entry.stored_message_count = entry.stored_message_count.saturating_add(1);
            }
        }

        self.events.emit(CoreEvent::MessageReceived {
            account_jid: self.account_jid.clone(),
            message: strip_raw_xml_for_event(record.clone()),
            from_archive: is_historical,
        });
        self.events.emit(CoreEvent::ConversationUpdated {
            account_jid: self.account_jid.clone(),
            conversation: self.enrich_conversation(updated_conv.clone()),
        });

        // Auto-send XEP-0184 delivery receipt if requested on a direct live 1:1 incoming message
        // (NEVER for Carbons copies or bare non-MUC receipts on MUC whispers).
        if !from_archive
            && !outgoing
            && !is_groupchat
            && !is_muc_whisper
            && msg.carbon.is_none()
            && matches!(msg.receipt, Some(Receipt::Request))
        {
            if let Some(ref orig_id) = msg.id {
                let ack = build_message(&ChatMessage {
                    id: Some(next_id("rcpt")),
                    to: Some(from_full.clone()),
                    msg_type: MessageType::Chat,
                    receipt: Some(Receipt::Received(orig_id.clone())),
                    ..ChatMessage::default()
                });
                if let Ok(client) = self.require_client_mut() {
                    let _ = client.send_stanza(ack).await;
                }
            }
        }

        // Emit OS/headless Notification for new live incoming unread messages respecting mute
        // and MUC `notify_level` ("none" / "mentions" [default for MUC] / "all").
        let should_notify = if !increment_unread || updated_conv.muted {
            false
        } else if conv_kind == ConversationKind::Groupchat {
            let level = self.conv_notify_levels.get(&conversation_jid).cloned();
            let effective = match level.as_deref() {
                Some(l) => l.to_ascii_lowercase(),
                None => self
                    .store
                    .list_bookmarks()
                    .await
                    .ok()
                    .and_then(|bms| {
                        bms.into_iter()
                            .find(|b| canonical_bare_jid(&b.room_jid) == conversation_jid)
                            .and_then(|b| b.notify_level)
                    })
                    .map(|l| l.to_ascii_lowercase())
                    .unwrap_or_else(|| "mentions".to_owned()),
            };
            match effective.as_str() {
                "none" | "off" => false,
                "all" => true,
                _ => mentioned,
            }
        } else {
            true
        };

        if should_notify {
            let unread_total = self.compute_unread_total().await.unwrap_or(1);
            let is_encrypted = record.security.is_some();
            let is_pqc = record
                .security
                .as_ref()
                .map(|s| s.decrypted_with_pqc)
                .unwrap_or(false);
            let sender_label = record
                .sender_nick
                .clone()
                .unwrap_or_else(|| bare_jid(&record.sender_jid).to_owned());
            let title = updated_conv
                .name
                .clone()
                .unwrap_or_else(|| sender_label.clone());
            let body_is_aesgcm_fallback = record
                .body
                .trim()
                .as_bytes()
                .get(..9)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"aesgcm://"));
            let safe_body = if !record.body.is_empty() && !body_is_aesgcm_fallback {
                record.body.clone()
            } else if let Some(att) = record.attachments.first() {
                format!("Attachment: {}", att.name.as_deref().unwrap_or("file"))
            } else if body_is_aesgcm_fallback {
                "Attachment: encrypted file".into()
            } else {
                "New message".into()
            };
            let notif_body = match record.security.as_ref().map(|s| s.trust) {
                Some(MessageTrust::Rejected) => "New encrypted message (decryption failed)".into(),
                Some(MessageTrust::Untrusted) => {
                    format!("⚠ Unverified encrypted message: {}", safe_body)
                }
                _ => safe_body,
            };

            self.events.emit(CoreEvent::Notification(NotificationPayload {
                account_jid: self.account_jid.clone(),
                conversation_jid,
                conversation_kind: conv_kind,
                message_id: record.id,
                title,
                body: notif_body,
                sender: sender_label,
                is_encrypted,
                is_pqc,
                unread_total,
                timestamp_ms: record.timestamp_ms,
            }));
        }

        Ok(())
    }

    async fn handle_pep_event(&mut self, pep: yakyu_xmpp::stanza::pep::PepEvent) -> CoreResult<()> {
        let from_bare = canonical_bare_jid(&pep.from);
        match pep.node.as_str() {
            n if n == ns::OPENPGP_PUBLIC_KEYS => {
                if !self.is_known_peer_for_pep(&from_bare).await {
                    tracing::debug!(
                        "ignoring unsolicited OX public-keys PEP event from unknown peer '{from_bare}'"
                    );
                    return Ok(());
                }
                if let PepEventKind::Items { items, .. } = pep.kind {
                    if let Some(entries) = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .and_then(parse_ox_public_keys_list)
                    {
                        let missing = self
                            .openpgp
                            .missing_peer_key_fingerprints(
                                &from_bare,
                                &entries,
                                false,
                                self.store.as_ref(),
                            )
                            .await?;
                        let mut fetch_aborted = false;
                        let mut any_fetch_incomplete = false;
                        let mut rejected_fps = BTreeSet::new();
                        if !missing.is_empty() && self.is_connected() {
                            let upper_items: Vec<(String, String, String)> = missing
                                .into_iter()
                                .take(yakyu_xmpp::stanza::pep::MAX_OX_PUBLIC_KEYS_PER_PEER)
                                .map(|fp| {
                                    let upper_fp = yakyu_openpgp::to_xep0373_fingerprint(&fp);
                                    let node = ox_public_key_node(&upper_fp);
                                    (fp, upper_fp, node)
                                })
                                .collect();
                            let upper_iqs: Vec<Element> = upper_items
                                .iter()
                                .map(|(_, _, node)| {
                                    build_pep_query_iq(Some(&from_bare), node, None, Some(1), None)
                                })
                                .collect();
                            match self
                                .require_client_mut()?
                                .send_iqs_pipelined(upper_iqs, Some(10_000))
                                .await
                            {
                                Ok(mut key_results) => {
                                    let mut lower_fallback_indices: Vec<usize> = Vec::new();
                                    let mut lower_fallback_iqs: Vec<Element> = Vec::new();
                                    for (idx, (_, upper_fp, node)) in upper_items.iter().enumerate()
                                    {
                                        let should_try_lowercase = match &key_results[idx] {
                                            Err(yakyu_xmpp::XmppError::StanzaError(info))
                                                if info.condition == "item-not-found" =>
                                            {
                                                true
                                            }
                                            Ok(reply) => parse_pep_items_iq(reply)
                                                .map(|items| {
                                                    items
                                                        .first()
                                                        .and_then(|i| i.payload.as_ref())
                                                        .is_none()
                                                })
                                                .unwrap_or(false),
                                            _ => false,
                                        };
                                        if should_try_lowercase {
                                            let lower_node = format!(
                                                "{}:{}",
                                                ns::OPENPGP_PUBLIC_KEYS,
                                                upper_fp.to_ascii_lowercase()
                                            );
                                            if lower_node != *node {
                                                lower_fallback_indices.push(idx);
                                                lower_fallback_iqs.push(build_pep_query_iq(
                                                    Some(&from_bare),
                                                    &lower_node,
                                                    None,
                                                    Some(1),
                                                    None,
                                                ));
                                            }
                                        }
                                    }
                                    if !lower_fallback_iqs.is_empty() {
                                        match self
                                            .require_client_mut()?
                                            .send_iqs_pipelined(lower_fallback_iqs, Some(10_000))
                                            .await
                                        {
                                            Ok(lower_replies) => {
                                                for (slot_idx, lower_res) in lower_fallback_indices
                                                    .into_iter()
                                                    .zip(lower_replies)
                                                {
                                                    key_results[slot_idx] = lower_res;
                                                }
                                            }
                                            Err(_) => {
                                                fetch_aborted = true;
                                                any_fetch_incomplete = true;
                                            }
                                        }
                                    }
                                    if !fetch_aborted {
                                        for ((fp, upper_fp, _), key_res) in
                                            upper_items.into_iter().zip(key_results)
                                        {
                                            match key_res {
                                                Ok(reply) => {
                                                    let parsed_raw = parse_pep_items_iq(&reply)
                                                        .ok()
                                                        .and_then(|key_items| {
                                                            key_items
                                                                .first()
                                                                .and_then(|i| i.payload.as_ref())
                                                                .and_then(|el| {
                                                                    parse_ox_pubkey(el).ok()
                                                                })
                                                        });
                                                    if let Some(raw) = parsed_raw {
                                                        if self
                                                            .openpgp
                                                            .ingest_peer_pubkey(
                                                                &from_bare,
                                                                Some(&fp),
                                                                &raw,
                                                                self.store.as_ref(),
                                                            )
                                                            .await
                                                            .is_err()
                                                        {
                                                            rejected_fps.insert(upper_fp);
                                                        }
                                                    } else {
                                                        rejected_fps.insert(upper_fp);
                                                    }
                                                }
                                                Err(
                                                    err @ (yakyu_xmpp::XmppError::Timeout(_)
                                                    | yakyu_xmpp::XmppError::Disconnected(_)
                                                    | yakyu_xmpp::XmppError::Transport(_)),
                                                ) => {
                                                    if matches!(
                                                        err,
                                                        yakyu_xmpp::XmppError::Timeout(_)
                                                    ) && self
                                                        .openpgp
                                                        .has_cached_cert_for_fp(&from_bare, &upper_fp)
                                                    {
                                                        continue;
                                                    }
                                                    fetch_aborted = true;
                                                    any_fetch_incomplete = true;
                                                    break;
                                                }
                                                Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                                                    if matches!(
                                                        info.condition.as_str(),
                                                        "item-not-found"
                                                            | "feature-not-implemented"
                                                            | "service-unavailable"
                                                            | "forbidden"
                                                            | "not-authorized"
                                                            | "subscription-required"
                                                            | "bad-request"
                                                            | "malformed-xml"
                                                    ) =>
                                                {
                                                    rejected_fps.insert(upper_fp);
                                                }
                                                Err(_) => {
                                                    if !self
                                                        .openpgp
                                                        .has_cached_cert_for_fp(&from_bare, &upper_fp)
                                                    {
                                                        any_fetch_incomplete = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(_) => {
                                    fetch_aborted = true;
                                    any_fetch_incomplete = true;
                                }
                            }
                        }
                        let effective_entries: Vec<_> = entries
                            .iter()
                            .filter(|e| {
                                !rejected_fps
                                    .contains(&yakyu_openpgp::to_xep0373_fingerprint(&e.fingerprint))
                            })
                            .cloned()
                            .collect();
                        let can_commit = !fetch_aborted
                            && !any_fetch_incomplete
                            && (entries.is_empty()
                                || !rejected_fps.is_empty()
                                || self
                                    .openpgp
                                    .has_any_cached_key_for_entries(
                                        &from_bare,
                                        &effective_entries,
                                        self.store.as_ref(),
                                    )
                                    .await?);
                        if can_commit {
                            if entries.is_empty() {
                                self.openpgp.mark_peer_confirmed_no_keys(&from_bare);
                            } else {
                                self.openpgp.clear_peer_confirmed_no_keys(&from_bare);
                            }
                            let _ = self
                                .openpgp
                                .ingest_peer_key_list(
                                    &from_bare,
                                    &effective_entries,
                                    self.store.as_ref(),
                                )
                                .await?;
                            self.openpgp.clear_peer_keyset_incomplete(&from_bare);
                            self.openpgp.mark_peer_key_fresh(&from_bare);
                            self.stale_peer_keys_needing_refresh.remove(&from_bare);
                            let keys = self
                                .openpgp
                                .peer_key_summaries(&from_bare, self.store.as_ref())
                                .await?;
                            self.emit_openpgp_status_if_pqc_pins_changed();
                            self.events.emit(CoreEvent::PeerKeysUpdated {
                                account_jid: self.account_jid.clone(),
                                peer_jid: from_bare.clone(),
                                keys,
                            });
                            let _ = self
                                .redecrypt_pending_messages_scoped(Some(&from_bare), false)
                                .await;
                        } else {
                            self.openpgp.mark_peer_keyset_incomplete(&from_bare);
                            self.emit_openpgp_status_if_pqc_pins_changed();
                        }
                    }
                }
            }
            n if n == ns::MDS_DISPLAYED => {
                if from_bare != self.account_jid {
                    tracing::warn!(
                        "ignoring spoofed MDS PEP event from foreign sender '{from_bare}'"
                    );
                    return Ok(());
                }
                if let PepEventKind::Items { items, .. } = pep.kind {
                    for item in items {
                        if let Some(m) = parse_mds_item(&item) {
                            let conv = canonical_bare_jid(&m.conversation_jid);
                            let rec = ReadMarkerRecord {
                                account_jid: self.account_jid.clone(),
                                conversation_jid: conv.clone(),
                                last_read_stanza_id: m.stanza_id,
                                last_read_at_ms: now_ms(),
                            };
                            self.store.put_read_marker(&rec).await?;
                            self.clear_unread_and_emit_conversation(&conv).await?;
                            self.events.emit(CoreEvent::ReadMarkerUpdated {
                                account_jid: self.account_jid.clone(),
                                marker: rec,
                            });
                        }
                    }
                }
            }
            n if n == ns::BOOKMARKS => {
                if from_bare != self.account_jid {
                    tracing::warn!(
                        "ignoring spoofed Bookmarks PEP event from foreign sender '{from_bare}'"
                    );
                    return Ok(());
                }
                if let PepEventKind::Items {
                    items,
                    retracted_ids,
                } = pep.kind
                {
                    for id in retracted_ids {
                        let room_bare = canonical_bare_jid(&id);
                        self.bookmark_foreign_extensions.remove(&room_bare);
                        let _ = self.store.remove_bookmark(&room_bare).await?;
                    }
                    let mut autojoin_rooms: Vec<(String, String, Option<String>)> = Vec::new();
                    for item in items {
                        if let Some(el) = item.payload {
                            let wrapper = Element::builder("item", ns::PUBSUB)
                                .attr(nc("id"), item.id.as_str())
                                .append(el)
                                .build();
                            if let Some(bm) = parse_bookmark_item(&wrapper) {
                                let room_bare = canonical_bare_jid(&bm.jid);
                                self.known_muc_jids.insert(room_bare.clone());
                                if !bm.foreign_extensions.is_empty() {
                                    self.bookmark_foreign_extensions
                                        .insert(room_bare.clone(), bm.foreign_extensions);
                                }
                                let rec = MucBookmarkRecord {
                                    room_jid: room_bare.clone(),
                                    name: bm.name,
                                    nick: bm.nick.clone(),
                                    autojoin: bm.autojoin,
                                    password: bm.password.clone(),
                                    notify_level: bm.notify_level.clone(),
                                };
                                self.store.upsert_bookmark(&rec).await?;
                                self.sync_room_notify_level_from_bookmark(
                                    &room_bare,
                                    bm.notify_level.as_deref(),
                                )
                                .await?;
                                if bm.autojoin
                                    && self.is_connected()
                                    && !self.joined_mucs.contains(&room_bare)
                                    && !self.joining_mucs.contains(&room_bare)
                                {
                                    let nick = bm
                                        .nick
                                        .filter(|s| !s.trim().is_empty())
                                        .or_else(|| self.own_nickname.clone())
                                        .unwrap_or_else(|| self.default_nick());
                                    autojoin_rooms.push((room_bare, nick, bm.password));
                                }
                            }
                        }
                    }
                    let bookmarks = self.store.list_bookmarks().await?;
                    self.ensure_bookmark_conversations(&bookmarks).await?;
                    self.events.emit(CoreEvent::BookmarksUpdated {
                        account_jid: self.account_jid.clone(),
                        bookmarks,
                    });
                    let autojoin_room_jids: Vec<String> = autojoin_rooms
                        .iter()
                        .map(|(room, _, _)| room.clone())
                        .collect();
                    let acked_nonanon = self
                        .prefetch_autojoin_non_anonymous_disco(&autojoin_room_jids)
                        .await;
                    for (room, nick, password) in autojoin_rooms {
                        if self.should_skip_autojoin_from_cached_features(&room, &acked_nonanon) {
                            continue;
                        }
                        let room_supports_mam = self
                            .muc_room_features
                            .get(&room)
                            .is_some_and(|feats| feats.iter().any(|f| f == ns::MAM));
                        let join_max = if room_supports_mam { Some(0) } else { Some(50) };
                        let _ = self
                            .send_muc_join_internal(&room, &nick, password, join_max)
                            .await;
                    }
                }
            }
            n if n == VERIFICATION_SETS_NODE || n == ns::FLUUX_VERIFICATIONS_V0 => {
                if n == ns::FLUUX_VERIFICATIONS_V0 && self.openpgp.is_sets_adopted() {
                    tracing::debug!(
                        "ignoring legacy v0 verification sync PEP event after v1 sets adoption"
                    );
                    return Ok(());
                }
                if from_bare == self.account_jid {
                    if let PepEventKind::Items { items, .. } = pep.kind {
                        if let Some(el) = items.first().and_then(|i| i.payload.as_ref()) {
                            if let Ok(outcome) = self
                                .openpgp
                                .apply_verification_sync_element(el, self.store.as_ref())
                                .await
                            {
                                self.emit_openpgp_status_if_pqc_pins_changed();
                                if outcome.applied
                                    && (outcome.changed_decisions > 0
                                        || !outcome.changed_peers.is_empty())
                                {
                                    self.events.emit(CoreEvent::TrustStateChanged {
                                        account_jid: self.account_jid.clone(),
                                        verdict: self.openpgp.trust_verdict().clone(),
                                        peer_jid: None,
                                    });
                                    self.emit_all_peer_keys_updated();
                                    let _ =
                                        self.redecrypt_pending_messages_scoped(None, true).await;
                                }
                            }
                        }
                    }
                }
            }
            n if n == ns::AVATAR_METADATA => {
                if let PepEventKind::Items { items, .. } = pep.kind {
                    if let Some(info_opt) = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .and_then(parse_avatar_metadata)
                    {
                        let hash = info_opt.map(|info| info.id);
                        self.invalidate_avatar_cache_if_hash_changed(&from_bare, hash.as_deref())
                            .await;
                        if from_bare == self.account_jid {
                            self.own_avatar_hash = hash.clone();
                            let _ = self.update_account_profile(None, Some(hash.clone())).await;
                        }
                        if let Some(mut conv) = self.store.get_conversation(&from_bare).await? {
                            conv.avatar_hash = hash;
                            self.store.upsert_conversation(&conv).await?;
                            self.events.emit(CoreEvent::ConversationUpdated {
                                account_jid: self.account_jid.clone(),
                                conversation: self.enrich_conversation(conv),
                            });
                        }
                    }
                }
            }
            n if n == ns::NICK => {
                if from_bare != self.account_jid {
                    return Ok(());
                }
                if let PepEventKind::Items { items, .. } = pep.kind {
                    let nick = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .and_then(parse_nick);
                    self.own_nickname = nick.clone();
                    let _ = self.update_account_profile(Some(nick), None).await;
                }
            }
            n if n == ns::FLUUX_SAVED_MESSAGES => {
                if from_bare != self.account_jid {
                    tracing::warn!(
                        "ignoring spoofed Saved Messages PEP event from foreign sender '{from_bare}'"
                    );
                    return Ok(());
                }
                if let PepEventKind::Items {
                    items,
                    retracted_ids,
                } = pep.kind
                {
                    let upserts = self.decode_saved_message_items(items).await?;
                    if !upserts.is_empty() || !retracted_ids.is_empty() {
                        self.events.emit(CoreEvent::SavedMessagesUpdated {
                            account_jid: self.account_jid.clone(),
                            upserts,
                            removed_ids: retracted_ids,
                        });
                    }
                }
            }
            n if n == ns::FLUUX_CONVERSATIONS => {
                if from_bare != self.account_jid {
                    tracing::warn!(
                        "ignoring spoofed Conversations PEP event from foreign sender '{from_bare}'"
                    );
                    return Ok(());
                }
                if let PepEventKind::Items { items, .. } = pep.kind {
                    if let Some(entries) = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .and_then(parse_conversation_list_element)
                    {
                        self.apply_conversation_list_pep(&entries).await?;
                    }
                }
            }
            n if n == ns::FLUUX_PINNED_CONVERSATIONS => {
                if from_bare != self.account_jid {
                    tracing::warn!(
                        "ignoring spoofed Pinned Conversations PEP event from foreign sender '{from_bare}'"
                    );
                    return Ok(());
                }
                if let PepEventKind::Items { items, .. } = pep.kind {
                    if let Some(entries) = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .and_then(parse_pinned_conversations_element)
                    {
                        let mut seen = HashSet::new();
                        let mut normalized = Vec::with_capacity(entries.len());
                        for entry in entries {
                            let jid = canonical_bare_jid(&entry.jid);
                            if jid.is_empty() || !seen.insert(jid.clone()) {
                                continue;
                            }
                            normalized.push(PinnedConversationItem {
                                jid,
                                kind: entry.kind,
                            });
                        }
                        self.events.emit(CoreEvent::PinnedConversationsUpdated {
                            account_jid: self.account_jid.clone(),
                            items: normalized,
                        });
                    }
                }
            }
            n if n == ns::FLUUX_IGNORED => {
                if from_bare != self.account_jid {
                    return Ok(());
                }
                if let PepEventKind::Items { items, .. } = pep.kind {
                    if let Some(jids) = items
                        .first()
                        .and_then(|i| i.payload.as_ref())
                        .and_then(parse_ignored_users_element)
                    {
                        let normalized: Vec<String> = jids
                            .into_iter()
                            .map(|j| canonical_bare_jid(&j))
                            .filter(|j| !j.is_empty())
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect();
                        self.ignored_users = normalized.clone();
                        if let Ok(serialized) = serde_json::to_vec(&normalized) {
                            let _ = self
                                .store
                                .put_kv(KV_NS_XMPP_SYNC, KV_IGNORED_USERS_JSON, &serialized)
                                .await;
                        }
                        self.events.emit(CoreEvent::IgnoredUsersUpdated {
                            account_jid: self.account_jid.clone(),
                            jids: normalized,
                        });
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn resolve_message_id(
        &self,
        conversation_jid: &str,
        id_or_stanza_id: &str,
    ) -> CoreResult<Option<String>> {
        if let Some(m) = self
            .store
            .get_message_in_conversation(conversation_jid, id_or_stanza_id)
            .await?
        {
            return Ok(Some(m.id));
        }
        if let Some(m) = self
            .store
            .get_message_by_stanza_id(conversation_jid, id_or_stanza_id)
            .await?
        {
            return Ok(Some(m.id));
        }
        if let Some(m) = self
            .store
            .get_message_by_origin_id(conversation_jid, id_or_stanza_id)
            .await?
        {
            return Ok(Some(m.id));
        }
        Ok(None)
    }

    fn is_ox_signer_authorized_for_encrypted_target(
        &self,
        target: &MessageRecord,
        ctx: &MutationSenderContext<'_>,
        incoming_is_encrypted: bool,
        incoming_ox_signer: Option<(&str, &str)>,
    ) -> bool {
        if !incoming_is_encrypted {
            return false;
        }
        let Some((in_fp, in_jid)) = incoming_ox_signer else {
            return false;
        };
        if let Some(target_fp) = target
            .security
            .as_ref()
            .and_then(|s| s.fingerprint.as_deref())
        {
            return target_fp.eq_ignore_ascii_case(in_fp)
                || self.openpgp.fingerprint_belongs_to_jid(in_jid, target_fp);
        }
        if target.outgoing {
            return canonical_bare_jid(in_jid) == self.account_jid;
        }
        if ctx.is_room_message {
            return target_has_strong_muc_sender_binding(target, ctx);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn apply_authorized_message_update(
        &self,
        conversation_jid: &str,
        update: &MessageUpdate,
        new_body: Option<&str>,
        new_attachments: &[AttachmentRecord],
        new_references: &[MessageReferenceRecord],
        new_forwarded: Option<&ForwardedCopyRecord>,
        correction_id: Option<&str>,
        ts_ms: i64,
        sender_ctx: &MutationSenderContext<'_>,
        sender_identity: &str,
        incoming_is_encrypted: bool,
        incoming_ox_signer: Option<(&str, &str)>,
    ) -> CoreResult<MessageUpdateOutcome> {
        match update {
            MessageUpdate::Edit { target_id } => {
                if new_body.is_none() && new_attachments.is_empty() && new_forwarded.is_none() {
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                let Some(local_id) = self.resolve_message_id(conversation_jid, target_id).await?
                else {
                    return Ok(MessageUpdateOutcome::TargetNotFound);
                };
                let Some(mut target) = self
                    .store
                    .get_message_in_conversation(conversation_jid, &local_id)
                    .await?
                else {
                    return Ok(MessageUpdateOutcome::TargetNotFound);
                };
                if target.retracted {
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                if target.conversation_jid != conversation_jid {
                    tracing::warn!(
                        "rejecting cross-conversation Edit targeting '{}' from '{}'",
                        target.conversation_jid,
                        conversation_jid
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                if sender_ctx.is_room_message
                    && message_record_is_muc_whisper(&target) != sender_ctx.is_whisper
                {
                    tracing::warn!(
                        "rejecting cross-scope MUC Edit (whisper={}) targeting message '{}'",
                        sender_ctx.is_whisper,
                        local_id
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                if !is_sender_authorized_for_mutation(&target, sender_ctx) {
                    tracing::warn!(
                        "rejecting spoofed Edit on message '{}' from unauthorized sender '{}'",
                        local_id,
                        sender_ctx.from_full
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                // Security (P0-9 & R42 P1-2): NEVER allow an unencrypted `<replace>` or a
                // different author's OX key (e.g. MUC nick reuse without occupant-id) to overwrite
                // an encrypted message!
                let target_is_encrypted = target
                    .security
                    .as_ref()
                    .is_some_and(|s| s.trust != MessageTrust::Plaintext);
                if target_is_encrypted
                    && !self.is_ox_signer_authorized_for_encrypted_target(
                        &target,
                        sender_ctx,
                        incoming_is_encrypted,
                        incoming_ox_signer,
                    )
                {
                    tracing::warn!(
                        "rejecting unauthorized or mismatched-signer <replace> targeting encrypted message '{}'",
                        local_id
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                let extras = target.extras.get_or_insert_with(MessageExtras::default);
                if extras.original_body.is_none() {
                    extras.original_body = Some(target.body.clone());
                }
                if let Some(cid) = correction_id.filter(|s| !s.is_empty()) {
                    if !extras.correction_stanza_ids.iter().any(|id| id == cid) {
                        extras.correction_stanza_ids.push(cid.to_owned());
                    }
                }
                if !new_references.is_empty() {
                    extras.references = new_references.to_vec();
                }
                if let Some(fwd) = new_forwarded {
                    extras.forwarded = Some(fwd.clone());
                }
                if let Some(body_text) = new_body {
                    target.body = body_text.to_owned();
                }
                if !new_attachments.is_empty() {
                    target.attachments = new_attachments.to_vec();
                }
                target.edited_at_ms = Some(ts_ms);
                self.store.upsert_message(&target).await?;
                self.refresh_conversation_preview_if_latest(&target).await?;
                self.events.emit(CoreEvent::MessageUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation_jid: conversation_jid.to_owned(),
                    message: strip_raw_xml_for_event(target),
                });
                Ok(MessageUpdateOutcome::Applied)
            }
            MessageUpdate::Retract { target_id } => {
                let Some(local_id) = self.resolve_message_id(conversation_jid, target_id).await?
                else {
                    return Ok(MessageUpdateOutcome::TargetNotFound);
                };
                let Some(mut target) = self
                    .store
                    .get_message_in_conversation(conversation_jid, &local_id)
                    .await?
                else {
                    return Ok(MessageUpdateOutcome::TargetNotFound);
                };
                if target.retracted {
                    return Ok(MessageUpdateOutcome::Applied);
                }
                if target.conversation_jid != conversation_jid {
                    tracing::warn!(
                        "rejecting cross-conversation Retract targeting '{}' from '{}'",
                        target.conversation_jid,
                        conversation_jid
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                if sender_ctx.is_room_message
                    && message_record_is_muc_whisper(&target) != sender_ctx.is_whisper
                {
                    tracing::warn!(
                        "rejecting cross-scope MUC Retract (whisper={}) targeting message '{}'",
                        sender_ctx.is_whisper,
                        local_id
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                if !is_sender_authorized_for_mutation(&target, sender_ctx) {
                    tracing::warn!(
                        "rejecting spoofed Retract on message '{}' from unauthorized sender '{}'",
                        local_id,
                        sender_ctx.from_full
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                let target_is_encrypted = target
                    .security
                    .as_ref()
                    .is_some_and(|s| s.trust != MessageTrust::Plaintext);
                if target_is_encrypted
                    && !self.is_ox_signer_authorized_for_encrypted_target(
                        &target,
                        sender_ctx,
                        incoming_is_encrypted,
                        incoming_ox_signer,
                    )
                {
                    tracing::warn!(
                        "rejecting unauthorized or mismatched-signer <retract> targeting encrypted message '{}'",
                        local_id
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                target.retracted = true;
                target.body.clear();
                target.attachments.clear();
                target.raw_xml = None;
                self.store.upsert_message(&target).await?;
                self.refresh_conversation_preview_if_latest(&target).await?;
                self.events.emit(CoreEvent::MessageUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation_jid: conversation_jid.to_owned(),
                    message: strip_raw_xml_for_event(target),
                });
                Ok(MessageUpdateOutcome::Applied)
            }
            MessageUpdate::Reactions { target_id, emojis } => {
                let Some(local_id) = self.resolve_message_id(conversation_jid, target_id).await?
                else {
                    return Ok(MessageUpdateOutcome::TargetNotFound);
                };
                let Some(target) = self
                    .store
                    .get_message_in_conversation(conversation_jid, &local_id)
                    .await?
                else {
                    return Ok(MessageUpdateOutcome::TargetNotFound);
                };
                if target.retracted || target.conversation_jid != conversation_jid {
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                if sender_ctx.is_room_message
                    && message_record_is_muc_whisper(&target) != sender_ctx.is_whisper
                {
                    tracing::warn!(
                        "rejecting cross-scope MUC Reactions (whisper={}) targeting message '{}'",
                        sender_ctx.is_whisper,
                        local_id
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                let target_is_encrypted = target
                    .security
                    .as_ref()
                    .is_some_and(|s| s.trust != MessageTrust::Plaintext);
                if target_is_encrypted && !incoming_is_encrypted {
                    tracing::warn!(
                        "rejecting plaintext <reactions> targeting encrypted message '{}'",
                        local_id
                    );
                    return Ok(MessageUpdateOutcome::Rejected);
                }
                self.apply_reactions_update(
                    conversation_jid,
                    &local_id,
                    sender_identity,
                    emojis,
                    ts_ms,
                )
                .await?;
                Ok(MessageUpdateOutcome::Applied)
            }
            MessageUpdate::RetractedTombstone { .. } => Ok(MessageUpdateOutcome::Rejected),
        }
    }

    async fn retract_by_id_or_stanza_id(
        &self,
        conversation_jid: &str,
        id_or_stanza_id: &str,
        moderation: Option<&yakyu_xmpp::stanza::muc::ModerationInfo>,
    ) -> CoreResult<Option<String>> {
        if let Some(local_id) = self
            .resolve_message_id(conversation_jid, id_or_stanza_id)
            .await?
        {
            if let Some(mut msg) = self
                .store
                .get_message_in_conversation(conversation_jid, &local_id)
                .await?
            {
                msg.retracted = true;
                msg.body.clear();
                msg.attachments.clear();
                msg.raw_xml = None;
                if let Some(mod_info) = moderation {
                    let extras = msg.extras.get_or_insert_with(MessageExtras::default);
                    extras.is_moderated = true;
                    extras.moderated_by = mod_info.moderated_by.clone();
                    extras.moderation_reason = mod_info.reason.clone();
                }
                self.store.upsert_message(&msg).await?;
                self.refresh_conversation_preview_if_latest(&msg).await?;
                return Ok(Some(local_id));
            }
        }
        Ok(None)
    }

    async fn apply_reactions_update(
        &self,
        conversation_jid: &str,
        target_id: &str,
        sender: &str,
        emojis: &[String],
        timestamp: i64,
    ) -> CoreResult<()> {
        let Some(mut msg) = (match self
            .store
            .get_message_in_conversation(conversation_jid, target_id)
            .await?
        {
            Some(m) => Some(m),
            None => match self.resolve_message_id(conversation_jid, target_id).await? {
                Some(real_id) => {
                    self.store
                        .get_message_in_conversation(conversation_jid, &real_id)
                        .await?
                }
                None => None,
            },
        }) else {
            return Ok(());
        };
        msg.reactions.retain(|r| r.sender != sender);
        let mut seen = BTreeSet::new();
        for emoji in emojis {
            if emoji.trim().is_empty() || emoji.len() > MAX_REACTION_EMOJI_BYTES {
                continue;
            }
            if !seen.insert(emoji.as_str()) {
                continue;
            }
            if seen.len() > MAX_REACTIONS_PER_SENDER {
                break;
            }
            msg.reactions.push(ReactionRecord {
                sender: sender.to_owned(),
                emoji: emoji.clone(),
                timestamp,
            });
        }
        self.store.upsert_message(&msg).await?;
        self.events.emit(CoreEvent::MessageUpdated {
            account_jid: self.account_jid.clone(),
            conversation_jid: msg.conversation_jid.clone(),
            message: strip_raw_xml_for_event(msg),
        });
        Ok(())
    }

    async fn update_conversation_last_message(
        &self,
        conversation_jid: &str,
        kind: ConversationKind,
        msg: &MessageRecord,
        increment_unread: bool,
    ) -> CoreResult<ConversationRecord> {
        self.update_conversation_last_message_with_existing(
            conversation_jid,
            kind,
            msg,
            increment_unread,
            false,
            None,
        )
        .await
    }

    async fn update_conversation_last_message_with_existing(
        &self,
        conversation_jid: &str,
        kind: ConversationKind,
        msg: &MessageRecord,
        increment_unread: bool,
        increment_mention: bool,
        existing: Option<ConversationRecord>,
    ) -> CoreResult<ConversationRecord> {
        let mut conv = match existing {
            Some(c) => c,
            None => {
                self.ensure_conversation_exists(conversation_jid, kind)
                    .await?
            }
        };
        let is_newer = conv
            .last_message_at
            .map(|prev| msg.timestamp_ms >= prev)
            .unwrap_or(true);
        if is_newer {
            conv.last_message_id = Some(msg.id.clone());
            conv.last_message_at = Some(msg.timestamp_ms);
            conv.last_message_preview =
                format_message_preview(msg, 160).or_else(|| conv.last_message_preview.clone());
        }
        if increment_unread {
            conv.unread_count = conv.unread_count.saturating_add(1);
        }
        if increment_mention {
            conv.mention_count = conv.mention_count.saturating_add(1);
        }
        self.store.upsert_conversation(&conv).await?;
        Ok(conv)
    }

    async fn sync_room_notify_level_from_bookmark(
        &mut self,
        room_bare: &str,
        bm_notify_level: Option<&str>,
    ) -> CoreResult<()> {
        let prev_level = self.conv_notify_levels.get(room_bare).cloned();
        let next_level = bm_notify_level
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let kv_key = format!("{KV_CONV_NOTIFY_PREFIX}{room_bare}");
        match next_level {
            Some(ref lvl) => {
                self.conv_notify_levels
                    .insert(room_bare.to_owned(), lvl.clone());
                let _ = self
                    .store
                    .put_kv(KV_NS_CONV_PREFS, &kv_key, lvl.as_bytes())
                    .await;
            }
            None => {
                self.conv_notify_levels.remove(room_bare);
                let _ = self.store.delete_kv(KV_NS_CONV_PREFS, &kv_key).await;
            }
        }
        if prev_level != next_level {
            if let Some(conv) = self.store.get_conversation(room_bare).await? {
                self.events.emit(CoreEvent::ConversationUpdated {
                    account_jid: self.account_jid.clone(),
                    conversation: self.enrich_conversation(conv),
                });
            }
        }
        Ok(())
    }

    fn emit_openpgp_status_if_pqc_pins_changed(&mut self) {
        if self.openpgp.take_pqc_pins_changed() {
            let status = self.openpgp.account_status();
            self.events.emit(CoreEvent::OpenPgpStatusChanged {
                account_jid: self.account_jid.clone(),
                status,
            });
        }
    }

    async fn is_known_peer_for_pep(&self, peer_bare: &str) -> bool {
        if peer_bare.is_empty() {
            return false;
        }
        if peer_bare == self.account_jid || self.openpgp.has_cached_active_peer_key(peer_bare) {
            return true;
        }
        if self
            .muc_occupants
            .values()
            .any(|room| {
                room.values().any(|occ| {
                    occ.real_jid
                        .as_deref()
                        .is_some_and(|j| canonical_bare_jid(j) == peer_bare)
                })
            })
        {
            return true;
        }
        if self
            .store
            .get_conversation(peer_bare)
            .await
            .ok()
            .flatten()
            .is_some()
        {
            return true;
        }
        self.store
            .list_roster()
            .await
            .ok()
            .is_some_and(|roster| roster.iter().any(|r| canonical_bare_jid(&r.jid) == peer_bare))
    }

    async fn repair_conversation_last_message_if_deleted(
        &self,
        conversation_jid: &str,
        deleted_msg_id: &str,
    ) -> CoreResult<()> {
        let Some(mut conv) = self.store.get_conversation(conversation_jid).await? else {
            return Ok(());
        };
        if conv.last_message_id.as_deref() != Some(deleted_msg_id) {
            return Ok(());
        }
        let latest = self
            .store
            .list_messages(&MessagePageQuery {
                conversation_jid: conversation_jid.to_owned(),
                before_timestamp_ms: None,
                before_id: None,
                limit: 1,
            })
            .await?
            .into_iter()
            .last();
        conv.last_message_id = latest.as_ref().map(|m| m.id.clone());
        conv.last_message_at = latest.as_ref().map(|m| m.timestamp_ms);
        conv.last_message_preview = latest.as_ref().and_then(|m| format_message_preview(m, 160));
        self.store.upsert_conversation(&conv).await?;
        self.events.emit(CoreEvent::ConversationUpdated {
            account_jid: self.account_jid.clone(),
            conversation: self.enrich_conversation(conv),
        });
        Ok(())
    }

    async fn refresh_conversation_preview_if_latest(&self, msg: &MessageRecord) -> CoreResult<()> {
        let Some(mut conv) = self.store.get_conversation(&msg.conversation_jid).await? else {
            return Ok(());
        };
        if conv.last_message_id.as_deref() != Some(msg.id.as_str()) {
            return Ok(());
        }
        let next_preview = format_message_preview(msg, 160);
        if conv.last_message_preview != next_preview {
            conv.last_message_preview = next_preview;
            self.store.upsert_conversation(&conv).await?;
            self.events.emit(CoreEvent::ConversationUpdated {
                account_jid: self.account_jid.clone(),
                conversation: self.enrich_conversation(conv),
            });
        }
        Ok(())
    }

    async fn clear_unread_and_emit_conversation(&self, conv_jid: &str) -> CoreResult<()> {
        let _ = self.store.set_unread_count(conv_jid, 0, 0).await?;
        if let Some(conv) = self.store.get_conversation(conv_jid).await? {
            self.events.emit(CoreEvent::ConversationUpdated {
                account_jid: self.account_jid.clone(),
                conversation: self.enrich_conversation(conv),
            });
        }
        Ok(())
    }

    async fn compute_unread_total(&self) -> CoreResult<u32> {
        let convs = self.store.list_conversations().await?;
        Ok(convs
            .into_iter()
            .fold(0u32, |acc, c| acc.saturating_add(c.unread_count)))
    }

    async fn update_account_profile(
        &self,
        display_name: Option<Option<String>>,
        avatar_hash: Option<Option<String>>,
    ) -> CoreResult<()> {
        if let Some(mut acc) = self.store.get_account().await? {
            if let Some(dn) = display_name {
                acc.display_name = dn;
            }
            if let Some(ah) = avatar_hash {
                acc.avatar_hash = ah;
            }
            self.store.put_account(&acc).await?;
        }
        Ok(())
    }

    async fn query_own_published_keys(&mut self) -> CoreResult<Vec<OxPublicKeyMetadata>> {
        let iq = build_pep_query_iq(None, ns::OPENPGP_PUBLIC_KEYS, None, Some(1), None);
        match self.require_client_mut()?.send_iq(iq).await {
            Ok(reply) => {
                let items = parse_pep_items_iq(&reply)?;
                Ok(items
                    .first()
                    .and_then(|i| i.payload.as_ref())
                    .and_then(parse_ox_public_keys_list)
                    .unwrap_or_default())
            }
            Err(yakyu_xmpp::XmppError::StanzaError(ref info))
                if info.condition == "item-not-found" =>
            {
                Ok(Vec::new())
            }
            Err(err) => Err(CoreError::Xmpp(err)),
        }
    }

    async fn discover_server_capabilities(&mut self) -> CoreResult<()> {
        let domain = jid_domain(&self.account_jid).to_owned();
        let account_bare = self.account_jid.clone();
        // XEP-0313 §3 / XEP-0357 / XEP-0431: personal archive (`urn:xmpp:mam:2`), fulltext search,
        // push, and PEP capabilities are advertised on the user's own bare JID (Prosody strictly
        // scopes them there rather than on the server domain). Pipeline domain `disco#info`,
        // account bare-JID `disco#info`, and domain `disco#items` in a single RTT.
        let initial_iqs = vec![
            build_disco_info_get_iq(&domain, None, None),
            build_disco_info_get_iq(&account_bare, None, None),
            build_disco_items_get_iq(&domain, None, None),
        ];
        if let Ok(replies) = self
            .require_client_mut()?
            .send_iqs_pipelined(initial_iqs, Some(4_000))
            .await
        {
            let mut it = replies.into_iter();
            let mut merged_features: BTreeSet<String> = BTreeSet::new();
            let mut any_info_parsed = false;

            if let Some(Ok(reply)) = it.next() {
                if let Ok(info) = parse_disco_info(&reply) {
                    any_info_parsed = true;
                    for feat in info.features {
                        merged_features.insert(feat);
                    }
                }
            }
            if let Some(account_reply_res) = it.next() {
                match account_reply_res {
                    Ok(reply) => {
                        if let Ok(info) = parse_disco_info(&reply) {
                            any_info_parsed = true;
                            self.server_caps_account_disco_probed = true;
                            for feat in info.features {
                                merged_features.insert(feat);
                            }
                        }
                    }
                    Err(yakyu_xmpp::XmppError::StanzaError(_)) => {
                        // Server explicitly answered with a stanza error (e.g. feature-not-implemented
                        // or service-unavailable on bare JID) — mark probed so we don't retry forever.
                        self.server_caps_account_disco_probed = true;
                    }
                    Err(_) => {
                        // Transient timeout/transport failure: keep `account_disco_probed` false so
                        // the next session retries bare-JID capability discovery.
                    }
                }
            }
            if any_info_parsed && !merged_features.is_empty() {
                self.server_features = merged_features.into_iter().collect();
                self.sm_session_dirty = true;
            }
            if let Some(Ok(items_reply)) = it.next() {
                if let Ok(mut items) = parse_disco_items(&items_reply) {
                    items.sort_by_key(|item| {
                        let j = item.jid.to_ascii_lowercase();
                        if j.starts_with("upload.")
                            || j.starts_with("share.")
                            || j.starts_with("http.")
                            || j.starts_with("conference.")
                            || j.starts_with("muc.")
                            || j.starts_with("rooms.")
                            || j.starts_with("chat.")
                        {
                            0u8
                        } else {
                            1u8
                        }
                    });
                    let probed_items: Vec<_> = items.into_iter().take(10).collect();
                    let probe_iqs: Vec<Element> = probed_items
                        .iter()
                        .map(|item| build_disco_info_get_iq(&item.jid, None, None))
                        .collect();
                    if let Ok(probe_replies) = self
                        .require_client_mut()?
                        .send_iqs_pipelined(probe_iqs, Some(2_000))
                        .await
                    {
                        for (item, info_res) in probed_items.into_iter().zip(probe_replies) {
                            if let Ok(info_reply) = info_res {
                                if let Ok(info) = parse_disco_info(&info_reply) {
                                    if self.upload_service_jid.is_none()
                                        && info.features.iter().any(|f| f == ns::HTTP_UPLOAD)
                                    {
                                        self.upload_service_jid = Some(item.jid.clone());
                                        self.upload_max_file_size =
                                            extract_upload_max_file_size(&info);
                                        self.upload_supports_retention = info
                                            .features
                                            .iter()
                                            .any(|f| f == ns::HTTP_UPLOAD_RETENTION);
                                        self.sm_session_dirty = true;
                                    }
                                    if self.muc_service_jid.is_none()
                                        && (info
                                            .identities
                                            .iter()
                                            .any(|id| id.category == "conference")
                                            || info.features.iter().any(|f| f == ns::MUC))
                                    {
                                        self.muc_service_jid = Some(item.jid.clone());
                                        self.sm_session_dirty = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let _ = self.persist_server_caps_cache().await;
        let _ = self.persist_sm_session_state().await;
        if !self.server_features.is_empty()
            || self.upload_service_jid.is_some()
            || self.muc_service_jid.is_some()
        {
            self.events.emit(CoreEvent::ServerCapabilitiesUpdated {
                account_jid: self.account_jid.clone(),
                server_features: self.server_features.clone(),
                upload_service_jid: self.upload_service_jid.clone(),
                upload_max_file_size: self.upload_max_file_size,
                upload_supports_retention: self.upload_supports_retention,
                muc_service_jid: self.muc_service_jid.clone(),
            });
        }
        Ok(())
    }

    async fn discover_upload_service(&mut self) -> CoreResult<String> {
        if let Some(ref cached) = self.upload_service_jid {
            return Ok(cached.clone());
        }
        let domain = jid_domain(&self.account_jid).to_owned();
        let items_reply = self
            .require_client_mut()?
            .send_iq(build_disco_items_get_iq(&domain, None, None))
            .await?;
        let mut items = parse_disco_items(&items_reply)?;
        items.sort_by_key(|item| {
            let j = item.jid.to_ascii_lowercase();
            if j.starts_with("upload.") || j.starts_with("share.") || j.starts_with("http.") {
                0u8
            } else {
                1u8
            }
        });
        let probed_items: Vec<_> = items.into_iter().take(12).collect();
        let probe_iqs: Vec<Element> = probed_items
            .iter()
            .map(|item| build_disco_info_get_iq(&item.jid, None, None))
            .collect();
        let replies = self
            .require_client_mut()?
            .send_iqs_pipelined(probe_iqs, Some(2_000))
            .await?;
        for (item, info_res) in probed_items.into_iter().zip(replies) {
            if let Ok(info_reply) = info_res {
                if let Ok(info) = parse_disco_info(&info_reply) {
                    if info.features.iter().any(|f| f == ns::HTTP_UPLOAD) {
                        self.upload_service_jid = Some(item.jid.clone());
                        self.upload_max_file_size = extract_upload_max_file_size(&info);
                        self.upload_supports_retention = info
                            .features
                            .iter()
                            .any(|f| f == ns::HTTP_UPLOAD_RETENTION);
                        let _ = self.persist_server_caps_cache().await;
                        let _ = self.persist_sm_session_state().await;
                        return Ok(item.jid);
                    }
                }
            }
        }
        Err(CoreError::Xmpp(yakyu_xmpp::XmppError::Protocol(
            "no XEP-0363 HTTP Upload service discovered on server".into(),
        )))
    }

    fn insert_poll_capped(&mut self, id: String, poll: PollDefinition) {
        if !self.polls.contains_key(&id) && self.polls.len() >= MAX_CACHED_POLLS {
            if let Some(evict_key) = self.polls.keys().next().cloned() {
                self.polls.remove(&evict_key);
            }
        }
        self.polls.insert(id, poll);
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn allows_loopback_upload(&self) -> bool {
        let host = self
            .config
            .host_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| jid_domain(&self.account_jid));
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

    async fn upload_file_internal(
        &mut self,
        upload_service_jid: Option<String>,
        filename: &str,
        content_type: &str,
        data_base64: &str,
        encrypt_aesgcm: bool,
    ) -> CoreResult<UploadFileResult> {
        let filename_owned = filename.to_owned();
        let content_type_owned = content_type.to_owned();
        let data_b64_owned = data_base64.to_owned();
        let prepared = crate::e2ee::run_blocking_crypto(
            "upload payload prepare task failed",
            move || {
                prepare_upload_payload(
                    &filename_owned,
                    &content_type_owned,
                    &data_b64_owned,
                    encrypt_aesgcm,
                )
            },
        )
        .await??;
        let size = prepared.size();
        let service = match upload_service_jid {
            Some(s) if !s.trim().is_empty() => s,
            _ => self.discover_upload_service().await?,
        };

        let slot_iq = build_upload_slot_request_iq(
            &service,
            &prepared.filename,
            size,
            &prepared.upload_content_type,
            None,
            None,
        );
        let slot_reply = self.require_client_mut()?.send_iq(slot_iq).await?;
        let slot = parse_upload_slot_response(&slot_reply)?;

        #[cfg(not(target_arch = "wasm32"))]
        {
            complete_native_upload_put_with_options(
                prepared,
                &slot.put_url,
                &slot.get_url,
                &slot.put_headers,
                self.allows_loopback_upload(),
            )
            .await
        }

        #[cfg(target_arch = "wasm32")]
        {
            let aesgcm_url = match prepared.fragment.as_ref() {
                Some(frag) => Some(format_aesgcm_url(&slot.get_url, frag)?),
                None => None,
            };
            let headers: BTreeMap<String, String> = slot.put_headers.into_iter().collect();
            Ok(UploadFileResult {
                url: aesgcm_url.clone().unwrap_or_else(|| slot.get_url.clone()),
                aesgcm_url,
                filename: prepared.filename,
                media_type: prepared.media_type,
                size,
                encrypted: prepared.encrypted,
                pending_put_url: Some(slot.put_url),
                pending_put_headers: headers,
                pending_payload_base64: Some(B64.encode(&prepared.upload_bytes)),
            })
        }
    }
}

/// Lightweight in-memory snapshot metadata for an [`AccountSession`], enabling host bridges
/// (Tauri / WASM) to assemble an [`AccountSnapshot`] directly from [`AccountStore`] without
/// waiting behind slow network IQs holding the runtime mutex.
#[derive(Debug, Clone)]
pub struct AccountSnapshotMeta {
    pub account_jid: String,
    pub bound_jid: Option<String>,
    pub status: ConnectionStatus,
    pub openpgp: OpenPgpAccountStatus,
    pub peer_keys: BTreeMap<String, Vec<PeerKeySummary>>,
    pub own_nickname: Option<String>,
    pub own_avatar_hash: Option<String>,
    pub own_presence_show: Option<String>,
    pub own_presence_status: Option<String>,
    pub server_features: Vec<String>,
    pub upload_service_jid: Option<String>,
    pub upload_max_file_size: Option<u64>,
    pub upload_supports_retention: bool,
    pub muc_service_jid: Option<String>,
    pub occupants_by_room: BTreeMap<String, Vec<MucOccupant>>,
    pub joined_mucs: BTreeMap<String, String>,
    pub joining_mucs: Vec<String>,
    pub contact_presences: BTreeMap<String, Vec<ContactResourcePresence>>,
    pub own_resources: Vec<ContactResourcePresence>,
    pub muc_subjects: BTreeMap<String, String>,
    pub conv_notify_levels: BTreeMap<String, String>,
    pub conv_forced_plaintext: BTreeSet<String>,
    pub pending_subscriptions: Vec<String>,
    pub pending_invitations: Vec<MucInvitationRecord>,
    pub ignored_users: Vec<String>,
    pub connection_security: Option<ConnectionSecurityReport>,
}

impl AccountSnapshotMeta {
    /// Keep cached snapshot metadata incrementally synchronized as [`CoreEvent`]s stream out.
    pub fn apply_event(&mut self, event: &CoreEvent) {
        match event {
            CoreEvent::ConnectionChanged {
                status,
                bound_jid,
                connection_security,
                ..
            } => {
                self.status = status.clone();
                if matches!(
                    status,
                    ConnectionStatus::Disconnected | ConnectionStatus::Error(_)
                ) {
                    self.connection_security = connection_security
                        .clone()
                        .or_else(|| Some(ConnectionSecurityReport::disconnected()));
                } else if matches!(status, ConnectionStatus::Connected) {
                    self.connection_security = connection_security.clone();
                } else {
                    self.connection_security = None;
                }
                if matches!(status, ConnectionStatus::Disconnected) {
                    self.bound_jid = None;
                    self.occupants_by_room.clear();
                    self.joined_mucs.clear();
                    self.joining_mucs.clear();
                    self.contact_presences.clear();
                    self.own_resources.clear();
                } else if bound_jid.is_some() {
                    self.bound_jid = bound_jid.clone();
                }
            }
            CoreEvent::OpenPgpStatusChanged { status, .. } => {
                self.openpgp = status.clone();
            }
            CoreEvent::TrustStateChanged { verdict, .. } => {
                self.openpgp.trust_verdict = verdict.clone();
            }
            CoreEvent::PeerKeysUpdated { peer_jid, keys, .. } => {
                self.peer_keys
                    .insert(canonical_bare_jid(peer_jid), keys.clone());
            }
            CoreEvent::MucOccupantUpdated { occupant, .. } => {
                let room = canonical_bare_jid(&occupant.room_jid);
                let list = self.occupants_by_room.entry(room).or_default();
                list.retain(|o| o.nick != occupant.nick);
                if occupant.online {
                    list.push(occupant.clone());
                }
            }
            CoreEvent::MucJoining { room_jid, .. } => {
                let room = canonical_bare_jid(room_jid);
                if !self.joining_mucs.iter().any(|r| r == &room) {
                    self.joining_mucs.push(room);
                }
            }
            CoreEvent::MucJoined { room_jid, nick, .. } => {
                let room = canonical_bare_jid(room_jid);
                self.joining_mucs.retain(|r| r != &room);
                self.joined_mucs.insert(room.clone(), nick.clone());
                self.pending_invitations.retain(|i| i.room_jid != room);
            }
            CoreEvent::MucLeft { room_jid, .. } => {
                let room = canonical_bare_jid(room_jid);
                self.joining_mucs.retain(|r| r != &room);
                self.joined_mucs.remove(&room);
                self.occupants_by_room.remove(&room);
            }
            CoreEvent::PresenceUpdated {
                from,
                presence_type,
                show,
                status,
                priority,
                idle_since,
                ..
            } => {
                let from_bare = canonical_bare_jid(from);
                let res_opt = jid_resource(from).map(str::to_owned);
                match presence_type {
                    PresenceType::Available => {
                        let res_key = res_opt.unwrap_or_default();
                        let entry = ContactResourcePresence {
                            resource: res_key.clone(),
                            presence_type: *presence_type,
                            show: *show,
                            status: status.clone(),
                            priority: *priority,
                            last_interaction: idle_since.clone(),
                        };
                        if from_bare == self.account_jid {
                            self.own_resources.retain(|r| r.resource != res_key);
                            self.own_resources.push(entry);
                        } else {
                            let list = self.contact_presences.entry(from_bare).or_default();
                            list.retain(|r| r.resource != res_key);
                            list.push(entry);
                        }
                    }
                    PresenceType::Unavailable => {
                        if from_bare == self.account_jid {
                            if let Some(res) = res_opt {
                                self.own_resources.retain(|r| r.resource != res);
                            } else {
                                self.own_resources.clear();
                            }
                        } else if let Some(res) = res_opt {
                            if let Some(list) = self.contact_presences.get_mut(&from_bare) {
                                list.retain(|r| r.resource != res);
                                if list.is_empty() {
                                    self.contact_presences.remove(&from_bare);
                                }
                            }
                        } else {
                            self.contact_presences.remove(&from_bare);
                        }
                    }
                    _ => {}
                }
            }
            CoreEvent::MucSubjectChanged {
                room_jid, subject, ..
            } => {
                self.muc_subjects
                    .insert(canonical_bare_jid(room_jid), subject.clone());
            }
            CoreEvent::SubscriptionRequested { from, .. } => {
                let bare = canonical_bare_jid(from);
                if self.pending_subscriptions.len() < MAX_PENDING_SUBSCRIPTIONS
                    && !self.pending_subscriptions.iter().any(|s| s == &bare)
                {
                    self.pending_subscriptions.push(bare);
                }
            }
            CoreEvent::MucInvitationReceived { invitation, .. } => {
                if !self.pending_invitations.iter().any(|i| {
                    i.room_jid == invitation.room_jid && i.from == invitation.from
                }) {
                    if self.pending_invitations.len() >= MAX_PENDING_INVITATIONS {
                        self.pending_invitations.remove(0);
                    }
                    self.pending_invitations.push(invitation.clone());
                }
            }
            CoreEvent::IgnoredUsersUpdated { jids, .. } => {
                self.ignored_users = jids.clone();
            }
            CoreEvent::ServerCapabilitiesUpdated {
                server_features,
                upload_service_jid,
                upload_max_file_size,
                upload_supports_retention,
                muc_service_jid,
                ..
            } => {
                if !server_features.is_empty() {
                    self.server_features = server_features.clone();
                }
                if upload_service_jid.is_some() {
                    self.upload_service_jid = upload_service_jid.clone();
                }
                if upload_max_file_size.is_some() {
                    self.upload_max_file_size = *upload_max_file_size;
                }
                if *upload_supports_retention {
                    self.upload_supports_retention = true;
                }
                if muc_service_jid.is_some() {
                    self.muc_service_jid = muc_service_jid.clone();
                }
            }
            CoreEvent::ConversationUpdated { conversation, .. } => {
                let bare = canonical_bare_jid(&conversation.record.jid);
                if let Some(ref level) = conversation.notify_level {
                    self.conv_notify_levels.insert(bare.clone(), level.clone());
                } else {
                    self.conv_notify_levels.remove(&bare);
                }
                if conversation.forced_plaintext {
                    self.conv_forced_plaintext.insert(bare);
                } else {
                    self.conv_forced_plaintext.remove(&bare);
                }
            }
            _ => {}
        }
    }
}

/// Strip bulky `raw_xml` from emitted `MessageReceived`/`MessageUpdated` DTOs while keeping
/// the full `raw_xml` intact in `AccountStore` for deferred OpenPGP re-decryption.
/// Preserves `raw_xml` only when needed by frontend room poll/whisper/invite fallback parsers.
fn strip_raw_xml_for_event(mut record: MessageRecord) -> MessageRecord {
    if let Some(ref xml) = record.raw_xml {
        let keep = xml.contains("urn:fluux:poll:0")
            || xml.contains("muc#user")
            || xml.contains("<invite");
        if !keep {
            record.raw_xml = None;
        }
    }
    record
}

/// Build an [`AccountSnapshot`] directly from an [`AccountStore`] and [`AccountSnapshotMeta`]
/// without holding a lock on `AccountSession` or `YakyuRuntime`.
pub async fn build_account_snapshot_from_store(
    store: &dyn AccountStore,
    meta: AccountSnapshotMeta,
    recent_limit: usize,
) -> CoreResult<AccountSnapshot> {
    let conv_records = store.list_conversations().await?;
    let mut conversations = Vec::with_capacity(conv_records.len());
    let mut recent_messages = if recent_limit > 0 {
        store
            .list_recent_messages_per_conversation(recent_limit)
            .await?
    } else {
        BTreeMap::new()
    };
    let mut unread_total: u32 = 0;

    let pqc_pinned_set: BTreeSet<String> = meta
        .openpgp
        .pqc_pinned_peers
        .iter()
        .map(|p| canonical_bare_jid(p))
        .collect();

    for rec in conv_records {
        unread_total = unread_total.saturating_add(rec.unread_count);
        if recent_limit > 0 {
            let is_groupchat = rec.kind == ConversationKind::Groupchat;
            let msgs = recent_messages.entry(rec.jid.clone()).or_default();
            // Trim bulky `raw_xml` from snapshot DTOs unless needed by room extension parsers
            // (SQLite keeps the full `raw_xml` intact for local re-decryption).
            for m in msgs.iter_mut() {
                if let Some(ref xml) = m.raw_xml {
                    let keep = xml.contains("urn:fluux:poll:0")
                        || (is_groupchat
                            && (xml.contains("muc#user")
                                || xml.contains("type='chat'")
                                || xml.contains("type=\"chat\"")));
                    if !keep {
                        m.raw_xml = None;
                    }
                }
            }
        }
        let bare = canonical_bare_jid(&rec.jid);
        let is_pqc_pinned = pqc_pinned_set.contains(&bare);
        let peer_has_pqc = meta
            .peer_keys
            .get(&bare)
            .is_some_and(|ks| ks.iter().any(|k| k.is_active && k.is_post_quantum));
        let subject = meta.muc_subjects.get(&bare).cloned();
        let occupant_count = meta
            .occupants_by_room
            .get(&bare)
            .map(|v| v.len())
            .unwrap_or(0);
        let notify_level = meta.conv_notify_levels.get(&bare).cloned();
        let forced_plaintext = meta.conv_forced_plaintext.contains(&bare);
        conversations.push(ConversationSummary {
            record: rec,
            is_pqc_pinned,
            peer_has_pqc,
            subject,
            occupant_count,
            notify_level,
            forced_plaintext,
        });
    }

    let roster = store.list_roster().await?;
    let bookmarks = store.list_bookmarks().await?;
    let blocked_jids = store.list_blocked_jids().await?;
    let read_markers: BTreeMap<String, String> = store
        .list_read_markers()
        .await?
        .into_iter()
        .map(|m| (m.conversation_jid, m.last_read_stanza_id))
        .collect();

    #[cfg(target_arch = "wasm32")]
    let fast_token = {
        let tok_opt = store
            .get_kv(KV_NS_AUTH, KV_FAST_TOKEN_JSON)
            .await
            .ok()
            .flatten()
            .and_then(|bytes| serde_json::from_slice::<FastToken>(&bytes).ok());
        let ua_opt = store
            .get_kv(KV_NS_AUTH, KV_USER_AGENT_ID)
            .await
            .ok()
            .flatten()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|s| !s.trim().is_empty());
        tok_opt.map(|t| crate::protocol::FastTokenSnapshot {
            mechanism: yakyu_xmpp::sasl::FAST_MECHANISM_SHA256_NONE.to_owned(),
            token: t.token,
            expiry: t.expiry,
            user_agent_id: ua_opt,
        })
    };
    #[cfg(not(target_arch = "wasm32"))]
    let fast_token = None;

    Ok(AccountSnapshot {
        account_jid: meta.account_jid,
        bound_jid: meta.bound_jid,
        status: meta.status,
        conversations,
        recent_messages,
        roster,
        bookmarks,
        blocked_jids,
        openpgp: meta.openpgp,
        peer_keys: meta.peer_keys,
        unread_total,
        own_nickname: meta.own_nickname,
        own_avatar_hash: meta.own_avatar_hash,
        own_presence_show: meta.own_presence_show,
        own_presence_status: meta.own_presence_status,
        server_features: meta.server_features,
        upload_service_jid: meta.upload_service_jid,
        upload_max_file_size: meta.upload_max_file_size,
        upload_supports_retention: meta.upload_supports_retention,
        muc_service_jid: meta.muc_service_jid,
        occupants_by_room: meta.occupants_by_room,
        joined_mucs: meta.joined_mucs,
        joining_mucs: meta.joining_mucs,
        contact_presences: meta.contact_presences,
        own_resources: meta.own_resources,
        read_markers,
        pending_subscriptions: meta.pending_subscriptions,
        pending_invitations: meta.pending_invitations,
        ignored_users: meta.ignored_users,
        fast_token,
        connection_security: meta.connection_security,
    })
}

/// Read all locally cached avatars (or a filtered subset when `jids` is non-empty) directly
/// from `store` without holding any session/runtime lock.
pub async fn get_cached_avatars_from_store(
    store: &dyn AccountStore,
    jids: &[String],
) -> CoreResult<Value> {
    let rows = if jids.is_empty() {
        store.list_kv_prefix(KV_NS_AVATAR_CACHE, "").await?
    } else {
        let keys: Vec<String> = jids
            .iter()
            .filter_map(|j| {
                let trimmed = j.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.contains('/') {
                    Some(trimmed.to_ascii_lowercase())
                } else {
                    Some(canonical_bare_jid(trimmed))
                }
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if keys.is_empty() {
            Vec::new()
        } else {
            store.get_kv_many(KV_NS_AVATAR_CACHE, &keys).await?
        }
    };
    let now = now_ms();
    let mut avatars = serde_json::Map::new();
    let mut cached_misses: Vec<String> = Vec::new();
    for (key, bytes) in rows {
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if let Some(miss_ts) = val.get("cachedMissAtMs").and_then(Value::as_i64) {
            if now.saturating_sub(miss_ts) < AVATAR_NEGATIVE_CACHE_TTL_MS {
                cached_misses.push(key);
            }
            continue;
        }
        if let Some(entry) = extract_cached_avatar_dto(&val) {
            avatars.insert(key, entry);
        }
    }
    Ok(json!({
        "avatars": avatars,
        "cachedMisses": cached_misses,
    }))
}

#[cfg(target_arch = "wasm32")]
async fn wasm_yield_now() {
    let mut yielded = false;
    futures::future::poll_fn(|cx| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

/// Strictly allowlist safe raster image MIME types for avatars so malicious peers
/// cannot inject `image/svg+xml` or `text/html` payloads into `data:` URLs.
fn sanitize_avatar_media_type(raw: &str) -> Option<&'static str> {
    let base = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base.as_str() {
        "image/png" => Some("image/png"),
        "image/jpeg" | "image/jpg" => Some("image/jpeg"),
        "image/gif" => Some("image/gif"),
        "image/webp" => Some("image/webp"),
        "image/avif" => Some("image/avif"),
        _ => None,
    }
}

fn is_safe_avatar_data_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("data:") else {
        return false;
    };
    let Some((meta, payload)) = rest.split_once(',') else {
        return false;
    };
    if payload.trim().is_empty() {
        return false;
    }
    let Some(mime_part) = meta.strip_suffix(";base64") else {
        return false;
    };
    sanitize_avatar_media_type(mime_part).is_some()
}

fn extract_cached_avatar_dto(val: &Value) -> Option<Value> {
    let raw_media_type = val
        .get("mediaType")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("image/png");
    let media_type = sanitize_avatar_media_type(raw_media_type)?;
    let data_url = val
        .get("dataUrl")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            val.get("dataBase64")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|b64| format!("data:{media_type};base64,{b64}"))
        })?;
    if !is_safe_avatar_data_url(&data_url) {
        return None;
    }
    let hash = val
        .get("hash")
        .or_else(|| val.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Some(json!({
        "dataUrl": data_url,
        "hash": hash,
        "mediaType": media_type,
    }))
}

/// Decoded and optionally XEP-0454 AES-GCM encrypted upload payload prepared outside any runtime lock.
pub struct PreparedUploadPayload {
    pub upload_bytes: Vec<u8>,
    pub upload_content_type: String,
    pub filename: String,
    pub media_type: String,
    pub encrypted: bool,
    pub fragment: Option<AesgcmFragment>,
}

impl PreparedUploadPayload {
    pub fn size(&self) -> u64 {
        self.upload_bytes.len() as u64
    }
}

/// Base64-decode and (when `encrypt_aesgcm` is true) AES-256-GCM encrypt an upload payload.
/// Safe to execute inside `tokio::task::spawn_blocking` outside `YakyuRuntime` locks.
pub fn prepare_upload_payload(
    filename: &str,
    content_type: &str,
    data_base64: &str,
    encrypt_aesgcm: bool,
) -> CoreResult<PreparedUploadPayload> {
    let raw_bytes = B64
        .decode(data_base64.trim())
        .map_err(|e| CoreError::InvalidArgument(format!("invalid file dataBase64: {e}")))?;
    let (upload_bytes, upload_content_type, fragment) = if encrypt_aesgcm {
        let (ct, frag) = OpenPgpProvider::encrypt_media(&raw_bytes)?;
        (ct, "application/octet-stream".to_owned(), Some(frag))
    } else {
        (raw_bytes, content_type.to_owned(), None)
    };
    Ok(PreparedUploadPayload {
        upload_bytes,
        upload_content_type,
        filename: filename.to_owned(),
        media_type: content_type.to_owned(),
        encrypted: encrypt_aesgcm,
        fragment,
    })
}

/// Execute the HTTP PUT transfer for a [`PreparedUploadPayload`] against an XEP-0363 slot
/// completely outside any `YakyuRuntime` lock and build the resulting [`UploadFileResult`].
/// Enforces remote HTTPS-only + SSRF protection by default (`allow_loopback = false`).
#[cfg(not(target_arch = "wasm32"))]
pub async fn complete_native_upload_put(
    prepared: PreparedUploadPayload,
    put_url: &str,
    get_url: &str,
    put_headers: &std::collections::HashMap<String, String>,
) -> CoreResult<UploadFileResult> {
    complete_native_upload_put_with_options(prepared, put_url, get_url, put_headers, false).await
}

/// Execute the HTTP PUT transfer for a [`PreparedUploadPayload`] with explicit loopback policy
/// (set `allow_loopback = true` only when the XMPP account itself connects to a loopback server).
#[cfg(not(target_arch = "wasm32"))]
pub async fn complete_native_upload_put_with_options(
    prepared: PreparedUploadPayload,
    put_url: &str,
    get_url: &str,
    put_headers: &std::collections::HashMap<String, String>,
    allow_loopback: bool,
) -> CoreResult<UploadFileResult> {
    let size = prepared.size();
    let aesgcm_url = match prepared.fragment.as_ref() {
        Some(frag) => Some(format_aesgcm_url(get_url, frag)?),
        None => None,
    };
    yakyu_xmpp::transport_native::upload_bytes_put_with_options(
        put_url,
        prepared.upload_bytes,
        &prepared.upload_content_type,
        put_headers,
        allow_loopback,
    )
    .await?;
    Ok(UploadFileResult {
        url: aesgcm_url.clone().unwrap_or_else(|| get_url.to_owned()),
        aesgcm_url,
        filename: prepared.filename,
        media_type: prepared.media_type,
        size,
        encrypted: prepared.encrypted,
        pending_put_url: None,
        pending_put_headers: BTreeMap::new(),
        pending_payload_base64: None,
    })
}

fn is_safe_http_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn parse_vcard_photo_avatar(reply: &Element) -> Option<(String, String, u64, String)> {
    let vcard = reply.get_child("vCard", ns::VCARD_TEMP)?;
    let photo = vcard.get_child("PHOTO", ns::VCARD_TEMP)?;
    let binval_raw = photo
        .get_child("BINVAL", ns::VCARD_TEMP)
        .map(|e| e.text())
        .unwrap_or_default();
    let cleaned: String = binval_raw.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = B64.decode(&cleaned).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let raw_mt = photo
        .get_child("TYPE", ns::VCARD_TEMP)
        .map(|e| e.text().trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "image/png".to_owned());
    let safe_mt = sanitize_avatar_media_type(&raw_mt)?;
    let hash = compute_avatar_sha1_hex(&bytes);
    Some((hash, safe_mt.to_owned(), bytes.len() as u64, B64.encode(&bytes)))
}

fn is_definitive_avatar_miss(err: &yakyu_xmpp::XmppError) -> bool {
    matches!(
        err,
        yakyu_xmpp::XmppError::StanzaError(info)
            if matches!(
                info.condition.as_str(),
                "item-not-found"
                    | "feature-not-implemented"
                    | "service-unavailable"
                    | "forbidden"
                    | "not-allowed"
            )
    )
}

fn roster_item_to_entry(item: &RosterItem) -> RosterEntry {
    let sub = match item.subscription {
        SubscriptionState::None | SubscriptionState::Remove => RosterSubscription::None,
        SubscriptionState::To => RosterSubscription::To,
        SubscriptionState::From => RosterSubscription::From,
        SubscriptionState::Both => RosterSubscription::Both,
    };
    RosterEntry {
        jid: canonical_bare_jid(&item.jid),
        name: item.name.clone(),
        subscription: sub,
        ask_subscribe: item.ask.as_deref() == Some("subscribe"),
        groups: item.groups.clone(),
        avatar_hash: None,
    }
}

fn attachment_has_encryption(att: &AttachmentRecord) -> bool {
    att.aesgcm_url.is_some()
        || att.url.trim().to_ascii_lowercase().starts_with("aesgcm://")
        || att
            .thumbnail_url
            .as_deref()
            .is_some_and(|u| u.trim().to_ascii_lowercase().starts_with("aesgcm://"))
}

fn attachment_is_fully_encrypted(att: &AttachmentRecord) -> bool {
    let file_encrypted = att.aesgcm_url.is_some()
        || att.url.trim().to_ascii_lowercase().starts_with("aesgcm://");
    let thumb_encrypted = att
        .thumbnail_url
        .as_deref()
        .is_none_or(|u| u.trim().to_ascii_lowercase().starts_with("aesgcm://"));
    file_encrypted && thumb_encrypted
}

fn attachment_record_to_file_attachment(att: &AttachmentRecord) -> FileAttachment {
    let thumbnail = att.thumbnail_url.as_ref().map(|uri| ThumbnailInfo {
        uri: uri.clone(),
        media_type: att
            .thumbnail_media_type
            .clone()
            .unwrap_or_else(|| "image/jpeg".to_owned()),
        width: att.thumbnail_width.unwrap_or(0),
        height: att.thumbnail_height.unwrap_or(0),
    });
    let raw_url = att.aesgcm_url.as_deref().unwrap_or(&att.url);
    if is_aesgcm_uri(raw_url) {
        if let Ok(parsed) = parse_aesgcm_url(raw_url) {
            return FileAttachment {
                url: parsed.https_url,
                name: att.name.clone(),
                media_type: att.media_type.clone(),
                size: att.size,
                width: att.width,
                height: att.height,
                thumbnail,
                encryption: Some(FileEncryption {
                    cipher: ns::ESFS_CIPHER_AES_256_GCM.to_owned(),
                    key: parsed.fragment.key.to_vec(),
                    iv: parsed.fragment.iv.clone(),
                }),
                desc: None,
                duration_ms: att.duration_ms,
            };
        }
    }
    FileAttachment {
        url: att.url.clone(),
        name: att.name.clone(),
        media_type: att.media_type.clone(),
        size: att.size,
        width: att.width,
        height: att.height,
        thumbnail,
        encryption: None,
        desc: None,
        duration_ms: att.duration_ms,
    }
}

fn file_attachment_to_record(fa: &FileAttachment) -> AttachmentRecord {
    let aesgcm_url = if is_aesgcm_uri(&fa.url) {
        Some(fa.url.clone())
    } else if let Some(ref enc) = fa.encryption {
        if enc.key.len() == yakyu_openpgp::AESGCM_KEY_BYTES {
            let mut key_arr = [0u8; yakyu_openpgp::AESGCM_KEY_BYTES];
            key_arr.copy_from_slice(&enc.key);
            let frag = AesgcmFragment {
                iv: enc.iv.clone(),
                key: key_arr,
            };
            format_aesgcm_url(&fa.url, &frag).ok()
        } else {
            None
        }
    } else {
        None
    };
    AttachmentRecord {
        url: aesgcm_url.clone().unwrap_or_else(|| fa.url.clone()),
        media_type: fa.media_type.clone(),
        name: fa.name.clone(),
        size: fa.size,
        width: fa.width,
        height: fa.height,
        thumbnail_url: fa.thumbnail.as_ref().map(|t| t.uri.clone()),
        thumbnail_media_type: fa.thumbnail.as_ref().map(|t| t.media_type.clone()),
        thumbnail_width: fa.thumbnail.as_ref().map(|t| t.width),
        thumbnail_height: fa.thumbnail.as_ref().map(|t| t.height),
        duration_ms: fa.duration_ms,
        aesgcm_url,
        hashes: Vec::new(),
    }
}

fn canonical_attachment_url_key(url: &str) -> String {
    let trimmed = url.trim();
    let without_frag = trimmed.split('#').next().unwrap_or(trimmed);
    if let Some(rest) = without_frag
        .strip_prefix("aesgcm://")
        .or_else(|| without_frag.strip_prefix("AESGCM://"))
    {
        format!("https://{rest}")
    } else if let Some(rest) = without_frag.strip_prefix("HTTPS://") {
        format!("https://{rest}")
    } else if let Some(rest) = without_frag.strip_prefix("HTTP://") {
        format!("http://{rest}")
    } else {
        without_frag.to_owned()
    }
}

fn is_attachment_url_only(body: &str, att: &AttachmentRecord) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed == att.url.trim()
        || att
            .aesgcm_url
            .as_deref()
            .is_some_and(|u| trimmed == u.trim())
    {
        return true;
    }
    let body_key = canonical_attachment_url_key(trimmed);
    if !body_key.starts_with("http://") && !body_key.starts_with("https://") {
        return false;
    }
    body_key == canonical_attachment_url_key(&att.url)
        || att
            .aesgcm_url
            .as_deref()
            .is_some_and(|u| body_key == canonical_attachment_url_key(u))
}

fn format_body_with_attachments(
    body: &str,
    attachments: &[AttachmentRecord],
) -> (String, String, Vec<FallbackIndication>) {
    let Some(first_att) = attachments.first() else {
        return (body.to_owned(), body.to_owned(), Vec::new());
    };
    let wire_url = first_att
        .aesgcm_url
        .as_deref()
        .unwrap_or(&first_att.url)
        .to_owned();
    if is_attachment_url_only(body, first_att) {
        return (
            String::new(),
            wire_url,
            vec![
                FallbackIndication {
                    for_ns: ns::OOB.to_owned(),
                    body_start: None,
                    body_end: None,
                },
                FallbackIndication {
                    for_ns: ns::SFS.to_owned(),
                    body_start: None,
                    body_end: None,
                },
            ],
        );
    }
    let caption = strip_redundant_attachment_url(body, attachments);
    if caption.is_empty() {
        return (
            String::new(),
            wire_url,
            vec![
                FallbackIndication {
                    for_ns: ns::OOB.to_owned(),
                    body_start: None,
                    body_end: None,
                },
                FallbackIndication {
                    for_ns: ns::SFS.to_owned(),
                    body_start: None,
                    body_end: None,
                },
            ],
        );
    }
    let wire_body = format!("{caption}\n{wire_url}");
    let start = caption.chars().count();
    let end = wire_body.chars().count();
    (
        caption,
        wire_body,
        vec![
            FallbackIndication {
                for_ns: ns::OOB.to_owned(),
                body_start: Some(start),
                body_end: Some(end),
            },
            FallbackIndication {
                for_ns: ns::SFS.to_owned(),
                body_start: Some(start),
                body_end: Some(end),
            },
        ],
    )
}

fn strip_redundant_attachment_url(body: &str, attachments: &[AttachmentRecord]) -> String {
    if attachments.is_empty() || body.is_empty() {
        return body.to_owned();
    }
    if attachments.iter().any(|att| is_attachment_url_only(body, att)) {
        return String::new();
    }
    let trimmed_end = body.trim_end_matches(['\r', '\n']);
    if let Some(last_nl) = trimmed_end.rfind('\n') {
        let last_line = trimmed_end[last_nl + 1..].trim();
        if !last_line.is_empty()
            && attachments
                .iter()
                .any(|att| is_attachment_url_only(last_line, att))
        {
            return trimmed_end[..last_nl]
                .trim_end_matches(['\r', '\n'])
                .to_owned();
        }
    }
    body.to_owned()
}

fn build_fallback_element(fb: &FallbackIndication) -> Element {
    let mut f =
        Element::builder("fallback", ns::FALLBACK).attr(nc("for"), fb.for_ns.as_str());
    if fb.body_start.is_some() || fb.body_end.is_some() {
        let mut body_fb = Element::builder("body", ns::FALLBACK);
        if let Some(s) = fb.body_start {
            body_fb = body_fb.attr(nc("start"), s.to_string());
        }
        if let Some(e) = fb.body_end {
            body_fb = body_fb.attr(nc("end"), e.to_string());
        }
        f = f.append(body_fb.build());
    } else {
        f = f.append(Element::builder("body", ns::FALLBACK).build());
    }
    f.build()
}

fn reference_record_to_xmpp(r: &MessageReferenceRecord) -> MessageReference {
    MessageReference {
        ref_type: r.ref_type.clone(),
        uri: r.uri.clone(),
        begin: r.begin,
        end: r.end,
        anchor: r.anchor.clone(),
    }
}

fn xmpp_reference_to_record(r: &MessageReference) -> MessageReferenceRecord {
    MessageReferenceRecord {
        ref_type: r.ref_type.clone(),
        uri: r.uri.clone(),
        begin: r.begin,
        end: r.end,
        anchor: r.anchor.clone(),
    }
}

fn forwarded_record_to_xmpp(f: &ForwardedCopyRecord) -> ForwardedCopy {
    ForwardedCopy {
        from: f.from.clone(),
        to: None,
        id: None,
        body: Some(f.text.clone()),
        delay_stamp: f.stamp.clone(),
        msg_type: f.msg_type.clone(),
        stanza_id: f.stanza_id.clone(),
        stanza_id_by: f.stanza_id_by.clone(),
        origin_id: f.origin_id.clone(),
        occupant_id: f.occupant_id.clone(),
    }
}

fn xmpp_forwarded_to_record(f: &ForwardedCopy) -> ForwardedCopyRecord {
    let author = f.from.as_deref().map(|from| {
        jid_resource(from)
            .filter(|s| !s.is_empty())
            .or_else(|| jid_localpart(from))
            .unwrap_or(from)
            .to_owned()
    });
    ForwardedCopyRecord {
        author,
        from: f.from.clone(),
        msg_type: f.msg_type.clone(),
        text: f.body.clone().unwrap_or_default(),
        stamp: f.delay_stamp.clone(),
        stanza_id: f.stanza_id.clone(),
        stanza_id_by: f.stanza_id_by.clone(),
        origin_id: f.origin_id.clone(),
        occupant_id: f.occupant_id.clone(),
        from_encrypted: false,
    }
}

fn build_optional_message_extras(extras: MessageExtras) -> Option<MessageExtras> {
    if extras == MessageExtras::default() {
        None
    } else {
        Some(extras)
    }
}

const MAX_REPLY_FALLBACK_CHARS: usize = 512;

fn strip_leading_quote_markers_iter(line: &str) -> &str {
    let mut s = line.trim_start();
    while let Some(rest) = s.strip_prefix('>') {
        s = rest.trim_start();
    }
    s
}

fn is_quote_attribution_line(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with('>') {
        return false;
    }
    let inner = strip_leading_quote_markers_iter(trimmed).trim_end();
    if let Some(prefix) = inner.strip_suffix("wrote:") {
        return !prefix.trim().is_empty();
    }
    false
}

/// Clean an outgoing reply fallback body before quoting so replying to a reply NEVER
/// accumulates nested `> > >` layers or blank lines. Prefers non-quote lines when mixed,
/// falling back to iteratively unquoted text only when the target was quote-only.
fn clean_outgoing_reply_fallback_body(raw: &str) -> Option<String> {
    let mut non_quote_lines: Vec<String> = Vec::new();
    let mut unquoted_lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('>') {
            if is_quote_attribution_line(trimmed) {
                continue;
            }
            let cleaned = strip_leading_quote_markers_iter(trimmed).trim();
            if !cleaned.is_empty() {
                unquoted_lines.push(cleaned.to_owned());
            }
        } else {
            non_quote_lines.push(trimmed.to_owned());
        }
    }
    let chosen = if !non_quote_lines.is_empty() {
        non_quote_lines
    } else {
        unquoted_lines
    };
    if chosen.is_empty() {
        return None;
    }
    let joined = chosen.join("\n");
    let capped: String = joined.chars().take(MAX_REPLY_FALLBACK_CHARS).collect();
    let trimmed = capped.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn format_reply_quote_prefix(author: Option<&str>, cleaned_body: &str) -> Option<String> {
    let quoted_lines: Vec<String> = cleaned_body
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| format!("> {l}"))
        .collect();
    if quoted_lines.is_empty() {
        return None;
    }
    let quoted = quoted_lines.join("\n");
    let prefix = if let Some(a) = author.map(str::trim).filter(|s| !s.is_empty()) {
        format!("> {a} wrote:\n{quoted}\n")
    } else {
        format!("{quoted}\n")
    };
    Some(prefix)
}

/// Extract clean quoted content from an incoming XEP-0461 reply fallback block.
/// Iteratively strips `>` quote markers safely (O(n), zero recursion), drops `> Author wrote:`
/// attribution lines, handles inline `> Author: text`, prefers non-quote lines when mixed,
/// and caps output length so deeply nested `>>>>...` can never blow the stack or emit blank bars.
fn extract_reply_fallback_body(fallback_text: &str) -> Option<String> {
    if fallback_text.is_empty() {
        return None;
    }
    let mut lines: Vec<&str> = fallback_text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    // Drop leading/trailing empty lines.
    while lines.first().is_some_and(|l| l.trim().is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return None;
    }
    let mut first_was_inline_quote = false;
    if lines.len() > 1 && is_quote_attribution_line(lines[0]) {
        lines.remove(0);
    } else if let Some(first) = lines.first_mut() {
        let trimmed = first.trim_start();
        if let Some(after_gt) = trimmed.strip_prefix("> ") {
            if let Some(colon_idx) = after_gt.find(": ") {
                let before_colon = &after_gt[..colon_idx];
                let after_colon = after_gt[colon_idx + 2..].trim();
                if !before_colon.is_empty()
                    && !before_colon.contains(':')
                    && !before_colon.contains('>')
                    && !after_colon.is_empty()
                {
                    *first = after_colon;
                    first_was_inline_quote = true;
                }
            }
        }
    }

    let mut non_quote: Vec<String> = Vec::new();
    let mut unquoted: Vec<String> = Vec::new();
    for (idx, line) in lines.into_iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if idx == 0 && first_was_inline_quote {
            // Keep inline-attributed quote line in the `unquoted` bucket so multi-line
            // `> Alice: line 1\n> line 2` preserves BOTH lines!
            unquoted.push(trimmed.to_owned());
            continue;
        }
        if trimmed.starts_with('>') {
            if is_quote_attribution_line(trimmed) {
                continue;
            }
            let stripped = strip_leading_quote_markers_iter(trimmed).trim();
            if !stripped.is_empty() {
                unquoted.push(stripped.to_owned());
            }
        } else {
            non_quote.push(trimmed.to_owned());
        }
    }
    let chosen = if !non_quote.is_empty() {
        non_quote
    } else {
        unquoted
    };
    if chosen.is_empty() {
        return None;
    }
    let joined = chosen.join("\n");
    let capped: String = joined.chars().take(MAX_REPLY_FALLBACK_CHARS).collect();
    let trimmed = capped.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Build an OX (XEP-0373 / XEP-0374) encrypted MUC `<message type='groupchat'>` stanza with
/// `<openpgp>`, EME, fallback body, `<fallback for='urn:xmpp:openpgp:0'/>`, `<origin-id>`, and `<store/>`.
fn build_ox_groupchat_message(room_jid: &str, id: &str, signcrypt_bytes: &[u8]) -> Element {
    Element::builder("message", ns::JABBER_CLIENT)
        .attr(nc("to"), room_jid)
        .attr(nc("type"), "groupchat")
        .attr(nc("id"), id)
        .append(
            Element::builder("openpgp", ns::OPENPGP)
                .append(B64.encode(signcrypt_bytes))
                .build(),
        )
        .append(
            Element::builder("encryption", ns::EME)
                .attr(nc("namespace"), ns::OPENPGP)
                .attr(nc("name"), "OpenPGP for XMPP")
                .build(),
        )
        .append(
            Element::builder("body", ns::JABBER_CLIENT)
                .append("This message is encrypted with OpenPGP for XMPP (XEP-0373).")
                .build(),
        )
        .append(
            Element::builder("fallback", ns::FALLBACK)
                .attr(nc("for"), ns::OPENPGP)
                .append(Element::builder("body", ns::FALLBACK).build())
                .build(),
        )
        .append(
            Element::builder("origin-id", ns::SID)
                .attr(nc("id"), id)
                .build(),
        )
        .append(Element::builder("store", ns::HINTS).build())
        .build()
}

/// Strict allowlist of stanza extension elements permitted inside a decrypted XEP-0373 `<payload/>`.
/// Drops spoofable server-stamped or envelope metadata (`<delay>`, `<stanza-id>`, `<origin-id>`,
/// `<x xmlns='muc#user'>`, XEP-0280 carbons `<sent>`/`<received>`).
fn is_allowed_ox_payload_child(el: &Element) -> bool {
    let el_ns = el.ns();
    let ns_ref: &str = el_ns.as_ref();
    match el.name() {
        "body" | "thread" if ns_ref == ns::JABBER_CLIENT => true,
        "replace" if ns_ref == ns::MESSAGE_CORRECT => true,
        "retract" | "retracted"
            if ns_ref == ns::MESSAGE_RETRACT || ns_ref == ns::MESSAGE_RETRACT_V0 =>
        {
            true
        }
        "reactions" if ns_ref == ns::REACTIONS => true,
        "reply" if ns_ref == ns::REPLY => true,
        "fallback" if ns_ref == ns::FALLBACK || ns_ref == ns::FALLBACK_LEGACY => true,
        "file-sharing" if ns_ref == ns::SFS => true,
        "file" if ns_ref == ns::FILE_METADATA || ns_ref == ns::FILE_METADATA_ALT => true,
        "x" if ns_ref == ns::OOB => true,
        "poll" | "poll-closed" if ns_ref == ns::FLUUX_POLL => true,
        "forwarded" if ns_ref == ns::FORWARD => true,
        "reference" if ns_ref == ns::REFERENCE => true,
        "mention-all" if ns_ref == ns::MENTION_ALL || ns_ref == ns::FLUUX_MENTION_ALL => true,
        "no-styling" if ns_ref == ns::STYLING => true,
        "apply-to" if ns_ref == ns::FASTEN => true,
        "active" | "composing" | "paused" | "inactive" | "gone" if ns_ref == ns::CHATSTATES => {
            true
        }
        "markable" | "received" | "displayed" | "acknowledged"
            if ns_ref == ns::CHAT_MARKERS =>
        {
            true
        }
        "request" | "received" if ns_ref == ns::RECEIPTS => true,
        _ => false,
    }
}

/// Strip allowlisted XEP-0428 `<fallback>` code-point ranges from `body` and extract any
/// cleaned XEP-0461 reply fallback text BEFORE stripping.
///
/// Safety invariants:
/// - ONLY allowlisted namespaces (`REPLY`, `OOB`, `SFS`, `FLUUX_POLL`, `MESSAGE_RETRACT`,
///   `MESSAGE_RETRACT_V0`, `REACTIONS`) are stripped — NEVER `ns::FORWARD` or unknown namespaces.
/// - `ns::REPLY` NEVER permits a `(None, None)` full-body wipe: it requires an explicit valid
///   `start < end <= total` code-point range so malformed reply fallbacks never erase message text.
/// - Leading `\n` (and trailing `\n` when an OOB/SFS suffix range was removed) are trimmed cleanly.
fn strip_xep0428_fallbacks_with_reply(
    body: &str,
    fallbacks: &[FallbackIndication],
) -> (String, Option<String>) {
    if fallbacks.is_empty() || body.is_empty() {
        return (body.to_owned(), None);
    }
    let chars: Vec<char> = body.chars().collect();
    let total = chars.len();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    let mut reply_fallback_body: Option<String> = None;
    let mut stripped_oob_or_sfs_suffix = false;
    let mut full_body_wipe = false;

    for fb in fallbacks {
        let for_ns = fb.for_ns.as_str();
        let is_reply = for_ns == ns::REPLY;
        let is_oob_or_sfs = for_ns == ns::OOB || for_ns == ns::SFS;
        let is_allowed = is_reply
            || is_oob_or_sfs
            || for_ns == ns::FLUUX_POLL
            || for_ns == ns::MESSAGE_RETRACT
            || for_ns == ns::MESSAGE_RETRACT_V0
            || for_ns == ns::REACTIONS;
        if !is_allowed {
            continue;
        }
        if fb.body_start.is_none() && fb.body_end.is_none() {
            if is_reply {
                // NEVER allow a full-body wipe on `urn:xmpp:reply:0` without explicit offsets!
                continue;
            }
            full_body_wipe = true;
            continue;
        }
        let (start, end) = if is_reply {
            let (Some(s), Some(e)) = (fb.body_start, fb.body_end) else {
                continue;
            };
            if s >= e || e > total {
                continue;
            }
            (s, e)
        } else {
            let s = fb.body_start.unwrap_or(0).min(total);
            let e = fb.body_end.unwrap_or(total).min(total);
            if s >= e {
                continue;
            }
            (s, e)
        };
        if is_reply && reply_fallback_body.is_none() {
            let slice: String = chars[start..end].iter().collect();
            reply_fallback_body = extract_reply_fallback_body(&slice);
        }
        if is_oob_or_sfs && end == total {
            stripped_oob_or_sfs_suffix = true;
        }
        ranges.push((start, end));
    }
    if full_body_wipe {
        return (String::new(), reply_fallback_body);
    }

    if ranges.is_empty() {
        return (body.to_owned(), reply_fallback_body);
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    let mut out = String::with_capacity(body.len());
    let mut cursor = 0usize;
    for (s, e) in merged {
        if cursor < s {
            out.extend(&chars[cursor..s]);
        }
        cursor = e;
    }
    if cursor < total {
        out.extend(&chars[cursor..total]);
    }
    let trimmed = out.trim_start_matches(['\r', '\n']);
    let final_str = if stripped_oob_or_sfs_suffix {
        trimmed.trim_end_matches(['\r', '\n'])
    } else {
        trimmed
    };
    (final_str.to_owned(), reply_fallback_body)
}

/// Detect whether a persisted room `MessageRecord` is a private XEP-0045 MUC whisper
/// (checking persisted `extras.is_private` first, then falling back to `raw_xml`).
fn message_record_is_muc_whisper(record: &MessageRecord) -> bool {
    if record.extras.as_ref().is_some_and(|e| e.is_private) {
        return true;
    }
    let Some(ref raw_xml) = record.raw_xml else {
        return false;
    };
    let Ok(el) = parse_xml(raw_xml) else {
        return false;
    };
    parse_message(&el).is_ok_and(|parsed| parsed.msg_type != MessageType::Groupchat)
}

/// Sender identity & scope context for authorizing message edits, retractions, and deduplication.
struct MutationSenderContext<'a> {
    is_room_message: bool,
    is_whisper: bool,
    is_outgoing_whisper: bool,
    from_full: &'a str,
    from_bare: &'a str,
    to_full: &'a str,
    occupant_id: Option<&'a str>,
    muc_sender_jid: Option<&'a str>,
    own_account_jid: &'a str,
    own_muc_nick: Option<&'a str>,
}

fn target_has_strong_muc_sender_binding(
    target: &MessageRecord,
    ctx: &MutationSenderContext<'_>,
) -> bool {
    if let (Some(target_occ), Some(in_occ)) = (target.occupant_id.as_deref(), ctx.occupant_id) {
        return target_occ == in_occ;
    }
    if let Some(in_real) = ctx.muc_sender_jid {
        let in_real_bare = canonical_bare_jid(in_real);
        if let Some(ref raw_xml) = target.raw_xml {
            if let Ok(raw_el) = raw_xml.parse::<Element>() {
                if let Ok(parsed) = parse_message(&raw_el) {
                    if let Some(target_real) = parsed.muc_sender_jid {
                        return canonical_bare_jid(&target_real) == in_real_bare;
                    }
                }
            }
        }
    }
    false
}

/// Verify that the sender of an incoming `Edit`, `Retract`, or duplicate stanza matches the
/// original message author, including directionality for MUC whispers (where outgoing whispers
/// record the recipient's occupant JID/nick/occupant_id in `sender_*`).
fn is_sender_authorized_for_mutation(
    target: &MessageRecord,
    ctx: &MutationSenderContext<'_>,
) -> bool {
    if ctx.is_room_message {
        let target_is_whisper = message_record_is_muc_whisper(target);
        if target_is_whisper != ctx.is_whisper {
            return false;
        }
        if target_is_whisper {
            if target.outgoing {
                // Outgoing whisper (`target.sender_jid` holds the recipient occupant JID `room/peer`).
                // ONLY self-authored outgoing stanzas (e.g. Carbon `<sent>`) targeting that exact
                // recipient may mutate or match it — NEVER an incoming whisper from the recipient!
                return ctx.is_outgoing_whisper && target.sender_jid == ctx.to_full;
            }
            if ctx.is_outgoing_whisper {
                return false;
            }
            if let (Some(target_occ), Some(in_occ)) =
                (target.occupant_id.as_deref(), ctx.occupant_id)
            {
                return target_occ == in_occ;
            }
            if let Some(in_real) = ctx.muc_sender_jid {
                let in_real_bare = canonical_bare_jid(in_real);
                if let Some(ref raw_xml) = target.raw_xml {
                    if let Ok(raw_el) = raw_xml.parse::<Element>() {
                        if let Ok(parsed) = parse_message(&raw_el) {
                            if let Some(target_real) = parsed.muc_sender_jid {
                                return canonical_bare_jid(&target_real) == in_real_bare;
                            }
                        }
                    }
                }
                if canonical_bare_jid(&target.sender_jid) == in_real_bare {
                    return true;
                }
            }
            return target.sender_jid == ctx.from_full;
        }

        if let (Some(target_occ), Some(in_occ)) = (target.occupant_id.as_deref(), ctx.occupant_id)
        {
            return target_occ == in_occ;
        }
        if let Some(in_real) = ctx.muc_sender_jid {
            let in_real_bare = canonical_bare_jid(in_real);
            if let Some(ref raw_xml) = target.raw_xml {
                if let Ok(raw_el) = raw_xml.parse::<Element>() {
                    if let Ok(parsed) = parse_message(&raw_el) {
                        if let Some(target_real) = parsed.muc_sender_jid {
                            return canonical_bare_jid(&target_real) == in_real_bare;
                        }
                    }
                }
            }
            if canonical_bare_jid(&target.sender_jid) == in_real_bare {
                return true;
            }
            if target.outgoing {
                return in_real_bare == ctx.own_account_jid;
            }
        }
        if target.outgoing {
            let incoming_nick = jid_resource(ctx.from_full);
            if incoming_nick.is_some()
                && (target.sender_nick.as_deref() == incoming_nick
                    || ctx.own_muc_nick == incoming_nick)
            {
                return true;
            }
        }
        target.sender_jid == ctx.from_full
    } else {
        canonical_bare_jid(&target.sender_jid) == ctx.from_bare
    }
}

/// Returns true when an OpenPGP decryption/validation failure is a permanent cryptographic
/// rejection (stale/replayed timestamp, reflection mismatch, unsigned payload, or forged
/// inner signature) that MUST NOT be retried by `redecrypt_pending_messages()`.
fn is_permanent_ox_rejection(err: &CoreError) -> bool {
    let msg = err.to_string();
    is_permanent_ox_rejection_message(&msg)
}

fn is_permanent_ox_rejection_notes(notes: &[String]) -> bool {
    notes.iter().any(|n| is_permanent_ox_rejection_message(n))
}

fn is_permanent_ox_rejection_message(msg: &str) -> bool {
    msg.contains("rejected unsigned OpenPGP message")
        || msg.contains("inner signature failed cryptographic verification")
        || msg.contains("signcrypt <to/> does not address")
        || msg.contains("signcrypt <time/> is outside acceptable bounds")
        || msg.contains("outside the ±7-day skew window")
        || msg.contains("±7-day tolerance")
        || msg.contains("outside acceptable bounds")
}

fn current_local_tzo() -> String {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let offset_secs = chrono::Local::now().offset().local_minus_utc();
        let sign = if offset_secs < 0 { '-' } else { '+' };
        let abs_secs = offset_secs.unsigned_abs();
        format!("{sign}{:02}:{:02}", abs_secs / 3600, (abs_secs % 3600) / 60)
    }
    #[cfg(target_arch = "wasm32")]
    {
        "+00:00".to_owned()
    }
}

fn inner_message_element(raw: &Element) -> &Element {
    for wrapper in ["sent", "received"] {
        if let Some(carbon) = raw.get_child(wrapper, ns::CARBONS) {
            if let Some(fwd) = carbon.get_child("forwarded", ns::FORWARD) {
                if let Some(inner) = fwd.get_child("message", ns::JABBER_CLIENT) {
                    return inner;
                }
            }
        }
    }
    raw
}

fn parse_conversation_list_element(el: &Element) -> Option<Vec<(String, bool)>> {
    if !el.is("conversations", ns::FLUUX_CONVERSATIONS) {
        return None;
    }
    let mut out = Vec::new();
    for child in el.children() {
        if child.is("conversation", ns::FLUUX_CONVERSATIONS) {
            if let Some(jid) = child.attr("jid") {
                let bare = canonical_bare_jid(jid);
                if !bare.is_empty() {
                    let archived = matches!(child.attr("archived"), Some("true") | Some("1"));
                    out.push((bare, archived));
                }
            }
        }
    }
    Some(out)
}

fn build_conversation_list_element(entries: &[(String, bool)]) -> Element {
    let mut root = Element::builder("conversations", ns::FLUUX_CONVERSATIONS);
    for (jid, archived) in entries {
        let mut child = Element::builder("conversation", ns::FLUUX_CONVERSATIONS)
            .attr(nc("jid"), jid.as_str());
        if *archived {
            child = child.attr(nc("archived"), "true");
        }
        root = root.append(child.build());
    }
    root.build()
}

/// Case-insensitive check for `@all` room-wide mention token with non-alphanumeric boundaries.
fn body_has_mention_all(body: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    let lower = body.to_lowercase();
    lower.match_indices("@all").any(|(idx, _)| {
        let before_ok = idx == 0
            || !lower[..idx]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let after_idx = idx + 4;
        let after_ok = after_idx >= lower.len()
            || !lower[after_idx..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        before_ok && after_ok
    })
}

/// Case-insensitive MUC mention check against our room nick, bare JID, account localpart, or `@all`.
fn body_mentions_self(body: &str, own_nick: Option<&str>, account_jid: &str) -> bool {
    if body.is_empty() {
        return false;
    }
    if body_has_mention_all(body) {
        return true;
    }
    let lower_body = body.to_lowercase();
    let mut needles: Vec<String> = Vec::new();
    if let Some(nick) = own_nick.filter(|s| !s.trim().is_empty()) {
        needles.push(nick.to_lowercase());
    }
    needles.push(account_jid.to_lowercase());
    if let Some(local) = jid_localpart(account_jid) {
        if !local.is_empty() {
            needles.push(local.to_lowercase());
        }
    }
    needles.into_iter().any(|needle| {
        if needle.is_empty() {
            return false;
        }
        lower_body.match_indices(&needle).any(|(idx, _)| {
            let before_ok = idx == 0
                || !lower_body[..idx]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_alphanumeric);
            let after_idx = idx + needle.len();
            let after_ok = after_idx >= lower_body.len()
                || !lower_body[after_idx..]
                    .chars()
                    .next()
                    .is_some_and(char::is_alphanumeric);
            before_ok && after_ok
        })
    })
}

fn extract_attachments_from_elements(children: &[Element]) -> Vec<AttachmentRecord> {
    let mut out: Vec<AttachmentRecord> = Vec::new();
    let mut index_by_url_key: BTreeMap<String, usize> = BTreeMap::new();

    // Collect any standalone XEP-0446 `<file>` elements so OOB/SFS entries can inherit their metadata.
    let standalone_files: Vec<&Element> = children
        .iter()
        .filter(|el| el.is("file", ns::FILE_METADATA) || el.is("file", ns::FILE_METADATA_ALT))
        .collect();

    // Pass 1: parse all XEP-0447/0448 `<file-sharing>` elements.
    for el in children {
        if el.is("file-sharing", ns::SFS) {
            let synth = Element::builder("message", ns::JABBER_CLIENT)
                .append(el.clone())
                .build();
            if let Some(att) = parse_sfs_element(&synth) {
                let record = file_attachment_to_record(&att);
                let key = canonical_attachment_url_key(&att.url);
                if let std::collections::btree_map::Entry::Vacant(e) = index_by_url_key.entry(key) {
                    let idx = out.len();
                    e.insert(idx);
                    out.push(record);
                }
            }
        }
    }

    // Pass 2: parse all XEP-0066 `<x xmlns='jabber:x:oob'>` elements (merging sibling `<file>`
    // metadata via `parse_oob_element` and enriching any matching SFS entry with OOB `<thumbnail>`).
    for (oob_idx, el) in children.iter().filter(|el| el.is("x", ns::OOB)).enumerate() {
        let mut synth = Element::builder("message", ns::JABBER_CLIENT).append(el.clone());
        if let Some(file_el) = standalone_files
            .get(oob_idx)
            .or_else(|| standalone_files.first())
        {
            synth = synth.append((*file_el).clone());
        }
        if let Some(oob_fa) = parse_oob_element(&synth.build()) {
            let oob_rec = file_attachment_to_record(&oob_fa);
            let key = canonical_attachment_url_key(&oob_fa.url);
            if let Some(&existing_idx) = index_by_url_key.get(&key) {
                let existing = &mut out[existing_idx];
                if existing.thumbnail_url.is_none() && oob_rec.thumbnail_url.is_some() {
                    existing.thumbnail_url = oob_rec.thumbnail_url;
                    existing.thumbnail_media_type = oob_rec.thumbnail_media_type;
                    existing.thumbnail_width = oob_rec.thumbnail_width;
                    existing.thumbnail_height = oob_rec.thumbnail_height;
                }
                if existing.duration_ms.is_none() {
                    existing.duration_ms = oob_rec.duration_ms;
                }
                if existing.name.is_none() {
                    existing.name = oob_rec.name;
                }
                if existing.media_type.is_none() {
                    existing.media_type = oob_rec.media_type;
                }
                if existing.size.is_none() {
                    existing.size = oob_rec.size;
                }
                if existing.width.is_none() {
                    existing.width = oob_rec.width;
                }
                if existing.height.is_none() {
                    existing.height = oob_rec.height;
                }
            } else {
                let idx = out.len();
                index_by_url_key.insert(key, idx);
                out.push(oob_rec);
            }
        }
    }

    out
}

fn extract_upload_max_file_size(info: &DiscoInfo) -> Option<u64> {
    info.extensions.iter().find_map(|form| {
        form.get_value("max-file-size")
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}

fn parse_stanza_xml(raw_xml: &str) -> CoreResult<Element> {
    let trimmed = raw_xml.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidArgument(
            "XML stanza must not be empty".into(),
        ));
    }
    if let Ok(el) = parse_xml(trimmed) {
        return Ok(el);
    }
    let wrapped = format!(
        "<__yakyu_ctx__ xmlns='{}' xmlns:stream='{}'>{trimmed}</__yakyu_ctx__>",
        ns::JABBER_CLIENT,
        ns::STREAM
    );
    let wrapper = parse_xml(&wrapped)
        .map_err(|e| CoreError::InvalidArgument(format!("invalid XML stanza: {e}")))?;
    wrapper
        .children()
        .next()
        .cloned()
        .ok_or_else(|| CoreError::InvalidArgument("XML stanza contained no root element".into()))
}

fn format_message_preview(msg: &MessageRecord, max_chars: usize) -> Option<String> {
    if msg.retracted {
        return Some("[Message retracted]".into());
    }
    let body_is_aesgcm_fallback = msg
        .body
        .trim()
        .as_bytes()
        .get(..9)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"aesgcm://"));
    if !msg.body.is_empty() && !body_is_aesgcm_fallback {
        Some(msg.body.chars().take(max_chars).collect())
    } else if let Some(att) = msg.attachments.first() {
        Some(format!(
            "[Attachment: {}]",
            att.name.as_deref().unwrap_or("file")
        ))
    } else if body_is_aesgcm_fallback {
        Some("[Attachment: encrypted file]".into())
    } else if let Some(ref xml) = msg.raw_xml {
        if xml.contains("urn:fluux:poll:0") {
            if let Ok(el) = parse_xml(xml) {
                if let Ok(parsed) = parse_message(&el) {
                    if let Some(poll) = parsed.poll {
                        return Some(format!("📊 {}", poll.title).chars().take(max_chars).collect());
                    }
                    if let Some(closed) = parsed.poll_closed {
                        return Some(
                            format!("Poll closed: {}", closed.title)
                                .chars()
                                .take(max_chars)
                                .collect(),
                        );
                    }
                }
            }
        }
        None
    } else {
        None
    }
}

fn poll_emoji_for_index(idx: usize) -> String {
    const EMOJIS: [&str; 10] = [
        "1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟",
    ];
    EMOJIS
        .get(idx)
        .map(|s| (*s).to_owned())
        .unwrap_or_else(|| format!("#{}", idx + 1))
}

#[cfg(test)]
mod reply_and_attachment_unit_tests {
    use super::*;

    #[test]
    fn reply_to_reply_never_wipes_body_or_accumulates_nested_quote_bars() {
        // 1. Outgoing reply to a message that itself contains nested `> ` quote bars and blank lines.
        let nested_target = "> Alice wrote:\n> Original line\n\n> > Deeper nested\n\nActual reply text";
        let cleaned = clean_outgoing_reply_fallback_body(nested_target).unwrap();
        assert_eq!(cleaned, "Actual reply text");
        assert!(!cleaned.contains('>'));

        let prefix = format_reply_quote_prefix(Some("Bob"), &cleaned).unwrap();
        assert_eq!(prefix, "> Bob wrote:\n> Actual reply text\n");

        let wire = format!("{prefix}My third-level reply");
        let fb = FallbackIndication {
            for_ns: ns::REPLY.to_owned(),
            body_start: Some(0),
            body_end: Some(prefix.chars().count()),
        };
        let (stripped, extracted_fb) = strip_xep0428_fallbacks_with_reply(&wire, &[fb]);
        assert_eq!(stripped, "My third-level reply");
        assert_eq!(extracted_fb.as_deref(), Some("Actual reply text"));
        assert!(!stripped.starts_with('\n'));
        assert!(!stripped.contains('>'));

        // 2. Malformed `<fallback for="urn:xmpp:reply:0"><body/></fallback>` without start/end
        //    MUST NEVER wipe the message body!
        let malformed = FallbackIndication {
            for_ns: ns::REPLY.to_owned(),
            body_start: None,
            body_end: None,
        };
        let (kept, _) = strip_xep0428_fallbacks_with_reply("Important reply body", &[malformed]);
        assert_eq!(kept, "Important reply body");

        // 3. Deeply nested `>>>>...` quote-only input strips iteratively without panic or stray `>`.
        let deep_bars = format!("{}Deep quote content", "> ".repeat(200));
        let cleaned_deep = clean_outgoing_reply_fallback_body(&deep_bars).unwrap();
        assert_eq!(cleaned_deep, "Deep quote content");
        let extracted_deep = extract_reply_fallback_body(&deep_bars).unwrap();
        assert_eq!(extracted_deep, "Deep quote content");

        // 4. Unknown / `ns::FORWARD` fallback MUST NOT strip body text.
        let fwd_fb = FallbackIndication {
            for_ns: ns::FORWARD.to_owned(),
            body_start: None,
            body_end: None,
        };
        let (fwd_kept, _) = strip_xep0428_fallbacks_with_reply("Keep forwarded text", &[fwd_fb]);
        assert_eq!(fwd_kept, "Keep forwarded text");

        // 5. P1-6: Multi-line inline-attributed quote `> Alice: line 1\n> line 2` preserves BOTH lines.
        let inline_multi = extract_reply_fallback_body("> Alice: line 1\n> line 2").unwrap();
        assert_eq!(inline_multi, "line 1\nline 2");

        // 6. P2-4: Full-body OOB fallback preceding a ranged `ns::REPLY` fallback still extracts `reply_fallback_body`.
        let combo_wire = "> Bob wrote:\n> Check this out\nhttps://upload.example.com/pic.png";
        let reply_end = "> Bob wrote:\n> Check this out\n".chars().count();
        let combo_fbs = vec![
            FallbackIndication {
                for_ns: ns::OOB.to_owned(),
                body_start: None,
                body_end: None,
            },
            FallbackIndication {
                for_ns: ns::REPLY.to_owned(),
                body_start: Some(0),
                body_end: Some(reply_end),
            },
        ];
        let (combo_body, combo_rep) = strip_xep0428_fallbacks_with_reply(combo_wire, &combo_fbs);
        assert!(combo_body.is_empty());
        assert_eq!(combo_rep.as_deref(), Some("Check this out"));
    }

    #[test]
    fn attachment_url_only_and_caption_formatting_roundtrip() {
        let att = AttachmentRecord {
            url: "aesgcm://upload.example.com/photo.bin#aabbccdd".into(),
            aesgcm_url: Some("aesgcm://upload.example.com/photo.bin#aabbccdd".into()),
            media_type: Some("image/png".into()),
            name: Some("photo.png".into()),
            ..AttachmentRecord::default()
        };

        // Attachment-only when caller passes `body == uploaded.url` (ChatView.tsx:1201)
        let (local, wire, fbs) = format_body_with_attachments(
            "https://upload.example.com/photo.bin",
            std::slice::from_ref(&att),
        );
        assert!(local.is_empty());
        assert_eq!(wire, "aesgcm://upload.example.com/photo.bin#aabbccdd");
        assert_eq!(fbs.len(), 2);
        assert_eq!(fbs[0].for_ns, ns::OOB);
        assert_eq!(fbs[1].for_ns, ns::SFS);
        let (rx_body, _) = strip_xep0428_fallbacks_with_reply(&wire, &fbs);
        assert!(rx_body.is_empty());

        // Without `<fallback>` tags, redundant URL cleanup STILL removes raw aesgcm/https URL!
        assert!(strip_redundant_attachment_url(&wire, std::slice::from_ref(&att)).is_empty());

        // Caption + attachment preserves exact caption and strips only the URL suffix!
        let (cap_local, cap_wire, cap_fbs) =
            format_body_with_attachments("Look at this photo!", std::slice::from_ref(&att));
        assert_eq!(cap_local, "Look at this photo!");
        assert_eq!(
            cap_wire,
            "Look at this photo!\naesgcm://upload.example.com/photo.bin#aabbccdd"
        );
        let (cap_rx, _) = strip_xep0428_fallbacks_with_reply(&cap_wire, &cap_fbs);
        assert_eq!(cap_rx, "Look at this photo!");
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod audit_regression_tests {
    use super::*;
    use yakyu_openpgp::{base64_encode_openpgp_block, KeyProfile};
    use yakyu_store::InMemoryAccountStore;
    use yakyu_xmpp::{MockXmppServer, ScramMechanism};

    async fn connected_session(
        jid: &str,
    ) -> (AccountSession, Arc<InMemoryAccountStore>, MockXmppServer) {
        let store = Arc::new(InMemoryAccountStore::new(jid));
        let bus = EventBus::new();
        let cfg = AccountConfig::new(jid, Some("pw".into()));
        let mut session = AccountSession::new(cfg, store.clone(), bus);
        session.initialize().await.unwrap();
        let (t, mut srv) = MockXmppServer::pair();
        let local = jid.split('@').next().unwrap_or("alice").to_string();
        let domain = jid.split('@').nth(1).unwrap_or("example.com").to_string();
        let bound = format!("{jid}/res1");
        let h = tokio::spawn(async move {
            srv.accept_scram_session(
                &domain,
                &local,
                "pw",
                ScramMechanism::ScramSha256,
                &bound,
                "sm-audit-1",
            )
            .await
            .unwrap();
            srv
        });
        session.connect_with_transport(Box::new(t)).await.unwrap();
        let srv = h.await.unwrap();
        (session, store, srv)
    }

    #[tokio::test]
    async fn send_room_read_marker_sends_public_groupchat_displayed_stanza() {
        let (mut session, _store, mut srv) = connected_session("alice@example.com").await;
        let out = session
            .execute_command(CoreCommand::SendRoomReadMarker {
                account_jid: "alice@example.com".into(),
                room_jid: "room@conf.example".into(),
                stanza_id: "stanza-42".into(),
            })
            .await
            .unwrap();
        assert_eq!(out["sent"], json!(true));
        assert_eq!(out["roomJid"], json!("room@conf.example"));
        assert_eq!(out["stanzaId"], json!("stanza-42"));

        let sent = srv.expect_client_element().await.unwrap();
        assert_eq!(sent.name(), "message");
        assert_eq!(sent.attr("type"), Some("groupchat"));
        assert_eq!(sent.attr("to"), Some("room@conf.example"));
        let disp = sent
            .get_child("displayed", ns::CHAT_MARKERS)
            .expect("must contain XEP-0333 <displayed/>");
        assert_eq!(disp.attr("id"), Some("stanza-42"));
        assert!(
            sent.get_child("store", ns::HINTS).is_some(),
            "must include XEP-0334 <store/>"
        );
    }

    #[tokio::test]
    async fn poll_results_iq_enforces_fail_closed_muc_and_dm_authorization() {
        let (mut session, store, mut srv) = connected_session("alice@example.com").await;

        let poll_def = PollDefinition {
            title: "Lunch?".into(),
            description: None,
            options: vec![PollOption {
                emoji: "🍕".into(),
                label: "Pizza".into(),
            }],
            allow_multiple: false,
            hide_results: false,
            deadline: None,
        };
        // Seed a MUC poll and a 1:1 DM poll.
        let muc_msg = MessageRecord {
            id: "poll-muc-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "room@conf.example".into(),
            stanza_id: Some("poll-muc-1".into()),
            origin_id: None,
            sender_jid: "room@conf.example/alice".into(),
            sender_nick: Some("alice".into()),
            occupant_id: None,
            outgoing: true,
            body: "Lunch?".into(),
            timestamp_ms: 1_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        };
        let dm_msg = MessageRecord {
            id: "poll-dm-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: Some("poll-dm-1".into()),
            origin_id: None,
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: true,
            body: "Dinner?".into(),
            timestamp_ms: 2_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        };
        store.upsert_message(&muc_msg).await.unwrap();
        store.upsert_message(&dm_msg).await.unwrap();
        session.polls.insert("poll-muc-1".into(), poll_def.clone());
        session.polls.insert("poll-dm-1".into(), poll_def);
        session.joined_mucs.insert("room@conf.example".into());
        session
            .muc_occupants
            .entry("room@conf.example".into())
            .or_default()
            .insert(
                "bob".into(),
                MucOccupant {
                    room_jid: "room@conf.example".into(),
                    nick: "bob".into(),
                    affiliation: None,
                    role: None,
                    real_jid: Some("bob@example.com/mobile".into()),
                    occupant_id: None,
                    hats: vec![],
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
            );

        async fn next_non_sm(srv: &mut MockXmppServer) -> Element {
            loop {
                let el = srv.expect_client_element().await.unwrap();
                if el.ns() != ns::SM {
                    return el;
                }
            }
        }

        // 1. Missing `from` must fail closed (`error` / `item-not-found`).
        srv.send_raw(
            "<iq type='get' id='iq-no-from'><poll-results xmlns='urn:fluux:poll:0' message-id='poll-dm-1'/></iq>",
        )
        .unwrap();
        session.pump_once().await.unwrap();
        let r1 = next_non_sm(&mut srv).await;
        assert_eq!(r1.attr("id"), Some("iq-no-from"));
        assert_eq!(r1.attr("type"), Some("error"));

        // 2. Outsider querying MUC poll must fail closed.
        srv.send_raw(
            "<iq type='get' id='iq-outsider' from='eve@evil.example/x'><poll-results xmlns='urn:fluux:poll:0' room='room@conf.example' message-id='poll-muc-1'/></iq>",
        )
        .unwrap();
        session.pump_once().await.unwrap();
        let r2 = next_non_sm(&mut srv).await;
        assert_eq!(r2.attr("id"), Some("iq-outsider"));
        assert_eq!(r2.attr("type"), Some("error"));

        // 3. Live MUC occupant querying by nick must succeed.
        srv.send_raw(
            "<iq type='get' id='iq-occ-nick' from='room@conf.example/bob'><poll-results xmlns='urn:fluux:poll:0' room='room@conf.example' message-id='poll-muc-1'/></iq>",
        )
        .unwrap();
        session.pump_once().await.unwrap();
        let r3 = next_non_sm(&mut srv).await;
        assert_eq!(r3.attr("id"), Some("iq-occ-nick"));
        assert_eq!(r3.attr("type"), Some("result"));
        assert!(r3.get_child("poll-results", ns::FLUUX_POLL).is_some());

        // 4. Live MUC occupant querying by real_jid must succeed.
        srv.send_raw(
            "<iq type='get' id='iq-occ-real' from='bob@example.com/desktop'><poll-results xmlns='urn:fluux:poll:0' room='room@conf.example' message-id='poll-muc-1'/></iq>",
        )
        .unwrap();
        session.pump_once().await.unwrap();
        let r4 = next_non_sm(&mut srv).await;
        assert_eq!(r4.attr("id"), Some("iq-occ-real"));
        assert_eq!(r4.attr("type"), Some("result"));

        // 5. Wrong peer querying 1:1 DM poll must fail closed (never unscoped get_message!).
        srv.send_raw(
            "<iq type='get' id='iq-dm-eve' from='eve@evil.example/x'><poll-results xmlns='urn:fluux:poll:0' message-id='poll-dm-1'/></iq>",
        )
        .unwrap();
        session.pump_once().await.unwrap();
        let r5 = next_non_sm(&mut srv).await;
        assert_eq!(r5.attr("id"), Some("iq-dm-eve"));
        assert_eq!(r5.attr("type"), Some("error"));

        // 6. Conversation peer querying 1:1 DM poll must succeed.
        srv.send_raw(
            "<iq type='get' id='iq-dm-bob' from='bob@example.com/phone'><poll-results xmlns='urn:fluux:poll:0' message-id='poll-dm-1'/></iq>",
        )
        .unwrap();
        session.pump_once().await.unwrap();
        let r6 = next_non_sm(&mut srv).await;
        assert_eq!(r6.attr("id"), Some("iq-dm-bob"));
        assert_eq!(r6.attr("type"), Some("result"));
    }

    #[tokio::test]
    async fn plaintext_carbon_extracts_multiple_inner_attachments() {
        let (mut session, store, srv) = connected_session("alice@example.com").await;
        srv.send_raw(
            "<message from='alice@example.com' to='alice@example.com/res1' type='chat'>\
               <received xmlns='urn:xmpp:carbons:2'>\
                 <forwarded xmlns='urn:xmpp:forward:0'>\
                   <message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com' type='chat' id='carb-multi-1'>\
                     <body>Two files</body>\
                     <x xmlns='jabber:x:oob'><url>https://upload.example.com/a.png</url></x>\
                     <x xmlns='jabber:x:oob'><url>https://upload.example.com/b.pdf</url></x>\
                   </message>\
                 </forwarded>\
               </received>\
             </message>",
        )
        .unwrap();
        session.pump_once().await.unwrap();

        let saved = store
            .get_message_in_conversation("bob@example.com", "carb-multi-1")
            .await
            .unwrap()
            .expect("carbon message must be persisted");
        assert_eq!(
            saved.attachments.len(),
            2,
            "both inner OOB attachments must be extracted from carbon message"
        );
        assert_eq!(saved.attachments[0].url, "https://upload.example.com/a.png");
        assert_eq!(saved.attachments[1].url, "https://upload.example.com/b.pdf");
    }

    #[tokio::test]
    async fn dm_poll_retains_raw_xml_in_account_snapshot() {
        let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
        let mut session = AccountSession::new(
            AccountConfig::new("alice@example.com", None),
            store.clone(),
            EventBus::new(),
        );
        session.initialize().await.unwrap();
        session
            .ensure_conversation_exists("bob@example.com", ConversationKind::Chat)
            .await
            .unwrap();
        let poll_xml = "<message type='chat' id='dm-poll-1'><poll xmlns='urn:fluux:poll:0'><title>Coffee?</title></poll></message>";
        store
            .upsert_message(&MessageRecord {
                id: "dm-poll-1".into(),
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                stanza_id: None,
                origin_id: None,
                sender_jid: "bob@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: "Coffee?".into(),
                timestamp_ms: 1_000,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                attachments: vec![],
                reactions: vec![],
                security: None,
                delivery_state: DeliveryState::Delivered,
                raw_xml: Some(poll_xml.into()),
                extras: None,
            })
            .await
            .unwrap();
        store
            .upsert_message(&MessageRecord {
                id: "dm-plain-1".into(),
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                stanza_id: None,
                origin_id: None,
                sender_jid: "bob@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: "plain".into(),
                timestamp_ms: 2_000,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                attachments: vec![],
                reactions: vec![],
                security: None,
                delivery_state: DeliveryState::Delivered,
                raw_xml: Some("<message><body>plain</body></message>".into()),
                extras: None,
            })
            .await
            .unwrap();

        let snap = session.build_snapshot(50).await.unwrap();
        let msgs = &snap.recent_messages["bob@example.com"];
        let poll_rec = msgs.iter().find(|m| m.id == "dm-poll-1").unwrap();
        let plain_rec = msgs.iter().find(|m| m.id == "dm-plain-1").unwrap();
        assert_eq!(poll_rec.raw_xml.as_deref(), Some(poll_xml));
        assert_eq!(plain_rec.raw_xml, None);
    }

    #[tokio::test]
    async fn contact_presence_sets_sm_session_dirty_only_on_change_and_muc_joining_ignores_non_self_leave() {
        let (mut session, _store, srv) = connected_session("alice@example.com").await;
        session.sm_session_dirty = false;

        // First presence marks sm_session_dirty = true.
        srv.send_raw("<presence from='bob@example.com/phone'><show>away</show></presence>")
            .unwrap();
        session.pump_once().await.unwrap();
        assert!(session.sm_session_dirty);

        // Identical repeated presence must NOT flip sm_session_dirty back to true.
        session.sm_session_dirty = false;
        srv.send_raw("<presence from='bob@example.com/phone'><show>away</show></presence>")
            .unwrap();
        session.pump_once().await.unwrap();
        assert!(!session.sm_session_dirty);

        // Unavailable presence marks sm_session_dirty = true.
        srv.send_raw("<presence type='unavailable' from='bob@example.com/phone'/>")
            .unwrap();
        session.pump_once().await.unwrap();
        assert!(session.sm_session_dirty);

        // Active MUC join (in joining_mucs, NOT yet in joined_mucs):
        // an unavailable presence for same nick WITHOUT 110 / real_jid / forced removal
        // MUST NOT trigger false-positive self-leave!
        session.joining_mucs.insert("room@conf.example".into());
        session
            .muc_nicks
            .insert("room@conf.example".into(), "alice".into());
        srv.send_raw(
            "<presence type='unavailable' from='room@conf.example/alice'>\
               <x xmlns='http://jabber.org/protocol/muc#user'>\
                 <item affiliation='none' role='none'/>\
               </x>\
             </presence>",
        )
        .unwrap();
        session.pump_once().await.unwrap();
        assert!(
            session.joining_mucs.contains("room@conf.example"),
            "non-110 unavailable presence during joining_mucs must not abort active join"
        );
    }

    #[tokio::test]
    async fn reactions_are_deduplicated_and_bounded_to_20_entries_and_64_bytes() {
        let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
        let session = AccountSession::new(
            AccountConfig::new("alice@example.com", None),
            store.clone(),
            EventBus::new(),
        );
        store
            .upsert_message(&MessageRecord {
                id: "m-react-1".into(),
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                stanza_id: None,
                origin_id: None,
                sender_jid: "bob@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: "hi".into(),
                timestamp_ms: 1_000,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                attachments: vec![],
                reactions: vec![],
                security: None,
                delivery_state: DeliveryState::Delivered,
                raw_xml: None,
                extras: None,
            })
            .await
            .unwrap();

        let mut emojis = vec![
            "".to_string(),
            "   ".to_string(),
            "x".repeat(65),
            "👍".to_string(),
            "👍".to_string(),
        ];
        for i in 0..25 {
            emojis.push(format!("e{i}"));
        }
        session
            .apply_reactions_update("bob@example.com", "m-react-1", "bob@example.com", &emojis, 2_000)
            .await
            .unwrap();
        let updated = store
            .get_message_in_conversation("bob@example.com", "m-react-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.reactions.len(), MAX_REACTIONS_PER_SENDER);
        assert_eq!(updated.reactions[0].emoji, "👍");
        assert_eq!(updated.reactions[1].emoji, "e0");
        assert!(updated.reactions.iter().all(|r| !r.emoji.is_empty() && r.emoji.len() <= MAX_REACTION_EMOJI_BYTES));
    }

    #[tokio::test]
    async fn dedup_upgrade_of_rejected_ox_message_copies_reply_and_extras_and_clears_archive_kv() {
        let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
        let mut alice = AccountSession::new(
            AccountConfig::new("alice@example.com", None),
            store.clone(),
            EventBus::new(),
        );
        alice.initialize().await.unwrap();
        let alice_key = alice
            .openpgp
            .generate_or_upgrade_key(KeyProfile::V6Pqc, store.as_ref())
            .await
            .unwrap();

        let bob_store = InMemoryAccountStore::new("bob@example.com");
        let mut bob = OpenPgpProvider::new("bob@example.com");
        let bob_key = bob
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &bob_store)
            .await
            .unwrap();
        bob.ingest_peer_pubkey(
            "alice@example.com",
            Some(&alice_key.fingerprint),
            alice.openpgp.export_public_key().unwrap().as_bytes(),
            &bob_store,
        )
        .await
        .unwrap();
        bob.ingest_peer_key_list(
            "alice@example.com",
            &[OxPublicKeyMetadata {
                fingerprint: alice_key.fingerprint.clone(),
                date: String::new(),
                is_v6: true,
            }],
            &bob_store,
        )
        .await
        .unwrap();

        // Bob encrypts a reply message with fallback text.
        let reply_el = build_ox_reply_element(Some("alice@example.com"), "orig-1");
        let body_el = build_ox_body_element("> Alice wrote:\n> Original\nMy decrypted reply");
        let fallback_el = Element::builder("fallback", ns::FALLBACK)
            .attr(nc("for"), ns::REPLY)
            .append(
                Element::builder("body", ns::FALLBACK)
                    .attr(nc("start"), "0")
                    .attr(nc("end"), "26")
                    .build(),
            )
            .build();
        let enc = bob
            .encrypt_ox_message(
                &["alice@example.com".to_string()],
                &[reply_el, fallback_el, body_el],
                false,
                &bob_store,
            )
            .await
            .unwrap();
        let incoming = Element::builder("message", ns::JABBER_CLIENT)
            .attr(nc("from"), "bob@example.com/phone")
            .attr(nc("to"), "alice@example.com")
            .attr(nc("type"), "chat")
            .attr(nc("id"), "ox-dedup-1")
            .append(
                Element::builder("openpgp", ns::OPENPGP)
                    .append(B64.encode(&enc.raw_bytes))
                    .build(),
            )
            .append(
                Element::builder("origin-id", ns::SID)
                    .attr(nc("id"), "ox-dedup-1")
                    .build(),
            )
            .build();

        // Seed a previously Rejected placeholder + KV_NS_ARCHIVED_OX_MESSAGES marker.
        let archive_key = "bob@example.com\0ox-dedup-1";
        store
            .put_kv(KV_NS_ARCHIVED_OX_MESSAGES, archive_key, b"1000")
            .await
            .unwrap();
        store
            .upsert_message(&MessageRecord {
                id: "ox-dedup-1".into(),
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                stanza_id: None,
                origin_id: Some("ox-dedup-1".into()),
                sender_jid: "bob@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: "[Encrypted]".into(),
                timestamp_ms: 1_000,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                attachments: vec![],
                reactions: vec![],
                security: Some(MessageSecurity {
                    protocol_id: "openpgp".into(),
                    trust: MessageTrust::Rejected,
                    fingerprint: None,
                    notes: vec!["locked".into()],
                    decrypted_with_pqc: false,
                }),
                delivery_state: DeliveryState::Delivered,
                raw_xml: None,
                extras: None,
            })
            .await
            .unwrap();

        // Now Alice has Bob's key and receives the message again -> dedup upgrade path!
        alice
            .openpgp
            .ingest_peer_pubkey(
                "bob@example.com",
                Some(&bob_key.fingerprint),
                bob.export_public_key().unwrap().as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        alice
            .openpgp
            .ingest_peer_key_list(
                "bob@example.com",
                &[OxPublicKeyMetadata {
                    fingerprint: bob_key.fingerprint.clone(),
                    date: String::new(),
                    is_v6: true,
                }],
                store.as_ref(),
            )
            .await
            .unwrap();

        let parsed = parse_message(&incoming).unwrap();
        alice
            .handle_incoming_message(parsed, incoming, false, None, None, None)
            .await
            .unwrap();

        let upgraded = store
            .get_message_in_conversation("bob@example.com", "ox-dedup-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(upgraded.body, "My decrypted reply");
        assert_eq!(upgraded.reply_to_id.as_deref(), Some("orig-1"));
        assert_eq!(upgraded.reply_to_sender.as_deref(), Some("alice@example.com"));
        assert_eq!(
            upgraded
                .extras
                .as_ref()
                .and_then(|e| e.reply_to_fallback_body.as_deref()),
            Some("Original")
        );
        assert!(
            store
                .get_kv(KV_NS_ARCHIVED_OX_MESSAGES, archive_key)
                .await
                .unwrap()
                .is_none(),
            "KV_NS_ARCHIVED_OX_MESSAGES must be deleted after upgrading to Trusted/Tofu"
        );
    }

    #[tokio::test]
    async fn pending_ox_update_is_retained_until_target_synced_and_pruned_on_ttl_or_apply() {
        let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
        let mut alice = AccountSession::new(
            AccountConfig::new("alice@example.com", None),
            store.clone(),
            EventBus::new(),
        );
        alice.initialize().await.unwrap();
        let alice_key = alice
            .openpgp
            .generate_or_upgrade_key(KeyProfile::V6Pqc, store.as_ref())
            .await
            .unwrap();

        let bob_store = InMemoryAccountStore::new("bob@example.com");
        let mut bob = OpenPgpProvider::new("bob@example.com");
        let bob_key = bob
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &bob_store)
            .await
            .unwrap();
        bob.ingest_peer_pubkey(
            "alice@example.com",
            Some(&alice_key.fingerprint),
            alice.openpgp.export_public_key().unwrap().as_bytes(),
            &bob_store,
        )
        .await
        .unwrap();
        bob.ingest_peer_key_list(
            "alice@example.com",
            &[OxPublicKeyMetadata {
                fingerprint: alice_key.fingerprint.clone(),
                date: String::new(),
                is_v6: true,
            }],
            &bob_store,
        )
        .await
        .unwrap();
        alice
            .openpgp
            .ingest_peer_pubkey(
                "bob@example.com",
                Some(&bob_key.fingerprint),
                bob.export_public_key().unwrap().as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        alice
            .openpgp
            .ingest_peer_key_list(
                "bob@example.com",
                &[OxPublicKeyMetadata {
                    fingerprint: bob_key.fingerprint.clone(),
                    date: String::new(),
                    is_v6: true,
                }],
                store.as_ref(),
            )
            .await
            .unwrap();

        // Bob sends an encrypted edit targeting `target-not-synced-yet`.
        let replace_el = Element::builder("replace", ns::MESSAGE_CORRECT)
            .attr(nc("id"), "target-not-synced-yet")
            .build();
        let body_el = build_ox_body_element("edited body");
        let enc = bob
            .encrypt_ox_message(
                &["alice@example.com".to_string()],
                &[replace_el, body_el],
                false,
                &bob_store,
            )
            .await
            .unwrap();
        let edit_stanza = Element::builder("message", ns::JABBER_CLIENT)
            .attr(nc("from"), "bob@example.com/phone")
            .attr(nc("to"), "alice@example.com")
            .attr(nc("type"), "chat")
            .attr(nc("id"), "edit-1")
            .append(
                Element::builder("openpgp", ns::OPENPGP)
                    .append(B64.encode(&enc.raw_bytes))
                    .build(),
            )
            .append(
                Element::builder("origin-id", ns::SID)
                    .attr(nc("id"), "edit-1")
                    .build(),
            )
            .build();
        let edit_xml = element_to_xml(&edit_stanza).unwrap();

        let now = now_ms();
        let fresh_key = "bob@example.com:fresh:edit-1";
        let fresh_payload = serde_json::to_vec(&json!({
            "conversationJid": "bob@example.com",
            "timestampMs": now,
            "queuedAtMs": now,
            "isGroupchat": false,
            "rawXml": edit_xml,
        }))
        .unwrap();
        store
            .put_kv(KV_NS_PENDING_OX_UPDATES, fresh_key, &fresh_payload)
            .await
            .unwrap();

        // Also stash a TTL-expired entry (> 7 days old) whose target doesn't exist.
        let expired_key = "bob@example.com:expired:edit-old";
        let expired_payload = serde_json::to_vec(&json!({
            "conversationJid": "bob@example.com",
            "timestampMs": now,
            "queuedAtMs": now - PENDING_OX_UPDATE_TTL_MS - 60_000,
            "isGroupchat": false,
            "rawXml": edit_xml,
        }))
        .unwrap();
        store
            .put_kv(KV_NS_PENDING_OX_UPDATES, expired_key, &expired_payload)
            .await
            .unwrap();

        // First replay: target not synced yet -> fresh entry MUST survive, expired entry MUST be pruned!
        alice
            .redecrypt_pending_messages_inner(None, false)
            .await
            .unwrap();
        assert!(
            store
                .get_kv(KV_NS_PENDING_OX_UPDATES, fresh_key)
                .await
                .unwrap()
                .is_some(),
            "fresh pending OX update must be retained when target message is not yet synced"
        );
        assert!(
            store
                .get_kv(KV_NS_PENDING_OX_UPDATES, expired_key)
                .await
                .unwrap()
                .is_none(),
            "TTL-expired pending OX update (>7 days) must be pruned"
        );

        // Now sync the target message and replay again -> edit applies and fresh_key is deleted!
        store
            .upsert_message(&MessageRecord {
                id: "target-not-synced-yet".into(),
                account_jid: "alice@example.com".into(),
                conversation_jid: "bob@example.com".into(),
                stanza_id: None,
                origin_id: Some("target-not-synced-yet".into()),
                sender_jid: "bob@example.com".into(),
                sender_nick: None,
                occupant_id: None,
                outgoing: false,
                body: "original body".into(),
                timestamp_ms: now - 1_000,
                edited_at_ms: None,
                retracted: false,
                reply_to_id: None,
                reply_to_sender: None,
                attachments: vec![],
                reactions: vec![],
                security: Some(MessageSecurity {
                    protocol_id: "openpgp".into(),
                    trust: MessageTrust::Tofu,
                    fingerprint: Some(bob_key.fingerprint.clone()),
                    notes: vec![],
                    decrypted_with_pqc: true,
                }),
                delivery_state: DeliveryState::Delivered,
                raw_xml: None,
                extras: None,
            })
            .await
            .unwrap();

        let upgraded = alice
            .redecrypt_pending_messages_inner(None, false)
            .await
            .unwrap();
        assert_eq!(upgraded, 1);
        let edited = store
            .get_message_in_conversation("bob@example.com", "target-not-synced-yet")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(edited.body, "edited body");
        assert!(
            store
                .get_kv(KV_NS_PENDING_OX_UPDATES, fresh_key)
                .await
                .unwrap()
                .is_none(),
            "applied pending OX update must be deleted from KV"
        );
    }

    #[tokio::test]
    async fn pep_push_ignores_orphaned_item_not_found_and_commits_valid_sibling_key() {
        let (mut session, store, mut srv) = connected_session("alice@example.com").await;
        // Bob must be a known roster contact / peer so unsolicited PEP guard accepts his push.
        let bob_entry = RosterEntry {
            jid: "bob@example.com".to_string(),
            name: Some("Bob".to_string()),
            subscription: RosterSubscription::Both,
            ask_subscribe: false,
            groups: vec![],
            avatar_hash: None,
        };
        store.upsert_roster_entry(&bob_entry).await.unwrap();
        session.sync_roster_bare_jids(&[bob_entry]);
        let bob_store = InMemoryAccountStore::new("bob@example.com");
        let mut bob = OpenPgpProvider::new("bob@example.com");
        let bob_key = bob
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &bob_store)
            .await
            .unwrap();
        let bob_pub_b64 =
            base64_encode_openpgp_block(&bob.export_public_key().unwrap()).unwrap();
        let valid_fp = to_xep0373_fingerprint(&bob_key.fingerprint);
        let orphan_fp = "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF".to_string();

        // Push a PEP public-keys-list announcing both valid_fp and orphan_fp.
        let push_xml = format!(
            "<message from='bob@example.com' to='alice@example.com/res1' type='headline'>\
               <event xmlns='http://jabber.org/protocol/pubsub#event'>\
                 <items node='urn:xmpp:openpgp:0:public-keys'>\
                   <item id='current'>\
                     <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                       <pubkey-metadata v6-fingerprint='{valid_fp}' date='2026-01-01T00:00:00Z'/>\
                       <pubkey-metadata v4-fingerprint='{orphan_fp}' date='2025-01-01T00:00:00Z'/>\
                     </public-keys-list>\
                   </item>\
                 </items>\
               </event>\
             </message>"
        );
        srv.send_raw(&push_xml).unwrap();

        let valid_node = ox_public_key_node(&valid_fp);
        let orphan_node = ox_public_key_node(&orphan_fp);
        let orphan_lower = format!(
            "{}:{}",
            ns::OPENPGP_PUBLIC_KEYS,
            orphan_fp.to_ascii_lowercase()
        );

        let srv_task = tokio::spawn(async move {
            // Expect 2 pipelined uppercase key IQs, then 1 lowercase fallback for orphan_fp.
            for _ in 0..3 {
                let iq = srv.expect_client_element().await.unwrap();
                let id = iq.attr("id").unwrap().to_string();
                let node = iq
                    .get_child("pubsub", ns::PUBSUB)
                    .and_then(|p| p.get_child("items", ns::PUBSUB))
                    .and_then(|i| i.attr("node"))
                    .unwrap_or("");
                if node == valid_node {
                    srv.send_raw(&format!(
                        "<iq type='result' id='{id}' from='bob@example.com'>\
                           <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                             <items node='{valid_node}'>\
                               <item id='1'><pubkey xmlns='urn:xmpp:openpgp:0'><data>{bob_pub_b64}</data></pubkey></item>\
                             </items>\
                           </pubsub>\
                         </iq>"
                    ))
                    .unwrap();
                } else if node == orphan_node || node == orphan_lower {
                    srv.send_raw(&format!(
                        "<iq type='error' id='{id}' from='bob@example.com'>\
                           <error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                         </iq>"
                    ))
                    .unwrap();
                }
            }
            srv
        });

        session.pump_once().await.unwrap();
        let _srv = srv_task.await.unwrap();

        assert!(
            !session.openpgp.is_peer_keyset_incomplete("bob@example.com"),
            "orphaned item-not-found sibling must not mark peer keyset incomplete"
        );
        let summaries = session
            .openpgp
            .peer_key_summaries("bob@example.com", store.as_ref())
            .await
            .unwrap();
        assert_eq!(summaries.len(), 1);
        assert!(summaries[0].is_active);
        assert!(fingerprints_equal(&summaries[0].fingerprint, &valid_fp));
    }

    #[tokio::test]
    async fn single_unsubscribed_muc_member_forbidden_pep_does_not_poison_room() {
        let (mut session, store, mut srv) = connected_session("alice@example.com").await;
        let _ = session
            .openpgp
            .generate_or_upgrade_key(KeyProfile::V6Pqc, store.as_ref())
            .await
            .unwrap();
        session.joined_mucs.insert("priv@conf.example".into());
        session
            .muc_occupants
            .entry("priv@conf.example".into())
            .or_default()
            .insert(
                "alice".into(),
                MucOccupant {
                    room_jid: "priv@conf.example".into(),
                    nick: "alice".into(),
                    affiliation: Some(MucAffiliation::Owner),
                    role: Some(MucRole::Moderator),
                    real_jid: Some("alice@example.com/res1".into()),
                    occupant_id: None,
                    hats: vec![],
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
            );
        session
            .muc_occupants
            .entry("priv@conf.example".into())
            .or_default()
            .insert(
                "stranger".into(),
                MucOccupant {
                    room_jid: "priv@conf.example".into(),
                    nick: "stranger".into(),
                    affiliation: Some(MucAffiliation::Member),
                    role: Some(MucRole::Participant),
                    real_jid: Some("stranger@other.example/x".into()),
                    occupant_id: None,
                    hats: vec![],
                    online: true,
                    show: None,
                    status: None,
                    avatar_hash: None,
                },
            );

        let srv_task = tokio::spawn(async move {
            // 1. disco#info for priv@conf.example
            let disco_iq = srv.expect_client_element().await.unwrap();
            let disco_id = disco_iq.attr("id").unwrap().to_string();
            srv.send_raw(&format!(
                "<iq type='result' id='{disco_id}' from='priv@conf.example'>\
                   <query xmlns='http://jabber.org/protocol/disco#info'>\
                     <identity category='conference' type='text' name='Priv'/>\
                     <feature var='muc_membersonly'/>\
                     <feature var='muc_nonanonymous'/>\
                   </query>\
                 </iq>"
            ))
            .unwrap();
            // 2. 3 affiliation queries (owner, admin, member)
            for _ in 0..3 {
                let iq = srv.expect_client_element().await.unwrap();
                let id = iq.attr("id").unwrap().to_string();
                let aff = iq
                    .get_child("query", ns::MUC_ADMIN)
                    .and_then(|q| q.get_child("item", ns::MUC_ADMIN))
                    .and_then(|i| i.attr("affiliation"))
                    .unwrap_or("");
                let items = match aff {
                    "owner" => "<item jid='alice@example.com' affiliation='owner'/>",
                    "member" => "<item jid='stranger@other.example' affiliation='member'/>",
                    _ => "",
                };
                srv.send_raw(&format!(
                    "<iq type='result' id='{id}' from='priv@conf.example'>\
                       <query xmlns='http://jabber.org/protocol/muc#admin'>{items}</query>\
                     </iq>"
                ))
                .unwrap();
            }
            // 3. Single peer PEP `<public-keys>` query for stranger@other.example -> returns <forbidden/>
            let pep_iq = srv.expect_client_element().await.unwrap();
            let pep_id = pep_iq.attr("id").unwrap().to_string();
            assert_eq!(pep_iq.attr("to"), Some("stranger@other.example"));
            srv.send_raw(&format!(
                "<iq type='error' id='{pep_id}' from='stranger@other.example'>\
                   <error type='auth'><forbidden xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>\
                 </iq>"
            ))
            .unwrap();
            srv
        });

        let (enc_recipients, envelope_to) = session
            .resolve_encryption_recipients("priv@conf.example", true)
            .await
            .unwrap();
        let _srv = srv_task.await.unwrap();

        assert_eq!(envelope_to, vec!["priv@conf.example".to_string()]);
        assert!(enc_recipients.contains(&"alice@example.com".to_string()));
        assert!(
            !session.openpgp.is_peer_keyset_incomplete("stranger@other.example"),
            "single unsubscribed MUC member PEP <forbidden/> must not mark keyset incomplete"
        );
        assert!(
            session.openpgp.is_peer_confirmed_no_keys("stranger@other.example"),
            "uncached forbidden MUC member must be treated as confirmed keyless"
        );
    }

    #[tokio::test]
    async fn retract_server_published_key_updates_local_own_peer_certs_immediately() {
        let (mut session, store, mut srv) = connected_session("alice@example.com").await;
        let primary = session
            .openpgp
            .generate_or_upgrade_key(KeyProfile::V6Pqc, store.as_ref())
            .await
            .unwrap();
        // Create a second sibling key and cache both under own JID in peer_certs.
        let sib_store = InMemoryAccountStore::new("alice@example.com");
        let mut sib = OpenPgpProvider::new("alice@example.com");
        let sib_key = sib
            .generate_or_upgrade_key(KeyProfile::V6Pqc, &sib_store)
            .await
            .unwrap();
        let primary_fp = to_xep0373_fingerprint(&primary.fingerprint);
        let sib_fp = to_xep0373_fingerprint(&sib_key.fingerprint);

        session
            .openpgp
            .ingest_peer_pubkey(
                "alice@example.com",
                Some(&primary_fp),
                session.openpgp.export_public_key().unwrap().as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        session
            .openpgp
            .ingest_peer_pubkey(
                "alice@example.com",
                Some(&sib_fp),
                sib.export_public_key().unwrap().as_bytes(),
                store.as_ref(),
            )
            .await
            .unwrap();
        session
            .openpgp
            .ingest_peer_key_list(
                "alice@example.com",
                &[
                    OxPublicKeyMetadata {
                        fingerprint: primary_fp.clone(),
                        date: String::new(),
                        is_v6: true,
                    },
                    OxPublicKeyMetadata {
                        fingerprint: sib_fp.clone(),
                        date: String::new(),
                        is_v6: true,
                    },
                ],
                store.as_ref(),
            )
            .await
            .unwrap();

        let p_fp_clone = primary_fp.clone();
        let s_fp_clone = sib_fp.clone();
        let srv_task = tokio::spawn(async move {
            // 1. delete sibling key node IQ
            let del_iq = srv.expect_client_element().await.unwrap();
            srv.send_raw(&format!(
                "<iq type='result' id='{}'/>",
                del_iq.attr("id").unwrap()
            ))
            .unwrap();
            // 2. query_own_published_keys IQ
            let list_iq = srv.expect_client_element().await.unwrap();
            srv.send_raw(&format!(
                "<iq type='result' id='{}'>\
                   <pubsub xmlns='http://jabber.org/protocol/pubsub'>\
                     <items node='urn:xmpp:openpgp:0:public-keys'>\
                       <item id='current'>\
                         <public-keys-list xmlns='urn:xmpp:openpgp:0'>\
                           <pubkey-metadata v6-fingerprint='{p_fp_clone}'/>\
                           <pubkey-metadata v6-fingerprint='{s_fp_clone}'/>\
                         </public-keys-list>\
                       </item>\
                     </items>\
                   </pubsub>\
                 </iq>",
                list_iq.attr("id").unwrap()
            ))
            .unwrap();
            // 3. publish updated public-keys-list IQ
            let pub_iq = srv.expect_client_element().await.unwrap();
            srv.send_raw(&format!(
                "<iq type='result' id='{}'/>",
                pub_iq.attr("id").unwrap()
            ))
            .unwrap();
            srv
        });

        session
            .execute_command(CoreCommand::RetractServerPublishedKey {
                account_jid: "alice@example.com".into(),
                fingerprint: sib_fp.clone(),
            })
            .await
            .unwrap();
        let _srv = srv_task.await.unwrap();

        let own_summaries = session
            .openpgp
            .peer_key_summaries("alice@example.com", store.as_ref())
            .await
            .unwrap();
        let sib_summary = own_summaries
            .iter()
            .find(|k| fingerprints_equal(&k.fingerprint, &sib_fp))
            .expect("sibling key record exists");
        assert!(
            !sib_summary.is_active,
            "retracted sibling key must immediately be deactivated in local peer_certs fanout"
        );
    }

    #[tokio::test]
    async fn edit_message_rejects_incoming_and_retracted_targets() {
        let (mut session, store, mut srv) = connected_session("alice@example.com").await;
        let now = now_ms();

        let incoming = MessageRecord {
            id: "peer-msg-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: Some("peer-msg-1".into()),
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "bob original".into(),
            timestamp_ms: now - 2_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        };
        let retracted_out = MessageRecord {
            id: "own-retracted-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: Some("own-retracted-1".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: true,
            body: String::new(),
            timestamp_ms: now - 1_000,
            edited_at_ms: None,
            retracted: true,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Sent,
            raw_xml: None,
            extras: None,
        };
        store.upsert_message(&incoming).await.unwrap();
        store.upsert_message(&retracted_out).await.unwrap();

        let err_incoming = session
            .execute_command(CoreCommand::EditMessage {
                account_jid: "alice@example.com".into(),
                to: "bob@example.com".into(),
                target_id: "peer-msg-1".into(),
                new_body: "spoofed edit".into(),
                is_groupchat: false,
                encrypt: false,
                attachments: vec![],
                references: vec![],
                forwarded: None,
            })
            .await
            .expect_err("editing incoming peer message must fail");
        assert!(
            matches!(err_incoming, CoreError::InvalidArgument(_)),
            "expected InvalidArgument for incoming message edit, got {err_incoming:?}"
        );

        let err_retracted = session
            .execute_command(CoreCommand::EditMessage {
                account_jid: "alice@example.com".into(),
                to: "bob@example.com".into(),
                target_id: "own-retracted-1".into(),
                new_body: "resurrected body".into(),
                is_groupchat: false,
                encrypt: false,
                attachments: vec![],
                references: vec![],
                forwarded: None,
            })
            .await
            .expect_err("editing retracted outgoing message must fail");
        assert!(
            matches!(err_retracted, CoreError::InvalidArgument(_)),
            "expected InvalidArgument for retracted message edit, got {err_retracted:?}"
        );

        let wire_check = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            srv.next_client_frame(),
        )
        .await;
        assert!(
            wire_check.is_err(),
            "rejected EditMessage commands must not send any stanza on the wire, got {wire_check:?}"
        );

        let stored_incoming = store
            .get_message_in_conversation("bob@example.com", "peer-msg-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_incoming.body, "bob original");
        assert!(stored_incoming.edited_at_ms.is_none());
        assert!(!stored_incoming.outgoing);

        let stored_retracted = store
            .get_message_in_conversation("bob@example.com", "own-retracted-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_retracted.body, "");
        assert!(stored_retracted.retracted);
        assert!(stored_retracted.edited_at_ms.is_none());
    }

    #[tokio::test]
    async fn non_anonymous_muc_nick_reuse_cannot_forge_edit_or_retract_on_own_outgoing_message() {
        let (mut session, store, srv) = connected_session("alice@example.com").await;
        let now = now_ms();

        session
            .ensure_conversation_exists("room@conf.example", ConversationKind::Groupchat)
            .await
            .unwrap();
        session.joined_mucs.insert("room@conf.example".into());
        session
            .muc_nicks
            .insert("room@conf.example".into(), "alice".into());

        // Seed Alice's outgoing message in a non-anonymous MUC without XEP-0421 `occupant-id`.
        let own_msg = MessageRecord {
            id: "own-muc-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "room@conf.example".into(),
            stanza_id: Some("own-muc-1".into()),
            origin_id: Some("own-muc-1".into()),
            sender_jid: "room@conf.example/alice".into(),
            sender_nick: Some("alice".into()),
            occupant_id: None,
            outgoing: true,
            body: "alice original".into(),
            timestamp_ms: now - 2_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Sent,
            raw_xml: None,
            extras: None,
        };
        store.upsert_message(&own_msg).await.unwrap();

        // Mallory reuses Alice's nick (`room@conf.example/alice`) in the non-anonymous MUC
        // and attempts to forge a XEP-0308 `<replace>` edit targeting Alice's outgoing message.
        srv.send_raw(
            "<message from='room@conf.example/alice' to='alice@example.com/res1' type='groupchat' id='mallory-edit-1'>\
               <body>forged by mallory</body>\
               <replace xmlns='urn:xmpp:message-correct:0' id='own-muc-1'/>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item jid='mallory@example.com/evil'/></x>\
             </message>",
        )
        .unwrap();
        session.pump_once().await.unwrap();

        let after_edit = store
            .get_message_in_conversation("room@conf.example", "own-muc-1")
            .await
            .unwrap()
            .expect("own MUC message must remain stored");
        assert_eq!(
            after_edit.body, "alice original",
            "mallory reusing Alice's nick must NOT edit Alice's outgoing MUC message"
        );
        assert!(after_edit.edited_at_ms.is_none());
        assert!(!after_edit.retracted);

        // Mallory also attempts a XEP-0424 `<retract>` targeting Alice's outgoing message.
        srv.send_raw(
            "<message from='room@conf.example/alice' to='alice@example.com/res1' type='groupchat' id='mallory-retract-1'>\
               <retract xmlns='urn:xmpp:message-retract:1' id='own-muc-1'/>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item jid='mallory@example.com/evil'/></x>\
             </message>",
        )
        .unwrap();
        session.pump_once().await.unwrap();

        let after_retract = store
            .get_message_in_conversation("room@conf.example", "own-muc-1")
            .await
            .unwrap()
            .expect("own MUC message must remain stored");
        assert_eq!(after_retract.body, "alice original");
        assert!(after_retract.edited_at_ms.is_none());
        assert!(
            !after_retract.retracted,
            "mallory reusing Alice's nick must NOT retract Alice's outgoing MUC message"
        );

        // Positive control: Alice's own real JID editing her outgoing message still succeeds.
        srv.send_raw(
            "<message from='room@conf.example/alice' to='alice@example.com/res1' type='groupchat' id='alice-edit-1'>\
               <body>alice legitimate edit</body>\
               <replace xmlns='urn:xmpp:message-correct:0' id='own-muc-1'/>\
               <x xmlns='http://jabber.org/protocol/muc#user'><item jid='alice@example.com/other'/></x>\
             </message>",
        )
        .unwrap();
        session.pump_once().await.unwrap();

        let after_own_edit = store
            .get_message_in_conversation("room@conf.example", "own-muc-1")
            .await
            .unwrap()
            .expect("own MUC message must remain stored");
        assert_eq!(after_own_edit.body, "alice legitimate edit");
        assert!(after_own_edit.edited_at_ms.is_some());
        assert!(!after_own_edit.retracted);
    }

    #[tokio::test]
    async fn retract_message_rejects_incoming_target_without_sending_stanza() {
        let (mut session, store, mut srv) = connected_session("alice@example.com").await;
        let now = now_ms();

        let incoming = MessageRecord {
            id: "peer-retract-1".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: Some("peer-retract-1".into()),
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "bob original".into(),
            timestamp_ms: now - 2_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        };
        store.upsert_message(&incoming).await.unwrap();

        let err = session
            .execute_command(CoreCommand::RetractMessage {
                account_jid: "alice@example.com".into(),
                to: "bob@example.com".into(),
                target_id: "peer-retract-1".into(),
                is_groupchat: false,
                encrypt: false,
            })
            .await
            .expect_err("retracting another user's incoming message must fail");
        assert!(
            matches!(err, CoreError::InvalidArgument(_)),
            "expected InvalidArgument for incoming message retract, got {err:?}"
        );

        let wire_check = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            srv.next_client_frame(),
        )
        .await;
        assert!(
            wire_check.is_err(),
            "rejected RetractMessage must not send any stanza on the wire, got {wire_check:?}"
        );

        let stored = store
            .get_message_in_conversation("bob@example.com", "peer-retract-1")
            .await
            .unwrap()
            .expect("incoming message must remain stored");
        assert_eq!(stored.body, "bob original");
        assert!(!stored.retracted);
        assert!(!stored.outgoing);
    }

    #[tokio::test]
    async fn pinned_conversations_fetch_absent_present_and_publish() {
        let (mut session, _store, mut srv) = connected_session("alice@example.com").await;

        // Entity caps MUST advertise pinned conversations +notify.
        let disco = session.client_disco_info();
        assert!(
            disco
                .features
                .iter()
                .any(|f| f == ns::FLUUX_PINNED_CONVERSATIONS_NOTIFY),
            "client caps must advertise FLUUX_PINNED_CONVERSATIONS_NOTIFY"
        );

        // 1. Fetch when server returns item-not-found -> absent / found=false
        let h_absent = tokio::spawn(async move {
            let iq = srv.expect_client_element().await.unwrap();
            let id = iq.attr("id").unwrap().to_owned();
            let items_el = iq
                .get_child("pubsub", ns::PUBSUB)
                .unwrap()
                .get_child("items", ns::PUBSUB)
                .unwrap();
            assert_eq!(items_el.attr("node"), Some(ns::FLUUX_PINNED_CONVERSATIONS));
            assert_eq!(
                items_el.get_child("item", ns::PUBSUB).and_then(|i| i.attr("id")),
                Some("current")
            );
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='error' id='{id}'><error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>"
            ))
            .unwrap();
            srv
        });
        let res_absent = session
            .execute_command(CoreCommand::FetchPinnedConversations {
                account_jid: "alice@example.com".into(),
            })
            .await
            .unwrap();
        let mut srv = h_absent.await.unwrap();
        assert_eq!(res_absent["status"], json!("absent"));
        assert_eq!(res_absent["found"], json!(false));
        assert_eq!(res_absent["items"], json!([]));

        // 2. Fetch when server returns <pinned> -> ok / found=true with normalized items
        let h_present = tokio::spawn(async move {
            let iq = srv.expect_client_element().await.unwrap();
            let id = iq.attr("id").unwrap().to_owned();
            srv.send_raw(&format!(
                "<iq xmlns='jabber:client' type='result' id='{id}'>\
                    <pubsub xmlns='{}'>\
                        <items node='{}'>\
                            <item id='current'>\
                                <pinned xmlns='{}'>\
                                    <pin jid='Bob@Example.Com/phone' type='chat'/>\
                                    <pin jid='future@example.com' type='future'/>\
                                    <pin jid='team@conference.example.com' type='room'/>\
                                </pinned>\
                            </item>\
                        </items>\
                    </pubsub>\
                </iq>",
                ns::PUBSUB,
                ns::FLUUX_PINNED_CONVERSATIONS,
                ns::FLUUX_PINNED_CONVERSATIONS
            ))
            .unwrap();
            srv
        });
        let res_present = session
            .execute_command(CoreCommand::FetchPinnedConversations {
                account_jid: "alice@example.com".into(),
            })
            .await
            .unwrap();
        let mut srv = h_present.await.unwrap();
        assert_eq!(res_present["status"], json!("ok"));
        assert_eq!(res_present["found"], json!(true));
        assert_eq!(
            res_present["items"],
            json!([
                { "jid": "bob@example.com", "type": "chat" },
                { "jid": "team@conference.example.com", "type": "room" },
            ])
        );

        // 3. Publish sends private XEP-0223 publish-options + id='current'
        let h_pub = tokio::spawn(async move {
            let iq = srv.expect_client_element().await.unwrap();
            let id = iq.attr("id").unwrap().to_owned();
            let pubsub = iq.get_child("pubsub", ns::PUBSUB).unwrap();
            let publish = pubsub.get_child("publish", ns::PUBSUB).unwrap();
            assert_eq!(publish.attr("node"), Some(ns::FLUUX_PINNED_CONVERSATIONS));
            let item = publish.get_child("item", ns::PUBSUB).unwrap();
            assert_eq!(item.attr("id"), Some("current"));
            let pinned = item
                .get_child("pinned", ns::FLUUX_PINNED_CONVERSATIONS)
                .expect("publish must contain <pinned>");
            let parsed = parse_pinned_conversations_element(pinned).unwrap();
            assert_eq!(parsed.len(), 2);
            assert_eq!(parsed[0].jid, "bob@example.com");
            assert_eq!(parsed[0].kind, "chat");
            assert_eq!(parsed[1].jid, "team@conference.example.com");
            assert_eq!(parsed[1].kind, "room");
            let opts_xml =
                element_to_xml(pubsub.get_child("publish-options", ns::PUBSUB).unwrap()).unwrap();
            assert!(opts_xml.contains("pubsub#access_model"));
            assert!(opts_xml.contains("whitelist"));
            assert!(opts_xml.contains("pubsub#persist_items"));
            srv.send_raw(&format!("<iq xmlns='jabber:client' type='result' id='{id}'/>"))
                .unwrap();
            srv
        });
        let res_pub = session
            .execute_command(CoreCommand::PublishPinnedConversations {
                account_jid: "alice@example.com".into(),
                items: vec![
                    PinnedConversationItem {
                        jid: "Bob@Example.Com/desk".into(),
                        kind: "chat".into(),
                    },
                    PinnedConversationItem {
                        jid: "team@conference.example.com".into(),
                        kind: "room".into(),
                    },
                ],
            })
            .await
            .unwrap();
        let _srv = h_pub.await.unwrap();
        assert_eq!(res_pub["published"], json!(true));
    }

    #[tokio::test]
    async fn pinned_conversations_pep_push_accepts_own_jid_and_rejects_foreign_spoof() {
        let store = Arc::new(InMemoryAccountStore::new("alice@example.com"));
        let bus = EventBus::new();
        let mut rx = bus.subscribe();
        let cfg = AccountConfig::new("alice@example.com", Some("pw".into()));
        let mut session = AccountSession::new(cfg, store, bus);
        session.initialize().await.unwrap();
        let (t, mut srv) = MockXmppServer::pair();
        let h = tokio::spawn(async move {
            srv.accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/res1",
                "sm-pin-1",
            )
            .await
            .unwrap();
            srv
        });
        session.connect_with_transport(Box::new(t)).await.unwrap();
        let _srv = h.await.unwrap();

        // Drain startup events
        while rx.try_recv().is_ok() {}

        // 1. Foreign spoofed PEP push MUST be ignored
        let spoof = yakyu_xmpp::stanza::pep::PepEvent {
            from: "mallory@evil.example".into(),
            node: ns::FLUUX_PINNED_CONVERSATIONS.into(),
            kind: PepEventKind::Items {
                items: vec![PepItem {
                    id: "current".into(),
                    payload: Some(build_pinned_conversations_element(&[
                        PinnedConversationEntry {
                            jid: "evil@evil.example".into(),
                            kind: "chat".into(),
                        },
                    ])),
                }],
                retracted_ids: vec![],
            },
        };
        session.handle_pep_event(spoof).await.unwrap();
        assert!(
            rx.try_recv().is_err(),
            "spoofed pinned conversations PEP push from foreign JID must be dropped"
        );

        // 2. Own bare JID PEP push MUST emit CoreEvent::PinnedConversationsUpdated
        let own = yakyu_xmpp::stanza::pep::PepEvent {
            from: "alice@example.com".into(),
            node: ns::FLUUX_PINNED_CONVERSATIONS.into(),
            kind: PepEventKind::Items {
                items: vec![PepItem {
                    id: "current".into(),
                    payload: Some(build_pinned_conversations_element(&[
                        PinnedConversationEntry {
                            jid: "Carol@Example.Com/mobile".into(),
                            kind: "chat".into(),
                        },
                        PinnedConversationEntry {
                            jid: "dev@conference.example.com".into(),
                            kind: "room".into(),
                        },
                    ])),
                }],
                retracted_ids: vec![],
            },
        };
        session.handle_pep_event(own).await.unwrap();
        let ev = rx
            .try_recv()
            .expect("own bare JID pinned conversations PEP push must emit event");
        match ev {
            CoreEvent::PinnedConversationsUpdated { account_jid, items } => {
                assert_eq!(account_jid, "alice@example.com");
                assert_eq!(
                    items,
                    vec![
                        PinnedConversationItem {
                            jid: "carol@example.com".into(),
                            kind: "chat".into(),
                        },
                        PinnedConversationItem {
                            jid: "dev@conference.example.com".into(),
                            kind: "room".into(),
                        },
                    ]
                );
            }
            other => panic!("expected PinnedConversationsUpdated, got {other:?}"),
        }
    }
}

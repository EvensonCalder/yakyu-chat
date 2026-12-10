// @scope.file yakyu_store.traits
// @hash sha256:fb7da10b35e61d2c
// @ref default yakyu_store.error sha256:45c5a5a61607aa94
// @ref default yakyu_store.models sha256:51c023e139129147
// Unified per-account async persistence trait (`AccountStore`) shared identically by native SQLite, browser IndexedDB, and in-memory backends.

use std::collections::BTreeMap;

use async_trait::async_trait;

use crate::error::StoreResult;
use crate::models::{
    AccountRecord, ConversationRecord, DeliveryState, MamCursorRecord, MessagePageQuery,
    MessageRecord, MucBookmarkRecord, PeerCertCacheRecord, ReactionRecord, ReadMarkerRecord,
    RosterEntry, SmResumeRecord,
};

/// KV namespace reserved for OpenPGP private-key and Passkey unlock slots.
/// Preserved by [`AccountStore::purge_account_data`] when `preserve_openpgp_keys` is `true`.
pub const KV_NS_OPENPGP_KEYS: &str = "openpgp-keys";

/// KV namespace for OpenPGP trust records, seals, backup markers, and migration flags.
pub const KV_NS_OPENPGP_TRUST: &str = "openpgp-trust";

/// Platform-appropriate thread-safety bound (`Send + Sync` on native, unconstrained on single-threaded WASM).
#[cfg(not(target_arch = "wasm32"))]
pub trait StoreThreadSafety: Send + Sync {}

#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync> StoreThreadSafety for T {}

/// Platform-appropriate thread-safety bound (`Send + Sync` on native, unconstrained on single-threaded WASM).
#[cfg(target_arch = "wasm32")]
pub trait StoreThreadSafety {}

#[cfg(target_arch = "wasm32")]
impl<T> StoreThreadSafety for T {}

/// Per-account isolated asynchronous storage interface.
///
/// Each store instance is scoped to exactly one bare account JID so cross-account
/// data cannot mix across queries, searches, or account purges.
#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
pub trait AccountStore: StoreThreadSafety {
    // -------------------------------------------------------------------------
    // Account metadata
    // -------------------------------------------------------------------------

    /// Retrieve persisted metadata for this account, if present.
    async fn get_account(&self) -> StoreResult<Option<AccountRecord>>;

    /// Insert or replace persisted metadata for this account.
    async fn put_account(&self, account: &AccountRecord) -> StoreResult<()>;

    // -------------------------------------------------------------------------
    // Messages
    // -------------------------------------------------------------------------

    /// Insert or update a message, deduplicating by `(conversation_jid, id)` and `(conversation_jid, stanza_id)`.
    async fn upsert_message(&self, msg: &MessageRecord) -> StoreResult<()>;

    /// Insert or update a batch of messages atomically (single transaction in SQLite/IndexedDB).
    async fn upsert_messages_batch(&self, messages: &[MessageRecord]) -> StoreResult<()> {
        for msg in messages {
            self.upsert_message(msg).await?;
        }
        Ok(())
    }

    /// Look up an existing message in `conversation_jid` matching XEP-0359 deduplication keys
    /// in strict priority order: `stanza_id`, then `origin_id` (checking `origin_id` and `id`),
    /// then `id` (checking `id` and `origin_id`).
    async fn find_existing_message(
        &self,
        conversation_jid: &str,
        stanza_id: Option<&str>,
        origin_id: Option<&str>,
        id: Option<&str>,
    ) -> StoreResult<Option<MessageRecord>> {
        if let Some(sid) = stanza_id.filter(|s| !s.is_empty()) {
            if let Some(m) = self.get_message_by_stanza_id(conversation_jid, sid).await? {
                return Ok(Some(m));
            }
        }
        let oid_opt = origin_id.filter(|s| !s.is_empty());
        if let Some(oid) = oid_opt {
            if let Some(m) = self.get_message_by_origin_id(conversation_jid, oid).await? {
                return Ok(Some(m));
            }
            if let Some(m) = self.get_message_in_conversation(conversation_jid, oid).await? {
                return Ok(Some(m));
            }
        }
        if let Some(mid) = id.filter(|s| !s.is_empty()) {
            if oid_opt != Some(mid) {
                if let Some(m) = self.get_message_in_conversation(conversation_jid, mid).await? {
                    return Ok(Some(m));
                }
                if let Some(m) = self.get_message_by_origin_id(conversation_jid, mid).await? {
                    return Ok(Some(m));
                }
            }
        }
        Ok(None)
    }

    /// Fetch a message by its primary `id`.
    async fn get_message(&self, id: &str) -> StoreResult<Option<MessageRecord>>;

    /// Fetch a message strictly scoped to `(conversation_jid, id)` so distinct conversations
    /// sharing a stanza/origin ID can never collide or hijack each other.
    async fn get_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<Option<MessageRecord>>;

    /// Fetch a message by its archive-scoped XEP-0359 `stanza_id`.
    async fn get_message_by_stanza_id(
        &self,
        conversation_jid: &str,
        stanza_id: &str,
    ) -> StoreResult<Option<MessageRecord>>;

    /// Fetch a message by its conversation-scoped XEP-0359 `origin_id`.
    async fn get_message_by_origin_id(
        &self,
        conversation_jid: &str,
        origin_id: &str,
    ) -> StoreResult<Option<MessageRecord>>;

    /// Return up to `query.limit` most recent messages matching `query`, ordered chronologically
    /// ascending (`timestamp_ms ASC, id ASC`) for direct UI display.
    async fn list_messages(&self, query: &MessagePageQuery) -> StoreResult<Vec<MessageRecord>>;

    /// Return up to `limit_per_conv` most recent messages for every conversation, ordered
    /// chronologically ascending per conversation. Native SQLite overrides this with a single
    /// windowed query to avoid N+1 roundtrips during startup snapshot hydration.
    async fn list_recent_messages_per_conversation(
        &self,
        limit_per_conv: usize,
    ) -> StoreResult<BTreeMap<String, Vec<MessageRecord>>> {
        let mut out = BTreeMap::new();
        if limit_per_conv == 0 {
            return Ok(out);
        }
        for conv in self.list_conversations().await? {
            let msgs = self
                .list_messages(&MessagePageQuery {
                    conversation_jid: conv.jid.clone(),
                    before_timestamp_ms: None,
                    before_id: None,
                    limit: limit_per_conv,
                })
                .await?;
            if !msgs.is_empty() {
                out.insert(conv.jid, msgs);
            }
        }
        Ok(out)
    }

    /// Return non-retracted OpenPGP messages that still require full re-decryption
    /// (`trust == Rejected` or `trust == Untrusted` with `fingerprint == None`), optionally
    /// restricted to one conversation, ordered chronologically ascending.
    async fn list_pending_openpgp_messages(
        &self,
        conversation_jid: Option<&str>,
    ) -> StoreResult<Vec<MessageRecord>>;

    /// Full-text search across non-retracted messages (optionally restricted to one conversation),
    /// ordered newest-first (`timestamp_ms DESC, id DESC`).
    async fn search_messages(
        &self,
        query_text: &str,
        conversation_jid: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<MessageRecord>>;

    /// Mark a message retracted (XEP-0424) strictly within `(conversation_jid, id)`,
    /// clearing its body and removing it from search hits.
    /// Returns `true` if a matching message existed.
    async fn mark_message_retracted(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool>;

    /// Update a message's body and `edited_at_ms` timestamp (XEP-0308 Last Message Correction)
    /// strictly within `(conversation_jid, id)`.
    /// Returns `true` if a matching message existed.
    async fn update_message_body(
        &self,
        conversation_jid: &str,
        id: &str,
        new_body: &str,
        edited_at_ms: i64,
    ) -> StoreResult<bool>;

    /// Replace the reaction set (XEP-0444) stored on a message strictly within `(conversation_jid, id)`.
    /// Returns `true` if a matching message existed.
    async fn set_message_reactions(
        &self,
        conversation_jid: &str,
        id: &str,
        reactions: &[ReactionRecord],
    ) -> StoreResult<bool>;

    /// Update the delivery lifecycle state of a message strictly within `(conversation_jid, id)`.
    /// Returns `true` if a matching message existed.
    async fn set_delivery_state(
        &self,
        conversation_jid: &str,
        id: &str,
        state: DeliveryState,
    ) -> StoreResult<bool>;

    /// Delete a single message strictly scoped to `(conversation_jid, id)`.
    /// Returns `true` if a matching message existed.
    async fn delete_message(&self, conversation_jid: &str, id: &str) -> StoreResult<bool>;

    /// Delete a single message strictly scoped to `(conversation_jid, id)`.
    /// Returns `true` if a matching message existed.
    async fn delete_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool>;

    // -------------------------------------------------------------------------
    // Conversations
    // -------------------------------------------------------------------------

    /// Insert or replace a conversation summary record.
    async fn upsert_conversation(&self, conv: &ConversationRecord) -> StoreResult<()>;

    /// Fetch a conversation by its bare JID.
    async fn get_conversation(&self, jid: &str) -> StoreResult<Option<ConversationRecord>>;

    /// List all conversations ordered by `pinned DESC`, `last_message_at DESC` (nulls last), `jid ASC`.
    async fn list_conversations(&self) -> StoreResult<Vec<ConversationRecord>>;

    /// Update unread and mention counters for an existing conversation.
    /// Returns `true` if the conversation existed.
    async fn set_unread_count(
        &self,
        jid: &str,
        unread_count: u32,
        mention_count: u32,
    ) -> StoreResult<bool>;

    /// Atomically update ONLY `draft_text` on an existing conversation without touching any
    /// other column (`unread_count`, `pinned`, `archived`, `room_require_openpgp`, etc.).
    /// Returns `true` if the conversation existed.
    async fn set_conversation_draft(
        &self,
        jid: &str,
        draft_text: Option<&str>,
    ) -> StoreResult<bool>;

    /// Delete a conversation together with its messages and read marker.
    /// Returns `true` if the conversation existed.
    async fn delete_conversation(&self, jid: &str) -> StoreResult<bool>;

    // -------------------------------------------------------------------------
    // Roster, Bookmarks & Blocking
    // -------------------------------------------------------------------------

    /// Atomically replace the entire roster snapshot for this account.
    async fn replace_roster(&self, entries: &[RosterEntry]) -> StoreResult<()>;

    /// Insert or update a single roster entry.
    async fn upsert_roster_entry(&self, entry: &RosterEntry) -> StoreResult<()>;

    /// Remove a roster entry by bare JID. Returns `true` if it existed.
    async fn remove_roster_entry(&self, jid: &str) -> StoreResult<bool>;

    /// List all roster entries sorted by `jid ASC`.
    async fn list_roster(&self) -> StoreResult<Vec<RosterEntry>>;

    /// Insert or update a MUC bookmark (XEP-0402).
    async fn upsert_bookmark(&self, bookmark: &MucBookmarkRecord) -> StoreResult<()>;

    /// Remove a MUC bookmark by room bare JID. Returns `true` if it existed.
    async fn remove_bookmark(&self, room_jid: &str) -> StoreResult<bool>;

    /// List all MUC bookmarks sorted by `room_jid ASC`.
    async fn list_bookmarks(&self) -> StoreResult<Vec<MucBookmarkRecord>>;

    /// Atomically replace the blocked JID list (XEP-0191).
    async fn set_blocked_jids(&self, jids: &[String]) -> StoreResult<()>;

    /// List all blocked JIDs sorted ascending without duplicates.
    async fn list_blocked_jids(&self) -> StoreResult<Vec<String>>;

    // -------------------------------------------------------------------------
    // OpenPGP Peer Cert Cache & Namespaced KV
    // -------------------------------------------------------------------------

    /// Atomically replace the cached validated OpenPGP certificates for `peer_jid`.
    async fn replace_peer_certs(
        &self,
        peer_jid: &str,
        certs: &[PeerCertCacheRecord],
    ) -> StoreResult<()>;

    /// Return cached OpenPGP certificates for `peer_jid` ordered by `is_active DESC, fingerprint ASC`.
    async fn get_peer_certs(&self, peer_jid: &str) -> StoreResult<Vec<PeerCertCacheRecord>>;

    /// Return all cached OpenPGP peer certificates across all peers, ordered by
    /// `peer_jid ASC, is_active DESC, fingerprint ASC`.
    async fn list_all_peer_certs(&self) -> StoreResult<Vec<PeerCertCacheRecord>>;

    /// Read a raw binary value from the namespaced KV store.
    async fn get_kv(&self, namespace: &str, key: &str) -> StoreResult<Option<Vec<u8>>>;

    /// Read multiple raw binary values from `namespace` in one batch, returning found `(key, value)`
    /// pairs sorted by `key ASC` without duplicates.
    async fn get_kv_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for key in keys {
            if !seen.insert(key.as_str()) {
                continue;
            }
            if let Some(val) = self.get_kv(namespace, key).await? {
                out.push((key.clone(), val));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Write or replace a raw binary value in the namespaced KV store.
    async fn put_kv(&self, namespace: &str, key: &str, value: &[u8]) -> StoreResult<()>;

    /// Delete a key from the namespaced KV store. Returns `true` if it existed.
    async fn delete_kv(&self, namespace: &str, key: &str) -> StoreResult<bool>;

    /// List all `(key, value)` pairs in `namespace` whose key starts with `prefix`, sorted by `key ASC`.
    async fn list_kv_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StoreResult<Vec<(String, Vec<u8>)>>;

    // -------------------------------------------------------------------------
    // Sync State (SM Resume, MAM Cursors, Read Markers)
    // -------------------------------------------------------------------------

    /// Retrieve persisted XEP-0198 Stream Management resumption state.
    async fn get_sm_resume(&self) -> StoreResult<Option<SmResumeRecord>>;

    /// Persist or replace XEP-0198 Stream Management resumption state.
    async fn put_sm_resume(&self, record: &SmResumeRecord) -> StoreResult<()>;

    /// Clear XEP-0198 Stream Management resumption state.
    async fn clear_sm_resume(&self) -> StoreResult<()>;

    /// Retrieve the XEP-0313 MAM sync watermark for `archive_jid`.
    async fn get_mam_cursor(&self, archive_jid: &str) -> StoreResult<Option<MamCursorRecord>>;

    /// Persist or update the XEP-0313 MAM sync watermark for an archive.
    async fn put_mam_cursor(&self, cursor: &MamCursorRecord) -> StoreResult<()>;

    /// Retrieve the read marker watermark for `conversation_jid`.
    async fn get_read_marker(&self, conversation_jid: &str)
        -> StoreResult<Option<ReadMarkerRecord>>;

    /// List all persisted read markers across conversations.
    async fn list_read_markers(&self) -> StoreResult<Vec<ReadMarkerRecord>>;

    /// Persist or update the read marker watermark for a conversation.
    async fn put_read_marker(&self, marker: &ReadMarkerRecord) -> StoreResult<()>;

    // -------------------------------------------------------------------------
    // Lifecycle
    // -------------------------------------------------------------------------

    /// Wipe cached account data (messages, conversations, roster, bookmarks,
    /// blocked list, peer cert caches, sync watermarks, account metadata, and
    /// non-key KV entries). When `preserve_openpgp_keys` is `true`, KV entries
    /// in [`KV_NS_OPENPGP_KEYS`] are preserved so secret key material is not lost.
    async fn purge_account_data(&self, preserve_openpgp_keys: bool) -> StoreResult<()>;
}

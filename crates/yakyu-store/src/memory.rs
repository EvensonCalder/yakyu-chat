// @scope.file yakyu_store.memory
// @hash sha256:23afb688f629281a
// @ref default yakyu_store.error sha256:45c5a5a61607aa94
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_store.traits sha256:fb7da10b35e61d2c
// Thread-safe in-memory `AccountStore` implementation for unit tests, conformance verification, and ephemeral CLI sessions.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;

use crate::error::{StoreError, StoreResult};
use crate::models::{
    AccountRecord, ConversationRecord, DeliveryState, MamCursorRecord, MessagePageQuery,
    MessageRecord, MucBookmarkRecord, PeerCertCacheRecord, ReactionRecord, ReadMarkerRecord,
    RosterEntry, SmResumeRecord,
};
use crate::traits::{AccountStore, KV_NS_OPENPGP_KEYS};

#[derive(Debug, Default)]
struct MemoryState {
    account: Option<AccountRecord>,
    conversations: HashMap<String, ConversationRecord>,
    messages: HashMap<(String, String), MessageRecord>,
    roster: BTreeMap<String, RosterEntry>,
    bookmarks: BTreeMap<String, MucBookmarkRecord>,
    blocked_jids: BTreeSet<String>,
    peer_certs: HashMap<String, Vec<PeerCertCacheRecord>>,
    kv: BTreeMap<(String, String), Vec<u8>>,
    sm_resume: Option<SmResumeRecord>,
    mam_cursors: HashMap<String, MamCursorRecord>,
    read_markers: HashMap<String, ReadMarkerRecord>,
}

/// Thread-safe, per-account in-memory implementation of [`AccountStore`].
#[derive(Debug, Clone)]
pub struct InMemoryAccountStore {
    account_jid: String,
    state: Arc<RwLock<MemoryState>>,
}

impl InMemoryAccountStore {
    /// Create a fresh empty in-memory store scoped to `account_jid`.
    pub fn new(account_jid: impl Into<String>) -> Self {
        Self {
            account_jid: account_jid.into(),
            state: Arc::new(RwLock::new(MemoryState::default())),
        }
    }

    /// Bare JID this store is scoped to.
    pub fn account_jid(&self) -> &str {
        &self.account_jid
    }

    fn read_state(&self) -> StoreResult<std::sync::RwLockReadGuard<'_, MemoryState>> {
        self.state
            .read()
            .map_err(|_| StoreError::Internal("in-memory store read lock poisoned".to_string()))
    }

    fn write_state(&self) -> StoreResult<std::sync::RwLockWriteGuard<'_, MemoryState>> {
        self.state
            .write()
            .map_err(|_| StoreError::Internal("in-memory store write lock poisoned".to_string()))
    }
}

#[cfg_attr(target_arch = "wasm32", async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait)]
impl AccountStore for InMemoryAccountStore {
    async fn get_account(&self) -> StoreResult<Option<AccountRecord>> {
        Ok(self.read_state()?.account.clone())
    }

    async fn put_account(&self, account: &AccountRecord) -> StoreResult<()> {
        self.write_state()?.account = Some(account.clone());
        Ok(())
    }

    async fn upsert_message(&self, msg: &MessageRecord) -> StoreResult<()> {
        let mut state = self.write_state()?;
        if let Some(ref sid) = msg.stanza_id {
            let duplicate_key = state
                .messages
                .iter()
                .find(|(_, existing)| {
                    existing.conversation_jid == msg.conversation_jid
                        && existing.stanza_id.as_deref() == Some(sid.as_str())
                        && existing.id != msg.id
                })
                .map(|(k, _)| k.clone());
            if let Some(old_key) = duplicate_key {
                state.messages.remove(&old_key);
            }
        }
        state
            .messages
            .insert((msg.conversation_jid.clone(), msg.id.clone()), msg.clone());
        Ok(())
    }

    async fn upsert_messages_batch(&self, messages: &[MessageRecord]) -> StoreResult<()> {
        if messages.is_empty() {
            return Ok(());
        }
        let mut state = self.write_state()?;
        for msg in messages {
            if let Some(ref sid) = msg.stanza_id {
                let duplicate_key = state
                    .messages
                    .iter()
                    .find(|(_, existing)| {
                        existing.conversation_jid == msg.conversation_jid
                            && existing.stanza_id.as_deref() == Some(sid.as_str())
                            && existing.id != msg.id
                    })
                    .map(|(k, _)| k.clone());
                if let Some(old_key) = duplicate_key {
                    state.messages.remove(&old_key);
                }
            }
            state
                .messages
                .insert((msg.conversation_jid.clone(), msg.id.clone()), msg.clone());
        }
        Ok(())
    }

    async fn find_existing_message(
        &self,
        conversation_jid: &str,
        stanza_id: Option<&str>,
        origin_id: Option<&str>,
        id: Option<&str>,
    ) -> StoreResult<Option<MessageRecord>> {
        let state = self.read_state()?;
        if let Some(sid) = stanza_id.filter(|s| !s.is_empty()) {
            if let Some(m) = state.messages.values().find(|m| {
                m.conversation_jid == conversation_jid && m.stanza_id.as_deref() == Some(sid)
            }) {
                return Ok(Some(m.clone()));
            }
        }
        let oid_opt = origin_id.filter(|s| !s.is_empty());
        if let Some(oid) = oid_opt {
            if let Some(m) = state
                .messages
                .values()
                .filter(|m| {
                    m.conversation_jid == conversation_jid && m.origin_id.as_deref() == Some(oid)
                })
                .max_by(|a, b| a.timestamp_ms.cmp(&b.timestamp_ms).then_with(|| a.id.cmp(&b.id)))
            {
                return Ok(Some(m.clone()));
            }
            if let Some(m) = state
                .messages
                .get(&(conversation_jid.to_owned(), oid.to_owned()))
            {
                return Ok(Some(m.clone()));
            }
        }
        if let Some(mid) = id.filter(|s| !s.is_empty()) {
            if oid_opt != Some(mid) {
                if let Some(m) = state
                    .messages
                    .get(&(conversation_jid.to_owned(), mid.to_owned()))
                {
                    return Ok(Some(m.clone()));
                }
                if let Some(m) = state
                    .messages
                    .values()
                    .filter(|m| {
                        m.conversation_jid == conversation_jid
                            && m.origin_id.as_deref() == Some(mid)
                    })
                    .max_by(|a, b| {
                        a.timestamp_ms
                            .cmp(&b.timestamp_ms)
                            .then_with(|| a.id.cmp(&b.id))
                    })
                {
                    return Ok(Some(m.clone()));
                }
            }
        }
        Ok(None)
    }

    async fn get_message(&self, id: &str) -> StoreResult<Option<MessageRecord>> {
        let state = self.read_state()?;
        Ok(state
            .messages
            .values()
            .filter(|m| m.id == id)
            .max_by(|a, b| a.timestamp_ms.cmp(&b.timestamp_ms).then_with(|| a.conversation_jid.cmp(&b.conversation_jid)))
            .cloned())
    }

    async fn get_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        Ok(self
            .read_state()?
            .messages
            .get(&(conversation_jid.to_owned(), id.to_owned()))
            .cloned())
    }

    async fn get_message_by_stanza_id(
        &self,
        conversation_jid: &str,
        stanza_id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        let state = self.read_state()?;
        Ok(state
            .messages
            .values()
            .find(|m| {
                m.conversation_jid == conversation_jid
                    && m.stanza_id.as_deref() == Some(stanza_id)
            })
            .cloned())
    }

    async fn get_message_by_origin_id(
        &self,
        conversation_jid: &str,
        origin_id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        let state = self.read_state()?;
        Ok(state
            .messages
            .values()
            .filter(|m| {
                m.conversation_jid == conversation_jid
                    && m.origin_id.as_deref() == Some(origin_id)
            })
            .max_by(|a, b| a.timestamp_ms.cmp(&b.timestamp_ms).then_with(|| a.id.cmp(&b.id)))
            .cloned())
    }

    async fn list_messages(&self, query: &MessagePageQuery) -> StoreResult<Vec<MessageRecord>> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }
        let state = self.read_state()?;
        let mut matched: Vec<MessageRecord> = state
            .messages
            .values()
            .filter(|m| {
                if m.conversation_jid != query.conversation_jid {
                    return false;
                }
                match (query.before_timestamp_ms, query.before_id.as_deref()) {
                    (Some(before_ts), Some(before_id)) => {
                        m.timestamp_ms < before_ts
                            || (m.timestamp_ms == before_ts && m.id.as_str() < before_id)
                    }
                    (Some(before_ts), None) => m.timestamp_ms < before_ts,
                    (None, _) => true,
                }
            })
            .cloned()
            .collect();

        // Take the newest `limit` messages, then present chronologically ascending.
        matched.sort_by(|a, b| {
            b.timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| b.id.cmp(&a.id))
        });
        matched.truncate(query.limit);
        matched.reverse();
        Ok(matched)
    }

    async fn list_recent_messages_per_conversation(
        &self,
        limit_per_conv: usize,
    ) -> StoreResult<BTreeMap<String, Vec<MessageRecord>>> {
        if limit_per_conv == 0 {
            return Ok(BTreeMap::new());
        }
        let state = self.read_state()?;
        let mut grouped: BTreeMap<String, Vec<MessageRecord>> = BTreeMap::new();
        for msg in state.messages.values() {
            grouped
                .entry(msg.conversation_jid.clone())
                .or_default()
                .push(msg.clone());
        }
        for msgs in grouped.values_mut() {
            msgs.sort_by(|a, b| {
                b.timestamp_ms
                    .cmp(&a.timestamp_ms)
                    .then_with(|| b.id.cmp(&a.id))
            });
            msgs.truncate(limit_per_conv);
            msgs.reverse();
        }
        Ok(grouped)
    }

    async fn search_messages(
        &self,
        query_text: &str,
        conversation_jid: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<MessageRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let tokens: Vec<String> = query_text
            .split_whitespace()
            .map(|t| t.to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return Ok(Vec::new());
        }

        let state = self.read_state()?;
        let mut matched: Vec<MessageRecord> = state
            .messages
            .values()
            .filter(|m| {
                if m.retracted {
                    return false;
                }
                if let Some(conv) = conversation_jid {
                    if m.conversation_jid != conv {
                        return false;
                    }
                }
                let lower = m.body.to_lowercase();
                tokens.iter().all(|tok| lower.contains(tok))
            })
            .cloned()
            .collect();

        matched.sort_by(|a, b| {
            b.timestamp_ms
                .cmp(&a.timestamp_ms)
                .then_with(|| b.id.cmp(&a.id))
        });
        matched.truncate(limit);
        Ok(matched)
    }

    async fn mark_message_retracted(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool> {
        let mut state = self.write_state()?;
        if let Some(msg) = state
            .messages
            .get_mut(&(conversation_jid.to_owned(), id.to_owned()))
        {
            msg.retracted = true;
            msg.body.clear();
            return Ok(true);
        }
        Ok(false)
    }

    async fn update_message_body(
        &self,
        conversation_jid: &str,
        id: &str,
        new_body: &str,
        edited_at_ms: i64,
    ) -> StoreResult<bool> {
        let mut state = self.write_state()?;
        if let Some(msg) = state
            .messages
            .get_mut(&(conversation_jid.to_owned(), id.to_owned()))
        {
            msg.body = new_body.to_string();
            msg.edited_at_ms = Some(edited_at_ms);
            return Ok(true);
        }
        Ok(false)
    }

    async fn set_message_reactions(
        &self,
        conversation_jid: &str,
        id: &str,
        reactions: &[ReactionRecord],
    ) -> StoreResult<bool> {
        let mut state = self.write_state()?;
        if let Some(msg) = state
            .messages
            .get_mut(&(conversation_jid.to_owned(), id.to_owned()))
        {
            msg.reactions = reactions.to_vec();
            return Ok(true);
        }
        Ok(false)
    }

    async fn set_delivery_state(
        &self,
        conversation_jid: &str,
        id: &str,
        state_val: DeliveryState,
    ) -> StoreResult<bool> {
        let mut state = self.write_state()?;
        if let Some(msg) = state
            .messages
            .get_mut(&(conversation_jid.to_owned(), id.to_owned()))
        {
            msg.delivery_state = state_val;
            return Ok(true);
        }
        Ok(false)
    }

    async fn delete_message(&self, conversation_jid: &str, id: &str) -> StoreResult<bool> {
        self.delete_message_in_conversation(conversation_jid, id).await
    }

    async fn delete_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool> {
        Ok(self
            .write_state()?
            .messages
            .remove(&(conversation_jid.to_owned(), id.to_owned()))
            .is_some())
    }

    async fn list_pending_openpgp_messages(
        &self,
        conversation_jid: Option<&str>,
    ) -> StoreResult<Vec<MessageRecord>> {
        let state = self.read_state()?;
        let mut out: Vec<MessageRecord> = state
            .messages
            .values()
            .filter(|m| {
                if m.retracted {
                    return false;
                }
                if let Some(conv) = conversation_jid {
                    if m.conversation_jid != conv {
                        return false;
                    }
                }
                m.security.as_ref().is_some_and(|s| {
                    s.protocol_id == "openpgp"
                        && (s.trust == crate::models::MessageTrust::Rejected
                            || (s.trust == crate::models::MessageTrust::Untrusted
                                && s.fingerprint.is_none()))
                })
            })
            .cloned()
            .collect();
        out.sort_by(|a, b| a.timestamp_ms.cmp(&b.timestamp_ms).then_with(|| a.id.cmp(&b.id)));
        Ok(out)
    }

    async fn upsert_conversation(&self, conv: &ConversationRecord) -> StoreResult<()> {
        self.write_state()?
            .conversations
            .insert(conv.jid.clone(), conv.clone());
        Ok(())
    }

    async fn get_conversation(&self, jid: &str) -> StoreResult<Option<ConversationRecord>> {
        Ok(self.read_state()?.conversations.get(jid).cloned())
    }

    async fn list_conversations(&self) -> StoreResult<Vec<ConversationRecord>> {
        let state = self.read_state()?;
        let mut convs: Vec<ConversationRecord> = state.conversations.values().cloned().collect();
        convs.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| b.last_message_at.cmp(&a.last_message_at))
                .then_with(|| a.jid.cmp(&b.jid))
        });
        Ok(convs)
    }

    async fn set_unread_count(
        &self,
        jid: &str,
        unread_count: u32,
        mention_count: u32,
    ) -> StoreResult<bool> {
        let mut state = self.write_state()?;
        if let Some(conv) = state.conversations.get_mut(jid) {
            conv.unread_count = unread_count;
            conv.mention_count = mention_count;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn set_conversation_draft(
        &self,
        jid: &str,
        draft_text: Option<&str>,
    ) -> StoreResult<bool> {
        let mut state = self.write_state()?;
        let Some(conv) = state.conversations.get_mut(jid) else {
            return Ok(false);
        };
        conv.draft_text = draft_text.map(str::to_owned);
        Ok(true)
    }

    async fn delete_conversation(&self, jid: &str) -> StoreResult<bool> {
        let mut state = self.write_state()?;
        let removed = state.conversations.remove(jid).is_some();
        state.messages.retain(|_, m| m.conversation_jid != jid);
        state.read_markers.remove(jid);
        state.mam_cursors.remove(jid);
        Ok(removed)
    }

    async fn replace_roster(&self, entries: &[RosterEntry]) -> StoreResult<()> {
        let mut state = self.write_state()?;
        state.roster.clear();
        for entry in entries {
            state.roster.insert(entry.jid.clone(), entry.clone());
        }
        Ok(())
    }

    async fn upsert_roster_entry(&self, entry: &RosterEntry) -> StoreResult<()> {
        self.write_state()?
            .roster
            .insert(entry.jid.clone(), entry.clone());
        Ok(())
    }

    async fn remove_roster_entry(&self, jid: &str) -> StoreResult<bool> {
        Ok(self.write_state()?.roster.remove(jid).is_some())
    }

    async fn list_roster(&self) -> StoreResult<Vec<RosterEntry>> {
        Ok(self.read_state()?.roster.values().cloned().collect())
    }

    async fn upsert_bookmark(&self, bookmark: &MucBookmarkRecord) -> StoreResult<()> {
        self.write_state()?
            .bookmarks
            .insert(bookmark.room_jid.clone(), bookmark.clone());
        Ok(())
    }

    async fn remove_bookmark(&self, room_jid: &str) -> StoreResult<bool> {
        Ok(self.write_state()?.bookmarks.remove(room_jid).is_some())
    }

    async fn list_bookmarks(&self) -> StoreResult<Vec<MucBookmarkRecord>> {
        Ok(self.read_state()?.bookmarks.values().cloned().collect())
    }

    async fn set_blocked_jids(&self, jids: &[String]) -> StoreResult<()> {
        let mut state = self.write_state()?;
        state.blocked_jids = jids.iter().cloned().collect();
        Ok(())
    }

    async fn list_blocked_jids(&self) -> StoreResult<Vec<String>> {
        Ok(self.read_state()?.blocked_jids.iter().cloned().collect())
    }

    async fn replace_peer_certs(
        &self,
        peer_jid: &str,
        certs: &[PeerCertCacheRecord],
    ) -> StoreResult<()> {
        let mut state = self.write_state()?;
        if certs.is_empty() {
            state.peer_certs.remove(peer_jid);
            return Ok(());
        }
        let mut deduped: HashMap<String, PeerCertCacheRecord> = HashMap::new();
        for cert in certs {
            let mut normalized = cert.clone();
            normalized.peer_jid = peer_jid.to_string();
            deduped.insert(normalized.fingerprint.clone(), normalized);
        }
        let mut list: Vec<PeerCertCacheRecord> = deduped.into_values().collect();
        list.sort_by(|a, b| {
            b.is_active
                .cmp(&a.is_active)
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });
        state.peer_certs.insert(peer_jid.to_string(), list);
        Ok(())
    }

    async fn get_peer_certs(&self, peer_jid: &str) -> StoreResult<Vec<PeerCertCacheRecord>> {
        let state = self.read_state()?;
        Ok(state.peer_certs.get(peer_jid).cloned().unwrap_or_default())
    }

    async fn list_all_peer_certs(&self) -> StoreResult<Vec<PeerCertCacheRecord>> {
        let state = self.read_state()?;
        let mut all: Vec<PeerCertCacheRecord> = state
            .peer_certs
            .values()
            .flat_map(|v| v.iter().cloned())
            .collect();
        all.sort_by(|a, b| {
            a.peer_jid
                .cmp(&b.peer_jid)
                .then_with(|| b.is_active.cmp(&a.is_active))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });
        Ok(all)
    }

    async fn get_kv(&self, namespace: &str, key: &str) -> StoreResult<Option<Vec<u8>>> {
        let state = self.read_state()?;
        Ok(state
            .kv
            .get(&(namespace.to_string(), key.to_string()))
            .cloned())
    }

    async fn get_kv_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> StoreResult<Vec<(String, Vec<u8>)>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let state = self.read_state()?;
        let mut unique: BTreeSet<&str> = BTreeSet::new();
        for key in keys {
            unique.insert(key.as_str());
        }
        let mut out = Vec::with_capacity(unique.len());
        for key in unique {
            if let Some(val) = state.kv.get(&(namespace.to_string(), key.to_string())) {
                out.push((key.to_string(), val.clone()));
            }
        }
        Ok(out)
    }

    async fn put_kv(&self, namespace: &str, key: &str, value: &[u8]) -> StoreResult<()> {
        self.write_state()?
            .kv
            .insert((namespace.to_string(), key.to_string()), value.to_vec());
        Ok(())
    }

    async fn delete_kv(&self, namespace: &str, key: &str) -> StoreResult<bool> {
        Ok(self
            .write_state()?
            .kv
            .remove(&(namespace.to_string(), key.to_string()))
            .is_some())
    }

    async fn list_kv_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let state = self.read_state()?;
        let results = state
            .kv
            .iter()
            .filter(|((ns, key), _)| ns == namespace && key.starts_with(prefix))
            .map(|((_, key), val)| (key.clone(), val.clone()))
            .collect();
        Ok(results)
    }

    async fn get_sm_resume(&self) -> StoreResult<Option<SmResumeRecord>> {
        Ok(self.read_state()?.sm_resume.clone())
    }

    async fn put_sm_resume(&self, record: &SmResumeRecord) -> StoreResult<()> {
        self.write_state()?.sm_resume = Some(record.clone());
        Ok(())
    }

    async fn clear_sm_resume(&self) -> StoreResult<()> {
        self.write_state()?.sm_resume = None;
        Ok(())
    }

    async fn get_mam_cursor(&self, archive_jid: &str) -> StoreResult<Option<MamCursorRecord>> {
        Ok(self.read_state()?.mam_cursors.get(archive_jid).cloned())
    }

    async fn put_mam_cursor(&self, cursor: &MamCursorRecord) -> StoreResult<()> {
        self.write_state()?
            .mam_cursors
            .insert(cursor.archive_jid.clone(), cursor.clone());
        Ok(())
    }

    async fn get_read_marker(
        &self,
        conversation_jid: &str,
    ) -> StoreResult<Option<ReadMarkerRecord>> {
        Ok(self
            .read_state()?
            .read_markers
            .get(conversation_jid)
            .cloned())
    }

    async fn list_read_markers(&self) -> StoreResult<Vec<ReadMarkerRecord>> {
        let mut markers: Vec<ReadMarkerRecord> = self
            .read_state()?
            .read_markers
            .values()
            .cloned()
            .collect();
        markers.sort_by(|a, b| a.conversation_jid.cmp(&b.conversation_jid));
        Ok(markers)
    }

    async fn put_read_marker(&self, marker: &ReadMarkerRecord) -> StoreResult<()> {
        self.write_state()?
            .read_markers
            .insert(marker.conversation_jid.clone(), marker.clone());
        Ok(())
    }

    async fn purge_account_data(&self, preserve_openpgp_keys: bool) -> StoreResult<()> {
        let mut state = self.write_state()?;
        state.account = None;
        state.conversations.clear();
        state.messages.clear();
        state.roster.clear();
        state.bookmarks.clear();
        state.blocked_jids.clear();
        state.peer_certs.clear();
        state.sm_resume = None;
        state.mam_cursors.clear();
        state.read_markers.clear();
        if preserve_openpgp_keys {
            state.kv.retain(|(ns, _), _| ns == KV_NS_OPENPGP_KEYS);
        } else {
            state.kv.clear();
        }
        Ok(())
    }
}

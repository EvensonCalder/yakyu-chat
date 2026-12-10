// @scope.file yakyu_store.message_index
// @hash sha256:310a9e5f4d4471ce
// @ref default yakyu_store.models sha256:51c023e139129147
// Pure-Rust in-memory message index cache and UTF-16 IDB key-range helpers backing `IndexedDbAccountStore` to eliminate O(M) full-store scans while preserving 100% on-disk v1 schema compatibility.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;

use crate::models::{MessagePageQuery, MessageRecord, MessageTrust};

/// Length-prefixed encoding for `(namespace, key)` so arbitrary characters in either
/// component never collide while preserving direct `starts_with` prefix matching.
pub(crate) fn encode_kv_key(namespace: &str, key: &str) -> String {
    format!("{}:{namespace}:{key}", namespace.len())
}

/// Composite IndexedDB key for a message scoped to `(conversation_jid, id)`.
pub(crate) fn encode_msg_key(conversation_jid: &str, id: &str) -> String {
    encode_kv_key(conversation_jid, id)
}

/// Compute the tight exclusive upper bound for all valid UTF-16 strings starting with `prefix`
/// under IndexedDB (UTF-16 code-unit) key ordering.
///
/// Returns `None` only when `prefix` is empty or consists solely of `\u{FFFF}` characters,
/// in which case callers should use an unbounded upper `IDBKeyRange::lowerBound(prefix)`.
pub(crate) fn utf16_prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(c) = chars.pop() {
        let next = match c {
            '\u{FFFF}' => continue,
            '\u{D7FF}' => '\u{10000}',
            '\u{10FFFF}' => '\u{E000}',
            _ => char::from_u32(c as u32 + 1)?,
        };
        chars.push(next);
        return Some(chars.into_iter().collect());
    }
    None
}

/// In-memory multi-index cache of all persisted messages for one account store.
///
/// Hydrated lazily once per `IndexedDbAccountStore` session from `STORE_MESSAGES` so every
/// subsequent `upsert_message`, `list_messages`, `list_recent_messages_per_conversation`,
/// `get_message*`, `search_messages`, `list_pending_openpgp_messages`, and delete avoids
/// O(M) IndexedDB full-table scans and repeated JSON deserialization.
#[derive(Debug, Default)]
pub(crate) struct MessageIndex {
    /// Primary map: `conversation_jid -> (id -> MessageRecord)`.
    by_key: HashMap<String, HashMap<String, MessageRecord>>,
    /// Reverse index: `id -> {conversation_jid}` for O(1) cross-conversation `get_message(id)`.
    by_bare_id: HashMap<String, BTreeSet<String>>,
    /// Per-conversation XEP-0359 stanza-id index: `conversation_jid -> (stanza_id -> id)`.
    by_stanza_id: HashMap<String, HashMap<String, String>>,
    /// Per-conversation XEP-0359 origin-id index: `conversation_jid -> (origin_id -> {(timestamp_ms, id)})`.
    by_origin_id: HashMap<String, HashMap<String, BTreeSet<(i64, String)>>>,
    /// Per-conversation chronological index: `conversation_jid -> {(timestamp_ms, id)}`.
    by_conversation: BTreeMap<String, BTreeSet<(i64, String)>>,
    /// Legacy bare-ID raw IDB keys discovered during initial hydration: `conversation_jid -> (id -> raw_key)`.
    legacy_keys: HashMap<String, HashMap<String, String>>,
    /// Tracks `(conversation_jid, id)` entries already hydrated from a modern composite key
    /// so a legacy bare-ID duplicate never overwrites a newer composite record.
    has_composite_key: HashMap<String, HashSet<String>>,
}

impl MessageIndex {
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn clear(&mut self) {
        self.by_key.clear();
        self.by_bare_id.clear();
        self.by_stanza_id.clear();
        self.by_origin_id.clear();
        self.by_conversation.clear();
        self.legacy_keys.clear();
        self.has_composite_key.clear();
    }

    /// Insert a single record read during initial IndexedDB hydration, tracking legacy bare-ID keys.
    pub(crate) fn insert_from_storage(&mut self, raw_key: String, msg: MessageRecord) {
        let composite_key = encode_msg_key(&msg.conversation_jid, &msg.id);
        let is_composite = raw_key == composite_key;

        if !is_composite {
            self.legacy_keys
                .entry(msg.conversation_jid.clone())
                .or_default()
                .insert(msg.id.clone(), raw_key);
            if self
                .has_composite_key
                .get(&msg.conversation_jid)
                .is_some_and(|set| set.contains(&msg.id))
            {
                return;
            }
        } else {
            self.has_composite_key
                .entry(msg.conversation_jid.clone())
                .or_default()
                .insert(msg.id.clone());
        }

        if let Some(old) = self
            .by_key
            .entry(msg.conversation_jid.clone())
            .or_default()
            .insert(msg.id.clone(), msg.clone())
        {
            self.remove_from_secondary_indexes(&old);
        }
        self.insert_into_secondary_indexes(&msg);
    }

    /// Compute the exact raw IndexedDB keys to delete in the same transaction as `upsert_message`
    /// (any `stanza_id` duplicate with a different `id`, plus any legacy bare-ID keys).
    pub(crate) fn plan_upsert_deletes(&self, msg: &MessageRecord) -> Vec<String> {
        let mut keys_to_delete = Vec::new();
        if let Some(ref sid) = msg.stanza_id {
            if let Some(existing_id) = self
                .by_stanza_id
                .get(&msg.conversation_jid)
                .and_then(|m| m.get(sid))
            {
                if existing_id != &msg.id {
                    keys_to_delete.push(encode_msg_key(&msg.conversation_jid, existing_id));
                    if let Some(legacy_key) = self
                        .legacy_keys
                        .get(&msg.conversation_jid)
                        .and_then(|m| m.get(existing_id))
                    {
                        keys_to_delete.push(legacy_key.clone());
                    }
                }
            }
        }
        if let Some(legacy_key) = self
            .legacy_keys
            .get(&msg.conversation_jid)
            .and_then(|m| m.get(&msg.id))
        {
            keys_to_delete.push(legacy_key.clone());
        }
        keys_to_delete
    }

    /// Deduplicate an incoming `upsert_messages_batch` slice into `(keys_to_delete, winning_puts)`
    /// preserving sequential batch-order semantics (later items win on `(conversation_jid, id)`
    /// or `(conversation_jid, stanza_id)` collisions) so IndexedDB NEVER puts a superseded key
    /// after deleting it.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn plan_upsert_batch<'a>(
        &self,
        messages: &'a [MessageRecord],
    ) -> (Vec<String>, Vec<(String, &'a MessageRecord)>) {
        let mut winning_by_key: HashMap<String, usize> = HashMap::with_capacity(messages.len());
        let mut winning_by_stanza: HashMap<(String, String), usize> = HashMap::new();
        let mut superseded = vec![false; messages.len()];

        for (idx, msg) in messages.iter().enumerate() {
            let ckey = encode_msg_key(&msg.conversation_jid, &msg.id);
            if let Some(prev_idx) = winning_by_key.insert(ckey, idx) {
                superseded[prev_idx] = true;
                if let Some(ref prev_sid) = messages[prev_idx].stanza_id {
                    let prev_sk = (messages[prev_idx].conversation_jid.clone(), prev_sid.clone());
                    if winning_by_stanza.get(&prev_sk) == Some(&prev_idx) {
                        winning_by_stanza.remove(&prev_sk);
                    }
                }
            }
            if let Some(ref sid) = msg.stanza_id {
                let sk = (msg.conversation_jid.clone(), sid.clone());
                if let Some(prev_idx) = winning_by_stanza.insert(sk, idx) {
                    if prev_idx != idx {
                        superseded[prev_idx] = true;
                        let prev_ckey = encode_msg_key(
                            &messages[prev_idx].conversation_jid,
                            &messages[prev_idx].id,
                        );
                        if winning_by_key.get(&prev_ckey) == Some(&prev_idx) {
                            winning_by_key.remove(&prev_ckey);
                        }
                    }
                }
            }
        }

        let mut winners: Vec<(String, &'a MessageRecord)> = Vec::with_capacity(messages.len());
        let mut winner_keys: HashSet<String> = HashSet::with_capacity(messages.len());
        for (idx, msg) in messages.iter().enumerate() {
            if !superseded[idx] {
                let ckey = encode_msg_key(&msg.conversation_jid, &msg.id);
                winner_keys.insert(ckey.clone());
                winners.push((ckey, msg));
            }
        }

        let mut delete_set: BTreeSet<String> = BTreeSet::new();
        for (idx, msg) in messages.iter().enumerate() {
            for k in self.plan_upsert_deletes(msg) {
                delete_set.insert(k);
            }
            if superseded[idx] {
                delete_set.insert(encode_msg_key(&msg.conversation_jid, &msg.id));
            }
        }
        delete_set.retain(|k| !winner_keys.contains(k));

        (delete_set.into_iter().collect(), winners)
    }

    /// Apply a committed `upsert_message` write to the in-memory indexes.
    pub(crate) fn apply_upsert(&mut self, msg: MessageRecord) {
        if let Some(ref sid) = msg.stanza_id {
            let dup_id = self
                .by_stanza_id
                .get(&msg.conversation_jid)
                .and_then(|m| m.get(sid))
                .filter(|existing_id| existing_id.as_str() != msg.id.as_str())
                .cloned();
            if let Some(existing_id) = dup_id {
                self.remove_in_conversation(&msg.conversation_jid, &existing_id);
            }
        }

        if let Some(legacy_map) = self.legacy_keys.get_mut(&msg.conversation_jid) {
            legacy_map.remove(&msg.id);
            if legacy_map.is_empty() {
                self.legacy_keys.remove(&msg.conversation_jid);
            }
        }
        self.has_composite_key
            .entry(msg.conversation_jid.clone())
            .or_default()
            .insert(msg.id.clone());

        if let Some(old) = self
            .by_key
            .entry(msg.conversation_jid.clone())
            .or_default()
            .insert(msg.id.clone(), msg.clone())
        {
            self.remove_from_secondary_indexes(&old);
        }
        self.insert_into_secondary_indexes(&msg);
    }

    pub(crate) fn get_message(&self, id: &str) -> Option<MessageRecord> {
        let convs = self.by_bare_id.get(id)?;
        convs
            .iter()
            .filter_map(|conv| self.by_key.get(conv).and_then(|m| m.get(id)))
            .max_by(|a, b| {
                a.timestamp_ms
                    .cmp(&b.timestamp_ms)
                    .then_with(|| a.conversation_jid.cmp(&b.conversation_jid))
            })
            .cloned()
    }

    pub(crate) fn get_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> Option<MessageRecord> {
        self.by_key
            .get(conversation_jid)
            .and_then(|m| m.get(id))
            .cloned()
    }

    pub(crate) fn get_message_by_stanza_id(
        &self,
        conversation_jid: &str,
        stanza_id: &str,
    ) -> Option<MessageRecord> {
        let id = self.by_stanza_id.get(conversation_jid)?.get(stanza_id)?;
        self.by_key.get(conversation_jid)?.get(id).cloned()
    }

    pub(crate) fn get_message_by_origin_id(
        &self,
        conversation_jid: &str,
        origin_id: &str,
    ) -> Option<MessageRecord> {
        let set = self.by_origin_id.get(conversation_jid)?.get(origin_id)?;
        let (_ts, id) = set.iter().next_back()?;
        self.by_key.get(conversation_jid)?.get(id).cloned()
    }

    pub(crate) fn list_messages(&self, query: &MessagePageQuery) -> Vec<MessageRecord> {
        if query.limit == 0 {
            return Vec::new();
        }
        let Some(set) = self.by_conversation.get(&query.conversation_jid) else {
            return Vec::new();
        };
        let Some(conv_map) = self.by_key.get(&query.conversation_jid) else {
            return Vec::new();
        };

        let upper_bound = match (query.before_timestamp_ms, query.before_id.as_deref()) {
            (Some(before_ts), Some(before_id)) => {
                Bound::Excluded((before_ts, before_id.to_owned()))
            }
            (Some(before_ts), None) => Bound::Excluded((before_ts, String::new())),
            (None, _) => Bound::Unbounded,
        };

        let mut matched: Vec<MessageRecord> = set
            .range((Bound::Unbounded, upper_bound))
            .rev()
            .take(query.limit)
            .filter_map(|(_, id)| conv_map.get(id).cloned())
            .collect();
        matched.reverse();
        matched
    }

    pub(crate) fn list_recent_messages_per_conversation(
        &self,
        limit_per_conv: usize,
    ) -> BTreeMap<String, Vec<MessageRecord>> {
        let mut grouped = BTreeMap::new();
        if limit_per_conv == 0 {
            return grouped;
        }
        for (conv_jid, set) in &self.by_conversation {
            let Some(conv_map) = self.by_key.get(conv_jid) else {
                continue;
            };
            let mut msgs: Vec<MessageRecord> = set
                .iter()
                .rev()
                .take(limit_per_conv)
                .filter_map(|(_, id)| conv_map.get(id).cloned())
                .collect();
            if !msgs.is_empty() {
                msgs.reverse();
                grouped.insert(conv_jid.clone(), msgs);
            }
        }
        grouped
    }

    pub(crate) fn search_messages(
        &self,
        query_text: &str,
        conversation_jid: Option<&str>,
        limit: usize,
    ) -> Vec<MessageRecord> {
        if limit == 0 {
            return Vec::new();
        }
        let tokens: Vec<String> = query_text
            .split_whitespace()
            .map(|t| t.to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return Vec::new();
        }

        if let Some(conv) = conversation_jid {
            let Some(set) = self.by_conversation.get(conv) else {
                return Vec::new();
            };
            let Some(conv_map) = self.by_key.get(conv) else {
                return Vec::new();
            };
            let mut matched = Vec::with_capacity(limit.min(set.len()));
            for (_, id) in set.iter().rev() {
                let Some(m) = conv_map.get(id) else {
                    continue;
                };
                if m.retracted {
                    continue;
                }
                let lower = m.body.to_lowercase();
                if tokens.iter().all(|tok| lower.contains(tok)) {
                    matched.push(m.clone());
                    if matched.len() >= limit {
                        break;
                    }
                }
            }
            return matched;
        }

        let mut matched: Vec<MessageRecord> = self
            .by_key
            .values()
            .flat_map(|m| m.values())
            .filter(|m| {
                if m.retracted {
                    return false;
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
        matched
    }

    pub(crate) fn list_pending_openpgp_messages(
        &self,
        conversation_jid: Option<&str>,
    ) -> Vec<MessageRecord> {
        fn is_pending_openpgp(m: &MessageRecord) -> bool {
            if m.retracted {
                return false;
            }
            m.security.as_ref().is_some_and(|s| {
                s.protocol_id == "openpgp"
                    && (s.trust == MessageTrust::Rejected
                        || (s.trust == MessageTrust::Untrusted && s.fingerprint.is_none()))
            })
        }

        if let Some(conv) = conversation_jid {
            let Some(set) = self.by_conversation.get(conv) else {
                return Vec::new();
            };
            let Some(conv_map) = self.by_key.get(conv) else {
                return Vec::new();
            };
            return set
                .iter()
                .filter_map(|(_, id)| conv_map.get(id))
                .filter(|m| is_pending_openpgp(m))
                .cloned()
                .collect();
        }

        let mut out: Vec<MessageRecord> = self
            .by_key
            .values()
            .flat_map(|m| m.values())
            .filter(|m| is_pending_openpgp(m))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.timestamp_ms
                .cmp(&b.timestamp_ms)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    /// Return all raw IndexedDB keys to delete for `(conversation_jid, id)`, or empty if absent.
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    pub(crate) fn plan_delete_message(&self, conversation_jid: &str, id: &str) -> Vec<String> {
        let exists = self
            .by_key
            .get(conversation_jid)
            .is_some_and(|m| m.contains_key(id));
        if !exists {
            return Vec::new();
        }
        let mut keys = vec![encode_msg_key(conversation_jid, id)];
        if let Some(legacy_key) = self
            .legacy_keys
            .get(conversation_jid)
            .and_then(|m| m.get(id))
        {
            keys.push(legacy_key.clone());
        }
        keys
    }

    /// Remove a single message `(conversation_jid, id)` from all in-memory indexes.
    pub(crate) fn remove_in_conversation(&mut self, conversation_jid: &str, id: &str) -> bool {
        let removed = if let Some(conv_map) = self.by_key.get_mut(conversation_jid) {
            let old = conv_map.remove(id);
            if conv_map.is_empty() {
                self.by_key.remove(conversation_jid);
            }
            old
        } else {
            None
        };

        if let Some(legacy_map) = self.legacy_keys.get_mut(conversation_jid) {
            legacy_map.remove(id);
            if legacy_map.is_empty() {
                self.legacy_keys.remove(conversation_jid);
            }
        }
        if let Some(comp_set) = self.has_composite_key.get_mut(conversation_jid) {
            comp_set.remove(id);
            if comp_set.is_empty() {
                self.has_composite_key.remove(conversation_jid);
            }
        }

        if let Some(old) = removed {
            self.remove_from_secondary_indexes(&old);
            true
        } else {
            false
        }
    }

    /// Return all raw IndexedDB keys belonging to `conversation_jid` for deletion.
    pub(crate) fn plan_delete_conversation_keys(&self, conversation_jid: &str) -> Vec<String> {
        let mut keys = Vec::new();
        if let Some(conv_map) = self.by_key.get(conversation_jid) {
            keys.reserve(conv_map.len());
            for id in conv_map.keys() {
                keys.push(encode_msg_key(conversation_jid, id));
            }
        }
        if let Some(legacy_map) = self.legacy_keys.get(conversation_jid) {
            for raw_key in legacy_map.values() {
                keys.push(raw_key.clone());
            }
        }
        keys
    }

    /// Remove an entire conversation and all its messages from all in-memory indexes.
    pub(crate) fn remove_conversation(&mut self, conversation_jid: &str) {
        if let Some(conv_map) = self.by_key.remove(conversation_jid) {
            for id in conv_map.keys() {
                if let Some(convs) = self.by_bare_id.get_mut(id) {
                    convs.remove(conversation_jid);
                    if convs.is_empty() {
                        self.by_bare_id.remove(id);
                    }
                }
            }
        }
        self.by_stanza_id.remove(conversation_jid);
        self.by_origin_id.remove(conversation_jid);
        self.by_conversation.remove(conversation_jid);
        self.legacy_keys.remove(conversation_jid);
        self.has_composite_key.remove(conversation_jid);
    }

    fn insert_into_secondary_indexes(&mut self, msg: &MessageRecord) {
        self.by_bare_id
            .entry(msg.id.clone())
            .or_default()
            .insert(msg.conversation_jid.clone());
        if let Some(ref sid) = msg.stanza_id {
            self.by_stanza_id
                .entry(msg.conversation_jid.clone())
                .or_default()
                .insert(sid.clone(), msg.id.clone());
        }
        if let Some(ref oid) = msg.origin_id {
            self.by_origin_id
                .entry(msg.conversation_jid.clone())
                .or_default()
                .entry(oid.clone())
                .or_default()
                .insert((msg.timestamp_ms, msg.id.clone()));
        }
        self.by_conversation
            .entry(msg.conversation_jid.clone())
            .or_default()
            .insert((msg.timestamp_ms, msg.id.clone()));
    }

    fn remove_from_secondary_indexes(&mut self, old: &MessageRecord) {
        if let Some(convs) = self.by_bare_id.get_mut(&old.id) {
            convs.remove(&old.conversation_jid);
            if convs.is_empty() {
                self.by_bare_id.remove(&old.id);
            }
        }
        if let Some(ref sid) = old.stanza_id {
            if let Some(stanza_map) = self.by_stanza_id.get_mut(&old.conversation_jid) {
                if stanza_map.get(sid).is_some_and(|id| id == &old.id) {
                    stanza_map.remove(sid);
                }
                if stanza_map.is_empty() {
                    self.by_stanza_id.remove(&old.conversation_jid);
                }
            }
        }
        if let Some(ref oid) = old.origin_id {
            if let Some(origin_map) = self.by_origin_id.get_mut(&old.conversation_jid) {
                if let Some(set) = origin_map.get_mut(oid) {
                    set.remove(&(old.timestamp_ms, old.id.clone()));
                    if set.is_empty() {
                        origin_map.remove(oid);
                    }
                }
                if origin_map.is_empty() {
                    self.by_origin_id.remove(&old.conversation_jid);
                }
            }
        }
        if let Some(conv_set) = self.by_conversation.get_mut(&old.conversation_jid) {
            conv_set.remove(&(old.timestamp_ms, old.id.clone()));
            if conv_set.is_empty() {
                self.by_conversation.remove(&old.conversation_jid);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DeliveryState, MessageSecurity};

    fn make_msg(conv: &str, id: &str, ts: i64, body: &str) -> MessageRecord {
        MessageRecord {
            id: id.to_owned(),
            account_jid: "alice@example.com".to_owned(),
            conversation_jid: conv.to_owned(),
            stanza_id: None,
            origin_id: None,
            sender_jid: conv.to_owned(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: body.to_owned(),
            timestamp_ms: ts,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: Vec::new(),
            reactions: Vec::new(),
            security: None,
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        }
    }

    #[test]
    fn upsert_dedup_by_stanza_id_and_legacy_cleanup() {
        let mut idx = MessageIndex::default();

        // Hydrate a legacy bare-ID record for (bob, m1) with stanza_id "s1".
        let mut legacy = make_msg("bob@example.com", "m1", 1000, "hello");
        legacy.stanza_id = Some("s1".into());
        idx.insert_from_storage("m1".into(), legacy);

        // Now upsert a replacement with new id "m2" carrying the same stanza_id "s1".
        let mut replacement = make_msg("bob@example.com", "m2", 1000, "hello updated");
        replacement.stanza_id = Some("s1".into());

        let deletes = idx.plan_upsert_deletes(&replacement);
        assert!(deletes.contains(&encode_msg_key("bob@example.com", "m1")));
        assert!(deletes.contains(&"m1".to_string()));

        idx.apply_upsert(replacement.clone());
        assert!(idx.get_message_in_conversation("bob@example.com", "m1").is_none());
        assert_eq!(
            idx.get_message_by_stanza_id("bob@example.com", "s1")
                .map(|m| m.id),
            Some("m2".into())
        );
        assert_eq!(idx.get_message("m2"), Some(replacement));
    }

    #[test]
    fn composite_key_takes_precedence_over_legacy_bare_id_in_any_order() {
        let mut idx1 = MessageIndex::default();
        let old = make_msg("bob@example.com", "m1", 1000, "stale legacy");
        let fresh = make_msg("bob@example.com", "m1", 1000, "fresh composite");
        let comp_key = encode_msg_key("bob@example.com", "m1");

        // Legacy first, composite second
        idx1.insert_from_storage("m1".into(), old.clone());
        idx1.insert_from_storage(comp_key.clone(), fresh.clone());
        assert_eq!(
            idx1.get_message_in_conversation("bob@example.com", "m1")
                .map(|m| m.body),
            Some("fresh composite".into())
        );
        assert_eq!(idx1.plan_upsert_deletes(&fresh), vec!["m1".to_string()]);

        // Composite first, legacy second
        let mut idx2 = MessageIndex::default();
        idx2.insert_from_storage(comp_key, fresh.clone());
        idx2.insert_from_storage("m1".into(), old);
        assert_eq!(
            idx2.get_message_in_conversation("bob@example.com", "m1")
                .map(|m| m.body),
            Some("fresh composite".into())
        );
        assert_eq!(idx2.plan_upsert_deletes(&fresh), vec!["m1".to_string()]);
    }

    #[test]
    fn list_messages_pagination_honors_before_timestamp_and_before_id() {
        let mut idx = MessageIndex::default();
        // Same-millisecond tie-breakers plus distinct timestamps
        for (id, ts) in [("a", 100), ("b", 200), ("c", 200), ("d", 200), ("e", 300)] {
            idx.apply_upsert(make_msg("room@conf.example", id, ts, id));
        }

        // Latest 2
        let p1 = idx.list_messages(&MessagePageQuery {
            conversation_jid: "room@conf.example".into(),
            before_timestamp_ms: None,
            before_id: None,
            limit: 2,
        });
        assert_eq!(
            p1.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["d", "e"]
        );

        // Before (200, "d") -> should return "b", "c"
        let p2 = idx.list_messages(&MessagePageQuery {
            conversation_jid: "room@conf.example".into(),
            before_timestamp_ms: Some(200),
            before_id: Some("d".into()),
            limit: 2,
        });
        assert_eq!(
            p2.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["b", "c"]
        );

        // Before (200, None) -> strictly < 200 -> only "a"
        let p3 = idx.list_messages(&MessagePageQuery {
            conversation_jid: "room@conf.example".into(),
            before_timestamp_ms: Some(200),
            before_id: None,
            limit: 10,
        });
        assert_eq!(
            p3.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["a"]
        );
    }

    #[test]
    fn list_recent_search_pending_openpgp_and_delete_conversation() {
        let mut idx = MessageIndex::default();

        let mut m1 = make_msg("bob@example.com", "shared-id", 100, "hello world");
        m1.origin_id = Some("orig-1".into());
        m1.security = Some(MessageSecurity {
            protocol_id: "openpgp".into(),
            trust: MessageTrust::Untrusted,
            fingerprint: None,
            notes: Vec::new(),
            decrypted_with_pqc: false,
        });
        idx.apply_upsert(m1);

        let mut m2 = make_msg("carol@example.com", "shared-id", 200, "hello carol");
        m2.origin_id = Some("orig-1".into());
        idx.apply_upsert(m2);

        // Cross-conversation isolation on shared IDs
        assert_eq!(
            idx.get_message("shared-id").map(|m| m.conversation_jid),
            Some("carol@example.com".into())
        );
        assert_eq!(
            idx.get_message_by_origin_id("bob@example.com", "orig-1")
                .map(|m| m.body),
            Some("hello world".into())
        );
        assert_eq!(
            idx.get_message_by_origin_id("carol@example.com", "orig-1")
                .map(|m| m.body),
            Some("hello carol".into())
        );

        // Recent per conversation
        let recent = idx.list_recent_messages_per_conversation(1);
        assert_eq!(recent.len(), 2);
        assert_eq!(recent["bob@example.com"][0].body, "hello world");
        assert_eq!(recent["carol@example.com"][0].body, "hello carol");

        // Search across all vs single conversation
        assert_eq!(idx.search_messages("HELLO", None, 10).len(), 2);
        assert_eq!(
            idx.search_messages("hello", Some("bob@example.com"), 10).len(),
            1
        );

        // Pending OpenPGP messages
        let pending = idx.list_pending_openpgp_messages(None);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].conversation_jid, "bob@example.com");

        // Delete bob conversation -> leaves carol intact
        let conv_keys = idx.plan_delete_conversation_keys("bob@example.com");
        assert_eq!(conv_keys, vec![encode_msg_key("bob@example.com", "shared-id")]);
        idx.remove_conversation("bob@example.com");
        assert!(idx.get_message_in_conversation("bob@example.com", "shared-id").is_none());
        assert_eq!(
            idx.get_message("shared-id").map(|m| m.conversation_jid),
            Some("carol@example.com".into())
        );
    }

    #[test]
    fn utf16_prefix_upper_bound_respects_idb_utf16_order() {
        fn utf16_lt(a: &str, b: &str) -> bool {
            a.encode_utf16().lt(b.encode_utf16())
        }

        let in_range = |k: &str, lo: &str, hi: &str| !utf16_lt(k, lo) && utf16_lt(k, hi);

        // Standard KV prefix
        let prefix = encode_kv_key("openpgp-trust", "");
        let upper = utf16_prefix_upper_bound(&prefix).unwrap();
        assert_eq!(upper, "13:openpgp-trust;");
        assert!(in_range(&format!("{prefix}abc"), &prefix, &upper));
        assert!(!in_range(&encode_kv_key("avatars", "a"), &prefix, &upper));
        assert!(!in_range(&encode_kv_key("openpgp-keys", "k"), &prefix, &upper));

        // Boundary around UTF-16 surrogates (U+D7FF -> U+10000, U+10FFFF -> U+E000)
        let u_d7ff = utf16_prefix_upper_bound("a\u{D7FF}").unwrap();
        assert_eq!(u_d7ff, "a\u{10000}");
        assert!(in_range("a\u{D7FF}\u{FFFF}", "a\u{D7FF}", &u_d7ff));
        assert!(!in_range("a😀", "a\u{D7FF}", &u_d7ff));

        let u_emoji = utf16_prefix_upper_bound("a😀").unwrap();
        assert!(in_range("a😀_suffix", "a😀", &u_emoji));
        assert!(!in_range("a😁", "a😀", &u_emoji));

        let u_max_supp = utf16_prefix_upper_bound("a\u{10FFFF}").unwrap();
        assert_eq!(u_max_supp, "a\u{E000}");
        assert!(in_range("a\u{10FFFF}\u{FFFF}", "a\u{10FFFF}", &u_max_supp));
        assert!(!in_range("a\u{E000}", "a\u{10FFFF}", &u_max_supp));

        // Trailing U+FFFF carries into previous char
        assert_eq!(utf16_prefix_upper_bound("a\u{FFFF}"), Some("b".into()));
        assert_eq!(utf16_prefix_upper_bound("\u{FFFF}"), None);
        assert_eq!(utf16_prefix_upper_bound(""), None);
    }

    #[test]
    fn plan_upsert_batch_deduplicates_stanza_id_and_id_collisions_in_order() {
        let mut idx = MessageIndex::default();
        // Pre-existing row in DB with id="existing-1" (no stanza_id yet) and id="existing-2" (stanza_id="s-old")
        let mut pre1 = make_msg("room@conf.example", "existing-1", 10, "pre1");
        pre1.stanza_id = None;
        idx.apply_upsert(pre1);
        let mut pre2 = make_msg("room@conf.example", "existing-2", 20, "pre2");
        pre2.stanza_id = Some("s-old".into());
        idx.apply_upsert(pre2);

        // Batch:
        // 0: id="existing-1", stanza_id="s1" -> will be superseded by #1 (same stanza_id="s1")
        // 1: id="winner-1",   stanza_id="s1" -> wins for s1
        // 2: id="dup-id",     stanza_id="s-old" -> supersedes existing-2, then superseded by #3 (same id)
        // 3: id="dup-id",     stanza_id="s2" -> wins for dup-id
        let mut m0 = make_msg("room@conf.example", "existing-1", 100, "v0");
        m0.stanza_id = Some("s1".into());
        let mut m1 = make_msg("room@conf.example", "winner-1", 101, "v1");
        m1.stanza_id = Some("s1".into());
        let mut m2 = make_msg("room@conf.example", "dup-id", 102, "v2");
        m2.stanza_id = Some("s-old".into());
        let mut m3 = make_msg("room@conf.example", "dup-id", 103, "v3");
        m3.stanza_id = Some("s2".into());

        let batch = vec![m0, m1, m2, m3];
        let (deletes, winners) = idx.plan_upsert_batch(&batch);

        let delete_set: BTreeSet<String> = deletes.into_iter().collect();
        let winner_keys: Vec<String> = winners.iter().map(|(k, _)| k.clone()).collect();

        // Winning puts MUST only contain winner-1 and dup-id (v3), never superseded keys!
        assert_eq!(
            winner_keys,
            vec![
                encode_msg_key("room@conf.example", "winner-1"),
                encode_msg_key("room@conf.example", "dup-id"),
            ]
        );
        assert_eq!(winners[0].1.body, "v1");
        assert_eq!(winners[1].1.body, "v3");

        // Deletes MUST include both superseded existing-1 and pre-existing existing-2,
        // and MUST NOT overlap with winner_keys!
        assert!(delete_set.contains(&encode_msg_key("room@conf.example", "existing-1")));
        assert!(delete_set.contains(&encode_msg_key("room@conf.example", "existing-2")));
        for wk in &winner_keys {
            assert!(!delete_set.contains(wk));
        }
    }
}

// @scope.file yakyu_store.sqlite
// @hash sha256:c3b7281a091b80b5
// @ref default yakyu_store.error sha256:45c5a5a61607aa94
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_store.traits sha256:fb7da10b35e61d2c
// Native SQLite WAL + FTS5 implementation of `AccountStore` with per-account database isolation, Unix 0o600 permissions, schema migrations, and non-blocking Tokio execution.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::error::{StoreError, StoreResult};
use crate::models::{
    AccountRecord, AttachmentRecord, ConversationKind, ConversationRecord, DeliveryState,
    MamCursorRecord, MessageExtras, MessagePageQuery, MessageRecord, MessageSecurity,
    MucBookmarkRecord, PeerCertCacheRecord, ReactionRecord, ReadMarkerRecord, RosterEntry,
    RosterSubscription, SmResumeRecord,
};
use crate::traits::{AccountStore, KV_NS_OPENPGP_KEYS};

const CURRENT_SCHEMA_VERSION: i64 = 5;

macro_rules! msg_cols {
    () => {
        "id, account_jid, conversation_jid, stanza_id, origin_id, \
         sender_jid, sender_nick, occupant_id, outgoing, body, \
         timestamp_ms, edited_at_ms, retracted, reply_to_id, reply_to_sender, \
         attachments_json, reactions_json, security_json, delivery_state, raw_xml, metadata_json"
    };
}

macro_rules! msg_cols_aliased {
    () => {
        "m.id, m.account_jid, m.conversation_jid, m.stanza_id, m.origin_id, \
         m.sender_jid, m.sender_nick, m.occupant_id, m.outgoing, m.body, \
         m.timestamp_ms, m.edited_at_ms, m.retracted, m.reply_to_id, m.reply_to_sender, \
         m.attachments_json, m.reactions_json, m.security_json, m.delivery_state, m.raw_xml, m.metadata_json"
    };
}

const SQL_DELETE_MSG_BY_STANZA: &str =
    "DELETE FROM messages WHERE conversation_jid = ?1 AND stanza_id = ?2 AND id != ?3";

const SQL_UPSERT_MESSAGE: &str = "\
    INSERT INTO messages ( \
        id, account_jid, conversation_jid, stanza_id, origin_id, \
        sender_jid, sender_nick, occupant_id, outgoing, body, \
        timestamp_ms, edited_at_ms, retracted, reply_to_id, reply_to_sender, \
        attachments_json, reactions_json, security_json, delivery_state, raw_xml, metadata_json \
    ) VALUES ( \
        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, \
        ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21 \
    ) ON CONFLICT(conversation_jid, id) DO UPDATE SET \
        account_jid = excluded.account_jid, \
        stanza_id = excluded.stanza_id, \
        origin_id = excluded.origin_id, \
        sender_jid = excluded.sender_jid, \
        sender_nick = excluded.sender_nick, \
        occupant_id = excluded.occupant_id, \
        outgoing = excluded.outgoing, \
        body = excluded.body, \
        timestamp_ms = excluded.timestamp_ms, \
        edited_at_ms = excluded.edited_at_ms, \
        retracted = excluded.retracted, \
        reply_to_id = excluded.reply_to_id, \
        reply_to_sender = excluded.reply_to_sender, \
        attachments_json = excluded.attachments_json, \
        reactions_json = excluded.reactions_json, \
        security_json = excluded.security_json, \
        delivery_state = excluded.delivery_state, \
        raw_xml = excluded.raw_xml, \
        metadata_json = excluded.metadata_json";

const SQL_GET_MSG_BY_ID: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages WHERE id = ?1 ORDER BY timestamp_ms DESC LIMIT 1"
);

const SQL_GET_MSG_IN_CONV: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages WHERE conversation_jid = ?1 AND id = ?2"
);

const SQL_GET_MSG_BY_STANZA: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages WHERE conversation_jid = ?1 AND stanza_id = ?2"
);

const SQL_GET_MSG_BY_ORIGIN: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages WHERE conversation_jid = ?1 AND origin_id = ?2 \
     ORDER BY timestamp_ms DESC, id DESC LIMIT 1"
);

const SQL_LIST_MSGS_BEFORE_TS_ID: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages \
     WHERE conversation_jid = ?1 \
       AND (timestamp_ms < ?2 OR (timestamp_ms = ?2 AND id < ?3)) \
     ORDER BY timestamp_ms DESC, id DESC LIMIT ?4"
);

const SQL_LIST_MSGS_BEFORE_TS: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages \
     WHERE conversation_jid = ?1 AND timestamp_ms < ?2 \
     ORDER BY timestamp_ms DESC, id DESC LIMIT ?3"
);

const SQL_LIST_MSGS_LATEST: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages \
     WHERE conversation_jid = ?1 \
     ORDER BY timestamp_ms DESC, id DESC LIMIT ?2"
);

const SQL_SEARCH_FTS_CONV_LIMIT: &str = concat!(
    "SELECT ",
    msg_cols_aliased!(),
    " FROM messages m \
     INNER JOIN messages_fts ON messages_fts.rowid = m.seq \
     WHERE messages_fts MATCH ?1 \
       AND m.retracted = 0 \
       AND m.conversation_jid = ?2 \
     ORDER BY m.timestamp_ms DESC, m.id DESC \
     LIMIT ?3"
);

const SQL_SEARCH_FTS_ALL_LIMIT: &str = concat!(
    "SELECT ",
    msg_cols_aliased!(),
    " FROM messages m \
     INNER JOIN messages_fts ON messages_fts.rowid = m.seq \
     WHERE messages_fts MATCH ?1 \
       AND m.retracted = 0 \
     ORDER BY m.timestamp_ms DESC, m.id DESC \
     LIMIT ?2"
);

const SQL_SEARCH_FTS_CONV_UNBOUNDED: &str = concat!(
    "SELECT ",
    msg_cols_aliased!(),
    " FROM messages m \
     INNER JOIN messages_fts ON messages_fts.rowid = m.seq \
     WHERE messages_fts MATCH ?1 \
       AND m.retracted = 0 \
       AND m.conversation_jid = ?2 \
     ORDER BY m.timestamp_ms DESC, m.id DESC"
);

const SQL_SEARCH_FTS_ALL_UNBOUNDED: &str = concat!(
    "SELECT ",
    msg_cols_aliased!(),
    " FROM messages m \
     INNER JOIN messages_fts ON messages_fts.rowid = m.seq \
     WHERE messages_fts MATCH ?1 \
       AND m.retracted = 0 \
     ORDER BY m.timestamp_ms DESC, m.id DESC"
);

const SQL_SEARCH_SCAN_CONV: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages \
     WHERE retracted = 0 AND conversation_jid = ?1 \
     ORDER BY timestamp_ms DESC, id DESC"
);

const SQL_SEARCH_SCAN_ALL: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages \
     WHERE retracted = 0 \
     ORDER BY timestamp_ms DESC, id DESC"
);

const SQL_LIST_PENDING_OX_CONV: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages \
     WHERE retracted = 0 \
       AND security_json IS NOT NULL \
       AND instr(security_json, '\"openpgp\"') > 0 \
       AND ( \
           instr(security_json, '\"rejected\"') > 0 \
           OR (instr(security_json, '\"untrusted\"') > 0 AND instr(security_json, '\"fingerprint\":null') > 0) \
       ) \
       AND ( \
           instr(security_json, '\"trust\":\"rejected\"') > 0 \
           OR (instr(security_json, '\"trust\":\"untrusted\"') > 0 AND instr(security_json, '\"fingerprint\":null') > 0) \
       ) \
       AND conversation_jid = ?1 \
     ORDER BY timestamp_ms ASC, id ASC"
);

const SQL_LIST_PENDING_OX_ALL: &str = concat!(
    "SELECT ",
    msg_cols!(),
    " FROM messages \
     WHERE retracted = 0 \
       AND security_json IS NOT NULL \
       AND instr(security_json, '\"openpgp\"') > 0 \
       AND ( \
           instr(security_json, '\"rejected\"') > 0 \
           OR (instr(security_json, '\"untrusted\"') > 0 AND instr(security_json, '\"fingerprint\":null') > 0) \
       ) \
       AND ( \
           instr(security_json, '\"trust\":\"rejected\"') > 0 \
           OR (instr(security_json, '\"trust\":\"untrusted\"') > 0 AND instr(security_json, '\"fingerprint\":null') > 0) \
       ) \
     ORDER BY timestamp_ms ASC, id ASC"
);

const SQL_UPSERT_CONVERSATION: &str = "\
    INSERT INTO conversations ( \
        account_jid, jid, kind, name, avatar_hash, last_message_id, \
        last_message_preview, last_message_at, unread_count, mention_count, \
        pinned, muted, archived, room_require_openpgp, draft_text \
    ) VALUES ( \
        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15 \
    ) ON CONFLICT(jid) DO UPDATE SET \
        account_jid = excluded.account_jid, \
        kind = excluded.kind, \
        name = excluded.name, \
        avatar_hash = excluded.avatar_hash, \
        last_message_id = excluded.last_message_id, \
        last_message_preview = excluded.last_message_preview, \
        last_message_at = excluded.last_message_at, \
        unread_count = excluded.unread_count, \
        mention_count = excluded.mention_count, \
        pinned = excluded.pinned, \
        muted = excluded.muted, \
        archived = excluded.archived, \
        room_require_openpgp = excluded.room_require_openpgp, \
        draft_text = excluded.draft_text";

const SQL_GET_CONVERSATION: &str = "\
    SELECT account_jid, jid, kind, name, avatar_hash, last_message_id, \
           last_message_preview, last_message_at, unread_count, mention_count, \
           pinned, muted, archived, room_require_openpgp, draft_text \
    FROM conversations WHERE jid = ?1";

const SQL_GET_KV: &str = "SELECT value FROM kv_store WHERE namespace = ?1 AND key = ?2";

const SQL_PUT_KV: &str = "\
    INSERT INTO kv_store (namespace, key, value) VALUES (?1, ?2, ?3) \
    ON CONFLICT(namespace, key) DO UPDATE SET value = excluded.value";

const SQL_PUT_SM_RESUME: &str = "\
    INSERT INTO sm_resume (id, account_jid, resume_id, location, inbound_h, outbound_h, updated_at_ms) \
    VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6) \
    ON CONFLICT(id) DO UPDATE SET \
        account_jid = excluded.account_jid, \
        resume_id = excluded.resume_id, \
        location = excluded.location, \
        inbound_h = excluded.inbound_h, \
        outbound_h = excluded.outbound_h, \
        updated_at_ms = excluded.updated_at_ms";

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS account_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    jid TEXT NOT NULL,
    resource TEXT,
    display_name TEXT,
    avatar_hash TEXT,
    host_override TEXT,
    port_override INTEGER,
    use_direct_tls INTEGER NOT NULL DEFAULT 0,
    ws_url TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS conversations (
    jid TEXT PRIMARY KEY,
    account_jid TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT,
    avatar_hash TEXT,
    last_message_id TEXT,
    last_message_preview TEXT,
    last_message_at INTEGER,
    unread_count INTEGER NOT NULL DEFAULT 0,
    mention_count INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    muted INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    room_require_openpgp INTEGER NOT NULL DEFAULT 0,
    draft_text TEXT
);

CREATE INDEX IF NOT EXISTS idx_conversations_order
    ON conversations (pinned DESC, last_message_at DESC, jid ASC);

CREATE TABLE IF NOT EXISTS messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    account_jid TEXT NOT NULL,
    conversation_jid TEXT NOT NULL,
    stanza_id TEXT,
    origin_id TEXT,
    sender_jid TEXT NOT NULL,
    sender_nick TEXT,
    occupant_id TEXT,
    outgoing INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    edited_at_ms INTEGER,
    retracted INTEGER NOT NULL DEFAULT 0,
    reply_to_id TEXT,
    reply_to_sender TEXT,
    attachments_json TEXT NOT NULL,
    reactions_json TEXT NOT NULL,
    security_json TEXT,
    delivery_state TEXT NOT NULL,
    raw_xml TEXT,
    metadata_json TEXT,
    UNIQUE(conversation_jid, id)
);

CREATE INDEX IF NOT EXISTS idx_messages_id
    ON messages (id);

CREATE INDEX IF NOT EXISTS idx_messages_conv_ts
    ON messages (conversation_jid, timestamp_ms DESC, id DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_conv_stanza
    ON messages (conversation_jid, stanza_id)
    WHERE stanza_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_messages_conv_origin
    ON messages (conversation_jid, origin_id)
    WHERE origin_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_messages_pending_ox
    ON messages (conversation_jid, timestamp_ms ASC, id ASC)
    WHERE retracted = 0
      AND security_json IS NOT NULL
      AND instr(security_json, '"openpgp"') > 0
      AND (
          instr(security_json, '"rejected"') > 0
          OR (instr(security_json, '"untrusted"') > 0 AND instr(security_json, '"fingerprint":null') > 0)
      );

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    body,
    content='messages',
    content_rowid='seq',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, body) VALUES (new.seq, new.body);
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.seq, old.body);
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE OF body ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.seq, old.body);
    INSERT INTO messages_fts(rowid, body) VALUES (new.seq, new.body);
END;

CREATE TABLE IF NOT EXISTS roster (
    jid TEXT PRIMARY KEY,
    name TEXT,
    subscription TEXT NOT NULL,
    ask_subscribe INTEGER NOT NULL DEFAULT 0,
    groups_json TEXT NOT NULL,
    avatar_hash TEXT
);

CREATE TABLE IF NOT EXISTS bookmarks (
    room_jid TEXT PRIMARY KEY,
    name TEXT,
    nick TEXT,
    autojoin INTEGER NOT NULL DEFAULT 0,
    password TEXT,
    notify_level TEXT
);

CREATE TABLE IF NOT EXISTS blocked_jids (
    jid TEXT PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS peer_certs (
    peer_jid TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    public_armored TEXT NOT NULL,
    created_at TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    inactive_at INTEGER,
    is_post_quantum INTEGER NOT NULL DEFAULT 0,
    version INTEGER NOT NULL DEFAULT 4,
    primary_algorithm TEXT NOT NULL,
    encryption_algorithms_json TEXT NOT NULL,
    fetched_at_ms INTEGER NOT NULL,
    PRIMARY KEY (peer_jid, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_peer_certs_jid
    ON peer_certs (peer_jid);

CREATE TABLE IF NOT EXISTS kv_store (
    namespace TEXT NOT NULL,
    key TEXT NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (namespace, key)
);

CREATE TABLE IF NOT EXISTS sm_resume (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    account_jid TEXT NOT NULL,
    resume_id TEXT NOT NULL,
    location TEXT,
    inbound_h INTEGER NOT NULL DEFAULT 0,
    outbound_h INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS mam_cursors (
    archive_jid TEXT PRIMARY KEY,
    account_jid TEXT NOT NULL,
    oldest_id TEXT,
    newest_id TEXT,
    complete INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS read_markers (
    conversation_jid TEXT PRIMARY KEY,
    account_jid TEXT NOT NULL,
    last_read_stanza_id TEXT NOT NULL,
    last_read_at_ms INTEGER NOT NULL
);
"#;

const MIGRATE_V1_TO_V2_SQL: &str = r#"
DROP TRIGGER IF EXISTS messages_ai;
DROP TRIGGER IF EXISTS messages_ad;
DROP TRIGGER IF EXISTS messages_au;

CREATE TABLE messages_v2 (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL,
    account_jid TEXT NOT NULL,
    conversation_jid TEXT NOT NULL,
    stanza_id TEXT,
    origin_id TEXT,
    sender_jid TEXT NOT NULL,
    sender_nick TEXT,
    occupant_id TEXT,
    outgoing INTEGER NOT NULL DEFAULT 0,
    body TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    edited_at_ms INTEGER,
    retracted INTEGER NOT NULL DEFAULT 0,
    reply_to_id TEXT,
    reply_to_sender TEXT,
    attachments_json TEXT NOT NULL,
    reactions_json TEXT NOT NULL,
    security_json TEXT,
    delivery_state TEXT NOT NULL,
    raw_xml TEXT,
    metadata_json TEXT,
    UNIQUE(conversation_jid, id)
);

INSERT INTO messages_v2 (
    seq, id, account_jid, conversation_jid, stanza_id, origin_id,
    sender_jid, sender_nick, occupant_id, outgoing, body,
    timestamp_ms, edited_at_ms, retracted, reply_to_id, reply_to_sender,
    attachments_json, reactions_json, security_json, delivery_state, raw_xml
)
SELECT
    seq, id, account_jid, conversation_jid, stanza_id, origin_id,
    sender_jid, sender_nick, occupant_id, outgoing, body,
    timestamp_ms, edited_at_ms, retracted, reply_to_id, reply_to_sender,
    attachments_json, reactions_json, security_json, delivery_state, raw_xml
FROM messages;

DROP TABLE messages;
ALTER TABLE messages_v2 RENAME TO messages;

CREATE INDEX IF NOT EXISTS idx_messages_id
    ON messages (id);

CREATE INDEX IF NOT EXISTS idx_messages_conv_ts
    ON messages (conversation_jid, timestamp_ms DESC, id DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_conv_stanza
    ON messages (conversation_jid, stanza_id)
    WHERE stanza_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_messages_conv_origin
    ON messages (conversation_jid, origin_id)
    WHERE origin_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_messages_pending_ox
    ON messages (conversation_jid, timestamp_ms ASC, id ASC)
    WHERE retracted = 0
      AND security_json IS NOT NULL
      AND instr(security_json, '"openpgp"') > 0
      AND (
          instr(security_json, '"rejected"') > 0
          OR (instr(security_json, '"untrusted"') > 0 AND instr(security_json, '"fingerprint":null') > 0)
      );

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, body) VALUES (new.seq, new.body);
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.seq, old.body);
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE OF body ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, body) VALUES ('delete', old.seq, old.body);
    INSERT INTO messages_fts(rowid, body) VALUES (new.seq, new.body);
END;

INSERT INTO messages_fts(messages_fts) VALUES('rebuild');
"#;

const MIGRATE_V2_TO_V3_SQL: &str = r#"
CREATE INDEX IF NOT EXISTS idx_messages_pending_ox
    ON messages (conversation_jid, timestamp_ms ASC, id ASC)
    WHERE retracted = 0
      AND security_json IS NOT NULL
      AND instr(security_json, '"openpgp"') > 0
      AND (
          instr(security_json, '"rejected"') > 0
          OR (instr(security_json, '"untrusted"') > 0 AND instr(security_json, '"fingerprint":null') > 0)
      );
"#;

const MIGRATE_V3_TO_V4_SQL: &str = r#"
ALTER TABLE messages ADD COLUMN metadata_json TEXT;
"#;

const MIGRATE_V4_TO_V5_SQL: &str = r#"
ALTER TABLE peer_certs ADD COLUMN inactive_at INTEGER;
"#;

/// Convert a bare JID into a collision-free, filesystem-safe filename stem (without `.db`).
///
/// Preserves readable ASCII JID characters (`[a-z0-9@._-]`) while percent-encoding `%`,
/// path separators, reserved characters, and leading dots so distinct JIDs never collide
/// onto the same SQLite database file.
pub fn sanitize_jid_filename(jid: &str) -> StoreResult<String> {
    let trimmed = jid.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidArgument(
            "account JID must not be empty".to_string(),
        ));
    }
    let normalized = trimmed.to_ascii_lowercase();
    let mut out = String::with_capacity(normalized.len());
    for (idx, byte) in normalized.bytes().enumerate() {
        let safe = matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'@' | b'-' | b'_')
            || (byte == b'.' && idx > 0);
        if safe {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    Ok(out)
}

fn create_missing_private_dirs(dir: &Path) -> StoreResult<()> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => break,
        }
    }
    for sub in missing.into_iter().rev() {
        match std::fs::create_dir(&sub) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> StoreResult<()> {
    use std::os::unix::fs::PermissionsExt;
    create_missing_private_dirs(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> StoreResult<()> {
    create_missing_private_dirs(dir)
}

#[cfg(unix)]
fn ensure_private_file(path: &Path) -> StoreResult<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let _file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_file(_path: &Path) -> StoreResult<()> {
    Ok(())
}

fn is_unsegmented_script_char(c: char) -> bool {
    matches!(
        c as u32,
        0x0E00..=0x0EFF
            | 0x1000..=0x109F
            | 0x1780..=0x17FF
            | 0x3040..=0x30FF
            | 0x31F0..=0x31FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0x20000..=0x3FFFF
    )
}

fn token_is_fts5_safe(token: &str) -> bool {
    !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_alphanumeric() && !is_unsegmented_script_char(c))
}

fn is_pending_openpgp_record(m: &MessageRecord) -> bool {
    !m.retracted
        && m.security.as_ref().is_some_and(|sec| {
            sec.protocol_id == "openpgp"
                && (sec.trust == crate::models::MessageTrust::Rejected
                    || (sec.trust == crate::models::MessageTrust::Untrusted
                        && sec.fingerprint.is_none()))
        })
}

/// Build a safe FTS5 `MATCH` expression from arbitrary user search text.
///
/// Quotes each FTS5-safe alphanumeric term (excluding CJK / unsegmented scripts and
/// punctuation/emoji tokens that FTS5 `unicode61` does not segment or index) and appends
/// prefix `*` so FTS5 operators never raise syntax errors. Returns `(fts_query, all_tokens_fts_safe)`.
fn build_fts5_query(raw: &str) -> (Option<String>, bool) {
    let mut terms = Vec::new();
    let mut all_safe = true;
    for part in raw.split_whitespace() {
        let cleaned: String = part
            .chars()
            .filter(|&c| c != '"' && !c.is_control())
            .collect();
        if cleaned.is_empty() {
            continue;
        }
        if token_is_fts5_safe(&cleaned) {
            terms.push(format!("\"{cleaned}\"*"));
        } else {
            all_safe = false;
        }
    }
    if terms.is_empty() {
        (None, false)
    } else {
        (Some(terms.join(" ")), all_safe)
    }
}

/// Compute the tight exclusive upper bound for all valid UTF-8 strings starting with `prefix`
/// under SQLite `BINARY` (UTF-8 byte-order) collation.
///
/// Returns `None` when `prefix` is empty or consists solely of `\u{10FFFF}` characters.
fn utf8_prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(c) = chars.pop() {
        let next = match c {
            '\u{10FFFF}' => continue,
            '\u{D7FF}' => '\u{E000}',
            _ => char::from_u32(c as u32 + 1)?,
        };
        chars.push(next);
        return Some(chars.into_iter().collect());
    }
    None
}

fn initialize_connection(conn: &mut Connection) -> StoreResult<()> {
    // Set busy_timeout FIRST before WAL mode so concurrent opens wait instead of returning SQLITE_BUSY.
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;
         PRAGMA cache_size = -16000;",
    )?;

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
             version INTEGER PRIMARY KEY,
             applied_at_ms INTEGER NOT NULL
         );",
    )?;

    let current_version: i64 = tx.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;

    if current_version > CURRENT_SCHEMA_VERSION {
        return Err(StoreError::Migration(format!(
            "database schema version {current_version} is newer than supported version {CURRENT_SCHEMA_VERSION}"
        )));
    }

    let now_ms = Utc::now().timestamp_millis();
    if current_version < 1 {
        tx.execute_batch(SCHEMA_V1_SQL)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
            params![CURRENT_SCHEMA_VERSION, now_ms],
        )?;
    } else {
        if current_version < 2 {
            tx.execute_batch(MIGRATE_V1_TO_V2_SQL)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![2i64, now_ms],
            )?;
        }
        if current_version < 3 {
            tx.execute_batch(MIGRATE_V2_TO_V3_SQL)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![3i64, now_ms],
            )?;
        }
        if current_version < 4 {
            let has_metadata_col: bool = tx
                .query_row(
                    "SELECT COUNT(*) > 0 FROM pragma_table_info('messages') WHERE name = 'metadata_json'",
                    [],
                    |row| row.get(0),
                )
                .unwrap_or(false);
            if !has_metadata_col {
                tx.execute_batch(MIGRATE_V3_TO_V4_SQL)?;
            }
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![4i64, now_ms],
            )?;
        }
        if current_version < 5 {
            let has_inactive_at_col: bool = tx
                .query_row(
                    "SELECT COUNT(*) > 0 FROM pragma_table_info('peer_certs') WHERE name = 'inactive_at'",
                    [],
                    |row| row.get(0),
                )
                .unwrap_or(false);
            if !has_inactive_at_col {
                tx.execute_batch(MIGRATE_V4_TO_V5_SQL)?;
            }
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
                params![5i64, now_ms],
            )?;
        }
    }
    tx.commit()?;

    Ok(())
}

fn json_err(col_idx: usize, err: serde_json::Error) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        col_idx,
        rusqlite::types::Type::Text,
        Box::new(err),
    )
}

fn invalid_enum_err(col_idx: usize, label: &str, raw: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        col_idx,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid {label}: {raw}"),
        )),
    )
}

fn row_to_message(row: &Row<'_>) -> rusqlite::Result<MessageRecord> {
    let attachments_raw: String = row.get(15)?;
    let reactions_raw: String = row.get(16)?;
    let security_raw: Option<String> = row.get(17)?;
    let delivery_raw: String = row.get(18)?;

    let attachments: Vec<AttachmentRecord> =
        serde_json::from_str(&attachments_raw).map_err(|e| json_err(15, e))?;
    let reactions: Vec<ReactionRecord> =
        serde_json::from_str(&reactions_raw).map_err(|e| json_err(16, e))?;
    let security: Option<MessageSecurity> = match security_raw {
        Some(raw) => Some(serde_json::from_str(&raw).map_err(|e| json_err(17, e))?),
        None => None,
    };
    let delivery_state = DeliveryState::from_storage_str(&delivery_raw)
        .ok_or_else(|| invalid_enum_err(18, "delivery_state", &delivery_raw))?;
    let metadata_raw: Option<String> = row.get(20)?;
    let extras: Option<MessageExtras> = match metadata_raw {
        Some(raw) => Some(serde_json::from_str(&raw).map_err(|e| json_err(20, e))?),
        None => None,
    };

    Ok(MessageRecord {
        id: row.get(0)?,
        account_jid: row.get(1)?,
        conversation_jid: row.get(2)?,
        stanza_id: row.get(3)?,
        origin_id: row.get(4)?,
        sender_jid: row.get(5)?,
        sender_nick: row.get(6)?,
        occupant_id: row.get(7)?,
        outgoing: row.get::<_, i64>(8)? != 0,
        body: row.get(9)?,
        timestamp_ms: row.get(10)?,
        edited_at_ms: row.get(11)?,
        retracted: row.get::<_, i64>(12)? != 0,
        reply_to_id: row.get(13)?,
        reply_to_sender: row.get(14)?,
        attachments,
        reactions,
        security,
        delivery_state,
        raw_xml: row.get(19)?,
        extras,
    })
}

fn row_to_conversation(row: &Row<'_>) -> rusqlite::Result<ConversationRecord> {
    let kind_raw: String = row.get(2)?;
    let kind = ConversationKind::from_storage_str(&kind_raw)
        .ok_or_else(|| invalid_enum_err(2, "conversation kind", &kind_raw))?;
    let unread: i64 = row.get(8)?;
    let mention: i64 = row.get(9)?;

    Ok(ConversationRecord {
        account_jid: row.get(0)?,
        jid: row.get(1)?,
        kind,
        name: row.get(3)?,
        avatar_hash: row.get(4)?,
        last_message_id: row.get(5)?,
        last_message_preview: row.get(6)?,
        last_message_at: row.get(7)?,
        unread_count: u32::try_from(unread.max(0)).unwrap_or(u32::MAX),
        mention_count: u32::try_from(mention.max(0)).unwrap_or(u32::MAX),
        pinned: row.get::<_, i64>(10)? != 0,
        muted: row.get::<_, i64>(11)? != 0,
        archived: row.get::<_, i64>(12)? != 0,
        room_require_openpgp: row.get::<_, i64>(13)? != 0,
        draft_text: row.get(14)?,
    })
}

fn row_to_roster(row: &Row<'_>) -> rusqlite::Result<RosterEntry> {
    let sub_raw: String = row.get(2)?;
    let subscription = RosterSubscription::from_storage_str(&sub_raw)
        .ok_or_else(|| invalid_enum_err(2, "roster subscription", &sub_raw))?;
    let groups_raw: String = row.get(4)?;
    let groups: Vec<String> = serde_json::from_str(&groups_raw).map_err(|e| json_err(4, e))?;

    Ok(RosterEntry {
        jid: row.get(0)?,
        name: row.get(1)?,
        subscription,
        ask_subscribe: row.get::<_, i64>(3)? != 0,
        groups,
        avatar_hash: row.get(5)?,
    })
}

fn row_to_peer_cert(row: &Row<'_>) -> rusqlite::Result<PeerCertCacheRecord> {
    let version_raw: i64 = row.get(7)?;
    let enc_raw: String = row.get(9)?;
    let encryption_algorithms: Vec<String> =
        serde_json::from_str(&enc_raw).map_err(|e| json_err(9, e))?;

    Ok(PeerCertCacheRecord {
        peer_jid: row.get(0)?,
        fingerprint: row.get(1)?,
        public_armored: row.get(2)?,
        created_at: row.get(3)?,
        is_active: row.get::<_, i64>(4)? != 0,
        inactive_at: row.get(5)?,
        is_post_quantum: row.get::<_, i64>(6)? != 0,
        version: u8::try_from(version_raw.clamp(0, i64::from(u8::MAX))).unwrap_or(4),
        primary_algorithm: row.get(8)?,
        encryption_algorithms,
        fetched_at_ms: row.get(10)?,
    })
}

/// Native SQLite-backed implementation of [`AccountStore`].
///
/// Runs all SQLite I/O inside `tokio::task::spawn_blocking` over an internal
/// `Arc<Mutex<rusqlite::Connection>>` so async callers never stall the Tokio executor.
#[derive(Clone)]
pub struct SqliteAccountStore {
    account_jid: String,
    db_path: Option<PathBuf>,
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for SqliteAccountStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteAccountStore")
            .field("account_jid", &self.account_jid)
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl SqliteAccountStore {
    /// Open (or create) the per-account database at `<base_dir>/accounts/<sanitized_jid>.db`.
    ///
    /// Enforces Unix `0o700` on `<base_dir>/accounts` and `0o600` on the SQLite file.
    pub fn open_in_dir(
        base_dir: impl AsRef<Path>,
        account_jid: impl Into<String>,
    ) -> StoreResult<Self> {
        let account_jid = account_jid.into();
        let stem = sanitize_jid_filename(&account_jid)?;
        let accounts_dir = base_dir.as_ref().join("accounts");
        ensure_private_dir(&accounts_dir)?;
        let db_path = accounts_dir.join(format!("{stem}.db"));
        Self::open_path(db_path, account_jid)
    }

    /// Open (or create) a SQLite account store at an explicit filesystem path.
    ///
    /// Enforces Unix `0o600` permissions on the database file before opening.
    pub fn open_path(
        path: impl AsRef<Path>,
        account_jid: impl Into<String>,
    ) -> StoreResult<Self> {
        let account_jid = account_jid.into();
        if account_jid.trim().is_empty() {
            return Err(StoreError::InvalidArgument(
                "account JID must not be empty".to_string(),
            ));
        }
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                create_missing_private_dirs(parent)?;
            }
        }
        ensure_private_file(&path)?;

        let mut conn = Connection::open(&path)?;
        initialize_connection(&mut conn)?;

        Ok(Self {
            account_jid,
            db_path: Some(path),
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Open an ephemeral `:memory:` SQLite database initialized with the full schema and FTS5.
    pub fn open_in_memory(account_jid: impl Into<String>) -> StoreResult<Self> {
        let account_jid = account_jid.into();
        if account_jid.trim().is_empty() {
            return Err(StoreError::InvalidArgument(
                "account JID must not be empty".to_string(),
            ));
        }
        let mut conn = Connection::open_in_memory()?;
        initialize_connection(&mut conn)?;
        Ok(Self {
            account_jid,
            db_path: None,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Bare JID this store is scoped to.
    pub fn account_jid(&self) -> &str {
        &self.account_jid
    }

    /// Filesystem path to the underlying `.db` file, or `None` for `:memory:` stores.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    async fn with_conn<F, R>(&self, f: F) -> StoreResult<R>
    where
        F: FnOnce(&mut Connection) -> StoreResult<R> + Send + 'static,
        R: Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn
                .lock()
                .map_err(|_| StoreError::Internal("sqlite connection lock poisoned".to_string()))?;
            f(&mut guard)
        })
        .await
        .map_err(|err| StoreError::Internal(format!("sqlite blocking task failed: {err}")))?
    }
}

#[async_trait]
impl AccountStore for SqliteAccountStore {
    async fn get_account(&self) -> StoreResult<Option<AccountRecord>> {
        self.with_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT jid, resource, display_name, avatar_hash, host_override, \
                     port_override, use_direct_tls, ws_url, created_at \
                     FROM account_meta WHERE id = 1",
                    [],
                    |row| {
                        let port_raw: Option<i64> = row.get(5)?;
                        let port_override = port_raw.and_then(|p| u16::try_from(p).ok());
                        Ok(AccountRecord {
                            jid: row.get(0)?,
                            resource: row.get(1)?,
                            display_name: row.get(2)?,
                            avatar_hash: row.get(3)?,
                            host_override: row.get(4)?,
                            port_override,
                            use_direct_tls: row.get::<_, i64>(6)? != 0,
                            ws_url: row.get(7)?,
                            created_at: row.get(8)?,
                        })
                    },
                )
                .optional()?;
            Ok(row)
        })
        .await
    }

    async fn put_account(&self, account: &AccountRecord) -> StoreResult<()> {
        let account = account.clone();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO account_meta ( \
                     id, jid, resource, display_name, avatar_hash, host_override, \
                     port_override, use_direct_tls, ws_url, created_at \
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                 ON CONFLICT(id) DO UPDATE SET \
                     jid = excluded.jid, \
                     resource = excluded.resource, \
                     display_name = excluded.display_name, \
                     avatar_hash = excluded.avatar_hash, \
                     host_override = excluded.host_override, \
                     port_override = excluded.port_override, \
                     use_direct_tls = excluded.use_direct_tls, \
                     ws_url = excluded.ws_url, \
                     created_at = excluded.created_at",
                params![
                    account.jid,
                    account.resource,
                    account.display_name,
                    account.avatar_hash,
                    account.host_override,
                    account.port_override.map(i64::from),
                    i64::from(account.use_direct_tls),
                    account.ws_url,
                    account.created_at,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn upsert_message(&self, msg: &MessageRecord) -> StoreResult<()> {
        let msg = msg.clone();
        let attachments_json = serde_json::to_string(&msg.attachments)?;
        let reactions_json = serde_json::to_string(&msg.reactions)?;
        let security_json = match &msg.security {
            Some(sec) => Some(serde_json::to_string(sec)?),
            None => None,
        };
        let metadata_json = match &msg.extras {
            Some(ex) => Some(serde_json::to_string(ex)?),
            None => None,
        };

        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            if let Some(ref sid) = msg.stanza_id {
                let mut del_stmt = tx.prepare_cached(SQL_DELETE_MSG_BY_STANZA)?;
                del_stmt.execute(params![msg.conversation_jid, sid, msg.id])?;
            }
            {
                let mut ins_stmt = tx.prepare_cached(SQL_UPSERT_MESSAGE)?;
                ins_stmt.execute(params![
                    msg.id,
                    msg.account_jid,
                    msg.conversation_jid,
                    msg.stanza_id,
                    msg.origin_id,
                    msg.sender_jid,
                    msg.sender_nick,
                    msg.occupant_id,
                    i64::from(msg.outgoing),
                    msg.body,
                    msg.timestamp_ms,
                    msg.edited_at_ms,
                    i64::from(msg.retracted),
                    msg.reply_to_id,
                    msg.reply_to_sender,
                    attachments_json,
                    reactions_json,
                    security_json,
                    msg.delivery_state.as_str(),
                    msg.raw_xml,
                    metadata_json,
                ])?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn upsert_messages_batch(&self, messages: &[MessageRecord]) -> StoreResult<()> {
        if messages.is_empty() {
            return Ok(());
        }
        let mut prepared = Vec::with_capacity(messages.len());
        for msg in messages {
            let attachments_json = serde_json::to_string(&msg.attachments)?;
            let reactions_json = serde_json::to_string(&msg.reactions)?;
            let security_json = match &msg.security {
                Some(sec) => Some(serde_json::to_string(sec)?),
                None => None,
            };
            let metadata_json = match &msg.extras {
                Some(ex) => Some(serde_json::to_string(ex)?),
                None => None,
            };
            prepared.push((
                msg.clone(),
                attachments_json,
                reactions_json,
                security_json,
                metadata_json,
            ));
        }

        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            {
                let mut del_stmt = tx.prepare_cached(SQL_DELETE_MSG_BY_STANZA)?;
                let mut ins_stmt = tx.prepare_cached(SQL_UPSERT_MESSAGE)?;
                for (msg, attachments_json, reactions_json, security_json, metadata_json) in
                    prepared
                {
                    if let Some(ref sid) = msg.stanza_id {
                        del_stmt.execute(params![msg.conversation_jid, sid, msg.id])?;
                    }
                    ins_stmt.execute(params![
                        msg.id,
                        msg.account_jid,
                        msg.conversation_jid,
                        msg.stanza_id,
                        msg.origin_id,
                        msg.sender_jid,
                        msg.sender_nick,
                        msg.occupant_id,
                        i64::from(msg.outgoing),
                        msg.body,
                        msg.timestamp_ms,
                        msg.edited_at_ms,
                        i64::from(msg.retracted),
                        msg.reply_to_id,
                        msg.reply_to_sender,
                        attachments_json,
                        reactions_json,
                        security_json,
                        msg.delivery_state.as_str(),
                        msg.raw_xml,
                        metadata_json,
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn find_existing_message(
        &self,
        conversation_jid: &str,
        stanza_id: Option<&str>,
        origin_id: Option<&str>,
        id: Option<&str>,
    ) -> StoreResult<Option<MessageRecord>> {
        let conversation_jid = conversation_jid.to_string();
        let stanza_id = stanza_id
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let origin_id = origin_id
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let id = id.filter(|s| !s.is_empty()).map(ToString::to_string);

        self.with_conn(move |conn| {
            if let Some(ref sid) = stanza_id {
                let mut stmt = conn.prepare_cached(SQL_GET_MSG_BY_STANZA)?;
                if let Some(msg) = stmt
                    .query_row(params![conversation_jid, sid], row_to_message)
                    .optional()?
                {
                    return Ok(Some(msg));
                }
            }
            if let Some(ref oid) = origin_id {
                {
                    let mut stmt = conn.prepare_cached(SQL_GET_MSG_BY_ORIGIN)?;
                    if let Some(msg) = stmt
                        .query_row(params![conversation_jid, oid], row_to_message)
                        .optional()?
                    {
                        return Ok(Some(msg));
                    }
                }
                {
                    let mut stmt = conn.prepare_cached(SQL_GET_MSG_IN_CONV)?;
                    if let Some(msg) = stmt
                        .query_row(params![conversation_jid, oid], row_to_message)
                        .optional()?
                    {
                        return Ok(Some(msg));
                    }
                }
            }
            if let Some(ref mid) = id {
                if origin_id.as_deref() != Some(mid.as_str()) {
                    {
                        let mut stmt = conn.prepare_cached(SQL_GET_MSG_IN_CONV)?;
                        if let Some(msg) = stmt
                            .query_row(params![conversation_jid, mid], row_to_message)
                            .optional()?
                        {
                            return Ok(Some(msg));
                        }
                    }
                    {
                        let mut stmt = conn.prepare_cached(SQL_GET_MSG_BY_ORIGIN)?;
                        if let Some(msg) = stmt
                            .query_row(params![conversation_jid, mid], row_to_message)
                            .optional()?
                        {
                            return Ok(Some(msg));
                        }
                    }
                }
            }
            Ok(None)
        })
        .await
    }

    async fn get_message(&self, id: &str) -> StoreResult<Option<MessageRecord>> {
        let id = id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_GET_MSG_BY_ID)?;
            let msg = stmt.query_row(params![id], row_to_message).optional()?;
            Ok(msg)
        })
        .await
    }

    async fn get_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        let conversation_jid = conversation_jid.to_string();
        let id = id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_GET_MSG_IN_CONV)?;
            let msg = stmt
                .query_row(params![conversation_jid, id], row_to_message)
                .optional()?;
            Ok(msg)
        })
        .await
    }

    async fn get_message_by_stanza_id(
        &self,
        conversation_jid: &str,
        stanza_id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        let conversation_jid = conversation_jid.to_string();
        let stanza_id = stanza_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_GET_MSG_BY_STANZA)?;
            let msg = stmt
                .query_row(params![conversation_jid, stanza_id], row_to_message)
                .optional()?;
            Ok(msg)
        })
        .await
    }

    async fn get_message_by_origin_id(
        &self,
        conversation_jid: &str,
        origin_id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        let conversation_jid = conversation_jid.to_string();
        let origin_id = origin_id.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_GET_MSG_BY_ORIGIN)?;
            let msg = stmt
                .query_row(params![conversation_jid, origin_id], row_to_message)
                .optional()?;
            Ok(msg)
        })
        .await
    }

    async fn list_messages(&self, query: &MessagePageQuery) -> StoreResult<Vec<MessageRecord>> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }
        let conversation_jid = query.conversation_jid.clone();
        let before_timestamp_ms = query.before_timestamp_ms;
        let before_id = query.before_id.clone();
        let limit = i64::try_from(query.limit).unwrap_or(i64::MAX);

        self.with_conn(move |conn| {
            let mut results = Vec::new();
            match (before_timestamp_ms, before_id) {
                (Some(before), Some(bid)) => {
                    let mut stmt = conn.prepare_cached(SQL_LIST_MSGS_BEFORE_TS_ID)?;
                    let rows = stmt.query_map(
                        params![conversation_jid, before, bid, limit],
                        row_to_message,
                    )?;
                    for row in rows {
                        results.push(row?);
                    }
                }
                (Some(before), None) => {
                    let mut stmt = conn.prepare_cached(SQL_LIST_MSGS_BEFORE_TS)?;
                    let rows = stmt.query_map(
                        params![conversation_jid, before, limit],
                        row_to_message,
                    )?;
                    for row in rows {
                        results.push(row?);
                    }
                }
                (None, _) => {
                    let mut stmt = conn.prepare_cached(SQL_LIST_MSGS_LATEST)?;
                    let rows = stmt.query_map(params![conversation_jid, limit], row_to_message)?;
                    for row in rows {
                        results.push(row?);
                    }
                }
            }
            results.reverse();
            Ok(results)
        })
        .await
    }

    async fn list_recent_messages_per_conversation(
        &self,
        limit_per_conv: usize,
    ) -> StoreResult<BTreeMap<String, Vec<MessageRecord>>> {
        if limit_per_conv == 0 {
            return Ok(BTreeMap::new());
        }
        let limit = i64::try_from(limit_per_conv).unwrap_or(i64::MAX);
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            let conv_jids: Vec<String> = {
                // Loose index scan over `idx_messages_conv_ts` (O(C log M) instead of scanning every message row).
                let mut stmt = tx.prepare_cached(
                    "WITH RECURSIVE convs(jid) AS ( \
                         SELECT MIN(conversation_jid) FROM messages \
                         UNION ALL \
                         SELECT (SELECT MIN(conversation_jid) FROM messages WHERE conversation_jid > convs.jid) \
                         FROM convs \
                         WHERE convs.jid IS NOT NULL \
                     ) \
                     SELECT jid FROM convs WHERE jid IS NOT NULL ORDER BY jid ASC",
                )?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                out
            };

            let mut grouped: BTreeMap<String, Vec<MessageRecord>> = BTreeMap::new();
            {
                let mut msg_stmt = tx.prepare_cached(SQL_LIST_MSGS_LATEST)?;
                for conv_jid in conv_jids {
                    let rows = msg_stmt.query_map(params![&conv_jid, limit], row_to_message)?;
                    let mut msgs = Vec::with_capacity(limit_per_conv.min(64));
                    for row in rows {
                        msgs.push(row?);
                    }
                    if !msgs.is_empty() {
                        msgs.reverse();
                        grouped.insert(conv_jid, msgs);
                    }
                }
            }
            tx.commit()?;
            Ok(grouped)
        })
        .await
    }

    async fn search_messages(
        &self,
        query_text: &str,
        conversation_jid: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<MessageRecord>> {
        let trimmed = query_text.trim();
        if trimmed.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }

        let tokens: Vec<String> = trimmed
            .split_whitespace()
            .map(|t| t.to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.is_empty() {
            return Ok(Vec::new());
        }

        let (fts_query, all_tokens_fts_safe) = build_fts5_query(trimmed);
        let conversation_jid = conversation_jid.map(ToString::to_string);
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

        self.with_conn(move |conn| {
            let mut results = Vec::new();
            match (fts_query, all_tokens_fts_safe, conversation_jid) {
                (Some(fts_q), true, Some(conv)) => {
                    let mut stmt = conn.prepare_cached(SQL_SEARCH_FTS_CONV_LIMIT)?;
                    let rows = stmt.query_map(params![fts_q, conv, limit_i64], row_to_message)?;
                    for row in rows {
                        results.push(row?);
                    }
                }
                (Some(fts_q), true, None) => {
                    let mut stmt = conn.prepare_cached(SQL_SEARCH_FTS_ALL_LIMIT)?;
                    let rows = stmt.query_map(params![fts_q, limit_i64], row_to_message)?;
                    for row in rows {
                        results.push(row?);
                    }
                }
                (Some(fts_q), false, Some(conv)) => {
                    let mut stmt = conn.prepare_cached(SQL_SEARCH_FTS_CONV_UNBOUNDED)?;
                    let rows = stmt.query_map(params![fts_q, conv], row_to_message)?;
                    for row in rows {
                        let msg = row?;
                        let lower = msg.body.to_lowercase();
                        if tokens.iter().all(|tok| lower.contains(tok)) {
                            results.push(msg);
                            if results.len() >= limit {
                                break;
                            }
                        }
                    }
                }
                (Some(fts_q), false, None) => {
                    let mut stmt = conn.prepare_cached(SQL_SEARCH_FTS_ALL_UNBOUNDED)?;
                    let rows = stmt.query_map(params![fts_q], row_to_message)?;
                    for row in rows {
                        let msg = row?;
                        let lower = msg.body.to_lowercase();
                        if tokens.iter().all(|tok| lower.contains(tok)) {
                            results.push(msg);
                            if results.len() >= limit {
                                break;
                            }
                        }
                    }
                }
                (None, _, Some(conv)) => {
                    let mut stmt = conn.prepare_cached(SQL_SEARCH_SCAN_CONV)?;
                    let rows = stmt.query_map(params![conv], row_to_message)?;
                    for row in rows {
                        let msg = row?;
                        let lower = msg.body.to_lowercase();
                        if tokens.iter().all(|tok| lower.contains(tok)) {
                            results.push(msg);
                            if results.len() >= limit {
                                break;
                            }
                        }
                    }
                }
                (None, _, None) => {
                    let mut stmt = conn.prepare_cached(SQL_SEARCH_SCAN_ALL)?;
                    let rows = stmt.query_map([], row_to_message)?;
                    for row in rows {
                        let msg = row?;
                        let lower = msg.body.to_lowercase();
                        if tokens.iter().all(|tok| lower.contains(tok)) {
                            results.push(msg);
                            if results.len() >= limit {
                                break;
                            }
                        }
                    }
                }
            }
            Ok(results)
        })
        .await
    }

    async fn mark_message_retracted(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool> {
        let conversation_jid = conversation_jid.to_string();
        let id = id.to_string();
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE messages SET retracted = 1, body = '' WHERE conversation_jid = ?1 AND id = ?2",
                params![conversation_jid, id],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn update_message_body(
        &self,
        conversation_jid: &str,
        id: &str,
        new_body: &str,
        edited_at_ms: i64,
    ) -> StoreResult<bool> {
        let conversation_jid = conversation_jid.to_string();
        let id = id.to_string();
        let new_body = new_body.to_string();
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE messages SET body = ?1, edited_at_ms = ?2 WHERE conversation_jid = ?3 AND id = ?4",
                params![new_body, edited_at_ms, conversation_jid, id],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn set_message_reactions(
        &self,
        conversation_jid: &str,
        id: &str,
        reactions: &[ReactionRecord],
    ) -> StoreResult<bool> {
        let conversation_jid = conversation_jid.to_string();
        let id = id.to_string();
        let reactions_json = serde_json::to_string(reactions)?;
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE messages SET reactions_json = ?1 WHERE conversation_jid = ?2 AND id = ?3",
                params![reactions_json, conversation_jid, id],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn set_delivery_state(
        &self,
        conversation_jid: &str,
        id: &str,
        state: DeliveryState,
    ) -> StoreResult<bool> {
        let conversation_jid = conversation_jid.to_string();
        let id = id.to_string();
        let state_str = state.as_str();
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE messages SET delivery_state = ?1 WHERE conversation_jid = ?2 AND id = ?3",
                params![state_str, conversation_jid, id],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn delete_message(&self, conversation_jid: &str, id: &str) -> StoreResult<bool> {
        self.delete_message_in_conversation(conversation_jid, id).await
    }

    async fn delete_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool> {
        let conversation_jid = conversation_jid.to_string();
        let id = id.to_string();
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "DELETE FROM messages WHERE conversation_jid = ?1 AND id = ?2",
                params![conversation_jid, id],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_pending_openpgp_messages(
        &self,
        conversation_jid: Option<&str>,
    ) -> StoreResult<Vec<MessageRecord>> {
        let conv = conversation_jid.map(str::to_owned);
        self.with_conn(move |conn| {
            let mut out = Vec::new();
            if let Some(conv_jid) = conv {
                let mut stmt = conn.prepare_cached(SQL_LIST_PENDING_OX_CONV)?;
                let rows = stmt.query_map(params![conv_jid], row_to_message)?;
                for r in rows {
                    let msg = r?;
                    if is_pending_openpgp_record(&msg) {
                        out.push(msg);
                    }
                }
            } else {
                let mut stmt = conn.prepare_cached(SQL_LIST_PENDING_OX_ALL)?;
                let rows = stmt.query_map([], row_to_message)?;
                for r in rows {
                    let msg = r?;
                    if is_pending_openpgp_record(&msg) {
                        out.push(msg);
                    }
                }
            }
            Ok(out)
        })
        .await
    }

    async fn upsert_conversation(&self, conv: &ConversationRecord) -> StoreResult<()> {
        let conv = conv.clone();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_UPSERT_CONVERSATION)?;
            stmt.execute(params![
                conv.account_jid,
                conv.jid,
                conv.kind.as_str(),
                conv.name,
                conv.avatar_hash,
                conv.last_message_id,
                conv.last_message_preview,
                conv.last_message_at,
                i64::from(conv.unread_count),
                i64::from(conv.mention_count),
                i64::from(conv.pinned),
                i64::from(conv.muted),
                i64::from(conv.archived),
                i64::from(conv.room_require_openpgp),
                conv.draft_text,
            ])?;
            Ok(())
        })
        .await
    }

    async fn get_conversation(&self, jid: &str) -> StoreResult<Option<ConversationRecord>> {
        let jid = jid.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_GET_CONVERSATION)?;
            let conv = stmt
                .query_row(params![jid], row_to_conversation)
                .optional()?;
            Ok(conv)
        })
        .await
    }

    async fn list_conversations(&self) -> StoreResult<Vec<ConversationRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT account_jid, jid, kind, name, avatar_hash, last_message_id, \
                 last_message_preview, last_message_at, unread_count, mention_count, \
                 pinned, muted, archived, room_require_openpgp, draft_text \
                 FROM conversations \
                 ORDER BY pinned DESC, last_message_at DESC, jid ASC",
            )?;
            let rows = stmt.query_map([], row_to_conversation)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn set_unread_count(
        &self,
        jid: &str,
        unread_count: u32,
        mention_count: u32,
    ) -> StoreResult<bool> {
        let jid = jid.to_string();
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE conversations SET unread_count = ?1, mention_count = ?2 WHERE jid = ?3",
                params![i64::from(unread_count), i64::from(mention_count), jid],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn set_conversation_draft(
        &self,
        jid: &str,
        draft_text: Option<&str>,
    ) -> StoreResult<bool> {
        let jid = jid.to_owned();
        let draft = draft_text.map(str::to_owned);
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "UPDATE conversations SET draft_text = ?2 WHERE jid = ?1",
                params![jid, draft],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn delete_conversation(&self, jid: &str) -> StoreResult<bool> {
        let jid = jid.to_string();
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM messages WHERE conversation_jid = ?1", params![jid])?;
            tx.execute(
                "DELETE FROM read_markers WHERE conversation_jid = ?1",
                params![jid],
            )?;
            tx.execute(
                "DELETE FROM mam_cursors WHERE archive_jid = ?1",
                params![jid],
            )?;
            let removed = tx.execute("DELETE FROM conversations WHERE jid = ?1", params![jid])?;
            tx.commit()?;
            Ok(removed > 0)
        })
        .await
    }

    async fn replace_roster(&self, entries: &[RosterEntry]) -> StoreResult<()> {
        let mut prepared = Vec::with_capacity(entries.len());
        for entry in entries {
            let groups_json = serde_json::to_string(&entry.groups)?;
            prepared.push((entry.clone(), groups_json));
        }

        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM roster", [])?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO roster (jid, name, subscription, ask_subscribe, groups_json, avatar_hash) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                     ON CONFLICT(jid) DO UPDATE SET \
                         name = excluded.name, \
                         subscription = excluded.subscription, \
                         ask_subscribe = excluded.ask_subscribe, \
                         groups_json = excluded.groups_json, \
                         avatar_hash = excluded.avatar_hash",
                )?;
                for (entry, groups_json) in prepared {
                    stmt.execute(params![
                        entry.jid,
                        entry.name,
                        entry.subscription.as_str(),
                        i64::from(entry.ask_subscribe),
                        groups_json,
                        entry.avatar_hash,
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn upsert_roster_entry(&self, entry: &RosterEntry) -> StoreResult<()> {
        let entry = entry.clone();
        let groups_json = serde_json::to_string(&entry.groups)?;
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO roster (jid, name, subscription, ask_subscribe, groups_json, avatar_hash) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(jid) DO UPDATE SET \
                     name = excluded.name, \
                     subscription = excluded.subscription, \
                     ask_subscribe = excluded.ask_subscribe, \
                     groups_json = excluded.groups_json, \
                     avatar_hash = excluded.avatar_hash",
                params![
                    entry.jid,
                    entry.name,
                    entry.subscription.as_str(),
                    i64::from(entry.ask_subscribe),
                    groups_json,
                    entry.avatar_hash,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn remove_roster_entry(&self, jid: &str) -> StoreResult<bool> {
        let jid = jid.to_string();
        self.with_conn(move |conn| {
            let changed = conn.execute("DELETE FROM roster WHERE jid = ?1", params![jid])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_roster(&self) -> StoreResult<Vec<RosterEntry>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT jid, name, subscription, ask_subscribe, groups_json, avatar_hash \
                 FROM roster ORDER BY jid ASC",
            )?;
            let rows = stmt.query_map([], row_to_roster)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn upsert_bookmark(&self, bookmark: &MucBookmarkRecord) -> StoreResult<()> {
        let bookmark = bookmark.clone();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO bookmarks (room_jid, name, nick, autojoin, password, notify_level) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(room_jid) DO UPDATE SET \
                     name = excluded.name, \
                     nick = excluded.nick, \
                     autojoin = excluded.autojoin, \
                     password = excluded.password, \
                     notify_level = excluded.notify_level",
                params![
                    bookmark.room_jid,
                    bookmark.name,
                    bookmark.nick,
                    i64::from(bookmark.autojoin),
                    bookmark.password,
                    bookmark.notify_level,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn remove_bookmark(&self, room_jid: &str) -> StoreResult<bool> {
        let room_jid = room_jid.to_string();
        self.with_conn(move |conn| {
            let changed =
                conn.execute("DELETE FROM bookmarks WHERE room_jid = ?1", params![room_jid])?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_bookmarks(&self) -> StoreResult<Vec<MucBookmarkRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT room_jid, name, nick, autojoin, password, notify_level \
                 FROM bookmarks ORDER BY room_jid ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MucBookmarkRecord {
                    room_jid: row.get(0)?,
                    name: row.get(1)?,
                    nick: row.get(2)?,
                    autojoin: row.get::<_, i64>(3)? != 0,
                    password: row.get(4)?,
                    notify_level: row.get(5)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn set_blocked_jids(&self, jids: &[String]) -> StoreResult<()> {
        let jids = jids.to_vec();
        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM blocked_jids", [])?;
            {
                let mut stmt =
                    tx.prepare("INSERT OR IGNORE INTO blocked_jids (jid) VALUES (?1)")?;
                for jid in jids {
                    stmt.execute(params![jid])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn list_blocked_jids(&self) -> StoreResult<Vec<String>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT jid FROM blocked_jids ORDER BY jid ASC")?;
            let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn replace_peer_certs(
        &self,
        peer_jid: &str,
        certs: &[PeerCertCacheRecord],
    ) -> StoreResult<()> {
        let peer_jid = peer_jid.to_string();
        let mut prepared = Vec::with_capacity(certs.len());
        for cert in certs {
            let enc_json = serde_json::to_string(&cert.encryption_algorithms)?;
            prepared.push((cert.clone(), enc_json));
        }

        self.with_conn(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "DELETE FROM peer_certs WHERE peer_jid = ?1",
                params![peer_jid],
            )?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO peer_certs ( \
                         peer_jid, fingerprint, public_armored, created_at, is_active, \
                         inactive_at, is_post_quantum, version, primary_algorithm, \
                         encryption_algorithms_json, fetched_at_ms \
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
                     ON CONFLICT(peer_jid, fingerprint) DO UPDATE SET \
                         public_armored = excluded.public_armored, \
                         created_at = excluded.created_at, \
                         is_active = excluded.is_active, \
                         inactive_at = excluded.inactive_at, \
                         is_post_quantum = excluded.is_post_quantum, \
                         version = excluded.version, \
                         primary_algorithm = excluded.primary_algorithm, \
                         encryption_algorithms_json = excluded.encryption_algorithms_json, \
                         fetched_at_ms = excluded.fetched_at_ms",
                )?;
                for (cert, enc_json) in prepared {
                    stmt.execute(params![
                        peer_jid,
                        cert.fingerprint,
                        cert.public_armored,
                        cert.created_at,
                        i64::from(cert.is_active),
                        cert.inactive_at,
                        i64::from(cert.is_post_quantum),
                        i64::from(cert.version),
                        cert.primary_algorithm,
                        enc_json,
                        cert.fetched_at_ms,
                    ])?;
                }
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn get_peer_certs(&self, peer_jid: &str) -> StoreResult<Vec<PeerCertCacheRecord>> {
        let peer_jid = peer_jid.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT peer_jid, fingerprint, public_armored, created_at, is_active, \
                 inactive_at, is_post_quantum, version, primary_algorithm, \
                 encryption_algorithms_json, fetched_at_ms \
                 FROM peer_certs WHERE peer_jid = ?1 \
                 ORDER BY is_active DESC, fingerprint ASC",
            )?;
            let rows = stmt.query_map(params![peer_jid], row_to_peer_cert)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn list_all_peer_certs(&self) -> StoreResult<Vec<PeerCertCacheRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT peer_jid, fingerprint, public_armored, created_at, is_active, \
                 inactive_at, is_post_quantum, version, primary_algorithm, \
                 encryption_algorithms_json, fetched_at_ms \
                 FROM peer_certs \
                 ORDER BY peer_jid ASC, is_active DESC, fingerprint ASC",
            )?;
            let rows = stmt.query_map([], row_to_peer_cert)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn get_kv(&self, namespace: &str, key: &str) -> StoreResult<Option<Vec<u8>>> {
        let namespace = namespace.to_string();
        let key = key.to_string();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_GET_KV)?;
            let value = stmt
                .query_row(params![namespace, key], |row| row.get::<_, Vec<u8>>(0))
                .optional()?;
            Ok(value)
        })
        .await
    }

    async fn get_kv_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> StoreResult<Vec<(String, Vec<u8>)>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let namespace = namespace.to_string();
        let unique_keys: Vec<String> = keys
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        self.with_conn(move |conn| {
            let mut out = Vec::with_capacity(unique_keys.len());
            for chunk in unique_keys.chunks(500) {
                let mut placeholders = String::with_capacity(chunk.len() * 4);
                for idx in 0..chunk.len() {
                    if idx > 0 {
                        placeholders.push_str(", ");
                    }
                    placeholders.push('?');
                    placeholders.push_str(&(idx + 2).to_string());
                }
                let sql = format!(
                    "SELECT key, value FROM kv_store \
                     WHERE namespace = ?1 AND key IN ({placeholders}) \
                     ORDER BY key ASC"
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(
                    rusqlite::params_from_iter(
                        std::iter::once(namespace.as_str())
                            .chain(chunk.iter().map(String::as_str)),
                    ),
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )?;
                for row in rows {
                    out.push(row?);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn put_kv(&self, namespace: &str, key: &str, value: &[u8]) -> StoreResult<()> {
        let namespace = namespace.to_string();
        let key = key.to_string();
        let value = value.to_vec();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_PUT_KV)?;
            stmt.execute(params![namespace, key, value])?;
            Ok(())
        })
        .await
    }

    async fn delete_kv(&self, namespace: &str, key: &str) -> StoreResult<bool> {
        let namespace = namespace.to_string();
        let key = key.to_string();
        self.with_conn(move |conn| {
            let changed = conn.execute(
                "DELETE FROM kv_store WHERE namespace = ?1 AND key = ?2",
                params![namespace, key],
            )?;
            Ok(changed > 0)
        })
        .await
    }

    async fn list_kv_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let namespace = namespace.to_string();
        let prefix = prefix.to_string();
        self.with_conn(move |conn| {
            let mut out = Vec::new();
            if prefix.is_empty() {
                let mut stmt = conn.prepare_cached(
                    "SELECT key, value FROM kv_store \
                     WHERE namespace = ?1 \
                     ORDER BY key ASC",
                )?;
                let rows = stmt.query_map(params![namespace], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?;
                for row in rows {
                    out.push(row?);
                }
            } else if let Some(upper) = utf8_prefix_upper_bound(&prefix) {
                let mut stmt = conn.prepare_cached(
                    "SELECT key, value FROM kv_store \
                     WHERE namespace = ?1 AND key >= ?2 AND key < ?3 \
                     ORDER BY key ASC",
                )?;
                let rows = stmt.query_map(params![namespace, prefix, upper], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?;
                for row in rows {
                    out.push(row?);
                }
            } else {
                let mut stmt = conn.prepare_cached(
                    "SELECT key, value FROM kv_store \
                     WHERE namespace = ?1 AND key >= ?2 \
                     ORDER BY key ASC",
                )?;
                let rows = stmt.query_map(params![namespace, prefix], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?;
                for row in rows {
                    out.push(row?);
                }
            }
            Ok(out)
        })
        .await
    }

    async fn get_sm_resume(&self) -> StoreResult<Option<SmResumeRecord>> {
        self.with_conn(|conn| {
            let rec = conn
                .query_row(
                    "SELECT account_jid, resume_id, location, inbound_h, outbound_h, updated_at_ms \
                     FROM sm_resume WHERE id = 1",
                    [],
                    |row| {
                        let inbound: i64 = row.get(3)?;
                        let outbound: i64 = row.get(4)?;
                        Ok(SmResumeRecord {
                            account_jid: row.get(0)?,
                            resume_id: row.get(1)?,
                            location: row.get(2)?,
                            inbound_h: u32::try_from(inbound.max(0)).unwrap_or(u32::MAX),
                            outbound_h: u32::try_from(outbound.max(0)).unwrap_or(u32::MAX),
                            updated_at_ms: row.get(5)?,
                        })
                    },
                )
                .optional()?;
            Ok(rec)
        })
        .await
    }

    async fn put_sm_resume(&self, record: &SmResumeRecord) -> StoreResult<()> {
        let record = record.clone();
        self.with_conn(move |conn| {
            let mut stmt = conn.prepare_cached(SQL_PUT_SM_RESUME)?;
            stmt.execute(params![
                record.account_jid,
                record.resume_id,
                record.location,
                i64::from(record.inbound_h),
                i64::from(record.outbound_h),
                record.updated_at_ms,
            ])?;
            Ok(())
        })
        .await
    }

    async fn clear_sm_resume(&self) -> StoreResult<()> {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM sm_resume", [])?;
            Ok(())
        })
        .await
    }

    async fn get_mam_cursor(&self, archive_jid: &str) -> StoreResult<Option<MamCursorRecord>> {
        let archive_jid = archive_jid.to_string();
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    "SELECT account_jid, archive_jid, oldest_id, newest_id, complete, updated_at_ms \
                     FROM mam_cursors WHERE archive_jid = ?1",
                    params![archive_jid],
                    |row| {
                        Ok(MamCursorRecord {
                            account_jid: row.get(0)?,
                            archive_jid: row.get(1)?,
                            oldest_id: row.get(2)?,
                            newest_id: row.get(3)?,
                            complete: row.get::<_, i64>(4)? != 0,
                            updated_at_ms: row.get(5)?,
                        })
                    },
                )
                .optional()?;
            Ok(rec)
        })
        .await
    }

    async fn put_mam_cursor(&self, cursor: &MamCursorRecord) -> StoreResult<()> {
        let cursor = cursor.clone();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO mam_cursors (archive_jid, account_jid, oldest_id, newest_id, complete, updated_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                 ON CONFLICT(archive_jid) DO UPDATE SET \
                     account_jid = excluded.account_jid, \
                     oldest_id = excluded.oldest_id, \
                     newest_id = excluded.newest_id, \
                     complete = excluded.complete, \
                     updated_at_ms = excluded.updated_at_ms",
                params![
                    cursor.archive_jid,
                    cursor.account_jid,
                    cursor.oldest_id,
                    cursor.newest_id,
                    i64::from(cursor.complete),
                    cursor.updated_at_ms,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn get_read_marker(
        &self,
        conversation_jid: &str,
    ) -> StoreResult<Option<ReadMarkerRecord>> {
        let conversation_jid = conversation_jid.to_string();
        self.with_conn(move |conn| {
            let rec = conn
                .query_row(
                    "SELECT account_jid, conversation_jid, last_read_stanza_id, last_read_at_ms \
                     FROM read_markers WHERE conversation_jid = ?1",
                    params![conversation_jid],
                    |row| {
                        Ok(ReadMarkerRecord {
                            account_jid: row.get(0)?,
                            conversation_jid: row.get(1)?,
                            last_read_stanza_id: row.get(2)?,
                            last_read_at_ms: row.get(3)?,
                        })
                    },
                )
                .optional()?;
            Ok(rec)
        })
        .await
    }

    async fn list_read_markers(&self) -> StoreResult<Vec<ReadMarkerRecord>> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT account_jid, conversation_jid, last_read_stanza_id, last_read_at_ms \
                 FROM read_markers ORDER BY conversation_jid ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(ReadMarkerRecord {
                    account_jid: row.get(0)?,
                    conversation_jid: row.get(1)?,
                    last_read_stanza_id: row.get(2)?,
                    last_read_at_ms: row.get(3)?,
                })
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
        .await
    }

    async fn put_read_marker(&self, marker: &ReadMarkerRecord) -> StoreResult<()> {
        let marker = marker.clone();
        self.with_conn(move |conn| {
            conn.execute(
                "INSERT INTO read_markers (conversation_jid, account_jid, last_read_stanza_id, last_read_at_ms) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(conversation_jid) DO UPDATE SET \
                     account_jid = excluded.account_jid, \
                     last_read_stanza_id = excluded.last_read_stanza_id, \
                     last_read_at_ms = excluded.last_read_at_ms",
                params![
                    marker.conversation_jid,
                    marker.account_jid,
                    marker.last_read_stanza_id,
                    marker.last_read_at_ms,
                ],
            )?;
            Ok(())
        })
        .await
    }

    async fn purge_account_data(&self, preserve_openpgp_keys: bool) -> StoreResult<()> {
        self.with_conn(move |conn| {
            // Enable secure_delete before wiping rows so SQLite zeroes freed page contents
            // rather than leaving plaintext messages recoverable in freelist pages.
            conn.execute_batch("PRAGMA secure_delete = ON;")?;
            let purge_res: StoreResult<()> = (|| {
                let tx = conn.transaction()?;
                tx.execute("DELETE FROM account_meta", [])?;
                tx.execute("DELETE FROM conversations", [])?;
                tx.execute("DELETE FROM messages", [])?;
                tx.execute("DELETE FROM roster", [])?;
                tx.execute("DELETE FROM bookmarks", [])?;
                tx.execute("DELETE FROM blocked_jids", [])?;
                tx.execute("DELETE FROM peer_certs", [])?;
                tx.execute("DELETE FROM sm_resume", [])?;
                tx.execute("DELETE FROM mam_cursors", [])?;
                tx.execute("DELETE FROM read_markers", [])?;
                if preserve_openpgp_keys {
                    tx.execute(
                        "DELETE FROM kv_store WHERE namespace != ?1",
                        params![KV_NS_OPENPGP_KEYS],
                    )?;
                } else {
                    tx.execute("DELETE FROM kv_store", [])?;
                }
                tx.commit()?;
                // Rebuild the database file and truncate the WAL so deleted plaintext cannot
                // survive in freelist pages or uncheckpointed `.db-wal` frames.
                conn.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
                Ok(())
            })();
            let _ = conn.execute_batch("PRAGMA secure_delete = OFF;");
            purge_res
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrate_v2_to_v3_creates_pending_ox_partial_index_and_uses_it() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("v2_upgrade.db");

        // Create a schema-v2 database explicitly lacking `idx_messages_pending_ox`.
        {
            let mut conn = Connection::open(&db_path).unwrap();
            initialize_connection(&mut conn).unwrap();
            conn.execute_batch(
                "DROP INDEX IF EXISTS idx_messages_pending_ox;
                 DELETE FROM schema_migrations WHERE version > 2;
                 INSERT OR IGNORE INTO schema_migrations (version, applied_at_ms) VALUES (2, 0);",
            )
            .unwrap();
        }

        // Reopening through `SqliteAccountStore::open_path` must apply v2 -> v3 and create the index.
        let store = SqliteAccountStore::open_path(&db_path, "alice@example.com").unwrap();
        let pending = store.list_pending_openpgp_messages(None).await.unwrap();
        assert!(pending.is_empty());

        let plan: Vec<String> = store
            .with_conn(|conn| {
                let ver: i64 = conn.query_row(
                    "SELECT MAX(version) FROM schema_migrations",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(ver, CURRENT_SCHEMA_VERSION);
                let mut stmt = conn.prepare(
                    "EXPLAIN QUERY PLAN SELECT id FROM messages \
                     WHERE retracted = 0 \
                       AND security_json IS NOT NULL \
                       AND instr(security_json, '\"openpgp\"') > 0 \
                       AND ( \
                           instr(security_json, '\"rejected\"') > 0 \
                           OR (instr(security_json, '\"untrusted\"') > 0 AND instr(security_json, '\"fingerprint\":null') > 0) \
                       ) \
                     ORDER BY timestamp_ms ASC, id ASC",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(3))?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                Ok::<_, StoreError>(out)
            })
            .await
            .unwrap();
        assert!(
            plan.iter().any(|line| line.contains("idx_messages_pending_ox")),
            "expected EXPLAIN QUERY PLAN to use idx_messages_pending_ox, got: {plan:?}"
        );
    }

    #[tokio::test]
    async fn migrate_v3_to_v4_adds_metadata_json_and_roundtrips_message_extras() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("v3_upgrade.db");

        // Build a schema-v3 database explicitly lacking `messages.metadata_json` and seed a v3 row.
        {
            let mut conn = Connection::open(&db_path).unwrap();
            initialize_connection(&mut conn).unwrap();
            conn.execute_batch(
                "ALTER TABLE messages DROP COLUMN metadata_json;
                 DELETE FROM schema_migrations WHERE version > 3;
                 INSERT OR IGNORE INTO schema_migrations (version, applied_at_ms) VALUES (3, 0);
                 INSERT INTO messages (
                     id, account_jid, conversation_jid, sender_jid, outgoing, body, timestamp_ms,
                     retracted, attachments_json, reactions_json, delivery_state
                 ) VALUES (
                     'legacy-v3-msg', 'alice@example.com', 'bob@example.com', 'bob@example.com',
                     0, 'pre-migration body', 1000, 0, '[]', '[]', 'delivered'
                 );",
            )
            .unwrap();
        }

        // Reopening through `SqliteAccountStore::open_path` must apply v3 -> v4 cleanly.
        let store = SqliteAccountStore::open_path(&db_path, "alice@example.com").unwrap();
        let legacy = store
            .get_message_in_conversation("bob@example.com", "legacy-v3-msg")
            .await
            .unwrap()
            .expect("pre-migration v3 row must survive migration");
        assert_eq!(legacy.body, "pre-migration body");
        assert_eq!(legacy.extras, None);

        let extras = crate::models::MessageExtras {
            reply_to_fallback_body: Some("quoted line".into()),
            is_private: true,
            whisper_target_nick: Some("bob".into()),
            is_mention: true,
            ..crate::models::MessageExtras::default()
        };
        let upgraded_msg = MessageRecord {
            id: "v4-msg".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: Some("sid-v4".into()),
            origin_id: Some("v4-msg".into()),
            sender_jid: "alice@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: true,
            body: "post-migration body".into(),
            timestamp_ms: 2_000,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: None,
            delivery_state: DeliveryState::Sent,
            raw_xml: None,
            extras: Some(extras.clone()),
        };
        store.upsert_message(&upgraded_msg).await.unwrap();
        let reloaded = store
            .get_message_in_conversation("bob@example.com", "v4-msg")
            .await
            .unwrap()
            .expect("v4 message with extras must persist");
        assert_eq!(reloaded.extras, Some(extras));
    }

    #[tokio::test]
    async fn search_messages_handles_emoji_cjk_and_mixed_unicode_queries() {
        let store = SqliteAccountStore::open_in_memory("alice@example.com").unwrap();
        let mk = |id: &str, ts: i64, body: &str| MessageRecord {
            id: id.into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: body.into(),
            timestamp_ms: ts,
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

        store
            .upsert_messages_batch(&[
                mk("m1", 100, "Hello world"),
                mk("m2", 200, "Hello 🔥 launch"),
                mk("m3", 300, "今日は日本語を勉強します"),
                mk("m4", 400, "🔥 only fire"),
            ])
            .await
            .unwrap();

        let hello_fire = store.search_messages("hello 🔥", None, 10).await.unwrap();
        assert_eq!(
            hello_fire.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m2"]
        );

        let cjk = store.search_messages("日本語", None, 10).await.unwrap();
        assert_eq!(
            cjk.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m3"]
        );

        let emoji_only = store.search_messages("🔥", Some("bob@example.com"), 10).await.unwrap();
        assert_eq!(
            emoji_only.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m4", "m2"]
        );
    }

    #[tokio::test]
    async fn pending_openpgp_filter_excludes_verified_notes_and_purge_resets_secure_delete() {
        let store = SqliteAccountStore::open_in_memory("alice@example.com").unwrap();
        let mut verified_with_note = MessageRecord {
            id: "m-ver".into(),
            account_jid: "alice@example.com".into(),
            conversation_jid: "bob@example.com".into(),
            stanza_id: None,
            origin_id: None,
            sender_jid: "bob@example.com".into(),
            sender_nick: None,
            occupant_id: None,
            outgoing: false,
            body: "verified message".into(),
            timestamp_ms: 100,
            edited_at_ms: None,
            retracted: false,
            reply_to_id: None,
            reply_to_sender: None,
            attachments: vec![],
            reactions: vec![],
            security: Some(crate::models::MessageSecurity {
                protocol_id: "openpgp".into(),
                trust: crate::models::MessageTrust::Verified,
                fingerprint: Some("ABCD".into()),
                notes: vec!["previous attempt was \"rejected\" before retry".into()],
                decrypted_with_pqc: true,
            }),
            delivery_state: DeliveryState::Delivered,
            raw_xml: None,
            extras: None,
        };
        store.upsert_message(&verified_with_note).await.unwrap();
        verified_with_note.id = "m-rej".into();
        verified_with_note.security = Some(crate::models::MessageSecurity {
            protocol_id: "openpgp".into(),
            trust: crate::models::MessageTrust::Rejected,
            fingerprint: None,
            notes: vec!["decrypt failed".into()],
            decrypted_with_pqc: false,
        });
        store.upsert_message(&verified_with_note).await.unwrap();

        let pending = store.list_pending_openpgp_messages(None).await.unwrap();
        assert_eq!(
            pending.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["m-rej"]
        );

        store.purge_account_data(false).await.unwrap();
        let secure_delete: i64 = store
            .with_conn(|conn| {
                conn.query_row("PRAGMA secure_delete", [], |r| r.get(0))
                    .map_err(StoreError::from)
            })
            .await
            .unwrap();
        assert_eq!(secure_delete, 0, "PRAGMA secure_delete must be restored to OFF after purge");
    }
}

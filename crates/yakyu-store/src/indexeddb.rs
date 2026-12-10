// @scope.file yakyu_store.indexeddb
// @hash sha256:a14a73dba692f748
// @ref default yakyu_store.error sha256:45c5a5a61607aa94
// @ref default yakyu_store.message_index sha256:310a9e5f4d4471ce
// @ref default yakyu_store.models sha256:51c023e139129147
// @ref default yakyu_store.traits sha256:fb7da10b35e61d2c
// Browser/Web-Worker IndexedDB implementation of `AccountStore` scoped to `yakyu-core:<jid>` so it never collides with legacy `fluux-e2ee-*` private-key databases while offering read-only legacy slot inspection.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use async_trait::async_trait;
use js_sys::{Array, Function, Promise, Reflect, Uint8Array};
use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    IdbDatabase, IdbFactory, IdbKeyRange, IdbOpenDbRequest, IdbRequest, IdbTransaction,
    IdbTransactionMode, WorkerGlobalScope,
};

use crate::error::{StoreError, StoreResult};
use crate::message_index::{
    encode_kv_key, encode_msg_key, utf16_prefix_upper_bound, MessageIndex,
};
use crate::models::{
    AccountRecord, ConversationRecord, DeliveryState, MamCursorRecord, MessagePageQuery,
    MessageRecord, MucBookmarkRecord, PeerCertCacheRecord, ReactionRecord, ReadMarkerRecord,
    RosterEntry, SmResumeRecord,
};
use crate::traits::{AccountStore, KV_NS_OPENPGP_KEYS};

const DB_VERSION: u32 = 1;

const STORE_META: &str = "meta";
const STORE_CONVERSATIONS: &str = "conversations";
const STORE_MESSAGES: &str = "messages";
const STORE_ROSTER: &str = "roster";
const STORE_BOOKMARKS: &str = "bookmarks";
const STORE_PEER_CERTS: &str = "peer_certs";
const STORE_KV: &str = "kv";
const STORE_MAM_CURSORS: &str = "mam_cursors";
const STORE_READ_MARKERS: &str = "read_markers";

const ALL_STORES: &[&str] = &[
    STORE_META,
    STORE_CONVERSATIONS,
    STORE_MESSAGES,
    STORE_ROSTER,
    STORE_BOOKMARKS,
    STORE_PEER_CERTS,
    STORE_KV,
    STORE_MAM_CURSORS,
    STORE_READ_MARKERS,
];

const META_KEY_ACCOUNT: &str = "account";
const META_KEY_SM_RESUME: &str = "sm_resume";
const META_KEY_BLOCKED_JIDS: &str = "blocked_jids";

const LEGACY_E2EE_STORE_NAME: &str = "kv";

fn format_js_value(val: &JsValue) -> String {
    if let Some(text) = val.as_string() {
        return text;
    }
    if val.is_object() {
        let name = Reflect::get(val, &JsValue::from_str("name"))
            .ok()
            .and_then(|v| v.as_string());
        let message = Reflect::get(val, &JsValue::from_str("message"))
            .ok()
            .and_then(|v| v.as_string());
        match (name, message) {
            (Some(n), Some(m)) if !m.is_empty() => return format!("{n}: {m}"),
            (Some(n), _) => return n,
            (None, Some(m)) if !m.is_empty() => return m,
            _ => {}
        }
    }
    format!("{val:?}")
}

fn js_error_from_object(target: &JsValue) -> JsValue {
    if let Ok(err) = Reflect::get(target, &JsValue::from_str("error")) {
        if !err.is_null() && !err.is_undefined() {
            return err;
        }
    }
    JsValue::from_str("IndexedDB operation failed")
}

fn indexed_db_factory() -> StoreResult<IdbFactory> {
    if let Some(window) = web_sys::window() {
        if let Some(factory) = window
            .indexed_db()
            .map_err(|e| StoreError::Database(format_js_value(&e)))?
        {
            return Ok(factory);
        }
    }
    if let Ok(worker) = js_sys::global().dyn_into::<WorkerGlobalScope>() {
        if let Some(factory) = worker
            .indexed_db()
            .map_err(|e| StoreError::Database(format_js_value(&e)))?
        {
            return Ok(factory);
        }
    }
    Err(StoreError::Database(
        "IndexedDB is unavailable in this browser or worker context".to_string(),
    ))
}

struct RequestHandlerGuard {
    request: IdbRequest,
    _on_ok: Closure<dyn FnMut(JsValue)>,
    _on_err: Closure<dyn FnMut(JsValue)>,
}

impl Drop for RequestHandlerGuard {
    fn drop(&mut self) {
        self.request.set_onsuccess(None);
        self.request.set_onerror(None);
    }
}

fn request_promise(request: &IdbRequest) -> (Promise, RequestHandlerGuard) {
    let mut guard: Option<RequestHandlerGuard> = None;

    let promise = Promise::new(&mut |resolve, reject| {
        let req_ok = request.clone();
        let reject_ok = reject.clone();
        let on_ok = Closure::wrap(Box::new(move |_ev: JsValue| match req_ok.result() {
            Ok(val) => {
                let _ = resolve.call1(&JsValue::NULL, &val);
            }
            Err(err) => {
                let _ = reject_ok.call1(&JsValue::NULL, &err);
            }
        }) as Box<dyn FnMut(JsValue)>);

        let req_err = request.clone();
        let on_err = Closure::wrap(Box::new(move |_ev: JsValue| {
            let err = js_error_from_object(req_err.as_ref());
            let _ = reject.call1(&JsValue::NULL, &err);
        }) as Box<dyn FnMut(JsValue)>);

        request.set_onsuccess(Some(on_ok.as_ref().unchecked_ref::<Function>()));
        request.set_onerror(Some(on_err.as_ref().unchecked_ref::<Function>()));
        guard = Some(RequestHandlerGuard {
            request: request.clone(),
            _on_ok: on_ok,
            _on_err: on_err,
        });
    });

    (
        promise,
        guard.expect("Promise executor always runs synchronously"),
    )
}

async fn await_request(request: &IdbRequest) -> StoreResult<JsValue> {
    let (promise, _guard) = request_promise(request);
    JsFuture::from(promise)
        .await
        .map_err(|e| StoreError::Database(format_js_value(&e)))
}

struct TxHandlerGuard<'a> {
    tx: &'a IdbTransaction,
    _on_complete: Closure<dyn FnMut(JsValue)>,
    _on_abort: Closure<dyn FnMut(JsValue)>,
    _on_err: Closure<dyn FnMut(JsValue)>,
}

impl Drop for TxHandlerGuard<'_> {
    fn drop(&mut self) {
        self.tx.set_oncomplete(None);
        self.tx.set_onabort(None);
        self.tx.set_onerror(None);
    }
}

async fn await_transaction(tx: &IdbTransaction) -> StoreResult<()> {
    let mut guard: Option<TxHandlerGuard<'_>> = None;

    let promise = Promise::new(&mut |resolve, reject| {
        let on_complete = Closure::wrap(Box::new(move |_ev: JsValue| {
            let _ = resolve.call1(&JsValue::NULL, &JsValue::UNDEFINED);
        }) as Box<dyn FnMut(JsValue)>);

        let tx_abort = tx.clone();
        let reject_abort = reject.clone();
        let on_abort = Closure::wrap(Box::new(move |_ev: JsValue| {
            let err = js_error_from_object(tx_abort.as_ref());
            let _ = reject_abort.call1(&JsValue::NULL, &err);
        }) as Box<dyn FnMut(JsValue)>);

        let tx_err = tx.clone();
        let on_err = Closure::wrap(Box::new(move |_ev: JsValue| {
            let err = js_error_from_object(tx_err.as_ref());
            let _ = reject.call1(&JsValue::NULL, &err);
        }) as Box<dyn FnMut(JsValue)>);

        tx.set_oncomplete(Some(on_complete.as_ref().unchecked_ref::<Function>()));
        tx.set_onabort(Some(on_abort.as_ref().unchecked_ref::<Function>()));
        tx.set_onerror(Some(on_err.as_ref().unchecked_ref::<Function>()));
        guard = Some(TxHandlerGuard {
            tx,
            _on_complete: on_complete,
            _on_abort: on_abort,
            _on_err: on_err,
        });
    });

    let res = JsFuture::from(promise).await;
    drop(guard);
    res.map(|_| ())
        .map_err(|e| StoreError::Database(format_js_value(&e)))
}

struct OpenHandlerGuard<'a> {
    request: &'a IdbOpenDbRequest,
    _on_upgrade: Closure<dyn FnMut(JsValue)>,
    _on_ok: Closure<dyn FnMut(JsValue)>,
    _on_err: Closure<dyn FnMut(JsValue)>,
    _on_blocked: Closure<dyn FnMut(JsValue)>,
}

impl Drop for OpenHandlerGuard<'_> {
    fn drop(&mut self) {
        self.request.set_onupgradeneeded(None);
        self.request.set_onsuccess(None);
        self.request.set_onerror(None);
        self.request.set_onblocked(None);
    }
}

async fn open_account_db(db_name: &str) -> StoreResult<IdbDatabase> {
    let factory = indexed_db_factory()?;
    let open_req = factory
        .open_with_u32(db_name, DB_VERSION)
        .map_err(|e| StoreError::Database(format_js_value(&e)))?;

    let mut guard: Option<OpenHandlerGuard<'_>> = None;

    let promise = Promise::new(&mut |resolve, reject| {
        let req_upgrade = open_req.clone();
        let on_upgrade = Closure::wrap(Box::new(move |_ev: JsValue| {
            if let Ok(val) = req_upgrade.result() {
                if let Ok(db) = val.dyn_into::<IdbDatabase>() {
                    let existing = db.object_store_names();
                    for &store_name in ALL_STORES {
                        if !existing.contains(store_name) {
                            let _ = db.create_object_store(store_name);
                        }
                    }
                }
            }
        }) as Box<dyn FnMut(JsValue)>);

        let req_ok = open_req.clone();
        let reject_ok = reject.clone();
        let on_ok = Closure::wrap(Box::new(move |_ev: JsValue| match req_ok.result() {
            Ok(val) => {
                let _ = resolve.call1(&JsValue::NULL, &val);
            }
            Err(err) => {
                let _ = reject_ok.call1(&JsValue::NULL, &err);
            }
        }) as Box<dyn FnMut(JsValue)>);

        let req_err = open_req.clone();
        let reject_err = reject.clone();
        let on_err = Closure::wrap(Box::new(move |_ev: JsValue| {
            let err = js_error_from_object(req_err.as_ref());
            let _ = reject_err.call1(&JsValue::NULL, &err);
        }) as Box<dyn FnMut(JsValue)>);

        let on_blocked = Closure::wrap(Box::new(move |_ev: JsValue| {
            let _ = reject.call1(
                &JsValue::NULL,
                &JsValue::from_str("IndexedDB open blocked by an older connection"),
            );
        }) as Box<dyn FnMut(JsValue)>);

        open_req.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref::<Function>()));
        open_req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref::<Function>()));
        open_req.set_onerror(Some(on_err.as_ref().unchecked_ref::<Function>()));
        open_req.set_onblocked(Some(on_blocked.as_ref().unchecked_ref::<Function>()));
        guard = Some(OpenHandlerGuard {
            request: &open_req,
            _on_upgrade: on_upgrade,
            _on_ok: on_ok,
            _on_err: on_err,
            _on_blocked: on_blocked,
        });
    });

    let val = JsFuture::from(promise)
        .await
        .map_err(|e| StoreError::Database(format_js_value(&e)))?;
    drop(guard);

    val.dyn_into::<IdbDatabase>()
        .map_err(|_| StoreError::Database("IndexedDB open did not return an IdbDatabase".to_string()))
}

/// Open an existing IndexedDB database without creating it or bumping its schema version.
///
/// Aborts `onupgradeneeded` immediately when the database does not exist so legacy probes
/// never leave empty databases behind.
async fn open_existing_readonly(db_name: &str) -> StoreResult<Option<IdbDatabase>> {
    let factory = indexed_db_factory()?;
    let open_req = factory
        .open(db_name)
        .map_err(|e| StoreError::Database(format_js_value(&e)))?;

    let cancelled = Rc::new(Cell::new(false));
    let mut guard: Option<OpenHandlerGuard<'_>> = None;

    let promise = Promise::new(&mut |resolve, reject| {
        let req_upgrade = open_req.clone();
        let cancelled_upgrade = Rc::clone(&cancelled);
        let on_upgrade = Closure::wrap(Box::new(move |_ev: JsValue| {
            cancelled_upgrade.set(true);
            if let Some(tx) = req_upgrade.transaction() {
                let _ = tx.abort();
            }
        }) as Box<dyn FnMut(JsValue)>);

        let req_ok = open_req.clone();
        let resolve_ok = resolve.clone();
        let reject_ok = reject.clone();
        let on_ok = Closure::wrap(Box::new(move |_ev: JsValue| match req_ok.result() {
            Ok(val) => {
                let _ = resolve_ok.call1(&JsValue::NULL, &val);
            }
            Err(err) => {
                let _ = reject_ok.call1(&JsValue::NULL, &err);
            }
        }) as Box<dyn FnMut(JsValue)>);

        let req_err = open_req.clone();
        let cancelled_err = Rc::clone(&cancelled);
        let reject_err = reject.clone();
        let on_err = Closure::wrap(Box::new(move |_ev: JsValue| {
            if cancelled_err.get() {
                let _ = resolve.call1(&JsValue::NULL, &JsValue::NULL);
            } else {
                let err = js_error_from_object(req_err.as_ref());
                let _ = reject_err.call1(&JsValue::NULL, &err);
            }
        }) as Box<dyn FnMut(JsValue)>);

        let on_blocked = Closure::wrap(Box::new(move |_ev: JsValue| {
            let _ = reject.call1(
                &JsValue::NULL,
                &JsValue::from_str("Legacy IndexedDB open blocked by another connection"),
            );
        }) as Box<dyn FnMut(JsValue)>);

        open_req.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref::<Function>()));
        open_req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref::<Function>()));
        open_req.set_onerror(Some(on_err.as_ref().unchecked_ref::<Function>()));
        open_req.set_onblocked(Some(on_blocked.as_ref().unchecked_ref::<Function>()));
        guard = Some(OpenHandlerGuard {
            request: &open_req,
            _on_upgrade: on_upgrade,
            _on_ok: on_ok,
            _on_err: on_err,
            _on_blocked: on_blocked,
        });
    });

    let val = JsFuture::from(promise)
        .await
        .map_err(|e| StoreError::Database(format_js_value(&e)))?;
    drop(guard);

    if val.is_null() || val.is_undefined() {
        return Ok(None);
    }
    let db = val
        .dyn_into::<IdbDatabase>()
        .map_err(|_| StoreError::Database("Expected IdbDatabase from legacy open".to_string()))?;
    Ok(Some(db))
}

fn legacy_e2ee_db_candidates(account_jid: &str) -> Vec<(String, bool)> {
    let sanitized: String = account_jid
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let v2 = format!("fluux-e2ee:v2:{account_jid}");
    let v1 = format!("fluux-e2ee-{sanitized}");
    if sanitized.contains('_') {
        vec![(v2, false), (v1, true)]
    } else {
        vec![(v1, false), (v2, false)]
    }
}

struct IdbCloseGuard(IdbDatabase);

impl Drop for IdbCloseGuard {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[derive(Default)]
struct MessageCacheState {
    loaded: bool,
    generation: u64,
    loading_promise: Option<Promise>,
    index: MessageIndex,
}

/// Browser / Web Worker IndexedDB implementation of [`AccountStore`].
///
/// Scoped to `yakyu-core:<account_jid>` so its object stores never collide with
/// legacy `fluux-e2ee-*` or `fluux-e2ee:v2:*` OpenPGP private-key databases.
/// Keeps the on-disk IndexedDB v1 format unchanged while maintaining a lazily
/// hydrated in-memory [`MessageIndex`] cache so message lookups, pagination, and
/// upserts never perform repeated O(M) full-store scans.
#[derive(Clone)]
pub struct IndexedDbAccountStore {
    account_jid: String,
    db_name: String,
    db: IdbDatabase,
    message_cache: Rc<RefCell<MessageCacheState>>,
}

impl std::fmt::Debug for IndexedDbAccountStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IndexedDbAccountStore")
            .field("account_jid", &self.account_jid)
            .field("db_name", &self.db_name)
            .finish()
    }
}

impl IndexedDbAccountStore {
    /// Open (or create) the account-scoped IndexedDB database `yakyu-core:<account_jid>`.
    pub async fn open(account_jid: impl Into<String>) -> StoreResult<Self> {
        let account_jid = account_jid.into().trim().to_ascii_lowercase();
        if account_jid.is_empty() {
            return Err(StoreError::InvalidArgument(
                "account JID must not be empty".to_string(),
            ));
        }
        let db_name = format!("yakyu-core:{account_jid}");
        let db = open_account_db(&db_name).await?;
        Ok(Self {
            account_jid,
            db_name,
            db,
            message_cache: Rc::new(RefCell::new(MessageCacheState::default())),
        })
    }

    /// Bare JID this store is scoped to.
    pub fn account_jid(&self) -> &str {
        &self.account_jid
    }

    /// Purge an already-existing account database `yakyu-core:<account_jid>` without creating a
    /// new empty database if none exists yet.
    pub async fn purge_existing(
        account_jid: &str,
        preserve_openpgp_keys: bool,
    ) -> StoreResult<bool> {
        let account_jid = account_jid.trim().to_ascii_lowercase();
        if account_jid.is_empty() {
            return Ok(false);
        }
        let db_name = format!("yakyu-core:{account_jid}");
        let Some(db) = open_existing_readonly(&db_name).await? else {
            return Ok(false);
        };
        let store = Self {
            account_jid,
            db_name,
            db: db.clone(),
            message_cache: Rc::new(RefCell::new(MessageCacheState::default())),
        };
        let _close_guard = IdbCloseGuard(db);
        store.purge_account_data(preserve_openpgp_keys).await?;
        Ok(true)
    }

    /// Underlying IndexedDB database name (`yakyu-core:<account_jid>`).
    pub fn db_name(&self) -> &str {
        &self.db_name
    }

    /// Close the underlying IndexedDB connection.
    pub fn close(&self) {
        self.db.close();
    }

    /// Ordered `(db_name, is_ambiguous)` candidates for legacy Fluux Web `fluux-e2ee` databases.
    /// When `is_ambiguous == true` (sanitized JID contains `_`), callers MUST verify exclusive
    /// self-certified `xmpp:<account_jid>` UID ownership before trusting or claiming key material.
    pub fn legacy_e2ee_db_candidates(&self) -> Vec<(String, bool)> {
        legacy_e2ee_db_candidates(&self.account_jid)
    }

    /// Read a raw byte slot from this account's unambiguous legacy `fluux-e2ee-*` /
    /// `fluux-e2ee:v2:*` IndexedDB database without creating or modifying it.
    /// Ambiguous (`_`-colliding) legacy databases are skipped here because callers must
    /// cryptographically verify exclusive UID ownership via `legacy_e2ee_db_candidates()`.
    pub async fn read_legacy_key_slot(&self, slot_key: &str) -> StoreResult<Option<Vec<u8>>> {
        for (legacy_name, is_ambiguous) in legacy_e2ee_db_candidates(&self.account_jid) {
            if is_ambiguous {
                continue;
            }
            if let Some(val) =
                Self::read_legacy_db_slot(&legacy_name, LEGACY_E2EE_STORE_NAME, slot_key).await?
            {
                return Ok(Some(val));
            }
        }
        Ok(None)
    }

    /// Read a raw `Uint8Array` slot from an arbitrary named legacy IndexedDB database
    /// without creating or mutating that database.
    pub async fn read_legacy_db_slot(
        db_name: &str,
        store_name: &str,
        slot_key: &str,
    ) -> StoreResult<Option<Vec<u8>>> {
        let Some(raw_db) = open_existing_readonly(db_name).await? else {
            return Ok(None);
        };
        let db = IdbCloseGuard(raw_db);
        if !db.0.object_store_names().contains(store_name) {
            return Ok(None);
        }
        let tx = db
            .0
            .transaction_with_str_and_mode(store_name, IdbTransactionMode::Readonly)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let store = tx
            .object_store(store_name)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let req = store
            .get(&JsValue::from_str(slot_key))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let val = await_request(&req).await?;
        if val.is_null() || val.is_undefined() {
            return Ok(None);
        }
        if let Ok(arr) = val.dyn_into::<Uint8Array>() {
            Ok(Some(arr.to_vec()))
        } else {
            Ok(None)
        }
    }

    fn tx_single(&self, store: &str, mode: IdbTransactionMode) -> StoreResult<IdbTransaction> {
        self.db
            .transaction_with_str_and_mode(store, mode)
            .map_err(|e| StoreError::Database(format_js_value(&e)))
    }

    fn tx_multi(&self, stores: &[&str], mode: IdbTransactionMode) -> StoreResult<IdbTransaction> {
        let arr = Array::new();
        for &s in stores {
            arr.push(&JsValue::from_str(s));
        }
        self.db
            .transaction_with_str_sequence_and_mode(arr.as_ref(), mode)
            .map_err(|e| StoreError::Database(format_js_value(&e)))
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        store_name: &str,
        key: &str,
    ) -> StoreResult<Option<T>> {
        let tx = self.tx_single(store_name, IdbTransactionMode::Readonly)?;
        let store = tx
            .object_store(store_name)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let req = store
            .get(&JsValue::from_str(key))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let val = await_request(&req).await?;
        if val.is_null() || val.is_undefined() {
            return Ok(None);
        }
        let text = val.as_string().ok_or_else(|| {
            StoreError::Database(format!(
                "expected JSON string in store '{store_name}' for key '{key}'"
            ))
        })?;
        Ok(Some(serde_json::from_str(&text)?))
    }

    async fn put_json<T: Serialize>(
        &self,
        store_name: &str,
        key: &str,
        value: &T,
    ) -> StoreResult<()> {
        let json = serde_json::to_string(value)?;
        let tx = self.tx_single(store_name, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(store_name)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        store
            .put_with_key(&JsValue::from_str(&json), &JsValue::from_str(key))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        await_transaction(&tx).await
    }

    async fn delete_key(&self, store_name: &str, key: &str) -> StoreResult<bool> {
        let tx = self.tx_single(store_name, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(store_name)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let req = store
            .get(&JsValue::from_str(key))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;

        let existed = Rc::new(Cell::new(false));
        let op_err: Rc<RefCell<Option<StoreError>>> = Rc::new(RefCell::new(None));

        let store_for_ok = store.clone();
        let req_for_ok = req.clone();
        let key_owned = key.to_owned();
        let existed_ok = Rc::clone(&existed);
        let err_ok = Rc::clone(&op_err);
        let on_ok = Closure::<dyn FnMut(JsValue)>::new(move |_ev: JsValue| {
            let result = match req_for_ok.result() {
                Ok(v) => v,
                Err(e) => {
                    *err_ok.borrow_mut() = Some(StoreError::Database(format_js_value(&e)));
                    return;
                }
            };
            if result.is_null() || result.is_undefined() {
                return;
            }
            existed_ok.set(true);
            if let Err(e) = store_for_ok.delete(&JsValue::from_str(&key_owned)) {
                *err_ok.borrow_mut() = Some(StoreError::Database(format_js_value(&e)));
            }
        });

        let req_for_err = req.clone();
        let err_fail = Rc::clone(&op_err);
        let on_err = Closure::<dyn FnMut(JsValue)>::new(move |_ev: JsValue| {
            let err_val = js_error_from_object(req_for_err.as_ref());
            *err_fail.borrow_mut() = Some(StoreError::Database(format_js_value(&err_val)));
        });

        req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref()));
        req.set_onerror(Some(on_err.as_ref().unchecked_ref()));
        let _guard = RequestHandlerGuard {
            request: req.clone(),
            _on_ok: on_ok,
            _on_err: on_err,
        };

        await_transaction(&tx).await?;
        if let Some(err) = op_err.borrow_mut().take() {
            return Err(err);
        }
        Ok(existed.get())
    }

    async fn key_exists(&self, store_name: &str, key: &str) -> StoreResult<bool> {
        let tx = self.tx_single(store_name, IdbTransactionMode::Readonly)?;
        let store = tx
            .object_store(store_name)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let req = store
            .get(&JsValue::from_str(key))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let val = await_request(&req).await?;
        Ok(!val.is_null() && !val.is_undefined())
    }

    async fn get_all_json<T: DeserializeOwned>(&self, store_name: &str) -> StoreResult<Vec<T>> {
        let tx = self.tx_single(store_name, IdbTransactionMode::Readonly)?;
        let store = tx
            .object_store(store_name)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let req = store
            .get_all()
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let val = await_request(&req).await?;
        let arr = val
            .dyn_into::<Array>()
            .map_err(|_| StoreError::Database(format!("getAll on '{store_name}' was not an Array")))?;
        let mut out = Vec::with_capacity(arr.length() as usize);
        for item in arr.iter() {
            if let Some(text) = item.as_string() {
                out.push(serde_json::from_str(&text)?);
            }
        }
        Ok(out)
    }

    async fn load_all_messages_from_idb(&self) -> StoreResult<Vec<(String, MessageRecord)>> {
        let tx = self.tx_single(STORE_MESSAGES, IdbTransactionMode::Readonly)?;
        let store = tx
            .object_store(STORE_MESSAGES)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let keys_req = store
            .get_all_keys()
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let vals_req = store
            .get_all()
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;

        let (keys_promise, _keys_guard) = request_promise(&keys_req);
        let (vals_promise, _vals_guard) = request_promise(&vals_req);

        let keys_arr: Array = JsFuture::from(keys_promise)
            .await
            .map_err(|e| StoreError::Database(format_js_value(&e)))?
            .dyn_into()
            .map_err(|_| {
                StoreError::Database(format!(
                    "getAllKeys on '{STORE_MESSAGES}' was not an Array"
                ))
            })?;
        let vals_arr: Array = JsFuture::from(vals_promise)
            .await
            .map_err(|e| StoreError::Database(format_js_value(&e)))?
            .dyn_into()
            .map_err(|_| {
                StoreError::Database(format!("getAll on '{STORE_MESSAGES}' was not an Array"))
            })?;

        let len = keys_arr.length().min(vals_arr.length());
        let mut out = Vec::with_capacity(len as usize);
        for idx in 0..len {
            let Some(raw_key) = keys_arr.get(idx).as_string() else {
                continue;
            };
            if let Some(text) = vals_arr.get(idx).as_string() {
                out.push((raw_key, serde_json::from_str(&text)?));
            }
            if idx > 0 && idx % 250 == 0 {
                let _ = JsFuture::from(Promise::resolve(&JsValue::UNDEFINED)).await;
            }
        }
        Ok(out)
    }

    /// Lazily hydrate the in-memory [`MessageIndex`] from `STORE_MESSAGES` at most once per
    /// store session, coalescing concurrent callers behind a single in-flight IndexedDB read.
    async fn ensure_messages_loaded(&self) -> StoreResult<()> {
        loop {
            let maybe_wait = {
                let state = self.message_cache.borrow();
                if state.loaded {
                    return Ok(());
                }
                state.loading_promise.clone()
            };
            if let Some(promise) = maybe_wait {
                let _ = JsFuture::from(promise).await;
                continue;
            }

            let mut resolve_slot: Option<Function> = None;
            let promise = Promise::new(&mut |resolve, _reject| {
                resolve_slot = Some(resolve);
            });
            let generation = {
                let mut state = self.message_cache.borrow_mut();
                state.loading_promise = Some(promise);
                state.generation
            };

            struct HydrationGuard {
                cache: Rc<RefCell<MessageCacheState>>,
                resolve: Option<Function>,
            }
            impl Drop for HydrationGuard {
                fn drop(&mut self) {
                    self.cache.borrow_mut().loading_promise = None;
                    if let Some(resolve) = self.resolve.take() {
                        let _ = resolve.call1(&JsValue::NULL, &JsValue::UNDEFINED);
                    }
                }
            }

            let _guard = HydrationGuard {
                cache: Rc::clone(&self.message_cache),
                resolve: resolve_slot,
            };

            let records = self.load_all_messages_from_idb().await?;
            {
                let mut state = self.message_cache.borrow_mut();
                if state.generation == generation {
                    state.index.clear();
                    for (raw_key, msg) in records {
                        state.index.insert_from_storage(raw_key, msg);
                    }
                    state.loaded = true;
                }
            }
            return Ok(());
        }
    }

    /// Atomically read-modify-put a single `ConversationRecord` synchronously inside
    /// `req.onsuccess` on one `Readwrite` IDBTransaction (avoiding Safari/WebKit
    /// `TransactionInactiveError` and preventing concurrent field clobbering).
    async fn modify_conversation_atomic(
        &self,
        jid: &str,
        mutate: impl FnOnce(&mut ConversationRecord) + 'static,
    ) -> StoreResult<bool> {
        let tx = self.tx_single(STORE_CONVERSATIONS, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(STORE_CONVERSATIONS)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let req = store
            .get(&JsValue::from_str(jid))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;

        let found = Rc::new(std::cell::Cell::new(false));
        let op_err: Rc<std::cell::RefCell<Option<StoreError>>> =
            Rc::new(std::cell::RefCell::new(None));
        let mutate_slot = Rc::new(std::cell::RefCell::new(Some(mutate)));

        let store_for_ok = store.clone();
        let req_for_ok = req.clone();
        let jid_owned = jid.to_owned();
        let found_ok = Rc::clone(&found);
        let err_ok = Rc::clone(&op_err);
        let mutate_ok = Rc::clone(&mutate_slot);
        let on_ok = Closure::<dyn FnMut(JsValue)>::new(move |_ev: JsValue| {
            let result = match req_for_ok.result() {
                Ok(v) => v,
                Err(e) => {
                    *err_ok.borrow_mut() = Some(StoreError::Database(format_js_value(&e)));
                    return;
                }
            };
            if result.is_null() || result.is_undefined() {
                return;
            }
            let Some(text) = result.as_string() else {
                *err_ok.borrow_mut() = Some(StoreError::Database(format!(
                    "expected JSON string in store '{STORE_CONVERSATIONS}' for key '{jid_owned}'"
                )));
                return;
            };
            let mut conv: ConversationRecord = match serde_json::from_str(&text) {
                Ok(c) => c,
                Err(e) => {
                    *err_ok.borrow_mut() = Some(StoreError::from(e));
                    return;
                }
            };
            if let Some(f) = mutate_ok.borrow_mut().take() {
                f(&mut conv);
            }
            let json = match serde_json::to_string(&conv) {
                Ok(j) => j,
                Err(e) => {
                    *err_ok.borrow_mut() = Some(StoreError::from(e));
                    return;
                }
            };
            if let Err(e) =
                store_for_ok.put_with_key(&JsValue::from_str(&json), &JsValue::from_str(&jid_owned))
            {
                *err_ok.borrow_mut() = Some(StoreError::Database(format_js_value(&e)));
                return;
            }
            found_ok.set(true);
        });

        let req_for_err = req.clone();
        let err_fail = Rc::clone(&op_err);
        let on_err = Closure::<dyn FnMut(JsValue)>::new(move |_ev: JsValue| {
            let err_val = js_error_from_object(req_for_err.as_ref());
            *err_fail.borrow_mut() = Some(StoreError::Database(format_js_value(&err_val)));
        });

        req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref()));
        req.set_onerror(Some(on_err.as_ref().unchecked_ref()));
        let _guard = RequestHandlerGuard {
            request: req.clone(),
            _on_ok: on_ok,
            _on_err: on_err,
        };

        await_transaction(&tx).await?;
        if let Some(err) = op_err.borrow_mut().take() {
            return Err(err);
        }
        Ok(found.get())
    }
}

#[async_trait(?Send)]
impl AccountStore for IndexedDbAccountStore {
    async fn get_account(&self) -> StoreResult<Option<AccountRecord>> {
        self.get_json(STORE_META, META_KEY_ACCOUNT).await
    }

    async fn put_account(&self, account: &AccountRecord) -> StoreResult<()> {
        self.put_json(STORE_META, META_KEY_ACCOUNT, account).await
    }

    async fn upsert_message(&self, msg: &MessageRecord) -> StoreResult<()> {
        self.ensure_messages_loaded().await?;
        let keys_to_delete = self.message_cache.borrow().index.plan_upsert_deletes(msg);

        let composite_key = encode_msg_key(&msg.conversation_jid, &msg.id);
        let json = serde_json::to_string(msg)?;
        let tx = self.tx_single(STORE_MESSAGES, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(STORE_MESSAGES)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        for old_key in keys_to_delete {
            store
                .delete(&JsValue::from_str(&old_key))
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        }
        store
            .put_with_key(
                &JsValue::from_str(&json),
                &JsValue::from_str(&composite_key),
            )
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        await_transaction(&tx).await?;
        self.message_cache
            .borrow_mut()
            .index
            .apply_upsert(msg.clone());
        Ok(())
    }

    async fn upsert_messages_batch(&self, messages: &[MessageRecord]) -> StoreResult<()> {
        if messages.is_empty() {
            return Ok(());
        }
        self.ensure_messages_loaded().await?;
        let (keys_to_delete, encoded) = {
            let cache = self.message_cache.borrow();
            let (deletes, winners) = cache.index.plan_upsert_batch(messages);
            let mut puts = Vec::with_capacity(winners.len());
            for (composite_key, msg) in winners {
                puts.push((composite_key, serde_json::to_string(msg)?));
            }
            (deletes, puts)
        };

        let tx = self.tx_single(STORE_MESSAGES, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(STORE_MESSAGES)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        for old_key in keys_to_delete {
            store
                .delete(&JsValue::from_str(&old_key))
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        }
        for (composite_key, json) in encoded {
            store
                .put_with_key(
                    &JsValue::from_str(&json),
                    &JsValue::from_str(&composite_key),
                )
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        }
        await_transaction(&tx).await?;
        {
            let mut cache = self.message_cache.borrow_mut();
            for msg in messages {
                cache.index.apply_upsert(msg.clone());
            }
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
        self.ensure_messages_loaded().await?;
        let cache = self.message_cache.borrow();
        if let Some(sid) = stanza_id.filter(|s| !s.is_empty()) {
            if let Some(m) = cache.index.get_message_by_stanza_id(conversation_jid, sid) {
                return Ok(Some(m));
            }
        }
        let oid_opt = origin_id.filter(|s| !s.is_empty());
        if let Some(oid) = oid_opt {
            if let Some(m) = cache.index.get_message_by_origin_id(conversation_jid, oid) {
                return Ok(Some(m));
            }
            if let Some(m) = cache.index.get_message_in_conversation(conversation_jid, oid) {
                return Ok(Some(m));
            }
        }
        if let Some(mid) = id.filter(|s| !s.is_empty()) {
            if oid_opt != Some(mid) {
                if let Some(m) = cache.index.get_message_in_conversation(conversation_jid, mid) {
                    return Ok(Some(m));
                }
                if let Some(m) = cache.index.get_message_by_origin_id(conversation_jid, mid) {
                    return Ok(Some(m));
                }
            }
        }
        Ok(None)
    }

    async fn get_message(&self, id: &str) -> StoreResult<Option<MessageRecord>> {
        self.ensure_messages_loaded().await?;
        Ok(self.message_cache.borrow().index.get_message(id))
    }

    async fn get_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        self.ensure_messages_loaded().await?;
        Ok(self
            .message_cache
            .borrow()
            .index
            .get_message_in_conversation(conversation_jid, id))
    }

    async fn get_message_by_stanza_id(
        &self,
        conversation_jid: &str,
        stanza_id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        self.ensure_messages_loaded().await?;
        Ok(self
            .message_cache
            .borrow()
            .index
            .get_message_by_stanza_id(conversation_jid, stanza_id))
    }

    async fn get_message_by_origin_id(
        &self,
        conversation_jid: &str,
        origin_id: &str,
    ) -> StoreResult<Option<MessageRecord>> {
        self.ensure_messages_loaded().await?;
        Ok(self
            .message_cache
            .borrow()
            .index
            .get_message_by_origin_id(conversation_jid, origin_id))
    }

    async fn list_messages(&self, query: &MessagePageQuery) -> StoreResult<Vec<MessageRecord>> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }
        self.ensure_messages_loaded().await?;
        Ok(self.message_cache.borrow().index.list_messages(query))
    }

    async fn list_recent_messages_per_conversation(
        &self,
        limit_per_conv: usize,
    ) -> StoreResult<BTreeMap<String, Vec<MessageRecord>>> {
        if limit_per_conv == 0 {
            return Ok(BTreeMap::new());
        }
        self.ensure_messages_loaded().await?;
        Ok(self
            .message_cache
            .borrow()
            .index
            .list_recent_messages_per_conversation(limit_per_conv))
    }

    async fn search_messages(
        &self,
        query_text: &str,
        conversation_jid: Option<&str>,
        limit: usize,
    ) -> StoreResult<Vec<MessageRecord>> {
        if limit == 0 || query_text.trim().is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_messages_loaded().await?;
        Ok(self
            .message_cache
            .borrow()
            .index
            .search_messages(query_text, conversation_jid, limit))
    }

    async fn mark_message_retracted(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool> {
        let Some(mut msg) = self.get_message_in_conversation(conversation_jid, id).await? else {
            return Ok(false);
        };
        msg.retracted = true;
        msg.body.clear();
        self.upsert_message(&msg).await?;
        Ok(true)
    }

    async fn update_message_body(
        &self,
        conversation_jid: &str,
        id: &str,
        new_body: &str,
        edited_at_ms: i64,
    ) -> StoreResult<bool> {
        let Some(mut msg) = self.get_message_in_conversation(conversation_jid, id).await? else {
            return Ok(false);
        };
        msg.body = new_body.to_string();
        msg.edited_at_ms = Some(edited_at_ms);
        self.upsert_message(&msg).await?;
        Ok(true)
    }

    async fn set_message_reactions(
        &self,
        conversation_jid: &str,
        id: &str,
        reactions: &[ReactionRecord],
    ) -> StoreResult<bool> {
        let Some(mut msg) = self.get_message_in_conversation(conversation_jid, id).await? else {
            return Ok(false);
        };
        msg.reactions = reactions.to_vec();
        self.upsert_message(&msg).await?;
        Ok(true)
    }

    async fn set_delivery_state(
        &self,
        conversation_jid: &str,
        id: &str,
        state: DeliveryState,
    ) -> StoreResult<bool> {
        let Some(mut msg) = self.get_message_in_conversation(conversation_jid, id).await? else {
            return Ok(false);
        };
        msg.delivery_state = state;
        self.upsert_message(&msg).await?;
        Ok(true)
    }

    async fn delete_message(&self, conversation_jid: &str, id: &str) -> StoreResult<bool> {
        self.delete_message_in_conversation(conversation_jid, id).await
    }

    async fn delete_message_in_conversation(
        &self,
        conversation_jid: &str,
        id: &str,
    ) -> StoreResult<bool> {
        self.ensure_messages_loaded().await?;
        let keys_to_delete = self
            .message_cache
            .borrow()
            .index
            .plan_delete_message(conversation_jid, id);
        if keys_to_delete.is_empty() {
            return Ok(false);
        }
        let tx = self.tx_single(STORE_MESSAGES, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(STORE_MESSAGES)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        for key in keys_to_delete {
            store
                .delete(&JsValue::from_str(&key))
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        }
        await_transaction(&tx).await?;
        self.message_cache
            .borrow_mut()
            .index
            .remove_in_conversation(conversation_jid, id);
        Ok(true)
    }

    async fn list_pending_openpgp_messages(
        &self,
        conversation_jid: Option<&str>,
    ) -> StoreResult<Vec<MessageRecord>> {
        self.ensure_messages_loaded().await?;
        Ok(self
            .message_cache
            .borrow()
            .index
            .list_pending_openpgp_messages(conversation_jid))
    }

    async fn upsert_conversation(&self, conv: &ConversationRecord) -> StoreResult<()> {
        self.put_json(STORE_CONVERSATIONS, &conv.jid, conv).await
    }

    async fn get_conversation(&self, jid: &str) -> StoreResult<Option<ConversationRecord>> {
        self.get_json(STORE_CONVERSATIONS, jid).await
    }

    async fn list_conversations(&self) -> StoreResult<Vec<ConversationRecord>> {
        let mut convs: Vec<ConversationRecord> = self.get_all_json(STORE_CONVERSATIONS).await?;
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
        self.modify_conversation_atomic(jid, move |conv| {
            conv.unread_count = unread_count;
            conv.mention_count = mention_count;
        })
        .await
    }

    async fn set_conversation_draft(
        &self,
        jid: &str,
        draft_text: Option<&str>,
    ) -> StoreResult<bool> {
        let draft_owned = draft_text.map(str::to_owned);
        self.modify_conversation_atomic(jid, move |conv| {
            conv.draft_text = draft_owned;
        })
        .await
    }

    async fn delete_conversation(&self, jid: &str) -> StoreResult<bool> {
        self.ensure_messages_loaded().await?;
        let existed = self.key_exists(STORE_CONVERSATIONS, jid).await?;
        let msg_keys = self
            .message_cache
            .borrow()
            .index
            .plan_delete_conversation_keys(jid);

        let tx = self.tx_multi(
            &[
                STORE_CONVERSATIONS,
                STORE_MESSAGES,
                STORE_READ_MARKERS,
                STORE_MAM_CURSORS,
            ],
            IdbTransactionMode::Readwrite,
        )?;
        let conv_store = tx
            .object_store(STORE_CONVERSATIONS)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let msg_store = tx
            .object_store(STORE_MESSAGES)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let rm_store = tx
            .object_store(STORE_READ_MARKERS)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let mam_store = tx
            .object_store(STORE_MAM_CURSORS)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;

        conv_store
            .delete(&JsValue::from_str(jid))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        rm_store
            .delete(&JsValue::from_str(jid))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        mam_store
            .delete(&JsValue::from_str(jid))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        for msg_key in msg_keys {
            msg_store
                .delete(&JsValue::from_str(&msg_key))
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        }
        await_transaction(&tx).await?;
        self.message_cache
            .borrow_mut()
            .index
            .remove_conversation(jid);
        Ok(existed)
    }

    async fn replace_roster(&self, entries: &[RosterEntry]) -> StoreResult<()> {
        let mut encoded = Vec::with_capacity(entries.len());
        for entry in entries {
            encoded.push((entry.jid.clone(), serde_json::to_string(entry)?));
        }
        let tx = self.tx_single(STORE_ROSTER, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(STORE_ROSTER)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        store
            .clear()
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        for (jid, json) in encoded {
            store
                .put_with_key(&JsValue::from_str(&json), &JsValue::from_str(&jid))
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        }
        await_transaction(&tx).await
    }

    async fn upsert_roster_entry(&self, entry: &RosterEntry) -> StoreResult<()> {
        self.put_json(STORE_ROSTER, &entry.jid, entry).await
    }

    async fn remove_roster_entry(&self, jid: &str) -> StoreResult<bool> {
        self.delete_key(STORE_ROSTER, jid).await
    }

    async fn list_roster(&self) -> StoreResult<Vec<RosterEntry>> {
        let mut entries: Vec<RosterEntry> = self.get_all_json(STORE_ROSTER).await?;
        entries.sort_by(|a, b| a.jid.cmp(&b.jid));
        Ok(entries)
    }

    async fn upsert_bookmark(&self, bookmark: &MucBookmarkRecord) -> StoreResult<()> {
        self.put_json(STORE_BOOKMARKS, &bookmark.room_jid, bookmark)
            .await
    }

    async fn remove_bookmark(&self, room_jid: &str) -> StoreResult<bool> {
        self.delete_key(STORE_BOOKMARKS, room_jid).await
    }

    async fn list_bookmarks(&self) -> StoreResult<Vec<MucBookmarkRecord>> {
        let mut bookmarks: Vec<MucBookmarkRecord> = self.get_all_json(STORE_BOOKMARKS).await?;
        bookmarks.sort_by(|a, b| a.room_jid.cmp(&b.room_jid));
        Ok(bookmarks)
    }

    async fn set_blocked_jids(&self, jids: &[String]) -> StoreResult<()> {
        let sorted: Vec<String> = jids
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.put_json(STORE_META, META_KEY_BLOCKED_JIDS, &sorted)
            .await
    }

    async fn list_blocked_jids(&self) -> StoreResult<Vec<String>> {
        Ok(self
            .get_json::<Vec<String>>(STORE_META, META_KEY_BLOCKED_JIDS)
            .await?
            .unwrap_or_default())
    }

    async fn replace_peer_certs(
        &self,
        peer_jid: &str,
        certs: &[PeerCertCacheRecord],
    ) -> StoreResult<()> {
        if certs.is_empty() {
            let _ = self.delete_key(STORE_PEER_CERTS, peer_jid).await?;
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
        self.put_json(STORE_PEER_CERTS, peer_jid, &list).await
    }

    async fn get_peer_certs(&self, peer_jid: &str) -> StoreResult<Vec<PeerCertCacheRecord>> {
        Ok(self
            .get_json::<Vec<PeerCertCacheRecord>>(STORE_PEER_CERTS, peer_jid)
            .await?
            .unwrap_or_default())
    }

    async fn list_all_peer_certs(&self) -> StoreResult<Vec<PeerCertCacheRecord>> {
        let lists: Vec<Vec<PeerCertCacheRecord>> = self.get_all_json(STORE_PEER_CERTS).await?;
        let mut all: Vec<PeerCertCacheRecord> = lists.into_iter().flatten().collect();
        all.sort_by(|a, b| {
            a.peer_jid
                .cmp(&b.peer_jid)
                .then_with(|| b.is_active.cmp(&a.is_active))
                .then_with(|| a.fingerprint.cmp(&b.fingerprint))
        });
        Ok(all)
    }

    async fn get_kv(&self, namespace: &str, key: &str) -> StoreResult<Option<Vec<u8>>> {
        let encoded = encode_kv_key(namespace, key);
        let tx = self.tx_single(STORE_KV, IdbTransactionMode::Readonly)?;
        let store = tx
            .object_store(STORE_KV)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let req = store
            .get(&JsValue::from_str(&encoded))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let val = await_request(&req).await?;
        if val.is_null() || val.is_undefined() {
            return Ok(None);
        }
        let arr = val
            .dyn_into::<Uint8Array>()
            .map_err(|_| StoreError::Database("KV record is not a Uint8Array".to_string()))?;
        Ok(Some(arr.to_vec()))
    }

    async fn get_kv_many(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> StoreResult<Vec<(String, Vec<u8>)>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let unique_keys: Vec<String> = keys
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let tx = self.tx_single(STORE_KV, IdbTransactionMode::Readonly)?;
        let store = tx
            .object_store(STORE_KV)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let mut reqs: Vec<(String, IdbRequest)> = Vec::with_capacity(unique_keys.len());
        for key in unique_keys {
            let encoded = encode_kv_key(namespace, &key);
            let req = store
                .get(&JsValue::from_str(&encoded))
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
            reqs.push((key, req));
        }
        let pending: Vec<(&str, Promise, RequestHandlerGuard)> = reqs
            .iter()
            .map(|(k, req)| {
                let (promise, guard) = request_promise(req);
                (k.as_str(), promise, guard)
            })
            .collect();
        let mut out = Vec::new();
        for (key, promise, _guard) in pending {
            let val = JsFuture::from(promise)
                .await
                .map_err(|e| StoreError::Database(format_js_value(&e)))?;
            if val.is_null() || val.is_undefined() {
                continue;
            }
            let arr = val
                .dyn_into::<Uint8Array>()
                .map_err(|_| StoreError::Database("KV record is not a Uint8Array".to_string()))?;
            out.push((key.to_owned(), arr.to_vec()));
        }
        Ok(out)
    }

    async fn put_kv(&self, namespace: &str, key: &str, value: &[u8]) -> StoreResult<()> {
        let encoded = encode_kv_key(namespace, key);
        let bytes = Uint8Array::from(value);
        let tx = self.tx_single(STORE_KV, IdbTransactionMode::Readwrite)?;
        let store = tx
            .object_store(STORE_KV)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        store
            .put_with_key(bytes.as_ref(), &JsValue::from_str(&encoded))
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        await_transaction(&tx).await
    }

    async fn delete_kv(&self, namespace: &str, key: &str) -> StoreResult<bool> {
        let encoded = encode_kv_key(namespace, key);
        self.delete_key(STORE_KV, &encoded).await
    }

    async fn list_kv_prefix(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> StoreResult<Vec<(String, Vec<u8>)>> {
        let ns_prefix = encode_kv_key(namespace, "");
        let full_prefix = encode_kv_key(namespace, prefix);
        let lower = JsValue::from_str(&full_prefix);
        let range = match utf16_prefix_upper_bound(&full_prefix) {
            Some(upper) => IdbKeyRange::bound_with_lower_open_and_upper_open(
                &lower,
                &JsValue::from_str(&upper),
                false,
                true,
            ),
            None => IdbKeyRange::lower_bound(&lower),
        }
        .map_err(|e| StoreError::Database(format_js_value(&e)))?;

        let tx = self.tx_single(STORE_KV, IdbTransactionMode::Readonly)?;
        let store = tx
            .object_store(STORE_KV)
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let keys_req = store
            .get_all_keys_with_key(range.as_ref())
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;
        let vals_req = store
            .get_all_with_key(range.as_ref())
            .map_err(|e| StoreError::Database(format_js_value(&e)))?;

        let (keys_promise, _keys_guard) = request_promise(&keys_req);
        let (vals_promise, _vals_guard) = request_promise(&vals_req);

        let keys_arr: Array = JsFuture::from(keys_promise)
            .await
            .map_err(|e| StoreError::Database(format_js_value(&e)))?
            .dyn_into()
            .map_err(|_| StoreError::Database("KV getAllKeys did not return Array".to_string()))?;
        let vals_arr: Array = JsFuture::from(vals_promise)
            .await
            .map_err(|e| StoreError::Database(format_js_value(&e)))?
            .dyn_into()
            .map_err(|_| StoreError::Database("KV getAll did not return Array".to_string()))?;

        let len = keys_arr.length().min(vals_arr.length());
        let mut results = Vec::new();
        for idx in 0..len {
            let Some(raw_key) = keys_arr.get(idx).as_string() else {
                continue;
            };
            if raw_key.starts_with(&full_prefix) {
                let logical_key = raw_key[ns_prefix.len()..].to_string();
                let bytes = vals_arr
                    .get(idx)
                    .dyn_into::<Uint8Array>()
                    .map_err(|_| {
                        StoreError::Database("KV record value is not a Uint8Array".to_string())
                    })?
                    .to_vec();
                results.push((logical_key, bytes));
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(results)
    }

    async fn get_sm_resume(&self) -> StoreResult<Option<SmResumeRecord>> {
        self.get_json(STORE_META, META_KEY_SM_RESUME).await
    }

    async fn put_sm_resume(&self, record: &SmResumeRecord) -> StoreResult<()> {
        self.put_json(STORE_META, META_KEY_SM_RESUME, record).await
    }

    async fn clear_sm_resume(&self) -> StoreResult<()> {
        let _ = self.delete_key(STORE_META, META_KEY_SM_RESUME).await?;
        Ok(())
    }

    async fn get_mam_cursor(&self, archive_jid: &str) -> StoreResult<Option<MamCursorRecord>> {
        self.get_json(STORE_MAM_CURSORS, archive_jid).await
    }

    async fn put_mam_cursor(&self, cursor: &MamCursorRecord) -> StoreResult<()> {
        self.put_json(STORE_MAM_CURSORS, &cursor.archive_jid, cursor)
            .await
    }

    async fn get_read_marker(
        &self,
        conversation_jid: &str,
    ) -> StoreResult<Option<ReadMarkerRecord>> {
        self.get_json(STORE_READ_MARKERS, conversation_jid).await
    }

    async fn list_read_markers(&self) -> StoreResult<Vec<ReadMarkerRecord>> {
        let mut markers: Vec<ReadMarkerRecord> = self.get_all_json(STORE_READ_MARKERS).await?;
        markers.sort_by(|a, b| a.conversation_jid.cmp(&b.conversation_jid));
        Ok(markers)
    }

    async fn put_read_marker(&self, marker: &ReadMarkerRecord) -> StoreResult<()> {
        self.put_json(STORE_READ_MARKERS, &marker.conversation_jid, marker)
            .await
    }

    async fn purge_account_data(&self, preserve_openpgp_keys: bool) -> StoreResult<()> {
        let tx = self.tx_multi(ALL_STORES, IdbTransactionMode::Readwrite)?;
        let op_err: Rc<std::cell::RefCell<Option<StoreError>>> =
            Rc::new(std::cell::RefCell::new(None));
        let mut _kv_guard: Option<RequestHandlerGuard> = None;

        for &store_name in ALL_STORES {
            if store_name == STORE_KV {
                let kv_store = tx
                    .object_store(STORE_KV)
                    .map_err(|e| StoreError::Database(format_js_value(&e)))?;
                if preserve_openpgp_keys {
                    // Run `getAllKeys` + `delete` synchronously inside the SAME `ALL_STORES`
                    // `Readwrite` transaction so concurrent KV writes cannot survive purge.
                    let preserved_prefix = encode_kv_key(KV_NS_OPENPGP_KEYS, "");
                    let req = kv_store
                        .get_all_keys()
                        .map_err(|e| StoreError::Database(format_js_value(&e)))?;
                    let kv_for_ok = kv_store.clone();
                    let req_for_ok = req.clone();
                    let err_ok = Rc::clone(&op_err);
                    let on_ok = Closure::<dyn FnMut(JsValue)>::new(move |_ev: JsValue| {
                        let result = match req_for_ok.result() {
                            Ok(v) => v,
                            Err(e) => {
                                *err_ok.borrow_mut() =
                                    Some(StoreError::Database(format_js_value(&e)));
                                return;
                            }
                        };
                        let Ok(arr) = result.dyn_into::<Array>() else {
                            *err_ok.borrow_mut() = Some(StoreError::Database(
                                "KV getAllKeys did not return Array".to_string(),
                            ));
                            return;
                        };
                        for item in arr.iter() {
                            if let Some(key) = item.as_string() {
                                if !key.starts_with(&preserved_prefix) {
                                    if let Err(e) = kv_for_ok.delete(&JsValue::from_str(&key)) {
                                        *err_ok.borrow_mut() =
                                            Some(StoreError::Database(format_js_value(&e)));
                                        return;
                                    }
                                }
                            }
                        }
                    });
                    let req_for_err = req.clone();
                    let err_fail = Rc::clone(&op_err);
                    let on_err = Closure::<dyn FnMut(JsValue)>::new(move |_ev: JsValue| {
                        let err_val = js_error_from_object(req_for_err.as_ref());
                        *err_fail.borrow_mut() =
                            Some(StoreError::Database(format_js_value(&err_val)));
                    });
                    req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref()));
                    req.set_onerror(Some(on_err.as_ref().unchecked_ref()));
                    _kv_guard = Some(RequestHandlerGuard {
                        request: req,
                        _on_ok: on_ok,
                        _on_err: on_err,
                    });
                } else {
                    kv_store
                        .clear()
                        .map_err(|e| StoreError::Database(format_js_value(&e)))?;
                }
            } else {
                let store = tx
                    .object_store(store_name)
                    .map_err(|e| StoreError::Database(format_js_value(&e)))?;
                store
                    .clear()
                    .map_err(|e| StoreError::Database(format_js_value(&e)))?;
            }
        }

        let tx_res = await_transaction(&tx).await;
        drop(_kv_guard);
        tx_res?;
        if let Some(err) = op_err.borrow_mut().take() {
            return Err(err);
        }
        {
            let mut state = self.message_cache.borrow_mut();
            state.generation = state.generation.wrapping_add(1);
            state.index.clear();
            state.loaded = true;
        }
        Ok(())
    }
}

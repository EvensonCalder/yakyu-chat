// @scope.file yakyu_store.lib
// @hash sha256:aede39990b728849
// @implements spec.yakyu_store sha256:e25968e7b4e788e9
// @ref default yakyu_store.error sha256:45c5a5a61607aa94
// @ref default yakyu_store.models sha256:648a6c07a2cb5abd
// @ref default yakyu_store.traits sha256:fa499829691f5920
// @ref default yakyu_store.memory sha256:ee722ceb4c5ac4d3
// @ref default yakyu_store.sqlite sha256:3c30c1c38a51f2a8
// @ref default yakyu_store.message_index sha256:f32fd978e0bc73bb
// @ref default yakyu_store.indexeddb sha256:bf8e003ccdb6ce5a
// Public API root for `yakyu-store`, exposing unified per-account async persistence models, trait contracts, in-memory store, native SQLite WAL+FTS5 backend, and WASM IndexedDB backend.

pub mod error;
pub mod memory;
pub mod models;
pub mod traits;

#[cfg(not(target_arch = "wasm32"))]
pub mod sqlite;

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) mod message_index;

#[cfg(target_arch = "wasm32")]
pub mod indexeddb;

pub use error::{StoreError, StoreResult};
pub use memory::InMemoryAccountStore;
pub use models::{
    AccountRecord, AttachmentRecord, ConversationKind, ConversationRecord, DeliveryState,
    ForwardedCopyRecord, LinkPreviewRecord, MamCursorRecord, MessageExtras, MessagePageQuery,
    MessageRecord, MessageReferenceRecord, MessageSecurity, MessageTrust, MucBookmarkRecord,
    PeerCertCacheRecord, ReactionRecord, ReadMarkerRecord, RosterEntry, RosterSubscription,
    SmResumeRecord,
};
pub use traits::{AccountStore, StoreThreadSafety, KV_NS_OPENPGP_KEYS, KV_NS_OPENPGP_TRUST};

#[cfg(not(target_arch = "wasm32"))]
pub use sqlite::{sanitize_jid_filename, SqliteAccountStore};

#[cfg(target_arch = "wasm32")]
pub use indexeddb::IndexedDbAccountStore;

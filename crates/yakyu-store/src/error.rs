// @scope.file yakyu_store.error
// @hash sha256:45c5a5a61607aa94
// Structured error types shared across all `yakyu-store` persistence backends (in-memory, SQLite, and IndexedDB).

use thiserror::Error;

/// Unified error type returned by all [`crate::traits::AccountStore`] operations.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Filesystem or OS-level I/O failure.
    #[error("store I/O error: {0}")]
    Io(String),

    /// Backend database error (SQLite or browser IndexedDB).
    #[error("database error: {0}")]
    Database(String),

    /// JSON serialization or deserialization failure for stored records.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Caller supplied an invalid JID, empty identifier, or malformed query parameter.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Requested record was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Database schema migration failed or encountered an unsupported schema version.
    #[error("schema migration error: {0}")]
    Migration(String),

    /// Internal concurrency or task-scheduling failure.
    #[error("internal store error: {0}")]
    Internal(String),
}

/// Convenience result alias for [`StoreError`].
pub type StoreResult<T> = Result<T, StoreError>;

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Database(err.to_string())
    }
}

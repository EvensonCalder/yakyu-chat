// @scope.file yakyu_core.error
// @hash sha256:9e4fb8da1c8a73d8
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_store.error sha256:45c5a5a61607aa94
// @ref default yakyu_openpgp.signcrypt sha256:22afc51d402008d0
// @ref default yakyu_openpgp.media sha256:bc6ba9eab0a336af
// Structured error types and machine-readable error codes shared across the yakyu-core runtime, E2EE engine, XMPP session driver, and CLI export subsystem.

use thiserror::Error;

/// Unified error type returned by all `yakyu-core` runtime and session operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Underlying XMPP protocol or transport failure.
    #[error("XMPP error: {0}")]
    Xmpp(#[from] yakyu_xmpp::XmppError),

    /// Underlying persistence (`AccountStore`) failure.
    #[error("store error: {0}")]
    Store(#[from] yakyu_store::StoreError),

    /// OpenPGP cryptography, key-management, signcrypt, or backup failure.
    #[error("OpenPGP error: {0}")]
    OpenPgp(String),

    /// Requested account JID is not registered in the runtime.
    #[error("account not found: {0}")]
    AccountNotFound(String),

    /// Operation requires an active XMPP connection for this account.
    #[error("account is not connected: {0}")]
    NotConnected(String),

    /// Caller supplied a malformed JID, missing parameter, or invalid command payload.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    /// Encryption was requested or enforced by policy, but cannot be satisfied.
    #[error("encryption required: {0}")]
    EncryptionRequired(String),

    /// Peer has no trusted/usable OpenPGP key (e.g., all keys distrusted or held awaiting decision).
    #[error("untrusted peer {peer_jid}: {reason}")]
    UntrustedPeer { peer_jid: String, reason: String },

    /// Post-quantum anti-downgrade guard refused silent fallback to a classical key for a PQC-pinned peer.
    #[error("post-quantum downgrade blocked for {peer_jid} (pinned since {pinned_since})")]
    PqcDowngradeBlocked {
        peer_jid: String,
        pinned_since: String,
    },

    /// Plaintext history export error (native CLI only).
    #[error("export error: {0}")]
    Export(String),

    /// Unexpected internal runtime or serialization failure.
    #[error("internal core error: {0}")]
    Internal(String),
}

/// Convenience result alias for [`CoreError`].
pub type CoreResult<T> = Result<T, CoreError>;

impl CoreError {
    /// Stable machine-readable error code exposed over the JSON bridge (`CoreEvent::Error`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::Xmpp(_) => "xmpp_error",
            Self::Store(_) => "store_error",
            Self::OpenPgp(_) => "openpgp_error",
            Self::AccountNotFound(_) => "account_not_found",
            Self::NotConnected(_) => "not_connected",
            Self::InvalidArgument(_) => "invalid_argument",
            Self::EncryptionRequired(_) => "encryption_required",
            Self::UntrustedPeer { .. } => "untrusted_peer",
            Self::PqcDowngradeBlocked { .. } => "pqc_downgrade_blocked",
            Self::Export(_) => "export_error",
            Self::Internal(_) => "internal_error",
        }
    }
    /// Return the server reason if this error is a permanent SASL authentication refusal.
    pub fn auth_refused_reason(&self) -> Option<&str> {
        match self {
            Self::Xmpp(yakyu_xmpp::XmppError::AuthRefused(reason)) => Some(reason.as_str()),
            _ => None,
        }
    }

    /// Whether this error is a non-retryable FAST server proof failure, minimum TLS policy
    /// refusal, or certificate pinning/identity refusal that must stop auto-reconnect immediately.
    pub fn is_fatal_security_error(&self) -> bool {
        match self {
            Self::Xmpp(
                yakyu_xmpp::XmppError::FastServerProofFailed(_)
                | yakyu_xmpp::XmppError::ConnectionPolicy(_),
            ) => true,
            Self::Xmpp(yakyu_xmpp::XmppError::Tls(msg)) => {
                msg.contains("tls-error: certificate-untrusted")
                    || msg.contains("tls-error: certificate-changed")
                    || msg.contains("tls-error: certificate-retry-leaf")
                    || msg.contains("tls-error: certificate-expired")
                    || msg.contains("tls-error: certificate-name-mismatch")
            }
            _ => false,
        }
    }
}

impl From<anyhow::Error> for CoreError {
    fn from(err: anyhow::Error) -> Self {
        Self::OpenPgp(format!("{err:#}"))
    }
}

impl From<yakyu_openpgp::SigncryptError> for CoreError {
    fn from(err: yakyu_openpgp::SigncryptError) -> Self {
        Self::OpenPgp(err.to_string())
    }
}

impl From<yakyu_openpgp::MediaCryptoError> for CoreError {
    fn from(err: yakyu_openpgp::MediaCryptoError) -> Self {
        Self::OpenPgp(err.to_string())
    }
}

impl From<serde_json::Error> for CoreError {
    fn from(err: serde_json::Error) -> Self {
        Self::Internal(format!("JSON serialization error: {err}"))
    }
}

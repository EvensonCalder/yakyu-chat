// @scope.file yakyu_xmpp.error
// @hash sha256:7ec7e93d2ecd27e8
// Define structured error types for transport, XML framing, SASL authentication, TLS, stream errors, and XMPP stanza errors across native and WASM targets.

use thiserror::Error;

/// Unified result alias for `yakyu-xmpp` operations.
pub type Result<T> = std::result::Result<T, XmppError>;

/// Parsed RFC 6120 stanza error (`<error type='...'><condition xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StanzaErrorInfo {
    pub error_type: String,
    pub condition: String,
    pub text: Option<String>,
}

impl std::fmt::Display for StanzaErrorInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.text {
            Some(t) if !t.is_empty() => {
                write!(f, "stanza error ({}/{}): {}", self.error_type, self.condition, t)
            }
            _ => write!(f, "stanza error ({}/{})", self.error_type, self.condition),
        }
    }
}

/// Errors produced by the XMPP protocol engine and transports.
#[derive(Debug, Error)]
pub enum XmppError {
    #[error("transport error: {0}")]
    Transport(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("XML framing/parsing error: {0}")]
    Xml(String),

    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("authentication refused by server: {0}")]
    AuthRefused(String),

    #[error("FAST server proof verification failed: {0}")]
    FastServerProofFailed(String),

    #[error("connection security policy refused connection: {0}")]
    ConnectionPolicy(String),

    #[error("XMPP stream error ({condition}): {text:?}")]
    StreamError {
        condition: String,
        text: Option<String>,
    },

    #[error("{0}")]
    StanzaError(StanzaErrorInfo),

    #[error("operation timed out: {0}")]
    Timeout(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("disconnected: {0}")]
    Disconnected(String),

    #[error("invalid JID: {0}")]
    InvalidJid(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),
}

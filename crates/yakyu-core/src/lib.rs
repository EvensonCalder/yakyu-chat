// @scope.file yakyu_core.lib
// @hash sha256:e8dcb231749dfbdb
// @implements spec.yakyu_core sha256:e199bb86b9114170
// @ref default yakyu_core.error sha256:9e4fb8da1c8a73d8
// @ref default yakyu_core.protocol sha256:d6e143b43f1a13a6
// @ref default yakyu_core.e2ee sha256:33d599a9f519f583
// @ref default yakyu_core.session sha256:1373f37626796b03
// @ref default yakyu_core.runtime sha256:3bc9d7a087455320
// @ref default yakyu_core.export sha256:9c9643b8acbe27c0
// Crate root for `yakyu-core`, re-exporting the unified multi-account XMPP + post-quantum OpenPGP client runtime, bridge protocol, pluggable E2EE layer, session driver, and native-only CLI plaintext history exporter.

pub mod e2ee;
pub mod error;
#[cfg(not(target_arch = "wasm32"))]
pub mod export;
pub mod protocol;
pub mod runtime;
pub mod session;

use chrono::{DateTime, Utc};

pub use e2ee::{
    DecryptedPayload, DecryptMessageRequest, E2eeProvider, E2eeProviderStatus, EncryptedPayload,
    EncryptMessageRequest, OpenPgpProvider, RestoreBackupResult, VerificationSyncOutcome,
};
pub use error::{CoreError, CoreResult};
#[cfg(not(target_arch = "wasm32"))]
pub use export::{
    export_messages_to_file, export_messages_to_file_with_fetcher, export_messages_to_string,
    export_messages_to_string_with_fetcher, sanitize_attachment_filename, AttachmentFetcher,
    ExportFilter, ExportFormat, ExportSummary, ExportedAttachment, ReqwestAttachmentFetcher,
    DEFAULT_MAX_ATTACHMENT_BYTES,
};
pub use protocol::{
    AccountConfig, AccountSnapshot, AccountTransportMode, BackupDestination, BackupSource,
    ConnectionSecurityReport, ConnectionStatus, ContactResourcePresence, ConversationSummary,
    CoreCommand, CoreEvent, MucInvitationRecord, MucOccupant, NotificationPayload,
    OpenPgpAccountStatus, OwnKeyConflictInfo, PeerKeySummary, SavedMessageItem, TlsAlgorithmInfo,
    TlsObsoleteWarning, TrustAction, UiSnapshot, UploadFileResult,
};
pub use runtime::YakyuRuntime;
pub use session::{
    build_account_snapshot_from_store, get_cached_avatars_from_store, prepare_upload_payload,
    AccountSession, AccountSnapshotMeta, EventBus, EventSubscription, PreparedUploadPayload,
    SequencedEventSubscription, KV_NS_AVATAR_CACHE,
};
#[cfg(not(target_arch = "wasm32"))]
pub use session::complete_native_upload_put;
pub use yakyu_store::ConversationKind;
#[cfg(not(target_arch = "wasm32"))]
pub use yakyu_xmpp::transport_native::{
    prewarm_native_root_certs, NativeTcpTransport, NativeTransportConfig,
};
#[cfg(not(target_arch = "wasm32"))]
pub use yakyu_xmpp::trust;

/// Portable UTC wall clock safe on both Native and `wasm32-unknown-unknown`.
pub(crate) fn now_utc() -> DateTime<Utc> {
    DateTime::<Utc>::from(yakyu_openpgp::now_system_time())
}

/// Portable Unix epoch milliseconds safe on both Native and `wasm32-unknown-unknown`.
pub(crate) fn now_ms() -> i64 {
    now_utc().timestamp_millis()
}

/// Canonical lowercase bare JID (`local@domain` or `domain`) stripped of resource and whitespace.
pub fn canonical_bare_jid(jid: &str) -> String {
    jid.split('/')
        .next()
        .unwrap_or(jid)
        .trim()
        .to_ascii_lowercase()
}

/// Convert a validated XML attribute name into `minidom::rxml::NcName`.
#[inline]
pub(crate) fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName")
}

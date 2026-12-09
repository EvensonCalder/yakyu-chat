// @scope.file yakyu_xmpp.lib
// @hash sha256:775be4526a8b99a0
// @implements spec.yakyu_xmpp sha256:0ff4e8affbf5bf26
// @ref default yakyu_xmpp.client sha256:7e3a64394c35d59f
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.mock sha256:7092f20985d47a50
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// @ref default yakyu_xmpp.sasl sha256:10d56a3685ffc86d
// @ref default yakyu_xmpp.sm sha256:855bf3fcf3a9bf53
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.transport sha256:ed0b9148ec504d36
// Root crate entry point for `yakyu-xmpp`, exporting Sans-I/O protocol state machines, stanza codecs, async session driver, mock harness, and target-gated native/WASM transports.

pub mod client;
pub mod error;
pub mod mock;
pub mod ns;
pub mod sasl;
pub mod sm;
pub mod stanza;
pub mod transport;

#[cfg(not(target_arch = "wasm32"))]
pub mod transport_native;

#[cfg(target_arch = "wasm32")]
pub mod transport_wasm;

pub use client::{XmppClient, XmppClientConfig, XmppEvent};
pub use error::{Result, StanzaErrorInfo, XmppError};
pub use mock::{MockXmppServer, MockXmppTransport};
pub use sasl::{
    compute_fast_server_proof, verify_fast_server_proof, FastToken, SaslMechanism, ScramClient,
    ScramMechanism,
};
pub use sm::{SmConfig, SmEvent, SmResumeToken, SmState};
pub use transport::{
    ConnectionSecurityReport, TlsAlgorithmInfo, TlsObsoleteWarning, TransportFrame, TransportMode,
    XmlStreamFramer, XmppTransport,
};

/// Convert a static or validated XML attribute local name into a `minidom::rxml::NcName`.
#[inline]
pub(crate) fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName attribute")
}

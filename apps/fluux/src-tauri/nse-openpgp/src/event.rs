// @scope.file tauri_ext.nse_openpgp.src.event
// @hash sha256:9a221ae616fb21ea
// Defines the serialized ArchiveEvent and EventKind classifications returned from the iOS NSE preview pipeline.
// Promotes outer XEP-0308 replacement markers on NewMessage events into outerEdit metadata while deferring author/alias authorization to the batch reducer.
use super::*;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum EventKind {
    NewMessage {
        body: String,
    },
    Metadata {
        mutation: String,
        target: String,
        text: String,
    },
    /// A message whose archived body is its content: no encryption, fallback or mutation marker.
    Plaintext {
        body: String,
    },
    Unknown,
    AlreadyHandled,
}
#[derive(Clone, Debug, Serialize)]
pub struct ArchiveEvent {
    pub uid: String,
    pub id: String,
    #[serde(rename = "originId")]
    pub origin_id: Option<String>,
    #[serde(flatten)]
    pub event: EventKind,
}

pub(crate) fn outer_correction(event: EventKind, replace: Option<String>) -> EventKind {
    match (event, replace) {
        // The marker is archive transport metadata, not part of the OX signature.
        // Target author/alias checks belong to the batch reducer before any mutation.
        (EventKind::NewMessage { body }, Some(target)) => EventKind::Metadata {
            mutation: "outerEdit".into(),
            target,
            text: body,
        },
        (EventKind::AlreadyHandled, _) => EventKind::AlreadyHandled,
        (event, None) => event,
        _ => EventKind::Unknown,
    }
}

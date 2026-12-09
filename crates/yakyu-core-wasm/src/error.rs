// @scope.file yakyu_core_wasm.error
// @hash sha256:1bcbe7385f34d4fa
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core.error sha256:528cb4d47c1937b6
// Structured JSON error serialization (`{ code, message }`) bridging `yakyu_core::CoreError` and validation failures into JS/Web Worker `JsValue` rejections.

use serde::{Deserialize, Serialize};
use wasm_bindgen::JsValue;
use yakyu_core::CoreError;

/// Machine-readable bridge error payload returned as JSON over the WASM boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WasmErrorPayload {
    pub code: String,
    pub message: String,
}

impl WasmErrorPayload {
    /// Construct a structured bridge error payload from an explicit code and message.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    /// Convert a [`CoreError`] into its stable machine-readable bridge payload.
    pub fn from_core(err: &CoreError) -> Self {
        Self {
            code: err.code().to_owned(),
            message: err.to_string(),
        }
    }

    /// Serialize this error payload into compact JSON (`{"code":"...","message":"..."}`).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"code":"internal_error","message":"failed to serialize bridge error"}"#.to_owned()
        })
    }
}

/// Convert a structured `(code, message)` pair into a JSON-encoded [`JsValue`] rejection.
pub(crate) fn to_js_error(code: &str, message: impl Into<String>) -> JsValue {
    let payload = WasmErrorPayload::new(code, message);
    JsValue::from_str(&payload.to_json())
}

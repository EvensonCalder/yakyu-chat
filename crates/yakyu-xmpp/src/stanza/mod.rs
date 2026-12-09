// @scope.file yakyu_xmpp.stanza
// @hash sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// Provide shared XMPP stanza primitives (IQ/message types, RFC 6120 stanza error extraction, XEP-0004 Data Forms, JID splitting helpers) and re-export all XEP stanza codecs.

pub mod iq;
pub mod mam;
pub mod message;
pub mod muc;
pub mod pep;

use std::str::FromStr;

use minidom::Element;
use serde::{Deserialize, Serialize};

use crate::error::{Result, StanzaErrorInfo, XmppError};
use crate::ns;

/// RFC 6120 IQ stanza types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IqType {
    Get,
    Set,
    Result,
    Error,
}

impl IqType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Set => "set",
            Self::Result => "result",
            Self::Error => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "get" => Some(Self::Get),
            "set" => Some(Self::Set),
            "result" => Some(Self::Result),
            "error" => Some(Self::Error),
            _ => None,
        }
    }
}

/// RFC 6120 Message stanza types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageType {
    Chat,
    Groupchat,
    Normal,
    Headline,
    Error,
}

impl MessageType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Groupchat => "groupchat",
            Self::Normal => "normal",
            Self::Headline => "headline",
            Self::Error => "error",
        }
    }

    pub fn parse(s: Option<&str>) -> Self {
        match s {
            Some("chat") => Self::Chat,
            Some("groupchat") => Self::Groupchat,
            Some("headline") => Self::Headline,
            Some("error") => Self::Error,
            _ => Self::Normal,
        }
    }
}

/// Parse an RFC 6120 `<error>` child on any stanza into a [`StanzaErrorInfo`].
pub fn parse_stanza_error(stanza: &Element) -> Option<StanzaErrorInfo> {
    let err_el = stanza.get_child("error", ns::JABBER_CLIENT).or_else(|| {
        stanza.children().find(|c| c.name() == "error")
    })?;
    let error_type = err_el.attr("type").unwrap_or("cancel").to_owned();
    let condition = err_el
        .children()
        .find(|c| c.ns() == ns::XMPP_STANZAS && c.name() != "text")
        .map(|c| c.name().to_owned())
        .unwrap_or_else(|| "undefined-condition".to_owned());
    let text = err_el
        .get_child("text", ns::XMPP_STANZAS)
        .map(|t| t.text())
        .filter(|t| !t.is_empty());
    Some(StanzaErrorInfo {
        error_type,
        condition,
        text,
    })
}

/// Parse an RFC 6120 `<stream:error>` into an [`XmppError::StreamError`].
pub fn parse_stream_error(el: &Element) -> XmppError {
    let condition = el
        .children()
        .find(|c| c.ns() == ns::XMPP_STREAMS && c.name() != "text")
        .map(|c| c.name().to_owned())
        .unwrap_or_else(|| "undefined-condition".to_owned());
    let text = el
        .get_child("text", ns::XMPP_STREAMS)
        .map(|t| t.text())
        .filter(|t| !t.is_empty());
    XmppError::StreamError { condition, text }
}

/// Extract bare JID (`local@domain` or `domain`) from any JID string.
pub fn bare_jid(jid: &str) -> &str {
    jid.split('/').next().unwrap_or(jid)
}

/// Extract resource part from a full JID string, if present and non-empty.
pub fn jid_resource(jid: &str) -> Option<&str> {
    jid.split_once('/')
        .map(|(_, r)| r)
        .filter(|r| !r.is_empty())
}

/// Extract localpart (`user`) from `user@domain[/resource]`.
pub fn jid_localpart(jid: &str) -> Option<&str> {
    let bare = bare_jid(jid);
    bare.split_once('@').map(|(u, _)| u).filter(|u| !u.is_empty())
}

/// Extract domainpart from `[user@]domain[/resource]`.
pub fn jid_domain(jid: &str) -> &str {
    let bare = bare_jid(jid);
    bare.split_once('@').map(|(_, d)| d).unwrap_or(bare)
}

/// Generate a fresh UUID v4 stanza ID.
pub fn next_id(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::new_v4())
}

/// Parse an XML string into a `minidom::Element`.
pub fn parse_xml(xml: &str) -> Result<Element> {
    Element::from_str(xml).map_err(|e| XmppError::Xml(format!("XML parse error: {e}")))
}

/// XEP-0004 Data Form field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFormField {
    pub var: String,
    pub field_type: Option<String>,
    pub label: Option<String>,
    pub values: Vec<String>,
}

impl DataFormField {
    pub fn single(var: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            var: var.into(),
            field_type: None,
            label: None,
            values: vec![value.into()],
        }
    }

    pub fn hidden(var: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            var: var.into(),
            field_type: Some("hidden".into()),
            label: None,
            values: vec![value.into()],
        }
    }
}

/// XEP-0004 Data Form (`<x xmlns='jabber:x:data' type='...'>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataForm {
    pub form_type: String,
    pub fields: Vec<DataFormField>,
}

impl DataForm {
    pub fn submit(fields: Vec<DataFormField>) -> Self {
        Self {
            form_type: "submit".into(),
            fields,
        }
    }

    pub fn get_value(&self, var: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| f.var == var)
            .and_then(|f| f.values.first())
            .map(String::as_str)
    }

    pub fn to_element(&self) -> Element {
        let mut x = Element::builder("x", ns::DATA_FORMS).attr(crate::nc("type"), self.form_type.as_str());
        for f in &self.fields {
            let mut field = Element::builder("field", ns::DATA_FORMS).attr(crate::nc("var"), f.var.as_str());
            if let Some(ft) = &f.field_type {
                field = field.attr(crate::nc("type"), ft.as_str());
            }
            if let Some(lbl) = &f.label {
                field = field.attr(crate::nc("label"), lbl.as_str());
            }
            for val in &f.values {
                field = field.append(
                    Element::builder("value", ns::DATA_FORMS)
                        .append(val.as_str())
                        .build(),
                );
            }
            x = x.append(field.build());
        }
        x.build()
    }

    pub fn from_element(el: &Element) -> Option<Self> {
        if !el.is("x", ns::DATA_FORMS) {
            return None;
        }
        let form_type = el.attr("type").unwrap_or("form").to_owned();
        let fields = el
            .children()
            .filter(|c| c.is("field", ns::DATA_FORMS))
            .filter_map(|f| {
                let var = f.attr("var")?.to_owned();
                let field_type = f.attr("type").map(str::to_owned);
                let label = f.attr("label").map(str::to_owned);
                let values = f
                    .children()
                    .filter(|c| c.is("value", ns::DATA_FORMS))
                    .map(|v| v.text())
                    .collect();
                Some(DataFormField {
                    var,
                    field_type,
                    label,
                    values,
                })
            })
            .collect();
        Some(Self { form_type, fields })
    }
}

/// Parse an XML stanza string into a `minidom::Element`, falling back to wrapping
/// in a temporary `jabber:client` context when the root element omits `xmlns`.
pub fn parse_stanza_xml(raw_xml: &str) -> Result<Element> {
    let trimmed = raw_xml.trim();
    if trimmed.is_empty() {
        return Err(XmppError::Xml("XML stanza must not be empty".into()));
    }
    if let Ok(el) = Element::from_str(trimmed) {
        return Ok(el);
    }
    let wrapped = format!(
        "<__yakyu_ctx__ xmlns='{}' xmlns:stream='{}'>{trimmed}</__yakyu_ctx__>",
        ns::JABBER_CLIENT,
        ns::STREAM
    );
    let wrapper = Element::from_str(&wrapped)
        .map_err(|e| XmppError::Xml(format!("invalid XML stanza: {e}")))?;
    wrapper
        .children()
        .next()
        .cloned()
        .ok_or_else(|| XmppError::Xml("XML stanza contained no root element".into()))
}

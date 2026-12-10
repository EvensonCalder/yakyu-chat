// @scope.file yakyu_xmpp.stanza.mam
// @hash sha256:b710b2a06cfdcec6
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.stanza.message sha256:094a1e946b4b13e3
// Build XEP-0313 MAM v2 query IQs with XEP-0059 RSM pagination and XEP-0431 fulltext fields, and parse incoming MAM `<result>` messages and `<fin>` IQ responses.

use minidom::Element;
use serde::{Deserialize, Serialize};

use crate::error::{Result, XmppError};
use crate::ns;
use crate::stanza::message::{parse_message, ChatMessage};
use crate::stanza::{next_id, DataForm, DataFormField};

/// XEP-0059 Result Set Management request parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmRequest {
    pub max: Option<u32>,
    /// Use `Some("")` to request the last page (`<before/>`).
    pub before: Option<String>,
    pub after: Option<String>,
    pub index: Option<u32>,
}

/// XEP-0059 Result Set Management response metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsmResponse {
    pub first: Option<String>,
    pub first_index: Option<u32>,
    pub last: Option<String>,
    pub count: Option<u32>,
}

/// Parameters for an XEP-0313 MAM v2 archive query.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MamQuery {
    /// Archive JID (`None` for own personal archive, `Some(room_jid)` for MUC archive).
    pub to: Option<String>,
    /// Optional IQ stanza ID (auto-generated if `None`).
    pub iq_id: Option<String>,
    /// Optional `queryid` attribute used to correlate streamed `<result>` messages.
    pub query_id: Option<String>,
    /// Filter by counterparty JID (`with` field).
    pub with: Option<String>,
    /// Filter by inclusive start timestamp (RFC 3339).
    pub start: Option<String>,
    /// Filter by inclusive end timestamp (RFC 3339).
    pub end: Option<String>,
    /// Optional XEP-0431 full-text search query (`{urn:xmpp:fulltext:0}fulltext`).
    pub fulltext: Option<String>,
    /// Optional XEP-0059 RSM pagination constraints.
    pub rsm: Option<RsmRequest>,
}

/// Parsed XEP-0313 MAM `<result>` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MamResult {
    /// Outer `<message from='...'>` attribute carrying the MAM `<result>`, used to verify
    /// archive authenticity (absent or own bare JID for personal archive, or room JID for MUC).
    pub outer_from: Option<String>,
    pub query_id: Option<String>,
    pub archive_id: String,
    pub delay_stamp: Option<String>,
    pub message: ChatMessage,
    pub raw_message: Element,
}

/// Parsed XEP-0313 MAM `<fin>` IQ response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MamFin {
    pub complete: bool,
    pub stable: Option<bool>,
    pub rsm: RsmResponse,
}

/// Build an XEP-0313 `<iq type='set'><query xmlns='urn:xmpp:mam:2'>...</query></iq>` stanza.
/// Returns `(iq_element, iq_id, query_id)`.
pub fn build_mam_query_iq(query: &MamQuery) -> (Element, String, String) {
    let iq_id = query
        .iq_id
        .clone()
        .unwrap_or_else(|| next_id("mam"));
    let query_id = query
        .query_id
        .clone()
        .unwrap_or_else(|| next_id("mamq"));

    let mut q = Element::builder("query", ns::MAM).attr(crate::nc("queryid"), query_id.as_str());

    let mut fields = Vec::new();
    if query.with.is_some()
        || query.start.is_some()
        || query.end.is_some()
        || query.fulltext.is_some()
    {
        fields.push(DataFormField::hidden("FORM_TYPE", ns::MAM));
        if let Some(with) = &query.with {
            fields.push(DataFormField::single("with", with.as_str()));
        }
        if let Some(start) = &query.start {
            fields.push(DataFormField::single("start", start.as_str()));
        }
        if let Some(end) = &query.end {
            fields.push(DataFormField::single("end", end.as_str()));
        }
        if let Some(ft) = &query.fulltext {
            fields.push(DataFormField::single(ns::MAM_FULLTEXT_FIELD, ft.as_str()));
        }
        q = q.append(DataForm::submit(fields).to_element());
    }

    if let Some(rsm) = &query.rsm {
        let mut set = Element::builder("set", ns::RSM);
        if let Some(max) = rsm.max {
            set = set.append(
                Element::builder("max", ns::RSM)
                    .append(max.to_string())
                    .build(),
            );
        }
        // XEP-0059 §2.2/§2.3: `<before>` and `<after>` are mutually exclusive inside RSM `<set>`.
        if let Some(before) = &rsm.before {
            let mut b = Element::builder("before", ns::RSM);
            if !before.is_empty() {
                b = b.append(before.as_str());
            }
            set = set.append(b.build());
        } else if let Some(after) = &rsm.after {
            let mut a = Element::builder("after", ns::RSM);
            if !after.is_empty() {
                a = a.append(after.as_str());
            }
            set = set.append(a.build());
        }
        if let Some(idx) = rsm.index {
            set = set.append(
                Element::builder("index", ns::RSM)
                    .append(idx.to_string())
                    .build(),
            );
        }
        q = q.append(set.build());
    }

    let mut iq = Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(crate::nc("id"), iq_id.as_str());
    if let Some(to) = &query.to {
        iq = iq.attr(crate::nc("to"), to.as_str());
    }
    let iq_el = iq.append(q.build()).build();
    (iq_el, iq_id, query_id)
}

/// Parse an incoming `<message>` containing `<result xmlns='urn:xmpp:mam:2'>`.
/// Returns `Ok(None)` if the stanza is not a MAM result.
pub fn parse_mam_result(stanza: &Element) -> Result<Option<MamResult>> {
    if stanza.name() != "message" || stanza.attr("type") == Some("error") {
        return Ok(None);
    }
    let Some(res) = stanza.get_child("result", ns::MAM) else {
        return Ok(None);
    };
    let outer_from = stanza.attr("from").map(str::to_owned);
    let archive_id = res
        .attr("id")
        .ok_or_else(|| XmppError::Protocol("MAM <result> missing 'id' attribute".into()))?
        .to_owned();
    let query_id = res.attr("queryid").map(str::to_owned);
    let fwd = res
        .get_child("forwarded", ns::FORWARD)
        .ok_or_else(|| XmppError::Protocol("MAM <result> missing <forwarded>".into()))?;
    let delay_stamp = fwd
        .get_child("delay", ns::DELAY)
        .and_then(|d| d.attr("stamp"))
        .map(str::to_owned);
    let inner_el = fwd
        .get_child("message", ns::JABBER_CLIENT)
        .ok_or_else(|| XmppError::Protocol("MAM <forwarded> missing inner <message>".into()))?;
    let mut message = parse_message(inner_el)?;
    if message.delay_stamp.is_none() {
        message.delay_stamp = delay_stamp.clone();
    }
    Ok(Some(MamResult {
        outer_from,
        query_id,
        archive_id,
        delay_stamp,
        message,
        raw_message: inner_el.clone(),
    }))
}

/// Parse an XEP-0313 `<iq type='result'><fin xmlns='urn:xmpp:mam:2'>...</fin></iq>` response.
pub fn parse_mam_fin(iq: &Element) -> Result<MamFin> {
    let fin = iq
        .get_child("fin", ns::MAM)
        .ok_or_else(|| XmppError::Protocol("MAM IQ result missing <fin>".into()))?;
    let complete = matches!(fin.attr("complete"), Some("true" | "1"));
    let stable = fin
        .attr("stable")
        .map(|s| matches!(s, "true" | "1"));
    let rsm = fin
        .get_child("set", ns::RSM)
        .map(parse_rsm_set)
        .unwrap_or_default();
    Ok(MamFin {
        complete,
        stable,
        rsm,
    })
}

/// Parse an XEP-0059 `<set xmlns='http://jabber.org/protocol/rsm'>` element.
pub fn parse_rsm_set(set: &Element) -> RsmResponse {
    let first_el = set.get_child("first", ns::RSM);
    let first = first_el
        .map(|e| e.text())
        .filter(|s| !s.is_empty());
    let first_index = first_el
        .and_then(|e| e.attr("index"))
        .and_then(|v| v.parse().ok());
    let last = set
        .get_child("last", ns::RSM)
        .map(|e| e.text())
        .filter(|s| !s.is_empty());
    let count = set
        .get_child("count", ns::RSM)
        .and_then(|e| e.text().parse().ok());
    RsmResponse {
        first,
        first_index,
        last,
        count,
    }
}

/// XEP-0313 Message Archive Management archiving preferences (`<prefs xmlns='urn:xmpp:mam:2'>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MamPrefs {
    /// Default archiving policy: `"always"`, `"never"`, or `"roster"`.
    pub default_policy: String,
    pub always: Vec<String>,
    pub never: Vec<String>,
}

/// Build an XEP-0313 `<iq type='get'><prefs xmlns='urn:xmpp:mam:2'/></iq>` query stanza.
pub fn build_mam_prefs_get_iq(iq_id: Option<&str>) -> Element {
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "get")
        .attr(
            crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("mam_prefs_get")),
        )
        .append(Element::builder("prefs", ns::MAM).build())
        .build()
}

/// Build an XEP-0313 `<iq type='set'><prefs xmlns='urn:xmpp:mam:2' default='...'>...</prefs></iq>` stanza.
pub fn build_mam_prefs_set_iq(prefs: &MamPrefs, iq_id: Option<&str>) -> Element {
    let mut always_el = Element::builder("always", ns::MAM);
    for jid in &prefs.always {
        always_el = always_el.append(Element::builder("jid", ns::MAM).append(jid.as_str()).build());
    }
    let mut never_el = Element::builder("never", ns::MAM);
    for jid in &prefs.never {
        never_el = never_el.append(Element::builder("jid", ns::MAM).append(jid.as_str()).build());
    }
    let prefs_el = Element::builder("prefs", ns::MAM)
        .attr(crate::nc("default"), prefs.default_policy.as_str())
        .append(always_el.build())
        .append(never_el.build())
        .build();
    Element::builder("iq", ns::JABBER_CLIENT)
        .attr(crate::nc("type"), "set")
        .attr(
            crate::nc("id"),
            iq_id
                .map(str::to_owned)
                .unwrap_or_else(|| next_id("mam_prefs_set")),
        )
        .append(prefs_el)
        .build()
}

/// Parse an XEP-0313 `<prefs xmlns='urn:xmpp:mam:2'>` IQ result.
pub fn parse_mam_prefs(iq: &Element) -> Result<MamPrefs> {
    let prefs = iq
        .get_child("prefs", ns::MAM)
        .ok_or_else(|| XmppError::Protocol("MAM prefs IQ missing <prefs>".into()))?;
    let default_policy = prefs.attr("default").unwrap_or("always").to_owned();
    let always = prefs
        .get_child("always", ns::MAM)
        .map(|el| {
            el.children()
                .filter(|c| c.is("jid", ns::MAM))
                .map(|j| j.text().trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let never = prefs
        .get_child("never", ns::MAM)
        .map(|el| {
            el.children()
                .filter(|c| c.is("jid", ns::MAM))
                .map(|j| j.text().trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    Ok(MamPrefs {
        default_policy,
        always,
        never,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::parse_xml;

    #[test]
    fn mam_query_build_and_result_fin_parse() {
        let (iq, iq_id, query_id) = build_mam_query_iq(&MamQuery {
            to: Some("room@conference.example.com".into()),
            iq_id: Some("mam-1".into()),
            query_id: Some("q-1".into()),
            with: Some("bob@example.com".into()),
            start: Some("2026-01-01T00:00:00Z".into()),
            end: Some("2026-12-31T23:59:59Z".into()),
            fulltext: Some("baseball".into()),
            rsm: Some(RsmRequest {
                max: Some(50),
                before: Some(String::new()),
                after: None,
                index: None,
            }),
        });
        assert_eq!(iq_id, "mam-1");
        assert_eq!(query_id, "q-1");
        assert_eq!(iq.attr("to"), Some("room@conference.example.com"));
        let query = iq.get_child("query", ns::MAM).unwrap();
        assert_eq!(query.attr("queryid"), Some("q-1"));
        let form = DataForm::from_element(query.get_child("x", ns::DATA_FORMS).unwrap()).unwrap();
        assert_eq!(form.get_value("with"), Some("bob@example.com"));
        assert_eq!(form.get_value(ns::MAM_FULLTEXT_FIELD), Some("baseball"));
        let set = query.get_child("set", ns::RSM).unwrap();
        assert_eq!(set.get_child("max", ns::RSM).unwrap().text(), "50");
        assert!(set.get_child("before", ns::RSM).is_some());

        // Parse MAM result
        let res_xml = format!(
            "<message xmlns='jabber:client' from='alice@example.com'>\
                <result xmlns='{}' queryid='q-1' id='arch-42'>\
                    <forwarded xmlns='{}'>\
                        <delay xmlns='{}' stamp='2026-06-01T12:00:00Z'/>\
                        <message xmlns='jabber:client' from='bob@example.com/r1' to='alice@example.com' type='chat' id='m42'>\
                            <body>Play ball!</body>\
                        </message>\
                    </forwarded>\
                </result>\
            </message>",
            ns::MAM,
            ns::FORWARD,
            ns::DELAY
        );
        let parsed = parse_mam_result(&parse_xml(&res_xml).unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(parsed.query_id.as_deref(), Some("q-1"));
        assert_eq!(parsed.archive_id, "arch-42");
        assert_eq!(parsed.delay_stamp.as_deref(), Some("2026-06-01T12:00:00Z"));
        assert_eq!(parsed.message.body.as_deref(), Some("Play ball!"));

        // Parse MAM fin
        let fin_xml = format!(
            "<iq xmlns='jabber:client' type='result' id='mam-1'>\
                <fin xmlns='{}' complete='true'>\
                    <set xmlns='{}'>\
                        <first index='0'>arch-1</first>\
                        <last>arch-42</last>\
                        <count>42</count>\
                    </set>\
                </fin>\
            </iq>",
            ns::MAM,
            ns::RSM
        );
        let fin = parse_mam_fin(&parse_xml(&fin_xml).unwrap()).unwrap();
        assert!(fin.complete);
        assert_eq!(fin.rsm.first.as_deref(), Some("arch-1"));
        assert_eq!(fin.rsm.first_index, Some(0));
        assert_eq!(fin.rsm.last.as_deref(), Some("arch-42"));
        assert_eq!(fin.rsm.count, Some(42));
    }
}

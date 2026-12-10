// @scope.file yakyu_openpgp.signcrypt
// @hash sha256:22afc51d402008d0
// Exact XEP-0373 §4.1 <signcrypt xmlns='urn:xmpp:openpgp:0'> XML envelope wrapper, unwrapper, and affix validator using minidom. Enforces <to/> reflection protection, random <rpad> length-hiding, ±7-day live/archive <time/> skew bounds, and the 2000-01-01T00:00:00Z lower bound for archived messages lacking <delay/>.

use chrono::{DateTime, SecondsFormat, Utc};
use minidom::{
    rxml::{RawEvent, RawReader},
    tree_builder::TreeBuilder,
    Element, Node,
};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;

/// XEP-0373 namespace for `<signcrypt/>` and its affixes.
pub const OPENPGP_NAMESPACE: &str = "urn:xmpp:openpgp:0";

/// XEP-0420 / XEP-0373 inner `<payload/>` XML namespace.
pub const PAYLOAD_NAMESPACE: &str = "jabber:client";

/// Security-context note emitted when an OpenPGP message carries a signature
/// placed OUTSIDE the encryption layer (Encrypt-then-Sign) with no inner
/// signature.
pub const OUTER_SIGNATURE_NOTE: &str =
    "Signature placed outside encryption layer — sender not authenticated";

/// Maximum permitted `<time/>` clock skew (±7 days in milliseconds).
pub const SIGNCRYPT_CLOCK_SKEW_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Lower bound for archived `<time/>` when the server omitted a `<delay/>`
/// stamp: `2000-01-01T00:00:00Z` (946684800000 ms).
pub const MIN_SIGNCRYPT_EPOCH_MS: i64 = 946_684_800_000;

const RPAD_MAX_LEN: usize = 200;
const RPAD_ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// Parsed XEP-0373 §4.1 `<signcrypt/>` envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigncryptEnvelope {
    /// Bare JIDs addressed in `<to jid='…'/>`, in document order.
    pub addressees: Vec<String>,
    /// Sender-attested composition time from `<time stamp='…'/>`.
    pub timestamp: DateTime<Utc>,
    /// Normalized `<payload xmlns='urn:xmpp:openpgp:0'>…</payload>` XML fragment
    /// with stanza children (such as `<body xmlns='jabber:client'/>`) carrying `jabber:client`.
    pub payload_xml: String,
}

/// Delivery context controlling `<time/>` skew enforcement in
/// [`validate_signcrypt_envelope`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigncryptValidationContext {
    /// True when re-verifying a deferred message whose timestamp was already
    /// validated on initial live delivery.
    pub from_retry: bool,
    /// True when the stanza was loaded from a MAM archive.
    pub from_archive: bool,
    /// Server-stamped `<delay stamp='…'/>` from the MAM `<result/>`, if present.
    pub archive_timestamp: Option<DateTime<Utc>>,
}

/// Structured errors for `<signcrypt/>` serialization, parsing, and validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SigncryptError {
    #[error("signcrypt XML is not well-formed: {0}")]
    MalformedXml(String),
    #[error("signcrypt root element mismatch: {0}")]
    WrongRoot(String),
    #[error("signcrypt has no <to jid='…'/> element")]
    MissingTo,
    #[error("signcrypt has no <time/> element")]
    MissingTime,
    #[error("signcrypt <time stamp='…'/> is not a valid RFC 3339 timestamp: {0}")]
    MalformedTime(String),
    #[error("signcrypt has no <payload/> element")]
    MissingPayload,
    #[error("signcrypt wrap requires at least one non-empty recipient JID")]
    EmptyRecipients,
    #[error("signcrypt <to/> does not address {expected}")]
    EnvelopeReflection { expected: String },
    #[error("signcrypt <time/> is outside acceptable bounds: {0}")]
    EnvelopeStale(String),
}

/// Serialize stanza-extension children into an XEP-0373 §3.1 `<payload xmlns='urn:xmpp:openpgp:0'>`
/// XML string ready for [`wrap_for_signcrypt`].
pub fn serialize_payload_envelope(children: &[Element]) -> Result<String, SigncryptError> {
    let mut builder = Element::builder("payload", OPENPGP_NAMESPACE);
    for child in children {
        builder = builder.append(child.clone());
    }
    element_to_xml(&builder.build())
}

/// Attempt to parse a `<payload>` XML string (`urn:xmpp:openpgp:0` or legacy `jabber:client`)
/// back into its child stanza elements. Returns `None` for bare legacy body
/// plaintext or non-payload XML.
pub fn parse_payload_envelope(plaintext: &str) -> Option<Vec<Element>> {
    if !plaintext.starts_with("<payload") {
        return None;
    }
    let root = parse_element_bounded(plaintext, MAX_SIGNCRYPT_XML_DEPTH).ok()?;
    if root.name() != "payload" {
        return None;
    }
    Some(root.children().cloned().collect())
}

/// Wrap an already-serialized `<payload/>` XML string inside a XEP-0373 §4.1
/// `<signcrypt xmlns='urn:xmpp:openpgp:0'>` envelope with `<to/>`, `<time/>`,
/// and random-length `<rpad/>` affixes.
pub fn wrap_for_signcrypt(
    payload_xml: &str,
    recipients: &[String],
    timestamp: DateTime<Utc>,
) -> Result<String, SigncryptError> {
    wrap_for_signcrypt_with_rpad_len(payload_xml, recipients, timestamp, random_rpad_length())
}

/// Deterministic `<rpad/>` length variant of [`wrap_for_signcrypt`] (useful
/// for tests).
pub fn wrap_for_signcrypt_with_rpad_len(
    payload_xml: &str,
    recipients: &[String],
    timestamp: DateTime<Utc>,
    rpad_len: usize,
) -> Result<String, SigncryptError> {
    let trimmed_recipients: Vec<&str> = recipients
        .iter()
        .map(|r| r.trim())
        .filter(|r| !r.is_empty())
        .collect();
    if trimmed_recipients.is_empty() {
        return Err(SigncryptError::EmptyRecipients);
    }

    let payload_el = parse_element_bounded(payload_xml, MAX_SIGNCRYPT_XML_DEPTH)?;
    if payload_el.name() != "payload" {
        return Err(SigncryptError::MissingPayload);
    }
    let normalized_payload = normalize_payload_element(&payload_el)?;

    let mut builder = Element::builder("signcrypt", OPENPGP_NAMESPACE);
    for recipient in trimmed_recipients {
        builder = builder.append(
            Element::builder("to", OPENPGP_NAMESPACE)
                .attr(nc("jid"), recipient)
                .build(),
        );
    }
    let stamp = timestamp.to_rfc3339_opts(SecondsFormat::Millis, true);
    builder = builder.append(
        Element::builder("time", OPENPGP_NAMESPACE)
            .attr(nc("stamp"), stamp)
            .build(),
    );
    let rpad = random_rpad_content(rpad_len);
    builder = builder.append(
        Element::builder("rpad", OPENPGP_NAMESPACE)
            .append(rpad)
            .build(),
    );
    builder = builder.append(normalized_payload);

    element_to_xml(&builder.build())
}

/// Strip an optional leading UTF-8 BOM, whitespace, and XML declaration
/// (`<?xml ...?>`) so envelopes emitted by peers such as Smack or libstrophe
/// parse cleanly with `minidom`.
fn strip_xml_prolog(xml: &str) -> &str {
    let mut s = xml.trim_start_matches('\u{feff}').trim_start();
    if let Some(after_prefix) = s.strip_prefix("<?xml") {
        let valid_boundary = after_prefix
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_whitespace() || c == '?');
        if valid_boundary {
            if let Some(end_idx) = after_prefix.find("?>") {
                s = after_prefix[end_idx + 2..].trim_start();
            }
        }
    }
    s
}

/// Parse and structurally validate a XEP-0373 §4.1 `<signcrypt/>` envelope.
pub fn unwrap_signcrypt(xml: &str) -> Result<SigncryptEnvelope, SigncryptError> {
    let cleaned = strip_xml_prolog(xml);
    let root = parse_element_bounded(cleaned, MAX_SIGNCRYPT_XML_DEPTH)?;
    let root_ns = root.ns();
    let root_ns_ref: &str = root_ns.as_ref();
    if root.name() != "signcrypt" || root_ns_ref != OPENPGP_NAMESPACE {
        return Err(SigncryptError::WrongRoot(format!(
            "got <{} xmlns='{}'>, expected <signcrypt xmlns='{}'>",
            root.name(),
            root_ns_ref,
            OPENPGP_NAMESPACE
        )));
    }

    let mut addressees: Vec<String> = Vec::new();
    let mut time_el: Option<&Element> = None;
    let mut payload_el: Option<&Element> = None;

    for child in root.children() {
        let child_ns = child.ns();
        let child_ns_ref: &str = child_ns.as_ref();
        match child.name() {
            "to" if child_ns_ref == OPENPGP_NAMESPACE => {
                if let Some(jid) = child.attr("jid") {
                    let trimmed = jid.trim();
                    if !trimmed.is_empty() {
                        addressees.push(trimmed.to_owned());
                    }
                }
            }
            "time" if child_ns_ref == OPENPGP_NAMESPACE => {
                if time_el.is_some() {
                    return Err(SigncryptError::MalformedXml(
                        "duplicate <time/> element in signcrypt".into(),
                    ));
                }
                time_el = Some(child);
            }
            "payload"
                if child_ns_ref == OPENPGP_NAMESPACE || child_ns_ref == PAYLOAD_NAMESPACE =>
            {
                if payload_el.is_some() {
                    return Err(SigncryptError::MalformedXml(
                        "duplicate <payload/> element in signcrypt".into(),
                    ));
                }
                payload_el = Some(child);
            }
            _ => {
                // `<rpad/>` and forward-compatibility extensions are ignored.
            }
        }
    }

    if addressees.is_empty() {
        return Err(SigncryptError::MissingTo);
    }
    let time_el = time_el.ok_or(SigncryptError::MissingTime)?;
    let stamp = time_el.attr("stamp").unwrap_or("");
    let timestamp = DateTime::parse_from_rfc3339(stamp)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| SigncryptError::MalformedTime(stamp.to_owned()))?;
    let payload_el = payload_el.ok_or(SigncryptError::MissingPayload)?;

    let normalized_payload = normalize_payload_element(payload_el)?;
    let payload_xml = element_to_xml(&normalized_payload)?;

    Ok(SigncryptEnvelope {
        addressees,
        timestamp,
        payload_xml,
    })
}

/// Validate `<to/>` reflection and `<time/>` replay/skew policies on an
/// unwrapped [`SigncryptEnvelope`].
pub fn validate_signcrypt_envelope(
    envelope: &SigncryptEnvelope,
    expected_addressee: &str,
    now: DateTime<Utc>,
    context: &SigncryptValidationContext,
) -> Result<(), SigncryptError> {
    validate_signcrypt_envelope_any(envelope, &[expected_addressee], now, context)
}

/// Validate `<to/>` reflection against any of `expected_addressees` (e.g.
/// either the MUC room JID or our own bare JID for encrypted MUC traffic) and
/// `<time/>` replay/skew policies on an unwrapped [`SigncryptEnvelope`].
pub fn validate_signcrypt_envelope_any(
    envelope: &SigncryptEnvelope,
    expected_addressees: &[&str],
    now: DateTime<Utc>,
    context: &SigncryptValidationContext,
) -> Result<(), SigncryptError> {
    let expected_bares: Vec<String> = expected_addressees
        .iter()
        .map(|a| bare_jid(a))
        .filter(|b| !b.is_empty())
        .collect();
    let addressed = envelope.addressees.iter().any(|addr| {
        let bare = bare_jid(addr);
        expected_bares.iter().any(|exp| exp == &bare)
    });
    if !addressed {
        return Err(SigncryptError::EnvelopeReflection {
            expected: expected_bares.join(" | "),
        });
    }

    let env_ms = envelope.timestamp.timestamp_millis();
    if let Some(archive_ts) = context
        .archive_timestamp
        .filter(|_| context.from_archive || context.from_retry)
    {
        let skew_ms = (env_ms - archive_ts.timestamp_millis()).abs();
        if skew_ms > SIGNCRYPT_CLOCK_SKEW_MS {
            return Err(SigncryptError::EnvelopeStale(format!(
                "signcrypt <time/> is {}s off the recorded timestamp (±7-day tolerance)",
                skew_ms / 1000
            )));
        }
    } else if context.from_archive {
        let max_ms = now.timestamp_millis() + SIGNCRYPT_CLOCK_SKEW_MS;
        if env_ms > max_ms || env_ms < MIN_SIGNCRYPT_EPOCH_MS {
            return Err(SigncryptError::EnvelopeStale(format!(
                "archived signcrypt <time/> ({}) is outside acceptable bounds",
                envelope.timestamp.to_rfc3339()
            )));
        }
    } else {
        let skew_ms = (env_ms - now.timestamp_millis()).abs();
        if skew_ms > SIGNCRYPT_CLOCK_SKEW_MS {
            return Err(SigncryptError::EnvelopeStale(format!(
                "signcrypt <time/> is {}s outside the ±7-day skew window",
                skew_ms / 1000
            )));
        }
    }

    Ok(())
}

fn bare_jid(jid: &str) -> String {
    jid.split('/')
        .next()
        .unwrap_or(jid)
        .trim()
        .to_lowercase()
}

fn nc(name: &str) -> minidom::rxml::NcName {
    minidom::rxml::NcName::try_from(name).expect("valid XML NcName")
}

const MAX_SIGNCRYPT_XML_DEPTH: usize = 64;

/// Parse an XML string into a `minidom::Element` while strictly bounding element
/// nesting depth BEFORE constructing a deep DOM tree whose recursive `Drop` could
/// overflow the call stack.
fn parse_element_bounded(xml: &str, max_depth: usize) -> Result<Element, SigncryptError> {
    let mut tree_builder = TreeBuilder::new();
    let mut driver = RawReader::new(xml.as_bytes());
    let mut depth: usize = 0;

    while let Some(event) = driver
        .read()
        .map_err(|e| SigncryptError::MalformedXml(format!("{e}")))?
    {
        match &event {
            RawEvent::ElementHeadOpen(_, _) => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(SigncryptError::MalformedXml(format!(
                        "signcrypt XML nesting depth exceeds limit ({max_depth})"
                    )));
                }
            }
            RawEvent::ElementFoot(_) => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        tree_builder
            .process_event(event)
            .map_err(|e| SigncryptError::MalformedXml(format!("{e}")))?;
        if let Some(root) = tree_builder.root.take() {
            return Ok(root);
        }
    }

    Err(SigncryptError::MalformedXml(
        "unexpected end of XML document".into(),
    ))
}

fn normalize_payload_element(payload_el: &Element) -> Result<Element, SigncryptError> {
    // XEP-0373 §3.1 & §10: `<payload>` belongs to `urn:xmpp:openpgp:0` (inheriting the
    // default namespace from `<signcrypt xmlns='urn:xmpp:openpgp:0'>`), while inner stanza
    // children such as `<body>` carry `jabber:client`.
    let mut builder = Element::builder("payload", OPENPGP_NAMESPACE);
    for ((ns, name), v) in payload_el.attrs() {
        builder = builder.attr_ns(ns.clone(), name.clone(), v.as_str());
    }
    for node in payload_el.nodes() {
        match node {
            Node::Element(child) => {
                builder = builder.append(rebind_inherited_namespace(
                    child,
                    OPENPGP_NAMESPACE,
                    PAYLOAD_NAMESPACE,
                    1,
                )?);
            }
            Node::Text(text) => {
                builder = builder.append(text.as_str());
            }
        }
    }
    Ok(builder.build())
}

fn rebind_inherited_namespace(
    el: &Element,
    from_ns: &str,
    to_ns: &str,
    depth: usize,
) -> Result<Element, SigncryptError> {
    if depth > MAX_SIGNCRYPT_XML_DEPTH {
        return Err(SigncryptError::MalformedXml(format!(
            "signcrypt payload XML nesting depth exceeds limit ({MAX_SIGNCRYPT_XML_DEPTH})"
        )));
    }
    let current_ns = el.ns();
    let current_ns_ref: &str = current_ns.as_ref();
    let target_ns = if current_ns_ref == from_ns {
        to_ns
    } else {
        current_ns_ref
    };
    let mut builder = Element::builder(el.name(), target_ns);
    for ((ns, name), v) in el.attrs() {
        builder = builder.attr_ns(ns.clone(), name.clone(), v.as_str());
    }
    for node in el.nodes() {
        match node {
            Node::Element(child) => {
                builder = builder.append(rebind_inherited_namespace(
                    child,
                    from_ns,
                    to_ns,
                    depth + 1,
                )?);
            }
            Node::Text(text) => {
                builder = builder.append(text.as_str());
            }
        }
    }
    Ok(builder.build())
}

fn element_to_xml(el: &Element) -> Result<String, SigncryptError> {
    let mut buf = Vec::new();
    el.write_to(&mut buf)
        .map_err(|e| SigncryptError::MalformedXml(format!("{e}")))?;
    String::from_utf8(buf).map_err(|e| SigncryptError::MalformedXml(format!("{e}")))
}

fn random_rpad_length() -> usize {
    let mut bytes = [0u8; 2];
    OsRng.fill_bytes(&mut bytes);
    let n = u16::from_le_bytes(bytes) as usize;
    n % (RPAD_MAX_LEN + 1)
}

fn random_rpad_content(len: usize) -> String {
    if len == 0 {
        return String::new();
    }
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .into_iter()
        .map(|b| RPAD_ALPHABET[(b as usize) % RPAD_ALPHABET.len()] as char)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn sample_payload() -> String {
        let body = Element::builder("body", PAYLOAD_NAMESPACE)
            .append("hello xep-0373")
            .build();
        serialize_payload_envelope(&[body]).unwrap()
    }

    #[test]
    fn wrap_and_unwrap_roundtrip_preserves_affixes_and_payload() {
        let now = DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let payload = sample_payload();
        let xml = wrap_for_signcrypt(
            &payload,
            &["bob@example.com".to_string(), "carol@example.com".to_string()],
            now,
        )
        .unwrap();

        assert!(xml.contains("urn:xmpp:openpgp:0"));
        assert!(xml.contains("<rpad"));

        let env = unwrap_signcrypt(&xml).unwrap();
        assert_eq!(env.addressees, vec!["bob@example.com", "carol@example.com"]);
        assert_eq!(env.timestamp, now);
        let children = parse_payload_envelope(&env.payload_xml).unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].name(), "body");
        assert_eq!(children[0].text(), "hello xep-0373");
    }

    #[test]
    fn unwrap_normalizes_inherited_openpgp_namespace_on_payload() {
        // Gajim-style signcrypt where `<payload>` omits `xmlns='jabber:client'`.
        let xml = "<signcrypt xmlns='urn:xmpp:openpgp:0'>\
            <to jid='bob@example.com'/>\
            <time stamp='2026-06-15T12:00:00Z'/>\
            <rpad>abc123</rpad>\
            <payload><body>hi</body><x xmlns='jabber:x:oob'><url>aesgcm://h/f#00</url></x></payload>\
            </signcrypt>";
        let env = unwrap_signcrypt(xml).unwrap();
        let children = parse_payload_envelope(&env.payload_xml).unwrap();
        assert_eq!(children.len(), 2);
        assert_eq!(children[0].ns(), PAYLOAD_NAMESPACE);
        assert_eq!(children[1].ns(), "jabber:x:oob");
    }

    #[test]
    fn reflection_attack_is_rejected() {
        let now = DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let xml =
            wrap_for_signcrypt(&sample_payload(), &["bob@example.com".to_string()], now).unwrap();
        let env = unwrap_signcrypt(&xml).unwrap();

        // Addressed to bob@example.com, delivered to alice@example.com -> reflection!
        let err = validate_signcrypt_envelope(
            &env,
            "alice@example.com",
            now,
            &SigncryptValidationContext::default(),
        )
        .expect_err("reflection must be rejected");
        assert!(matches!(err, SigncryptError::EnvelopeReflection { .. }));

        // Full JID with resource matches bare JID addressee.
        validate_signcrypt_envelope(
            &env,
            "Bob@Example.com/mobile",
            now,
            &SigncryptValidationContext::default(),
        )
        .expect("bare JID match must succeed");
    }

    #[test]
    fn enforces_live_archive_and_pre_2000_timestamp_bounds() {
        let now = DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        // Live: 6 days old passes; 8 days old fails; 8 days in future fails.
        let env_6d = SigncryptEnvelope {
            addressees: vec!["bob@example.com".to_string()],
            timestamp: now - Duration::days(6),
            payload_xml: sample_payload(),
        };
        validate_signcrypt_envelope(
            &env_6d,
            "bob@example.com",
            now,
            &SigncryptValidationContext::default(),
        )
        .expect("6 days within ±7d");

        let env_8d_old = SigncryptEnvelope {
            timestamp: now - Duration::days(8),
            ..env_6d.clone()
        };
        assert!(matches!(
            validate_signcrypt_envelope(
                &env_8d_old,
                "bob@example.com",
                now,
                &SigncryptValidationContext::default()
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));

        let env_8d_future = SigncryptEnvelope {
            timestamp: now + Duration::days(8),
            ..env_6d.clone()
        };
        assert!(matches!(
            validate_signcrypt_envelope(
                &env_8d_future,
                "bob@example.com",
                now,
                &SigncryptValidationContext::default()
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));

        // Archive WITH <delay/>: 60 days old message passes if within ±7d of delay, fails if >7d off delay.
        let old_ts = now - Duration::days(60);
        let env_archive = SigncryptEnvelope {
            timestamp: old_ts,
            ..env_6d.clone()
        };
        validate_signcrypt_envelope(
            &env_archive,
            "bob@example.com",
            now,
            &SigncryptValidationContext {
                from_retry: false,
                from_archive: true,
                archive_timestamp: Some(old_ts + Duration::hours(1)),
            },
        )
        .expect("archive within ±7d of delay must succeed");

        assert!(matches!(
            validate_signcrypt_envelope(
                &env_archive,
                "bob@example.com",
                now,
                &SigncryptValidationContext {
                    from_retry: false,
                    from_archive: true,
                    archive_timestamp: Some(old_ts + Duration::days(10)),
                }
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));

        // Archive WITHOUT <delay/>: pre-2000 rejected, future > now + 7d rejected, 2020 accepted.
        let pre_2000 = SigncryptEnvelope {
            timestamp: DateTime::parse_from_rfc3339("1999-12-31T23:59:59Z")
                .unwrap()
                .with_timezone(&Utc),
            ..env_6d.clone()
        };
        assert!(matches!(
            validate_signcrypt_envelope(
                &pre_2000,
                "bob@example.com",
                now,
                &SigncryptValidationContext {
                    from_retry: false,
                    from_archive: true,
                    archive_timestamp: None,
                }
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));

        let year_2020 = SigncryptEnvelope {
            timestamp: DateTime::parse_from_rfc3339("2020-05-01T00:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            ..env_6d.clone()
        };
        validate_signcrypt_envelope(
            &year_2020,
            "bob@example.com",
            now,
            &SigncryptValidationContext {
                from_retry: false,
                from_archive: true,
                archive_timestamp: None,
            },
        )
        .expect("2020 archive without delay must succeed");

        assert!(matches!(
            validate_signcrypt_envelope(
                &env_8d_future,
                "bob@example.com",
                now,
                &SigncryptValidationContext {
                    from_retry: false,
                    from_archive: true,
                    archive_timestamp: None,
                }
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));

        // Retry validates against original receipt/archive timestamp: succeeds when
        // `<time/>` matches the message's original receipt time, but rejects replayed
        // envelopes whose `<time/>` is >7 days off `archive_timestamp`!
        validate_signcrypt_envelope(
            &env_8d_old,
            "bob@example.com",
            now,
            &SigncryptValidationContext {
                from_retry: true,
                from_archive: false,
                archive_timestamp: Some(now - Duration::days(8)),
            },
        )
        .expect("retry matching original receipt timestamp succeeds");

        assert!(matches!(
            validate_signcrypt_envelope(
                &env_8d_old,
                "bob@example.com",
                now,
                &SigncryptValidationContext {
                    from_retry: true,
                    from_archive: false,
                    archive_timestamp: Some(now),
                }
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));

        assert!(matches!(
            validate_signcrypt_envelope(
                &env_8d_old,
                "bob@example.com",
                now,
                &SigncryptValidationContext {
                    from_retry: true,
                    from_archive: false,
                    archive_timestamp: None,
                }
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));

        assert!(matches!(
            validate_signcrypt_envelope(
                &env_8d_future,
                "bob@example.com",
                now,
                &SigncryptValidationContext {
                    from_retry: true,
                    from_archive: false,
                    archive_timestamp: None,
                }
            ),
            Err(SigncryptError::EnvelopeStale(_))
        ));
    }

    #[test]
    fn unwrap_signcrypt_handles_bom_and_xml_declaration() {
        let xml = "\u{feff}  <?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <signcrypt xmlns='urn:xmpp:openpgp:0'>\
            <to jid='bob@example.com'/>\
            <time stamp='2026-06-15T12:00:00Z'/>\
            <rpad>xyz</rpad>\
            <payload xmlns='jabber:client'><body>hello from smack</body></payload>\
            </signcrypt>";
        let env = unwrap_signcrypt(xml).unwrap();
        assert_eq!(env.addressees, vec!["bob@example.com"]);
        let children = parse_payload_envelope(&env.payload_xml).unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].text(), "hello from smack");
    }

    #[test]
    fn validate_signcrypt_envelope_any_accepts_muc_room_or_self_jid() {
        let now = DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let env = SigncryptEnvelope {
            addressees: vec!["room@conference.example.com".to_string()],
            timestamp: now,
            payload_xml: sample_payload(),
        };
        validate_signcrypt_envelope_any(
            &env,
            &["room@conference.example.com", "alice@example.com"],
            now,
            &SigncryptValidationContext::default(),
        )
        .expect("room JID in <to/> must pass MUC reflection check");
        assert!(matches!(
            validate_signcrypt_envelope_any(
                &env,
                &["other@conference.example.com", "alice@example.com"],
                now,
                &SigncryptValidationContext::default(),
            ),
            Err(SigncryptError::EnvelopeReflection { .. })
        ));
    }

    #[test]
    fn unwrap_signcrypt_rejects_deeply_nested_xml_without_stack_overflow() {
        let depth = 80;
        let open: String = (0..depth).map(|_| "<a>").collect();
        let close: String = (0..depth).map(|_| "</a>").collect();
        let xml = format!(
            "<signcrypt xmlns='urn:xmpp:openpgp:0'>\
             <to jid='bob@example.com'/>\
             <time stamp='2026-06-15T12:00:00Z'/>\
             <payload xmlns='jabber:client'>{open}hi{close}</payload>\
             </signcrypt>"
        );
        let err = unwrap_signcrypt(&xml).expect_err("depth > 64 must be rejected");
        assert!(matches!(err, SigncryptError::MalformedXml(_)));
    }

    #[test]
    fn deeply_nested_20000_tags_aborts_before_building_dom_tree() {
        let depth = 20_000;
        let open = "<a>".repeat(depth);
        let close = "</a>".repeat(depth);
        let signcrypt_xml = format!(
            "<signcrypt xmlns='urn:xmpp:openpgp:0'>\
             <to jid='bob@example.com'/>\
             <time stamp='2026-06-15T12:00:00Z'/>\
             <payload xmlns='jabber:client'>{open}hi{close}</payload>\
             </signcrypt>"
        );
        let err = unwrap_signcrypt(&signcrypt_xml)
            .expect_err("20_000-deep signcrypt XML must fail cleanly without stack overflow");
        assert!(matches!(err, SigncryptError::MalformedXml(_)));

        let payload_xml = format!("<payload xmlns='urn:xmpp:openpgp:0'>{open}hi{close}</payload>");
        assert!(
            parse_payload_envelope(&payload_xml).is_none(),
            "20_000-deep payload XML must return None without stack overflow"
        );

        let now = DateTime::parse_from_rfc3339("2026-06-15T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let wrap_err = wrap_for_signcrypt_with_rpad_len(
            &payload_xml,
            &["bob@example.com".to_string()],
            now,
            16,
        )
        .expect_err("20_000-deep payload wrap must fail cleanly without stack overflow");
        assert!(matches!(wrap_err, SigncryptError::MalformedXml(_)));
    }
}

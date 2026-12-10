// @scope.file yakyu_xmpp.sasl
// @hash sha256:8ddf995c0e0688d5
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// Implement Sans-I/O RFC 5802 / 7677 SCRAM (SHA-512, SHA-256, SHA-1), PLAIN, XEP-0388 SASL2, and XEP-0484 FAST HT-SHA-256-NONE authentication state machines and stanza codecs.
// Keeps all cryptographic derivation pure Rust and WASM-safe, enforcing constant-time server signature verification and SASLPrep username escaping.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use minidom::Element;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::{Sha256, Sha512};

use crate::error::{Result, XmppError};
use crate::ns;

/// XEP-0484 FAST mechanism used for token-based zero-password re-authentication.
pub const FAST_MECHANISM_SHA256_NONE: &str = "HT-SHA-256-NONE";

/// Supported SCRAM hash variants ordered by cryptographic preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScramMechanism {
    ScramSha512,
    ScramSha256,
    ScramSha1,
}

impl ScramMechanism {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScramSha512 => "SCRAM-SHA-512",
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha1 => "SCRAM-SHA-1",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "SCRAM-SHA-512" => Some(Self::ScramSha512),
            "SCRAM-SHA-256" => Some(Self::ScramSha256),
            "SCRAM-SHA-1" => Some(Self::ScramSha1),
            _ => None,
        }
    }
}

/// Supported SASL mechanisms for legacy RFC 6120 or XEP-0388 SASL2 negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaslMechanism {
    Scram(ScramMechanism),
    Plain,
}

impl SaslMechanism {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scram(m) => m.as_str(),
            Self::Plain => "PLAIN",
        }
    }
}

/// Select the strongest mutually supported SASL mechanism from a server's advertised list.
pub fn select_best_mechanism(advertised: &[String]) -> Option<SaslMechanism> {
    let preference = [
        ("SCRAM-SHA-512", SaslMechanism::Scram(ScramMechanism::ScramSha512)),
        ("SCRAM-SHA-256", SaslMechanism::Scram(ScramMechanism::ScramSha256)),
        ("SCRAM-SHA-1", SaslMechanism::Scram(ScramMechanism::ScramSha1)),
        ("PLAIN", SaslMechanism::Plain),
    ];
    for (name, mech) in preference {
        if advertised.iter().any(|a| a == name) {
            return Some(mech);
        }
    }
    None
}

/// Parse legacy `<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>` from `<stream:features>`.
pub fn parse_sasl_mechanisms(features: &Element) -> Vec<String> {
    features
        .get_child("mechanisms", ns::SASL)
        .map(|m| {
            m.children()
                .filter(|c| c.is("mechanism", ns::SASL))
                .map(|c| c.text().trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Server-advertised XEP-0388 SASL2 capabilities parsed from `<stream:features>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sasl2Capabilities {
    pub mechanisms: Vec<String>,
    pub supports_bind2: bool,
    pub supports_sm: bool,
    pub fast_mechanisms: Vec<String>,
}

/// Parse `<authentication xmlns='urn:xmpp:sasl:2'>` from `<stream:features>`, if advertised.
pub fn parse_sasl2_capabilities(features: &Element) -> Option<Sasl2Capabilities> {
    let auth = features.get_child("authentication", ns::SASL2)?;
    let mechanisms = auth
        .children()
        .filter(|c| c.is("mechanism", ns::SASL2))
        .map(|c| c.text().trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let inline = auth.get_child("inline", ns::SASL2);
    let supports_bind2 = inline
        .and_then(|i| i.get_child("bind", ns::BIND2))
        .is_some();
    let supports_sm = inline.and_then(|i| i.get_child("sm", ns::SM)).is_some();
    let fast_mechanisms = inline
        .and_then(|i| i.get_child("fast", ns::FAST))
        .map(|f| {
            f.children()
                .filter(|c| c.is("mechanism", ns::FAST))
                .map(|c| c.text().trim().to_owned())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    Some(Sasl2Capabilities {
        mechanisms,
        supports_bind2,
        supports_sm,
        fast_mechanisms,
    })
}

/// Persisted XEP-0484 FAST authentication token returned by the server on SASL2 success.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastToken {
    pub token: String,
    #[serde(default)]
    pub expiry: Option<String>,
}

/// Compute XEP-0484 `HT-SHA-256-NONE` initial response bytes:
/// `authcid NUL HMAC-SHA-256(token, "Initiator")`.
pub fn build_fast_response(username: &str, token: &str) -> Vec<u8> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC accepts any key size");
    mac.update(b"Initiator");
    let tag = mac.finalize().into_bytes();

    let mut out = Vec::with_capacity(username.len() + 1 + tag.len());
    out.extend_from_slice(username.as_bytes());
    out.push(0);
    out.extend_from_slice(&tag);
    out
}

/// Compute the expected XEP-0484 `HT-SHA-256-NONE` server proof: `HMAC-SHA-256(token, "Responder")`.
pub fn compute_fast_server_proof(token: &str) -> [u8; 32] {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(token.as_bytes()).expect("HMAC accepts any key size");
    mac.update(b"Responder");
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Verify the XEP-0484 `HT-SHA-256-NONE` server proof returned in SASL2 `<additional-data>`.
/// Computes `HMAC-SHA-256(token, "Responder")` and constant-time compares it against
/// `additional_data` (which must be `Some` and exactly 32 bytes).
pub fn verify_fast_server_proof(token: &str, additional_data: Option<&[u8]>) -> Result<()> {
    let provided = additional_data.ok_or_else(|| {
        XmppError::FastServerProofFailed(
            "SASL2 FAST <success/> missing required <additional-data> server proof".into(),
        )
    })?;
    if provided.len() != 32 {
        return Err(XmppError::FastServerProofFailed(format!(
            "SASL2 FAST server proof invalid length: expected 32 bytes, got {}",
            provided.len()
        )));
    }
    let expected = compute_fast_server_proof(token);
    if !ct_eq(provided, &expected) {
        return Err(XmppError::FastServerProofFailed(
            "SASL2 FAST server proof HMAC mismatch".into(),
        ));
    }
    Ok(())
}

/// Build an RFC 4616 SASL `PLAIN` initial response (`\0username\0password`) as raw bytes.
pub fn build_plain_response(username: &str, password: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(username.len() + password.len() + 2);
    out.push(0);
    out.extend_from_slice(username.as_bytes());
    out.push(0);
    out.extend_from_slice(password.as_bytes());
    out
}

/// Build a legacy RFC 6120 `<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='...'>...</auth>`.
pub fn build_sasl_auth_element(mechanism: &str, initial_response: Option<&[u8]>) -> Element {
    let mut builder = Element::builder("auth", ns::SASL).attr(crate::nc("mechanism"), mechanism);
    if let Some(bytes) = initial_response {
        if bytes.is_empty() {
            builder = builder.append("=");
        } else {
            builder = builder.append(B64.encode(bytes));
        }
    }
    builder.build()
}

/// Build a legacy RFC 6120 `<response xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>...</response>`.
pub fn build_sasl_response_element(response_bytes: &[u8]) -> Element {
    let mut builder = Element::builder("response", ns::SASL);
    if !response_bytes.is_empty() {
        builder = builder.append(B64.encode(response_bytes));
    }
    builder.build()
}

/// Options for constructing a XEP-0388 `<authenticate xmlns='urn:xmpp:sasl:2'>` element.
#[derive(Debug, Clone, Default)]
pub struct Sasl2AuthenticateOptions {
    pub mechanism: String,
    pub initial_response: Vec<u8>,
    pub user_agent_id: Option<String>,
    pub software: Option<String>,
    pub device: Option<String>,
    pub bind_tag: Option<String>,
    pub use_fast: bool,
    pub invalidate_fast: bool,
    pub request_fast_token: bool,
    pub resume_sm: Option<(String, u32)>,
}

/// Build a XEP-0388 `<authenticate xmlns='urn:xmpp:sasl:2'>` element with optional Bind 2 / FAST / SM inline children.
pub fn build_sasl2_authenticate(opts: &Sasl2AuthenticateOptions) -> Element {
    let mut auth = Element::builder("authenticate", ns::SASL2)
        .attr(crate::nc("mechanism"), opts.mechanism.as_str())
        .append(
            Element::builder("initial-response", ns::SASL2)
                .append(B64.encode(&opts.initial_response))
                .build(),
        );

    if let Some(ua_id) = &opts.user_agent_id {
        let mut ua = Element::builder("user-agent", ns::SASL2).attr(crate::nc("id"), ua_id.as_str());
        if let Some(sw) = &opts.software {
            ua = ua.append(
                Element::builder("software", ns::SASL2)
                    .append(sw.as_str())
                    .build(),
            );
        }
        if let Some(dev) = &opts.device {
            ua = ua.append(
                Element::builder("device", ns::SASL2)
                    .append(dev.as_str())
                    .build(),
            );
        }
        auth = auth.append(ua.build());
    }

    if opts.use_fast {
        let mut fast = Element::builder("fast", ns::FAST);
        if opts.invalidate_fast {
            fast = fast.attr(crate::nc("invalidate"), "true");
        }
        auth = auth.append(fast.build());
    }

    if opts.request_fast_token {
        auth = auth.append(
            Element::builder("request-token", ns::FAST)
                .attr(crate::nc("mechanism"), FAST_MECHANISM_SHA256_NONE)
                .build(),
        );
    }

    if let Some((previd, h)) = &opts.resume_sm {
        auth = auth.append(
            Element::builder("resume", ns::SM)
                .attr(crate::nc("previd"), previd.as_str())
                .attr(crate::nc("h"), h.to_string())
                .build(),
        );
    }
    if let Some(tag) = &opts.bind_tag {
        let mut bind = Element::builder("bind", ns::BIND2);
        if !tag.is_empty() {
            bind = bind.append(
                Element::builder("tag", ns::BIND2)
                    .append(tag.as_str())
                    .build(),
            );
        }
        auth = auth.append(bind.build());
    }

    auth.build()
}

/// Build a XEP-0388 `<response xmlns='urn:xmpp:sasl:2'>...</response>`.
pub fn build_sasl2_response(response_bytes: &[u8]) -> Element {
    Element::builder("response", ns::SASL2)
        .append(B64.encode(response_bytes))
        .build()
}

/// Parsed outcome of a XEP-0388 SASL2 server response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sasl2Reply {
    Challenge(Vec<u8>),
    Success {
        authorization_identifier: String,
        additional_data: Option<Vec<u8>>,
        fast_token: Option<FastToken>,
        bound: bool,
        resumed_h: Option<u32>,
        resumed_previd: Option<String>,
    },
    Failure {
        condition: String,
        text: Option<String>,
    },
}

/// Parse a `<challenge>`, `<success>`, or `<failure>` element in `urn:xmpp:sasl:2`.
pub fn parse_sasl2_reply(el: &Element) -> Result<Sasl2Reply> {
    if el.ns() != ns::SASL2 {
        return Err(XmppError::Auth(format!(
            "unexpected namespace in SASL2 reply: {}",
            el.ns()
        )));
    }
    match el.name() {
        "challenge" => {
            let decoded = B64
                .decode(el.text().trim())
                .map_err(|e| XmppError::Auth(format!("invalid base64 in SASL2 challenge: {e}")))?;
            Ok(Sasl2Reply::Challenge(decoded))
        }
        "success" => {
            let authzid = el
                .get_child("authorization-identifier", ns::SASL2)
                .map(|c| c.text().trim().to_owned())
                .ok_or_else(|| {
                    XmppError::Auth("SASL2 success missing authorization-identifier".into())
                })?;
            let additional_data = match el.get_child("additional-data", ns::SASL2) {
                Some(ad) => Some(B64.decode(ad.text().trim()).map_err(|e| {
                    XmppError::Auth(format!("invalid base64 in SASL2 additional-data: {e}"))
                })?),
                None => None,
            };
            let fast_token = el.get_child("token", ns::FAST).and_then(|t| {
                let token = t.attr("token")?.to_owned();
                if token.is_empty() {
                    return None;
                }
                let expiry = t.attr("expiry").map(str::to_owned);
                Some(FastToken { token, expiry })
            });
            let bound = el.get_child("bound", ns::BIND2).is_some();
            let resumed_el = el.get_child("resumed", ns::SM);
            let resumed_h = resumed_el
                .and_then(|r| r.attr("h"))
                .and_then(|h| h.parse::<u32>().ok());
            let resumed_previd = resumed_el
                .and_then(|r| r.attr("previd"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            Ok(Sasl2Reply::Success {
                authorization_identifier: authzid,
                additional_data,
                fast_token,
                bound,
                resumed_h,
                resumed_previd,
            })
        }
        "failure" => {
            let condition = el
                .children()
                .find(|c| c.ns() == ns::SASL && c.name() != "text")
                .map(|c| c.name().to_owned())
                .unwrap_or_else(|| "unknown".to_owned());
            let text = el
                .get_child("text", ns::SASL2)
                .or_else(|| el.get_child("text", ns::SASL))
                .map(|t| t.text());
            Ok(Sasl2Reply::Failure { condition, text })
        }
        other => Err(XmppError::Auth(format!("unexpected SASL2 element: {other}"))),
    }
}

/// Escape RFC 5802 username characters (`=` -> `=3D`, `,` -> `=2C`).
fn escape_scram_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len());
    for ch in username.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            _ => out.push(ch),
        }
    }
    out
}

/// Constant-time byte slice equality check to prevent timing leaks on server signature verification.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).collect()
}

fn generate_nonce() -> String {
    let mut raw = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut raw);
    B64.encode(raw)
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an owned byte.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn zeroize_vec(vec: &mut Vec<u8>) {
    zeroize_bytes(vec.as_mut_slice());
    for slot in vec.spare_capacity_mut() {
        // SAFETY: `slot` points to owned spare allocation inside `vec`.
        unsafe {
            std::ptr::write_volatile(slot.as_mut_ptr(), 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    vec.clear();
}

fn zeroize_string(s: &mut String) {
    // SAFETY: We own the String's underlying Vec<u8> and immediately clear it after wiping.
    unsafe {
        zeroize_vec(s.as_mut_vec());
    }
}

fn compute_scram_crypto(
    mechanism: ScramMechanism,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    auth_message: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    match mechanism {
        ScramMechanism::ScramSha1 => {
            let mut salted = [0u8; 20];
            pbkdf2_hmac::<Sha1>(password, salt, iterations, &mut salted);

            let mut ck_mac = Hmac::<Sha1>::new_from_slice(&salted).expect("hmac");
            ck_mac.update(b"Client Key");
            let mut client_key = ck_mac.finalize().into_bytes();

            let mut stored_key = Sha1::digest(client_key);

            let mut cs_mac = Hmac::<Sha1>::new_from_slice(&stored_key).expect("hmac");
            cs_mac.update(auth_message);
            let mut client_signature = cs_mac.finalize().into_bytes();
            let client_proof = xor_bytes(&client_key, &client_signature);

            let mut sk_mac = Hmac::<Sha1>::new_from_slice(&salted).expect("hmac");
            sk_mac.update(b"Server Key");
            let mut server_key = sk_mac.finalize().into_bytes();

            let mut ss_mac = Hmac::<Sha1>::new_from_slice(&server_key).expect("hmac");
            ss_mac.update(auth_message);
            let server_signature = ss_mac.finalize().into_bytes().to_vec();

            zeroize_bytes(&mut salted);
            zeroize_bytes(&mut client_key);
            zeroize_bytes(&mut stored_key);
            zeroize_bytes(&mut client_signature);
            zeroize_bytes(&mut server_key);

            (client_proof, server_signature)
        }
        ScramMechanism::ScramSha256 => {
            let mut salted = [0u8; 32];
            pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut salted);

            let mut ck_mac = Hmac::<Sha256>::new_from_slice(&salted).expect("hmac");
            ck_mac.update(b"Client Key");
            let mut client_key = ck_mac.finalize().into_bytes();

            let mut stored_key = Sha256::digest(client_key);

            let mut cs_mac = Hmac::<Sha256>::new_from_slice(&stored_key).expect("hmac");
            cs_mac.update(auth_message);
            let mut client_signature = cs_mac.finalize().into_bytes();
            let client_proof = xor_bytes(&client_key, &client_signature);

            let mut sk_mac = Hmac::<Sha256>::new_from_slice(&salted).expect("hmac");
            sk_mac.update(b"Server Key");
            let mut server_key = sk_mac.finalize().into_bytes();

            let mut ss_mac = Hmac::<Sha256>::new_from_slice(&server_key).expect("hmac");
            ss_mac.update(auth_message);
            let server_signature = ss_mac.finalize().into_bytes().to_vec();

            zeroize_bytes(&mut salted);
            zeroize_bytes(&mut client_key);
            zeroize_bytes(&mut stored_key);
            zeroize_bytes(&mut client_signature);
            zeroize_bytes(&mut server_key);

            (client_proof, server_signature)
        }
        ScramMechanism::ScramSha512 => {
            let mut salted = [0u8; 64];
            pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut salted);

            let mut ck_mac = Hmac::<Sha512>::new_from_slice(&salted).expect("hmac");
            ck_mac.update(b"Client Key");
            let mut client_key = ck_mac.finalize().into_bytes();

            let mut stored_key = Sha512::digest(client_key);

            let mut cs_mac = Hmac::<Sha512>::new_from_slice(&stored_key).expect("hmac");
            cs_mac.update(auth_message);
            let mut client_signature = cs_mac.finalize().into_bytes();
            let client_proof = xor_bytes(&client_key, &client_signature);

            let mut sk_mac = Hmac::<Sha512>::new_from_slice(&salted).expect("hmac");
            sk_mac.update(b"Server Key");
            let mut server_key = sk_mac.finalize().into_bytes();

            let mut ss_mac = Hmac::<Sha512>::new_from_slice(&server_key).expect("hmac");
            ss_mac.update(auth_message);
            let server_signature = ss_mac.finalize().into_bytes().to_vec();

            zeroize_bytes(&mut salted);
            zeroize_bytes(&mut client_key);
            zeroize_bytes(&mut stored_key);
            zeroize_bytes(&mut client_signature);
            zeroize_bytes(&mut server_key);

            (client_proof, server_signature)
        }
    }
}

/// RFC 5802 / RFC 7677 SCRAM client state machine supporting SHA-1, SHA-256, and SHA-512.
#[derive(Clone)]
pub struct ScramClient {
    mechanism: ScramMechanism,
    username: String,
    password: String,
    client_nonce: String,
    client_first_bare: String,
    expected_server_signature: Option<Vec<u8>>,
}

impl Drop for ScramClient {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
        if let Some(ref mut sig) = self.expected_server_signature {
            zeroize_vec(sig);
        }
    }
}

impl std::fmt::Debug for ScramClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramClient")
            .field("mechanism", &self.mechanism)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("client_nonce", &self.client_nonce)
            .finish()
    }
}

impl ScramClient {
    /// Create a new SCRAM client with a cryptographically random client nonce.
    pub fn new(
        mechanism: ScramMechanism,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self::with_nonce(mechanism, username, password, generate_nonce())
    }

    /// Create a new SCRAM client with a caller-supplied nonce (useful for deterministic RFC test vectors).
    pub fn with_nonce(
        mechanism: ScramMechanism,
        username: impl Into<String>,
        password: impl Into<String>,
        nonce: impl Into<String>,
    ) -> Self {
        let username = username.into();
        let password = password.into();
        let client_nonce = nonce.into();
        let escaped = escape_scram_username(&username);
        let client_first_bare = format!("n={escaped},r={client_nonce}");
        Self {
            mechanism,
            username,
            password,
            client_nonce,
            client_first_bare,
            expected_server_signature: None,
        }
    }

    pub fn mechanism(&self) -> ScramMechanism {
        self.mechanism
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    /// Produce the GS2-header-prefixed `client-first-message` (`n,,n=<user>,r=<nonce>`).
    pub fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare)
    }

    /// Process the server's `server-first-message` and return `client-final-message`.
    pub fn process_server_first(&mut self, server_first: &str) -> Result<String> {
        let mut combined_nonce: Option<&str> = None;
        let mut salt_b64: Option<&str> = None;
        let mut iter_str: Option<&str> = None;

        for part in server_first.split(',') {
            if part.starts_with("m=") {
                return Err(XmppError::Auth(
                    "SCRAM server-first contains unsupported mandatory extension (m=)".into(),
                ));
            }
            if let Some(v) = part.strip_prefix("r=") {
                combined_nonce = Some(v);
            } else if let Some(v) = part.strip_prefix("s=") {
                salt_b64 = Some(v);
            } else if let Some(v) = part.strip_prefix("i=") {
                iter_str = Some(v);
            }
        }

        let r = combined_nonce
            .ok_or_else(|| XmppError::Auth("SCRAM server-first missing nonce (r=)".into()))?;
        if !r.starts_with(&self.client_nonce) || r.len() <= self.client_nonce.len() {
            return Err(XmppError::Auth(
                "SCRAM server nonce does not extend client nonce".into(),
            ));
        }

        let s_b64 =
            salt_b64.ok_or_else(|| XmppError::Auth("SCRAM server-first missing salt (s=)".into()))?;
        let salt = B64
            .decode(s_b64)
            .map_err(|e| XmppError::Auth(format!("SCRAM invalid base64 salt: {e}")))?;

        let iterations: u32 = iter_str
            .ok_or_else(|| XmppError::Auth("SCRAM server-first missing iterations (i=)".into()))?
            .parse()
            .map_err(|e| XmppError::Auth(format!("SCRAM invalid iteration count: {e}")))?;
        if iterations == 0 || iterations > 1_000_000 {
            return Err(XmppError::Auth(format!(
                "SCRAM iteration count out of safe bounds: {iterations}"
            )));
        }

        // GS2 header "n,," base64-encoded is "biws".
        let client_final_without_proof = format!("c=biws,r={r}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );

        let (client_proof, server_signature) = compute_scram_crypto(
            self.mechanism,
            self.password.as_bytes(),
            &salt,
            iterations,
            auth_message.as_bytes(),
        );
        self.expected_server_signature = Some(server_signature);

        Ok(format!(
            "{},p={}",
            client_final_without_proof,
            B64.encode(&client_proof)
        ))
    }

    /// Verify the server's `server-final-message` (`v=<base64-server-signature>`).
    pub fn verify_server_final(&self, server_final: &str) -> Result<()> {
        let expected = self.expected_server_signature.as_ref().ok_or_else(|| {
            XmppError::Auth("SCRAM verify_server_final called before process_server_first".into())
        })?;

        let mut verifier_b64: Option<&str> = None;
        for part in server_final.split(',') {
            if let Some(err) = part.strip_prefix("e=") {
                return Err(XmppError::AuthRefused(format!("SCRAM server error: {err}")));
            }
            if let Some(v) = part.strip_prefix("v=") {
                verifier_b64 = Some(v);
            }
        }

        let v_b64 = verifier_b64.ok_or_else(|| {
            XmppError::Auth("SCRAM server-final missing verifier (v=)".into())
        })?;
        let provided = B64
            .decode(v_b64)
            .map_err(|e| XmppError::Auth(format!("SCRAM invalid base64 verifier: {e}")))?;

        if !ct_eq(&provided, expected) {
            return Err(XmppError::Auth(
                "SCRAM server signature verification failed".into(),
            ));
        }
        Ok(())
    }
}

/// Minimal SCRAM server verifier helper used by `mock` and tests to validate client proofs
/// and emit genuine RFC 5802 / 7677 server challenges and signatures.
pub struct ScramServerVerifier {
    mechanism: ScramMechanism,
    expected_username: String,
    password: String,
    salt: Vec<u8>,
    iterations: u32,
    server_nonce_suffix: String,
    client_first_bare: String,
    server_first: String,
}

impl ScramServerVerifier {
    pub fn new(
        mechanism: ScramMechanism,
        expected_username: impl Into<String>,
        password: impl Into<String>,
        salt: Vec<u8>,
        iterations: u32,
        server_nonce_suffix: impl Into<String>,
    ) -> Self {
        Self {
            mechanism,
            expected_username: expected_username.into(),
            password: password.into(),
            salt,
            iterations,
            server_nonce_suffix: server_nonce_suffix.into(),
            client_first_bare: String::new(),
            server_first: String::new(),
        }
    }

    pub fn handle_client_first(&mut self, client_first: &str) -> Result<String> {
        let bare = client_first
            .strip_prefix("n,,")
            .ok_or_else(|| XmppError::Auth("expected GS2 header n,,".into()))?;
        let mut user: Option<&str> = None;
        let mut r: Option<&str> = None;
        for part in bare.split(',') {
            if let Some(u) = part.strip_prefix("n=") {
                user = Some(u);
            } else if let Some(nonce) = part.strip_prefix("r=") {
                r = Some(nonce);
            }
        }
        let user = user.ok_or_else(|| XmppError::Auth("missing n=".into()))?;
        if user != escape_scram_username(&self.expected_username) {
            return Err(XmppError::AuthRefused("unknown username".into()));
        }
        let client_nonce = r.ok_or_else(|| XmppError::Auth("missing r=".into()))?;
        let combined = format!("{client_nonce}{}", self.server_nonce_suffix);
        let server_first = format!(
            "r={},s={},i={}",
            combined,
            B64.encode(&self.salt),
            self.iterations
        );
        self.client_first_bare = bare.to_owned();
        self.server_first = server_first.clone();
        Ok(server_first)
    }

    pub fn handle_client_final(&self, client_final: &str) -> Result<String> {
        let (without_proof, proof_b64) = client_final
            .rsplit_once(",p=")
            .ok_or_else(|| XmppError::Auth("missing proof p=".into()))?;
        let provided_proof = B64
            .decode(proof_b64)
            .map_err(|e| XmppError::Auth(format!("invalid proof b64: {e}")))?;

        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, self.server_first, without_proof
        );
        let (expected_proof, server_sig) = compute_scram_crypto(
            self.mechanism,
            self.password.as_bytes(),
            &self.salt,
            self.iterations,
            auth_message.as_bytes(),
        );
        if !ct_eq(&provided_proof, &expected_proof) {
            return Err(XmppError::AuthRefused("invalid client proof".into()));
        }
        Ok(format!("v={}", B64.encode(server_sig)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn rfc5802_scram_sha1_test_vector() {
        // RFC 5802 Section 5
        let mut client = ScramClient::with_nonce(
            ScramMechanism::ScramSha1,
            "user",
            "pencil",
            "fyko+d2lbbFgONRv9qkxdawL",
        );
        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL"
        );

        let server_first =
            "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";
        let client_final = client.process_server_first(server_first).unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="
        );

        let server_final = "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=";
        client.verify_server_final(server_final).unwrap();

        // Tampered server signature must fail.
        assert!(client
            .verify_server_final("v=AAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .is_err());
    }

    #[test]
    fn rfc7677_scram_sha256_test_vector() {
        // RFC 7677 Section 3
        let mut client = ScramClient::with_nonce(
            ScramMechanism::ScramSha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO",
        );
        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );

        let server_first =
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.process_server_first(server_first).unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );

        let server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
        client.verify_server_final(server_final).unwrap();
    }

    #[test]
    fn scram_sha512_full_handshake_and_wrong_password_rejected() {
        let mut client = ScramClient::new(ScramMechanism::ScramSha512, "alice=1,2", "s3cr3t!");
        let mut server = ScramServerVerifier::new(
            ScramMechanism::ScramSha512,
            "alice=1,2",
            "s3cr3t!",
            b"random-salt-16by".to_vec(),
            4096,
            "server-suffix-99",
        );
        let c1 = client.client_first_message();
        assert!(c1.contains("n=alice=3D1=2C2,r="));
        let s1 = server.handle_client_first(&c1).unwrap();
        let c2 = client.process_server_first(&s1).unwrap();
        let s2 = server.handle_client_final(&c2).unwrap();
        client.verify_server_final(&s2).unwrap();

        // Wrong password fails server verification.
        let mut bad_client = ScramClient::new(ScramMechanism::ScramSha512, "alice=1,2", "wrong");
        let mut server2 = ScramServerVerifier::new(
            ScramMechanism::ScramSha512,
            "alice=1,2",
            "s3cr3t!",
            b"random-salt-16by".to_vec(),
            4096,
            "server-suffix-99",
        );
        let s1 = server2
            .handle_client_first(&bad_client.client_first_message())
            .unwrap();
        let c2 = bad_client.process_server_first(&s1).unwrap();
        assert!(server2.handle_client_final(&c2).is_err());
    }

    #[test]
    fn plain_and_fast_and_sasl2_builders() {
        assert_eq!(build_plain_response("bob", "pw"), b"\0bob\0pw");

        let fast_resp = build_fast_response("bob", "secret-token");
        assert!(fast_resp.starts_with(b"bob\0"));
        assert_eq!(fast_resp.len(), 4 + 32);

        let auth_el = build_sasl2_authenticate(&Sasl2AuthenticateOptions {
            mechanism: FAST_MECHANISM_SHA256_NONE.into(),
            initial_response: fast_resp,
            user_agent_id: Some("8a1f5c1e-2f7b-4d8e-9b0a-3c4d5e6f7a8b".into()),
            software: Some("Yakyu".into()),
            device: Some("CLI".into()),
            bind_tag: Some("yakyu-cli".into()),
            use_fast: true,
            invalidate_fast: false,
            request_fast_token: true,
            resume_sm: None,
        });
        assert!(auth_el.is("authenticate", ns::SASL2));
        assert_eq!(auth_el.attr("mechanism"), Some(FAST_MECHANISM_SHA256_NONE));
        assert!(auth_el.get_child("fast", ns::FAST).is_some());
        assert!(auth_el.get_child("request-token", ns::FAST).is_some());
        assert!(auth_el.get_child("bind", ns::BIND2).is_some());

        let success_xml = format!(
            "<success xmlns='{}'><authorization-identifier>bob@example.com/yakyu.1</authorization-identifier><token xmlns='{}' token='tok123' expiry='2027-01-01T00:00:00Z'/><bound xmlns='{}'/></success>",
            ns::SASL2,
            ns::FAST,
            ns::BIND2
        );
        let parsed = parse_sasl2_reply(&Element::from_str(&success_xml).unwrap()).unwrap();
        assert_eq!(
            parsed,
            Sasl2Reply::Success {
                authorization_identifier: "bob@example.com/yakyu.1".into(),
                additional_data: None,
                fast_token: Some(FastToken {
                    token: "tok123".into(),
                    expiry: Some("2027-01-01T00:00:00Z".into()),
                }),
                bound: true,
                resumed_h: None,
                resumed_previd: None,
            }
        );

        let resumed_xml = format!(
            "<success xmlns='{}'><authorization-identifier>bob@example.com/yakyu.1</authorization-identifier><resumed xmlns='{}' previd='sm-prev-42' h='7'/></success>",
            ns::SASL2,
            ns::SM
        );
        let resumed_parsed = parse_sasl2_reply(&Element::from_str(&resumed_xml).unwrap()).unwrap();
        assert_eq!(
            resumed_parsed,
            Sasl2Reply::Success {
                authorization_identifier: "bob@example.com/yakyu.1".into(),
                additional_data: None,
                fast_token: None,
                bound: false,
                resumed_h: Some(7),
                resumed_previd: Some("sm-prev-42".into()),
            }
        );
    }

    #[test]
    fn mechanism_selection_prefers_strongest_scram() {
        let list = vec![
            "PLAIN".into(),
            "SCRAM-SHA-1".into(),
            "SCRAM-SHA-256".into(),
            "SCRAM-SHA-512".into(),
        ];
        assert_eq!(
            select_best_mechanism(&list),
            Some(SaslMechanism::Scram(ScramMechanism::ScramSha512))
        );
        assert_eq!(
            select_best_mechanism(&["PLAIN".into()]),
            Some(SaslMechanism::Plain)
        );
    }

    #[test]
    fn verify_fast_server_proof_checks_hmac_missing_wrong_bytes_and_length() {
        let token = "fast-secret-token-484";
        let valid_proof = compute_fast_server_proof(token);
        verify_fast_server_proof(token, Some(&valid_proof)).expect("valid proof must succeed");

        // Missing additional_data must fail with FastServerProofFailed.
        let missing = verify_fast_server_proof(token, None);
        assert!(
            matches!(missing, Err(XmppError::FastServerProofFailed(_))),
            "expected FastServerProofFailed on None, got {missing:?}"
        );

        // Wrong bytes of valid 32-byte length must fail with FastServerProofFailed.
        let mut wrong_bytes = valid_proof;
        wrong_bytes[0] ^= 0x01;
        let bad = verify_fast_server_proof(token, Some(&wrong_bytes));
        assert!(
            matches!(bad, Err(XmppError::FastServerProofFailed(_))),
            "expected FastServerProofFailed on wrong bytes, got {bad:?}"
        );

        // Wrong token must fail.
        let wrong_token = verify_fast_server_proof("other-token", Some(&valid_proof));
        assert!(matches!(
            wrong_token,
            Err(XmppError::FastServerProofFailed(_))
        ));

        // Wrong length (empty, short, long) must fail with FastServerProofFailed.
        for bad_len in [&[][..], &valid_proof[..31], &[0u8; 33][..]] {
            let res = verify_fast_server_proof(token, Some(bad_len));
            assert!(
                matches!(res, Err(XmppError::FastServerProofFailed(_))),
                "expected FastServerProofFailed on len {}, got {res:?}",
                bad_len.len()
            );
        }
    }

    #[test]
    fn scram_rejects_mandatory_extension_m_attribute() {
        let mut client = ScramClient::with_nonce(
            ScramMechanism::ScramSha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO",
        );
        let server_first_with_m =
            "m=future-ext,r=rOprNGfwEbeRWgbNEkqOserver,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let err = client
            .process_server_first(server_first_with_m)
            .expect_err("RFC 5802 §5.1 mandatory m= extension must be rejected");
        assert!(matches!(err, XmppError::Auth(ref msg) if msg.contains("m=")));
    }
}

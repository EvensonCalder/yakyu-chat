// @scope.file yakyu_xmpp.transport
// @hash sha256:769ab05a20f104f6
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// Define the platform-agnostic `XmppTransport` async trait, `TransportFrame` enum, and incremental `XmlStreamFramer` supporting both RFC 6120 TCP streams and RFC 7395 WebSocket frames.
// Preserves root `<stream:stream>` namespace declarations for top-level stanza parsing in `minidom`, rejects `<!DOCTYPE`/`<!ENTITY`, and handles arbitrary UTF-8 chunk boundaries.

use std::collections::VecDeque;
use std::str::FromStr;

use bytes::{Buf, BytesMut};
use minidom::Element;
use serde::{Deserialize, Serialize};

use crate::error::{Result, XmppError};
use crate::ns;

/// Observed TLS protocol version, key exchange group, or cipher suite identifier and name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsAlgorithmInfo {
    pub id: u16,
    pub name: String,
}

/// Warning for an obsolete or prohibited TLS parameter observed on a live connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsObsoleteWarning {
    pub id: u16,
    pub kind: String,
    pub reason: String,
}

/// Live transport security report matching `@fluux/sdk`'s `ConnectionSecurity` JSON contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSecurityReport {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(default)]
    pub version: Option<TlsAlgorithmInfo>,
    #[serde(default)]
    pub group: Option<TlsAlgorithmInfo>,
    #[serde(default)]
    pub suite: Option<TlsAlgorithmInfo>,
    #[serde(default)]
    pub obsolete: Vec<TlsObsoleteWarning>,
}

impl ConnectionSecurityReport {
    /// Report emitted when a connection is disconnected or errored.
    pub fn disconnected() -> Self {
        Self {
            status: "disconnected".to_owned(),
            route: None,
            identity: None,
            version: None,
            group: None,
            suite: None,
            obsolete: Vec::new(),
        }
    }

    /// Report emitted for a WebSocket transport (`wss:` vs `ws:`).
    pub fn for_websocket(is_wss: bool) -> Self {
        Self {
            status: if is_wss {
                "unknown".to_owned()
            } else {
                "plaintext".to_owned()
            },
            route: Some("websocket".to_owned()),
            identity: Some(if is_wss {
                "browser".to_owned()
            } else {
                "unknown".to_owned()
            }),
            version: None,
            group: None,
            suite: None,
            obsolete: Vec::new(),
        }
    }
}

/// Platform-conditional `Send` bound: requires `Send` on native targets while allowing `!Send` JS handles on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
pub trait MaybeSend: Send {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + ?Sized> MaybeSend for T {}

#[cfg(target_arch = "wasm32")]
pub trait MaybeSend {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> MaybeSend for T {}

/// Wire framing mode negotiated by a transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportMode {
    /// RFC 6120 TCP/TLS stream (`<stream:stream ...>` / `</stream:stream>`).
    TcpStream,
    /// RFC 7395 WebSocket subprotocol `"xmpp"` (`<open .../>` / `<close .../>`).
    WebSocket,
}

/// Decoded top-level XMPP wire frame emitted by a transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportFrame {
    /// Stream opened (`<stream:stream ...>` on TCP or `<open .../>` on WebSocket).
    StreamOpen(Element),
    /// A complete top-level XML element (`<stream:features>`, `<message>`, `<iq>`, `<presence>`, SASL, SM, etc.).
    Element(Element),
    /// Stream closed (`</stream:stream>` on TCP or `<close .../>` on WebSocket).
    StreamClose,
}

/// Platform-agnostic asynchronous XMPP transport abstraction.
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
pub trait XmppTransport: MaybeSend {
    /// Framing mode (`TcpStream` vs `WebSocket`) so `XmppClient` knows how to open/close streams.
    fn mode(&self) -> TransportMode;

    /// Send a raw XML string (e.g. `<stream:stream ...>`, `</stream:stream>`, or serialized element).
    async fn send_raw(&mut self, xml: &str) -> Result<()>;

    /// Serialize and send a `minidom::Element`.
    async fn send_element(&mut self, el: &Element) -> Result<()> {
        let xml = element_to_xml(el)?;
        self.send_raw(&xml).await
    }

    /// Receive the next decoded XMPP frame, or `Ok(None)` on clean EOF.
    async fn next_frame(&mut self) -> Result<Option<TransportFrame>>;

    /// Whether this transport is currently plaintext and supports RFC 6120 STARTTLS upgrade.
    fn supports_starttls(&self) -> bool {
        false
    }

    /// Upgrade an underlying plaintext TCP connection to TLS after receiving `<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`.
    async fn upgrade_tls(&mut self, _domain: &str) -> Result<()> {
        Err(XmppError::Tls(
            "STARTTLS upgrade not supported by this transport".into(),
        ))
    }

    /// Close the underlying transport connection cleanly.
    async fn close(&mut self) -> Result<()>;

    /// Return the live transport TLS/security classification report, if available.
    fn connection_security(&self) -> Option<ConnectionSecurityReport> {
        None
    }
}

/// Serialize a `minidom::Element` to a UTF-8 XML string without an XML declaration.
pub fn element_to_xml(el: &Element) -> Result<String> {
    let mut buf = Vec::new();
    el.write_to(&mut buf)
        .map_err(|e| XmppError::Xml(format!("failed to serialize XML element: {e}")))?;
    String::from_utf8(buf).map_err(|e| XmppError::Xml(format!("non-UTF8 XML output: {e}")))
}

/// Escape attribute values for raw stream-open tags (`<stream:stream ...>`).
pub fn escape_xml_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Build the opening wire string for a stream according to `mode`.
pub fn build_stream_open_xml(mode: TransportMode, domain: &str, from: Option<&str>) -> String {
    let to_esc = escape_xml_attr(domain);
    match mode {
        TransportMode::TcpStream => {
            if let Some(f) = from {
                format!(
                    "<?xml version='1.0'?><stream:stream xmlns='{}' xmlns:stream='{}' to='{}' from='{}' version='1.0'>",
                    ns::JABBER_CLIENT,
                    ns::STREAM,
                    to_esc,
                    escape_xml_attr(f)
                )
            } else {
                format!(
                    "<?xml version='1.0'?><stream:stream xmlns='{}' xmlns:stream='{}' to='{}' version='1.0'>",
                    ns::JABBER_CLIENT,
                    ns::STREAM,
                    to_esc
                )
            }
        }
        TransportMode::WebSocket => {
            if let Some(f) = from {
                format!(
                    "<open xmlns='{}' to='{}' from='{}' version='1.0'/>",
                    ns::FRAMING,
                    to_esc,
                    escape_xml_attr(f)
                )
            } else {
                format!(
                    "<open xmlns='{}' to='{}' version='1.0'/>",
                    ns::FRAMING,
                    to_esc
                )
            }
        }
    }
}

/// Build the closing wire string for a stream according to `mode`.
pub fn build_stream_close_xml(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::TcpStream => "</stream:stream>",
        TransportMode::WebSocket => "<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>",
    }
}

const MAX_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_XML_DEPTH: usize = 64;
const MAX_READY_FRAMES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ScanMode {
    #[default]
    Root,
    RootPi,
    RootComment,
    RootCloseTag {
        quote: Option<u8>,
    },
    RootOpenTag {
        quote: Option<u8>,
    },
    InElemText,
    InElemCdata,
    InElemComment,
    InElemPi,
    InElemDecl {
        quote: Option<u8>,
    },
    InElemTag {
        tag_start: usize,
        is_close: bool,
        quote: Option<u8>,
    },
}

#[derive(Debug, Clone, Default)]
struct ScanState {
    mode: ScanMode,
    frame_start: usize,
    cursor: usize,
    depth: usize,
    #[cfg(test)]
    bytes_scanned: usize,
}

impl ScanState {
    fn reset_frame(&mut self) {
        self.mode = ScanMode::Root;
        self.frame_start = 0;
        self.cursor = 0;
        self.depth = 0;
    }
}

/// Incremental streaming XML framer for RFC 6120 TCP streams and RFC 7395 WebSocket messages.
#[derive(Debug, Clone)]
pub struct XmlStreamFramer {
    buf: BytesMut,
    valid_utf8_len: usize,
    scan: ScanState,
    ready: VecDeque<TransportFrame>,
    pending_error: Option<String>,
    /// Inherited `xmlns` / `xmlns:*` attribute text captured from `<stream:stream ...>`.
    root_ns_attrs: String,
}

impl Default for XmlStreamFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl XmlStreamFramer {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
            valid_utf8_len: 0,
            scan: ScanState::default(),
            ready: VecDeque::new(),
            pending_error: None,
            root_ns_attrs: default_root_ns_attrs(),
        }
    }

    /// Clear buffered bytes, queued frames, and inherited namespace state (call after STARTTLS / SASL restart).
    pub fn reset(&mut self) {
        self.buf.clear();
        self.valid_utf8_len = 0;
        self.scan.reset_frame();
        self.ready.clear();
        self.pending_error = None;
        self.root_ns_attrs = default_root_ns_attrs();
    }

    /// Feed raw bytes from a TCP socket or WebSocket message into the framer.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        if let Some(err_msg) = self.pending_error.take() {
            return Err(XmppError::Xml(err_msg));
        }
        if self.buf.len().saturating_add(bytes.len()) > MAX_BUFFER_BYTES {
            return Err(XmppError::Xml("XML stream buffer exceeded 4 MiB limit".into()));
        }
        self.buf.extend_from_slice(bytes);
        self.drain_frames()
    }

    /// Feed a UTF-8 string chunk into the framer.
    pub fn push_str(&mut self, s: &str) -> Result<()> {
        self.push_bytes(s.as_bytes())
    }

    /// Pop the next decoded frame if one is ready, lazily draining up to [`MAX_READY_FRAMES`]
    /// additional frames from the raw byte buffer when the ready queue becomes empty.
    pub fn next_frame(&mut self) -> Option<TransportFrame> {
        if self.ready.is_empty() && !self.buf.is_empty() && self.pending_error.is_none() {
            if let Err(err) = self.drain_frames() {
                self.pending_error = Some(err.to_string());
            }
        }
        self.ready.pop_front()
    }

    /// Take any deferred framing/XML error that occurred while lazily draining buffered bytes
    /// after a >[`MAX_READY_FRAMES`] burst.
    pub fn take_pending_error(&mut self) -> Option<XmppError> {
        self.pending_error.take().map(XmppError::Xml)
    }

    /// Pop the next decoded frame or surface any deferred XML framing error once all preceding
    /// valid frames have been drained, ensuring errors after >[`MAX_READY_FRAMES`] bursts are
    /// never swallowed as EOF or deadlocked waiting for more bytes.
    pub fn try_next_frame(&mut self) -> Result<Option<TransportFrame>> {
        if let Some(frame) = self.next_frame() {
            return Ok(Some(frame));
        }
        if let Some(err) = self.take_pending_error() {
            return Err(err);
        }
        Ok(None)
    }

    /// Parse a standalone WebSocket text frame (or chunk) and return all extracted frames.
    pub fn parse_frame_str(&mut self, xml: &str) -> Result<Vec<TransportFrame>> {
        self.push_str(xml)?;
        let mut out = Vec::new();
        while let Some(f) = self.try_next_frame()? {
            out.push(f);
        }
        Ok(out)
    }

    fn advance_valid_utf8(&mut self) -> Result<usize> {
        if self.valid_utf8_len < self.buf.len() {
            match std::str::from_utf8(&self.buf[self.valid_utf8_len..]) {
                Ok(_) => self.valid_utf8_len = self.buf.len(),
                Err(e) if e.error_len().is_none() => {
                    self.valid_utf8_len += e.valid_up_to();
                }
                Err(e) => {
                    return Err(XmppError::Xml(format!(
                        "invalid UTF-8 on XML stream: {e}"
                    )));
                }
            }
        }
        Ok(self.valid_utf8_len)
    }

    fn drain_frames(&mut self) -> Result<()> {
        while self.ready.len() < MAX_READY_FRAMES {
            let valid_len = self.advance_valid_utf8()?;
            if valid_len == 0 {
                return Ok(());
            }
            let text = std::str::from_utf8(&self.buf[..valid_len])
                .map_err(|e| XmppError::Xml(format!("UTF-8 error: {e}")))?;

            let Some((consumed, frame_opt)) = scan_next_frame_incremental(text, &mut self.scan)?
            else {
                return Ok(());
            };

            self.buf.advance(consumed);
            self.valid_utf8_len = self.valid_utf8_len.saturating_sub(consumed);
            self.scan.reset_frame();

            if let Some(kind) = frame_opt {
                match kind {
                    RawFrameKind::StreamOpen(open_raw) => {
                        let self_closed = self_close_open_tag(&open_raw);
                        self.root_ns_attrs = extract_ns_decls(&self_closed);
                        let el = self.parse_with_context(&self_closed)?;
                        self.ready.push_back(TransportFrame::StreamOpen(el));
                    }
                    RawFrameKind::StreamClose => {
                        self.ready.push_back(TransportFrame::StreamClose);
                    }
                    RawFrameKind::Element(elem_raw) => {
                        let el = self.parse_with_context(&elem_raw)?;
                        if el.is("open", ns::FRAMING) {
                            self.ready.push_back(TransportFrame::StreamOpen(el));
                        } else if el.is("close", ns::FRAMING) {
                            self.ready.push_back(TransportFrame::StreamClose);
                        } else {
                            self.ready.push_back(TransportFrame::Element(el));
                        }
                    }
                    RawFrameKind::Skip => {}
                }
            }
        }
        Ok(())
    }

    fn parse_with_context(&self, raw_xml: &str) -> Result<Element> {
        let wrapped = format!(
            "<__yakyu_ctx__ {}>{}</__yakyu_ctx__>",
            self.root_ns_attrs, raw_xml
        );
        let wrapper = Element::from_str(&wrapped)
            .map_err(|e| XmppError::Xml(format!("minidom parse error: {e}")))?;
        wrapper
            .children()
            .next()
            .cloned()
            .ok_or_else(|| XmppError::Xml("parsed wrapper contained no child element".into()))
    }
}

fn default_root_ns_attrs() -> String {
    format!(
        "xmlns='{}' xmlns:stream='{}'",
        ns::JABBER_CLIENT,
        ns::STREAM
    )
}

#[derive(Debug)]
enum RawFrameKind {
    StreamOpen(String),
    StreamClose,
    Element(String),
    Skip,
}

/// Convert `<stream:stream ...>` into `<stream:stream .../>` for standalone parsing.
fn self_close_open_tag(tag: &str) -> String {
    let trimmed = tag.trim_end();
    if trimmed.ends_with("/>") {
        trimmed.to_owned()
    } else if let Some(prefix) = trimmed.strip_suffix('>') {
        format!("{prefix}/>")
    } else {
        trimmed.to_owned()
    }
}

/// Extract `xmlns` and `xmlns:*` attribute declarations from an opening tag so top-level stanzas inherit them.
fn extract_ns_decls(self_closed_tag: &str) -> String {
    let mut decls = Vec::new();
    let mut has_default = false;
    let mut has_stream = false;

    let bytes = self_closed_tag.as_bytes();
    let mut i = 0;
    // Skip past tag name
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' || bytes[i] == b'/' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = &self_closed_tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'\'' && bytes[i] != b'"') {
            break;
        }
        let quote = bytes[i];
        let val_start = i;
        i += 1;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        i += 1;
        let quoted_val = &self_closed_tag[val_start..i];
        if name == "xmlns" {
            has_default = true;
            decls.push(format!("{name}={quoted_val}"));
        } else if name.starts_with("xmlns:") {
            if name == "xmlns:stream" {
                has_stream = true;
            }
            decls.push(format!("{name}={quoted_val}"));
        }
    }

    if !has_default {
        decls.push(format!("xmlns='{}'", ns::JABBER_CLIENT));
    }
    if !has_stream {
        decls.push(format!("xmlns:stream='{}'", ns::STREAM));
    }
    decls.join(" ")
}

/// Advance tag scan from `cursor` while respecting `'...'` and `"..."` quotes.
/// Returns `Some(end_exclusive)` when unquoted `>` is found, or `None` with updated `(cursor, quote)`.
fn advance_tag_end(
    bytes: &[u8],
    cursor: &mut usize,
    quote: &mut Option<u8>,
    #[cfg(test)] bytes_scanned: &mut usize,
) -> Option<usize> {
    #[cfg(test)]
    let start = *cursor;
    while *cursor < bytes.len() {
        let b = bytes[*cursor];
        match *quote {
            Some(q) => {
                if b == q {
                    *quote = None;
                }
            }
            None => match b {
                b'\'' | b'"' => *quote = Some(b),
                b'>' => {
                    *cursor += 1;
                    #[cfg(test)]
                    {
                        *bytes_scanned += *cursor - start;
                    }
                    return Some(*cursor);
                }
                _ => {}
            },
        }
        *cursor += 1;
    }
    #[cfg(test)]
    {
        *bytes_scanned += *cursor - start;
    }
    None
}

/// Extract the tag name from `<name ...>`, `</name>`, or `<name/>` (starts right after `<` or `</`).
fn extract_tag_name(s: &str, name_start: usize) -> &str {
    let bytes = s.as_bytes();
    let mut i = name_start;
    while i < bytes.len()
        && !bytes[i].is_ascii_whitespace()
        && bytes[i] != b'>'
        && bytes[i] != b'/'
    {
        i += 1;
    }
    &s[name_start..i]
}

fn is_stream_tag_name(name: &str) -> bool {
    name == "stream:stream" || name == "stream" || name.ends_with(":stream")
}

fn find_bytes_subslice(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || start + needle.len() > haystack.len() {
        return None;
    }
    haystack[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start + rel)
}

/// Incrementally scan the next top-level XML frame from `text` in strictly O(N) total work
/// across arbitrarily trickled chunks by persisting scan cursor & state in `state`.
fn scan_next_frame_incremental(
    text: &str,
    state: &mut ScanState,
) -> Result<Option<(usize, Option<RawFrameKind>)>> {
    let bytes = text.as_bytes();

    loop {
        match state.mode {
            ScanMode::Root => {
                #[cfg(test)]
                let start = state.cursor;
                while state.cursor < bytes.len() && bytes[state.cursor].is_ascii_whitespace() {
                    state.cursor += 1;
                }
                #[cfg(test)]
                {
                    state.bytes_scanned += state.cursor - start;
                }
                if state.cursor == bytes.len() {
                    return Ok(Some((state.cursor, Some(RawFrameKind::Skip))));
                }
                if bytes[state.cursor] != b'<' {
                    let preview: String = text[state.cursor..].chars().take(32).collect();
                    return Err(XmppError::Xml(format!(
                        "unexpected character data outside root element: {:?}",
                        preview
                    )));
                }
                state.frame_start = state.cursor;
                if state.cursor + 1 >= bytes.len() {
                    return Ok(None);
                }
                match bytes[state.cursor + 1] {
                    b'?' => {
                        state.cursor += 2;
                        state.mode = ScanMode::RootPi;
                    }
                    b'!' => {
                        let rest = &text[state.frame_start..];
                        if rest.starts_with("<!--") {
                            state.cursor = state.frame_start + 4;
                            state.mode = ScanMode::RootComment;
                            continue;
                        }
                        let rest_bytes = rest.as_bytes();
                        if rest_bytes.len() < 9
                            && (b"<!DOCTYPE"
                                .get(..rest_bytes.len())
                                .is_some_and(|p| p.eq_ignore_ascii_case(rest_bytes))
                                || b"<!ENTITY"
                                    .get(..rest_bytes.len())
                                    .is_some_and(|p| p.eq_ignore_ascii_case(rest_bytes)))
                        {
                            return Ok(None);
                        }
                        if rest_bytes
                            .get(..9)
                            .is_some_and(|b| b.eq_ignore_ascii_case(b"<!DOCTYPE"))
                            || rest_bytes
                                .get(..8)
                                .is_some_and(|b| b.eq_ignore_ascii_case(b"<!ENTITY"))
                        {
                            return Err(XmppError::Xml(
                                "DOCTYPE/ENTITY declarations are forbidden on XMPP streams".into(),
                            ));
                        }
                        if rest.len() < 4 && "<!--".starts_with(rest) {
                            return Ok(None);
                        }
                        return Err(XmppError::Xml(
                            "unexpected XML declaration at stream root".into(),
                        ));
                    }
                    b'/' => {
                        state.cursor = state.frame_start + 2;
                        state.mode = ScanMode::RootCloseTag { quote: None };
                    }
                    _ => {
                        state.cursor = state.frame_start + 1;
                        state.mode = ScanMode::RootOpenTag { quote: None };
                    }
                }
            }
            ScanMode::RootPi => {
                let start = state.cursor;
                if let Some(pos) = find_bytes_subslice(bytes, start, b"?>") {
                    let end = pos + 2;
                    #[cfg(test)]
                    {
                        state.bytes_scanned += end - start;
                    }
                    return Ok(Some((end, Some(RawFrameKind::Skip))));
                }
                let next_cur = bytes.len().saturating_sub(1).max(start);
                #[cfg(test)]
                {
                    state.bytes_scanned += next_cur - start;
                }
                state.cursor = next_cur;
                return Ok(None);
            }
            ScanMode::RootComment => {
                let start = state.cursor;
                if let Some(pos) = find_bytes_subslice(bytes, start, b"-->") {
                    let end = pos + 3;
                    #[cfg(test)]
                    {
                        state.bytes_scanned += end - start;
                    }
                    return Ok(Some((end, Some(RawFrameKind::Skip))));
                }
                let next_cur = bytes.len().saturating_sub(2).max(start);
                #[cfg(test)]
                {
                    state.bytes_scanned += next_cur - start;
                }
                state.cursor = next_cur;
                return Ok(None);
            }
            ScanMode::RootCloseTag { mut quote } => {
                let end_opt = advance_tag_end(
                    bytes,
                    &mut state.cursor,
                    &mut quote,
                    #[cfg(test)]
                    &mut state.bytes_scanned,
                );
                state.mode = ScanMode::RootCloseTag { quote };
                let Some(end) = end_opt else {
                    return Ok(None);
                };
                let name = extract_tag_name(text, state.frame_start + 2);
                if is_stream_tag_name(name) {
                    return Ok(Some((end, Some(RawFrameKind::StreamClose))));
                }
                return Err(XmppError::Xml(format!(
                    "unexpected closing tag </{name}> at stream root"
                )));
            }
            ScanMode::RootOpenTag { mut quote } => {
                let end_opt = advance_tag_end(
                    bytes,
                    &mut state.cursor,
                    &mut quote,
                    #[cfg(test)]
                    &mut state.bytes_scanned,
                );
                state.mode = ScanMode::RootOpenTag { quote };
                let Some(first_tag_end) = end_opt else {
                    return Ok(None);
                };
                let first_tag = &text[state.frame_start..first_tag_end];
                let first_name = extract_tag_name(text, state.frame_start + 1);
                let is_self_closing = first_tag.trim_end().ends_with("/>");
                if is_stream_tag_name(first_name) && !is_self_closing {
                    return Ok(Some((
                        first_tag_end,
                        Some(RawFrameKind::StreamOpen(first_tag.to_owned())),
                    )));
                }
                if is_self_closing {
                    return Ok(Some((
                        first_tag_end,
                        Some(RawFrameKind::Element(first_tag.to_owned())),
                    )));
                }
                state.depth = 1;
                state.cursor = first_tag_end;
                state.mode = ScanMode::InElemText;
            }
            ScanMode::InElemText => {
                let start = state.cursor;
                let Some(rel_lt) = bytes[start..].iter().position(|&b| b == b'<') else {
                    #[cfg(test)]
                    {
                        state.bytes_scanned += bytes.len() - start;
                    }
                    state.cursor = bytes.len();
                    return Ok(None);
                };
                let lt = start + rel_lt;
                #[cfg(test)]
                {
                    state.bytes_scanned += lt - start;
                }
                if lt + 1 >= bytes.len() {
                    state.cursor = lt;
                    return Ok(None);
                }
                let next = bytes[lt + 1];
                match next {
                    b'!' => {
                        let rest = &text[lt..];
                        if rest.starts_with("<![CDATA[") {
                            state.cursor = lt + 9;
                            state.mode = ScanMode::InElemCdata;
                            continue;
                        }
                        if rest.starts_with("<!--") {
                            state.cursor = lt + 4;
                            state.mode = ScanMode::InElemComment;
                            continue;
                        }
                        if rest.len() < 9 && "<![CDATA[".starts_with(rest) {
                            state.cursor = lt;
                            return Ok(None);
                        }
                        if rest.len() < 4 && "<!--".starts_with(rest) {
                            state.cursor = lt;
                            return Ok(None);
                        }
                        let rest_bytes = rest.as_bytes();
                        if rest_bytes.len() < 9
                            && (b"<!DOCTYPE"
                                .get(..rest_bytes.len())
                                .is_some_and(|p| p.eq_ignore_ascii_case(rest_bytes))
                                || b"<!ENTITY"
                                    .get(..rest_bytes.len())
                                    .is_some_and(|p| p.eq_ignore_ascii_case(rest_bytes)))
                        {
                            state.cursor = lt;
                            return Ok(None);
                        }
                        if rest_bytes
                            .get(..9)
                            .is_some_and(|b| b.eq_ignore_ascii_case(b"<!DOCTYPE"))
                            || rest_bytes
                                .get(..8)
                                .is_some_and(|b| b.eq_ignore_ascii_case(b"<!ENTITY"))
                        {
                            return Err(XmppError::Xml(
                                "DOCTYPE/ENTITY declarations are forbidden".into(),
                            ));
                        }
                        state.cursor = lt + 2;
                        state.mode = ScanMode::InElemDecl { quote: None };
                    }
                    b'?' => {
                        state.cursor = lt + 2;
                        state.mode = ScanMode::InElemPi;
                    }
                    b'/' => {
                        state.cursor = lt + 2;
                        state.mode = ScanMode::InElemTag {
                            tag_start: lt,
                            is_close: true,
                            quote: None,
                        };
                    }
                    _ => {
                        state.cursor = lt + 1;
                        state.mode = ScanMode::InElemTag {
                            tag_start: lt,
                            is_close: false,
                            quote: None,
                        };
                    }
                }
            }
            ScanMode::InElemCdata => {
                let start = state.cursor;
                if let Some(pos) = find_bytes_subslice(bytes, start, b"]]>") {
                    let end = pos + 3;
                    #[cfg(test)]
                    {
                        state.bytes_scanned += end - start;
                    }
                    state.cursor = end;
                    state.mode = ScanMode::InElemText;
                    continue;
                }
                let next_cur = bytes.len().saturating_sub(2).max(start);
                #[cfg(test)]
                {
                    state.bytes_scanned += next_cur - start;
                }
                state.cursor = next_cur;
                return Ok(None);
            }
            ScanMode::InElemComment => {
                let start = state.cursor;
                if let Some(pos) = find_bytes_subslice(bytes, start, b"-->") {
                    let end = pos + 3;
                    #[cfg(test)]
                    {
                        state.bytes_scanned += end - start;
                    }
                    state.cursor = end;
                    state.mode = ScanMode::InElemText;
                    continue;
                }
                let next_cur = bytes.len().saturating_sub(2).max(start);
                #[cfg(test)]
                {
                    state.bytes_scanned += next_cur - start;
                }
                state.cursor = next_cur;
                return Ok(None);
            }
            ScanMode::InElemPi => {
                let start = state.cursor;
                if let Some(pos) = find_bytes_subslice(bytes, start, b"?>") {
                    let end = pos + 2;
                    #[cfg(test)]
                    {
                        state.bytes_scanned += end - start;
                    }
                    state.cursor = end;
                    state.mode = ScanMode::InElemText;
                    continue;
                }
                let next_cur = bytes.len().saturating_sub(1).max(start);
                #[cfg(test)]
                {
                    state.bytes_scanned += next_cur - start;
                }
                state.cursor = next_cur;
                return Ok(None);
            }
            ScanMode::InElemDecl { mut quote } => {
                let end_opt = advance_tag_end(
                    bytes,
                    &mut state.cursor,
                    &mut quote,
                    #[cfg(test)]
                    &mut state.bytes_scanned,
                );
                state.mode = ScanMode::InElemDecl { quote };
                let Some(end) = end_opt else {
                    return Ok(None);
                };
                state.cursor = end;
                state.mode = ScanMode::InElemText;
            }
            ScanMode::InElemTag {
                tag_start,
                is_close,
                mut quote,
            } => {
                let end_opt = advance_tag_end(
                    bytes,
                    &mut state.cursor,
                    &mut quote,
                    #[cfg(test)]
                    &mut state.bytes_scanned,
                );
                state.mode = ScanMode::InElemTag {
                    tag_start,
                    is_close,
                    quote,
                };
                let Some(tag_end) = end_opt else {
                    return Ok(None);
                };
                if is_close {
                    state.depth = state
                        .depth
                        .checked_sub(1)
                        .ok_or_else(|| XmppError::Xml("unbalanced XML closing tag".into()))?;
                    state.cursor = tag_end;
                    if state.depth == 0 {
                        return Ok(Some((
                            tag_end,
                            Some(RawFrameKind::Element(
                                text[state.frame_start..tag_end].to_owned(),
                            )),
                        )));
                    }
                    state.mode = ScanMode::InElemText;
                } else {
                    let tag_str = &text[tag_start..tag_end];
                    if !tag_str.trim_end().ends_with("/>") {
                        state.depth += 1;
                        if state.depth > MAX_XML_DEPTH {
                            return Err(XmppError::Xml("XML nesting depth limit exceeded".into()));
                        }
                    }
                    state.cursor = tag_end;
                    state.mode = ScanMode::InElemText;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framer_parses_chunked_tcp_stream_and_multi_stanza_chunks() {
        let mut framer = XmlStreamFramer::new();
        let stream = concat!(
            "<?xml version='1.0'?>",
            "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s1' version='1.0'>",
            "<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>",
            "   ",
            "<message from='alice@example.com' to='bob@example.com' type='chat' id='m1'><body>Hello 🌍 &amp; <![CDATA[<world>]]></body></message>",
            "<r xmlns='urn:xmpp:sm:3'/>",
            "</stream:stream>"
        );

        // Feed in small awkward chunks (7 bytes at a time, splitting UTF-8 emoji and tags!)
        let mut frames = Vec::new();
        for chunk in stream.as_bytes().chunks(7) {
            framer.push_bytes(chunk).unwrap();
            while let Some(f) = framer.next_frame() {
                frames.push(f);
            }
        }

        assert_eq!(frames.len(), 5);
        match &frames[0] {
            TransportFrame::StreamOpen(el) => {
                assert_eq!(el.name(), "stream");
                assert_eq!(el.ns(), ns::STREAM);
                assert_eq!(el.attr("from"), Some("example.com"));
                assert_eq!(el.attr("id"), Some("s1"));
            }
            other => panic!("expected StreamOpen, got {other:?}"),
        }
        match &frames[1] {
            TransportFrame::Element(el) => {
                assert!(el.is("features", ns::STREAM));
                assert!(el.get_child("mechanisms", ns::SASL).is_some());
            }
            other => panic!("expected features Element, got {other:?}"),
        }
        match &frames[2] {
            TransportFrame::Element(el) => {
                assert!(el.is("message", ns::JABBER_CLIENT));
                let body = el.get_child("body", ns::JABBER_CLIENT).unwrap().text();
                assert_eq!(body, "Hello 🌍 & <world>");
            }
            other => panic!("expected message Element, got {other:?}"),
        }
        match &frames[3] {
            TransportFrame::Element(el) => {
                assert!(el.is("r", ns::SM));
            }
            other => panic!("expected SM <r/>, got {other:?}"),
        }
        assert_eq!(frames[4], TransportFrame::StreamClose);
    }

    #[test]
    fn framer_parses_rfc7395_websocket_open_stanza_close() {
        let mut framer = XmlStreamFramer::new();
        let f1 = framer
            .parse_frame_str(
                "<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='example.com' id='ws1' version='1.0'/>",
            )
            .unwrap();
        assert_eq!(f1.len(), 1);
        match &f1[0] {
            TransportFrame::StreamOpen(el) => {
                assert!(el.is("open", ns::FRAMING));
                assert_eq!(el.attr("id"), Some("ws1"));
            }
            other => panic!("expected StreamOpen, got {other:?}"),
        }

        let f2 = framer
            .parse_frame_str(
                "<iq xmlns='jabber:client' type='result' id='p1'/>",
            )
            .unwrap();
        assert_eq!(f2.len(), 1);
        match &f2[0] {
            TransportFrame::Element(el) => {
                assert!(el.is("iq", ns::JABBER_CLIENT));
                assert_eq!(el.attr("id"), Some("p1"));
            }
            other => panic!("expected Element, got {other:?}"),
        }

        let f3 = framer
            .parse_frame_str("<close xmlns='urn:ietf:params:xml:ns:xmpp-framing'/>")
            .unwrap();
        assert_eq!(f3, vec![TransportFrame::StreamClose]);
    }

    #[test]
    fn framer_rejects_doctype_xxe() {
        let mut framer = XmlStreamFramer::new();
        assert!(framer
            .push_str("<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]>")
            .is_err());
    }

    #[test]
    fn framer_handles_gt_inside_attribute_quotes() {
        let mut framer = XmlStreamFramer::new();
        let frames = framer
            .parse_frame_str("<message xmlns='jabber:client' id='a>b'><body>ok</body></message>")
            .unwrap();
        assert_eq!(frames.len(), 1);
        match &frames[0] {
            TransportFrame::Element(el) => assert_eq!(el.attr("id"), Some("a>b")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn framer_handles_multibyte_utf8_after_bang_without_panic() {
        // Multi-byte UTF-8 right across byte 10 after `<!` at stream root and inside element.
        let mut framer = XmlStreamFramer::new();
        let res = framer.push_str("<!🎉🎉🎉🎉🎉>");
        assert!(res.is_err());

        let mut framer2 = XmlStreamFramer::new();
        let res2 = framer2.push_str("<message xmlns='jabber:client'><!🎉🎉🎉🎉🎉></message>");
        assert!(res2.is_err() || res2.is_ok()); // Must NEVER panic on non-char-boundary slice.

        // Unexpected character data outside root with multi-byte UTF-8 across byte 32.
        let mut framer3 = XmlStreamFramer::new();
        let res3 = framer3.push_str("🎉🎉🎉🎉🎉🎉🎉🎉🎉🎉🎉🎉");
        assert!(res3.is_err());
    }

    #[test]
    fn framer_trickled_256kib_frame_scans_in_linear_time() {
        let mut framer = XmlStreamFramer::new();
        let mut payload = String::from("<message xmlns='jabber:client' id='big'><body>");
        payload.push_str(&"a".repeat(256 * 1024));
        payload.push_str("</body></message>");

        for chunk in payload.as_bytes().chunks(64) {
            framer.push_bytes(chunk).unwrap();
        }
        let frame = framer.next_frame().expect("complete 256 KiB frame");
        match frame {
            TransportFrame::Element(el) => {
                assert_eq!(el.attr("id"), Some("big"));
                assert_eq!(
                    el.get_child("body", ns::JABBER_CLIENT).unwrap().text().len(),
                    256 * 1024
                );
            }
            other => panic!("unexpected frame: {other:?}"),
        }
        // Strictly O(N): total scanned bytes must be <= 2x payload length (not O(N^2) ~500MB!).
        assert!(
            framer.scan.bytes_scanned <= payload.len() * 2,
            "expected O(N) scan work, got {} bytes for {} byte payload",
            framer.scan.bytes_scanned,
            payload.len()
        );
    }

    #[test]
    fn framer_lazily_drains_500_frames_and_enforces_buffer_and_depth_limits() {
        let mut framer = XmlStreamFramer::new();
        let burst = "<r xmlns='urn:xmpp:sm:3'/>".repeat(500);
        framer.push_str(&burst).unwrap();
        assert!(
            framer.ready.len() <= MAX_READY_FRAMES,
            "ready queue must stay bounded at <= {MAX_READY_FRAMES}, got {}",
            framer.ready.len()
        );
        let mut count = 0usize;
        while let Some(frame) = framer.next_frame() {
            assert!(matches!(frame, TransportFrame::Element(el) if el.is("r", ns::SM)));
            count += 1;
        }
        assert_eq!(count, 500);

        // > 4 MiB buffer limit rejected.
        let mut big_framer = XmlStreamFramer::new();
        let oversized = vec![b'a'; MAX_BUFFER_BYTES + 1];
        assert!(big_framer.push_bytes(&oversized).is_err());

        // > 64 XML nesting depth rejected.
        let mut deep_framer = XmlStreamFramer::new();
        let mut deep = String::new();
        for _ in 0..=MAX_XML_DEPTH {
            deep.push_str("<a>");
        }
        assert!(deep_framer.push_str(&deep).is_err());
    }

    #[test]
    fn framer_surfaces_error_after_over_64_frame_burst_without_swallowing_or_deadlock() {
        let mut framer = XmlStreamFramer::new();
        // 70 valid frames followed by malformed XML in a single chunk:
        // push_str() stops at MAX_READY_FRAMES (64), leaving 6 valid frames + error in buf.
        let mut payload = "<r xmlns='urn:xmpp:sm:3'/>".repeat(70);
        payload.push_str("<!DOCTYPE evil [<!ENTITY x 'y'>]>");
        framer.push_str(&payload).unwrap();

        let mut decoded = 0usize;
        let mut surfaced_err: Option<XmppError> = None;
        loop {
            match framer.try_next_frame() {
                Ok(Some(TransportFrame::Element(el))) if el.is("r", ns::SM) => {
                    decoded += 1;
                }
                Ok(Some(other)) => panic!("unexpected frame {other:?}"),
                Ok(None) => break,
                Err(err) => {
                    surfaced_err = Some(err);
                    break;
                }
            }
        }
        assert_eq!(
            decoded, 70,
            "all 70 valid frames before the malformed XML must be delivered"
        );
        assert!(
            matches!(surfaced_err, Some(XmppError::Xml(_))),
            "deferred XML error after >64-frame burst must be surfaced via try_next_frame(), got {surfaced_err:?}"
        );
    }
}

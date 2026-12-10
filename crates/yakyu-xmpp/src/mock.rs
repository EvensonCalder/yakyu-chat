// @scope.file yakyu_xmpp.mock
// @hash sha256:11f5177f0a026374
// @ref default yakyu_xmpp.client sha256:240fee25dec75923
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.ns sha256:29b911cf9737d855
// @ref default yakyu_xmpp.sasl sha256:8ddf995c0e0688d5
// @ref default yakyu_xmpp.stanza sha256:540f8a56edc11de5
// @ref default yakyu_xmpp.stanza.iq sha256:b501f0e2eb86c04d
// @ref default yakyu_xmpp.stanza.message sha256:094a1e946b4b13e3
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// Provide an in-memory `MockXmppTransport` and scriptable `MockXmppServer` harness backed by `futures::channel::mpsc` for deterministic offline protocol and integration testing across native and WASM targets.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use futures::channel::mpsc;
use futures::StreamExt;
use minidom::Element;

use crate::error::{Result, XmppError};
use crate::ns;
use crate::sasl::{ScramMechanism, ScramServerVerifier};
use crate::transport::{
    element_to_xml, TransportFrame, TransportMode, XmlStreamFramer, XmppTransport,
};

/// In-memory [`XmppTransport`] paired with a [`MockXmppServer`] for offline tests.
pub struct MockXmppTransport {
    mode: TransportMode,
    to_server: mpsc::UnboundedSender<String>,
    from_server: mpsc::UnboundedReceiver<String>,
    framer: XmlStreamFramer,
    closed: bool,
}

/// Server-side endpoint paired with a [`MockXmppTransport`].
pub struct MockXmppServer {
    mode: TransportMode,
    to_client: mpsc::UnboundedSender<String>,
    from_client: mpsc::UnboundedReceiver<String>,
    framer: XmlStreamFramer,
}

impl MockXmppServer {
    /// Create a connected `(MockXmppTransport, MockXmppServer)` pair in `TcpStream` mode.
    pub fn pair() -> (MockXmppTransport, Self) {
        Self::pair_with_mode(TransportMode::TcpStream)
    }

    /// Create a connected `(MockXmppTransport, MockXmppServer)` pair with an explicit [`TransportMode`].
    pub fn pair_with_mode(mode: TransportMode) -> (MockXmppTransport, Self) {
        let (c2s_tx, c2s_rx) = mpsc::unbounded();
        let (s2c_tx, s2c_rx) = mpsc::unbounded();
        let transport = MockXmppTransport {
            mode,
            to_server: c2s_tx,
            from_server: s2c_rx,
            framer: XmlStreamFramer::new(),
            closed: false,
        };
        let server = Self {
            mode,
            to_client: s2c_tx,
            from_client: c2s_rx,
            framer: XmlStreamFramer::new(),
        };
        (transport, server)
    }

    /// Push a raw XML chunk from server to client.
    pub fn send_raw(&self, xml: &str) -> Result<()> {
        self.to_client
            .unbounded_send(xml.to_owned())
            .map_err(|_| XmppError::Disconnected("mock client dropped".into()))
    }

    /// Serialize and send an XML element from server to client.
    pub fn send_element(&self, el: &Element) -> Result<()> {
        let xml = element_to_xml(el)?;
        self.send_raw(&xml)
    }

    /// Close the server-to-client stream.
    pub fn close(&mut self) {
        self.to_client.close_channel();
    }

    /// Receive the next decoded frame sent by the client.
    pub async fn next_client_frame(&mut self) -> Result<Option<TransportFrame>> {
        loop {
            if let Some(frame) = self.framer.try_next_frame()? {
                return Ok(Some(frame));
            }
            match self.from_client.next().await {
                Some(chunk) => self.framer.push_str(&chunk)?,
                None => return Ok(None),
            }
        }
    }

    /// Receive the next client XML element (erroring on EOF or unexpected frame).
    pub async fn expect_client_element(&mut self) -> Result<Element> {
        match self.next_client_frame().await? {
            Some(TransportFrame::Element(el)) => Ok(el),
            other => Err(XmppError::Protocol(format!(
                "mock server expected Element, got {other:?}"
            ))),
        }
    }

    fn send_stream_open(&self, domain: &str, id: &str) -> Result<()> {
        match self.mode {
            TransportMode::TcpStream => self.send_raw(&format!(
                "<stream:stream xmlns='{}' xmlns:stream='{}' from='{domain}' id='{id}' version='1.0'>",
                ns::JABBER_CLIENT,
                ns::STREAM
            )),
            TransportMode::WebSocket => self.send_raw(&format!(
                "<open xmlns='{}' from='{domain}' id='{id}' version='1.0'/>",
                ns::FRAMING
            )),
        }
    }

    /// Drive a complete server-side RFC 6120 SCRAM handshake -> Resource Bind -> XEP-0198 SM enable.
    pub async fn accept_scram_session(
        &mut self,
        domain: &str,
        username: &str,
        password: &str,
        mechanism: ScramMechanism,
        bound_jid: &str,
        sm_id: &str,
    ) -> Result<()> {
        // 1. Expect client stream open
        match self.next_client_frame().await? {
            Some(TransportFrame::StreamOpen(_)) => {}
            other => {
                return Err(XmppError::Protocol(format!(
                    "expected client StreamOpen, got {other:?}"
                )))
            }
        }
        self.send_stream_open(domain, "s-init")?;
        self.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>{}</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL,
            mechanism.as_str()
        ))?;

        // 2. SCRAM handshake
        let auth = self.expect_client_element().await?;
        if !auth.is("auth", ns::SASL) || auth.attr("mechanism") != Some(mechanism.as_str()) {
            return Err(XmppError::Auth("unexpected mechanism in mock server".into()));
        }
        let c1_bytes = B64
            .decode(auth.text().trim())
            .map_err(|e| XmppError::Auth(format!("b64: {e}")))?;
        let c1 = String::from_utf8(c1_bytes).map_err(|e| XmppError::Auth(e.to_string()))?;

        let mut verifier = ScramServerVerifier::new(
            mechanism,
            username,
            password,
            b"mock-salt-16byte".to_vec(),
            1024,
            "mock-srv-nonce",
        );
        let s1 = verifier.handle_client_first(&c1)?;
        self.send_element(
            &Element::builder("challenge", ns::SASL)
                .append(B64.encode(s1.as_bytes()))
                .build(),
        )?;

        let resp = self.expect_client_element().await?;
        let c2_bytes = B64
            .decode(resp.text().trim())
            .map_err(|e| XmppError::Auth(format!("b64: {e}")))?;
        let c2 = String::from_utf8(c2_bytes).map_err(|e| XmppError::Auth(e.to_string()))?;
        let s2 = verifier.handle_client_final(&c2)?;
        self.send_element(
            &Element::builder("success", ns::SASL)
                .append(B64.encode(s2.as_bytes()))
                .build(),
        )?;

        // 3. Stream restart + bind/SM features
        match self.next_client_frame().await? {
            Some(TransportFrame::StreamOpen(_)) => {}
            other => {
                return Err(XmppError::Protocol(format!(
                    "expected post-auth StreamOpen, got {other:?}"
                )))
            }
        }
        self.send_stream_open(domain, "s-auth")?;
        self.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))?;

        // 4. Resource bind
        let bind_iq = self.expect_client_element().await?;
        let bind_id = bind_iq.attr("id").unwrap_or("bind-1").to_owned();
        let bind_res = Element::builder("iq", ns::JABBER_CLIENT)
            .attr(crate::nc("type"), "result")
            .attr(crate::nc("id"), bind_id)
            .append(
                Element::builder("bind", ns::BIND)
                    .append(
                        Element::builder("jid", ns::BIND)
                            .append(bound_jid)
                            .build(),
                    )
                    .build(),
            )
            .build();
        self.send_element(&bind_res)?;

        // 5. SM enable
        let enable = self.expect_client_element().await?;
        if !enable.is("enable", ns::SM) {
            return Err(XmppError::Protocol(format!(
                "expected SM <enable>, got <{}>",
                enable.name()
            )));
        }
        self.send_element(
            &Element::builder("enabled", ns::SM)
                .attr(crate::nc("id"), sm_id)
                .attr(crate::nc("resume"), "true")
                .attr(crate::nc("max"), "300")
                .build(),
        )?;

        Ok(())
    }

    /// Drive a server-side SCRAM handshake followed by XEP-0198 `<resume/>` acceptance.
    pub async fn accept_sm_resume_session(
        &mut self,
        domain: &str,
        username: &str,
        password: &str,
        mechanism: ScramMechanism,
        expected_previd: &str,
        server_h: u32,
    ) -> Result<()> {
        // 1. Stream open + mechanisms
        match self.next_client_frame().await? {
            Some(TransportFrame::StreamOpen(_)) => {}
            other => {
                return Err(XmppError::Protocol(format!(
                    "expected client StreamOpen, got {other:?}"
                )))
            }
        }
        self.send_stream_open(domain, "s-res-init")?;
        self.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>{}</mechanism></mechanisms></stream:features>",
            ns::STREAM,
            ns::SASL,
            mechanism.as_str()
        ))?;

        // 2. SCRAM
        let auth = self.expect_client_element().await?;
        let c1 = String::from_utf8(
            B64.decode(auth.text().trim())
                .map_err(|e| XmppError::Auth(e.to_string()))?,
        )
        .map_err(|e| XmppError::Auth(e.to_string()))?;
        let mut verifier = ScramServerVerifier::new(
            mechanism,
            username,
            password,
            b"mock-salt-16byte".to_vec(),
            1024,
            "mock-res-nonce",
        );
        let s1 = verifier.handle_client_first(&c1)?;
        self.send_element(
            &Element::builder("challenge", ns::SASL)
                .append(B64.encode(s1.as_bytes()))
                .build(),
        )?;
        let resp = self.expect_client_element().await?;
        let c2 = String::from_utf8(
            B64.decode(resp.text().trim())
                .map_err(|e| XmppError::Auth(e.to_string()))?,
        )
        .map_err(|e| XmppError::Auth(e.to_string()))?;
        let s2 = verifier.handle_client_final(&c2)?;
        self.send_element(
            &Element::builder("success", ns::SASL)
                .append(B64.encode(s2.as_bytes()))
                .build(),
        )?;

        // 3. Stream restart + SM feature
        match self.next_client_frame().await? {
            Some(TransportFrame::StreamOpen(_)) => {}
            other => {
                return Err(XmppError::Protocol(format!(
                    "expected post-auth StreamOpen, got {other:?}"
                )))
            }
        }
        self.send_stream_open(domain, "s-res-auth")?;
        self.send_raw(&format!(
            "<stream:features xmlns:stream='{}'><bind xmlns='{}'/><sm xmlns='{}'/></stream:features>",
            ns::STREAM,
            ns::BIND,
            ns::SM
        ))?;

        // 4. Expect <resume previd='...' h='...'/>
        let resume = self.expect_client_element().await?;
        if !resume.is("resume", ns::SM) || resume.attr("previd") != Some(expected_previd) {
            return Err(XmppError::Protocol(format!(
                "expected SM <resume previd='{expected_previd}'/>, got {resume:?}"
            )));
        }
        self.send_element(
            &Element::builder("resumed", ns::SM)
                .attr(crate::nc("previd"), expected_previd)
                .attr(crate::nc("h"), server_h.to_string())
                .build(),
        )?;
        Ok(())
    }
}

#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
impl XmppTransport for MockXmppTransport {
    fn mode(&self) -> TransportMode {
        self.mode
    }

    async fn send_raw(&mut self, xml: &str) -> Result<()> {
        if self.closed {
            return Err(XmppError::Disconnected("mock transport closed".into()));
        }
        self.to_server
            .unbounded_send(xml.to_owned())
            .map_err(|_| XmppError::Disconnected("mock server dropped".into()))
    }

    async fn next_frame(&mut self) -> Result<Option<TransportFrame>> {
        loop {
            if let Some(frame) = self.framer.try_next_frame()? {
                return Ok(Some(frame));
            }
            match self.from_server.next().await {
                Some(chunk) => self.framer.push_str(&chunk)?,
                None => return Ok(None),
            }
        }
    }

    async fn close(&mut self) -> Result<()> {
        self.closed = true;
        self.to_server.close_channel();
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::client::{XmppClient, XmppClientConfig, XmppEvent};
    use crate::stanza::iq::{build_ping_iq, build_roster_get_iq, parse_roster_iq};
    use crate::stanza::message::{build_message, ChatMessage};

    #[tokio::test]
    async fn full_client_scram_bind_sm_iq_message_and_resume_replay() {
        let (transport, mut server) = MockXmppServer::pair();
        let cfg = XmppClientConfig::new("alice@example.com", "super-secret");
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "super-secret",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/cli1",
                    "sm-token-1",
                )
                .await
                .unwrap();

            // 1. Handle roster GET IQ
            let iq = server.expect_client_element().await.unwrap();
            assert_eq!(iq.name(), "iq");
            let iq_id = iq.attr("id").unwrap().to_owned();
            // Inject an incoming message BEFORE replying to the IQ to prove buffering works!
            server
                .send_raw(
                    "<message xmlns='jabber:client' from='bob@example.com/phone' to='alice@example.com/cli1' type='chat' id='in-1'><body>Hey Alice!</body></message>",
                )
                .unwrap();
            // Also inject a server SM <r/> request; client must auto-reply <a h='...'/>!
            server
                .send_raw("<r xmlns='urn:xmpp:sm:3'/>")
                .unwrap();
            // Now reply to the roster IQ
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{iq_id}'><query xmlns='jabber:iq:roster'><item jid='bob@example.com' name='Bob' subscription='both'/></query></iq>"
                ))
                .unwrap();

            // Expect client's auto-ack <a h='...'/>
            let ack = server.expect_client_element().await.unwrap();
            assert!(ack.is("a", ns::SM));

            // 2. Receive 2 outbound messages from client, but only ack the first (h=2: iq=1, msg1=2, msg2=3)
            let m1 = server.expect_client_element().await.unwrap();
            assert_eq!(m1.attr("id"), Some("out-1"));
            let m2 = server.expect_client_element().await.unwrap();
            assert_eq!(m2.attr("id"), Some("out-2"));

            // Disconnect without acking out-2!
            server.close();
        });

        let connected = client.connect().await.unwrap();
        match connected {
            XmppEvent::Connected {
                bound_jid,
                sm_enabled,
                sm_resume_token,
                ..
            } => {
                assert_eq!(bound_jid, "alice@example.com/cli1");
                assert!(sm_enabled);
                assert_eq!(sm_resume_token.unwrap().resume_id, "sm-token-1");
            }
            other => panic!("expected Connected, got {other:?}"),
        }

        // Send roster IQ
        let roster_reply = client.send_iq(build_roster_get_iq(Some("r-1"))).await.unwrap();
        let items = parse_roster_iq(&roster_reply).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].jid, "bob@example.com");

        // Buffered incoming message must be delivered by next_event()
        match client.next_event().await.unwrap().unwrap() {
            XmppEvent::Message { message, .. } => {
                assert_eq!(message.id.as_deref(), Some("in-1"));
                assert_eq!(message.body.as_deref(), Some("Hey Alice!"));
            }
            other => panic!("expected buffered Message, got {other:?}"),
        }

        // Send 2 outbound messages (outbound_h becomes 2 and 3; roster IQ was 1)
        client
            .send_stanza(build_message(&ChatMessage {
                id: Some("out-1".into()),
                to: Some("bob@example.com".into()),
                body: Some("first".into()),
                ..ChatMessage::default()
            }))
            .await
            .unwrap();
        client
            .send_stanza(build_message(&ChatMessage {
                id: Some("out-2".into()),
                to: Some("bob@example.com".into()),
                body: Some("second".into()),
                ..ChatMessage::default()
            }))
            .await
            .unwrap();

        server_task.await.unwrap();

        // Capture SM resume token and reconnect on a fresh MockXmppTransport!
        let resume_token = client.sm_resume_token().unwrap();
        assert_eq!(resume_token.resume_id, "sm-token-1");
        assert_eq!(resume_token.unacked_xml.len(), 2);

        let (transport2, mut server2) = MockXmppServer::pair();
        let mut cfg2 = XmppClientConfig::new("alice@example.com", "super-secret");
        cfg2.sm_resume_token = Some(resume_token);
        let mut client2 = XmppClient::new(cfg2, Box::new(transport2));

        let server_task2 = tokio::spawn(async move {
            // Server says it already handled h=2 (roster IQ + out-1), so client must replay out-2!
            server2
                .accept_sm_resume_session(
                    "example.com",
                    "alice",
                    "super-secret",
                    ScramMechanism::ScramSha256,
                    "sm-token-1",
                    2,
                )
                .await
                .unwrap();

            let replayed = server2.expect_client_element().await.unwrap();
            assert_eq!(replayed.name(), "message");
            assert_eq!(replayed.attr("id"), Some("out-2"));

            // Also test ping IQ round-trip on resumed session
            let ping = server2.expect_client_element().await.unwrap();
            let ping_id = ping.attr("id").unwrap().to_owned();
            server2
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{ping_id}'/>"
                ))
                .unwrap();
        });

        let resumed = client2.connect().await.unwrap();
        match resumed {
            XmppEvent::Resumed {
                bound_jid,
                replayed,
                ..
            } => {
                assert_eq!(bound_jid, "alice@example.com/cli1");
                assert_eq!(replayed, 1);
            }
            other => panic!("expected Resumed, got {other:?}"),
        }

        let _ = client2.send_iq(build_ping_iq(Some("example.com"), Some("p-1"))).await.unwrap();
        server_task2.await.unwrap();
    }

    struct StarttlsCapableMock(MockXmppTransport);

    #[async_trait::async_trait]
    impl XmppTransport for StarttlsCapableMock {
        fn mode(&self) -> TransportMode {
            self.0.mode()
        }
        async fn send_raw(&mut self, xml: &str) -> Result<()> {
            self.0.send_raw(xml).await
        }
        async fn next_frame(&mut self) -> Result<Option<TransportFrame>> {
            self.0.next_frame().await
        }
        fn supports_starttls(&self) -> bool {
            true
        }
        async fn close(&mut self) -> Result<()> {
            self.0.close().await
        }
    }

    #[tokio::test]
    async fn starttls_downgrade_refuses_cleartext_authentication_by_default() {
        let (transport, mut server) = MockXmppServer::pair();
        let cfg = XmppClientConfig::new("alice@example.com", "top-secret-pw");
        let mut client = XmppClient::new(cfg, Box::new(StarttlsCapableMock(transport)));

        let server_task = tokio::spawn(async move {
            let _ = server.next_client_frame().await.unwrap();
            server.send_stream_open("example.com", "s-downgrade").unwrap();
            // Omit <starttls/> from <stream:features> (MITM strip attack)
            server
                .send_raw(&format!(
                    "<stream:features xmlns:stream='{}'><mechanisms xmlns='{}'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
                    ns::STREAM,
                    ns::SASL
                ))
                .unwrap();
            // Client must NOT send <auth/> in cleartext!
            assert!(
                server.next_client_frame().await.unwrap().is_none(),
                "client must abort without sending credentials"
            );
        });

        let err = client
            .connect()
            .await
            .expect_err("must fail closed when STARTTLS is missing");
        assert!(matches!(err, XmppError::Tls(_)), "expected Tls error, got {err:?}");
        drop(client);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn starttls_can_be_bypassed_only_with_explicit_test_flag() {
        let (transport, mut server) = MockXmppServer::pair();
        let mut cfg = XmppClientConfig::new("alice@example.com", "super-secret");
        cfg.allow_plaintext_for_tests = true;
        let mut client = XmppClient::new(cfg, Box::new(StarttlsCapableMock(transport)));

        let server_task = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "super-secret",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/test",
                    "sm-test",
                )
                .await
                .unwrap();
        });

        let ev = client.connect().await.unwrap();
        assert!(matches!(ev, XmppEvent::Connected { .. }));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn transport_errors_clear_connected_flag() {
        let (transport, mut server) = MockXmppServer::pair();
        let cfg = XmppClientConfig::new("alice@example.com", "super-secret");
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "super-secret",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/c1",
                    "sm-err",
                )
                .await
                .unwrap();
            // Inject malformed XML so next_frame() returns Err(XmppError::Xml(_))
            server.send_raw("<message><unclosed").unwrap();
            server.close();
        });

        client.connect().await.unwrap();
        assert!(client.is_connected());
        server_task.await.unwrap();

        // Read until stream error / EOF; connected must transition to false.
        let res = client.next_event().await;
        assert!(res.is_err() || matches!(res, Ok(None)));
        assert!(
            !client.is_connected(),
            "client must clear connected flag on transport/stream error"
        );

        // Sending on a dropped server must also keep connected == false.
        let send_res = client
            .send_stanza(build_message(&ChatMessage {
                id: Some("m-fail".into()),
                to: Some("bob@example.com".into()),
                body: Some("hi".into()),
                ..ChatMessage::default()
            }))
            .await;
        assert!(send_res.is_err());
        assert!(!client.is_connected());
    }

    #[test]
    fn client_config_debug_redacts_secrets_and_muc_sender_jid_parses() {
        let mut cfg = XmppClientConfig::new("alice@example.com", "my-super-secret-password");
        cfg.fast_token = Some(crate::sasl::FastToken {
            token: "fast-secret-token-xyz".into(),
            expiry: None,
        });
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("my-super-secret-password"));
        assert!(!dbg.contains("fast-secret-token-xyz"));
        assert!(dbg.contains("[REDACTED]"));

        let muc_msg_xml = "<message xmlns='jabber:client' type='groupchat' id='m1' from='room@conf.example.com/bob'>\
            <body>hello room</body>\
            <x xmlns='http://jabber.org/protocol/muc#user'><item affiliation='member' role='participant' jid='bob@example.com/mobile'/></x>\
            </message>";
        let el = crate::stanza::parse_xml(muc_msg_xml).unwrap();
        let parsed = crate::stanza::message::parse_message(&el).unwrap();
        assert_eq!(
            parsed.muc_sender_jid.as_deref(),
            Some("bob@example.com/mobile")
        );
    }

    #[tokio::test]
    async fn non_fatal_timeout_in_next_event_preserves_connected_flag() {
        struct PostConnectYieldTransport {
            inner: MockXmppTransport,
            yield_on_next: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }
        #[async_trait::async_trait]
        impl XmppTransport for PostConnectYieldTransport {
            fn mode(&self) -> TransportMode {
                self.inner.mode()
            }
            async fn send_raw(&mut self, xml: &str) -> Result<()> {
                self.inner.send_raw(xml).await
            }
            async fn next_frame(&mut self) -> Result<Option<TransportFrame>> {
                if self
                    .yield_on_next
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(XmppError::Timeout("yield".into()));
                }
                self.inner.next_frame().await
            }
            async fn close(&mut self) -> Result<()> {
                self.inner.close().await
            }
        }

        let (t2, mut s2) = MockXmppServer::pair();
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut c2 = XmppClient::new(
            XmppClientConfig::new("alice@example.com", "pw"),
            Box::new(PostConnectYieldTransport {
                inner: t2,
                yield_on_next: flag.clone(),
            }),
        );
        let st2 = tokio::spawn(async move {
            s2.accept_scram_session(
                "example.com",
                "alice",
                "pw",
                ScramMechanism::ScramSha256,
                "alice@example.com/c2",
                "sm-y2",
            )
            .await
            .unwrap();
            s2
        });
        c2.connect().await.unwrap();
        let _s2 = st2.await.unwrap();
        assert!(c2.is_connected());

        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = c2.next_event().await.unwrap_err();
        assert!(matches!(err, XmppError::Timeout(_)));
        assert!(
            c2.is_connected(),
            "non-fatal Timeout must NOT clear connected flag"
        );
    }

    #[tokio::test]
    async fn scram_rejects_missing_or_forged_server_final_signature() {
        let (transport, mut server) = MockXmppServer::pair();
        let cfg = XmppClientConfig::new("alice@example.com", "super-secret");
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            let _open = server.next_client_frame().await.unwrap();
            server
                .send_raw("<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='example.com' id='s1' version='1.0'/>")
                .unwrap();
            server
                .send_raw("<stream:features xmlns:stream='http://etherx.jabber.org/streams'><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>")
                .unwrap();
            let auth = server.expect_client_element().await.unwrap();
            let client_first = String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(auth.text().trim())
                    .unwrap(),
            )
            .unwrap();
            let c_nonce = client_first
                .split(',')
                .find_map(|p| p.strip_prefix("r="))
                .unwrap();
            let salt = base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef");
            let challenge = format!("r={c_nonce}srvnonce,s={salt},i=4096");
            let chal_b64 = base64::engine::general_purpose::STANDARD.encode(challenge.as_bytes());
            server
                .send_raw(&format!(
                    "<challenge xmlns='urn:ietf:params:xml:ns:xmpp-sasl'>{chal_b64}</challenge>"
                ))
                .unwrap();
            let _resp = server.expect_client_element().await.unwrap();
            // Send empty <success/> with NO v= server signature!
            server
                .send_raw("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
                .unwrap();
        });

        let err = client
            .connect()
            .await
            .expect_err("SCRAM without server-final v= must fail closed");
        assert!(
            matches!(err, XmppError::Auth(_)),
            "expected Auth error, got {err:?}"
        );
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn sasl2_expired_sm_falls_back_to_inline_bind2_and_enables_fresh_sm() {
        let (transport, mut server) = MockXmppServer::pair();
        let mut cfg = XmppClientConfig::new("alice@example.com", "pw");
        cfg.prefer_sasl2 = true;
        cfg.user_agent_id = Some("ua-1234".into());
        cfg.sm_resume_token = Some(crate::sm::SmResumeToken {
            resume_id: "expired-sm-id".into(),
            resume_location: None,
            inbound_h: 5,
            outbound_h: 3,
            acked_outbound_h: 3,
            max_resumption_time: Some(300),
            unacked_xml: Vec::new(),
            bound_jid: Some("alice@example.com/old".into()),
        });
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            let _open = server.next_client_frame().await.unwrap();
            server
                .send_raw("<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='example.com' id='s1' version='1.0'/>")
                .unwrap();
            // Advertise SASL2 with BOTH Bind 2 and SM inline support.
            server
                .send_raw(
                    "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                       <authentication xmlns='urn:xmpp:sasl:2'>\
                         <mechanism>PLAIN</mechanism>\
                         <inline>\
                           <bind xmlns='urn:xmpp:bind:0'/>\
                           <sm xmlns='urn:xmpp:sm:3'/>\
                         </inline>\
                       </authentication>\
                     </stream:features>",
                )
                .unwrap();
            let auth = server.expect_client_element().await.unwrap();
            assert!(auth.is("authenticate", ns::SASL2));
            // Per XEP-0386 §4, client MUST include BOTH <resume/> AND <bind/>!
            assert!(auth.get_child("resume", ns::SM).is_some());
            assert!(auth.get_child("bind", ns::BIND2).is_some());

            // Server reports SM resume <failed/> and falls back to inline Bind 2 <bound/>.
            server
                .send_raw(
                    "<success xmlns='urn:xmpp:sasl:2'>\
                       <authorization-identifier>alice@example.com/fresh-bind2</authorization-identifier>\
                       <failed xmlns='urn:xmpp:sm:3'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>\
                       <bound xmlns='urn:xmpp:bind:0'/>\
                     </success>",
                )
                .unwrap();

            // Client enables fresh SM after Bind 2!
            let enable = server.expect_client_element().await.unwrap();
            assert!(enable.is("enable", ns::SM));
            server
                .send_raw("<enabled xmlns='urn:xmpp:sm:3' id='fresh-sm-id' resume='true'/>")
                .unwrap();
        });

        let ev = client.connect().await.unwrap();
        match ev {
            XmppEvent::Connected {
                bound_jid,
                sm_resume_token,
                ..
            } => {
                assert_eq!(bound_jid, "alice@example.com/fresh-bind2");
                assert_eq!(
                    sm_resume_token.as_ref().map(|t| t.resume_id.as_str()),
                    Some("fresh-sm-id")
                );
            }
            other => panic!("expected Connected, got {other:?}"),
        }
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn sasl2_expired_sm_without_bind2_reads_post_sasl2_features_without_stream_restart() {
        let (transport, mut server) = MockXmppServer::pair();
        let mut cfg = XmppClientConfig::new("alice@example.com", "pw");
        cfg.prefer_sasl2 = true;
        cfg.user_agent_id = Some("ua-5678".into());
        cfg.sm_resume_token = Some(crate::sm::SmResumeToken {
            resume_id: "expired-sm-2".into(),
            resume_location: None,
            inbound_h: 2,
            outbound_h: 1,
            acked_outbound_h: 1,
            max_resumption_time: Some(300),
            unacked_xml: Vec::new(),
            bound_jid: Some("alice@example.com/old".into()),
        });
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            let _open = server.next_client_frame().await.unwrap();
            server
                .send_raw("<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='example.com' id='s1' version='1.0'/>")
                .unwrap();
            // Advertise SASL2 with SM inline ONLY (NO Bind 2!).
            server
                .send_raw(
                    "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                       <authentication xmlns='urn:xmpp:sasl:2'>\
                         <mechanism>PLAIN</mechanism>\
                         <inline>\
                           <sm xmlns='urn:xmpp:sm:3'/>\
                         </inline>\
                       </authentication>\
                     </stream:features>",
                )
                .unwrap();
            let auth = server.expect_client_element().await.unwrap();
            assert!(auth.is("authenticate", ns::SASL2));
            assert!(auth.get_child("resume", ns::SM).is_some());
            // Must NOT emit <bind/> when server didn't advertise Bind 2.
            assert!(auth.get_child("bind", ns::BIND2).is_none());

            // Server sends <success> with SM <failed/> and immediately sends post-SASL2 <stream:features>
            // WITHOUT a stream restart!
            server
                .send_raw(
                    "<success xmlns='urn:xmpp:sasl:2'>\
                       <authorization-identifier>alice@example.com</authorization-identifier>\
                       <failed xmlns='urn:xmpp:sm:3'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></failed>\
                     </success>",
                )
                .unwrap();
            server
                .send_raw(
                    "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                       <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/>\
                       <sm xmlns='urn:xmpp:sm:3'/>\
                     </stream:features>",
                )
                .unwrap();

            // Client must NOT restart stream and must NOT retry <resume/>; it proceeds straight to RFC 6120 bind!
            let bind_iq = server.expect_client_element().await.unwrap();
            assert_eq!(bind_iq.name(), "iq");
            let bind_id = bind_iq.attr("id").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{bind_id}'>\
                       <bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@example.com/legacy-bound</jid></bind>\
                     </iq>"
                ))
                .unwrap();

            let enable = server.expect_client_element().await.unwrap();
            assert!(enable.is("enable", ns::SM));
            server
                .send_raw("<enabled xmlns='urn:xmpp:sm:3' id='sm-after-fallback' resume='true'/>")
                .unwrap();
        });

        let ev = client.connect().await.unwrap();
        match ev {
            XmppEvent::Connected {
                bound_jid,
                sm_resume_token,
                ..
            } => {
                assert_eq!(bound_jid, "alice@example.com/legacy-bound");
                assert_eq!(
                    sm_resume_token.as_ref().map(|t| t.resume_id.as_str()),
                    Some("sm-after-fallback")
                );
            }
            other => panic!("expected Connected, got {other:?}"),
        }
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn iq_reply_from_spoofing_ignored_and_sm_enable_buffers_interleaved_stanzas() {
        let (transport, mut server) = MockXmppServer::pair();
        let cfg = XmppClientConfig::new("alice@example.com", "secret");
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            // Standard SCRAM-SHA-256 handshake up through bind, then inject an interleaved message
            // BEFORE `<enabled/>` during SM enable!
            let _open1 = server.next_client_frame().await.unwrap();
            server
                .send_raw(
                    "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-iq' version='1.0'>\
                     <stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
                )
                .unwrap();
            let _auth = server.expect_client_element().await.unwrap();
            server
                .send_raw("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
                .unwrap();
            let _open2 = server.next_client_frame().await.unwrap();
            server
                .send_raw(
                    "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-iq-2' version='1.0'>\
                     <stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/><sm xmlns='urn:xmpp:sm:3'/></stream:features>",
                )
                .unwrap();
            let bind_iq = server.expect_client_element().await.unwrap();
            let bind_id = bind_iq.attr("id").unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{bind_id}'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><jid>alice@example.com/res1</jid></bind></iq>"
                ))
                .unwrap();

            // Z2 P2-2: Interleaved message arrives between `<enable/>` and `<enabled/>`!
            let enable = server.expect_client_element().await.unwrap();
            assert!(enable.is("enable", ns::SM));
            server
                .send_raw(
                    "<message xmlns='jabber:client' type='chat' id='interleaved-1' from='bob@example.com/phone' to='alice@example.com/res1'><body>before enabled</body></message>",
                )
                .unwrap();
            server
                .send_raw("<enabled xmlns='urn:xmpp:sm:3' id='sm-interleaved' resume='true'/>")
                .unwrap();

            // Z2 P2-1: Client sends an IQ to `bob@example.com`; Mallory sends a spoofed reply with the SAME id
            // from `mallory@evil.example` (and another with missing `from`), then Bob sends the real reply!
            let q_iq = server.expect_client_element().await.unwrap();
            let q_id = q_iq.attr("id").unwrap().to_owned();
            assert_eq!(q_iq.attr("to"), Some("bob@example.com"));
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{q_id}' from='mallory@evil.example'><spoofed xmlns='urn:test'/></iq>"
                ))
                .unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{q_id}'><spoofed-no-from xmlns='urn:test'/></iq>"
                ))
                .unwrap();
            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' id='{q_id}' from='bob@example.com'><real-reply xmlns='urn:test'/></iq>"
                ))
                .unwrap();
        });

        let connected = client.connect().await.unwrap();
        match connected {
            XmppEvent::Connected {
                sm_enabled,
                sm_resume_token,
                ..
            } => {
                assert!(sm_enabled, "SM must still be enabled after interleaved stanza");
                assert_eq!(
                    sm_resume_token.as_ref().map(|t| t.resume_id.as_str()),
                    Some("sm-interleaved")
                );
            }
            other => panic!("expected Connected, got {other:?}"),
        }

        // Interleaved message must have been buffered, not lost!
        let buffered = client
            .pop_buffered_event()
            .expect("interleaved message before <enabled/> must be buffered");
        assert!(matches!(
            buffered,
            XmppEvent::Message { ref message, .. } if message.body.as_deref() == Some("before enabled")
        ));

        // Send IQ to bob@example.com and verify spoofed replies are ignored and real reply is returned!
        let query = Element::builder("iq", ns::JABBER_CLIENT)
            .attr(crate::nc("type"), "get")
            .attr(crate::nc("id"), "iq-spoof-test")
            .attr(crate::nc("to"), "bob@example.com")
            .append(Element::builder("query", ns::DISCO_INFO).build())
            .build();
        let reply = client.send_iq(query).await.unwrap();
        assert_eq!(reply.attr("from"), Some("bob@example.com"));
        assert!(reply.get_child("real-reply", "urn:test").is_some());

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_timeout_on_blackhole_transport_before_stream_open() {
        let (transport, mut server) = MockXmppServer::pair();
        let mut cfg = XmppClientConfig::new("alice@example.com", "secret");
        cfg.handshake_timeout_ms = 100;
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let started = std::time::Instant::now();
        let err = client
            .connect()
            .await
            .expect_err("blackhole transport must time out instead of hanging");
        let elapsed = started.elapsed();

        assert!(
            matches!(err, XmppError::Timeout(_)),
            "expected XmppError::Timeout, got {err:?}"
        );
        assert!(!client.is_connected());
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "handshake timeout took unexpectedly long: {elapsed:?}"
        );

        // Client sent initial stream open, then closed transport on timeout.
        assert!(matches!(
            server.next_client_frame().await.unwrap(),
            Some(TransportFrame::StreamOpen(_))
        ));
        assert!(
            server.next_client_frame().await.unwrap().is_none(),
            "client must close transport after handshake timeout"
        );
    }

    #[tokio::test]
    async fn handshake_timeout_on_mid_sasl_and_sm_resume_stalls() {
        // 1. Mid-SASL stall: server sends initial features, reads <auth>, then silently stalls.
        {
            let (transport, mut server) = MockXmppServer::pair();
            let mut cfg = XmppClientConfig::new("alice@example.com", "secret");
            cfg.handshake_timeout_ms = 100;
            let mut client = XmppClient::new(cfg, Box::new(transport));

            let (stalled_tx, stalled_rx) = tokio::sync::oneshot::channel::<()>();
            let server_task = tokio::spawn(async move {
                let _open = server.next_client_frame().await.unwrap();
                server
                    .send_raw(
                        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-stall-1' version='1.0'>\
                         <stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms></stream:features>",
                    )
                    .unwrap();
                let auth = server.expect_client_element().await.unwrap();
                assert!(auth.is("auth", ns::SASL));
                let _ = stalled_tx.send(());
                // Hold server open without replying until client closes the transport on timeout.
                assert!(server.next_client_frame().await.unwrap().is_none());
            });

            let started = std::time::Instant::now();
            let err = client
                .connect()
                .await
                .expect_err("mid-SASL stall must time out");
            let elapsed = started.elapsed();

            let _ = stalled_rx.await;
            assert!(
                matches!(err, XmppError::Timeout(_)),
                "expected XmppError::Timeout on mid-SASL stall, got {err:?}"
            );
            assert!(!client.is_connected());
            assert!(
                elapsed < std::time::Duration::from_secs(2),
                "mid-SASL timeout took unexpectedly long: {elapsed:?}"
            );
            server_task.await.unwrap();
        }

        // 2. Mid-SM-resume stall: server authenticates, advertises SM, reads <resume/>, then stalls.
        {
            let (transport, mut server) = MockXmppServer::pair();
            let mut cfg = XmppClientConfig::new("alice@example.com", "secret");
            cfg.handshake_timeout_ms = 100;
            cfg.sm_resume_token = Some(crate::sm::SmResumeToken {
                resume_id: "sm-stall-prev".into(),
                resume_location: None,
                bound_jid: Some("alice@example.com/res1".into()),
                inbound_h: 3,
                outbound_h: 1,
                acked_outbound_h: 1,
                max_resumption_time: Some(300),
                unacked_xml: Vec::new(),
            });
            let mut client = XmppClient::new(cfg, Box::new(transport));

            let server_task = tokio::spawn(async move {
                let _open1 = server.next_client_frame().await.unwrap();
                server
                    .send_raw(
                        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-sm-1' version='1.0'>\
                         <stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>",
                    )
                    .unwrap();
                let _auth = server.expect_client_element().await.unwrap();
                server
                    .send_raw("<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>")
                    .unwrap();
                let _open2 = server.next_client_frame().await.unwrap();
                server
                    .send_raw(
                        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-sm-2' version='1.0'>\
                         <stream:features><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/><sm xmlns='urn:xmpp:sm:3'/></stream:features>",
                    )
                    .unwrap();
                let resume = server.expect_client_element().await.unwrap();
                assert!(resume.is("resume", ns::SM));
                // Silently stall without sending <resumed/> or <failed/>; wait for client close.
                assert!(server.next_client_frame().await.unwrap().is_none());
            });

            let started = std::time::Instant::now();
            let err = client
                .connect()
                .await
                .expect_err("mid-SM-resume stall must time out");
            let elapsed = started.elapsed();

            assert!(
                matches!(err, XmppError::Timeout(_)),
                "expected XmppError::Timeout on mid-SM-resume stall, got {err:?}"
            );
            assert!(!client.is_connected());
            assert!(
                elapsed < std::time::Duration::from_secs(2),
                "mid-SM-resume timeout took unexpectedly long: {elapsed:?}"
            );
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn fast_server_proof_missing_or_forged_fails_closed_without_password_fallback() {
        for forged_ad in [None, Some(B64.encode([0x42u8; 32]))] {
            let (transport, mut server) = MockXmppServer::pair();
            let mut cfg = XmppClientConfig::new("alice@example.com", "fallback-password-must-not-run");
            cfg.user_agent_id = Some("ua-fast-proof-test".into());
            cfg.fast_token = Some(crate::sasl::FastToken {
                token: "initial-fast-token".into(),
                expiry: None,
            });
            let mut client = XmppClient::new(cfg, Box::new(transport));

            let server_task = tokio::spawn(async move {
                let _open = server.next_client_frame().await.unwrap();
                server
                    .send_raw(
                        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-fast-bad' version='1.0'>\
                         <stream:features><authentication xmlns='urn:xmpp:sasl:2'><mechanism>PLAIN</mechanism><inline><bind xmlns='urn:xmpp:bind:0'/><fast xmlns='urn:xmpp:fast:0'><mechanism>HT-SHA-256-NONE</mechanism></fast></inline></authentication></stream:features>",
                    )
                    .unwrap();
                let auth = server.expect_client_element().await.unwrap();
                assert!(auth.is("authenticate", ns::SASL2));
                assert_eq!(
                    auth.attr("mechanism"),
                    Some(crate::sasl::FAST_MECHANISM_SHA256_NONE)
                );
                let ad_xml = forged_ad
                    .map(|b64| format!("<additional-data>{b64}</additional-data>"))
                    .unwrap_or_default();
                server
                    .send_raw(&format!(
                        "<success xmlns='urn:xmpp:sasl:2'>\
                           <authorization-identifier>alice@example.com/dev</authorization-identifier>\
                           {ad_xml}\
                           <bound xmlns='urn:xmpp:bind:0'/>\
                           <token xmlns='urn:xmpp:fast:0' token='spoofed-rotated-token'/>\
                         </success>"
                    ))
                    .unwrap();
                // Client must NOT attempt a second <authenticate/> with password!
                assert!(
                    server.next_client_frame().await.unwrap().is_none(),
                    "client must not fall back to password after spoofed FAST proof"
                );
            });

            let err = client
                .connect()
                .await
                .expect_err("FAST success without valid Responder HMAC must fail closed");
            assert!(
                matches!(err, XmppError::FastServerProofFailed(_)),
                "expected FastServerProofFailed, got {err:?}"
            );
            assert!(
                client.fast_token().is_none(),
                "client must clear fast_token and never store rotated token on proof failure"
            );
            drop(client);
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn fast_failure_preserves_token_on_transient_and_clears_on_permanent() {
        for (condition, expect_preserved) in [
            ("temporary-auth-failure", true),
            ("system-shutdown", true),
            ("not-authorized", false),
        ] {
            let (transport, mut server) = MockXmppServer::pair();
            let mut cfg = XmppClientConfig::new("alice@example.com", "");
            cfg.user_agent_id = Some("ua-fast-fail-cond".into());
            cfg.fast_token = Some(crate::sasl::FastToken {
                token: "keep-or-clear-token".into(),
                expiry: None,
            });
            let mut client = XmppClient::new(cfg, Box::new(transport));

            let cond_owned = condition.to_owned();
            let server_task = tokio::spawn(async move {
                let _open = server.next_client_frame().await.unwrap();
                server
                    .send_raw(
                        "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='example.com' id='s-fast-cond' version='1.0'>\
                         <stream:features><authentication xmlns='urn:xmpp:sasl:2'><mechanism>PLAIN</mechanism><inline><bind xmlns='urn:xmpp:bind:0'/><fast xmlns='urn:xmpp:fast:0'><mechanism>HT-SHA-256-NONE</mechanism></fast></inline></authentication></stream:features>",
                    )
                    .unwrap();
                let _auth = server.expect_client_element().await.unwrap();
                server
                    .send_raw(&format!(
                        "<failure xmlns='urn:xmpp:sasl:2'><{cond_owned} xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/></failure>"
                    ))
                    .unwrap();
            });

            let err = client
                .connect()
                .await
                .expect_err("passwordless FAST failure must return AuthRefused");
            assert!(
                matches!(err, XmppError::AuthRefused(ref c) if c == condition),
                "expected AuthRefused({condition}), got {err:?}"
            );
            assert_eq!(
                client.fast_token().is_some(),
                expect_preserved,
                "condition '{condition}' preserve={expect_preserved}"
            );
            server_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn malformed_interleaved_message_does_not_abort_inflight_iq() {
        let (transport, mut server) = MockXmppServer::pair();
        let mut cfg = XmppClientConfig::new("alice@example.com", "pw");
        cfg.prefer_sasl2 = false;
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/res1",
                    "sm-malformed-1",
                )
                .await
                .unwrap();

            let ping = server.expect_client_element().await.unwrap();
            let ping_id = ping.attr("id").unwrap().to_owned();

            // Inject a malformed message (nested Carbons wrapper rejected by parse_message)
            // interleaved BEFORE the legitimate IQ result.
            server
                .send_raw(&format!(
                    "<message xmlns='jabber:client' from='alice@example.com' to='alice@example.com/res1' id='bad-1'>\
                        <received xmlns='{}'>\
                            <forwarded xmlns='{}'>\
                                <message xmlns='jabber:client' from='bob@example.com' to='alice@example.com'>\
                                    <sent xmlns='{}'/>\
                                </message>\
                            </forwarded>\
                        </received>\
                    </message>",
                    ns::CARBONS,
                    ns::FORWARD,
                    ns::CARBONS
                ))
                .unwrap();

            server
                .send_raw(&format!(
                    "<iq xmlns='jabber:client' type='result' from='example.com' id='{ping_id}'/>"
                ))
                .unwrap();
        });

        client.connect().await.unwrap();
        let reply = client
            .send_iq(build_ping_iq(Some("example.com"), Some("p-survive")))
            .await
            .expect("malformed interleaved stanza must be dropped without aborting in-flight IQ");
        assert_eq!(reply.attr("id"), Some("p-survive"));
        assert!(client.is_connected());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn transport_surfaces_framer_error_after_over_64_frame_burst() {
        let (mut transport, mut server) = MockXmppServer::pair();
        let mut payload = "<r xmlns='urn:xmpp:sm:3'/>".repeat(70);
        payload.push_str("<!DOCTYPE evil>");
        server.send_raw(&payload).unwrap();
        server.close();

        let mut count = 0usize;
        let err = loop {
            match transport.next_frame().await {
                Ok(Some(TransportFrame::Element(el))) if el.is("r", ns::SM) => count += 1,
                Ok(other) => panic!("expected Xml error after 70 frames, got Ok({other:?})"),
                Err(e) => break e,
            }
        };
        assert_eq!(count, 70);
        assert!(matches!(err, XmppError::Xml(_)));
    }

    #[tokio::test]
    async fn sm_auto_ack_write_timeout_marks_client_disconnected() {
        struct FailSmAckWriteTransport {
            inner: MockXmppTransport,
            fail_sm_ack: std::sync::Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait::async_trait]
        impl XmppTransport for FailSmAckWriteTransport {
            fn mode(&self) -> TransportMode {
                self.inner.mode()
            }
            async fn send_raw(&mut self, xml: &str) -> Result<()> {
                if self.fail_sm_ack.load(std::sync::atomic::Ordering::SeqCst)
                    && xml.contains("<a ")
                    && xml.contains(ns::SM)
                {
                    return Err(XmppError::Timeout("TLS write timed out".into()));
                }
                self.inner.send_raw(xml).await
            }
            async fn next_frame(&mut self) -> Result<Option<TransportFrame>> {
                self.inner.next_frame().await
            }
            async fn close(&mut self) -> Result<()> {
                self.inner.close().await
            }
        }

        let (transport, mut server) = MockXmppServer::pair();
        let fail_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut client = XmppClient::new(
            XmppClientConfig::new("alice@example.com", "pw"),
            Box::new(FailSmAckWriteTransport {
                inner: transport,
                fail_sm_ack: fail_flag.clone(),
            }),
        );

        let server_task = tokio::spawn(async move {
            server
                .accept_scram_session(
                    "example.com",
                    "alice",
                    "pw",
                    ScramMechanism::ScramSha256,
                    "alice@example.com/res1",
                    "sm-ack-timeout",
                )
                .await
                .unwrap();
            server.send_raw("<r xmlns='urn:xmpp:sm:3'/>").unwrap();
            server
        });

        client.connect().await.unwrap();
        let _server = server_task.await.unwrap();
        assert!(client.is_connected());

        fail_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = client
            .next_event()
            .await
            .expect_err("SM auto-ack write timeout must surface error");
        assert!(matches!(err, XmppError::Timeout(_)));
        assert!(
            !client.is_connected(),
            "client must clear connected flag when SM auto-ack <a/> write times out"
        );
    }

    #[tokio::test]
    async fn sasl2_inline_resumed_rejects_mismatched_previd() {
        let (transport, mut server) = MockXmppServer::pair();
        let mut cfg = XmppClientConfig::new("alice@example.com", "pw");
        cfg.prefer_sasl2 = true;
        cfg.user_agent_id = Some("ua-previd-mismatch".into());
        cfg.sm_resume_token = Some(crate::sm::SmResumeToken {
            resume_id: "expected-sm-id".into(),
            resume_location: None,
            inbound_h: 4,
            outbound_h: 2,
            acked_outbound_h: 2,
            max_resumption_time: Some(300),
            unacked_xml: Vec::new(),
            bound_jid: Some("alice@example.com/old".into()),
        });
        let mut client = XmppClient::new(cfg, Box::new(transport));

        let server_task = tokio::spawn(async move {
            let _open = server.next_client_frame().await.unwrap();
            server
                .send_raw("<open xmlns='urn:ietf:params:xml:ns:xmpp-framing' from='example.com' id='s1' version='1.0'/>")
                .unwrap();
            server
                .send_raw(
                    "<stream:features xmlns:stream='http://etherx.jabber.org/streams'>\
                       <authentication xmlns='urn:xmpp:sasl:2'>\
                         <mechanism>PLAIN</mechanism>\
                         <inline>\
                           <bind xmlns='urn:xmpp:bind:0'/>\
                           <sm xmlns='urn:xmpp:sm:3'/>\
                         </inline>\
                       </authentication>\
                     </stream:features>",
                )
                .unwrap();
            let auth = server.expect_client_element().await.unwrap();
            assert!(auth.is("authenticate", ns::SASL2));
            assert_eq!(
                auth.get_child("resume", ns::SM).and_then(|r| r.attr("previd")),
                Some("expected-sm-id")
            );
            server
                .send_raw(
                    "<success xmlns='urn:xmpp:sasl:2'>\
                       <authorization-identifier>alice@example.com/old</authorization-identifier>\
                       <resumed xmlns='urn:xmpp:sm:3' previd='wrong-id' h='0'/>\
                     </success>",
                )
                .unwrap();
        });

        let err = client
            .connect()
            .await
            .expect_err("SASL2 inline <resumed previd='wrong-id'/> must be rejected");
        assert!(
            matches!(err, XmppError::Protocol(ref msg) if msg.contains("previd mismatch")),
            "expected Protocol previd mismatch error, got {err:?}"
        );
        assert!(!client.is_connected());
        server_task.await.unwrap();
    }
}

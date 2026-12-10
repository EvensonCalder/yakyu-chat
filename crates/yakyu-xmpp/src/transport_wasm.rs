// @scope.file yakyu_xmpp.transport_wasm
// @hash sha256:324bd24e9d570ce0
// @ref default yakyu_xmpp.error sha256:7ec7e93d2ecd27e8
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// Implement browser WebSocket XMPP transport (RFC 7395, `"xmpp"` subprotocol) over `web_sys::WebSocket` for `wasm32-unknown-unknown`.
// Bridges DOM WebSocket events into an async `futures::channel::mpsc` stream and detaches closures on drop to prevent JS callback leaks.

#![cfg(target_arch = "wasm32")]

use std::future::Future;

use futures::channel::{mpsc, oneshot};
use futures::StreamExt;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{CloseEvent, ErrorEvent, MessageEvent, WebSocket};

use crate::error::{Result, XmppError};
use crate::transport::{
    ConnectionSecurityReport, TransportFrame, TransportMode, XmlStreamFramer, XmppTransport,
};

const WS_CONNECT_TIMEOUT_MS: f64 = 12_000.0;

enum WsEvent {
    Text(String),
    Error(String),
    Closed,
}

/// Browser WebSocket XMPP transport implementing [`XmppTransport`] via RFC 7395 (`"xmpp"` subprotocol).
pub struct WasmWebSocketTransport {
    ws: WebSocket,
    rx: mpsc::UnboundedReceiver<WsEvent>,
    framer: XmlStreamFramer,
    is_wss: bool,
    _onopen: Option<Closure<dyn FnMut()>>,
    _onmessage: Closure<dyn FnMut(MessageEvent)>,
    _onerror: Closure<dyn FnMut(ErrorEvent)>,
    _onclose: Closure<dyn FnMut(CloseEvent)>,
}

impl WasmWebSocketTransport {
    /// Open a WebSocket connection to `url` (e.g. `wss://example.com/xmpp-websocket`) with subprotocol `"xmpp"`.
    pub async fn connect(url: &str) -> Result<Self> {
        let is_wss = url.trim().to_ascii_lowercase().starts_with("wss:");
        let ws = WebSocket::new_with_str(url, "xmpp")
            .map_err(|e| XmppError::Transport(format!("WebSocket::new failed: {e:?}")))?;

        let (tx, rx) = mpsc::unbounded::<WsEvent>();
        let (open_tx, open_rx) = oneshot::channel::<std::result::Result<(), String>>();
        let open_tx = std::rc::Rc::new(std::cell::RefCell::new(Some(open_tx)));

        let open_tx_clone = open_tx.clone();
        let onopen = Closure::wrap(Box::new(move || {
            if let Some(ch) = open_tx_clone.borrow_mut().take() {
                let _ = ch.send(Ok(()));
            }
        }) as Box<dyn FnMut()>);
        ws.set_onopen(Some(onopen.as_ref().unchecked_ref()));

        let tx_msg = tx.clone();
        let onmessage = Closure::wrap(Box::new(move |ev: MessageEvent| {
            if let Some(text) = ev.data().as_string() {
                let _ = tx_msg.unbounded_send(WsEvent::Text(text));
            }
        }) as Box<dyn FnMut(MessageEvent)>);
        ws.set_onmessage(Some(onmessage.as_ref().unchecked_ref()));

        let tx_err = tx.clone();
        let open_tx_err = open_tx.clone();
        let onerror = Closure::wrap(Box::new(move |ev: ErrorEvent| {
            let msg = ev.message();
            let detail = if msg.is_empty() {
                "WebSocket error".to_owned()
            } else {
                msg
            };
            if let Some(ch) = open_tx_err.borrow_mut().take() {
                let _ = ch.send(Err(detail.clone()));
            }
            let _ = tx_err.unbounded_send(WsEvent::Error(detail));
        }) as Box<dyn FnMut(ErrorEvent)>);
        ws.set_onerror(Some(onerror.as_ref().unchecked_ref()));

        let tx_close = tx;
        let open_tx_close = open_tx;
        let onclose = Closure::wrap(Box::new(move |ev: CloseEvent| {
            let detail = format!("WebSocket closed (code={}, reason={})", ev.code(), ev.reason());
            if let Some(ch) = open_tx_close.borrow_mut().take() {
                let _ = ch.send(Err(detail.clone()));
            }
            let _ = tx_close.unbounded_send(WsEvent::Closed);
        }) as Box<dyn FnMut(CloseEvent)>);
        ws.set_onclose(Some(onclose.as_ref().unchecked_ref()));

        struct ConnectGuard {
            ws: Option<WebSocket>,
            onopen: Option<Closure<dyn FnMut()>>,
            onmessage: Option<Closure<dyn FnMut(MessageEvent)>>,
            onerror: Option<Closure<dyn FnMut(ErrorEvent)>>,
            onclose: Option<Closure<dyn FnMut(CloseEvent)>>,
        }

        impl Drop for ConnectGuard {
            fn drop(&mut self) {
                if let Some(ws) = self.ws.take() {
                    ws.set_onopen(None);
                    ws.set_onmessage(None);
                    ws.set_onerror(None);
                    ws.set_onclose(None);
                    let _ = ws.close();
                }
            }
        }

        let mut guard = ConnectGuard {
            ws: Some(ws),
            onopen: Some(onopen),
            onmessage: Some(onmessage),
            onerror: Some(onerror),
            onclose: Some(onclose),
        };

        // Race WebSocket open against a 12-second JS setTimeout (works in Window & Web Worker scopes);
        // `ConnectGuard` closes & detaches handlers on timeout, error, or future cancellation.
        struct ClearTimeoutGuard {
            timer_id: Option<JsValue>,
            _closure: Closure<dyn FnMut()>,
        }
        impl Drop for ClearTimeoutGuard {
            fn drop(&mut self) {
                if let Some(id) = self.timer_id.take() {
                    let global = js_sys::global();
                    if let Ok(clear_fn) =
                        js_sys::Reflect::get(&global, &JsValue::from_str("clearTimeout"))
                    {
                        if let Ok(func) = clear_fn.dyn_into::<js_sys::Function>() {
                            let _ = func.call1(&global, &id);
                        }
                    }
                }
            }
        }
        let timed_out = std::rc::Rc::new(std::cell::Cell::new(false));
        let waker_slot: std::rc::Rc<std::cell::RefCell<Option<std::task::Waker>>> =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        let _timeout_guard = {
            let global = js_sys::global();
            let timed_out_cb = std::rc::Rc::clone(&timed_out);
            let waker_cb = std::rc::Rc::clone(&waker_slot);
            let closure = Closure::wrap(Box::new(move || {
                timed_out_cb.set(true);
                if let Some(w) = waker_cb.borrow_mut().take() {
                    w.wake();
                }
            }) as Box<dyn FnMut()>);
            js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
                .ok()
                .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
                .and_then(|set_fn| {
                    set_fn
                        .call2(
                            &global,
                            closure.as_ref(),
                            &JsValue::from_f64(WS_CONNECT_TIMEOUT_MS),
                        )
                        .ok()
                })
                .map(|timer_id| ClearTimeoutGuard {
                    timer_id: Some(timer_id),
                    _closure: closure,
                })
        };

        let mut pinned_rx = std::pin::pin!(open_rx);
        let open_outcome = futures::future::poll_fn(|cx| {
            if let std::task::Poll::Ready(res) = pinned_rx.as_mut().poll(cx) {
                return std::task::Poll::Ready(Ok(res));
            }
            if timed_out.get() {
                return std::task::Poll::Ready(Err(XmppError::Timeout(
                    "WebSocket connection timed out after 12s".into(),
                )));
            }
            *waker_slot.borrow_mut() = Some(cx.waker().clone());
            std::task::Poll::Pending
        })
        .await;

        match open_outcome {
            Ok(Ok(Ok(()))) => Ok(Self {
                ws: guard.ws.take().expect("ws present in guard"),
                rx,
                framer: XmlStreamFramer::new(),
                is_wss,
                _onopen: guard.onopen.take(),
                _onmessage: guard.onmessage.take().expect("onmessage present in guard"),
                _onerror: guard.onerror.take().expect("onerror present in guard"),
                _onclose: guard.onclose.take().expect("onclose present in guard"),
            }),
            Ok(Ok(Err(e))) => Err(XmppError::Transport(e)),
            Ok(Err(_)) => Err(XmppError::Transport(
                "WebSocket open channel dropped".into(),
            )),
            Err(timeout_err) => Err(timeout_err),
        }
    }
}

impl Drop for WasmWebSocketTransport {
    fn drop(&mut self) {
        self.ws.set_onopen(None);
        self.ws.set_onmessage(None);
        self.ws.set_onerror(None);
        self.ws.set_onclose(None);
        let _ = self.ws.close();
    }
}

#[async_trait::async_trait(?Send)]
impl XmppTransport for WasmWebSocketTransport {
    fn mode(&self) -> TransportMode {
        TransportMode::WebSocket
    }

    async fn send_raw(&mut self, xml: &str) -> Result<()> {
        self.ws
            .send_with_str(xml)
            .map_err(|e| XmppError::Transport(format!("WebSocket send failed: {e:?}")))
    }

    async fn next_frame(&mut self) -> Result<Option<TransportFrame>> {
        loop {
            if let Some(frame) = self.framer.try_next_frame()? {
                return Ok(Some(frame));
            }
            match self.rx.next().await {
                Some(WsEvent::Text(text)) => {
                    self.framer.push_str(&text)?;
                }
                Some(WsEvent::Error(err)) => {
                    return Err(XmppError::Transport(err));
                }
                Some(WsEvent::Closed) | None => {
                    return Ok(None);
                }
            }
        }
    }

    async fn close(&mut self) -> Result<()> {
        let _ = self.ws.close();
        Ok(())
    }

    fn connection_security(&self) -> Option<ConnectionSecurityReport> {
        Some(ConnectionSecurityReport::for_websocket(self.is_wss))
    }
}

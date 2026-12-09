// @scope.file yakyu_core_wasm.pump
// @hash sha256:812da10734ae70a4
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core.runtime sha256:75482b46cb8a33b9
// @ref default yakyu_core.session sha256:62869c18fe881afc
// @ref default yakyu_xmpp.transport sha256:ed0b9148ec504d36
// @ref default yakyu_xmpp.transport_wasm sha256:2650f577bf1926c6
// @ref default yakyu_core.error sha256:528cb4d47c1937b6
// @ref.ignore yakyu_core.lib : crate::canonical_bare_jid in yakyu-core-wasm shares name with yakyu_core::canonical_bare_jid.
// Cooperative single-threaded WASM event forwarder and cancel-safe WebSocket pump scheduler that delivers `CoreEvent`s immediately without ever starving incoming JS `dispatch`/`snapshot` calls.

#[cfg(target_arch = "wasm32")]
mod wasm_impl {
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, HashSet};
    use std::future::Future;
    use std::pin::pin;
    use std::rc::Rc;
    use std::task::{Poll, Waker};

    use futures::lock::Mutex;
    use futures::{FutureExt, StreamExt};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::spawn_local;
    use yakyu_core::{ConnectionStatus, CoreEvent, SequencedEventSubscription, YakyuRuntime};
    use yakyu_xmpp::client::XmppEvent;
    use yakyu_xmpp::transport_wasm::WasmWebSocketTransport;
    use yakyu_xmpp::{TransportFrame, TransportMode, XmppTransport};

    /// Cooperative round-robin slice (ms) used ONLY when 2+ accounts are connected
    /// concurrently; single-account sessions wait up to the keepalive interval.
    const MULTI_ACCOUNT_ROTATE_MS: i32 = 50;

    /// Periodic XEP-0199 keepalive ping interval on idle WebSockets (45 seconds).
    const KEEPALIVE_PING_MS: i32 = 45_000;

    /// Deadline after sending a fire-and-forget keepalive ping with no incoming traffic (15 seconds).
    const KEEPALIVE_PING_TIMEOUT_MS: f64 = 15_000.0;

    /// Fast deadline after `VerifyConnection { force_ping: true }` probe (5 seconds) so a
    /// half-open WebSocket after PWA backgrounding is detected and reconnected promptly.
    const VERIFY_PING_TIMEOUT_MS: f64 = 5_000.0;

    /// Outer safety timeout (25 seconds) guarding `connect_and_bootstrap` while holding
    /// `runtime.lock()` so a stalled handshake can never wedge the Web Worker permanently.
    pub(crate) const ATTACH_BOOTSTRAP_TIMEOUT_MS: i32 = 25_000;

    /// Initial exponential backoff delay on unexpected WebSocket drop (1 second).
    const RECONNECT_INITIAL_MS: i32 = 1_000;

    /// Maximum exponential backoff delay between reconnect attempts (60 seconds).
    const RECONNECT_MAX_MS: i32 = 60_000;

    /// Shared coordination state between incoming JS RPC calls and the background
    /// XMPP WebSocket pump / keepalive / reconnect loops on single-threaded `wasm32`.
    #[derive(Clone)]
    pub(crate) struct PumpControl {
        alive: Rc<Cell<bool>>,
        rotate_requested: Rc<Cell<bool>>,
        pending_commands: Rc<Cell<usize>>,
        yield_waker: Rc<RefCell<Option<Waker>>>,
        resume_waker: Rc<RefCell<Option<Waker>>>,
        connected_accounts: Rc<RefCell<Vec<String>>>,
        explicitly_disconnected: Rc<RefCell<HashSet<String>>>,
        disconnect_generations: Rc<RefCell<HashMap<String, u64>>>,
        reconnect_epochs: Rc<RefCell<HashMap<String, u64>>>,
        reconnecting_accounts: Rc<RefCell<HashSet<String>>>,
        last_activity_ms: Rc<RefCell<HashMap<String, f64>>>,
        ping_sent_at_ms: Rc<RefCell<HashMap<String, f64>>>,
        ping_timeout_ms: Rc<RefCell<HashMap<String, f64>>>,
        ping_due_now: Rc<RefCell<HashSet<String>>>,
        reconnect_wake_wakers: Rc<RefCell<HashMap<String, Waker>>>,
        reconnect_nudged: Rc<RefCell<HashSet<String>>>,
        pump_running: Rc<Cell<bool>>,
    }

    impl Default for PumpControl {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PumpControl {
        pub(crate) fn new() -> Self {
            Self {
                alive: Rc::new(Cell::new(true)),
                rotate_requested: Rc::new(Cell::new(false)),
                pending_commands: Rc::new(Cell::new(0)),
                yield_waker: Rc::new(RefCell::new(None)),
                resume_waker: Rc::new(RefCell::new(None)),
                connected_accounts: Rc::new(RefCell::new(Vec::new())),
                explicitly_disconnected: Rc::new(RefCell::new(HashSet::new())),
                disconnect_generations: Rc::new(RefCell::new(HashMap::new())),
                reconnect_epochs: Rc::new(RefCell::new(HashMap::new())),
                reconnecting_accounts: Rc::new(RefCell::new(HashSet::new())),
                last_activity_ms: Rc::new(RefCell::new(HashMap::new())),
                ping_sent_at_ms: Rc::new(RefCell::new(HashMap::new())),
                ping_timeout_ms: Rc::new(RefCell::new(HashMap::new())),
                ping_due_now: Rc::new(RefCell::new(HashSet::new())),
                reconnect_wake_wakers: Rc::new(RefCell::new(HashMap::new())),
                reconnect_nudged: Rc::new(RefCell::new(HashSet::new())),
                pump_running: Rc::new(Cell::new(false)),
            }
        }

        /// Signal an incoming JS RPC call so any idle WebSocket poll yields the
        /// runtime lock immediately. Automatically resumes pumping on drop.
        pub(crate) fn enter_command(&self) -> CommandGuard {
            self.pending_commands
                .set(self.pending_commands.get().saturating_add(1));
            self.wake_yield();
            CommandGuard {
                control: self.clone(),
            }
        }

        /// Permanently stop background event forwarding, pump loops, and reconnect timers
        /// cleanly (invoked by `YakyuCoreWasm::shutdown()` and `Drop`).
        pub(crate) fn shutdown(&self) {
            self.alive.set(false);
            self.connected_accounts.borrow_mut().clear();
            self.reconnecting_accounts.borrow_mut().clear();
            self.ping_sent_at_ms.borrow_mut().clear();
            self.ping_timeout_ms.borrow_mut().clear();
            self.ping_due_now.borrow_mut().clear();
            self.last_activity_ms.borrow_mut().clear();
            self.reconnect_epochs.borrow_mut().clear();
            self.reconnect_nudged.borrow_mut().clear();
            let wakers: Vec<Waker> = self
                .reconnect_wake_wakers
                .borrow_mut()
                .drain()
                .map(|(_, w)| w)
                .collect();
            for w in wakers {
                w.wake();
            }
            self.wake_yield();
            self.wake_resume();
        }

        pub(crate) fn is_alive(&self) -> bool {
            self.alive.get()
        }

        /// Add `account_jid` to the active pump set and ensure the background pump loop is running.
        pub(crate) fn register_connected_account(
            &self,
            account_jid: &str,
            runtime: &Rc<Mutex<YakyuRuntime>>,
            fast_handles: &Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        ) {
            if !self.alive.get() {
                return;
            }
            self.explicitly_disconnected.borrow_mut().remove(account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_nudged.borrow_mut().remove(account_jid);
            if let Some(w) = self.reconnect_wake_wakers.borrow_mut().remove(account_jid) {
                w.wake();
            }
            self.bump_reconnect_epoch(account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.last_activity_ms
                .borrow_mut()
                .insert(account_jid.to_owned(), js_sys::Date::now());
            {
                let mut list = self.connected_accounts.borrow_mut();
                if !list.iter().any(|j| j == account_jid) {
                    list.push(account_jid.to_owned());
                }
            }
            if !self.pump_running.replace(true) {
                let control = self.clone();
                let rt = Rc::clone(runtime);
                let fh = Rc::clone(fast_handles);
                spawn_local(async move {
                    run_account_pump_loop(control, rt, fh).await;
                });
            } else {
                // Wake any idle single-account wait so multi-account rotation engages immediately.
                self.request_rotate();
            }
        }

        pub(crate) fn disconnect_generation(&self, account_jid: &str) -> u64 {
            *self
                .disconnect_generations
                .borrow()
                .get(account_jid)
                .unwrap_or(&0)
        }

        fn reconnect_epoch(&self, account_jid: &str) -> u64 {
            *self
                .reconnect_epochs
                .borrow()
                .get(account_jid)
                .unwrap_or(&0)
        }

        fn bump_reconnect_epoch(&self, account_jid: &str) -> u64 {
            let mut epochs = self.reconnect_epochs.borrow_mut();
            let next = epochs.get(account_jid).copied().unwrap_or(0).wrapping_add(1);
            epochs.insert(account_jid.to_owned(), next);
            next
        }

        /// Clear any stale connected/reconnecting pump state before `add_account_inner`
        /// replaces an existing session, WITHOUT marking the account explicitly disconnected.
        pub(crate) fn prepare_account_replace(&self, account_jid: &str) {
            self.bump_reconnect_epoch(account_jid);
            self.connected_accounts
                .borrow_mut()
                .retain(|j| j != account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_nudged.borrow_mut().remove(account_jid);
            if let Some(w) = self.reconnect_wake_wakers.borrow_mut().remove(account_jid) {
                w.wake();
            }
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.last_activity_ms.borrow_mut().remove(account_jid);
            self.wake_yield();
        }

        /// Wake a sleeping reconnect backoff immediately (0ms delay, resetting backoff to 1s)
        /// or, when connected with `force_ping == true`, arm an immediate keepalive ping with
        /// the fast 5s verify timeout so half-open WebSockets recover promptly on wake.
        pub(crate) fn nudge_account(&self, account_jid: &str, force_ping: bool) {
            if !self.alive.get() {
                return;
            }
            let is_reconnecting = self.reconnecting_accounts.borrow().contains(account_jid);
            if is_reconnecting {
                self.reconnect_nudged
                    .borrow_mut()
                    .insert(account_jid.to_owned());
                if let Some(w) = self.reconnect_wake_wakers.borrow_mut().remove(account_jid) {
                    w.wake();
                }
            }
            let is_connected = self
                .connected_accounts
                .borrow()
                .iter()
                .any(|j| j == account_jid);
            if is_connected && force_ping {
                if self.ping_sent_at_ms.borrow().contains_key(account_jid) {
                    self.ping_timeout_ms
                        .borrow_mut()
                        .insert(account_jid.to_owned(), VERIFY_PING_TIMEOUT_MS);
                } else {
                    self.ping_due_now
                        .borrow_mut()
                        .insert(account_jid.to_owned());
                }
                self.request_rotate();
            }
        }

        /// Mark `account_jid` as explicitly disconnected (called on `Disconnect` / `RemoveAccount`)
        /// so no automatic reconnect is attempted.
        pub(crate) fn remove_connected_account(&self, account_jid: &str) {
            {
                let mut gens = self.disconnect_generations.borrow_mut();
                let next = gens.get(account_jid).copied().unwrap_or(0).wrapping_add(1);
                gens.insert(account_jid.to_owned(), next);
            }
            self.bump_reconnect_epoch(account_jid);
            self.explicitly_disconnected
                .borrow_mut()
                .insert(account_jid.to_owned());
            self.connected_accounts
                .borrow_mut()
                .retain(|j| j != account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_nudged.borrow_mut().remove(account_jid);
            if let Some(w) = self.reconnect_wake_wakers.borrow_mut().remove(account_jid) {
                w.wake();
            }
            self.last_activity_ms.borrow_mut().remove(account_jid);
            self.wake_yield();
        }

        /// Prune per-account tracking maps once `RemoveAccount` has completed so removed
        /// accounts do not retain unbounded entries in long-lived Web Workers.
        pub(crate) fn prune_removed_account(&self, account_jid: &str) {
            self.disconnect_generations.borrow_mut().remove(account_jid);
            self.reconnect_epochs.borrow_mut().remove(account_jid);
            self.explicitly_disconnected.borrow_mut().remove(account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_nudged.borrow_mut().remove(account_jid);
            if let Some(w) = self.reconnect_wake_wakers.borrow_mut().remove(account_jid) {
                w.wake();
            }
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.last_activity_ms.borrow_mut().remove(account_jid);
        }

        /// Remove `account_jid` from the active pump set after an unexpected drop and schedule
        /// automatic exponential-backoff reconnection (1s -> 2s -> 4s -> ... -> 60s).
        fn schedule_reconnect(
            &self,
            account_jid: &str,
            runtime: &Rc<Mutex<YakyuRuntime>>,
            fast_handles: &Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        ) {
            self.connected_accounts
                .borrow_mut()
                .retain(|j| j != account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            if !self.alive.get() || self.explicitly_disconnected.borrow().contains(account_jid) {
                return;
            }
            if !self
                .reconnecting_accounts
                .borrow_mut()
                .insert(account_jid.to_owned())
            {
                return;
            }
            let spawn_gen = self.disconnect_generation(account_jid);
            let task_epoch = self.bump_reconnect_epoch(account_jid);
            let control = self.clone();
            let rt = Rc::clone(runtime);
            let fh = Rc::clone(fast_handles);
            let jid = account_jid.to_owned();
            spawn_local(async move {
                run_reconnect_backoff(control, rt, fh, jid, spawn_gen, task_epoch).await;
            });
        }

        pub(crate) fn touch_activity(&self, account_jid: &str) {
            self.last_activity_ms
                .borrow_mut()
                .insert(account_jid.to_owned(), js_sys::Date::now());
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
        }

        fn mark_ping_sent(&self, account_jid: &str, timeout_ms: f64) {
            self.ping_sent_at_ms
                .borrow_mut()
                .insert(account_jid.to_owned(), js_sys::Date::now());
            self.ping_timeout_ms
                .borrow_mut()
                .insert(account_jid.to_owned(), timeout_ms);
        }

        fn ping_elapsed_ms(&self, account_jid: &str) -> Option<f64> {
            let sent = *self.ping_sent_at_ms.borrow().get(account_jid)?;
            Some((js_sys::Date::now() - sent).max(0.0))
        }

        fn ping_timeout_ms(&self, account_jid: &str) -> f64 {
            self.ping_timeout_ms
                .borrow()
                .get(account_jid)
                .copied()
                .unwrap_or(KEEPALIVE_PING_TIMEOUT_MS)
        }

        fn take_ping_due_now(&self, account_jid: &str) -> bool {
            self.ping_due_now.borrow_mut().remove(account_jid)
        }

        fn register_reconnect_wake_waker(&self, account_jid: &str, waker: &Waker) {
            self.reconnect_wake_wakers
                .borrow_mut()
                .insert(account_jid.to_owned(), waker.clone());
        }

        fn clear_reconnect_wake_waker(&self, account_jid: &str) {
            self.reconnect_wake_wakers.borrow_mut().remove(account_jid);
        }

        fn take_reconnect_nudge(&self, account_jid: &str) -> bool {
            self.reconnect_nudged.borrow_mut().remove(account_jid)
        }

        fn idle_ms(&self, account_jid: &str) -> f64 {
            let now = js_sys::Date::now();
            let last = self
                .last_activity_ms
                .borrow()
                .get(account_jid)
                .copied()
                .unwrap_or(now);
            (now - last).max(0.0)
        }

        fn should_yield_poll(&self) -> bool {
            !self.alive.get()
                || self.pending_commands.get() > 0
                || self.rotate_requested.get()
        }

        fn register_yield_waker(&self, waker: &Waker) {
            *self.yield_waker.borrow_mut() = Some(waker.clone());
        }

        fn wake_yield(&self) {
            let w = self.yield_waker.borrow_mut().take();
            if let Some(w) = w {
                w.wake();
            }
        }

        fn wake_resume(&self) {
            let w = self.resume_waker.borrow_mut().take();
            if let Some(w) = w {
                w.wake();
            }
        }

        fn request_rotate(&self) {
            self.rotate_requested.set(true);
            self.wake_yield();
        }

        async fn wait_until_commands_clear(&self) {
            futures::future::poll_fn(|cx| {
                if !self.alive.get() || self.pending_commands.get() == 0 {
                    Poll::Ready(())
                } else {
                    *self.resume_waker.borrow_mut() = Some(cx.waker().clone());
                    Poll::Pending
                }
            })
            .await;
        }
    }

    /// RAII guard ensuring `pending_commands` is always decremented and the background
    /// pump loop is woken even when a JS command returns an error.
    pub(crate) struct CommandGuard {
        control: PumpControl,
    }

    impl Drop for CommandGuard {
        fn drop(&mut self) {
            let remaining = self.control.pending_commands.get().saturating_sub(1);
            self.control.pending_commands.set(remaining);
            if remaining == 0 {
                self.control.wake_resume();
            }
        }
    }

    /// RAII wrapper around `globalThis.setTimeout` / `clearTimeout` working in both
    /// `Window` and `WorkerGlobalScope` without leaking JS closures.
    struct TimeoutGuard {
        timer_id: Option<JsValue>,
        _closure: Closure<dyn FnMut()>,
    }

    impl TimeoutGuard {
        fn schedule(delay_ms: i32, callback: impl FnMut() + 'static) -> Option<Self> {
            let global = js_sys::global();
            let set_timeout = js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
                .ok()?
                .dyn_into::<js_sys::Function>()
                .ok()?;
            let closure = Closure::wrap(Box::new(callback) as Box<dyn FnMut()>);
            let timer_id = set_timeout
                .call2(&global, closure.as_ref(), &JsValue::from_f64(delay_ms as f64))
                .ok()?;
            Some(Self {
                timer_id: Some(timer_id),
                _closure: closure,
            })
        }
    }

    impl Drop for TimeoutGuard {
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

    pub(crate) async fn sleep_ms(delay_ms: i32) {
        let done = Rc::new(Cell::new(false));
        let waker_slot: Rc<RefCell<Option<Waker>>> = Rc::new(RefCell::new(None));
        let done_cb = Rc::clone(&done);
        let waker_cb = Rc::clone(&waker_slot);
        let _guard = TimeoutGuard::schedule(delay_ms, move || {
            done_cb.set(true);
            let w = waker_cb.borrow_mut().take();
            if let Some(w) = w {
                w.wake();
            }
        });
        if _guard.is_none() {
            return;
        }
        futures::future::poll_fn(|cx| {
            if done.get() {
                Poll::Ready(())
            } else {
                *waker_slot.borrow_mut() = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }

    /// Sleep for `delay_ms`, returning `true` immediately if woken early by `nudge_account`
    /// or `shutdown` (or `false` if the timer elapsed normally).
    async fn sleep_ms_or_nudge(delay_ms: i32, control: &PumpControl, account_jid: &str) -> bool {
        if !control.is_alive() || control.take_reconnect_nudge(account_jid) {
            return true;
        }
        let done = Rc::new(Cell::new(false));
        let waker_slot: Rc<RefCell<Option<Waker>>> = Rc::new(RefCell::new(None));
        let done_cb = Rc::clone(&done);
        let waker_cb = Rc::clone(&waker_slot);
        let _guard = TimeoutGuard::schedule(delay_ms, move || {
            done_cb.set(true);
            let w = waker_cb.borrow_mut().take();
            if let Some(w) = w {
                w.wake();
            }
        });
        if _guard.is_none() {
            return false;
        }
        let nudged = futures::future::poll_fn(|cx| {
            if !control.is_alive() || control.take_reconnect_nudge(account_jid) {
                Poll::Ready(true)
            } else if done.get() {
                Poll::Ready(false)
            } else {
                *waker_slot.borrow_mut() = Some(cx.waker().clone());
                control.register_reconnect_wake_waker(account_jid, cx.waker());
                Poll::Pending
            }
        })
        .await;
        control.clear_reconnect_wake_waker(account_jid);
        nudged
    }

    /// Lightweight wrapper around [`WasmWebSocketTransport`] kept for API compatibility;
    /// cancel-safety is enforced natively via `YakyuRuntime::poll_account_event` +
    /// uncancellable `YakyuRuntime::process_account_event`.
    pub(crate) struct InterruptibleWasmTransport {
        inner: WasmWebSocketTransport,
    }

    impl InterruptibleWasmTransport {
        pub(crate) fn new(inner: WasmWebSocketTransport, _control: PumpControl) -> Self {
            Self { inner }
        }
    }

    #[async_trait::async_trait(?Send)]
    impl XmppTransport for InterruptibleWasmTransport {
        fn mode(&self) -> TransportMode {
            self.inner.mode()
        }

        async fn send_raw(&mut self, xml: &str) -> yakyu_xmpp::Result<()> {
            self.inner.send_raw(xml).await
        }

        async fn next_frame(&mut self) -> yakyu_xmpp::Result<Option<TransportFrame>> {
            self.inner.next_frame().await
        }

        fn supports_starttls(&self) -> bool {
            self.inner.supports_starttls()
        }

        async fn upgrade_tls(&mut self, domain: &str) -> yakyu_xmpp::Result<()> {
            self.inner.upgrade_tls(domain).await
        }

        async fn close(&mut self) -> yakyu_xmpp::Result<()> {
            self.inner.close().await
        }

        fn connection_security(&self) -> Option<yakyu_xmpp::ConnectionSecurityReport> {
            self.inner.connection_security()
        }
    }

    /// Yield one microtask turn so the EventBus forwarder and incoming JS commands stay responsive.
    async fn yield_now() {
        let mut yielded = false;
        futures::future::poll_fn(|cx| {
            if yielded {
                Poll::Ready(())
            } else {
                yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }

    /// Spawn a dedicated lock-free `EventBus` consumer forwarding every [`CoreEvent`]
    /// as JSON straight to the registered JS callback while dropping stale pre-refresh
    /// events (`ev_seq <= handles.synced_seq`) before mutating `fast_handles`.
    pub(crate) fn spawn_event_forwarder(
        mut sub: SequencedEventSubscription,
        callback: Rc<RefCell<Option<js_sys::Function>>>,
        fast_handles: Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        control: PumpControl,
    ) {
        spawn_local(async move {
            while let Some((ev_seq, event)) = sub.next().await {
                if !control.is_alive() {
                    break;
                }
                match &event {
                    CoreEvent::OpenPgpStatusChanged {
                        account_jid,
                        status,
                    } => {
                        let bare = crate::canonical_bare_jid(account_jid);
                        if let Some(h) = fast_handles.borrow_mut().get_mut(&bare) {
                            if ev_seq > h.synced_seq {
                                h.openpgp_status = Some(status.clone());
                                h.snapshot_meta.apply_event(&event);
                            }
                        }
                    }
                    CoreEvent::TrustStateChanged {
                        account_jid,
                        verdict,
                        ..
                    } => {
                        let bare = crate::canonical_bare_jid(account_jid);
                        if let Some(h) = fast_handles.borrow_mut().get_mut(&bare) {
                            if ev_seq > h.synced_seq {
                                if let Some(ref mut status) = h.openpgp_status {
                                    status.trust_verdict = verdict.clone();
                                }
                                h.snapshot_meta.apply_event(&event);
                            }
                        }
                    }
                    CoreEvent::ConnectionChanged { account_jid, .. }
                    | CoreEvent::PeerKeysUpdated { account_jid, .. }
                    | CoreEvent::PresenceUpdated { account_jid, .. }
                    | CoreEvent::MucJoining { account_jid, .. }
                    | CoreEvent::MucJoined { account_jid, .. }
                    | CoreEvent::MucOccupantUpdated { account_jid, .. }
                    | CoreEvent::MucLeft { account_jid, .. }
                    | CoreEvent::MucSubjectChanged { account_jid, .. }
                    | CoreEvent::SubscriptionRequested { account_jid, .. }
                    | CoreEvent::MucInvitationReceived { account_jid, .. }
                    | CoreEvent::IgnoredUsersUpdated { account_jid, .. }
                    | CoreEvent::ConversationUpdated { account_jid, .. } => {
                        let bare = crate::canonical_bare_jid(account_jid);
                        if let Some(h) = fast_handles.borrow_mut().get_mut(&bare) {
                            if ev_seq > h.synced_seq {
                                h.snapshot_meta.apply_event(&event);
                            }
                        }
                    }
                    _ => {}
                }
                let cb_opt = callback.borrow().clone();
                if let Some(cb) = cb_opt {
                    if let Ok(json) = serde_json::to_string(&event) {
                        let _ = cb.call1(&JsValue::NULL, &JsValue::from_str(&json));
                    }
                }
            }
        });
    }

    fn refresh_wasm_fast_handles(
        rt: &YakyuRuntime,
        account_jid: &str,
        fast_handles: &Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
    ) {
        let bare = crate::canonical_bare_jid(account_jid);
        if let Ok(session) = rt.account(&bare) {
            let synced_seq = rt.event_bus().current_seq();
            let snapshot_meta = session.export_snapshot_meta();
            let handles = crate::WasmFastHandles {
                store: std::sync::Arc::clone(session.store()),
                openpgp_status: Some(snapshot_meta.openpgp.clone()),
                snapshot_meta,
                synced_seq,
            };
            fast_handles.borrow_mut().insert(bare, handles);
        }
    }

    enum PollOutcome {
        Event(yakyu_core::CoreResult<Option<XmppEvent>>),
        Yielded,
    }

    async fn run_account_pump_loop(
        control: PumpControl,
        runtime: Rc<Mutex<YakyuRuntime>>,
        fast_handles: Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
    ) {
        let mut cursor: usize = 0;

        loop {
            if !control.is_alive() {
                break;
            }
            if control.pending_commands.get() > 0 {
                control.wait_until_commands_clear().await;
                continue;
            }

            let accounts = control.connected_accounts.borrow().clone();
            if accounts.is_empty() {
                break;
            }
            let account_count = accounts.len();
            let account_jid = accounts[cursor % account_count].clone();

            let mut rt = runtime.lock().await;
            if !control.is_alive() {
                break;
            }
            if control.pending_commands.get() > 0 {
                drop(rt);
                continue;
            }

            let still_connected = rt
                .account(&account_jid)
                .map(|acc| acc.is_connected())
                .unwrap_or(false);
            if !still_connected {
                drop(rt);
                control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
                continue;
            }

            // Non-blocking periodic XEP-0199 ping + SM `<r/>` keepalive:
            //   1. If a probe is already in flight and no traffic arrived within its timeout
            //      (5s for `VerifyConnection`, 15s for periodic keepalive), drop dead socket.
            //   2. Otherwise, if `VerifyConnection` requested a probe or idle >= 45s, fire-and-forget
            //      a ping without holding the mutex across RTT!
            if let Some(elapsed) = control.ping_elapsed_ms(&account_jid) {
                if elapsed >= control.ping_timeout_ms(&account_jid) {
                    // Before declaring the socket dead (e.g. after browser tab suspension or a
                    // long IQ draining buffered events), check non-blockingly for an already-queued
                    // pong or stanza on the WebSocket stream.
                    let immediate = pin!(rt.poll_account_event(&account_jid)).now_or_never();
                    match immediate {
                        Some(Ok(Some(event))) => {
                            control.touch_activity(&account_jid);
                            let is_disconnect = matches!(event, XmppEvent::Disconnected { .. });
                            if let Err(err) = rt.process_account_event(&account_jid, event).await {
                                rt.event_bus().emit(CoreEvent::Error {
                                    account_jid: Some(account_jid.clone()),
                                    code: err.code().to_owned(),
                                    message: err.to_string(),
                                });
                            }
                            drop(rt);
                            if is_disconnect {
                                control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
                            } else {
                                yield_now().await;
                            }
                            cursor = cursor.wrapping_add(1);
                            continue;
                        }
                        Some(Ok(None)) => {
                            if let Ok(acc) = rt.account_mut(&account_jid) {
                                acc.drop_dead_connection_preserving_sm().await;
                            }
                            drop(rt);
                            control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
                            continue;
                        }
                        Some(Err(err)) => {
                            let msg = err.to_string();
                            if let Ok(acc) = rt.account_mut(&account_jid) {
                                acc.drop_dead_connection_preserving_sm().await;
                            }
                            rt.event_bus().emit(CoreEvent::Error {
                                account_jid: Some(account_jid.clone()),
                                code: err.code().to_owned(),
                                message: msg,
                            });
                            drop(rt);
                            control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
                            continue;
                        }
                        None => {
                            if let Ok(acc) = rt.account_mut(&account_jid) {
                                acc.drop_dead_connection_preserving_sm().await;
                            }
                            rt.event_bus().emit(CoreEvent::Error {
                                account_jid: Some(account_jid.clone()),
                                code: "ping_timeout".to_owned(),
                                message: "keepalive ping timed out with no server response"
                                    .to_owned(),
                            });
                            drop(rt);
                            control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
                            continue;
                        }
                    }
                }
            } else {
                let verify_due = control.take_ping_due_now(&account_jid);
                if verify_due || control.idle_ms(&account_jid) >= KEEPALIVE_PING_MS as f64 {
                    let timeout_ms = if verify_due {
                        VERIFY_PING_TIMEOUT_MS
                    } else {
                        KEEPALIVE_PING_TIMEOUT_MS
                    };
                    match rt.send_keepalive_ping(&account_jid).await {
                        Ok(()) => {
                            control.mark_ping_sent(&account_jid, timeout_ms);
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            if let Ok(acc) = rt.account_mut(&account_jid) {
                                acc.drop_dead_connection_preserving_sm().await;
                            }
                            rt.event_bus().emit(CoreEvent::Error {
                                account_jid: Some(account_jid.clone()),
                                code: err.code().to_owned(),
                                message: msg,
                            });
                            drop(rt);
                            control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
                            continue;
                        }
                    }
                }
            }

            // Run at most ONE cooperative background bootstrap step per iteration when no
            // interactive JS commands are pending and no inbound XMPP event is already buffered,
            // refreshing `fast_handles` immediately before dropping the runtime lock & yielding.
            let has_pending_bootstrap = rt
                .account(&account_jid)
                .map(|acc| acc.has_pending_background_bootstrap())
                .unwrap_or(false);
            let mut poll_outcome = None;
            if has_pending_bootstrap && control.pending_commands.get() == 0 {
                let immediate = { pin!(rt.poll_account_event(&account_jid)).now_or_never() };
                if let Some(immediate_res) = immediate {
                    poll_outcome = Some(PollOutcome::Event(immediate_res));
                } else {
                    let rx_before = rt
                        .account(&account_jid)
                        .map(|acc| acc.inbound_frame_count())
                        .unwrap_or(0);
                    let step_res = match rt.account_mut(&account_jid) {
                        Ok(session) => session.run_next_background_bootstrap_step().await,
                        Err(err) => Err(err),
                    };
                    let (connected_after, rx_after) = rt
                        .account(&account_jid)
                        .map(|acc| (acc.is_connected(), acc.inbound_frame_count()))
                        .unwrap_or((false, rx_before));
                    if rx_after > rx_before {
                        control.touch_activity(&account_jid);
                    }
                    if !connected_after {
                        if let Ok(acc) = rt.account_mut(&account_jid) {
                            acc.drop_dead_connection_preserving_sm().await;
                        }
                    }
                    refresh_wasm_fast_handles(&rt, &account_jid, &fast_handles);
                    if !connected_after {
                        drop(rt);
                        control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
                        cursor = cursor.wrapping_add(1);
                        continue;
                    }
                    // Only loop immediately when a real bootstrap step executed (`Ok(true)`).
                    // On `Ok(false)` or non-disconnecting `Err`, fall through to cancel-safe
                    // `poll_account_event` so the Web Worker can never spin at 100% CPU!
                    if matches!(step_res, Ok(true)) {
                        drop(rt);
                        yield_now().await;
                        cursor = cursor.wrapping_add(1);
                        continue;
                    }
                }
            }
            let poll_outcome = match poll_outcome {
                Some(outcome) => outcome,
                None => {
                    control.rotate_requested.set(false);
                    let slice_ms = if account_count > 1 {
                        MULTI_ACCOUNT_ROTATE_MS
                    } else if let Some(elapsed) = control.ping_elapsed_ms(&account_jid) {
                        let timeout_ms = control.ping_timeout_ms(&account_jid);
                        (timeout_ms - elapsed).clamp(250.0, timeout_ms) as i32
                    } else {
                        let remaining = (KEEPALIVE_PING_MS as f64 - control.idle_ms(&account_jid))
                            .clamp(1_000.0, KEEPALIVE_PING_MS as f64);
                        remaining as i32
                    };
                    let _timer_guard = {
                        let ctrl = control.clone();
                        TimeoutGuard::schedule(slice_ms, move || {
                            ctrl.request_rotate();
                        })
                    };

                    // Stage 1 (strictly cancel-safe): poll next raw XmppEvent; can yield to JS commands
                    // or timer slice without EVER dropping a frame or marking `client.connected = false`!
                    let outcome = {
                        let mut poll_fut = pin!(rt.poll_account_event(&account_jid));
                        futures::future::poll_fn(|cx| {
                            if let Poll::Ready(res) = poll_fut.as_mut().poll(cx) {
                                return Poll::Ready(PollOutcome::Event(res));
                            }
                            if control.should_yield_poll() {
                                return Poll::Ready(PollOutcome::Yielded);
                            }
                            control.register_yield_waker(cx.waker());
                            Poll::Pending
                        })
                        .await
                    };
                    control.rotate_requested.set(false);
                    drop(_timer_guard);
                    outcome
                }
            };

            // Stage 2 (uncancellable): process any dequeued XmppEvent to completion!
            let mut processed_real_event = false;
            let mut need_reconnect = false;
            match poll_outcome {
                PollOutcome::Yielded => {}
                PollOutcome::Event(Ok(None)) => {
                    need_reconnect = true;
                }
                PollOutcome::Event(Ok(Some(event))) => {
                    control.touch_activity(&account_jid);
                    let is_disconnect = matches!(event, XmppEvent::Disconnected { .. });
                    if let Err(err) = rt.process_account_event(&account_jid, event).await {
                        rt.event_bus().emit(CoreEvent::Error {
                            account_jid: Some(account_jid.clone()),
                            code: err.code().to_owned(),
                            message: err.to_string(),
                        });
                    }
                    let still_connected = rt
                        .account(&account_jid)
                        .map(|a| a.is_connected())
                        .unwrap_or(false);
                    if is_disconnect || !still_connected {
                        need_reconnect = true;
                    } else {
                        processed_real_event = true;
                    }
                }
                PollOutcome::Event(Err(err)) => {
                    let msg = err.to_string();
                    let still_connected = rt
                        .account(&account_jid)
                        .map(|a| a.is_connected())
                        .unwrap_or(false);
                    rt.event_bus().emit(CoreEvent::Error {
                        account_jid: Some(account_jid.clone()),
                        code: err.code().to_owned(),
                        message: msg,
                    });
                    if !still_connected {
                        if let Ok(acc) = rt.account_mut(&account_jid) {
                            acc.drop_dead_connection_preserving_sm().await;
                        }
                        need_reconnect = true;
                    } else {
                        // Always yield a microtask turn on non-fatal poll errors so repeated
                        // errors can never starve incoming JS commands or EventBus delivery.
                        processed_real_event = true;
                    }
                }
            }
            drop(rt);

            if need_reconnect {
                control.schedule_reconnect(&account_jid, &runtime, &fast_handles);
            }

            cursor = cursor.wrapping_add(1);
            if processed_real_event {
                yield_now().await;
            }
        }

        control.pump_running.set(false);
    }

    async fn run_reconnect_backoff(
        control: PumpControl,
        runtime: Rc<Mutex<YakyuRuntime>>,
        fast_handles: Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        account_jid: String,
        spawn_gen: u64,
        task_epoch: u64,
    ) {
        let mut backoff_ms = RECONNECT_INITIAL_MS;
        let is_superseded = || {
            !control.is_alive()
                || control.disconnect_generation(&account_jid) != spawn_gen
                || control.reconnect_epoch(&account_jid) != task_epoch
                || control
                    .explicitly_disconnected
                    .borrow()
                    .contains(&account_jid)
        };
        let cleanup_guard = || {
            if control.reconnect_epoch(&account_jid) == task_epoch {
                control
                    .reconnecting_accounts
                    .borrow_mut()
                    .remove(&account_jid);
            }
        };

        // Emit Reconnecting status immediately while preserving SM resume token,
        // unless this task was superseded or an explicit reconnect already succeeded.
        if is_superseded() {
            cleanup_guard();
            return;
        }
        {
            let _guard = control.enter_command();
            let mut rt = runtime.lock().await;
            if is_superseded() {
                cleanup_guard();
                return;
            }
            if let Ok(acc) = rt.account_mut(&account_jid) {
                if acc.is_connected() {
                    cleanup_guard();
                    return;
                }
                acc.drop_dead_connection_preserving_sm().await;
            } else {
                cleanup_guard();
                return;
            }
        }

        loop {
            if is_superseded() {
                break;
            }

            let nudged = sleep_ms_or_nudge(backoff_ms, &control, &account_jid).await;
            if nudged {
                backoff_ms = RECONNECT_INITIAL_MS;
            }

            if is_superseded() {
                break;
            }

            let ws_url = {
                let _guard = control.enter_command();
                let rt = runtime.lock().await;
                if is_superseded() {
                    break;
                }
                let Ok(acc) = rt.account(&account_jid) else {
                    break;
                };
                if acc.is_connected() {
                    // Already reconnected by an explicit user command.
                    break;
                }
                let Some(url) = acc
                    .config()
                    .ws_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                else {
                    break;
                };
                url
            };

            match WasmWebSocketTransport::connect(&ws_url).await {
                Ok(raw_transport) => {
                    if is_superseded() {
                        break;
                    }
                    let transport = InterruptibleWasmTransport::new(raw_transport, control.clone());
                    let connect_res = {
                        let _guard = control.enter_command();
                        let mut rt = runtime.lock().await;
                        if is_superseded() {
                            break;
                        }
                        let res = match rt.account_mut(&account_jid) {
                            Ok(session) => {
                                if session.is_connected() {
                                    break;
                                }
                                let connect_timed_out_or_res = {
                                    let connect_fut =
                                        pin!(session.connect_and_bootstrap(Box::new(transport)));
                                    let timeout_fut = pin!(sleep_ms(ATTACH_BOOTSTRAP_TIMEOUT_MS));
                                    match futures::future::select(connect_fut, timeout_fut).await {
                                        futures::future::Either::Left((r, _)) => Ok(r),
                                        futures::future::Either::Right(((), _)) => Err(()),
                                    }
                                };
                                let res = match connect_timed_out_or_res {
                                    Ok(r) => r,
                                    Err(()) => {
                                        session.drop_dead_connection_preserving_sm().await;
                                        Err(yakyu_core::CoreError::Internal(
                                            "reconnect bootstrap timed out after 25s".into(),
                                        ))
                                    }
                                };
                                if res.is_ok() && is_superseded() {
                                    let _ = session.disconnect().await;
                                    break;
                                }
                                res
                            }
                            Err(_) => break,
                        };
                        if res.is_ok() {
                            refresh_wasm_fast_handles(&rt, &account_jid, &fast_handles);
                            control.register_connected_account(
                                &account_jid,
                                &runtime,
                                &fast_handles,
                            );
                        }
                        res
                    };
                    match connect_res {
                        Ok(()) => {
                            return;
                        }
                        Err(yakyu_core::CoreError::Xmpp(
                            yakyu_xmpp::XmppError::AuthRefused(reason),
                        )) => {
                            if !is_superseded() {
                                let _guard = control.enter_command();
                                let rt = runtime.lock().await;
                                if !is_superseded() {
                                    rt.event_bus().emit(CoreEvent::Error {
                                        account_jid: Some(account_jid.clone()),
                                        code: "auth_refused".to_owned(),
                                        message: reason,
                                    });
                                }
                            }
                            break;
                        }
                        Err(
                            ref err @ yakyu_core::CoreError::Xmpp(
                                yakyu_xmpp::XmppError::FastServerProofFailed(_)
                                    | yakyu_xmpp::XmppError::ConnectionPolicy(_),
                            ),
                        ) => {
                            if !is_superseded() {
                                let _guard = control.enter_command();
                                let rt = runtime.lock().await;
                                if !is_superseded() {
                                    rt.event_bus().emit(CoreEvent::Error {
                                        account_jid: Some(account_jid.clone()),
                                        code: err.code().to_owned(),
                                        message: err.to_string(),
                                    });
                                }
                            }
                            break;
                        }
                        Err(_) => {}
                    }
                }
                Err(_) => {}
            }

            if is_superseded() {
                break;
            }

            // Emit Reconnecting state and double backoff capped at 60s.
            {
                let _guard = control.enter_command();
                let rt = runtime.lock().await;
                if is_superseded() {
                    break;
                }
                rt.event_bus().emit(CoreEvent::ConnectionChanged {
                    account_jid: account_jid.clone(),
                    status: ConnectionStatus::Reconnecting,
                    bound_jid: None,
                    fast_token: None,
                    connection_security: None,
                });
            }
            backoff_ms = (backoff_ms.saturating_mul(2)).min(RECONNECT_MAX_MS);
        }

        cleanup_guard();
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native_stub {
    /// No-op pump coordinator on native targets so `yakyu-core-wasm` compiles cleanly
    /// under `cargo check` and `cargo test --workspace`.
    #[derive(Clone, Default)]
    pub(crate) struct PumpControl;

    pub(crate) struct CommandGuard;

    impl PumpControl {
        pub(crate) fn new() -> Self {
            Self
        }

        pub(crate) fn enter_command(&self) -> CommandGuard {
            CommandGuard
        }

        pub(crate) fn shutdown(&self) {}

        pub(crate) fn prepare_account_replace(&self, _account_jid: &str) {}

        #[allow(dead_code)]
        pub(crate) fn nudge_account(&self, _account_jid: &str, _force_ping: bool) {}

        pub(crate) fn remove_connected_account(&self, _account_jid: &str) {}

        pub(crate) fn prune_removed_account(&self, _account_jid: &str) {}

        pub(crate) fn touch_activity(&self, _account_jid: &str) {}
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) use wasm_impl::{
    sleep_ms, spawn_event_forwarder, InterruptibleWasmTransport, PumpControl,
    ATTACH_BOOTSTRAP_TIMEOUT_MS,
};

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native_stub::PumpControl;

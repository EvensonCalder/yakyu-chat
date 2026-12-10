// @scope.file yakyu_core_wasm.pump
// @hash sha256:f1c7204218ef198d
// @implements spec.yakyu_bridge sha256:8dadc3ea30434117
// @ref default yakyu_core.runtime sha256:e7166ace747cd86c
// @ref default yakyu_core.session sha256:2951fa4485c81c59
// @ref default yakyu_xmpp.transport sha256:769ab05a20f104f6
// @ref default yakyu_xmpp.transport_wasm sha256:324bd24e9d570ce0
// @ref default yakyu_core.error sha256:528cb4d47c1937b6
// @ref.ignore yakyu_core.lib : crate::canonical_bare_jid in yakyu-core-wasm shares name with yakyu_core::canonical_bare_jid.
// @ref.ignore tauri.core_host : local ReconnectWakeState::new shares method name with tauri.core_host constructors.
// Cooperative per-account single-threaded WASM event forwarder and cancel-safe WebSocket pump scheduler that runs an isolated pump loop per connected account, drains inbound stanza bursts without cross-account rotation stalls, honors the MUC join priority grace window before Phase-B bootstrap, epoch-fences reconnect backoff sleep/wakers so superseded reconnect tasks exit immediately without clobbering newer epochs, and never starves incoming JS `dispatch`/`snapshot` calls.

#[cfg(any(target_arch = "wasm32", test))]
mod reconnect_wake {
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, HashSet};
    use std::rc::Rc;
    use std::task::{Poll, Waker};

    /// Target-agnostic reconnect epoch and wake-waker coordination state shared by
    /// `wasm_impl::PumpControl` and host unit tests so epoch-fenced `sleep_ms_or_nudge`
    /// invariants are verified directly under `cargo test`.
    #[derive(Clone)]
    pub(super) struct ReconnectWakeState {
        alive: Rc<Cell<bool>>,
        /// Strictly monotonic process-wide generation counter (`>= 1`) shared by
        /// `disconnect_generations`, `reconnect_epochs`, and `pump_generations` so
        /// Remove + Re-Add cycles can never collide with stale in-flight tasks.
        next_gen: Rc<Cell<u64>>,
        reconnect_epochs: Rc<RefCell<HashMap<String, u64>>>,
        reconnect_wake_wakers: Rc<RefCell<HashMap<String, Waker>>>,
        reconnect_nudged: Rc<RefCell<HashSet<String>>>,
    }

    impl ReconnectWakeState {
        pub(super) fn new() -> Self {
            Self {
                alive: Rc::new(Cell::new(true)),
                next_gen: Rc::new(Cell::new(0)),
                reconnect_epochs: Rc::new(RefCell::new(HashMap::new())),
                reconnect_wake_wakers: Rc::new(RefCell::new(HashMap::new())),
                reconnect_nudged: Rc::new(RefCell::new(HashSet::new())),
            }
        }

        pub(super) fn alloc_gen(&self) -> u64 {
            let next = self.next_gen.get().wrapping_add(1);
            let next = if next == 0 { 1 } else { next };
            self.next_gen.set(next);
            next
        }

        pub(super) fn is_alive(&self) -> bool {
            self.alive.get()
        }

        pub(super) fn shutdown(&self) {
            self.alive.set(false);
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
        }

        pub(super) fn reconnect_epoch(&self, account_jid: &str) -> u64 {
            *self
                .reconnect_epochs
                .borrow()
                .get(account_jid)
                .unwrap_or(&0)
        }

        pub(super) fn bump_reconnect_epoch(&self, account_jid: &str) -> u64 {
            let next = self.alloc_gen();
            self.reconnect_epochs
                .borrow_mut()
                .insert(account_jid.to_owned(), next);
            next
        }

        /// Advance `account_jid`'s reconnect epoch BEFORE waking any sleeping reconnect task
        /// so the woken task immediately observes the epoch mismatch and never overwrites or
        /// clears a newer epoch's registered waker.
        pub(super) fn supersede_and_wake(&self, account_jid: &str) -> u64 {
            self.reconnect_nudged.borrow_mut().remove(account_jid);
            let next = self.bump_reconnect_epoch(account_jid);
            let waker = self.reconnect_wake_wakers.borrow_mut().remove(account_jid);
            if let Some(w) = waker {
                w.wake();
            }
            next
        }

        pub(super) fn nudge_reconnecting(&self, account_jid: &str) {
            self.reconnect_nudged
                .borrow_mut()
                .insert(account_jid.to_owned());
            let waker = self.reconnect_wake_wakers.borrow_mut().remove(account_jid);
            if let Some(w) = waker {
                w.wake();
            }
        }

        #[cfg(target_arch = "wasm32")]
        pub(super) fn prune_account(&self, account_jid: &str) {
            self.reconnect_epochs.borrow_mut().remove(account_jid);
            self.reconnect_nudged.borrow_mut().remove(account_jid);
            let waker = self.reconnect_wake_wakers.borrow_mut().remove(account_jid);
            if let Some(w) = waker {
                w.wake();
            }
        }

        pub(super) fn register_reconnect_wake_waker(&self, account_jid: &str, waker: &Waker) {
            self.reconnect_wake_wakers
                .borrow_mut()
                .insert(account_jid.to_owned(), waker.clone());
        }

        pub(super) fn clear_reconnect_wake_waker(&self, account_jid: &str) {
            self.reconnect_wake_wakers.borrow_mut().remove(account_jid);
        }

        pub(super) fn take_reconnect_nudge(&self, account_jid: &str) -> bool {
            self.reconnect_nudged.borrow_mut().remove(account_jid)
        }
    }

    /// Epoch-fenced sleep core backing `wasm_impl::sleep_ms_or_nudge`.
    /// Returns `true` immediately if `!is_alive()`, `reconnect_epoch(account_jid) != task_epoch`,
    /// or nudged; returns `false` if the timer completes normally.
    /// Guards both `register_reconnect_wake_waker` and `clear_reconnect_wake_waker` with
    /// `reconnect_epoch(account_jid) == task_epoch` so a superseded reconnect task can never
    /// overwrite or delete a newer reconnect task's waker.
    pub(super) async fn sleep_or_nudge_with_timer<G, F>(
        state: &ReconnectWakeState,
        account_jid: &str,
        task_epoch: u64,
        schedule_timer: F,
    ) -> bool
    where
        F: FnOnce(Rc<Cell<bool>>, Rc<RefCell<Option<Waker>>>) -> Option<G>,
    {
        if !state.is_alive()
            || state.reconnect_epoch(account_jid) != task_epoch
            || state.take_reconnect_nudge(account_jid)
        {
            return true;
        }
        let done = Rc::new(Cell::new(false));
        let waker_slot: Rc<RefCell<Option<Waker>>> = Rc::new(RefCell::new(None));
        let _guard = schedule_timer(Rc::clone(&done), Rc::clone(&waker_slot));
        if _guard.is_none() {
            return false;
        }
        let nudged = futures::future::poll_fn(|cx| {
            if !state.is_alive()
                || state.reconnect_epoch(account_jid) != task_epoch
                || state.take_reconnect_nudge(account_jid)
            {
                Poll::Ready(true)
            } else if done.get() {
                Poll::Ready(false)
            } else {
                *waker_slot.borrow_mut() = Some(cx.waker().clone());
                if state.reconnect_epoch(account_jid) == task_epoch {
                    state.register_reconnect_wake_waker(account_jid, cx.waker());
                }
                Poll::Pending
            }
        })
        .await;
        if state.reconnect_epoch(account_jid) == task_epoch {
            state.clear_reconnect_wake_waker(account_jid);
        }
        nudged
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_impl {
    use std::cell::{Cell, RefCell};
    use std::collections::{HashMap, HashSet};
    use std::future::Future;
    use std::pin::pin;
    use std::rc::Rc;
    use std::task::{Poll, Waker};

    use futures::{FutureExt, StreamExt};
    use wasm_bindgen::closure::Closure;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::spawn_local;
    use yakyu_core::{
        AccountSession, ConnectionStatus, CoreEvent, EventBus, SequencedEventSubscription,
    };
    use yakyu_xmpp::client::XmppEvent;
    use yakyu_xmpp::transport_wasm::WasmWebSocketTransport;
    use yakyu_xmpp::{TransportFrame, TransportMode, XmppTransport};

    use crate::WasmAccountSlot;

    /// Maximum immediately-ready inbound stanzas drained in one burst before yielding a
    /// microtask turn so incoming JS commands and EventBus forwarding stay responsive.
    const MAX_BURST_EVENTS: usize = 16;

    /// Periodic XEP-0199 keepalive ping interval on idle WebSockets (45 seconds).
    const KEEPALIVE_PING_MS: i32 = 45_000;

    /// Deadline after sending a fire-and-forget keepalive ping with no incoming traffic (15 seconds).
    const KEEPALIVE_PING_TIMEOUT_MS: f64 = 15_000.0;

    /// Short grace poll (50ms) when a keepalive deadline expires so a partial frame or queued
    /// pong can finish arriving before declaring the WebSocket dead.
    const KEEPALIVE_TIMEOUT_GRACE_MS: i32 = 50;

    /// Fast deadline after `VerifyConnection { force_ping: true }` probe (5 seconds) so a
    /// half-open WebSocket after PWA backgrounding is detected and reconnected promptly.
    const VERIFY_PING_TIMEOUT_MS: f64 = 5_000.0;

    /// Outer safety timeout (25 seconds) guarding `connect_and_bootstrap` while holding an
    /// account's session lock so a stalled handshake can never wedge that account permanently.
    pub(crate) const ATTACH_BOOTSTRAP_TIMEOUT_MS: i32 = 25_000;

    /// Initial exponential backoff delay on unexpected WebSocket drop (1 second).
    const RECONNECT_INITIAL_MS: i32 = 1_000;

    /// Maximum exponential backoff delay between reconnect attempts (60 seconds).
    const RECONNECT_MAX_MS: i32 = 60_000;

    /// Shared coordination state between incoming JS RPC calls and the independent per-account
    /// XMPP WebSocket pump / keepalive / reconnect loops on single-threaded `wasm32`.
    #[derive(Clone)]
    pub(crate) struct PumpControl {
        reconnect_wake: super::reconnect_wake::ReconnectWakeState,
        connected_slots: Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
        pump_generations: Rc<RefCell<HashMap<String, u64>>>,
        explicitly_disconnected: Rc<RefCell<HashSet<String>>>,
        disconnect_generations: Rc<RefCell<HashMap<String, u64>>>,
        reconnecting_accounts: Rc<RefCell<HashSet<String>>>,
        last_activity_ms: Rc<RefCell<HashMap<String, f64>>>,
        ping_sent_at_ms: Rc<RefCell<HashMap<String, f64>>>,
        ping_timeout_ms: Rc<RefCell<HashMap<String, f64>>>,
        ping_due_now: Rc<RefCell<HashSet<String>>>,
    }

    impl Default for PumpControl {
        fn default() -> Self {
            Self::new()
        }
    }

    impl PumpControl {
        pub(crate) fn new() -> Self {
            Self {
                reconnect_wake: super::reconnect_wake::ReconnectWakeState::new(),
                connected_slots: Rc::new(RefCell::new(HashMap::new())),
                pump_generations: Rc::new(RefCell::new(HashMap::new())),
                explicitly_disconnected: Rc::new(RefCell::new(HashSet::new())),
                disconnect_generations: Rc::new(RefCell::new(HashMap::new())),
                reconnecting_accounts: Rc::new(RefCell::new(HashSet::new())),
                last_activity_ms: Rc::new(RefCell::new(HashMap::new())),
                ping_sent_at_ms: Rc::new(RefCell::new(HashMap::new())),
                ping_timeout_ms: Rc::new(RefCell::new(HashMap::new())),
                ping_due_now: Rc::new(RefCell::new(HashSet::new())),
            }
        }

        fn alloc_gen(&self) -> u64 {
            self.reconnect_wake.alloc_gen()
        }

        /// Permanently stop background event forwarding, per-account pump loops, and reconnect
        /// timers cleanly (invoked by `YakyuCoreWasm::shutdown()` and `Drop`).
        pub(crate) fn shutdown(&self) {
            let slots: Vec<Rc<WasmAccountSlot>> = self
                .connected_slots
                .borrow_mut()
                .drain()
                .map(|(_, slot)| slot)
                .collect();
            self.pump_generations.borrow_mut().clear();
            self.reconnecting_accounts.borrow_mut().clear();
            self.ping_sent_at_ms.borrow_mut().clear();
            self.ping_timeout_ms.borrow_mut().clear();
            self.ping_due_now.borrow_mut().clear();
            self.last_activity_ms.borrow_mut().clear();
            self.reconnect_wake.shutdown();
            for slot in slots {
                slot.request_wake();
                slot.wake_resume();
            }
        }

        pub(crate) fn is_alive(&self) -> bool {
            self.reconnect_wake.is_alive()
        }

        fn pump_generation(&self, account_jid: &str) -> u64 {
            *self
                .pump_generations
                .borrow()
                .get(account_jid)
                .unwrap_or(&0)
        }

        fn bump_pump_generation(&self, account_jid: &str) -> u64 {
            let next = self.alloc_gen();
            self.pump_generations
                .borrow_mut()
                .insert(account_jid.to_owned(), next);
            next
        }

        fn is_account_tracked(&self, account_jid: &str) -> bool {
            self.connected_slots.borrow().contains_key(account_jid)
        }

        /// Register `account_jid` as connected and spawn its own isolated background pump loop
        /// (superseding any previous pump generation for that account).
        pub(crate) fn register_connected_account(
            &self,
            account_jid: &str,
            slot: &Rc<WasmAccountSlot>,
            accounts: &Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
            event_bus: &EventBus,
            fast_handles: &Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        ) {
            if !self.is_alive() {
                return;
            }
            self.explicitly_disconnected.borrow_mut().remove(account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_wake.supersede_and_wake(account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.last_activity_ms
                .borrow_mut()
                .insert(account_jid.to_owned(), js_sys::Date::now());

            let prev_slot = self
                .connected_slots
                .borrow_mut()
                .insert(account_jid.to_owned(), Rc::clone(slot));
            let my_pump_gen = self.bump_pump_generation(account_jid);
            if let Some(prev) = prev_slot {
                prev.request_wake();
                prev.wake_resume();
            }

            let control = self.clone();
            let slot_clone = Rc::clone(slot);
            let accounts_clone = Rc::clone(accounts);
            let eb = event_bus.clone();
            let fh = Rc::clone(fast_handles);
            spawn_local(async move {
                run_single_account_pump_loop(
                    control,
                    slot_clone,
                    accounts_clone,
                    eb,
                    fh,
                    my_pump_gen,
                )
                .await;
            });
        }

        pub(crate) fn disconnect_generation(&self, account_jid: &str) -> u64 {
            *self
                .disconnect_generations
                .borrow()
                .get(account_jid)
                .unwrap_or(&0)
        }

        fn reconnect_epoch(&self, account_jid: &str) -> u64 {
            self.reconnect_wake.reconnect_epoch(account_jid)
        }

        fn bump_reconnect_epoch(&self, account_jid: &str) -> u64 {
            self.reconnect_wake.bump_reconnect_epoch(account_jid)
        }

        fn bump_disconnect_generation(&self, account_jid: &str) -> u64 {
            let next = self.alloc_gen();
            self.disconnect_generations
                .borrow_mut()
                .insert(account_jid.to_owned(), next);
            next
        }

        /// Clear any stale connected/reconnecting pump state before `add_account_inner`
        /// replaces an existing session, WITHOUT marking the account explicitly disconnected.
        pub(crate) fn prepare_account_replace(&self, account_jid: &str) {
            self.bump_disconnect_generation(account_jid);
            self.bump_pump_generation(account_jid);
            let prev = self.connected_slots.borrow_mut().remove(account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_wake.supersede_and_wake(account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.last_activity_ms.borrow_mut().remove(account_jid);
            if let Some(slot) = prev {
                slot.request_wake();
                slot.wake_resume();
            }
        }

        /// Wake a sleeping reconnect backoff immediately (0ms delay, resetting backoff to 1s)
        /// or, when connected with `force_ping == true`, arm an immediate keepalive ping with
        /// the fast 5s verify timeout so half-open WebSockets recover promptly on wake.
        pub(crate) fn nudge_account(&self, account_jid: &str, force_ping: bool) {
            if !self.is_alive() {
                return;
            }
            let is_reconnecting = self.reconnecting_accounts.borrow().contains(account_jid);
            if is_reconnecting {
                self.reconnect_wake.nudge_reconnecting(account_jid);
            }
            let connected_slot = self.connected_slots.borrow().get(account_jid).cloned();
            if let Some(slot) = connected_slot {
                if force_ping {
                    if self.ping_sent_at_ms.borrow().contains_key(account_jid) {
                        self.ping_timeout_ms
                            .borrow_mut()
                            .insert(account_jid.to_owned(), VERIFY_PING_TIMEOUT_MS);
                    } else {
                        self.ping_due_now
                            .borrow_mut()
                            .insert(account_jid.to_owned());
                    }
                    slot.request_wake();
                }
            }
        }

        /// Mark `account_jid` as explicitly disconnected (called on `Disconnect` / `RemoveAccount`)
        /// so no automatic reconnect is attempted and its pump task exits cleanly.
        pub(crate) fn remove_connected_account(&self, account_jid: &str) {
            self.bump_disconnect_generation(account_jid);
            self.bump_pump_generation(account_jid);
            self.explicitly_disconnected
                .borrow_mut()
                .insert(account_jid.to_owned());
            let prev = self.connected_slots.borrow_mut().remove(account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_wake.supersede_and_wake(account_jid);
            self.last_activity_ms.borrow_mut().remove(account_jid);
            if let Some(slot) = prev {
                slot.request_wake();
                slot.wake_resume();
            }
        }

        /// Prune per-account tracking maps once `RemoveAccount` has completed so removed
        /// accounts do not retain unbounded entries in long-lived Web Workers.
        pub(crate) fn prune_removed_account(&self, account_jid: &str) {
            self.disconnect_generations.borrow_mut().remove(account_jid);
            self.pump_generations.borrow_mut().remove(account_jid);
            self.explicitly_disconnected.borrow_mut().remove(account_jid);
            self.reconnecting_accounts.borrow_mut().remove(account_jid);
            self.reconnect_wake.prune_account(account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            self.last_activity_ms.borrow_mut().remove(account_jid);
        }

        /// Remove `account_jid` from the active pump map after an unexpected drop and schedule
        /// automatic exponential-backoff reconnection (1s -> 2s -> 4s -> ... -> 60s).
        fn schedule_reconnect(
            &self,
            account_jid: &str,
            slot: &Rc<WasmAccountSlot>,
            accounts: &Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
            event_bus: &EventBus,
            fast_handles: &Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        ) {
            self.connected_slots.borrow_mut().remove(account_jid);
            self.ping_sent_at_ms.borrow_mut().remove(account_jid);
            self.ping_timeout_ms.borrow_mut().remove(account_jid);
            self.ping_due_now.borrow_mut().remove(account_jid);
            if !self.is_alive() || self.explicitly_disconnected.borrow().contains(account_jid) {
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
            let slot_clone = Rc::clone(slot);
            let accounts_clone = Rc::clone(accounts);
            let eb = event_bus.clone();
            let fh = Rc::clone(fast_handles);
            let jid = account_jid.to_owned();
            spawn_local(async move {
                run_reconnect_backoff(
                    control,
                    slot_clone,
                    accounts_clone,
                    eb,
                    fh,
                    jid,
                    spawn_gen,
                    task_epoch,
                )
                .await;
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

    /// Sleep for `delay_ms`, returning `true` immediately if woken early by `nudge_account`,
    /// superseded by a newer `reconnect_epoch`, or `shutdown` (or `false` if the timer elapsed
    /// normally).
    async fn sleep_ms_or_nudge(
        delay_ms: i32,
        control: &PumpControl,
        account_jid: &str,
        task_epoch: u64,
    ) -> bool {
        super::reconnect_wake::sleep_or_nudge_with_timer(
            &control.reconnect_wake,
            account_jid,
            task_epoch,
            |done_cb, waker_cb| {
                TimeoutGuard::schedule(delay_ms, move || {
                    done_cb.set(true);
                    let w = waker_cb.borrow_mut().take();
                    if let Some(w) = w {
                        w.wake();
                    }
                })
            },
        )
        .await
    }

    /// Lightweight wrapper around [`WasmWebSocketTransport`] kept for API compatibility;
    /// cancel-safety is enforced natively via `AccountSession::poll_next_xmpp_event` +
    /// uncancellable `AccountSession::process_xmpp_event`.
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
                    | CoreEvent::ServerCapabilitiesUpdated { account_jid, .. }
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

    fn refresh_wasm_fast_handles_from_session(
        slot: &Rc<WasmAccountSlot>,
        session: &AccountSession,
        accounts: &Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
        event_bus: &EventBus,
        fast_handles: &Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
    ) {
        let bare = crate::canonical_bare_jid(session.account_jid());
        if !accounts
            .borrow()
            .get(&bare)
            .is_some_and(|cur| Rc::ptr_eq(cur, slot))
        {
            return;
        }
        let synced_seq = event_bus.current_seq();
        let snapshot_meta = session.export_snapshot_meta();
        let handles = crate::WasmFastHandles {
            store: std::sync::Arc::clone(session.store()),
            openpgp_status: Some(snapshot_meta.openpgp.clone()),
            snapshot_meta,
            synced_seq,
        };
        fast_handles.borrow_mut().insert(bare, handles);
    }

    enum PollOutcome {
        Event(yakyu_core::CoreResult<Option<XmppEvent>>),
        Yielded,
    }

    fn event_mutates_snapshot_meta(ev: &XmppEvent) -> bool {
        match ev {
            XmppEvent::Presence { .. }
            | XmppEvent::Connected { .. }
            | XmppEvent::Resumed { .. }
            | XmppEvent::Disconnected { .. }
            | XmppEvent::PepEvent(_)
            | XmppEvent::BlockingPush { .. } => true,
            XmppEvent::Message { message, raw } => {
                message.subject.is_some()
                    || message.openpgp_payload.is_some()
                    || raw
                        .children()
                        .any(|c| matches!(c.name(), "subject" | "event" | "x" | "openpgp"))
            }
            XmppEvent::RawElement(el) => {
                el.name() == "presence"
                    || (el.name() == "message"
                        && el
                            .children()
                            .any(|c| matches!(c.name(), "subject" | "event" | "x" | "openpgp")))
                    || (el.name() == "iq"
                        && el
                            .children()
                            .any(|c| matches!(c.name(), "block" | "unblock")))
            }
            _ => false,
        }
    }

    /// Process one already-polled XMPP event on `session` uncancellably.
    /// Returns `true` if the session remains connected, or `false` if reconnect is required.
    #[allow(clippy::too_many_arguments)]
    async fn process_polled_wasm_event(
        control: &PumpControl,
        account_jid: &str,
        slot: &Rc<WasmAccountSlot>,
        session: &mut AccountSession,
        accounts: &Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
        event_bus: &EventBus,
        fast_handles: &Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        res: yakyu_core::CoreResult<Option<XmppEvent>>,
    ) -> bool {
        match res {
            Ok(None) => {
                session.drop_dead_connection_preserving_sm().await;
                refresh_wasm_fast_handles_from_session(
                    slot,
                    session,
                    accounts,
                    event_bus,
                    fast_handles,
                );
                false
            }
            Ok(Some(event)) => {
                control.touch_activity(account_jid);
                let mutates_meta = event_mutates_snapshot_meta(&event);
                let is_disconnect = matches!(event, XmppEvent::Disconnected { .. });
                let process_res = Box::pin(session.process_xmpp_event(event)).await;
                let still_connected = session.is_connected();
                if mutates_meta || is_disconnect || !still_connected || process_res.is_err() {
                    refresh_wasm_fast_handles_from_session(
                        slot,
                        session,
                        accounts,
                        event_bus,
                        fast_handles,
                    );
                }
                if let Err(err) = process_res {
                    event_bus.emit(CoreEvent::Error {
                        account_jid: Some(account_jid.to_owned()),
                        code: err.code().to_owned(),
                        message: err.to_string(),
                    });
                }
                !(is_disconnect || !still_connected)
            }
            Err(err) => {
                let msg = err.to_string();
                let still_connected = session.is_connected();
                event_bus.emit(CoreEvent::Error {
                    account_jid: Some(account_jid.to_owned()),
                    code: err.code().to_owned(),
                    message: msg,
                });
                if !still_connected {
                    session.drop_dead_connection_preserving_sm().await;
                    refresh_wasm_fast_handles_from_session(
                        slot,
                        session,
                        accounts,
                        event_bus,
                        fast_handles,
                    );
                    false
                } else {
                    true
                }
            }
        }
    }

    async fn run_single_account_pump_loop(
        control: PumpControl,
        slot: Rc<WasmAccountSlot>,
        accounts: Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
        event_bus: EventBus,
        fast_handles: Rc<RefCell<HashMap<String, crate::WasmFastHandles>>>,
        my_pump_gen: u64,
    ) {
        let account_jid = slot.jid.clone();
        let is_active = || {
            control.is_alive()
                && control.pump_generation(&account_jid) == my_pump_gen
                && control.is_account_tracked(&account_jid)
        };

        loop {
            if !is_active() {
                break;
            }
            if slot.pending_commands.get() > 0 {
                slot.wait_until_commands_clear(&control).await;
                continue;
            }

            let mut session_guard = slot.session.lock().await;
            if !is_active() {
                break;
            }
            if slot.pending_commands.get() > 0 {
                drop(session_guard);
                continue;
            }

            let Some(session) = session_guard.as_mut() else {
                break;
            };
            if !session.is_connected() {
                refresh_wasm_fast_handles_from_session(
                    &slot,
                    session,
                    &accounts,
                    &event_bus,
                    &fast_handles,
                );
                drop(session_guard);
                control.schedule_reconnect(
                    &account_jid,
                    &slot,
                    &accounts,
                    &event_bus,
                    &fast_handles,
                );
                break;
            }

            // Non-blocking periodic XEP-0199 ping + SM `<r/>` keepalive:
            //   1. If a probe is already in flight and no traffic arrived within its timeout
            //      (5s for `VerifyConnection`, 15s for periodic keepalive), check buffered
            //      events + a short 50ms grace poll before declaring the WebSocket dead.
            //   2. Otherwise, if `VerifyConnection` requested a probe or idle >= 45s, fire-and-forget
            //      a ping without holding the mutex across RTT!
            if let Some(elapsed) = control.ping_elapsed_ms(&account_jid) {
                if elapsed >= control.ping_timeout_ms(&account_jid) {
                    let poll_res = if session.has_buffered_events() {
                        Some(session.poll_next_xmpp_event().await)
                    } else {
                        let poll_fut = pin!(session.poll_next_xmpp_event());
                        let grace_fut = pin!(sleep_ms(KEEPALIVE_TIMEOUT_GRACE_MS));
                        match futures::future::select(poll_fut, grace_fut).await {
                            futures::future::Either::Left((res, _)) => Some(res),
                            futures::future::Either::Right(((), _)) => None,
                        }
                    };
                    match poll_res {
                        Some(Ok(Some(event))) => {
                            control.touch_activity(&account_jid);
                            let mutates_meta = event_mutates_snapshot_meta(&event);
                            let is_disconnect = matches!(event, XmppEvent::Disconnected { .. });
                            let process_res = Box::pin(session.process_xmpp_event(event)).await;
                            let still_connected = session.is_connected();
                            if mutates_meta || is_disconnect || !still_connected || process_res.is_err() {
                                refresh_wasm_fast_handles_from_session(
                                    &slot,
                                    session,
                                    &accounts,
                                    &event_bus,
                                    &fast_handles,
                                );
                            }
                            if let Err(err) = process_res {
                                event_bus.emit(CoreEvent::Error {
                                    account_jid: Some(account_jid.clone()),
                                    code: err.code().to_owned(),
                                    message: err.to_string(),
                                });
                            }
                            drop(session_guard);
                            if is_disconnect || !still_connected {
                                control.schedule_reconnect(
                                    &account_jid,
                                    &slot,
                                    &accounts,
                                    &event_bus,
                                    &fast_handles,
                                );
                                break;
                            }
                            yield_now().await;
                            continue;
                        }
                        Some(Ok(None)) => {
                            session.drop_dead_connection_preserving_sm().await;
                            refresh_wasm_fast_handles_from_session(
                                &slot,
                                session,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            drop(session_guard);
                            control.schedule_reconnect(
                                &account_jid,
                                &slot,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            break;
                        }
                        Some(Err(err)) => {
                            let msg = err.to_string();
                            session.drop_dead_connection_preserving_sm().await;
                            refresh_wasm_fast_handles_from_session(
                                &slot,
                                session,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            event_bus.emit(CoreEvent::Error {
                                account_jid: Some(account_jid.clone()),
                                code: err.code().to_owned(),
                                message: msg,
                            });
                            drop(session_guard);
                            control.schedule_reconnect(
                                &account_jid,
                                &slot,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            break;
                        }
                        None => {
                            session.drop_dead_connection_preserving_sm().await;
                            refresh_wasm_fast_handles_from_session(
                                &slot,
                                session,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            event_bus.emit(CoreEvent::Error {
                                account_jid: Some(account_jid.clone()),
                                code: "ping_timeout".to_owned(),
                                message: "keepalive ping timed out with no server response"
                                    .to_owned(),
                            });
                            drop(session_guard);
                            control.schedule_reconnect(
                                &account_jid,
                                &slot,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            break;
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
                    match session.send_keepalive_ping().await {
                        Ok(()) => {
                            control.mark_ping_sent(&account_jid, timeout_ms);
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            session.drop_dead_connection_preserving_sm().await;
                            refresh_wasm_fast_handles_from_session(
                                &slot,
                                session,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            event_bus.emit(CoreEvent::Error {
                                account_jid: Some(account_jid.clone()),
                                code: err.code().to_owned(),
                                message: msg,
                            });
                            drop(session_guard);
                            control.schedule_reconnect(
                                &account_jid,
                                &slot,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            break;
                        }
                    }
                }
            }

            // Drain up to `MAX_BURST_EVENTS` immediately-ready inbound stanzas before running
            // background bootstrap or parking in the idle poll wait.
            let mut drained_any = false;
            let mut need_reconnect = false;
            for _ in 0..MAX_BURST_EVENTS {
                if !is_active() || slot.pending_commands.get() > 0 {
                    break;
                }
                let Some(immediate_res) = pin!(session.poll_next_xmpp_event()).now_or_never() else {
                    break;
                };
                drained_any = true;
                if !process_polled_wasm_event(
                    &control,
                    &account_jid,
                    &slot,
                    session,
                    &accounts,
                    &event_bus,
                    &fast_handles,
                    immediate_res,
                )
                .await
                {
                    need_reconnect = true;
                    break;
                }
            }
            if need_reconnect {
                drop(session_guard);
                control.schedule_reconnect(
                    &account_jid,
                    &slot,
                    &accounts,
                    &event_bus,
                    &fast_handles,
                );
                break;
            }
            if drained_any {
                drop(session_guard);
                yield_now().await;
                continue;
            }

            // Run at most ONE cooperative background bootstrap step per iteration when no
            // interactive JS commands are pending and no fresh MUC join is awaiting `110`
            // self-presence, refreshing `fast_handles` before dropping the lock & yielding.
            let mut muc_grace_remaining_ms: Option<i32> = None;
            if session.has_pending_background_bootstrap() && slot.pending_commands.get() == 0 {
                if session.has_fresh_joining_mucs() {
                    muc_grace_remaining_ms =
                        session.next_joining_muc_grace_deadline_ms().map(|deadline_ms| {
                            let now_ms = yakyu_core::runtime::current_timestamp_ms();
                            (deadline_ms - now_ms).clamp(1, 3_000) as i32
                        });
                } else {
                    let rx_before = session.inbound_frame_count();
                    let step_res = session.run_next_background_bootstrap_step().await;
                    let (connected_after, rx_after) =
                        (session.is_connected(), session.inbound_frame_count());
                    if rx_after > rx_before {
                        control.touch_activity(&account_jid);
                    }
                    if !connected_after {
                        session.drop_dead_connection_preserving_sm().await;
                    }
                    refresh_wasm_fast_handles_from_session(
                        &slot,
                        session,
                        &accounts,
                        &event_bus,
                        &fast_handles,
                    );
                    if !connected_after {
                        drop(session_guard);
                        control.schedule_reconnect(
                            &account_jid,
                            &slot,
                            &accounts,
                            &event_bus,
                            &fast_handles,
                        );
                        break;
                    }
                    // Only loop immediately when a real bootstrap step executed (`Ok(true)`).
                    // On `Ok(false)` or non-disconnecting `Err`, fall through to cancel-safe
                    // `poll_next_xmpp_event` so the Web Worker can never spin at 100% CPU!
                    if matches!(step_res, Ok(true)) {
                        drop(session_guard);
                        yield_now().await;
                        continue;
                    }
                }
            }

            slot.wake_requested.set(false);
            let mut slice_ms = if let Some(elapsed) = control.ping_elapsed_ms(&account_jid) {
                let timeout_ms = control.ping_timeout_ms(&account_jid);
                (timeout_ms - elapsed).clamp(250.0, timeout_ms) as i32
            } else {
                let remaining = (KEEPALIVE_PING_MS as f64 - control.idle_ms(&account_jid))
                    .clamp(1_000.0, KEEPALIVE_PING_MS as f64);
                remaining as i32
            };
            if let Some(grace_ms) = muc_grace_remaining_ms {
                slice_ms = slice_ms.min(grace_ms);
            }
            let _timer_guard = {
                let slot_for_timer = Rc::clone(&slot);
                TimeoutGuard::schedule(slice_ms, move || {
                    slot_for_timer.request_wake();
                })
            };

            // Stage 1 (strictly cancel-safe): poll next raw XmppEvent; yields instantaneously
            // to JS commands on THIS account or timer wakeups without ever dropping a frame!
            let poll_outcome = {
                let mut poll_fut = pin!(session.poll_next_xmpp_event());
                futures::future::poll_fn(|cx| {
                    if let Poll::Ready(res) = poll_fut.as_mut().poll(cx) {
                        return Poll::Ready(PollOutcome::Event(res));
                    }
                    if !is_active()
                        || slot.pending_commands.get() > 0
                        || slot.wake_requested.get()
                    {
                        return Poll::Ready(PollOutcome::Yielded);
                    }
                    slot.register_yield_waker(cx.waker());
                    Poll::Pending
                })
                .await
            };
            slot.wake_requested.set(false);
            drop(_timer_guard);

            // Stage 2 (uncancellable): process any dequeued XmppEvent to completion and drain
            // up to `MAX_BURST_EVENTS - 1` immediately-ready follow-up events in the same slice!
            let mut processed_real_event = false;
            let mut need_reconnect = false;
            match poll_outcome {
                PollOutcome::Yielded => {}
                PollOutcome::Event(res) => {
                    if !process_polled_wasm_event(
                        &control,
                        &account_jid,
                        &slot,
                        session,
                        &accounts,
                        &event_bus,
                        &fast_handles,
                        res,
                    )
                    .await
                    {
                        need_reconnect = true;
                    } else {
                        processed_real_event = true;
                        for _ in 1..MAX_BURST_EVENTS {
                            if !is_active() || slot.pending_commands.get() > 0 {
                                break;
                            }
                            let Some(next_res) =
                                pin!(session.poll_next_xmpp_event()).now_or_never()
                            else {
                                break;
                            };
                            if !process_polled_wasm_event(
                                &control,
                                &account_jid,
                                &slot,
                                session,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                                next_res,
                            )
                            .await
                            {
                                need_reconnect = true;
                                break;
                            }
                        }
                    }
                }
            }
            drop(session_guard);

            if need_reconnect {
                control.schedule_reconnect(
                    &account_jid,
                    &slot,
                    &accounts,
                    &event_bus,
                    &fast_handles,
                );
                break;
            }

            if processed_real_event {
                yield_now().await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_reconnect_backoff(
        control: PumpControl,
        slot: Rc<WasmAccountSlot>,
        accounts: Rc<RefCell<HashMap<String, Rc<WasmAccountSlot>>>>,
        event_bus: EventBus,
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
            let _guard = slot.enter_command();
            let mut session_guard = slot.session.lock().await;
            if is_superseded() {
                cleanup_guard();
                return;
            }
            if let Some(acc) = session_guard.as_mut() {
                if acc.is_connected() {
                    cleanup_guard();
                    return;
                }
                acc.drop_dead_connection_preserving_sm().await;
                refresh_wasm_fast_handles_from_session(
                    &slot,
                    acc,
                    &accounts,
                    &event_bus,
                    &fast_handles,
                );
            } else {
                cleanup_guard();
                return;
            }
        }

        loop {
            if is_superseded() {
                break;
            }

            let nudged = sleep_ms_or_nudge(backoff_ms, &control, &account_jid, task_epoch).await;
            if nudged {
                backoff_ms = RECONNECT_INITIAL_MS;
            }

            if is_superseded() {
                break;
            }

            let ws_url = {
                let _guard = slot.enter_command();
                let session_guard = slot.session.lock().await;
                if is_superseded() {
                    break;
                }
                let Some(acc) = session_guard.as_ref() else {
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
                        let _guard = slot.enter_command();
                        let mut session_guard = slot.session.lock().await;
                        if is_superseded() {
                            break;
                        }
                        let Some(session) = session_guard.as_mut() else {
                            break;
                        };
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
                            refresh_wasm_fast_handles_from_session(
                                &slot,
                                session,
                                &accounts,
                                &event_bus,
                                &fast_handles,
                            );
                            break;
                        }
                        refresh_wasm_fast_handles_from_session(
                            &slot,
                            session,
                            &accounts,
                            &event_bus,
                            &fast_handles,
                        );
                        if res.is_ok() {
                            control.register_connected_account(
                                &account_jid,
                                &slot,
                                &accounts,
                                &event_bus,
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
                                event_bus.emit(CoreEvent::Error {
                                    account_jid: Some(account_jid.clone()),
                                    code: "auth_refused".to_owned(),
                                    message: reason,
                                });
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
                                event_bus.emit(CoreEvent::Error {
                                    account_jid: Some(account_jid.clone()),
                                    code: err.code().to_owned(),
                                    message: err.to_string(),
                                });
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
            event_bus.emit(CoreEvent::ConnectionChanged {
                account_jid: account_jid.clone(),
                status: ConnectionStatus::Reconnecting,
                bound_jid: None,
                fast_token: None,
                connection_security: None,
            });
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

    impl PumpControl {
        pub(crate) fn new() -> Self {
            Self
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

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::future::Future;
    use std::pin::pin;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};

    use super::reconnect_wake::{sleep_or_nudge_with_timer, ReconnectWakeState};

    type WakeEpochProbe = Option<(ReconnectWakeState, String, Arc<AtomicU64>)>;

    thread_local! {
        static WAKE_EPOCH_PROBE: RefCell<WakeEpochProbe> = const { RefCell::new(None) };
    }

    struct TestWaker {
        wakes: AtomicUsize,
        record_probe: bool,
    }

    impl TestWaker {
        fn new(record_probe: bool) -> Arc<Self> {
            Arc::new(Self {
                wakes: AtomicUsize::new(0),
                record_probe,
            })
        }

        fn count(&self) -> usize {
            self.wakes.load(Ordering::SeqCst)
        }

        fn on_wake(&self) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            if self.record_probe {
                WAKE_EPOCH_PROBE.with(|slot| {
                    if let Some((state, jid, observed)) = slot.borrow().as_ref() {
                        observed.store(state.reconnect_epoch(jid), Ordering::SeqCst);
                    }
                });
            }
        }
    }

    impl Wake for TestWaker {
        fn wake(self: Arc<Self>) {
            self.on_wake();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.on_wake();
        }
    }

    struct DropFlag(Rc<Cell<bool>>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    #[test]
    fn bump_reconnect_epoch_wakes_and_exits_superseded_sleep_without_touching_newer_waker() {
        let state = ReconnectWakeState::new();
        let jid = "alice@example.com";

        let epoch_old = state.bump_reconnect_epoch(jid);
        let old_timer_dropped = Rc::new(Cell::new(false));
        let old_timer_dropped_clone = Rc::clone(&old_timer_dropped);
        let mut old_sleep = pin!(sleep_or_nudge_with_timer(
            &state,
            jid,
            epoch_old,
            move |_done, _waker_slot| Some(DropFlag(old_timer_dropped_clone)),
        ));

        let old_waker_inner = TestWaker::new(true);
        let old_waker = Waker::from(Arc::clone(&old_waker_inner));
        let mut old_cx = Context::from_waker(&old_waker);
        assert_eq!(old_sleep.as_mut().poll(&mut old_cx), Poll::Pending);
        assert!(!old_timer_dropped.get());

        // Simulate `register_connected_account` / `prepare_account_replace`:
        // `reconnect_epoch` MUST advance BEFORE waking `reconnect_wake_wakers`.
        let epoch_observed_in_wake = Arc::new(AtomicU64::new(0));
        WAKE_EPOCH_PROBE.with(|slot| {
            *slot.borrow_mut() = Some((
                state.clone(),
                jid.to_owned(),
                Arc::clone(&epoch_observed_in_wake),
            ));
        });
        let epoch_after_supersede = state.supersede_and_wake(jid);
        WAKE_EPOCH_PROBE.with(|slot| {
            *slot.borrow_mut() = None;
        });

        assert_eq!(
            old_waker_inner.count(),
            1,
            "superseding reconnect_epoch must wake the sleeping reconnect task"
        );
        assert_ne!(epoch_after_supersede, epoch_old);
        assert_eq!(
            epoch_observed_in_wake.load(Ordering::SeqCst),
            epoch_after_supersede,
            "reconnect_epoch must be bumped before waking reconnect_wake_wakers"
        );

        // Before the superseded task is polled again, a newer reconnect epoch sleeps
        // and registers its own waker.
        let epoch_new = state.bump_reconnect_epoch(jid);
        let new_timer_dropped = Rc::new(Cell::new(false));
        let new_timer_dropped_clone = Rc::clone(&new_timer_dropped);
        let mut new_sleep = pin!(sleep_or_nudge_with_timer(
            &state,
            jid,
            epoch_new,
            move |_done, _waker_slot| Some(DropFlag(new_timer_dropped_clone)),
        ));
        let new_waker_inner = TestWaker::new(false);
        let new_waker = Waker::from(Arc::clone(&new_waker_inner));
        let mut new_cx = Context::from_waker(&new_waker);
        assert_eq!(new_sleep.as_mut().poll(&mut new_cx), Poll::Pending);
        assert_eq!(new_waker_inner.count(), 0);

        // Polling the superseded task exits immediately (`Ready(true)`), drops its timer,
        // and MUST NOT overwrite or delete the newer epoch's registered waker.
        assert_eq!(old_sleep.as_mut().poll(&mut old_cx), Poll::Ready(true));
        assert!(old_timer_dropped.get());
        assert!(!new_timer_dropped.get());

        state.nudge_reconnecting(jid);
        assert_eq!(
            new_waker_inner.count(),
            1,
            "newer epoch's registered waker must stay intact after superseded task exits"
        );
        assert_eq!(
            old_waker_inner.count(),
            1,
            "superseded task must never overwrite newer epoch's waker"
        );
        assert_eq!(new_sleep.as_mut().poll(&mut new_cx), Poll::Ready(true));
        assert!(new_timer_dropped.get());
    }

    #[test]
    fn superseded_sleep_exits_before_scheduling_timer_and_never_steals_nudge_or_newer_waker() {
        let state = ReconnectWakeState::new();
        let jid = "bob@example.com";

        // 1. Upfront epoch mismatch returns immediately without scheduling a timer or
        //    consuming a nudge intended for the current epoch.
        let stale_epoch = state.bump_reconnect_epoch(jid);
        let current_epoch = state.bump_reconnect_epoch(jid);
        let mut current_sleep = pin!(sleep_or_nudge_with_timer(
            &state,
            jid,
            current_epoch,
            |_done, _waker_slot| Some(()),
        ));
        let current_waker_inner = TestWaker::new(false);
        let current_waker = Waker::from(Arc::clone(&current_waker_inner));
        let mut current_cx = Context::from_waker(&current_waker);
        assert_eq!(current_sleep.as_mut().poll(&mut current_cx), Poll::Pending);

        state.nudge_reconnecting(jid);
        assert_eq!(current_waker_inner.count(), 1);

        let timer_scheduled = Rc::new(Cell::new(false));
        let timer_scheduled_clone = Rc::clone(&timer_scheduled);
        let mut stale_sleep = pin!(sleep_or_nudge_with_timer(
            &state,
            jid,
            stale_epoch,
            move |_done, _waker_slot| {
                timer_scheduled_clone.set(true);
                Some(())
            },
        ));
        let stale_waker_inner = TestWaker::new(false);
        let stale_waker = Waker::from(Arc::clone(&stale_waker_inner));
        let mut stale_cx = Context::from_waker(&stale_waker);
        assert_eq!(stale_sleep.as_mut().poll(&mut stale_cx), Poll::Ready(true));
        assert!(
            !timer_scheduled.get(),
            "stale epoch must return before scheduling a timer"
        );
        assert_eq!(
            current_sleep.as_mut().poll(&mut current_cx),
            Poll::Ready(true),
            "stale epoch must not consume the current epoch's nudge"
        );

        // 2. Even if a superseded sleep's timer fires, it exits with `Ready(true)` and
        //    leaves a newer epoch's registered waker intact until shutdown wakes it.
        let epoch_1 = state.bump_reconnect_epoch(jid);
        let done_1_slot: Rc<RefCell<Option<Rc<Cell<bool>>>>> = Rc::new(RefCell::new(None));
        let done_1_capture = Rc::clone(&done_1_slot);
        let mut sleep_1 = pin!(sleep_or_nudge_with_timer(
            &state,
            jid,
            epoch_1,
            move |done, _waker_slot| {
                *done_1_capture.borrow_mut() = Some(done);
                Some(())
            },
        ));
        let waker_1_inner = TestWaker::new(false);
        let waker_1 = Waker::from(Arc::clone(&waker_1_inner));
        let mut cx_1 = Context::from_waker(&waker_1);
        assert_eq!(sleep_1.as_mut().poll(&mut cx_1), Poll::Pending);

        let epoch_2 = state.supersede_and_wake(jid);
        assert_eq!(waker_1_inner.count(), 1);
        let mut sleep_2 = pin!(sleep_or_nudge_with_timer(
            &state,
            jid,
            epoch_2,
            |_done, _waker_slot| Some(()),
        ));
        let waker_2_inner = TestWaker::new(false);
        let waker_2 = Waker::from(Arc::clone(&waker_2_inner));
        let mut cx_2 = Context::from_waker(&waker_2);
        assert_eq!(sleep_2.as_mut().poll(&mut cx_2), Poll::Pending);

        done_1_slot.borrow().as_ref().unwrap().set(true);
        assert_eq!(sleep_1.as_mut().poll(&mut cx_1), Poll::Ready(true));

        state.shutdown();
        assert_eq!(
            waker_2_inner.count(),
            1,
            "shutdown must still wake the newer epoch's waker"
        );
        assert_eq!(sleep_2.as_mut().poll(&mut cx_2), Poll::Ready(true));
    }
}

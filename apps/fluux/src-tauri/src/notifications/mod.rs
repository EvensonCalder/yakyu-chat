// @scope.file tauri.notifications.mod
// @hash sha256:0d8c9ddff7829133
// @ref default tauri.core_host sha256:f7651cd063d0ed03
// @ref default tauri.notifications.backend sha256:99082b555f9d9b40
// @ref default tauri.notifications.linux sha256:a0fd37c3f69ba1ae
// @ref default tauri.notifications.macos sha256:3bac864d77b76b57
// @ref default tauri.notifications.windows sha256:a8db41d08c463d3d
// @ref default yakyu_core.protocol sha256:e19e8a0a3f19168e
// @ref default yakyu_store.models sha256:51c023e139129147
// Coordinate cross-platform local notification posting (sync helper `post_notification_sync` for blocking-pool core callers and async `spawn_blocking` Tauri IPC command `post_notification` so OS notification I/O never stalls the main/UI thread), dismissal, permission commands, conversation-kind click routing (`ConversationKind::Groupchat` -> `"room"`, `ConversationKind::Chat` -> `"conversation"`), and listener-readiness resets across headless WebView destruction/recreation so notification activations are never lost.

//! Native notification presentation + click routing.
//!
//! Local notifications only (the running app shows an OS notification for a
//! message it already received). Server-initiated push is out of scope — see
//! the design spec. Web Push lives entirely on the JS side behind `!isTauri`.

pub mod backend;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
#[cfg_attr(feature = "startup-recovery-lab", path = "startup_lab.rs")]
mod macos;
pub mod settings_pane;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "macos")]
use backend::AuthState;
use backend::{NativeNotification, NavTarget};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter, Manager};

/// App handle used by native activation callbacks.
static APP_HANDLE: OnceLock<AppHandle> = OnceLock::new();

/// Unified notification click-routing state guarded by a single mutex so readiness
/// checks and pending-target buffering are strictly atomic (preventing the race where
/// React sets ready and drains `None` between a readiness check and a pending write).
struct NotificationRoutingState {
    listener_ready: bool,
    pending_target: Option<NavTarget>,
}

impl NotificationRoutingState {
    const fn new() -> Self {
        Self {
            listener_ready: false,
            pending_target: None,
        }
    }
}

static ROUTING_STATE: Mutex<NotificationRoutingState> =
    Mutex::new(NotificationRoutingState::new());

/// Wire up the active backend. Called from the Tauri `setup` hook.
pub fn setup(app: &AppHandle) {
    let _ = APP_HANDLE.set(app.clone());
    #[cfg(target_os = "macos")]
    macos::setup(app);
    #[cfg(target_os = "linux")]
    linux::setup(app);
    #[cfg(target_os = "windows")]
    windows::setup(app);
}

/// Restore the application and route a native notification click. Platform
/// backends call this from OS callback threads.
pub(crate) fn activate_target(target: NavTarget) {
    let app = APP_HANDLE.get();

    if app
        .and_then(|a| a.try_state::<Arc<crate::core_host::YakyuCoreHost>>())
        .is_some_and(|host| host.is_shutting_down())
    {
        return;
    }

    if let Some(app) = app {
        if let Ok(window) = crate::core_host::ensure_main_window(app) {
            // Linux may visually raise a window without focusing its WebKitGTK
            // child. The frontend already listens for this event to focus the
            // webview; it is harmless elsewhere.
            let _ = window.emit("tray-restore-focus", ());
        }
    }

    let should_emit_now = {
        let mut state = ROUTING_STATE.lock().unwrap_or_else(|e| e.into_inner());
        let has_live_window = app.is_some_and(|a| a.get_webview_window("main").is_some());
        if has_live_window && state.listener_ready {
            true
        } else {
            state.pending_target = Some(target.clone());
            false
        }
    };

    if should_emit_now {
        if let Some(app) = app {
            let _ = app.emit("notification-activated", target);
        }
    }
}

/// Synchronously post a [`NativeNotification`] through the active desktop OS backend.
///
/// Internal callers already executing on a blocking worker thread (such as
/// [`post_core_notification`]) call this directly, while the [`post_notification`]
/// Tauri IPC command offloads it via [`tauri::async_runtime::spawn_blocking`] so
/// D-Bus / WinRT / `UNUserNotificationCenter` I/O never blocks the main UI thread.
pub(crate) fn post_notification_sync(notification: NativeNotification) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    return macos::post(notification);
    #[cfg(target_os = "linux")]
    return linux::post(notification);
    #[cfg(target_os = "windows")]
    return windows::post(notification);
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = notification;
        Err("native desktop notifications are unsupported on this platform".to_string())
    }
}

// Tauri commands take their arguments flat, one per JS payload field.
// Async so Tauri dispatches OS notification posting via `spawn_blocking` off the
// main/UI thread (preventing D-Bus / WinRT / UNUserNotificationCenter I/O stalls).
#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn post_notification(
    title: String,
    body: String,
    nav_type: String,
    nav_target: String,
    message_id: Option<String>,
    account_id: Option<String>,
    avatar_path: Option<String>,
    silent: bool,
) -> Result<(), String> {
    let notification = NativeNotification {
        title,
        body,
        target: NavTarget {
            nav_type,
            nav_target,
            message_id,
            account_id,
        },
        avatar_path,
        silent,
    };

    tauri::async_runtime::spawn_blocking(move || post_notification_sync(notification))
        .await
        .map_err(|e| format!("notification task failed: {e}"))?
}

// Async so Tauri runs them off the main thread: the macOS helpers block on an
// async OS callback, which would otherwise freeze the UI (sync commands run on
// the main thread).
#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn notification_permission_state() -> AuthState {
    tauri::async_runtime::spawn_blocking(macos::authorization_state)
        .await
        .unwrap_or(AuthState::NotDetermined)
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn notification_settings_state() -> Result<backend::NotificationSettingsState, String> {
    tauri::async_runtime::spawn_blocking(macos::notification_settings_state)
        .await
        .map_err(|_| "Could not read notification settings".to_string())?
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn request_notification_permission() -> AuthState {
    tauri::async_runtime::spawn_blocking(macos::request_authorization)
        .await
        .unwrap_or(AuthState::NotDetermined)
}

#[tauri::command]
pub fn take_pending_notification_target() -> Option<NavTarget> {
    ROUTING_STATE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pending_target
        .take()
}

/// Map a `yakyu-core` [`yakyu_store::ConversationKind`] directly to the canonical desktop
/// notification `nav_type` (`"room"` for MUC groupchats, `"conversation"` for 1:1 chats),
/// avoiding fragile `@conference.` / `@muc.` domain substring heuristics.
pub fn nav_type_for_conversation_kind(kind: yakyu_store::ConversationKind) -> &'static str {
    match kind {
        yakyu_store::ConversationKind::Groupchat => "room",
        yakyu_store::ConversationKind::Chat => "conversation",
    }
}

/// Build a native notification click [`NavTarget`] from a `yakyu-core` [`yakyu_core::NotificationPayload`],
/// preserving explicit `conversation_kind` routing for custom MUC domains (e.g. `rooms.example.com`).
pub fn nav_target_for_core_notification(payload: &yakyu_core::NotificationPayload) -> NavTarget {
    NavTarget {
        nav_type: nav_type_for_conversation_kind(payload.conversation_kind).to_string(),
        nav_target: payload.conversation_jid.clone(),
        message_id: Some(payload.message_id.clone()),
        account_id: Some(payload.account_jid.clone()),
    }
}

/// Build a [`NativeNotification`] from a `yakyu-core` [`yakyu_core::NotificationPayload`],
/// routing clicks using `payload.conversation_kind`.
fn native_notification_for_core_payload(
    payload: &yakyu_core::NotificationPayload,
) -> NativeNotification {
    let target = nav_target_for_core_notification(payload);
    NativeNotification {
        title: payload.title.clone(),
        body: payload.body.clone(),
        target,
        avatar_path: None,
        silent: false,
    }
}

/// Post a desktop OS notification directly from a `yakyu-core` [`yakyu_core::NotificationPayload`],
/// routing clicks using `payload.conversation_kind`.
/// Callers must invoke this from a blocking thread pool (e.g. `spawn_blocking`).
pub fn post_core_notification(payload: &yakyu_core::NotificationPayload) -> Result<(), String> {
    post_notification_sync(native_notification_for_core_payload(payload))
}

/// Atomically swap notification listener readiness under `ROUTING_STATE` and return
/// the previous value.
pub(crate) fn swap_listener_ready(ready: bool) -> bool {
    let mut state = ROUTING_STATE.lock().unwrap_or_else(|e| e.into_inner());
    let previous = state.listener_ready;
    state.listener_ready = ready;
    previous
}

/// Reset listener readiness when the `"main"` WebView is destroyed or about to be recreated
/// from headless mode so [`activate_target`] buffers clicks in `ROUTING_STATE.pending_target`
/// instead of emitting `"notification-activated"` before React mounts.
pub(crate) fn reset_listener_ready() {
    let _ = swap_listener_ready(false);
}

/// Restore listener readiness after a failed `window.destroy()` rollback (or aborted
/// destroy attempt) and flush any notification click buffered while teardown was attempted.
pub(crate) fn restore_listener_ready(app: &AppHandle, was_ready: bool) {
    if !was_ready {
        return;
    }
    let buffered = {
        let mut state = ROUTING_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if app.get_webview_window("main").is_some() {
            state.listener_ready = true;
            state.pending_target.take()
        } else {
            None
        }
    };
    if let Some(target) = buffered {
        let _ = app.emit("notification-activated", target);
    }
}

#[tauri::command]
pub fn set_notification_listener_ready(ready: bool) {
    // Reject late `ready = true` IPCs arriving from a WebView that is already `Destroying`
    // or `Destroyed` (checked BEFORE locking `ROUTING_STATE` to keep zero lock nesting).
    if ready
        && APP_HANDLE
            .get()
            .and_then(|a| a.try_state::<Arc<crate::core_host::YakyuCoreHost>>())
            .is_some_and(|host| host.is_webview_destroying_or_destroyed())
    {
        return;
    }
    let _ = swap_listener_ready(ready);
}

#[tauri::command]
pub async fn dismiss_notifications(
    nav_type: String,
    nav_target: String,
    account_id: Option<String>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    return macos::dismiss(&nav_type, &nav_target, account_id.as_deref());
    #[cfg(target_os = "linux")]
    return tauri::async_runtime::spawn_blocking(move || {
        linux::dismiss(&nav_type, &nav_target, account_id.as_deref())
    })
    .await
    .map_err(|error| format!("Linux notification dismissal task failed: {error}"))?;
    #[cfg(target_os = "windows")]
    return windows::dismiss(&nav_type, &nav_target, account_id.as_deref());
    #[allow(unreachable_code)]
    Ok(())
}

/// Two-phase communication delivery: preparation never schedules an alert.
#[tauri::command]
pub async fn prepare_communication_notification(
    payload: serde_json::Value,
) -> Result<Option<String>, String> {
    #[cfg(all(target_os = "macos", feature = "macos-communication"))]
    return tauri::async_runtime::spawn_blocking(move || macos::prepare_communication(payload))
        .await
        .map_err(|_| "notification preparation failed".to_string())?;
    #[cfg(not(all(target_os = "macos", feature = "macos-communication")))]
    {
        let _ = payload;
        Ok(None)
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NotificationNames {
    title: String,
    sender_name: String,
    room_name: Option<String>,
}

#[tauri::command]
pub async fn finish_communication_notification(
    token: String,
    commit: bool,
    names: Option<NotificationNames>,
) -> Result<(), String> {
    #[cfg(all(target_os = "macos", feature = "macos-communication"))]
    {
        let names = names
            .map(serde_json::to_value)
            .transpose()
            .map_err(|_| "invalid notification names")?;
        tauri::async_runtime::spawn_blocking(move || {
            macos::finish_communication(&token, commit, names)
        })
        .await
        .map_err(|_| "notification finalization failed".to_string())
    }
    #[cfg(not(all(target_os = "macos", feature = "macos-communication")))]
    {
        let _ = (token, commit, names);
        Ok(())
    }
}

#[tauri::command]
pub fn clear_communication_account(account_id: String) {
    #[cfg(all(target_os = "macos", feature = "macos-communication"))]
    macos::cancel_communication(serde_json::json!({ "accountId": account_id }));
    #[cfg(not(all(target_os = "macos", feature = "macos-communication")))]
    let _ = account_id;
}

#[cfg(test)]
mod tests {
    use super::*;
    use yakyu_core::NotificationPayload;
    use yakyu_store::ConversationKind;

    #[test]
    fn custom_muc_domain_routes_to_room_via_conversation_kind() {
        let payload = NotificationPayload {
            account_jid: "alice@example.com".to_string(),
            conversation_jid: "dev@rooms.example.com".to_string(),
            conversation_kind: ConversationKind::Groupchat,
            message_id: "msg-1".to_string(),
            title: "dev@rooms.example.com".to_string(),
            body: "Deploy succeeded".to_string(),
            sender: "bob".to_string(),
            is_encrypted: false,
            is_pqc: false,
            unread_total: 1,
            timestamp_ms: 1_700_000_000_000,
        };

        let target = nav_target_for_core_notification(&payload);
        assert_eq!(target.nav_type, "room");
        assert_eq!(target.nav_target, "dev@rooms.example.com");
        assert_eq!(target.message_id.as_deref(), Some("msg-1"));
        assert_eq!(target.account_id.as_deref(), Some("alice@example.com"));
    }

    #[test]
    fn direct_chat_on_conference_domain_routes_to_conversation_not_room() {
        let payload = NotificationPayload {
            account_jid: "alice@example.com".to_string(),
            conversation_jid: "bob@conference.example.com".to_string(),
            conversation_kind: ConversationKind::Chat,
            message_id: "msg-2".to_string(),
            title: "Bob".to_string(),
            body: "Hi there".to_string(),
            sender: "bob@conference.example.com".to_string(),
            is_encrypted: true,
            is_pqc: true,
            unread_total: 2,
            timestamp_ms: 1_700_000_001_000,
        };

        let target = nav_target_for_core_notification(&payload);
        assert_eq!(target.nav_type, "conversation");
        assert_eq!(target.nav_target, "bob@conference.example.com");
    }

    /// Serializes unit tests that mutate the process-global `ROUTING_STATE`.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn reset_listener_ready_clears_readiness_flag_for_headless_recreation() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_notification_listener_ready(true);
        assert!(swap_listener_ready(true));

        reset_listener_ready();
        assert!(!swap_listener_ready(false));
    }

    #[test]
    fn routing_state_swap_and_restore_preserves_pending_target_atomically() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Start ready with no buffered target.
        {
            let mut state = ROUTING_STATE.lock().unwrap_or_else(|e| e.into_inner());
            state.listener_ready = true;
            state.pending_target = None;
        }

        // Simulate `window.destroy()` pre-step capturing prior readiness and clearing it.
        let was_ready = swap_listener_ready(false);
        assert!(was_ready);

        // A click arriving during the failed destroy buffers atomically into `pending_target`.
        let buffered_target = NavTarget {
            nav_type: "room".to_string(),
            nav_target: "ops@rooms.example.com".to_string(),
            message_id: Some("msg-rollback".to_string()),
            account_id: Some("alice@example.com".to_string()),
        };
        {
            let mut state = ROUTING_STATE.lock().unwrap_or_else(|e| e.into_inner());
            assert!(!state.listener_ready);
            state.pending_target = Some(buffered_target.clone());
        }

        // Restoring readiness returns prior false -> true while keeping buffered target drainable.
        assert!(!swap_listener_ready(was_ready));
        assert!(swap_listener_ready(true));
        assert_eq!(take_pending_notification_target(), Some(buffered_target));
        assert_eq!(take_pending_notification_target(), None);

        // Clean up global test state.
        reset_listener_ready();
    }

    #[test]
    fn post_notification_command_is_async_send_and_core_builder_preserves_fields() {
        fn assert_send_future<F: std::future::Future<Output = Result<(), String>> + Send>(_: F) {}
        let _: fn(NativeNotification) -> Result<(), String> = post_notification_sync;

        // Constructing the future without polling proves `post_notification` is an async
        // Tauri command with a `Send` future (offloaded via `spawn_blocking`) without
        // triggering a real OS notification popup in headless CI.
        let fut = post_notification(
            "Title".to_string(),
            "Body".to_string(),
            "conversation".to_string(),
            "alice@example.com".to_string(),
            Some("msg-1".to_string()),
            Some("me@example.com".to_string()),
            None,
            true,
        );
        assert_send_future(fut);

        let payload = NotificationPayload {
            account_jid: "me@example.com".to_string(),
            conversation_jid: "ops@rooms.example.com".to_string(),
            conversation_kind: ConversationKind::Groupchat,
            message_id: "msg-99".to_string(),
            title: "Ops".to_string(),
            body: "Alert".to_string(),
            sender: "bob".to_string(),
            is_encrypted: true,
            is_pqc: true,
            unread_total: 3,
            timestamp_ms: 1_700_000_000_000,
        };
        let native = native_notification_for_core_payload(&payload);
        assert_eq!(native.title, "Ops");
        assert_eq!(native.body, "Alert");
        assert_eq!(native.target.nav_type, "room");
        assert_eq!(native.target.nav_target, "ops@rooms.example.com");
        assert_eq!(native.target.message_id.as_deref(), Some("msg-99"));
        assert_eq!(native.target.account_id.as_deref(), Some("me@example.com"));
        assert_eq!(native.avatar_path, None);
        assert!(!native.silent);
    }
}

// @scope.file tauri.xmpp_proxy.commands
// @hash sha256:d3a998bfb7c3fb49
// @ref default tauri.tls sha256:151429214fd011fd
// Expose Tauri IPC commands for starting, stopping, and querying generation-scoped XMPP proxies with bounded circuit-breaker timeouts. Restricts proxy ownership to the main webview and validates 32-char hex owner IDs before mutating PROXIES.

use super::{ownership::PROXIES, ProxyStartResult};
use std::future::Future;

/// Upper bound for one start/stop proxy IPC command.
///
/// Normal operation is expected to complete quickly; these are circuit breakers
/// so a wedged proxy command cannot block the frontend indefinitely.
const START_XMPP_PROXY_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const STOP_XMPP_PROXY_COMMAND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn require_main_webview(webview: &tauri::Webview) -> Result<(), String> {
    if webview.label() != "main" {
        return Err("Only the main webview owns XMPP proxies".to_owned());
    }
    Ok(())
}

fn validate_owner(owner_id: &str) -> Result<(), String> {
    if owner_id.len() != 32 || !owner_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Invalid XMPP proxy owner".to_owned());
    }
    Ok(())
}

#[tauri::command]
pub(crate) fn xmpp_proxy_page_generation(webview: tauri::Webview) -> Result<u64, String> {
    require_main_webview(&webview)?;
    Ok(PROXIES.generation())
}

/// Start XMPP WebSocket-to-TCP proxy.
/// The `server` parameter supports: `tls://host:port`, `tcp://host:port`, `host:port`, or bare `domain`.
#[tauri::command]
pub(crate) async fn start_xmpp_proxy(
    webview: tauri::Webview,
    app: tauri::AppHandle,
    page_generation: u64,
    owner_id: String,
    server: String,
    minimum_level: Option<u8>,
) -> Result<ProxyStartResult, String> {
    require_main_webview(&webview)?;
    validate_owner(&owner_id)?;
    let minimum = super::minimum::parse(minimum_level.unwrap_or(0))?;
    crate::tls::init_crypto_provider();
    super::minimum::builder(minimum)?;
    with_timeout(
        "start_xmpp_proxy",
        START_XMPP_PROXY_COMMAND_TIMEOUT,
        PROXIES.start(page_generation, owner_id, server, minimum, Some(app)),
    )
    .await
}

/// Stop only the calling client's proxy.
#[tauri::command]
pub(crate) async fn stop_xmpp_proxy(
    webview: tauri::Webview,
    page_generation: u64,
    owner_id: String,
) -> Result<(), String> {
    require_main_webview(&webview)?;
    validate_owner(&owner_id)?;
    with_timeout(
        "stop_xmpp_proxy",
        STOP_XMPP_PROXY_COMMAND_TIMEOUT,
        PROXIES.stop(page_generation, &owner_id),
    )
    .await
}

/// Close every proxy and prevent new starts during desktop quit.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[tauri::command]
pub(crate) async fn stop_all_xmpp_proxies(webview: tauri::Webview) -> Result<(), String> {
    require_main_webview(&webview)?;
    with_timeout(
        "stop_all_xmpp_proxies",
        STOP_XMPP_PROXY_COMMAND_TIMEOUT,
        PROXIES.shutdown(),
    )
    .await
}

async fn with_timeout<T>(
    command: &'static str,
    timeout: std::time::Duration,
    operation: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(timeout, operation)
        .await
        .map_err(|_| {
            tracing::warn!(
                command,
                timeout_secs = timeout.as_secs(),
                "Proxy command timed out"
            );
            format!("{command} timed out after {}s", timeout.as_secs())
        })?
}

#[tauri::command]
pub(crate) fn get_xmpp_tls_status(attempt: String) -> Option<super::trust::Snapshot> {
    super::trust::snapshot(&attempt)
}

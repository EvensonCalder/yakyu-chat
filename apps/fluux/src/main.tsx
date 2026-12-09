// @scope.file app.main
// @hash sha256:a8afed64ff1c187d
// @ref default app.accounts.registry sha256:831725c41894777d
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default app.platform.window_chrome sha256:567debf3b7bdb41e
// @ref default app.utils.focus_rings sha256:cb2f7c4c5af9f8b7
// @ref default app.utils.keychain_fast_token_storage sha256:0c06c82200d493c7
// @ref default app.utils.login_prefill_sources sha256:823848abaa14699e
// @ref default app.utils.mobile_viewport sha256:7c819a80185358d0
// @ref default app.utils.notification_navigation sha256:c4e532a55a743711
// @ref default app.utils.persist_storage sha256:fab7f195f962126b
// @ref default app.utils.recount_deferral_tally sha256:40368c8f9457dc95
// @ref default app.utils.scrollbar_reveal sha256:dd8f37c74cc3c6f2
// @ref default app.utils.service_worker_update sha256:5b9432616c8039e0
// @ref default app.utils.stall_sentinel sha256:c0808440f6870e7b
// @ref default app.utils.startup_diagnostics sha256:2fbc05da30d2b813
// @ref default app.utils.tauri_input_fix sha256:453cc4bfd0027402
// @ref default openpgp.web_passphrase_cache sha256:95500b0e4384707c
// Main application entry point initializing platform guards, service worker registration, keychain FAST token loading, `AccountRuntimeRegistry`, and the root React tree.
// Mounts `WindowControls` outside `RenderLoopBoundary` so frameless desktop windows stay closable even after a UI crash.
// Discards the retired badge diagnostic journal without requiring browser storage to be available.
import React from 'react'
import ReactDOM from 'react-dom/client'
import { ThemeProvider } from './providers/ThemeProvider'
import { DesktopUpdateProvider } from './providers/DesktopUpdateProvider'
import { RenderLoopBoundary, RenderLoopWarningBanner } from './components/RenderLoopBoundary'
import { StorageOutdatedBanner } from './components/StorageOutdatedBanner'
import { WindowControls } from './components/WindowControls'
import App from './App'
import './i18n'
import './index.css'
import './styles/paper.css'

// Initialize global Tauri file drop listener immediately (before React renders)
import './utils/tauriFileDrop'
import { installBeforeInputGuard } from './utils/tauriInputFix'
import { logStartupCapabilities } from './utils/startupDiagnostics'
import { startStallSentinel } from './utils/stallSentinel'
import { startStoreDiagnostics } from './utils/storeDiagnostics'
import { startSlowMomentLogs } from './utils/startSlowMomentLogs'
import { startRecountDeferralTally } from './utils/recountDeferralTally'
import { registerServiceWorker } from './utils/serviceWorkerUpdate'
import { requestPersistentStorage } from './utils/persistStorage'
import { sweepExpiredPassphrases } from '@fluux/openpgp-plugin'
import { captureWebLoginPrefill } from './utils/loginPrefillSources'
import { useLoginPrefillStore } from './stores/loginPrefillStore'
import { platform } from './platform'
import { detectWindowChrome } from './platform/windowChrome'
import { installMobileViewport } from './utils/mobileViewport'
import { installScrollbarReveal } from './utils/scrollbarReveal'
import { installFocusRings } from './utils/focusRings'
import { installKeychainFastTokens } from './utils/keychainFastTokenStorage'
import { AccountRuntimeRegistry } from './accounts/AccountRuntimeRegistry'
import { captureNotificationLaunch } from './utils/notificationNavigation'
import { AccountRuntimeRoot } from './accounts/AccountRuntimeRoot'


// Mark the desktop app on <html> (synchronously, before first paint) so CSS can
// exclude it from the mobile safe-area insets. On macOS the overlay title bar
// (titleBarStyle: "Overlay") makes WebKit report a non-zero
// env(safe-area-inset-top); applied to #root that inset pushes the whole app —
// including the AppBar that hosts the native traffic lights — down off the
// window's top edge, so the fixed-position dots read as too high in the bar.
// Desktop windows have no notch/home-indicator, so dropping the insets there is
// purely correct; the web PWA keeps them.
if (platform().shell === 'desktop') document.documentElement.dataset.tauri = 'true'
void detectWindowChrome()
installMobileViewport()
installScrollbarReveal()
installFocusRings()
try {
  localStorage.removeItem('fluux:badge-diagnostics:v1')
} catch {
  console.debug('[Startup] Could not remove the retired badge diagnostic journal')
}

// Register service worker only in browser (not Tauri).
// Tauri uses a custom protocol that doesn't support service workers.
// registerServiceWorker also wires auto-reload-on-update so deployed updates
// land without needing to reinstall an installed PWA (see serviceWorkerUpdate.ts).
if (platform().shell === 'web') {
  registerServiceWorker()
  // Purge any cached passphrases past their 24h expiry as early as possible
  // (covers reopen-after-24h and stale cross-account records).
  void sweepExpiredPassphrases()
}

// Where the webview may evict this origin's storage under pressure (web, and
// WKWebView on iOS), ask for it to be kept. Best-effort.
void requestPersistentStorage().then((persistent) => {
  if (!platform().storageIsDurable) console.info(`[Storage] Persistent: ${persistent}`)
})

// Web: capture any login-prefill params from the launch URL (e.g. a shared
// link) and stash them for LoginScreen to seed. Desktop uses the xmpp: deep
// link path instead. Runs once at boot, before React mounts.
if (platform().shell === 'web') {
  const webPrefill = captureWebLoginPrefill()
  if (webPrefill) {
    useLoginPrefillStore.getState().setPrefill(webPrefill)
  }
}

// Emergency reload shortcut (Cmd/Ctrl+Alt+Shift+R)
// Works outside React when the app is frozen due to render loops
document.addEventListener('keydown', (e) => {
  // Use e.code for reliable key detection regardless of Shift state
  // Also check e.key with lowercase for fallback compatibility
  const isRKey = e.code === 'KeyR' || e.key?.toLowerCase() === 'r'
  if ((e.metaKey || e.ctrlKey) && e.altKey && e.shiftKey && isRKey) {
    e.preventDefault()
    console.warn('[Emergency] Force reload triggered')
    window.location.reload()
  }
})

// Block control characters Tauri's macOS webview inserts on arrow-key boundary hits
installBeforeInputGuard()

// Freeze-triage diagnostics (log-only, forwarded to fluux.log in Tauri):
// engine capability line + main-thread stall sentinel.
logStartupCapabilities()
startStallSentinel()
startStoreDiagnostics()
startSlowMomentLogs()

// Session totals for the unread recount's deferrals, so the XMPP console export can
// attribute a stale unread badge (#1211). Started before React renders: a deferral
// during startup catch-up is exactly the kind that needs counting.
startRecountDeferralTally()

// Auto-recover from dynamic import failures. Two failure modes share the
// same recovery path:
//  - Web: Vite's production build uses content-hashed chunk filenames, so a
//    tab open across a deploy may hold URLs that 404. Reloading picks up
//    fresh hashes.
//  - Tauri: chunks are served through the `tauri://localhost` custom
//    protocol (WKURLSchemeHandler on macOS). After wake-from-sleep or a
//    programmatic webview reload, the scheme handler can be transiently
//    unreachable — reloading straight away just hits the same failure.
//
// Vite dispatches 'vite:preloadError' when a preload link or import()
// fetch fails. The already-rejected import can't be resumed in place, so
// we still reload — but we probe the document URL with bounded backoff
// first, so the reload lands when the runtime is actually healthy again.
// Safeguard: at most one reload per 60s so a persistent failure surfaces
// instead of looping forever.
let preloadReloadPending = false
window.addEventListener('vite:preloadError', async (event) => {
  const KEY = 'fluux:preload-error-reload-at'
  const last = Number(sessionStorage.getItem(KEY) || '0')
  if (Date.now() - last < 60_000) return
  if (preloadReloadPending) return
  preloadReloadPending = true

  event.preventDefault()
  console.warn('[Fluux] Dynamic import failed, probing before reload:', event)

  const PROBE_DELAYS_MS = [150, 400, 800, 1500]
  const probeUrl = new URL(window.location.pathname, window.location.origin).href
  for (const delay of PROBE_DELAYS_MS) {
    await new Promise((r) => setTimeout(r, delay))
    try {
      const res = await fetch(probeUrl, { cache: 'reload' })
      if (res.ok) break
    } catch {
      // keep probing until the delay budget is exhausted
    }
  }

  sessionStorage.setItem(KEY, String(Date.now()))
  window.location.reload()
})

// Anomaly instrumentation. A `lazy` import inside a statically-false branch means
// Rollup does not merely skip the code — it never emits the chunk. See
// src/anomaly/gate.ts for the build matrix.
const AnomalyInstaller = __FLUUX_ANOMALY__
  ? React.lazy(() => import('./anomaly/AnomalyInstaller'))
  : null

const themedApplication = (children: React.ReactNode) => (
  <ThemeProvider>
    {children}
    <StorageOutdatedBanner />
  </ThemeProvider>
)

const renderApp = () => {
  const registry = new AccountRuntimeRegistry()
  const notification = captureNotificationLaunch()
  if (notification) {
    const { accounts } = registry.getSnapshot()
    const owner = notification.accountId ?? (accounts.length === 1 ? accounts[0].jid : undefined)
    if (owner) registry.navigate(owner, notification.path)
  }
  const application = themedApplication(<App />)
  ReactDOM.createRoot(document.getElementById('root')!).render(
    <React.StrictMode>
      <RenderLoopBoundary>
        <DesktopUpdateProvider>
          <AccountRuntimeRoot registry={registry}>
            {AnomalyInstaller ? (
              <React.Suspense fallback={null}>
                <AnomalyInstaller>{application}</AnomalyInstaller>
              </React.Suspense>
            ) : application}
          </AccountRuntimeRoot>
        </DesktopUpdateProvider>
        {import.meta.env.DEV && <RenderLoopWarningBanner />}
      </RenderLoopBoundary>
      {/* Outside the boundary: the window must stay closable when the app tree
          has crashed. */}
      <WindowControls />
    </React.StrictMode>,
  )
}

void installKeychainFastTokens()
  .catch((error) => console.error('[Fluux] Keychain: FAST tokens unavailable:', error))
  .finally(renderApp)

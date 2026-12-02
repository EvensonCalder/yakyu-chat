// @scope.file app.hooks.use_tauri_close_handler
// @hash sha256:242849134a1b8fd6
// @ref default app.utils.app_shutdown sha256:bc5764086fe99c50
// @ref default sdk.core.xmppclient sha256:18694a358663fb4d
// @ref default sdk.provider.xmppprovider sha256:e179b82ec71b6f9a
// Handles Tauri's desktop graceful-shutdown event by marking shutdown and synchronously flushing persistent storage before any await, then performing a 2s-bounded XMPP disconnect, stopping XMPP proxies, and invoking exit_app. Marking shutdown before disconnect prevents LoginScreen from auto-reconnecting during teardown.

import { useEffect } from 'react'
import { useXMPPContext, flushPersistentStorage } from '@fluux/sdk'
import { markShuttingDown } from '@/utils/appShutdown'

/**
 * Set up Tauri app close handlers for graceful XMPP disconnect.
 *
 * On desktop platforms, Rust emits `graceful-shutdown` before app exit
 * (e.g. Cmd+Q, tray Quit). We disconnect XMPP, stop the proxy, then exit.
 *
 * No-op in non-Tauri environments (web browsers).
 */
export function useTauriCloseHandler(disconnectAll?: () => Promise<void>): void {
  const { client } = useXMPPContext()

  useEffect(() => {
    let unlistenShutdown: (() => void) | null = null
    let isClosing = false
    let disposed = false

    const setup = async () => {
      try {
        const { listen } = await import('@tauri-apps/api/event')
        const { invoke } = await import('@tauri-apps/api/core')

        const disconnectBestEffort = async () => {
          try {
            await Promise.race([
              disconnectAll ? disconnectAll() : client.disconnect(),
              new Promise<void>((resolve) => {
                setTimeout(resolve, 2000)
              }),
            ])
          } catch (err) {
            console.warn('[Fluux] Disconnect during close failed:', err)
          }
        }

        const platform = navigator.platform.toLowerCase()
        const isDesktopPlatform =
          platform.includes('mac') || platform.includes('win') || platform.includes('linux')
        if (!isDesktopPlatform) return

        const stop = await listen('graceful-shutdown', async () => {
          if (disposed || isClosing) return
          isClosing = true

          // Mark shutdown BEFORE disconnecting. `disconnect()` synchronously
          // flips the store to 'disconnected', which routes App to a fresh
          // LoginScreen mount; without this flag set first, that mount would
          // reload the webview (killing the JS context before `exit_app` runs)
          // and auto-connect from the keychain — a pointless new XMPP session
          // that the exit kills moments later.
          markShuttingDown()

          // Synchronously, BEFORE the first await. `disconnectBestEffort`
          // races a 2s timeout and `exit_app` follows it, so a flush placed
          // after any await can lose up to a window of state. `pagehide` is
          // not reliable inside the webview on window close.
          flushPersistentStorage()

          await disconnectBestEffort()
          await invoke('stop_all_xmpp_proxies').catch(() => {})
          await invoke('exit_app').catch(() => {})
        })
        if (disposed) stop()
        else unlistenShutdown = stop
      } catch {
        // Not in Tauri environment, ignore
      }
    }

    void setup()

    return () => {
      disposed = true
      unlistenShutdown?.()
    }
  }, [client, disconnectAll])
}

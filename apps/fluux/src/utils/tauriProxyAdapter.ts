// @scope.file app.utils.tauri_proxy_adapter
// @hash sha256:1499425dbe3ced99
// @ref default app.accounts.native_proxy sha256:b6cd169e2ff6318d
// Adapt the SDK's ProxyAdapter contract to Tauri's native TCP/TLS XMPP WebSocket bridge (start_xmpp_proxy / stop_xmpp_proxy), tagging commands with a per-client ownerId and cached document generation to prevent stale-page teardown races.

import type { ProxyAdapter, ProxyTlsSnapshot } from '@fluux/sdk'
import { platform } from '@/platform'

/**
 * Tauri proxy adapter for native TCP/TLS XMPP connections.
 *
 * Uses the Rust-side `start_xmpp_proxy` / `stop_xmpp_proxy` commands
 * to bridge between a local WebSocket (used by xmpp.js) and a remote
 * TCP/TLS connection to the XMPP server.
 *
 * Each client owns one proxy. No minimum reuses the listener; numbered floors isolate each new attempt.
 * DNS/SRV resolution happens per WebSocket connection in Rust.
 */
export interface TauriProxyAdapter extends ProxyAdapter {
  readonly ownerId: string
}

let documentGeneration: Promise<number> | undefined
let proxyCommandOpId = 0

// @scope app.accounts.native_proxy
// @hash sha256:b6cd169e2ff6318d
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Give native stream creation and disposal a client-owned identifier rather than keying by server or reconnect.
export function createTauriProxyAdapter(): TauriProxyAdapter {
  const ownerId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0')
  ).join('')

  const invokeForOwner = async <Result>(command: string, args?: Record<string, unknown>) => {
    const { invoke } = await import('@tauri-apps/api/core')
    const startedAt = Date.now()
    const opId = ++proxyCommandOpId
    console.info(`[ProxyAdapter] op#${opId} ${command} start`)
    try {
      documentGeneration ??= invoke<number>('xmpp_proxy_page_generation').catch((err) => {
        documentGeneration = undefined
        throw err
      })
      const pageGeneration = await documentGeneration
      const result = await invoke<Result>(command, { ...args, ownerId, pageGeneration })
      console.info(`[ProxyAdapter] op#${opId} ${command} ok in ${Date.now() - startedAt}ms`)
      return result
    } catch (err) {
      console.warn(
        `[ProxyAdapter] op#${opId} ${command} failed after ${Date.now() - startedAt}ms`,
        err
      )
      throw err
    }
  }

  return {
    ownerId,
    get supportsMinimumConnectionLevel() { return platform().shell === 'desktop' },
    async startProxy(server, policy) {
      const { url } = await invokeForOwner<{ url: string }>(
        'start_xmpp_proxy',
        policy ? { server, minimumLevel: policy.minimumLevel } : { server },
      )
      return { url }
    },
    observeTls(attempt, onStatus) {
      let disposed = false
      let unlisten: (() => void) | undefined
      let eventSeen = false
      void (async () => {
        const [{ listen }, { invoke }] = await Promise.all([
          import('@tauri-apps/api/event'), import('@tauri-apps/api/core'),
        ])
        if (disposed) return
        unlisten = await listen<ProxyTlsSnapshot>('proxy-tls-status', event => {
          if (disposed || event.payload.attempt !== attempt) return
          eventSeen = true
          onStatus(event.payload)
        })
        if (disposed) { unlisten(); return }
        // Listening first closes the handshake race; a late snapshot cannot overwrite an event.
        const snapshot = await invoke<ProxyTlsSnapshot | null>('get_xmpp_tls_status', { attempt })
        if (!disposed && !eventSeen && snapshot?.attempt === attempt) onStatus(snapshot)
      })().catch(error => console.warn('Could not read live TLS details', error))
      return () => { disposed = true; unlisten?.() }
    },
    stopProxy() {
      return invokeForOwner<void>('stop_xmpp_proxy')
    },
  }
}

export const tauriProxyAdapter = createTauriProxyAdapter()

// @scope.file app.utils.tauri_proxy_adapter
// @hash sha256:f83b67dc4ccf09f6
// @ref default app.accounts.native_proxy sha256:344a2c3b9fa42ac3
// Adapt the SDK's ProxyAdapter contract to Tauri's native TCP/TLS XMPP WebSocket bridge (start_xmpp_proxy / stop_xmpp_proxy), tagging commands with a per-client ownerId and cached document generation to prevent stale-page teardown races.

import type { ProxyAdapter } from '@fluux/sdk'

/**
 * Tauri proxy adapter for native TCP/TLS XMPP connections.
 *
 * Uses the Rust-side `start_xmpp_proxy` / `stop_xmpp_proxy` commands
 * to bridge between a local WebSocket (used by xmpp.js) and a remote
 * TCP/TLS connection to the XMPP server.
 *
 * Each client owns one proxy, reused across its reconnects.
 * DNS/SRV resolution happens per WebSocket connection in Rust.
 */
export interface TauriProxyAdapter extends ProxyAdapter {
  readonly ownerId: string
}

let documentGeneration: Promise<number> | undefined
let proxyCommandOpId = 0

// @scope app.accounts.native_proxy
// @hash sha256:344a2c3b9fa42ac3
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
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
    async startProxy(server) {
      const { url } = await invokeForOwner<{ url: string }>('start_xmpp_proxy', { server })
      return { url }
    },
    stopProxy() {
      return invokeForOwner<void>('stop_xmpp_proxy')
    },
  }
}

export const tauriProxyAdapter = createTauriProxyAdapter()

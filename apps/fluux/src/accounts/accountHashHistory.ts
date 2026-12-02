// @scope.file app.accounts.account_hash_history
// @hash sha256:d0a68bce5f599f7e
// @ref default app.accounts.registry sha256:8d7489e7becd7f74
// Synchronizes browser hash history and per-account sessionStorage routes across multi-account foreground switches.
// Tags history entries with the owning bare JID so popstate navigation activates the matching account or falls back to its saved route without cross-account path leaks.

import { useLayoutEffect } from 'react'
import { useLocation } from 'react-router'
import type { AccountRuntime, AccountRuntimeRegistry } from './AccountRuntimeRegistry'

const OWNER_KEY = 'fluuxAccount'
const ROUTE_KEY = 'xmpp-account-route:'
const DEFAULT_PATH = '/messages'

function routeFromHash(hash: string): string | undefined {
  const path = hash.slice(1)
  return /^\/(?![/\\])/.test(path) ? path : undefined
}

function savedRoute(runtime: AccountRuntime): string {
  const jid = runtime.account?.jid
  return (jid && routeFromHash(sessionStorage.getItem(`${ROUTE_KEY}${jid}`) ?? '')) || DEFAULT_PATH
}

function replaceRoute(path: string, jid: string | null): void {
  window.history.replaceState({ ...window.history.state, [OWNER_KEY]: jid }, '', `#${path}`)
}

export function installAccountHashHistory(registry: AccountRuntimeRegistry): () => void {
  const initial = registry.getSnapshot().active
  let foreground = initial
  let poppedPath: string | undefined
  const initialJid = initial.account?.jid ?? null
  const previousOwner: unknown = window.history.state?.[OWNER_KEY]
  const initialPath = previousOwner === undefined || previousOwner === initialJid
    ? routeFromHash(window.location.hash)
    : undefined
  if (initialJid && initialPath && initialPath !== '/') registry.navigate(initialJid, initialPath)
  if (!initialPath) {
    replaceRoute(savedRoute(initial), initialJid)
    window.dispatchEvent(new PopStateEvent('popstate', { state: window.history.state }))
  }

  const unsubscribe = registry.subscribeForeground((runtime) => {
    if (runtime === foreground) return
    foreground = runtime
    replaceRoute(poppedPath ?? savedRoute(runtime), runtime.account?.jid ?? null)
  })

  const onPop = (event: PopStateEvent) => {
    const owner: unknown = event.state?.[OWNER_KEY]
    const activeJid = foreground.account?.jid ?? null
    if (owner === undefined || owner === activeJid) return
    const path = routeFromHash(window.location.hash)
    if (typeof owner === 'string' && path) {
      poppedPath = path
      try {
        if (registry.navigate(owner, path)) return
      } finally {
        poppedPath = undefined
      }
    }
    replaceRoute(savedRoute(foreground), activeJid)
  }
  window.addEventListener('popstate', onPop, true)
  return () => {
    unsubscribe()
    window.removeEventListener('popstate', onPop, true)
  }
}

export function useAccountHashRoute(registry: AccountRuntimeRegistry, runtime: AccountRuntime): void {
  const { pathname, search, hash } = useLocation()
  const jid = runtime.account?.jid ?? null
  useLayoutEffect(() => {
    if (registry.getSnapshot().active !== runtime) return
    const path = `${pathname}${search}${hash}`
    if (path !== routeFromHash(window.location.hash)) return
    window.history.replaceState({ ...window.history.state, [OWNER_KEY]: jid }, '')
    if (jid) sessionStorage.setItem(`${ROUTE_KEY}${jid}`, `#${path}`)
  }, [hash, jid, pathname, registry, runtime, search])
}

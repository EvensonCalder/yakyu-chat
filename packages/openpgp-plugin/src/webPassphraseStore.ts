// @scope.file openpgp.unlock_lease
// @hash sha256:b5f56ed110305946
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @implements spec.openpgp_unlock sha256:184d69f9b5ca3872
// Maintain separate, independently expiring in-memory unlock leases per account.

export const WEB_UNLOCK_DURATION_MS = 24 * 60 * 60 * 1000

export interface WebUnlockLease {
  passphrase: string
  expiresAt: number | null
}

export type WebUnlockPolicy = 'day' | 'session' | 'trusted'

interface LiveWebUnlockLease extends WebUnlockLease {
  remembered: boolean
}

function createSession() {
  let lease: LiveWebUnlockLease | null = null
  let timer: ReturnType<typeof setTimeout> | undefined
  const listeners = new Set<() => void>()
  const notify = () => {
    for (const listener of listeners) listener()
  }
  const activeLease = () => lease && (lease.expiresAt === null || lease.expiresAt > Date.now()) ? lease : null
  const clear = () => {
    clearTimeout(timer)
    if (!lease) return
    lease = null
    notify()
  }
  const expire = () => {
    clearTimeout(timer)
    if (!lease || lease.expiresAt === null) return
    const remaining = lease.expiresAt - Date.now()
    if (remaining <= 0) clear()
    else timer = setTimeout(expire, Math.min(remaining, WEB_UNLOCK_DURATION_MS))
  }
  return {
    get: activeLease,
    clear,
    set(passphrase: string, expiresAt: number | null = Date.now() + WEB_UNLOCK_DURATION_MS) {
      clearTimeout(timer)
      if (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now())) {
        clear()
        return null
      }
      lease = { passphrase, expiresAt, remembered: false }
      const current = lease
      expire()
      notify()
      return current
    },
    updatePolicy(expected: LiveWebUnlockLease, expiresAt: number | null, remembered: boolean): boolean {
      if (activeLease() !== expected || (expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= Date.now()))) return false
      expected.expiresAt = expiresAt
      expected.remembered = remembered
      expire()
      notify()
      return true
    },
    subscribe(listener: () => void) {
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
    expire,
  }
}

const defaultSession = createSession()
const accountSessions = new Map<string, ReturnType<typeof createSession>>()

export function webPassphraseSession(accountJid?: string | null) {
  if (!accountJid) return defaultSession
  const existing = accountSessions.get(accountJid)
  if (existing) return existing
  const session = createSession()
  accountSessions.set(accountJid, session)
  return session
}

export function setSessionPassphrase(passphrase: string): void {
  defaultSession.set(passphrase)
}

export function getSessionPassphrase(): string | null {
  return defaultSession.get()?.passphrase ?? null
}

export function clearSessionPassphrase(): void {
  defaultSession.clear()
}

export function isKeyLocked(accountJid?: string | null): boolean {
  return webPassphraseSession(accountJid).get() === null
}

export function subscribeKeyLockState(listener: () => void): () => void {
  return defaultSession.subscribe(listener)
}

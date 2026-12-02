// @scope.file app.accounts.tab_claims
// @hash sha256:91c16a434674daaf
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref default sdk.utils.uuid sha256:b50b6d8792ea2067
// Claims, contention and takeovers act on one bare JID at a time.

import { generateUUID } from '@fluux/sdk'

const CLAIM_TIMEOUT_MS = 500
type ClaimMessage =
  | { type: 'CLAIM' | 'ALIVE' | 'RELEASE'; tabId: string; jid: string }
  | { type: 'TAKEOVER'; tabId: string; jid: string; targetTabId: string }

interface PendingClaim {
  resolve: (owned: boolean) => void
  timer: ReturnType<typeof setTimeout>
  onTakenOver: () => void
}

export class AccountTabClaims {
  private readonly tabId = generateUUID()
  private readonly pending = new Map<string, PendingClaim>()
  private readonly owned = new Map<string, () => void>()
  private readonly blockers = new Map<string, string>()

  constructor(private readonly channel: BroadcastChannel) {
    channel.addEventListener('message', (event: MessageEvent<ClaimMessage>) => this.receive(event.data))
  }

  private send(message: Omit<Extract<ClaimMessage, { type: 'TAKEOVER' }>, 'tabId'> |
    { type: 'CLAIM' | 'ALIVE' | 'RELEASE'; jid: string }): void {
    this.channel.postMessage({ ...message, tabId: this.tabId })
  }

  private receive(message: ClaimMessage): void {
    if (!message || message.tabId === this.tabId) return
    const { jid } = message
    const pending = this.pending.get(jid)
    switch (message.type) {
      case 'CLAIM':
        if (this.owned.has(jid) || (pending && this.tabId < message.tabId)) this.send({ type: 'ALIVE', jid })
        break
      case 'ALIVE':
        if (!pending) break
        this.blockers.set(jid, message.tabId)
        this.finish(jid, false)
        break
      case 'TAKEOVER': {
        if (message.targetTabId !== this.tabId) break
        const onTakenOver = this.owned.get(jid)
        this.release(jid)
        onTakenOver?.()
        break
      }
      case 'RELEASE':
        if (this.blockers.get(jid) === message.tabId) this.blockers.delete(jid)
        break
    }
  }

  private finish(jid: string, success: boolean): void {
    const pending = this.pending.get(jid)
    if (!pending) return
    clearTimeout(pending.timer)
    this.pending.delete(jid)
    if (success) {
      this.blockers.delete(jid)
      this.owned.set(jid, pending.onTakenOver)
    }
    pending.resolve(success)
  }

  claim(jid: string, onTakenOver: () => void): Promise<boolean> {
    if (this.owned.has(jid)) return Promise.resolve(true)
    if (this.pending.has(jid)) return Promise.resolve(false)
    return new Promise((resolve) => {
      const timer = setTimeout(() => this.finish(jid, true), CLAIM_TIMEOUT_MS)
      this.pending.set(jid, { resolve, timer, onTakenOver })
      this.send({ type: 'CLAIM', jid })
    })
  }

  requestTakeover(jid: string): void {
    const targetTabId = this.blockers.get(jid)
    if (targetTabId) this.send({ type: 'TAKEOVER', jid, targetTabId })
  }

  release(jid: string): void {
    this.finish(jid, false)
    this.blockers.delete(jid)
    if (this.owned.delete(jid)) this.send({ type: 'RELEASE', jid })
  }
}

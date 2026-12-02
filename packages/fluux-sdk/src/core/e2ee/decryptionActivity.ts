// @scope.file sdk.core.e2ee.decryption_activity
// @hash sha256:01741dc0078e86f6
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Track transient in-flight message decryption attempts scoped to the active account storage generation so UI surfaces can show decryption progress without persisting transient state. Cleans up deterministically when an attempt finishes or times out and ignores stale scopes.

import type { BaseMessage } from '../types/message-base'
import { captureStorageScope } from '../../utils/storageScope'

// Activity belongs to one bounded attempt, not to persisted message content.
const attempts = new Set<{
  peer: string
  from: string
  id: string
  payload: string
  scope: ReturnType<typeof captureStorageScope>
}>()
const listeners = new Set<() => void>()
const notify = () => { for (const listener of listeners) listener() }

export function subscribeDecryptionActivity(listener: () => void): () => void {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}

export function isMessageDecrypting(peer: string, message?: Pick<BaseMessage, 'id' | 'from' | 'encryptedPayload'>, jid = captureStorageScope().jid): boolean {
  if (!message?.encryptedPayload) return false
  return [...attempts].some(attempt => attempt.scope.isCurrent() && attempt.scope.jid === jid && attempt.peer === peer &&
    attempt.from === message.from && attempt.id === message.id && attempt.payload === message.encryptedPayload)
}

/** Called only after a plugin claims the message, and ended even on timeout. */
export function beginDecryptionActivity(peer: string, message: Pick<BaseMessage, 'id' | 'from' | 'encryptedPayload'>, scope = captureStorageScope()): () => void {
  if (!message.encryptedPayload) return () => {}
  const attempt = { peer, id: message.id, from: message.from, payload: message.encryptedPayload, scope }
  attempts.add(attempt)
  notify()
  return () => { if (attempts.delete(attempt)) notify() }
}

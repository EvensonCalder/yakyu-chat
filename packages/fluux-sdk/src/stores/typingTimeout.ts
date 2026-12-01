/**
 * Typing indicator timeout management
 *
 * XEP-0085 chat states can get stuck if the "paused" notification is lost.
 * This module provides auto-timeout functionality to clear stale typing indicators.
 */

// Default timeout: 30 seconds (reasonable for missed paused notifications)
export const TYPING_TIMEOUT_MS = 30_000

function makeKey(contextId: string, userId: string): string {
  return JSON.stringify([contextId, userId])
}

/**
 * Creates typing timeouts owned by one store instance.
 */
export function createTypingTimeouts() {
  const typingTimers = new Map<string, ReturnType<typeof setTimeout>>()

  /**
   * Sets or resets a typing timeout. When the timeout fires, clearCallback is invoked.
   * Call this when receiving a "composing" chat state.
   *
   * @param contextId - Conversation ID (1:1) or room JID (MUC)
   * @param userId - JID (1:1) or nickname (MUC)
   * @param clearCallback - Function to call when timeout expires (should clear typing state)
   */
  function setTypingTimeout(
    contextId: string,
    userId: string,
    clearCallback: () => void
  ): void {
    const key = makeKey(contextId, userId)
    clearTimeout(typingTimers.get(key))

    const timer = setTimeout(() => {
      typingTimers.delete(key)
      clearCallback()
    }, TYPING_TIMEOUT_MS)

    typingTimers.set(key, timer)
  }

  /**
   * Clears a typing timeout. Call this when receiving "paused", "active", etc.
   * or when user sends a message.
   *
   * @param contextId - Conversation ID (1:1) or room JID (MUC)
   * @param userId - JID (1:1) or nickname (MUC)
   */
  function clearTypingTimeout(contextId: string, userId: string): void {
    const key = makeKey(contextId, userId)
    clearTimeout(typingTimers.get(key))
    typingTimers.delete(key)
  }

  /**
   * Clears the owning store's typing timeouts. Call this on disconnect/reset.
   */
  function clearAllTypingTimeouts(): void {
    for (const timer of typingTimers.values()) {
      clearTimeout(timer)
    }
    typingTimers.clear()
  }

  return { setTypingTimeout, clearTypingTimeout, clearAllTypingTimeouts }
}

export const { setTypingTimeout, clearTypingTimeout, clearAllTypingTimeouts } = createTypingTimeouts()

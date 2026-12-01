import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  setTypingTimeout,
  clearTypingTimeout,
  clearAllTypingTimeouts,
  createTypingTimeouts,
  TYPING_TIMEOUT_MS,
} from './typingTimeout'

describe('typingTimeout', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    clearAllTypingTimeouts()
    vi.useRealTimers()
  })

  describe('setTypingTimeout', () => {
    it('should call clearCallback after timeout expires', () => {
      const callback = vi.fn()
      setTypingTimeout('conv1', 'user@example.com', callback)

      expect(callback).not.toHaveBeenCalled()

      // Advance time just before timeout
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS - 1)
      expect(callback).not.toHaveBeenCalled()

      // Advance past timeout
      vi.advanceTimersByTime(2)
      expect(callback).toHaveBeenCalledTimes(1)
    })

    it('should reset timeout when called again for same user', () => {
      const callback = vi.fn()
      setTypingTimeout('conv1', 'user@example.com', callback)

      // Advance halfway
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS / 2)
      expect(callback).not.toHaveBeenCalled()

      // Reset timeout (user still typing)
      setTypingTimeout('conv1', 'user@example.com', callback)

      // Original timeout would have fired, but shouldn't since it was reset
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS / 2 + 1)
      expect(callback).not.toHaveBeenCalled()

      // New timeout should fire after full duration from reset
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS / 2)
      expect(callback).toHaveBeenCalledTimes(1)
    })

    it('should handle multiple users independently', () => {
      const callback1 = vi.fn()
      const callback2 = vi.fn()

      setTypingTimeout('conv1', 'user1@example.com', callback1)
      vi.advanceTimersByTime(10000)
      setTypingTimeout('conv1', 'user2@example.com', callback2)

      // First user's timeout fires
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS - 10000)
      expect(callback1).toHaveBeenCalledTimes(1)
      expect(callback2).not.toHaveBeenCalled()

      // Second user's timeout fires
      vi.advanceTimersByTime(10000)
      expect(callback2).toHaveBeenCalledTimes(1)
    })

    it('should handle different conversations independently', () => {
      const callback1 = vi.fn()
      const callback2 = vi.fn()

      setTypingTimeout('conv1', 'user@example.com', callback1)
      setTypingTimeout('conv2', 'user@example.com', callback2)

      vi.advanceTimersByTime(TYPING_TIMEOUT_MS + 1)

      expect(callback1).toHaveBeenCalledTimes(1)
      expect(callback2).toHaveBeenCalledTimes(1)
    })
  })

  describe('clearTypingTimeout', () => {
    it('should cancel timeout before it fires', () => {
      const callback = vi.fn()
      setTypingTimeout('conv1', 'user@example.com', callback)

      vi.advanceTimersByTime(TYPING_TIMEOUT_MS / 2)
      clearTypingTimeout('conv1', 'user@example.com')

      vi.advanceTimersByTime(TYPING_TIMEOUT_MS)
      expect(callback).not.toHaveBeenCalled()
    })

    it('should handle clearing non-existent timeout gracefully', () => {
      // Should not throw
      expect(() => {
        clearTypingTimeout('conv1', 'nonexistent@example.com')
      }).not.toThrow()
    })
  })

  describe('clearAllTypingTimeouts', () => {
    it('should cancel all pending timeouts', () => {
      const callback1 = vi.fn()
      const callback2 = vi.fn()
      const callback3 = vi.fn()

      setTypingTimeout('conv1', 'user1@example.com', callback1)
      setTypingTimeout('conv1', 'user2@example.com', callback2)
      setTypingTimeout('conv2', 'user1@example.com', callback3)

      clearAllTypingTimeouts()

      vi.advanceTimersByTime(TYPING_TIMEOUT_MS + 1)

      expect(callback1).not.toHaveBeenCalled()
      expect(callback2).not.toHaveBeenCalled()
      expect(callback3).not.toHaveBeenCalled()
    })
  })

  describe('createTypingTimeouts', () => {
    it('should expire identical keys independently across stores', () => {
      const firstStore = createTypingTimeouts()
      const secondStore = createTypingTimeouts()
      const firstCallback = vi.fn()
      const secondCallback = vi.fn()

      firstStore.setTypingTimeout('conv1', 'user@example.com', firstCallback)
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS / 2)
      secondStore.setTypingTimeout('conv1', 'user@example.com', secondCallback)
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS / 2)

      expect(firstCallback).toHaveBeenCalledTimes(1)
      expect(secondCallback).not.toHaveBeenCalled()

      vi.advanceTimersByTime(TYPING_TIMEOUT_MS / 2)
      expect(secondCallback).toHaveBeenCalledTimes(1)
    })

    it('should clear an identical key only in the owning store', () => {
      const firstStore = createTypingTimeouts()
      const secondStore = createTypingTimeouts()
      const firstCallback = vi.fn()
      const secondCallback = vi.fn()

      firstStore.setTypingTimeout('conv1', 'user@example.com', firstCallback)
      secondStore.setTypingTimeout('conv1', 'user@example.com', secondCallback)
      firstStore.clearTypingTimeout('conv1', 'user@example.com')
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS)

      expect(firstCallback).not.toHaveBeenCalled()
      expect(secondCallback).toHaveBeenCalledTimes(1)
    })

    it('should bulk-clear only the owning store and allow new timers', () => {
      const firstStore = createTypingTimeouts()
      const secondStore = createTypingTimeouts()
      const clearedCallback = vi.fn()
      const restartedCallback = vi.fn()
      const secondCallback = vi.fn()
      const sharedCallback = vi.fn()

      firstStore.setTypingTimeout('conv1', 'user@example.com', clearedCallback)
      firstStore.setTypingTimeout('conv2', 'user@example.com', clearedCallback)
      secondStore.setTypingTimeout('conv1', 'user@example.com', secondCallback)
      setTypingTimeout('conv1', 'user@example.com', sharedCallback)

      firstStore.clearAllTypingTimeouts()
      firstStore.setTypingTimeout('conv1', 'user@example.com', restartedCallback)
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS)

      expect(clearedCallback).not.toHaveBeenCalled()
      expect(restartedCallback).toHaveBeenCalledTimes(1)
      expect(secondCallback).toHaveBeenCalledTimes(1)
      expect(sharedCallback).toHaveBeenCalledTimes(1)
    })

    it('should distinguish identifier pairs containing colons', () => {
      const timeouts = createTypingTimeouts()
      const firstCallback = vi.fn()
      const secondCallback = vi.fn()

      timeouts.setTypingTimeout('room@example.com', 'team:alice', firstCallback)
      timeouts.setTypingTimeout('room@example.com:team', 'alice', secondCallback)
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS)

      expect(firstCallback).toHaveBeenCalledTimes(1)
      expect(secondCallback).toHaveBeenCalledTimes(1)
    })

    it('should allow clearing a timer scheduled by an expiry callback', () => {
      const timeouts = createTypingTimeouts()
      const nextCallback = vi.fn()

      timeouts.setTypingTimeout('conv1', 'user@example.com', () => {
        timeouts.setTypingTimeout('conv1', 'user@example.com', nextCallback)
      })
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS)
      expect(vi.getTimerCount()).toBe(1)

      timeouts.clearAllTypingTimeouts()
      vi.advanceTimersByTime(TYPING_TIMEOUT_MS)

      expect(nextCallback).not.toHaveBeenCalled()
    })
  })

  describe('TYPING_TIMEOUT_MS constant', () => {
    it('should be 30 seconds', () => {
      expect(TYPING_TIMEOUT_MS).toBe(30_000)
    })
  })
})

// @scope.file app.components.composer.use_typing_notifications
// @hash sha256:c6b7458fcba6f9c8
// @ref default sdk.stores.connection_store sha256:178d72392c9f5316
// @ref default sdk.utils.storage_scope sha256:c427c4508b0b188c
// Manages XEP-0085 typing state transitions per conversation burst: sends one composing state per burst, closes it with paused on inactivity, empty text, or conversation/recipient change, and preserves newer input after a delayed send.
import { useCallback, useLayoutEffect, useRef } from 'react'
import { getStorageScopeJid, type ConnectionStatus } from '@fluux/sdk'
import { connectionStore } from '@fluux/sdk/stores'

export type TypingStateWriter = (state: 'composing' | 'paused') => Promise<boolean>

const PAUSE_AFTER_MS = 5000

type Burst = {
  write: TypingStateWriter
  composingWritten: Promise<boolean>
  lastEdit: number
  deadline: number
  timer: ReturnType<typeof setTimeout>
}

export function useTypingNotifications(
  conversationId: string | undefined,
  connectionStatus: ConnectionStatus,
  send: TypingStateWriter | undefined,
) {
  const burst = useRef<Burst | null>(null)
  const owner = useRef(0)
  const edit = useRef(0)

  const endBurst = useCallback((pause: boolean) => {
    const current = burst.current
    if (!current) return
    burst.current = null
    clearTimeout(current.timer)
    if (pause) {
      void current.composingWritten.then(written => {
        if (written) return current.write('paused')
      })
    }
  }, [])

  // A reused editor must end the old route with its original writer, not the next route's.
  useLayoutEffect(() => () => {
    owner.current++
    endBurst(true)
  }, [conversationId, endBurst])

  useLayoutEffect(() => {
    if (connectionStatus !== 'online') {
      owner.current++
      endBurst(false)
    }
  }, [connectionStatus, endBurst])

  function startBurst(write: TypingStateWriter, lastEdit: number, deadline: number) {
    const current: Burst = {
      write,
      composingWritten: write('composing'),
      lastEdit,
      deadline,
      timer: setTimeout(() => endBurst(true), Math.max(0, deadline - performance.now())),
    }
    burst.current = current
    // Reserve one in-flight write while transport acceptance is pending. A skipped write is not a state.
    void current.composingWritten.then(written => {
      if (!written && burst.current === current) endBurst(false)
    })
  }

  function edited(text: string) {
    if (!send || connectionStore.getState().status !== 'online') return
    if (!text.trim()) {
      endBurst(true)
      return
    }
    const lastEdit = ++edit.current
    const deadline = performance.now() + PAUSE_AFTER_MS
    const current = burst.current
    if (current) {
      clearTimeout(current.timer)
      current.lastEdit = lastEdit
      current.deadline = deadline
      current.timer = setTimeout(() => endBurst(true), PAUSE_AFTER_MS)
      return
    }
    const account = getStorageScopeJid()
    startBurst(async state => {
      if (connectionStore.getState().status !== 'online' || getStorageScopeJid() !== account) return false
      try {
        return await send(state)
      } catch {
        // The editor does not retry failed hints: they can be stale by the next edit.
        return false
      }
    }, lastEdit, deadline)
  }

  function onContentSent() {
    const submittedOwner = owner.current
    const submittedEdit = edit.current
    return () => {
      if (owner.current !== submittedOwner) return
      const current = burst.current
      endBurst(false)
      // Content carried active. Only later, still-live input can re-enter composing after it.
      if (current && current.lastEdit > submittedEdit && current.deadline > performance.now()) {
        startBurst(current.write, current.lastEdit, current.deadline)
      }
    }
  }

  return { edited, onContentSent }
}

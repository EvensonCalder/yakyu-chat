// @scope.file app.components.conversation.use_arrival_jump
// @hash sha256:138d06d328269677
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.components.conversation.message_row_identity sha256:92b97ff24ddfe858
// @ref default app.stores.arrival_jump_store sha256:121e7f5889b144e1
// @ref default sdk.messages.identity sha256:73f8b6573882476f
// Resolves and executes pending arrival jumps for the active conversation, targeting the new-message divider or the first incoming message after the read pointer. Coordinates with arrivalJumpStore, catch-up state, and recent user input so manual reading is respected.

import { useEffect, useMemo } from 'react'
import { findMessageRowIndex, type MessageRowRef } from '@fluux/sdk'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { decideArrivalJump, useArrivalJumpStore } from '@/stores/arrivalJumpStore'
import { messageRowId } from './messageRowIdentity'

type Row = Parameters<typeof messageRowId>[0] & { isOutgoing?: boolean }

/**
 * The row an arrival jump lands on: the new-message divider when there is one,
 * otherwise the first incoming message after the read pointer. The divider is
 * only placed for a message that arrives while the window is hidden; one that
 * arrives while the conversation is open above the live edge has none.
 */
export function arrivalTargetRowId(
  messages: readonly Row[],
  firstNewRowId: string | undefined,
  readPointerRow: MessageRowRef | null | undefined,
): string | undefined {
  if (firstNewRowId) return firstNewRowId
  if (!readPointerRow) return undefined
  const pointerIndex = findMessageRowIndex(messages as Parameters<typeof findMessageRowIndex>[0], readPointerRow)
  if (pointerIndex === -1) return undefined
  const next = messages.slice(pointerIndex + 1).find((message) => !message.isOutgoing)
  return next ? messageRowId(next) : undefined
}

/**
 * Carries out a pending arrival jump for the displayed conversation. See
 * {@link useArrivalJumpStore}.
 */
export function useArrivalJump({
  conversationId,
  messages,
  firstNewRowId,
  readPointerRow,
  isCatchingUp,
  lastUserInputAt,
  scrollToMarker,
  requestMessageTarget,
  enabled,
}: {
  conversationId: string
  messages: readonly Row[]
  firstNewRowId: string | undefined
  readPointerRow: MessageRowRef | null | undefined
  isCatchingUp: boolean
  lastUserInputAt: () => number
  scrollToMarker: () => void
  requestMessageTarget: (rowId: string) => void
  enabled: boolean
}): void {
  const jump = useArrivalJumpStore((s) => s.jump)
  const accountId = useAccountRuntime()?.runtime.jid
  const pending = enabled && jump?.conversationId === conversationId && jump.accountId === accountId
  const targetRowId = useMemo(
    () => (pending ? arrivalTargetRowId(messages, firstNewRowId, readPointerRow) : undefined),
    [pending, messages, firstNewRowId, readPointerRow],
  )

  useEffect(() => {
    if (!pending || !jump) return
    const verdict = decideArrivalJump({
      jump,
      conversationId,
      accountId,
      targetRowId,
      isCatchingUp,
      lastUserInputAt: lastUserInputAt(),
    })
    if (verdict === null || verdict === 'wait') return
    useArrivalJumpStore.getState().clear(jump)
    if (verdict !== 'jump' || !targetRowId) return
    if (targetRowId === firstNewRowId) scrollToMarker()
    else requestMessageTarget(targetRowId)
  }, [pending, jump, conversationId, accountId, targetRowId, firstNewRowId, isCatchingUp, lastUserInputAt, scrollToMarker, requestMessageTarget])
}

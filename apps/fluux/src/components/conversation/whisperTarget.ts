// @scope.file app.components.conversation.whisper_target
// @hash sha256:d4fe336be4f840f5
// @ref default app.components.conversation.message_grouping sha256:4aa81d04946cabfd
// Manages MUC private whisper targets (XEP-0045 §7.5) bound to both nickname and entry-time XEP-0421 occupant-id so recycled nicks cannot misaddress private messages. Unifies counterpart-presence checks, send-time guards, and chat-state routing across composer and reply surfaces.

import { whisperCounterpartPresent } from './messageGrouping'

/**
 * Composer whisper target (XEP-0045 §7.5). Holds the counterpart's nick plus the
 * stable occupant-id (XEP-0421) captured the moment whisper mode is entered.
 * The occupant-id lets presence checks re-bind to the same *person* — surviving
 * nick changes and refusing a nick that a different occupant later recycled —
 * so the typed private text can never be mis-addressed. Absent in rooms without
 * occupant-id support, where checks fall back to the nick.
 */
export interface WhisperTarget {
  nick: string
  occupantId?: string
}

/**
 * Capture a {@link WhisperTarget} for `nick` from the live occupant list,
 * resolving the occupant-id once at entry time. Existing whisper-entry call
 * sites pass only a nick; the occupant-id is filled in here.
 */
export function resolveWhisperTarget(
  nick: string,
  occupants: ReadonlyMap<string, { occupantId?: string }>,
): WhisperTarget {
  return { nick, occupantId: occupants.get(nick)?.occupantId }
}

/**
 * Whether the whisper counterpart is still in the room — occupant-id aware with
 * a nick fallback. Shares {@link whisperCounterpartPresent} so the reply-gate,
 * the composer Send-disable, and the send-time backstop all agree.
 */
export function whisperTargetPresent(
  target: WhisperTarget,
  occupants: ReadonlyMap<string, { occupantId?: string }>,
): boolean {
  return whisperCounterpartPresent(
    { whisperWith: target.nick, whisperWithOccupantId: target.occupantId },
    occupants,
  )
}

/**
 * Outcome of the send-time whisper guard. `empty` is a silent no-op (no text
 * or attachment); `counterpart-gone` should surface a toast and preserve the draft.
 */
export type WhisperSendDecision =
  | { ok: true; nick: string; body: string }
  | { ok: false; reason: 'empty' | 'counterpart-gone'; nick: string }

/**
 * Decide whether a whisper may be sent right now. Pure backstop for the RoomView
 * send handler: refuses input without text or an attachment and resolves the
 * captured occupant-id to its current nick. Without occupant-id support, it
 * checks only the captured nick. Callers must use the live occupant list after
 * confirmation or upload so a recycled nick cannot redirect an identity-bound send.
 */
export function decideWhisperSend(
  target: WhisperTarget,
  rawText: string,
  occupants: ReadonlyMap<string, { occupantId?: string }>,
  hasAttachment = false,
): WhisperSendDecision {
  const body = rawText.trim()
  if (!body && !hasAttachment) return { ok: false, reason: 'empty', nick: target.nick }
  const nick = target.occupantId
    ? Array.from(occupants).find(([, occupant]) => occupant.occupantId === target.occupantId)?.[0]
    : occupants.has(target.nick) ? target.nick : undefined
  if (nick === undefined) {
    return { ok: false, reason: 'counterpart-gone', nick: target.nick }
  }
  return { ok: true, nick, body }
}

/**
 * Where a composer chat-state (typing indicator) should go. While a whisper is
 * being composed it must be addressed privately to the target (XEP-0045 §7.5),
 * never broadcast to the room. `none` suppresses the state entirely.
 */
export type ChatStateRoute =
  | { target: 'whisper'; nick: string }
  | { target: 'room' }
  | { target: 'none' }

export function decideChatStateRoute(
  whisperTarget: WhisperTarget | null,
  shouldSendTypingNotifications: boolean,
): ChatStateRoute {
  if (!shouldSendTypingNotifications) return { target: 'none' }
  return whisperTarget ? { target: 'whisper', nick: whisperTarget.nick } : { target: 'room' }
}

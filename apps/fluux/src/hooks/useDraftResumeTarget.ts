// @scope.file app.hooks.use_draft_resume_target
// @hash sha256:33d1063977d615ae
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Registers an active edit or whisper buffer as a resumable draft target and validates confirmation requests (canResumeDraftRequest) before restoring an ordinary draft.
// Ties requests to account, conversation/room membership, and buffer object identity so stale confirmations never overwrite another buffer.
import { useLayoutEffect, useRef } from 'react'
import { getBareJid, type useSDKStores } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'

export interface DraftResumeTarget {
  kind: 'chat' | 'room'
  id: string
  mode: 'edit' | 'whisper'
  hasAttachment?: boolean
  account: string | null
  resume: () => boolean
}

export type RegisterDraftResume = (target: DraftResumeTarget) => () => void

export function useDraftResumeTarget(
  register: RegisterDraftResume | undefined,
  kind: DraftResumeTarget['kind'],
  id: string,
  mode: DraftResumeTarget['mode'] | null,
  buffer: object | null,
  resume: () => boolean,
  hasAttachment = false,
): void {
  const latestResume = useRef(resume)
  latestResume.current = resume
  const account = useConnectionStore(state => state.jid ? getBareJid(state.jid) : null)
  // A different edited message or private recipient invalidates an open confirmation.
  useLayoutEffect(() => {
    if (!register || !mode || !buffer) return
    return register({ kind, id, mode, account, hasAttachment, resume: () => latestResume.current() })
  }, [register, kind, id, mode, buffer, account, hasAttachment])
}

export function canResumeDraftRequest(
  request: DraftResumeTarget,
  current: DraftResumeTarget | null,
  { chat, room, connection }: Pick<ReturnType<typeof useSDKStores>, 'chat' | 'room' | 'connection'>,
): boolean {
  // A confirmation can outlive its owner or draft; it must never discard another buffer.
  const jid = connection.getState().jid
  if (request !== current || request.account !== (jid ? getBareJid(jid) : null)) return false
  if (request.kind === 'chat') {
    const state = chat.getState()
    return state.activeConversationId === request.id
      && state.conversations.get(request.id)?.type === 'chat'
      && !state.isArchived(request.id) && !!state.getDraft(request.id).trim()
  }
  const state = room.getState()
  return state.activeRoomJid === request.id && !!state.getRoom(request.id)?.joined
    && state.ordinaryDrafts.has(request.id) && !!state.getDraft(request.id).trim()
}

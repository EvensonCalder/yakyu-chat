// @scope.file app.hooks.use_saved_opener
// @hash sha256:1ceb944ae984ffa6
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default app.hooks.use_room_message_link sha256:d3d5ae5ca3ec859f
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.messages.room_authority sha256:24f2bb357b1444bb
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.provider.xmppprovider sha256:e179b82ec71b6f9a
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// @ref default sdk.utils.saved_latest_copy sha256:2fbf4d7cffde4e3d
// @ref default sdk.utils.saved_message_builder sha256:7f077b587e708f24
// @ref default sdk.utils.saved_message_keys sha256:455679804e12917e
// Coordinates opening a saved chat or groupchat message in its source conversation above the Saved list/pane so pending joins and per-entry failure states survive view transitions. Aborts superseded or cross-account opens via AbortController, resolves missing room stanza IDs via local cache or bounded MAM context fetch after joining, and delegates room navigation to useRoomMessageLink.

import { useCallback, useLayoutEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  buildSavedMessage, findLatestCopy, getBareJid, getLocalPart, messageRowRef, sameSavedMessage, useSDKStores, useXMPPContext,
  type RoomMessage, type SavedMessage,
} from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import { useNavigateToTarget } from './useNavigateToTarget'
import { useRoomMessageLink } from './useRoomMessageLink'
import { useToastStore } from '@/stores/toastStore'

/** What a failed open says about an entry: the message is gone, or the lookup failed. */
export type SavedOpenProblem = 'absent' | 'failed'

/**
 * Opens a saved message in its conversation. It lives above the Saved list and the
 * Saved pane (in ChatLayout), not in either: opening a room can leave the list (and a room join it waits for) behind,
 * and the failure shown on the entry must still be there when the list returns.
 */
const JOIN_WAIT_MS = 30_000

/** A room the list no longer holds (its history may still be cached) is added again, as a room link does, so it can be shown and joined. */
function registerRoom(roomStore: ReturnType<typeof useSDKStores>['room'], roomJid: string, account: string): void {
  const rooms = roomStore.getState()
  if (rooms.rooms.get(roomJid)) return
  rooms.addRoom({ jid: roomJid, name: getLocalPart(roomJid), nickname: getLocalPart(account),
    joined: false, isBookmarked: false, occupants: new Map(), unreadCount: 0, mentionsCount: 0, typingUsers: new Set<string>() })
}

/** Resolves true once the room is joined, false if `abandoned()` turns true or the wait times out. */
function waitForJoin(
  { room: roomStore, connection: connectionStore }: ReturnType<typeof useSDKStores>,
  roomJid: string,
  abandoned: () => boolean,
  signal: AbortSignal,
): Promise<boolean> {
  return new Promise((resolve) => {
    const finish = (value: boolean) => {
      clearTimeout(timer)
      unsubscribe()
      unsubscribeConnection()
      signal.removeEventListener('abort', abort)
      resolve(value)
    }
    const abort = () => finish(false)
    const check = () => {
      if (abandoned() || signal.aborted) finish(false)
      else if (roomStore.getState().rooms.get(roomJid)?.joined) finish(true)
    }
    const unsubscribe = roomStore.subscribe(check)
    const unsubscribeConnection = connectionStore.subscribe(check)
    const timer = setTimeout(() => finish(false), JOIN_WAIT_MS)
    signal.addEventListener('abort', abort, { once: true })
    check()
  })
}

export type SavedOpener = ReturnType<typeof useSavedOpener>

export function useSavedOpener() {
  const { t } = useTranslation()
  const { client } = useXMPPContext()
  const stores = useSDKStores()
  const { connection: connectionStore, room: roomStore } = stores
  const account = useConnectionStore(state => getBareJid(state.jid ?? ''))
  const { navigateToConversation, navigateToRoom } = useNavigateToTarget()
  const openRoomLink = useRoomMessageLink()
  const addToast = useToastStore((s) => s.addToast)
  const [problemState, setProblems] = useState<{ stores: typeof stores; account: string; entries: Record<string, SavedOpenProblem> }>()
  const latest = useRef({ client, navigateToConversation, navigateToRoom, openRoomLink, addToast, t })
  latest.current = { client, navigateToConversation, navigateToRoom, openRoomLink, addToast, t }

  const setProblem = useCallback((id: string, problem: SavedOpenProblem | undefined) => {
    setProblems((previous) => {
      const current = previous?.stores === stores && previous.account === account ? previous.entries : {}
      if (current[id] === problem) return previous
      const next = { ...current }
      if (problem) next[id] = problem
      else delete next[id]
      return { stores, account, entries: next }
    })
  }, [account, stores])

  // The newest open owns the result: an older one, or one from another account, never navigates.
  const request = useRef<AbortController | null>(null)
  useLayoutEffect(() => {
    const cancel = () => { request.current?.abort() }
    const unsubscribe = connectionStore.subscribe((state, previous) => {
      if (getBareJid(state.jid ?? '') !== getBareJid(previous.jid ?? '')) cancel()
    })
    return () => { unsubscribe(); cancel() }
  }, [connectionStore])

  const open = useCallback(async (entry: SavedMessage) => {
    const { client, navigateToConversation, navigateToRoom, openRoomLink, addToast, t } = latest.current
    const own = connectionStore.getState().jid ?? ''
    if (!account || getBareJid(own) !== account) return
    request.current?.abort()
    const mine = new AbortController()
    request.current = mine
    const stale = () => mine.signal.aborted || getBareJid(connectionStore.getState().jid ?? '') !== account
    setProblem(entry.id, undefined)
    const fail = (kind: 'absent' | 'unknown') => setProblem(entry.id, kind === 'absent' ? 'absent' : 'failed')
    const failWithToast = (kind: 'absent' | 'unknown') => {
      if (stale()) return
      fail(kind)
      addToast('error', kind === 'absent' ? t('chat.linkedMessageUnavailable') : t('chat.linkedMessageLoadFailed'))
    }
    try {
      if (entry.type === 'groupchat') {
        let stanzaId = entry.stanzaId
        if (!stanzaId) {
          // No archive id: the copy this device holds, else the archive around the time it was sent.
          const cached = await findLatestCopy(entry, own, account) as RoomMessage | undefined
          if (stale()) return
          if (cached?.stanzaId) stanzaId = cached.stanzaId
          else if (cached) { registerRoom(roomStore, entry.conversationJid, account); navigateToRoom(entry.conversationJid, messageRowRef(cached)); return }
          else if (entry.sentAt === undefined) { failWithToast('unknown'); return }
          else {
            // The room's archive can be asked only once the room is joined: bring it in the way a room link does.
            registerRoom(roomStore, entry.conversationJid, account)
            if (!roomStore.getState().rooms.get(entry.conversationJid)?.joined) {
              navigateToRoom(entry.conversationJid)
              if (!await waitForJoin(stores, entry.conversationJid, stale, mine.signal)) { failWithToast('unknown'); return }
            }
            if (stale()) return
            const { messages, complete } = await client.messages.fetchContextAround(entry.conversationJid, new Date(entry.sentAt).toISOString(), 50)
            if (stale()) return
            const hit = (messages as RoomMessage[]).find((m) => sameSavedMessage(buildSavedMessage(m, own, 0), entry))
            if (!hit) { failWithToast(complete ? 'absent' : 'unknown'); return }
            stanzaId = hit.stanzaId
            if (!stanzaId) { navigateToRoom(entry.conversationJid, messageRowRef(hit)); return }
          }
        }
        if (stale()) return
        openRoomLink({ roomJid: entry.conversationJid, stanzaId }, (kind) => { if (!stale()) fail(kind) }, () => !stale())
        return
      }
      const result = await client.messages.locateChatMessage(entry.conversationJid, {
        id: entry.messageId, stanzaId: entry.stanzaId, originId: entry.originId, sentAt: entry.sentAt, from: entry.from,
      })
      if (stale()) return
      if (result.kind === 'found') { navigateToConversation(entry.conversationJid, result.message.id); return }
      failWithToast(result.kind)
    } catch (error) {
      console.warn('Could not open saved message', error)
      failWithToast('unknown')
    }
  }, [stores, connectionStore, roomStore, account, setProblem])

  const problems = problemState?.stores === stores && problemState.account === account ? problemState.entries : {}
  return { problems, open }
}

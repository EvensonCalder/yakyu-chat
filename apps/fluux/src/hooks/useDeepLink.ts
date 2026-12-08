// @scope.file app.hooks.use_deep_link
// @hash sha256:b5c03a23a96e355f
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.hooks.use_conversation_draft sha256:34003d6bf99f4d25
// @ref default app.hooks.use_navigate_to_target sha256:f5e1364cb2dca0f6
// @ref default app.hooks.use_room_message_link sha256:d3d5ae5ca3ec859f
// @ref default app.utils.deep_link_router sha256:e0988055073b9c68
// @ref default app.utils.room_join_error sha256:060f3fb72bbef2f0
// @ref default app.utils.shortcut_conversation sha256:474513dfe82d79c4
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.messaging_utils sha256:308752f2816702c5
// @ref default sdk.hooks.use_chat_actions sha256:beda0c5bbfe34c23
// @ref default sdk.hooks.use_room_actions sha256:f869612ddfcb37f7
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// @ref default sdk.utils.room_message_link sha256:8bc1d1320e95c75d
// @ref default sdk.utils.xmpp_uri sha256:607bf97688581b73
// Registers the chat view's XMPP URI and app-shortcut navigation handler with deepLinkRouter, queuing and replaying links until the target account is online with roster and bookmarks ready.
// Guards against silently auto-joining unacknowledged non-anonymous public rooms and stages message body parameters as drafts rather than sending.
/**
 * Deep Link Handler for XMPP URIs
 *
 * Listens for xmpp: URI scheme events in Tauri and navigates
 * to the appropriate conversation or room.
 *
 * Uses React Router for navigation instead of callback handlers.
 */
import { useEffect, useLayoutEffect, useRef, useCallback, useMemo } from 'react'
import { useChatActions, useRoomActions, useSDKStores, type Conversation, parseXmppUri, parseRoomMessageLink, isMucJid, getBareJid, getLocalPart, boundedPlainText } from '@fluux/sdk'
import { addDraftText, type DraftOperations } from './useConversationDraft'
import { useModalStore } from '@/stores/modalStore'
import { useConnectionStore, useRosterStore, useRoomStore } from '@fluux/sdk/react'
import { useNavigateToTarget } from './useNavigateToTarget'
import { useTranslation } from 'react-i18next'
import { useToastStore } from '@/stores/toastStore'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { getRoomJoinErrorMessage } from '@/utils/roomJoinError'
import { useRoomMessageLink } from './useRoomMessageLink'
import { isRoomShortcutURL, isShortcutURL, resolveShortcutURL, shortcutURLAccount } from '@/utils/shortcutConversation'
import { deferDeepLink, ensureDeepLinkRouter, setNavigationHandler, takeQueuedDeepLinks } from '@/utils/deepLinkRouter'
import { useNavigate } from 'react-router'

/**
 * Whether the stores hold the live account's conversations: its roster has
 * loaded. A cold launch is online before that, while the roster is fetched.
 */
function rosterLoadedFor(liveJid: string | null, roster: { isLoaded: boolean; accountJid: string | null }): boolean {
  return !!liveJid && roster.isLoaded && roster.accountJid === liveJid.split('/')[0]
}

/** Longest text a link may put in a composer, as for forwarded copies. */
const MAX_LINK_BODY_CODE_POINTS = 4000

/**
 * Hook that listens for XMPP deep links and navigates accordingly.
 * Shared by in-chat clicks on every platform and native system-link events.
 * Uses React Router for URL-based navigation.
 */
export function useDeepLink() {
  const stores = useSDKStores()
  const accountView = useAccountRuntime()
  const { chat: chatStore, room: roomStore, connection: connectionStore, roster: rosterStore } = stores
  const navigate = useNavigate()
  const openRoomMessageLink = useRoomMessageLink()
  // Action-only hooks: this hook is always mounted, so it must not subscribe
  // to the roster, chats or rooms (a presence burst would re-render it).
  const { addConversation } = useChatActions()
  const { joinRoom, joinResult, getRoomInfo, isNonAnonymousRoomAcknowledged, domainHostsRooms } = useRoomActions()
  const { navigateToConversation, navigateToRoom, navigateToContactRequests } = useNavigateToTarget()
  const { t } = useTranslation()
  const addToast = useToastStore((s) => s.addToast)
  // Use focused selectors to only subscribe to jid and status
  const jid = useConnectionStore((s) => s.jid)
  const status = useConnectionStore((s) => s.status)
  const rosterReady = useRosterStore((s) => rosterLoadedFor(jid, s))
  const bookmarksLoaded = useRoomStore((s) => s.bookmarksLoaded)
  const account = getBareJid(jid ?? '')
  const roomServiceByDomain = useMemo(() => new Map<string, boolean>(), [stores, account])
  const session = useRef(0)
  useLayoutEffect(() => {
    const unsubscribe = connectionStore.subscribe((state, previous) => {
      if (getBareJid(state.jid ?? '') !== getBareJid(previous.jid ?? '')) session.current++
    })
    return () => { unsubscribe(); session.current++ }
  }, [connectionStore])
  const draftOperations = (store: typeof chatStore | typeof roomStore): DraftOperations => ({
    owner: store,
    getDraft: (id) => store.getState().getDraft(id),
    setDraft: (id, text) => store.getState().setDraft(id, text),
    clearDraft: (id) => store.getState().clearDraft(id),
  })

  /**
   * Whether an address is a room, from the first step that knows it: rooms
   * Fluux holds, then contacts and chats, then its server's own answer about
   * hosting rooms (once per server name), and only without an answer the
   * name guess.
   */
  const isRoomAddress = async (bareJid: string): Promise<boolean> => {
    if (roomStore.getState().rooms.has(bareJid)) return true
    if (rosterStore.getState().contacts.has(bareJid) || chatStore.getState().hasConversation(bareJid)) return false
    const domain = bareJid.slice(bareJid.indexOf('@') + 1)
    let hostsRooms = roomServiceByDomain.get(domain)
    if (hostsRooms === undefined) {
      const answer = await domainHostsRooms(domain).catch(() => null)
      if (answer === null) return isMucJid(bareJid)
      hostsRooms = answer
      roomServiceByDomain.set(domain, answer)
    }
    return hostsRooms
  }

  /** Show a room's view (with its Join button when not joined) without joining it. */
  const openRoomWithoutJoining = (roomJid: string) => {
    const rooms = roomStore.getState()
    if (!rooms.rooms.has(roomJid)) {
      rooms.addRoom({ jid: roomJid, name: getLocalPart(roomJid), nickname: getLocalPart(account) || 'guest',
        joined: false, isBookmarked: false, occupants: new Map(), unreadCount: 0, mentionsCount: 0, typingUsers: new Set() })
    }
    navigateToRoom(roomJid)
  }

  // Handle an XMPP URI
  const handleXmppUri = async (uri: string) => {
    const live = connectionStore.getState()
    const liveAccount = getBareJid(live.jid ?? '')
    if (liveAccount !== account) return
    const capturedSession = session.current
    const current = () => session.current === capturedSession
      && getBareJid(connectionStore.getState().jid ?? '') === liveAccount
      && connectionStore.getState().status === 'online'
      && (!accountView || accountView.registry.getSnapshot().active === accountView.runtime)
    const defer = () => deferDeepLink(uri, account ? { stores, jid: account } : undefined)
    if (isShortcutURL(uri)) {
      const owner = shortcutURLAccount(uri)
      if (owner && accountView && owner !== accountView.runtime.account?.jid) {
        const { registry } = accountView
        const target = registry.getSnapshot().accounts.find(runtime => runtime.account?.jid === owner)
        if (target && registry.select(owner)) {
          deferDeepLink(uri, { stores: target.client.sdkStores, jid: owner })
          return
        }
      }
      // A shortcut is checked against the live account's conversations, so it
      // waits for that account's roster, and a room's for the bookmarks, which
      // a cold launch loads after the roster (replayed below once loaded).
      if (live.status !== 'online' || !rosterLoadedFor(liveAccount, rosterStore.getState())
        || (isRoomShortcutURL(uri) && !roomStore.getState().bookmarksLoaded)) {
        defer()
        return
      }
      const shortcut = resolveShortcutURL(uri, liveAccount, chatStore.getState().conversations, roomStore.getState().rooms)
      if (!shortcut) void navigate('/messages')
      else if (shortcut.kind === 'chat') navigateToConversation(shortcut.id)
      else navigateToRoom(shortcut.id)
      return
    }
    // Other app-scheme links only bring the app to the foreground.
    if (!uri.startsWith('xmpp:')) return
    const parsed = parseXmppUri(uri)
    if (!parsed) {
      console.warn('[DeepLink] Failed to parse XMPP URI')
      return
    }

    // A message link never falls through to the legacy room auto-join path,
    // including malformed/empty targets. Membership and deliberate join are
    // owned by the message-link resolver.
    if (parsed.action === 'join' && Object.hasOwn(parsed.params, 'msg')) {
      if (live.status !== 'online') { defer(); return }
      const target = parseRoomMessageLink(uri)
      if (target) openRoomMessageLink(target)
      return
    }

    // Every action waits for the app to be online: the room-or-person check
    // asks the address's server and a subscribe link needs the roster.
    if (live.status !== 'online' || (parsed.action === 'subscribe' && !rosterLoadedFor(live.jid, rosterStore.getState()))) {
      defer()
      return
    }

    const bareJid = getBareJid(parsed.jid)
    const isOwnAddress = bareJid === account

    if (parsed.action === 'subscribe') {
      if (isOwnAddress) return
      const isRoom = await isRoomAddress(bareJid)
      if (!current()) return
      if (isRoom) { openRoomWithoutJoining(bareJid); return }
      const contact = rosterStore.getState().contacts.get(bareJid)
      if (contact && (contact.subscription === 'to' || contact.subscription === 'both')) {
        navigateToConversation(bareJid)
        return
      }
      // Leave the open conversation first, as the command palette does: on a narrow
      // layout the dialog lives in the sidebar, hidden while a conversation is open.
      // Nothing is sent until the person presses Add contact.
      navigateToContactRequests()
      useModalStore.getState().openAddContact(bareJid)
      return
    }

    const body = parsed.action === 'message' && parsed.params.body
      ? boundedPlainText(parsed.params.body, MAX_LINK_BODY_CODE_POINTS)
      : ''

    // A message link to a room never joins it: the room opens with its Join
    // button and the text waits as the room's draft.
    const isRoom = parsed.action === 'join' || await isRoomAddress(bareJid)
    if (!current()) return
    if (parsed.action === 'message' && isRoom) {
      if (body) addDraftText(draftOperations(roomStore), bareJid, body, account || null)
      openRoomWithoutJoining(bareJid)
      return
    }

    // A join link, or an address with no action that is a room, joins it.
    if (isRoom) {
      // Handle room/MUC URI
      const roomJid = bareJid
      const nick = parsed.params.nick
      const password = parsed.params.password

      // Use provided nick, or fallback to local part of user's JID
      const defaultNick = getLocalPart(account) || 'guest'
      const nickname = nick || defaultNick

      console.log('[DeepLink] Joining room:', roomJid, { nickname, password: password ? '***' : undefined })

      // Issue #37: a deep link must not silently auto-join a room that would expose
      // the user's real JID (non-anonymous, non-private) unless already acknowledged.
      // Inspect first; if it exposes the JID and isn't acknowledged, navigate to the
      // room without joining so the user joins it deliberately (and sees the warning)
      // from the room view's Join button.
      const features = await getRoomInfo(roomJid).catch(() => null)
      if (!current()) return
      const exposesRealJid = features ? features.isNonAnonymous && !features.isPrivate : false
      if (exposesRealJid && !isNonAnonymousRoomAcknowledged(roomJid)) {
        console.warn('[DeepLink] Not auto-joining non-anonymous room (real-JID exposure not acknowledged):', roomJid)
        navigateToRoom(roomJid)
        return
      }

      // Join the room (reuse the inspection to avoid a second disco query)
      const joinOptions = { ...(password ? { password } : {}), ...(features ? { knownFeatures: features } : {}) }
      try {
        await joinRoom(roomJid, nickname, Object.keys(joinOptions).length > 0 ? joinOptions : undefined)
        if (!current()) return
        await joinResult(roomJid)
      } catch (err) {
        if (!current()) return
        addToast('error', getRoomJoinErrorMessage(t, err))
      }

      // Navigate to the room regardless of outcome: on failure the user lands on
      // the room view with a Join button, and the toast carries the reason. Matches
      // the issue-#37 "navigate without joining" branch above.
      if (current()) navigateToRoom(roomJid)
    } else {
      // Handle 1:1 chat URI
      const contactJid = bareJid

      console.log('[DeepLink] Opening chat with:', contactJid)

      // Check if conversation exists
      const chatState = chatStore.getState()
      if (!chatState.hasConversation(contactJid)) {
        // Find contact name from roster, or use JID
        const contact = rosterStore.getState().contacts.get(contactJid)
        const name = contact?.name || getLocalPart(contactJid)

        // Create new conversation
        const conversation: Conversation = {
          id: contactJid,
          name,
          type: 'chat',
          unreadCount: 0,
        }
        addConversation(conversation)
      }

      // The link's text waits in the composer, below any draft; it is never sent.
      if (body) addDraftText(draftOperations(chatStore), contactJid, body, account || null)
      navigateToConversation(contactJid)
    }
  }

  const handleXmppUriRef = useRef(handleXmppUri)
  handleXmppUriRef.current = handleXmppUri

  const handleXmppUriSafely = useCallback((uri: string) => {
    void handleXmppUriRef.current(uri).catch((error) => {
      console.error('[DeepLink] Failed to process link:', error)
    })
  }, [])

  // While the chat view is up, the router hands every link to it. The router
  // owns the listener and the launch URL for the whole app (see deepLinkRouter).
  useEffect(() => {
    const dispose = setNavigationHandler(handleXmppUriSafely)
    void ensureDeepLinkRouter()
    return dispose
  }, [handleXmppUriSafely])

  // Links that arrived before the app was online (during the startup reconnect
  // or on the login form) are replayed once it is, and again once the
  // account's roster and then its bookmarks have loaded, for the shortcuts
  // that wait for them.
  useEffect(() => {
    if (status !== 'online') return
    for (const uri of takeQueuedDeepLinks({ stores, jid: account })) handleXmppUriSafely(uri)
  }, [stores, account, status, rosterReady, bookmarksLoaded, handleXmppUriSafely])
}

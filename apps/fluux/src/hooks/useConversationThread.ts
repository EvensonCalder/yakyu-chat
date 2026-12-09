// @scope.file app.hooks.use_conversation_thread
// @hash sha256:4eaf3a03b99eb175
// @ref default app.components.conversation.message_row_identity sha256:92b97ff24ddfe858
// @ref default app.hooks.use_find_on_page sha256:343c8ad0654fdad3
// @ref default app.hooks.use_message_list_handle sha256:01e236aea044d247
// @ref default app.hooks.use_pending_attachment sha256:9102873fcf7ba80a
// @ref default app.hooks.use_theme sha256:ab3638c231f39cdc
// @ref default app.utils.message_utils sha256:51871f3c4bfc8a93
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// @ref default sdk.stores.shared.viewport_evidence sha256:6c254d6603f8c9d2
// Composes shared chat and room thread mechanics including reply/edit staging, pending attachments, file drop, find-on-page, keyboard selection, viewport live-edge evidence, read-pointer updates, and easter-egg/reaction mentions.
// Enforces mutual exclusion between reply and edit states and scopes async actions and viewport generation tokens to the active store, account, and thread.
import { useState, useRef, useEffect, useCallback, useMemo, useImperativeHandle, type RefObject } from 'react'
import type { GapInterval, Message, MessageRowRef, RoomMessage, ViewportEvidenceKey } from '@fluux/sdk'
import { currentViewportGeneration, getBareJid, reportViewport, useSDKStores } from '@fluux/sdk'
import { useFileUpload, useLinkPreview, useTypeToFocus, useTheme, useMessageSelection, useDragAndDrop } from '@/hooks'
import { useConnectionStore } from '@fluux/sdk/react'
import { useFindOnPage, type FindOnPageHandle } from '@/hooks/useFindOnPage'
import { usePendingAttachment } from '@/hooks/usePendingAttachment'
import { useMessageListHandle } from '@/hooks/useMessageListHandle'
import { messageRowId, messageRowRefFromRowId, readMessageRowId } from '@/components/conversation/messageRowIdentity'
import type { MessageComposerHandle } from '@/components/MessageComposer'
import { findLastEditableMessage } from '@/utils/messageUtils'
import { useExpandedMessagesStore } from '@/stores/expandedMessagesStore'
import { reactionMentionStore } from '@/stores/reactionMentionStore'
import { easterEggMentionStore } from '@/stores/easterEggMentionStore'

type ThreadMessage = Message | RoomMessage

/** What a view tells the thread about the conversation it shows. */
export interface ConversationThreadSource<M extends ThreadMessage> {
  /** Which store side the conversation lives on: a 1:1 or group chat, or a room. */
  kind: 'chat' | 'room'
  /** The conversation id (the room's address for a room); undefined while none is open. */
  id: string | undefined
  /** Keyboard selection and find on page must follow displayed rows, not hidden messages. */
  displayMessages: M[]
  /** Every loaded message, including rows a view hides: the last editable message comes from here. */
  allMessages: M[]
  /** Reads the loaded messages when the composer asks to edit the last one, without closing over them. */
  readAllMessages: () => M[]
  fetchOlderHistory?: () => void
  isLoadingOlder?: boolean
  isHistoryComplete?: boolean
  historyGaps?: readonly GapInterval[]
  archiveAvailable?: boolean
  windowAtLiveEdge?: boolean
  recenterToLatest?: () => Promise<unknown> | void
  clearFirstNewMessageId: (id: string) => void
  advanceReadPointer: (id: string, row: MessageRowRef) => void
  /** Jumps the list to a message. Must keep one identity across renders. */
  setTargetMessageId: (target: string | MessageRowRef) => void
  /** Starts an easter egg animation in a conversation. Must keep one identity across renders. */
  triggerAnimation: (id: string, animation: string, senderName: string) => void
  /** The animation now playing in this conversation, or null. */
  activeAnimation: { animation: string; senderName?: string } | null
  clearAnimation: () => void
  /** Parent handlers; the thread binds the conversation id. */
  onSearchInConversation?: (id: string) => void
  onShowSavedInConversation?: (id: string) => void
  /** Where the parent's keyboard shortcuts reach find on page. */
  findOnPageRef?: RefObject<FindOnPageHandle | null>
}

const VIEWPORT_LIST_KIND = { chat: 'conversation', room: 'room' } as const

/**
 * The thread both conversation views share: staged reply, edit and attachment, the send
 * highlight, keyboard selection, find on page, file drop, the read pointer, the live edge,
 * and the mentions pinned above the composer. A view calls it first, then its own hooks, and
 * hands the result to ConversationThread together with what is specific to its kind.
 */
export function useConversationThread<M extends ThreadMessage>(source: ConversationThreadSource<M>) {
  const {
    kind, id, displayMessages, allMessages, readAllMessages, fetchOlderHistory, isLoadingOlder, isHistoryComplete, historyGaps, archiveAvailable, windowAtLiveEdge, recenterToLatest,
    clearFirstNewMessageId, advanceReadPointer, setTargetMessageId, triggerAnimation, activeAnimation, clearAnimation,
    onSearchInConversation, onShowSavedInConversation, findOnPageRef,
  } = source

  const isConnected = useConnectionStore((s) => s.status) === 'online'
  const accountScope = useConnectionStore((s) => getBareJid(s.jid ?? ''))
  const { chat, room } = useSDKStores()
  const store = kind === 'chat' ? chat : room
  const latestThread = useRef({ store, accountScope, id })
  latestThread.current = { store, accountScope, id }
  const ownsThread = useCallback(() => {
    const latest = latestThread.current
    return latest.store === store && latest.accountScope === accountScope && latest.id === id
  }, [store, accountScope, id])
  const { uploadFile, cancelUpload, isUploading, progress, file: uploadingFile, isSupported, error: uploadError, clearError: clearUploadError, retryDiscovery, maxFileSize } = useFileUpload()
  const { processMessageForLinkPreview } = useLinkPreview()
  const { resolvedMode } = useTheme()

  const [replyingTo, updateReplyingTo] = useState<M | null>(null)
  const [editingMessage, updateEditingMessage] = useState<M | null>(null)
  const editingRef = useRef(editingMessage)
  // Keep the edit buffer intact until its existing Save or Cancel action finishes it.
  const setReplyingTo = useCallback((message: M | null) => {
    if (message && (editingRef.current || message.isRetracted)) return
    updateReplyingTo(message)
  }, [])
  const setEditingMessage = useCallback((message: M | null) => {
    editingRef.current = message
    if (message) updateReplyingTo(null)
    updateEditingMessage(message)
  }, [])
  // Staged file ready to send with the next message (persisted per conversation draft across switches)
  const attachmentDraftKey = id ? `${accountScope}|${kind}|${id}` : undefined
  const { pendingAttachment, stage: stageAttachment, clear: clearPendingAttachment, choosePhoto } = usePendingAttachment(maxFileSize, attachmentDraftKey)
  const [lastSentMessageId, setLastSentMessageId] = useState<string | null>(null)
  const lastSentTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  // Typing hides the row toolbars; an open reaction picker hides every other row's toolbar
  const [isComposing, setIsComposing] = useState(false)
  const [activeReactionPickerMessageId, setActiveReactionPickerMessageId] = useState<string | null>(null)

  const lastEditableMessage = findLastEditableMessage(allMessages)
  const lastOutgoingMessageId = lastEditableMessage ? messageRowId(lastEditableMessage) ?? null : null

  const handleSearchInConversation = id && onSearchInConversation ? () => onSearchInConversation(id) : undefined
  const handleShowSaved = id && onShowSavedInConversation ? () => onShowSavedInConversation(id) : undefined
  // Bind an open lookup to the conversation that started it, not the next render's id.
  const [dateDialog, setDateDialog] = useState<{ store: typeof store; accountScope: string; conversationId: string; day?: string } | null>(null)
  const openJumpToDateAt = useCallback((day?: string) => {
    if (id && ownsThread()) setDateDialog({ store, accountScope, conversationId: id, day })
  }, [id, store, accountScope, ownsThread])
  const handleJumpToDate = id ? () => openJumpToDateAt() : undefined
  const closeJumpToDate = useCallback(() => setDateDialog(null), [])

  // Stable identities below: they reach memoized rows and the memoized composer
  const handleEditLastMessage = useCallback(() => {
    const message = findLastEditableMessage(readAllMessages())
    if (message) setEditingMessage(message)
  }, [readAllMessages])
  const handleCancelReply = useCallback(() => setReplyingTo(null), [setReplyingTo])
  const handleCancelEdit = useCallback(() => setEditingMessage(null), [])
  const handleReactionPickerChange = useCallback((messageId: string, isOpen: boolean) => {
    setActiveReactionPickerMessageId(isOpen ? messageId : null)
  }, [])

  const uploadState = useMemo(
    () => ({ isUploading, progress, file: uploadingFile, error: uploadError, clearError: clearUploadError, retryDiscovery, cancel: cancelUpload }),
    [isUploading, progress, uploadingFile, uploadError, clearUploadError, retryDiscovery, cancelUpload],
  )

  // Composer handle, separate from the focus-zone ref
  const composerHandleRef = useRef<MessageComposerHandle>(null)
  const focusComposer = useCallback(() => { setTimeout(() => composerHandleRef.current?.focus(), 0) }, [])
  // Typing anywhere outside a field focuses the composer
  useTypeToFocus(composerHandleRef)

  const find = useFindOnPage(displayMessages, id, messageRowId)
  useImperativeHandle(findOnPageRef, () => ({
    open: find.open,
    close: find.close,
    isOpen: find.isOpen,
    goToNext: find.goToNext,
    goToPrev: find.goToPrev,
  }), [find.open, find.close, find.isOpen, find.goToNext, find.goToPrev])

  // The list's command handle (keyboard navigation, hover scoping). The hook also publishes
  // whether the viewport shows the newest message, so the global focus handler can tell a
  // reader looking at it from a view merely parked at the live edge.
  const listHandleRef = useMessageListHandle(VIEWPORT_LIST_KIND[kind], id)

  // Clears the send highlight 400 ms after a send
  const handleMessageIdSent = useCallback((messageId: string) => {
    if (lastSentTimerRef.current) clearTimeout(lastSentTimerRef.current)
    setLastSentMessageId(messageId)
    lastSentTimerRef.current = setTimeout(() => setLastSentMessageId(null), 400)
  }, [])
  // The highlight timer is the only one here that sets state: left armed it fires into a torn-down tree
  useEffect(() => () => {
    if (lastSentTimerRef.current) {
      clearTimeout(lastSentTimerRef.current)
      lastSentTimerRef.current = null
    }
  }, [])

  const {
    selectedMessageId,
    hasKeyboardSelection,
    showToolbarForSelection,
    handleKeyDown,
    clearSelection,
    handleMouseMove,
    handleMouseLeave,
  } = useMessageSelection(displayMessages, listHandleRef, {
    getRowId: messageRowId,
    onReachedFirstMessage: fetchOlderHistory,
    isLoadingOlder,
    isHistoryComplete,
    onEnterPressed: (rowId: string) => useExpandedMessagesStore.getState().toggle(rowId),
  })

  // Clear stale reaction mentions when leaving a conversation
  useEffect(() => {
    return () => {
      if (id) reactionMentionStore.getState().clearConversation(id)
    }
  }, [id])

  // Auto-play a pending easter egg once when its conversation opens. The chip stays
  // (via EasterEggMentions) as a Replay control until dismissed.
  useEffect(() => {
    if (!id) return
    const egg = easterEggMentionStore.getState().mentions.get(id)
    if (egg && !egg.played) {
      triggerAnimation(id, egg.animation, egg.senderName)
      easterEggMentionStore.getState().markPlayed(id)
    }
  }, [id, triggerAnimation])

  // A new conversation starts clean for transient reply/edit/date/selection state,
  // while staged attachment drafts stay preserved per conversation key.
  useEffect(() => {
    setReplyingTo(null)
    setEditingMessage(null)
    setDateDialog(null)
    clearSelection()
  }, [id, store, accountScope, clearSelection, setReplyingTo, setEditingMessage])

  // A dropped or pasted file is staged for preview only: nothing uploads before Send (privacy protection).
  // Do not silently drop files when an earlier HTTP Upload discovery missed — trigger a fresh
  // discovery probe immediately and let uploadFile re-verify on Send.
  const hasConversation = Boolean(id)
  const canStageUpload = isSupported || isConnected
  const handleFileDrop = useCallback((file: File) => {
    if (!hasConversation || !canStageUpload) return
    if (!isSupported) retryDiscovery()
    // Previews images and videos; on iOS a large photo is reduced locally first
    stageAttachment(file)
    focusComposer()
  }, [hasConversation, canStageUpload, isSupported, retryDiscovery, stageAttachment, focusComposer])
  const { isDragging, dragHandlers } = useDragAndDrop({ onFileDrop: handleFileDrop, isUploadSupported: canStageUpload })

  const handleClearFirstNewMessageId = useCallback(() => {
    if (id) clearFirstNewMessageId(id)
  }, [id, clearFirstNewMessageId])

  // The read pointer follows the viewport. The observer reports a ROW HANDLE; decoding it keeps
  // the occupant attached across the SDK boundary instead of collapsing to a client id.
  const handleMessageSeen = useCallback((rowId: string) => {
    if (id && ownsThread()) advanceReadPointer(id, messageRowRefFromRowId(rowId))
  }, [id, advanceReadPointer, ownsThread])

  // The on-arrival read-pointer advance waits for a real viewport-at-live-edge signal. The SDK's
  // activation is the sole caller of beginViewportGeneration: this view only reads the current
  // generation and reports measured geometry. The key has no time-varying data, so it keeps one
  // identity per conversation; the generation is an activation value, read on EVERY render so a
  // same-conversation reactivation is picked up instead of echoing a stale token forever.
  const viewportEvidenceKey: ViewportEvidenceKey | null = useMemo(
    () => (id && accountScope ? { kind, entityId: id, accountScope } : null),
    [kind, id, accountScope],
  )
  const viewportGeneration = viewportEvidenceKey ? currentViewportGeneration(viewportEvidenceKey) : 0
  // Never read the generation INSIDE this callback: closing over this render's token is what
  // makes a delayed callback from a previous activation carry the old, correctly rejected one.
  const reportLiveEdge = useCallback(
    (atEdge: boolean) => {
      if (!viewportEvidenceKey || !ownsThread()) return
      reportViewport(viewportEvidenceKey, viewportGeneration, atEdge ? 'at-edge' : 'away')
    },
    [ownsThread, viewportEvidenceKey, viewportGeneration],
  )

  const handleSeeReaction = useCallback((messageId: string) => setTargetMessageId(messageId), [setTargetMessageId])
  const handleReplayEasterEgg = useCallback(
    (animation: string, senderName: string) => { if (id) triggerAnimation(id, animation, senderName) },
    [id, triggerAnimation],
  )
  const recenterAndScrollToLatest = useCallback(() => {
    if (!recenterToLatest) return
    const handle = listHandleRef.current
    const scrollToBottom = () => {
      if (ownsThread() && handle && listHandleRef.current === handle) handle.scrollToBottom()
    }
    void Promise.resolve(recenterToLatest()).then(scrollToBottom).catch(scrollToBottom)
  }, [listHandleRef, recenterToLatest, ownsThread])

  return {
    id,
    isConnected,
    isDarkMode: resolvedMode === 'dark',
    // A view's own reply, whisper and edit policies reach the thread's state through these
    setReplyingTo,
    setEditingMessage,
    stageAttachment,
    clearPendingAttachment,
    composerHandleRef,
    focusComposer,
    /** The header's search, saved and jump-to-date handlers. */
    handleSearchInConversation,
    handleShowSaved,
    handleJumpToDate,
    /** Props shared by the view's message list: spread them into it. */
    listProps: {
      listHandleRef,
      onLiveEdgeMeasured: reportLiveEdge,
      onEdit: setEditingMessage,
      replyDisabled: !!editingMessage,
      lastOutgoingMessageId,
      activeReactionPickerMessageId,
      onReactionPickerChange: handleReactionPickerChange,
      selectedMessageId,
      hasKeyboardSelection,
      showToolbarForSelection,
      clearFirstNewMessageId: handleClearFirstNewMessageId,
      onMessageSeen: handleMessageSeen,
      highlightTerms: find.highlightTerms,
      currentMatchId: find.currentMatchId,
      lastSentMessageId,
      onJumpToDate: openJumpToDateAt,
    },
    /** Props shared by the view's composer: spread them into it. */
    composerProps: {
      replyingTo,
      onCancelReply: handleCancelReply,
      editingMessage,
      onCancelEdit: handleCancelEdit,
      onEditLastMessage: handleEditLastMessage,
      onComposingChange: setIsComposing,
      uploadState,
      isUploadSupported: isSupported,
      onFileSelect: handleFileDrop,
      uploadFile,
      pendingAttachment,
      onRemovePendingAttachment: clearPendingAttachment,
      onChoosePhoto: choosePhoto,
      processLinkPreview: processMessageForLinkPreview,
      isConnected,
      onMessageIdSent: handleMessageIdSent,
      isDarkMode: resolvedMode === 'dark',
    },
    /** What the layout draws around the slots. */
    layout: {
      id,
      isDragging,
      dragHandlers,
      isComposing,
      find,
      onKeyDown: handleKeyDown,
      onMouseMove: (e: React.MouseEvent) => {
        // The row under the pointer is where keyboard navigation starts
        const target = e.target as HTMLElement
        const rowElement = target.closest<HTMLElement>('[data-message-row-id]') ?? target.closest<HTMLElement>('[data-message-id]')
        handleMouseMove(e, rowElement ? readMessageRowId(rowElement) : undefined)
      },
      onMouseLeave: handleMouseLeave,
      onSeeReaction: handleSeeReaction,
      onReplayEasterEgg: handleReplayEasterEgg,
      jumpToDate: dateDialog && dateDialog.store === store && dateDialog.accountScope === accountScope && dateDialog.conversationId === id
        ? { kind, conversationId: id, initialDay: dateDialog.day, readLoaded: readAllMessages, gaps: historyGaps, archiveAvailable, windowAtLiveEdge, onRecenterToLatest: recenterAndScrollToLatest, onLand: setTargetMessageId, onClose: closeJumpToDate }
        : null,
      activeAnimation,
      clearAnimation,
    },
  }
}

export type ConversationThreadLayout = ReturnType<typeof useConversationThread>['layout']

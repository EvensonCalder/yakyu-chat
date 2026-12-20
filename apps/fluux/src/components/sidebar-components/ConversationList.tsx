// @scope.file app.components.sidebar_components.conversation_list
// @hash sha256:42e045415d97f28e
// @ref default app.components.self_chat_presence sha256:ac511834bfbc33a9
// @ref default app.components.sidebar_components.sidebar_list_menu sha256:468720bd8e0dc95c
// @ref default app.components.sidebar_components.sidebar_pin_marker sha256:0054edb0c1275797
// @ref default app.components.sidebar_components.types sha256:d7a76f1a67339076
// @ref default app.hooks.use_conversation_file_drop sha256:e4e3d1626a580bd4
// @ref default app.hooks.use_day_change sha256:939fd353ac9b6e80
// @ref default app.hooks.use_pinned_conversations sha256:ee5bfd29851a5d14
// @ref default app.hooks.use_web_key_locked sha256:ac8c4c7a1df0cfbb
// @ref default app.utils.date_format sha256:1542069d6453934c
// @ref default app.utils.message_preview_text sha256:02f0ae01f817cd11
// @ref default app.utils.navigation_history sha256:a07eba32c3a6d9e4
// @ref default app.utils.presence sha256:1118c128667d40b4
// @ref default app.utils.render_loop_detector sha256:dc25e0331103611e
// @ref default app.utils.room_counts sha256:54edbe678ea12bda
// @ref default app.utils.sidebar_pin_order sha256:602eb60e64170555
// @ref default sdk.core.e2ee.decryption_activity sha256:01741dc0078e86f6
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:02e5f8f6ede323b6
// @ref default sdk.stores.shared.last_message_utils sha256:6d2c081e359e7247
// Render the active and archived direct-message sidebar lists with keyboard navigation, file-drop routing, context menus, and per-row store subscriptions so message, unread, decryption, or presence churn only re-renders the affected memoized row.
import React, { useState, useRef, useLayoutEffect, useMemo, memo, useSyncExternalStore } from 'react'
import { useTranslation } from 'react-i18next'
import { useShallow } from 'zustand/react/shallow'
import { useListKeyboardNav, useRouteSync } from '@/hooks'
import { detectRenderLoop, trackSelectorChange } from '@/utils/renderLoopDetector'
import {
  useSDKStores,
  subscribeDecryptionActivity,
  isMessageDecrypting,
  isPreviewableMessage,
  type Conversation,
} from '@fluux/sdk'
import { getBareJid } from '@fluux/sdk/core'
import { useWebKeyLocked } from '@/hooks/useWebKeyLocked'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { conversationDecryptionKey, formatLocalizedPreview } from '@/utils/messagePreviewText'
import { shouldReplaceOnSelect } from '@/utils/navigationHistory'
import { useChatStore, useConnectionStore, usePinnedStore, useRosterStore, useRoomStore } from '@fluux/sdk/react'
import { Avatar, TypingIndicator } from '../Avatar'
import { SelfChatAvatar, useIsSelfChat } from '../SelfChatPresence'
import { RoomAvatar } from '../RoomAvatar'
import { Tooltip } from '../Tooltip'
import { useSidebarZone, ContactTooltipContent } from './types'
import { formatConversationTime } from '@/utils/dateFormat'
import { useDayChange } from '@/hooks/useDayChange'
import { formatRoomMemberCount, getRoomMemberCounts } from '@/utils/roomCounts'
import { getObservableContactPresence } from '@/utils/presence'
import { AvatarUnreadBadge } from './AvatarUnreadBadge'
import { useSettingsStore } from '@/stores/settingsStore'
import { useConversationFileDrop } from '@/hooks/useConversationFileDrop'
import { Trash2, Archive, ArchiveRestore, MessageCircle, Loader2, Pin, PinOff } from 'lucide-react'
import { usePinAction } from '@/hooks/usePinnedConversations'
import { messageSidebarOrder } from '@/utils/sidebarPinOrder'
import { SidebarPinMarker } from './SidebarPinMarker'
import { ListEmpty } from '../ui/ListEmpty'
import { ConfirmDialog } from '../ConfirmDialog'
import { MessageRequestsBanner } from './MessageRequestsBanner'
import {
  SidebarListMenuProvider,
  SidebarListMenuPortal,
  useSidebarListMenu,
  MenuButton,
} from './SidebarListMenu'

// ============================================================================
// ConversationList & ArchiveList
// ============================================================================
// These two components share similar structure (keyboard nav, render loop,
// context menu) but are kept separate intentionally. Each is ~80 lines and
// self-contained; a parametrized base would save lines but add indirection
// for little readability gain. Revisit if they grow more shared behaviour.

export function ConversationList() {
  const { chat: chatStore, room: roomStore } = useSDKStores()
  detectRenderLoop('ConversationList')
  const { t } = useTranslation()
  // Subscribe ONLY to the sidebar-ordered conversation ids. This re-renders the
  // list on reorder / membership change, NOT on per-conversation metadata churn
  // (unread, last message) or presence churn — each ConversationItem subscribes to
  // its OWN conversation / contact / room by id. (Mirrors RoomsList.)
  const eligibleIds = useChatStore(useShallow((s) => s.conversationSidebarIds()))
  const pins = usePinnedStore(useShallow((s) => s.pins.filter((pin) => pin.kind === 'chat')))
  const conversationIds = useMemo(() => messageSidebarOrder(eligibleIds, pins), [eligibleIds, pins])
  const pinnedJids = useMemo(() => new Set(pins.map((pin) => pin.jid)), [pins])
  const activeConversationId = useChatStore((s) => s.activeConversationId)
  const deleteConversation = useChatStore((s) => s.deleteConversation)
  const archiveConversation = useChatStore((s) => s.archiveConversation)
  const { navigateToMessages } = useRouteSync()
  const listRef = useRef<HTMLDivElement>(null)
  const zoneRef = useSidebarZone()

  trackSelectorChange('ConversationList', 'conversationIds', conversationIds)
  trackSelectorChange('ConversationList', 'activeConversationId', activeConversationId)

  // Mount-scoped handlers keep row props stable. Publish the latest actions
  // after commit, so an abandoned render cannot change a visible row's actions.
  const latestNavRef = useRef({ navigateToMessages, chatStore, roomStore })
  useLayoutEffect(() => { latestNavRef.current = { navigateToMessages, chatStore, roomStore } })
  const [handleConversationClick] = useState(() => (convId: string) => {
    const L = latestNavRef.current
    // Standard back stack: switching to a different conversation pushes a
    // history entry; re-selecting the active one dedups (replace).
    const current = L.chatStore.getState().activeConversationId
    void L.roomStore.getState().activateRoom(null)
    void L.chatStore.getState().activateConversation(convId)
    L.navigateToMessages(convId, { replace: shouldReplaceOnSelect(convId, current) })
  })
  const handleFileDrop = useConversationFileDrop(handleConversationClick)

  // Keyboard navigation
  // The global shortcut activates a conversation. The list follows it and moves
  // row focus only if the list already owns focus.
  const { selectedIndex, isKeyboardNav, getItemProps, getItemAttribute, getContainerProps } = useListKeyboardNav<string>({
    items: conversationIds,
    onSelect: (id) => handleConversationClick(id),
    listRef,
    getItemId: (id) => id,
    itemAttribute: 'data-conv-id',
    zoneRef,
    enableBounce: true,
    activeItemId: activeConversationId,
    focusRows: true,
  })

  return (
    <SidebarListMenuProvider<Conversation>>
      <MessageRequestsBanner />
      {conversationIds.length === 0 ? (
        <ListEmpty icon={MessageCircle} title={t('conversations.noConversations')} />
      ) : (
        <div ref={listRef} className="px-2 py-2 space-y-0.5" {...getContainerProps()}>
          {conversationIds.map((id, index) => (
            <ConversationItem
              key={id}
              conversationId={id}
              pinned={pinnedJids.has(getBareJid(id))}
              isActive={id === activeConversationId}
              isSelected={index === selectedIndex}
              isKeyboardNav={isKeyboardNav}
              onClick={handleConversationClick}
              onFileDrop={handleFileDrop}
              {...getItemAttribute(index)}
              {...getItemProps(index)}
            />
          ))}
        </div>
      )}
      <ConversationContextMenu
        isArchived={false}
        onArchive={archiveConversation}
        onUnarchive={() => {}}
        onDelete={deleteConversation}
      />
    </SidebarListMenuProvider>
  )
}

// ArchiveList — see rationale above for why this isn't merged with ConversationList

export function ArchiveList() {
  const { chat: chatStore, room: roomStore } = useSDKStores()
  const { t } = useTranslation()
  const archivedIds = useChatStore(useShallow((s) => s.archivedConversationSidebarIds()))
  const pins = usePinnedStore(useShallow((s) => s.pins.filter((pin) => pin.kind === 'chat')))
  const pinnedJids = useMemo(() => new Set(pins.map((pin) => pin.jid)), [pins])
  const activeConversationId = useChatStore((s) => s.activeConversationId)
  const deleteConversation = useChatStore((s) => s.deleteConversation)
  const unarchiveConversation = useChatStore((s) => s.unarchiveConversation)
  const { navigateToMessages } = useRouteSync()
  const listRef = useRef<HTMLDivElement>(null)
  const zoneRef = useSidebarZone()

  // Identity-stable click handler (see ConversationList for rationale).
  const latestNavRef = useRef({ navigateToMessages, chatStore, roomStore })
  useLayoutEffect(() => { latestNavRef.current = { navigateToMessages, chatStore, roomStore } })
  const clickRef = useRef<((convId: string) => void) | null>(null)
  if (!clickRef.current) {
    clickRef.current = (convId: string) => {
      const L = latestNavRef.current
      // Standard back stack: switching to a different conversation pushes a
      // history entry; re-selecting the active one dedups (replace).
      const current = L.chatStore.getState().activeConversationId
      void L.roomStore.getState().activateRoom(null)
      void L.chatStore.getState().activateConversation(convId)
      L.navigateToMessages(convId, { replace: shouldReplaceOnSelect(convId, current) })
    }
  }
  const handleConversationClick = clickRef.current
  const handleFileDrop = useConversationFileDrop(handleConversationClick)

  const { selectedIndex, isKeyboardNav, getItemProps, getItemAttribute, getContainerProps } = useListKeyboardNav<string>({
    items: archivedIds,
    onSelect: (id) => handleConversationClick(id),
    listRef,
    getItemId: (id) => id,
    itemAttribute: 'data-conv-id',
    zoneRef,
    enableBounce: true,
    activeItemId: activeConversationId,
    focusRows: true,
  })

  if (archivedIds.length === 0) {
    return <ListEmpty className="h-full" icon={Archive} title={t('archive.noArchivedConversations')} />
  }

  return (
    <SidebarListMenuProvider<Conversation>>
      <div ref={listRef} className="px-2 space-y-0.5" {...getContainerProps()}>
        {archivedIds.map((id, index) => (
          <ConversationItem
            key={id}
            conversationId={id}
            pinned={pinnedJids.has(getBareJid(id))}
            isActive={id === activeConversationId}
            isSelected={index === selectedIndex}
            isKeyboardNav={isKeyboardNav}
            onClick={handleConversationClick}
            onFileDrop={handleFileDrop}
            {...getItemAttribute(index)}
            {...getItemProps(index)}
          />
        ))}
      </div>
      <ConversationContextMenu
        isArchived={true}
        onArchive={() => {}}
        onUnarchive={unarchiveConversation}
        onDelete={deleteConversation}
      />
    </SidebarListMenuProvider>
  )
}

// ============================================================================
// ConversationItem (memoized; keeps only its file-drag highlight)
// ============================================================================

interface ConversationItemProps {
  conversationId: string
  pinned?: boolean
  isActive: boolean
  isSelected?: boolean
  isKeyboardNav?: boolean
  onClick: (conversationId: string) => void
  /** A file dropped on the row: opens the conversation and stages the file in its composer. */
  onFileDrop?: (conversationId: string, file: File) => void
  onMouseEnter?: (e: React.MouseEvent) => void
  onMouseMove?: (e: React.MouseEvent) => void
  'data-conv-id'?: string
  'data-selected'?: boolean
}

export const ConversationItem = memo(function ConversationItem({
  conversationId,
  pinned,
  isActive,
  isSelected,
  isKeyboardNav,
  onClick,
  onFileDrop,
  onMouseEnter,
  onMouseMove,
  'data-selected': _dataSelected,
  ...rest
}: ConversationItemProps) {
  const { t, i18n } = useTranslation()
  const connectionStatus = useConnectionStore((s) => s.status)
  const forceOffline = connectionStatus !== 'online'
  const { getItemMenuProps, isOpen, longPressTriggered, targetItem } = useSidebarListMenu<Conversation>()
  const currentLang = i18n.language
  const timeFormat = useSettingsStore((s) => s.timeFormat)
  const densityMode = useSettingsStore((s) => s.densityMode)

  // Per-item subscriptions: each row re-renders only when ITS conversation /
  // contact / room / typing / draft changes — not when any OTHER conversation
  // updates or any contact's presence changes. The combined `conversations` map is
  // updated incrementally, so get(id) is a stable reference until THIS conversation
  // changes; contacts.get / getRoom are likewise stable per entry. (For a 1:1 the
  // room lookup is undefined; for a group chat the contact lookup is undefined.)
  const conversation = useChatStore((s) => s.conversations.get(conversationId))
  const isSelfChat = useIsSelfChat(conversation?.type === 'chat' ? conversationId : undefined)
  const ConversationAvatar = isSelfChat ? SelfChatAvatar : Avatar
  const contact = useRosterStore((s) => isSelfChat ? undefined : s.contacts.get(conversationId))
  const room = useRoomStore((s) => s.getRoom(conversationId))
  const typingCount = useChatStore((s) => s.typingStates.get(conversationId)?.size ?? 0)
  const isTyping = typingCount > 0
  const draft = useChatStore((s) => s.drafts.get(conversationId))
  const locked = useWebKeyLocked()
  const enabled = useEncryptionSettingsStore((s) => s.openpgpEnabled)
  const { captureAccountScope } = useSDKStores()
  const decrypting = useSyncExternalStore(subscribeDecryptionActivity,
    () => isMessageDecrypting(conversationId, conversation?.lastMessage, captureAccountScope().jid), () => false)
  const encryption = { decrypting, locked, enabled }
  const previewStatus = conversation?.lastMessage && conversationDecryptionKey(conversation.lastMessage, encryption)
  const activeDecrypt = previewStatus === 'chat.encryption.previewDecrypting'

  // Re-render when the local day rolls over: this row's timestamp label is relative
  // ("Yesterday" / a time-of-day for today), and the row is memoized, so nothing
  // else would re-evaluate it after midnight.
  useDayChange()

  // Highlight while a file is dragged over the row; the depth counts nested enter/leave pairs.
  const [isDropTarget, setIsDropTarget] = useState(false)
  const dragDepth = useRef(0)

  if (!conversation) return null
  const isGroupChat = conversation.type === 'groupchat'
  const memberCounts = isGroupChat && room?.joined ? getRoomMemberCounts(room) : null
  const showMemberCount = !!memberCounts && (memberCounts.online > 0 || (memberCounts.total ?? 0) > 0)
  const avatarSize = densityMode === 'compact' ? 'sm' : 'md'
  const hasPreview = !!conversation.lastMessage && isPreviewableMessage(conversation.lastMessage)
  // Fit the name and empty preview's time within the existing compact avatar height.
  const compactTimestampOnly = densityMode === 'compact' && !!conversation.lastMessage && !draft && !hasPreview
  const menuProps = getItemMenuProps(conversation)
  // While the long-press / context menu is open, highlight the targeted cell so
  // the user can clearly see which conversation the action will apply to.
  const isMenuTarget = isOpen && targetItem?.id === conversationId

  const handleClick = () => {
    if (isOpen || longPressTriggered.current) return
    onClick(conversationId)
  }

  // Only files dragged in from outside the app; images dragged out of a
  // message carry html or a link and are not offered to the conversation.
  const isFileDrag = (e: React.DragEvent) => {
    const types = Array.from(e.dataTransfer.types)
    return !!onFileDrop && types.includes('Files') && !types.includes('text/html') && !types.includes('text/uri-list')
  }
  const handleDragEnter = (e: React.DragEvent) => {
    if (!isFileDrag(e)) return
    e.preventDefault()
    dragDepth.current++
    setIsDropTarget(true)
  }
  const handleDragOver = (e: React.DragEvent) => {
    if (!isFileDrag(e)) return
    e.preventDefault()
    e.dataTransfer.dropEffect = 'copy'
  }
  const handleDragLeave = (e: React.DragEvent) => {
    if (!isFileDrag(e)) return
    dragDepth.current = Math.max(0, dragDepth.current - 1)
    if (dragDepth.current === 0) setIsDropTarget(false)
  }
  const handleDrop = (e: React.DragEvent) => {
    if (!isFileDrag(e)) return
    e.preventDefault()
    e.stopPropagation()
    dragDepth.current = 0
    setIsDropTarget(false)
    const file = e.dataTransfer.files[0]
    if (file) onFileDrop?.(conversationId, file)
  }

  return (
    <Tooltip
      content={contact ? <ContactTooltipContent contact={contact} t={t} forceOffline={forceOffline} /> : null}
      position="right"
      delay={600}
      maxWidth={280}
      disabled={isGroupChat || !contact}
      className="w-full"
    >
      <div
        {...rest}
        {...menuProps}
        tabIndex={-1}
        onClick={handleClick}
        onDragEnter={handleDragEnter}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        onMouseEnter={onMouseEnter}
        onMouseMove={onMouseMove}
        className={`w-full relative px-2 sidebar-row touch-menu-row ${isSelected && isKeyboardNav ? 'keyboard-focus-row' : ''} rounded border flex items-center text-start cursor-pointer
                    transition-colors ${isDropTarget ? 'ring-2 ring-fluux-brand ring-inset z-10' : ''} ${isMenuTarget ? 'ring-2 ring-fluux-brand ring-inset z-10' : ''} ${isActive
                      ? "bg-fluux-sidebar-item-active text-fluux-text border-transparent before:content-[''] before:absolute before:left-0 before:top-1.5 before:bottom-1.5 before:w-[3px] before:rounded-r-full before:bg-fluux-sidebar-item-active-accent"
                      : isMenuTarget
                        ? 'bg-fluux-hover text-fluux-text border-transparent'
                        : isSelected
                          ? 'bg-fluux-hover text-fluux-text border-transparent'
                          : isKeyboardNav
                            ? 'text-fluux-muted border-transparent'
                            : 'text-fluux-muted border-transparent hover:bg-fluux-hover hover:text-fluux-text'}`}
      >
        {/* Avatar wrapper — the unread badge overlays the avatar (UX_REVIEW §3.1)
            instead of taking its own flex column, so the name/preview column
            keeps its full width and stops truncating short names. */}
        <div className="relative flex-shrink-0">
          {isGroupChat ? (
            <RoomAvatar
              identifier={conversation.id}
              name={conversation.name}
              avatarUrl={room?.avatar}
              size={avatarSize}
              overlay={isTyping && !isActive ? <TypingIndicator /> : undefined}
            />
          ) : (
            <ConversationAvatar
              identifier={conversation.id}
              name={conversation.name}
              avatarUrl={contact?.avatar}
              size={avatarSize}
              presence={getObservableContactPresence(contact)}
              forceOffline={forceOffline}
              overlay={isTyping && !isActive ? <TypingIndicator /> : undefined}
            />
          )}
          <AvatarUnreadBadge count={conversation.unreadCount} />
        </div>
        <div className="sidebar-row-content flex-1 min-w-0">
          <div className="flex items-center gap-1.5 min-w-0">
            <p dir="auto" className={`truncate ${compactTimestampOnly ? 'leading-5' : ''} ${conversation.unreadCount > 0 ? 'font-semibold text-fluux-text' : 'font-medium'}`}>{conversation.name}</p>
            {showMemberCount && memberCounts && (
              <span className="shrink-0 text-xs text-fluux-muted font-normal tabular-nums" data-testid="room-online-count">
                ({formatRoomMemberCount(memberCounts)})
              </span>
            )}
            {pinned && <SidebarPinMarker />}
          </div>
          <div className="flex items-center justify-end gap-2">
            <div className="flex-1 min-w-0">
              {draft ? (
                <p className="truncate text-xs opacity-75 italic">
                  {t('conversations.draft')}: {draft}
                </p>
              ) : conversation.lastMessage && hasPreview && (
                // A bodiless encrypted placeholder carries a timestamp but no
                // preview; do not turn it into a blank "Me:" line.
                <p dir="auto" className={`truncate text-xs opacity-75 ${conversation.lastMessage.isRetracted ? 'italic' : ''}`}>
                  {activeDecrypt && <Loader2 className="inline size-3 me-1 align-text-bottom animate-spin" aria-hidden="true" />}
                  {conversation.lastMessage.isOutgoing ? `${t('chat.me')}: ` : ''}
                  <span>{formatLocalizedPreview(conversation.lastMessage, t, encryption)}</span>
                </p>
              )}
            </div>
            {conversation.lastMessage && (
              <span className={`sidebar-row-time text-xs text-fluux-muted flex-shrink-0 whitespace-nowrap ${compactTimestampOnly ? 'leading-3' : ''}`}>
                {formatConversationTime(conversation.lastMessage.timestamp, t, currentLang, timeFormat)}
              </span>
            )}
          </div>
        </div>
      </div>
    </Tooltip>
  )
})

// ============================================================================
// ConversationContextMenu
// ============================================================================

interface ConversationContextMenuProps {
  isArchived: boolean
  onArchive: (id: string) => void
  onUnarchive: (id: string) => void
  onDelete: (id: string) => void
}

function ConversationContextMenu({
  isArchived,
  onArchive,
  onUnarchive,
  onDelete,
}: ConversationContextMenuProps) {
  const { t } = useTranslation()
  const { pinned: pinnedStore } = useSDKStores()
  const { targetItem, close } = useSidebarListMenu<Conversation>()
  const [showDeleteConfirm, setShowDeleteConfirm] = useState(false)
  const [deleteTargetId, setDeleteTargetId] = useState<string | null>(null)
  const pin = usePinAction(targetItem?.id ?? '', 'chat')
  const pinButton = pin && (
    <MenuButton
      onClick={() => { close(); pin.toggle() }}
      icon={pin.pinned ? <PinOff className="size-4" /> : <Pin className="size-4" />}
      label={pin.label}
    />
  )

  const handleArchive = () => {
    if (targetItem) {
      close()
      onArchive(targetItem.id)
    }
  }

  const handleUnarchive = () => {
    if (targetItem) {
      close()
      onUnarchive(targetItem.id)
    }
  }

  const handleDeleteClick = () => {
    if (targetItem) {
      setDeleteTargetId(targetItem.id)
      close()
      setShowDeleteConfirm(true)
    }
  }

  const handleDeleteConfirm = () => {
    if (deleteTargetId) {
      setShowDeleteConfirm(false)
      onDelete(deleteTargetId)
      // A deleted chat leaves no pin behind.
      pinnedStore?.getState().unpin(deleteTargetId)
      setDeleteTargetId(null)
    }
  }

  return (
    <>
      <SidebarListMenuPortal>
        {isArchived ? (
          <>
            {pinButton}
            <MenuButton
              onClick={handleUnarchive}
              icon={<ArchiveRestore className="size-4" />}
              label={t('conversations.unarchive')}
            />
            <MenuButton
              onClick={handleDeleteClick}
              icon={<Trash2 className="size-4" />}
              label={t('conversations.delete')}
              variant="danger"
            />
          </>
        ) : (
          <>
            {pinButton}
            <MenuButton
              onClick={handleArchive}
              icon={<Archive className="size-4" />}
              label={t('conversations.archive')}
            />
            <MenuButton
              onClick={handleDeleteClick}
              icon={<Trash2 className="size-4" />}
              label={t('conversations.delete')}
              variant="danger"
            />
          </>
        )}
      </SidebarListMenuPortal>

      {showDeleteConfirm && (
        <ConfirmDialog
          title={t('conversations.delete')}
          message={t('conversations.deleteConfirmMessage')}
          confirmLabel={t('conversations.delete')}
          onConfirm={handleDeleteConfirm}
          onCancel={() => {
            setShowDeleteConfirm(false)
            setDeleteTargetId(null)
          }}
        />
      )}
    </>
  )
}

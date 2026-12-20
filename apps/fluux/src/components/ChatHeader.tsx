// @scope.file app.components.chat_header
// @hash sha256:eb795a255e77b587
// @ref default app.components.header.encryption_shield sha256:dffc44f678724575
// @ref default app.components.header.header_overflow sha256:209eab23bdab79b3
// @ref default app.components.self_chat_presence sha256:ac511834bfbc33a9
// @ref default app.hooks.use_context_menu sha256:c7b92ce014f24e43
// @ref default app.hooks.use_pinned_conversations sha256:ee5bfd29851a5d14
// @ref default app.utils.clipboard sha256:f41505c6f890b4be
// @ref default app.utils.menu_selection sha256:2a33de66f5c354ba
// @ref default app.utils.presence sha256:1118c128667d40b4
// @ref default app.utils.status_text sha256:3b2fc0783063177f
// @ref default sdk.hooks.use_contact_time sha256:dfc0a2efc2a8d72b
// @ref default sdk.hooks.use_last_activity sha256:7b5b3a78fdca73b3
// @ref default sdk.hooks.use_saved_messages sha256:100a1ef0f32dd5f3
// @ref default sdk.react.store_hooks sha256:02e5f8f6ede323b6
// Render the conversation header for 1:1 chats and groupchats with focused per-contact presence/time subscriptions, encryption shield controls, overflow actions, and contact management dialogs.

/**
 * Header component for 1:1 chat conversations.
 *
 * Displays contact avatar, name, and presence status.
 * Also supports group chat mode with a hash icon.
 */
import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ContactIdentity } from '@fluux/sdk'
import { useSavedCountInConversation } from '@fluux/sdk'
import { useRosterStore, useContactTime, useLastActivity } from '@fluux/sdk/react'
import { Avatar } from './Avatar'
import { SelfChatAvatar, SelfChatStatus, useIsSelfChat } from './SelfChatPresence'
import { useWindowDrag } from '@/hooks'
import { useContextMenu } from '@/hooks/useContextMenu'
import { copyToClipboard } from '@/utils/clipboard'
import { ConfirmDialog } from './ConfirmDialog'
import { RenameContactModal } from './RenameContactModal'
import { ChatHeaderContactMenu } from './header/ChatHeaderContactMenu'
import { selectionAtButtonDown, selectionForMenu } from '@/utils/menuSelection'
import { getTranslatedStatusText } from '@/utils/statusText'
import { getObservableContactPresence } from '@/utils/presence'
import { Tooltip } from './Tooltip'
import { ConnectionStepSlot } from './ConnectionStep'
import { UpdateStatus } from './UpdateStatus'
import { Archive, ArchiveRestore, ArrowLeft, Ban, CalendarDays, Clock, Copy, Hash, Bookmark, Pencil, Pin, PinOff, Search, Trash2, User, UserPlus } from 'lucide-react'
import { usePinAction } from '@/hooks/usePinnedConversations'
import type { ConversationEncryptionState } from '@/hooks/useConversationEncryptionState'
import { HeaderOverflowKebab, type OverflowEntry } from './header/HeaderOverflowKebab'
import { EncryptionShield, shouldShowEncryptionShield } from './header/EncryptionShield'
import { inlineClass, kebabClass } from './header/headerOverflow'

export interface ChatHeaderProps {
  name: string
  type: 'chat' | 'groupchat'
  contact?: ContactIdentity
  jid: string
  onBack?: () => void
  onSearchInConversation?: () => void
  /** Open the jump-to-date dialog. */
  onJumpToDate?: () => void
  /** Open the Saved tab narrowed to this conversation. The button shows only where something is saved. */
  onShowSavedInConversation?: () => void
  encryptionState?: ConversationEncryptionState
  onEncryptionClick?: () => void
  onDisableEncryptionClick?: () => void
  onEnableEncryptionClick?: () => void
  /** Open the contact's Security details, where keys that wait for a decision are trusted or verified. */
  onReviewKeysClick?: () => void
  /** Triggered when opening the header encryption shield popover to refresh peer keys on demand. */
  onEncryptionPopoverOpen?: () => void
  /** Open the contact profile / management screen. 1:1 chats only. */
  onShowProfile?: () => void
  /** Whether the conversation is archived — selects the menu's Archive vs Unarchive item. 1:1 chats only. */
  isArchived?: boolean
  /** Archive the conversation from the overflow menu. 1:1 chats only. */
  onArchive?: () => void
  /** Unarchive the conversation from the overflow menu. 1:1 chats only. */
  onUnarchive?: () => void
  /** Whether the contact is blocked — selects Block vs Unblock. 1:1 chats only. */
  isBlocked?: boolean
  /** Rename the contact. Given only for a contact in the contact list. */
  onRenameContact?: (name: string) => Promise<void>
  /** Send a subscription request. Given only for a peer outside the contact list. */
  onAddContact?: () => void
  /** Block the contact; the header asks first. */
  onBlock?: () => void
  /** Unblock the contact. Acts at once. */
  onUnblock?: () => void
  /** Remove the contact from the contact list; the header asks first. Given only for a contact in the list. */
  onRemoveContact?: () => void
}

export function ChatHeader({
  name,
  type,
  contact,
  jid,
  onBack,
  onSearchInConversation,
  onJumpToDate,
  onShowSavedInConversation,
  encryptionState,
  onEncryptionClick,
  onDisableEncryptionClick,
  onEnableEncryptionClick,
  onReviewKeysClick,
  onEncryptionPopoverOpen,
  onShowProfile,
  isArchived,
  onArchive,
  onUnarchive,
  isBlocked,
  onRenameContact,
  onAddContact,
  onBlock,
  onUnblock,
  onRemoveContact,
}: ChatHeaderProps) {
  const { t } = useTranslation()
  const isGroupChat = type === 'groupchat'
  const isSelfChat = useIsSelfChat(isGroupChat ? undefined : jid)
  const ConversationAvatar = isSelfChat ? SelfChatAvatar : Avatar
  const { dragRegionProps } = useWindowDrag()

  // Subscribe to this specific contact's full data from the roster store
  // for presence display. This is a focused selector — only re-renders when
  // this specific contact changes, not when other contacts update.
  const fullContact = useRosterStore((s) => jid && !isSelfChat ? s.contacts.get(jid) : undefined)
  const contactTime = useContactTime(!isGroupChat && !isSelfChat ? jid : null)
  useLastActivity(!isGroupChat && !isSelfChat ? jid : null)

  // Contact actions that ask first or open a dialog. Shared by the ⋯ menu and the right-click menu.
  const [pending, setPending] = useState<'block' | 'remove' | 'rename' | null>(null)

  const savedCount = useSavedCountInConversation(jid)
  const pin = usePinAction(jid ?? '', 'chat')
  const showSaved = !!onShowSavedInConversation && savedCount > 0

  // One list for the ⋯ menu and the right-click menu: saved messages, search (inline on wide
  // headers, in the ⋯ menu on narrow ones) and the contact actions, which group chats do not have.
  const overflowEntries: OverflowEntry[] = []
  if (showSaved && onShowSavedInConversation) {
    overflowEntries.push({ kind: 'action', key: 'saved', label: `${t('saved.title')} (${savedCount})`, icon: Bookmark, onSelect: onShowSavedInConversation })
  }
  if (!isGroupChat) {
    if (onShowProfile) {
      overflowEntries.push({ kind: 'action', key: 'profile', label: t('sidebar.viewProfile'), icon: User, onSelect: onShowProfile })
    }
    overflowEntries.push({ kind: 'action', key: 'copyAddress', label: t('contacts.copyAddress'), icon: Copy, onSelect: () => { void copyToClipboard(jid) } })
  }
  if (onSearchInConversation) {
    overflowEntries.push({ kind: 'action', key: 'search', label: t('chat.searchInConversation', 'Search in conversation'), icon: Search, onSelect: onSearchInConversation, kebabClassName: kebabClass('search') })
  }
  if (onJumpToDate) {
    overflowEntries.push({ kind: 'action', key: 'jumpToDate', label: t('chat.jumpToDate.title'), icon: CalendarDays, onSelect: onJumpToDate })
  }
  if (pin && jid) {
    overflowEntries.push({ kind: 'action', key: 'pin', label: pin.label, icon: pin.pinned ? PinOff : Pin, onSelect: pin.toggle })
  }
  if (!isGroupChat) {
    if (onRenameContact) {
      overflowEntries.push({ kind: 'action', key: 'rename', label: t('contacts.rename'), icon: Pencil, onSelect: () => setPending('rename') })
    }
    if (onAddContact) {
      overflowEntries.push({ kind: 'action', key: 'add', label: t('contacts.addToContacts'), icon: UserPlus, onSelect: onAddContact })
    }
    if (isArchived && onUnarchive) {
      overflowEntries.push({ kind: 'action', key: 'unarchive', label: t('conversations.unarchive'), icon: ArchiveRestore, onSelect: onUnarchive })
    } else if (!isArchived && onArchive) {
      overflowEntries.push({ kind: 'action', key: 'archive', label: t('conversations.archive'), icon: Archive, onSelect: onArchive })
    }
    let separate = true
    if (isBlocked && onUnblock) {
      overflowEntries.push({ kind: 'action', key: 'unblock', label: t('contacts.unblockUser'), icon: Ban, onSelect: onUnblock, separatorBefore: separate })
      separate = false
    } else if (!isBlocked && onBlock) {
      overflowEntries.push({ kind: 'action', key: 'block', label: t('contacts.blockUser'), icon: Ban, danger: true, onSelect: () => setPending('block'), separatorBefore: separate })
      separate = false
    }
    if (onRemoveContact) {
      overflowEntries.push({ kind: 'action', key: 'remove', label: t('contacts.removeFromRoster'), icon: Trash2, danger: true, onSelect: () => setPending('remove'), separatorBefore: separate })
    }
  }

  // Right-click menu. Shift + right-click and text fields keep the system menu. A word that only
  // the right-click itself selected is not a selection: the text is read as the button goes down.
  const contactMenu = useContextMenu()
  // The header stays mounted across a switch between two chats: a dialog or menu opened for the
  // previous contact must not rebind to the new one.
  const { close: closeContactMenu } = contactMenu
  useEffect(() => { setPending(null); closeContactMenu() }, [jid, closeContactMenu])
  const [menuSelection, setMenuSelection] = useState({ text: '' })
  const selectionBeforeClick = useRef<string | null>(null)
  const handleMouseDown = (event: React.MouseEvent) => { selectionBeforeClick.current = selectionAtButtonDown(event) }
  const handleContextMenu = (event: React.MouseEvent<HTMLElement>) => {
    const el = event.target instanceof Element ? event.target : null
    if (isGroupChat || event.shiftKey || event.defaultPrevented || overflowEntries.length === 0) return
    if (el?.closest('input, textarea, [contenteditable="true"], [data-header-actions]')) return
    const before = selectionBeforeClick.current
    selectionBeforeClick.current = null
    setMenuSelection(selectionForMenu(event.currentTarget, before))
    contactMenu.handleContextMenu(event)
  }

  const confirmConfig = pending === 'remove'
    ? { title: t('contacts.removeFromRoster'), message: t('contacts.removeConfirm', { name }), confirmLabel: t('contacts.remove') }
    : pending === 'block'
      ? { title: t('contacts.blockUser'), message: t('contacts.blockConfirm', { name }), confirmLabel: t('contacts.block') }
      : null
  const handleConfirm = () => {
    if (pending === 'remove') onRemoveContact?.()
    else if (pending === 'block') onBlock?.()
    setPending(null)
  }

  // When the kebab holds an always-shown entry (saved, profile, archive), it must
  // stay visible at every width. When its only entry is the tier-collapsible search
  // (e.g. a group chat with nothing saved), the trigger should hide once search goes inline — otherwise
  // a wide header shows a kebab whose single row is container-query-hidden, i.e. an
  // empty menu. kebabClass('search') matches search's reveal threshold.
  const hasAlwaysShownEntry = overflowEntries.some((e) => !e.kebabClassName)
  const kebabWrapperClass = hasAlwaysShownEntry ? undefined : kebabClass('search')

  return (
    <>
    <header
      className="@container relative aurora-horizon fluux-pane-header px-4 flex items-center gap-2 md:gap-3"
      onMouseDown={handleMouseDown}
      onContextMenu={handleContextMenu}
      {...dragRegionProps}
    >
      {/* Back button - mobile only */}
      {onBack && (
        <button
          type="button"
          onClick={onBack}
          className="p-1 -ms-1 rounded hover:bg-fluux-hover md:hidden tap-target"
          aria-label={t('conversations.backToConversations')}
        >
          <ArrowLeft className="size-5 text-fluux-muted rtl-mirror" />
        </button>
      )}

      {/* Avatar / Icon */}
      {isGroupChat ? (
        <div className="size-9 bg-fluux-bg rounded-xl flex items-center justify-center flex-shrink-0">
          <Hash className="size-5 text-fluux-muted" />
        </div>
      ) : (
        <ConversationAvatar
          identifier={jid}
          name={name}
          avatarUrl={contact?.avatar}
          size="header"
          presence={getObservableContactPresence(fullContact)}
          presenceBorderColor="border-fluux-bg"
        />
      )}

      {/* Name and status — the name is intentionally not clickable; "View Profile" lives in the kebab menu */}
      <div className="flex-1 min-w-0">
        <h2 className="type-view-title text-fluux-text truncate !leading-tight">{name}</h2>
        <ConnectionStepSlot>
        <UpdateStatus scope={`chat:${jid}`} target={name}>
        {!isGroupChat && (
          <div className="flex items-center gap-1.5">
            <p className="text-xs text-fluux-muted truncate">
              {isSelfChat
                ? <SelfChatStatus />
                : fullContact && getObservableContactPresence(fullContact) !== undefined
                  ? getTranslatedStatusText(fullContact, t)
                  : jid}
            </p>
            {contactTime && (
              <Tooltip content={t('presence.localTime')} position="bottom" className="hidden @[400px]:inline-flex items-center">
                <span className="text-xs text-fluux-muted flex-shrink-0 flex items-center gap-1">
                  · <Clock className="size-3" />{contactTime}
                </span>
              </Tooltip>
            )}
          </div>
        )}
        </UpdateStatus>
        </ConnectionStepSlot>
      </div>

      {/* Trailing action cluster — grouped tightly on mobile (gap-1) so the
          shield reads as part of the menu; desktop keeps the header's md gap. */}
      <div className="flex items-center gap-1 md:gap-3" data-header-actions="">
        {/* Encryption status icon — only for chats with E2EE active/applicable. */}
        {shouldShowEncryptionShield(encryptionState) && (
          <EncryptionShield
            state={encryptionState}
            peerName={name}
            conversationType={type}
            onVerifyClick={onEncryptionClick}
            onDisableClick={onDisableEncryptionClick}
            onEnableClick={onEnableEncryptionClick}
            onReviewKeysClick={onReviewKeysClick}
            onPopoverOpen={onEncryptionPopoverOpen}
          />
        )}

        {/* Search in conversation — inline copy (collapses on narrow widths) */}
        {onSearchInConversation && (
          <div className={inlineClass('search')}>
            <button
              type="button"
              onClick={onSearchInConversation}
              className="inline-flex items-center justify-center p-1.5 rounded hover:bg-fluux-hover text-fluux-muted hover:text-fluux-text transition-colors tap-target"
              aria-label={t('chat.searchInConversation', 'Search in conversation')}
              title={t('chat.searchInConversation', 'Search in conversation')}
            >
              <Search className="size-4" />
            </button>
          </div>
        )}

        {/* Overflow (kebab) menu */}
        <div className={kebabWrapperClass}>
          <HeaderOverflowKebab ariaLabel={t('contacts.actionsMenu')} entries={overflowEntries} />
        </div>
      </div>
    </header>
    {contactMenu.isOpen && <ChatHeaderContactMenu menu={contactMenu} entries={overflowEntries} selection={menuSelection} />}
    {confirmConfig && (
      <ConfirmDialog
        title={confirmConfig.title}
        message={confirmConfig.message}
        confirmLabel={confirmConfig.confirmLabel}
        onConfirm={handleConfirm}
        onCancel={() => setPending(null)}
        variant="danger"
      />
    )}
    {pending === 'rename' && onRenameContact && (
      <RenameContactModal contact={{ jid, name }} onRename={onRenameContact} onClose={() => setPending(null)} />
    )}
    </>
  )
}

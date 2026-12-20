// @scope.file app.components.sidebar
// @hash sha256:f6c770d184181157
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.accounts.registry sha256:831725c41894777d
// @ref default app.accounts.use_account_switcher sha256:de604d324a90b5ee
// @ref default app.hooks.use_hinge_posture sha256:366ce2a7954a91f3
// @ref default app.stores.app_update_store sha256:d3bfd8c88dc14aef
// @ref default app.utils.perform_logout sha256:1c6c30fe2fb7241c
// @ref default app.utils.render_loop_detector sha256:dc25e0331103611e
// @ref default sdk.core.xmppclient sha256:b72c95f8901751df
// @ref default sdk.hooks.use_room_actions sha256:f869612ddfcb37f7
// @ref default sdk.hooks.use_xmpp sha256:76968f310001964f
// @ref default sdk.react.store_hooks sha256:02e5f8f6ede323b6
// Primary navigation shell combining the icon rail, resizable desktop and hinge-aware sidebar list views, account switcher menu, and sidebar-owned modals (new message, quick chat, add contact, room creation/browse/join). Uses targeted per-slice store selectors and RegionErrorBoundary isolation to prevent post-connection render storms and contain list failures.
import React, { useState, useRef, useEffect, useCallback, type RefObject } from 'react'
import { RegionErrorBoundary } from './RegionErrorBoundary'
import { useTranslation } from 'react-i18next'
import { detectRenderLoop, trackSelectorChange } from '@/utils/renderLoopDetector'
import { useWindowDrag, useRouteSync, useFollowUnarchivedActive } from '@/hooks'
import { useHingePosture } from '@/hooks/useHingePosture'
import type { SavedOpener } from '@/hooks/useSavedOpener'
import { useModalStore } from '@/stores/modalStore'
import { useUpdateAffordance } from '@/stores/appUpdateStore'
import {
  useXMPP,
  useRoomActions,
  type Contact,
  type AdminCategory,
} from '@fluux/sdk'
import { useConnectionStore, useChatStore, useRoomStore, useEventsStore, useAdminStore } from '@fluux/sdk/react'
import { AdminDashboard } from './AdminDashboard'
import { BrowseRoomsModal } from './BrowseRoomsModal'
import { JoinRoomModal } from './JoinRoomModal'
import { Tooltip } from './Tooltip'
import { ConnectionStepSlot } from './ConnectionStep'
import { AddContactModal } from './AddContactModal'
import { CreateRoomModal } from './CreateRoomModal'
import { CreateQuickChatModal } from './CreateQuickChatModal'
import { NewMessageModal } from './NewMessageModal'
import { SettingsSidebar, type SettingsCategory, DEFAULT_SETTINGS_CATEGORY } from './settings-components'
import {
  MessageCircle,
  Hash,
  Settings,
  Users,
  Server,
  Search,
  Bookmark,
  CircleArrowUp,
} from 'lucide-react'
import { performLogout } from '@/utils/performLogout'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'
import { useAccountSwitcher } from '@/accounts/useAccountSwitcher'

// Import extracted sidebar components
import {
  type SidebarView,
  SidebarZoneContext,
  SIDEBAR_MIN_WIDTH,
  SIDEBAR_MAX_WIDTH,
  SIDEBAR_DEFAULT_WIDTH,
  SIDEBAR_WIDTH_KEY,
  IconRailNavLink,
  IconRailButton,
  ConversationList,
  ArchiveList,
  ContactList,
  RoomsList,
  SearchView,
  SavedView,
  AccountMenu,
  MessagesHeaderActions,
  ContactsHeaderActions,
  RoomsHeaderActions,
} from './sidebar-components'

// Re-export SidebarView for external use
export type { SidebarView }

interface SidebarProps {
  mobileRailOnly?: boolean
  onSelectContact?: (contact: Contact) => void
  onStartChat?: (contact: Contact) => void
  onStartChatWithJid?: (jid: string) => void
  onManageUser?: (jid: string) => void
  adminCategory?: AdminCategory | null
  onAdminCategoryChange?: (category: AdminCategory | null) => void
  // Focus zone ref for Tab cycling
  sidebarListRef?: RefObject<HTMLDivElement | null>
  // Focus zone ref for the account row (fourth Tab stop)
  accountRef?: RefObject<HTMLElement | null>
  // Active contact JID for highlighting in directory view
  activeContactJid?: string | null
  // Handler for view changes - ensures all state cleanup happens in one place
  onViewChange: (view: SidebarView) => void
  /** Opens saved messages. Owned above the sidebar and the Saved pane, so a pending room join outlives both. */
  savedOpener: SavedOpener
}

export function Sidebar({ savedOpener, mobileRailOnly = false, onSelectContact, onStartChat, onStartChatWithJid, onManageUser, adminCategory, onAdminCategoryChange, sidebarListRef, accountRef, activeContactJid, onViewChange }: SidebarProps) {
  detectRenderLoop('Sidebar')
  const { t } = useTranslation()
  // Get current view from URL
  const { sidebarView: routeView, settingsCategory, navigateToSettings, navigateToContacts } = useRouteSync()
  // Use focused selectors instead of useConnection() to avoid re-renders when unrelated values change
  // (e.g., ownResources updates shouldn't re-render the entire sidebar)
  const jid = useConnectionStore((s) => s.jid)
  // Get methods from client (not from store)
  const { client } = useXMPP()
  const accountView = useAccountRuntime()
  const accountSwitcher = useAccountSwitcher()
  const { markAllRoomsRead } = useRoomActions()
  const disconnect = (options?: { invalidateFastToken?: boolean }) =>
    client.disconnect(options)
  const isAdmin = useAdminStore((s) => s.isAdmin)
  const sidebarView = routeView === 'admin' && !isAdmin ? 'messages' : routeView
  // Use targeted store selectors instead of useChat()/useRoom() to avoid render loops.
  // Those hooks subscribe to many store properties (conversations array, messages, etc.)
  // which create new references during the post-connection initialization burst.
  const hasUnreadMessages = useChatStore((s) => {
    for (const meta of s.conversationMeta.values()) {
      if (meta.unreadCount > 0) return true
    }
    return false
  })
  const pendingRequestCount = useEventsStore((s) => s.subscriptionRequests.length)
  const roomTabTone = useRoomStore((s) => s.roomTabIndicator())

  // Diagnostic: track every selector value per render. Dev-only (guarded inside
  // trackSelectorChange). Helps pinpoint unstable selectors causing render loops.
  trackSelectorChange('Sidebar', 'jid', jid)
  trackSelectorChange('Sidebar', 'isAdmin', isAdmin)
  trackSelectorChange('Sidebar', 'hasUnreadMessages', hasUnreadMessages)
  trackSelectorChange('Sidebar', 'roomTabTone', roomTabTone)
  const { dragRegionProps } = useWindowDrag()

  // Per-modal subscriptions: the Sidebar owns these three modals and re-renders
  // only when one of THEM toggles, not when ChatLayout's modals (command palette,
  // shortcut help) open/close. Actions are stable store methods.
  const showQuickChat = useModalStore((s) => s.quickChat)
  const showAddContact = useModalStore((s) => s.addContact)
  const addContactJid = useModalStore((s) => s.addContactJid)
  const showNewMessage = useModalStore((s) => s.newMessage)
  const modalOpen = useModalStore((s) => s.open)
  const modalClose = useModalStore((s) => s.close)

  // Cross-platform "an update is available" affordance (web PWA reload / desktop
  // update modal). Hidden unless an update is actually ready.
  const { visible: updateAvailable, activate: activateUpdate } = useUpdateAffordance()

  // Archive toggle state — reset when leaving messages view
  const [showArchived, setShowArchived] = useState(false)
  useEffect(() => {
    if (sidebarView !== 'messages') setShowArchived(false)
  }, [sidebarView])

  // When the conversation you're viewing gets unarchived (by writing in it or
  // receiving a message), return to the active list so it stays in context
  // instead of vanishing from the filtered archive list.
  const activeConversationId = useChatStore((s) => s.activeConversationId)
  const isActiveArchived = useChatStore(
    (s) => s.activeConversationId != null && s.archivedConversations.has(s.activeConversationId),
  )
  const showActiveList = useCallback(() => setShowArchived(false), [])
  useFollowUnarchivedActive({ activeConversationId, isActiveArchived, showArchived, onShowActive: showActiveList })

  // Local UI state (not shared)
  const [showCreateRoom, setShowCreateRoom] = useState(false)
  const [showBrowseRooms, setShowBrowseRooms] = useState(false)
  const [showJoinRoom, setShowJoinRoom] = useState(false)
  const [isCatchingUpRooms, setIsCatchingUpRooms] = useState(false)

  // Sidebar resize state
  const [sidebarWidth, setSidebarWidth] = useState(() => {
    try {
      const saved = localStorage.getItem(SIDEBAR_WIDTH_KEY)
      if (!saved) return SIDEBAR_DEFAULT_WIDTH
      const parsed = parseInt(saved, 10)
      if (!Number.isFinite(parsed)) return SIDEBAR_DEFAULT_WIDTH
      return Math.min(SIDEBAR_MAX_WIDTH, Math.max(SIDEBAR_MIN_WIDTH, parsed))
    } catch {
      return SIDEBAR_DEFAULT_WIDTH
    }
  })
  const sidebarWidthRef = useRef(sidebarWidth)
  sidebarWidthRef.current = sidebarWidth
  const [isResizing, setIsResizing] = useState(false)
  const [isResizeHover, setIsResizeHover] = useState(false)
  const [isDesktop, setIsDesktop] = useState(() => window.innerWidth >= 768)
  const sidebarRef = useRef<HTMLElement>(null)

  // Track desktop/mobile breakpoint
  useEffect(() => {
    const mediaQuery = window.matchMedia('(min-width: 768px)')
    const handleChange = (e: MediaQueryListEvent) => setIsDesktop(e.matches)
    mediaQuery.addEventListener('change', handleChange)
    return () => mediaQuery.removeEventListener('change', handleChange)
  }, [])

  // A half-open foldable iPhone in landscape splits the window at the hinge: the rail and the
  // list end there, and the width follows the hinge rather than the saved width (.hinge-aside).
  const hinge = useHingePosture()
  const hingeColumns = isDesktop && hinge.x !== null

  // Handle resize drag
  const handleMouseDown = (e: React.MouseEvent) => {
    e.preventDefault()
    setIsResizing(true)
  }

  useEffect(() => {
    if (!isResizing) return

    const handleMouseMove = (e: MouseEvent) => {
      const rawWidth = document.documentElement.dir === 'rtl' ? window.innerWidth - e.clientX : e.clientX
      const newWidth = Math.min(SIDEBAR_MAX_WIDTH, Math.max(SIDEBAR_MIN_WIDTH, rawWidth))
      sidebarWidthRef.current = newWidth
      setSidebarWidth(newWidth)
    }

    const handleMouseUp = () => {
      setIsResizing(false)
      try {
        localStorage.setItem(SIDEBAR_WIDTH_KEY, sidebarWidthRef.current.toString())
      } catch {
        // localStorage unavailable (e.g. private browsing / quota exceeded)
      }
    }

    // Set cursor globally during resize
    document.body.style.cursor = 'ew-resize'
    document.body.style.userSelect = 'none'

    document.addEventListener('mousemove', handleMouseMove)
    document.addEventListener('mouseup', handleMouseUp)

    return () => {
      document.body.style.cursor = ''
      document.body.style.userSelect = ''
      document.removeEventListener('mousemove', handleMouseMove)
      document.removeEventListener('mouseup', handleMouseUp)
    }
  }, [isResizing])

  // Double-click to reset to default width
  const handleDoubleClick = () => {
    sidebarWidthRef.current = SIDEBAR_DEFAULT_WIDTH
    setSidebarWidth(SIDEBAR_DEFAULT_WIDTH)
    try {
      localStorage.setItem(SIDEBAR_WIDTH_KEY, SIDEBAR_DEFAULT_WIDTH.toString())
    } catch {
      // localStorage unavailable
    }
  }

  // hasUnreadMessages is computed directly via useChatStore selector above

  return (
    <aside
      ref={sidebarRef}
      className={`relative bg-fluux-sidebar chrome-sidebar flex min-h-0 overflow-hidden select-none flex-shrink-0${hingeColumns ? ' hinge-aside' : ''}`}
      style={{ width: hingeColumns ? undefined : isDesktop ? sidebarWidth : mobileRailOnly ? 'auto' : '100%' }}
    >
      {/* Icon Rail — top clearance is now provided by the desktop AppBar
          (which hosts the macOS traffic lights), so the rail just needs a small
          top padding rather than the old traffic-light gap. */}
      <div className="icon-rail flex flex-col items-center min-h-0 overflow-y-auto overflow-x-hidden pt-3 pb-safe-3 gap-2">
        {/* Yakyu Chat logo - enable with VITE_SHOW_LOGO=true */}
        {import.meta.env.VITE_SHOW_LOGO === 'true' && (
          <img
            src="/logo.png"
            alt="Yakyu Chat"
            className="size-7 mb-2 opacity-80"
            draggable={false}
          />
        )}
        <IconRailNavLink
          icon={MessageCircle}
          label={t('sidebar.messages')}
          view="messages"
          pathPrefix="/messages"
          onNavigate={onViewChange}
          showBadge={hasUnreadMessages}
          tone="strong"
        />
        <IconRailNavLink
          icon={Hash}
          label={t('sidebar.rooms')}
          view="rooms"
          pathPrefix="/rooms"
          onNavigate={onViewChange}
          showBadge={roomTabTone !== 'none'}
          // A room mention/highlight ('accent' from the SDK) is the loud tier, so
          // it shows red — same as DMs and contact requests. Plain unread stays grey.
          tone={roomTabTone === 'accent' ? 'strong' : 'neutral'}
        />
        {/* Search */}
        <IconRailNavLink
          icon={Search}
          label={t('sidebar.search')}
          view="search"
          pathPrefix="/search"
          onNavigate={onViewChange}
        />
        {/* Saved messages */}
        <IconRailNavLink
          icon={Bookmark}
          label={t('sidebar.saved')}
          view="saved"
          pathPrefix="/saved"
          onNavigate={onViewChange}
        />
        <div className="flex-1 min-h-0" />
        {/* Update available — user-triggered (web reload / desktop update modal) */}
        {updateAvailable && (
          <IconRailButton
            icon={CircleArrowUp}
            label={t('sidebar.updateAvailable')}
            active={false}
            accent
            onClick={activateUpdate}
          />
        )}
        {/* Contacts - relocated to bottom cluster; badge shows pending subscription requests */}
        <IconRailNavLink
          icon={Users}
          label={t('sidebar.contacts')}
          view="contacts"
          pathPrefix="/contacts"
          onNavigate={onViewChange}
          showBadge={pendingRequestCount > 0}
          tone="strong"
          badgeLabel={pendingRequestCount > 0 ? `${t('sidebar.contacts')} (${pendingRequestCount})` : undefined}
        />
        {/* Admin - only visible for server administrators */}
        {isAdmin && (
          <IconRailNavLink
            icon={Server}
            label={t('sidebar.admin')}
            view="admin"
            pathPrefix="/admin"
            onNavigate={onViewChange}
          />
        )}
        {/* Settings - now a regular view like others */}
        <IconRailNavLink
          icon={Settings}
          label={t('sidebar.settings')}
          view="settings"
          pathPrefix="/settings"
          onNavigate={onViewChange}
        />
      </div>

      {/* Main Content */}
      <div className={`${mobileRailOnly ? 'hidden md:flex' : 'flex'} flex-1 flex-col min-w-0 min-h-0`}>
        {/* Header - with drag region for window movement */}
        <div data-testid="sidebar-header" className="fluux-pane-header px-4 flex items-center" {...dragRegionProps}>
          <div className="flex-1 min-w-0 type-pane-title text-fluux-text">
            <ConnectionStepSlot narrowOnly>
              <h1 className="truncate">{sidebarView === 'messages' ? (showArchived ? t('messages.archivedTitle') : t('sidebar.messages'))
                : sidebarView === 'rooms' ? t('sidebar.rooms')
                : sidebarView === 'contacts' ? t('sidebar.contacts')
                : sidebarView === 'admin' ? t('sidebar.admin')
                : sidebarView === 'settings' ? t('sidebar.settings')
                : sidebarView === 'saved' ? t('saved.title')
                : t('sidebar.search')}</h1>
            </ConnectionStepSlot>
          </div>
          {sidebarView === 'messages' && (
            <MessagesHeaderActions
              showArchived={showArchived}
              onToggleArchived={() => setShowArchived((v) => !v)}
              onNewMessage={() => modalOpen('newMessage')}
            />
          )}
          {sidebarView === 'rooms' && (
            <RoomsHeaderActions
              onQuickChat={() => modalOpen('quickChat')}
              onPermanentRoom={() => setShowCreateRoom(true)}
              onJoinRoom={() => setShowJoinRoom(true)}
              onBrowseRooms={() => setShowBrowseRooms(true)}
              onCatchUpAll={() => {
                if (isCatchingUpRooms) return
                setIsCatchingUpRooms(true)
                void client.rooms.resync().finally(() => setIsCatchingUpRooms(false))
              }}
              isCatchingUp={isCatchingUpRooms}
              onMarkAllRead={markAllRoomsRead}
            />
          )}
          {sidebarView === 'contacts' && (
            <ContactsHeaderActions
              onAddContact={() => modalOpen('addContact')}
              onOpenBlocked={() => navigateToSettings('blocked')}
            />
          )}
        </div>

        {/* Content — outer div carries focus ring, inner div scrolls */}
        <div
          ref={sidebarListRef}
          tabIndex={0}
          className="focus-zone flex-1 min-h-0 p-0.5"
        >
          <div className="sidebar-scroll h-full overflow-y-auto rounded-sm py-0.5 px-0.5">
            <SidebarZoneContext.Provider value={sidebarListRef}>
              <div key={sidebarView} className={sidebarView === 'contacts' ? 'h-full' : 'h-full md:h-auto'} style={{ animation: 'sidebar-view-enter var(--fluux-duration-fast) var(--fluux-ease-standard)' }}>
              <RegionErrorBoundary region="sidebar-list">
              {sidebarView === 'messages' ? (
                showArchived ? <ArchiveList /> : <ConversationList />
              ) : sidebarView === 'contacts' ? (
                <ContactList onStartChat={onStartChat} onSelectContact={onSelectContact} onManageUser={onManageUser} activeContactJid={activeContactJid} />
              ) : sidebarView === 'rooms' ? (
                <RoomsList />
              ) : sidebarView === 'admin' ? (
                <AdminDashboard
                  activeCategory={adminCategory ?? null}
                  onCategoryChange={onAdminCategoryChange ?? (() => {})}
                />
              ) : sidebarView === 'search' ? (
                <SearchView />
              ) : sidebarView === 'saved' ? (
                <SavedView problems={savedOpener.problems} onOpen={savedOpener.open} />
              ) : sidebarView === 'settings' ? (
                <SettingsSidebar
                  activeCategory={(settingsCategory as SettingsCategory) || DEFAULT_SETTINGS_CATEGORY}
                  onCategoryChange={(category) => navigateToSettings(category)}
                />
              ) : null}
              </RegionErrorBoundary>
              </div>
            </SidebarZoneContext.Provider>
          </div>
        </div>

        {/* User panel: one account row; the menu holds presence, status, profile and the general items */}
        <div className="sidebar-account-footer px-2 pt-2 pb-safe-2 bg-fluux-sidebar border-t border-[color:var(--fluux-surface-divider)]">
          <AccountMenu
            zoneRef={accountRef}
            accountSwitcher={accountSwitcher}
            rememberAccount={accountView?.runtime.account?.remember}
            onOpenProfile={() => navigateToSettings('profile')}
            onOpenAbout={() => navigateToSettings('about')}
            onLogout={(shouldCleanLocalData) =>
              accountView
                ? accountView.registry.logout(accountView.runtime, shouldCleanLocalData)
                : performLogout({ disconnect, push: client.push, jid, shouldCleanLocalData })
            }
          />
        </div>
      </div>

      {/* Resize Handle - desktop only, and never on a hinge */}
      {!hingeColumns && <Tooltip content={t('sidebar.resizeHint')} position="right" delay={800}>
        <div
          role="separator"
          aria-orientation="vertical"
          aria-hidden="true"
          onMouseDown={handleMouseDown}
          onDoubleClick={handleDoubleClick}
          onMouseEnter={() => setIsResizeHover(true)}
          onMouseLeave={() => setIsResizeHover(false)}
          style={{ cursor: 'ew-resize' }}
          className={`hidden md:block absolute top-0 end-0 w-1 h-full z-50 transition-colors
                      ${isResizing ? 'bg-fluux-brand/40' : isResizeHover ? 'bg-fluux-brand/20' : ''}`}
        />
      </Tooltip>}

      {/* Add Contact Modal */}
      {showAddContact && (
        <AddContactModal onClose={() => modalClose('addContact')} initialJid={addContactJid} />
      )}

      {/* New Message Modal */}
      {showNewMessage && (
        <NewMessageModal
          ownJid={jid}
          onClose={() => modalClose('newMessage')}
          onPick={(jid) => onStartChatWithJid?.(jid)}
          onAddContact={() => { modalClose('newMessage'); modalOpen('addContact') }}
          onManageContacts={() => navigateToContacts()}
        />
      )}

      {/* Create Room Modal */}
      {showCreateRoom && (
        <CreateRoomModal onClose={() => setShowCreateRoom(false)} />
      )}

      {/* Quick Chat Modal */}
      {showQuickChat && (
        <CreateQuickChatModal onClose={() => modalClose('quickChat')} />
      )}

      {/* Join Room Modal */}
      {showJoinRoom && (
        <JoinRoomModal onClose={() => setShowJoinRoom(false)} />
      )}

      {/* Browse Rooms Modal */}
      {showBrowseRooms && (
        <BrowseRoomsModal onClose={() => setShowBrowseRooms(false)} />
      )}
    </aside>
  )
}

// @scope.file sdk.hooks.use_admin
// @hash sha256:fd4a3c18c5d877a5
// @ref default sdk.core.admin.last_activity_queue sha256:fdd6ed003805d638
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.modules.admin sha256:8ef1b2ec33a8045e
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Expose reactive XEP-0050 server administration state, multi-step ad-hoc command sessions, user/room pagination, and queued last-activity lookups. Guards async admin fetches with request-scope tokens so stale responses from prior accounts or vhosts are discarded.

import { useCallback, useMemo, useRef } from 'react'
import { getLocalPart } from '../core/jid'
import { LastActivityQueue } from '../core/admin/lastActivityQueue'
import { useAdminStore } from '../react/storeHooks'
import { useXMPPContext } from '../provider'
import { useSDKStores } from '../provider/SDKStoresContext'
import type { AdminCommand, AdminCommandCategory, AdminCategory, PageRequest } from '../core/types'
import { USER_COMMANDS } from './adminCommands'

/**
 * Hook for server administration via XEP-0050 Ad-Hoc Commands.
 *
 * Provides access to server admin commands discovered via Service Discovery.
 * Only available to users with admin privileges on the XMPP server.
 * Commands are executed as multi-step forms following the XEP-0050 protocol.
 *
 * @returns An object containing admin state, commands, and actions
 *
 * @example Checking admin status
 * ```tsx
 * import type { ReactElement } from 'react'
 * declare function AdminDashboard(): ReactElement
 *
 * function AdminPanel() {
 *   const { isAdmin, hasCommands } = useAdmin()
 *
 *   if (!isAdmin || !hasCommands) {
 *     return <p>Admin access not available</p>
 *   }
 *
 *   return <AdminDashboard />
 * }
 * ```
 *
 * @example Listing available commands by category
 * ```tsx
 * function CommandList() {
 *   const { commandsByCategory, executeCommand } = useAdmin()
 *
 *   return (
 *     <div>
 *       <h3>User Commands</h3>
 *       <ul>
 *         {commandsByCategory.user.map(cmd => (
 *           <li key={cmd.node}>
 *             <button onClick={() => executeCommand(cmd.node)}>
 *               {cmd.name}
 *             </button>
 *           </li>
 *         ))}
 *       </ul>
 *     </div>
 *   )
 * }
 * ```
 *
 * @example Executing a command for a specific user
 * ```tsx
 * function UserActions({ userJid }: { userJid: string }) {
 *   const { userCommands, executeCommandForUser } = useAdmin()
 *
 *   const handleDelete = async () => {
 *     await executeCommandForUser(
 *       'http://jabber.org/protocol/admin#delete-user',
 *       userJid
 *     )
 *   }
 *
 *   return <button onClick={handleDelete}>Delete User</button>
 * }
 * ```
 *
 * @example Handling multi-step command forms
 * ```tsx
 * function CommandForm() {
 *   const { currentSession, submitForm, cancelCommand, canGoBack, previousStep } = useAdmin()
 *
 *   if (!currentSession?.form) return null
 *
 *   const handleSubmit = async (formData: Record<string, string>) => {
 *     await submitForm(formData)
 *   }
 *
 *   return (
 *     <form>
 *       {currentSession.form.fields.map(field => (
 *         <div key={field.var}>{field.label}</div>
 *       ))}
 *       <button type="button" onClick={() => handleSubmit({ nick: 'alice' })}>Send</button>
 *       {canGoBack && <button type="button" onClick={previousStep}>Back</button>}
 *       <button type="submit">Submit</button>
 *       <button type="button" onClick={cancelCommand}>Cancel</button>
 *     </form>
 *   )
 * }
 * ```
 *
 * @example Browsing users and rooms
 * ```tsx
 * function EntityBrowser() {
 *   const { userList, roomList, fetchUsers, fetchRooms, loadMoreUsers } = useAdmin()
 *
 *   useEffect(() => {
 *     fetchUsers()
 *     fetchRooms()
 *   }, [])
 *
 *   return (
 *     <div>
 *       <h3>Users ({userList.pagination.count})</h3>
 *       <ul>
 *         {userList.items.map(user => (
 *           <li key={user.jid}>{user.jid}</li>
 *         ))}
 *       </ul>
 *       {userList.pagination.last && (
 *         <button onClick={loadMoreUsers}>Load More</button>
 *       )}
 *     </div>
 *   )
 * }
 * ```
 *
 * @category Hooks
 */
export function useAdmin() {
  const { client } = useXMPPContext()
  const { admin: adminStore, captureAdminRequest } = useSDKStores()

  const isAdmin = useAdminStore((s) => s.isAdmin)
  const commands = useAdminStore((s) => s.commands)
  const currentSession = useAdminStore((s) => s.currentSession)
  const isDiscovering = useAdminStore((s) => s.isDiscovering)
  const isExecuting = useAdminStore((s) => s.isExecuting)
  const targetJid = useAdminStore((s) => s.targetJid)
  const pendingSelectedUserJid = useAdminStore((s) => s.pendingSelectedUserJid)
  const stats = useAdminStore((s) => s.stats)
  const users = useAdminStore((s) => s.users)
  const vhosts = useAdminStore((s) => s.vhosts)
  const selectedVhost = useAdminStore((s) => s.selectedVhost)

  // Entity list state
  const activeCategory = useAdminStore((s) => s.activeCategory)
  const userList = useAdminStore((s) => s.userList)
  const userListFallback = useAdminStore((s) => s.userListFallback)
  const roomList = useAdminStore((s) => s.roomList)
  const mucServiceJid = useAdminStore((s) => s.mucServiceJid)
  const serverStats = useAdminStore((s) => s.serverStats)
  const isLoadingStats = useAdminStore((s) => s.isLoadingStats)

  // Group commands by category
  const commandsByCategory = useMemo(() => {
    const grouped: Record<AdminCommandCategory, AdminCommand[]> = {
      user: [],
      stats: [],
      announcement: [],
      other: [],
    }

    for (const cmd of commands) {
      grouped[cmd.category].push(cmd)
    }

    return grouped
  }, [commands])

  // Commands that can be executed on a specific user (shown in contact profile)
  const userCommands = useMemo(() => {
    return commands.filter(cmd => USER_COMMANDS.has(cmd.node))
  }, [commands])

  // Execute a command
  const executeCommand = useCallback(
    async (node: string) => {
      return client.admin.executeAdminCommand(node, 'execute')
    },
    [client]
  )

  // Submit form data for current session
  const submitForm = useCallback(
    async (formData: Record<string, string | string[]>) => {
      if (currentSession !== adminStore.getState().currentSession) {
        throw new DOMException('Admin session changed', 'AbortError')
      }
      if (currentSession?.status !== 'executing') {
        throw new Error('No active session')
      }

      // Determine action based on session state and available actions
      let action: 'complete' | 'next' = 'complete'
      if (currentSession.actions?.includes('next')) {
        action = 'next'
      }

      return client.admin.executeAdminCommand(currentSession.node, action, currentSession.sessionId, formData)
    },
    [client, adminStore, currentSession]
  )

  // Go to previous step in multi-step command
  const previousStep = useCallback(async () => {
    if (currentSession !== adminStore.getState().currentSession) {
      throw new DOMException('Admin session changed', 'AbortError')
    }
    if (currentSession?.status !== 'executing' || !currentSession.actions?.includes('prev')) {
      throw new Error('Cannot go to previous step')
    }

    return client.admin.executeAdminCommand(currentSession.node, 'prev', currentSession.sessionId)
  }, [client, adminStore, currentSession])

  // Cancel current command
  const cancelCommand = useCallback(async () => {
    if (currentSession !== adminStore.getState().currentSession) return
    await client.admin.cancelAdminCommand()
  }, [client, adminStore, currentSession])

  // Clear current session (for closing result views)
  const clearSession = useCallback(() => {
    const store = adminStore.getState()
    if (currentSession !== store.currentSession) return
    store.setCurrentSession(null)
    store.setTargetJid(null)
  }, [adminStore, currentSession])

  // Execute a command for a specific user (pre-fills accountjid)
  const executeCommandForUser = useCallback(
    async (node: string, jid: string) => {
      // Store the target JID for form pre-fill
      adminStore.getState().setTargetJid(jid)
      return client.admin.executeAdminCommand(node, 'execute')
    },
    [client, adminStore]
  )

  // Add a new user
  const addUser = useCallback(
    async (username: string, password: string) => {
      const vhost = adminStore.getState().selectedVhost
      if (!vhost) {
        throw new Error('No virtual host selected')
      }
      const jid = `${username}@${vhost}`
      // Execute add-user command with form data directly
      return client.admin.executeAdminCommand(
        'http://jabber.org/protocol/admin#add-user',
        'execute',
        undefined,
        {
          accountjid: jid,
          password: password,
          'password-verify': password,
        }
      )
    },
    [client, adminStore]
  )

  // Clear target JID
  const clearTargetJid = useCallback(() => {
    adminStore.getState().setTargetJid(null)
  }, [adminStore])

  // Clear pending selected user JID
  const clearPendingSelectedUserJid = useCallback(() => {
    adminStore.getState().setPendingSelectedUserJid(null)
  }, [adminStore])

  // Navigate to admin user management for a specific user
  // Returns the vhost if admin has rights, null otherwise
  const navigateToUserAdmin = useCallback((userJid: string): string | null => {
    const store = adminStore.getState()
    // Extract domain from JID
    const domain = userJid.split('@')[1]?.split('/')[0]
    if (!domain) return null

    // Check if admin has rights on this domain
    const adminVhosts = store.vhosts
    if (adminVhosts.length > 0 && !adminVhosts.includes(domain)) {
      // Admin doesn't have rights on this user's domain
      return null
    }

    // Set up navigation: select vhost, set pending user, switch to users category
    store.setSelectedVhost(domain)
    store.setPendingSelectedUserJid(userJid)
    store.setActiveCategory('users')

    return domain
  }, [adminStore])

  // Check if admin can manage a specific user (based on vhost rights)
  const canManageUser = useCallback((userJid: string): boolean => {
    const store = adminStore.getState()
    const domain = userJid.split('@')[1]?.split('/')[0]
    if (!domain) return false

    // If no vhosts discovered yet, or empty list, assume can manage (will be checked later)
    const adminVhosts = store.vhosts
    if (adminVhosts.length === 0) return store.isAdmin

    return adminVhosts.includes(domain)
  }, [adminStore])

  // Set selected virtual host
  const setSelectedVhost = useCallback((vhost: string | null) => {
    adminStore.getState().setSelectedVhost(vhost)
  }, [adminStore])

  // Set active category for entity list display
  const setActiveCategory = useCallback((category: AdminCategory | null) => {
    adminStore.getState().setActiveCategory(category)
  }, [adminStore])

  // Fetch structured server vital-signs for the overview dashboard.
  const fetchServerStats = useCallback(async () => {
    const isCurrent = captureAdminRequest()
    const store = adminStore.getState()
    store.setIsLoadingStats(true)
    try {
      return await client.admin.fetchServerStats(store.selectedVhost || undefined)
    } finally {
      if (isCurrent()) store.setIsLoadingStats(false)
    }
  }, [client, adminStore, captureAdminRequest])

  // Fetch available virtual hosts
  const fetchVhosts = useCallback(async () => {
    return client.admin.fetchVhosts()
  }, [client])

  // Fetch user list with pagination
  const fetchUsers = useCallback(
    async (page?: PageRequest) => {
      const isCurrent = captureAdminRequest()
      const store = adminStore.getState()
      store.setUserList({ isLoading: true, error: null })

      try {
        // Use selected vhost or fall back to default
        const vhost = store.selectedVhost || undefined
        const result = await client.admin.fetchUserList(vhost, page)
        if (!isCurrent()) throw new DOMException('Admin request cancelled', 'AbortError')
        if (page?.after) {
          // Appending to existing list
          store.appendUserList(result.users, result.pagination)
        } else {
          // Fresh fetch
          store.setUserList({
            items: result.users,
            pagination: result.pagination,
            isLoading: false,
            hasFetched: true,
          })
        }
        return result
      } catch (error) {
        if (isCurrent()) {
          store.setUserList({
            isLoading: false,
            error: error instanceof Error ? error.message : 'Failed to fetch users',
            hasFetched: true,
          })
        }
        throw error
      }
    },
    [client, adminStore, captureAdminRequest]
  )

  // Load more users (pagination helper)
  const loadMoreUsers = useCallback(async () => {
    const { pagination, isLoading } = adminStore.getState().userList
    if (isLoading || !pagination.last) return

    return fetchUsers({ after: pagination.last })
  }, [adminStore, fetchUsers])

  // Search is fully client-side over the cached full set (see AdminView filter).
  const searchUsers = useCallback((query: string) => {
    adminStore.getState().setUserList({ searchQuery: query })
  }, [adminStore])

  // Reset user list
  const resetUserList = useCallback(() => {
    adminStore.getState().resetUserList()
  }, [adminStore])

  // Discover MUC service
  const discoverMucService = useCallback(async () => {
    return client.admin.discoverMucService()
  }, [client])

  // Fetch room list with pagination
  const fetchRooms = useCallback(
    async (page?: PageRequest) => {
      const isCurrent = captureAdminRequest()
      const store = adminStore.getState()
      store.setRoomList({ isLoading: true, error: null })

      try {
        const result = await client.admin.fetchRoomList(undefined, page)
        if (!isCurrent()) throw new DOMException('Admin request cancelled', 'AbortError')
        if (page?.after) {
          // Appending to existing list
          store.appendRoomList(result.rooms, result.pagination)
        } else {
          // Fresh fetch
          store.setRoomList({
            items: result.rooms,
            pagination: result.pagination,
            isLoading: false,
            hasFetched: true,
          })
        }
        return result
      } catch (error) {
        if (isCurrent()) {
          store.setRoomList({
            isLoading: false,
            error: error instanceof Error ? error.message : 'Failed to fetch rooms',
            hasFetched: true,
          })
        }
        throw error
      }
    },
    [client, adminStore, captureAdminRequest]
  )

  // Load more rooms (pagination helper)
  const loadMoreRooms = useCallback(async () => {
    const { pagination, isLoading } = adminStore.getState().roomList
    if (isLoading || !pagination.last) return

    return fetchRooms({ after: pagination.last })
  }, [adminStore, fetchRooms])

  // Reset room list
  const resetRoomList = useCallback(() => {
    adminStore.getState().resetRoomList()
  }, [adminStore])

  // Get room options/configuration
  const getRoomOptions = useCallback(async (roomJid: string) => {
    return client.admin.fetchRoomOptions(roomJid)
  }, [client])

  // Fetch a user's last-login value (XEP-0133 get-user-lastlogin). The
  // result is a free-form, server-localized string — displayed as-is.
  const fetchUserLastLogin = useCallback(async (jid: string, lang?: string) => {
    return client.admin.fetchUserLastLogin(jid, lang)
  }, [client])

  // Check if a specific admin command is available
  const hasCommand = useCallback((commandName: string) => {
    return commands.some(cmd =>
      cmd.node === `api-commands/${commandName}` ||
      cmd.node.endsWith(`#${commandName}`)
    )
  }, [commands])

  // Queue ref for lazy last-activity fetches (constructed once, survives re-renders).
  const lastActivityQueueRef = useRef<{
    client: typeof client
    store: typeof adminStore
    isCurrent: () => boolean
    queue: LastActivityQueue
  } | null>(null)

  // Fetch the entire user directory, then stamp a point-in-time online snapshot.
  // If the server does not support get-registered-users-list (e.g. stock Prosody),
  // gracefully fall back to get-online-users-list when advertised.
  const fetchAllUsers = useCallback(async () => {
    const isCurrent = captureAdminRequest()
    const store = adminStore.getState()
    store.setUserList({ isLoading: true, error: null })
    const vhost = store.selectedVhost || undefined
    const canListRegistered = commands.length === 0 || hasCommand('get-registered-users-list')
    const canListOnline = hasCommand('get-online-users-list')

    const loadOnlineFallback = async () => {
      const online = await client.admin.fetchOnlineUserJids(vhost)
      if (!isCurrent()) return
      adminStore.getState().setOnlineJids(online)
      const items = Array.from(online)
        .sort()
        .map((jid) => ({ jid, username: getLocalPart(jid), isOnline: true }))
      adminStore.getState().setUserList({
        items,
        pagination: {},
        isLoading: false,
        error: null,
        hasFetched: true,
      })
      adminStore.getState().setUsersTruncated(false)
      adminStore.getState().setUserListFallback('online-only')
    }

    try {
      if (!canListRegistered && canListOnline) {
        await loadOnlineFallback()
        return
      }

      const { users, truncated } = await client.admin.fetchAllUsers(vhost)
      if (!isCurrent()) return

      // Online snapshot (only when the command is advertised). When unavailable,
      // leave isOnline undefined so the row hides the dot rather than showing gray.
      let stamped = users
      if (canListOnline) {
        const online = await client.admin.fetchOnlineUserJids(vhost)
        if (!isCurrent()) return
        adminStore.getState().setOnlineJids(online)
        stamped = users.map((u) => ({ ...u, isOnline: online.has(u.jid) }))
      } else {
        adminStore.getState().setOnlineJids(new Set())
      }

      adminStore.getState().setUserList({
        items: stamped,
        pagination: {},
        isLoading: false,
        error: null,
        hasFetched: true,
      })
      adminStore.getState().setUsersTruncated(truncated)
      adminStore.getState().setUserListFallback('none')
    } catch (error) {
      if (!isCurrent()) return
      if (canListOnline) {
        try {
          await loadOnlineFallback()
          return
        } catch {
          // Fall through and surface the primary error
        }
      }
      if (!isCurrent()) return
      adminStore.getState().setUserListFallback('none')
      adminStore.getState().setUserList({
        isLoading: false,
        error: error instanceof Error ? error.message : 'Failed to fetch users',
        hasFetched: true,
      })
      throw error
    }
  }, [client, adminStore, captureAdminRequest, commands.length, hasCommand])

  // Lazily fetch a single user's last activity, behind a bounded queue.
  // Prefers the admin-authenticated get-user-lastlogin command (not subject
  // to the target's presence-subscription privacy gating) when the server
  // advertises it; falls back to the peer-to-peer XEP-0012 query otherwise.
  // The fetcher (and requested `lang`) is captured once, at first call — it
  // won't pick up a `hasCommand`/language change made after the queue is
  // constructed, matching this ref's existing lazy-init pattern.
  const requestLastActivity = useCallback((jid: string, lang?: string) => {
    const store = adminStore.getState()
    if (!store.lastActivitySupported) return
    if (store.onlineJids.has(jid)) return        // online overrides last-login
    if (store.lastActivity.has(jid)) return       // already loading/loaded

    let owned = lastActivityQueueRef.current
    if (!owned || owned.client !== client || owned.store !== adminStore || !owned.isCurrent()) {
      owned?.queue.stop()
      const isCurrent = captureAdminRequest()
      const useAdminCommand = hasCommand('get-user-lastlogin')
      const queue = new LastActivityQueue({
        fetch: async (j) => {
          if (!isCurrent()) throw new DOMException('Admin request cancelled', 'AbortError')
          return useAdminCommand ? client.admin.fetchUserLastLoginActivity(j, lang) : client.admin.fetchLastActivity(j)
        },
        onResult: (j, seconds, raw) => {
          if (isCurrent()) store.setLastActivity(j, { state: 'loaded', seconds, raw })
          else queue.stop()
        },
        onUnsupported: () => {
          if (isCurrent()) store.setLastActivitySupported(false)
        },
      })
      owned = { client, store: adminStore, isCurrent, queue }
      lastActivityQueueRef.current = owned
    }

    store.setLastActivity(jid, { state: 'loading', seconds: null })
    owned.queue.enqueue(jid)
  }, [client, adminStore, captureAdminRequest, hasCommand])

  // Memoize actions object to prevent re-renders when only state changes
  const actions = useMemo(
    () => ({
      executeCommand,
      executeCommandForUser,
      addUser,
      submitForm,
      previousStep,
      cancelCommand,
      clearSession,
      clearTargetJid,
      clearPendingSelectedUserJid,
      navigateToUserAdmin,
      canManageUser,
      setSelectedVhost,
      setActiveCategory,
      fetchServerStats,
      fetchVhosts,
      fetchUsers,
      fetchAllUsers,
      loadMoreUsers,
      searchUsers,
      requestLastActivity,
      resetUserList,
      discoverMucService,
      fetchRooms,
      loadMoreRooms,
      resetRoomList,
      getRoomOptions,
      fetchUserLastLogin,
      hasCommand,
    }),
    [
      executeCommand,
      executeCommandForUser,
      addUser,
      submitForm,
      previousStep,
      cancelCommand,
      clearSession,
      clearTargetJid,
      clearPendingSelectedUserJid,
      navigateToUserAdmin,
      canManageUser,
      setSelectedVhost,
      setActiveCategory,
      fetchServerStats,
      fetchVhosts,
      fetchUsers,
      fetchAllUsers,
      loadMoreUsers,
      searchUsers,
      requestLastActivity,
      resetUserList,
      discoverMucService,
      fetchRooms,
      loadMoreRooms,
      resetRoomList,
      getRoomOptions,
      fetchUserLastLogin,
      hasCommand,
    ]
  )

  // Memoize the entire return value to prevent render loops
  return useMemo(
    () => ({
      // State
      isAdmin,
      commands,
      commandsByCategory,
      userCommands,
      currentSession,
      isDiscovering,
      isExecuting,
      targetJid,
      pendingSelectedUserJid,
      stats,
      users,
      vhosts,
      selectedVhost,

      // Entity list state
      activeCategory,
      userList,
      userListFallback,
      roomList,
      mucServiceJid,
      serverStats,
      isLoadingStats,

      // Computed
      hasCommands: commands.length > 0,
      hasUserCommands: userCommands.length > 0,
      isSessionActive: currentSession !== null && currentSession.status === 'executing',
      canGoBack: currentSession?.actions?.includes('prev') ?? false,
      canGoNext: currentSession?.actions?.includes('next') ?? false,
      hasMoreUsers: Boolean(userList.pagination.last),
      hasMoreRooms: Boolean(roomList.pagination.last),

      // Actions (spread memoized actions)
      ...actions,
    }),
    [
      isAdmin,
      commands,
      commandsByCategory,
      userCommands,
      currentSession,
      isDiscovering,
      isExecuting,
      targetJid,
      pendingSelectedUserJid,
      stats,
      users,
      vhosts,
      selectedVhost,
      activeCategory,
      userList,
      userListFallback,
      roomList,
      mucServiceJid,
      serverStats,
      isLoadingStats,
      actions,
    ]
  )
}

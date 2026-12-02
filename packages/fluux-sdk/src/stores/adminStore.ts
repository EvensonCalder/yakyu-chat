// @scope.file sdk.stores.admin_store
// @hash sha256:a9f351adaafd0428
// Owns XEP-0050/XEP-0133 server administration state: admin privileges, discovered ad-hoc commands, command sessions, server stats, and paginated user/room lists. Scopes request lifecycles to the owning connection store via captureRequest so stale responses are dropped across reconnects or account switches.

import { createStore } from 'zustand/vanilla'
import { connectionStore } from './connectionStore'
import type {
  AdminCommand,
  AdminSession,
  AdminUser,
  AdminRoom,
  EntityListState,
  PageInfo,
  AdminCategory,
  ServerStats,
  LastActivityEntry,
} from '../core/types'

// Re-export for convenience
export type { AdminCommand, AdminSession, DataForm, DataFormField, AdminNote } from '../core/types'

/**
 * Admin statistics for the dashboard.
 *
 * @category Admin
 */
export interface AdminStats {
  onlineUsers: number | null
  registeredUsers: number | null
  lastFetched: Date | null
}

// Initial state for entity lists
const initialEntityListState = <T>(): EntityListState<T> => ({
  items: [],
  pagination: {},
  isLoading: false,
  error: null,
  searchQuery: '',
  hasFetched: false,
})

/**
 * Admin state interface for server administration via XEP-0050 Ad-Hoc Commands.
 *
 * Manages admin privileges, available commands, command execution sessions,
 * and entity lists (users, rooms). Admin commands are discovered via XEP-0133
 * Service Administration and executed as multi-step forms.
 *
 * @remarks
 * Most applications should use the `useAdmin` hook instead of accessing this
 * store directly. The hook provides a cleaner API with memoized actions.
 *
 * @example Direct store access (advanced)
 * ```ts
 * import { adminStore } from '@fluux/sdk'
 *
 * // Check if current user is admin
 * const isAdmin = adminStore.getState().isAdmin
 *
 * // Get available commands
 * const commands = adminStore.getState().commands
 *
 * // Subscribe to command execution state
 * adminStore.subscribe((state) => {
 *   if (state.currentSession?.status === 'completed') {
 *     console.log('Command completed:', state.currentSession.note)
 *   }
 * })
 * ```
 *
 * @category Stores
 */
export interface AdminState {
  // Whether the current user has admin privileges (discovered via XEP-0133)
  isAdmin: boolean
  // Available admin commands from the server
  commands: AdminCommand[]
  // Current command execution session
  currentSession: AdminSession | null
  // Loading states
  isDiscovering: boolean
  isExecuting: boolean

  // Pre-filled JID for user-specific commands (from profile view)
  targetJid: string | null

  // Pending user to select when navigating to users list (from roster context menu)
  pendingSelectedUserJid: string | null

  // Dashboard state (legacy)
  stats: AdminStats
  users: string[]  // List of registered users (JIDs) - legacy
  vhosts: string[]  // Available virtual hosts
  selectedVhost: string | null  // Currently selected vhost

  // Entity list management (new)
  activeCategory: AdminCategory | null
  userList: EntityListState<AdminUser>
  roomList: EntityListState<AdminRoom>
  mucServiceJid: string | null

  // User-list extras (online snapshot + lazy last-activity)
  onlineJids: Set<string>
  lastActivity: Map<string, LastActivityEntry>
  lastActivitySupported: boolean
  usersTruncated: boolean
  userListFallback: 'none' | 'online-only'

  // Server overview vital-signs (new)
  serverStats: ServerStats | null
  isLoadingStats: boolean

  // Actions
  setIsAdmin: (isAdmin: boolean) => void
  setCommands: (commands: AdminCommand[]) => void
  setCurrentSession: (session: AdminSession | null) => void
  setIsDiscovering: (loading: boolean) => void
  setIsExecuting: (loading: boolean) => void
  setTargetJid: (jid: string | null) => void
  setPendingSelectedUserJid: (jid: string | null) => void
  setStats: (stats: Partial<AdminStats>) => void
  setUsers: (users: string[]) => void
  setVhosts: (vhosts: string[]) => void
  setSelectedVhost: (vhost: string | null) => void

  // Entity list actions
  setActiveCategory: (category: AdminCategory | null) => void
  setUserList: (state: Partial<EntityListState<AdminUser>>) => void
  appendUserList: (items: AdminUser[], pagination: PageInfo) => void
  resetUserList: () => void
  setRoomList: (state: Partial<EntityListState<AdminRoom>>) => void
  appendRoomList: (items: AdminRoom[], pagination: PageInfo) => void
  resetRoomList: () => void
  setMucServiceJid: (jid: string | null) => void
  setOnlineJids: (jids: Set<string>) => void
  setLastActivity: (jid: string, entry: LastActivityEntry) => void
  setLastActivitySupported: (supported: boolean) => void
  setUsersTruncated: (truncated: boolean) => void
  setUserListFallback: (fallback: 'none' | 'online-only') => void
  setServerStats: (stats: ServerStats | null) => void
  setIsLoadingStats: (loading: boolean) => void

  // Getters
  getCurrentSession: () => AdminSession | null
  getMucServiceJid: () => string | null

  reset: () => void
}

const initialStats: AdminStats = {
  onlineUsers: null,
  registeredUsers: null,
  lastFetched: null,
}

const initialState = () => ({
  isAdmin: false,
  commands: [] as AdminCommand[],
  currentSession: null as AdminSession | null,
  isDiscovering: false,
  isExecuting: false,
  targetJid: null as string | null,
  pendingSelectedUserJid: null as string | null,
  stats: initialStats,
  users: [] as string[],
  vhosts: [] as string[],
  selectedVhost: null as string | null,
  // Entity list management
  activeCategory: null as AdminCategory | null,
  userList: initialEntityListState<AdminUser>(),
  roomList: initialEntityListState<AdminRoom>(),
  mucServiceJid: null as string | null,
  onlineJids: new Set<string>(),
  lastActivity: new Map<string, LastActivityEntry>(),
  lastActivitySupported: true,
  usersTruncated: false,
  userListFallback: 'none' as 'none' | 'online-only',
  serverStats: null as ServerStats | null,
  isLoadingStats: false,
})

export function createAdminStore(connection: typeof connectionStore) {
  let generation = 0
  const store = createStore<AdminState>((set, get) => ({
  ...initialState(),

  setIsAdmin: (isAdmin) => set({ isAdmin }),

  setCommands: (commands) => set({ commands }),

  setCurrentSession: (session) => set({ currentSession: session }),

  setIsDiscovering: (loading) => set({ isDiscovering: loading }),

  setIsExecuting: (loading) => set({ isExecuting: loading }),

  setTargetJid: (jid) => set({ targetJid: jid }),

  setPendingSelectedUserJid: (jid) => set({ pendingSelectedUserJid: jid }),

  setStats: (stats) => set((state) => ({
    stats: { ...state.stats, ...stats },
  })),

  setUsers: (users) => set({ users }),

  setVhosts: (vhosts) => set({ vhosts }),

  setSelectedVhost: (vhost) => set({ selectedVhost: vhost }),

  // Entity list actions
  setActiveCategory: (category) => set({ activeCategory: category }),

  setUserList: (update) => set((state) => ({
    userList: { ...state.userList, ...update },
  })),

  appendUserList: (items, pagination) => set((state) => ({
    userList: {
      ...state.userList,
      items: [...state.userList.items, ...items],
      pagination,
      isLoading: false,
    },
  })),

  resetUserList: () => set({
    userList: initialEntityListState<AdminUser>(),
    userListFallback: 'none',
  }),

  setRoomList: (update) => set((state) => ({
    roomList: { ...state.roomList, ...update },
  })),

  appendRoomList: (items, pagination) => set((state) => ({
    roomList: {
      ...state.roomList,
      items: [...state.roomList.items, ...items],
      pagination,
      isLoading: false,
    },
  })),

  resetRoomList: () => set({
    roomList: initialEntityListState<AdminRoom>(),
  }),

  setMucServiceJid: (jid) => set({ mucServiceJid: jid }),

  setOnlineJids: (jids) => set({ onlineJids: jids }),

  setLastActivity: (jid, entry) => set((state) => {
    const next = new Map(state.lastActivity)
    next.set(jid, entry)
    return { lastActivity: next }
  }),

  setLastActivitySupported: (supported) => set({ lastActivitySupported: supported }),

  setUsersTruncated: (truncated) => set({ usersTruncated: truncated }),

  setUserListFallback: (fallback) => set({ userListFallback: fallback }),

  setServerStats: (stats) => set({ serverStats: stats }),

  setIsLoadingStats: (loading) => set({ isLoadingStats: loading }),

  // Getters
  getCurrentSession: () => get().currentSession,
  getMucServiceJid: () => get().mucServiceJid,

  reset: () => {
    generation++
    set(initialState())
  },
}))

  const dispose = connection.subscribe((state, previous) => {
    const live = state.status === 'online' || state.status === 'verifying'
    const wasLive = previous.status === 'online' || previous.status === 'verifying'
    if (state.jid !== previous.jid || live !== wasLive) {
      store.getState().reset()
    }
  })
  return {
    store,
    dispose,
    captureRequest: () => {
      const current = generation
      return () => current === generation
    },
  }
}

const globalAdmin = createAdminStore(connectionStore)
export const adminStore = globalAdmin.store
export const captureAdminStoreRequest = globalAdmin.captureRequest

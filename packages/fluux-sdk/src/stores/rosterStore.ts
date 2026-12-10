// @scope.file sdk.stores.roster_store
// @hash sha256:58ec42640e3236c0
// @ref default sdk.core.consistent_color sha256:fd3e9a6a5fad08e5
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.stores.shared.contain_subscriber_errors sha256:53db3bbd32761ccc
// @ref default sdk.utils.presence_utils sha256:a6c3b2b5e6e87421
// Manages the XMPP contact roster, multi-resource presence aggregation by priority/show rank, avatars, and XEP-0392 consistent light/dark contact colors. Contains subscriber exceptions and returns stable empty array references for empty derived lists.

import { createStore } from 'zustand/vanilla'
import { containSubscriberErrors } from './shared/containSubscriberErrors'
import type { Contact, PresenceStatus, PresenceShow, ResourcePresence } from '../core/types'
import { getBareJid, getResource } from '../core/jid'
import { getPresenceRank, getPresenceFromShow } from '../utils/presenceUtils'
import {
  generateConsistentColorHexSync,
  LIGHT_THEME_DEFAULTS,
  DARK_THEME_DEFAULTS,
} from '../core/consistentColor'

/**
 * Calculate XEP-0392 consistent colors for a contact.
 * Returns both light and dark theme variants.
 */
function calculateContactColors(jid: string): { colorLight: string; colorDark: string } {
  return {
    colorLight: generateConsistentColorHexSync(jid, LIGHT_THEME_DEFAULTS),
    colorDark: generateConsistentColorHexSync(jid, DARK_THEME_DEFAULTS),
  }
}

/**
 * Stable empty array reference to prevent infinite re-renders.
 * When computed selectors return empty results, they should return this
 * constant instead of creating a new [] instance each time.
 */
const EMPTY_CONTACT_ARRAY: Contact[] = []
const EMPTY_CONTACT_ENTRIES: string[] = []

/**
 * Roster state interface for the contact list (buddy list).
 *
 * Manages contacts, presence state aggregation across multiple resources,
 * and avatar information. Handles the complexity of XMPP presence where
 * a single contact may be online from multiple devices simultaneously.
 *
 * @remarks
 * Most applications should use the `useRoster` hook instead of accessing this
 * store directly. The hook provides a cleaner API with memoized actions.
 *
 * Presence aggregation rules:
 * 1. Highest priority resource wins
 * 2. On priority tie, "best" presence wins (chat > online > away > xa > dnd)
 * 3. Returns offline only when no resources are connected
 *
 * @example Direct store access (advanced)
 * ```ts
 * import { rosterStore } from '@fluux/sdk'
 *
 * // Get sorted contacts (online first)
 * const contacts = rosterStore.getState().sortedContacts()
 *
 * // Subscribe to roster changes
 * rosterStore.subscribe((state) => {
 *   console.log('Contacts updated:', state.contacts.size)
 * })
 *
 * // Check if JID is a known contact
 * const isContact = rosterStore.getState().hasContact('user@example.com')
 * ```
 *
 * @category Stores
 */
interface RosterState {
  /** Published UI snapshot; SDK presence ingress is coalesced for up to 16 ms. */
  contacts: Map<string, Contact>
  /** Cached avatar URLs for non-roster 1:1 peers (promoted automatically if added to roster). */
  nonRosterAvatars: Map<string, string>
  isLoaded: boolean
  accountJid: string | null

  // Actions
  setContacts: (contacts: Contact[], accountJid?: string | null) => void
  switchAccount: (jid: string) => void
  addOrUpdateContact: (contact: Contact) => void
  updateContact: (jid: string, update: Partial<Contact>) => void
  updatePresence: (
    fullJid: string,
    show: PresenceShow | null,
    priority: number,
    statusMessage?: string,
    lastInteraction?: Date,
    client?: string
  ) => void
  removePresence: (fullJid: string) => void
  /** SDK ingress: aggregate immediately, publish a single snapshot after 16 ms. */
  queuePresence: RosterState['updatePresence']
  queuePresenceRemoval: RosterState['removePresence']
  queueAvatar: RosterState['updateAvatar']
  flushPresence: () => void
  setPresenceError: (jid: string, error: string) => void
  updateAvatar: (jid: string, avatar: string | null, avatarHash?: string) => void
  removeContact: (jid: string) => void
  hasContact: (jid: string) => boolean
  /** Includes pending SDK presence so protocol callbacks observe wire-order aggregation. */
  getContact: (jid: string) => Contact | undefined
  /** Resolve avatar URL for either a roster contact or a cached non-roster 1:1 peer. */
  getAvatar: (jid: string) => string | undefined
  getOfflineContacts: () => Contact[]
  resetAllPresence: () => void
  reset: () => void

  // Computed
  onlineContacts: () => Contact[]
  sortedContacts: () => Contact[]
  /**
   * Sidebar-ordered contact entries, each encoded as `<group> <jid>` where group is
   * `online` (any non-offline presence) | `offline` | `errored`, sorted by name within
   * each group. Cached by snapshot and retained when names/grouping are unchanged,
   * so ContactList subscribes to this instead of the full Contact objects: a presence
   * flap that stays in the same group (e.g. online<->away) does NOT re-render the list,
   * and each ContactItem self-subscribes to its own contact by jid.
   */
  contactSidebarEntries: () => string[]
}

/**
 * Compute aggregated presence from all resources
 * Rules:
 * 1. Highest priority resource wins
 * 2. On priority tie, "best" presence wins (chat > online > away > xa > dnd)
 * 3. Returns offline only when no resources
 */
function computeAggregatedPresence(resources: Map<string, ResourcePresence>): {
  presence: PresenceStatus
  statusMessage?: string
  lastInteraction?: Date
} {
  if (resources.size === 0) {
    return { presence: 'offline' }
  }

  // Find the best resource: highest priority, then best presence
  let bestResource: ResourcePresence | null = null

  for (const resource of resources.values()) {
    if (!bestResource) {
      bestResource = resource
      continue
    }

    // Higher priority wins
    if (resource.priority > bestResource.priority) {
      bestResource = resource
    } else if (resource.priority === bestResource.priority) {
      // Same priority: better presence wins
      if (getPresenceRank(resource.show) < getPresenceRank(bestResource.show)) {
        bestResource = resource
      }
    }
  }

  return {
    presence: getPresenceFromShow(bestResource!.show),
    statusMessage: bestResource!.status,
    lastInteraction: bestResource!.lastInteraction,
  }
}

function withPresence(
  existing: Contact,
  fullJid: string,
  show: PresenceShow | null,
  priority: number,
  statusMessage?: string,
  lastInteraction?: Date,
  client?: string,
): Contact {
  const resources = new Map(existing.resources)
  resources.set(getResource(fullJid) || '', { show, priority, status: statusMessage, lastInteraction, client })
  return { ...existing, resources, ...computeAggregatedPresence(resources), presenceError: undefined }
}

function withoutPresence(existing: Contact, fullJid: string): Contact {
  const resources = new Map(existing.resources)
  resources.delete(getResource(fullJid) || '')
  const aggregated = computeAggregatedPresence(resources)
  return {
    ...existing,
    presence: aggregated.presence,
    statusMessage: aggregated.statusMessage,
    lastInteraction: aggregated.lastInteraction,
    resources: resources.size > 0 ? resources : undefined,
    lastSeen: aggregated.presence === 'offline' && existing.presence !== 'offline'
      ? new Date() : existing.lastSeen,
  }
}

function withAvatar(existing: Contact, avatar: string | null, avatarHash?: string): Contact {
  return {
    ...existing,
    avatar: avatar ?? undefined,
    avatarHash: avatarHash ?? (avatar === null ? undefined : existing.avatarHash),
  }
}

function sidebarGroup(contact: Contact): string {
  return contact.presenceError ? 'errored' : contact.presence === 'offline' ? 'offline' : 'online'
}

export const createRosterStore = () => createStore<RosterState>()(containSubscriberErrors((set, get) => {
  let _cachedSortedContacts: Contact[] = EMPTY_CONTACT_ARRAY
  let _cachedSortedContactsSource: Map<string, Contact> | null = null
  let _cachedOnlineContacts: Contact[] = EMPTY_CONTACT_ARRAY
  let _cachedOnlineContactsSource: Map<string, Contact> | null = null
  // Pending contacts are immutable replacements, not mutations of published snapshots.
  // Protocol consumers read these through getContact before the UI snapshot is published.
  const pending = new Map<string, Contact>()
  let timer: ReturnType<typeof setTimeout> | undefined
  const cancelPresence = () => {
    if (timer !== undefined) clearTimeout(timer)
    timer = undefined
    pending.clear()
  }
  const flushPresence = () => {
    if (pending.size === 0) return
    const contacts = new Map(get().contacts)
    for (const [jid, contact] of pending) contacts.set(jid, contact)
    cancelPresence()
    set({ contacts })
  }
  const resolveContactKey = (fullJid: string): string => {
    const raw = getBareJid(fullJid)
    const stateContacts = get().contacts
    if (pending.has(raw) || stateContacts.has(raw)) return raw
    const lower = raw.toLowerCase()
    if (pending.has(lower) || stateContacts.has(lower)) return lower
    return raw
  }
  const queue = (fullJid: string, update: (contact: Contact) => Contact) => {
    const jid = resolveContactKey(fullJid)
    const existing = pending.get(jid) ?? get().contacts.get(jid)
    if (!existing) return
    pending.set(jid, update(existing))
    timer ??= setTimeout(flushPresence, 16)
  }
  const writeAvatar = (jid: string, avatar: string | null, avatarHash?: string) => {
    const cleanJid = getBareJid(jid)
    const existing = get().contacts.get(cleanJid)
    if (existing) {
      const nextAvatar = avatar ?? undefined
      const nextHash = avatarHash ?? (avatar === null ? undefined : existing.avatarHash)
      if (
        existing.avatar === nextAvatar &&
        existing.avatarHash === nextHash &&
        !get().nonRosterAvatars.has(cleanJid)
      ) {
        return
      }
      const contacts = new Map(get().contacts)
      contacts.set(cleanJid, withAvatar(existing, avatar, avatarHash))
      if (get().nonRosterAvatars.has(cleanJid)) {
        const nonRosterAvatars = new Map(get().nonRosterAvatars)
        nonRosterAvatars.delete(cleanJid)
        set({ contacts, nonRosterAvatars })
      } else {
        set({ contacts })
      }
      return
    }
    const prev = get().nonRosterAvatars.get(cleanJid)
    const nextVal = avatar ?? undefined
    if (prev === nextVal) return
    const nonRosterAvatars = new Map(get().nonRosterAvatars)
    if (nextVal) nonRosterAvatars.set(cleanJid, nextVal)
    else nonRosterAvatars.delete(cleanJid)
    set({ nonRosterAvatars })
  }
  let sidebarSource: Map<string, Contact> | undefined
  let sidebarEntries = EMPTY_CONTACT_ENTRIES

  return {
    contacts: new Map(),
    nonRosterAvatars: new Map(),
    isLoaded: false,
    accountJid: null,

    setContacts: (contacts, accountJid = get().accountJid) => {
      cancelPresence()
      const currentNonRoster = get().nonRosterAvatars
      let nextNonRoster = currentNonRoster
      const map = new Map<string, Contact>()
      contacts.forEach(c => {
        const colors = calculateContactColors(c.jid)
        const promotedAvatar = !c.avatar ? nextNonRoster.get(c.jid) : undefined
        if (promotedAvatar !== undefined || nextNonRoster.has(c.jid)) {
          if (nextNonRoster === currentNonRoster) {
            nextNonRoster = new Map(currentNonRoster)
          }
          nextNonRoster.delete(c.jid)
        }
        map.set(c.jid, {
          ...c,
          ...(promotedAvatar ? { avatar: promotedAvatar } : {}),
          ...colors,
        })
      })
      set({
        contacts: map,
        ...(nextNonRoster !== currentNonRoster ? { nonRosterAvatars: nextNonRoster } : {}),
        isLoaded: true,
        accountJid,
      })
    },

    switchAccount: (accountJid) => {
      if (get().accountJid === accountJid) return
      cancelPresence()
      set({ contacts: new Map(), nonRosterAvatars: new Map(), isLoaded: false, accountJid })
    },

    addOrUpdateContact: (contact) => {
      flushPresence()
      set((state) => {
        const newContacts = new Map(state.contacts)
        const existing = newContacts.get(contact.jid)
        let nextNonRoster = state.nonRosterAvatars
        const promotedAvatar = !contact.avatar && !existing?.avatar
          ? nextNonRoster.get(contact.jid)
          : undefined
        if (nextNonRoster.has(contact.jid)) {
          nextNonRoster = new Map(nextNonRoster)
          nextNonRoster.delete(contact.jid)
        }
        if (existing) {
          // Preserve presence state and colors when updating
          newContacts.set(contact.jid, {
            ...existing,
            ...contact,
            ...(promotedAvatar ? { avatar: promotedAvatar } : {}),
            presence: existing.presence,
          })
        } else {
          // Calculate colors for new contacts
          const colors = calculateContactColors(contact.jid)
          newContacts.set(contact.jid, {
            ...contact,
            ...(promotedAvatar ? { avatar: promotedAvatar } : {}),
            ...colors,
          })
        }
        return {
          contacts: newContacts,
          ...(nextNonRoster !== state.nonRosterAvatars ? { nonRosterAvatars: nextNonRoster } : {}),
        }
      })
    },

    updateContact: (jid, update) => {
      flushPresence()
      set((state) => {
        const existing = state.contacts.get(jid)
        if (!existing) return state
        const newContacts = new Map(state.contacts)
        newContacts.set(jid, { ...existing, ...update })
        return { contacts: newContacts }
      })
    },

    updatePresence: (...args) => {
      flushPresence()
      const jid = resolveContactKey(args[0])
      const existing = get().contacts.get(jid)
      if (!existing) return
      const contacts = new Map(get().contacts)
      contacts.set(jid, withPresence(existing, ...args))
      set({ contacts })
    },

    removePresence: (fullJid) => {
      flushPresence()
      const jid = resolveContactKey(fullJid)
      const existing = get().contacts.get(jid)
      if (!existing) return
      const contacts = new Map(get().contacts)
      contacts.set(jid, withoutPresence(existing, fullJid))
      set({ contacts })
    },

    queuePresence: (...args) => queue(args[0], c => withPresence(c, ...args)),
    queuePresenceRemoval: (fullJid) => queue(fullJid, c => withoutPresence(c, fullJid)),
    flushPresence,

    setPresenceError: (jid, error) => {
      flushPresence()
      set((state) => {
        const existing = state.contacts.get(jid)
        if (!existing) return state
        const newContacts = new Map(state.contacts)
        // Clear resources when setting error - stale resource data should not
        // override the error state when removePresence recalculates
        newContacts.set(jid, {
          ...existing,
          presence: 'offline',
          presenceError: error,
          resources: undefined,
          statusMessage: undefined,
        })
        return { contacts: newContacts }
      })
    },

    updateAvatar: (jid, avatar, avatarHash) => {
      flushPresence()
      writeAvatar(jid, avatar, avatarHash)
    },

    queueAvatar: (jid, avatar, avatarHash) => {
      const cleanJid = getBareJid(jid)
      const queued = pending.get(cleanJid)
      if (queued) {
        const nextAvatar = avatar ?? undefined
        const nextHash = avatarHash ?? (avatar === null ? undefined : queued.avatarHash)
        if (queued.avatar === nextAvatar && queued.avatarHash === nextHash) return
        pending.set(cleanJid, withAvatar(queued, avatar, avatarHash))
      } else {
        writeAvatar(cleanJid, avatar, avatarHash)
      }
    },

    removeContact: (jid) => {
      flushPresence()
      set((state) => {
        if (!state.contacts.has(jid)) return state
        const newContacts = new Map(state.contacts)
        newContacts.delete(jid)
        return { contacts: newContacts }
      })
    },

    hasContact: (jid) => get().contacts.has(jid),

    getContact: (jid) => pending.get(jid) ?? get().contacts.get(jid),

    getAvatar: (jid) => {
      const clean = getBareJid(jid)
      return (pending.get(clean) ?? get().contacts.get(clean))?.avatar ?? get().nonRosterAvatars.get(clean)
    },

    getOfflineContacts: () => {
      const result = Array.from(get().contacts.values())
        .filter(c => c.presence === 'offline')
      return result.length > 0 ? result : EMPTY_CONTACT_ARRAY
    },

    resetAllPresence: () => {
      flushPresence()
      set((state) => {
        const newContacts = new Map(state.contacts)
        for (const [jid, contact] of newContacts) {
          newContacts.set(jid, {
            ...contact,
            presence: 'offline',
            statusMessage: undefined,
            presenceError: undefined,
            resources: undefined,  // Clear all resource presence
            lastSeen: contact.presence !== 'offline' ? new Date() : contact.lastSeen,
          })
        }
        return { contacts: newContacts }
      })
    },

    reset: () => {
      cancelPresence()
      set({ contacts: new Map(), nonRosterAvatars: new Map(), isLoaded: false, accountJid: null })
    },

    onlineContacts: () => {
      const contacts = get().contacts
      if (contacts === _cachedOnlineContactsSource) return _cachedOnlineContacts
      _cachedOnlineContactsSource = contacts
      const result = Array.from(contacts.values())
        .filter(c => c.presence !== 'offline')
      _cachedOnlineContacts = result.length > 0 ? result : EMPTY_CONTACT_ARRAY
      return _cachedOnlineContacts
    },

    sortedContacts: () => {
      const contacts = get().contacts
      if (contacts === _cachedSortedContactsSource) return _cachedSortedContacts
      _cachedSortedContactsSource = contacts
      const presenceOrder: Record<PresenceStatus, number> = {
        online: 0,
        away: 1,
        dnd: 2,
        offline: 3,
      }

      const result = Array.from(contacts.values())
        .sort((a, b) => {
          const presenceDiff = presenceOrder[a.presence] - presenceOrder[b.presence]
          if (presenceDiff !== 0) return presenceDiff
          return a.name.localeCompare(b.name)
        })
      _cachedSortedContacts = result.length > 0 ? result : EMPTY_CONTACT_ARRAY
      return _cachedSortedContacts
    },

    contactSidebarEntries: () => {
      const contacts = get().contacts
      if (contacts === sidebarSource) return sidebarEntries
      // A new snapshot need not change the sidebar order: status, resource and avatar
      // updates within a group retain the cached strings without sorting again.
      let unchanged = sidebarSource?.size === contacts.size
      const previousKeys = sidebarSource?.keys()
      if (unchanged) {
        for (const [jid, contact] of contacts) {
          const previous = sidebarSource!.get(jid)
          if (previousKeys!.next().value !== jid || !previous || previous.name !== contact.name ||
            sidebarGroup(previous) !== sidebarGroup(contact)) {
            unchanged = false
            break
          }
        }
      }
      sidebarSource = contacts
      if (unchanged) return sidebarEntries
      if (contacts.size === 0) return (sidebarEntries = EMPTY_CONTACT_ENTRIES)
      const online: Contact[] = []
      const offline: Contact[] = []
      const errored: Contact[] = []
      for (const c of contacts.values()) {
        if (c.presenceError) errored.push(c)
        else if (c.presence !== 'offline') online.push(c)
        else offline.push(c)
      }
      const byName = (a: Contact, b: Contact) => a.name.localeCompare(b.name)
      online.sort(byName)
      offline.sort(byName)
      errored.sort(byName)
      return (sidebarEntries = [
        ...online.map((c) => `online ${c.jid}`),
        ...offline.map((c) => `offline ${c.jid}`),
        ...errored.map((c) => `errored ${c.jid}`),
      ])
    },
  }
}))

export const rosterStore = createRosterStore()
export type { RosterState }

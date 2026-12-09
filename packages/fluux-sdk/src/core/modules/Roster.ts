// @scope.file sdk.core.modules.roster
// @hash sha256:2f9656b96dbf7cc0
// @ref default sdk.avatar.entity_state sha256:fd82181f5c418205
// @ref default sdk.core.caps sha256:f25f10e6dd74780e
// @ref default sdk.core.clients sha256:14dd4cf7f0b726b4
// @ref default sdk.core.jid sha256:c00739073e04c890
// @ref default sdk.core.logger sha256:31434abac5cb53fc
// @ref default sdk.core.modules.entity_time sha256:aa661340b372456f
// @ref default sdk.core.modules.last_activity sha256:b8ed6c0eb9c85319
// @ref default sdk.privacy.presence_request sha256:87928d498a4227b2
// @ref default sdk.utils.avatar_cache sha256:c4db9566663615e8
// @ref default sdk.utils.uuid sha256:b50b6d8792ea2067
// @ref default sdk.utils.xmpp_error sha256:d9e554d6d865e591
// Implements RFC 6121 roster management, presence broadcasting/probing, XEP-0115 entity capabilities, and subscription/presence-sharing controls, delegating timezone and last-seen lookups to `EntityTime` and `LastActivity`. Exports broad `ROSTER_CLAIMS` intentionally outranked by MUC's narrower presence claims regardless of registration order.

import { deleteAvatarHash } from '../../utils/avatarCache'
import { xml, Element } from '@xmpp/client'
import { BaseModule, type ModuleDependencies } from './BaseModule'
import { getBareJid, getLocalPart, getResource } from '../jid'
import { generateUUID } from '../../utils/uuid'
import { calculateCapsHash, getCapsNode } from '../caps'
import { getClientName } from '../clients'
import { PRESENCE_PRIORITY } from '../config'
import {
  NS_CAPS,
  NS_VCARD_UPDATE,
  NS_IDLE,
} from '../namespaces'
import type { PresenceShow, Contact } from '../types'
import { parseXMPPError, formatXMPPError } from '../../utils/xmppError'
import { logInfo } from '../logger'
import type { StanzaClaim } from '../stanzaRouting'
import type { EntityTime } from './EntityTime'
import type { LastActivity } from './LastActivity'

/**
 * Roster and presence management module.
 *
 * Handles contact list (buddy list) operations and presence:
 * - Roster management: fetch, add, remove, rename contacts
 * - Presence handling: online/away/dnd status, caps, idle time
 * - Subscription management: accept/reject subscription requests
 * - XEP-0115: Entity Capabilities (client identification)
 * - XEP-0153: vCard-Based Avatars (legacy avatar updates via presence)
 * - XEP-0319: Last User Interaction in Presence
 *
 * @remarks
 * Presence is aggregated across multiple resources per contact.
 * The module handles both incoming presence stanzas and outgoing
 * presence broadcasts to contacts and joined MUC rooms.
 *
 * @example
 * ```typescript
 * // Access via XMPPClient
 * client.contacts.addContact('user@example.com', 'Display Name')
 * client.contacts.removeContact('user@example.com')
 * client.contacts.setPresence('away', 'Be right back')
 * client.contacts.acceptSubscription('user@example.com')
 * ```
 *
 * @category Modules
 */
/** Stanza shapes this module may handle. Exported so the routing test
 * checks the real claims rather than a copy of them. */
export const ROSTER_CLAIMS: readonly StanzaClaim[] = [
    // Only roster pushes belong to stanza routing. A `get` reply is owned by
    // the caller awaiting sendIQ: routing it here would replace the whole
    // roster and discard live presence resources.
    { kind: 'iq', type: 'set', child: { name: 'query', ns: 'jabber:iq:roster' } },
    { kind: 'presence' },
  ]

function preApproved(value?: string): boolean {
  return value === 'true' || value === '1'
}

export class Roster extends BaseModule {
  private capsHash: string | null = null
  private capsRevision = 0
  /** Track JIDs for which we received 'unsubscribed' but haven't seen the roster push yet */
  private _pendingSubscriptionDenials = new Set<string>()

  constructor(
    deps: ModuleDependencies,
    private readonly entityTime?: EntityTime,
    private readonly lastActivity?: LastActivity,
  ) {
    super(deps)
  }

  /** Return a contact's UTC offset in minutes, or null when unavailable. */
  async getLocalTimeOffset(bareJid: string): Promise<number | null> {
    if (!this.entityTime) return null
    const result = await this.entityTime.queryTime(bareJid)
    return result?.supported ? result.offsetMinutes : null
  }

  /** Refresh the last-active timestamp stored for an offline contact. */
  async refreshLastActivity(bareJid: string): Promise<void> {
    await this.lastActivity?.queryLastActivity(bareJid)
  }

  /**
   * All presence that is not MUC's. Deliberately broad: MUC's narrower claims
   * (muc#user, and error presence for an in-flight join) outrank this one, so
   * the split does not depend on which module was listed first.
   */
  readonly claims = ROSTER_CLAIMS

  handle(stanza: Element): boolean | void {
    if (stanza.is('iq')) {
      const query = stanza.getChild('query', 'jabber:iq:roster')
      if (query) {
        this.handleRosterIQ(stanza, query)
        return true
      }
    }

    if (stanza.is('presence')) {
      const type = stanza.attrs.type
      const from = stanza.attrs.from
      if (!from) return false

      const bareFrom = getBareJid(from)

      if (type === 'error') {
        this.handlePresenceError(stanza, bareFrom)
        return true
      }

      if (type === 'subscribe') {
        this.handleSubscribe(bareFrom)
        return true
      }

      if (type === 'unsubscribed') {
        this.handleUnsubscribed(bareFrom)
        return true
      }

      if (type === 'subscribed' || type === 'unsubscribe') {
        return true
      }

      // Only handle regular presence (MUC presence is handled by RoomModule)
      if (!stanza.getChild('x', 'http://jabber.org/protocol/muc#user')) {
        this.handleRegularPresence(stanza, from, bareFrom, type)
        return true
      }
    }

    return false
  }

  private handleRosterIQ(stanza: Element, query: Element): void {
    const type = stanza.attrs.type
    const from = stanza.attrs.from
    const ownJid = this.deps.stores?.connection.getJid() ?? this.deps.getCurrentJid()
    if (type === 'set' && from && (!ownJid || from !== getBareJid(ownJid))) return
    const items = query.getChildren('item')

    if (type === 'result' || type === 'set') {
      if (type === 'result') {
        const contacts: Contact[] = items.map((item: Element) => ({
          jid: item.attrs.jid,
          name: item.attrs.name || getLocalPart(item.attrs.jid),
          subscription: item.attrs.subscription as any,
          presencePreApproved: preApproved(item.attrs.approved),
          groups: item.getChildren('group').map((g: Element) => g.getText()),
          presence: 'offline',
        }))
        // SDK event only - binding should call store.setContacts
        this.deps.emitSDK('contacts:loaded', { contacts })

        // Log roster distribution
        const subs: Record<string, number> = {}
        for (const c of contacts) {
          subs[c.subscription || 'none'] = (subs[c.subscription || 'none'] || 0) + 1
        }
        const subSummary = Object.entries(subs).map(([k, v]) => `${k}=${v}`).join(', ')
        logInfo(`Roster loaded: ${contacts.length} contact(s) (${subSummary})`)

        // Emit rosterLoaded event to trigger avatar hash restoration
        this.deps.emit('rosterLoaded')
      } else {
        // Roster push - handle both updates and removals
        items.forEach((item: Element) => {
          if (item.attrs.subscription === 'remove') {
            // SDK event only - binding calls store.removeContact
            this.deps.emitSDK('contacts:contact-removed', { jid: item.attrs.jid })
          } else {
            const contact: Contact = {
              jid: item.attrs.jid,
              name: item.attrs.name || getLocalPart(item.attrs.jid),
              subscription: item.attrs.subscription as any,
              presencePreApproved: preApproved(item.attrs.approved),
              groups: item.getChildren('group').map((g: Element) => g.getText()),
              presence: 'offline',
            }

            // Deferred cleanup: if we received 'unsubscribed' before this roster push,
            // and the contact now has subscription="none", remove the ghost entry.
            if (contact.subscription === 'none' && this._pendingSubscriptionDenials.has(contact.jid)) {
              this._pendingSubscriptionDenials.delete(contact.jid)
              this.deps.emitSDK('contacts:contact-removed', { jid: contact.jid })
              this.removeContact(contact.jid)
              return
            }

            // SDK events only - bindings call store methods
            this.deps.emitSDK('contacts:contact', { contact })
            // A roster push also reaches devices that did not perform the acceptance.
            // Authorization may be confirmed by an active subscription or a preapproval.
            if (contact.subscription === 'from' || contact.subscription === 'both' || contact.presencePreApproved) {
              this.deps.emitSDK('events:subscription-request-removed', { from: contact.jid })
            }
            this.deps.emitSDK('chat:conversation-name', { conversationId: contact.jid, name: contact.name })
          }
        })
      }
    }
  }

  private handlePresenceError(stanza: Element, bareFrom: string): void {
    const error = parseXMPPError(stanza)
    const errorReason = error ? formatXMPPError(error) : 'Unknown error'

    // SDK event only - binding calls store.setPresenceError
    this.deps.emitSDK('contacts:presence-error', { jid: bareFrom, error: errorReason })
  }

  // @scope sdk.privacy.presence_request
  // @hash sha256:87928d498a4227b2
  // @implements spec.activity_privacy sha256:b705b58a5f8c6954
  // Leave unilateral subscriptions under explicit user control across devices.
  private handleSubscribe(bareFrom: string): void {
    // Ignore subscription requests from rooms - rooms should never be contacts
    if (this.isKnownRoomAddress(bareFrom)) {
      return
    }

    const contact = this.deps.stores?.roster.getContact(bareFrom)
    if (contact?.subscription === 'from' || contact?.subscription === 'both') return
    this.deps.emitSDK('events:subscription-request', { from: bareFrom })
  }

  private handleUnsubscribed(bareFrom: string): void {
    // The remote contact denied our subscription request or revoked an existing subscription.
    // Track this JID so we can also handle the deferred case (roster push arriving later).
    const contact = this.deps.stores?.roster.getContact(bareFrom)
    if (!contact) this._pendingSubscriptionDenials.add(bareFrom)

    // If the contact is in our roster with subscription="none", it's a ghost entry — remove it.
    if (contact && contact.subscription === 'none') {
      this.removeContact(bareFrom)
      this._pendingSubscriptionDenials.delete(bareFrom)
    }

    // Notify the user that their subscription request was denied
    this.deps.emitSDK('events:system-notification', {
      type: 'subscription-denied',
      title: 'Subscription denied',
      message: `${getLocalPart(bareFrom)} declined your contact request`,
    })
  }

  private handleRegularPresence(stanza: Element, from: string, bareFrom: string, type?: string): void {
    const resource = getResource(from)
    const show = stanza.getChildText('show') as PresenceShow | null
    const status = stanza.getChildText('status') || undefined
    const priority = parseInt(stanza.getChildText('priority') || '0', 10)

    // XEP-0115: Entity Capabilities
    const caps = stanza.getChild('c', NS_CAPS)
    const client = caps ? getClientName(caps.attrs.node) : undefined

    // Check if this is presence from our own account (another connected resource)
    const ownJid = this.deps.stores?.connection.getJid()
    const ownBareJid = ownJid ? getBareJid(ownJid) : null
    const ownResource = ownJid ? getResource(ownJid) : null
    const isSelfPresence = ownBareJid && bareFrom === ownBareJid && resource && resource !== ownResource

    // Check if this is a room bare JID presence (room avatar update)
    // Room presence comes from bare JID without resource and is a known room
    const isRoomPresence = !resource && this.deps.stores?.room.getRoom(bareFrom) !== undefined

    // XEP-0153: VCard-based Avatars (Legacy)
    const xUpdate = stanza.getChild('x', NS_VCARD_UPDATE)
    const photo = xUpdate?.getChildText('photo')

    const roomAvatarVersion = isRoomPresence ? this.avatarState.capture(bareFrom, photo || null) : undefined
    if (xUpdate) {
      if (isRoomPresence) {
        // Room avatar update from room bare JID
        if (photo) {
          // Only trigger fetch if hash changed
          const room = this.deps.stores?.room.getRoom(bareFrom)
          if (room?.avatarHash === photo && room?.avatar) {
            // Same hash and already have avatar - skip
          } else {
            roomAvatarVersion!.apply(() => this.deps.emitSDK('room:updated', {
              roomJid: bareFrom,
              updates: { avatarFromPresence: true, avatarHash: photo },
            }))
            this.deps.emit('roomAvatarUpdate', bareFrom, photo)
          }
        } else {
          void deleteAvatarHash(bareFrom, roomAvatarVersion!)
          // Empty photo - avatar was removed
          roomAvatarVersion!.apply(() => this.deps.emitSDK('room:updated', {
            roomJid: bareFrom,
            updates: { avatarFromPresence: true, avatar: undefined, avatarHash: undefined },
          }))
        }
      } else if (photo) {
        if (isSelfPresence) this.deps.emit('avatarMetadataUpdate', bareFrom, photo, true)
        else this.deps.emit('avatarMetadataUpdate', bareFrom, photo)
      } else if (!isSelfPresence) {
        // Contact has empty <photo/> in XEP-0153 - they may use XEP-0084 instead
        // Clients like Conversations publish avatars via XEP-0084 (PEP) only.
        // Emit event to trigger XEP-0084 metadata fetch as fallback.
        this.deps.emit('contactMissingXep0153Avatar', bareFrom)
      }
    } else if (isRoomPresence) {
      void deleteAvatarHash(bareFrom, roomAvatarVersion!)
      // Room presence WITHOUT vcard-temp:x:update means room doesn't advertise avatar
      // Clear any cached avatar to avoid stale/corrupted cache entries
      roomAvatarVersion!.apply(() => this.deps.emitSDK('room:updated', {
        roomJid: bareFrom,
        updates: { avatarFromPresence: true, avatar: undefined, avatarHash: undefined },
      }))
    }

    // XEP-0319: Last Interaction Time
    let lastInteraction: Date | undefined
    const idle = stanza.getChild('idle', NS_IDLE)
    if (idle?.attrs.since) {
      lastInteraction = new Date(idle.attrs.since)
    }

    // Handle self-presence (other connected resources of our own account)
    if (isSelfPresence) {
      if (type === 'unavailable') {
        // SDK event only - binding calls store.removeOwnResource
        this.deps.emitSDK('connection:own-resource-offline', { resource })
      } else {
        // SDK event only - binding calls store.updateOwnResource
        this.deps.emitSDK('connection:own-resource', {
          resource,
          show,
          priority,
          status,
          lastInteraction,
          client,
        })
      }
      return // Don't process as contact presence
    }

    if (type === 'unavailable') {
      // SDK event only - binding calls store.removePresence
      this.deps.emitSDK('contacts:presence-offline', { fullJid: from })
      const contact = this.deps.stores?.roster.getContact(bareFrom)
      this.deps.emit('presence', bareFrom, contact?.presence || 'offline', contact?.statusMessage)
    } else {
      // SDK event only - binding calls store.updatePresence
      this.deps.emitSDK('contacts:presence', {
        fullJid: from,
        show,
        priority,
        statusMessage: status,
        lastInteraction,
        client,
      })

      // Emit with aggregated presence
      const contact = this.deps.stores?.roster.getContact(bareFrom)
      this.deps.emit('presence', bareFrom, contact?.presence || 'online', contact?.statusMessage)
    }
  }

  // --- Outgoing Presence Methods ---

  async sendInitialPresence(): Promise<void> {
    if (!this.deps.getXmpp()) {
      this.deps.emitSDK('console:event', { message: 'sendInitialPresence: skipped (no xmpp client)', category: 'presence' })
      return
    }

    while (true) {
      const revision = this.capsRevision
      const next = await calculateCapsHash(this.runtimeCapsFeatures())
      if (revision !== this.capsRevision) continue
      this.capsHash = next
      break
    }

    const currentPresence = this.deps.presence.getPresenceShow()
    const isAutoAway = this.deps.presence.getIsAutoAway()
    const currentStatusMessage = this.deps.presence.getStatusMessage()

    const preAutoAwayState = this.deps.presence.getPreAutoAwayState()
    const preAutoAwayStatusMessage = this.deps.presence.getPreAutoAwayStatusMessage()

    let showToSend: 'away' | 'dnd' | 'xa' | undefined
    let statusToSend: string | null | undefined

    if (currentPresence === 'dnd') {
      // Preserve DND - user explicitly set it
      showToSend = 'dnd'
      statusToSend = currentStatusMessage
    } else if (isAutoAway || preAutoAwayState) {
      // Recovering from auto-away/sleep - restore pre-auto-away presence
      // The presence machine handles the state (isAutoAway) - we just need to send
      // the correct presence stanza. When the user becomes active again, the
      // activity/wake detection will transition the machine and sync the store.
      //
      // Check preAutoAwayState in addition to isAutoAway because during the
      // transition window, the store might have preAutoAwayState but isAutoAway
      // could already be false.
      showToSend = preAutoAwayState === 'online' ? undefined : (preAutoAwayState as 'away' | 'dnd' | 'xa' | undefined)
      statusToSend = preAutoAwayStatusMessage
      this.deps.emitSDK('console:event', {
        message: `sendInitialPresence: restoring from auto-away (isAutoAway=${isAutoAway}, preAutoAwayState=${preAutoAwayState})`,
        category: 'presence',
      })
      // Note: We don't clear auto-away flags here. The presence machine is the
      // authoritative source and will sync the correct state to the store when
      // the user's activity/wake detection triggers a machine transition.
    }
    // Presence defaults to online unless DND is set or auto-away is active
    // (`isAutoAway` or `preAutoAwayState`). A manually set away is not restored;
    // the user sets it again if they want it.

    const presence = xml('presence', {},
      showToSend ? xml('show', {}, showToSend) : undefined,
      statusToSend ? xml('status', {}, statusToSend) : undefined,
      xml('priority', {}, PRESENCE_PRIORITY),
      xml('c', {
        xmlns: NS_CAPS,
        hash: 'sha-1',
        node: getCapsNode(),
        ver: this.capsHash
      })
    )

    this.deps.emitSDK('console:event', {
      message: `sendInitialPresence: sending ${showToSend || 'online'}`,
      category: 'presence',
    })
    await this.deps.sendStanza(presence)
  }

  /**
   * Recompute the XEP-0115 hash after the runtime features changed.
   *
   * @returns true when a presence carrying the previous hash was already sent,
   *          so the caller must broadcast presence again for peers to see the change
   * @internal
   */
  async refreshCapsHash(): Promise<boolean> {
    const previous = this.capsHash
    const revision = ++this.capsRevision
    const next = await calculateCapsHash(this.runtimeCapsFeatures())
    if (revision !== this.capsRevision || next === this.capsHash) return false
    this.capsHash = next
    return previous !== null
  }

  private runtimeCapsFeatures(): string[] {
    return this.deps.getE2EEManager?.()?.getDiscoFeatures() ?? []
  }

  async sendPresenceProbes(): Promise<void> {
    const contacts = this.deps.stores?.roster.sortedContacts() || []
    const offlineContacts = contacts.filter(c => c.presence === 'offline')
    if (offlineContacts.length > 0) {
      logInfo(`Sending presence probes to ${offlineContacts.length} offline contact(s)`)
    }
    for (const contact of offlineContacts) {
      const probe = xml('presence', { to: contact.jid, type: 'probe' })
      await this.deps.sendStanza(probe)
    }
  }

  async setPresence(show: PresenceShow | 'online', status?: string, idleSince?: Date): Promise<void> {
    const children = [
      show !== 'online' ? xml('show', {}, show) : undefined,
      status ? xml('status', {}, status) : undefined,
      xml('priority', {}, PRESENCE_PRIORITY),
      this.capsHash ? xml('c', {
        xmlns: NS_CAPS,
        hash: 'sha-1',
        node: getCapsNode(),
        ver: this.capsHash
      }) : undefined,
      idleSince ? xml('idle', { xmlns: NS_IDLE, since: idleSince.toISOString() }) : undefined
    ].filter(Boolean)

    const presence = xml('presence', {}, ...children)

    await this.deps.sendStanza(presence)

    // NOTE: Do NOT call setPresenceState() here!
    // The presence machine is the authoritative source of presence state.
    // This method is called FROM setupPresenceSync when the machine state changes.
    // Calling setPresenceState() here would create a circular dependency:
    //   machine transition -> setupPresenceSync -> setPresence() -> setPresenceState() -> machine event
    // This would convert autoAway to userAway, breaking the restore mechanism.
  }

  // --- Roster Management Methods ---

  async fetchRoster(timeoutMs?: number): Promise<void> {
    const request = this.captureQuery()
    const iq = xml('iq', { type: 'get', id: `roster_${generateUUID()}` },
      xml('query', { xmlns: 'jabber:iq:roster' })
    )
    // Use sendIQ to wait for the response, ensuring the roster is loaded
    // before initial presence is sent (prevents presence race condition)
    const result = await this.deps.sendIQ(iq, timeoutMs)
    if (!request.isCurrent()) return
    const query = result.getChild('query', 'jabber:iq:roster')
    if (query) {
      this.handleRosterIQ(result, query)
    }
  }

  async addContact(jid: string, name?: string): Promise<void> {
    const bareJid = getBareJid(jid)

    // Only send roster set IQ if a name is provided (and not empty)
    if (name && name.trim()) {
      const rosterSet = xml('iq', { type: 'set', id: `roster_add_${generateUUID()}` },
        xml('query', { xmlns: 'jabber:iq:roster' },
          xml('item', { jid: bareJid, name })
        )
      )
      await this.deps.sendStanza(rosterSet)
    }

    // Always send subscribe presence
    const subscribe = xml('presence', { to: bareJid, type: 'subscribe' })
    await this.deps.sendStanza(subscribe)
  }

  async removeContact(jid: string): Promise<void> {
    const bareJid = getBareJid(jid)
    const rosterRemove = xml('iq', { type: 'set', id: `roster_remove_${generateUUID()}` },
      xml('query', { xmlns: 'jabber:iq:roster' },
        xml('item', { jid: bareJid, subscription: 'remove' })
      )
    )
    await this.deps.sendStanza(rosterRemove)
  }

  async renameContact(jid: string, name: string): Promise<void> {
    const bareJid = getBareJid(jid)
    const rosterSet = xml('iq', { type: 'set', id: `roster_rename_${generateUUID()}` },
      xml('query', { xmlns: 'jabber:iq:roster' },
        xml('item', { jid: bareJid, name })
      )
    )
    await this.deps.sendStanza(rosterSet)
  }

  canAuthorizePresence(jid: string): boolean {
    return !!(this.deps.hasPendingPresenceRequest?.(getBareJid(jid)) || this.deps.supportsPresencePreApproval?.())
  }

  // @scope sdk.privacy.presence_sharing
  // @hash sha256:589c72e5dd268b18
  // @implements spec.activity_privacy sha256:b705b58a5f8c6954
  // @ref default sdk.core.jid sha256:c00739073e04c890
  // @ref default sdk.core.modules.roster sha256:2f9656b96dbf7cc0
  // @ref default sdk.utils.uuid sha256:b50b6d8792ea2067
  // Change one roster subscription direction and verify the server's state in the same authenticated session.
  async setPresenceSharing(jid: string, share: boolean): Promise<void> {
    const bareJid = getBareJid(jid)
    const ownJid = this.deps.stores?.connection.getJid() ?? this.deps.getCurrentJid()
    const contact = this.deps.stores?.roster.getContact(bareJid)
    if (!ownJid || bareJid === getBareJid(ownJid) || this.isKnownRoomAddress(bareJid)
      || !contact) {
      throw new Error('Presence sharing requires a contact in this account’s roster')
    }
    const request = this.captureQuery()
    const authorized = contact.subscription === 'from' || contact.subscription === 'both' || !!contact.presencePreApproved
    if (authorized === share) return
    if (share && !this.canAuthorizePresence(bareJid)) throw new Error('Contact must request presence first')

    await this.deps.sendStanza(xml('presence', {
      id: generateUUID(), to: bareJid, type: share ? 'subscribed' : 'unsubscribed',
    }))
    request.assertCurrent()
    const response = await this.deps.sendIQ(xml('iq', { type: 'get' }, xml('query', { xmlns: 'jabber:iq:roster' })), 6_000)
    request.assertCurrent()
    const query = response.getChild('query', 'jabber:iq:roster')
    const item = query?.getChildren('item').find((entry: Element) =>
      getBareJid(entry.attrs.jid ?? '').toLowerCase() === bareJid.toLowerCase(),
    )
    const subscription = item?.attrs.subscription
    const confirmed = subscription === 'from' || subscription === 'both' || preApproved(item?.attrs.approved)
    if (!query || confirmed !== share) throw new Error('The server did not confirm the presence permission')
  }

  async acceptSubscription(jid: string): Promise<void> {
    const bareJid = getBareJid(jid)
    const subscribed = xml('presence', { to: bareJid, type: 'subscribed' })
    await this.deps.sendStanza(subscribed)

    const subscribe = xml('presence', { to: bareJid, type: 'subscribe' })
    await this.deps.sendStanza(subscribe)

    // SDK event only - binding calls store.removeSubscriptionRequest
    this.deps.emitSDK('events:subscription-request-removed', { from: bareJid })
  }

  async rejectSubscription(jid: string): Promise<void> {
    const bareJid = getBareJid(jid)
    const unsubscribed = xml('presence', { to: bareJid, type: 'unsubscribed' })
    await this.deps.sendStanza(unsubscribed)
    // SDK event only - binding calls store.removeSubscriptionRequest
    this.deps.emitSDK('events:subscription-request-removed', { from: bareJid })

    // Defensively clean up any ghost roster entry with subscription="none".
    // This prevents a rejected contact from being auto-accepted on future requests.
    const contact = this.deps.stores?.roster.getContact(bareJid)
    if (contact && contact.subscription === 'none') {
      await this.removeContact(bareJid)
    }
  }
}

// @scope.file app.utils.actionable_event_notification
// @hash sha256:1c4efba9770cf329
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default app.utils.native_notification sha256:395520af320ae6d7
// @ref default app.utils.notification_navigation sha256:c4e532a55a743711
// @ref default app.utils.notified_event_memory sha256:cbd4f4d31150a842
// @ref default app.utils.post_plugin_notification sha256:558a01a71c1837c4
// @ref default app.utils.tauri_platform sha256:b816102598c3e0bb
// @ref default app.utils.web_notification sha256:8b6e91f8d1ff4e17
// @ref default sdk.core.jid sha256:c00739073e04c890
// Collects actionable contact-request, MUC-invitation, and voice-request events (excluding stranger messages and counter-only system notices) with stable deduplication keys and dispatches them to desktop native, mobile plugin, or web notifications while respecting staleness guards.
import { getBareJid, getLocalPart } from '@fluux/sdk'
import type { Room, RoomInvitation, RoomVoiceRequest, SubscriptionRequest } from '@fluux/sdk'
import { isMobileTauri } from '@/utils/tauriPlatform'
import { platform } from '@/platform'
import { postNativeDesktopNotification } from './nativeNotification'
import { postPluginNotification } from './postPluginNotification'
import { showWebNotification } from './webNotification'
import { webTag, type EventNavType } from './notificationNavigation'
import { notifiedEventMemory } from './notifiedEventMemory'

/** Minimal shape of the i18next `t` we rely on — avoids coupling to its generics. */
type TranslateFn = (key: string, options?: Record<string, unknown>) => string
type GetRoom = (roomJid: string) => Room | undefined

/** A pending event that raises a system notification. */
export interface ActionableEvent {
  /** Identity of the event: the same unchanged event always yields the same key. */
  key: string
  navType: EventNavType
  navTarget: string
  title: string
  body: string
}

/**
 * The events store slices that notify. Messages from strangers and system
 * notifications are deliberately absent: they stay counter-only.
 */
export interface ActionableEventSources {
  subscriptionRequests: readonly SubscriptionRequest[]
  mucInvitations: readonly RoomInvitation[]
  voiceRequests: readonly RoomVoiceRequest[]
}

function roomName(roomJid: string, getRoom: GetRoom): string {
  return getRoom(roomJid)?.name || getLocalPart(roomJid)
}

export function voiceRequestEventKey(request: RoomVoiceRequest, getRoom: GetRoom): string {
  if (request.stanzaId) return `voice-request:${request.roomJid}:${request.stanzaId}`
  const occupant = getRoom(request.roomJid)?.occupants.get(request.nick)
  const requester = occupant?.occupantId
    ? `occupant:${occupant.occupantId}`
    : request.jid
      ? `jid:${getBareJid(request.jid)}`
      : `nick:${request.nick}`
  return `voice-request:${request.roomJid}:${requester}`
}

export function voiceRequestWasResolved(navTarget: string, getRoom: GetRoom): boolean {
  const slash = navTarget.indexOf('/')
  if (slash === -1) return false
  const room = getRoom(navTarget.slice(0, slash))
  const occupant = room?.occupants.get(navTarget.slice(slash + 1))
  return occupant !== undefined && occupant.role !== 'visitor'
}

export function forgetVoiceRequestNotification(request: RoomVoiceRequest, account: string | null, getRoom: GetRoom): void {
  if (account) notifiedEventMemory(account).forget(voiceRequestEventKey(request, getRoom))
}

export function contactRequestEventKey(from: string): string {
  return `contact-request:${from}`
}

export function collectActionableEvents(sources: ActionableEventSources, t: TranslateFn, getRoom: GetRoom): ActionableEvent[] {
  const events: ActionableEvent[] = []
  for (const request of sources.subscriptionRequests) {
    events.push({
      key: contactRequestEventKey(request.from),
      navType: 'contact-request',
      navTarget: request.from,
      title: t('events.contactRequestTitle'),
      body: t('events.contactRequestBody', { name: getLocalPart(request.from) }),
    })
  }
  for (const invitation of sources.mucInvitations) {
    events.push({
      key: `room-invitation:${invitation.roomJid}`,
      navType: 'room-invitation',
      navTarget: invitation.roomJid,
      title: t('events.roomInvitationTitle'),
      body: t('events.roomInvitationBody', {
        name: getLocalPart(invitation.from),
        room: roomName(invitation.roomJid, getRoom),
      }),
    })
  }
  for (const request of sources.voiceRequests) {
    const occupantJid = `${request.roomJid}/${request.nick}`
    events.push({
      key: voiceRequestEventKey(request, getRoom),
      navType: 'voice-request',
      navTarget: occupantJid,
      title: t('events.voiceRequestTitle'),
      body: t('events.voiceRequestBody', { nick: request.nick, room: roomName(request.roomJid, getRoom) }),
    })
  }
  return events
}

/**
 * Deliver one event notification: the native backend on desktop, the
 * notification plugin on mobile, otherwise the shared web helper. `onClick`
 * only serves the in-page constructor fallback; every other path routes the
 * click from `navType`/`navTarget`.
 */
export async function postActionableEventNotification(
  event: ActionableEvent,
  accountId: string | null,
  onClick: () => void,
  isCurrent: () => boolean = () => true,
): Promise<void> {
  const { title, body, navType, navTarget } = event
  if (platform().notificationsManagedByOS) {
    const mobile = await isMobileTauri()
    if (!isCurrent()) return
    if (mobile) {
      await postPluginNotification({ title, body, extra: { navType, navTarget, accountId } }, undefined, () => !isCurrent())
    } else {
      await postNativeDesktopNotification({
        title, body, navType, navTarget, messageId: null, accountId, avatarPath: null,
      }, undefined, () => !isCurrent())
    }
    return
  }
  await showWebNotification(
    title,
    { body, icon: './icon-512.png', tag: webTag(navType, navTarget, accountId), onClick },
    { from: navTarget, type: navType, accountId: accountId ?? undefined },
    () => !isCurrent(),
  )
}

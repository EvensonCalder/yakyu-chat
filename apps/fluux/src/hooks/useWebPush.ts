// @scope.file app.hooks.use_web_push
// @hash sha256:b65a2698b20e9074
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default sdk.core.modules.web_push sha256:c857fecb1bf26e9e
// @ref default sdk.core.xmppclient sha256:b72c95f8901751df
// @ref default sdk.provider.sdkstores_context sha256:a2581767bce72f3d
// @ref default sdk.provider.xmppprovider sha256:f2a95463cbf09024
// Manages browser Web Push capability checks, VAPID-verified service worker subscription setup, automatic post-permission registration, user-gesture registration, and per-account server-side revocation. Deduplicates in-flight registrations per client and blocks new registrations once a session begins ending.

import { useEffect, useRef, useCallback } from 'react'
import { connectionStore as standaloneConnectionStore, useSDKStores, useXMPPContext } from '@fluux/sdk'
import type { ServerInfo, WebPushService } from '@fluux/sdk'
import type { XMPPClient } from '@fluux/sdk/core'
import { NS_P1_PUSH_WEBPUSH } from '@fluux/sdk/xmpp'
import { platform } from '@/platform'
import i18n from 'i18next'

/**
 * Whether Web Push is supported in the current environment.
 * Requires: not Tauri, browser with ServiceWorker and PushManager APIs.
 */
export const isWebPushSupported =
  typeof window !== 'undefined' &&
  platform().usesWebPush &&
  'serviceWorker' in navigator &&
  'PushManager' in window

export function webPushUnavailableLabel(serverInfo: ServerInfo | null | undefined): string {
  if (!serverInfo) return 'settings.webPush_unconfirmed'
  return serverInfo.features.includes(NS_P1_PUSH_WEBPUSH)
    ? 'settings.webPush_noService'
    : 'settings.webPush_notAdvertised'
}

type WebPushClient = Pick<XMPPClient, 'push'> & Partial<Pick<XMPPClient, 'sdkStores' | 'getJid'>>
const endingSessions = new WeakSet<XMPPClient['push']>()
const registrations = new WeakMap<XMPPClient['push'], Promise<string | null>>()
const PUSH_LOGOUT_TIMEOUT_MS = 2500

export function captureWebPushService(
  client: WebPushClient,
  service: WebPushService,
): () => boolean {
  const store = client.sdkStores?.connection ?? standaloneConnectionStore
  const jid = client.getJid?.() ?? store.getState().jid
  // Discovery replaces the service object, so switching away and back cannot revive old work.
  return () => {
    if (endingSessions.has(client.push)) return false
    const currentJid = client.getJid?.() ?? store.getState().jid
    if (jid && currentJid !== jid) return false
    return store.getState().webPushServices.includes(service)
  }
}

export function matchesWebPushService(subscription: PushSubscription, service: WebPushService): boolean {
  return usesVapidKey(subscription, urlBase64ToUint8Array(service.vapidKey))
}

function usesVapidKey(subscription: PushSubscription, vapidKeyBytes: Uint8Array): boolean {
  const existingKey = subscription.options?.applicationServerKey
  if (!existingKey) return false
  const bytes = new Uint8Array(existingKey)
  return bytes.length === vapidKeyBytes.length && bytes.every((byte, index) => byte === vapidKeyBytes[index])
}

export async function disableWebPushRegistration(client: WebPushClient, service: WebPushService): Promise<boolean> {
  const worker = await navigator.serviceWorker.getRegistration()
  const subscription = await worker?.pushManager.getSubscription()
  if (!subscription || !usesVapidKey(subscription, urlBase64ToUint8Array(service.vapidKey))) return false
  const json = subscription.toJSON()
  if (!json.keys?.p256dh || !json.keys.auth) return false
  const notificationId = `${json.endpoint ?? subscription.endpoint}#${json.keys.p256dh}#${json.keys.auth}`
  await client.push.disableSubscription(service.appId, 'webpush', notificationId)
  return true
}

// @scope app.webpush.logout
// @hash sha256:3ad92ca5ef4b90af
// @implements spec.account_runtime sha256:e1dcaf1748eefa02
// @ref.ignore sdk.connection.sm_session : getState here reads a Zustand store, not the SM session.
// @ref default app.hooks.use_web_push sha256:b65a2698b20e9074
// Revoke one account's registration without unsubscribing the shared browser endpoint.
export async function endWebPushSession(client: Pick<XMPPClient, 'push' | 'sdkStores'>): Promise<void> {
  if (!isWebPushSupported) return
  endingSessions.add(client.push)
  let timer: ReturnType<typeof setTimeout> | undefined
  const disable = async () => {
    await registrations.get(client.push)
    const state = client.sdkStores.connection.getState()
    if (!state.webPushEnabled || !state.webPushServices[0]) return
    await disableWebPushRegistration(client, state.webPushServices[0])
  }
  try {
    await Promise.race([
      disable(),
      new Promise<void>((resolve) => { timer = setTimeout(resolve, PUSH_LOGOUT_TIMEOUT_MS) }),
    ])
  } catch (error) {
    console.warn('[WebPush] Could not disable the departing account’s registration:', error)
  } finally {
    clearTimeout(timer)
  }
}

/**
 * Perform the actual push registration with the browser and XMPP server.
 *
 * @param client - The XMPP client instance (must have webPush.registerSubscription)
 * @param service - VAPID service to register with
 * @param skipIfNoPermission - When true, skip if notification permission is 'default'
 *   (for auto-registration without user gesture). When false, request permission
 *   (requires user-gesture context on mobile).
 */
async function ensureServiceWorkerReady(timeoutMs = 45_000): Promise<ServiceWorkerRegistration> {
  const existing = await navigator.serviceWorker.getRegistration()
  if (!existing) {
    await navigator.serviceWorker.register('./sw.js')
  }
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      navigator.serviceWorker.ready,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('Service worker not ready (timeout)')), timeoutMs)
      }),
    ])
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

function registerPush(client: WebPushClient, service: WebPushService, skipIfNoPermission: boolean): Promise<string | null> {
  if (endingSessions.has(client.push)) return Promise.resolve(null)
  const existing = registrations.get(client.push)
  if (existing) return existing
  const pending = configurePushRegistration(client, service, skipIfNoPermission)
    .finally(() => registrations.delete(client.push))
  registrations.set(client.push, pending)
  return pending
}

async function configurePushRegistration(
  client: WebPushClient,
  service: WebPushService,
  skipIfNoPermission: boolean
): Promise<string | null> {
  const isCurrent = captureWebPushService(client, service)
  if (!isCurrent()) return null
  console.log('[WebPush] Starting registration with service:', service)
  try {
    console.log('[WebPush] Notification.permission =', Notification.permission)
    if (Notification.permission === 'denied') {
      console.warn('[WebPush] Notification permission denied, aborting')
      return i18n.t('webPush.permissionDenied')
    }
    if (Notification.permission === 'default') {
      if (skipIfNoPermission) {
        console.log('[WebPush] Permission not yet granted, needs user gesture — skipping auto-registration')
        return null
      }
      const perm = await Notification.requestPermission()
      console.log('[WebPush] Permission request result:', perm)
      if (!isCurrent()) return null
      if (perm !== 'granted') return i18n.t('webPush.permissionNotGranted', { status: perm })
    }

    console.log('[WebPush] Waiting for service worker ready...')
    const swReg = await ensureServiceWorkerReady()
    if (!isCurrent()) return null
    console.log('[WebPush] Service worker ready, scope:', swReg.scope)

    let subscription = await swReg.pushManager.getSubscription()
    if (!isCurrent()) return null
    console.log('[WebPush] Existing subscription:', subscription ? 'yes' : 'no')

    const vapidKeyBytes = urlBase64ToUint8Array(service.vapidKey)
    if (subscription && !usesVapidKey(subscription, vapidKeyBytes)) {
      return i18n.t('webPush.differentServerSubscription')
    }
    if (!isCurrent()) return null
    if (!subscription) {
      console.log('[WebPush] Subscribing with VAPID key length:', vapidKeyBytes.length)
      subscription = await swReg.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: vapidKeyBytes.buffer as ArrayBuffer,
      })
      if (!isCurrent()) return null
      console.log('[WebPush] New subscription created')
    }

    if (!matchesWebPushService(subscription, service)) return null
    const json = subscription.toJSON()
    const endpoint = json.endpoint ?? subscription.endpoint
    const p256dh = json.keys?.p256dh
    const auth = json.keys?.auth
    if (!p256dh || !auth) {
      console.error('[WebPush] Missing subscription keys')
      return i18n.t('webPush.missingEncryptionKeys')
    }

    if (!isCurrent()) return null
    console.log('[WebPush] Registering with XMPP server')
    await client.push.registerSubscription(endpoint, p256dh, auth, service.appId)
    console.log('[WebPush] Registration complete!')
    return null
  } catch (err) {
    console.error('[WebPush] Registration failed:', err)
    return err instanceof Error ? err.message : String(err)
  }
}

/**
 * Hook for automatic Web Push registration on fresh sessions.
 *
 * Auto-registers only when notification permission is already 'granted'.
 * When permission is 'default', auto-registration is skipped because
 * mobile browsers require a user gesture to request permission.
 * Use `requestWebPushRegistration` from a button handler instead.
 */
export function useWebPush(): void {
  const { client } = useXMPPContext()
  const { connection: connectionStore } = useSDKStores()
  const registering = useRef<WebPushService | null>(null)

  const tryRegister = useCallback(async (service: WebPushService, skipIfNoPermission: boolean) => {
    if (registering.current === service) return
    registering.current = service
    try {
      await registerPush(client, service, skipIfNoPermission)
    } finally {
      if (registering.current === service) registering.current = null
    }
  }, [client])

  useEffect(() => {
    if (!isWebPushSupported) {
      return
    }
    console.log('[WebPush] Hook active, subscribing to store changes')

    const tryAutoRegister = (status: string, services: WebPushService[], enabled: boolean) => {
      if (!enabled || status !== 'available' || services.length === 0) return
      void tryRegister(services[0], true)
    }

    const unsub = connectionStore.subscribe(
      (state) => ({ status: state.webPushStatus, services: state.webPushServices, enabled: state.webPushEnabled }),
      ({ status, services, enabled }) => {
        console.log('[WebPush] Store changed: status =', status,
          '| services =', services.length, '| enabled =', enabled, '| registering =', registering.current !== null)
        tryAutoRegister(status, services, enabled)
      },
      { equalityFn: (a, b) => a.status === b.status && a.services === b.services && a.enabled === b.enabled }
    )

    const { webPushStatus, webPushServices, webPushEnabled } = connectionStore.getState()
    console.log('[WebPush] Initial state: status =', webPushStatus,
      '| services =', webPushServices.length, '| enabled =', webPushEnabled)
    tryAutoRegister(webPushStatus, webPushServices, webPushEnabled)

    return unsub
  }, [connectionStore, tryRegister])
}

/**
 * Trigger web push registration from a user-gesture context (button click).
 * Mobile browsers require a user gesture to call Notification.requestPermission().
 *
 * @param client - The XMPP client instance from useXMPPContext()
 */
export async function requestWebPushRegistration(client: WebPushClient): Promise<string | null> {
  if (!isWebPushSupported) return 'Web Push is not supported in this browser'
  const connectionStore = client.sdkStores?.connection ?? standaloneConnectionStore
  const { webPushServices } = connectionStore.getState()
  if (webPushServices.length === 0) return 'No Web Push service available'
  return registerPush(client, webPushServices[0], false)
}

function urlBase64ToUint8Array(base64String: string): Uint8Array {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4)
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/')
  const rawData = atob(base64)
  return Uint8Array.from(rawData, (char) => char.charCodeAt(0))
}

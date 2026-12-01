import { afterAll, beforeAll, beforeEach, expect, it, vi } from 'vitest'
import type { XMPPClient } from '@fluux/sdk/core'

const unsubscribe = vi.fn()
const getSubscription = vi.fn()
const worker = { pushManager: { getSubscription } }
const service = { appId: 'account-app', vapidKey: 'AA' }
let pushLifecycle: typeof import('./useWebPush')

function clientFor(appId: string) {
  const disableSubscription = vi.fn().mockResolvedValue(undefined)
  const client = {
    push: { disableSubscription },
    sdkStores: { connection: { getState: () => ({ webPushEnabled: true, webPushServices: [{ ...service, appId }] }) } },
  } as unknown as XMPPClient
  return { client, disableSubscription }
}

beforeAll(async () => {
  vi.stubGlobal('PushManager', class {})
  Object.defineProperty(navigator, 'serviceWorker', { configurable: true, value: { getRegistration: async () => worker } })
  pushLifecycle = await import('./useWebPush')
})

beforeEach(() => {
  getSubscription.mockResolvedValue({
    endpoint: 'https://push.example.test/browser',
    options: { applicationServerKey: new Uint8Array([0]).buffer },
    toJSON: () => ({ keys: { p256dh: 'browser-key', auth: 'browser-secret' } }),
    unsubscribe,
  })
})

afterAll(() => {
  Reflect.deleteProperty(navigator, 'serviceWorker')
  vi.unstubAllGlobals()
})

it('unregisters only the signing-out account and leaves the shared browser subscription intact', async () => {
  const first = clientFor('first-account')
  const second = clientFor('second-account')
  await pushLifecycle.endWebPushSession(first.client)
  expect(first.disableSubscription).toHaveBeenCalledExactlyOnceWith('first-account', 'webpush', 'https://push.example.test/browser#browser-key#browser-secret')
  expect(second.disableSubscription).not.toHaveBeenCalled()
  expect(unsubscribe).not.toHaveBeenCalled()
})

it('does not send a different server the shared browser registration identifier', async () => {
  const { client, disableSubscription } = clientFor(service.appId)
  await expect(pushLifecycle.disableWebPushRegistration(client, { ...service, vapidKey: 'AQ' })).resolves.toBe(false)
  expect(disableSubscription).not.toHaveBeenCalled()
  expect(unsubscribe).not.toHaveBeenCalled()
})

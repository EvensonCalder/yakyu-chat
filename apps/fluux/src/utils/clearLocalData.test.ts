import { describe, it, expect, beforeEach, vi } from 'vitest'
import { buildScopedStorageKey, hasFastToken, getBareJid, connectionStore } from '@fluux/sdk'
import { ignoreStore } from '@fluux/sdk/stores'
import { useEncryptionSettingsStore } from '@/stores/encryptionSettingsStore'
import { clearAccountLocalData, clearAutoReconnectCredentials, clearLocalData } from './clearLocalData'
import { approveMediaUrl, isMediaUrlApproved } from '@/utils/mediaAutoload'
import {
  hasFailedImageUrl,
  markFailedImageUrl,
  getMediaLoadFailure,
  setMediaLoadFailure,
} from '@/utils/mediaFailureCache'
import { attachmentDrafts } from '@/hooks/pendingAttachmentDrafts'
import { HEIGHT_CACHE_STORAGE_KEY, recordMeasuredHeight, getCachedHeight } from '@/components/conversation/messageHeightCache'

// Exercise real store reset ordering rather than the test setup's connection facade.
vi.unmock('@fluux/sdk')
vi.unmock('@fluux/sdk/stores')

const FAST_TOKEN_PREFIX = 'fluux:fast-token:'

function seedFastToken(bareJid: string): void {
  const expiry = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString()
  localStorage.setItem(
    `${FAST_TOKEN_PREFIX}${bareJid}`,
    JSON.stringify({ mechanism: 'HT-SHA-256-NONE', token: 'tok', expiry })
  )
}

describe('clearAutoReconnectCredentials', () => {
  beforeEach(() => {
    localStorage.clear()
  })

  it('removes the FAST token so post-logout auto-reconnect cannot re-authenticate', () => {
    const jid = 'user@example.com'
    seedFastToken(getBareJid(jid))
    expect(hasFastToken(jid)).toBe(true)

    clearAutoReconnectCredentials(`${jid}/resource`)

    expect(hasFastToken(jid)).toBe(false)
  })

  it('is a no-op when jid is null', () => {
    expect(() => clearAutoReconnectCredentials(null)).not.toThrow()
  })
})

describe('clearLocalData push cleanup', () => {
  it('disables and unregisters before resetting an online account', async () => {
    connectionStore.getState().setStatus('online')
    connectionStore.getState().setJid('fixture@example.com')
    const registration = { jid: 'push.example.test', node: 'fixture-node' }
    localStorage.setItem('fluux-push-registration', JSON.stringify(registration))
    localStorage.setItem('fluux-push-device-id', 'fixture-installation')
    localStorage.setItem('fluux-push-token', 'fixture-token')
    const statusAtRequests: string[] = []
    const push = {
      registerDevice: vi.fn(), enable: vi.fn(),
      disable: vi.fn(async () => { statusAtRequests.push(connectionStore.getState().status) }),
      unregisterDevice: vi.fn(async () => { statusAtRequests.push(connectionStore.getState().status) }),
    }
    await clearLocalData({ push })
    expect(push.disable).toHaveBeenCalledWith(registration, expect.any(Number))
    expect(push.unregisterDevice).toHaveBeenCalledWith({ appServer: registration.jid, deviceId: 'fixture-installation', token: 'fixture-token' }, expect.any(Number))
    expect(statusAtRequests).toEqual(['online', 'online'])
    expect(localStorage.getItem('fluux-push-registration')).toBeNull()
    expect(localStorage.getItem('fluux-push-token')).toBeNull()
  })
})

describe('clearLocalData ignore list', () => {
  it('clears the ignore list of the account being wiped', async () => {
    ignoreStore.getState().addIgnored('room@conference.example.com', { identifier: 'occ-1', displayName: 'Spammer' })

    await clearLocalData()

    expect(ignoreStore.getState().ignoredUsers).toEqual({})
  })
})

// Source: account erasure must keep working if room-consent coordination is unavailable.
describe('clearLocalData room coordination failure', () => {
  it('continues deleting reconnect tokens when room storage cannot coordinate', async () => {
    const database = globalThis.indexedDB
    vi.stubGlobal('indexedDB', undefined)
    const jid = 'fixture@example.com'
    seedFastToken(jid)
    expect(hasFastToken(jid)).toBe(true)
    try {
      await expect(clearLocalData({ allAccounts: true })).resolves.toBeUndefined()
      expect(hasFastToken(jid)).toBe(false)
    } finally { vi.stubGlobal('indexedDB', database) }
  })
})

describe('clearAccountLocalData E2EE erasure completeness', () => {
  const ALICE = 'alice@example.com'
  const BOB = 'bob@example.com'

  beforeEach(() => {
    localStorage.clear()
    sessionStorage.clear()
    useEncryptionSettingsStore.setState({
      openpgpEnabled: false,
      pluginRegisteredAt: 0,
      pluginRegisteredAtByAccount: {},
      registrationError: null,
      registrationErrorByAccount: {},
    })
  })

  it('erases the departing account E2EE settings, contact plaintext overrides, and local trust store without touching peer accounts', async () => {
    for (const jid of [ALICE, BOB]) {
      localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', jid), '1')
      localStorage.setItem(buildScopedStorageKey('fluux-saved-sealing', jid), '1')
      localStorage.setItem(
        buildScopedStorageKey('fluux-e2ee-plaintext-overrides', jid),
        JSON.stringify({ 'secret-contact@example.net': true }),
      )
      localStorage.setItem(`fluux-e2ee-store:${jid}:e2ee%2Fopenpgp%00trust-seal`, 'c2VhbA==')
      localStorage.setItem(`fluux-e2ee-store:${jid}:e2ee%2Fopenpgp%00peer%3Acarol%40example.net`, 'ZGVjaXNpb24=')
      useEncryptionSettingsStore.getState().notifyPluginRegistered(jid)
    }

    await clearAccountLocalData(`${BOB}/laptop`)

    expect(localStorage.getItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', BOB))).toBeNull()
    expect(localStorage.getItem(buildScopedStorageKey('fluux-saved-sealing', BOB))).toBeNull()
    expect(localStorage.getItem(buildScopedStorageKey('fluux-e2ee-plaintext-overrides', BOB))).toBeNull()
    expect(localStorage.getItem(`fluux-e2ee-store:${BOB}:e2ee%2Fopenpgp%00trust-seal`)).toBeNull()
    expect(localStorage.getItem(`fluux-e2ee-store:${BOB}:e2ee%2Fopenpgp%00peer%3Acarol%40example.net`)).toBeNull()
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAtByAccount[BOB]).toBeUndefined()

    // Peer account data remains untouched.
    expect(localStorage.getItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE))).toBe('1')
    expect(localStorage.getItem(buildScopedStorageKey('fluux-saved-sealing', ALICE))).toBe('1')
    expect(localStorage.getItem(buildScopedStorageKey('fluux-e2ee-plaintext-overrides', ALICE))).toContain('secret-contact@example.net')
    expect(localStorage.getItem(`fluux-e2ee-store:${ALICE}:e2ee%2Fopenpgp%00trust-seal`)).toBe('c2VhbA==')
    expect(useEncryptionSettingsStore.getState().pluginRegisteredAtByAccount[ALICE]).toBeGreaterThan(0)
  })

  it('clears all E2EE settings, overrides, and local trust store entries on full wipe while keeping unrelated preferences', async () => {
    localStorage.setItem('fluux-unrelated-theme', 'dark')
    localStorage.setItem('fluux-e2ee-openpgp-enabled', '1')
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE), '1')
    localStorage.setItem(buildScopedStorageKey('fluux-saved-sealing', ALICE), '1')
    localStorage.setItem(buildScopedStorageKey('fluux-e2ee-plaintext-overrides', ALICE), JSON.stringify({ 'peer@example.net': true }))
    localStorage.setItem(`fluux-e2ee-store:${ALICE}:trust-seal`, 'c2VhbA==')

    await clearLocalData({ allAccounts: true })

    expect(localStorage.getItem('fluux-unrelated-theme')).toBe('dark')
    expect(localStorage.getItem('fluux-e2ee-openpgp-enabled')).toBeNull()
    expect(localStorage.getItem(buildScopedStorageKey('fluux-e2ee-openpgp-enabled', ALICE))).toBeNull()
    expect(localStorage.getItem(buildScopedStorageKey('fluux-saved-sealing', ALICE))).toBeNull()
    expect(localStorage.getItem(buildScopedStorageKey('fluux-e2ee-plaintext-overrides', ALICE))).toBeNull()
    expect(localStorage.getItem(`fluux-e2ee-store:${ALICE}:trust-seal`)).toBeNull()
  })

  it('clears height cache, attachment drafts, approved media URLs, and media failure caches in clearAccountLocalData and clearLocalData', async () => {
    recordMeasuredHeight('conv-1', 'msg-1@1', 88)
    localStorage.setItem(HEIGHT_CACHE_STORAGE_KEY, JSON.stringify({ version: '1', entries: {} }))
    attachmentDrafts.set(`${BOB}|peer@example.net`, { generation: 1, attachment: null, urls: [] })
    approveMediaUrl('https://media.example.net/secret.png')
    markFailedImageUrl('https://media.example.net/broken.png')
    setMediaLoadFailure('https://media.example.net/broken.mp4', 'unsupported')

    await clearAccountLocalData(`${BOB}/laptop`)

    expect(getCachedHeight('conv-1', 'msg-1', 1)).toBeUndefined()
    expect(localStorage.getItem(HEIGHT_CACHE_STORAGE_KEY)).toBeNull()
    expect(attachmentDrafts.has(`${BOB}|peer@example.net`)).toBe(false)
    expect(isMediaUrlApproved('https://media.example.net/secret.png')).toBe(false)
    expect(hasFailedImageUrl('https://media.example.net/broken.png')).toBe(false)
    expect(getMediaLoadFailure('https://media.example.net/broken.mp4')).toBeUndefined()

    markFailedImageUrl('https://media.example.net/broken-full.png')
    setMediaLoadFailure('https://media.example.net/broken-full.mp4', 'unavailable')

    await clearLocalData({ allAccounts: true })

    expect(hasFailedImageUrl('https://media.example.net/broken-full.png')).toBe(false)
    expect(getMediaLoadFailure('https://media.example.net/broken-full.mp4')).toBeUndefined()
  })
})

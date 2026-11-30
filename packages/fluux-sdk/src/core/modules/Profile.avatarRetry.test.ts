// Avatar lookups that time out or fail transiently are retried from a bounded
// timer instead of waiting for the contact or room to announce the avatar again.
// Real Profile + avatar cache + unanswered-lookup history over fake IndexedDB.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { xml, type Element } from '@xmpp/client'
import { IDBFactory } from 'fake-indexeddb'
import { createHash } from 'node:crypto'
import { Blob } from 'node:buffer'
import { createPresenceReader } from '../presenceReader'
import type { ModuleDependencies } from './BaseModule'
import type { Profile } from './Profile'

const JID = 'alice@example.com'
const ROOM = 'silent@conference.example.com'
const HASH = createHash('sha1').update('image').digest('hex')
const SECOND = 1_000
const MINUTE = 60 * SECOND
const card = (...children: Element[]) => xml('iq', { type: 'result' }, xml('vCard', { xmlns: 'vcard-temp' }, ...children))
const photoCard = () => card(xml('PHOTO', {}, xml('BINVAL', {}, 'aW1hZ2U=')))
const isVCard = (iq: Element) => Boolean(iq.getChild('vCard', 'vcard-temp'))

async function loadProfile(deps: ModuleDependencies) {
  vi.resetModules()
  const { Profile } = await import('./Profile')
  const { RequestTimeoutError } = await import('../errors')
  return { profile: new Profile(deps), RequestTimeoutError }
}

describe('avatar retry scheduling', () => {
  let deps: ModuleDependencies
  let sendIQ: ReturnType<typeof vi.fn<ModuleDependencies['sendIQ']>>
  let profile: Profile
  let timeout: Error
  let TimeoutError: new (ms: number) => Error
  let room: Record<string, unknown>
  let contact: Record<string, unknown> | undefined
  let occupants: Map<string, Record<string, unknown>>
  let live: boolean

  const emitted = (event: string) => vi.mocked(deps.emitSDK).mock.calls.filter(([name]) => name === event)
  const advance = (ms: number) => vi.advanceTimersByTimeAsync(ms)

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] })
    vi.setSystemTime(new Date('2026-09-09T12:00:00Z'))
    globalThis.indexedDB = new IDBFactory()
    vi.stubGlobal('Blob', Blob)
    vi.spyOn(console, 'debug').mockImplementation(() => {})
    live = true
    room = { jid: ROOM, name: 'Silent', joined: true, occupants: new Map() }
    occupants = room.occupants as Map<string, Record<string, unknown>>
    contact = undefined
    sendIQ = vi.fn<ModuleDependencies['sendIQ']>()
    deps = {
      presence: createPresenceReader(), sendStanza: async () => {}, sendIQ,
      getCurrentJid: () => 'me@example.com/device', emit: vi.fn(), emitSDK: vi.fn(),
      getXmpp: () => (live ? ({} as never) : null),
      stores: {
        roster: { getContact: () => contact, sortedContacts: () => (contact ? [contact] : []) },
        room: {
          getRoom: (jid: string) => (jid === ROOM ? room : undefined),
          allRooms: () => [room],
          joinedRooms: () => [room],
        },
      },
    } as unknown as ModuleDependencies
    const loaded = await loadProfile(deps)
    profile = loaded.profile
    TimeoutError = loaded.RequestTimeoutError as never
    timeout = new TimeoutError(4_000)
  })

  afterEach(() => {
    profile.cancelPendingAvatarRetries()
    vi.useRealTimers()
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it('refetches a contact avatar after a timeout without a new announcement', async () => {
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchAvatarData(JID, HASH)
    const first = sendIQ.mock.calls.length
    expect(emitted('contacts:avatar')).toHaveLength(0)

    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(31 * SECOND)

    await vi.waitFor(() => expect(emitted('contacts:avatar')).toHaveLength(1))
    expect(sendIQ.mock.calls.length).toBeGreaterThan(0)
    expect(first).toBeGreaterThan(0)
    expect(emitted('contacts:avatar')[0][1]).toMatchObject({ jid: JID, avatarHash: HASH })
  })

  it('refetches a room avatar after a hashless timeout', async () => {
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchRoomAvatar(ROOM)
    expect(emitted('room:updated')).toHaveLength(0)

    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(31 * SECOND)

    await vi.waitFor(() => expect(emitted('room:updated')).toHaveLength(1))
    expect(emitted('room:updated')[0][1]).toMatchObject({ roomJid: ROOM, updates: { avatar: expect.stringMatching(/^blob:/) } })
  })

  it('refetches a room avatar announced with a hash after a timeout', async () => {
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchRoomAvatar(ROOM, HASH)
    expect(emitted('room:updated')).toHaveLength(0)

    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(31 * SECOND)

    await vi.waitFor(() => expect(emitted('room:updated')).toHaveLength(1))
    expect(emitted('room:updated')[0][1]).toMatchObject({ roomJid: ROOM, updates: { avatarHash: HASH } })
  })

  it('refetches an occupant avatar after a timeout while the occupant stays in the room', async () => {
    occupants.set('bob', { nick: 'bob', avatarHash: HASH })
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchOccupantAvatar(ROOM, 'bob', HASH)
    expect(emitted('room:occupant-avatar')).toHaveLength(0)

    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(31 * SECOND)

    await vi.waitFor(() => expect(emitted('room:occupant-avatar')).toHaveLength(1))
    expect(emitted('room:occupant-avatar')[0][1]).toMatchObject({ roomJid: ROOM, nick: 'bob', avatarHash: HASH })
  })

  it('does not refetch for an occupant who left or changed avatar', async () => {
    occupants.set('bob', { nick: 'bob', avatarHash: HASH })
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchOccupantAvatar(ROOM, 'bob', HASH)
    occupants.delete('bob')

    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(5 * MINUTE)

    expect(sendIQ).not.toHaveBeenCalled()
    expect(emitted('room:occupant-avatar')).toHaveLength(0)
  })

  describe('own avatar', () => {
    const published = (iq: Element) => {
      const node = iq.getChild('pubsub', 'http://jabber.org/protocol/pubsub')!.getChild('items')!.attrs.node
      const payload = node === 'urn:xmpp:avatar:metadata'
        ? xml('metadata', { xmlns: node }, xml('info', { id: HASH, type: 'image/png' }))
        : xml('data', { xmlns: 'urn:xmpp:avatar:data' }, 'aW1hZ2U=')
      return xml('iq', { type: 'result' }, xml('pubsub', { xmlns: 'http://jabber.org/protocol/pubsub' },
        xml('items', { node }, xml('item', { id: HASH }, payload))))
    }

    it('retries when the node could not be read', async () => {
      sendIQ.mockRejectedValue(new Error('Disconnected'))
      await profile.fetchOwnAvatar()
      expect(emitted('connection:own-avatar')).toHaveLength(0)

      sendIQ.mockReset().mockImplementation(async iq => published(iq))
      await advance(16 * SECOND)

      await vi.waitFor(() => expect(emitted('connection:own-avatar')).toHaveLength(1))
      expect(emitted('connection:own-avatar')[0][1]).toEqual({ avatar: expect.stringMatching(/^blob:/), hash: HASH })
    })

    it('does not retry when the server says nothing is published', async () => {
      sendIQ.mockRejectedValue(Object.assign(new Error('item-not-found'), { condition: 'item-not-found' }))
      await profile.fetchOwnAvatar()
      await advance(10 * MINUTE)
      expect(sendIQ).toHaveBeenCalledTimes(1)
    })
  })

  it('gives up after a bounded number of automatic retries', async () => {
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchRoomAvatar(ROOM)
    for (let step = 0; step < 12; step++) await advance(40 * MINUTE)
    const settled = sendIQ.mock.calls.length
    for (let step = 0; step < 12; step++) await advance(40 * MINUTE)
    expect(sendIQ.mock.calls.length).toBe(settled)
    // The first attempt plus at most three automatic retries.
    expect(settled).toBeLessThanOrEqual(4)
    expect(settled).toBeGreaterThan(1)
  })

  it('keeps retries queued while the stream is down and resumes them', async () => {
    live = false
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchRoomAvatar(ROOM)
    const attempts = sendIQ.mock.calls.length
    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(5 * MINUTE)
    expect(sendIQ).not.toHaveBeenCalled()
    expect(attempts).toBe(1)

    live = true
    profile.resumeAvatarRetries()
    await vi.waitFor(() => expect(emitted('room:updated')).toHaveLength(1))
  })

  it('stops retrying after pause and drops the queue on cancel', async () => {
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchRoomAvatar(ROOM)
    sendIQ.mockReset().mockResolvedValue(photoCard())

    profile.pausePendingAvatarRetries()
    await advance(5 * MINUTE)
    expect(sendIQ).not.toHaveBeenCalled()

    profile.cancelPendingAvatarRetries()
    profile.resumeAvatarRetries()
    await advance(5 * MINUTE)
    expect(sendIQ).not.toHaveBeenCalled()
    expect(emitted('room:updated')).toHaveLength(0)
  })

  it('does not retry a room avatar that is already shown', async () => {
    sendIQ.mockRejectedValue(timeout)
    await profile.fetchRoomAvatar(ROOM)
    room.avatar = 'blob:shown'
    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(5 * MINUTE)
    expect(sendIQ).not.toHaveBeenCalled()
  })

  describe('blob refresh with an empty avatar store', () => {
    it('refetches a contact whose revoked blob has no stored bytes', async () => {
      contact = { jid: JID, name: 'Alice', avatar: 'blob:dead', avatarHash: HASH }
      sendIQ.mockResolvedValue(photoCard())
      await profile.refreshAllAvatarBlobUrls()
      await vi.waitFor(() => expect(emitted('contacts:avatar')).toHaveLength(1))
      expect(emitted('contacts:avatar')[0][1]).toMatchObject({ jid: JID, avatarHash: HASH })
    })

    it('refetches a joined room avatar that has a hash but no picture', async () => {
      room.avatarHash = HASH
      sendIQ.mockResolvedValue(photoCard())
      await profile.refreshAllAvatarBlobUrls()
      await vi.waitFor(() => expect(emitted('room:updated')).toHaveLength(1))
      expect(emitted('room:updated')[0][1]).toMatchObject({ roomJid: ROOM, updates: { avatarHash: HASH } })
    })

    it('refetches an occupant whose revoked blob has no stored bytes', async () => {
      occupants.set('bob', { nick: 'bob', avatarHash: HASH, avatar: 'blob:dead' })
      sendIQ.mockResolvedValue(photoCard())
      await profile.refreshAllAvatarBlobUrls()
      await vi.waitFor(() => expect(emitted('room:occupant-avatar')).toHaveLength(1))
      expect(emitted('room:occupant-avatar')[0][1]).toMatchObject({ roomJid: ROOM, nick: 'bob', avatarHash: HASH })
    })

    it('leaves a live data: avatar alone', async () => {
      contact = { jid: JID, name: 'Alice', avatar: 'data:image/png;base64,aW1hZ2U=', avatarHash: HASH }
      sendIQ.mockResolvedValue(photoCard())
      await profile.refreshAllAvatarBlobUrls()
      await advance(SECOND)
      expect(sendIQ).not.toHaveBeenCalled()
    })
  })

  it('treats vCard-only lookups as the same retry', async () => {
    sendIQ.mockImplementation(async iq => {
      if (isVCard(iq)) throw timeout
      return xml('iq', { type: 'result' })
    })
    await profile.fetchContactAvatarMetadata(JID)
    expect(sendIQ.mock.calls.some(([iq]) => isVCard(iq))).toBe(true)
    sendIQ.mockReset().mockResolvedValue(photoCard())
    await advance(31 * SECOND)
    await vi.waitFor(() => expect(emitted('contacts:avatar')).toHaveLength(1))
  })
})

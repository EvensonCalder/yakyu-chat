// @vitest-environment node
import { readFileSync } from 'node:fs'
import { client as createXmppClient, xml } from '@xmpp/client'
import { describe, expect, it } from 'vitest'
import { createAdminStore } from '../stores/adminStore'
import { createConnectionStore } from '../stores/connectionStore'
import { createRosterStore } from '../stores/rosterStore'
import { createConsoleStore } from '../stores/consoleStore'
import { createEventsStore } from '../stores/eventsStore'
import { createBlockingStore } from '../stores/blockingStore'
import { defaultStores } from '../stores/sdkStores'
import { createStorageScope } from '../utils/storageScope'
import { createDefaultStoreBindings } from './defaultStoreBindings'
import { Admin } from './modules/Admin'
import type { ModuleDependencies } from './modules/BaseModule'
import { Chat } from './modules/Chat'
import { Connection } from './modules/Connection'
import { MAM } from './modules/MAM'
import { Roster } from './modules/Roster'
import { createPresenceReader } from './presenceReader'
import type { SDKEvents, StoreBindings } from './types'
import { XMPPClient } from './XMPPClient'

interface Account {
  jid: string
  password: string
}

interface Fixture {
  ws: string
  admin: Account
  member: Account
  sender: Account
}

const configuredFixture = process.env.FLUUX_ACCOUNT_ISOLATION_FIXTURE
const roomService = process.env.FLUUX_ACCOUNT_MUC_SERVICE

function buildPeer(account: Account, server: string, peerJid: string) {
  const scope = createStorageScope()
  const connection = createConnectionStore()
  const roster = createRosterStore()
  const admin = createAdminStore(connection)
  const bindings = createDefaultStoreBindings({
    ...defaultStores,
    connection,
    roster,
    admin: admin.store,
    console: createConsoleStore(),
    events: createEventsStore(),
    blocking: createBlockingStore(),
  })
  const stores: StoreBindings = {
    ...bindings,
    room: { ...bindings.room, joinedRooms: () => [], getRoom: () => undefined },
  }
  const received: string[] = []

  const emitSDK: ModuleDependencies['emitSDK'] = (event, value) => {
    if (event === 'admin:is-admin') {
      admin.store.getState().setIsAdmin((value as SDKEvents['admin:is-admin']).isAdmin)
    }
    if (event === 'contacts:loaded') {
      roster.getState().setContacts((value as SDKEvents['contacts:loaded']).contacts, scope.getJid())
    }
    if (event === 'chat:message') {
      received.push((value as SDKEvents['chat:message']).message.body)
    }
  }

  const deps: ModuleDependencies = {
    stores,
    presence: createPresenceReader(),
    captureAccountScope: scope.capture,
    getCurrentJid: scope.getJid,
    getXmpp: () => transport.getClient(),
    sendIQ: async (iq) => {
      const client = transport.getClient()
      if (!client) throw new Error('No connection')
      return client.iqCaller.request(iq)
    },
    sendStanza: async (stanza) => {
      const client = transport.getClient()
      if (!client) throw new Error('No connection')
      await client.send(stanza)
    },
    emit: () => {},
    emitSDK,
    shouldAutoReconnect: () => false,
  }
  const transport = new Connection(deps)
  const adminModule = new Admin(deps)
  const rosterModule = new Roster(deps)
  const chatModule = new Chat(deps, new MAM(deps))

  transport.setStanzaHandler((stanza) => {
    if (stanza.is('message')) chatModule.handle(stanza)
    else rosterModule.handle(stanza)
  })
  transport.setConnectionSuccessHandler(async () => {
    await rosterModule.fetchRoster(5000)
    if (!bindings.roster.hasContact(peerJid)) {
      await rosterModule.addContact(peerJid, account.jid)
      await rosterModule.fetchRoster(5000)
    }
    await rosterModule.sendInitialPresence()
    await adminModule.discoverAdminCommands()
  })

  let closing: Promise<void> | undefined
  return {
    connection,
    roster,
    isAdmin: () => admin.store.getState().isAdmin,
    getTransport: () => transport.getClient(),
    received,
    connect: () => {
      scope.setJid(account.jid)
      roster.getState().switchAccount(account.jid)
      connection.getState().setJid(account.jid)
      return transport.connect({ ...account, server, skipDiscovery: true })
    },
    close: () => closing ??= (async () => {
      try {
        scope.setJid(null)
        await transport.disconnect()
      } finally {
        admin.dispose()
        transport.getConnectionActor().stop()
      }
    })(),
  }
}

describe.skipIf(!configuredFixture)('live XMPP account identity isolation', () => {
  it('keeps two transport sessions, rosters, and roles independent', async () => {
    const { ws, admin, member, sender } = JSON.parse(readFileSync(configuredFixture!, 'utf8')) as Fixture
    const first = buildPeer(admin, ws, sender.jid)
    const second = buildPeer(member, ws, sender.jid)
    const [username, domain] = sender.jid.split('@')
    const sendingClient = createXmppClient({ username, domain, password: sender.password, service: ws })
    sendingClient.on('error', () => {})
    const message = (to: string, text: string) =>
      sendingClient.send(xml('message', { to, type: 'chat' }, xml('body', {}, text)))
    try {
      await Promise.all([first.connect(), second.connect(), sendingClient.start()])
      expect(first.connection.getState().status).toBe('online')
      expect(second.connection.getState().status).toBe('online')
      expect(first.roster.getState()).toMatchObject({ accountJid: admin.jid, isLoaded: true })
      expect(second.roster.getState()).toMatchObject({ accountJid: member.jid, isLoaded: true })
      expect(first.roster.getState().getContact(sender.jid)?.name).toBe(admin.jid)
      expect(second.roster.getState().getContact(sender.jid)?.name).toBe(member.jid)
      expect(first.isAdmin()).toBe(true)
      expect(second.isAdmin()).toBe(false)

      const [adminClient, memberClient] = [first.getTransport(), second.getTransport()]
      expect(adminClient).not.toBeNull()
      expect(memberClient).not.toBeNull()
      const unique = crypto.randomUUID()
      const adminMessage = `admin-${unique}`
      const memberMessage = `member-${unique}`
      await Promise.all([message(admin.jid, adminMessage), message(member.jid, memberMessage)])
      await expect.poll(() => first.received).toContain(adminMessage)
      await expect.poll(() => second.received).toContain(memberMessage)
      expect(first.received).not.toContain(memberMessage)
      expect(second.received).not.toContain(adminMessage)

      await first.close()
      expect(first.isAdmin()).toBe(false)
      expect(second.isAdmin()).toBe(false)
      expect(second.getTransport()).toBe(memberClient)
      expect(second.connection.getState().status).toBe('online')
      const afterLogout = `still-online-${unique}`
      await message(member.jid, afterLogout)
      await expect.poll(() => second.received).toContain(afterLogout)
    } finally {
      await Promise.allSettled([first.close(), second.close(), sendingClient.stop()])
    }
  }, 30_000)

  it('routes identical message IDs, archives, and permissions to two complete clients', async () => {
    const { ws, admin, member, sender } = JSON.parse(readFileSync(configuredFixture!, 'utf8')) as Fixture
    const primary = new XMPPClient({ account: { jid: admin.jid }, shouldAutoReconnect: () => false })
    const secondary = new XMPPClient({ account: { jid: member.jid }, shouldAutoReconnect: () => false })
    const [username, domain] = sender.jid.split('@')
    const sendingClient = createXmppClient({ username, domain, password: sender.password, service: ws })
    sendingClient.on('error', () => {})
    const id = crypto.randomUUID()
    const adminBody = `primary-${id}`
    const memberBody = `secondary-${id}`
    const send = (to: string, body: string, messageId = id) =>
      sendingClient.send(xml('message', { to, type: 'chat', id: messageId }, xml('body', {}, body)))
    const bodies = (client: XMPPClient) =>
      (client.sdkStores.chat.getState().messages.get(sender.jid) ?? []).map((message) => message.body)
    try {
      await Promise.all([
        primary.connect({ ...admin, server: ws, skipDiscovery: true }),
        secondary.connect({ ...member, server: ws, skipDiscovery: true }),
        sendingClient.start(),
      ])
      await expect.poll(() => primary.sdkStores.admin.getState().isAdmin, { timeout: 7000 }).toBe(true)
      expect(secondary.sdkStores.admin.getState().isAdmin).toBe(false)
      expect(primary.sdkStores.roster.getState().accountJid).toBe(admin.jid)
      expect(secondary.sdkStores.roster.getState().accountJid).toBe(member.jid)
      await expect(secondary.connect({ ...admin, server: ws, skipDiscovery: true })).rejects.toThrow(/different account/)

      await send(admin.jid, adminBody)
      await send(member.jid, memberBody)
      await expect.poll(() => bodies(primary)).toContain(adminBody)
      await expect.poll(() => bodies(secondary)).toContain(memberBody)
      expect(bodies(primary)).not.toContain(memberBody)
      expect(bodies(secondary)).not.toContain(adminBody)

      const [adminHistory, memberHistory] = await Promise.all([
        primary.messages.queryMAM({ with: sender.jid, before: '', max: 20 }),
        secondary.messages.queryMAM({ with: sender.jid, before: '', max: 20 }),
      ])
      const adminMessages = adminHistory.messages.map((message) => message.body)
      const memberMessages = memberHistory.messages.map((message) => message.body)
      expect(adminMessages).toContain(adminBody)
      expect(adminMessages).not.toContain(memberBody)
      expect(memberMessages).toContain(memberBody)
      expect(memberMessages).not.toContain(adminBody)

      const transport = secondary.connection.getClient()
      await primary.disconnect()
      primary.destroy()
      expect(primary.sdkStores.admin.getState().isAdmin).toBe(false)
      expect(secondary.connection.getClient()).toBe(transport)
      await send(member.jid, memberBody, crypto.randomUUID())
      await expect.poll(() => bodies(secondary).filter((body) => body === memberBody)).toHaveLength(2)
    } finally {
      await Promise.allSettled([primary.disconnect(), secondary.disconnect(), sendingClient.stop()])
      primary.destroy()
      secondary.destroy()
    }
  }, 45_000)

  it.skipIf(!roomService)('keeps independent membership and message state in the same room', async () => {
    const { ws, admin, member } = JSON.parse(readFileSync(configuredFixture!, 'utf8')) as Fixture
    const primary = new XMPPClient({ account: { jid: admin.jid }, shouldAutoReconnect: () => false })
    const secondary = new XMPPClient({ account: { jid: member.jid }, shouldAutoReconnect: () => false })
    const id = crypto.randomUUID()
    const roomJid = `accounts-${id}@${roomService}`
    const room = (client: XMPPClient) => client.sdkStores.room.getState().getRoom(roomJid)
    const bodies = (client: XMPPClient) =>
      (client.sdkStores.room.getState().messages.get(roomJid) ?? []).map((message) => message.body)
    try {
      await Promise.all([
        primary.connect({ ...admin, server: ws, skipDiscovery: true }),
        secondary.connect({ ...member, server: ws, skipDiscovery: true }),
      ])
      await primary.rooms.createRoom(roomJid, 'Fixture Admin', {
        name: 'Account isolation fixture', isPublic: true, membersOnly: false,
      })
      await secondary.rooms.joinRoom(roomJid, 'Fixture Member')
      await expect.poll(() => room(secondary)?.joined).toBe(true)
      expect(room(primary)?.nickname).toBe('Fixture Admin')
      expect(room(secondary)?.nickname).toBe('Fixture Member')

      const message = `Shared room ${id}`
      await primary.messages.sendMessage(roomJid, message)
      await expect.poll(() => bodies(secondary)).toContain(message)
      expect(bodies(primary)).toContain(message)

      await primary.rooms.leaveRoom(roomJid)
      await expect.poll(() => room(primary)?.joined).toBe(false)
      expect(room(secondary)?.joined).toBe(true)
      const followup = `Member still joined ${id}`
      await secondary.messages.sendMessage(roomJid, followup)
      await expect.poll(() => bodies(secondary)).toContain(followup)
      expect(bodies(primary)).not.toContain(followup)
    } finally {
      await Promise.allSettled([primary.disconnect(), secondary.disconnect()])
      primary.destroy()
      secondary.destroy()
    }
  }, 45_000)
})

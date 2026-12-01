// @vitest-environment node
import { readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { expect, it } from 'vitest'
import { decryptFile, encryptFile, InMemoryStorageBackend, type FileAttachment } from '@fluux/sdk'
import { XMPPClient } from '@fluux/sdk/core'
import { xml, NS_EME, NS_HINTS, type Element } from '@fluux/sdk/xmpp'
import { WebOpenPGPPlugin } from './WebOpenPGPPlugin'
import { webPassphraseSession } from './webPassphraseStore'

const fixturePath = process.env.FLUUX_ROOM_OX_ACCOUNTS
const gajimPython = process.env.FLUUX_GAJIM_PYTHON
interface Account { jid: string; password: string }
interface Fixture { ws: string; admin: Account; member: Account; sender: Account; mamConfigField?: string }

class FixturePlugin extends WebOpenPGPPlugin {
  async gajimKeys(jid: string, password: string) {
    return {
      publicKey: (await this.ensureKeyMaterial(jid)).publicArmored,
      secret: await this.backupEncrypt(jid, password),
    }
  }
}

it.skipIf(!fixturePath)('encrypts live and archived room messages to all affiliated accounts', async () => {
  const { ws, admin, member, sender, mamConfigField = 'muc#roomconfig_mam' } =
    JSON.parse(readFileSync(fixturePath!, 'utf8')) as Fixture
  const host = new URL(ws).hostname
  if (!['localhost', '127.0.0.1', '[::1]'].includes(host)) throw new Error('This test requires a disposable local server')
  const roomJid = `room-ox-${crypto.randomUUID()}@conference.${admin.jid.split('@')[1]}`
  const clients = [admin, member, sender].map(account => {
    const client = new XMPPClient({
      account: { jid: account.jid }, shouldAutoReconnect: () => false, e2eePlugins: ['openpgp'],
      requiresRoomOpenPgp: (_jid, room) => room === roomJid,
    })
    client.setE2EEStorageBackend(new InMemoryStorageBackend())
    return client
  })
  const [alice, bob, offline] = clients
  const connect = async (client: XMPPClient, account: Account) => {
    await client.connect({ ...account, server: ws, skipDiscovery: true })
    await expect.poll(() => client.e2ee, { timeout: 10_000 }).not.toBeNull()
    webPassphraseSession(account.jid).set('room fixture passphrase')
    const plugin = new FixturePlugin(account.jid)
    await client.e2ee!.register(plugin)
    return plugin
  }
  const body = `Encrypted ${crypto.randomUUID()}`
  const fileBytes = new TextEncoder().encode(`Private file for ${body}`)
  const encryptedFile = await encryptFile(fileBytes)
  const attachment: FileAttachment = {
    url: 'https://upload.example.org/encrypted-upload',
    name: 'private.txt', size: 120, mediaType: 'text/plain',
    encryption: { cipher: 'aes-256-gcm', key: encryptedFile.key, iv: encryptedFile.iv },
  }
  const incoming = (client: XMPPClient) => client.sdkStores.room.getState().messages.get(roomJid) ?? []
  const wire: Element[] = []
  const openPgpNamespace = 'urn:xmpp:openpgp:0'
  const roomPacket = (ciphertext: string, hint?: string) => xml('message',
    { to: roomJid, type: 'groupchat', id: crypto.randomUUID() },
    hint ? xml('body', {}, hint) : undefined,
    xml('openpgp', { xmlns: openPgpNamespace }, ciphertext),
    xml('encryption', { xmlns: NS_EME, namespace: openPgpNamespace }),
    xml('store', { xmlns: NS_HINTS }),
  )

  try {
    const [alicePlugin, bobPlugin] = await Promise.all([connect(alice, admin), connect(bob, member), connect(offline, sender)])
    await alice.rooms.createRoom(roomJid, 'Alice', {
      name: 'OpenPGP fixture', membersOnly: true, isPublic: false,
      extraFields: { 'muc#roomconfig_whois': 'anyone', [mamConfigField]: '1' },
    })
    await alice.rooms.setAffiliation(roomJid, member.jid, 'member')
    await alice.rooms.setAffiliation(roomJid, sender.jid, 'member')
    await offline.disconnect()
    await bob.rooms.joinRoom(roomJid, 'Bob')
    const recipients = [admin.jid, member.jid, sender.jid].sort()
    expect(await alice.rooms.queryRoomOpenPgpRecipients(roomJid)).toEqual(recipients)
    expect(await bob.rooms.queryRoomOpenPgpRecipients(roomJid)).toEqual(recipients)
    alice.connection.getClient()?.on('send', (stanza: Element) => {
      if (stanza.is('message') && stanza.attrs.to === roomJid) wire.push(stanza)
    })
    await expect(alice.messages.sendMessage(roomJid, 'unencrypted file', {
      attachment: { url: attachment.url },
    })).rejects.toThrow('encrypted file upload')
    expect(wire).toHaveLength(0)

    const id = await alice.messages.sendMessage(roomJid, body, { attachment })
    const packet = wire.find(value => value.attrs.id === id)!
    expect(packet.toString()).toContain(openPgpNamespace)
    for (const secret of [body, attachment.url, Buffer.from(encryptedFile.key).toString('hex'), attachment.name!]) {
      expect(packet.toString()).not.toContain(secret)
    }
    await expect.poll(() => incoming(bob).find(message => message.body.includes(body)), { timeout: 8000 })
      .toMatchObject({ attachment, securityContext: { protocolId: 'openpgp' } })
    await expect.poll(() => incoming(alice).find(message => message.body.includes(body)), { timeout: 8000 })
      .toMatchObject({ isOutgoing: true, securityContext: { protocolId: 'openpgp' } })

    await connect(offline, sender)
    await offline.rooms.joinRoom(roomJid, 'Carol')
    const history = await offline.messages.queryRoomMAM({ roomJid, max: 10, before: '' })
    const archived = history.messages.find(message => message.body.includes(body))
    expect(archived).toMatchObject({ attachment, securityContext: { protocolId: 'openpgp' } })
    const fileKey = archived?.attachment?.encryption
    expect(await decryptFile(encryptedFile.ciphertext, fileKey!.key, fileKey!.iv)).toEqual(fileBytes)
    const ownHistory = await alice.messages.queryRoomMAM({ roomJid, max: 10, before: '' })
    expect(ownHistory.messages.find(message => message.body.includes(body)))
      .toMatchObject({ isOutgoing: true, securityContext: { protocolId: 'openpgp' } })

    const bobBody = `Regular member ${crypto.randomUUID()}`
    await bob.messages.sendMessage(roomJid, bobBody)
    await expect.poll(() => incoming(alice).find(message => message.body === bobBody), { timeout: 8000 })
      .toMatchObject({ securityContext: { protocolId: 'openpgp' } })

    webPassphraseSession(member.jid).clear()
    const lockedBody = `Received while locked ${crypto.randomUUID()}`
    const lockedId = await alice.messages.sendMessage(roomJid, lockedBody)
    await expect.poll(() => incoming(bob).find(message => message.id === lockedId), { timeout: 8000 })
      .toMatchObject({ contentAvailability: { state: 'waiting' }, encryptedPayload: expect.any(String) })

    const lockedReaction = async (emojis: string[]) => {
      await alice.messages.sendReaction(roomJid, lockedId, emojis)
      const stanza = wire.at(-1)!
      expect(stanza.toString()).toContain(openPgpNamespace)
      expect(stanza.getChild('reactions')).toBeUndefined()
      await expect.poll(() => incoming(bob).find(message => message.id === stanza.attrs.id), { timeout: 8000 })
        .toMatchObject({ contentAvailability: { state: 'waiting' }, encryptedPayload: expect.any(String) })
      return stanza.attrs.id
    }
    const reactionId = await lockedReaction(['👍'])
    const replacementId = await lockedReaction(['🎉'])
    await bobPlugin.unlock('room fixture passphrase')
    await expect.poll(() => incoming(bob).find(message => message.id === lockedId), { timeout: 8000 })
      .toMatchObject({ body: lockedBody, contentAvailability: { state: 'ready' }, reactions: { '🎉': ['Alice'] } })
    expect(incoming(bob).filter(message => [reactionId, replacementId].includes(message.id))).toEqual([])

    webPassphraseSession(member.jid).clear()
    const clearId = await lockedReaction([])
    await bobPlugin.unlock('room fixture passphrase')
    await expect.poll(() => incoming(bob).some(message => message.id === clearId), { timeout: 8000 }).toBe(false)
    expect(incoming(bob).find(message => message.id === lockedId)?.reactions).toBeUndefined()

    const replay = roomPacket(packet.getChild('openpgp', openPgpNamespace)!.getText(), 'Encrypted')
    await bob.connection.getClient()!.send(replay)
    await expect.poll(() => incoming(alice).find(message => message.id === replay.attrs.id), { timeout: 8000 })
      .toMatchObject({ nick: 'Bob', body: 'Encrypted', securityContext: { trust: expect.stringMatching(/^(untrusted|rejected)$/) } })

    const missingKey = `missing-${crypto.randomUUID()}@${admin.jid.split('@')[1]}`
    await alice.rooms.setAffiliation(roomJid, missingKey, 'member')
    const previouslySent = wire.length
    await expect(alice.messages.sendMessage(roomJid, 'Blocked without a member key')).rejects.toMatchObject({
      code: expect.stringMatching(/^peer-key/),
    })
    expect(wire).toHaveLength(previouslySent)
    await alice.rooms.setAffiliation(roomJid, missingKey, 'none')

    if (gajimPython) {
      const password = 'interop fixture only'
      const aliceKeys = await alicePlugin.gajimKeys(admin.jid, password)
      const bobKeys = await bobPlugin.gajimKeys(member.jid, password)
      const gajim = (parameters: Record<string, unknown>) => execFileSync(gajimPython, [
        fileURLToPath(new URL('./fixtures/gajimRoomOx.py', import.meta.url)),
      ], {
        input: JSON.stringify({ room: roomJid, ...parameters, secret: bobKeys.secret, peer: aliceKeys.publicKey, password }),
        encoding: 'utf8', timeout: 10_000,
      })
      gajim({ mode: 'decrypt', stanza: packet.toString(), body })
      const gajimBody = `Gajim envelope ${crypto.randomUUID()}`
      const fromGajim = roomPacket(gajim({ mode: 'encrypt', body: gajimBody }).trim())
      await bob.connection.getClient()!.send(fromGajim)
      await expect.poll(() => incoming(alice).find(message => message.body === gajimBody), { timeout: 8000 })
        .toMatchObject({ securityContext: { protocolId: 'openpgp' } })
      const archivedFromGajim = await alice.messages.queryRoomMAM({ roomJid, max: 10, before: '' })
      expect(archivedFromGajim.messages.find(message => message.body === gajimBody))
        .toMatchObject({ securityContext: { protocolId: 'openpgp' } })

      const incorrectRoom = roomPacket(gajim({ mode: 'encrypt', room: `other@conference.${host}`, body: 'Reflected message' }).trim(), 'Encrypted')
      await bob.connection.getClient()!.send(incorrectRoom)
      await expect.poll(() => incoming(alice).find(message => message.id === incorrectRoom.attrs.id), { timeout: 8000 })
        .toMatchObject({ securityContext: { trust: 'rejected' } })
    }
  } finally {
    await Promise.allSettled(clients.map(client => client.disconnect()))
    for (const client of clients) client.destroy()
    for (const account of [admin, member, sender]) webPassphraseSession(account.jid).clear()
  }
}, 45_000)

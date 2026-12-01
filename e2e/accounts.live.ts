import { createHash, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test, expect, type Page, type WebSocket, type WebSocketRoute } from '@playwright/test'
// @ts-expect-error @xmpp/client does not distribute declarations.
import { client as createXmppClient, xml } from '@xmpp/client'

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

const fixturePath = process.env.FLUUX_ACCOUNT_ISOLATION_FIXTURE
const cryptoFixturePath = process.env.FLUUX_ACCOUNT_PGP_FIXTURE
const app = process.env.FLUUX_LIVE_APP
const fixture = fixturePath ? JSON.parse(readFileSync(fixturePath, 'utf8')) as Fixture : undefined
const cryptoFixture = cryptoFixturePath
  ? JSON.parse(readFileSync(cryptoFixturePath, 'utf8')) as Pick<Fixture, 'admin' | 'member' | 'ws'> : undefined
const loopback = (url: string) => ['localhost', '127.0.0.1', '[::1]'].includes(new URL(url).hostname)
if ((fixture || cryptoFixture) && (!app || !loopback(app) ||
  [fixture, cryptoFixture].some((input) => input && !loopback(input.ws)))) {
  throw new Error('Account isolation test requires loopback app and XMPP servers')
}

const chatRow = (page: Page, text: string) =>
  page.locator('[data-message-body]').filter({ hasText: text })

const switcher = (page: Page) => page.getByRole('button', { name: 'Switch accounts' })
const adminEntry = (page: Page) =>
  page.getByRole('link', { name: 'Admin', exact: true }).or(page.getByRole('button', { name: 'Admin', exact: true }))
const accountRow = (page: Page) => page.getByTestId('account-row')

async function signIn(page: Page, account: Account, server: string): Promise<void> {
  await page.locator('#jid').fill(account.jid)
  await page.locator('#password').fill(account.password)
  const serverInput = page.locator('#server')
  if (!await serverInput.isVisible()) await page.keyboard.press('Control+,')
  await serverInput.fill(server)
  await page.getByRole('button', { name: 'Connect', exact: true }).click()
  await expect(accountRow(page)).toBeVisible()
  await expect(switcher(page)).toBeVisible()
}

async function selectAccount(page: Page, jid: string): Promise<void> {
  await switcher(page).click()
  await page.getByRole('menuitemradio').filter({ hasText: jid }).click()
  await expect(switcher(page)).toBeVisible()
}

async function openChatByPreview(page: Page, message: string): Promise<void> {
  const sidebar = page.getByRole('complementary')
  await sidebar.locator('[data-conv-id]').filter({ has: page.getByText(message, { exact: true }) }).click()
  await expect(chatRow(page, message).first()).toBeVisible()
}

async function openTypingSetting(page: Page) {
  await page.getByRole('button', { name: 'Settings', exact: true }).click()
  await page.getByRole('button', { name: 'Privacy', exact: true }).click()
  return page.getByRole('switch', { name: 'Send typing indicators' })
}

test('contact profile revokes and restores server-confirmed online status sharing', async ({ page }) => {
  test.skip(!fixture, 'FLUUX_ACCOUNT_ISOLATION_FIXTURE is not set')
  const { ws, admin, sender } = fixture!
  const [username, domain] = sender.jid.split('@')
  const [owner, ownerDomain] = admin.jid.split('@')
  const setup = createXmppClient({ username: owner, domain: ownerDomain, password: admin.password, service: ws })
  setup.on('error', () => {})
  const peer = createXmppClient({ username, domain, password: sender.password, service: ws })
  peer.on('error', () => {})
  const received: string[] = []
  peer.on('stanza', (stanza: { toString(): string }) => received.push(stanza.toString()))
  const ask = () => peer.send(xml('presence', { to: admin.jid, type: 'subscribe' }))
  try {
    await setup.start()
    await setup.iqCaller.request(xml('iq', { type: 'set' }, xml('query', { xmlns: 'jabber:iq:roster' },
      xml('item', { jid: sender.jid, name: admin.jid }))))
    await setup.stop()
    await peer.start()
    await peer.send(xml('presence'))
    await page.addInitScript(() => localStorage.setItem('i18nextLng', 'en'))
    await page.goto('/')
    await signIn(page, admin, ws)
    await page.getByRole('button', { name: /^Contacts/ }).click()
    await page.locator(`[data-contact-jid="${sender.jid}"]`).click()

    const toggle = page.getByRole('switch', { name: 'Share my online status' })
    await expect(toggle).toBeVisible()
    await ask()
    if (await toggle.getAttribute('aria-checked') === 'false') {
      await expect(toggle).toBeEnabled()
      await toggle.click()
      await expect(toggle).toBeChecked()
    }

    const since = received.length
    await toggle.click()
    await expect(toggle).not.toBeChecked()
    await expect.poll(() => received.slice(since).some(stanza =>
      stanza.includes(`from="${admin.jid}"`) && stanza.includes('type="unsubscribed"'))).toBe(true)
    await ask()
    await expect(toggle).toBeEnabled()
    await expect(toggle).not.toBeChecked()
    await toggle.click()
    await expect(toggle).toBeChecked()
  } finally {
    await Promise.allSettled([setup.stop(), peer.stop()])
  }
})

test('two accounts receive on the same page and only the selected account supplies data and permissions', async ({ page }, testInfo) => {
  test.skip(!fixture, 'FLUUX_ACCOUNT_ISOLATION_FIXTURE is not set')
  const { ws, admin, member, sender } = fixture!
  const sockets: WebSocket[] = []
  const routes: WebSocketRoute[] = []
  const frames: string[] = []
  const outbound: string[] = []
  await page.routeWebSocket(ws, (route) => {
    routes.push(route)
    route.connectToServer()
  })
  page.on('websocket', (socket) => {
    if (socket.url() !== ws) return
    sockets.push(socket)
    socket.on('framereceived', ({ payload }) => {
      if (typeof payload === 'string') frames.push(payload)
    })
    socket.on('framesent', ({ payload }) => {
      if (typeof payload === 'string' && payload.startsWith('<message')) outbound.push(payload)
    })
  })
  const [username, domain] = sender.jid.split('@')
  const peer = createXmppClient({ username, domain, password: sender.password, service: ws })
  peer.on('error', () => {})
  const send = (account: Account, text: string, id: string = randomUUID()) =>
    peer.send(xml('message', { to: account.jid, type: 'chat', id }, xml('body', {}, text)))
  const sharedId = randomUUID()
  const adminText = `Primary ${sharedId}`
  const memberText = `Secondary ${sharedId}`
  try {
    await peer.start()
    await page.addInitScript(() => localStorage.setItem('i18nextLng', 'en'))
    await page.goto('/')
    await signIn(page, admin, ws)
    await expect(adminEntry(page)).toBeVisible()
    const adminSocket = sockets.at(-1)
    const firstTypingSetting = await openTypingSetting(page)
    await expect(firstTypingSetting).toBeChecked()
    await firstTypingSetting.click()
    await expect(firstTypingSetting).not.toBeChecked()

    await switcher(page).click()
    await page.getByRole('menuitem', { name: 'Add account' }).click()
    await signIn(page, member, ws)
    await expect(adminEntry(page)).toHaveCount(0)
    const memberSocket = sockets.at(-1)
    expect(memberSocket).not.toBe(adminSocket)
    const connectionCount = sockets.length
    await expect(await openTypingSetting(page)).toBeChecked()
    await page.getByRole('button', { name: /^Messages/ }).first().click()

    await send(admin, adminText, sharedId)
    await send(member, memberText, sharedId)
    await expect.poll(() => frames.some((frame) => frame.includes(adminText))).toBe(true)
    await openChatByPreview(page, memberText)
    await expect(chatRow(page, adminText)).toHaveCount(0)
    await send(member, memberText)
    await expect(chatRow(page, memberText)).toHaveCount(2)
    const memberReply = `Typing enabled ${sharedId}`
    const composer = page.getByRole('combobox', { name: /^Message / })
    await composer.fill(memberReply)
    await composer.press('Enter')
    await expect.poll(() => outbound.find(frame => frame.includes(memberReply))).toContain('http://jabber.org/protocol/chatstates')

    await switcher(page).click()
    const accountMenu = page.getByRole('menu', { name: 'Switch accounts' })
    await expect(accountMenu.getByRole('menuitemradio')).toHaveCount(2)
    if (process.env.FLUUX_LIVE_EVIDENCE) {
      await page.screenshot({ path: `${process.env.FLUUX_LIVE_EVIDENCE}/accounts-${testInfo.project.name}.png` })
    }
    await accountMenu.getByRole('menuitemradio').filter({ hasText: admin.jid }).click()
    await expect(adminEntry(page)).toBeVisible()
    await expect(await openTypingSetting(page)).not.toBeChecked()
    await page.getByRole('button', { name: /^Messages/ }).first().click()
    await openChatByPreview(page, adminText)
    await expect(chatRow(page, memberText)).toHaveCount(0)
    const adminReply = `Typing disabled ${sharedId}`
    await composer.fill(adminReply)
    await composer.press('Enter')
    await expect.poll(() => outbound.some(frame => frame.includes(adminReply))).toBe(true)
    expect(outbound.find(frame => frame.includes(adminReply))).not.toContain('http://jabber.org/protocol/chatstates')
    expect(sockets.length).toBe(connectionCount)
    expect(adminSocket?.isClosed()).toBe(false)
    expect(memberSocket?.isClosed()).toBe(false)

    await selectAccount(page, member.jid)
    const reconnectText = `Primary after reconnect ${sharedId}`
    const stillOnlineText = `Secondary during reconnect ${sharedId}`
    await routes[0].close({ code: 1012, reason: 'Test transport restart' })
    await send(member, stillOnlineText)
    await expect(chatRow(page, stillOnlineText)).toBeVisible()
    await expect.poll(() => sockets.slice(connectionCount).some((socket) => !socket.isClosed())).toBe(true)
    await send(admin, reconnectText)
    await expect.poll(() => frames.some((frame) => frame.includes(reconnectText))).toBe(true)
    expect(memberSocket?.isClosed()).toBe(false)

    await page.evaluate(({ accountId, target }) => {
      navigator.serviceWorker.dispatchEvent(new MessageEvent('message', {
        data: { type: 'notification-navigate', navType: 'conversation', accountId, target },
      }))
    }, { accountId: admin.jid, target: sender.jid })
    await expect(adminEntry(page)).toBeVisible()
    await expect(page).toHaveURL(`/#/messages/${encodeURIComponent(sender.jid)}`)
    await expect(chatRow(page, reconnectText)).toBeVisible()

    const socketsBeforeReload = sockets.length
    await page.reload()
    await expect(adminEntry(page)).toBeVisible()
    await selectAccount(page, member.jid)
    await expect(adminEntry(page)).toHaveCount(0)
    const conversation = page.getByRole('complementary').locator(`[data-conv-id="${sender.jid}"]`)
    if (!await chatRow(page, stillOnlineText).isVisible()) await conversation.click()
    await expect(chatRow(page, stillOnlineText)).toBeVisible()
    await expect(chatRow(page, memberText)).toHaveCount(2)
    await expect(chatRow(page, adminText)).toHaveCount(0)

    const restored = sockets.slice(socketsBeforeReload).filter((socket) => !socket.isClosed())
    expect(restored).toHaveLength(2)
    await accountRow(page).click()
    await page.getByRole('menuitem', { name: 'Log out' }).click()
    await page.getByRole('checkbox', { name: 'Clear local data (messages, cache)' }).check()
    await page.getByRole('button', { name: 'Disconnect', exact: true }).click()
    await expect(adminEntry(page)).toBeVisible()
    const afterLogout = `Primary after logout ${sharedId}`
    await send(admin, afterLogout)
    await openChatByPreview(page, afterLogout)
    await expect.poll(() => restored.filter((socket) => !socket.isClosed())).toHaveLength(1)
    await switcher(page).click()
    await expect(page.getByRole('menuitemradio')).toHaveCount(1)
    await expect(page.getByRole('menuitemradio')).toContainText(admin.jid)
  } finally {
    await peer.stop()
  }
})

test('two accounts restore their own cached avatars and keep them through a stream resumption', async ({ page }) => {
  test.skip(!fixture, 'FLUUX_ACCOUNT_ISOLATION_FIXTURE is not set')
  const { ws, admin, member } = fixture!
  const avatarMetadata = 'urn:xmpp:avatar:metadata'
  const avatarData = 'urn:xmpp:avatar:data'
  const pubsub = 'http://jabber.org/protocol/pubsub'
  const routes: WebSocketRoute[] = []
  const sockets: WebSocket[] = []
  let blockAvatarReads = false
  let blockedAvatarReads = 0
  let holdNextConnection: Promise<void> | undefined
  let reconnectWaiting = false
  let resumed = false
  let avatarRechecked = false
  await page.clock.install()
  await page.routeWebSocket(ws, async (route) => {
    routes.push(route)
    if (holdNextConnection) {
      reconnectWaiting = true
      await holdNextConnection
    }
    const server = route.connectToServer()
    server.onMessage((frame) => {
      if (typeof frame === 'string') {
        if (/<resumed\b[^>]*xmlns=['"]urn:xmpp:sm:3/.test(frame)) resumed = true
        if (resumed && frame.startsWith('<iq') && frame.includes(avatarMetadata)) avatarRechecked = true
      }
      route.send(frame)
    })
    route.onMessage((frame) => {
      if (blockAvatarReads && typeof frame === 'string' && frame.startsWith('<iq')
        && (frame.includes(avatarMetadata) || frame.includes(avatarData))) {
        blockedAvatarReads++
        return
      }
      server.send(frame)
    })
  })
  page.on('websocket', (socket) => { if (socket.url() === ws) sockets.push(socket) })
  await page.addInitScript(() => localStorage.setItem('i18nextLng', 'en'))
  await page.goto('/')
  const [red, green, blue] = await page.evaluate(() => ['#f00', '#0f0', '#00f'].map((color) => {
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 16
    const context = canvas.getContext('2d')!
    context.fillStyle = color
    context.fillRect(0, 0, 16, 16)
    return canvas.toDataURL().split(',')[1]
  }))
  const publishers = [admin, member].map(({ jid, password }) => {
    const [username, domain] = jid.split('@')
    const peer = createXmppClient({ username, domain, password, service: ws, resource: `avatar-test-${randomUUID()}` })
    peer.on('error', () => {})
    return peer
  })
  const publish = async (peer: typeof publishers[number], data?: string) => {
    const hash = data ? createHash('sha1').update(Buffer.from(data, 'base64')).digest('hex') : 'current'
    const write = (node: string, payload: ReturnType<typeof xml>) => peer.iqCaller.request(
      xml('iq', { type: 'set' }, xml('pubsub', { xmlns: pubsub },
        xml('publish', { node }, xml('item', { id: hash }, payload)))),
      5_000,
    )
    if (data) await write(avatarData, xml('data', { xmlns: avatarData }, data))
    await write(avatarMetadata, xml('metadata', { xmlns: avatarMetadata },
      ...(data ? [xml('info', { id: hash, type: 'image/png', bytes: String(Buffer.from(data, 'base64').length) })] : []),
    ))
  }
  const avatar = accountRow(page).locator('img[data-avatar-image]')
  const expectAvatar = async (base64: string) => {
    await expect(avatar).toHaveJSProperty('naturalWidth', 16)
    await expect.poll(() => avatar.evaluate(async (img) => {
      const blob = await (await fetch((img as HTMLImageElement).src)).blob()
      return new Promise<string | undefined>((resolve) => {
        const reader = new FileReader()
        reader.onload = () => resolve(String(reader.result).split(',')[1])
        reader.readAsDataURL(blob)
      })
    })).toBe(base64)
    return avatar.getAttribute('src')
  }
  try {
    await Promise.all(publishers.map((peer) => peer.start()))
    await publish(publishers[0], red)
    await publish(publishers[1], green)
    await signIn(page, admin, ws)
    await expectAvatar(red)
    await switcher(page).click()
    await page.getByRole('menuitem', { name: 'Add account' }).click()
    await signIn(page, member, ws)
    const memberUrl = await expectAvatar(green)
    const memberSocket = sockets.at(-1)!

    let releaseReconnect!: () => void
    holdNextConnection = new Promise<void>((resolve) => { releaseReconnect = resolve })
    await routes[0].close({ code: 1012, reason: 'Test transport restart' })
    await expect.poll(() => reconnectWaiting).toBe(true)
    await page.clock.setSystemTime(new Date(Date.now() + 125_000))
    holdNextConnection = undefined
    releaseReconnect()
    await expect.poll(() => resumed).toBe(true)
    await expect.poll(() => avatarRechecked).toBe(true)
    await selectAccount(page, admin.jid)
    await expectAvatar(red)
    await selectAccount(page, member.jid)
    expect(await expectAvatar(green)).toBe(memberUrl)
    expect(memberSocket.isClosed()).toBe(false)

    await publish(publishers[1], blue)
    await expectAvatar(blue)
    await selectAccount(page, admin.jid)
    await expectAvatar(red)

    blockAvatarReads = true
    await page.addInitScript(({ first, second }) => {
      sessionStorage.removeItem(`fluux:session:${first}`)
      sessionStorage.removeItem(`fluux:session:${second}`)
      sessionStorage.removeItem(`fluux:profile:${second}`)
    }, { first: admin.jid, second: member.jid })
    await page.reload()
    await expectAvatar(red)
    await selectAccount(page, member.jid)
    await expectAvatar(blue)
    await expect.poll(() => blockedAvatarReads).toBeGreaterThanOrEqual(2)

    blockAvatarReads = false
    await publish(publishers[1])
    await expect(avatar).toHaveCount(0)
    await selectAccount(page, admin.jid)
    await expectAvatar(red)
  } finally {
    await Promise.allSettled(publishers.map((peer) => peer.stop()))
  }
})

async function setUpOpenPgp(page: Page, policy: 'day' | 'trusted'): Promise<string> {
  await page.evaluate(() => { location.hash = '/settings/encryption/openpgp' })
  const toggle = page.getByRole('switch', { name: 'OpenPGP end-to-end encryption' })
  await expect(toggle).toHaveAttribute('aria-checked', 'false')
  await toggle.click()
  const dialog = page.getByRole('dialog', { name: 'Set up End-to-End Encryption' })
  const passphrase = randomUUID()
  await dialog.locator('input[name="passphrase"]').fill(passphrase)
  await dialog.locator('input[name="confirm-passphrase"]').fill(passphrase)
  await expect(dialog.getByRole('radio', { name: 'After 24 hours', exact: true })).toBeChecked()
  if (policy === 'trusted') await dialog.getByRole('radio', { name: 'Keep unlocked in this browser' }).check()
  await dialog.getByRole('button', { name: 'Set up', exact: true }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByText('Your key is ready and published.')).toBeVisible()
  return passphrase
}

async function changeAutoLock(page: Page, policy: 'day' | 'session' | 'trusted', passphrase?: string): Promise<void> {
  await page.getByRole('button', { name: 'Change auto-lock' }).click()
  const dialog = page.getByRole('dialog', { name: 'Change auto-lock' })
  const labels = {
    day: 'After 24 hours',
    session: 'When I close the app, or after 24 hours',
    trusted: 'Keep unlocked in this browser',
  }
  await dialog.getByRole('radio', { name: labels[policy], exact: true }).check()
  if (passphrase) await dialog.locator('input[type="password"]').fill(passphrase)
  await dialog.getByRole('button', { name: 'Save', exact: true }).click()
  await expect(dialog).toBeHidden()
  await expect(page.getByText(labels[policy], { exact: true })).toBeVisible()
  await expect(page.getByText('Your key is ready and published.')).toBeVisible()
}

async function openDirectChat(page: Page, jid: string): Promise<void> {
  await page.evaluate(() => { location.hash = '/messages' })
  await page.getByRole('button', { name: 'New message', exact: true }).first().click()
  const box = page.getByPlaceholder('Search a person or enter a JID')
  await box.fill(jid)
  await page.getByTestId('contact-suggestions').getByText(jid, { exact: true }).first().click()
  await expect(page).toHaveURL(`/#/messages/${encodeURIComponent(jid)}`)
}

async function seedRoster(ws: string, owner: Account, contact: Account): Promise<void> {
  const [username, domain] = owner.jid.split('@')
  const xmpp = createXmppClient({ username, domain, password: owner.password, service: ws })
  xmpp.on('error', () => {})
  try {
    await xmpp.start()
    await xmpp.iqCaller.request(xml('iq', { type: 'set' }, xml('query', { xmlns: 'jabber:iq:roster' },
      xml('item', { jid: contact.jid, name: contact.jid }))))
  } finally {
    await xmpp.stop()
  }
}

function archiveContains(page: Page, jid: string, text: string): Promise<boolean> {
  return page.evaluate(({ jid, text }) => new Promise<boolean>((resolve, reject) => {
    const request = indexedDB.open(`fluux-message-cache:${jid}`)
    request.onerror = () => reject(request.error)
    request.onsuccess = () => {
      const db = request.result
      if (!db.objectStoreNames.contains('messages-canonical')) { db.close(); resolve(false); return }
      const rows = db.transaction('messages-canonical').objectStore('messages-canonical').getAll()
      rows.onerror = () => { db.close(); reject(rows.error) }
      rows.onsuccess = () => {
        db.close()
        resolve(rows.result.some((row: { body: string }) => row.body === text))
      }
    }
  }), { jid, text })
}

test('two OpenPGP accounts restore their own keys and exchange encrypted messages with the receiver in the background', async ({ page }, testInfo) => {
  test.skip(!cryptoFixture, 'FLUUX_ACCOUNT_PGP_FIXTURE must use fresh throwaway accounts with PEP')
  const { ws, admin, member } = cryptoFixture!
  await Promise.all([seedRoster(ws, admin, member), seedRoster(ws, member, admin)])
  await page.emulateMedia({ colorScheme: 'dark' })
  const sent: string[] = []
  page.on('websocket', (socket) => {
    if (socket.url() !== ws) return
    socket.on('framesent', ({ payload }) => { if (typeof payload === 'string') sent.push(payload) })
  })
  await page.addInitScript(() => localStorage.setItem('i18nextLng', 'en'))
  await page.goto('/')
  await signIn(page, admin, ws)
  await setUpOpenPgp(page, 'day')
  await switcher(page).click()
  await page.getByRole('menuitem', { name: 'Add account' }).click()
  await signIn(page, member, ws)
  const passphrase = await setUpOpenPgp(page, 'trusted')
  const screenshots = process.env.FLUUX_LIVE_EVIDENCE
  if (screenshots) {
    await page.getByRole('button', { name: 'Change auto-lock' }).click()
    const dialog = page.getByRole('dialog', { name: 'Change auto-lock' })
    await expect(dialog.getByRole('radio', { name: 'Keep unlocked in this browser' })).toBeChecked()
    await expect(dialog).toHaveCSS('opacity', '1')
    await page.screenshot({ path: `${screenshots}/auto-lock-${testInfo.project.name}.png` })
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(dialog).toBeHidden()
  }
  await changeAutoLock(page, 'day')
  const deadlineLabel = await page.getByText(/^Locks at /).textContent()
  await page.reload()
  await expect(accountRow(page)).toBeVisible()
  await expect(page.getByText('Your key is ready and published.')).toBeVisible()
  await expect(page.getByText('After 24 hours', { exact: true })).toBeVisible()
  await expect(page.getByText(/^Locks at /)).toHaveText(deadlineLabel!)
  await expect(page.getByRole('dialog', { name: 'Unlock End-to-End Encryption' })).toHaveCount(0)
  await changeAutoLock(page, 'trusted', passphrase)
  await page.reload()
  await expect(page.getByText('Your key is ready and published.')).toBeVisible()
  await expect(page.getByText('Keep unlocked in this browser', { exact: true })).toBeVisible()

  const sendEncrypted = async (jid: string, text: string) => {
    const offset = sent.length
    const composer = page.locator('.message-input')
    await expect(page.locator('[data-encryption-lock]').first()).toBeVisible()
    await composer.fill(text)
    await page.getByRole('button', { name: 'Send', exact: true }).click()
    await expect.poll(() => sent.slice(offset).some((packet) =>
      packet.includes(jid) && packet.includes('<openpgp') && !packet.includes(text))).toBe(true)
  }

  const memberText = `Encrypted from member ${randomUUID()}`
  const adminText = `Encrypted from second runtime ${randomUUID()}`
  await openDirectChat(page, admin.jid)
  await sendEncrypted(admin.jid, memberText)
  await expect.poll(() => archiveContains(page, admin.jid, memberText)).toBe(true)
  await selectAccount(page, admin.jid)
  await expect(page.getByRole('dialog', { name: 'Unlock End-to-End Encryption' })).toHaveCount(0)
  await openDirectChat(page, member.jid)
  await expect(chatRow(page, memberText)).toBeVisible()
  await sendEncrypted(member.jid, adminText)
  await expect.poll(() => archiveContains(page, member.jid, adminText)).toBe(true)
  await selectAccount(page, member.jid)
  await expect(chatRow(page, adminText)).toBeVisible()

  await page.evaluate(() => { location.hash = '/settings/encryption/openpgp' })
  await changeAutoLock(page, 'session')
  await page.reload()
  await expect(accountRow(page)).toBeVisible()
  await expect(page.getByRole('dialog', { name: 'Unlock End-to-End Encryption' })).toBeVisible()
})

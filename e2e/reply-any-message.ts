import { expect, test } from '@playwright/test'
import type { DemoClient } from '@fluux/sdk/demo'
import { DOMAIN, ROOM_JID, SELF_JID } from '../apps/fluux/src/demo/constants'
import { bootDemo } from './harness/demoBoot'
import { activateChat, navigateToStressRoom, setScrollTop, settle } from './harness/scrollHarness'

interface WireReply {
  xml: string
  audience: string
  type: string
  target?: string
  author?: string
  body?: string
  fallback?: string
}

interface Stanza {
  name: string
  attrs: Record<string, string>
  getChild(name: string, ns?: string): Stanza | undefined
  getText(): string
  toString(): string
}

type ReplyDemo = Window & {
  __demoClient: DemoClient
  __replyWire: WireReply[]
}

interface Scenario {
  name: string
  outgoing?: boolean
  arrival?: boolean
  history?: boolean
  cancel?: boolean
  encrypted?: boolean
}

const commonScenarios: Scenario[] = [
  { name: 'newest incoming' },
  { name: 'newest own', outgoing: true },
  { name: 'newest incoming with a later arrival', arrival: true },
  { name: 'newest own with a later arrival', outgoing: true, arrival: true },
  { name: 'historical incoming', history: true },
  { name: 'cancelled newest incoming', cancel: true },
  { name: 'cancelled historical incoming', history: true, cancel: true },
]
const originalBody = 'The draft is ready for review.'
const draft = 'I will review it today.'
const plainBody = 'Thanks for the update.'

for (const kind of ['chat', 'room'] as const) {
  const scenarios: Scenario[] = kind === 'chat'
    ? [...commonScenarios, { name: 'newest encrypted incoming', encrypted: true }]
    : commonScenarios

  for (const scenario of scenarios) {
    test(`${kind} ${scenario.name} keeps its reply context`, async ({ page }) => {
      const { outgoing = false, arrival = false, history = false, cancel = false, encrypted = false } = scenario
      await page.addInitScript(() => localStorage.setItem('i18nextLng', 'en'))
      await bootDemo(page, '/demo.html?tutorial=false')
      await page.evaluate(() => (window as unknown as ReplyDemo).__demoClient.stopAnimation())
      const jid = kind === 'chat' ? `emma@${DOMAIN}` : ROOM_JID
      if (kind === 'chat') await activateChat(page, jid)
      else await navigateToStressRoom(page, true, jid)

      const id = `reply-target-${kind}`
      const nick = outgoing ? 'Mickael' : 'Adrien'
      const targetFrom = kind === 'chat' ? (outgoing ? SELF_JID : jid) : `${jid}/${nick}`
      const stanzaId = kind === 'room' ? 'reply-target-room-server' : undefined
      await page.evaluate(({ kind, jid, id, stanzaId, originalBody, outgoing, targetFrom, nick, history, encrypted }) => {
        const demo = window as unknown as ReplyDemo
        const client = demo.__demoClient
        const transport = client as unknown as { beginStanzaSend(stanza: Stanza): Promise<void> }
        const send = transport.beginStanzaSend.bind(client)
        demo.__replyWire = []
        transport.beginStanzaSend = async stanza => {
          const body = stanza.getChild('body')
          if (stanza.name === 'message' && body) {
            const reply = stanza.getChild('reply', 'urn:xmpp:reply:0')
            demo.__replyWire.push({
              xml: stanza.toString(),
              audience: stanza.attrs.to,
              type: stanza.attrs.type,
              target: reply?.attrs.id,
              author: reply?.attrs.to,
              body: body.getText(),
              fallback: stanza.getChild('fallback', 'urn:xmpp:fallback:0')?.attrs.for,
            })
          }
          await send(stanza)
        }

        const message = {
          id, stanzaId, originId: undefined, from: targetFrom, body: originalBody, isOutgoing: outgoing,
          timestamp: new Date(history ? '2024-01-15T14:30:00Z' : Date.now() + 1000),
          ...(encrypted && { securityContext: { protocolId: 'openpgp', trust: 'verified' as const } }),
        }
        if (kind === 'chat') {
          client.emitSDK('chat:message', {
            message: { ...message, type: 'chat', conversationId: jid }, isLiveArrival: !history,
          })
        } else {
          client.emitSDK('room:message', {
            roomJid: jid,
            message: { ...message, type: 'groupchat', roomJid: jid, nick, occupantId: nick.toLowerCase() },
            isLiveArrival: !history, incrementUnread: false,
          })
        }
      }, { kind, jid, id, stanzaId, originalBody, outgoing, targetFrom, nick, history, encrypted })
      await settle(page)
      if (history) {
        await setScrollTop(page, 0)
        await settle(page)
      }

      const row = page.locator(`[data-message-id="${id}"][data-message-body]`)
      const targetText = row.getByText(originalBody, { exact: true })
      await targetText.scrollIntoViewIfNeeded()
      await expect(targetText).toBeVisible()
      if (!history) await expect(page.locator('[data-message-body]').last()).toHaveAttribute('data-message-id', id)
      const editor = page.locator('.message-input').first()
      const preview = page.getByText(/^Replying to /)
      await editor.fill(draft)
      await targetText.hover()
      await row.locator('[data-message-toolbar]').getByRole('button', { name: 'Reply', exact: true }).click()
      await expect(preview).toBeVisible()
      await expect(editor).toBeFocused()
      await editor.press('Escape')
      await expect(preview).toHaveCount(0)
      if (kind === 'chat') await expect(editor).toHaveValue(draft)
      else await expect(editor).toHaveText(draft)

      const wires = () => page.evaluate(() => (window as unknown as ReplyDemo).__replyWire)
      const type = kind === 'chat' ? 'chat' : 'groupchat'
      const plainWire = (body: string) => ({
        audience: jid, type, body, target: undefined, author: undefined, fallback: undefined,
      })
      if (cancel) {
        await editor.press('Enter')
        await expect.poll(async () => (await wires()).length).toBe(1)
        expect((await wires())[0]).toMatchObject(plainWire(draft))
        return
      }

      await targetText.click({ button: 'right' })
      const replyAction = page.getByRole('menu', { name: 'More options' }).getByRole('button', { name: 'Reply', exact: true })
      await replyAction.focus()
      await replyAction.press('Enter')
      await expect(preview).toBeVisible()
      await expect(editor).toBeFocused()
      if (arrival) {
        await page.evaluate(({ kind, jid }) => {
          const client = (window as unknown as ReplyDemo).__demoClient
          const message = {
            id: 'later-arrival', stanzaId: undefined, originId: undefined,
            from: kind === 'chat' ? jid : `${jid}/Adrien`, body: 'One more note for the review.',
            timestamp: new Date(Date.now() + 2000), isOutgoing: false,
          }
          if (kind === 'chat') {
            client.emitSDK('chat:message', {
              message: { ...message, type: 'chat', conversationId: jid }, isLiveArrival: true,
            })
          } else {
            client.emitSDK('room:message', {
              roomJid: jid, message: { ...message, type: 'groupchat', roomJid: jid, nick: 'Adrien', occupantId: 'adrien' },
              isLiveArrival: true, incrementUnread: false,
            })
          }
        }, { kind, jid })
        await expect(page.locator('[data-message-id="later-arrival"][data-message-body]')).toBeAttached()
      }
      await editor.press('Enter')
      await expect.poll(async () => (await wires()).length).toBe(1)
      const { xml, ...wire } = (await wires())[0]
      const author = kind === 'room' ? nick : outgoing ? SELF_JID.split('@')[0] : jid
      expect(wire).toEqual({
        audience: jid, type, target: stanzaId ?? id, author: targetFrom,
        body: encrypted ? draft : `> ${author} wrote:\n> ${originalBody}\n${draft}`,
        fallback: encrypted ? undefined : 'urn:xmpp:reply:0',
      })
      if (encrypted) expect(xml).not.toContain(originalBody)
      await expect(preview).toHaveCount(0)
      await expect(page.locator('[data-message-body]').filter({ hasText: draft }).last().locator('.reply-quote-card')).toBeVisible()
      await editor.fill(plainBody)
      await editor.press('Enter')
      await expect.poll(async () => (await wires()).length).toBe(2)
      expect((await wires())[1]).toMatchObject(plainWire(plainBody))
    })
  }
}

import { describe, expect, it } from 'vitest'
import { buildRoomMessageLink } from '@fluux/sdk'
import {
  BUNDLED_EMOJI_GLYPH_EM,
  isSingleBundledEmoji,
  LARGE_EMOJI_SCALE,
  showsLargeEmoji,
  type EmojiMessage,
} from './largeEmoji'

const msg = (body: string, extra: Partial<EmojiMessage> = {}): EmojiMessage => ({
  body,
  ...extra,
})

describe('largeEmoji classification', () => {
  it('exposes consistent scale constants', () => {
    expect(LARGE_EMOJI_SCALE).toBe(2)
    expect(BUNDLED_EMOJI_GLYPH_EM).toBe(1.85)
  })

  it.each(['😊', '👩🏽‍💻', '🇫🇷', '❤️', '1️⃣', '1⃣', '  🎉  ', '🫩'])(
    'enlarges standalone Unicode emoji %j without marking it bundled',
    (body) => {
      expect(showsLargeEmoji(msg(body))).toBe(true)
      expect(isSingleBundledEmoji(msg(body))).toBe(false)
    },
  )

  it.each([':a1135:', ':s11:', ':s670:', ':[s11]:', ':[a1135]:', '  :s11:  ', '\n\n:s11:', ':S11:'])(
    'enlarges standalone bundled custom emoji %j and marks it bundled',
    (body) => {
      expect(showsLargeEmoji(msg(body))).toBe(true)
      expect(isSingleBundledEmoji(msg(body))).toBe(true)
    },
  )

  it.each([
    ':s99999:',
    ':a99999:',
    ':unknown:',
    ':a_1135:',
    ':s11: :s12:',
    ':s11::s12:',
    ':a1135: :s11:',
    ':s11: 😊',
    'hi :s11:',
    ':s11: hi',
    '\\:s11:',
    '\\:[s11]:',
    '`:s11:`',
    '',
    '   ',
    'hello',
    '😊🎉',
  ])('does not enlarge %j', (body) => {
    expect(showsLargeEmoji(msg(body))).toBe(false)
    expect(isSingleBundledEmoji(msg(body))).toBe(false)
  })

  it('does not enlarge bundled emoji when message carries non-standalone metadata', () => {
    const uri = buildRoomMessageLink('team@conference.example.org', '1731490000123456')
    const cases: Array<Partial<EmojiMessage>> = [
      { isRetracted: true },
      { attachment: { url: 'https://example.org/a.png' } },
      { linkPreview: { url: 'https://example.org' } },
      { poll: { id: 'p1' } },
      { pollClosed: { id: 'p1' } },
      { forwarded: { body: ':s11:' } },
      { encryptedPayload: {} },
      { unsupportedEncryption: true },
      { references: [{ type: 'data', uri: 'https://example.org/forwarded', forwardFallback: { begin: 0, end: 5 } }] },
      { references: [{ type: 'data', uri }] },
    ]
    for (const extra of cases) {
      expect(showsLargeEmoji(msg(':s11:', extra))).toBe(false)
      expect(isSingleBundledEmoji(msg(':s11:', extra))).toBe(false)
    }
  })
})

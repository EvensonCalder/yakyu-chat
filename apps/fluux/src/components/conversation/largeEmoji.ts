// @scope.file app.components.conversation.large_emoji
// @hash sha256:0c1ce785e682a4a4
// @ref default sdk.utils.room_message_link sha256:8bc1d1320e95c75d
// @ref default app.components.emoji.bundled_emoji sha256:aed3f11699327d98
// Classifies standalone single-emoji messages (standard ES2024 Unicode emoji sequences and bundled custom shortcodes) so rendering and row-height estimation share the exact same enlargement predicate and scale.
import { findRoomMessageLink, type BaseMessage } from '@fluux/sdk'
import { bundledEmojiTextMatches } from '../emoji/bundledEmoji'

export const LARGE_EMOJI_SCALE = 2
/** Unified inline size (in `em`) of bundled custom emoji glyphs inside `[data-msg-text]`. */
export const BUNDLED_EMOJI_GLYPH_EM = 1.85

// Standard ES2024 RGI emoji sequence matcher (ZWJ sequences, flags, keycaps, skin-tone modifiers).
const rgiEmoji = (() => {
  try {
    return new RegExp('^\\p{RGI_Emoji}$', 'v')
  } catch {
    return null
  }
})()

// Minimally qualified keycaps (e.g. "1⃣" without U+FE0F) accepted alongside fully qualified "1️⃣".
const keycapEmoji = /^[#*0-9]\uFE0F?\u20E3$/u
// Regional indicator pairs (flags), subdivision tag sequences, and single emoji-presentation code points
// (including future unassigned pictographs in the Supplemental Symbols/Pictographs blocks that carry
// Extended_Pictographic=Yes before a runtime's ICU table updates to the newest Unicode release).
const flagEmoji = /^\p{Regional_Indicator}{2}$/u
const subdivisionFlagEmoji = /^\u{1F3F4}[\u{E0020}-\u{E007E}]+\u{E007F}$/u
const singleEmojiPresentation = /^(?:\p{Emoji_Presentation}\uFE0F?\p{Emoji_Modifier}?|\p{Extended_Pictographic}(?:\uFE0F\p{Emoji_Modifier}?|\p{Emoji_Modifier}))$/u
const futureSinglePictograph = /^(?!\p{Emoji})\p{Extended_Pictographic}$/u
// Regional indicators, skin tones, and hair are components, not standalone emoji.
const standaloneComponent = /^(?:[\u{1F1E6}-\u{1F1FF}]|[\u{1F3FB}-\u{1F3FF}]|[\u{1F9B0}-\u{1F9B3}])$/u

function isSingleBundledEmojiText(body: string): boolean {
  const matches = bundledEmojiTextMatches(body)
  return matches.length === 1 && matches[0].index === 0 && matches[0].segment.length === body.length
}

function isSingleEmoji(body: string): boolean {
  if (!body || body.includes('\uFE0E')) return false
  if (isSingleBundledEmojiText(body)) return true
  if (standaloneComponent.test(body)) return false
  if (rgiEmoji?.test(body)) return true
  if (keycapEmoji.test(body) || flagEmoji.test(body) || subdivisionFlagEmoji.test(body)) return true
  if (body.includes('\u200D')) return false
  return singleEmojiPresentation.test(body) || futureSinglePictograph.test(body)
}

export type EmojiMessage = Pick<BaseMessage, 'body' | 'isRetracted' | 'references'> & Partial<Record<
  'attachment' | 'linkPreview' | 'poll' | 'pollClosed' | 'forwarded' | 'encryptedPayload' | 'unsupportedEncryption', unknown
>>

function eligibleLargeEmojiBody(message: EmojiMessage): string | null {
  if (message.isRetracted || message.attachment || message.linkPreview || message.poll || message.pollClosed
    || message.forwarded || message.encryptedPayload || message.unsupportedEncryption) return null
  const body = message.body.trim()
  if (!body) return null
  const hasForwardFallback = Boolean(
    message.references?.some((r) => r.type === 'data' && Boolean(r.forwardFallback)),
  )
  if (hasForwardFallback || findRoomMessageLink(body, message.references)) return null
  return body
}

export function showsLargeEmoji(message: EmojiMessage): boolean {
  const body = eligibleLargeEmojiBody(message)
  return body !== null && isSingleEmoji(body)
}

export function isSingleBundledEmoji(message: EmojiMessage): boolean {
  const body = eligibleLargeEmojiBody(message)
  return body !== null && isSingleBundledEmojiText(body)
}

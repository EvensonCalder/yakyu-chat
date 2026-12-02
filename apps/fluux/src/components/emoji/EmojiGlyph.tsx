// @scope.file app.components.emoji.emoji_glyph
// @hash sha256:e36bab999924d953
// @implements spec.chat_emoji_artwork sha256:283df51883e2099c
// @ref default app.components.emoji.emoji_sprite sha256:7582301f60ee6ec0
// @ref default app.ui.emoji_glyph_style sha256:e718a791a7c5c0b7
// Render shared artwork over a selectable Unicode text node. Load only pages used by visible chat content and keep inline geometry stable during loading.
import { cloneElement, Fragment, isValidElement, useCallback, useSyncExternalStore, type CSSProperties, type ReactNode } from 'react'
import { emojiSpriteBackground, emojiSpritePage, findEmojiSprite, isEmojiSpritePageReady, loadEmojiSpritePage } from './emojiSprite'

const possibleEmoji = /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}\u20e3]/u
const emojiSequences = /[#*0-9]\ufe0f?\u20e3|\p{Regional_Indicator}{1,2}|\p{Extended_Pictographic}[\ufe0e\ufe0f]?\p{Emoji_Modifier}*(?:[\u{e0020}-\u{e007e}]+\u{e007f})?(?:\u200d\p{Extended_Pictographic}[\ufe0e\ufe0f]?\p{Emoji_Modifier}*)*|\p{Emoji_Modifier}/gu
const graphemes = typeof Intl.Segmenter === 'function'
  ? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
  : undefined

interface EmojiTextMatch {
  segment: string
  index: number
  sprite: number
}

export function emojiTextMatches(text: string): EmojiTextMatch[] {
  if (!possibleEmoji.test(text)) return []
  const segments = graphemes?.segment(text)
    ?? Array.from(text.matchAll(emojiSequences), match => ({ segment: match[0], index: match.index }))
  const matches: EmojiTextMatch[] = []
  for (const { segment, index } of segments) {
    const sprite = findEmojiSprite(segment)
    if (sprite !== undefined) matches.push({ segment, index, sprite })
  }
  return matches
}

export function renderEmojiContent(
  node: ReactNode,
  renderText: (text: string, artwork: boolean) => ReactNode = (text, artwork) => artwork ? renderEmojiText(text) : text,
  artwork = true,
): ReactNode {
  if (typeof node === 'string') return renderText(node, artwork)
  if (Array.isArray(node)) {
    return node.map((child, index) => (
      <Fragment key={index}>{renderEmojiContent(child, renderText, artwork)}</Fragment>
    ))
  }
  if (isValidElement<{ children?: ReactNode }>(node) && node.props.children != null) {
    const useArtwork = artwork && node.type !== 'code' && node.type !== 'pre' && node.type !== 'a'
    return cloneElement(node, undefined, renderEmojiContent(node.props.children, renderText, useArtwork))
  }
  return node
}

export function renderEmojiText(text: string, matches = emojiTextMatches(text)): ReactNode {
  if (matches.length === 0) return text
  const parts: ReactNode[] = []
  let offset = 0
  for (const { segment, index, sprite } of matches) {
    if (index > offset) parts.push(text.slice(offset, index))
    parts.push(<AtlasGlyph key={index} glyph={segment} sprite={sprite} />)
    offset = index + segment.length
  }
  if (offset < text.length) parts.push(text.slice(offset))
  return parts
}

export function EmojiGlyph({ glyph }: { glyph: string }) {
  const sprite = findEmojiSprite(glyph)
  return sprite === undefined ? glyph : <AtlasGlyph glyph={glyph} sprite={sprite} />
}

function AtlasGlyph({ glyph, sprite }: { glyph: string; sprite: number }) {
  const page = emojiSpritePage(sprite)
  const subscribe = useCallback((onChange: () => void) => {
    let subscribed = true
    if (!isEmojiSpritePageReady(page)) {
      void loadEmojiSpritePage(page).then(ready => {
        if (subscribed && ready) onChange()
      })
    }
    return () => { subscribed = false }
  }, [page])
  const getSnapshot = useCallback(() => isEmojiSpritePageReady(page), [page])
  const ready = useSyncExternalStore(subscribe, getSnapshot, () => false)
  return (
    <span
      className="emoji-glyph"
      data-emoji-artwork={ready ? '' : undefined}
      style={ready ? { '--emoji-sprite': emojiSpriteBackground(sprite) } as CSSProperties : undefined}
    >
      <span>{glyph}</span>
    </span>
  )
}

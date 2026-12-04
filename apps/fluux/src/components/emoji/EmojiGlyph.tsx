// @scope.file app.components.emoji.emoji_glyph
// @hash sha256:d6df51dffabf2f91
// @implements spec.chat_emoji_artwork sha256:283df51883e2099c
// @ref default app.components.emoji.emoji_sprite sha256:7582301f60ee6ec0
// @ref default app.ui.emoji_glyph_style sha256:2be5b349cb8c8129
// @ref default app.components.emoji.bundled_emoji sha256:aed3f11699327d98
// @ref default app.hooks.use_inline_gif_activity sha256:f234b3ee13bdae7b
// @ref default ui.reduced_motion sha256:9bd89b3cd55d5c8a
// Render shared artwork over a selectable Unicode text node. Load only pages used by visible chat content and keep inline geometry stable during loading.
import { cloneElement, Fragment, isValidElement, useCallback, useState, useSyncExternalStore, type CSSProperties, type ReactNode } from 'react'
import { emojiSpriteBackground, emojiSpritePage, findEmojiSprite, isEmojiSpritePageReady, loadEmojiSpritePage } from './emojiSprite'
import { bundledEmojiTextMatches, findBundledEmoji, type BundledEmoji } from './bundledEmoji'
import { useInlineGifActivity } from '@/hooks/useInlineGifActivity'
import { useReducedMotion } from '@/hooks/useReducedMotion'

const possibleEmoji = /[\p{Extended_Pictographic}\p{Regional_Indicator}\p{Emoji_Modifier}\u20e3]/u
const emojiSequences = /[#*0-9]\ufe0f?\u20e3|\p{Regional_Indicator}{1,2}|\p{Extended_Pictographic}[\ufe0e\ufe0f]?\p{Emoji_Modifier}*(?:[\u{e0020}-\u{e007e}]+\u{e007f})?(?:\u200d\p{Extended_Pictographic}[\ufe0e\ufe0f]?\p{Emoji_Modifier}*)*|\p{Emoji_Modifier}/gu
const graphemes = typeof Intl.Segmenter === 'function'
  ? new Intl.Segmenter(undefined, { granularity: 'grapheme' })
  : undefined

type EmojiTextMatch = {
  segment: string
  index: number
} & ({ sprite: number } | { bundled: BundledEmoji })

export function emojiTextMatches(text: string): EmojiTextMatch[] {
  const bundled = bundledEmojiTextMatches(text)
  if (!possibleEmoji.test(text)) return bundled
  const segments = graphemes?.segment(text)
    ?? Array.from(text.matchAll(emojiSequences), match => ({ segment: match[0], index: match.index }))
  const matches: EmojiTextMatch[] = []
  for (const { segment, index } of segments) {
    const sprite = findEmojiSprite(segment)
    if (sprite !== undefined) matches.push({ segment, index, sprite })
  }
  return bundled.length > 0 ? [...matches, ...bundled].sort((left, right) => left.index - right.index) : matches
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
  for (const match of matches) {
    const { segment, index } = match
    if (index > offset) parts.push(text.slice(offset, index))
    parts.push('bundled' in match
      ? <BundledGlyph key={index} glyph={segment} emoji={match.bundled} animate />
      : <AtlasGlyph key={index} glyph={segment} sprite={match.sprite} />)
    offset = index + segment.length
  }
  if (offset < text.length) parts.push(text.slice(offset))
  return parts
}

export function EmojiGlyph({ glyph }: { glyph: string }) {
  if (glyph.startsWith(':') && glyph.endsWith(':')) {
    const bundled = findBundledEmoji(glyph.slice(1, -1))
    if (bundled) return <BundledGlyph glyph={glyph} emoji={bundled} />
  }
  const sprite = findEmojiSprite(glyph)
  return sprite === undefined ? glyph : <AtlasGlyph glyph={glyph} sprite={sprite} />
}

function BundledGlyph({ glyph, emoji, animate = false }: { glyph: string; emoji: BundledEmoji; animate?: boolean }) {
  if (animate && emoji.animation) {
    return <AnimatedBundledGlyph glyph={glyph} emoji={emoji} animation={emoji.animation} />
  }
  return (
    <span className="emoji-glyph" data-emoji-artwork="" data-bundled-emoji={emoji.id}
      style={{ '--emoji-sprite': emoji.poster } as CSSProperties} title={glyph}>
      <span>{glyph}</span>
    </span>
  )
}

function AnimatedBundledGlyph({ glyph, emoji, animation }: { glyph: string; emoji: BundledEmoji; animation: string }) {
  const { ref, active } = useInlineGifActivity<HTMLSpanElement>()
  const reducedMotion = useReducedMotion()
  return (
    <span ref={ref} className="emoji-glyph" data-emoji-artwork="" data-bundled-emoji={emoji.id}
      style={{ '--emoji-sprite': emoji.poster } as CSSProperties} title={glyph}>
      <span>{glyph}</span>
      {active && !reducedMotion && <BundledAnimation src={animation} />}
    </span>
  )
}

function BundledAnimation({ src }: { src: string }) {
  const [ready, setReady] = useState(false)
  return <img src={src} alt="" aria-hidden="true" data-emoji-animation-ready={ready ? '' : undefined}
    onLoad={() => setReady(true)} onError={() => setReady(false)} />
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

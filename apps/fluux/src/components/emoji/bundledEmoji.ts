// @scope.file app.components.emoji.bundled_emoji
// @hash sha256:aed3f11699327d98
// @implements spec.bundled_chat_emoji sha256:85624fd5dd6d9876
// Resolve local shortcode artwork from the bundled catalog. Keep aliases as text and never source URLs from chat content.
import catalog from './bundled/index.json'
import posterUrl from './bundled/emotion-poster.webp'

export interface BundledEmoji {
  readonly id: string
  readonly shortcode: string
  readonly poster: string
  readonly animation?: string
}

export const bundledEmojis: readonly BundledEmoji[] = Object.entries(catalog.entries).map(([filename, animated], index) => {
  const id = filename.replace('_', '')
  const x = index % catalog.columns
  const y = Math.floor(index / catalog.columns)
  const percent = (offset: number, count: number) => count > 1 ? `${offset * 100 / (count - 1)}%` : '0%'
  return {
    id,
    shortcode: `:${id}:`,
    poster: `url("${posterUrl}") ${percent(x, catalog.columns)} ${percent(y, catalog.rows)} / ${catalog.columns * 100}% ${catalog.rows * 100}% no-repeat`,
    animation: animated ? `${import.meta.env.BASE_URL}emoji/emotion-v1/${filename}.gif` : undefined,
  }
})

const byId = new Map(bundledEmojis.map(emoji => [emoji.id, emoji]))

export function findBundledEmoji(name: string): BundledEmoji | undefined {
  return byId.get(name.replace(/^\[([^\]]+)\]$/, '$1').toLowerCase())
}

export function bundledEmojiTextMatches(text: string) {
  if (!text.includes(':')) return []
  const matches: Array<{ segment: string; index: number; bundled: BundledEmoji }> = []
  for (const match of text.matchAll(/(?<!\\):(\[[a-z]+\d+\]|[a-z]+\d+):/gi)) {
    const bundled = findBundledEmoji(match[1])
    if (bundled) matches.push({ segment: match[0], index: match.index, bundled })
  }
  return matches
}

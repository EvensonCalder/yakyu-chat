// @scope.file app.components.emoji.emoji_sprite
// @hash sha256:7582301f60ee6ec0
// Own the shared artwork coordinates and decode state for each bundled image page. A failed page leaves its Unicode artwork fallback available.
import atlas from './atlas/glyphs.json'
import page0 from './atlas/page-0.webp'
import page1 from './atlas/page-1.webp'
import page2 from './atlas/page-2.webp'
import page3 from './atlas/page-3.webp'

const pages = [page0, page1, page2, page3]
const indices: Readonly<Record<string, number>> = atlas.indices
const cellsPerPage = atlas.columns * atlas.rows
export const EMOJI_SPRITE_SIZE = 22
export const EMOJI_SPRITE_PAGES = pages.map((_, page) => page)

const loadingPages = new Map<number, Promise<boolean>>()
const decodedPages = new Map<number, HTMLImageElement>()

export function findEmojiSprite(glyph: string): number | undefined {
  if (Object.hasOwn(indices, glyph)) return indices[glyph]
  if (glyph.includes('\uFE0F')) {
    const unqualified = glyph.replaceAll('\uFE0F', '')
    if (Object.hasOwn(indices, unqualified)) return indices[unqualified]
  }
  return undefined
}

export function emojiSpritePage(index: number): number {
  return Math.floor(index / cellsPerPage)
}

export function isEmojiSpritePageReady(page: number): boolean {
  return decodedPages.has(page)
}

export function loadEmojiSpritePage(page: number): Promise<boolean> {
  const pending = loadingPages.get(page)
  if (pending) return pending
  if (typeof Image === 'undefined') return Promise.resolve(false)

  const image = new Image()
  if (typeof image.decode !== 'function') return Promise.resolve(false)
  image.src = pages[page]
  const loaded = image.decode().then(() => {
    decodedPages.set(page, image)
    return true
  }, () => false)
  loadingPages.set(page, loaded)
  return loaded
}

export function emojiSpriteBackground(index: number): string {
  const cell = index % cellsPerPage
  const left = (cell % atlas.columns) / (atlas.columns - 1) * 100
  const top = Math.floor(cell / atlas.columns) / (atlas.rows - 1) * 100
  const url = pages[emojiSpritePage(index)]
  return `url("${url}") ${left}% ${top}% / ${atlas.columns * 100}% ${atlas.rows * 100}% no-repeat`
}

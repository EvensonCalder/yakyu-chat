// @scope.file app.ui.emoji_grid_dom
// @hash sha256:99970a0d6f13e9be
// @implements spec.emoji_picker sha256:fb1faf7dcce6bf16
// @ref default app.components.emoji.emoji_index sha256:848937a83f0b34a1
// @ref default app.components.emoji.emoji_sprite sha256:7582301f60ee6ec0
// @ref default app.components.emoji.bundled_emoji sha256:aed3f11699327d98
// Cache the full browse grid and reuse search buttons across pages inside the shadow root. Replace fallback glyphs when each bundled atlas page decodes.
import {
  getEmojiIndex,
  loadEmojiSkinTone,
  loadRecentEmojiIds,
  resolveEmojiSkin,
  type EmojiCategoryId,
  type EmojiEntry,
} from './emojiIndex'
import {
  emojiSpriteBackground,
  emojiSpritePage,
  EMOJI_SPRITE_PAGES,
  EMOJI_SPRITE_SIZE,
  findEmojiSprite,
  isEmojiSpritePageReady,
  loadEmojiSpritePage,
} from './emojiSprite'
import { findBundledEmoji } from './bundledEmoji'

export interface EmojiGridHandle {
  readonly root: HTMLDivElement
  readonly sectionEls: Map<EmojiCategoryId, HTMLElement>
  updateSearch: (
    entries: readonly EmojiEntry[] | null,
    skinTone: number,
    offset: number,
    total: number,
    heading: string,
    emptyLabel: string,
  ) => void
  updateRecent: (recentIds: readonly string[], skinTone: number, label: string) => void
  updateSkinTone: (skinTone: number) => void
  updateLabels: (labels: Readonly<Record<EmojiCategoryId, string>>) => void
}

function paintEmojiButton(button: HTMLButtonElement, glyph: string): void {
  const bundled = glyph.startsWith(':') && glyph.endsWith(':') ? findBundledEmoji(glyph.slice(1, -1)) : undefined
  const sprite = findEmojiSprite(glyph)
  const page = sprite === undefined ? undefined : emojiSpritePage(sprite)
  const ready = page !== undefined && isEmojiSpritePageReady(page)
  if (bundled) {
    button.style.setProperty('--emoji-sprite', bundled.poster)
  } else if (sprite !== undefined && ready) {
    button.style.setProperty('--emoji-sprite', emojiSpriteBackground(sprite))
  } else {
    button.style.removeProperty('--emoji-sprite')
  }
  const text = ready || bundled ? '' : glyph
  if (button.textContent !== text) button.textContent = text
  button.classList.toggle('emoji-grid-btn--sprite', ready || bundled !== undefined)
  if (page !== undefined && !ready) {
    button.dataset.pendingEmojiPage = String(page)
  } else {
    delete button.dataset.pendingEmojiPage
  }
}

function createEmojiButton(): HTMLButtonElement {
  const btn = document.createElement('button')
  btn.type = 'button'
  btn.tabIndex = -1
  btn.className = 'emoji-grid-btn'
  return btn
}

function updateEmojiButton(btn: HTMLButtonElement, entry: EmojiEntry, skinTone: number): void {
  btn.dataset.emojiId = entry.id
  const native = resolveEmojiSkin(entry, skinTone)
  btn.setAttribute('aria-label', native)
  paintEmojiButton(btn, native)
}

function buildButtonGrid(
  entries: readonly EmojiEntry[],
  skinTone: number,
  skinButtons: Array<{ btn: HTMLButtonElement; entry: EmojiEntry }>,
): HTMLDivElement {
  const grid = document.createElement('div')
  grid.className = 'emoji-section-grid'
  const frag = document.createDocumentFragment()
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]
    const btn = createEmojiButton()
    updateEmojiButton(btn, entry, skinTone)
    btn.setAttribute('aria-posinset', String(i + 1))
    if (entry.skins.length > 1) {
      skinButtons.push({ btn, entry })
    }
    frag.appendChild(btn)
  }
  grid.appendChild(frag)
  return grid
}

const SHADOW_GRID_CSS = `
:host { display: block; }
.emoji-grid-content { position: relative; }
.emoji-section { contain: layout style; }
.emoji-section-header {
  height: 28px;
  line-height: 28px;
  padding: 0 4px;
  font-size: 12px;
  font-weight: 500;
  color: var(--fluux-text-muted);
}
.emoji-section-grid {
  display: grid;
  grid-template-columns: repeat(8, minmax(0, 1fr));
}
.emoji-search-empty {
  padding: 40px 0;
  text-align: center;
  font-size: 12px;
  line-height: 16px;
  color: var(--fluux-text-muted);
}
:host(.emoji-grid-root--dynamic) .emoji-section-grid {
  grid-template-columns: repeat(auto-fill, minmax(36px, 1fr));
}
.emoji-grid-btn {
  display: block;
  box-sizing: border-box;
  width: 100%;
  height: 36px;
  line-height: 36px;
  text-align: center;
  padding: 0;
  border: 0;
  background: transparent;
  border-radius: 6px;
  font-size: 22px;
  font-family: "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji", sans-serif;
  cursor: pointer;
}
.emoji-grid-btn:hover {
  background-color: var(--fluux-bg-hover);
}
.emoji-grid-btn[hidden], .emoji-section-grid[hidden] {
  display: none;
}
.emoji-grid-btn--sprite::before {
  content: "";
  display: inline-block;
  width: ${EMOJI_SPRITE_SIZE}px;
  height: ${EMOJI_SPRITE_SIZE}px;
  vertical-align: middle;
  background: var(--emoji-sprite);
}
`

export function createEmojiGridHandle(
  initialRecentIds: readonly string[],
  initialSkinTone: number,
  initialLabels?: Readonly<Record<EmojiCategoryId, string>>,
): EmojiGridHandle {
  const index = getEmojiIndex()
  const root = document.createElement('div')
  root.className = 'emoji-grid-root'
  // Encapsulate the ~1,870 emoji buttons inside an open ShadowRoot so global
  // stylesheet recalculation (Tailwind rules on document) and light-DOM
  // descendant queries like `[data-message-toolbar] button` skip the grid
  // completely, while CSS custom properties and Playwright role/locator queries
  // pierce cleanly.
  const shadow = root.attachShadow({ mode: 'open' })
  const styleEl = document.createElement('style')
  styleEl.textContent = SHADOW_GRID_CSS
  shadow.appendChild(styleEl)
  const content = document.createElement('div')
  content.className = 'emoji-grid-content'
  shadow.appendChild(content)

  const sectionEls = new Map<EmojiCategoryId, HTMLElement>()
  const headerEls = new Map<EmojiCategoryId, HTMLDivElement>()
  const skinButtons: Array<{ btn: HTMLButtonElement; entry: EmojiEntry }> = []
  let recentSkinButtons: Array<{ btn: HTMLButtonElement; entry: EmojiEntry }> = []
  let currentSkinTone = initialSkinTone
  let lastRecentKey = ''

  // Recent / Frequent section (always eager — sits at the top of the viewport)
  const frequentSection = document.createElement('section')
  frequentSection.className = 'emoji-section'
  frequentSection.dataset.cat = 'frequent'
  const frequentHeader = document.createElement('div')
  frequentHeader.className = 'emoji-section-header'
  const frequentGrid = document.createElement('div')
  frequentGrid.className = 'emoji-section-grid'
  frequentSection.appendChild(frequentHeader)
  frequentSection.appendChild(frequentGrid)
  content.appendChild(frequentSection)
  sectionEls.set('frequent', frequentSection)
  headerEls.set('frequent', frequentHeader)

  const populateRecent = (recentIds: readonly string[], skinTone: number, label: string) => {
    frequentHeader.textContent = label
    const key = `${skinTone}:${recentIds.slice(0, 16).join(',')}`
    if (key === lastRecentKey) return
    lastRecentKey = key
    recentSkinButtons = []
    const frag = document.createDocumentFragment()
    let count = 0
    for (let i = 0; i < recentIds.length && count < 16; i++) {
      const entry = index.byId.get(recentIds[i])
      if (!entry) continue
      const btn = createEmojiButton()
      updateEmojiButton(btn, entry, skinTone)
      if (entry.skins.length > 1) {
        recentSkinButtons.push({ btn, entry })
      }
      frag.appendChild(btn)
      count++
    }
    frequentGrid.replaceChildren(frag)
    frequentSection.style.display = count > 0 ? '' : 'none'
  }

  populateRecent(initialRecentIds, initialSkinTone, initialLabels?.frequent ?? '')

  for (const cat of index.categories) {
    const section = document.createElement('section')
    section.className = 'emoji-section'
    section.dataset.cat = cat.id

    const header = document.createElement('div')
    header.className = 'emoji-section-header'
    header.textContent = initialLabels?.[cat.id] ?? ''
    section.appendChild(header)

    sectionEls.set(cat.id, section)
    headerEls.set(cat.id, header)

    section.appendChild(buildButtonGrid(cat.emojis, initialSkinTone, skinButtons))
    content.appendChild(section)
  }

  const searchSection = document.createElement('section')
  searchSection.className = 'emoji-section'
  searchSection.hidden = true
  const searchHeader = document.createElement('div')
  searchHeader.className = 'emoji-section-header'
  const searchGrid = document.createElement('div')
  searchGrid.className = 'emoji-section-grid'
  const searchEmpty = document.createElement('div')
  searchEmpty.className = 'emoji-search-empty'
  searchSection.append(searchHeader, searchGrid, searchEmpty)
  shadow.appendChild(searchSection)
  const searchButtons: HTMLButtonElement[] = []

  for (const page of EMOJI_SPRITE_PAGES) {
    if (isEmojiSpritePageReady(page)) continue
    void loadEmojiSpritePage(page).then(ready => {
      if (!ready) return
      for (const button of shadow.querySelectorAll<HTMLButtonElement>(`[data-pending-emoji-page="${page}"]`)) {
        paintEmojiButton(button, button.getAttribute('aria-label') ?? '')
      }
    })
  }

  // Prevent mousedown focus theft on emoji buttons so the host composer input
  // stays focused and mobile keyboards never dismiss/reopen on emoji selection.
  shadow.addEventListener('mousedown', (event) => {
    if (event instanceof MouseEvent && event.button === 0 && event.target instanceof HTMLButtonElement) {
      event.preventDefault()
    }
  })

  // Lazy tooltip assignment on hover via event delegation (avoids 1,870 upfront title attributes)
  content.addEventListener('pointerover', (event) => {
    const target = event.target as HTMLElement | null
    if (!target || target.tagName !== 'BUTTON') return
    if (!target.title) {
      const id = target.dataset.emojiId
      const entry = id ? index.byId.get(id) : undefined
      if (entry) target.title = entry.name
    }
  })

  return {
    root,
    sectionEls,
    updateSearch: (entries, skinTone, offset, total, heading, emptyLabel) => {
      if (entries === null) {
        searchSection.hidden = true
        content.hidden = false
        return
      }

      content.toggleAttribute('hidden', true)
      searchSection.toggleAttribute('hidden', false)
      searchEmpty.toggleAttribute('hidden', entries.length !== 0)
      searchGrid.toggleAttribute('hidden', entries.length === 0)
      if (searchHeader.textContent !== heading) searchHeader.textContent = heading
      if (searchEmpty.textContent !== emptyLabel) searchEmpty.textContent = emptyLabel
      const setSize = String(total)
      for (const [slot, entry] of entries.entries()) {
        let button = searchButtons[slot]
        if (!button) {
          button = createEmojiButton()
          searchButtons.push(button)
          searchGrid.appendChild(button)
        }
        button.toggleAttribute('hidden', false)
        updateEmojiButton(button, entry, skinTone)
        button.title = entry.name
        button.setAttribute('aria-posinset', String(offset + slot + 1))
        button.setAttribute('aria-setsize', setSize)
      }
      for (let slot = entries.length; slot < searchButtons.length; slot++) {
        searchButtons[slot].toggleAttribute('hidden', true)
      }
    },
    updateRecent: (recentIds, skinTone, label) => {
      populateRecent(recentIds, skinTone, label)
    },
    updateSkinTone: (skinTone) => {
      if (skinTone === currentSkinTone) return
      currentSkinTone = skinTone
      for (let i = 0; i < skinButtons.length; i++) {
        const { btn, entry } = skinButtons[i]
        const native = resolveEmojiSkin(entry, skinTone)
        paintEmojiButton(btn, native)
        btn.setAttribute('aria-label', native)
      }
      for (let i = 0; i < recentSkinButtons.length; i++) {
        const { btn, entry } = recentSkinButtons[i]
        const native = resolveEmojiSkin(entry, skinTone)
        paintEmojiButton(btn, native)
        btn.setAttribute('aria-label', native)
      }
    },
    updateLabels: (labels) => {
      for (const [id, header] of headerEls) {
        const next = labels[id]
        if (next && header.textContent !== next) {
          header.textContent = next
        }
      }
    },
  }
}

let sharedHandle: EmojiGridHandle | null = null

/** Pre-build the shared native DOM emoji grid once idle after initial paint. */
export function prebuildSharedEmojiGrid(): void {
  if (typeof document === 'undefined' || sharedHandle) return
  void Promise.all(EMOJI_SPRITE_PAGES.map(loadEmojiSpritePage)).then(() => {
    sharedHandle ??= createEmojiGridHandle(loadRecentEmojiIds(), loadEmojiSkinTone())
  })
}

/**
 * Acquire the pre-built shared DOM grid when not currently mounted by another
 * picker instance; falls back to creating a dedicated instance if two pickers
 * are somehow open concurrently.
 */
export function acquireEmojiGrid(
  recentIds: readonly string[],
  skinTone: number,
  labels: Readonly<Record<EmojiCategoryId, string>>,
): { handle: EmojiGridHandle; isShared: boolean } {
  if (sharedHandle && !sharedHandle.root.parentNode) {
    sharedHandle.updateLabels(labels)
    sharedHandle.updateSkinTone(skinTone)
    sharedHandle.updateRecent(recentIds, skinTone, labels.frequent)
    return { handle: sharedHandle, isShared: true }
  }
  if (!sharedHandle) {
    sharedHandle = createEmojiGridHandle(recentIds, skinTone, labels)
    return { handle: sharedHandle, isShared: true }
  }
  return {
    handle: createEmojiGridHandle(recentIds, skinTone, labels),
    isShared: false,
  }
}

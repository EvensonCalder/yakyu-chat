// @scope.file app.ui.emoji_grid_dom
// @hash sha256:9b99522971a6b95e
// @implements spec.emoji_picker sha256:0f20c76a20defac6
// @ref default app.components.emoji.emoji_index sha256:d57aeab8ccee5f27
// Own the pre-built, reusable native-DOM emoji grid outside React's Fiber tree: mount only the initial viewport head on frame 0, attach remaining category sections over subsequent frames without unmounting during scroll so macOS WKWebView maintains 0% blank frames, and collapse deferred chunks on unmount.
import {
  getEmojiIndex,
  loadEmojiSkinTone,
  loadRecentEmojiIds,
  resolveEmojiSkin,
  type EmojiCategoryId,
  type EmojiEntry,
} from './emojiIndex'

export interface EmojiGridHandle {
  readonly root: HTMLDivElement
  readonly sectionEls: Map<EmojiCategoryId, HTMLElement>
  /** Flush any not-yet-attached category sections synchronously (e.g. before jumping to a category). */
  flushAllSections: () => void
  /** Start attaching remaining pre-built sections one per animation frame after mount. */
  scheduleDeferredSections: () => () => void
  /** Detach deferred sections when the picker closes so the next open stays < 45ms. */
  collapseDeferredSections: () => void
  updateRecent: (recentIds: readonly string[], skinTone: number, label: string) => void
  updateSkinTone: (skinTone: number) => void
  updateLabels: (labels: Readonly<Record<EmojiCategoryId, string>>) => void
}

const DEFAULT_EN_LABELS: Readonly<Record<EmojiCategoryId, string>> = {
  frequent: 'Frequently Used',
  people: 'Smileys & People',
  nature: 'Animals & Nature',
  foods: 'Food & Drink',
  activity: 'Activity',
  places: 'Travel & Places',
  objects: 'Objects',
  symbols: 'Symbols',
  flags: 'Flags',
}

/** Number of initial `people` emojis attached synchronously on frame 0 (~14 rows = 2 full viewports). */
const INITIAL_PEOPLE_COUNT = 112

function createEmojiButton(entry: EmojiEntry, skinTone: number, posInSet?: number): HTMLButtonElement {
  const btn = document.createElement('button')
  btn.type = 'button'
  btn.tabIndex = -1
  btn.className = 'emoji-grid-btn'
  btn.dataset.emojiId = entry.id
  const native = resolveEmojiSkin(entry, skinTone)
  btn.setAttribute('aria-label', native)
  if (posInSet !== undefined) {
    btn.setAttribute('aria-posinset', String(posInSet))
  }
  btn.textContent = native
  return btn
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
    const btn = createEmojiButton(entry, skinTone, i + 1)
    if (entry.skins.length > 1) {
      skinButtons.push({ btn, entry })
    }
    frag.appendChild(btn)
  }
  grid.appendChild(frag)
  return grid
}

/**
 * Builds a pure native-DOM emoji grid outside React's Fiber tree.
 * - Frame 0 attaches only `frequent` + the first ~112 `people` emojis so initial
 *   open and reopen style/layout stay under ~45ms even on 2x Retina macOS WKWebView.
 * - Remaining pre-built category sections attach below the fold across the next few
 *   animation frames and NEVER unmount during scroll, guaranteeing 0% blank frames
 *   on 120Hz trackpad momentum scrolling.
 */
const SHADOW_GRID_CSS = `
:host { display: block; }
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
:host(.emoji-grid-root--dynamic) .emoji-section-grid {
  grid-template-columns: repeat(auto-fill, minmax(36px, 1fr));
}
.emoji-grid-btn {
  display: block;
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
`

export function createEmojiGridHandle(
  initialRecentIds: readonly string[],
  initialSkinTone: number,
  initialLabels: Readonly<Record<EmojiCategoryId, string>> = DEFAULT_EN_LABELS,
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

  // Deferred chunks attached after frame 0 so initial open lays out only ~128 buttons.
  const deferredAttachments: Array<{ parent: HTMLElement; node: HTMLElement }> = []

  // Recent / Frequent section
  const frequentSection = document.createElement('section')
  frequentSection.className = 'emoji-section'
  frequentSection.dataset.cat = 'frequent'
  const frequentHeader = document.createElement('div')
  frequentHeader.className = 'emoji-section-header'
  frequentHeader.textContent = initialLabels.frequent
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
      const btn = createEmojiButton(entry, skinTone)
      if (entry.skins.length > 1) {
        recentSkinButtons.push({ btn, entry })
      }
      frag.appendChild(btn)
      count++
    }
    frequentGrid.replaceChildren(frag)
    frequentSection.style.display = count > 0 ? '' : 'none'
  }

  populateRecent(initialRecentIds, initialSkinTone, initialLabels.frequent)

  // Category sections: attach `people` head synchronously, defer tail + other categories.
  for (const cat of index.categories) {
    const section = document.createElement('section')
    section.className = 'emoji-section'
    section.dataset.cat = cat.id

    const header = document.createElement('div')
    header.className = 'emoji-section-header'
    header.textContent = initialLabels[cat.id] ?? cat.id
    section.appendChild(header)

    sectionEls.set(cat.id, section)
    headerEls.set(cat.id, header)

    if (cat.id === 'people' && cat.emojis.length > INITIAL_PEOPLE_COUNT) {
      const headGrid = buildButtonGrid(cat.emojis.slice(0, INITIAL_PEOPLE_COUNT), initialSkinTone, skinButtons)
      const tailGrid = buildButtonGrid(cat.emojis.slice(INITIAL_PEOPLE_COUNT), initialSkinTone, skinButtons)
      section.appendChild(headGrid)
      content.appendChild(section)
      deferredAttachments.push({ parent: section, node: tailGrid })
    } else if (cat.id === 'people') {
      section.appendChild(buildButtonGrid(cat.emojis, initialSkinTone, skinButtons))
      content.appendChild(section)
    } else {
      section.appendChild(buildButtonGrid(cat.emojis, initialSkinTone, skinButtons))
      deferredAttachments.push({ parent: content, node: section })
    }
  }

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

  const flushAllSections = () => {
    for (let i = 0; i < deferredAttachments.length; i++) {
      const { parent, node } = deferredAttachments[i]
      if (node.parentNode !== parent) {
        parent.appendChild(node)
      }
    }
  }

  const scheduleDeferredSections = () => {
    let cancelled = false
    let rafId = 0
    let idx = 0
    const step = () => {
      if (cancelled) return
      // Attach 2 deferred chunks per animation frame (~4 frames = ~65ms total, well below fold).
      for (let batch = 0; batch < 2 && idx < deferredAttachments.length; batch++, idx++) {
        const { parent, node } = deferredAttachments[idx]
        if (node.parentNode !== parent) {
          parent.appendChild(node)
        }
      }
      if (idx < deferredAttachments.length) {
        rafId = requestAnimationFrame(step)
      }
    }
    rafId = requestAnimationFrame(step)
    return () => {
      cancelled = true
      if (rafId) cancelAnimationFrame(rafId)
    }
  }

  const collapseDeferredSections = () => {
    for (let i = deferredAttachments.length - 1; i >= 0; i--) {
      const { parent, node } = deferredAttachments[i]
      if (node.parentNode === parent) {
        parent.removeChild(node)
      }
    }
  }

  return {
    root,
    sectionEls,
    flushAllSections,
    scheduleDeferredSections,
    collapseDeferredSections,
    updateRecent: (recentIds, skinTone, label) => {
      populateRecent(recentIds, skinTone, label)
    },
    updateSkinTone: (skinTone) => {
      if (skinTone === currentSkinTone) return
      currentSkinTone = skinTone
      for (let i = 0; i < skinButtons.length; i++) {
        const { btn, entry } = skinButtons[i]
        const native = resolveEmojiSkin(entry, skinTone)
        btn.textContent = native
        btn.setAttribute('aria-label', native)
      }
      for (let i = 0; i < recentSkinButtons.length; i++) {
        const { btn, entry } = recentSkinButtons[i]
        const native = resolveEmojiSkin(entry, skinTone)
        btn.textContent = native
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
let fontWarmed = false

function warmEmojiGlyphsIdle(): void {
  if (fontWarmed || typeof document === 'undefined') return
  if (typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent)) return
  fontWarmed = true
  try {
    const index = getEmojiIndex()
    const canvas = document.createElement('canvas')
    canvas.width = 256
    canvas.height = 48
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    ctx.font = '32px "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji", sans-serif'
    const all = index.all
    let cursor = 0
    const batchSize = 32
    const pump = () => {
      if (cursor >= all.length) return
      let line = ''
      const end = Math.min(all.length, cursor + batchSize)
      for (let i = cursor; i < end; i++) {
        line += all[i].skins[0]
      }
      ctx.clearRect(0, 0, canvas.width, canvas.height)
      ctx.fillText(line, 0, 36)
      cursor = end
      if (cursor < all.length) {
        setTimeout(pump, 25)
      }
    }
    setTimeout(pump, 50)
  } catch {
    // Non-fatal in headless or canvas-less environments
  }
}

/** Pre-build the shared native DOM emoji grid during idle time after first paint. */
export function prebuildSharedEmojiGrid(): void {
  if (typeof document === 'undefined') return
  if (!sharedHandle) {
    sharedHandle = createEmojiGridHandle(loadRecentEmojiIds(), loadEmojiSkinTone())
  }
  warmEmojiGlyphsIdle()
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

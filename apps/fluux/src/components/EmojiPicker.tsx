// @scope.file app.components.emoji_picker
// @hash sha256:b734fe3abdaba405
// @ref default app.components.emoji.emoji_index sha256:0ee8232d867c1549
// @ref default app.components.emoji.emoji_glyph sha256:d6df51dffabf2f91
// @ref default app.emoji_search.search sha256:d30e4ff8e4fd8047
// @ref default app.ui.emoji_grid_dom sha256:99970a0d6f13e9be
// Host the native-DOM-backed <em-emoji-picker> component and idle preloader, decoupling grid scrolling from React reconciliation while managing search, category navigation, recents, and skin-tone selection.

import {
  createElement,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type HTMLAttributes,
} from 'react'
import { useTranslation } from 'react-i18next'
import {
  Clock,
  Smile,
  PawPrint,
  UtensilsCrossed,
  Trophy,
  Plane,
  Lightbulb,
  Hash,
  Flag,
  Sticker,
  Search,
  X,
} from 'lucide-react'
import { useHasHover } from '@/hooks'
import { useCloseOnEscape } from '@/hooks/useCloseOnEscape'
import { useFloatingLayerBounds } from '@/hooks/useFloatingLayerBounds'
import { isImeComposingKey } from '@/utils/ime'
import {
  getEmojiIndex,
  loadEmojiSkinTone,
  loadRecentEmojiIds,
  recordRecentEmoji,
  resolveEmojiSkin,
  saveEmojiSkinTone,
  searchEmojis,
  SKIN_TONE_SAMPLES,
  type EmojiCategoryId,
  type EmojiEntry,
} from './emoji/emojiIndex'
import {
  acquireEmojiGrid,
  prebuildSharedEmojiGrid,
  type EmojiGridHandle,
} from './emoji/emojiGridDom'
import { EmojiGlyph } from './emoji/EmojiGlyph'
import { bundledEmojis, findBundledEmoji } from './emoji/bundledEmoji'
import {
  loadLocalizedEmojiSearch,
  resolveEmojiSearchLocale,
  type LocalizedEmojiSearch,
} from '@/emoji-search/search'
import type { SupportedLanguage } from '@/i18n/languages'

export interface EmojiPickerProps {
  onSelect: (emoji: string) => void
  onClose: () => void
  /** Stretch the picker to the host container's width (used inside TouchMenu/ContextMenu). */
  dynamicWidth?: boolean
  /** Cap the picker's height to fit inside the space available around its trigger. */
  maxHeight?: number
  /** Disable the built-in Escape close handler when a parent container owns Escape. */
  closeOnEscape?: boolean
  /** Include chat shortcodes when the picker inserts message text. */
  includeBundled?: boolean
}

interface CategoryMeta {
  readonly id: EmojiCategoryId
  readonly icon: typeof Clock
}

const CATEGORY_META: readonly CategoryMeta[] = [
  { id: 'frequent', icon: Clock },
  { id: 'people', icon: Smile },
  { id: 'nature', icon: PawPrint },
  { id: 'foods', icon: UtensilsCrossed },
  { id: 'activity', icon: Trophy },
  { id: 'places', icon: Plane },
  { id: 'objects', icon: Lightbulb },
  { id: 'symbols', icon: Hash },
  { id: 'flags', icon: Flag },
  { id: 'bundled', icon: Sticker },
]

const BUNDLED_ENTRIES: readonly EmojiEntry[] = bundledEmojis.map(({ id, shortcode }) => ({
  id,
  name: shortcode,
  skins: [shortcode],
}))

const DEFAULT_PICKER_HEIGHT = 376
const DEFAULT_PICKER_WIDTH = 336
const SEARCH_PAGE_SIZE = 64

/** Pre-build the in-memory index and shared native DOM grid during idle time. */
export function preloadEmojiPicker(): void {
  getEmojiIndex()
  prebuildSharedEmojiGrid()
}

function buildCategoryLabels(translate: (key: string) => string): Record<EmojiCategoryId, string> {
  const labels = {} as Record<EmojiCategoryId, string>
  for (const meta of CATEGORY_META) {
    labels[meta.id] = translate(`emojiPicker.categories.${meta.id}`)
  }
  return labels
}

/**
 * Native-Paper emoji picker backed by a pre-built, reusable DOM grid outside
 * React's reconciler. Eliminates virtualizer unmount/remount blanking during
 * macOS WKWebView trackpad inertia scrolling while keeping first open instant.
 *
 * Uses `<em-emoji-picker>` as its host element so existing layout rules and
 * Playwright E2E selectors (`em-emoji-picker`, `getByRole('searchbox')`,
 * `getByRole('button', { name: '😀', exact: true })`) continue to work seamlessly.
 */
// @scope app.ui.emoji_picker
// @hash sha256:654df44e6e80cd57
// @implements spec.emoji_picker sha256:fb1faf7dcce6bf16
// @ref app.ui.emoji_grid_dom sha256:99970a0d6f13e9be : Reuse native browse and search cells, syncing their labels and artwork in place.
// @ref default app.components.emoji.emoji_index sha256:0ee8232d867c1549
// @ref default app.components.emoji.emoji_glyph sha256:d6df51dffabf2f91
// @ref default app.components.emoji.bundled_emoji sha256:aed3f11699327d98
// @ref default app.emoji_search.search sha256:d30e4ff8e4fd8047
// @ref default app.hooks.use_close_on_escape sha256:dfdae32e2a1c1ef1
// @ref default app.hooks.use_floating_layer_bounds sha256:18ed7c9cde8f72f5
// @ref default app.utils.ime sha256:f8b1486f2497ca11
// Cache matches by query and send only the current page to the native grid, keeping page changes independent of result count and page depth.
export function EmojiPicker({
  onSelect,
  onClose,
  dynamicWidth = false,
  maxHeight,
  closeOnEscape = true,
  includeBundled = false,
}: EmojiPickerProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const scrollRef = useRef<HTMLDivElement>(null)
  const gridHostRef = useRef<HTMLDivElement>(null)
  const gridHandleRef = useRef<EmojiGridHandle | null>(null)
  const searchInputRef = useRef<HTMLInputElement>(null)
  const skinMenuRef = useRef<HTMLDivElement>(null)

  useFloatingLayerBounds(containerRef, !dynamicWidth)
  useCloseOnEscape(onClose, closeOnEscape)

  const { t, i18n } = useTranslation()
  const locale = resolveEmojiSearchLocale(i18n?.resolvedLanguage)
  const hasHover = useHasHover()
  const [localizedSearchState, setLocalizedSearchState] = useState<{
    locale: SupportedLanguage
    search: LocalizedEmojiSearch
  } | null>(null)

  useEffect(() => {
    if (!locale || locale === 'en') return
    let active = true
    void loadLocalizedEmojiSearch(locale).then((search) => {
      if (active && search) setLocalizedSearchState({ locale, search })
    })
    return () => { active = false }
  }, [locale])

  const localizedSearch =
    localizedSearchState !== null && localizedSearchState.locale === locale
      ? localizedSearchState.search
      : undefined

  const onSelectRef = useRef(onSelect)
  useEffect(() => {
    onSelectRef.current = onSelect
  })

  const index = useMemo(() => getEmojiIndex(), [])
  const labels = useMemo(() => buildCategoryLabels(t), [t])
  const [search, setSearch] = useState({ query: '', page: 0 })
  const [showBundled, setShowBundled] = useState(false)
  const { query, page } = search
  const setQuery = (value: string) => {
    setShowBundled(false)
    setSearch({ query: value, page: 0 })
  }
  const [skinTone, setSkinTone] = useState<number>(() => loadEmojiSkinTone())
  const [skinMenuOpen, setSkinMenuOpen] = useState(false)
  const [recentIds, setRecentIds] = useState<string[]>(() => loadRecentEmojiIds())
  const [activeCategory, setActiveCategory] = useState<EmojiCategoryId>('frequent')

  const skinToneRef = useRef(skinTone)
  useLayoutEffect(() => {
    skinToneRef.current = skinTone
  }, [skinTone])

  useLayoutEffect(() => {
    const host = gridHostRef.current
    if (!host) return
    const { handle } = acquireEmojiGrid(recentIds, skinTone, labels)
    gridHandleRef.current = handle
    handle.root.classList.toggle('emoji-grid-root--dynamic', dynamicWidth)
    host.appendChild(handle.root)
    return () => {
      if (handle.root.parentNode === host) {
        host.removeChild(handle.root)
      }
      gridHandleRef.current = null
    }
    // Mount/unmount lifecycle only; incremental updates are synced in effects below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Sync dynamicWidth class, labels, skin tone, and recent emojis into the native grid in-place.
  useEffect(() => {
    gridHandleRef.current?.root.classList.toggle('emoji-grid-root--dynamic', dynamicWidth)
  }, [dynamicWidth])

  useEffect(() => {
    gridHandleRef.current?.updateLabels(labels)
  }, [labels])

  useEffect(() => {
    gridHandleRef.current?.updateSkinTone(skinTone)
  }, [skinTone])

  useEffect(() => {
    gridHandleRef.current?.updateRecent(recentIds, skinTone, labels.frequent)
  }, [recentIds, skinTone, labels.frequent])

  // Auto-focus search on pointer/desktop devices only (avoid summoning virtual keyboard on touch).
  useEffect(() => {
    if (!hasHover) return
    searchInputRef.current?.focus({ preventScroll: true })
  }, [hasHover])

  // Close skin tone popover on outside click or Escape (consuming Escape so the
  // outer EmojiPicker stays open until a second Escape press).
  useEffect(() => {
    if (!skinMenuOpen) return
    const onPointerDown = (e: PointerEvent) => {
      if (!skinMenuRef.current?.contains(e.target as Node)) {
        setSkinMenuOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (isImeComposingKey(e)) return
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopImmediatePropagation()
        setSkinMenuOpen(false)
      }
    }
    document.addEventListener('pointerdown', onPointerDown, true)
    window.addEventListener('keydown', onKeyDown, true)
    return () => {
      document.removeEventListener('pointerdown', onPointerDown, true)
      window.removeEventListener('keydown', onKeyDown, true)
    }
  }, [skinMenuOpen])

  const trimmedQuery = query.trim()
  const searchView = Boolean(trimmedQuery) || showBundled

  const searchMatches = useMemo<readonly EmojiEntry[]>(() => {
    if (showBundled) return BUNDLED_ENTRIES
    if (!trimmedQuery) return []
    const stripped = trimmedQuery.replace(/^[\[:]+|[\]:]+$/g, '')
    const queryId = stripped.toLowerCase()
    const custom = includeBundled && queryId ? BUNDLED_ENTRIES.filter(entry => entry.id.startsWith(queryId)) : []
    const searchQuery = stripped || trimmedQuery
    const standard = localizedSearch ? localizedSearch(searchQuery) : searchEmojis(queryId, index)
    return [...custom, ...standard]
  }, [trimmedQuery, index, includeBundled, showBundled, localizedSearch])
  const searchOffset = page * SEARCH_PAGE_SIZE
  const pageCount = Math.ceil(searchMatches.length / SEARCH_PAGE_SIZE)
  const searchHeading = t('emojiPicker.searchResults')
  const searchEmptyLabel = t('emojiPicker.noResults')

  useLayoutEffect(() => {
    gridHandleRef.current?.updateSearch(
      searchView ? searchMatches.slice(searchOffset, searchOffset + SEARCH_PAGE_SIZE) : null,
      skinTone,
      searchOffset,
      searchMatches.length,
      showBundled ? labels.bundled : searchHeading,
      searchEmptyLabel,
    )
  }, [searchView, searchMatches, searchOffset, skinTone, searchHeading, searchEmptyLabel, showBundled, labels.bundled])

  const pendingCategoryRef = useRef<EmojiCategoryId | null>(null)
  const scrollToCategory = useCallback((categoryId: EmojiCategoryId) => {
    const handle = gridHandleRef.current
    const scrollEl = scrollRef.current
    const sectionEl = handle?.sectionEls.get(categoryId)
    if (!handle || !scrollEl || !sectionEl) return
    scrollEl.scrollTop = sectionEl.offsetTop
  }, [])

  useLayoutEffect(() => {
    const category = pendingCategoryRef.current
    pendingCategoryRef.current = null
    if (category) {
      scrollToCategory(category)
    } else if (scrollRef.current) {
      scrollRef.current.scrollTop = 0
    }
  }, [trimmedQuery, page, showBundled, scrollToCategory])

  const selectEntryById = useCallback(
    (entryId: string) => {
      const bundled = includeBundled ? findBundledEmoji(entryId) : undefined
      if (bundled) {
        onSelectRef.current(bundled.shortcode)
        return
      }
      const entry = index.byId.get(entryId)
      if (!entry) return
      const native = resolveEmojiSkin(entry, skinToneRef.current)
      setRecentIds(recordRecentEmoji(entry.id))
      onSelectRef.current(native)
    },
    [index, includeBundled],
  )

  useLayoutEffect(() => {
    const shadow = gridHandleRef.current?.root.shadowRoot
    if (!shadow) return
    const selectButton = (event: Event) => {
      if (!(event.target instanceof Element)) return
      const button = event.target.closest<HTMLButtonElement>('button[data-emoji-id]')
      const id = button?.dataset.emojiId
      if (id) selectEntryById(id)
    }
    shadow.addEventListener('click', selectButton)
    return () => shadow.removeEventListener('click', selectButton)
  }, [selectEntryById])

  const handleJumpCategory = useCallback(
    (categoryId: EmojiCategoryId) => {
      setActiveCategory(categoryId)
      if (categoryId === 'bundled') {
        setShowBundled(true)
        setSearch({ query: '', page: 0 })
      } else if (searchView) {
        pendingCategoryRef.current = categoryId
        setShowBundled(false)
        setSearch({ query: '', page: 0 })
      } else {
        scrollToCategory(categoryId)
      }
    },
    [searchView, scrollToCategory],
  )

  // Lightweight rAF-throttled passive scroll tracker that ONLY updates the 9-button
  // category bar when the visible category changes — zero work on the emoji grid.
  const activeCategoryRef = useRef(activeCategory)
  useLayoutEffect(() => {
    activeCategoryRef.current = activeCategory
  }, [activeCategory])

  useEffect(() => {
    const scrollEl = scrollRef.current
    if (!scrollEl || searchView) return
    let rafId = 0
    const updateActive = () => {
      rafId = 0
      const handle = gridHandleRef.current
      if (!handle) return
      const scrollTop = scrollEl.scrollTop + 24
      let current: EmojiCategoryId = 'people'
      for (const meta of CATEGORY_META) {
        const el = handle.sectionEls.get(meta.id)
        if (!el || el.style.display === 'none') continue
        if (el.offsetTop <= scrollTop) {
          current = meta.id
        } else {
          break
        }
      }
      if (current !== activeCategoryRef.current) {
        setActiveCategory(current)
      }
    }
    const onScroll = () => {
      if (!rafId) rafId = requestAnimationFrame(updateActive)
    }
    scrollEl.addEventListener('scroll', onScroll, { passive: true })
    return () => {
      scrollEl.removeEventListener('scroll', onScroll)
      if (rafId) cancelAnimationFrame(rafId)
    }
  }, [searchView])

  const handleChooseSkin = useCallback((nextSkin: number) => {
    setSkinTone(nextSkin)
    saveEmojiSkinTone(nextSkin)
    setSkinMenuOpen(false)
  }, [])

  // Keep focus on the host composer input (preventing mobile keyboard dismiss/reopen
  // jumps) when pressing emoji buttons, category tabs, skin-tone controls, or clear,
  // while still letting the search input focus and the scroll container drag its scrollbar.
  const handlePickerMouseDown = useCallback((event: React.MouseEvent<HTMLDivElement>) => {
    if (event.button !== 0) return
    const path = event.nativeEvent.composedPath?.()
    const leaf = (path && path.length > 0 ? path[0] : event.target) as EventTarget | null
    if (leaf instanceof HTMLInputElement || leaf === scrollRef.current) return
    event.preventDefault()
  }, [])

  const searchPlaceholder = t('sidebar.search')
  const skinTooltip = t('emojiPicker.skinTone')

  const pickerHostProps: HTMLAttributes<HTMLElement> = {
    className: 'fluux-popover rounded-lg overflow-hidden select-none text-fluux-text',
    style: {
      display: 'flex',
      flexDirection: 'column',
      width: dynamicWidth ? '100%' : `${DEFAULT_PICKER_WIDTH}px`,
      height: maxHeight !== undefined ? `${Math.min(DEFAULT_PICKER_HEIGHT, maxHeight)}px` : `${DEFAULT_PICKER_HEIGHT}px`,
      maxHeight: maxHeight !== undefined ? `${maxHeight}px` : `min(${DEFAULT_PICKER_HEIGHT}px, calc(100dvh - 2rem))`,
      minHeight: 0,
    },
  }

  return (
    <div
      ref={containerRef}
      className={dynamicWidth ? 'w-full min-w-0' : undefined}
      onMouseDown={handlePickerMouseDown}
      onKeyDownCapture={(event) => {
        if (maxHeight === undefined || event.altKey || event.ctrlKey || event.metaKey) return
        if (isImeComposingKey(event)) return
        const input = event.nativeEvent.composedPath()[0]
        if (!(input instanceof HTMLInputElement) || input.type !== 'search') return
        // The widget owns arrow navigation, but its unhandled defaults can scroll the conversation.
        if (event.key === 'Home') {
          event.preventDefault()
          const anchor = input.selectionDirection === 'backward' ? input.selectionEnd : input.selectionStart
          input.setSelectionRange(0, event.shiftKey ? anchor : 0, event.shiftKey ? 'backward' : 'none')
        } else if (event.key === 'End') {
          event.preventDefault()
          const anchor = input.selectionDirection === 'backward' ? input.selectionEnd : input.selectionStart
          input.setSelectionRange(event.shiftKey ? anchor : input.value.length, input.value.length, event.shiftKey ? 'forward' : 'none')
        } else if (
          event.key === 'ArrowUp' || event.key === 'ArrowDown' ||
          event.key === 'PageUp' || event.key === 'PageDown'
        ) {
          event.preventDefault()
        }
      }}
    >
      {createElement(
        'em-emoji-picker',
        pickerHostProps,
        <>
          {/* Category jump bar */}
          <div
            role="tablist"
            aria-label={t('emojiPicker.categoryLabel')}
            className="flex items-center justify-between px-2 py-1.5 border-b border-[color:var(--fluux-surface-divider)] shrink-0"
          >
            {CATEGORY_META.map((meta) => {
              if (meta.id === 'bundled' && !includeBundled) return null
              const Icon = meta.icon
              const isActive = !trimmedQuery && activeCategory === meta.id
              const disabled = meta.id === 'frequent' && recentIds.length === 0 && !trimmedQuery
              const label = labels[meta.id]
              return (
                <button
                  key={meta.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  aria-label={label}
                  title={label}
                  disabled={disabled}
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => handleJumpCategory(meta.id)}
                  className={`h-7 w-7 flex items-center justify-center rounded-md transition-colors disabled:opacity-30 ${
                    isActive
                      ? 'bg-fluux-hover text-fluux-text'
                      : 'text-fluux-muted hover:text-fluux-text hover:bg-fluux-hover/60'
                  }`}
                >
                  <Icon className="size-4" aria-hidden="true" />
                </button>
              )
            })}
          </div>

          {/* Search input + skin tone selector */}
          <div className="flex items-center gap-1.5 px-2.5 py-2 shrink-0">
            <div className="relative flex-1 min-w-0">
              <Search
                aria-hidden="true"
                className="pointer-events-none absolute start-2.5 top-1/2 -translate-y-1/2 size-3.5 text-fluux-muted"
              />
              <input
                ref={searchInputRef}
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={searchPlaceholder}
                aria-label={searchPlaceholder}
                className="no-focus-ring w-full h-8 ps-8 pe-7 text-sm rounded-lg bg-[var(--fluux-input-bg)] border border-[color:var(--fluux-input-border)] focus:border-[color:var(--fluux-border-color-strong)] text-fluux-text placeholder:text-fluux-muted transition-colors [&::-webkit-search-cancel-button]:hidden"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => {
                    setQuery('')
                    searchInputRef.current?.focus({ preventScroll: true })
                  }}
                  aria-label={t('common.clear')}
                  className="absolute end-1.5 top-1/2 -translate-y-1/2 p-0.5 rounded text-fluux-muted hover:text-fluux-text hover:bg-fluux-hover transition-colors"
                >
                  <X className="size-3.5" aria-hidden="true" />
                </button>
              )}
            </div>

            <div className="relative shrink-0" ref={skinMenuRef}>
              <button
                type="button"
                aria-label={skinTooltip}
                title={skinTooltip}
                aria-expanded={skinMenuOpen}
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => setSkinMenuOpen((open) => !open)}
                className="h-8 w-8 flex items-center justify-center rounded-lg bg-[var(--fluux-input-bg)] border border-[color:var(--fluux-input-border)] hover:bg-fluux-hover text-base leading-none transition-colors"
              >
                <EmojiGlyph glyph={SKIN_TONE_SAMPLES[skinTone]} />
              </button>
              {skinMenuOpen && (
                <div
                  role="radiogroup"
                  aria-label={skinTooltip}
                  className="absolute end-0 top-full mt-2 z-20 flex items-center gap-0.5 p-1 fluux-popover rounded-lg"
                >
                  {SKIN_TONE_SAMPLES.map((sample, idx) => (
                    <button
                      key={sample}
                      type="button"
                      role="radio"
                      aria-checked={skinTone === idx}
                      aria-label={`${skinTooltip} ${idx + 1}`}
                      onClick={() => handleChooseSkin(idx)}
                      className={`h-7 w-7 flex items-center justify-center rounded-md text-base leading-none transition-colors ${
                        skinTone === idx ? 'bg-fluux-hover ring-1 ring-fluux-border' : 'hover:bg-fluux-hover'
                      }`}
                    >
                      <EmojiGlyph glyph={sample} />
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div
            ref={scrollRef}
            data-emoji-picker-scroll=""
            role="region"
            aria-label={t('emojiPicker.gridLabel')}
            tabIndex={0}
            onKeyDown={(event) => {
              if (['ArrowUp', 'ArrowDown', 'PageUp', 'PageDown', 'Home', 'End', ' '].includes(event.key)) {
                event.stopPropagation()
              }
            }}
            className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-2 pb-2"
          >
            <div ref={gridHostRef} />
          </div>
          {searchView && pageCount > 1 && (
            <div className="flex shrink-0 items-center justify-between gap-2 border-t border-fluux-border px-2 py-1 text-xs">
              <button
                type="button"
                className="rounded px-2 py-1 enabled:hover:bg-fluux-hover disabled:opacity-40"
                disabled={page === 0}
                onClick={() => setSearch(current => ({ ...current, page: current.page - 1 }))}
              >
                {t('emojiPicker.previousPage')}
              </button>
              <span role="status" className="tabular-nums text-fluux-muted">
                {page + 1} / {pageCount}
              </span>
              <button
                type="button"
                className="rounded px-2 py-1 enabled:hover:bg-fluux-hover disabled:opacity-40"
                disabled={page + 1 === pageCount}
                onClick={() => setSearch(current => ({ ...current, page: current.page + 1 }))}
              >
                {t('emojiPicker.nextPage')}
              </button>
            </div>
          )}
        </>,
      )}
    </div>
  )
}

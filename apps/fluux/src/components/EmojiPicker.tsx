import {
  createElement,
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type HTMLAttributes,
} from 'react'
import { useVirtualizer } from '@tanstack/react-virtual'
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
  Search,
  X,
  type LucideIcon,
} from 'lucide-react'
import { useFloatingLayerBounds } from '@/hooks/useFloatingLayerBounds'
import { useHasHover } from '@/hooks'
import { useCloseOnEscape } from '@/hooks/useCloseOnEscape'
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

export interface EmojiPickerProps {
  onSelect: (emoji: string) => void
  onClose: () => void
  /** Fit a constrained touch menu, adapting the number of emoji columns. */
  dynamicWidth?: boolean
  /** Fit a held message's available space without scrolling its conversation. */
  maxHeight?: number
  /** The enclosing menu can own Escape to return to its parent view. */
  closeOnEscape?: boolean
}

interface CategoryMeta {
  readonly id: EmojiCategoryId
  readonly icon: LucideIcon
  readonly fallbackEn: string
  readonly fallbackZh: string
}

const CATEGORY_META: readonly CategoryMeta[] = [
  { id: 'frequent', icon: Clock, fallbackEn: 'Frequently used', fallbackZh: '最近使用' },
  { id: 'people', icon: Smile, fallbackEn: 'Smileys & People', fallbackZh: '表情与人物' },
  { id: 'nature', icon: PawPrint, fallbackEn: 'Animals & Nature', fallbackZh: '动物与自然' },
  { id: 'foods', icon: UtensilsCrossed, fallbackEn: 'Food & Drink', fallbackZh: '食物与饮品' },
  { id: 'activity', icon: Trophy, fallbackEn: 'Activity', fallbackZh: '活动' },
  { id: 'places', icon: Plane, fallbackEn: 'Travel & Places', fallbackZh: '旅行与地点' },
  { id: 'objects', icon: Lightbulb, fallbackEn: 'Objects', fallbackZh: '物品' },
  { id: 'symbols', icon: Hash, fallbackEn: 'Symbols', fallbackZh: '符号' },
  { id: 'flags', icon: Flag, fallbackEn: 'Flags', fallbackZh: '旗帜' },
]

type VirtualRow =
  | { readonly kind: 'header'; readonly key: string; readonly categoryId: EmojiCategoryId; readonly label: string }
  | { readonly kind: 'emojis'; readonly key: string; readonly categoryId: EmojiCategoryId; readonly items: readonly EmojiEntry[] }

const DEFAULT_COLUMNS = 8
const HEADER_HEIGHT = 28
const EMOJI_ROW_HEIGHT = 38
const DEFAULT_PICKER_HEIGHT = 376
const DEFAULT_PICKER_WIDTH = 336

/** Pre-build the in-memory emoji index and warm up the native emoji font cache during idle time. */
export function preloadEmojiPicker(): void {
  getEmojiIndex()
  try {
    if (typeof document !== 'undefined' && (typeof navigator === 'undefined' || !/jsdom/i.test(navigator.userAgent))) {
      const canvas = document.createElement('canvas')
      canvas.width = 24
      canvas.height = 24
      const ctx = canvas.getContext('2d')
      if (ctx) {
        ctx.font = '20px "Apple Color Emoji", "Segoe UI Emoji", "Noto Color Emoji", sans-serif'
        ctx.fillText('😀', 0, 20)
      }
    }
  } catch {
    // Canvas unavailable in headless/jsdom environments
  }
}

function categoryLabel(meta: CategoryMeta, isZh: boolean): string {
  return isZh ? meta.fallbackZh : meta.fallbackEn
}

function chunkEmojis(
  emojis: readonly EmojiEntry[],
  perLine: number,
  categoryId: EmojiCategoryId,
): VirtualRow[] {
  const rows: VirtualRow[] = []
  for (let i = 0; i < emojis.length; i += perLine) {
    rows.push({
      kind: 'emojis',
      key: `${categoryId}:${i}`,
      categoryId,
      items: emojis.slice(i, i + perLine),
    })
  }
  return rows
}

const EmojiVirtualRow = memo(function EmojiVirtualRow({
  row,
  start,
  size,
  columns,
  skinTone,
  onSelect,
}: {
  row: VirtualRow
  start: number
  size: number
  columns: number
  skinTone: number
  onSelect: (entry: EmojiEntry) => void
}) {
  return (
    <div
      style={{
        position: 'absolute',
        top: `${start}px`,
        left: 0,
        width: '100%',
        height: `${size}px`,
      }}
    >
      {row.kind === 'header' ? (
        <div className="h-full flex items-center px-1 text-xs font-medium text-fluux-muted">
          {row.label}
        </div>
      ) : (
        <div
          className="grid h-full items-center emoji-grid-row"
          style={{ gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }}
        >
          {row.items.map((entry) => {
            const native = resolveEmojiSkin(entry, skinTone)
            return (
              <button
                key={entry.id}
                type="button"
                tabIndex={-1}
                aria-label={native}
                title={entry.name}
                onClick={() => onSelect(entry)}
                className="emoji-grid-btn"
              >
                {native}
              </button>
            )
          })}
        </div>
      )}
    </div>
  )
})

/**
 * Virtualized native-Paper emoji picker powered by `@emoji-mart/data` and
 * `@tanstack/react-virtual`. Only the ~12 visible rows (~96 buttons) are ever
 * mounted in the DOM, keeping initial open under ~10ms and scroll locked at
 * 60/120fps even inside macOS WKWebView.
 *
 * Uses `<em-emoji-picker>` as its host element so existing layout rules and
 * Playwright E2E selectors (`em-emoji-picker`, `getByRole('searchbox')`,
 * `getByRole('button', { name: '😀', exact: true })`) continue to work seamlessly.
 */
export function EmojiPicker({
  onSelect,
  onClose,
  dynamicWidth = false,
  maxHeight,
  closeOnEscape = true,
}: EmojiPickerProps) {
  const containerRef = useRef<HTMLDivElement>(null)
  const scrollRef = useRef<HTMLDivElement>(null)
  const searchInputRef = useRef<HTMLInputElement>(null)
  const skinMenuRef = useRef<HTMLDivElement>(null)

  useFloatingLayerBounds(containerRef, !dynamicWidth)
  useCloseOnEscape(onClose, closeOnEscape)

  const { t, i18n } = useTranslation()
  const isZh = (i18n.language || '').toLowerCase().startsWith('zh')
  const hasHover = useHasHover()

  const onSelectRef = useRef(onSelect)
  useEffect(() => {
    onSelectRef.current = onSelect
  })

  const index = useMemo(() => getEmojiIndex(), [])
  const [query, setQuery] = useState('')
  const [skinTone, setSkinTone] = useState<number>(() => loadEmojiSkinTone())
  const [skinMenuOpen, setSkinMenuOpen] = useState(false)
  const [recentIds, setRecentIds] = useState<string[]>(() => loadRecentEmojiIds())
  const [activeCategory, setActiveCategory] = useState<EmojiCategoryId>('frequent')
  const [columns, setColumns] = useState(DEFAULT_COLUMNS)

  // Adapt column count when hosted inside a dynamic-width touch menu.
  useLayoutEffect(() => {
    if (!dynamicWidth || !scrollRef.current) {
      setColumns(DEFAULT_COLUMNS)
      return
    }
    const el = scrollRef.current
    const updateCols = () => {
      const w = el.clientWidth
      if (w > 0) {
        setColumns(Math.max(6, Math.min(10, Math.floor((w - 16) / 38))))
      }
    }
    updateCols()
    const observer = new ResizeObserver(updateCols)
    observer.observe(el)
    return () => observer.disconnect()
  }, [dynamicWidth])

  // Auto-focus search on pointer/desktop devices only (avoid summoning virtual keyboard on touch).
  useEffect(() => {
    if (!hasHover) return
    searchInputRef.current?.focus({ preventScroll: true })
  }, [hasHover])

  // Close skin tone popover on outside click.
  useEffect(() => {
    if (!skinMenuOpen) return
    const onPointerDown = (e: PointerEvent) => {
      if (!skinMenuRef.current?.contains(e.target as Node)) {
        setSkinMenuOpen(false)
      }
    }
    document.addEventListener('pointerdown', onPointerDown, true)
    return () => document.removeEventListener('pointerdown', onPointerDown, true)
  }, [skinMenuOpen])

  const recentEntries = useMemo(() => {
    const list: EmojiEntry[] = []
    for (const id of recentIds) {
      const entry = index.byId.get(id)
      if (entry) list.push(entry)
    }
    return list
  }, [recentIds, index])

  const trimmedQuery = query.trim()

  const { rows, categoryRowIndex } = useMemo(() => {
    const rowIndexMap = new Map<EmojiCategoryId, number>()
    if (trimmedQuery) {
      const matches = searchEmojis(trimmedQuery, index)
      return {
        rows: chunkEmojis(matches, columns, 'people'),
        categoryRowIndex: rowIndexMap,
      }
    }

    const built: VirtualRow[] = []
    if (recentEntries.length > 0) {
      const meta = CATEGORY_META[0]
      rowIndexMap.set('frequent', built.length)
      built.push({
        kind: 'header',
        key: 'header:frequent',
        categoryId: 'frequent',
        label: categoryLabel(meta, isZh),
      })
      built.push(...chunkEmojis(recentEntries.slice(0, columns * 2), columns, 'frequent'))
    }

    for (const cat of index.categories) {
      const meta = CATEGORY_META.find((m) => m.id === cat.id)
      if (!meta) continue
      rowIndexMap.set(cat.id, built.length)
      built.push({
        kind: 'header',
        key: `header:${cat.id}`,
        categoryId: cat.id,
        label: categoryLabel(meta, isZh),
      })
      built.push(...chunkEmojis(cat.emojis, columns, cat.id))
    }

    return { rows: built, categoryRowIndex: rowIndexMap }
  }, [trimmedQuery, index, recentEntries, columns, isZh])

  const estimateSize = useCallback(
    (rowIdx: number) => (rows[rowIdx]?.kind === 'header' ? HEADER_HEIGHT : EMOJI_ROW_HEIGHT),
    [rows],
  )

  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize,
    overscan: 2,
  })

  // Reset scroll when query changes.
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0
  }, [trimmedQuery])

  const handleSelectEmoji = useCallback(
    (entry: EmojiEntry) => {
      const native = resolveEmojiSkin(entry, skinTone)
      setRecentIds(recordRecentEmoji(entry.id))
      onSelectRef.current(native)
    },
    [skinTone],
  )

  const handleJumpCategory = useCallback(
    (categoryId: EmojiCategoryId) => {
      if (trimmedQuery) setQuery('')
      setActiveCategory(categoryId)
      const targetIdx = categoryRowIndex.get(categoryId)
      if (targetIdx !== undefined) {
        virtualizer.scrollToIndex(targetIdx, { align: 'start' })
      }
    },
    [trimmedQuery, categoryRowIndex, virtualizer],
  )

  const handleScroll = useCallback(() => {
    if (trimmedQuery) return
    const first = virtualizer.getVirtualItems()[0]
    if (!first) return
    const row = rows[first.index]
    if (row && row.categoryId !== activeCategory) {
      setActiveCategory(row.categoryId)
    }
  }, [trimmedQuery, virtualizer, rows, activeCategory])

  const handleChooseSkin = useCallback((nextSkin: number) => {
    setSkinTone(nextSkin)
    saveEmojiSkinTone(nextSkin)
    setSkinMenuOpen(false)
  }, [])

  const virtualItems = virtualizer.getVirtualItems()
  const searchPlaceholder = t('common.search', { defaultValue: isZh ? '搜索' : 'Search' })
  const skinTooltip = isZh ? '手势与人物肤色' : 'Skin tone (hands & people)'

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
      onKeyDownCapture={(event) => {
        if (maxHeight === undefined || event.altKey || event.ctrlKey || event.metaKey) return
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
            aria-label={isZh ? '表情分类' : 'Emoji categories'}
            className="flex items-center justify-between px-2 py-1.5 border-b border-[color:var(--fluux-surface-divider)] shrink-0"
          >
            {CATEGORY_META.map((meta) => {
              const Icon = meta.icon
              const isActive = !trimmedQuery && activeCategory === meta.id
              const disabled = !categoryRowIndex.has(meta.id) && !trimmedQuery
              const label = categoryLabel(meta, isZh)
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
                  aria-label={t('common.clear', { defaultValue: isZh ? '清除' : 'Clear' })}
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
                {SKIN_TONE_SAMPLES[skinTone]}
              </button>
              {skinMenuOpen && (
                <div
                  role="menu"
                  aria-label={skinTooltip}
                  className="absolute end-0 top-full mt-2 z-20 flex items-center gap-0.5 p-1 fluux-popover rounded-lg"
                >
                  {SKIN_TONE_SAMPLES.map((sample, idx) => (
                    <button
                      key={sample}
                      type="button"
                      role="menuitemradio"
                      aria-checked={skinTone === idx}
                      aria-label={`${skinTooltip} ${idx + 1}`}
                      onClick={() => handleChooseSkin(idx)}
                      className={`h-7 w-7 flex items-center justify-center rounded-md text-base leading-none transition-colors ${
                        skinTone === idx ? 'bg-fluux-hover ring-1 ring-fluux-border' : 'hover:bg-fluux-hover'
                      }`}
                    >
                      {sample}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Virtualized emoji list */}
          <div
            ref={scrollRef}
            onScroll={handleScroll}
            className="flex-1 min-h-0 overflow-y-auto overscroll-contain px-2 pb-2"
          >
            {rows.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-fluux-muted py-10">
                {isZh ? '未找到匹配表情' : 'No emoji found'}
              </div>
            ) : (
              <div
                style={{
                  height: `${virtualizer.getTotalSize()}px`,
                  width: '100%',
                  position: 'relative',
                }}
              >
                {virtualItems.map((vRow) => {
                  const row = rows[vRow.index]
                  if (!row) return null
                  return (
                    <EmojiVirtualRow
                      key={row.key}
                      row={row}
                      start={vRow.start}
                      size={vRow.size}
                      columns={columns}
                      skinTone={skinTone}
                      onSelect={handleSelectEmoji}
                    />
                  )
                })}
              </div>
            )}
          </div>
        </>,
      )}
    </div>
  )
}

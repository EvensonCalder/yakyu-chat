// @scope.file app.components.emoji.emoji_index
// @hash sha256:0ee8232d867c1549
// @ref default app.components.emoji.emoji_data sha256:9f7a4df9f6cfc5c4
// Build and cache the lazy emoji lookup index, search corpus, Fitzpatrick skin-tone resolution, and localStorage-backed recent-emoji and skin-tone preferences with safe fallbacks on storage errors.
import { COMPACT_EMOJI_DATA } from './emojiData'
import standardEmojiAdditions from './atlas/standard-emoji-additions.json'

export type EmojiCategoryId =
  | 'frequent'
  | 'people'
  | 'nature'
  | 'foods'
  | 'activity'
  | 'places'
  | 'objects'
  | 'symbols'
  | 'flags'
  | 'bundled'

export interface EmojiEntry {
  readonly id: string
  readonly name: string
  /** Native glyph per skin index (0 = default yellow/neutral, 1..5 = Fitzpatrick skin tones). */
  readonly skins: readonly string[]
  /** Raw keywords/emoticons string; lowercased search text is built lazily on first search. */
  readonly keywords?: string
}

export interface EmojiCategoryGroup {
  readonly id: Exclude<EmojiCategoryId, 'frequent'>
  readonly emojis: readonly EmojiEntry[]
}

export interface EmojiIndex {
  readonly categories: readonly EmojiCategoryGroup[]
  readonly all: readonly EmojiEntry[]
  readonly byId: ReadonlyMap<string, EmojiEntry>
}

const RECENT_STORAGE_KEY = 'yakyu-emoji-recent'
const MRU_STORAGE_KEY = 'yakyu-emoji-mru'
const SKIN_STORAGE_KEY = 'yakyu-emoji-skin'
const MAX_RECENT = 24
const MAX_MRU = 64
const DEFAULT_RECENT_IDS = ['+1', 'heart', 'joy', 'fire', 'heart_eyes', 'tada', 'clap', 'pray']
const mruListeners = new Set<() => void>()

let cachedIndex: EmojiIndex | null = null
let cachedSearchText: string[] | null = null

export function getEmojiIndex(): EmojiIndex {
  if (cachedIndex) return cachedIndex

  const byId = new Map<string, EmojiEntry>()
  const all: EmojiEntry[] = []

  for (const [id, tuple] of Object.entries(COMPACT_EMOJI_DATA.emojis)) {
    const [name, skins, keywords] = tuple
    if (!skins || skins.length === 0) continue
    const entry: EmojiEntry = { id, name, skins, keywords }
    byId.set(id, entry)
    all.push(entry)
  }

  const addedByCategory = new Map<string, EmojiEntry[]>()
  for (const [id, { category, name, skins }] of Object.entries(standardEmojiAdditions.emojis)) {
    const entry = { id, name, skins }
    byId.set(id, entry)
    all.push(entry)
    const added = addedByCategory.get(category)
    if (added) added.push(entry)
    else addedByCategory.set(category, [entry])
  }

  const categories: EmojiCategoryGroup[] = []
  for (const [catId, emojiIds] of COMPACT_EMOJI_DATA.categories) {
    const emojis: EmojiEntry[] = []
    for (const id of emojiIds) {
      const entry = byId.get(id)
      if (entry) emojis.push(entry)
    }
    emojis.push(...(addedByCategory.get(catId) ?? []))
    if (emojis.length > 0) {
      categories.push({ id: catId as Exclude<EmojiCategoryId, 'frequent'>, emojis })
    }
  }

  cachedIndex = { categories, all, byId }
  return cachedIndex
}

/** Resolve the native glyph for an entry at the requested skin index (0..5), falling back to default. */
export function resolveEmojiSkin(entry: EmojiEntry, skinIndex: number): string {
  return entry.skins[skinIndex] ?? entry.skins[0]
}

function getSearchCorpus(index: EmojiIndex): string[] {
  if (cachedSearchText && cachedSearchText.length === index.all.length) {
    return cachedSearchText
  }
  cachedSearchText = index.all.map((entry) =>
    entry.keywords
      ? `${entry.id} ${entry.name} ${entry.keywords}`.toLowerCase()
      : `${entry.id} ${entry.name}`.toLowerCase(),
  )
  return cachedSearchText
}

/** Instant token-based emoji search; builds the lowercased corpus lazily on first search. */
export function searchEmojis(query: string, index: EmojiIndex = getEmojiIndex()): EmojiEntry[] {
  const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
  if (tokens.length === 0) return []
  const corpus = getSearchCorpus(index)
  const matches: EmojiEntry[] = []
  for (let i = 0; i < index.all.length; i++) {
    const text = corpus[i]
    let ok = true
    for (let t = 0; t < tokens.length; t++) {
      if (!text.includes(tokens[t])) {
        ok = false
        break
      }
    }
    if (ok) matches.push(index.all[i])
  }
  return matches
}

export function loadRecentEmojiIds(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_STORAGE_KEY)
    if (!raw) return DEFAULT_RECENT_IDS
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string') && parsed.length > 0) {
      return parsed.slice(0, MAX_RECENT)
    }
  } catch {
    // localStorage may be unavailable in restricted contexts
  }
  return DEFAULT_RECENT_IDS
}

/** Load only emojis the user has explicitly selected (empty initially, never seeded with defaults). */
export function loadEmojiMruIds(): string[] {
  try {
    const raw = localStorage.getItem(MRU_STORAGE_KEY)
    if (!raw) return []
    const parsed = JSON.parse(raw)
    if (Array.isArray(parsed) && parsed.every((x) => typeof x === 'string')) {
      return parsed.slice(0, MAX_MRU)
    }
  } catch {
    // localStorage may be unavailable in restricted contexts
  }
  return []
}

/** Record an explicit emoji selection in MRU order and notify subscribers. */
export function recordEmojiMru(entryId: string): string[] {
  const current = loadEmojiMruIds()
  const next = [entryId, ...current.filter((id) => id !== entryId)].slice(0, MAX_MRU)
  try {
    localStorage.setItem(MRU_STORAGE_KEY, JSON.stringify(next))
  } catch {
    // ignore quota / storage errors
  }
  for (const listener of mruListeners) listener()
  return next
}

export function subscribeEmojiMru(listener: () => void): () => void {
  mruListeners.add(listener)
  return () => { mruListeners.delete(listener) }
}

export function recordRecentEmoji(entryId: string): string[] {
  recordEmojiMru(entryId)
  const current = loadRecentEmojiIds()
  const next = [entryId, ...current.filter((id) => id !== entryId)].slice(0, MAX_RECENT)
  try {
    localStorage.setItem(RECENT_STORAGE_KEY, JSON.stringify(next))
  } catch {
    // ignore quota / storage errors
  }
  return next
}

export function loadEmojiSkinTone(): number {
  try {
    const raw = localStorage.getItem(SKIN_STORAGE_KEY)
    if (!raw) return 0
    const parsed = Number.parseInt(raw, 10)
    if (Number.isInteger(parsed) && parsed >= 0 && parsed <= 5) return parsed
  } catch {
    // ignore storage errors
  }
  return 0
}

export function saveEmojiSkinTone(skin: number): void {
  const clamped = Math.max(0, Math.min(5, Math.trunc(skin)))
  try {
    localStorage.setItem(SKIN_STORAGE_KEY, String(clamped))
  } catch {
    // ignore storage errors
  }
}

export const SKIN_TONE_SAMPLES = ['👋', '👋🏻', '👋🏼', '👋🏽', '👋🏾', '👋🏿'] as const

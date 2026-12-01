import rawData from '@emoji-mart/data'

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

export interface EmojiEntry {
  readonly id: string
  readonly name: string
  /** Native glyph per skin index (0 = default yellow/neutral, 1..5 = Fitzpatrick skin tones). */
  readonly skins: readonly string[]
  /** Pre-lowercased concatenated searchable text (id, name, keywords, emoticons). */
  readonly searchText: string
}

export interface EmojiCategoryGroup {
  readonly id: Exclude<EmojiCategoryId, 'frequent'>
  readonly emojis: readonly EmojiEntry[]
}

export interface EmojiIndex {
  readonly categories: readonly EmojiCategoryGroup[]
  readonly all: readonly EmojiEntry[]
  readonly byId: ReadonlyMap<string, EmojiEntry>
  readonly byNative: ReadonlyMap<string, EmojiEntry>
}

interface RawEmojiRecord {
  id: string
  name: string
  keywords?: string[]
  emoticons?: string[]
  skins?: { native: string }[]
}

interface RawEmojiDataset {
  categories?: { id: string; emojis: string[] }[]
  emojis?: Record<string, RawEmojiRecord>
}

const RECENT_STORAGE_KEY = 'yakyu-emoji-recent'
const SKIN_STORAGE_KEY = 'yakyu-emoji-skin'
const MAX_RECENT = 24
const DEFAULT_RECENT_IDS = ['+1', 'heart', 'joy', 'fire', 'heart_eyes', 'tada', 'clap', 'pray']

let cachedIndex: EmojiIndex | null = null

export function getEmojiIndex(): EmojiIndex {
  if (cachedIndex) return cachedIndex

  const dataset = rawData as unknown as RawEmojiDataset | undefined
  const rawEmojis = dataset?.emojis ?? {}
  const rawCategories = dataset?.categories ?? []

  const byId = new Map<string, EmojiEntry>()
  const byNative = new Map<string, EmojiEntry>()
  const all: EmojiEntry[] = []

  for (const [id, rec] of Object.entries(rawEmojis)) {
    const skins = (rec.skins ?? []).map((s) => s.native).filter(Boolean)
    if (skins.length === 0) continue
    const searchParts = [id, rec.name]
    if (rec.keywords) searchParts.push(...rec.keywords)
    if (rec.emoticons) searchParts.push(...rec.emoticons)
    const entry: EmojiEntry = {
      id,
      name: rec.name || id,
      skins,
      searchText: searchParts.join(' ').toLowerCase(),
    }
    byId.set(id, entry)
    for (const native of skins) {
      if (!byNative.has(native)) byNative.set(native, entry)
    }
    all.push(entry)
  }

  const categories: EmojiCategoryGroup[] = []
  for (const cat of rawCategories) {
    const emojis: EmojiEntry[] = []
    for (const id of cat.emojis) {
      const entry = byId.get(id)
      if (entry) emojis.push(entry)
    }
    if (emojis.length > 0) {
      categories.push({ id: cat.id as Exclude<EmojiCategoryId, 'frequent'>, emojis })
    }
  }

  cachedIndex = { categories, all, byId, byNative }
  return cachedIndex
}

/** Resolve the native glyph for an entry at the requested skin index (0..5), falling back to default. */
export function resolveEmojiSkin(entry: EmojiEntry, skinIndex: number): string {
  return entry.skins[skinIndex] ?? entry.skins[0]
}

/** Instant token-based emoji search over pre-lowercased metadata. */
export function searchEmojis(query: string, index: EmojiIndex = getEmojiIndex()): EmojiEntry[] {
  const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean)
  if (tokens.length === 0) return []
  const matches: EmojiEntry[] = []
  for (const entry of index.all) {
    let ok = true
    for (const token of tokens) {
      if (!entry.searchText.includes(token)) {
        ok = false
        break
      }
    }
    if (ok) matches.push(entry)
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

export function recordRecentEmoji(entryId: string): string[] {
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

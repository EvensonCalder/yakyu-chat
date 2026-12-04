// @scope.file app.hooks.use_emoji_autocomplete
// @hash sha256:7c614ea28bc6b441
// @ref default app.components.emoji.bundled_emoji sha256:aed3f11699327d98
// @ref default app.components.emoji.emoji_index sha256:0ee8232d867c1549
// Resolve :shortcode completions from the local Emoji 17 additions and lazy base data, preserving exact match first while promoting recently used emojis ahead of unused lexicographical candidates.
// Requires at least two characters for open triggers to avoid hijacking single-char emoticons like :D.
import { useState, useEffect, useMemo, useRef } from 'react'
import { bundledEmojis, findBundledEmoji } from '@/components/emoji/bundledEmoji'
import { loadEmojiMruIds, recordEmojiMru, subscribeEmojiMru } from '@/components/emoji/emojiIndex'
import standardEmojiAdditions from '@/components/emoji/atlas/standard-emoji-additions.json'

export interface EmojiMatch {
  id: string
  name: string
  native: string
}

export interface EmojiAutocompleteState {
  isActive: boolean
  query: string
  triggerIndex: number
  selectedIndex: number
  /** Counts Up/Down moves made by the key handler; lets the menu tell a handled move from a reset. */
  navSerial?: number
  matches: EmojiMatch[]
}

export interface EmojiAutocompleteDataEntry {
  name: string
  keywords?: string[]
  skins?: Array<{ native?: string }>
}

export interface EmojiAutocompleteData {
  emojis?: Record<string, EmojiAutocompleteDataEntry>
}

export interface EmojiAutocompleteTrigger {
  query: string
  /** Whether the shortcode was terminated by a closing colon, as in `:+1:`. */
  closed: boolean
  triggerIndex: number
  token: string
  identity: string
}

export interface EmojiCompletion {
  newText: string
  newCursorPosition: number
}

const MAX_EMOJI_MATCHES = 8
const bundledCandidates = bundledEmojis.map(({ id, shortcode }) => ({ id, name: id, native: shortcode }))
const addedStandardCandidates = Object.entries(standardEmojiAdditions.emojis).map(
  ([id, { name, skins }]) => ({ id, name, native: skins[0] }),
)
const addedStandardById = new Map(addedStandardCandidates.map(candidate => [candidate.id, candidate]))
/**
 * A single character after the colon is an emoticon (`:D`, `:p`, `:3`), not a
 * shortcode prefix. Matching those would open completion on almost every one and
 * let it swallow the Enter meant to send the message, so require two characters.
 */
const MIN_EMOJI_QUERY_LENGTH = 2

export function normalizeEmojiSearchText(value: string): string {
  return value.normalize('NFKC').toLowerCase()
}

/** A database entry flattened to just what matching and rendering need. */
export interface EmojiCandidate {
  id: string
  name: string
  native: string
  keywords?: string[]
}

/** Every emoji matching `query`, plus the query they were matched against. */
export interface EmojiCandidatePool {
  /** Normalized, so it can be compared against the next normalized query. */
  query: string
  candidates: EmojiCandidate[]
}

const SHORTCODE_QUERY_CHAR = /^[\p{L}\p{M}\p{N}_+\-[\]]$/u

/** Pure: find the emoji shortcode token immediately before the caret. */
export function matchEmojiAutocompleteTrigger(
  text: string,
  cursorPosition: number,
): EmojiAutocompleteTrigger | null {
  const beforeCursor = text.slice(0, cursorPosition)
  if (!beforeCursor) return null

  // A trailing colon terminates the shortcode — it is punctuation, not query
  // text — so `:+1:` searches for "+1" the same way `:+1` does.
  const closed = beforeCursor.endsWith(':')
  const scanEnd = closed ? beforeCursor.length - 2 : beforeCursor.length - 1
  if (scanEnd < 0) return null

  let colonIndex = -1
  for (let index = scanEnd; index >= 0; index--) {
    const ch = beforeCursor[index]
    if (ch === ':') {
      // Respect backslash escapes like `\:s74:` (matches bundledEmojiTextMatches).
      if (index > 0 && beforeCursor[index - 1] === '\\') return null
      colonIndex = index
      break
    }
    if (!SHORTCODE_QUERY_CHAR.test(ch)) break
  }

  if (colonIndex === -1) return null

  const token = beforeCursor.slice(colonIndex + 1)
  if (/\s/.test(token)) return null

  const query = closed ? token.slice(0, -1) : token
  // The two-character floor only guards the open form, where `:D` and `:p` are
  // emoticons rather than shortcode prefixes. Nobody types `:v:` as a smiley.
  if (query.length < (closed ? 1 : MIN_EMOJI_QUERY_LENGTH)) return null

  // Avoid triggering the autocomplete popup on timestamps like `12:30` or
  // `23:59` while still allowing closed shortcodes like `123:100:` or
  // alphanumeric shortcodes like `123:herb` / `123:s74`.
  if (!closed && colonIndex > 0 && /\d/.test(beforeCursor[colonIndex - 1]) && /^\d+$/.test(query)) {
    return null
  }

  return {
    query: normalizeEmojiSearchText(query),
    closed,
    triggerIndex: colonIndex,
    token,
    identity: JSON.stringify([colonIndex, token]),
  }
}

type EmojiAutocompleteDataModule = { default: EmojiAutocompleteData }
type EmojiAutocompleteDataLoader = () => Promise<EmojiAutocompleteDataModule>

/** Load emoji data without leaking import failures into the composer or console. */
export async function loadEmojiAutocompleteData(
  loader: EmojiAutocompleteDataLoader = () => import('@emoji-mart/data'),
): Promise<EmojiAutocompleteData | null> {
  try {
    const module = await loader()
    return module.default
  } catch {
    return null
  }
}

/** Keep asynchronous data loading independent from trigger parsing and result matching. */
function useEmojiAutocompleteData(enabled: boolean): EmojiAutocompleteData | null {
  const [emojiData, setEmojiData] = useState<EmojiAutocompleteData | null>(null)

  useEffect(() => {
    if (!enabled || emojiData) return

    let cancelled = false
    void loadEmojiAutocompleteData().then((data) => {
      if (!cancelled && data) setEmojiData(data)
    })

    return () => {
      cancelled = true
    }
  }, [enabled, emojiData])

  return emojiData
}

/** Length of the shortest keyword the query is a prefix of, or null when none match. */
function shortestKeywordPrefixLength(
  keywords: string[] | undefined,
  normalizedQuery: string,
): number | null {
  let shortest: number | null = null

  for (const keyword of keywords ?? []) {
    const normalized = normalizeEmojiSearchText(keyword)
    if (!normalized.startsWith(normalizedQuery)) continue
    if (shortest === null || normalized.length < shortest) shortest = normalized.length
  }

  return shortest
}

/**
 * Score one candidate against an already-normalized query, or null if it does not match.
 * Exact shortcode matches come first, followed by shortcode prefixes, keyword prefixes,
 * and name matches. Within a tier the query covering more of the matched text wins, so
 * "thumbs" prefers `thumbsup` over `thumbsdown` and "hea" prefers `heart` over
 * `heart_decoration`, rather than falling back to how the shortcodes happen to sort.
 */
function scoreEmojiCandidate(
  candidate: EmojiCandidate,
  normalizedQuery: string,
): { rank: number; matchLength: number } | null {
  const normalizedId = normalizeEmojiSearchText(candidate.id)

  if (normalizedId === normalizedQuery) return { rank: 0, matchLength: normalizedId.length }
  if (normalizedId.startsWith(normalizedQuery)) return { rank: 1, matchLength: normalizedId.length }

  const keywordLength = shortestKeywordPrefixLength(candidate.keywords, normalizedQuery)
  if (keywordLength !== null) return { rank: 2, matchLength: keywordLength }

  const normalizedName = normalizeEmojiSearchText(candidate.name)
  if (normalizedName.includes(normalizedQuery)) return { rank: 3, matchLength: normalizedName.length }

  return null
}

/**
 * Every emoji matching `query`, narrowed from `previous` when possible.
 *
 * Each predicate is monotonic over query prefixes — anything matching `heart`
 * also matches `hea` — so extending a query can only ever shrink the match set,
 * and the next set can be filtered from the previous one instead of rescanning
 * all ~1900 emojis. The guard compares *normalized* queries because NFKC
 * composition is not prefix-preserving: normalized `café` does not start with
 * normalized `cafe`, so there the set grows and only a full scan is correct.
 *
 * The pool deliberately holds every match rather than the visible top eight: a
 * candidate ranked below the cut for a short query can rank first once the query
 * grows, so narrowing a limited set would lose it.
 */
export function emojiCandidatePool(
  data: EmojiAutocompleteData,
  query: string,
  previous?: EmojiCandidatePool,
): EmojiCandidatePool {
  const normalizedQuery = normalizeEmojiSearchText(query)
  const canNarrow =
    previous !== undefined &&
    previous.query.length > 0 &&
    normalizedQuery.startsWith(previous.query)

  if (canNarrow) {
    return {
      query: normalizedQuery,
      candidates: previous.candidates.filter(
        (candidate) => scoreEmojiCandidate(candidate, normalizedQuery) !== null
      ),
    }
  }

  const emojis = data.emojis
  if (!normalizedQuery || !emojis) return { query: normalizedQuery, candidates: [] }

  const candidates: EmojiCandidate[] = []
  for (const [id, emoji] of Object.entries(emojis)) {
    const native = emoji.skins?.[0]?.native
    if (!native) continue

    const candidate: EmojiCandidate = { id, name: emoji.name, native, keywords: emoji.keywords }
    if (scoreEmojiCandidate(candidate, normalizedQuery) !== null) candidates.push(candidate)
  }

  return { query: normalizedQuery, candidates }
}

/**
 * Order a pool's candidates: exact shortcode match stays #1, then recently used
 * emojis in most-recently-used order, then unused candidates by match tier,
 * match length, and lexicographical id. The caller applies any display limit.
 */
export function rankEmojiCandidates(
  candidates: EmojiCandidate[],
  query: string,
  recentIds?: readonly string[],
): EmojiMatch[] {
  const normalizedQuery = normalizeEmojiSearchText(query)
  const recentOrder = new Map<string, number>()
  if (recentIds) {
    for (let i = 0; i < recentIds.length; i++) {
      const key = normalizeEmojiSearchText(recentIds[i])
      if (!recentOrder.has(key)) recentOrder.set(key, i)
    }
  }

  return candidates
    .map((candidate) => ({
      candidate,
      score: scoreEmojiCandidate(candidate, normalizedQuery),
      recentRank: recentOrder.get(normalizeEmojiSearchText(candidate.id)) ?? Number.POSITIVE_INFINITY,
    }))
    .filter((entry): entry is { candidate: EmojiCandidate; score: { rank: number; matchLength: number }; recentRank: number } =>
      entry.score !== null
    )
    .sort((a, b) => {
      const aExact = a.score.rank === 0 ? 0 : 1
      const bExact = b.score.rank === 0 ? 0 : 1
      if (aExact !== bExact) return aExact - bExact
      if (a.recentRank !== b.recentRank) return a.recentRank - b.recentRank
      return (
        a.score.rank - b.score.rank ||
        a.score.matchLength - b.score.matchLength ||
        a.candidate.id.localeCompare(b.candidate.id)
      )
    })
    .map(({ candidate }) => ({ id: candidate.id, name: candidate.name, native: candidate.native }))
}

/**
 * Match and rank emoji suggestions independently of the source data's insertion order.
 * The result limit is applied only after all candidates are ranked.
 */
export function matchEmojiAutocomplete(
  data: EmojiAutocompleteData,
  query: string,
  limit = MAX_EMOJI_MATCHES,
  recentIds?: readonly string[],
): EmojiMatch[] {
  if (limit <= 0) return []

  return rankEmojiCandidates(emojiCandidatePool(data, query).candidates, query, recentIds).slice(0, limit)
}

/** The emoji whose shortcode is exactly `query`, used to resolve a closed `:name:`. */
export function findExactEmojiShortcode(
  data: EmojiAutocompleteData,
  query: string,
): EmojiMatch | null {
  const normalizedQuery = normalizeEmojiSearchText(query)
  if (!normalizedQuery || !data.emojis) return null

  const direct = data.emojis[normalizedQuery]
  if (direct?.skins?.[0]?.native) {
    return { id: normalizedQuery, name: direct.name, native: direct.skins[0].native }
  }

  for (const [id, emoji] of Object.entries(data.emojis)) {
    const native = emoji.skins?.[0]?.native
    if (native && normalizeEmojiSearchText(id) === normalizedQuery) {
      return { id, name: emoji.name, native }
    }
  }

  return null
}

const CLOSED_SHORTCODE_TOKEN = /(?<!\\):([a-z0-9_+-]+):/gi
const CODE_SEGMENT_SPLIT = /(```[\s\S]*?```|`[^`\n]+`)/g

/** Quick check for whether `text` may contain any closed `:shortcode:` candidate. */
export function containsClosedShortcodeCandidate(text: string): boolean {
  if (!text.includes(':')) return false
  CLOSED_SHORTCODE_TOKEN.lastIndex = 0
  return CLOSED_SHORTCODE_TOKEN.test(text)
}

/**
 * Convert closed standard `:shortcode:` tokens anywhere in `text` (without
 * requiring surrounding whitespace) into Unicode emoji, while preserving:
 * - words without colons
 * - escaped colons (`\:heart:`)
 * - bundled custom emoji shortcodes (`:s74:`)
 * - inline code spans and fenced code blocks
 */
export function resolveClosedShortcodesInText(
  text: string,
  data: EmojiAutocompleteData | null,
): string {
  if (!containsClosedShortcodeCandidate(text)) return text
  return text
    .split(CODE_SEGMENT_SPLIT)
    .map((segment, index) => {
      // Odd indices are matched code spans / fenced blocks — leave verbatim.
      if (index % 2 === 1) return segment
      return segment.replace(CLOSED_SHORTCODE_TOKEN, (full, rawId: string) => {
        const normalized = normalizeEmojiSearchText(rawId)
        if (findBundledEmoji(normalized)) return full
        const match =
          addedStandardById.get(normalized) ??
          (data ? findExactEmojiShortcode(data, normalized) : null)
        return match ? match.native : full
      })
    })
    .join('')
}

/**
 * Hook for inline emoji autocomplete in the message composer.
 *
 * Detects `:` followed by characters and queries the @emoji-mart/data
 * emoji database to return matching suggestions.
 */
export function useEmojiAutocomplete(
  text: string,
  /** `null` when the caret is unknown for the current text — no trigger is possible. */
  cursorPosition: number | null,
): {
  state: EmojiAutocompleteState
  selectMatch: (index: number) => EmojiCompletion
  completeClosedShortcode: (text: string, cursorPosition: number) => EmojiCompletion | null
  moveSelection: (direction: 'up' | 'down') => void
  dismiss: () => void
} {
  const [selectedIndex, setSelectedIndex] = useState(0)
  const [navSerial, setNavSerial] = useState(0)
  const [dismissedTriggerIdentity, setDismissedTriggerIdentity] = useState<string | null>(null)
  const [recentIds, setRecentIds] = useState<string[]>(() => loadEmojiMruIds())
  useEffect(() => subscribeEmojiMru(() => setRecentIds(loadEmojiMruIds())), [])
  const trigger = useMemo(
    () => (cursorPosition === null ? null : matchEmojiAutocompleteTrigger(text, cursorPosition)),
    [text, cursorPosition],
  )
  const triggerIdentity = trigger?.identity ?? null
  const isTriggerActive = trigger !== null && triggerIdentity !== dismissedTriggerIdentity &&
    !(trigger.closed && findBundledEmoji(trigger.query))
  const query = trigger?.query.replace(/^\[/, '') ?? ''
  const triggerIndex = trigger?.triggerIndex ?? -1
  const emojiData = useEmojiAutocompleteData(isTriggerActive)

  // Extending a query only ever shrinks the match set, so each keystroke filters
  // the previous candidates instead of rescanning the whole database. The cache is
  // a pure optimization — `emojiCandidatePool` falls back to a full scan whenever
  // the previous pool cannot cover the new query — so a stale or dropped entry can
  // only cost time, never change the result.
  const poolRef = useRef<EmojiCandidatePool | undefined>(undefined)
  const matches = useMemo((): EmojiMatch[] => {
    if (!isTriggerActive || !query) return []
    const pool = emojiData ? emojiCandidatePool(emojiData, query, poolRef.current) : undefined
    poolRef.current = pool
    const custom = /^[a-z]+\d+$/.test(query)
      ? bundledCandidates.filter(candidate => candidate.id.startsWith(query))
      : []
    return rankEmojiCandidates([...(pool?.candidates ?? []), ...addedStandardCandidates, ...custom], query, recentIds)
      .slice(0, MAX_EMOJI_MATCHES)
  }, [isTriggerActive, query, emojiData, recentIds])

  // A changed token represents a new completion interaction, even at the same position.
  useEffect(() => {
    setSelectedIndex(0)
    setDismissedTriggerIdentity((dismissedIdentity) =>
      dismissedIdentity !== null && dismissedIdentity !== triggerIdentity
        ? null
        : dismissedIdentity
    )
  }, [triggerIdentity])

  const selectMatch = (index: number): { newText: string; newCursorPosition: number } => {
    const match = matches[index]
    if (!match || cursorPosition === null) {
      return { newText: text, newCursorPosition: cursorPosition ?? text.length }
    }

    recordEmojiMru(match.id)

    // Replace :query with the emoji character
    const beforeTrigger = text.slice(0, triggerIndex)
    const afterCursor = text.slice(cursorPosition)
    const replacement = match.native
    const newText = beforeTrigger + replacement + afterCursor
    const newCursorPosition = triggerIndex + replacement.length

    return { newText, newCursorPosition }
  }

  /**
   * Resolve `:name:` the moment the closing colon lands, the way every other
   * chat client does — no menu, no extra keystroke. Takes the incoming text and
   * caret rather than reading state so the caller can apply it during the same
   * change event that produced them.
   */
  const completeClosedShortcode = (
    nextText: string,
    nextCursorPosition: number,
  ): EmojiCompletion | null => {
    const nextTrigger = matchEmojiAutocompleteTrigger(nextText, nextCursorPosition)
    if (!nextTrigger?.closed) return null

    const bundled = findBundledEmoji(nextTrigger.query)
    if (bundled) {
      recordEmojiMru(bundled.id)
      return null
    }

    const match = addedStandardById.get(nextTrigger.query) ??
      (emojiData && findExactEmojiShortcode(emojiData, nextTrigger.query))
    if (!match) return null

    recordEmojiMru(match.id)

    return {
      newText:
        nextText.slice(0, nextTrigger.triggerIndex) + match.native + nextText.slice(nextCursorPosition),
      newCursorPosition: nextTrigger.triggerIndex + match.native.length,
    }
  }

  const moveSelection = (direction: 'up' | 'down') => {
    if (matches.length === 0) return

    setNavSerial((n) => n + 1)
    setSelectedIndex((prev) => {
      if (direction === 'up') {
        return prev <= 0 ? matches.length - 1 : prev - 1
      } else {
        return prev >= matches.length - 1 ? 0 : prev + 1
      }
    })
  }

  const dismiss = () => {
    setDismissedTriggerIdentity(triggerIdentity)
    setSelectedIndex(0)
  }

  return {
    state: {
      isActive: isTriggerActive && matches.length > 0,
      query,
      triggerIndex,
      selectedIndex,
      navSerial,
      matches,
    },
    selectMatch,
    completeClosedShortcode,
    moveSelection,
    dismiss,
  }
}

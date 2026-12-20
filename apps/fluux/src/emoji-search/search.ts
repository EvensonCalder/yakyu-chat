// @scope.file app.emoji_search.search
// @hash sha256:d30e4ff8e4fd8047
// @ref default app.components.emoji.emoji_index sha256:0ee8232d867c1549
// @ref default app.emoji_search.cache_policy sha256:4b28ddd62dd0ece7
// @ref default app.i18n.languages sha256:4a07836975de2383
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Lazily loads per-locale emoji search packs and ranks localized name/keyword matches alongside English index results by relevance while keeping exact English IDs first and capping broad results.
import { getEmojiIndex, searchEmojis, type EmojiEntry, type EmojiIndex } from '@/components/emoji/emojiIndex'
import { supportedLanguages, type SupportedLanguage } from '@/i18n/languages'
import { platform } from '@/platform'
import { emojiSearchCacheName, isJsonPackResponse, readEmojiPack, type EmojiSearchPack } from './cachePolicy'

export type LocalizedEmojiSearch = (query: string) => EmojiEntry[]

const urls = import.meta.glob<string>('./packs/emoji-search-*.json', {
  eager: true, import: 'default', query: '?url&no-inline',
})
const localizedSearches = new Map<SupportedLanguage, Promise<LocalizedEmojiSearch>>()
const resultLimit = 90

export function resolveEmojiSearchLocale(locale: string | undefined): SupportedLanguage | undefined {
  return supportedLanguages.find(language => language === locale)
}

function normalize(value: string) {
  return value.toLowerCase().normalize('NFD')
    .replace(/(\p{Script=Latin})\p{M}+/gu, '$1')
    .normalize('NFC').trim().replace(/\s+/gu, ' ')
}

function boundaryTokens(value: string) {
  return value.split(/[\p{P}\s]+/u).filter(Boolean)
}

function phraseMatch(tokens: string[], query: string[]): 'whole' | 'prefix' | undefined {
  const last = query.length - 1
  let match: 'prefix' | undefined
  for (let start = 0; start + query.length <= tokens.length; start++) {
    if (!query.every((token, index) => index === last || token === tokens[start + index])) continue
    if (tokens[start + last] === query[last]) return 'whole'
    if (tokens[start + last].startsWith(query[last])) match = 'prefix'
  }
  return match
}

const frenchBirthdayOrder = ['birthday', 'gift', 'balloon', 'tada', 'confetti_ball', 'partying_face']

export function createLocalizedEmojiSearch(
  pack: EmojiSearchPack,
  index: EmojiIndex = getEmojiIndex(),
): LocalizedEmojiSearch {
  const visibleIds = new Set(index.categories.flatMap(category => category.emojis.map(emoji => emoji.id)))
  const terms = Object.entries(pack.entries).map(([id, [name, ...keywords]]) => {
    const normalizedName = normalize(name)
    const normalizedKeywords = keywords.map(normalize)
    return {
      id,
      name: normalizedName,
      keywords: normalizedKeywords,
      nameTokens: boundaryTokens(normalizedName),
      keywordTokens: normalizedKeywords.map(boundaryTokens),
    }
  })

  return query => {
    const english = searchEmojis(query, index)
    const normalized = normalize(query)
    if (!normalized) return english
    const words = normalized.split(' ')
    // Boundaries affect rank only: older substring matches must stay eligible, including unsegmented scripts.
    const queryTokens = Array.from(normalized).length > 1 ? boundaryTokens(normalized) : []
    const frenchBirthday = pack.locale === 'fr' && (normalized === 'anniversaire' || normalized === 'anniv')
    const exactNames: EmojiEntry[] = []
    const promoted = new Map<string, EmojiEntry>()
    const namePhrases: EmojiEntry[] = []
    const exactKeywords: EmojiEntry[] = []
    const bothPrefixes: EmojiEntry[] = []
    const namePrefixes: EmojiEntry[] = []
    const keywordPrefixes: EmojiEntry[] = []
    const loose: EmojiEntry[] = []
    let hasLocalMatch = false

    for (const { id, name, keywords, nameTokens, keywordTokens } of terms) {
      if (!visibleIds.has(id)) continue
      const emoji = index.byId.get(id)
      if (!emoji) continue
      const exactName = name === normalized
      const exactKeyword = keywords.includes(normalized)
      if (!exactName && !exactKeyword
        && !words.every(word => name.includes(word) || keywords.some(term => term.includes(word)))) continue

      hasLocalMatch = true
      if (exactName) exactNames.push(emoji)
      else if (frenchBirthday && frenchBirthdayOrder.includes(id)) promoted.set(id, emoji)
      else {
        const nameMatch = queryTokens.length ? phraseMatch(nameTokens, queryTokens) : undefined
        if (nameMatch === 'whole' || (exactKeyword && nameMatch === 'prefix')) namePhrases.push(emoji)
        else if (exactKeyword) exactKeywords.push(emoji)
        else {
          const keywordPrefix = queryTokens.length > 0 && keywordTokens.some(tokens => phraseMatch(tokens, queryTokens))
          if (nameMatch && keywordPrefix) bothPrefixes.push(emoji)
          else if (nameMatch) namePrefixes.push(emoji)
          else if (keywordPrefix) keywordPrefixes.push(emoji)
          else loose.push(emoji)
        }
      }
    }

    const trimmedLower = query.trim().toLowerCase()
    const exactEnglish = english.find(emoji => emoji.id === trimmedLower)
    if (!hasLocalMatch) {
      if (!exactEnglish || english[0] === exactEnglish) return english.slice(0, resultLimit)
      return [exactEnglish, ...english.filter(emoji => emoji.id !== exactEnglish.id)].slice(0, resultLimit)
    }

    const frenchPromotions = frenchBirthdayOrder.flatMap(id => promoted.get(id) ?? [])
    const ordered = [
      ...(exactEnglish ? [exactEnglish] : []),
      ...exactNames,
      ...frenchPromotions,
      ...namePhrases,
      ...exactKeywords,
      ...english,
      ...bothPrefixes,
      ...namePrefixes,
      ...keywordPrefixes,
      ...loose,
    ]
    const results = new Map<string, EmojiEntry>()
    for (const emoji of ordered) {
      results.set(emoji.id, emoji)
      if (results.size === resultLimit) break
    }
    return [...results.values()]
  }
}

async function fetchPack(url: string, locale: SupportedLanguage) {
  // The first page may open the picker before Workbox claims it.
  const initialCache = import.meta.env.PROD && platform().shell === 'web'
    && navigator.serviceWorker && !navigator.serviceWorker.controller
    ? await globalThis.caches?.open(emojiSearchCacheName).catch(() => undefined)
    : undefined
  const cached = await initialCache?.match(url).catch(() => undefined)
  const cachedPack = cached && await readEmojiPack(cached, locale)
  if (cachedPack) return cachedPack
  // Reopen against the same asset URL after a failed response without reusing the HTTP cache.
  const response = await fetch(url, { cache: 'reload' })
  const cacheable = initialCache && isJsonPackResponse(response) ? response.clone() : undefined
  const pack = await readEmojiPack(response, locale)
  if (pack && cacheable) void initialCache?.put(url, cacheable).catch(() => undefined)
  return pack
}

export async function loadLocalizedEmojiSearch(locale: SupportedLanguage | undefined): Promise<LocalizedEmojiSearch | undefined> {
  if (!locale || locale === 'en') return
  const url = urls[`./packs/emoji-search-${locale}.json`]
  if (!url) return
  const current = localizedSearches.get(locale)
  if (current) return current.catch(() => undefined)

  const pending = (async () => {
    const pack = await fetchPack(url, locale)
    if (!pack) throw new Error('Emoji search pack unavailable')
    return createLocalizedEmojiSearch(pack)
  })()
  localizedSearches.set(locale, pending)
  try {
    return await pending
  } catch {
    // Retry on a later open if this one failed, for example while offline.
    localizedSearches.delete(locale)
  }
}

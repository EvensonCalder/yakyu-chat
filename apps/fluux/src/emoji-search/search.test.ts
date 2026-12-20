// @vitest-environment node

import { readFileSync, readdirSync } from 'node:fs'
import { expect, it } from 'vitest'
import { getEmojiIndex, searchEmojis } from '@/components/emoji/emojiIndex'
import { supportedLanguages, type SupportedLanguage } from '@/i18n/languages'
import { readEmojiPack, type EmojiSearchPack } from './cachePolicy'
import { createLocalizedEmojiSearch } from './search'

const index = getEmojiIndex()
const packDirectory = new URL('./packs/', import.meta.url)
const loadPack = (locale: SupportedLanguage): EmojiSearchPack => JSON.parse(
  readFileSync(new URL(`emoji-search-${locale}.json`, packDirectory), 'utf8'),
)

// Picker localization plan: widen search without changing the English index.
it('ranks the exact French name above keyword matches without leaking into English', () => {
  const search = createLocalizedEmojiSearch(loadPack('fr'), index)
  const results = search('yeux')
  expect(results[0]?.id).toBe('eyes')
  expect(results.some(({ id }) => id === 'heart_eyes')).toBe(true)
  const english = search('eyes')
  expect(english[0]?.skins[0]).toBe('👀')
  expect(english.filter(({ id }) => id === 'eyes')).toHaveLength(1)
  expect(searchEmojis('yeux', index)).toEqual([])
})

// Approved ranking decision: a full English prefix list must not hide exact local keywords.
it('keeps exact French keywords for neck within the result cap', () => {
  const french = createLocalizedEmojiSearch(loadPack('fr'), index)
  const results = french('cou')
  expect(results).toHaveLength(90)
  expect(results.map(({ id }) => id)).toEqual(expect.arrayContaining(['giraffe_face', 'scarf']))
  expect(new Set(results.map(({ id }) => id)).size).toBe(90)
})

// Approved French ordering: six birthday matches lead, without removing broader anniversaries.
it.each(['anniversaire', '  ANNIV  '])('puts birthday emoji first for French %s and keeps all 18 matches', query => {
  const french = createLocalizedEmojiSearch(loadPack('fr'), index)
  const ids = french(query).map(({ id }) => id)
  expect(ids.slice(0, 6)).toEqual(['birthday', 'gift', 'balloon', 'tada', 'confetti_ball', 'partying_face'])
  expect(ids).toHaveLength(18)
  expect(new Set(ids.slice(6))).toEqual(new Set([
    'gift_heart', 'revolving_hearts', 'two_hearts', 'couplekiss', 'woman-kiss-man', 'man-kiss-man',
    'woman-kiss-woman', 'couple_with_heart', 'woman-heart-man', 'man-heart-man', 'woman-heart-woman', 'bouquet',
  ]))
  expect(searchEmojis(query.trim().toLowerCase(), index)).toEqual([])
  expect(french('anniversaire de')[0]?.id).not.toBe('birthday')
})

// Locale baseline: a name prefix, a partial phrase and unsegmented text can all move cake up.
it.each([
  ['de', 'Geburtstag'],
  ['pt', 'aniv'],
  ['ar', 'عيد مي'],
  ['zh-CN', '生日'],
] as const)('finds birthday cake first in %s for %s', (locale, query) => {
  const search = createLocalizedEmojiSearch(loadPack(locale), index)
  expect(search(query)[0]?.id).toBe('birthday')
})

// Approved ranking safeguards: do not boost single-code-point matches or displace an exact English ID.
it('preserves the catalog order of tied Chinese single-character matches', () => {
  const search = createLocalizedEmojiSearch(loadPack('zh-CN'), index)
  const results = search('生')
  expect(results.slice(0, 6).map(({ id }) => id)).toEqual([
    'mask', 'face_with_thermometer', 'face_vomiting', 'sneezing_face', 'partying_face', 'face_holding_back_tears',
  ])
})

it('ranks the exact English train ID ahead of the French name of a different emoji', () => {
  const search = createLocalizedEmojiSearch(loadPack('fr'), index)
  const results = search('train')
  expect(results.slice(0, 2).map(({ id }) => id)).toEqual(['train', 'train2'])
})

it('folds Latin accents but retains Arabic combining marks', () => {
  const french = createLocalizedEmojiSearch(loadPack('fr'), index)
  expect(french('visage stupefait')[0]?.id).toBe('astonished')
  const arabic = createLocalizedEmojiSearch(loadPack('ar'), index)
  expect(arabic('وجه يقبّل')[0]?.id).toBe('kissing')
  expect(arabic('وجه يقبل').some(({ id }) => id === 'kissing')).toBe(false)
})

it('caps broad results and still finds an English ID missing from the local data', () => {
  const maltese = loadPack('mt')
  expect(maltese.entries).not.toHaveProperty('melting_face')
  expect(createLocalizedEmojiSearch(maltese, index)('melting_face')[0]?.id).toBe('melting_face')
  expect(createLocalizedEmojiSearch(loadPack('fr'), index)('visage')).toHaveLength(90)
})

it('accepts a matching dictionary but rejects a wrong locale and a truncated response', async () => {
  const french = JSON.stringify(loadPack('fr'))
  expect((await readEmojiPack(new Response(french), 'fr'))?.entries.eyes[0]).toBe('yeux')
  expect(await readEmojiPack(new Response(french), 'ar')).toBeUndefined()
  expect(await readEmojiPack(new Response(french.slice(0, -1)), 'fr')).toBeUndefined()
})

it('ships one pack per supported non-English locale with canonical IDs and real derived sequences', () => {
  const locales = supportedLanguages.filter(locale => locale !== 'en')
  expect(readdirSync(packDirectory).sort()).toEqual(locales.map(locale => `emoji-search-${locale}.json`).sort())
  for (const locale of locales) {
    const pack = loadPack(locale)
    expect(pack.locale).toBe(locale)
    expect(Object.keys(pack.entries).every(id => index.byId.has(id)), locale).toBe(true)
  }
  const french = loadPack('fr').entries
  expect(french.fr[0]).toBe('drapeau\u202f: France')
  expect(french['female-technologist'][0]).toBe('informaticienne')
  expect(loadPack('nb').entries.eyes[0]).toBe('øyne')
  expect(loadPack('zh-CN').entries.eyes[0]).toBe('双眼')
})

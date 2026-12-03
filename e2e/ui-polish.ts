import { readFileSync } from 'node:fs'
import { expect, test, type Locator, type Page } from '@playwright/test'
import type { chatStore, roomStore } from '@fluux/sdk'
import { bootDemo } from './harness/demoBoot'
import { syncEngineGeometry } from './harness/compositorSync'
import { activateChat, navigateToStressRoom } from './harness/scrollHarness'
import { setInteractionTyping, setupInteraction } from './harness/messageInteraction'
import { ROOM_JID } from '../apps/fluux/src/demo/constants'

const locales = Object.fromEntries(['en', 'fr', 'zh-CN'].map(lang => [lang,
  JSON.parse(readFileSync(new URL(`../apps/fluux/src/i18n/locales/${lang}.json`, import.meta.url), 'utf8')),
]))
const previewCopy = { en: 'Message previews appear here.', fr: 'L’aperçu des messages s’affiche ici.' }

test.use({ reducedMotion: 'reduce' })

async function boot(page: Page, lang: string, mode: string) {
  await page.addInitScript(lang => localStorage.setItem('i18nextLng', lang), lang)
  await bootDemo(page, '/demo.html?tutorial=false')
  await page.evaluate(mode => {
    const w = window as any
    w.__demoClient.stopAnimation()
    w.__settingsStore.getState().setThemeMode(mode)
  }, mode)
}

async function capture(page: Page, name: string) {
  if (process.env.FLUUX_UI_POLISH_PROOF) {
    await page.screenshot({ path: test.info().outputPath(name + '.png') })
  }
}

test('Chinese picker labels and shared emoji artwork in app text and composers', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 900 })
  await boot(page, 'zh-CN', 'dark')
  const conversation = 'emma@fluux.chat'
  const name = 'Emoji 👩‍💻'
  const preview = 'Preview 🇹🇼'
  const draft = '中文 123 # * 😀 👍🏽 👩‍💻 🇹🇼 ❤️ 1️⃣ *️⃣ #️⃣ 👨‍👩‍👧‍👦'
  const font = /Yakyu Emoji/
  await activateChat(page, conversation)
  await page.evaluate(({ conversation, name, preview }) => {
    const store = (window as Window & { __chatStore?: typeof chatStore }).__chatStore
    if (!store) throw new Error('Missing demo chat store')
    const state = store.getState()
    const conversations = new Map(state.conversations)
    const original = conversations.get(conversation)
    if (!original?.lastMessage) throw new Error('Missing chat preview fixture')
    state.setDraft(conversation, '')
    conversations.set(conversation, {
      ...original, name, lastMessage: { ...original.lastMessage, body: preview },
    })
    store.setState({ conversations })
  }, { conversation, name, preview })
  const chatRow = page.locator(`[data-conv-id="${conversation}"]`)
  await expect(chatRow.getByText(name, { exact: true })).toHaveCSS('font-family', font)
  await expect(chatRow.getByText(preview, { exact: true })).toHaveCSS('font-family', font)

  const chatInput = page.locator('textarea.message-input')
  await chatInput.fill(draft)
  await expect(chatInput).toHaveValue(draft)
  await expect(chatInput).toHaveCSS('font-family', font)
  const paint = await chatInput.evaluate(async (element, glyphs) => {
    const family = getComputedStyle(element).fontFamily
    const faces = await document.fonts.load('32px "Yakyu Emoji"', glyphs.join(''))
    await document.fonts.ready
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 48
    const context = canvas.getContext('2d')!
    const pixels = (text: string, stack: string) => {
      context.clearRect(0, 0, 48, 48)
      context.font = '32px ' + stack
      context.fillText(text, 2, 34)
      return context.getImageData(0, 0, 48, 48).data
    }
    return {
      loaded: faces.length > 0 && faces.every(face => face.status === 'loaded'),
      glyphs: glyphs.map(glyph => {
        const bundled = pixels(glyph, '"Yakyu Emoji"')
        const actual = pixels(glyph, family)
        return {
          glyph,
          paintedInColor: bundled.some((channel, index) => index % 4 === 0 && bundled[index + 3] > 0 && channel !== bundled[index + 1]),
          sameAsBundled: actual.every((channel, index) => channel === bundled[index]),
        }
      }),
    }
  }, ['😀', '👍🏽', '👩‍💻', '🇹🇼', '❤️', '1️⃣', '*️⃣', '#️⃣', '👨‍👩‍👧‍👦'])
  expect(paint.loaded).toBe(true)
  for (const glyph of paint.glyphs) {
    expect(glyph.paintedInColor, glyph.glyph).toBe(true)
    expect(glyph.sameAsBundled, glyph.glyph).toBe(true)
  }

  await page.locator('[class~="[grid-area:emoji]"] > button').click()
  const search = page.locator('em-emoji-picker').getByRole('searchbox', { name: locales['zh-CN'].sidebar.search })
  await expect(search).toHaveAttribute('placeholder', locales['zh-CN'].sidebar.search)
  await search.press('Escape')
  await expect(page.locator('em-emoji-picker')).toHaveCount(0)

  await navigateToStressRoom(page, false, ROOM_JID)
  await page.evaluate(({ jid, name }) => {
    const store = (window as Window & { __roomStore?: typeof roomStore }).__roomStore
    if (!store) throw new Error('Missing demo room store')
    store.getState().updateRoom(jid, { name })
  }, { jid: ROOM_JID, name })
  const roomRow = page.locator(`[data-room-jid="${ROOM_JID}"]`)
  await expect(roomRow.getByText(name, { exact: true })).toHaveCSS('font-family', font)
  const roomInput = page.locator('.message-input[contenteditable]')
  await roomInput.fill(draft)
  await expect(roomInput).toHaveText(draft)
  await expect(roomInput).toHaveCSS('font-family', font)
})

test('OpenPGP verification digits stay visible without the system monospace font', async ({ page }) => {
  await boot(page, 'en', 'dark')
  await activateChat(page, 'ava@fluux.chat')
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'paper')
  await page.locator('main header').getByRole('button', { name: /^Encrypted to / }).click()
  await page.getByRole('button', { name: /^View .+ verified OpenPGP key$/ }).click()

  const code = page.locator('[data-modal="true"] code').filter({ hasText: /^\d{4}$/ })
  await expect(code).toBeVisible()
  const painted = await code.evaluate(async element => {
    const style = getComputedStyle(element)
    const family = style.fontFamily.replace(/^["']?SF Mono["']?,\s*/, '')
    const font = `${style.fontWeight} 32px ${family}`
    await document.fonts.load(font, '0123456789')
    const canvas = document.createElement('canvas')
    canvas.width = canvas.height = 48
    const context = canvas.getContext('2d')!
    context.font = font
    return Array.from('0123456789', digit => {
      context.clearRect(0, 0, 48, 48)
      context.fillText(digit, 2, 34)
      return context.getImageData(0, 0, 48, 48).data.some((channel, index) => index % 4 === 3 && channel > 0)
    })
  })
  expect(painted).toEqual(Array(10).fill(true))
})

test('Full motion in Accessibility Settings overrides system reduced motion for the composer drawer', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 800 })
  await boot(page, 'en', 'dark')
  const root = page.locator('html')
  const conversation = 'ava@fluux.chat'
  await expect(root).toHaveAttribute('data-motion', 'reduced')

  await activateChat(page, conversation)
  const editor = page.locator('textarea.message-input')
  const drawer = page.locator('.composer-drawer-item').first()
  await editor.focus()
  await expect(drawer).toHaveCSS('transition-property', 'none')

  await page.evaluate(() => { location.hash = '#/settings/accessibility' })
  const motion = page.getByRole('group', { name: 'Motion', exact: true })
  await motion.getByRole('button', { name: 'Full', exact: true }).click()
  await expect(root).toHaveAttribute('data-motion', 'full')
  expect(await page.evaluate(() => matchMedia('(prefers-reduced-motion: reduce)').matches)).toBe(true)

  await activateChat(page, conversation)
  await editor.focus()
  await expect(drawer).toHaveCSS('transition-property', 'max-height, opacity')
  await expect(drawer).toHaveCSS('transition-duration', '0.16s, 0.16s')
})

test('typing dots animate without changing layout and respect motion settings', async ({ page }) => {
  await setupInteraction(page, 'chat')
  await setInteractionTyping(page, 'chat', 'one')
  const band = page.locator('[data-typing-band]')
  const dots = band.locator('.typing-dot')
  await expect(dots).toHaveCount(3)
  await expect(dots.first()).toHaveCSS('animation-name', 'none')
  await page.evaluate(() => {
    (window as any).__settingsStore.getState().setMotionPreference('full')
  })
  await expect(dots.first()).toHaveCSS('animation-name', 'typing-dot-bounce')
  const { delays, properties, heights } = await dots.evaluateAll(async elements => {
    const animations = elements.map(element => element.getAnimations())
    const delays = elements.map(element => getComputedStyle(element).animationDelay)
    const properties = animations.map(elementAnimations => elementAnimations.map(animation =>
      [...new Set((animation.effect as KeyframeEffect).getKeyframes().flatMap(frame =>
        Object.keys(frame).filter(key => ['transform', 'opacity', 'backgroundColor'].includes(key)),
      ))].sort(),
    ))
    const band = elements[0].closest('[data-typing-band]')!
    const heights = []
    for (let frame = 0; frame < 8; frame++) {
      await new Promise(requestAnimationFrame)
      heights.push(band.getBoundingClientRect().height)
    }
    return { delays, properties, heights }
  })
  expect(new Set(delays).size).toBe(3)
  expect(properties).toEqual(Array(3).fill([['opacity', 'transform']]))
  expect(new Set(heights).size).toBe(1)
  await page.locator('html').evaluate(root => root.setAttribute('data-window-inactive', ''))
  await expect(dots.first()).toHaveCSS('animation-play-state', 'paused')
  await page.locator('html').evaluate(root => root.removeAttribute('data-window-inactive'))
  await expect(dots.first()).toHaveCSS('animation-play-state', 'running')
})

test('bundled emoji shortcodes in the picker, composer, and sent message', async ({ page }) => {
  await boot(page, 'en', 'dark')
  await activateChat(page, 'ava@fluux.chat')
  const editor = page.locator('textarea.message-input')
  await editor.fill(':s74')
  const suggestion = page.getByRole('option').filter({ hasText: ':s74:' }).first()
  await expect(suggestion).toBeVisible()
  await expect(suggestion).toHaveAccessibleName(':s74:')
  const sizeInEm = (glyph: Locator) => glyph.evaluate(element => {
    const fontSize = parseFloat(getComputedStyle(element).fontSize)
    const { width, height } = element.getBoundingClientRect()
    return [width / fontSize, height / fontSize]
  })
  const [suggestionSize] = await sizeInEm(suggestion.locator('[data-bundled-emoji]'))
  expect(suggestionSize).toBeCloseTo(1.15, 2)
  await editor.press('Tab')
  await expect(editor).toHaveValue(':s74:')

  await editor.fill('')
  await page.locator('[class~="[grid-area:emoji]"] > button').click()
  const picker = page.locator('em-emoji-picker')
  await picker.getByRole('tab', { name: 'Custom Emoji' }).click()
  await expect(picker.getByRole('status')).toHaveText('1 / 7')
  await picker.getByRole('button', { name: 'Next', exact: true }).click()
  await expect(picker.getByRole('status')).toHaveText('2 / 7')
  await picker.getByRole('searchbox').fill(':[s74]:')
  const choice = picker.getByRole('button', { name: ':s74:', exact: true })
  await expect(choice).toHaveClass(/emoji-grid-btn--sprite/)
  await choice.click()
  await expect(editor).toHaveValue(':s74:')

  const source = '你好:s74: :[s74]: :a1135: 👍 `:s74:` :s99999:'
  await editor.fill(source)
  await editor.press('Enter')
  const message = page.locator('[data-msg-text]').filter({ hasText: '你好' })
  const glyphs = message.locator('[data-bundled-emoji="s74"]')
  await expect(glyphs).toHaveCount(2)
  await expect(glyphs.first()).toHaveText(':s74:')
  await expect(glyphs.last()).toHaveText(':[s74]:')
  await expect(message.locator('code')).toHaveText(':s74:')
  await expect(message).toContainText(':s99999:')
  await expect(glyphs.locator('img')).toHaveCount(0)
  const [mixedWidth, mixedHeight] = await sizeInEm(glyphs.first())
  expect(mixedWidth).toBeCloseTo(2.25, 2)
  expect(mixedHeight).toBeCloseTo(2.25, 2)
  const otherGlyphs = message.locator('.emoji-glyph:not([data-bundled-emoji^="s"])')
  await expect(otherGlyphs).toHaveCount(2)
  for (const other of await otherGlyphs.all()) {
    const [width, height] = await sizeInEm(other)
    expect(width).toBeCloseTo(1.15, 2)
    expect(height).toBeCloseTo(1.15, 2)
  }

  await editor.fill(':s670:')
  await editor.press('Enter')
  const solo = page.locator('[data-msg-text] [data-bundled-emoji="s670"]')
  await expect(solo).toBeVisible()
  const [soloWidth, soloHeight] = await sizeInEm(solo)
  expect(soloWidth).toBeCloseTo(2.25, 2)
  expect(soloHeight).toBeCloseTo(2.25, 2)

  await page.bringToFront()
  await page.evaluate(() => {
    (window as any).__settingsStore.getState().setMotionPreference('full')
  })
  await expect(glyphs.locator('img[data-emoji-animation-ready]')).toHaveCount(2)
  expect(await sizeInEm(glyphs.first())).toEqual([mixedWidth, mixedHeight])
})

test('Emoji 17 distorted face uses the same local artwork from picker to message', async ({ page }) => {
  await boot(page, 'en', 'dark')
  await activateChat(page, 'ava@fluux.chat')
  const editor = page.locator('textarea.message-input')
  await editor.fill(':distorted_face:')
  await expect(editor).toHaveValue('🫪')

  await editor.fill(':distorted_f')
  const suggestion = page.getByRole('option').filter({ hasText: ':distorted_face:' })
  await expect(suggestion).toHaveAccessibleName(':distorted_face: distorted face')
  await expect(suggestion.locator('[data-emoji-artwork]')).toHaveText('🫪')
  await editor.press('Tab')
  await expect(editor).toHaveValue('🫪')
  await editor.fill('')
  await page.locator('[class~="[grid-area:emoji]"] > button').click()

  const picker = page.locator('em-emoji-picker')
  await picker.getByRole('searchbox').fill(':distorted_face:')
  const choice = picker.getByRole('button', { name: '🫪', exact: true })
  await expect(choice).toHaveClass(/emoji-grid-btn--sprite/)
  await choice.click()
  await expect(editor).toHaveValue('🫪')
  await editor.press('Enter')
  await expect(page.locator('[data-msg-text] [data-emoji-artwork]').filter({ hasText: '🫪' })).toBeVisible()
})

async function isSearchFixtureIndexed(page: Page, hit: { conversationId: string; messageId: string; body: string }) {
  return page.evaluate(async ({ conversationId, messageId, body }) => {
    const name = 'fluux-search-index'
    if (!(await indexedDB.databases()).some(database => database.name === name)) return false
    const db = await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDB.open(name)
      request.onsuccess = () => resolve(request.result)
      request.onerror = () => reject(request.error)
    })
    try {
      if (!db.objectStoreNames.contains('search-docs')) return false
      const documents = await new Promise<Array<{ messageId: string; body: string }>>((resolve, reject) => {
        const request = db.transaction('search-docs').objectStore('search-docs').index('conversationId').getAll(conversationId)
        request.onsuccess = () => resolve(request.result)
        request.onerror = () => reject(request.error)
      })
      return documents.some(document => document.messageId === messageId && document.body === body)
    } finally {
      db.close()
    }
  }, hit)
}

async function findGeometry(input: Locator, singleRow = false) {
  await expect(input).toBeFocused()
  await syncEngineGeometry(input.page())
  await expect.poll(() => input.evaluate(el => {
    const notices = document.querySelector('[data-toast-stack]')
    return !notices || notices.getBoundingClientRect().top >= el.closest('[data-find-on-page-bar]')!.getBoundingClientRect().bottom
  }), 'notices are laid out below the Find bar').toBe(true)
  expect(await input.evaluate((el, singleRow) => {
    const container = el.closest('[data-find-on-page-bar]')!
    const bar = container.getBoundingClientRect()
    const pane = container.parentElement!.parentElement!.getBoundingClientRect()
    const field = el.getBoundingClientRect()
    const style = getComputedStyle(el)
    const ring = parseFloat(style.outlineWidth) + parseFloat(style.outlineOffset)
    const font = parseFloat(getComputedStyle(document.documentElement).fontSize)
    const uncovered = (target: Element) => {
      const rect = target.getBoundingClientRect()
      return [0.25, 0.5, 0.75].every(fraction => target.contains(
        document.elementFromPoint(rect.left + rect.width * fraction, rect.top + rect.height / 2),
      ))
    }
    return uncovered(el) && style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0 &&
      field.width >= 4 * font && field.left - ring >= pane.left && field.right + ring <= pane.right &&
      field.top - ring >= bar.top && field.bottom + ring <= bar.bottom &&
      bar.left >= pane.left && bar.right <= pane.right &&
      Array.from(container.querySelectorAll('button, span')).every(control => {
        const rect = control.getBoundingClientRect()
        return uncovered(control) && rect.left >= bar.left && rect.right <= bar.right && rect.top >= bar.top && rect.bottom <= bar.bottom &&
          control.scrollWidth <= control.clientWidth && control.scrollHeight <= control.clientHeight &&
          (!singleRow || Math.abs((rect.top + rect.bottom) / 2 - (field.top + field.bottom) / 2) <= 1)
      })
  }, singleRow)).toBe(true)
}

async function fullDescription(description: Locator) {
  await expect.poll(() => description.evaluate(el => {
    const style = getComputedStyle(el)
    const rect = el.getBoundingClientRect()
    const header = el.parentElement!.parentElement!.getBoundingClientRect()
    return style.whiteSpace !== 'nowrap' && el.scrollHeight <= el.clientHeight &&
      el.scrollWidth <= el.clientWidth && rect.bottom <= header.bottom && rect.top >= header.top
  })).toBe(true)
}

for (const lang of ['en', 'fr'] as const) {
  for (const mode of ['light', 'dark']) {
    const words = locales[lang]
    test(`${lang} ${mode}: Find fits and preserves keyboard navigation`, async ({ page }) => {
      await page.setViewportSize({ width: 375, height: 812 })
      await boot(page, lang, mode)
      for (const caller of ['chat', 'room']) {
        if (caller === 'chat') await activateChat(page, 'emma@fluux.chat')
        else await navigateToStressRoom(page, false, ROOM_JID)
        await page.keyboard.press('Control+f')
        const bar = page.locator('[data-find-on-page-bar]')
        const input = bar.locator('input')
        await expect(input).toBeFocused()
        await expect(input).not.toHaveCSS('outline-style', 'none')
        await expect(input).toHaveAttribute('placeholder', words.shortcuts.findInConversation)
        await expect(bar.getByTitle(`${words.shortcuts.previousMatch} (Shift+Enter)`)).toBeVisible()
        await expect(bar.getByTitle(`${words.shortcuts.nextMatch} (Enter)`)).toBeVisible()
        await expect(bar.getByTitle(`${words.common.close} (Esc)`)).toBeVisible()
        for (const width of [320, 375, 1280]) {
          await page.setViewportSize({ width, height: 812 })
          for (const query of ['', 'the', 'quartzbadger']) {
            await input.fill(query)
            if (query === 'quartzbadger') {
              await expect(bar.getByText(words.search.noResults, { exact: true })).toBeVisible()
              await expect(bar.getByTitle(`${words.shortcuts.nextMatch} (Enter)`)).toBeDisabled()
            }
            if (query === 'the') await expect(bar.locator('span')).toHaveText(/\d+\/\d+/)
            await findGeometry(input, width >= 375)
            if (query === 'quartzbadger') {
              if (width >= 375) {
                expect(await bar.locator('span').evaluate(el => el.clientHeight)).toBe(
                  await bar.locator('span').evaluate(el => parseFloat(getComputedStyle(el).lineHeight)),
                )
              }
              await capture(page, `find-${caller}-${lang}-${mode}-${width}`)
            }
          }
        }
        await page.setViewportSize({ width: 320, height: 812 })
        const baseFont = await page.locator('html').evaluate(el => parseFloat(getComputedStyle(el).fontSize))
        await page.evaluate(() => (window as any).__settingsStore.getState().setFontSize(150))
        await expect(page.locator('html')).toHaveCSS('font-size', `${baseFont * 1.5}px`)
        // The demo's own notice can expire before the bar grows; this one stays to be moved.
        const noticeId = await page.evaluate(() => (window as any).__toastStore.getState().addToast('info', 'Pinned notice', 0))
        const notice = page.locator('[data-toast-stack]').getByText('Pinned notice')
        await expect(notice).toBeVisible()
        for (const query of ['', 'the', 'quartzbadger']) {
          await input.fill(query)
          if (query === 'quartzbadger') await expect(bar.locator('span')).toHaveText(words.search.noResults)
          if (query === 'the') await expect(bar.locator('span')).toHaveText(/\d+\/\d+/)
          await findGeometry(input)
          const barBox = (await bar.boundingBox())!
          expect((await notice.boundingBox())!.y).toBeGreaterThanOrEqual(barBox.y + barBox.height)
          await capture(page, `find-${caller}-${lang}-${mode}-320-large-${query || 'empty'}`)
        }
        await page.evaluate(id => (window as any).__toastStore.getState().removeToast(id), noticeId)
        await input.fill('the')
        let matchCount = 0
        await expect.poll(async () => {
          const [current, total] = (await bar.locator('span').innerText()).split('/').map(Number)
          if (total <= 1 || current !== total) return false
          matchCount = total
          return true
        }).toBe(true)
        await input.press('Enter')
        await expect(bar.locator('span')).toHaveText(`1/${matchCount}`)
        await input.press('Shift+Enter')
        await expect(bar.locator('span')).toHaveText(`${matchCount}/${matchCount}`)
        await input.press('Escape')
        await expect(bar).toHaveCount(0)
        await page.evaluate(() => (window as any).__settingsStore.getState().setFontSize(100))
        await expect(page.locator('html')).toHaveCSS('font-size', `${baseFont}px`)
      }
    })

    test(`${lang} ${mode}: Find fits beside docked Members and a wide sidebar`, async ({ page }) => {
      await page.setViewportSize({ width: 1024, height: 812 })
      await boot(page, lang, mode)
      await navigateToStressRoom(page, false, ROOM_JID)
      await page.getByRole('button', { name: words.rooms.showMembers, exact: true }).click()
      await expect(page.getByRole('heading', { name: words.rooms.members, exact: true })).toBeVisible()
      const sidebar = page.locator('.chrome-sidebar')
      const handle = sidebar.locator('[role="separator"][aria-orientation="vertical"]')
      const box = await handle.boundingBox()
      expect(box).not.toBeNull()
      await page.mouse.move(box!.x + box!.width / 2, box!.y + box!.height / 2)
      await page.mouse.down()
      await page.mouse.move(400, box!.y + box!.height / 2)
      await page.mouse.up()
      await expect(sidebar).toHaveCSS('width', '400px')
      const baseFont = await page.locator('html').evaluate(el => parseFloat(getComputedStyle(el).fontSize))
      await page.evaluate(() => (window as any).__settingsStore.getState().setFontSize(150))
      await expect(page.locator('html')).toHaveCSS('font-size', `${baseFont * 1.5}px`)
      await page.keyboard.press('Control+f')
      const bar = page.locator('[data-find-on-page-bar]')
      const input = bar.locator('input')
      // WebKit updates rem-based panel widths a frame after reporting the new root font size.
      await expect.poll(() => bar.evaluate(el => el.parentElement!.parentElement!.getBoundingClientRect().width)).toBe(302)
      for (const query of ['', 'the', 'quartzbadger']) {
        await input.fill(query)
        if (query === 'the') await expect(bar.locator('span')).toHaveText(/\d+\/\d+/)
        if (query === 'quartzbadger') await expect(bar.locator('span')).toHaveText(words.search.noResults)
        await findGeometry(input)
        await capture(page, `find-docked-${lang}-${mode}-${query || 'empty'}`)
      }
      await input.press('Escape')
      await expect(bar).toHaveCount(0)
    })

    test(`${lang} ${mode}: Members backdrop covers Find on tablets`, async ({ page }) => {
      await page.setViewportSize({ width: 768, height: 812 })
      await boot(page, lang, mode)
      await navigateToStressRoom(page, false, ROOM_JID)
      await page.keyboard.press('Control+f')
      const bar = page.locator('[data-find-on-page-bar]')
      const input = bar.locator('input')
      for (const width of [768, 1023]) {
        await page.setViewportSize({ width, height: 812 })
        await input.fill('quartzbadger')
        await expect(bar.locator('span')).toHaveText(words.search.noResults)
        await findGeometry(input)
        const box = await input.boundingBox()
        expect(box).not.toBeNull()
        const point = { x: box!.x + box!.width / 4, y: box!.y + box!.height / 2 }
        await page.getByRole('button', { name: words.rooms.showMembers, exact: true }).click()
        const members = page.getByRole('heading', { name: words.rooms.members, exact: true })
        await expect(members).toBeVisible()
        await syncEngineGeometry(page)
        const panel = await members.locator('..').locator('..').boundingBox()
        expect(panel).not.toBeNull()
        expect(point.x).toBeLessThan(panel!.x)
        await capture(page, `find-members-open-${lang}-${mode}-${width}`)
        await page.mouse.click(point.x, point.y)
        await expect(members).toHaveCount(0)
        await expect(input).toHaveValue('quartzbadger')
        await input.click()
        await findGeometry(input)
        await capture(page, `find-members-dismissed-${lang}-${mode}-${width}`)
      }
      await input.press('Escape')
      await expect(bar).toHaveCount(0)
    })

    test(`${lang} ${mode}: compact settings show full descriptions`, async ({ page }) => {
      await page.setViewportSize({ width: 375, height: 812 })
      await boot(page, lang, mode)
      await page.locator('[data-nav="settings"]').click()
      for (const category of ['appearance', 'accessibility', 'notifications']) {
        await page.getByRole('button', { name: words.settings.categories[category], exact: true }).click()
        const title = page.getByRole('heading', { name: words.settings.categories[category], exact: true, level: 2 })
        const description = title.locator('..').locator('p')
        await expect(description).toHaveText(words.settings.categoryDescriptions[category])
        await fullDescription(description)
        await capture(page, `settings-${category}-${lang}-${mode}-375`)
        const baseFont = await page.locator('html').evaluate(el => parseFloat(getComputedStyle(el).fontSize))
        await page.evaluate(() => (window as any).__settingsStore.getState().setFontSize(150))
        // Idle WebKit can retain the old computed font after its inline percentage changes until paint.
        await syncEngineGeometry(page)
        await expect(page.locator('html')).toHaveCSS('font-size', `${baseFont * 1.5}px`)
        await fullDescription(description)
        await capture(page, `settings-${category}-${lang}-${mode}-large`)
        const back = page.getByRole('button', { name: words.common.back, exact: true })
        await expect(back).toBeVisible()
        await back.click()
        await page.evaluate(() => (window as any).__settingsStore.getState().setFontSize(100))
        await syncEngineGeometry(page)
        await expect(page.locator('html')).toHaveCSS('font-size', `${baseFont}px`)
      }
      await page.setViewportSize({ width: 1280, height: 812 })
      await page.getByRole('button', { name: words.settings.categories.accessibility, exact: true }).click()
      const title = page.getByRole('heading', { name: words.settings.categories.accessibility, level: 2, exact: true })
      expect(await title.evaluate(el => el.parentElement!.parentElement!.getBoundingClientRect().height)).toBe(56)
      await capture(page, `settings-${lang}-${mode}-1280`)
    })

    test(`${lang} ${mode}: Search preview stays truthful until a result is selected`, async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 812 })
      await boot(page, lang, mode)
      await page.locator('[data-nav="search"]').click()
      const field = page.getByPlaceholder(words.search.placeholder, { exact: true })
      await expect(field).toBeFocused()
      const description = page.getByText(previewCopy[lang], { exact: true })
      await expect(description).toBeVisible()
      await capture(page, `search-empty-${lang}-${mode}`)
      await field.fill('quartzbadger')
      await expect(page.getByText(words.search.panel.localEmpty, { exact: true })).toBeVisible()
      await expect(description).toBeVisible()
      await expect(field).toBeFocused()
      await expect(page.getByRole('button', { name: words.search.searchServer, exact: true })).toBeVisible()
      await capture(page, `search-no-results-${lang}-${mode}`)
      const hit = await page.evaluate(() => {
        const state = (window as Window & { __chatStore?: typeof chatStore }).__chatStore?.getState()
        if (!state) throw new Error('Search fixture chat store is missing')
        const conversation = state.conversations.get('emma@fluux.chat')
        const message = conversation && state.messages.get(conversation.id)?.find(message => message.id === 'demo-emma-0c')
        if (!conversation || !message) throw new Error('Search fixture message is missing')
        return { conversationId: conversation.id, messageId: message.id, body: message.body, name: conversation.name }
      })
      await expect.poll(() => isSearchFixtureIndexed(page, hit), {
        message: 'the demo message is indexed before the preview search',
        timeout: 30_000,
      }).toBe(true)
      await field.fill('CSS transforms')
      const result = page.locator('[data-search-result-id]').filter({ hasText: hit.body })
      await expect(result).toBeVisible()
      await result.click()
      await expect(description).toHaveCount(0)
      const banner = page.getByText(words.search.previewBanner, { exact: true })
      await expect(banner).toBeVisible()
      const preview = banner.locator('..').locator('..').locator('..')
      await expect(preview.locator('header').getByText(hit.name, { exact: true })).toBeVisible()
      await expect(preview.locator('[data-message-list]').getByText(hit.body, { exact: true })).toBeVisible()
      await capture(page, `search-selected-${lang}-${mode}`)
    })
  }
}

for (const lang of ['en', 'fr']) {
  for (const mode of ['light', 'dark']) {
    test.describe(`${lang} ${mode}: touch settings`, () => {
      test.use({ hasTouch: true })
      test('Back keeps its touch target without enlarging short headers', async ({ page }) => {
        await page.setViewportSize({ width: 375, height: 812 })
        await boot(page, lang, mode)
        expect(await page.evaluate(() => matchMedia('(pointer: coarse)').matches)).toBe(true)
        const words = locales[lang]
        await page.locator('[data-nav="settings"]').click()
        await page.getByRole('button', { name: words.settings.categories.language, exact: true }).click()
        const title = page.getByRole('heading', { name: words.settings.categories.language, exact: true, level: 2 })
        const description = title.locator('..').locator('p')
        await fullDescription(description)
        expect(await description.evaluate(el => el.clientHeight)).toBe(
          await description.evaluate(el => parseFloat(getComputedStyle(el).lineHeight)),
        )
        const header = title.locator('..').locator('..')
        expect(await header.evaluate(el => el.getBoundingClientRect().height)).toBe(56)
        const back = header.getByRole('button', { name: words.common.back, exact: true })
        expect(await back.evaluate(el => el.getBoundingClientRect().height)).toBeGreaterThanOrEqual(44)
        expect(await back.evaluate(el => el.getBoundingClientRect().width)).toBeGreaterThanOrEqual(44)
        await capture(page, `settings-short-touch-${lang}-${mode}`)
        await back.click()
        await page.getByRole('button', { name: words.settings.categories.encryption, exact: true }).click()
        for (const method of ['openpgp', 'omemo']) {
          const name = words.settings.encryption[`${method}Name`]
          await page.getByRole('button', { name: new RegExp(`^${name}`) }).click()
          const methodTitle = page.getByRole('heading', { name, exact: true, level: 2 })
          const methodHeader = methodTitle.locator('..').locator('..')
          await expect(methodTitle.locator('..').locator('p')).toHaveCount(0)
          expect(await methodHeader.evaluate(el => el.getBoundingClientRect().height)).toBe(56)
          const methodBack = methodHeader.getByRole('button', { name: words.common.back, exact: true })
          expect(await methodBack.evaluate(el => el.getBoundingClientRect().height)).toBeGreaterThanOrEqual(44)
          expect(await methodBack.evaluate(el => el.getBoundingClientRect().width)).toBeGreaterThanOrEqual(44)
          await capture(page, `settings-${method}-touch-${lang}-${mode}`)
          await methodBack.click()
          await expect(page.getByRole('heading', { name: words.settings.categories.encryption, exact: true, level: 2 })).toBeVisible()
        }
      })
    })
  }
}

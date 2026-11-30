import { expect, test, type Page } from '@playwright/test'
import type { DemoClient } from '@fluux/sdk/demo'
import { DOMAIN } from '../apps/fluux/src/demo/constants'
import type { useSettingsStore } from '../apps/fluux/src/stores/settingsStore'
import { bootDemo } from './harness/demoBoot'
import { activateChat, settle } from './harness/scrollHarness'

type DemoWindow = Window & {
  __demoClient: DemoClient
  __settingsStore: typeof useSettingsStore
  __themeStore: { getState: () => { setActiveTheme: (id: string) => void } }
}

const targetSelector = '[data-message-row-id][data-message-id="demo-emma-0c"] [data-msg-text]'
const headerSelector = '[data-conversation-thread] header.aurora-horizon'
const fadeSelector = '[data-scroll-fade="top"]'
const hideText = `${targetSelector} { visibility: hidden !important; }`
const hideFade = `${fadeSelector} { visibility: hidden !important; }`

async function compareRows(page: Page, first: Buffer, second: Buffer): Promise<number[]> {
  return page.evaluate(async ([first, second]) => {
    const decode = async (base64: string) => {
      const image = new Image()
      image.src = `data:image/png;base64,${base64}`
      await image.decode()
      const canvas = document.createElement('canvas')
      canvas.width = image.width
      canvas.height = image.height
      const context = canvas.getContext('2d')!
      context.drawImage(image, 0, 0)
      return context.getImageData(0, 0, image.width, image.height)
    }
    const before = await decode(first)
    const after = await decode(second)
    if (before.width !== after.width || before.height !== after.height) {
      throw new Error('Pixel comparison dimensions differ')
    }
    return Array.from({ length: before.height }, (_, row) => {
      let maxDelta = 0
      for (let column = 0; column < before.width; column++) {
        const offset = 4 * (row * before.width + column)
        for (let channel = 0; channel < 3; channel++) {
          maxDelta = Math.max(maxDelta, Math.abs(before.data[offset + channel] - after.data[offset + channel]))
        }
      }
      return maxDelta
    })
  }, [first.toString('base64'), second.toString('base64')])
}

const layouts = [
  { name: 'virtual 1x', scale: 1, fontSize: 100, virtual: 1 },
  { name: 'virtual 1.25x', scale: 1.25, fontSize: 110, virtual: 1 },
  { name: 'virtual 2x', scale: 2, fontSize: 100, virtual: 1 },
  { name: 'plain 1x', scale: 1, fontSize: 125, virtual: 0 },
]

for (const layout of layouts) {
  test.describe(layout.name, () => {
    test.use({ viewport: { width: 1060, height: 720 }, deviceScaleFactor: layout.scale, reducedMotion: 'reduce' })

    const themes = layout.name === 'virtual 1x' ? ['paper', 'fluux'] : ['paper']
    const appearances = themes.flatMap(theme => (['light', 'dark'] as const).map(mode => ({ theme, mode })))
    for (const { theme, mode } of appearances) {
      test(`${theme} ${mode} covers the first list pixel and preserves the header divider`, async ({ page, baseURL }, testInfo) => {
        const origin = new URL(baseURL!).origin
        await page.route('**/*', route => route.request().url().startsWith(`${origin}/`) ? route.continue() : route.abort())
        await bootDemo(page, `/demo.html?tutorial=false&virt=${layout.virtual}`)
        await page.evaluate(({ theme, mode, fontSize }) => {
          const demo = window as unknown as DemoWindow
          demo.__demoClient.stopAnimation()
          demo.__themeStore.getState().setActiveTheme(theme)
          demo.__settingsStore.getState().setThemeMode(mode)
          demo.__settingsStore.getState().setFontSize(fontSize)
        }, { theme, mode, fontSize: layout.fontSize })
        await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
        if (mode === 'light') {
          await expect(page.locator('html')).toHaveClass(/\blight\b/)
        } else {
          await expect(page.locator('html')).not.toHaveClass(/\blight\b/)
        }

        await activateChat(page, `emma@${DOMAIN}`)
        const target = page.locator(targetSelector)
        await target.waitFor({ state: 'attached' })
        await page.evaluate(() => document.fonts.ready)
        const measureEdge = () => target.evaluate((element, { headerSelector, fadeSelector }) => {
          const header = document.querySelector(headerSelector)!
          const list = element.closest('[data-message-list]')!
          const fade = list.querySelector(fadeSelector)!
          const range = document.createRange()
          range.selectNodeContents(element)
          const { left, right, bottom } = header.getBoundingClientRect()
          return {
            headerLeft: left,
            headerRight: right,
            headerBottom: bottom,
            dividerWidth: parseFloat(getComputedStyle(header).borderBottomWidth),
            accentDividerDisplay: getComputedStyle(header, '::after').display,
            listTop: list.getBoundingClientRect().top,
            fadeTop: fade.getBoundingClientRect().top,
            lineTop: range.getClientRects()[0].top,
            lineBottom: range.getClientRects()[0].bottom,
          }
        }, { headerSelector, fadeSelector })
        await expect(async () => {
          await target.evaluate(element => {
            const list = element.closest<HTMLElement>('[data-message-list]')!
            const range = document.createRange()
            range.selectNodeContents(element)
            list.scrollTop += range.getClientRects()[0].top - list.getBoundingClientRect().top + 8
          })
          await settle(page)
          const { listTop, lineTop } = await measureEdge()
          expect(Math.abs(lineTop - listTop + 8)).toBeLessThan(1)
        }).toPass({ timeout: 20_000 })

        const geometry = await measureEdge()
        const { headerLeft, headerRight, headerBottom, dividerWidth, listTop, fadeTop, lineTop, lineBottom } = geometry
        expect(dividerWidth).toBeGreaterThan(0)
        if (theme === 'paper') {
          expect(geometry.accentDividerDisplay).toBe('none')
        }
        expect(headerBottom).toBeLessThanOrEqual(listTop)
        expect(Math.abs(fadeTop - listTop)).toBeLessThanOrEqual(1 / 32)
        expect(lineTop).toBeLessThan(listTop)
        expect(lineBottom).toBeGreaterThan(listTop)

        const clip = {
          x: Math.ceil(headerLeft),
          y: Math.floor(headerBottom - 4),
          width: Math.floor(headerRight) - Math.ceil(headerLeft),
          height: Math.ceil(listTop - headerBottom) + 24,
        }
        const options = { clip, animations: 'disabled' as const }
        const visible = await page.screenshot(options)
        const hidden = await page.screenshot({ ...options, style: hideText })
        const withoutFade = await page.screenshot({ ...options, style: hideText + hideFade })
        const uncovered = await page.screenshot({ ...options, style: hideFade })
        const withoutDivider = await page.screenshot({
          ...options,
          style: theme === 'paper'
            ? `${hideText} ${headerSelector} { border-bottom-color: transparent !important; }`
            : `${hideText} ${headerSelector}::after { visibility: hidden !important; }`,
        })
        const rows = await compareRows(page, visible, hidden)
        const fadeRows = await compareRows(page, hidden, withoutFade)
        const uncoveredRows = await compareRows(page, uncovered, withoutFade)
        const dividerRows = await compareRows(page, hidden, withoutDivider)
        const first = Math.round((listTop - clip.y) * layout.scale)
        const dividerStart = Math.floor((headerBottom - Math.max(1, dividerWidth) - clip.y) * layout.scale)
        const dividerEnd = Math.round((headerBottom - clip.y) * layout.scale)
        const firstCssPixel = first + Math.ceil(layout.scale)

        await testInfo.attach('header-edge', { body: visible, contentType: 'image/png' })
        await testInfo.attach('header-edge-without-fade', { body: uncovered, contentType: 'image/png' })
        await testInfo.attach('pixel-reading', {
          body: JSON.stringify({ geometry, first, rows, fadeRows, uncoveredRows, dividerRows }),
          contentType: 'application/json',
        })
        expect(Math.max(...dividerRows.slice(dividerStart, dividerEnd)), 'theme divider must paint').toBeGreaterThan(5)
        expect(Math.max(...rows.slice(0, first)), 'message ink must leave divider and gap pixels intact').toBe(0)
        expect(Math.max(...fadeRows.slice(0, first)), 'fade must leave divider and gap pixels intact').toBe(0)
        expect(Math.max(...uncoveredRows.slice(first, firstCssPixel)), 'control must expose ink at the edge').toBeGreaterThan(25)
        expect(Math.max(...rows.slice(firstCssPixel, first + Math.ceil(16 * layout.scale))), 'message ink must remain visible down the fade').toBeGreaterThan(60)
        expect(Math.max(...rows.slice(first, first + Math.floor(layout.scale))), 'the first list pixel row must fully cover the message ink').toBe(0)
      })
    }
  })
}

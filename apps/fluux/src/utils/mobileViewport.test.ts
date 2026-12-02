import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetPlatformDetection, setPlatformForTesting } from '@/platform'
import { installMobileViewport } from './mobileViewport'

describe('native mobile viewport', () => {
  let root: HTMLDivElement
  let viewport: EventTarget & { height: number; offsetTop: number; scale: number }
  let restorePlatform: () => void
  let dispose: (() => void) | undefined

  beforeEach(() => {
    restorePlatform = setPlatformForTesting({ shell: 'mobile', os: 'ios' })
    root = document.createElement('div')
    root.id = 'root'
    document.body.append(root)
    viewport = Object.assign(new EventTarget(), { height: 874, offsetTop: 0, scale: 1 })
    vi.stubGlobal('visualViewport', viewport)
  })

  afterEach(() => {
    dispose?.()
    dispose = undefined
    root.remove()
    restorePlatform()
    vi.unstubAllGlobals()
  })

  it('keeps the app inside the visible area when keyboard focus pans and shrinks it', () => {
    dispose = installMobileViewport()
    expect(root.style.position).toBe('fixed')
    expect(root.style.height).toBe('874px')

    viewport.height = 806
    viewport.offsetTop = 68
    viewport.dispatchEvent(new Event('resize'))
    expect(root.style.top).toBe('68px')
    expect(root.style.height).toBe('806px')

    viewport.offsetTop = 80
    viewport.dispatchEvent(new Event('scroll'))
    expect(root.style.top).toBe('80px')

    viewport.height = 874
    viewport.offsetTop = 0
    viewport.dispatchEvent(new Event('resize'))
    expect(root.style.top).toBe('0px')
    expect(root.style.height).toBe('874px')
  })

  it('does not reflow the app while the user pinch-zooms', () => {
    dispose = installMobileViewport()
    viewport.scale = 2
    viewport.height = 437
    viewport.offsetTop = 90
    viewport.dispatchEvent(new Event('resize'))
    viewport.dispatchEvent(new Event('scroll'))
    expect(root.style.height).toBe('874px')
    expect(root.style.top).toBe('0px')
  })

  it('restores existing styles and removes listeners on disposal', () => {
    root.style.height = '90%'
    root.style.color = 'red'
    dispose = installMobileViewport()
    expect(root.style.height).toBe('874px')
    dispose()
    dispose = undefined
    viewport.height = 400
    viewport.dispatchEvent(new Event('resize'))
    expect(root.style.height).toBe('90%')
    expect(root.style.position).toBe('')
    expect(root.style.color).toBe('red')
  })

  it.each(['desktop', 'web'] as const)('leaves the %s shell untouched', (shell) => {
    const restore = setPlatformForTesting({ shell, os: 'macos' })
    dispose = installMobileViewport()
    viewport.height = 400
    viewport.dispatchEvent(new Event('resize'))
    expect(root.getAttribute('style')).toBeNull()
    restore()
  })

  it('leaves layout to CSS when VisualViewport is unavailable', () => {
    vi.stubGlobal('visualViewport', undefined)
    dispose = installMobileViewport()
    expect(root.getAttribute('style')).toBeNull()
  })

  it.each([
    { device: 'iPhone', platform: 'iPhone', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X)' },
    { device: 'iPad desktop mode', platform: 'MacIntel', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)' },
    { device: 'Android', platform: 'Linux armv8l', userAgent: 'Mozilla/5.0 (Linux; Android 15; Pixel 9)' },
  ])('tracks data-keyboard-docked on $device Web/PWA without touching #root styles', (device) => {
    resetPlatformDetection()
    vi.stubGlobal('navigator', { platform: device.platform, userAgent: device.userAgent, maxTouchPoints: 5 })
    const origInnerHeight = window.innerHeight
    const origInnerWidth = window.innerWidth
    Object.defineProperty(window, 'innerWidth', { configurable: true, value: 402 })
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 874 })

    try {
      dispose = installMobileViewport()
      expect(root.getAttribute('style')).toBeNull()
      expect(document.documentElement.dataset.keyboardDocked).toBe('false')

      // Small browser URL bar chrome fluctuation (< 110px) must not mark keyboard docked.
      viewport.height = 810
      viewport.dispatchEvent(new Event('resize'))
      expect(document.documentElement.dataset.keyboardDocked).toBe('false')

      // Virtual keyboard opens (even when standalone PWA shrinks innerHeight alongside visualViewport).
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: 520 })
      viewport.height = 520
      viewport.dispatchEvent(new Event('resize'))
      expect(document.documentElement.dataset.keyboardDocked).toBe('true')
      expect(root.getAttribute('style')).toBeNull()

      // Pinch-zoom must not alter docked state.
      viewport.scale = 2
      viewport.height = 874
      viewport.dispatchEvent(new Event('resize'))
      expect(document.documentElement.dataset.keyboardDocked).toBe('true')

      // Keyboard closes.
      viewport.scale = 1
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: 874 })
      viewport.height = 874
      viewport.dispatchEvent(new Event('resize'))
      expect(document.documentElement.dataset.keyboardDocked).toBe('false')

      dispose()
      dispose = undefined
      expect(document.documentElement.dataset.keyboardDocked).toBeUndefined()
    } finally {
      Object.defineProperty(window, 'innerWidth', { configurable: true, value: origInnerWidth })
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: origInnerHeight })
      resetPlatformDetection()
    }
  })
})

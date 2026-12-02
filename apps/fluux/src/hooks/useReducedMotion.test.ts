import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { useReducedMotion } from './useReducedMotion'
import { useSettingsStore } from '@/stores/settingsStore'

type MediaChangeListener = (event: MediaQueryListEvent) => void

function mockMatchMedia(initialMatches: boolean) {
  let matches = initialMatches
  const listeners = new Set<MediaChangeListener>()
  const mql = {
    get matches() { return matches },
    media: '(prefers-reduced-motion: reduce)',
    addEventListener: vi.fn((_type: string, fn: MediaChangeListener) => { listeners.add(fn) }),
    removeEventListener: vi.fn((_type: string, fn: MediaChangeListener) => { listeners.delete(fn) }),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
    onchange: null,
  }
  const spy = vi.spyOn(window, 'matchMedia').mockReturnValue(mql as unknown as MediaQueryList)
  return {
    setMatches(next: boolean) {
      matches = next
      for (const listener of listeners) {
        listener({ matches: next, media: mql.media } as MediaQueryListEvent)
      }
    },
    restore() {
      spy.mockRestore()
    },
  }
}

describe('useReducedMotion', () => {
  let media: ReturnType<typeof mockMatchMedia>

  beforeEach(() => {
    useSettingsStore.setState({ motionPreference: 'system' })
    media = mockMatchMedia(false)
  })

  afterEach(() => {
    media.restore()
    useSettingsStore.setState({ motionPreference: 'system' })
  })

  it('follows OS prefers-reduced-motion live when motionPreference is system', () => {
    const { result } = renderHook(() => useReducedMotion())
    expect(result.current).toBe(false)

    act(() => { media.setMatches(true) })
    expect(result.current).toBe(true)

    act(() => { media.setMatches(false) })
    expect(result.current).toBe(false)
  })

  it('returns true when motionPreference is reduced regardless of OS setting', () => {
    useSettingsStore.setState({ motionPreference: 'reduced' })
    const { result } = renderHook(() => useReducedMotion())
    expect(result.current).toBe(true)
  })

  it('returns false when motionPreference is full even when OS requests reduced motion', () => {
    media.restore()
    media = mockMatchMedia(true)
    useSettingsStore.setState({ motionPreference: 'full' })
    const { result } = renderHook(() => useReducedMotion())
    expect(result.current).toBe(false)
  })

  it('reacts immediately when motionPreference toggles in settingsStore', () => {
    const { result } = renderHook(() => useReducedMotion())
    expect(result.current).toBe(false)

    act(() => { useSettingsStore.setState({ motionPreference: 'reduced' }) })
    expect(result.current).toBe(true)

    act(() => { useSettingsStore.setState({ motionPreference: 'full' }) })
    expect(result.current).toBe(false)
  })
})

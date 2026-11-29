import { describe, it, expect, beforeEach } from 'vitest'
import { render, act } from '@testing-library/react'
import { useTheme } from './useTheme'
import { useThemeStore, DEFAULT_THEME_ID } from '@/stores/themeStore'
import { useSettingsStore } from '@/stores/settingsStore'

function ThemeHarness() {
  useTheme()
  return null
}

describe('useTheme accent reset regression', () => {
  beforeEach(() => {
    document.documentElement.removeAttribute('style')
    document.documentElement.removeAttribute('data-theme')
    document.documentElement.classList.remove('light', 'dark')
    useSettingsStore.setState({ themeMode: 'dark' })
    useThemeStore.setState({
      activeThemeId: DEFAULT_THEME_ID,
      accentPreset: null,
      customThemes: [],
      snippets: [],
    })
  })

  it('restores the active theme accent variables when clearing an accent preset instead of stripping them', () => {
    render(<ThemeHarness />)
    const rootStyle = document.documentElement.style
    expect(document.documentElement.dataset.theme).toBe('paper')
    expect(rootStyle.getPropertyValue('--fluux-accent-h')).toBe('0')
    expect(rootStyle.getPropertyValue('--fluux-accent-s')).toBe('0%')
    expect(rootStyle.getPropertyValue('--fluux-accent-l')).toBe('92%')

    // Apply a colored accent preset
    act(() => {
      useThemeStore.getState().setAccentPreset({
        name: 'Violet',
        dark: { h: 254, s: 98, l: 80 },
        light: { h: 259, s: 60, l: 55 },
      })
    })
    expect(rootStyle.getPropertyValue('--fluux-accent-h')).toBe('254')

    // Click reset (clearAccentPreset): MUST restore Paper's 0 / 0% / 92%, NOT empty (Aurora purple)
    act(() => {
      useThemeStore.getState().clearAccentPreset()
    })
    expect(rootStyle.getPropertyValue('--fluux-accent-h')).toBe('0')
    expect(rootStyle.getPropertyValue('--fluux-accent-s')).toBe('0%')
    expect(rootStyle.getPropertyValue('--fluux-accent-l')).toBe('92%')
  })
})

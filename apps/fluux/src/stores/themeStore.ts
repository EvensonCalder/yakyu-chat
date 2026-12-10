// @scope.file app.stores.theme_store
// @hash sha256:f0f980d761f2e582
// @ref default app.themes.builtins.index sha256:cfcca2ec796efaab
// Persistent localStorage-backed Zustand store managing the active built-in or custom theme, user CSS snippets, and accent overrides with one-time migration from legacy `fluux` default to `paper`.
// Resolves stored accent snapshots against current theme presets by name via `resolveAccentPreset`.

import { create } from 'zustand'
import type { ThemeDefinition, SnippetState, AccentPreset } from '@/themes/types'
import { builtinThemes, getBuiltinTheme } from '@/themes/builtins'
import { DEFAULT_ACCENT_PRESETS } from '@/themes/defaultAccents'

const THEME_STORE_KEY = 'fluux-theme-store'
const PAPER_MIGRATED_KEY = 'yakyu-paper-default-v1'
export const DEFAULT_THEME_ID = 'paper'

interface PersistedThemeState {
  activeThemeId: string
  customThemes: ThemeDefinition[]
  snippets: SnippetState[]
  /** User-selected accent override, or null for the theme's default accent */
  accentPreset: AccentPreset | null
}

interface ThemeState extends PersistedThemeState {
  /** Set the active theme by ID (built-in or custom) */
  setActiveTheme: (id: string) => void
  /** Install a custom theme (replaces if same ID exists) */
  installTheme: (theme: ThemeDefinition) => void
  /** Remove a custom theme by ID (cannot remove built-in themes) */
  removeTheme: (id: string) => void
  /** Toggle a snippet on/off */
  toggleSnippet: (id: string) => void
  /** Add a new CSS snippet */
  addSnippet: (filename: string, css: string) => void
  /** Update an existing CSS snippet (preserving enabled state and handling renames) */
  updateSnippet: (oldId: string, filename: string, css: string) => void
  /** Remove a snippet by ID */
  removeSnippet: (id: string) => void
  /** Set a user accent override (persisted across sessions) */
  setAccentPreset: (accent: AccentPreset) => void
  /** Clear the accent override, reverting to the theme's default */
  clearAccentPreset: () => void
  /** Get the active theme definition (built-in or custom) */
  getActiveTheme: () => ThemeDefinition | undefined
  /** Get all available themes (built-in + custom) */
  getAllThemes: () => ThemeDefinition[]
  /** Get accent presets for the active theme (theme-specific or default) */
  getAccentPresets: () => AccentPreset[]
}

function loadPersistedState(): PersistedThemeState {
  try {
    const stored = localStorage.getItem(THEME_STORE_KEY)
    if (stored) {
      const parsed = JSON.parse(stored)
      let activeThemeId: string = parsed.activeThemeId || DEFAULT_THEME_ID
      let accentPreset: AccentPreset | null = parsed.accentPreset ?? null
      const migrated = localStorage.getItem(PAPER_MIGRATED_KEY) === '1'
      const customThemes: ThemeDefinition[] = Array.isArray(parsed.customThemes) ? parsed.customThemes : []
      if ((!migrated && activeThemeId === 'fluux') ||
          (!getBuiltinTheme(activeThemeId) && !customThemes.some((theme) => theme?.id === activeThemeId))) {
        activeThemeId = DEFAULT_THEME_ID
        accentPreset = null
        localStorage.setItem(PAPER_MIGRATED_KEY, '1')
        localStorage.setItem(THEME_STORE_KEY, JSON.stringify({ ...parsed, activeThemeId, accentPreset }))
      } else if (!migrated) {
        localStorage.setItem(PAPER_MIGRATED_KEY, '1')
      }
      return {
        activeThemeId,
        customThemes,
        snippets: Array.isArray(parsed.snippets) ? parsed.snippets : [],
        accentPreset,
      }
    }
    localStorage.setItem(PAPER_MIGRATED_KEY, '1')
  } catch {
    // localStorage not available or corrupted
  }
  return { activeThemeId: DEFAULT_THEME_ID, customThemes: [], snippets: [], accentPreset: null }
}

function persistState(state: PersistedThemeState) {
  try {
    localStorage.setItem(THEME_STORE_KEY, JSON.stringify({
      activeThemeId: state.activeThemeId,
      customThemes: state.customThemes,
      snippets: state.snippets,
      accentPreset: state.accentPreset,
    }))
  } catch {
    // localStorage not available
  }
}

/**
 * The accent to paint for a stored choice. A choice is persisted (and synced)
 * as a full HSL snapshot, but presets get retuned between releases, so look it
 * up by name in the active theme's list and paint the current values. A name
 * the list doesn't carry (a preset from another theme) keeps its snapshot.
 */
export function resolveAccentPreset(stored: AccentPreset | null, presets: AccentPreset[]): AccentPreset | null {
  if (!stored) return null
  return presets.find((p) => p.name === stored.name) ?? stored
}

/** Derive a snippet ID from its filename */
function snippetId(filename: string): string {
  return filename.replace(/\.css$/i, '').replace(/[^a-zA-Z0-9-_]/g, '-').toLowerCase()
}

export const useThemeStore = create<ThemeState>((set, get) => {
  const initial = loadPersistedState()

  return {
    ...initial,

    setActiveTheme: (id) => {
      set({ activeThemeId: id })
      persistState({ ...get(), activeThemeId: id })
    },

    installTheme: (theme) => {
      const current = get().customThemes.filter((t) => t.id !== theme.id)
      const customThemes = [...current, theme]
      set({ customThemes })
      persistState({ ...get(), customThemes })
    },

    removeTheme: (id) => {
      // Cannot remove built-in themes
      if (getBuiltinTheme(id)) return

      const customThemes = get().customThemes.filter((t) => t.id !== id)
      const activeThemeId = get().activeThemeId === id ? DEFAULT_THEME_ID : get().activeThemeId
      set({ customThemes, activeThemeId })
      persistState({ ...get(), customThemes, activeThemeId })
    },

    toggleSnippet: (id) => {
      const snippets = get().snippets.map((s) =>
        s.id === id ? { ...s, enabled: !s.enabled } : s
      )
      set({ snippets })
      persistState({ ...get(), snippets })
    },

    addSnippet: (filename, css) => {
      const id = snippetId(filename)
      const existing = get().snippets.filter((s) => s.id !== id)
      const snippets = [...existing, { id, filename, enabled: true, css }]
      set({ snippets })
      persistState({ ...get(), snippets })
    },

    updateSnippet: (oldId, filename, css) => {
      const newId = snippetId(filename)
      const current = get().snippets
      const existingIndex = current.findIndex((s) => s.id === oldId)
      const enabled = existingIndex >= 0 ? current[existingIndex].enabled : true
      const filtered = current.filter((s) => s.id !== oldId && s.id !== newId)
      const updated = { id: newId, filename, enabled, css }
      const snippets = existingIndex >= 0
        ? [
            ...filtered.slice(0, Math.min(existingIndex, filtered.length)),
            updated,
            ...filtered.slice(Math.min(existingIndex, filtered.length)),
          ]
        : [...filtered, updated]
      set({ snippets })
      persistState({ ...get(), snippets })
    },

    removeSnippet: (id) => {
      const snippets = get().snippets.filter((s) => s.id !== id)
      set({ snippets })
      persistState({ ...get(), snippets })
    },

    setAccentPreset: (accent) => {
      set({ accentPreset: accent })
      persistState({ ...get(), accentPreset: accent })
    },

    clearAccentPreset: () => {
      set({ accentPreset: null })
      persistState({ ...get(), accentPreset: null })
    },

    getActiveTheme: () => {
      const { activeThemeId, customThemes } = get()
      return getBuiltinTheme(activeThemeId) ?? customThemes.find((t) => t.id === activeThemeId) ?? getBuiltinTheme(DEFAULT_THEME_ID)
    },

    getAllThemes: () => {
      return [...builtinThemes, ...get().customThemes]
    },

    getAccentPresets: () => {
      const theme = get().getActiveTheme()
      return theme?.accentPresets ?? DEFAULT_ACCENT_PRESETS
    },
  }
})

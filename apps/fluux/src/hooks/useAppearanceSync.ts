// @scope.file app.hooks.use_appearance_sync
// @hash sha256:5f48232d0ef1f039
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// @ref default sdk.core.modules.profile sha256:df7b5006c222ee0b
// @ref default sdk.hooks.use_xmpp sha256:76968f310001964f
// @ref default sdk.react.store_hooks sha256:0800c6540a17c68f
// Syncs theme mode, active theme ID, font size, and accent preset with XMPP PEP (XEP-0223), hydrating on connect and debouncing local saves while migrating legacy default theme IDs.
// Keeps font size local on platforms following OS text size while preserving the server's stored font size on publish.
import { useEffect, useRef } from 'react'
import { useXMPP } from '@fluux/sdk'
import { useConnectionStore } from '@fluux/sdk/react'
import { useSettingsStore, type ThemeMode } from '@/stores/settingsStore'
import { useThemeStore, DEFAULT_THEME_ID } from '@/stores/themeStore'
import type { AccentPreset } from '@/themes/types'
import { platform } from '@/platform'

const PEP_PAPER_MIGRATED_KEY = 'yakyu-paper-pep-v1'

/** Snapshot of all appearance values for dirty-checking */
interface AppearanceSnapshot {
  mode: ThemeMode
  themeId: string
  fontSize: number | undefined
  accentPreset: AccentPreset | null
}

function snapshotsEqual(a: AppearanceSnapshot, b: AppearanceSnapshot): boolean {
  return (
    a.mode === b.mode &&
    a.themeId === b.themeId &&
    a.fontSize === b.fontSize &&
    a.accentPreset?.name === b.accentPreset?.name
  )
}

/**
 * Syncs appearance settings with PEP (XEP-0223) when connected.
 * - Fetches settings on connect and updates local stores if found
 * - Saves settings to PEP when they change (debounced)
 *
 * Synced fields: themeMode, activeThemeId, fontSize, accentPreset.
 *
 * Where text follows the OS size, the font size is relative to it and means
 * something else than on other devices: it stays local, and saves carry the
 * stored value unchanged.
 */
export function useAppearanceSync(enabled = true) {
  const status = useConnectionStore((s) => s.status)
  const { client } = useXMPP()

  // Settings store
  const themeMode = useSettingsStore((s) => s.themeMode)
  const setThemeMode = useSettingsStore((s) => s.setThemeMode)
  const fontSize = useSettingsStore((s) => s.fontSize)
  const setFontSize = useSettingsStore((s) => s.setFontSize)

  // Theme store
  const activeThemeId = useThemeStore((s) => s.activeThemeId)
  const setActiveTheme = useThemeStore((s) => s.setActiveTheme)
  const accentPreset = useThemeStore((s) => s.accentPreset)
  const setAccentPreset = useThemeStore((s) => s.setAccentPreset)
  const clearAccentPreset = useThemeStore((s) => s.clearAccentPreset)

  const hasLoadedRef = useRef(false)
  const lastSavedRef = useRef<AppearanceSnapshot | null>(null)
  const storedFontSizeRef = useRef<number | undefined>(undefined)
  const syncsFontSize = !platform().followsSystemTextSize
  const syncedFontSize = syncsFontSize ? fontSize : storedFontSizeRef.current
  const hydrationEpoch = useRef(0)

  useEffect(() => () => {
    hydrationEpoch.current++
    hasLoadedRef.current = false
    lastSavedRef.current = null
    storedFontSizeRef.current = undefined
  }, [client, enabled])

  // Fetch settings on connect
  useEffect(() => {
    if (!enabled || status !== 'online' || hasLoadedRef.current) return
    hasLoadedRef.current = true
    const epoch = hydrationEpoch.current

    client.profile.fetchAppearance().then((settings) => {
      if (epoch !== hydrationEpoch.current) return
      storedFontSizeRef.current = settings?.fontSize
      const localFontSize = syncsFontSize ? fontSize : settings?.fontSize
      if (settings?.mode) {
        const mode = settings.mode as ThemeMode
        if (mode === 'light' || mode === 'dark' || mode === 'system') {
          setThemeMode(mode)
        }
        const pepMigrated = (() => {
          try {
            return localStorage.getItem(PEP_PAPER_MIGRATED_KEY) === '1'
          } catch {
            return false
          }
        })()
        const rawThemeId = settings.themeId
        const isLegacyDefault = rawThemeId === 'fluux' || rawThemeId === 'aurora'
        const isUnknownBuiltin = Boolean(rawThemeId && !useThemeStore.getState().getAllThemes().some((t) => t.id === rawThemeId))
        const shouldMigratePep = isUnknownBuiltin || (!pepMigrated && isLegacyDefault)

        if (shouldMigratePep) {
          setActiveTheme(DEFAULT_THEME_ID)
          if (isLegacyDefault) {
            clearAccentPreset()
          }
          try {
            localStorage.setItem(PEP_PAPER_MIGRATED_KEY, '1')
          } catch {
            // ignore storage errors
          }
        } else {
          if (rawThemeId) {
            setActiveTheme(rawThemeId)
          }
          if (!pepMigrated) {
            try {
              localStorage.setItem(PEP_PAPER_MIGRATED_KEY, '1')
            } catch {
              // ignore storage errors
            }
          }
        }

        if (syncsFontSize && settings.fontSize != null && settings.fontSize >= 75 && settings.fontSize <= 150) {
          setFontSize(settings.fontSize)
        }
        if (!shouldMigratePep || !isLegacyDefault) {
          if (settings.accentPreset) {
            try {
              const parsed = JSON.parse(settings.accentPreset) as AccentPreset
              if (parsed.name && parsed.dark && parsed.light) {
                setAccentPreset(parsed)
              }
            } catch {
              // Invalid accent data, ignore
            }
          } else {
            clearAccentPreset()
          }
        }

        // Keep lastSavedRef reflecting the server snapshot so that if we migrated
        // a legacy themeId to Paper, the debounced save effect pushes 'paper' back to PEP.
        lastSavedRef.current = {
          mode: (settings.mode as ThemeMode) || themeMode,
          themeId: rawThemeId || activeThemeId,
          fontSize: syncsFontSize ? (settings.fontSize ?? fontSize) : settings.fontSize,
          accentPreset: settings.accentPreset ? JSON.parse(settings.accentPreset) : null,
        }
      } else {
        // No settings found, mark current state as saved
        lastSavedRef.current = { mode: themeMode, themeId: activeThemeId, fontSize: localFontSize, accentPreset }
      }
    }).catch(() => {
      if (epoch !== hydrationEpoch.current) return
      // Ignore errors - local storage is authoritative
      lastSavedRef.current = { mode: themeMode, themeId: activeThemeId, fontSize: syncsFontSize ? fontSize : undefined, accentPreset }
    })
  }, [enabled, status, client, syncsFontSize, setThemeMode, setFontSize, setActiveTheme, setAccentPreset, clearAccentPreset, themeMode, activeThemeId, fontSize, accentPreset])

  // Save settings when changed (debounced)
  useEffect(() => {
    if (!enabled || status !== 'online') return
    if (lastSavedRef.current === null) return // Wait for initial load

    const current: AppearanceSnapshot = { mode: themeMode, themeId: activeThemeId, fontSize: syncedFontSize, accentPreset }
    if (snapshotsEqual(current, lastSavedRef.current)) return

    const timeout = setTimeout(() => {
      lastSavedRef.current = current
      client.profile.setAppearance({
        mode: themeMode,
        themeId: activeThemeId,
        fontSize: syncedFontSize,
        accentPreset: accentPreset ? JSON.stringify(accentPreset) : undefined,
      }).catch(() => {
        // Ignore errors - local storage is authoritative
      })
    }, 1000) // Debounce to avoid rapid saves

    return () => clearTimeout(timeout)
  }, [enabled, status, client, themeMode, activeThemeId, syncedFontSize, accentPreset])

  // Reset on disconnect
  useEffect(() => {
    if (status === 'disconnected') {
      hydrationEpoch.current++
      hasLoadedRef.current = false
      lastSavedRef.current = null
      storedFontSizeRef.current = undefined
    }
  }, [status])
}

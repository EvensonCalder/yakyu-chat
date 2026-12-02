// @scope.file app.providers.theme_provider
// @hash sha256:04fdaad42d372509
// Mount provider invoking theme CSS application (`useTheme`), PEP appearance sync (`useAppearanceSync`, disabled under multi-account runtime root), and display density attributes (`useDensity`).
// Renders children transparently without adding a DOM wrapper.

import { type ReactNode } from 'react'
import { useTheme } from '@/hooks/useTheme'
import { useAppearanceSync } from '@/hooks/useAppearanceSync'
import { useDensity } from '@/hooks/useDensity'
import { useAccountRuntime } from '@/accounts/AccountRuntimeContext'

interface ThemeProviderProps {
  children: ReactNode
}

/**
 * Initializes theme on mount and applies theme variables + mode class to document.
 * Also handles PEP sync when connected (via useAppearanceSync).
 * Applies the display-density attribute to the document root (via useDensity).
 */
export function ThemeProvider({ children }: ThemeProviderProps) {
  useTheme()
  useAppearanceSync(useAccountRuntime() === null)
  useDensity()
  return <>{children}</>
}

// @scope.file app.providers.theme_provider
// @hash sha256:da6c79746c32427a
// @ref default app.accounts.account_runtime_context sha256:3ce2ba3bf59c3347
// @ref default app.hooks.use_appearance_sync sha256:5f48232d0ef1f039
// @ref default app.hooks.use_density sha256:bc0f2a0d128cb71f
// @ref default app.hooks.use_theme sha256:ab3638c231f39cdc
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

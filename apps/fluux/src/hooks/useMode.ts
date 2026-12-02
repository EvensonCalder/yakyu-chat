// @scope.file app.hooks.use_mode
// @hash sha256:b253d701ff76c96f
// @ref default app.hooks.use_theme sha256:ab3638c231f39cdc
// Deprecated compatibility wrapper over useTheme exposing mode, setMode, resolvedMode, and isDark.
// Kept solely so legacy callers continue working while migrating to useTheme directly.
import { useTheme } from './useTheme'

/**
 * @deprecated Use `useTheme` directly. This wrapper exists for backward compatibility.
 *
 * Returns:
 * - mode: The current mode setting ('light' | 'dark' | 'system')
 * - setMode: Function to change the mode
 * - resolvedMode: The actual applied mode ('light' | 'dark')
 * - isDark: Convenience boolean for dark mode checks
 */
export function useMode() {
  const { mode, setMode, resolvedMode, isDark } = useTheme()
  return { mode, setMode, resolvedMode, isDark }
}

// @scope.file app.hooks.use_mode
// @hash sha256:fa5d1c7e5668bdc9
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

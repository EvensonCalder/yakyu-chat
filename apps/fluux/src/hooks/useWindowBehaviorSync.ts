// @scope.file app.hooks.use_window_behavior_sync
// @hash sha256:318eaeaf93e9f53e
// @ref default app.utils.window_behavior sha256:eb14b4323345254d
// Synchronizes the persisted keepInSystemTray user preference from settingsStore to the Tauri Rust window-close policy on platforms that support tray behavior.

import { useEffect } from 'react'
import { useSettingsStore } from '@/stores/settingsStore'
import { setKeepInSystemTray, supportsTrayPreference } from '@/utils/windowBehavior'

/** Keep Rust window-event policy in sync with the persisted frontend setting. */
export function useWindowBehaviorSync(): void {
  const keepInSystemTray = useSettingsStore((state) => state.keepInSystemTray)

  useEffect(() => {
    if (!supportsTrayPreference()) return
    void setKeepInSystemTray(keepInSystemTray).catch((error) => {
      console.error('[WindowBehavior] Failed to synchronize tray preference:', error)
    })
  }, [keepInSystemTray])
}

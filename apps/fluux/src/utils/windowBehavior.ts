// @scope.file app.utils.window_behavior
// @hash sha256:eb14b4323345254d
// @ref default app.platform.index sha256:449319cfdb324843
// Wrap Tauri's desktop system-tray preference commands (set_keep_in_tray, get_tray_status) behind the platform capability check, returning null on shells that do not support tray persistence.

import { invoke } from '@tauri-apps/api/core'
import { platform } from '@/platform'

export interface TrayStatus {
  enabled: boolean
  available: boolean
}
export function supportsTrayPreference(): boolean {
  return platform().canKeepInSystemTray
}

export async function setKeepInSystemTray(enabled: boolean): Promise<TrayStatus | null> {
  if (!supportsTrayPreference()) return null
  return invoke<TrayStatus>('set_keep_in_tray', { enabled })
}

export async function getTrayStatus(): Promise<TrayStatus | null> {
  if (!supportsTrayPreference()) return null
  return invoke<TrayStatus>('get_tray_status')
}

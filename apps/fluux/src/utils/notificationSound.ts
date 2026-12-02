// @scope.file app.utils.notification_sound
// @hash sha256:429b209eca100602
// Read the live soundEnabled preference at foreground notification posting time to determine whether OS notifications must be marked silent, complementing the worker-accessible cache used by background Web Push.

import { useSettingsStore } from '@/stores/settingsStore'

/**
 * True when operating-system notifications must not play their own sound.
 *
 * The OS can play its own alert independently of the in-app sound hooks, so
 * foreground delivery reads the preference at posting time. Background Web
 * Push reads the worker-accessible copy through pushSoundPreference instead.
 */
export function osNotificationSilent(): boolean {
  return !useSettingsStore.getState().soundEnabled
}

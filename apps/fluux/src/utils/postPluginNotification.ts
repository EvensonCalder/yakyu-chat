// @scope.file app.utils.post_plugin_notification
// @hash sha256:558a01a71c1837c4
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default app.platform.ios.preview_read_ledger sha256:bf5e4bb05b88ab6b
// @ref default app.utils.notification_sound sha256:429b209eca100602
// Post mobile notifications by awaiting plugin:notification|notify directly so ACL or deserialization errors surface in logs instead of being swallowed by the plugin shim, while routing Android silent alerts to a low-importance channel and gating iOS banners against the preview read ledger and supersession checks.

import { invoke } from '@tauri-apps/api/core'
import { createChannel, Importance, type Options } from '@tauri-apps/plugin-notification'
import { version } from '@tauri-apps/plugin-os'
import i18n from 'i18next'
import { platform } from '@/platform'
import type { MessageRowRef } from '@fluux/sdk'
import { osNotificationSilent } from './notificationSound'
import { reserveIOSNotification, isIOSNotificationCurrent } from '@/platform/ios/previewReadLedger'

const SILENT_CHANNEL_ID = 'fluux-silent'

/**
 * Post a notification through the Tauri notification plugin on mobile.
 * Desktop platforms use native Rust backends so notification clicks can be
 * routed back into the application.
 *
 * Calls the plugin command directly rather than going through the plugin's
 * `sendNotification()`: that wrapper is synchronous (`(options) => void`) and
 * builds `new window.Notification(...)`, whose injected shim starts the invoke
 * inside a floating async IIFE and drops the promise. A rejected command — ACL
 * denial, a payload that fails to deserialize into `NotificationData` — was
 * therefore swallowed with no trace on any platform. Awaiting it here puts the
 * failure on the console, which main.rs forwards into fluux.log so it shows up
 * in bug reports.
 *
 * The payload is what the shim would have sent: `{ options }` with `title`
 * already merged in by the caller.
 *
 * Scope note: this can only observe failures up to the command boundary. The
 * mobile plugin owns the later OS delivery lifecycle.
 *
 * Never rejects: callers post notifications fire-and-forget, and a failed
 * banner must not break message handling.
 */
export async function postPluginNotification(
  options: Options, selected?: MessageRowRef, superseded: () => boolean | Promise<boolean> = () => false,
  stores?: Parameters<typeof reserveIOSNotification>[5],
): Promise<void> {
  try {
    if (platform().os === 'android' && osNotificationSilent() && !(Number.parseInt(version(), 10) < 8)) {
      await createChannel({
        id: SILENT_CHANNEL_ID,
        name: i18n.t('settings.notifications'),
        importance: Importance.Low,
        vibration: false,
      })
      options = { ...options, channelId: SILENT_CHANNEL_ID }
    }
    const extra = options.extra
    if (platform().os === 'ios' && extra?.navType === 'conversation' && typeof extra.navTarget === 'string' && typeof extra.messageId === 'string' && typeof extra.accountId === 'string') {
      const id = options.id ?? (crypto.getRandomValues(new Uint32Array(1))[0] & 0x7fffffff)
      const scope: [] | [NonNullable<typeof stores>] = stores ? [stores] : []
      if (!await reserveIOSNotification(extra.navTarget, extra.messageId, extra.accountId, String(id), selected, ...scope)) return
      if (!isIOSNotificationCurrent(extra.navTarget, extra.messageId, extra.accountId, selected, ...scope)) return
      options = { ...options, id }
    }
    if (await superseded()) return
    await invoke('plugin:notification|notify', { options })
  } catch (error) {
    console.error('[Notifications] Plugin notification failed:', error)
  }
}

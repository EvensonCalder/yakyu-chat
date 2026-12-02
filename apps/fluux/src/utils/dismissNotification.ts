// @scope.file app.utils.dismiss_notification
// @hash sha256:8f26189cd9864d28
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default app.utils.notification_navigation sha256:c4e532a55a743711
// @ref default app.utils.tauri_platform sha256:b816102598c3e0bb
// @ref default app.utils.web_notification sha256:8b6e91f8d1ff4e17
// @ref default sdk.core.jid sha256:c00739073e04c890
// Best-effort per-conversation notification dismissal routing to native desktop Tauri commands, iOS push plugin dismissal, or Web Service Worker tag lookup without disturbing other conversations.
import { connectionStore, getBareJid } from '@fluux/sdk'
import { isMobileTauri } from '@/utils/tauriPlatform'
import { webTag, type NavType } from './notificationNavigation'
import { serviceWorkerRegistration } from './webNotification'
import { platform } from '@/platform'

export type { NavType }

/** Notifications live in the OS notification centre, so dismissal is native.
 *  Read at call time so a test can state a host per case. */
function inTauri(): boolean {
  return platform().notificationsManagedByOS
}

/**
 * Remove the delivered notification(s) for a single conversation/room when it
 * is read, leaving other conversations' notifications untouched. Best-effort
 * and platform-specific:
 * - Desktop Tauri: native backend, grouped by account + conversation.
 *   Windows currently treats the command as best-effort because the inbox
 *   WinRT wrapper does not expose notification history tags.
 * - iOS: the push plugin removes delivered pushes and local notifications
 *   for the conversation. Only store-confirmed read callbacks set `read` for
 *   the account-checked, content-free widget diagnostic; navigation does not.
 * - Android: no-op.
 * - Web (PWA): service worker registration, keyed by tag.
 */
export async function dismissNotification(navType: NavType, navTarget: string, options: { read?: boolean; accountId?: string | null } = {}): Promise<void> {
  try {
    const jid = options.accountId === undefined ? connectionStore.getState().jid : options.accountId
    const accountId = jid ? getBareJid(jid) : null
    if (inTauri()) {
      if (await isMobileTauri()) {
        if (!platform().usesNativePush) return
        const { invoke } = await import('@tauri-apps/api/core')
        await invoke('plugin:push|dismiss_notifications', {
          target: navTarget,
          ...(accountId ? { account: accountId } : {}),
          ...(options.read && accountId ? { read: true } : {}),
        })
        return
      }
      const { invoke } = await import('@tauri-apps/api/core')
      await invoke('dismiss_notifications', {
        navType,
        navTarget,
        accountId,
      })
      return
    }

    // Web PWA: notifications were posted via ServiceWorkerRegistration.showNotification.
    const registration = await serviceWorkerRegistration()
    if (registration) {
      const notifications = await registration.getNotifications({
        tag: webTag(navType, navTarget, options.accountId === undefined && (navType === 'conversation' || navType === 'room') ? undefined : accountId),
      })
      notifications.forEach((n) => n.close())
    }
  } catch {
    // Best-effort: dismissing a read notification is a nice-to-have.
  }
}

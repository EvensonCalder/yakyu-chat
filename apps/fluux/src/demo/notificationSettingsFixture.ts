// @scope.file app.demo.notification_settings_fixture
// @hash sha256:d49fbde6d6b7ad5d
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Installs deterministic Tauri IPC and platform mocks for the Notifications panel browser journey without reading or altering host OS settings.

/** Controlled OS responses for the Notifications panel browser journey.
 * These SDK-shaped states never query or change the computer's permissions.
 */
import { mockIPC, mockWindows } from '@tauri-apps/api/mocks'
import { setPlatformForTesting, type PlatformOS, type PlatformShell } from '@/platform'

export function installNotificationSettingsFixture(
  authorization = 'granted', badges = 'disabled',
  host: { shell: PlatformShell; os: PlatformOS } = { shell: 'desktop', os: 'macos' },
) {
  const fixture = {
    authorization, badges, alerts: 'enabled', alertStyle: 'banner', calls: [] as string[], failOpen: false, failRead: false,
  }
  setPlatformForTesting(host)
  Object.assign(window, { __TAURI_OS_PLUGIN_INTERNALS__: { platform: host.os, version: '26.0' } })
  mockWindows('main')
  mockIPC(command => {
    fixture.calls.push(command)
    if (command === 'notification_settings_state') {
      if (fixture.failRead) throw new Error('Settings read failed')
      return { authorization: fixture.authorization, badges: fixture.badges, alerts: fixture.alerts, alertStyle: fixture.alertStyle }
    }
    if (command === 'notification_permission_state') return fixture.authorization
    if (command === 'plugin:notification|is_permission_granted') return fixture.authorization === 'granted'
    if (command === 'get_tray_status') return { enabled: true, available: true }
    if (command === 'request_notification_permission') {
      fixture.authorization = 'granted'
      return 'granted'
    }
    if (command === 'open_notification_settings' && fixture.failOpen) throw new Error('Opening failed')
    // The full desktop shell also lists pending shares. No shares in this fixture.
    if (command === 'plugin:share-inbox|list') return []
    return undefined
  }, { shouldMockEvents: true })
  return fixture
}

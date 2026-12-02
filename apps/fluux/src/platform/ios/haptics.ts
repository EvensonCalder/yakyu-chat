// @scope.file app.platform.ios.haptics
// @hash sha256:bc1e7c7ac1d52018
// @ref default app.platform.index sha256:449319cfdb324843
// Fire-and-forget trigger for iOS native haptic feedback (`contextMenu`, `selection`) gated by `platform().nativeHaptics`.
// Swallows IPC failures so optional haptics never alter or fail an accepted user action.

import { platform } from '@/platform'
/** Feedback is optional and cannot change the result of an accepted action. */
export function iosHaptic(kind: 'contextMenu' | 'selection'): void {
  if (!platform().nativeHaptics) return
  void import('@tauri-apps/api/core').then(({ invoke }) => {
    if (platform().nativeHaptics) return invoke('plugin:ios-feedback|haptic', { kind })
  }).catch(() => {})
}

// @scope.file app.platform.ios.haptics
// @hash sha256:a6d2bf191fb8a39e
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

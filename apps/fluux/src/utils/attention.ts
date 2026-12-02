// @scope.file app.utils.attention
// @hash sha256:28c13f979acb3bc4
// @ref default app.platform.index sha256:449319cfdb324843
// Requests best-effort native taskbar attention via dynamic Tauri window import only when the platform supports it and the app window is not visible.
import { connectionStore } from '@fluux/sdk'
import { platform } from '@/platform'

/** Request persistent Windows taskbar attention for an unfocused Fluux window. */
export function requestAttention(windowVisible = connectionStore.getState().windowVisible): void {
  if (!platform().canRequestWindowAttention || windowVisible) return

  void import('@tauri-apps/api/window')
    .then(({ getCurrentWindow, UserAttentionType }) =>
      getCurrentWindow().requestUserAttention(UserAttentionType.Critical),
    )
    .catch(() => {
      // Attention is a best-effort ambient cue; notification delivery continues.
    })
}

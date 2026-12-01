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

// @scope.file app.ui.emoji_picker_preload
// @hash sha256:d93949d2b72b520d
// @implements spec.emoji_picker sha256:0f20c76a20defac6
// @ref app.ui.emoji_picker sha256:fef7f34f19362966 : Preload and render EmojiPicker synchronously once loaded so React 19 never applies its 300ms Suspense throttle on first click.
// Share one preloaded EmojiPicker chunk across all five picker entry points, warming the native grid during idle and bypassing Suspense once resolved.
import { createElement, lazy, Suspense, type ComponentType } from 'react'
import type { EmojiPickerProps } from '../EmojiPicker'

let loadedEmojiPicker: ComponentType<EmojiPickerProps> | null = null
let pendingLoad: Promise<{ default: ComponentType<EmojiPickerProps> }> | null = null

export function loadEmojiPicker(warmCache = false): Promise<{ default: ComponentType<EmojiPickerProps> }> {
  if (loadedEmojiPicker) {
    return Promise.resolve({ default: loadedEmojiPicker })
  }
  if (!pendingLoad) {
    pendingLoad = import('../EmojiPicker').then((mod) => {
      loadedEmojiPicker = mod.EmojiPicker
      if (warmCache && Object.prototype.hasOwnProperty.call(mod, 'preloadEmojiPicker') && typeof mod.preloadEmojiPicker === 'function') {
        mod.preloadEmojiPicker()
      }
      return { default: mod.EmojiPicker }
    })
  }
  return pendingLoad
}

const ReactLazyEmojiPicker = lazy(() => loadEmojiPicker(false))

/**
 * Renders EmojiPicker synchronously once its chunk has been preloaded so React 19
 * never applies its 300ms Suspense fallback throttle on first click. Falls back
 * to React.lazy + Suspense only if the user clicks before the preload finishes.
 */
export function LazyEmojiPicker(props: EmojiPickerProps) {
  if (loadedEmojiPicker) {
    return createElement(loadedEmojiPicker, props)
  }
  return (
    <Suspense fallback={null}>
      <ReactLazyEmojiPicker {...props} />
    </Suspense>
  )
}

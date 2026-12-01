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

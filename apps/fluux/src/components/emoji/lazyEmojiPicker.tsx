// @scope.file app.ui.emoji_picker_preload
// @hash sha256:5d714fa7f7b7eed5
// @implements spec.emoji_picker sha256:23ffb61304d35444
// @ref app.ui.emoji_picker sha256:79fed257647ab5e4 : Share the resolved picker component across its entry points.
// Publish the shared lazy picker as soon as its code loads and reuse its grid across opens while artwork decodes independently.
import { createElement, lazy, Suspense, type ComponentType } from 'react'
import type { EmojiPickerProps } from '../EmojiPicker'

let loadedEmojiPicker: ComponentType<EmojiPickerProps> | null = null
let loadedPreloadFn: (() => void) | null = null
let cacheWarmed = false
let pendingLoad: Promise<{ default: ComponentType<EmojiPickerProps> }> | null = null

function runWarmCacheOnce(): void {
  if (cacheWarmed || !loadedPreloadFn) return
  cacheWarmed = true
  loadedPreloadFn()
}

export function loadEmojiPicker(warmCache = false): Promise<{ default: ComponentType<EmojiPickerProps> }> {
  if (loadedEmojiPicker) {
    if (warmCache) runWarmCacheOnce()
    return Promise.resolve({ default: loadedEmojiPicker })
  }
  if (!pendingLoad) {
    pendingLoad = import('../EmojiPicker').then((mod) => {
      loadedEmojiPicker = mod.EmojiPicker
      if (Object.prototype.hasOwnProperty.call(mod, 'preloadEmojiPicker') && typeof mod.preloadEmojiPicker === 'function') {
        loadedPreloadFn = mod.preloadEmojiPicker
      }
      if (warmCache) runWarmCacheOnce()
      return { default: mod.EmojiPicker }
    })
  } else if (warmCache) {
    void pendingLoad.then(() => {
      runWarmCacheOnce()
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

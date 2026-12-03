// @scope.file app.hooks.use_inline_gif_activity
// @hash sha256:f234b3ee13bdae7b
// @implements spec.media_attachments sha256:9f279dacaf3b5697
// @ref default app.hooks.use_window_visibility sha256:cdbd67c7a1699163
// Observe inline GIF previews with one intersection observer and one set of foreground listeners. Use the observer's intersection state, including edge contact, to start previews in a focused, visible window.
import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { isWindowForeground } from './useWindowVisibility'

const foregroundListeners = new Set<() => void>()

function publishForeground() {
  foregroundListeners.forEach(listener => listener())
}

function subscribeForeground(listener: () => void): () => void {
  if (foregroundListeners.size === 0) {
    window.addEventListener('focus', publishForeground)
    window.addEventListener('blur', publishForeground)
    document.addEventListener('visibilitychange', publishForeground)
  }
  foregroundListeners.add(listener)
  return () => {
    foregroundListeners.delete(listener)
    if (foregroundListeners.size === 0) {
      window.removeEventListener('focus', publishForeground)
      window.removeEventListener('blur', publishForeground)
      document.removeEventListener('visibilitychange', publishForeground)
    }
  }
}

let observer: IntersectionObserver | undefined
const intersectionListeners = new Map<Element, (visible: boolean) => void>()

export function useInlineGifActivity<ElementType extends HTMLElement = HTMLDivElement>() {
  const ref = useRef<ElementType>(null)
  const foreground = useSyncExternalStore(subscribeForeground, isWindowForeground, () => false)
  const [inViewport, setInViewport] = useState(() => typeof IntersectionObserver === 'undefined')

  useEffect(() => {
    const element = ref.current
    if (!element || typeof IntersectionObserver === 'undefined') return

    observer ??= new IntersectionObserver(entries => {
      for (const entry of entries) {
        intersectionListeners.get(entry.target)?.(entry.isIntersecting)
      }
    })
    intersectionListeners.set(element, setInViewport)
    observer.observe(element)
    return () => {
      intersectionListeners.delete(element)
      observer?.unobserve(element)
      if (intersectionListeners.size === 0) {
        observer?.disconnect()
        observer = undefined
      }
    }
  }, [])

  return { ref, inViewport, active: foreground && inViewport }
}

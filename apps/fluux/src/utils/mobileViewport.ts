// @scope.file app.utils.mobile_viewport
// @hash sha256:7c819a80185358d0
// @ref default app.platform.index sha256:89e1a64e265e0a8e
// Pins the native mobile shell root to `window.visualViewport` bounds during on-screen keyboard presentation (ignoring pinch-zoom) and tracks `data-keyboard-docked` on mobile web/PWA so bottom safe-area insets collapse cleanly above the virtual keyboard.
import { isMobileDevice, platform } from '@/platform'

const KEYBOARD_MIN_SHRINK_PX = 150
const KEYBOARD_FOCUSED_SHRINK_PX = 110

function isEditableElement(el: Element | null): boolean {
  if (!el) return false
  if (el instanceof HTMLTextAreaElement) return !el.readOnly && !el.disabled
  if (el instanceof HTMLInputElement) {
    return (
      !el.readOnly &&
      !el.disabled &&
      el.type !== 'checkbox' &&
      el.type !== 'radio' &&
      el.type !== 'button' &&
      el.type !== 'submit' &&
      el.type !== 'file'
    )
  }
  return el instanceof HTMLElement && el.isContentEditable
}

/** Keep `data-keyboard-docked` in sync on mobile web/PWA where no native shell
 * plugin reports keyboard visibility, so `.composer-form.pb-safe*` drops the
 * home-indicator inset while the virtual keyboard covers the bottom edge.
 */
function installMobileWebKeyboardDocked(viewport: VisualViewport): () => void {
  const docEl = document.documentElement
  const hadPrevious = Object.prototype.hasOwnProperty.call(docEl.dataset, 'keyboardDocked')
  const previousValue = docEl.dataset.keyboardDocked
  let lastWidth = window.innerWidth
  let baselineHeight = Math.max(window.innerHeight, viewport.height)

  const update = () => {
    if (viewport.scale !== 1) return
    if (Math.abs(window.innerWidth - lastWidth) > 1) {
      lastWidth = window.innerWidth
      baselineHeight = Math.max(window.innerHeight, viewport.height)
    } else {
      baselineHeight = Math.max(baselineHeight, window.innerHeight, viewport.height)
    }
    const shrink = Math.max(baselineHeight - viewport.height, window.innerHeight - viewport.height)
    const docked =
      shrink >= KEYBOARD_MIN_SHRINK_PX ||
      (shrink >= KEYBOARD_FOCUSED_SHRINK_PX && isEditableElement(document.activeElement))
    const state = docked ? 'true' : 'false'
    if (docEl.dataset.keyboardDocked !== state) docEl.dataset.keyboardDocked = state
  }

  viewport.addEventListener('resize', update)
  viewport.addEventListener('scroll', update)
  window.addEventListener('resize', update)
  document.addEventListener('focusin', update)
  document.addEventListener('focusout', update)
  update()

  return () => {
    viewport.removeEventListener('resize', update)
    viewport.removeEventListener('scroll', update)
    window.removeEventListener('resize', update)
    document.removeEventListener('focusin', update)
    document.removeEventListener('focusout', update)
    if (hadPrevious && previousValue !== undefined) {
      docEl.dataset.keyboardDocked = previousValue
    } else {
      delete docEl.dataset.keyboardDocked
    }
  }
}

/** Keep the native mobile shell inside the area left visible by the keyboard.
 * WKWebView can pan its layout viewport to reveal a focused input even when
 * the document has overflow:hidden. The status-bar inset must move with the
 * visible viewport, rather than scrolling out of view with the document.
 */
export function installMobileViewport(): () => void {
  const viewport = window.visualViewport
  if (!viewport) return () => {}

  const current = platform()
  if (current.shell === 'web' && isMobileDevice()) {
    return installMobileWebKeyboardDocked(viewport)
  }

  const root = document.getElementById('root')
  if (current.shell !== 'mobile' || !root) return () => {}

  const previous = {
    position: root.style.position,
    top: root.style.top,
    left: root.style.left,
    right: root.style.right,
    height: root.style.height,
  }

  const update = () => {
    // Preserve the full layout while zooming; resizing to the magnified area
    // would reflow content and prevent the user from panning over it.
    if (viewport.scale !== 1) return
    Object.assign(root.style, {
      position: 'fixed',
      top: `${viewport.offsetTop}px`,
      left: '0',
      right: '0',
      height: `${viewport.height}px`,
    })
  }

  viewport.addEventListener('resize', update)
  viewport.addEventListener('scroll', update)
  update()

  return () => {
    viewport.removeEventListener('resize', update)
    viewport.removeEventListener('scroll', update)
    Object.assign(root.style, previous)
  }
}

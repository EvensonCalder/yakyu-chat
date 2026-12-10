// @scope.file app.utils.ime
// @hash sha256:f8b1486f2497ca11
// Detect active IME composition key events across native KeyboardEvent and React.KeyboardEvent (including WebKit/Chromium keyCode 229 fallback) so CJK Enter/Escape/Arrow keys never trigger shortcuts or overlay dismissal mid-composition.

export interface MaybeImeKeyboardEvent {
  isComposing?: boolean
  keyCode?: number
  nativeEvent?: { isComposing?: boolean; keyCode?: number }
}

/**
 * Returns true while an IME composition session owns the keyboard event.
 * Checks `nativeEvent.isComposing`, `event.isComposing`, and the legacy
 * `keyCode === 229` sentinel emitted by WebKit/Chromium during composition.
 */
export function isImeComposingKey(e: MaybeImeKeyboardEvent): boolean {
  return Boolean(
    e.nativeEvent?.isComposing ||
    e.isComposing ||
    e.keyCode === 229 ||
    e.nativeEvent?.keyCode === 229,
  )
}

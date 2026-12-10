import { describe, it, expect } from 'vitest'
import { isImeComposingKey } from './ime'

describe('isImeComposingKey', () => {
  it('returns true when event.isComposing is true', () => {
    expect(isImeComposingKey({ isComposing: true, keyCode: 13 })).toBe(true)
  })

  it('returns true when nativeEvent.isComposing is true', () => {
    expect(isImeComposingKey({ isComposing: false, nativeEvent: { isComposing: true } })).toBe(true)
  })

  it('returns true when keyCode or nativeEvent.keyCode is 229 (IME Process key)', () => {
    expect(isImeComposingKey({ keyCode: 229 })).toBe(true)
    expect(isImeComposingKey({ nativeEvent: { keyCode: 229 } })).toBe(true)
  })

  it('returns false for ordinary non-composing keyboard events', () => {
    expect(isImeComposingKey({ isComposing: false, keyCode: 13, nativeEvent: { isComposing: false, keyCode: 13 } })).toBe(false)
    expect(isImeComposingKey({})).toBe(false)
  })
})

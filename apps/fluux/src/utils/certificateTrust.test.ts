import { describe, it, expect } from 'vitest'
import { formatFingerprint, normalizeFingerprint } from './certificateTrust'

const digits = 'ab01'.repeat(16)

describe('formatFingerprint', () => {
  it('leaves a space after every eight bytes', () => {
    expect(formatFingerprint(digits)).toBe(
      'AB:01:AB:01:AB:01:AB:01: AB:01:AB:01:AB:01:AB:01: AB:01:AB:01:AB:01:AB:01: AB:01:AB:01:AB:01:AB:01',
    )
  })
})

describe('normalizeFingerprint', () => {
  it('ignores case, colons and spaces', () => {
    expect(normalizeFingerprint(formatFingerprint(digits))).toBe(digits)
    expect(normalizeFingerprint(` ${digits.toUpperCase()} `)).toBe(digits)
    expect(normalizeFingerprint(digits.match(/.{4}/g)!.join(' '))).toBe(digits)
  })

  it.each([digits.slice(1), digits + 'a', 'g' + digits.slice(1), ''])('refuses %j', (value) => {
    expect(normalizeFingerprint(value)).toBeNull()
  })
})

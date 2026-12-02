// @scope.file omemo.primitives.bytes
// @hash sha256:fc214b05237fd9cd
// Defines the injected Rng type and low-level byte utilities (concatenation, big-endian uint32 encoding, and constant-time-style fixed-length equality) shared across cryptographic primitives.

/** Injected randomness. Production passes a CSPRNG; tests pass a deterministic source. */
export type Rng = (n: number) => Uint8Array

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  let total = 0
  for (const a of arrays) total += a.length
  const out = new Uint8Array(total)
  let off = 0
  for (const a of arrays) {
    out.set(a, off)
    off += a.length
  }
  return out
}

/** Constant-time-ish equality. Length leak is acceptable (public-length data). */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

export function u32be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff])
}

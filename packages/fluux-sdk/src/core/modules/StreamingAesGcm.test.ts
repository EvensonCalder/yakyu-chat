import { describe, it, expect } from 'vitest'
import {
  encryptStream,
  decryptStream,
  StreamingAesGcmEncryptor,
  StreamingAesGcmDecryptor,
  MAX_GCM_BLOCKS,
  inc32By,
} from './StreamingAesGcm'
import { encryptFile, decryptFile } from './MediaEncryption'

function makePattern(length: number, seed = 0x29): Uint8Array {
  const out = new Uint8Array(length)
  for (let i = 0; i < length; i++) {
    out[i] = (seed + i * 31 + (i >> 4) * 13) & 0xff
  }
  return out
}

async function* chunkedSource(data: Uint8Array, chunkSizes: number[]): AsyncGenerator<Uint8Array> {
  let offset = 0
  let idx = 0
  while (offset < data.length) {
    const size = chunkSizes[idx % chunkSizes.length]
    idx++
    const end = Math.min(offset + size, data.length)
    // Copy slice so any accidental mutation of input buffers is caught
    yield data.slice(offset, end)
    offset = end
  }
}

function concatChunks(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0)
  const out = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    out.set(c, offset)
    offset += c.length
  }
  return out
}

describe('StreamingAesGcm (NIST SP 800-38D byte-identical to WebCrypto AES-256-GCM)', () => {
  it.each([0, 1, 7, 15, 16, 17, 31, 32, 33, 1023, 65537, 262149])(
    'encryptStream output is decrypted identically by native WebCrypto decryptFile (size=%i)',
    async (size) => {
      const plaintext = makePattern(size, 0x13)
      const outChunks: Uint8Array[] = []
      const { key, iv, totalBytes } = await encryptStream(
        chunkedSource(plaintext, [7, 13, 1009, 3, 65537, 19]),
        (chunk) => {
          outChunks.push(chunk.slice())
        },
      )

      expect(key.length).toBe(32)
      expect(iv.length).toBe(12)
      expect(totalBytes).toBe(size + 16)

      const ciphertext = concatChunks(outChunks)
      expect(ciphertext.length).toBe(size + 16)

      // Independent reference verification via WebCrypto AES-GCM
      const decrypted = await decryptFile(ciphertext, key, iv)
      expect(decrypted).toEqual(plaintext)
    },
  )

  it.each([0, 1, 15, 16, 17, 1025, 131079])(
    'decryptStream decrypts native WebCrypto encryptFile output identically across irregular chunks (size=%i)',
    async (size) => {
      const plaintext = makePattern(size, 0x71)
      const { ciphertext, key, iv } = await encryptFile(plaintext)

      const recoveredChunks: Uint8Array[] = []
      await decryptStream(
        chunkedSource(ciphertext, [1, 5, 16, 17, 4093, 65535]),
        key,
        iv,
        (chunk) => {
          recoveredChunks.push(chunk.slice())
        },
      )

      const recovered = concatChunks(recoveredChunks)
      expect(recovered).toEqual(plaintext)
    },
  )

  it('produces exact byte-for-byte identical ciphertext as WebCrypto AES-GCM for the same key/IV', async () => {
    const plaintext = makePattern(70_003, 0x42)
    const { ciphertext: webCryptoCt, key, iv } = await encryptFile(plaintext)

    const enc = await StreamingAesGcmEncryptor.create(key, iv)
    const parts: Uint8Array[] = []
    for await (const chunk of chunkedSource(plaintext, [11, 257, 16384, 9])) {
      const c = await enc.update(chunk)
      if (c.length > 0) parts.push(c)
    }
    parts.push(await enc.finalize())

    const streamingCt = concatChunks(parts)
    expect(streamingCt).toEqual(webCryptoCt)
  })

  it('rejects tampered ciphertext (first, middle, last byte, and tag byte)', async () => {
    const plaintext = makePattern(40_000, 0x99)
    const { ciphertext, key, iv } = await encryptFile(plaintext)

    for (const flipIndex of [0, 15, 16, Math.floor(ciphertext.length / 2), ciphertext.length - 17, ciphertext.length - 1]) {
      const tampered = ciphertext.slice()
      tampered[flipIndex] ^= 0x01

      await expect(
        decryptStream(
          chunkedSource(tampered, [4096, 1001]),
          key,
          iv,
          () => {},
        ),
      ).rejects.toThrow(/authentication|tag|decrypt/i)
    }
  })

  it('rejects truncated ciphertext shorter than the 16-byte GCM tag', async () => {
    const key = makePattern(32, 1)
    const iv = makePattern(12, 2)
    const shortInput = makePattern(15, 3)

    await expect(
      decryptStream(chunkedSource(shortInput, [5]), key, iv, () => {}),
    ).rejects.toThrow(/short|tag|16/i)
  })

  it('rejects wrong key or wrong IV length', async () => {
    await expect(StreamingAesGcmEncryptor.create(new Uint8Array(16), new Uint8Array(12))).rejects.toThrow(/32/)
    await expect(StreamingAesGcmEncryptor.create(new Uint8Array(32), new Uint8Array(8))).rejects.toThrow(/12/)
    await expect(StreamingAesGcmDecryptor.create(new Uint8Array(16), new Uint8Array(12))).rejects.toThrow(/32/)
    await expect(StreamingAesGcmDecryptor.create(new Uint8Array(32), new Uint8Array(16))).rejects.toThrow(/12/)
  })

  it('enforces the NIST SP 800-38D 32-bit counter limit without silent wraparound', async () => {
    // inc32By advances up to 0xFFFFFFFF and throws before wrapping to 0.
    const counter = new Uint8Array(16)
    const view = new DataView(counter.buffer)
    view.setUint32(12, 0xffff_fffe, false)
    inc32By(counter, 1)
    expect(view.getUint32(12, false)).toBe(0xffff_ffff)
    expect(() => inc32By(counter, 1)).toThrow(/counter overflow/i)
    expect(view.getUint32(12, false)).toBe(0xffff_ffff)

    // Encryptor: last valid block (2^32 - 2) succeeds, any extra byte throws before wrap.
    const key = makePattern(32, 0x51)
    const iv = makePattern(12, 0x62)
    const enc = await StreamingAesGcmEncryptor.create(key, iv)
    const encInternal = enc as unknown as { blocksUsed: number; counter: Uint8Array }
    encInternal.blocksUsed = MAX_GCM_BLOCKS - 1
    new DataView(encInternal.counter.buffer).setUint32(12, 0xffff_ffff, false)

    const lastBlock = await enc.update(makePattern(16, 0x73))
    expect(lastBlock.length).toBe(16)
    await expect(enc.update(new Uint8Array([0x01]))).rejects.toThrow(/counter overflow/i)
    const tag = await enc.finalize()
    expect(tag.length).toBe(16)

    // Decryptor: exceeding MAX_GCM_BLOCKS throws an explicit counter overflow error.
    const dec = await StreamingAesGcmDecryptor.create(key, iv)
    const decInternal = dec as unknown as { blocksUsed: number; counter: Uint8Array }
    decInternal.blocksUsed = MAX_GCM_BLOCKS - 1
    new DataView(decInternal.counter.buffer).setUint32(12, 0xffff_ffff, false)

    // 17 body bytes + 16 tag bytes = 33 bytes requires 2 blocks > 1 remaining block.
    await expect(dec.update(makePattern(33, 0x84))).rejects.toThrow(/counter overflow/i)
  })
})

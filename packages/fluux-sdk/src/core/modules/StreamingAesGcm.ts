// @scope.file sdk.media.streaming_aes_gcm
// @hash sha256:9c40a11e90a381ca
// @implements spec.encrypted_media sha256:b42e1b21e2aa922c
// Keep the authentication tag at the end while encrypting or decrypting bounded chunks within the NIST 2^32-2 block counter limit.

/**
 * Streaming AES-256-GCM (NIST SP 800-38D) compatible byte-for-byte with
 * WebCrypto `AES-GCM`, XEP-0448 (`urn:xmpp:ciphers:aes-256-gcm-nopadding:0`),
 * and XEP-0454 (`aesgcm://`).
 *
 * Uses hardware-accelerated WebCrypto `AES-CTR` for bulk payload encryption/decryption
 * and an incremental 4-bit Shoup-table GHASH over GF(2^128) for authentication.
 * Memory usage stays O(chunkSize) (~1-2 MiB) regardless of file size (200 MiB+).
 */

const KEY_BYTES = 32
const IV_BYTES = 12
const BLOCK_BYTES = 16
const TAG_BYTES = 16
/** NIST SP 800-38D §5.2.1.1: max 2^32 - 2 payload blocks (counter values 2..2^32-1). */
export const MAX_GCM_BLOCKS = 0xffff_fffe

function getCrypto(): Crypto {
  if (typeof globalThis.crypto?.subtle === 'undefined') {
    throw new Error('StreamingAesGcm: WebCrypto subtle API is not available in this environment')
  }
  return globalThis.crypto
}

function asBufferSource(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i]
  }
  return diff === 0
}

/**
 * Add `blocks` to the big-endian 32-bit counter in bytes [12..16] (NIST inc_32),
 * throwing before 32-bit wraparound rather than silently wrapping into J0.
 */
export function inc32By(counter: Uint8Array, blocks: number): void {
  if (!Number.isSafeInteger(blocks) || blocks < 0) {
    throw new Error(`StreamingAesGcm: invalid counter block increment (${blocks})`)
  }
  const view = new DataView(counter.buffer, counter.byteOffset, counter.byteLength)
  const current = view.getUint32(12, false)
  const next = current + blocks
  if (next > 0xffff_ffff) {
    throw new Error('StreamingAesGcm: AES-GCM counter overflow (exceeded 2^32 - 2 blocks limit)')
  }
  view.setUint32(12, next, false)
}

function assertCounterCapacity(blocksUsed: number, blocksNeeded: number): void {
  if (blocksUsed + blocksNeeded > MAX_GCM_BLOCKS) {
    throw new Error('StreamingAesGcm: AES-GCM counter overflow (exceeded 2^32 - 2 blocks limit)')
  }
}

// ---------------------------------------------------------------------------
// Incremental GHASH over GF(2^128) using 4-bit Shoup table (NIST SP 800-38D)
// ---------------------------------------------------------------------------

/** Multiply a 128-bit element (4 x uint32 BE) by x in GCM's bit-reflected GF(2^128). */
function mulX(w0: number, w1: number, w2: number, w3: number): [number, number, number, number] {
  const carry = w3 & 1
  const n3 = (w3 >>> 1) | ((w2 & 1) << 31)
  const n2 = (w2 >>> 1) | ((w1 & 1) << 31)
  const n1 = (w1 >>> 1) | ((w0 & 1) << 31)
  const n0 = (w0 >>> 1) ^ (carry ? 0xe1000000 : 0)
  return [n0 >>> 0, n1 >>> 0, n2 >>> 0, n3 >>> 0]
}

/** Precomputed 4-bit reduction table for shifting right by 4 bits in GF(2^128). */
const R4 = (() => {
  const table = new Uint32Array(16)
  for (let i = 0; i < 16; i++) {
    let w0 = 0
    let w3 = i
    for (let bit = 0; bit < 4; bit++) {
      const carry = w3 & 1
      w3 >>>= 1
      w0 = ((w0 >>> 1) ^ (carry ? 0xe1000000 : 0)) >>> 0
    }
    table[i] = w0
  }
  return table
})()

class IncrementalGhash {
  // 16-entry Shoup table: entry k stores (k * H) as 4 x uint32 big-endian words
  private readonly table = new Uint32Array(16 * 4)
  // Running GHASH state Y (4 x uint32 big-endian words)
  private y0 = 0
  private y1 = 0
  private y2 = 0
  private y3 = 0
  // Partial block carry (0..15 bytes)
  private readonly carry = new Uint8Array(BLOCK_BYTES)
  private carryLen = 0
  private totalBytes = 0

  constructor(h: Uint8Array) {
    const view = new DataView(h.buffer, h.byteOffset, h.byteLength)
    // M[8] = H (bit 0 = MSB of 4-bit nibble 0b1000)
    let w0 = view.getUint32(0, false)
    let w1 = view.getUint32(4, false)
    let w2 = view.getUint32(8, false)
    let w3 = view.getUint32(12, false)

    for (const bit of [8, 4, 2, 1]) {
      const off = bit * 4
      this.table[off] = w0
      this.table[off + 1] = w1
      this.table[off + 2] = w2
      this.table[off + 3] = w3
      ;[w0, w1, w2, w3] = mulX(w0, w1, w2, w3)
    }

    for (let i = 3; i < 16; i++) {
      const lsb = i & -i
      if (lsb === i) continue
      const rest = i ^ lsb
      const dst = i * 4
      const a = lsb * 4
      const b = rest * 4
      this.table[dst] = this.table[a] ^ this.table[b]
      this.table[dst + 1] = this.table[a + 1] ^ this.table[b + 1]
      this.table[dst + 2] = this.table[a + 2] ^ this.table[b + 2]
      this.table[dst + 3] = this.table[a + 3] ^ this.table[b + 3]
    }
  }

  private ghashBlock(block: Uint8Array, offset: number): void {
    const b0 = ((block[offset] << 24) | (block[offset + 1] << 16) | (block[offset + 2] << 8) | block[offset + 3]) >>> 0
    const b1 = ((block[offset + 4] << 24) | (block[offset + 5] << 16) | (block[offset + 6] << 8) | block[offset + 7]) >>> 0
    const b2 = ((block[offset + 8] << 24) | (block[offset + 9] << 16) | (block[offset + 10] << 8) | block[offset + 11]) >>> 0
    const b3 = ((block[offset + 12] << 24) | (block[offset + 13] << 16) | (block[offset + 14] << 8) | block[offset + 15]) >>> 0

    const x0 = (this.y0 ^ b0) >>> 0
    const x1 = (this.y1 ^ b1) >>> 0
    const x2 = (this.y2 ^ b2) >>> 0
    const x3 = (this.y3 ^ b3) >>> 0

    let z0 = 0
    let z1 = 0
    let z2 = 0
    let z3 = 0
    const t = this.table

    // Process 32 nibbles from LSB (nibble 0 of x3) to MSB (nibble 7 of x0)
    const words = [x3, x2, x1, x0]
    for (let wi = 0; wi < 4; wi++) {
      let word = words[wi]
      for (let ni = 0; ni < 8; ni++) {
        const nib = word & 0x0f
        word >>>= 4
        const off = nib * 4
        z0 ^= t[off]
        z1 ^= t[off + 1]
        z2 ^= t[off + 2]
        z3 ^= t[off + 3]

        if (wi !== 3 || ni !== 7) {
          const rem = z3 & 0x0f
          z3 = ((z3 >>> 4) | (z2 << 28)) >>> 0
          z2 = ((z2 >>> 4) | (z1 << 28)) >>> 0
          z1 = ((z1 >>> 4) | (z0 << 28)) >>> 0
          z0 = ((z0 >>> 4) ^ R4[rem]) >>> 0
        }
      }
    }

    this.y0 = z0 >>> 0
    this.y1 = z1 >>> 0
    this.y2 = z2 >>> 0
    this.y3 = z3 >>> 0
  }

  update(data: Uint8Array): void {
    if (data.length === 0) return
    this.totalBytes += data.length
    let offset = 0

    if (this.carryLen > 0) {
      const take = Math.min(BLOCK_BYTES - this.carryLen, data.length)
      this.carry.set(data.subarray(0, take), this.carryLen)
      this.carryLen += take
      offset += take
      if (this.carryLen === BLOCK_BYTES) {
        this.ghashBlock(this.carry, 0)
        this.carryLen = 0
      }
    }

    while (offset + BLOCK_BYTES <= data.length) {
      this.ghashBlock(data, offset)
      offset += BLOCK_BYTES
    }

    if (offset < data.length) {
      const remaining = data.length - offset
      this.carry.set(data.subarray(offset), 0)
      this.carryLen = remaining
    }
  }

  finalize(ej0: Uint8Array): Uint8Array {
    if (this.carryLen > 0) {
      this.carry.fill(0, this.carryLen)
      this.ghashBlock(this.carry, 0)
      this.carryLen = 0
    }

    // Length block: [len(AAD) in bits (64-bit BE = 0)][len(C) in bits (64-bit BE)]
    const lenBlock = new Uint8Array(BLOCK_BYTES)
    const view = new DataView(lenBlock.buffer)
    const bitLen = BigInt(this.totalBytes) * 8n
    view.setBigUint64(8, bitLen, false)
    this.ghashBlock(lenBlock, 0)

    const tag = new Uint8Array(TAG_BYTES)
    const tagView = new DataView(tag.buffer)
    tagView.setUint32(0, this.y0, false)
    tagView.setUint32(4, this.y1, false)
    tagView.setUint32(8, this.y2, false)
    tagView.setUint32(12, this.y3, false)
    for (let i = 0; i < TAG_BYTES; i++) {
      tag[i] ^= ej0[i]
    }
    return tag
  }
}

async function initGcmPrimitives(key: Uint8Array, iv: Uint8Array): Promise<{
  ctrKey: CryptoKey
  counter: Uint8Array
  ghash: IncrementalGhash
  ej0: Uint8Array
}> {
  if (key.length !== KEY_BYTES) {
    throw new Error(`StreamingAesGcm: key must be ${KEY_BYTES} bytes, got ${key.length}`)
  }
  if (iv.length !== IV_BYTES) {
    throw new Error(`StreamingAesGcm: iv must be ${IV_BYTES} bytes, got ${iv.length}`)
  }

  const crypto = getCrypto()
  const ctrKey = await crypto.subtle.importKey(
    'raw',
    asBufferSource(key),
    { name: 'AES-CTR' },
    false,
    ['encrypt', 'decrypt'],
  )

  const zeroBlock = new Uint8Array(BLOCK_BYTES)
  // H = AES_K(0^128)
  const h = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-CTR', counter: zeroBlock, length: 32 },
      ctrKey,
      zeroBlock,
    ),
  )

  // J0 = IV || 0x00000001
  const j0 = new Uint8Array(BLOCK_BYTES)
  j0.set(iv, 0)
  j0[15] = 1

  // E_K(J0)
  const ej0 = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-CTR', counter: j0, length: 32 },
      ctrKey,
      zeroBlock,
    ),
  )

  // Payload encryption starts at inc32(J0) = IV || 0x00000002
  const counter = j0.slice()
  inc32By(counter, 1)

  return { ctrKey, counter, ghash: new IncrementalGhash(h), ej0 }
}

/**
 * Streaming AES-256-GCM encryptor. Call `update()` for each plaintext chunk,
 * then `finalize()` once to flush the final partial block + 16-byte GCM tag.
 */
export class StreamingAesGcmEncryptor {
  private readonly carry = new Uint8Array(BLOCK_BYTES)
  private carryLen = 0
  private blocksUsed = 0
  private finalized = false

  private constructor(
    private readonly ctrKey: CryptoKey,
    private readonly counter: Uint8Array,
    private readonly ghash: IncrementalGhash,
    private readonly ej0: Uint8Array,
  ) {}

  static async create(key: Uint8Array, iv: Uint8Array): Promise<StreamingAesGcmEncryptor> {
    const { ctrKey, counter, ghash, ej0 } = await initGcmPrimitives(key, iv)
    return new StreamingAesGcmEncryptor(ctrKey, counter, ghash, ej0)
  }

  async update(plaintextChunk: Uint8Array): Promise<Uint8Array> {
    if (this.finalized) {
      throw new Error('StreamingAesGcmEncryptor: already finalized')
    }
    if (plaintextChunk.length === 0) return new Uint8Array(0)

    const totalLen = this.carryLen + plaintextChunk.length
    assertCounterCapacity(this.blocksUsed, Math.ceil(totalLen / BLOCK_BYTES))

    const alignedLen = totalLen - (totalLen % BLOCK_BYTES)
    if (alignedLen === 0) {
      this.carry.set(plaintextChunk, this.carryLen)
      this.carryLen = totalLen
      return new Uint8Array(0)
    }

    let toEncrypt: Uint8Array
    const remainderLen = totalLen - alignedLen
    if (this.carryLen === 0) {
      toEncrypt = plaintextChunk.subarray(0, alignedLen)
    } else {
      toEncrypt = new Uint8Array(alignedLen)
      toEncrypt.set(this.carry.subarray(0, this.carryLen), 0)
      toEncrypt.set(plaintextChunk.subarray(0, alignedLen - this.carryLen), this.carryLen)
    }

    if (remainderLen > 0) {
      this.carry.set(plaintextChunk.subarray(plaintextChunk.length - remainderLen), 0)
    }
    this.carryLen = remainderLen

    const encrypted = new Uint8Array(
      await getCrypto().subtle.encrypt(
        { name: 'AES-CTR', counter: asBufferSource(this.counter), length: 32 },
        this.ctrKey,
        asBufferSource(toEncrypt),
      ),
    )
    const blocks = alignedLen / BLOCK_BYTES
    this.blocksUsed += blocks
    if (this.blocksUsed < MAX_GCM_BLOCKS) {
      inc32By(this.counter, blocks)
    }
    this.ghash.update(encrypted)
    return encrypted
  }

  async finalize(): Promise<Uint8Array> {
    if (this.finalized) {
      throw new Error('StreamingAesGcmEncryptor: already finalized')
    }
    this.finalized = true

    let tailCiphertext = new Uint8Array(0)
    if (this.carryLen > 0) {
      assertCounterCapacity(this.blocksUsed, 1)
      const partial = this.carry.subarray(0, this.carryLen)
      tailCiphertext = new Uint8Array(
        await getCrypto().subtle.encrypt(
          { name: 'AES-CTR', counter: asBufferSource(this.counter), length: 32 },
          this.ctrKey,
          asBufferSource(partial),
        ),
      )
      this.blocksUsed += 1
      this.ghash.update(tailCiphertext)
      this.carryLen = 0
    }

    const tag = this.ghash.finalize(this.ej0)
    const out = new Uint8Array(tailCiphertext.length + TAG_BYTES)
    out.set(tailCiphertext, 0)
    out.set(tag, tailCiphertext.length)
    return out
  }
}

/**
 * Streaming AES-256-GCM decryptor. Holds back the trailing 16 bytes across
 * chunks as the candidate authentication tag, decrypting body chunks in O(chunk)
 * RAM and verifying the tag in `finalize()`.
 *
 * SECURITY: Callers MUST write emitted plaintext chunks only to a temporary
 * staging location (e.g. OPFS `.tmp`) and MUST delete/discard all plaintext if
 * `finalize()` throws.
 */
export class StreamingAesGcmDecryptor {
  // Trailing 16 bytes held back until EOF so the GCM tag is never emitted as plaintext
  private readonly tail = new Uint8Array(TAG_BYTES)
  private tailLen = 0
  // 0..15 byte carry for 16-byte AES-CTR block alignment
  private readonly carry = new Uint8Array(BLOCK_BYTES)
  private carryLen = 0
  private blocksUsed = 0
  private finalized = false

  private constructor(
    private readonly ctrKey: CryptoKey,
    private readonly counter: Uint8Array,
    private readonly ghash: IncrementalGhash,
    private readonly ej0: Uint8Array,
  ) {}

  static async create(key: Uint8Array, iv: Uint8Array): Promise<StreamingAesGcmDecryptor> {
    const { ctrKey, counter, ghash, ej0 } = await initGcmPrimitives(key, iv)
    return new StreamingAesGcmDecryptor(ctrKey, counter, ghash, ej0)
  }

  private async decryptBodyBytes(bodyBytes: Uint8Array): Promise<Uint8Array> {
    if (bodyBytes.length === 0) return new Uint8Array(0)

    const totalLen = this.carryLen + bodyBytes.length
    assertCounterCapacity(this.blocksUsed, Math.ceil(totalLen / BLOCK_BYTES))

    const alignedLen = totalLen - (totalLen % BLOCK_BYTES)
    if (alignedLen === 0) {
      this.carry.set(bodyBytes, this.carryLen)
      this.carryLen = totalLen
      return new Uint8Array(0)
    }

    let toDecrypt: Uint8Array
    const remainderLen = totalLen - alignedLen
    if (this.carryLen === 0) {
      toDecrypt = bodyBytes.subarray(0, alignedLen)
    } else {
      toDecrypt = new Uint8Array(alignedLen)
      toDecrypt.set(this.carry.subarray(0, this.carryLen), 0)
      toDecrypt.set(bodyBytes.subarray(0, alignedLen - this.carryLen), this.carryLen)
    }

    if (remainderLen > 0) {
      this.carry.set(bodyBytes.subarray(bodyBytes.length - remainderLen), 0)
    }
    this.carryLen = remainderLen

    this.ghash.update(toDecrypt)
    const decrypted = new Uint8Array(
      await getCrypto().subtle.decrypt(
        { name: 'AES-CTR', counter: asBufferSource(this.counter), length: 32 },
        this.ctrKey,
        asBufferSource(toDecrypt),
      ),
    )
    const blocks = alignedLen / BLOCK_BYTES
    this.blocksUsed += blocks
    if (this.blocksUsed < MAX_GCM_BLOCKS) {
      inc32By(this.counter, blocks)
    }
    return decrypted
  }

  async update(ciphertextChunk: Uint8Array): Promise<Uint8Array> {
    if (this.finalized) {
      throw new Error('StreamingAesGcmDecryptor: already finalized')
    }
    if (ciphertextChunk.length === 0) return new Uint8Array(0)

    const combinedLen = this.tailLen + ciphertextChunk.length
    if (combinedLen <= TAG_BYTES) {
      this.tail.set(ciphertextChunk, this.tailLen)
      this.tailLen = combinedLen
      return new Uint8Array(0)
    }

    const emitLen = combinedLen - TAG_BYTES
    let bodyBytes: Uint8Array
    if (emitLen <= this.tailLen) {
      bodyBytes = this.tail.slice(0, emitLen)
      const keepFromTail = this.tailLen - emitLen
      this.tail.copyWithin(0, emitLen, this.tailLen)
      this.tail.set(ciphertextChunk, keepFromTail)
      this.tailLen = TAG_BYTES
    } else {
      bodyBytes = new Uint8Array(emitLen)
      if (this.tailLen > 0) {
        bodyBytes.set(this.tail.subarray(0, this.tailLen), 0)
      }
      const takeFromChunk = emitLen - this.tailLen
      bodyBytes.set(ciphertextChunk.subarray(0, takeFromChunk), this.tailLen)
      this.tail.set(ciphertextChunk.subarray(takeFromChunk), 0)
      this.tailLen = TAG_BYTES
    }

    return this.decryptBodyBytes(bodyBytes)
  }

  async finalize(): Promise<Uint8Array> {
    if (this.finalized) {
      throw new Error('StreamingAesGcmDecryptor: already finalized')
    }
    this.finalized = true

    if (this.tailLen < TAG_BYTES) {
      throw new Error(
        `StreamingAesGcm: ciphertext is too short (${this.tailLen} bytes; minimum ${TAG_BYTES} bytes for GCM tag)`,
      )
    }

    let finalPlaintext = new Uint8Array(0)
    if (this.carryLen > 0) {
      assertCounterCapacity(this.blocksUsed, 1)
      const partial = this.carry.subarray(0, this.carryLen)
      this.ghash.update(partial)
      finalPlaintext = new Uint8Array(
        await getCrypto().subtle.decrypt(
          { name: 'AES-CTR', counter: asBufferSource(this.counter), length: 32 },
          this.ctrKey,
          asBufferSource(partial),
        ),
      )
      this.blocksUsed += 1
      this.carryLen = 0
    }

    const expectedTag = this.ghash.finalize(this.ej0)
    if (!constantTimeEqual(expectedTag, this.tail)) {
      throw new Error('StreamingAesGcm: authentication tag verification failed')
    }
    return finalPlaintext
  }
}

/**
 * Encrypt an async stream of plaintext chunks using a freshly generated one-shot
 * AES-256-GCM key and 12-byte IV.
 */
export async function encryptStream(
  source: AsyncIterable<Uint8Array>,
  onCiphertextChunk: (chunk: Uint8Array) => Promise<void> | void,
): Promise<{ key: Uint8Array; iv: Uint8Array; totalBytes: number }> {
  const crypto = getCrypto()
  const key = new Uint8Array(KEY_BYTES)
  const iv = new Uint8Array(IV_BYTES)
  crypto.getRandomValues(key)
  crypto.getRandomValues(iv)

  const encryptor = await StreamingAesGcmEncryptor.create(key, iv)
  let totalBytes = 0
  for await (const chunk of source) {
    const encrypted = await encryptor.update(chunk)
    if (encrypted.length > 0) {
      totalBytes += encrypted.length
      await onCiphertextChunk(encrypted)
    }
  }
  const tail = await encryptor.finalize()
  if (tail.length > 0) {
    totalBytes += tail.length
    await onCiphertextChunk(tail)
  }
  return { key, iv, totalBytes }
}

/**
 * Decrypt an async stream of AES-256-GCM ciphertext chunks (with trailing 16B tag).
 * Throws if authentication fails; callers MUST discard all emitted plaintext on throw.
 */
export async function decryptStream(
  source: AsyncIterable<Uint8Array>,
  key: Uint8Array,
  iv: Uint8Array,
  onPlaintextChunk: (chunk: Uint8Array) => Promise<void> | void,
): Promise<void> {
  const decryptor = await StreamingAesGcmDecryptor.create(key, iv)
  for await (const chunk of source) {
    const plain = await decryptor.update(chunk)
    if (plain.length > 0) {
      await onPlaintextChunk(plain)
    }
  }
  const tail = await decryptor.finalize()
  if (tail.length > 0) {
    await onPlaintextChunk(tail)
  }
}

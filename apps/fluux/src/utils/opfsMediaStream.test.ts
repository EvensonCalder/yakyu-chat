import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { encryptFile, decryptFile } from '@fluux/sdk'
import { createEncryptedMediaRequest } from './encryptedMediaRequest'
import {
  encryptBlobToOpfsFile,
  decryptResponseToOpfsFile,
  peekOpfsDecryptedFile,
  sweepOpfsTempFiles,
  clearOpfsMediaCache,
  getOpfsMediaCacheSize,
  type OpfsDirectoryHandleLike,
  type OpfsFileHandleLike,
} from './opfsMediaStream'
import { peekWebEncryptedMediaCache, resetMediaUrlCache, resolveWebEncryptedMediaUrl } from './mediaCache'

class InMemoryOpfsFile implements OpfsFileHandleLike {
  readonly kind = 'file' as const
  private data = new Uint8Array(0)
  constructor(public readonly name: string, private readonly writableOnly: boolean) {}

  async createSyncAccessHandle() {
    if (this.writableOnly) throw new Error('Sync handle unavailable')
    let closed = false
    let buf = this.data.slice()
    return {
      write: (chunk: BufferSource, opts?: { at?: number }) => {
        if (closed) throw new Error('handle closed')
        const bytes = chunk instanceof Uint8Array
          ? chunk
          : new Uint8Array(chunk instanceof ArrayBuffer ? chunk : chunk.buffer, chunk instanceof ArrayBuffer ? 0 : chunk.byteOffset, chunk.byteLength)
        const at = opts?.at ?? buf.length
        const needed = at + bytes.length
        if (needed > buf.length) {
          const grown = new Uint8Array(needed)
          grown.set(buf, 0)
          buf = grown
        }
        buf.set(bytes, at)
        this.data = buf
        return bytes.length
      },
      truncate: (size: number) => {
        buf = buf.slice(0, size)
        this.data = buf
      },
      flush: () => {},
      close: () => {
        closed = true
      },
      getSize: () => buf.length,
    }
  }

  async createWritable() {
    let chunks: Uint8Array[] = []
    return {
      write: async (chunk: BufferSource) => {
        const bytes = chunk instanceof Uint8Array
          ? chunk.slice()
          : new Uint8Array(chunk instanceof ArrayBuffer ? chunk : chunk.buffer, chunk instanceof ArrayBuffer ? 0 : chunk.byteOffset, chunk.byteLength).slice()
        chunks.push(bytes)
      },
      close: async () => {
        const total = chunks.reduce((s, c) => s + c.length, 0)
        const out = new Uint8Array(total)
        let off = 0
        for (const c of chunks) {
          out.set(c, off)
          off += c.length
        }
        this.data = out
        chunks = []
      },
      abort: async () => {
        chunks = []
      },
    }
  }

  async getFile(): Promise<File> {
    return new File([this.data.slice()], this.name, { type: 'application/octet-stream' })
  }
}

class InMemoryOpfsDir implements OpfsDirectoryHandleLike {
  readonly kind = 'directory' as const
  private readonly dirs = new Map<string, InMemoryOpfsDir>()
  private readonly files = new Map<string, InMemoryOpfsFile>()

  constructor(public readonly name: string, private readonly writableOnly = false) {}

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<InMemoryOpfsDir> {
    let dir = this.dirs.get(name)
    if (!dir) {
      if (!options?.create) throw new DOMException(`Dir not found: ${name}`, 'NotFoundError')
      dir = new InMemoryOpfsDir(name, this.writableOnly)
      this.dirs.set(name, dir)
    }
    return dir
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<InMemoryOpfsFile> {
    let file = this.files.get(name)
    if (!file) {
      if (!options?.create) throw new DOMException(`File not found: ${name}`, 'NotFoundError')
      file = new InMemoryOpfsFile(name, this.writableOnly)
      this.files.set(name, file)
    }
    return file
  }

  async removeEntry(name: string): Promise<void> {
    if (!this.files.delete(name) && !this.dirs.delete(name)) {
      throw new DOMException(`Entry not found: ${name}`, 'NotFoundError')
    }
  }

  async *values(): AsyncGenerator<OpfsDirectoryHandleLike | OpfsFileHandleLike> {
    for (const f of this.files.values()) yield f
    for (const d of this.dirs.values()) yield d
  }

  listFileNames(): string[] {
    return [...this.files.keys()]
  }
}

function makePattern(length: number, seed = 0x37): Uint8Array {
  const out = new Uint8Array(length)
  for (let i = 0; i < length; i++) out[i] = (seed + i * 29) & 0xff
  return out
}

function makeChunkedResponse(bytes: Uint8Array, chunkSize: number): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (let off = 0; off < bytes.length; off += chunkSize) {
        controller.enqueue(bytes.slice(off, Math.min(off + chunkSize, bytes.length)))
      }
      controller.close()
    },
  })
  return new Response(stream, {
    status: 200,
    headers: { 'Content-Length': String(bytes.length) },
  })
}

describe('opfsMediaStream (streaming AES-256-GCM + OPFS staging)', () => {
  it('streams a multi-chunk Blob into an OPFS ciphertext file that WebCrypto decrypts identically, and cleans up temp file', async () => {
    const root = new InMemoryOpfsDir('root')
    const plaintext = makePattern(150_003, 0x11)
    const sourceBlob = new Blob([plaintext as BlobPart], { type: 'video/mp4' })

    const { file, encryption, cleanup } = await encryptBlobToOpfsFile(sourceBlob, {
      root,
      chunkSize: 32_768,
      useWorker: false,
    })

    expect(file.size).toBe(plaintext.length + 16)
    const ciphertext = new Uint8Array(await file.arrayBuffer())
    const decrypted = await decryptFile(ciphertext, encryption.key, encryption.iv)
    expect(decrypted).toEqual(plaintext)

    const tmpDir = await root.getDirectoryHandle('fluux-media-tmp')
    expect(tmpDir.listFileNames()).toHaveLength(1)

    await cleanup()
    expect(tmpDir.listFileNames()).toHaveLength(0)
  })

  it('streams download + decrypt into OPFS cache, verifies tag, commits file, and serves cache hits', async () => {
    const root = new InMemoryOpfsDir('root')
    const plaintext = makePattern(140_007, 0x55)
    const { ciphertext, key, iv } = await encryptFile(plaintext)
    const url = 'https://upload.example.org/file_share/big-video.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key, iv }
    const request = await createEncryptedMediaRequest(url, encryption, 'alice@example.com')

    const file = await decryptResponseToOpfsFile(
      request,
      makeChunkedResponse(ciphertext, 16_384),
      { root },
    )

    expect(new Uint8Array(await file!.arrayBuffer())).toEqual(plaintext)

    // Temp staging directory must be completely clean after commit
    const tmpDir = await root.getDirectoryHandle('fluux-media-tmp')
    expect(tmpDir.listFileNames()).toHaveLength(0)

    // Subsequent peek hits OPFS directly without network
    const cached = await peekOpfsDecryptedFile(request.cacheId, root)
    expect(cached).not.toBeNull()
    expect(new Uint8Array(await cached!.arrayBuffer())).toEqual(plaintext)

    // Cache size accounting & clear
    expect(await getOpfsMediaCacheSize(root)).toBe(plaintext.length)
    await clearOpfsMediaCache(root)
    expect(await peekOpfsDecryptedFile(request.cacheId, root)).toBeNull()
    expect(await getOpfsMediaCacheSize(root)).toBe(0)
  })

  it('misses legacy paths and isolates decrypted files by encryption parameters and account', async () => {
    const root = new InMemoryOpfsDir('root')
    const { ciphertext, key, iv } = await encryptFile(makePattern(100))
    const url = 'https://upload.example.org/file_share/legacy.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key, iv }
    const request = await createEncryptedMediaRequest(url, encryption, 'alice@example.com')
    const differentIv = await createEncryptedMediaRequest(url, { ...encryption, iv: iv.map(byte => byte ^ 1) }, 'alice@example.com')
    const differentAccount = await createEncryptedMediaRequest(url, encryption, 'bob@example.com')
    const decDir = await root.getDirectoryHandle('fluux-media-dec', { create: true })
    const legacyName = `${createHash('sha256').update(url).digest('hex')}.dec`
    await decDir.getFileHandle(legacyName, { create: true })
    expect(await peekOpfsDecryptedFile(request.cacheId, root)).toBeNull()

    await decryptResponseToOpfsFile(request, makeChunkedResponse(ciphertext, 20), { root })
    expect(await peekOpfsDecryptedFile(differentAccount.cacheId, root)).toBeNull()
    await expect(decryptResponseToOpfsFile(differentIv, makeChunkedResponse(ciphertext, 20), { root })).rejects.toThrow(/authentication|tag/i)
    expect(decDir.listFileNames()).toEqual([legacyName, `${request.cacheId}.dec`])
  })

  it('rejects tampered ciphertext, deletes temp file, and NEVER commits unauthenticated plaintext to cache', async () => {
    const root = new InMemoryOpfsDir('root')
    const plaintext = makePattern(90_000, 0x77)
    const { ciphertext, key, iv } = await encryptFile(plaintext)
    const tampered = ciphertext.slice()
    tampered[50_000] ^= 0x80

    const url = 'https://upload.example.org/file_share/tampered.bin'
    const request = await createEncryptedMediaRequest(url, { cipher: 'aes-256-gcm', key, iv })
    await expect(
      decryptResponseToOpfsFile(
        request,
        makeChunkedResponse(tampered, 12_000),
        { root },
      ),
    ).rejects.toThrow(/authentication|tag/i)

    // Neither temp nor committed cache may hold the unauthenticated bytes
    expect(await peekOpfsDecryptedFile(request.cacheId, root)).toBeNull()
    const tmpDir = await root.getDirectoryHandle('fluux-media-tmp')
    expect(tmpDir.listFileNames()).toHaveLength(0)
  })

  it('sweeps orphaned temp files while preserving committed decrypted files', async () => {
    const root = new InMemoryOpfsDir('root')
    const tmpDir = await root.getDirectoryHandle('fluux-media-tmp', { create: true })
    await tmpDir.getFileHandle('dl-orphan-crash.tmp', { create: true })
    const decDir = await root.getDirectoryHandle('fluux-media-dec', { create: true })
    const committed = await decDir.getFileHandle('valid.dec', { create: true })
    const w = await committed.createWritable()
    await w.write(new Uint8Array([1, 2, 3, 4]))
    await w.close()

    await sweepOpfsTempFiles(root)
    expect(tmpDir.listFileNames()).toHaveLength(0)
    expect(decDir.listFileNames()).toEqual(['valid.dec'])
  })
})

describe('web encrypted media streaming selection', () => {
  beforeEach(() => resetMediaUrlCache())
  afterEach(() => {
    resetMediaUrlCache()
    vi.unstubAllGlobals()
  })

  it.each([null, '8388608', 'invalid', '0', '1e3', '0x10'])('streams one response for concurrent requests with Content-Length %s', async length => {
    const root = new InMemoryOpfsDir('root')
    const { ciphertext, key, iv } = await encryptFile(makePattern(100))
    const response = makeChunkedResponse(ciphertext, 20)
    if (length === null) response.headers.delete('Content-Length')
    else response.headers.set('Content-Length', length)
    const fetchSpy = vi.fn().mockResolvedValueOnce(response)
    const bufferSpy = vi.spyOn(response, 'arrayBuffer')
    vi.stubGlobal('navigator', { storage: { getDirectory: async () => root } })
    vi.stubGlobal('Worker', undefined)
    vi.stubGlobal('fetch', fetchSpy)
    vi.stubGlobal('caches', { open: async () => ({ match: async () => undefined, put: vi.fn() }) })

    const url = 'https://upload.example.org/stream.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key, iv }
    const [first, second] = await Promise.all([
      resolveWebEncryptedMediaUrl(url, encryption),
      resolveWebEncryptedMediaUrl(url, { ...encryption, key: key.slice(), iv: iv.slice() }),
    ])
    expect(first).toMatch(/^blob:/)
    expect(second).toBe(first)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
    expect(bufferSpy).not.toHaveBeenCalled()
    expect(await getOpfsMediaCacheSize(root)).toBe(100)
    resetMediaUrlCache()
    expect(await peekWebEncryptedMediaCache(url, encryption)).toMatch(/^blob:/)
  })

  it.each(['no-opfs', 'setup-failed', 'small'] as const)('buffers the same response when streaming is not used (%s)', async scenario => {
    const { ciphertext, key, iv } = await encryptFile(makePattern(100))
    const response = new Response(new Blob([ciphertext.slice()]), {
      headers: scenario === 'small' ? { 'Content-Length': String(ciphertext.length) } : {},
    })
    const fetchSpy = vi.fn().mockResolvedValueOnce(response)
    const bufferSpy = vi.spyOn(response, 'arrayBuffer')
    const put = vi.fn()
    const getDirectory = vi.fn().mockRejectedValue(new Error('OPFS denied'))
    vi.stubGlobal('navigator', { storage: scenario === 'no-opfs' ? {} : { getDirectory } })
    vi.stubGlobal('fetch', fetchSpy)
    vi.stubGlobal('caches', { open: async () => ({ match: async () => undefined, put }) })

    expect(await resolveWebEncryptedMediaUrl('https://upload.example.org/fallback.bin', {
      cipher: 'aes-256-gcm', key, iv,
    })).toMatch(/^blob:/)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
    expect(bufferSpy).toHaveBeenCalledTimes(1)
    expect(put).toHaveBeenCalledTimes(1)
  })

  it('hands the response to the worker and falls back to local streaming if transfer is unsupported', async () => {
    const root = new InMemoryOpfsDir('root', true)
    const plaintext = makePattern(100)
    const { ciphertext, key, iv } = await encryptFile(plaintext)
    const workerScope = {
      location: globalThis.location,
      onmessage: (_event: { data: unknown }) => {},
      postMessage: (data: unknown) => worker.onmessage?.({ data }),
    }
    let rejectTransfer = false
    const post = vi.fn((message: { body: ReadableStream<Uint8Array> }, transfer: Transferable[]) => {
      if (rejectTransfer) throw new DOMException('Streams cannot be transferred', 'DataCloneError')
      const data = structuredClone(message, { transfer })
      void workerScope.onmessage({ data })
    })
    const worker = {
      postMessage: post,
      onmessage: undefined as ((event: { data: unknown }) => void) | undefined,
      onerror: undefined as ((event: { message: string }) => void) | undefined,
      terminate: vi.fn(),
    }
    const fetchSpy = vi.fn()
    vi.stubGlobal('self', workerScope)
    vi.stubGlobal('Worker', class { constructor() { return worker } })
    vi.stubGlobal('navigator', { storage: { getDirectory: async () => root } })
    vi.stubGlobal('fetch', fetchSpy)
    await import('../workers/mediaCryptoWorker')

    try {
      for (const localFallback of [false, true]) {
        rejectTransfer = localFallback
        const url = `https://upload.example.org/worker-${localFallback}.bin`
        const request = await createEncryptedMediaRequest(url, { cipher: 'aes-256-gcm', key, iv })
        const response = makeChunkedResponse(ciphertext, 20)
        const file = await decryptResponseToOpfsFile(request, response)
        expect(new Uint8Array(await file!.arrayBuffer())).toEqual(plaintext)
      }
      expect(post).toHaveBeenCalledTimes(2)
      expect(fetchSpy).not.toHaveBeenCalled()
    } finally {
      worker.onerror?.({ message: 'Test worker closed' })
    }
  })
})

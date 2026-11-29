import { describe, it, expect, vi } from 'vitest'
import { encryptFile, decryptFile } from '@fluux/sdk'
import {
  encryptBlobToOpfsFile,
  downloadAndDecryptToOpfsFile,
  peekOpfsDecryptedFile,
  sweepOpfsTempFiles,
  clearOpfsMediaCache,
  getOpfsMediaCacheSize,
  type OpfsDirectoryHandleLike,
  type OpfsFileHandleLike,
} from './opfsMediaStream'

class InMemoryOpfsFile implements OpfsFileHandleLike {
  readonly kind = 'file' as const
  private data = new Uint8Array(0)
  constructor(public readonly name: string) {}

  async createSyncAccessHandle() {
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

  constructor(public readonly name: string) {}

  async getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<InMemoryOpfsDir> {
    let dir = this.dirs.get(name)
    if (!dir) {
      if (!options?.create) throw new DOMException(`Dir not found: ${name}`, 'NotFoundError')
      dir = new InMemoryOpfsDir(name)
      this.dirs.set(name, dir)
    }
    return dir
  }

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<InMemoryOpfsFile> {
    let file = this.files.get(name)
    if (!file) {
      if (!options?.create) throw new DOMException(`File not found: ${name}`, 'NotFoundError')
      file = new InMemoryOpfsFile(name)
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

    const fetchFn = vi.fn(async () => makeChunkedResponse(ciphertext, 16_384))
    const file = await downloadAndDecryptToOpfsFile(
      url,
      { cipher: 'aes-256-gcm', key, iv },
      { root, fetchFn, useWorker: false },
    )

    expect(fetchFn).toHaveBeenCalledTimes(1)
    expect(new Uint8Array(await file.arrayBuffer())).toEqual(plaintext)

    // Temp staging directory must be completely clean after commit
    const tmpDir = await root.getDirectoryHandle('fluux-media-tmp')
    expect(tmpDir.listFileNames()).toHaveLength(0)

    // Subsequent peek hits OPFS directly without network
    const cached = await peekOpfsDecryptedFile(url, root)
    expect(cached).not.toBeNull()
    expect(new Uint8Array(await cached!.arrayBuffer())).toEqual(plaintext)

    // Cache size accounting & clear
    expect(await getOpfsMediaCacheSize(root)).toBe(plaintext.length)
    await clearOpfsMediaCache(root)
    expect(await peekOpfsDecryptedFile(url, root)).toBeNull()
    expect(await getOpfsMediaCacheSize(root)).toBe(0)
  })

  it('rejects tampered ciphertext, deletes temp file, and NEVER commits unauthenticated plaintext to cache', async () => {
    const root = new InMemoryOpfsDir('root')
    const plaintext = makePattern(90_000, 0x77)
    const { ciphertext, key, iv } = await encryptFile(plaintext)
    const tampered = ciphertext.slice()
    tampered[50_000] ^= 0x80

    const url = 'https://upload.example.org/file_share/tampered.bin'
    const fetchFn = vi.fn(async () => makeChunkedResponse(tampered, 12_000))

    await expect(
      downloadAndDecryptToOpfsFile(
        url,
        { cipher: 'aes-256-gcm', key, iv },
        { root, fetchFn, useWorker: false },
      ),
    ).rejects.toThrow(/authentication|tag/i)

    // Neither temp nor committed cache may hold the unauthenticated bytes
    expect(await peekOpfsDecryptedFile(url, root)).toBeNull()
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

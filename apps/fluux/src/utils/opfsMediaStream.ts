/**
 * OPFS-backed streaming AES-256-GCM upload & download for Web / PWA / Android WebView.
 *
 * Avoids OOM on large encrypted attachments (e.g. 200 MiB+ videos) by keeping peak
 * JS heap usage at O(chunkSize) (~1–4 MiB):
 *   - Upload: streams 1 MiB slices of the source Blob through `encryptStream` into
 *     an OPFS temp file, returning a disk-backed `File` for XHR PUT with exact
 *     Content-Length (works on Safari/iOS/Chrome/Firefox/Android WebView).
 *   - Download: streams `fetch()` body chunks through `decryptStream` into an OPFS
 *     `.tmp` file; commits to `fluux-media-dec/{sha256}.dec` ONLY after the 16-byte
 *     GCM tag verifies (deletes `.tmp` on any failure). Returns a disk-backed `File`
 *     so `<video>` streams & seeks from disk with ~0 RAM copy.
 */

import { encryptStream, decryptStream, type FileEncryption } from '@fluux/sdk'

export const OPFS_DEC_DIR = 'fluux-media-dec'
export const OPFS_TMP_DIR = 'fluux-media-tmp'

/** Files >= 8 MiB switch automatically to streaming Worker + OPFS staging. */
export const STREAMING_MEDIA_THRESHOLD_BYTES = 8 * 1024 * 1024
const DEFAULT_CHUNK_BYTES = 1024 * 1024 // 1 MiB

export interface OpfsSyncAccessHandleLike {
  write(buffer: BufferSource, options?: { at?: number }): number
  truncate(newSize: number): void
  flush(): void
  close(): void
  getSize(): number
}

export interface OpfsWritableLike {
  write(data: BufferSource): Promise<void>
  close(): Promise<void>
  abort?(): Promise<void>
}

export interface OpfsFileHandleLike {
  readonly kind: 'file'
  readonly name: string
  getFile(): Promise<File>
  createSyncAccessHandle?(): Promise<OpfsSyncAccessHandleLike>
  createWritable?(): Promise<OpfsWritableLike>
  move?(dir: OpfsDirectoryHandleLike, newName: string): Promise<void>
}

export interface OpfsDirectoryHandleLike {
  readonly kind: 'directory'
  readonly name: string
  getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<OpfsDirectoryHandleLike>
  getFileHandle(name: string, options?: { create?: boolean }): Promise<OpfsFileHandleLike>
  removeEntry(name: string, options?: { recursive?: boolean }): Promise<void>
  values?(): AsyncIterable<OpfsDirectoryHandleLike | OpfsFileHandleLike>
}

let tempSwept = false

export function isOpfsSupported(): boolean {
  return (
    typeof navigator !== 'undefined' &&
    typeof navigator.storage?.getDirectory === 'function'
  )
}

async function resolveRoot(root?: OpfsDirectoryHandleLike): Promise<OpfsDirectoryHandleLike> {
  if (root) return root
  if (!isOpfsSupported()) {
    throw new Error('OPFS is not supported in this browser environment')
  }
  return (await navigator.storage.getDirectory()) as unknown as OpfsDirectoryHandleLike
}

async function sha256Hex(input: string): Promise<string> {
  const hashBuffer = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

async function* iterateBlobChunks(blob: Blob, chunkSize: number): AsyncGenerator<Uint8Array> {
  for (let offset = 0; offset < blob.size; offset += chunkSize) {
    const end = Math.min(offset + chunkSize, blob.size)
    const buf = await blob.slice(offset, end).arrayBuffer()
    yield new Uint8Array(buf)
  }
}

async function* iterateReadableStream(
  stream: ReadableStream<Uint8Array>,
): AsyncGenerator<Uint8Array> {
  const reader = stream.getReader()
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value && value.length > 0) yield value
    }
  } finally {
    reader.releaseLock()
  }
}

interface ChunkSink {
  write(chunk: Uint8Array): Promise<void>
  commit(): Promise<void>
  abort(): Promise<void>
}

async function openChunkSink(handle: OpfsFileHandleLike): Promise<ChunkSink> {
  if (typeof handle.createSyncAccessHandle === 'function') {
    const access = await handle.createSyncAccessHandle()
    access.truncate(0)
    let offset = 0
    return {
      async write(chunk) {
        access.write(chunk as unknown as BufferSource, { at: offset })
        offset += chunk.length
      },
      async commit() {
        access.flush()
        access.close()
      },
      async abort() {
        try { access.close() } catch { /* ignore */ }
      },
    }
  }
  if (typeof handle.createWritable === 'function') {
    const writable = await handle.createWritable()
    return {
      async write(chunk) {
        await writable.write(chunk as unknown as BufferSource)
      },
      async commit() {
        await writable.close()
      },
      async abort() {
        try {
          if (writable.abort) await writable.abort()
          else await writable.close()
        } catch {
          /* ignore */
        }
      },
    }
  }
  throw new Error('OPFS file handle supports neither createSyncAccessHandle nor createWritable')
}

// ---------------------------------------------------------------------------
// Dedicated Worker RPC (keeps 200 MiB+ crypto + sync OPFS I/O off UI thread)
// ---------------------------------------------------------------------------

interface WorkerPending {
  resolve: (data: { key?: Uint8Array; iv?: Uint8Array; totalBytes?: number }) => void
  reject: (err: Error) => void
}

let sharedWorker: Worker | null = null
const workerPending = new Map<string, WorkerPending>()

function getCryptoWorker(): Worker | null {
  if (typeof Worker === 'undefined') return null
  if (!sharedWorker) {
    try {
      sharedWorker = new Worker(
        new URL('../workers/mediaCryptoWorker.ts', import.meta.url),
        { type: 'module' },
      )
      sharedWorker.onmessage = (event: MessageEvent<{
        id: string
        ok: boolean
        key?: Uint8Array
        iv?: Uint8Array
        totalBytes?: number
        error?: string
      }>) => {
        const msg = event.data
        const entry = workerPending.get(msg.id)
        if (!entry) return
        workerPending.delete(msg.id)
        if (msg.ok) {
          entry.resolve({ key: msg.key, iv: msg.iv, totalBytes: msg.totalBytes })
        } else {
          entry.reject(new Error(msg.error || 'Media crypto worker failed'))
        }
      }
      sharedWorker.onerror = (err) => {
        for (const [, pending] of workerPending) {
          pending.reject(new Error(err.message || 'Media crypto worker crashed'))
        }
        workerPending.clear()
        sharedWorker?.terminate()
        sharedWorker = null
      }
    } catch {
      return null
    }
  }
  return sharedWorker
}

function callWorker(
  payload: Record<string, unknown>,
  transfer: Transferable[] = [],
): Promise<{ key?: Uint8Array; iv?: Uint8Array; totalBytes?: number }> {
  const worker = getCryptoWorker()
  if (!worker) {
    return Promise.reject(new Error('Web Worker unavailable'))
  }
  const id = crypto.randomUUID()
  return new Promise((resolve, reject) => {
    workerPending.set(id, { resolve, reject })
    worker.postMessage({ id, ...payload }, transfer)
  })
}

// ---------------------------------------------------------------------------
// Public OPFS streaming API
// ---------------------------------------------------------------------------

/** Remove any orphaned `.tmp` staging files left behind by an earlier crash. */
export async function sweepOpfsTempFiles(root?: OpfsDirectoryHandleLike): Promise<void> {
  try {
    const dir = await resolveRoot(root)
    const tmpDir = await dir.getDirectoryHandle(OPFS_TMP_DIR)
    if (!tmpDir.values) return
    const names: string[] = []
    for await (const entry of tmpDir.values()) {
      names.push(entry.name)
    }
    for (const name of names) {
      try {
        await tmpDir.removeEntry(name, { recursive: true })
      } catch {
        /* ignore races */
      }
    }
  } catch {
    // Directory doesn't exist yet or OPFS unavailable — nothing to sweep.
  }
}

async function ensureSweptOnce(root?: OpfsDirectoryHandleLike): Promise<void> {
  if (root || tempSwept) return
  tempSwept = true
  await sweepOpfsTempFiles()
}

/** Return a cached, disk-backed decrypted `File` from OPFS if present, else `null`. */
export async function peekOpfsDecryptedFile(
  httpsUrl: string,
  root?: OpfsDirectoryHandleLike,
): Promise<File | null> {
  if (!root && !isOpfsSupported()) return null
  try {
    const dir = await resolveRoot(root)
    const decDir = await dir.getDirectoryHandle(OPFS_DEC_DIR)
    const fileName = `${await sha256Hex(httpsUrl)}.dec`
    const handle = await decDir.getFileHandle(fileName)
    return await handle.getFile()
  } catch {
    return null
  }
}

export interface OpfsEncryptedBlobResult {
  /** Disk-backed ciphertext File (with trailing 16B GCM tag) ready for XHR PUT. */
  file: File
  encryption: FileEncryption
  /** Deletes the temporary ciphertext file from OPFS. Always call in `finally`. */
  cleanup: () => Promise<void>
}

/**
 * Stream-encrypt `blob` with AES-256-GCM into a temporary OPFS file using O(chunk) RAM.
 */
export async function encryptBlobToOpfsFile(
  blob: Blob,
  options?: {
    root?: OpfsDirectoryHandleLike
    chunkSize?: number
    useWorker?: boolean
  },
): Promise<OpfsEncryptedBlobResult> {
  await ensureSweptOnce(options?.root)
  const dir = await resolveRoot(options?.root)
  const tmpDir = await dir.getDirectoryHandle(OPFS_TMP_DIR, { create: true })
  const tmpFileName = `up-${crypto.randomUUID()}.tmp`
  const chunkSize = options?.chunkSize ?? DEFAULT_CHUNK_BYTES

  const cleanup = async () => {
    try {
      await tmpDir.removeEntry(tmpFileName)
    } catch {
      /* already removed */
    }
  }

  let key: Uint8Array
  let iv: Uint8Array

  if (options?.useWorker !== false && !options?.root && getCryptoWorker()) {
    const res = await callWorker({
      op: 'encrypt-blob',
      blob,
      tmpFileName,
      chunkSize,
    })
    if (!res.key || !res.iv) {
      await cleanup()
      throw new Error('Worker did not return AES-GCM key/IV')
    }
    key = res.key
    iv = res.iv
  } else {
    const handle = await tmpDir.getFileHandle(tmpFileName, { create: true })
    const sink = await openChunkSink(handle)
    try {
      const res = await encryptStream(
        iterateBlobChunks(blob, chunkSize),
        (chunk) => sink.write(chunk),
      )
      await sink.commit()
      key = res.key
      iv = res.iv
    } catch (err) {
      await sink.abort()
      await cleanup()
      throw err
    }
  }

  const handle = await tmpDir.getFileHandle(tmpFileName)
  const file = await handle.getFile()
  return {
    file,
    encryption: { cipher: 'aes-256-gcm', key, iv },
    cleanup,
  }
}

/**
 * Stream-download ciphertext from `httpsUrl`, decrypt via streaming AES-256-GCM
 * into an OPFS `.tmp` file, verify the 16-byte auth tag, and commit to
 * `fluux-media-dec/{sha256}.dec`. Deletes `.tmp` on any failure.
 */
export async function downloadAndDecryptToOpfsFile(
  httpsUrl: string,
  encryption: FileEncryption,
  options?: {
    root?: OpfsDirectoryHandleLike
    fetchFn?: typeof fetch
    useWorker?: boolean
  },
): Promise<File> {
  await ensureSweptOnce(options?.root)
  const dir = await resolveRoot(options?.root)
  const decDir = await dir.getDirectoryHandle(OPFS_DEC_DIR, { create: true })
  const destFileName = `${await sha256Hex(httpsUrl)}.dec`

  // Fast cache hit
  try {
    const existing = await decDir.getFileHandle(destFileName)
    return await existing.getFile()
  } catch {
    /* cache miss */
  }

  const tmpFileName = `dl-${crypto.randomUUID()}.tmp`

  if (options?.useWorker !== false && !options?.root && !options?.fetchFn && getCryptoWorker()) {
    const keyCopy = encryption.key.slice()
    const ivCopy = encryption.iv.slice()
    await callWorker(
      {
        op: 'download-decrypt',
        httpsUrl,
        key: keyCopy,
        iv: ivCopy,
        tmpFileName,
        destFileName,
      },
      [keyCopy.buffer, ivCopy.buffer],
    )
    const committed = await decDir.getFileHandle(destFileName)
    return await committed.getFile()
  }

  const tmpDir = await dir.getDirectoryHandle(OPFS_TMP_DIR, { create: true })
  const fetchImpl = options?.fetchFn ?? fetch
  const response = await fetchImpl(httpsUrl)
  if (!response.ok) {
    throw new Error(`Fetch failed: ${response.status} ${response.statusText}`)
  }
  if (!response.body) {
    throw new Error('Response body is not streamable')
  }

  const tmpHandle = await tmpDir.getFileHandle(tmpFileName, { create: true })
  const sink = await openChunkSink(tmpHandle)
  let verified = false

  try {
    await decryptStream(
      iterateReadableStream(response.body),
      encryption.key,
      encryption.iv,
      (plainChunk) => sink.write(plainChunk),
    )
    await sink.commit()
    verified = true

    if (typeof tmpHandle.move === 'function') {
      await tmpHandle.move(decDir, destFileName)
    } else {
      const tmpFile = await tmpHandle.getFile()
      const destHandle = await decDir.getFileHandle(destFileName, { create: true })
      const destSink = await openChunkSink(destHandle)
      try {
        for await (const chunk of iterateBlobChunks(tmpFile, DEFAULT_CHUNK_BYTES)) {
          await destSink.write(chunk)
        }
        await destSink.commit()
      } catch (copyErr) {
        await destSink.abort()
        try { await decDir.removeEntry(destFileName) } catch { /* ignore */ }
        throw copyErr
      }
      await tmpDir.removeEntry(tmpFileName)
    }

    const committed = await decDir.getFileHandle(destFileName)
    return await committed.getFile()
  } catch (err) {
    if (!verified) {
      await sink.abort()
    }
    try { await tmpDir.removeEntry(tmpFileName) } catch { /* ignore */ }
    throw err
  }
}

/** Delete all OPFS-cached decrypted media and temporary staging files. */
export async function clearOpfsMediaCache(root?: OpfsDirectoryHandleLike): Promise<void> {
  if (!root && !isOpfsSupported()) return
  const dir = await resolveRoot(root)
  for (const name of [OPFS_DEC_DIR, OPFS_TMP_DIR]) {
    try {
      await dir.removeEntry(name, { recursive: true })
    } catch {
      /* absent */
    }
  }
}

/** Total size in bytes of committed decrypted media in OPFS. */
export async function getOpfsMediaCacheSize(root?: OpfsDirectoryHandleLike): Promise<number> {
  if (!root && !isOpfsSupported()) return 0
  let total = 0
  try {
    const dir = await resolveRoot(root)
    const decDir = await dir.getDirectoryHandle(OPFS_DEC_DIR)
    if (!decDir.values) return 0
    for await (const entry of decDir.values()) {
      if (entry.kind === 'file') {
        const file = await entry.getFile()
        total += file.size
      }
    }
  } catch {
    /* absent */
  }
  return total
}

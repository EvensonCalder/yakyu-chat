// @scope.file app.workers.media_crypto_worker
// @hash sha256:ec8b6e6ccd9baf2d
// @ref default sdk.media.streaming_aes_gcm sha256:9c40a11e90a381ca
// Dedicated Web Worker streaming AES-GCM attachment encryption and authenticated download decryption directly into OPFS temporary and committed directories.
// Moves decrypted output into `fluux-media-dec` only after GCM tag verification succeeds and deletes temp files on any failure.

/// <reference lib="webworker" />

import { encryptStream, decryptStream } from '@fluux/sdk'

const OPFS_DEC_DIR = 'fluux-media-dec'
const OPFS_TMP_DIR = 'fluux-media-tmp'
const DEFAULT_CHUNK_BYTES = 1024 * 1024 // 1 MiB

type WorkerRequest =
  | {
      id: string
      op: 'encrypt-blob'
      blob: Blob
      tmpFileName: string
      chunkSize?: number
    }
  | {
      id: string
      op: 'decrypt-stream'
      body: ReadableStream<Uint8Array>
      key: Uint8Array
      iv: Uint8Array
      tmpFileName: string
      destFileName: string
    }

type WorkerResponse =
  | {
      id: string
      ok: true
      key?: Uint8Array
      iv?: Uint8Array
      totalBytes?: number
    }
  | {
      id: string
      ok: false
      error: string
    }

interface ChunkSink {
  write(chunk: Uint8Array): void | Promise<void>
  commit(): void | Promise<void>
  abort(): void | Promise<void>
}

async function openChunkSink(
  dir: FileSystemDirectoryHandle,
  fileName: string,
): Promise<ChunkSink> {
  const handle = await dir.getFileHandle(fileName, { create: true })
  if (typeof handle.createSyncAccessHandle === 'function') {
    try {
      const access = await handle.createSyncAccessHandle()
      try {
        access.truncate(0)
      } catch (error) {
        access.close()
        throw error
      }
      let offset = 0
      return {
        write(chunk) {
          const written = access.write(chunk as unknown as BufferSource, { at: offset })
          if (written !== chunk.length) throw new Error('Incomplete OPFS write')
          offset += written
        },
        commit() {
          access.flush()
          access.close()
        },
        abort: () => access.close(),
      }
    } catch (error) {
      if (typeof handle.createWritable !== 'function') throw error
    }
  }
  if (typeof handle.createWritable === 'function') {
    const writable = await handle.createWritable()
    return {
      write: chunk => writable.write(chunk as unknown as BufferSource),
      commit: () => writable.close(),
      abort: () => writable.abort(),
    }
  }
  throw new Error('OPFS writable file handles are unavailable in this Worker')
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

async function handleEncryptBlob(req: Extract<WorkerRequest, { op: 'encrypt-blob' }>) {
  const root = await navigator.storage.getDirectory()
  const tmpDir = await root.getDirectoryHandle(OPFS_TMP_DIR, { create: true })
  let sink: ChunkSink | undefined

  try {
    sink = await openChunkSink(tmpDir, req.tmpFileName)
    const { key, iv, totalBytes } = await encryptStream(
      iterateBlobChunks(req.blob, req.chunkSize ?? DEFAULT_CHUNK_BYTES),
      sink.write,
    )
    await sink.commit()
    return { key, iv, totalBytes }
  } catch (err) {
    try { await sink?.abort() } catch { /* ignore */ }
    try { await tmpDir.removeEntry(req.tmpFileName) } catch { /* ignore */ }
    throw err
  }
}

async function handleDownloadDecrypt(req: Extract<WorkerRequest, { op: 'decrypt-stream' }>) {
  const root = await navigator.storage.getDirectory()
  const tmpDir = await root.getDirectoryHandle(OPFS_TMP_DIR, { create: true })
  const decDir = await root.getDirectoryHandle(OPFS_DEC_DIR, { create: true })

  let tmpSink: ChunkSink | undefined

  try {
    tmpSink = await openChunkSink(tmpDir, req.tmpFileName)
    await decryptStream(iterateReadableStream(req.body), req.key, req.iv, tmpSink.write)
    await tmpSink.commit()
    tmpSink = undefined

    // Tag verified: atomically move (when supported) or stream-copy to committed cache
    const tmpHandle = (await tmpDir.getFileHandle(req.tmpFileName)) as FileSystemFileHandle & {
      move?: (dir: FileSystemDirectoryHandle, name: string) => Promise<void>
    }
    if (typeof tmpHandle.move === 'function') {
      await tmpHandle.move(decDir, req.destFileName)
    } else {
      const tmpFile = await tmpHandle.getFile()
      let destSink: ChunkSink | undefined
      try {
        destSink = await openChunkSink(decDir, req.destFileName)
        for await (const chunk of iterateBlobChunks(tmpFile, DEFAULT_CHUNK_BYTES)) {
          await destSink.write(chunk)
        }
        await destSink.commit()
      } catch (copyErr) {
        try { await destSink?.abort() } catch { /* ignore */ }
        try { await decDir.removeEntry(req.destFileName) } catch { /* ignore */ }
        throw copyErr
      }
      await tmpDir.removeEntry(req.tmpFileName)
    }
  } catch (err) {
    try { await tmpSink?.abort() } catch { /* ignore */ }
    try { await tmpDir.removeEntry(req.tmpFileName) } catch { /* ignore */ }
    throw err
  }
}

self.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const req = event.data
  try {
    if (req.op === 'encrypt-blob') {
      const res = await handleEncryptBlob(req)
      const msg: WorkerResponse = {
        id: req.id,
        ok: true,
        key: res.key,
        iv: res.iv,
        totalBytes: res.totalBytes,
      }
      self.postMessage(msg, [res.key.buffer, res.iv.buffer])
    } else if (req.op === 'decrypt-stream') {
      await handleDownloadDecrypt(req)
      const msg: WorkerResponse = { id: req.id, ok: true }
      self.postMessage(msg)
    }
  } catch (err) {
    if (req.op === 'decrypt-stream') void req.body.cancel().catch(() => {})
    const msg: WorkerResponse = {
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    }
    self.postMessage(msg)
  }
}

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
      op: 'download-decrypt'
      httpsUrl: string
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

interface SyncAccessHandleLike {
  write(buffer: BufferSource, options?: { at?: number }): number
  truncate(newSize: number): void
  flush(): void
  close(): void
}

async function openSyncHandle(
  dir: FileSystemDirectoryHandle,
  fileName: string,
): Promise<SyncAccessHandleLike> {
  const fh = (await dir.getFileHandle(fileName, { create: true })) as FileSystemFileHandle & {
    createSyncAccessHandle?: () => Promise<SyncAccessHandleLike>
  }
  if (typeof fh.createSyncAccessHandle !== 'function') {
    throw new Error('OPFS createSyncAccessHandle is unavailable in this Worker')
  }
  const access = await fh.createSyncAccessHandle()
  access.truncate(0)
  return access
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
  const access = await openSyncHandle(tmpDir, req.tmpFileName)
  let offset = 0

  try {
    const { key, iv, totalBytes } = await encryptStream(
      iterateBlobChunks(req.blob, req.chunkSize ?? DEFAULT_CHUNK_BYTES),
      (chunk) => {
        access.write(chunk as unknown as BufferSource, { at: offset })
        offset += chunk.length
      },
    )
    access.flush()
    access.close()
    return { key, iv, totalBytes }
  } catch (err) {
    try { access.close() } catch { /* ignore */ }
    try { await tmpDir.removeEntry(req.tmpFileName) } catch { /* ignore */ }
    throw err
  }
}

async function handleDownloadDecrypt(req: Extract<WorkerRequest, { op: 'download-decrypt' }>) {
  const root = await navigator.storage.getDirectory()
  const tmpDir = await root.getDirectoryHandle(OPFS_TMP_DIR, { create: true })
  const decDir = await root.getDirectoryHandle(OPFS_DEC_DIR, { create: true })

  const response = await fetch(req.httpsUrl)
  if (!response.ok) {
    throw new Error(`Fetch failed: ${response.status} ${response.statusText}`)
  }
  if (!response.body) {
    throw new Error('Response body is not streamable')
  }

  const tmpAccess = await openSyncHandle(tmpDir, req.tmpFileName)
  let tmpOffset = 0
  let verified = false

  try {
    await decryptStream(
      iterateReadableStream(response.body),
      req.key,
      req.iv,
      (plainChunk) => {
        tmpAccess.write(plainChunk as unknown as BufferSource, { at: tmpOffset })
        tmpOffset += plainChunk.length
      },
    )
    tmpAccess.flush()
    tmpAccess.close()
    verified = true

    // Tag verified: atomically move (when supported) or stream-copy to committed cache
    const tmpHandle = (await tmpDir.getFileHandle(req.tmpFileName)) as FileSystemFileHandle & {
      move?: (dir: FileSystemDirectoryHandle, name: string) => Promise<void>
    }
    if (typeof tmpHandle.move === 'function') {
      await tmpHandle.move(decDir, req.destFileName)
    } else {
      const tmpFile = await tmpHandle.getFile()
      const destAccess = await openSyncHandle(decDir, req.destFileName)
      let copyOffset = 0
      try {
        for await (const chunk of iterateBlobChunks(tmpFile, DEFAULT_CHUNK_BYTES)) {
          destAccess.write(chunk as unknown as BufferSource, { at: copyOffset })
          copyOffset += chunk.length
        }
        destAccess.flush()
        destAccess.close()
      } catch (copyErr) {
        try { destAccess.close() } catch { /* ignore */ }
        try { await decDir.removeEntry(req.destFileName) } catch { /* ignore */ }
        throw copyErr
      }
      await tmpDir.removeEntry(req.tmpFileName)
    }
    return { totalBytes: tmpOffset }
  } catch (err) {
    if (!verified) {
      try { tmpAccess.close() } catch { /* ignore */ }
    }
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
    } else if (req.op === 'download-decrypt') {
      const res = await handleDownloadDecrypt(req)
      const msg: WorkerResponse = { id: req.id, ok: true, totalBytes: res.totalBytes }
      self.postMessage(msg)
    }
  } catch (err) {
    const msg: WorkerResponse = {
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    }
    self.postMessage(msg)
  }
}

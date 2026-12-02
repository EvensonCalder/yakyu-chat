import { describe, it, expect, vi, beforeEach } from 'vitest'
import { createHash } from 'node:crypto'

import { setPlatformForTesting } from '@/platform'

// One seam for the platform: `usePlatform` swaps the capability record, and the
// derivation decides what that host can do.
let restorePlatform: (() => void) | undefined
function usePlatform(shell: 'desktop' | 'web', os: 'macos' | 'windows' | 'linux' = 'macos') {
  restorePlatform?.()
  restorePlatform = setPlatformForTesting({ shell, os })
}

// Mock Tauri path API
const mockAppCacheDir = vi.fn()
const mockJoin = vi.fn()
vi.mock('@tauri-apps/api/path', () => ({
  appCacheDir: () => mockAppCacheDir(),
  join: (...args: string[]) => mockJoin(...args),
}))

// Mock Tauri fs API
const mockExists = vi.fn()
const mockMkdir = vi.fn()
const mockWriteFile = vi.fn()
const mockRemove = vi.fn()
const mockReadDir = vi.fn()
const mockStat = vi.fn()
vi.mock('@tauri-apps/plugin-fs', () => ({
  exists: (path: string) => mockExists(path),
  mkdir: (path: string, opts: unknown) => mockMkdir(path, opts),
  writeFile: (path: string, data: Uint8Array) => mockWriteFile(path, data),
  remove: (path: string, opts: unknown) => mockRemove(path, opts),
  readDir: (path: string) => mockReadDir(path),
  stat: (path: string) => mockStat(path),
}))

// Mock Tauri core API
const mockConvertFileSrc = vi.fn()
vi.mock('@tauri-apps/api/core', () => ({
  convertFileSrc: (path: string) => mockConvertFileSrc(path),
}))

// Mock the native download transport (tauriDownload → Rust download_file)
const mockDownloadFileTauri = vi.fn()
vi.mock('./tauriDownload', () => ({
  downloadFileTauri: (params: unknown) => mockDownloadFileTauri(params),
  downloadFileToPathTauri: (params: unknown) => mockDownloadFileTauri(params),
}))

import {
  MediaRetrievalError,
  peekMediaUrlSync,
  resolveMediaUrl,
  resolveWebMediaUrl,
  resolveEncryptedMediaUrl,
  clearMediaCache,
  getMediaCacheSize,
  resetMediaUrlCache,
  peekMediaCache,
  peekEncryptedMediaCache,
  peekWebMediaCache,
  peekWebEncryptedMediaCache,
  resolveWebEncryptedMediaUrl,
  cachedMediaFilePath,
} from './mediaCache'
import { encryptFile, decryptFile } from '@fluux/sdk'

describe('mediaCache', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()

    usePlatform('desktop')
    mockAppCacheDir.mockResolvedValue('/Users/test/Library/Caches/net.processone.fluux')
    mockJoin.mockImplementation((...args: string[]) => Promise.resolve(args.join('/')))
    mockExists.mockResolvedValue(false)
    mockMkdir.mockResolvedValue(undefined)
    mockWriteFile.mockResolvedValue(undefined)
    mockConvertFileSrc.mockImplementation((path: string) => `https://asset.localhost/${path}`)
  })

  describe('resolveMediaUrl', () => {
    it('should stream-fetch directly to disk without plugin-fs writeFile when URL has an extension', async () => {
      mockDownloadFileTauri.mockResolvedValue({ bytes: 4, contentType: 'image/png' })

      const result = await resolveMediaUrl('https://upload.example.com/files/photo.png')

      // Should stream directly to the deterministic cache path via downloadFileToPathTauri
      expect(mockDownloadFileTauri).toHaveBeenCalledWith({
        url: 'https://upload.example.com/files/photo.png',
        destPath: expect.stringMatching(/\.png$/),
      })

      // Zero-copy: WebView never passes bytes back through plugin-fs writeFile
      expect(mockWriteFile).not.toHaveBeenCalled()

      // Should return an asset.localhost URL and populate the sync memory index
      expect(result).toMatch(/^https:\/\/asset\.localhost\//)
      expect(result).toMatch(/\.png$/)
      expect(peekMediaUrlSync('https://upload.example.com/files/photo.png')).toBe(result)
      // ...whose file can be handed to the share sheet
      const destPath = (mockDownloadFileTauri.mock.calls[0][0] as { destPath: string }).destPath
      expect(cachedMediaFilePath(result)).toBe(destPath)
      expect(cachedMediaFilePath('https://upload.example.com/files/photo.png')).toBeNull()
    })

    it('should fall back to Content-Type extension and writeFile for extensionless URLs', async () => {
      const imageData = new Uint8Array([0x89, 0x50, 0x4e, 0x47])
      mockDownloadFileTauri.mockResolvedValue({ bytes: imageData, contentType: 'image/png' })

      const result = await resolveMediaUrl('https://upload.example.com/files/opaque-id')

      expect(mockDownloadFileTauri).toHaveBeenCalledWith({
        url: 'https://upload.example.com/files/opaque-id',
      })
      expect(mockWriteFile).toHaveBeenCalledTimes(1)
      expect(result).toMatch(/\.png$/)
    })

    it('should return cached URL from memory on second call', async () => {
      mockDownloadFileTauri.mockResolvedValue({
        bytes: new Uint8Array([1, 2, 3]),
        contentType: 'image/jpeg',
      })

      const url1 = await resolveMediaUrl('https://upload.example.com/files/photo.jpg')
      const url2 = await resolveMediaUrl('https://upload.example.com/files/photo.jpg')

      // Should only fetch once
      expect(mockDownloadFileTauri).toHaveBeenCalledTimes(1)
      expect(url1).toBe(url2)
    })

    it('should return asset URL from filesystem on cache hit', async () => {
      // exists returns: false for dir (triggers mkdir), true for cached file
      mockExists
        .mockResolvedValueOnce(false) // media dir check → mkdir
        .mockResolvedValueOnce(true)  // cached file exists

      const result = await resolveMediaUrl('https://upload.example.com/files/cached.png')

      // Should have created the media directory
      expect(mockMkdir).toHaveBeenCalled()

      // Should NOT have fetched (file was found on disk)
      expect(mockDownloadFileTauri).not.toHaveBeenCalled()

      // Should return an asset URL
      expect(result).toMatch(/^https:\/\/asset\.localhost\//)
    })

    it('should identify a native HTTP failure as a retrieval failure', async () => {
      mockDownloadFileTauri.mockRejectedValue(new Error('Download failed: 404'))

      await expect(
        resolveMediaUrl('https://upload.example.com/files/missing.png')
      ).rejects.toMatchObject({
        name: 'MediaRetrievalError',
        message: 'Download failed: 404',
        status: 404,
      })
    })

    it('should deduplicate concurrent requests for the same URL', async () => {
      mockDownloadFileTauri.mockResolvedValue({
        bytes: new Uint8Array([1]),
        contentType: 'image/png',
      })

      // Fire two concurrent requests
      const [url1, url2] = await Promise.all([
        resolveMediaUrl('https://upload.example.com/files/same.png'),
        resolveMediaUrl('https://upload.example.com/files/same.png'),
      ])

      // Should only fetch once
      expect(mockDownloadFileTauri).toHaveBeenCalledTimes(1)
      expect(url1).toBe(url2)
    })

    it('should infer extension from URL when MIME type is unknown', async () => {
      mockDownloadFileTauri.mockResolvedValue({
        bytes: 1,
        contentType: null,
      })

      const result = await resolveMediaUrl('https://upload.example.com/files/photo.webp')

      // File should end with .webp (inferred from URL) and stream directly to disk
      const destPath = (mockDownloadFileTauri.mock.calls[0][0] as { destPath: string }).destPath
      expect(destPath).toMatch(/\.webp$/)
      expect(result).toMatch(/\.webp$/)
      expect(mockWriteFile).not.toHaveBeenCalled()
    })
  })

  describe('clearMediaCache', () => {
    it('should clear in-memory cache and remove filesystem directory', async () => {
      // Populate memory cache first
      mockDownloadFileTauri.mockResolvedValue({
        bytes: new Uint8Array([1]),
        contentType: 'image/png',
      })

      await resolveMediaUrl('https://upload.example.com/test.png')
      expect(mockDownloadFileTauri).toHaveBeenCalledTimes(1)

      await clearMediaCache()

      // Should have called remove on the media directory
      expect(mockRemove).toHaveBeenCalled()
      // Should have recreated the directory
      expect(mockMkdir).toHaveBeenCalled()

      // After clearing, next call should fetch again
      await resolveMediaUrl('https://upload.example.com/test.png')
      expect(mockDownloadFileTauri).toHaveBeenCalledTimes(2)
    })
  })

  describe('getMediaCacheSize', () => {
    it('should return 0 when not in Tauri', async () => {
      usePlatform('web')
      const size = await getMediaCacheSize()
      expect(size).toBe(0)
    })

    it('should sum file sizes in the cache directory', async () => {
      mockExists.mockResolvedValue(true) // media dir exists
      mockReadDir.mockResolvedValue([
        { name: 'abc123.png', isFile: true },
        { name: 'def456.jpg', isFile: true },
      ])
      mockStat
        .mockResolvedValueOnce({ size: 50000 })
        .mockResolvedValueOnce({ size: 100000 })

      const size = await getMediaCacheSize()
      expect(size).toBe(150000)
    })
  })
})

describe('peekMediaCache (Tauri, network-free)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()
    usePlatform('desktop')
    mockAppCacheDir.mockResolvedValue('/cache/net.processone.fluux')
    mockJoin.mockImplementation((...args: string[]) => Promise.resolve(args.join('/')))
    mockMkdir.mockResolvedValue(undefined)
    mockConvertFileSrc.mockImplementation((p: string) => `https://asset.localhost/${p}`)
  })

  it('returns null on a miss without fetching', async () => {
    mockExists.mockResolvedValue(false)
    const result = await peekMediaCache('https://upload.example.com/a.png')
    expect(result).toBeNull()
    expect(mockDownloadFileTauri).not.toHaveBeenCalled()
  })

  it('returns the asset URL on a filesystem hit without fetching', async () => {
    mockExists.mockResolvedValue(true)
    const result = await peekMediaCache('https://upload.example.com/a.png')
    expect(result).toMatch(/^https:\/\/asset\.localhost\//)
    expect(mockDownloadFileTauri).not.toHaveBeenCalled()
  })
})

describe('resolveEncryptedMediaUrl (Tauri filesystem, encrypted full path)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()
    usePlatform('desktop')
    mockAppCacheDir.mockResolvedValue('/cache/net.processone.fluux')
    mockJoin.mockImplementation((...args: string[]) => Promise.resolve(args.join('/')))
    mockExists.mockResolvedValue(false)
    mockMkdir.mockResolvedValue(undefined)
    mockWriteFile.mockResolvedValue(undefined)
    mockConvertFileSrc.mockImplementation((p: string) => `https://asset.localhost/${p}`)
  })

  it('streams download+decrypt directly to disk via downloadFileToPathTauri and returns a .dec asset URL', async () => {
    const plaintext = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 9, 8, 7])
    const enc = await encryptFile(plaintext)
    // Faithful native-transport mock: verify the key/iv decrypt the ciphertext cleanly
    mockDownloadFileTauri.mockImplementation(
      async ({ decrypt }: { decrypt: { key: Uint8Array; iv: Uint8Array }; destPath: string }) => {
        const plain = await decryptFile(enc.ciphertext, decrypt.key, decrypt.iv)
        return { bytes: plain.length, contentType: 'application/octet-stream' }
      },
    )

    const url = await resolveEncryptedMediaUrl('https://upload.example.com/enc.bin', {
      cipher: 'aes-256-gcm',
      key: enc.key,
      iv: enc.iv,
    })

    expect(mockDownloadFileTauri).toHaveBeenCalledWith({
      url: 'https://upload.example.com/enc.bin',
      destPath: expect.stringMatching(/\.dec$/),
      decrypt: { key: enc.key, iv: enc.iv },
    })
    // Zero-copy: WebView never calls plugin-fs writeFile for encrypted downloads
    expect(mockWriteFile).not.toHaveBeenCalled()
    const destPath = (mockDownloadFileTauri.mock.calls[0][0] as { destPath: string }).destPath
    expect(url).toMatch(/^https:\/\/asset\.localhost\/.*\.dec$/)
    expect(cachedMediaFilePath(url)).toBe(destPath)
  })

  it('serves the cached .dec file on a second call without re-fetching or re-decrypting', async () => {
    mockDownloadFileTauri.mockResolvedValue({
      bytes: 6,
      contentType: null,
    })
    const httpsUrl = 'https://upload.example.com/enc-again.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32), iv: new Uint8Array(12) }

    const first = await resolveEncryptedMediaUrl(httpsUrl, encryption)
    const filePath = cachedMediaFilePath(first)
    resetMediaUrlCache()               // drop in-memory index → consult filesystem
    mockExists.mockImplementation(async (path: string) => path === filePath)
    const second = await resolveEncryptedMediaUrl(httpsUrl, encryption)

    expect(first).toMatch(/\.dec$/)
    expect(second).toBe(first)
    // Second resolve is a pure cache hit: no download, no second decrypt+write.
    expect(mockDownloadFileTauri).toHaveBeenCalledTimes(1)
    expect(mockWriteFile).not.toHaveBeenCalled()
  })

  it('requires the matching encryption parameters for native memory and disk hits', async () => {
    const url = 'https://upload.example.com/native-encrypted.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32), iv: new Uint8Array(12) }
    const differentIv = { ...encryption, iv: new Uint8Array(12).fill(1) }
    mockDownloadFileTauri.mockResolvedValue({ bytes: 6, contentType: null })

    const resolved = await resolveEncryptedMediaUrl(url, encryption, 'alice@example.com')
    const filePath = cachedMediaFilePath(resolved)
    expect(filePath).toMatch(/\/enc-v2-[0-9a-f]{64}\.dec$/)
    mockExists.mockImplementation(async (path: string) => path === filePath)
    expect(await peekEncryptedMediaCache(url, differentIv, 'alice@example.com')).toBeNull()
    expect(await peekEncryptedMediaCache(url, encryption, 'bob@example.com')).toBeNull()

    resetMediaUrlCache()
    expect(await peekEncryptedMediaCache(url, differentIv, 'alice@example.com')).toBeNull()
    expect(await peekEncryptedMediaCache(url, encryption, 'alice@example.com')).toBe(resolved)
    expect(mockDownloadFileTauri).toHaveBeenCalledTimes(1)
  })

  it('ignores legacy native decrypted entries keyed by URL alone', async () => {
    const url = 'https://upload.example.com/legacy-native.bin'
    const legacyName = `${createHash('sha256').update(url).digest('hex')}.dec`
    mockExists.mockImplementation(async (path: string) => path.endsWith(`/${legacyName}`))

    expect(await peekEncryptedMediaCache(url, {
      cipher: 'aes-256-gcm', key: new Uint8Array(32), iv: new Uint8Array(12),
    })).toBeNull()
    expect(mockDownloadFileTauri).not.toHaveBeenCalled()
  })

  it('throws on a failed download without writing anything', async () => {
    mockDownloadFileTauri.mockRejectedValue(new Error('Download failed: 404'))

    await expect(
      resolveEncryptedMediaUrl('https://upload.example.com/missing.bin', {
        cipher: 'aes-256-gcm',
        key: new Uint8Array(32),
        iv: new Uint8Array(12),
      }),
    ).rejects.toThrow('Download failed: 404')
    expect(mockWriteFile).not.toHaveBeenCalled()
  })
})

describe('peekEncryptedMediaCache (Tauri, network-free)', () => {
  const encryption = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32), iv: new Uint8Array(12) }

  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()
    usePlatform('desktop')
    mockAppCacheDir.mockResolvedValue('/cache/net.processone.fluux')
    mockJoin.mockImplementation((...args: string[]) => Promise.resolve(args.join('/')))
    mockMkdir.mockResolvedValue(undefined)
    mockConvertFileSrc.mockImplementation((p: string) => `https://asset.localhost/${p}`)
  })

  it('returns the decrypted asset URL on a hit without fetching', async () => {
    mockExists.mockResolvedValue(true)
    const result = await peekEncryptedMediaCache('https://upload.example.com/enc.bin', encryption)
    expect(result).toMatch(/^https:\/\/asset\.localhost\/.*\.dec$/)
    expect(mockDownloadFileTauri).not.toHaveBeenCalled()
  })

  it('returns null on a miss', async () => {
    mockExists.mockResolvedValue(false)
    expect(await peekEncryptedMediaCache('https://upload.example.com/enc.bin', encryption)).toBeNull()
  })
})

describe('peekWebMediaCache (web Cache API, network-free)', () => {
  let matchResult: Response | undefined
  const fetchSpy = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()
    usePlatform('web')
    matchResult = undefined
    vi.stubGlobal('caches', {
      open: async () => ({ match: async () => matchResult }),
    })
    vi.stubGlobal('fetch', fetchSpy)
  })

  it('returns null on a miss without fetching', async () => {
    matchResult = undefined
    expect(await peekWebMediaCache('https://x/a.png')).toBeNull()
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('returns a blob URL on a Cache API hit without fetching', async () => {
    matchResult = new Response(new Blob([new Uint8Array([1, 2, 3])], { type: 'image/png' }))
    const result = await peekWebMediaCache('https://x/a.png')
    expect(result).toMatch(/^blob:/)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('returns null when the Cache API is unavailable', async () => {
    vi.stubGlobal('caches', undefined)
    expect(await peekWebMediaCache('https://x/a.png')).toBeNull()
  })
})

describe('resolveWebEncryptedMediaUrl (web Cache API, scheme safety)', () => {
  const fetchSpy = vi.fn()
  let stores: Map<string, Map<string, Response>>

  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()
    usePlatform('web')
    stores = new Map()
    // Faithful Cache API mock: like a real browser, put() rejects any request
    // whose URL scheme is not http/https. This is what catches a cache key
    // such as `decrypted:https://...` (scheme = "decrypted").
    vi.stubGlobal('caches', {
      open: async (name: string) => {
        const store = stores.get(name) ?? new Map<string, Response>()
        stores.set(name, store)
        return {
          match: async (key: unknown) => store.get(String(key))?.clone(),
          put: async (key: unknown, response: Response) => {
            const requestUrl = new URL(String(key))
            if (requestUrl.protocol !== 'http:' && requestUrl.protocol !== 'https:') {
              throw new TypeError('Unsupported cache request scheme')
            }
            store.set(requestUrl.href, response)
          },
        }
      },
      delete: async () => true,
    })
    vi.stubGlobal('fetch', fetchSpy)
  })

  it('fetches, decrypts, and caches without tripping the Cache API scheme guard', async () => {
    const plaintext = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]) // PNG-ish
    const enc = await encryptFile(plaintext)
    fetchSpy.mockResolvedValue(new Response(new Blob([enc.ciphertext.slice()])))

    const url = await resolveWebEncryptedMediaUrl('https://upload.example.com/file.bin', {
      cipher: 'aes-256-gcm',
      key: enc.key,
      iv: enc.iv,
    })

    // A successful decrypt must yield a blob URL the renderer can use — not throw
    // because the plaintext could not be written to the decrypted-media cache.
    expect(url).toMatch(/^blob:/)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
    expect([...stores.get('fluux-media-decrypted-v2')!.keys()]).toEqual([
      expect.stringMatching(/^https:\/\/media-cache\.invalid\/enc-v2-[0-9a-f]{64}$/),
    ])
  })

  it('serves the cached plaintext on a second call without re-fetching', async () => {
    const enc = await encryptFile(new Uint8Array([10, 20, 30, 40]))
    fetchSpy.mockResolvedValue(new Response(new Blob([enc.ciphertext.slice()])))

    const httpsUrl = 'https://upload.example.com/again.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key: enc.key, iv: enc.iv }

    const first = await resolveWebEncryptedMediaUrl(httpsUrl, encryption)
    resetMediaUrlCache() // drop the in-memory index so the Cache API is consulted
    const second = await resolveWebEncryptedMediaUrl(httpsUrl, encryption)

    expect(first).toMatch(/^blob:/)
    expect(second).toMatch(/^blob:/)
    // Second resolve is served from the persisted plaintext, not a new download.
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('revalidates the HTTP cache once if fetching ciphertext fails', async () => {
    const enc = await encryptFile(new Uint8Array([1, 2, 3, 4]))
    const url = 'https://upload.example.com/old-cors-response.bin'
    fetchSpy.mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(new Response(new Blob([enc.ciphertext.slice()])))

    const blobUrl = await resolveWebEncryptedMediaUrl(url, { cipher: 'aes-256-gcm', key: enc.key, iv: enc.iv })

    expect(blobUrl).toMatch(/^blob:/)
    expect(fetchSpy.mock.calls).toEqual([[url], [url, { cache: 'reload' }]])
  })

  it('shares in-flight work for matching encryption parameters only', async () => {
    const { ciphertext, key, iv } = await encryptFile(new Uint8Array([10, 20, 30, 40]))
    fetchSpy.mockImplementation(async () => new Response(new Blob([ciphertext.slice()])))
    const url = 'https://upload.example.com/concurrent.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key, iv }
    const differentKey = { ...encryption, key: key.map(byte => byte ^ 1) }

    const [first, matching, mismatched] = await Promise.allSettled([
      resolveWebEncryptedMediaUrl(url, encryption),
      resolveWebEncryptedMediaUrl(url, { ...encryption, key: key.slice(), iv: iv.slice() }),
      resolveWebEncryptedMediaUrl(url, differentKey),
    ])
    expect(first).toEqual({ status: 'fulfilled', value: expect.stringMatching(/^blob:/) })
    expect(matching).toEqual(first)
    expect(mismatched.status).toBe('rejected')
    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })

  it('isolates warm and persisted browser cache hits by attachment and account', async () => {
    const { ciphertext, key, iv } = await encryptFile(new Uint8Array([10, 20, 30, 40]))
    fetchSpy.mockImplementation(async () => new Response(new Blob([ciphertext.slice()])))
    const url = 'https://upload.example.com/account-scoped.bin'
    const encryption = { cipher: 'aes-256-gcm' as const, key, iv }
    const differentIv = { ...encryption, iv: iv.map(byte => byte ^ 1) }
    const first = await resolveWebEncryptedMediaUrl(url, encryption, 'alice@example.com')
    expect(await peekWebEncryptedMediaCache(url, differentIv, 'alice@example.com')).toBeNull()
    expect(await peekWebEncryptedMediaCache(`${url}?other`, encryption, 'alice@example.com')).toBeNull()
    expect(await peekWebEncryptedMediaCache(url, encryption, 'bob@example.com')).toBeNull()

    resetMediaUrlCache()
    expect(await peekWebEncryptedMediaCache(url, encryption, 'bob@example.com')).toBeNull()
    expect(await peekWebEncryptedMediaCache(url, differentIv, 'alice@example.com')).toBeNull()
    const differentCipher = { ...encryption, cipher: 'unsupported' } as unknown as typeof encryption
    expect(await peekWebEncryptedMediaCache(url, differentCipher, 'alice@example.com')).toBeNull()
    expect(await peekWebEncryptedMediaCache(url, encryption, 'alice@example.com')).toMatch(/^blob:/)
    expect(first).toMatch(/^blob:/)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('ignores legacy browser decrypted entries keyed by URL alone', async () => {
    const url = 'https://upload.example.com/legacy-web.bin'
    const legacyCache = await caches.open('fluux-media-decrypted')
    await legacyCache.put(url, new Response('old plaintext'))

    expect(await peekWebEncryptedMediaCache(url, {
      cipher: 'aes-256-gcm', key: new Uint8Array(32), iv: new Uint8Array(12),
    })).toBeNull()
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('keeps the normal URL cache independent when the same URL also has decrypted media', async () => {
    const url = 'https://upload.example.com/shared-url.bin'
    const { ciphertext, key, iv } = await encryptFile(new Uint8Array([10, 20, 30, 40]))
    fetchSpy.mockResolvedValueOnce(new Response('normal media'))
    fetchSpy.mockResolvedValueOnce(new Response(new Blob([ciphertext.slice()])))
    const encryption = { cipher: 'aes-256-gcm' as const, key, iv }

    const normal = await resolveWebMediaUrl(url)
    expect(await resolveWebEncryptedMediaUrl(url, encryption)).not.toBe(normal)
    expect(await peekWebMediaCache(url)).toBe(normal)

    resetMediaUrlCache()
    expect(await stores.get('fluux-media')?.get(url)?.clone().text()).toBe('normal media')
    expect(await peekWebMediaCache(url)).toMatch(/^blob:/)
    expect(fetchSpy).toHaveBeenCalledTimes(2)
  })
})

describe('resolveWebMediaUrl (web Cache API, scheme safety)', () => {
  const fetchSpy = vi.fn()
  let store: Map<string, Response>

  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()
    usePlatform('web')
    store = new Map()
    // Same faithful Cache API mock as the encrypted suite: put() rejects any
    // request whose URL scheme is not http/https, mirroring the real browser.
    vi.stubGlobal('caches', {
      open: async () => ({
        match: async (key: unknown) => store.get(String(key)),
        put: async (key: unknown, res: Response) => {
          const k = String(key)
          const scheme = k.slice(0, k.indexOf(':'))
          if (scheme !== 'http' && scheme !== 'https') {
            throw new TypeError(
              `Failed to execute 'put' on 'Cache': Request scheme '${scheme}' is unsupported`,
            )
          }
          store.set(k, res)
        },
      }),
      delete: async () => true,
    })
    vi.stubGlobal('fetch', fetchSpy)
  })

  it('fetches and caches plaintext without tripping the Cache API scheme guard', async () => {
    fetchSpy.mockResolvedValue(new Response(new Blob([new Uint8Array([1, 2, 3])], { type: 'image/png' })))

    const url = await resolveWebMediaUrl('https://upload.example.com/plain.png')

    expect(url).toMatch(/^blob:/)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('serves the cached bytes on a second call without re-fetching', async () => {
    fetchSpy.mockResolvedValue(new Response(new Blob([new Uint8Array([4, 5, 6])], { type: 'image/png' })))
    const httpsUrl = 'https://upload.example.com/plain-again.png'

    const first = await resolveWebMediaUrl(httpsUrl)
    resetMediaUrlCache() // drop the in-memory index so the Cache API is consulted
    const second = await resolveWebMediaUrl(httpsUrl)

    expect(first).toMatch(/^blob:/)
    expect(second).toMatch(/^blob:/)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
  })

  it('identifies a non-OK response as a retrieval failure', async () => {
    fetchSpy.mockResolvedValue(new Response(null, {
      status: 404,
      statusText: 'Not Found',
    }))

    const result = resolveWebMediaUrl('https://upload.example.com/missing.png')

    await expect(result).rejects.toBeInstanceOf(MediaRetrievalError)
    await expect(result).rejects.toMatchObject({
      message: 'Fetch failed: 404 Not Found',
      status: 404,
    })
  })
})

describe('peekWebEncryptedMediaCache (web Cache API, encrypted, network-free)', () => {
  const encryption = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32), iv: new Uint8Array(12) }
  let matchResult: Response | undefined
  const fetchSpy = vi.fn()

  beforeEach(() => {
    vi.clearAllMocks()
    resetMediaUrlCache()
    usePlatform('web')
    matchResult = undefined
    vi.stubGlobal('caches', {
      open: async () => ({ match: async () => matchResult }),
    })
    vi.stubGlobal('fetch', fetchSpy)
  })

  it('returns null on a miss without fetching', async () => {
    matchResult = undefined
    expect(await peekWebEncryptedMediaCache('https://x/enc.bin', encryption)).toBeNull()
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('returns a blob URL on a Cache API hit without fetching or decryption', async () => {
    matchResult = new Response(new Blob([new Uint8Array([4, 5, 6])], { type: 'application/octet-stream' }))
    const result = await peekWebEncryptedMediaCache('https://x/enc.bin', encryption)
    expect(result).toMatch(/^blob:/)
    expect(fetchSpy).not.toHaveBeenCalled()
  })

  it('returns null when the Cache API is unavailable', async () => {
    vi.stubGlobal('caches', undefined)
    expect(await peekWebEncryptedMediaCache('https://x/enc.bin', encryption)).toBeNull()
  })
})

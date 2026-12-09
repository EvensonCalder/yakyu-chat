import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, act } from '@testing-library/react'
import { StorageSettings } from './StorageSettings'

const mockRebuildSearchIndex = vi.fn()
vi.mock('@fluux/sdk', () => ({
  getStorageScopeJid: () => 'alice@example.com',
  rebuildSearchIndex: (...args: unknown[]) => mockRebuildSearchIndex(...args),
  chatStore: { getState: () => ({ conversations: new Map([['a', 1], ['b', 2]]) }) },
  // Two rooms stored, one joined: an unjoined bookmark must not be counted.
  roomStore: { getState: () => ({ rooms: new Map([['r', 1], ['bookmark', 2]]), joinedRooms: () => ['r'] }) },
  rosterStore: { getState: () => ({ contacts: new Map() }) },
}))

// Mock mediaCache
const mockGetMediaCacheSize = vi.fn()
const mockClearMediaCache = vi.fn()
const mockInvoke = vi.fn().mockResolvedValue(undefined)
vi.mock('@/utils/mediaCache', () => ({
  getMediaCacheSize: () => mockGetMediaCacheSize(),
  clearMediaCache: () => mockClearMediaCache(),
}))

vi.mock('@tauri-apps/api/core', () => ({ invoke: mockInvoke }))

// Mock formatBytes
vi.mock('@/hooks', () => ({
  formatBytes: (bytes: number) => {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(1))} ${sizes[i]}`
  },
}))

// Mock i18n
vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string) => {
      const translations: Record<string, string> = {
        'settings.storage.mediaCache': 'Media Cache',
        'settings.storage.mediaCacheDescription': 'Downloaded images and media are cached locally.',
        'settings.storage.cacheSize': 'Cache size',
        'settings.storage.clearCache': 'Clear Cache',
        'settings.storage.cacheCleared': 'Cache cleared',
        'settings.storage.calculating': 'Calculating...',
      }
      return translations[key] || key
    },
  }),
}))

import { setPlatformForTesting } from '@/platform'

// One seam for the platform, shared with the app code under test.
let restorePlatform: (() => void) | undefined
function usePlatform(shell: 'desktop' | 'web', os: 'macos' | 'windows' | 'linux' = 'macos') {
  restorePlatform?.()
  restorePlatform = setPlatformForTesting({ shell, os })
}

describe('StorageSettings', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockGetMediaCacheSize.mockResolvedValue(0)
    mockClearMediaCache.mockResolvedValue(undefined)
    mockInvoke.mockClear()
    mockRebuildSearchIndex.mockReset().mockResolvedValue(4)
    usePlatform('web')
  })

  afterEach(() => {
    restorePlatform?.()
    restorePlatform = undefined
  })

  it('should show calculating state while loading cache size', () => {
    // Never-resolving promise to keep loading state
    mockGetMediaCacheSize.mockReturnValue(new Promise(() => {}))

    render(<StorageSettings />)

    expect(screen.getByText('Calculating...')).toBeInTheDocument()
  })

  it('should display cache size after loading', async () => {
    mockGetMediaCacheSize.mockResolvedValue(5 * 1024 * 1024) // 5 MB

    render(<StorageSettings />)

    await waitFor(() => {
      expect(screen.getByText('5 MB')).toBeInTheDocument()
    })
  })

  it('should display 0 B for empty cache', async () => {
    mockGetMediaCacheSize.mockResolvedValue(0)

    render(<StorageSettings />)

    await waitFor(() => {
      expect(screen.getByText('0 B')).toBeInTheDocument()
    })
  })

  it('should disable clear button when cache is empty', async () => {
    mockGetMediaCacheSize.mockResolvedValue(0)

    render(<StorageSettings />)

    await waitFor(() => {
      expect(screen.getByText('0 B')).toBeInTheDocument()
    })

    const clearButton = screen.getByRole('button', { name: /clear cache/i })
    expect(clearButton).toBeDisabled()
  })

  it('should enable clear button when cache has data', async () => {
    mockGetMediaCacheSize.mockResolvedValue(1024)

    render(<StorageSettings />)

    await waitFor(() => {
      const clearButton = screen.getByRole('button', { name: /clear cache/i })
      expect(clearButton).not.toBeDisabled()
    })
  })

  it('should clear cache and show feedback on click', async () => {
    mockGetMediaCacheSize.mockResolvedValue(10000)

    render(<StorageSettings />)

    await waitFor(() => {
      expect(screen.getByText('9.8 KB')).toBeInTheDocument()
    })

    const clearButton = screen.getByRole('button', { name: /clear cache/i })
    fireEvent.click(clearButton)

    await waitFor(() => {
      expect(mockClearMediaCache).toHaveBeenCalledTimes(1)
    })

    // After clearing, size should be 0 and "Cache cleared" shown
    await waitFor(() => {
      expect(screen.getByText('0 B')).toBeInTheDocument()
      expect(screen.getByText('Cache cleared')).toBeInTheDocument()
    })
  })

  it('should show section header and disclose description in InfoTooltip', async () => {
    vi.useFakeTimers()
    try {
      render(<StorageSettings />)

      expect(screen.getByText('Media Cache')).toBeInTheDocument()
      expect(screen.queryByText('Downloaded images and media are cached locally.')).not.toBeInTheDocument()
      expect(screen.getByText('Cache size')).toBeInTheDocument()

      const info = screen.getByRole('button', { name: 'Media Cache' })
      fireEvent.focus(info)
      await act(async () => {
        await vi.advanceTimersByTimeAsync(200)
      })
      expect(screen.getByRole('tooltip')).toHaveTextContent('Downloaded images and media are cached locally.')
    } finally {
      vi.useRealTimers()
    }
  })

  it('keeps troubleshooting tools out of the main cache controls', async () => {
    usePlatform('desktop')
    render(<StorageSettings />)
    await screen.findByText('0 B')
    expect(screen.queryByRole('button', { name: 'settings.storage.rebuildIndex' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'settings.storage.openLogs' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'settings.storage.troubleshooting' }))
    expect(screen.getByRole('button', { name: 'settings.storage.rebuildIndex' })).toBeVisible()
    expect(screen.getByRole('button', { name: 'settings.storage.openLogs' })).toBeVisible()
    expect(mockRebuildSearchIndex).not.toHaveBeenCalled()
    expect(mockInvoke).not.toHaveBeenCalled()
  })

  it('keeps progress visible until a search rebuild completes', async () => {
    let finish!: (count: number) => void
    mockRebuildSearchIndex.mockImplementation((report: (progress: { indexed: number; total: number }) => void) => {
      report({ indexed: 2, total: 4 })
      return new Promise<number>(resolve => { finish = resolve })
    })
    render(<StorageSettings />)
    await screen.findByText('0 B')
    const disclosure = screen.getByRole('button', { name: 'settings.storage.troubleshooting' })
    fireEvent.click(disclosure)
    fireEvent.click(screen.getByRole('button', { name: 'settings.storage.rebuildIndex' }))
    expect(screen.getByText('2 / 4 (50%)')).toBeVisible()
    expect(disclosure).toBeDisabled()
    expect(disclosure).toHaveAttribute('aria-expanded', 'true')
    await act(async () => { finish(4) })
    expect(await screen.findByText('settings.storage.indexRebuilt')).toBeVisible()
    expect(disclosure).toBeEnabled()
  })

  it('opens the logs folder from desktop settings', async () => {
    usePlatform('desktop')
    render(<StorageSettings />)

    fireEvent.click(screen.getByRole('button', { name: 'settings.storage.troubleshooting' }))
    fireEvent.click(screen.getByRole('button', { name: 'settings.storage.openLogs' }))
    await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith('open_logs_folder'))
  })

  it('rebuilds search index from yakyu-core loadMessages when CoreBridge is active', async () => {
    const { setCoreBridgeSingleton, resetCoreBridgeSingleton, setRustCoreEnabledForTesting } = await import('@/core-bridge')
    setRustCoreEnabledForTesting(true)
    const dispatch = vi.fn(async (cmd: { type: string; conversation_jid?: string }) => {
      if (cmd.type === 'loadMessages' && cmd.conversation_jid === 'bob@example.com') {
        return [
          {
            id: 'm1',
            account_jid: 'alice@example.com',
            conversation_jid: 'bob@example.com',
            sender_jid: 'bob@example.com',
            outgoing: false,
            body: 'Hello from SQLite',
            timestamp_ms: 1700000001000,
            retracted: false,
            attachments: [],
            reactions: [],
            delivery_state: 'delivered',
          },
        ]
      }
      return []
    })
    setCoreBridgeSingleton({
      init: vi.fn(),
      getSnapshot: vi.fn().mockResolvedValue({
        generatedAtMs: Date.now(),
        unreadTotal: 0,
        accounts: [
          {
            accountJid: 'alice@example.com',
            status: { state: 'connected' },
            conversations: [{ jid: 'bob@example.com', kind: 'chat' }],
          },
        ],
      }),
      dispatch,
      subscribe: vi.fn(() => () => {}),
      dispose: vi.fn(),
    } as never)

    const receivedBatches: unknown[][] = []
    mockRebuildSearchIndex.mockImplementation(async (_onProgress, opts?: { iterateBatches?: (onBatch: (b: unknown[]) => Promise<void>) => Promise<void> }) => {
      await opts?.iterateBatches?.(async (batch) => {
        receivedBatches.push(batch)
      })
      return receivedBatches.reduce((sum, b) => sum + b.length, 0)
    })

    try {
      render(<StorageSettings />)
      await screen.findByText('0 B')
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.troubleshooting' }))
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.rebuildIndex' }))
      expect(await screen.findByText('settings.storage.indexRebuilt')).toBeVisible()
      expect(dispatch).toHaveBeenCalledWith(expect.objectContaining({
        type: 'loadMessages',
        account_jid: 'alice@example.com',
        conversation_jid: 'bob@example.com',
      }))
      expect(receivedBatches).toHaveLength(1)
      expect(receivedBatches[0]).toHaveLength(1)
    } finally {
      resetCoreBridgeSingleton()
      setRustCoreEnabledForTesting(null)
    }
  })

  describe('Save diagnostics', () => {
    beforeEach(() => usePlatform('desktop'))

    function openTroubleshooting() {
      render(<StorageSettings />)
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.troubleshooting' }))
    }

    it('asks the desktop host to save the export with the current store counts', async () => {
      openTroubleshooting()
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.saveDiagnostics' }))
      await waitFor(() => expect(mockInvoke).toHaveBeenCalledWith('save_diagnostics', {
        exportNote: '[Export] virtualization=on conversations=2 joined_rooms=1 contacts=0',
      }))
    })

    it('confirms a saved file and says nothing when the person cancels the dialog', async () => {
      openTroubleshooting()
      mockInvoke.mockResolvedValueOnce(false)
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.saveDiagnostics' }))
      await waitFor(() => expect(screen.getByRole('button', { name: 'settings.storage.saveDiagnostics' })).toBeEnabled())
      expect(screen.queryByText('settings.storage.diagnosticsSaved')).toBeNull()
      expect(screen.queryByRole('alert')).toBeNull()

      mockInvoke.mockResolvedValueOnce(true)
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.saveDiagnostics' }))
      expect(await screen.findByRole('button', { name: 'settings.storage.diagnosticsSaved' })).toBeVisible()
    })

    it('reports a failed save', async () => {
      vi.spyOn(console, 'error').mockImplementation(() => undefined)
      openTroubleshooting()
      mockInvoke.mockRejectedValueOnce(new Error('disk full'))
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.saveDiagnostics' }))
      expect(await screen.findByRole('alert')).toHaveTextContent('settings.storage.diagnosticsSaveFailed')
    })

    it('is not offered where the app writes no log files', async () => {
      usePlatform('web')
      render(<StorageSettings />)
      fireEvent.click(screen.getByRole('button', { name: 'settings.storage.troubleshooting' }))
      expect(screen.queryByRole('button', { name: 'settings.storage.saveDiagnostics' })).toBeNull()
    })
  })
})

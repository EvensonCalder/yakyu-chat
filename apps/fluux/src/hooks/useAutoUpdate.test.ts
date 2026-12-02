import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetPlatformDetection, setPlatformForTesting } from '@/platform'
import { getVisibleCategories } from '@/components/settings-components/types'
import { useAutoUpdate } from './useAutoUpdate'

const { check, install, relaunch, checkYakyuRelease, openInBrowser } = vi.hoisted(() => ({
  check: vi.fn(), install: vi.fn(), relaunch: vi.fn(), checkYakyuRelease: vi.fn(), openInBrowser: vi.fn(),
}))
vi.mock('@tauri-apps/plugin-updater', () => ({ check }))
vi.mock('@tauri-apps/plugin-process', () => ({ relaunch }))
vi.mock('./yakyuReleases', async (importOriginal) => ({
  ...await importOriginal<typeof import('./yakyuReleases')>(),
  checkYakyuRelease,
}))
vi.mock('@/utils/openInBrowser', () => ({ openInBrowser }))

// #1386: released communication-enabled builds keep the updater and Updates settings.
describe('communication-enabled updater', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.stubGlobal('__TAURI_INTERNALS__', {})
    vi.stubGlobal('__APP_VERSION__', '0.19.0-yakyu.7')
    vi.stubGlobal('__TAURI_OS_PLUGIN_INTERNALS__', { platform: 'macos' })
    vi.stubGlobal('navigator', { platform: 'MacIntel', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)' })
    check.mockReset().mockResolvedValue({ version: '0.19.0-yakyu.8', body: 'Yakyu Chat', downloadAndInstall: install })
    install.mockReset().mockResolvedValue(undefined)
    relaunch.mockReset().mockResolvedValue(undefined)
    checkYakyuRelease.mockReset()
    openInBrowser.mockReset().mockResolvedValue(undefined)
    resetPlatformDetection()
  })
  afterEach(() => {
    cleanup()
    vi.useRealTimers()
    vi.unstubAllGlobals()
    resetPlatformDetection()
  })

  it.each([true, undefined])('retains Updates, checks and installation with communication marker %s', async (marker) => {
    vi.stubGlobal('__FLUUX_COMMUNICATION__', marker)
    const { result } = renderHook(() => useAutoUpdate({ autoCheck: true }))
    expect(result.current.updaterEnabled).toBe(true)
    expect(getVisibleCategories().map(category => category.id)).toContain('updates')
    await act(async () => { await vi.runOnlyPendingTimersAsync() })
    expect(check).toHaveBeenCalledOnce()
    expect(result.current.available).toBe(true)
    await act(async () => { await result.current.checkForUpdate() })
    expect(check).toHaveBeenCalledTimes(2)
    await act(async () => { await result.current.downloadAndInstall() })
    expect(install).toHaveBeenCalledOnce()
    await act(async () => { await result.current.relaunchApp() })
    expect(relaunch).toHaveBeenCalledOnce()
  })

  it('offers the official release page when the native manifest is unavailable', async () => {
    check.mockRejectedValue('Could not fetch a valid release JSON from the remote')
    const releaseUrl = 'https://github.com/EvensonCalder/yakyu-chat/releases/tag/v0.19.0-yakyu.7'
    checkYakyuRelease.mockResolvedValue({ status: 'available', version: '0.19.0-yakyu.7', releaseUrl })
    const { result } = renderHook(() => useAutoUpdate())
    await act(async () => { await result.current.checkForUpdate() })
    expect(result.current).toMatchObject({ available: true, checked: true, checking: false, error: null, releaseUrl })
    await act(async () => { await result.current.downloadAndInstall() })
    expect(install).not.toHaveBeenCalled()
    await act(async () => { await result.current.openReleasePage() })
    expect(openInBrowser).toHaveBeenCalledExactlyOnceWith(releaseUrl)
  })

  it('clears a stale signed update when a recheck finds the installed fork is current', async () => {
    const { result } = renderHook(() => useAutoUpdate())
    await act(async () => { await result.current.checkForUpdate() })
    expect(result.current.available).toBe(true)
    check.mockRejectedValue('Could not fetch a valid release JSON from the remote')
    checkYakyuRelease.mockResolvedValue({ status: 'up-to-date' })
    await act(async () => { await result.current.checkForUpdate() })
    expect(result.current).toMatchObject({ available: false, checked: true, checking: false, error: null, version: null, releaseUrl: null })
    await act(async () => { await result.current.downloadAndInstall() })
    expect(install).not.toHaveBeenCalled()
  })

  it('checks Yakyu releases when the native base version comparison reports no update', async () => {
    check.mockResolvedValue(null)
    checkYakyuRelease.mockResolvedValue({ status: 'up-to-date' })
    const { result } = renderHook(() => useAutoUpdate())
    await act(async () => { await result.current.checkForUpdate() })
    expect(result.current).toMatchObject({ checked: true, available: false, error: null })
    expect(checkYakyuRelease).toHaveBeenCalledWith('0.19.0-yakyu.7')
  })

  it('does not install a signed update older than the actual fork version', async () => {
    check.mockResolvedValue({ version: '0.19.0-yakyu.6', downloadAndInstall: install })
    checkYakyuRelease.mockResolvedValue({ status: 'up-to-date' })
    const { result } = renderHook(() => useAutoUpdate())
    await act(async () => { await result.current.checkForUpdate() })
    expect(result.current).toMatchObject({ checked: true, available: false, error: null })
    await act(async () => { await result.current.downloadAndInstall() })
    expect(install).not.toHaveBeenCalled()
  })

  it('offers a restart only after signed installation succeeds', async () => {
    install.mockImplementation(async (onProgress) => {
      onProgress({ event: 'Finished' })
      throw new Error('Signature verification failed')
    })
    const { result } = renderHook(() => useAutoUpdate())
    await act(async () => { await result.current.checkForUpdate() })
    await act(async () => { await result.current.downloadAndInstall() })
    expect(result.current).toMatchObject({
      downloaded: false,
      downloading: false,
      error: 'Signature verification failed',
    })
  })

  it('checks manually on Android and opens the GitHub release without invoking native installation', async () => {
    const restorePlatform = setPlatformForTesting({ shell: 'mobile', os: 'android' })
    try {
      const releaseUrl = 'https://github.com/EvensonCalder/yakyu-chat/releases/tag/v0.19.0-yakyu.8'
      checkYakyuRelease.mockResolvedValue({ status: 'available', version: '0.19.0-yakyu.8', releaseUrl })
      const { result } = renderHook(() => useAutoUpdate({ autoCheck: true }))
      expect(getVisibleCategories().map(category => category.id)).toContain('updates')
      await act(async () => { await vi.runOnlyPendingTimersAsync() })
      expect(checkYakyuRelease).not.toHaveBeenCalled()
      await act(async () => { await result.current.checkForUpdate() })
      expect(checkYakyuRelease).toHaveBeenCalledExactlyOnceWith('0.19.0-yakyu.7')
      expect(result.current).toMatchObject({ available: true, checked: true, releaseUrl })
      await act(async () => { await result.current.openReleasePage() })
      expect(openInBrowser).toHaveBeenCalledExactlyOnceWith(releaseUrl)
      await act(async () => {
        await result.current.downloadAndInstall()
        await result.current.relaunchApp()
      })
      expect(check).not.toHaveBeenCalled()
      expect(install).not.toHaveBeenCalled()
      expect(relaunch).not.toHaveBeenCalled()
    } finally {
      restorePlatform()
    }
  })
})

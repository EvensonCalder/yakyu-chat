// @scope.file app.hooks.use_auto_update
// @hash sha256:fd9dac9026445fcb
// @ref default app.hooks.download_progress_tracker sha256:0ed1ef2a87ae503e
// @ref default app.hooks.yakyu_releases sha256:41b529c881654067
// @ref default app.platform.index sha256:449319cfdb324843
// @ref default app.utils.open_in_browser sha256:b572e50b3d682716
// Manages desktop in-app update checks, downloads, and relaunches across signed Tauri updater manifests and fallback GitHub release checks.
// Throttles chunk-level download progress via createDownloadProgressTracker and respects platform capability flags excluding package-manager-managed hosts.
import { useState, useEffect, useCallback, useRef } from 'react'
import { createDownloadProgressTracker, type UpdaterDownloadEvent } from './downloadProgressTracker'
import { platform } from '@/platform'
import { openInBrowser } from '@/utils/openInBrowser'
import { checkYakyuRelease, isNewerYakyuVersion, ReleaseCheckError } from './yakyuReleases'
import i18n from 'i18next'


// Cap download-progress re-renders to ~10/sec. The updater emits a Progress
// event per network chunk (hundreds/sec on a fast link); updating React state on
// every one re-rendered the whole tree past the render-loop detector threshold
// and broke the UI mid-download (issue #994).
const PROGRESS_UPDATE_INTERVAL_MS = 100

export interface UpdateState {
  available: boolean
  version: string | null
  releaseNotes: string | null
  releaseUrl: string | null
  checked: boolean
  checking: boolean
  downloading: boolean
  progress: number
  downloaded: boolean
  error: string | null
}

const initialState: UpdateState = {
  available: false,
  version: null,
  releaseNotes: null,
  releaseUrl: null,
  checked: false,
  checking: false,
  downloading: false,
  progress: 0,
  downloaded: false,
  error: null,
}

interface UseAutoUpdateOptions {
  /** Whether to automatically check for updates on mount. Default: false */
  autoCheck?: boolean
}

export function useAutoUpdate(options: UseAutoUpdateOptions = {}) {
  const { autoCheck = false } = options
  // Platform capability also excludes hosts whose package manager supplies updates.
  const updaterEnabled = platform().hasInAppUpdates
  const [state, setState] = useState<UpdateState>(initialState)
  const [update, setUpdate] = useState<Awaited<ReturnType<typeof import('@tauri-apps/plugin-updater').check>> | null>(null)
  const checking = useRef(false)

  const checkForUpdate = useCallback(async () => {
    if (!updaterEnabled || checking.current) return
    checking.current = true
    setUpdate(null)
    setState({ ...initialState, checking: true })

    try {
      let updateInfo: typeof update = null
      try {
        const { check } = await import('@tauri-apps/plugin-updater')
        updateInfo = await check({ timeout: 10_000 })
      } catch {
        // Unsigned releases do not provide a Tauri update manifest.
      }

      if (updateInfo && isNewerYakyuVersion(__APP_VERSION__, updateInfo.version)) {
        setUpdate(updateInfo)
        setState({
          ...initialState,
          available: true,
          checked: true,
          version: updateInfo.version,
          releaseNotes: updateInfo.body || null,
        })
        return
      }
      const release = await checkYakyuRelease(__APP_VERSION__)
      if (release.status === 'available') {
        setState({
          ...initialState,
          checked: true,
          available: true,
          version: release.version,
          releaseNotes: release.releaseNotes,
          releaseUrl: release.releaseUrl,
        })
      } else {
        setState({
          ...initialState,
          checked: true,
          error: release.status === 'no-releases' ? 'update.errorNoReleases' : null,
        })
      }
    } catch (error) {
      setState({
        ...initialState,
        error: error instanceof ReleaseCheckError ? error.messageKey : 'update.errorGeneric',
      })
    } finally {
      checking.current = false
    }
  }, [updaterEnabled])

  const openReleasePage = async () => {
    if (!state.releaseUrl) return
    try {
      await openInBrowser(state.releaseUrl)
    } catch (error) {
      setState(prev => ({ ...prev, error: error instanceof Error ? error.message : 'update.errorGeneric' }))
    }
  }

  const downloadAndInstall = async () => {
    if (!updaterEnabled || !update) return

    setState(prev => ({ ...prev, downloading: true, progress: 0, error: null }))

    try {
      // Throttle the per-chunk Progress events so a fast download can't
      // re-render the app past the render-loop detector (issue #994).
      const tracker = createDownloadProgressTracker(PROGRESS_UPDATE_INTERVAL_MS)
      await update.downloadAndInstall((event) => {
        const progress = tracker.handle(event as UpdaterDownloadEvent)
        if (progress === null) return
        setState(prev => ({ ...prev, progress }))
      })

      setState(prev => ({ ...prev, downloading: false, downloaded: true }))
    } catch (err) {
      setState(prev => ({
        ...prev,
        downloading: false,
        downloaded: false,
        error: err instanceof Error ? err.message : i18n.t('update.downloadFailed'),
      }))
    }
  }

  const relaunchApp = async () => {
    if (!updaterEnabled) return

    try {
      const { relaunch } = await import('@tauri-apps/plugin-process')
      await relaunch()
    } catch (err) {
      setState(prev => ({
        ...prev,
        error: err instanceof Error ? err.message : i18n.t('update.relaunchFailed'),
      }))
    }
  }

  const dismissUpdate = () => {
    setState(initialState)
    setUpdate(null)
  }

  // Check for updates on mount (only when autoCheck is enabled, typically at app launch)
  // Disabled on Linux - users update through their distro package manager
  useEffect(() => {
    if (updaterEnabled && autoCheck) {
      // Delay check slightly to not block app startup
      const timer = setTimeout(checkForUpdate, 2000)
      return () => clearTimeout(timer)
    }
  }, [checkForUpdate, autoCheck, updaterEnabled])

  return {
    ...state,
    checkForUpdate,
    openReleasePage,
    downloadAndInstall,
    relaunchApp,
    dismissUpdate,
    /** Whether in-app updates are enabled (Tauri on macOS/Windows, not Linux) */
    updaterEnabled,
  }
}

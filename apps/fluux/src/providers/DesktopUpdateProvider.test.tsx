import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { setPlatformForTesting } from '@/platform'
import { useAppUpdateStore } from '@/stores/appUpdateStore'
import { UpdatesSettings } from '@/components/settings-components/UpdatesSettings'
import { DesktopUpdateProvider, useDesktopUpdate } from './DesktopUpdateProvider'

const { check, openUrl } = vi.hoisted(() => ({ check: vi.fn(), openUrl: vi.fn() }))
vi.mock('@tauri-apps/plugin-updater', () => ({ check }))
vi.mock('@tauri-apps/plugin-opener', () => ({ openUrl }))
vi.mock('@/components/UpdateModal', () => ({
  UpdateModal: ({ onDismiss }: { onDismiss: () => void }) => <button onClick={onDismiss}>Dismiss update</button>,
}))

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

function AccountView({ name }: { name: string }) {
  const update = useDesktopUpdate()
  return <p>{name}: {update.version}</p>
}

it('keeps one update check and its dismissal when the foreground account remounts', async () => {
  const restorePlatform = setPlatformForTesting({ shell: 'desktop', os: 'macos' })
  vi.useFakeTimers()
  vi.stubGlobal('__APP_VERSION__', '0.19.0-yakyu.8')
  check.mockReset().mockResolvedValue({ version: '0.19.0-yakyu.9' })
  try {
    const view = (name: string) => <DesktopUpdateProvider><AccountView key={name} name={name} /></DesktopUpdateProvider>
    const { rerender } = render(view('First account'))
    await act(async () => { await vi.advanceTimersByTimeAsync(2000) })
    expect(screen.getByText('First account: 0.19.0-yakyu.9')).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss update' }))

    rerender(view('Second account'))
    await act(async () => { await vi.advanceTimersByTimeAsync(4000) })
    expect(check).toHaveBeenCalledOnce()
    expect(screen.getByText('Second account: 0.19.0-yakyu.9')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Dismiss update' })).not.toBeInTheDocument()
    act(() => useAppUpdateStore.getState().openDesktopUpdate?.())
    expect(screen.getByRole('button', { name: 'Dismiss update' })).toBeVisible()
  } finally {
    restorePlatform()
  }
})

it('shows the Android release action in Settings without a desktop modal or rail prompt', async () => {
  const restorePlatform = setPlatformForTesting({ shell: 'mobile', os: 'android' })
  vi.stubGlobal('__APP_VERSION__', '0.19.0-yakyu.19')
  vi.stubGlobal('fetch', vi.fn(async () => Response.json({
    draft: false,
    prerelease: false,
    tag_name: 'v0.19.0-yakyu.20',
  })))
  openUrl.mockReset().mockResolvedValue(undefined)
  try {
    render(<DesktopUpdateProvider><UpdatesSettings /></DesktopUpdateProvider>)
    fireEvent.click(screen.getByRole('button', { name: 'update.checkForUpdates' }))
    const open = await screen.findByRole('button', { name: 'about.viewOnGithub' })
    expect(screen.getByText('0.19.0-yakyu.20')).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Dismiss update' })).not.toBeInTheDocument()
    expect(useAppUpdateStore.getState().openDesktopUpdate).toBeFalsy()
    fireEvent.click(open)
    await vi.waitFor(() => expect(openUrl).toHaveBeenCalledExactlyOnceWith(
      'https://github.com/EvensonCalder/yakyu-chat/releases/tag/v0.19.0-yakyu.20',
    ))
  } finally {
    restorePlatform()
  }
})

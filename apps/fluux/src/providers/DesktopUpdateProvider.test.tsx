import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import { setPlatformForTesting } from '@/platform'
import { useAppUpdateStore } from '@/stores/appUpdateStore'
import { DesktopUpdateProvider, useDesktopUpdate } from './DesktopUpdateProvider'

const { check } = vi.hoisted(() => ({ check: vi.fn() }))
vi.mock('@tauri-apps/plugin-updater', () => ({ check }))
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

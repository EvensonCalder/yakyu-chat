import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { webPassphraseSession } from '@fluux/openpgp-plugin'
import { WebOpenPgpUnlockSettings } from './WebOpenPgpUnlockSettings'

const { getWebPasskey, enrollWebPasskey, removeWebPasskey, supportsWebPasskey } = vi.hoisted(() => ({
  getWebPasskey: vi.fn(),
  enrollWebPasskey: vi.fn(),
  removeWebPasskey: vi.fn(),
  supportsWebPasskey: vi.fn(),
}))
const { saveCachedUnlock, clearCachedPassphrase } = vi.hoisted(() => ({
  saveCachedUnlock: vi.fn(),
  clearCachedPassphrase: vi.fn(),
}))

vi.mock('@fluux/openpgp-plugin', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@fluux/openpgp-plugin')>()),
  saveCachedUnlock,
  clearCachedPassphrase,
}))

vi.mock('@/e2ee/webPasskey', () => ({
  getWebPasskey, enrollWebPasskey, removeWebPasskey, supportsWebPasskey, WebPasskeyError: Error,
}))

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string) => key, i18n: { language: 'en' } }),
}))

const accountJid = 'first@example.com'
const fingerprint = '1'.repeat(40)
const passphrase = ['fixture', 'pgp', 'phrase'].join('-')
const session = webPassphraseSession(accountJid)
const add = 'settings.encryption.passkey.add'
const remove = 'settings.encryption.passkey.remove'
const change = 'settings.encryption.changeAutoLock'

function Settings({ account = accountJid, enabled = true, keyFingerprint = fingerprint }: { account?: string; enabled?: boolean; keyFingerprint?: string }) {
  return <WebOpenPgpUnlockSettings accountJid={account} enabled={enabled} fingerprint={keyFingerprint} canEnroll={() => true}
    onLockAndForget={() => webPassphraseSession(account).clear()} />
}

beforeEach(() => {
  session.clear()
  saveCachedUnlock.mockReset().mockResolvedValue(true)
  clearCachedPassphrase.mockReset().mockResolvedValue(true)
  getWebPasskey.mockReset().mockResolvedValue(false)
  enrollWebPasskey.mockReset().mockResolvedValue(undefined)
  removeWebPasskey.mockReset().mockResolvedValue(undefined)
  supportsWebPasskey.mockReset().mockReturnValue(true)
})

describe('WebOpenPgpUnlockSettings', () => {
  it('changes a trusted unlock to a timed unlock without locking the key', async () => {
    const lease = session.set(passphrase, null)
    render(<Settings />)
    fireEvent.click(screen.getByRole('button', { name: change }))
    const dialog = within(screen.getByRole('dialog', { name: change }))
    expect(dialog.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.trusted' })).toBeChecked()
    fireEvent.click(dialog.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.day' }))
    fireEvent.click(dialog.getByRole('button', { name: 'common.save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(session.get()).toBe(lease)
    expect(lease?.expiresAt).toBeGreaterThan(Date.now())
    expect(lease?.remembered).toBe(true)
    expect(saveCachedUnlock).toHaveBeenCalledExactlyOnceWith(accountJid, { passphrase, expiresAt: lease?.expiresAt }, expect.any(Function))

    fireEvent.click(screen.getByRole('button', { name: change }))
    const updated = within(screen.getByRole('dialog', { name: change }))
    expect(updated.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.day' })).toBeChecked()
    const deadline = lease?.expiresAt
    fireEvent.click(updated.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.session' }))
    fireEvent.click(updated.getByRole('button', { name: 'common.save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(session.get()).toBe(lease)
    expect(lease?.expiresAt).toBe(deadline)
    expect(lease?.remembered).toBe(false)
    expect(clearCachedPassphrase).toHaveBeenCalledExactlyOnceWith(accountJid)
  })

  it('requires the local passphrase before making a session unlock persistent', async () => {
    const lease = session.set(passphrase)
    const deadline = lease?.expiresAt
    render(<Settings />)
    fireEvent.click(screen.getByRole('button', { name: change }))
    const dialog = within(screen.getByRole('dialog', { name: change }))
    fireEvent.click(dialog.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.day' }))
    const submit = dialog.getByRole('button', { name: 'common.save' })
    const input = dialog.getByLabelText('settings.encryption.restorePassphraseLabel')
    expect(submit).toBeDisabled()
    fireEvent.change(input, { target: { value: 'incorrect-passphrase' } })
    fireEvent.click(submit)
    expect(dialog.getByRole('alert')).toHaveTextContent('settings.encryption.unlockPolicyWrongPassphrase')
    expect(saveCachedUnlock).not.toHaveBeenCalled()
    fireEvent.change(input, { target: { value: passphrase } })
    fireEvent.click(submit)
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(session.get()?.expiresAt).toBe(deadline)
    expect(session.get()?.remembered).toBe(true)
  })

  it('preserves the existing policy if storage rejects a change', async () => {
    const lease = session.set(passphrase, null)
    saveCachedUnlock.mockResolvedValue(false)
    render(<Settings />)
    fireEvent.click(screen.getByRole('button', { name: change }))
    const dialog = within(screen.getByRole('dialog', { name: change }))
    fireEvent.click(dialog.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.day' }))
    fireEvent.click(dialog.getByRole('button', { name: 'common.save' }))
    expect(await dialog.findByRole('alert')).toHaveTextContent('settings.encryption.unlockStorageFailed')
    expect(session.get()).toBe(lease)
    expect(lease?.expiresAt).toBeNull()
  })

  it('requires an unlocked key and the correct passphrase for enrollment', async () => {
    render(<Settings />)
    expect(await screen.findByRole('button', { name: add })).toBeDisabled()
    act(() => { session.set(passphrase) })
    fireEvent.click(screen.getByRole('button', { name: add }))
    const dialog = screen.getByRole('dialog')
    const input = within(dialog).getByLabelText('settings.encryption.restorePassphraseLabel')
    fireEvent.change(input, { target: { value: 'incorrect-passphrase' } })
    fireEvent.click(within(dialog).getByRole('button', { name: add }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('settings.encryption.passkey.wrongPassphrase')
    expect(enrollWebPasskey).not.toHaveBeenCalled()

    enrollWebPasskey.mockImplementation(async () => getWebPasskey.mockResolvedValue(true))
    fireEvent.change(input, { target: { value: passphrase } })
    fireEvent.click(within(dialog).getByRole('button', { name: add }))
    expect(await screen.findByRole('button', { name: remove })).toBeInTheDocument()
    expect(enrollWebPasskey).toHaveBeenCalledWith({ accountJid, fingerprint, passphrase, signal: expect.any(AbortSignal) })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
  })

  it('only removes the current account registration after confirmation, even while locked', async () => {
    getWebPasskey.mockResolvedValue(true)
    removeWebPasskey.mockImplementation(async () => getWebPasskey.mockResolvedValue(false))
    render(<Settings />)
    fireEvent.click(await screen.findByRole('button', { name: remove }))
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'common.cancel' }))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
    expect(removeWebPasskey).not.toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: remove }))
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: remove }))
    await waitFor(() => expect(screen.queryByRole('button', { name: remove })).not.toBeInTheDocument())
    expect(removeWebPasskey).toHaveBeenCalledExactlyOnceWith(accountJid)
  })

  it('lets the account remove its existing passkey after disabling OpenPGP', async () => {
    getWebPasskey.mockResolvedValue(true)
    render(<Settings enabled={false} />)
    expect(await screen.findByRole('button', { name: remove })).toBeEnabled()
    expect(screen.queryByRole('button', { name: add })).not.toBeInTheDocument()
    expect(screen.queryByText('settings.encryption.autoLockLabel')).not.toBeInTheDocument()
  })

  it('cancels pending enrollment on an account switch', async () => {
    session.set(passphrase)
    let complete!: () => void
    enrollWebPasskey.mockReturnValue(new Promise<void>((resolve) => { complete = resolve }))
    const { rerender } = render(<Settings />)
    fireEvent.click(await screen.findByRole('button', { name: add }))
    const dialog = screen.getByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('settings.encryption.restorePassphraseLabel'), { target: { value: passphrase } })
    fireEvent.click(within(dialog).getByRole('button', { name: add }))
    const signal = enrollWebPasskey.mock.calls[0][0].signal as AbortSignal
    rerender(<Settings account="second@example.com" />)
    expect(signal.aborted).toBe(true)
    await act(async () => { complete() })
    expect(await screen.findByRole('button', { name: add })).toBeDisabled()
    expect(screen.queryByRole('button', { name: remove })).not.toBeInTheDocument()
  })

  it('cancels pending enrollment when the current key changes', async () => {
    session.set(passphrase)
    let complete!: () => void
    enrollWebPasskey.mockReturnValue(new Promise<void>((resolve) => { complete = resolve }))
    const { rerender } = render(<Settings />)
    fireEvent.click(await screen.findByRole('button', { name: add }))
    const dialog = screen.getByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText('settings.encryption.restorePassphraseLabel'), { target: { value: passphrase } })
    fireEvent.click(within(dialog).getByRole('button', { name: add }))
    const signal = enrollWebPasskey.mock.calls[0][0].signal as AbortSignal
    rerender(<Settings keyFingerprint={'2'.repeat(40)} />)
    expect(signal.aborted).toBe(true)
    await act(async () => { complete() })
    expect(screen.queryByRole('button', { name: remove })).not.toBeInTheDocument()
  })
})

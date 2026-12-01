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

function Settings({ account = accountJid, enabled = true, keyFingerprint = fingerprint }: { account?: string; enabled?: boolean; keyFingerprint?: string }) {
  return <WebOpenPgpUnlockSettings accountJid={account} enabled={enabled} fingerprint={keyFingerprint} canEnroll={() => true}
    onLockAndForget={() => webPassphraseSession(account).clear()} />
}

beforeEach(() => {
  session.clear()
  getWebPasskey.mockReset().mockResolvedValue(false)
  enrollWebPasskey.mockReset().mockResolvedValue(undefined)
  removeWebPasskey.mockReset().mockResolvedValue(undefined)
  supportsWebPasskey.mockReset().mockReturnValue(true)
})

describe('WebOpenPgpUnlockSettings', () => {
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

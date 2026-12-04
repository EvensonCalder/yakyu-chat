import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { KeyPickerRequiredError, webPassphraseSession } from '@fluux/openpgp-plugin'
import { UnlockEncryptionDialog } from './UnlockEncryptionDialog'

const saveCachedUnlock = vi.fn()
const clearCachedPassphrase = vi.fn()
const getWebPasskey = vi.fn()
const supportsWebPasskey = vi.fn()
const unlockWebPasskey = vi.fn()
vi.mock('@/e2ee/webPasskey', () => ({
  getWebPasskey: (...args: unknown[]) => getWebPasskey(...args),
  supportsWebPasskey: () => supportsWebPasskey(),
  unlockWebPasskeyWithRevision: (...args: unknown[]) => unlockWebPasskey(...args),
  isWebPasskeyRevisionCurrent: vi.fn().mockResolvedValue(true),
  WebPasskeyError: Error,
}))
vi.mock('@fluux/openpgp-plugin', async importOriginal => ({
  ...(await importOriginal<typeof import('@fluux/openpgp-plugin')>()),
  saveCachedUnlock: (...a: unknown[]) => saveCachedUnlock(...a),
  clearCachedPassphrase: (...a: unknown[]) => clearCachedPassphrase(...a),
}))

// i18n: return the key so we can assert by stable text fragments. `i18n` must
// be present too — BackupPassphraseDialog-style components that read
// `i18n.language` on mount would otherwise throw, silently defusing every
// assertion downstream of the render (the hollow-test pattern found in #1064).
vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (k: string) => k, i18n: { language: 'en' } }),
}))

function makeClient(unlock: (passphrase: string, expiresAt: number | null) => unknown, pluginOptions = {}) {
  return {
    getJid: () => 'alice@example.com/web',
    e2ee: {
      getPlugin: () => ({
        // no hasNoLocalKey => dialog resolves to 'unlock' mode
        unlock: async (passphrase: string, expiresAt: number | null) => {
          webPassphraseSession('alice@example.com').set(passphrase, expiresAt)
          return unlock(passphrase, expiresAt)
        },
        ...pluginOptions,
      }),
    },
  } as unknown as Parameters<typeof UnlockEncryptionDialog>[0]['client']
}

beforeEach(() => {
  webPassphraseSession('alice@example.com').clear()
  saveCachedUnlock.mockReset().mockResolvedValue(true)
  clearCachedPassphrase.mockReset().mockResolvedValue(true)
  getWebPasskey.mockReset().mockResolvedValue(false)
  supportsWebPasskey.mockReset().mockReturnValue(false)
  unlockWebPasskey.mockReset()
})

describe('UnlockEncryptionDialog passkeys', () => {
  const label = 'settings.encryption.passkey.unlock'
  const fingerprint = '1'.repeat(40)

  function passkeyClient() {
    const unlock = vi.fn().mockResolvedValue({ recovered: false })
    const unlockWithPasskey = vi.fn().mockResolvedValue(undefined)
    const plugin = { unlock, unlockWithPasskey, getLocalFingerprint: vi.fn().mockResolvedValue(fingerprint) }
    const client = makeClient(unlock, { unlockWithPasskey, getLocalFingerprint: plugin.getLocalFingerprint })
    supportsWebPasskey.mockReturnValue(true)
    getWebPasskey.mockResolvedValue(true)
    return { client, plugin }
  }

  it('unlocks only the existing local key and creates no remembered unlock', async () => {
    const { client, plugin } = passkeyClient()
    const onClose = vi.fn()
    unlockWebPasskey.mockResolvedValue({ passphrase: 'local-key-passphrase', revision: 'revision' })
    render(<UnlockEncryptionDialog client={client} onClose={onClose} />)

    fireEvent.click(await screen.findByRole('button', { name: label }))

    await waitFor(() => expect(onClose).toHaveBeenCalledWith(true))
    expect(unlockWebPasskey).toHaveBeenCalledWith({ accountJid: 'alice@example.com', fingerprint, signal: expect.any(AbortSignal) })
    expect(plugin.unlockWithPasskey).toHaveBeenCalledWith('local-key-passphrase', {
      fingerprint, signal: expect.any(AbortSignal), isCurrent: expect.any(Function),
    })
    expect(plugin.unlock).not.toHaveBeenCalled()
    expect(saveCachedUnlock).not.toHaveBeenCalled()
  })

  it('keeps the passphrase path usable when the passkey ceremony fails', async () => {
    const { client, plugin } = passkeyClient()
    const onClose = vi.fn()
    unlockWebPasskey.mockRejectedValue(new DOMException('Cancelled', 'NotAllowedError'))
    render(<UnlockEncryptionDialog client={client} onClose={onClose} />)
    fireEvent.click(await screen.findByRole('button', { name: label }))
    expect(await screen.findByRole('alert')).toHaveTextContent('settings.encryption.passkey.failed')
    fireEvent.change(screen.getByLabelText('settings.encryption.restorePassphraseLabel'), { target: { value: 'local-key-passphrase' } })
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.unlockAction' }))
    await waitFor(() => expect(onClose).toHaveBeenCalledWith(true))
    expect(plugin.unlockWithPasskey).not.toHaveBeenCalled()
    expect(plugin.unlock).toHaveBeenCalled()
  })

  it('does not forward a passphrase that arrives after the account changes', async () => {
    const { client, plugin } = passkeyClient()
    const onClose = vi.fn()
    const result = { passphrase: ['fixture', 'account', 'key'].join('-'), revision: 'revision' }
    let complete!: (value: typeof result) => void
    unlockWebPasskey.mockReturnValue(new Promise<typeof result>((resolve) => { complete = resolve }))
    render(<UnlockEncryptionDialog client={client} onClose={onClose} />)
    fireEvent.click(await screen.findByRole('button', { name: label }))
    Object.assign(client, { getJid: () => 'bob@example.com/web' })
    complete(result)

    await waitFor(() => expect(screen.getByRole('button', { name: label })).toBeEnabled())
    expect(plugin.unlockWithPasskey).not.toHaveBeenCalled()
    expect(onClose).not.toHaveBeenCalled()
    expect(saveCachedUnlock).not.toHaveBeenCalled()
  })
})

describe('UnlockEncryptionDialog lock policy', () => {
  it('defaults to 24 hours and does not default to trusting the browser', async () => {
    render(<UnlockEncryptionDialog client={makeClient(vi.fn())} onClose={vi.fn()} />)
    expect(await screen.findByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.day' })).toBeChecked()
    expect(screen.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.trusted' })).not.toBeChecked()
  })

  it('uses the same absolute deadline for the live key and persisted unlock', async () => {
    const unlock = vi.fn().mockResolvedValue({ recovered: false })
    const onClose = vi.fn()
    render(<UnlockEncryptionDialog client={makeClient(unlock)} onClose={onClose} />)

    fireEvent.change(await screen.findByPlaceholderText('settings.encryption.restorePassphrasePlaceholder'), {
      target: { value: 'my-passphrase' },
    })
    const earliestDeadline = Date.now() + 24 * 60 * 60 * 1000
    fireEvent.click(screen.getByText('settings.encryption.unlockAction'))

    await waitFor(() => expect(onClose).toHaveBeenCalledWith(true))
    const deadline = unlock.mock.calls[0][1] as number
    expect(deadline).toBeGreaterThanOrEqual(earliestDeadline)
    expect(deadline).toBeLessThanOrEqual(Date.now() + 24 * 60 * 60 * 1000)
    expect(saveCachedUnlock).toHaveBeenCalledWith('alice@example.com', { passphrase: 'my-passphrase', expiresAt: deadline }, expect.any(Function))
    expect(webPassphraseSession('alice@example.com').get()?.remembered).toBe(true)
    expect(clearCachedPassphrase).not.toHaveBeenCalled()
  })

  it('does not persist a key when selecting this session only', async () => {
    const unlock = vi.fn().mockResolvedValue({ recovered: false })
    render(<UnlockEncryptionDialog client={makeClient(unlock)} onClose={vi.fn()} />)

    fireEvent.change(await screen.findByPlaceholderText('settings.encryption.restorePassphrasePlaceholder'), {
      target: { value: 'my-passphrase' },
    })
    fireEvent.click(screen.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.session' }))
    fireEvent.click(screen.getByText('settings.encryption.unlockAction'))

    await waitFor(() => expect(clearCachedPassphrase).toHaveBeenCalledWith('alice@example.com'))
    expect(saveCachedUnlock).not.toHaveBeenCalled()
  })

  it('requires choosing trusted mode and exposes the shared-profile warning via description and InfoTooltip', async () => {
    const unlock = vi.fn().mockResolvedValue({ recovered: false })
    const onClose = vi.fn()
    render(<UnlockEncryptionDialog client={makeClient(unlock)} onClose={onClose} />)
    fireEvent.change(await screen.findByPlaceholderText('settings.encryption.restorePassphrasePlaceholder'), { target: { value: 'my-passphrase' } })
    const trustedRadio = screen.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.trusted' })
    expect(trustedRadio).toHaveAccessibleDescription('settings.encryption.trustedBrowserHint')
    fireEvent.focus(screen.getByRole('button', { name: 'settings.encryption.unlockPolicyOptions.trusted' }))
    expect(await screen.findByRole('tooltip')).toHaveTextContent('settings.encryption.trustedBrowserHint')
    fireEvent.click(trustedRadio)
    fireEvent.click(screen.getByText('settings.encryption.unlockAction'))
    await waitFor(() => expect(onClose).toHaveBeenCalledWith(true))
    expect(unlock).toHaveBeenCalledWith('my-passphrase', null)
    expect(saveCachedUnlock).toHaveBeenCalledWith('alice@example.com', { passphrase: 'my-passphrase', expiresAt: null }, expect.any(Function))
  })

  it('does not save an unlock result after the active account changes', async () => {
    let finish: (result: { recovered: boolean }) => void = () => {}
    const unlock = vi.fn(() => new Promise<{ recovered: boolean }>((resolve) => { finish = resolve }))
    const client = makeClient(unlock)
    const jid = vi.spyOn(client, 'getJid')
    const onClose = vi.fn()
    render(<UnlockEncryptionDialog client={client} onClose={onClose} />)
    fireEvent.change(await screen.findByPlaceholderText('settings.encryption.restorePassphrasePlaceholder'), { target: { value: 'my-passphrase' } })
    fireEvent.click(screen.getByText('settings.encryption.unlockAction'))
    expect(unlock).toHaveBeenCalledOnce()
    jid.mockReturnValue('bob@example.com/web')
    finish({ recovered: false })
    await waitFor(() => expect(saveCachedUnlock).not.toHaveBeenCalled())
    expect(onClose).not.toHaveBeenCalled()
  })

  it('persists the unlock policy when restoring from server backup in restore mode', async () => {
    const unlock = vi.fn().mockResolvedValue({ recovered: true })
    const onClose = vi.fn()
    const client = makeClient(unlock, {
      hasNoLocalKey: async () => true,
      probeSecretKeyBackup: async () => 'present',
    })
    render(<UnlockEncryptionDialog client={client} onClose={onClose} />)

    expect(await screen.findByText('settings.encryption.unlockDialogRestoreTitle')).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.day' })).toBeChecked()

    fireEvent.change(screen.getByPlaceholderText('settings.encryption.restorePassphrasePlaceholder'), {
      target: { value: '  ABCD-EFGH-JKLM-NPQR-STUV-WXYZ  ' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.restoreAction' }))

    await waitFor(() => {
      expect(unlock).toHaveBeenCalledWith('ABCD-EFGH-JKLM-NPQR-STUV-WXYZ', expect.any(Number))
      expect(saveCachedUnlock).toHaveBeenCalledWith(
        'alice@example.com',
        { passphrase: 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ', expiresAt: expect.any(Number) },
        expect.any(Function),
      )
    })
  })

  it('persists the selected unlock policy after completing KeyPickerDialog restore', async () => {
    const pqcFp = 'A'.repeat(64)
    const legacyFp = 'B'.repeat(40)
    const installSelectedKey = vi.fn(async (_msg: string, pp: string, fp: string) => {
      webPassphraseSession('alice@example.com').set(pp)
      return { fingerprint: fp }
    })
    const unlock = vi.fn().mockRejectedValue(
      new KeyPickerRequiredError(
        [
          { fingerprint: pqcFp, publicArmored: 'pqc', keychainBacked: false, isPostQuantum: true, primaryAlgorithm: 'ML-DSA-65+Ed25519', createdAt: '2026-06-01T00:00:00Z' },
          { fingerprint: legacyFp, publicArmored: 'legacy', keychainBacked: false, isPostQuantum: false, primaryAlgorithm: 'Ed25519', createdAt: '2025-01-01T00:00:00Z' },
        ],
        { message: '-----BEGIN PGP MESSAGE-----', passphrase: 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ' },
      ),
    )
    const onClose = vi.fn()
    const client = makeClient(unlock, {
      hasNoLocalKey: async () => true,
      probeSecretKeyBackup: async () => 'present',
      installSelectedKey,
    })
    render(<UnlockEncryptionDialog client={client} onClose={onClose} />)

    expect(await screen.findByText('settings.encryption.unlockDialogRestoreTitle')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('radio', { name: 'settings.encryption.unlockPolicyOptions.trusted' }))
    fireEvent.change(screen.getByPlaceholderText('settings.encryption.restorePassphrasePlaceholder'), {
      target: { value: 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.restoreAction' }))

    // KeyPickerDialog renders both PQC and classical badges + confirm button
    expect(await screen.findByText('settings.encryption.pqc.badgePostQuantum')).toBeInTheDocument()
    expect(screen.getByText('settings.encryption.pqc.badgeClassical')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.keyPicker.confirm' }))

    await waitFor(() => {
      expect(installSelectedKey).toHaveBeenCalledWith(
        '-----BEGIN PGP MESSAGE-----',
        'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ',
        pqcFp,
        { typedPassphrase: undefined },
      )
      expect(saveCachedUnlock).toHaveBeenCalledWith(
        'alice@example.com',
        { passphrase: 'ABCD-EFGH-JKLM-NPQR-STUV-WXYZ', expiresAt: null },
        expect.any(Function),
      )
      expect(onClose).toHaveBeenCalledWith(true)
    })
  })
})

// A failed probe used to select `setup` — inviting a user whose local key
// is gone to generate a NEW key while a backup may sit on the server. A
// wrong `restore` guess only degrades to NoRecoveryAvailableError, which
// this dialog already handles; a wrong `setup` guess risks forking the
// identity. The asymmetry is why `unknown` must mean restore.
describe('inconclusive backup probe', () => {
  function clientWith(probe: 'present' | 'absent' | 'unknown') {
    return {
      e2ee: {
        getPlugin: (name: string) =>
          name === 'openpgp'
            ? { hasNoLocalKey: async () => true, probeSecretKeyBackup: async () => probe }
            : null,
      },
    } as unknown as Parameters<typeof UnlockEncryptionDialog>[0]['client']
  }

  it('offers restore, not setup, when the probe is inconclusive', async () => {
    render(<UnlockEncryptionDialog client={clientWith('unknown')} onClose={() => {}} />)

    expect(
      await screen.findByText('settings.encryption.unlockDialogRestoreTitle'),
    ).toBeInTheDocument()
    expect(
      screen.queryByText('settings.encryption.unlockDialogSetupTitle'),
    ).not.toBeInTheDocument()
  })

  it('offers setup when the server confirms there is no backup', async () => {
    // Control test: proves the fixture can reach setup mode, so the
    // assertions above discriminate between two live outcomes rather than
    // asserting a constant.
    render(<UnlockEncryptionDialog client={clientWith('absent')} onClose={() => {}} />)

    expect(
      await screen.findByText('settings.encryption.unlockDialogSetupTitle'),
    ).toBeInTheDocument()
  })
})

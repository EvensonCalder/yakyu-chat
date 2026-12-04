import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { OpenPgpPqcControls, type OpenPgpPqcPlugin } from './OpenPgpPqcControls'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts?.count !== undefined ? `${key}(${opts.count})` : key,
    i18n: { language: 'en' },
  }),
}))

const mockAddToast = vi.fn()
vi.mock('@/stores/toastStore', () => ({
  useToastStore: (selector: (s: { addToast: typeof mockAddToast }) => unknown) =>
    selector({ addToast: mockAddToast }),
}))

describe('OpenPgpPqcControls (TDD Milestone 4 UI)', () => {
  beforeEach(() => {
    mockAddToast.mockReset()
  })

  it('shows Post-Quantum badge when own primary key is RFC 9980 PQC and hides upgrade button', async () => {
    const plugin: OpenPgpPqcPlugin = {
      getOwnKeyInfo: () => ({
        fingerprint: 'A'.repeat(64),
        version: 6,
        primaryAlgorithm: 'ML-DSA-65+Ed25519',
        encryptionAlgorithms: ['ML-KEM-768+X25519'],
        isPostQuantum: true,
      }),
      listDecryptOnlyKeys: vi.fn().mockResolvedValue([]),
      listServerPublishedKeys: vi.fn().mockResolvedValue([]),
    }

    render(
      <OpenPgpPqcControls
        plugin={plugin}
        fingerprint={'A'.repeat(64)}
        onUpgraded={vi.fn()}
      />,
    )

    expect(screen.getByText('settings.encryption.pqc.badgePostQuantum')).toBeInTheDocument()
    expect(screen.getByText(/ML-DSA-65\+Ed25519/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'settings.encryption.pqc.upgradeAction' })).not.toBeInTheDocument()
  })

  it('shows one-click upgrade card for classical v4 key and invokes upgradeToPostQuantum after confirmation', async () => {
    const onUpgraded = vi.fn()
    const upgradeToPostQuantum = vi.fn().mockResolvedValue({ fingerprint: 'B'.repeat(64) })
    const plugin: OpenPgpPqcPlugin = {
      getOwnKeyInfo: () => ({
        fingerprint: '1'.repeat(40),
        version: 4,
        primaryAlgorithm: 'EdDSA (legacy)',
        encryptionAlgorithms: ['ECDH (legacy)'],
        isPostQuantum: false,
      }),
      upgradeToPostQuantum,
      listDecryptOnlyKeys: vi.fn().mockResolvedValue([]),
      listServerPublishedKeys: vi.fn().mockResolvedValue([]),
    }

    render(
      <OpenPgpPqcControls
        plugin={plugin}
        fingerprint={'1'.repeat(40)}
        onUpgraded={onUpgraded}
      />,
    )

    expect(screen.getByText('settings.encryption.pqc.badgeClassical')).toBeInTheDocument()
    const upgradeBtn = screen.getByRole('button', { name: 'settings.encryption.pqc.upgradeAction' })
    fireEvent.click(upgradeBtn)

    const confirmBtn = screen.getByRole('button', { name: 'settings.encryption.pqc.upgradeConfirmAction' })
    fireEvent.click(confirmBtn)

    await waitFor(() => {
      expect(upgradeToPostQuantum).toHaveBeenCalledTimes(1)
      expect(onUpgraded).toHaveBeenCalledWith('B'.repeat(64))
    })
  })

  it('lists and removes decrypt-only secondary keys and lists/retracts stale server-published keys', async () => {
    const removeDecryptOnlyKey = vi.fn().mockResolvedValue(undefined)
    const retractServerPublishedKey = vi.fn().mockResolvedValue(undefined)
    const ownFp = 'A'.repeat(64)
    const legacyFp = '1234567890ABCDEF1234567890ABCDEF12345678'
    const staleFp = 'FEDCBA0987654321FEDCBA0987654321FEDCBA09'

    const plugin: OpenPgpPqcPlugin = {
      getOwnKeyInfo: () => ({
        fingerprint: ownFp,
        version: 6,
        primaryAlgorithm: 'ML-DSA-65+Ed25519',
        encryptionAlgorithms: ['ML-KEM-768+X25519'],
        isPostQuantum: true,
      }),
      listDecryptOnlyKeys: vi
        .fn()
        .mockResolvedValueOnce([
          {
            fingerprint: legacyFp,
            version: 4,
            primaryAlgorithm: 'EdDSA (legacy)',
            isPostQuantum: false,
          },
        ])
        .mockResolvedValue([]),
      removeDecryptOnlyKey,
      listServerPublishedKeys: vi
        .fn()
        .mockResolvedValueOnce([
          {
            fingerprint: ownFp,
            isLocalPrimary: true,
            dataNodePresent: true,
            version: 6,
            primaryAlgorithm: 'ML-DSA-65+Ed25519',
            isPostQuantum: true,
          },
          {
            fingerprint: staleFp,
            isLocalPrimary: false,
            dataNodePresent: true,
            version: 4,
            primaryAlgorithm: 'EdDSA (legacy)',
            isPostQuantum: false,
          },
        ])
        .mockResolvedValue([
          {
            fingerprint: ownFp,
            isLocalPrimary: true,
            dataNodePresent: true,
            version: 6,
            primaryAlgorithm: 'ML-DSA-65+Ed25519',
            isPostQuantum: true,
          },
        ]),
      retractServerPublishedKey,
    }

    render(
      <OpenPgpPqcControls plugin={plugin} fingerprint={ownFp} onUpgraded={vi.fn()} />,
    )

    // Expand decrypt-only vault disclosure and remove the legacy key
    fireEvent.click(screen.getByRole('button', { name: /settings\.encryption\.decryptOnlyKeys\.title/ }))
    await waitFor(() => {
      expect(screen.getByText(/1234 5678/)).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.decryptOnlyKeys.removeAction' }))
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.decryptOnlyKeys.removeConfirmAction' }))
    await waitFor(() => {
      expect(removeDecryptOnlyKey).toHaveBeenCalledWith(legacyFp)
    })

    // Expand server published keys disclosure and retract the stale key (primary has no remove button)
    fireEvent.click(screen.getByRole('button', { name: /settings\.encryption\.serverPublishedKeys\.title/ }))
    await waitFor(() => {
      expect(screen.getByText(/FEDC BA09/)).toBeInTheDocument()
    })
    const removeButtons = screen.getAllByRole('button', {
      name: 'settings.encryption.serverPublishedKeys.retractAction',
    })
    expect(removeButtons).toHaveLength(1)
    fireEvent.click(removeButtons[0])
    fireEvent.click(
      screen.getByRole('button', {
        name: 'settings.encryption.serverPublishedKeys.retractConfirmAction',
      }),
    )
    await waitFor(() => {
      expect(retractServerPublishedKey).toHaveBeenCalledWith(staleFp)
    })
  })

  it('promotes an archived decrypt-only key (including legacy v4) back to primary after confirmation', async () => {
    const onUpgraded = vi.fn()
    const ownFp = 'A'.repeat(64)
    const legacyFp = '1234567890ABCDEF1234567890ABCDEF12345678'
    const promoteDecryptOnlyKeyToPrimary = vi.fn().mockResolvedValue({ fingerprint: legacyFp })

    const plugin: OpenPgpPqcPlugin = {
      getOwnKeyInfo: () => ({
        fingerprint: ownFp,
        version: 6,
        primaryAlgorithm: 'ML-DSA-65+Ed25519',
        encryptionAlgorithms: ['ML-KEM-768+X25519'],
        isPostQuantum: true,
      }),
      listDecryptOnlyKeys: vi.fn().mockResolvedValue([
        {
          fingerprint: legacyFp,
          version: 4,
          primaryAlgorithm: 'EdDSA (legacy)',
          isPostQuantum: false,
        },
      ]),
      promoteDecryptOnlyKeyToPrimary,
      listServerPublishedKeys: vi.fn().mockResolvedValue([]),
    }

    render(
      <OpenPgpPqcControls plugin={plugin} fingerprint={ownFp} onUpgraded={onUpgraded} />,
    )

    fireEvent.click(screen.getByRole('button', { name: /settings\.encryption\.decryptOnlyKeys\.title/ }))
    await waitFor(() => {
      expect(screen.getByText(/1234 5678/)).toBeInTheDocument()
    })

    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.decryptOnlyKeys.promoteAction' }))
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.decryptOnlyKeys.promoteConfirmAction' }))

    await waitFor(() => {
      expect(promoteDecryptOnlyKeyToPrimary).toHaveBeenCalledWith(legacyFp)
      expect(onUpgraded).toHaveBeenCalledWith(legacyFp)
    })
  })

  it('offers single-key export on both the active primary key and every archived decrypt-only key', async () => {
    const ownFp = 'A'.repeat(64)
    const legacyFp = '1234567890ABCDEF1234567890ABCDEF12345678'
    const exportSingleKeyToFile = vi.fn().mockResolvedValue(true)

    const plugin: OpenPgpPqcPlugin = {
      getOwnKeyInfo: () => ({
        fingerprint: ownFp,
        version: 6,
        primaryAlgorithm: 'ML-DSA-65+Ed25519',
        encryptionAlgorithms: ['ML-KEM-768+X25519'],
        isPostQuantum: true,
      }),
      listDecryptOnlyKeys: vi.fn().mockResolvedValue([
        {
          fingerprint: legacyFp,
          version: 4,
          primaryAlgorithm: 'EdDSA (legacy)',
          isPostQuantum: false,
        },
      ]),
      exportSingleKeyToFile,
      listServerPublishedKeys: vi.fn().mockResolvedValue([]),
    }

    render(
      <OpenPgpPqcControls plugin={plugin} fingerprint={ownFp} onUpgraded={vi.fn()} />,
    )

    // Expand decrypt-only vault so both primary and archived export buttons are visible
    fireEvent.click(screen.getByRole('button', { name: /settings\.encryption\.decryptOnlyKeys\.title/ }))
    await waitFor(() => {
      expect(screen.getByText(/1234 5678/)).toBeInTheDocument()
    })

    const exportButtons = screen.getAllByRole('button', {
      name: 'settings.encryption.decryptOnlyKeys.exportAction',
    })
    expect(exportButtons).toHaveLength(2)

    // Click Export on the archived legacy key (second button)
    fireEvent.click(exportButtons[1])
    await screen.findByText('settings.encryption.exportFileDialogTitle')
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: 'settings.encryption.exportFileAction' }))

    await waitFor(() => {
      expect(exportSingleKeyToFile).toHaveBeenCalledWith(legacyFp, expect.stringMatching(/^[A-Z1-9]{4}(-[A-Z1-9]{4}){5}$/))
    })
  })
})

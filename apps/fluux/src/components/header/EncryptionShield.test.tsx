import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { EncryptionShield } from './EncryptionShield'
import { areHoverTooltipsSuspended } from '@/utils/tooltipBus'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string) => key,
  }),
}))

vi.mock('@/hooks', () => ({
  useAnchoredMenu: () => ({
    triggerRef: { current: null },
    menuRef: { current: null },
    position: { x: 0, y: 0 },
  }),
}))

describe('EncryptionShield popover lifecycle and Escape handling', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('does not leak hover tooltip suspension when transitioning from an open DM popover to unsupported', () => {
    const encryptedState = {
      kind: 'encrypted' as const,
      protocolId: 'openpgp',
      displayName: 'OpenPGP',
      trust: 'tofu' as const,
      fingerprint: 'AABBCCDD',
    }
    const { rerender } = render(
      <EncryptionShield state={encryptedState} peerName="Alice" conversationType="chat" onDisableClick={vi.fn()} />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'chat.verifyPeer.chipAriaLabel' }))
    expect(areHoverTooltipsSuspended()).toBe(true)

    // Transition to DM unsupported (non-popover state) — must close popover and resume tooltips.
    rerender(
      <EncryptionShield
        state={{ kind: 'unsupported', needsDecision: true }}
        peerName="Alice"
        conversationType="chat"
        onReviewKeysClick={vi.fn()}
      />,
    )
    expect(areHoverTooltipsSuspended()).toBe(false)
  })

  it('closes an open popover on Escape via useCloseOnEscape and stops propagation before window', () => {
    const windowKeydown = vi.fn()
    window.addEventListener('keydown', windowKeydown)
    try {
      render(
        <EncryptionShield
          state={{
            kind: 'encrypted',
            protocolId: 'openpgp',
            displayName: 'OpenPGP',
            trust: 'verified',
            fingerprint: 'AABBCCDD',
          }}
          peerName="Alice"
          conversationType="chat"
          onDisableClick={vi.fn()}
        />,
      )

      const trigger = screen.getByRole('button', { name: 'chat.encryption.encryptedTo' })
      fireEvent.click(trigger)
      expect(trigger).toHaveAttribute('aria-expanded', 'true')

      fireEvent.keyDown(document.body, { key: 'Escape' })
      expect(trigger).toHaveAttribute('aria-expanded', 'false')
      expect(windowKeydown).not.toHaveBeenCalled()
    } finally {
      window.removeEventListener('keydown', windowKeydown)
    }
  })
})

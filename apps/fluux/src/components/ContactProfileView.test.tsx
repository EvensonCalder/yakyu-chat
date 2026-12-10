import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { describe, it, expect, vi, beforeEach } from 'vitest'
import type { Contact } from '@fluux/sdk'
import { ContactProfileView } from './ContactProfileView'
import { useToastStore } from '@/stores/toastStore'
import { useContactSecurityRequestStore } from '@/stores/contactSecurityRequestStore'

const e2ee = vi.hoisted(() => ({
  setIdentityTrust: vi.fn(async () => {}),
  getOwnFingerprint: vi.fn(async () => 'OWN1234'),
}))

const encState = vi.hoisted(() => ({
  current: null as unknown,
  oneKey: {
    kind: 'encrypted', protocolId: 'openpgp', displayName: 'OpenPGP', fingerprint: 'ABCD1234', trust: 'verified',
    identityId: 'ABCD1234', canClearVerification: true,
    groups: [{
      protocolId: 'openpgp', displayName: 'OpenPGP', inUse: true,
      identities: [{ id: 'ABCD1234', fingerprint: 'ABCD1234', trust: 'verified', usedForEncryption: true, allowedDecisions: ['tofu'] }],
    }],
  },
}))

vi.mock('@/hooks/useConversationEncryptionState', () => ({
  useConversationEncryptionState: () => encState.current ?? encState.oneKey,
}))

// Mock hooks used by ContactProfileView that aren't covered by the global
// @fluux/sdk mock in test-setup.ts
vi.mock('@fluux/sdk', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@fluux/sdk')>()
  return {
    ...actual,
    useXMPPContext: () => ({
      client: {
        e2ee,
        contacts: {
          canAuthorizePresence: () => false,
          setPresenceSharing: vi.fn(),
        },
      },
    }),
    useBlocking: () => ({
      blockJid: vi.fn().mockResolvedValue(undefined),
      unblockJid: vi.fn().mockResolvedValue(undefined),
    }),
    usePresence: () => ({
      presenceStatus: 'online',
      presenceShow: undefined,
      statusMessage: null,
    }),
  }
})

vi.mock('@fluux/sdk/react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@fluux/sdk/react')>()
  return {
    ...actual,
    useConnectionStore: vi.fn((selector) => {
      const state = {
        status: 'online',
        jid: 'me@example.com/mac-session',
        ownAvatar: null,
        ownNickname: 'Evenson',
        ownProfileDetails: null,
        ownResources: new Map([
          ['iphone-session', { show: null, priority: 5, client: 'Fluux Mobile' }],
        ]),
        windowVisible: true,
      }
      return selector ? selector(state) : state
    }),
    useBlockingStore: vi.fn((selector) => {
      const state = { blockedJids: new Set<string>() }
      return selector ? selector(state) : state
    }),
    useLastActivity: vi.fn(),
  }
})

// Mock app-level stores
vi.mock('@/stores/conversationPlaintextOverrideStore', () => ({
  useConversationPlaintextOverrideStore: (selector: (s: { setForcedPlaintext: ReturnType<typeof vi.fn> }) => unknown) => {
    const state = { setForcedPlaintext: vi.fn() }
    return selector ? selector(state) : state
  },
}))

vi.mock('@/hooks', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/hooks')>()
  return {
    ...actual,
    useWindowDrag: () => ({ dragRegionProps: {} }),
  }
})

const contact = {
  jid: 'sofia@process-one.net', name: 'Sofia', presence: 'online', subscription: 'both',
  groups: ['Team'],
} as Contact

const props = {
  contact,
  onStartConversation: vi.fn(),
  onRemoveContact: vi.fn(),
  onRenameContact: vi.fn(async () => {}),
  onFetchNickname: vi.fn(async () => null),
  onFetchProfileDetails: vi.fn(async () => ({ org: 'ProcessOne' })),
}

describe('ContactProfileView', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    encState.current = null
  })

  it('shows the card grid and no tab bar', () => {
    render(<ContactProfileView {...props} />)
    expect(screen.getByText('Team')).toBeInTheDocument()
    expect(screen.getByRole('switch', { name: /sharePresence|Share my online status/ })).toBeChecked()
    expect(screen.queryByRole('tab')).not.toBeInTheDocument()
  })

  it('opens the security detail when the glance card is clicked', () => {
    render(<ContactProfileView {...props} />)
    fireEvent.click(screen.getByRole('button', { name: 'Verified and encrypted' }))
    expect(screen.getByText('Security details')).toBeInTheDocument()
  })

  // Issue #1452: Review keys on a conversation's held-keys notice lands on this contact's keys.
  it('opens the security detail when a conversation asked to review this contact\'s keys', () => {
    useContactSecurityRequestStore.getState().requestContactSecurity(contact.jid)
    render(<ContactProfileView {...props} />)
    expect(screen.getByText('Security details')).toBeInTheDocument()
    expect(useContactSecurityRequestStore.getState().jid).toBeNull()
  })

  it('does not open the security detail for a request about another contact', () => {
    useContactSecurityRequestStore.getState().requestContactSecurity('someone@example.com')
    render(<ContactProfileView {...props} />)
    expect(screen.queryByText('Security details')).not.toBeInTheDocument()
    useContactSecurityRequestStore.getState().clearContactSecurityRequest()
  })

  it('removes a verification through the SDK for the key in use', async () => {
    render(<ContactProfileView {...props} />)
    fireEvent.click(screen.getByRole('button', { name: 'Verified and encrypted' }))
    fireEvent.click(screen.getByRole('button', { name: /removeVerification|Remove verification/ }))
    fireEvent.click(screen.getAllByRole('button', { name: /removeVerification|Remove verification/ }).at(-1)!)
    await waitFor(() => expect(e2ee.setIdentityTrust).toHaveBeenCalledWith('openpgp', contact.jid, 'ABCD1234', 'tofu'))
  })

  it('shows a failed trust decision to the person instead of dropping it', async () => {
    e2ee.setIdentityTrust.mockRejectedValueOnce(new Error('keys changed'))
    render(<ContactProfileView {...props} />)
    fireEvent.click(screen.getByRole('button', { name: 'Verified and encrypted' }))
    fireEvent.click(screen.getByRole('button', { name: /removeVerification|Remove verification/ }))
    fireEvent.click(screen.getAllByRole('button', { name: /removeVerification|Remove verification/ }).at(-1)!)
    await waitFor(() =>
      expect(useToastStore.getState().toasts.some((t) => t.type === 'error' && t.message === 'keys changed')).toBe(true),
    )
  })

  it('still sends the decision for the key the dialog opened for when a second key arrives, so the SDK can refuse it visibly', async () => {
    const { rerender } = render(<ContactProfileView {...props} />)
    fireEvent.click(screen.getByRole('button', { name: 'Verified and encrypted' }))
    fireEvent.click(screen.getByRole('button', { name: /removeVerification|Remove verification/ }))
    // The contact now has two keys: no decision is offered and the state carries no key id.
    encState.current = { kind: 'encrypted', protocolId: 'openpgp', displayName: 'OpenPGP', fingerprint: 'ABCD1234', trust: 'tofu', partlyVerified: true }
    e2ee.setIdentityTrust.mockRejectedValueOnce(new Error('decision not allowed'))
    rerender(<ContactProfileView {...props} />)
    fireEvent.click(screen.getAllByRole('button', { name: /removeVerification|Remove verification/ }).at(-1)!)
    await waitFor(() => expect(e2ee.setIdentityTrust).toHaveBeenCalledWith('openpgp', contact.jid, 'ABCD1234', 'tofu'))
    await waitFor(() =>
      expect(useToastStore.getState().toasts.some((t) => t.type === 'error' && t.message === 'decision not allowed')).toBe(true),
    )
  })

  it('hydrates self profile with live online presence, current and other connected devices, and hides contact actions menu', () => {
    const offlineSelfStub = {
      jid: 'me@example.com',
      name: 'me',
      presence: 'offline',
      subscription: 'none',
    } as Contact
    render(<ContactProfileView {...props} contact={offlineSelfStub} isInRoster={false} />)

    expect(screen.getByText('Evenson')).toBeInTheDocument()
    expect(screen.getAllByText('presence.online').length).toBeGreaterThan(0)
    expect(screen.queryByText('presence.offline')).not.toBeInTheDocument()
    expect(screen.getByText('Connected devices')).toBeInTheDocument()
    expect(screen.getByText(/mac-session/)).toBeInTheDocument()
    expect(screen.getByText('Fluux Mobile')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /actionsMenu|More actions/i })).not.toBeInTheDocument()
  })

  it('keeps the Security detail panel open when contact.name updates without changing contact.jid', () => {
    const { rerender } = render(<ContactProfileView {...props} />)
    fireEvent.click(screen.getByRole('button', { name: 'Verified and encrypted' }))
    expect(screen.getByRole('button', { name: /removeVerification|Remove verification/ })).toBeInTheDocument()

    // Name changes for the SAME contact JID must NOT tear down the Security detail overlay.
    rerender(<ContactProfileView {...props} contact={{ ...contact, name: 'Sofia Updated' }} />)
    expect(screen.getByRole('button', { name: /removeVerification|Remove verification/ })).toBeInTheDocument()
  })

  it('discards stale openVerify fingerprint resolution if contact.jid changes before it settles', async () => {
    let resolveFingerprint!: (fp: string) => void
    e2ee.getOwnFingerprint.mockImplementationOnce(
      () => new Promise<string>((resolve) => { resolveFingerprint = resolve }),
    )
    encState.current = {
      kind: 'encrypted', protocolId: 'openpgp', displayName: 'OpenPGP', fingerprint: 'ABCD1234', trust: 'tofu',
      identityId: 'ABCD1234', canClearVerification: false,
      groups: [{
        protocolId: 'openpgp', displayName: 'OpenPGP', inUse: true,
        identities: [{ id: 'ABCD1234', fingerprint: 'ABCD1234', trust: 'tofu', usedForEncryption: true, allowedDecisions: ['verified'] }],
      }],
    }
    useContactSecurityRequestStore.getState().requestContactSecurity(contact.jid)
    const { rerender } = render(<ContactProfileView {...props} />)
    fireEvent.click(screen.getByRole('button', { name: /verify|Verify/i }))

    // Switch to another contact before getOwnFingerprint resolves.
    rerender(<ContactProfileView {...props} contact={{ ...contact, jid: 'other@process-one.net', name: 'Other' }} />)
    resolveFingerprint('OWN9999')
    await Promise.resolve()
    await Promise.resolve()

    expect(screen.queryByRole('button', { name: /showFullFingerprints|Show full fingerprints/i })).not.toBeInTheDocument()
  })
})

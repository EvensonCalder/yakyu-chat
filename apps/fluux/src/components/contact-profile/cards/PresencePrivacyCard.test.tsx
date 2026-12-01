import { act, fireEvent, render, screen } from '@testing-library/react'
import type { Contact } from '@fluux/sdk'
import { beforeEach, expect, it, vi } from 'vitest'
import { PresencePrivacyCard } from './PresencePrivacyCard'

const contact: Contact = { jid: 'peer@example.com', name: 'Peer', presence: 'online', subscription: 'both' }
const contacts = {
  canAuthorizePresence: vi.fn<(jid: string) => boolean>(),
  setPresenceSharing: vi.fn<(jid: string, enabled: boolean) => Promise<void>>(),
}

vi.mock('@fluux/sdk', () => ({ useXMPPContext: () => ({ client: { contacts } }) }))
vi.mock('@fluux/sdk/react', () => ({ useEventsStore: (select: (state: { subscriptionRequests: [] }) => unknown) =>
  select({ subscriptionRequests: [] }) }))
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))

const toggle = () => screen.getByRole('switch', { name: 'contacts.sharePresence' })

beforeEach(() => {
  contacts.canAuthorizePresence.mockReset().mockReturnValue(false)
  contacts.setPresenceSharing.mockReset().mockResolvedValue(undefined)
})

it('shows server state, keeps focus during a save, and prevents a second mutation', async () => {
  let finish!: () => void
  contacts.setPresenceSharing.mockImplementation(() => new Promise(resolve => { finish = resolve }))
  const view = render(<PresencePrivacyCard contact={contact} connected />)
  expect(toggle()).toBeChecked()
  toggle().focus()
  fireEvent.click(toggle())
  fireEvent.click(toggle())
  expect(toggle()).toHaveFocus()
  expect(toggle()).toHaveAttribute('aria-busy', 'true')
  expect(contacts.setPresenceSharing).toHaveBeenCalledExactlyOnceWith(contact.jid, false)
  await act(async () => finish())
  view.rerender(<PresencePrivacyCard contact={{ ...contact, subscription: 'to' }} connected />)
  expect(toggle()).not.toBeChecked()
  expect(toggle()).toBeDisabled()
  expect(screen.getByText('contacts.sharePresenceNeedsRequest')).toBeVisible()
})

it('shows an error when the server fails to confirm and disables changes offline', async () => {
  contacts.setPresenceSharing.mockRejectedValue(new Error('not confirmed'))
  const view = render(<PresencePrivacyCard contact={contact} connected />)
  fireEvent.click(toggle())
  expect(await screen.findByRole('alert')).toHaveTextContent('contacts.sharePresenceError')
  expect(toggle()).toBeChecked()
  view.rerender(<PresencePrivacyCard contact={contact} connected={false} />)
  expect(toggle()).toBeDisabled()
  expect(screen.getByText('contacts.sharePresenceOffline')).toBeVisible()
})

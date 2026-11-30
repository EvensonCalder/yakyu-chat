import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/react'
import { NewMessageModal } from './NewMessageModal'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (k: string) => k }),
}))

function setup(ownJid?: string) {
  const onClose = vi.fn()
  const onPick = vi.fn()
  const onAddContact = vi.fn()
  const onManageContacts = vi.fn()
  render(
    <NewMessageModal ownJid={ownJid} onClose={onClose} onPick={onPick} onAddContact={onAddContact} onManageContacts={onManageContacts} />
  )
  return { onClose, onPick, onAddContact, onManageContacts }
}

describe('NewMessageModal', () => {
  it('renders the picker title and action rows', () => {
    setup()
    expect(screen.getByText('newMessage.title')).toBeInTheDocument()
    expect(screen.getByText('contacts.addContact')).toBeInTheDocument()
    expect(screen.getByText('newMessage.manageContacts')).toBeInTheDocument()
  })

  it('picks a typed JID and closes', () => {
    const { onPick, onClose } = setup()
    const input = screen.getByPlaceholderText('newMessage.searchPlaceholder')
    fireEvent.change(input, { target: { value: 'carol@example.com' } })
    fireEvent.keyDown(input, { key: 'Enter' })
    expect(onPick).toHaveBeenCalledWith('carol@example.com')
    expect(onClose).toHaveBeenCalled()
  })

  it('opens the current account’s bare JID from the first action without picking it eagerly', () => {
    const { onPick, onClose } = setup('me@example.com/laptop')
    const self = screen.getByRole('button', { name: 'newMessage.messageYourself' })
    const add = screen.getByRole('button', { name: 'contacts.addContact' })
    expect(self.compareDocumentPosition(add) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(onPick).not.toHaveBeenCalled()
    fireEvent.click(self)
    expect(onPick).toHaveBeenCalledExactlyOnceWith('me@example.com')
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('does not offer a self conversation without an account', () => {
    setup()
    expect(screen.queryByRole('button', { name: 'newMessage.messageYourself' })).not.toBeInTheDocument()
  })

  it('invokes onAddContact and onManageContacts from the rows', () => {
    const { onAddContact, onManageContacts, onClose } = setup()
    fireEvent.click(screen.getByText('contacts.addContact'))
    expect(onAddContact).toHaveBeenCalled()
    // Add contact stacks a modal on top — the picker stays open.
    expect(onClose).not.toHaveBeenCalled()
    fireEvent.click(screen.getByText('newMessage.manageContacts'))
    expect(onManageContacts).toHaveBeenCalled()
    // Manage contacts navigates away — the picker closes.
    expect(onClose).toHaveBeenCalled()
  })
})

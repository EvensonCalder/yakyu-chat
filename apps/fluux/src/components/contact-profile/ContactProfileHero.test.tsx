import { render, screen, fireEvent } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import type { Contact } from '@fluux/sdk'
import { ContactProfileHero } from './ContactProfileHero'

const contact = {
  jid: 'sofia@process-one.net', name: 'Sofia', presence: 'online', subscription: 'both',
  groups: ['Team'],
} as Contact

const noop = () => {}

function renderHero() {
  return render(
    <ContactProfileHero
      contact={contact} isInRoster={true} forceOffline={false}
      presenceColor="bg-green-500" statusText="Online" pepNickname={null}
      isEditing={false} editName="Sofia" saving={false} error={null}
      onEditNameChange={noop} onStartEdit={noop} onSaveEdit={noop}
      onCancelEdit={noop} onStartConversation={noop}
    />,
  )
}

describe('ContactProfileHero', () => {
  it('renders the name and the message CTA', () => {
    renderHero()
    expect(screen.getByRole('heading', { name: 'Sofia' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Start conversation/i })).toBeInTheDocument()
  })

  it('does not render group pills in the hero (they live in the Shared card)', () => {
    renderHero()
    expect(screen.queryByText('Team')).not.toBeInTheDocument()
  })

  it('ignores Enter and Escape while IME composition is active during rename', () => {
    const onSaveEdit = vi.fn()
    const onCancelEdit = vi.fn()
    render(
      <ContactProfileHero
        contact={contact} isInRoster={true} forceOffline={false}
        presenceColor="bg-green-500" statusText="Online" pepNickname={null}
        isEditing={true} editName="Sofia" saving={false} error={null}
        onEditNameChange={noop} onStartEdit={noop} onSaveEdit={onSaveEdit}
        onCancelEdit={onCancelEdit} onStartConversation={noop}
      />,
    )
    const input = screen.getByRole('textbox')

    fireEvent.keyDown(input, { key: 'Enter', isComposing: true })
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 229 })
    fireEvent.keyDown(input, { key: 'Escape', isComposing: true })
    fireEvent.keyDown(input, { key: 'Escape', keyCode: 229 })
    expect(onSaveEdit).not.toHaveBeenCalled()
    expect(onCancelEdit).not.toHaveBeenCalled()

    fireEvent.keyDown(input, { key: 'Enter' })
    expect(onSaveEdit).toHaveBeenCalledOnce()

    fireEvent.keyDown(input, { key: 'Escape' })
    expect(onCancelEdit).toHaveBeenCalledOnce()
  })
})

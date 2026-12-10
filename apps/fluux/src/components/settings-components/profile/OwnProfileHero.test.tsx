import { describe, it, expect, vi } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { OwnProfileHero } from './OwnProfileHero'

describe('OwnProfileHero', () => {
  it('ignores Enter and Escape while IME composition is active during nickname edit', async () => {
    const onSetNickname = vi.fn().mockResolvedValue(undefined)
    render(
      <OwnProfileHero
        jid="alice@example.com/desktop"
        bareJid="alice@example.com"
        localPart="alice"
        ownNickname="Alice"
        ownAvatar={null}
        presenceShow="online"
        statusMessage={null}
        isConnected={true}
        onOpenAvatarModal={vi.fn()}
        onClearAvatar={vi.fn().mockResolvedValue(undefined)}
        onSetNickname={onSetNickname}
        onClearNickname={vi.fn().mockResolvedValue(undefined)}
      />,
    )

    fireEvent.click(screen.getByRole('button', { name: 'profile.editNickname' }))
    const input = screen.getByRole('textbox')
    fireEvent.change(input, { target: { value: 'アリス' } })

    fireEvent.keyDown(input, { key: 'Enter', isComposing: true })
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 229 })
    fireEvent.keyDown(input, { key: 'Escape', isComposing: true })
    fireEvent.keyDown(input, { key: 'Escape', keyCode: 229 })

    expect(onSetNickname).not.toHaveBeenCalled()
    expect(screen.getByRole('textbox')).toBeInTheDocument()

    fireEvent.keyDown(input, { key: 'Enter' })
    await waitFor(() => {
      expect(onSetNickname).toHaveBeenCalledWith('アリス')
    })
  })
})

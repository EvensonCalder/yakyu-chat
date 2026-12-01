import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, cleanup, fireEvent, screen } from '@testing-library/react'
import { EmojiPicker } from './EmojiPicker'
import { EscapeModal } from '@/test-utils/escapeModal'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (_key: string, opts?: { defaultValue?: string }) => opts?.defaultValue ?? _key,
    i18n: { language: 'en-US' },
  }),
}))

// useHasHover is the capability gate under test.
const mockHasHover = vi.fn<() => boolean>()
vi.mock('@/hooks', () => ({
  useHasHover: () => mockHasHover(),
}))

describe('EmojiPicker autoFocus gating', () => {
  beforeEach(() => {
    cleanup()
  })

  it('auto-focuses the search on devices with a hovering pointer (desktop)', () => {
    mockHasHover.mockReturnValue(true)
    render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    expect(screen.getByRole('searchbox')).toHaveFocus()
  })

  it('does NOT auto-focus the search on touch devices (avoids the on-screen keyboard)', () => {
    mockHasHover.mockReturnValue(false)
    render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    expect(screen.getByRole('searchbox')).not.toHaveFocus()
  })
})

describe('EmojiPicker stability across re-renders', () => {
  beforeEach(() => {
    mockHasHover.mockReturnValue(true)
    cleanup()
  })

  it('preserves search input state when parent passes fresh callback props', () => {
    const { rerender } = render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    const search = screen.getByRole('searchbox')
    fireEvent.change(search, { target: { value: 'grin' } })
    expect(search).toHaveValue('grin')

    rerender(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    expect(screen.getByRole('searchbox')).toHaveValue('grin')
  })

  it('renders inside an em-emoji-picker host element for E2E and layout contracts', () => {
    const { container } = render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    expect(container.querySelector('em-emoji-picker')).not.toBeNull()
  })
})

describe('EmojiPicker stacked with a modal', () => {
  beforeEach(() => {
    mockHasHover.mockReturnValue(true)
    cleanup()
  })

  it('closes help first and keeps the picker open, then closes the picker', () => {
    const closePicker = vi.fn()
    const closeHelp = vi.fn()
    const Page = ({ help }: { help: boolean }) => (
      <>
        <EmojiPicker onSelect={vi.fn()} onClose={closePicker} />
        {help && <EscapeModal onClose={closeHelp} />}
      </>
    )
    const { rerender } = render(<Page help={false} />)
    rerender(<Page help />)
    fireEvent.keyDown(document.body, { key: 'Escape' })
    expect(closeHelp).toHaveBeenCalledTimes(1)
    expect(closePicker).not.toHaveBeenCalled()
    rerender(<Page help={false} />)
    fireEvent.keyDown(document.body, { key: 'Escape' })
    expect(closePicker).toHaveBeenCalledTimes(1)
  })

  it('opened inside a modal, closes and keeps the modal open', () => {
    const closePicker = vi.fn()
    const closeModal = vi.fn()
    const Page = ({ picker }: { picker: boolean }) => (
      <EscapeModal onClose={closeModal}>
        {picker && <EmojiPicker onSelect={vi.fn()} onClose={closePicker} />}
      </EscapeModal>
    )
    const { rerender } = render(<Page picker={false} />)
    rerender(<Page picker />)
    fireEvent.keyDown(document.body, { key: 'Escape' })
    expect(closePicker).toHaveBeenCalledTimes(1)
    expect(closeModal).not.toHaveBeenCalled()
  })
})

import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest'
import { render, cleanup, fireEvent, screen } from '@testing-library/react'
import { EmojiPicker } from './EmojiPicker'
import { EscapeModal } from '@/test-utils/escapeModal'
import { setPlatformForTesting } from '@/platform'
import { createEmojiGridHandle } from './emoji/emojiGridDom'
import { getEmojiIndex, searchEmojis, SKIN_TONE_SAMPLES } from './emoji/emojiIndex'
import { EMOJI_SPRITE_PAGES, findEmojiSprite, loadEmojiSpritePage } from './emoji/emojiSprite'

vi.mock('react-i18next', async () => {
  const { default: translations } = await import('@/i18n/locales/en.json')
  return {
    useTranslation: () => ({
      t: (key: string) => key.split('.').reduce<unknown>((value, part) =>
        value && typeof value === 'object' ? (value as Record<string, unknown>)[part] : undefined, translations) ?? key,
    }),
  }
})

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
    expect(screen.getByRole('searchbox', { name: 'Search' })).toHaveFocus()
    expect(screen.getByPlaceholderText('Search')).toBeInTheDocument()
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

  it('scrolls to the chosen category after leaving search', () => {
    const { container } = render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    const grid = container.querySelector('.emoji-grid-root')!
    const flags = grid.shadowRoot!.querySelector('section[data-cat="flags"]')!
    const categories = grid.shadowRoot!.querySelector('.emoji-grid-content')!
    const scroller = grid.parentElement!.parentElement!
    Object.defineProperty(flags, 'offsetTop', { get: () => categories.hasAttribute('hidden') ? 0 : 1500 })
    const search = screen.getByRole('searchbox')
    fireEvent.change(search, { target: { value: 'grin' } })
    fireEvent.click(screen.getByRole('tab', { name: 'Flags' }))
    expect(search).toHaveValue('')
    expect(scroller.scrollTop).toBe(1500)
  })

  it('keeps broad searches bounded without losing matches or their positions', () => {
    const { container } = render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    const search = screen.getByRole('searchbox')
    const grid = container.querySelector('.emoji-grid-root')!.shadowRoot!
    const results = () => [...grid.querySelectorAll<HTMLButtonElement>('button[aria-setsize]:not([hidden])')]
    const total = searchEmojis('e').length

    fireEvent.change(search, { target: { value: 'e' } })
    expect(total).toBeGreaterThan(1000)
    expect(results()).toHaveLength(64)
    expect(results()[0]).toHaveAttribute('aria-setsize', String(total))
    expect(results()[0]).toHaveAttribute('aria-posinset', '1')
    const firstSlot = results()[0]
    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    expect(results()).toHaveLength(64)
    expect(results()[0]).toBe(firstSlot)
    expect(results()[0]).toHaveAttribute('aria-posinset', '65')
    fireEvent.click(screen.getByRole('button', { name: 'Previous' }))
    expect(results()[0]).toHaveAttribute('aria-posinset', '1')

    fireEvent.click(screen.getByRole('button', { name: 'Next' }))
    fireEvent.change(search, { target: { value: 'grinning face' } })
    expect(results()[0]).toHaveAttribute('aria-posinset', '1')
    expect(screen.queryByRole('button', { name: 'Next' })).not.toBeInTheDocument()
  })
})

describe('bundled emoji artwork', () => {
  beforeAll(async () => {
    const OriginalImage = Image
    vi.stubGlobal('Image', class extends OriginalImage {
      override decode() { return Promise.resolve() }
    })
    try {
      await Promise.all(EMOJI_SPRITE_PAGES.map(loadEmojiSpritePage))
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('covers every emoji and skin-tone sample in the picker', () => {
    const index = getEmojiIndex()
    expect(index.all.every(entry => entry.skins.every(glyph => findEmojiSprite(glyph) !== undefined))).toBe(true)
    expect(SKIN_TONE_SAMPLES.every(glyph => findEmojiSprite(glyph) !== undefined)).toBe(true)
  })

  it.each([
    { shell: 'desktop', os: 'macos' },
    { shell: 'mobile', os: 'android' },
    { shell: 'web', os: 'ios' },
  ] as const)('paints every browse tile on $shell $os', (host) => {
    const restore = setPlatformForTesting(host)
    try {
      const index = getEmojiIndex()
      const { root } = createEmojiGridHandle(['+1'], 0)
      const shadow = root.shadowRoot!
      expect(shadow.querySelectorAll('.emoji-grid-btn--sprite')).toHaveLength(
        1 + index.categories.reduce((count, category) => count + category.emojis.length, 0),
      )
      expect(shadow.querySelector('.emoji-section-grid--deferred')).toBeNull()
      expect(shadow.querySelector('[data-cat="flags"] button')?.textContent).toBe('')
    } finally {
      restore()
    }
  })

  it('keeps the Unicode value when selecting a search result rendered as artwork', () => {
    const onSelect = vi.fn()
    const { container } = render(<EmojiPicker onSelect={onSelect} onClose={vi.fn()} />)
    fireEvent.click(screen.getByRole('button', { name: 'Skin tone (hands & people)' }))
    expect(screen.getAllByRole('radio').every(button => button.querySelector('[data-emoji-artwork]'))).toBe(true)
    fireEvent.change(screen.getByRole('searchbox'), { target: { value: 'grinning face' } })
    const grid = container.querySelector('.emoji-grid-root')!.shadowRoot!
    const result = grid.querySelector<HTMLButtonElement>('button[aria-setsize][data-emoji-id="grinning"]')!
    expect(result).toHaveClass('emoji-grid-btn--sprite')
    fireEvent.click(result)
    expect(onSelect).toHaveBeenCalledWith('😀')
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

describe('EmojiPicker focus preservation on press', () => {
  beforeEach(() => {
    mockHasHover.mockReturnValue(false)
    cleanup()
  })

  it('prevents mousedown focus theft on shadow-DOM emoji buttons, search results, and skin-tone options', () => {
    const { container } = render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    const gridRoot = container.querySelector('.emoji-grid-root')
    const shadowBtn = gridRoot?.shadowRoot?.querySelector('button.emoji-grid-btn')
    expect(shadowBtn).not.toBeNull()

    const shadowDown = new MouseEvent('mousedown', { bubbles: true, composed: true, cancelable: true, button: 0 })
    shadowBtn!.dispatchEvent(shadowDown)
    expect(shadowDown.defaultPrevented).toBe(true)

    const skinTrigger = screen.getByRole('button', { name: /skin tone/i })
    fireEvent.click(skinTrigger)
    const firstRadio = screen.getAllByRole('radio')[0]
    const radioDown = new MouseEvent('mousedown', { bubbles: true, cancelable: true, button: 0 })
    firstRadio.dispatchEvent(radioDown)
    expect(radioDown.defaultPrevented).toBe(true)

    const search = screen.getByRole('searchbox')
    fireEvent.change(search, { target: { value: 'grin' } })
    const resultBtn = gridRoot?.shadowRoot?.querySelector('button[aria-setsize]')
    expect(resultBtn).not.toBeNull()
    const resultDown = new MouseEvent('mousedown', { bubbles: true, composed: true, cancelable: true, button: 0 })
    resultBtn!.dispatchEvent(resultDown)
    expect(resultDown.defaultPrevented).toBe(true)
  })

  it('allows mousedown on the search input so users can still focus and edit search queries', () => {
    render(<EmojiPicker onSelect={vi.fn()} onClose={vi.fn()} />)
    const search = screen.getByRole('searchbox')
    const searchDown = new MouseEvent('mousedown', { bubbles: true, cancelable: true, button: 0 })
    search.dispatchEvent(searchDown)
    expect(searchDown.defaultPrevented).toBe(false)
  })

  it('does not close the skin-tone popover on Escape during IME composition', () => {
    const onClose = vi.fn()
    render(<EmojiPicker onSelect={vi.fn()} onClose={onClose} />)
    const skinTrigger = screen.getByRole('button', { name: /skin tone/i })
    fireEvent.click(skinTrigger)
    expect(screen.getByRole('radiogroup', { name: /skin tone/i })).toBeInTheDocument()

    fireEvent.keyDown(document.body, { key: 'Escape', isComposing: true })
    fireEvent.keyDown(document.body, { key: 'Escape', keyCode: 229 })
    expect(screen.getByRole('radiogroup', { name: /skin tone/i })).toBeInTheDocument()
    expect(onClose).not.toHaveBeenCalled()

    fireEvent.keyDown(document.body, { key: 'Escape' })
    expect(screen.queryByRole('radiogroup', { name: /skin tone/i })).not.toBeInTheDocument()
    expect(onClose).not.toHaveBeenCalled()
  })
})

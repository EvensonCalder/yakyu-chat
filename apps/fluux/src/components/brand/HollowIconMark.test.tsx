import { describe, it, expect } from 'vitest'
import { render } from '@testing-library/react'
import { HollowIconMark } from './HollowIconMark'

describe('HollowIconMark', () => {
  it('renders the decorative 1024 viewBox Yakyu Chat mark', () => {
    const { container } = render(<HollowIconMark size={72} />)
    const svg = container.querySelector('svg.app-icon-mark')
    expect(svg).not.toBeNull()
    expect(container.querySelector('svg.hollow-icon-mark')).toBeNull()
    expect(svg!.getAttribute('viewBox')).toBe('0 0 1024 1024')
    expect(svg!.getAttribute('aria-hidden')).toBe('true')
    expect(svg!.getAttribute('width')).toBe('72')
  })

  it('draws the slate tile with warm-sand and paper-white dialogue bubbles', () => {
    const { container } = render(<HollowIconMark />)
    expect(container.querySelector('rect[fill="#1D2726"]')).not.toBeNull()
    expect(container.querySelector('path[fill="#C9B896"]')).not.toBeNull()
    expect(container.querySelector('path[fill="#F2F2EE"]')).not.toBeNull()
  })

  it('forwards an extra className alongside the base class', () => {
    const { container } = render(<HollowIconMark className="relative" />)
    expect(container.querySelector('svg.app-icon-mark.relative')).not.toBeNull()
  })
})

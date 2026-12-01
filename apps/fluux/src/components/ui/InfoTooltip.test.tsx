import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, fireEvent, act } from '@testing-library/react'
import { InfoTooltip } from './InfoTooltip'

const mockUseIsMobileWeb = vi.fn(() => false)
vi.mock('@/hooks/useIsMobileWeb', () => ({
  useIsMobileWeb: () => mockUseIsMobileWeb(),
}))

describe('InfoTooltip', () => {
  afterEach(() => {
    vi.useRealTimers()
    mockUseIsMobileWeb.mockReturnValue(false)
  })

  it('renders an accessible trigger button with aria-label and reveals content on hover', async () => {
    vi.useFakeTimers()
    render(<InfoTooltip label="More info about sync" content="Syncs across devices." />)

    const button = screen.getByRole('button', { name: 'More info about sync' })
    expect(button).toHaveAttribute('type', 'button')
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()

    fireEvent.mouseEnter(button.parentElement!)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(200)
    })

    expect(screen.getByRole('tooltip')).toHaveTextContent('Syncs across devices.')

    fireEvent.mouseLeave(button.parentElement!)
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()
  })

  it('shows and hides tooltip on keyboard focus and blur', async () => {
    vi.useFakeTimers()
    render(<InfoTooltip label="Privacy details" content="Visible to occupants." />)

    const button = screen.getByRole('button', { name: 'Privacy details' })
    fireEvent.focus(button)
    await act(async () => {
      await vi.advanceTimersByTimeAsync(200)
    })

    expect(screen.getByRole('tooltip')).toHaveTextContent('Visible to occupants.')

    fireEvent.blur(button)
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()
  })

  it('stops click propagation and prevents toggling an enclosing label or parent row', () => {
    const onRowClick = vi.fn()
    const onCheckChange = vi.fn()
    render(
      <div onClick={onRowClick}>
        <label>
          <input type="checkbox" onChange={onCheckChange} />
          Enable option
          <InfoTooltip label="Option info" content="Explains the option." />
        </label>
      </div>
    )

    const button = screen.getByRole('button', { name: 'Option info' })
    fireEvent.click(button)

    expect(onRowClick).not.toHaveBeenCalled()
    expect(onCheckChange).not.toHaveBeenCalled()
    expect(screen.getByRole('checkbox')).not.toBeChecked()
  })

  it('uses click trigger mode on mobile without propagating clicks to parent controls', () => {
    mockUseIsMobileWeb.mockReturnValue(true)
    const onRowClick = vi.fn()
    render(
      <div onClick={onRowClick}>
        <InfoTooltip label="Mobile help" content="Tap to read details." />
      </div>
    )

    const trigger = screen.getByRole('button', { name: 'Mobile help' })
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()

    fireEvent.click(trigger)
    expect(screen.getByRole('tooltip')).toHaveTextContent('Tap to read details.')
    expect(onRowClick).not.toHaveBeenCalled()

    fireEvent.click(trigger)
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument()
  })

  it('supports explicit click trigger mode on desktop (e.g. inside menus where hover tooltips are suspended)', () => {
    const onRowClick = vi.fn()
    render(
      <div onClick={onRowClick}>
        <InfoTooltip label="Menu info" content="Shown on click inside menus." trigger="click" />
      </div>
    )

    const trigger = screen.getByRole('button', { name: 'Menu info' })
    fireEvent.click(trigger)
    expect(screen.getByRole('tooltip')).toHaveTextContent('Shown on click inside menus.')
    expect(onRowClick).not.toHaveBeenCalled()
  })
})

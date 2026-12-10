import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { ProfileDetailsSection } from './ProfileDetailsSection'

const mockFetchOwnProfileDetails = vi.fn()
const mockSetOwnProfileDetails = vi.fn()

vi.mock('@fluux/sdk', () => ({
  useConnection: () => ({
    isConnected: true,
    ownProfileDetails: { fullName: 'Alice' },
    fetchOwnProfileDetails: mockFetchOwnProfileDetails,
    setOwnProfileDetails: mockSetOwnProfileDetails,
  }),
}))

describe('ProfileDetailsSection', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    mockFetchOwnProfileDetails.mockResolvedValue(undefined)
    mockSetOwnProfileDetails.mockResolvedValue(undefined)
  })

  it('ignores Enter and Escape while IME composition is active during field edit', async () => {
    render(<ProfileDetailsSection />)

    fireEvent.click(screen.getByRole('button', { name: 'profile.editNickname' }))
    const input = screen.getByRole('textbox')
    fireEvent.change(input, { target: { value: 'アリス' } })

    fireEvent.keyDown(input, { key: 'Enter', isComposing: true })
    fireEvent.keyDown(input, { key: 'Enter', keyCode: 229 })
    fireEvent.keyDown(input, { key: 'Escape', isComposing: true })
    fireEvent.keyDown(input, { key: 'Escape', keyCode: 229 })

    expect(mockSetOwnProfileDetails).not.toHaveBeenCalled()
    expect(screen.getByRole('textbox')).toBeInTheDocument()

    fireEvent.keyDown(input, { key: 'Enter' })
    await waitFor(() => {
      expect(mockSetOwnProfileDetails).toHaveBeenCalledWith({ fullName: 'アリス' })
    })
  })
})

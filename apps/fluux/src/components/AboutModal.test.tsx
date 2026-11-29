import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { AboutModal } from './AboutModal'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, params?: Record<string, string>) =>
      params?.version ? `${key}:${params.version}` : key,
  }),
}))

describe('AboutModal (Yakyu Fork identity)', () => {
  it('points GitHub repository link to the Yakyu fork and keeps upstream AGPL attribution without commercial sales copy', () => {
    render(<AboutModal onClose={vi.fn()} />)

    const repoLink = screen.getByRole('link', { name: 'about.viewOnGithub' })
    expect(repoLink).toHaveAttribute('href', 'https://github.com/EvensonCalder/fluux-messenger')

    expect(screen.getByText('about.edition')).toBeInTheDocument()
    expect(screen.queryByText('about.commercialLicense')).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'about.contactUs' })).not.toBeInTheDocument()
  })
})

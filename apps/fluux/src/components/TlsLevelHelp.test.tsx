import { afterEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { setPlatformForTesting } from '@/platform'
import { MinimumLevelSelect } from './MinimumConnectionLevel'
import { TlsLevelHelp } from './TlsLevelHelp'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts ? `${key}:${JSON.stringify(opts)}` : key,
    i18n: { language: 'en' },
  }),
}))

let restore = () => {}
afterEach(() => restore())

function view(
  child: React.ReactNode,
  host: Parameters<typeof setPlatformForTesting>[0] = { shell: 'desktop', os: 'macos' },
) {
  restore = setPlatformForTesting(host)
  return render(child)
}

describe('TLS modal reference', () => {
  it('opens the live TLS glossary in a modal dialog on desktop and closes cleanly', async () => {
    view(<TlsLevelHelp />)
    const trigger = screen.getByRole('button', { name: 'tlsHelp.liveTitle' })
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    fireEvent.click(trigger)
    const dialog = screen.getByRole('dialog', { name: 'tlsHelp.liveTitle' })
    expect(within(dialog).getByText('tlsHelp.scope')).toBeVisible()
    expect(within(dialog).getByText('tlsHelp.requirements')).toBeVisible()
    expect(within(dialog).getByText('tlsHelp.level0')).toBeVisible()
    expect(within(dialog).getAllByRole('term')).toHaveLength(3)
    fireEvent.click(within(dialog).getByRole('button', { name: 'common.close' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('keeps the minimum rule inside an independent modal guide after a disabled picker', async () => {
    const onChange = vi.fn()
    view(<MinimumLevelSelect value={2} disabled onChange={onChange} />)
    const select = screen.getByRole('combobox')
    expect(select).toBeDisabled()
    expect(select).toHaveValue('2')
    const trigger = screen.getByRole('button', { name: 'tlsHelp.minimumTitle' })
    fireEvent.click(trigger)
    const dialog = screen.getByRole('dialog', { name: 'tlsHelp.minimumTitle' })
    expect(within(dialog).getByText('tlsHelp.rule')).toBeVisible()
    expect(within(dialog).getAllByRole('term')).toHaveLength(7)
    expect(within(dialog).queryByText('tlsHelp.level0')).toBeNull()
    expect(onChange).not.toHaveBeenCalled()
  })

  it.each([
    ['ios', false, 'tlsHelp.liveTitle'],
    ['android', true, 'tlsHelp.minimumTitle'],
  ] as const)('renders mobile requirements copy on %s (minimum=%s)', (os, minimum, title) => {
    view(<TlsLevelHelp minimum={minimum} />, { shell: 'mobile', os })
    const trigger = screen.getByRole('button', { name: title })
    fireEvent.click(trigger)
    const dialog = screen.getByRole('dialog', { name: title })
    expect(within(dialog).getByText('tlsHelp.requirementsMobile')).toBeVisible()
    expect(within(dialog).queryByText('tlsHelp.requirements')).not.toBeInTheDocument()
  })

  it.each([false, true])('adds no web help trigger (minimum=%s)', (minimum) => {
    const { container } = view(<TlsLevelHelp minimum={minimum} />, { shell: 'web' })
    expect(container).toBeEmptyDOMElement()
  })
})

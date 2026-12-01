import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, expect, it, vi } from 'vitest'
import { roomRequiresOpenPgp } from '@/accounts/roomOpenPgpPreference'
import { RoomOpenPgpSetting } from './RoomOpenPgpSetting'

const roomJid = 'team@conference.example.com'
const current = vi.hoisted(() => ({
  jid: 'alice@example.com',
  current: true,
  queryRecipients: vi.fn(),
  getPlugin: vi.fn(),
}))

vi.mock('@fluux/sdk', async importActual => ({
  ...await importActual<typeof import('@fluux/sdk')>(),
  useXMPPContext: () => ({ client: {
    sdkStores: { captureAccountScope: () => ({ jid: current.jid, isCurrent: () => current.current }) },
    rooms: { queryRoomOpenPgpRecipients: current.queryRecipients },
    e2ee: { getPlugin: current.getPlugin },
  } }),
}))
vi.mock('react-i18next', () => ({ useTranslation: () => ({ t: (key: string) => key }) }))

const toggle = () => screen.getByRole('switch', { name: 'rooms.openPgpRequire' })

beforeEach(() => {
  localStorage.clear()
  current.jid = 'alice@example.com'
  current.current = true
  current.queryRecipients.mockReset().mockResolvedValue([current.jid])
  current.getPlugin.mockReset().mockReturnValue({})
})

it('stores the encryption requirement per account and room, and allows turning it off locally', async () => {
  const view = render(<RoomOpenPgpSetting roomJid={roomJid} />)
  expect(toggle()).not.toBeChecked()
  fireEvent.click(toggle())
  await waitFor(() => expect(toggle()).toBeChecked())
  expect(current.queryRecipients).toHaveBeenCalledExactlyOnceWith(roomJid)
  expect(roomRequiresOpenPgp('alice@example.com', roomJid)).toBe(true)
  expect(roomRequiresOpenPgp('alice@example.com', 'other@conference.example.com')).toBe(false)
  current.jid = 'bob@example.com'
  view.rerender(<RoomOpenPgpSetting roomJid={roomJid} />)
  expect(toggle()).not.toBeChecked()
  current.jid = 'alice@example.com'
  view.rerender(<RoomOpenPgpSetting roomJid={roomJid} />)
  current.queryRecipients.mockRejectedValue(new Error('offline'))
  fireEvent.click(toggle())
  await waitFor(() => expect(toggle()).not.toBeChecked())
  expect(current.queryRecipients).toHaveBeenCalledTimes(1)
})

it('keeps encryption off when affiliation discovery fails', async () => {
  current.queryRecipients.mockRejectedValue(new Error('forbidden'))
  render(<RoomOpenPgpSetting roomJid={roomJid} />)
  fireEvent.click(toggle())
  expect(await screen.findByRole('alert')).toHaveTextContent('rooms.openPgpRoomUnavailable')
  expect(toggle()).not.toBeChecked()
})

it('reports a storage error separately from room unavailability when localStorage rejects writes', async () => {
  const spy = vi.spyOn(localStorage, 'setItem').mockImplementation(() => {
    throw new DOMException('Quota exceeded', 'QuotaExceededError')
  })
  try {
    render(<RoomOpenPgpSetting roomJid={roomJid} />)
    fireEvent.click(toggle())
    expect(await screen.findByRole('alert')).toHaveTextContent('rooms.openPgpStorageError')
    expect(toggle()).not.toBeChecked()
  } finally {
    spy.mockRestore()
  }
})

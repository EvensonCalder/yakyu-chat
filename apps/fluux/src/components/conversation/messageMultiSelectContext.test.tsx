import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import type { TFunction } from 'i18next'
import type { Message } from '@fluux/sdk'
import {
  MessageMultiSelectProvider,
  formatMessagesForMultiCopy,
  useMessageMultiSelect,
  type SelectableMessageEntry,
} from './messageMultiSelectContext'
import { MultiSelectActionBar } from './MultiSelectActionBar'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string, opts?: Record<string, unknown>) =>
      opts && 'count' in opts ? `${key}:${opts.count}` : key,
    i18n: { language: 'en' },
  }),
}))

const mockSave = vi.fn(() => 'saved' as const)
const mockCanSave = vi.fn(() => true)
const mockIsSaved = vi.fn(() => false)
vi.mock('@fluux/sdk', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@fluux/sdk')>()),
  useSavedMessages: () => ({
    save: mockSave,
    canSave: mockCanSave,
    isSaved: mockIsSaved,
  }),
}))

const mockCopy = vi.fn(async (_text: string) => {})
vi.mock('@/utils/clipboard', () => ({
  copyToClipboard: (text: string) => mockCopy(text),
}))

vi.mock('../ForwardMessageModal', () => ({
  ForwardMessageModal: ({ items, onSent, onClose }: { items?: unknown[]; onSent?: () => void; onClose: () => void }) => (
    <div data-testid="forward-modal" data-count={items?.length ?? 0}>
      <button type="button" onClick={() => { onSent?.(); onClose() }}>send-mock</button>
    </div>
  ),
}))

function makeMessage(id: string, body: string, isOutgoing: boolean, timestamp: Date): Message {
  return {
    id,
    conversationId: 'alice@x.com',
    originId: id,
    stanzaId: `stanza-${id}`,
    from: isOutgoing ? 'me@x.com' : 'alice@x.com',
    body,
    timestamp,
    type: 'chat',
    isOutgoing,
  }
}

describe('formatMessagesForMultiCopy', () => {
  const t = ((key: string) => key) as unknown as TFunction
  const fmt = (d: Date) => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`

  it('formats same-day selected messages as [time] Sender: body', () => {
    const out = formatMessagesForMultiCopy(
      [
        { senderName: 'Alice', timestamp: new Date(2026, 5, 1, 9, 5), copyBody: 'Hello' },
        { senderName: 'Me', timestamp: new Date(2026, 5, 1, 9, 6), copyBody: 'Hi there' },
      ],
      fmt,
      t,
      'en',
    )
    expect(out).toBe('[09:05] Alice: Hello\n[09:06] Me: Hi there')
  })
})

describe('MessageMultiSelectProvider & MultiSelectActionBar', () => {
  beforeEach(() => {
    mockSave.mockClear()
    mockCanSave.mockReturnValue(true)
    mockIsSaved.mockReturnValue(false)
    mockCopy.mockClear()
  })

  function Harness({ entries, conversationId = 'alice@x.com' }: { entries: SelectableMessageEntry[]; conversationId?: string }) {
    const orderedRowIds = entries.map((e) => e.rowId)
    return (
      <MessageMultiSelectProvider conversationId={conversationId} orderedRowIds={orderedRowIds}>
        <Inner entries={entries} />
      </MessageMultiSelectProvider>
    )
  }

  function Inner({ entries }: { entries: SelectableMessageEntry[] }) {
    const ms = useMessageMultiSelect()!
    const selected = entries.filter((e) => ms.selectedIds.has(e.rowId))
    return (
      <div>
        <button type="button" onClick={() => ms.enter(entries[0].rowId)}>enter-first</button>
        {entries.map((entry) => (
          <button
            key={entry.rowId}
            type="button"
            data-testid={`row-${entry.rowId}`}
            onClick={(e) => ms.toggle(entry.rowId, e.shiftKey)}
          >
            {entry.rowId}
          </button>
        ))}
        <MultiSelectActionBar
          entries={selected}
          formatTime={(d) => `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`}
        />
      </div>
    )
  }

  it('disables Delete whenever any selected message cannot be deleted, and supports Shift-range + Copy + Forward', async () => {
    const del1 = vi.fn(async () => {})
    const del2 = vi.fn(async () => {})
    const del3 = vi.fn(async () => {})
    const entries: SelectableMessageEntry[] = [
      {
        rowId: 'm1',
        message: makeMessage('m1', 'First', true, new Date(2026, 5, 1, 10, 0)),
        senderName: 'Me',
        timestamp: new Date(2026, 5, 1, 10, 0),
        copyBody: 'First',
        canDelete: true,
        deleteMessage: del1,
        forwardTarget: { quote: { author: 'Me', text: 'First', from: 'me@x.com', type: 'chat' } },
      },
      {
        rowId: 'm2',
        message: makeMessage('m2', 'Incoming', false, new Date(2026, 5, 1, 10, 1)),
        senderName: 'Alice',
        timestamp: new Date(2026, 5, 1, 10, 1),
        copyBody: 'Incoming',
        canDelete: false,
        deleteMessage: del2,
        forwardTarget: { quote: { author: 'alice@x.com', text: 'Incoming', from: 'alice@x.com', type: 'chat' } },
      },
      {
        rowId: 'm3',
        message: makeMessage('m3', 'Third', true, new Date(2026, 5, 1, 10, 2)),
        senderName: 'Me',
        timestamp: new Date(2026, 5, 1, 10, 2),
        copyBody: 'Third',
        canDelete: true,
        deleteMessage: del3,
        forwardTarget: { quote: { author: 'Me', text: 'Third', from: 'me@x.com', type: 'chat' } },
      },
    ]

    render(<Harness entries={entries} />)
    fireEvent.click(screen.getByText('enter-first'))

    // Only m1 (deletable) is selected -> Delete is enabled.
    const deleteBtn = screen.getByRole('button', { name: 'chat.multiSelect.delete' })
    expect(deleteBtn).not.toBeDisabled()

    // Shift-click m3 -> selects m1, m2, m3 -> includes undeletable m2 -> Delete disabled with reason!
    fireEvent.click(screen.getByTestId('row-m3'), { shiftKey: true })
    expect(screen.getByText('chat.multiSelect.selectedCount:3')).toBeInTheDocument()
    const disabledDeleteBtn = screen.getByRole('button', { name: 'chat.multiSelect.deleteDisabledHint' })
    expect(disabledDeleteBtn).toBeDisabled()

    // Copy formats all 3 chronologically and exits multi-select.
    fireEvent.click(screen.getByRole('button', { name: 'chat.multiSelect.copy' }))
    await waitFor(() => {
      expect(mockCopy).toHaveBeenCalledWith('[10:00] Me: First\n[10:01] Alice: Incoming\n[10:02] Me: Third')
    })

    // Re-enter and open batch Forward modal with 2 items.
    fireEvent.click(screen.getByText('enter-first'))
    fireEvent.click(screen.getByTestId('row-m3'))
    fireEvent.click(screen.getByRole('button', { name: 'chat.multiSelect.forward' }))
    expect(screen.getByTestId('forward-modal')).toHaveAttribute('data-count', '2')
  })

  it('deletes all selected messages when all are deletable and confirmed', async () => {
    const del1 = vi.fn(async () => {})
    const del2 = vi.fn(async () => {})
    const entries: SelectableMessageEntry[] = [
      {
        rowId: 'm1',
        message: makeMessage('m1', 'Mine 1', true, new Date(2026, 5, 1, 10, 0)),
        senderName: 'Me',
        timestamp: new Date(2026, 5, 1, 10, 0),
        copyBody: 'Mine 1',
        canDelete: true,
        deleteMessage: del1,
      },
      {
        rowId: 'm2',
        message: makeMessage('m2', 'Mine 2', true, new Date(2026, 5, 1, 10, 1)),
        senderName: 'Me',
        timestamp: new Date(2026, 5, 1, 10, 1),
        copyBody: 'Mine 2',
        canDelete: true,
        deleteMessage: del2,
      },
    ]

    render(<Harness entries={entries} />)
    fireEvent.click(screen.getByText('enter-first'))
    fireEvent.click(screen.getByTestId('row-m2'))
    fireEvent.click(screen.getByRole('button', { name: 'chat.multiSelect.delete' }))

    // Confirm modal opens; confirm deletion.
    const confirmButtons = screen.getAllByRole('button', { name: 'chat.multiSelect.delete' })
    fireEvent.click(confirmButtons[confirmButtons.length - 1])

    await waitFor(() => {
      expect(del1).toHaveBeenCalledOnce()
      expect(del2).toHaveBeenCalledOnce()
    })
  })
})

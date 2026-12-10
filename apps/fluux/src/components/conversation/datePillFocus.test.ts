import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { observeDatePillsCoveredByFind, refreshDatePillsCoveredByFind } from './datePillFocus'

function makeRect(left: number, top: number, width: number, height: number): DOMRect {
  return {
    left,
    top,
    right: left + width,
    bottom: top + height,
    width,
    height,
    x: left,
    y: top,
    toJSON: () => ({}),
  } as DOMRect
}

describe('observeDatePillsCoveredByFind', () => {
  beforeEach(() => {
    document.body.innerHTML = ''
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('disposes prior observer on duplicate attach and ignores stale cleanup', () => {
    const root = document.createElement('div')
    root.setAttribute('data-conversation-thread', '')
    const find = document.createElement('div')
    find.setAttribute('data-find-on-page-bar', '')
    const list = document.createElement('div')
    list.setAttribute('data-message-list', '')
    const pill = document.createElement('button')
    pill.setAttribute('data-date-pill', '')
    list.appendChild(pill)
    root.append(find, list)
    document.body.appendChild(root)

    let covered = true
    vi.spyOn(find, 'getBoundingClientRect').mockReturnValue(makeRect(0, 0, 400, 60))
    vi.spyOn(list, 'getBoundingClientRect').mockReturnValue(makeRect(0, 0, 400, 600))
    vi.spyOn(pill, 'getBoundingClientRect').mockImplementation(() =>
      covered ? makeRect(100, 10, 120, 24) : makeRect(100, 120, 120, 24),
    )

    const cleanup1 = observeDatePillsCoveredByFind(root)
    expect(pill.hasAttribute('data-find-covered')).toBe(true)

    // Duplicate attach on the same root must cleanly replace the first observer
    const cleanup2 = observeDatePillsCoveredByFind(root)
    expect(pill.hasAttribute('data-find-covered')).toBe(true)

    // Calling the stale first cleanup must NOT unregister the active second observer
    cleanup1?.()
    covered = false
    refreshDatePillsCoveredByFind(pill)
    expect(pill.hasAttribute('data-find-covered')).toBe(false)

    // Now covering again still updates via the active observer
    covered = true
    refreshDatePillsCoveredByFind(pill)
    expect(pill.hasAttribute('data-find-covered')).toBe(true)
    expect(pill.getAttribute('aria-hidden')).toBe('true')
    expect(pill.hasAttribute('inert')).toBe(true)

    // Cleaning up the active observer clears coverage and disables refresh
    cleanup2?.()
    expect(pill.hasAttribute('data-find-covered')).toBe(false)
    expect(pill.getAttribute('aria-hidden')).toBeNull()
    expect(pill.hasAttribute('inert')).toBe(false)

    refreshDatePillsCoveredByFind(pill)
    expect(pill.hasAttribute('data-find-covered')).toBe(false)
  })
})

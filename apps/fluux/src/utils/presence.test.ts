import { describe, expect, it } from 'vitest'
import { getObservableContactPresence, getShowColor } from './presence'

describe('presence indicator classes', () => {
  it.each(['away', 'xa'] as const)('gives %s the shared orange square cue', (show) => {
    expect(getShowColor(show)).toBe('bg-fluux-presence-away presence-away')
  })

  it('gives DND the shared hollow ring cue', () => {
    expect(getShowColor('dnd')).toBe('presence-dnd')
  })

  it.each(['away', 'xa', 'dnd'] as const)('removes the %s cue while the app is offline', (show) => {
    expect(getShowColor(show, true)).toBe('bg-slate-500')
  })

  it.each([null, undefined, 'chat'] as const)('keeps %s online green', (show) => {
    expect(getShowColor(show)).toBe('bg-fluux-green')
  })
})

describe('getObservableContactPresence', () => {
  it('omits presence dot for non-roster peers', () => {
    expect(getObservableContactPresence(undefined)).toBeUndefined()
    expect(getObservableContactPresence(null)).toBeUndefined()
  })

  it('omits misleading offline dot for unsubscribed contacts (none / from)', () => {
    expect(getObservableContactPresence({ presence: 'offline', subscription: 'none' })).toBeUndefined()
    expect(getObservableContactPresence({ presence: 'offline', subscription: 'from' })).toBeUndefined()
    expect(getObservableContactPresence({ presence: 'offline', subscription: 'none' }, true)).toBeUndefined()
  })

  it('shows presence dot for subscribed contacts (to / both) including offline and forceOffline', () => {
    expect(getObservableContactPresence({ presence: 'offline', subscription: 'to' })).toBe('offline')
    expect(getObservableContactPresence({ presence: 'offline', subscription: 'both' })).toBe('offline')
    expect(getObservableContactPresence({ presence: 'away', subscription: 'both' })).toBe('away')
    expect(getObservableContactPresence({ presence: 'online', subscription: 'both' }, true)).toBe('offline')
  })

  it('shows active directed presence even when subscription is none/from', () => {
    expect(getObservableContactPresence({ presence: 'online', subscription: 'none' })).toBe('online')
    expect(getObservableContactPresence({ presence: 'away', subscription: 'from' })).toBe('away')
    expect(getObservableContactPresence({ presence: 'online', subscription: 'none' }, true)).toBe('offline')
  })
})

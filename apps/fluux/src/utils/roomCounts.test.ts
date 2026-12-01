import { describe, it, expect } from 'vitest'
import type { RoomOccupant, RoomMember } from '@fluux/sdk'
import { getRoomMemberCounts, formatRoomMemberCount } from './roomCounts'

function occupant(nick: string, jid?: string): RoomOccupant {
  return { nick, jid, affiliation: 'member', role: 'participant' }
}

function member(jid: string, nick?: string): RoomMember {
  return { jid, nick, affiliation: 'member' }
}

describe('getRoomMemberCounts', () => {
  it('returns only online count when affiliatedMembers is absent or empty', () => {
    const occupants = new Map([
      ['Alice', occupant('Alice', 'alice@example.com/web')],
      ['Bob', occupant('Bob', 'bob@example.com/ios')],
    ])
    expect(getRoomMemberCounts({ occupants })).toEqual({ online: 2 })
    expect(formatRoomMemberCount(getRoomMemberCounts({ occupants }))).toBe('2')
    expect(getRoomMemberCounts({ occupants, affiliatedMembers: [] })).toEqual({ online: 2 })
  })

  it('computes online/total deduplicating online occupants against affiliatedMembers by bare JID and nick', () => {
    const occupants = new Map([
      ['Alice', occupant('Alice', 'alice@example.com/mac')],
      ['Bob', occupant('Bob')],
    ])
    const affiliatedMembers = [
      member('ALICE@example.com', 'Alice'), // online by JID
      member('bob@example.com', 'bob'), // online by nick
      member('carol@example.com', 'Carol'), // offline
      member('carol@example.com', 'Carol'), // duplicate offline
      member('dave@example.com', 'Dave'), // offline
    ]
    const counts = getRoomMemberCounts({ occupants, affiliatedMembers })
    expect(counts).toEqual({ online: 2, total: 4 })
    expect(formatRoomMemberCount(counts)).toBe('2/4')
  })

  it('handles rooms where all affiliated members are online', () => {
    const occupants = new Map([
      ['Alice', occupant('Alice', 'alice@example.com/mac')],
      ['Bob', occupant('Bob', 'bob@example.com/ios')],
    ])
    const affiliatedMembers = [
      member('alice@example.com', 'Alice'),
      member('bob@example.com', 'Bob'),
    ]
    const counts = getRoomMemberCounts({ occupants, affiliatedMembers })
    expect(counts).toEqual({ online: 2, total: 2 })
    expect(formatRoomMemberCount(counts)).toBe('2/2')
  })
})

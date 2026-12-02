// @scope.file app.demo.rooms.index
// @hash sha256:0e7de3b67eb26e4e
// @ref default app.demo.rooms.board_private sha256:6101f2bce38e3f72
// @ref default app.demo.rooms.design_review sha256:eaa3975650def08e
// @ref default app.demo.rooms.team_chat sha256:a0f965ed3f95294c
// Re-exports demo room message fixtures and discoverable room metadata, assembling the pre-configured Team, Design, and Board rooms for buildDemoData.

import type { DemoRoomData } from '@fluux/sdk/demo'
import { getTeamRoom } from './teamChat'
import { getDesignRoom } from './designReview'
import { getBoardRoom } from './boardPrivate'

export { TEAM_ROOM_MESSAGES } from './teamChat'
export { DESIGN_ROOM_MESSAGES } from './designReview'
export { BOARD_ROOM_MESSAGES } from './boardPrivate'
export { getDiscoverableRooms } from './discoverableRooms'
export type { DiscoverableRoom } from './discoverableRooms'

export function getDemoRooms(): DemoRoomData[] {
  return [getTeamRoom(), getDesignRoom(), getBoardRoom()]
}

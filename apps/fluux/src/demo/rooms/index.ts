// @scope.file app.demo.rooms.index
// @hash sha256:8950b6797b050935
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

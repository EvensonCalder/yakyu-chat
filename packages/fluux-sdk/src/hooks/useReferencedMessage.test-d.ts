// @scope.file sdk.hooks.use_referenced_message_test_d
// @hash sha256:fc3eb989d20d4120
// @ref default sdk.hooks.use_referenced_message sha256:3c3e5188200672c2
// Verify compile-time overload return types for useReferencedMessage across chat and room modes (ensuring cache: false omits null while cache: true or dynamic boolean includes null).

import { expectTypeOf } from 'vitest'
import { useReferencedMessage, type Message, type RoomMessage } from '../index'

function checkPublicReferenceTypes(cache: boolean) {
  const room = { type: 'groupchat' as const, roomJid: 'room@example.com', id: 'archive' }
  expectTypeOf(useReferencedMessage(room)).toEqualTypeOf<RoomMessage | undefined>()
  expectTypeOf(useReferencedMessage({ ...room, cache: false })).toEqualTypeOf<RoomMessage | undefined>()
  expectTypeOf(useReferencedMessage({ ...room, cache: true })).toEqualTypeOf<RoomMessage | null | undefined>()
  expectTypeOf(useReferencedMessage({ ...room, cache })).toEqualTypeOf<RoomMessage | null | undefined>()
  expectTypeOf(useReferencedMessage({ type: 'chat', conversationId: 'person@example.com', id: 'client' }))
    .toEqualTypeOf<Message | undefined>()
}

void checkPublicReferenceTypes

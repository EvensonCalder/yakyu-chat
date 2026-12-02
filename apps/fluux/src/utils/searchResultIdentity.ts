// @scope.file app.utils.search_result_identity
// @hash sha256:c4ac209730466323
// Project an SDK SearchResult into the normalized message-identity shape (type, stanza/origin/occupant IDs, and optional roomJid) expected by downstream message matching and navigation helpers.

import type { SearchResult } from '@fluux/sdk'

export function searchResultMessageIdentity(result: SearchResult) {
  return {
    type: result.isRoom ? 'groupchat' as const : 'chat' as const,
    id: result.messageId, from: result.from, occupantId: result.occupantId,
    stanzaId: result.stanzaId, originId: result.originId,
    ...(result.isRoom ? { roomJid: result.conversationId } : {}),
  }
}

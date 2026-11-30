// @scope.file app.media.encrypted_request
// @hash sha256:517009a7f71f220d
// @implements spec.encrypted_media sha256:b42e1b21e2aa922c
// Derive one account-scoped plaintext cache identity from a stable encryption snapshot.

import { getStorageScopeJid, type FileEncryption } from '@fluux/sdk'

export interface EncryptedMediaRequest {
  readonly url: string
  readonly encryption: FileEncryption
  readonly cacheId: string
}

export async function createEncryptedMediaRequest(
  url: string,
  { cipher, key: sourceKey, iv: sourceIv }: FileEncryption,
  accountScope = getStorageScopeJid(),
): Promise<EncryptedMediaRequest> {
  const key = new Uint8Array(sourceKey)
  const iv = new Uint8Array(sourceIv)
  const header = new TextEncoder().encode(JSON.stringify([accountScope, url, cipher, key.length, iv.length]))
  const input = new Uint8Array(header.length + key.length + iv.length)
  input.set(header)
  input.set(key, header.length)
  input.set(iv, header.length + key.length)
  const hash = await crypto.subtle.digest('SHA-256', input)
  const hex = Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('')
  return { url, encryption: { cipher, key, iv }, cacheId: `enc-v2-${hex}` }
}

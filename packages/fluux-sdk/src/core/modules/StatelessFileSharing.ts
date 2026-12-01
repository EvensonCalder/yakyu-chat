// @scope.file sdk.media.file_sharing
// @hash sha256:38db6d57a0d51ea0
// @implements spec.encrypted_media sha256:b42e1b21e2aa922c
// Encode interoperable metadata and validate encrypted source parameters at the wire boundary.

/**
 * XEP-0447 (Stateless File Sharing) and XEP-0448 (Encryption for SFS).
 *
 * Encodes and decodes `<file-sharing xmlns='urn:xmpp:sfs:0'>` elements carrying
 * XEP-0446 `<file xmlns='urn:xmpp:file:metadata:0'>` metadata and `<sources>`
 * (either plaintext XEP-0103 `<url-data>` or XEP-0448 `<encrypted xmlns='urn:xmpp:esfs:0'>`
 * with AES-256-GCM key + IV).
 */

import { xml, type Element } from '@xmpp/client'
import type { FileAttachment, FileEncryption, ThumbnailInfo } from '../types'
import {
  NS_SFS,
  NS_ESFS,
  NS_URL_DATA,
  NS_FILE_METADATA,
  NS_THUMBS,
  ESFS_CIPHER_AES_256_GCM,
} from '../namespaces'

const AES_256_KEY_BYTES = 32
const AES_GCM_IV_BYTES = 12

const MIME_EXT_MAP: Record<string, string> = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png',
  gif: 'image/gif', webp: 'image/webp', bmp: 'image/bmp', svg: 'image/svg+xml',
  mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg', oga: 'audio/ogg',
  flac: 'audio/flac', m4a: 'audio/mp4', aac: 'audio/aac', opus: 'audio/opus',
  weba: 'audio/webm', mp4: 'video/mp4', webm: 'video/webm', mov: 'video/quicktime',
  mkv: 'video/x-matroska', m4v: 'video/mp4', ogv: 'video/ogg',
  pdf: 'application/pdf', djvu: 'application/x-djvu', djv: 'application/x-djvu',
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64')
  }
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary)
}

function base64ToBytes(encoded: string): Uint8Array | null {
  const cleaned = encoded.trim()
  if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
    return null
  }
  try {
    if (typeof Buffer !== 'undefined') {
      return new Uint8Array(Buffer.from(cleaned, 'base64'))
    }
    const binary = atob(cleaned)
    const out = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i)
    }
    return out
  } catch {
    return null
  }
}

function isAllowedHttpUrl(raw: string, requireHttps: boolean): boolean {
  try {
    const parsed = new URL(raw)
    if (requireHttps) return parsed.protocol === 'https:'
    return parsed.protocol === 'https:' || parsed.protocol === 'http:'
  } catch {
    return false
  }
}

function inferDisposition(mediaType?: string): 'inline' | 'attachment' {
  if (!mediaType) return 'attachment'
  const lower = mediaType.toLowerCase()
  if (lower.startsWith('image/') || lower.startsWith('video/') || lower.startsWith('audio/')) {
    return 'inline'
  }
  return 'attachment'
}

function findUrlDataTarget(sourcesEl: Element | undefined, requireHttps: boolean): string | undefined {
  if (!sourcesEl) return undefined
  const candidates = sourcesEl.getChildren('url-data', NS_URL_DATA)
  for (const urlData of candidates) {
    const target = urlData.attrs?.target?.trim()
    if (target && isAllowedHttpUrl(target, requireHttps)) {
      return target
    }
  }
  return undefined
}

/**
 * Build a XEP-0447 `<file-sharing xmlns='urn:xmpp:sfs:0'>` element for an attachment.
 * Uses XEP-0448 `<encrypted xmlns='urn:xmpp:esfs:0'>` when `attachment.encryption` is set.
 * Returns `null` if the attachment URL or encryption parameters are invalid.
 */
export function buildFileSharingElement(attachment: FileAttachment): Element | null {
  const isEncrypted = Boolean(attachment.encryption)
  if (!isAllowedHttpUrl(attachment.url, isEncrypted)) {
    return null
  }

  const fileChildren: Element[] = []
  if (attachment.mediaType) {
    fileChildren.push(xml('media-type', {}, attachment.mediaType))
  }
  if (attachment.name) {
    fileChildren.push(xml('name', {}, attachment.name))
  }
  if (attachment.size !== undefined) {
    fileChildren.push(xml('size', {}, String(attachment.size)))
  }
  if (attachment.width !== undefined) {
    fileChildren.push(xml('width', {}, String(attachment.width)))
  }
  if (attachment.height !== undefined) {
    fileChildren.push(xml('height', {}, String(attachment.height)))
  }
  // Plaintext thumbnails can ride directly inside XEP-0446 <file> per XEP-0264.
  // Encrypted thumbnails continue riding in OOB as aesgcm:// so they never leak.
  if (attachment.thumbnail && !attachment.thumbnail.encryption) {
    fileChildren.push(xml('thumbnail', {
      xmlns: NS_THUMBS,
      uri: attachment.thumbnail.uri,
      'media-type': attachment.thumbnail.mediaType,
      width: String(attachment.thumbnail.width),
      height: String(attachment.thumbnail.height),
    }))
  }

  let sourceChild: Element
  if (attachment.encryption) {
    const { key, iv } = attachment.encryption
    if (key.length !== AES_256_KEY_BYTES || iv.length !== AES_GCM_IV_BYTES) {
      return null
    }
    sourceChild = xml(
      'encrypted',
      { xmlns: NS_ESFS, cipher: ESFS_CIPHER_AES_256_GCM },
      xml('key', {}, bytesToBase64(key)),
      xml('iv', {}, bytesToBase64(iv)),
      xml(
        'sources',
        { xmlns: NS_SFS },
        xml('url-data', { xmlns: NS_URL_DATA, target: attachment.url }),
      ),
    )
  } else {
    sourceChild = xml('url-data', { xmlns: NS_URL_DATA, target: attachment.url })
  }

  return xml(
    'file-sharing',
    { xmlns: NS_SFS, disposition: inferDisposition(attachment.mediaType) },
    xml('file', { xmlns: NS_FILE_METADATA }, ...fileChildren),
    xml('sources', {}, sourceChild),
  )
}

/**
 * Parse a XEP-0447 `<file-sharing xmlns='urn:xmpp:sfs:0'>` element (including
 * optional XEP-0448 `<encrypted xmlns='urn:xmpp:esfs:0'>` AES-256-GCM source).
 */
export function parseFileSharingElement(stanza: Element): FileAttachment | undefined {
  const sfsEl = stanza.getChild('file-sharing', NS_SFS)
  if (!sfsEl) return undefined

  const sourcesEl = sfsEl.getChild('sources', NS_SFS) ?? sfsEl.getChild('sources')
  if (!sourcesEl) return undefined

  let url: string | undefined
  let encryption: FileEncryption | undefined

  // Prefer XEP-0448 encrypted source when present.
  const encryptedEls = sourcesEl.getChildren('encrypted', NS_ESFS)
  if (encryptedEls.length > 0) {
    for (const encEl of encryptedEls) {
      if (encEl.attrs?.cipher !== ESFS_CIPHER_AES_256_GCM) continue
      const keyBytes = base64ToBytes(encEl.getChildText('key') ?? '')
      const ivBytes = base64ToBytes(encEl.getChildText('iv') ?? '')
      if (!keyBytes || keyBytes.length !== AES_256_KEY_BYTES) continue
      if (!ivBytes || ivBytes.length !== AES_GCM_IV_BYTES) continue

      const innerSources = encEl.getChild('sources', NS_SFS) ?? encEl.getChild('sources')
      const target = findUrlDataTarget(innerSources, true) ?? findUrlDataTarget(encEl, true)
      if (!target) continue

      url = target
      encryption = { cipher: 'aes-256-gcm', key: keyBytes, iv: ivBytes }
      break
    }
  } else {
    url = findUrlDataTarget(sourcesEl, false)
  }

  if (!url) return undefined

  // Parse XEP-0446 <file> metadata
  const fileEl = sfsEl.getChild('file', NS_FILE_METADATA)
  let name: string | undefined
  let mediaType: string | undefined
  let size: number | undefined
  let width: number | undefined
  let height: number | undefined
  let thumbnail: ThumbnailInfo | undefined

  if (fileEl) {
    const rawName = fileEl.getChildText('name')?.trim()
    const rawDesc = fileEl.getChildText('desc')?.trim()
    const rawMediaType = fileEl.getChildText('media-type')?.trim()
    const rawSize = fileEl.getChildText('size')?.trim()
    const rawWidth = fileEl.getChildText('width')?.trim()
    const rawHeight = fileEl.getChildText('height')?.trim()

    if (rawName) name = rawName
    else if (rawDesc) name = rawDesc
    if (rawMediaType) mediaType = rawMediaType
    if (rawSize) {
      const parsed = parseInt(rawSize, 10)
      if (!Number.isNaN(parsed) && parsed >= 0) size = parsed
    }
    if (rawWidth) {
      const parsed = parseInt(rawWidth, 10)
      if (!Number.isNaN(parsed) && parsed > 0) width = parsed
    }
    if (rawHeight) {
      const parsed = parseInt(rawHeight, 10)
      if (!Number.isNaN(parsed) && parsed > 0) height = parsed
    }

    const thumbEl = fileEl.getChild('thumbnail', NS_THUMBS)
    if (thumbEl) {
      const { uri, width: tw, height: th } = thumbEl.attrs
      const thumbMediaType = thumbEl.attrs['media-type']
      if (uri && thumbMediaType && tw && th && isAllowedHttpUrl(uri, false)) {
        const thumbWidth = parseInt(tw, 10)
        const thumbHeight = parseInt(th, 10)
        if (Number.isFinite(thumbWidth) && thumbWidth > 0 && Number.isFinite(thumbHeight) && thumbHeight > 0) {
          thumbnail = {
            uri,
            mediaType: thumbMediaType,
            width: thumbWidth,
            height: thumbHeight,
          }
        }
      }
    }
  }

  if (!name) {
    try {
      const lastSegment = new URL(url).pathname.split('/').pop()
      if (lastSegment && lastSegment.includes('.')) {
        name = decodeURIComponent(lastSegment)
      }
    } catch {
      // Ignore invalid URL segment extraction
    }
  }

  if (!mediaType && name) {
    const ext = name.split('.').pop()?.toLowerCase()
    mediaType = ext ? MIME_EXT_MAP[ext] : undefined
  }

  return {
    url,
    ...(name && { name }),
    ...(size !== undefined && { size }),
    ...(mediaType && { mediaType }),
    ...(width !== undefined && { width }),
    ...(height !== undefined && { height }),
    ...(thumbnail && { thumbnail }),
    ...(encryption && { encryption }),
  }
}

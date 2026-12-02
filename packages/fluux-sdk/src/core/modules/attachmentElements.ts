// @scope.file sdk.core.modules.attachment_elements
// @hash sha256:a8e657519ea92be8
// @ref default sdk.media.file_sharing sha256:38db6d57a0d51ea0
// @ref default sdk.utils.xep0426 sha256:f5a51b662bad5526
// Builds shared outgoing XML attachment elements (XEP-0066 OOB, XEP-0264 thumbnails, XEP-0428 fallback ranges in Unicode code-point offsets, XEP-0446 file metadata, and XEP-0447/0448 SFS) for public and private sends. Accepts an optional `wireUrl` transform so E2EE sends can substitute `aesgcm://` URIs without duplicating stanza assembly.

import { xml, type Element } from '@xmpp/client'
import type { FileAttachment, FileEncryption } from '../types'
import { NS_OOB, NS_THUMBS, NS_FALLBACK, NS_FILE_METADATA, NS_SFS } from '../namespaces'
import { toCodePointOffset } from '../../utils/xep0426'
import { buildFileSharingElement } from './StatelessFileSharing'

/** Shared XEP-0066, XEP-0428, XEP-0446, and XEP-0447/0448 attachment payload for public and private sends. */
export function attachmentElements(
  attachment: FileAttachment,
  fullBody: string,
  fallbackStart: number,
  fallbackEnd: number,
  wireUrl: (url: string, encryption?: FileEncryption) => string = url => url,
): Element[] {
  const elements: Element[] = []
  const oobUrl = wireUrl(attachment.url, attachment.encryption)
  const oobChildren = [xml('url', {}, oobUrl)]
  if (attachment.thumbnail) {
    const thumbUri = wireUrl(
      attachment.thumbnail.uri,
      attachment.thumbnail.encryption,
    )
    oobChildren.push(xml('thumbnail', {
      xmlns: NS_THUMBS,
      uri: thumbUri,
      'media-type': attachment.thumbnail.mediaType,
      width: String(attachment.thumbnail.width),
      height: String(attachment.thumbnail.height),
    }))
  }
  elements.push(xml('x', { xmlns: NS_OOB }, ...oobChildren))
  // Mark only the URL portion as fallback (preserves user text)
  elements.push(xml('fallback', { xmlns: NS_FALLBACK, for: NS_OOB },
    xml('body', {
      start: String(toCodePointOffset(fullBody, fallbackStart)),
      end: String(toCodePointOffset(fullBody, fallbackEnd)),
    })
  ))

  // XEP-0446: File Metadata Element (for original dimensions)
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
  if (fileChildren.length > 0) {
    elements.push(xml('file', { xmlns: NS_FILE_METADATA }, ...fileChildren))
  }

  // XEP-0447 (Stateless File Sharing) + XEP-0448 (Encryption for SFS)
  const sfsElement = buildFileSharingElement(attachment)
  if (sfsElement) {
    elements.push(sfsElement)
    // XEP-0428 fallback indication for SFS-capable clients (stripped outside E2EE by Chat.ts)
    elements.push(xml('fallback', { xmlns: NS_FALLBACK, for: NS_SFS },
      xml('body', {
        start: String(toCodePointOffset(fullBody, fallbackStart)),
        end: String(toCodePointOffset(fullBody, fallbackEnd)),
      })
    ))
  }
  return elements
}

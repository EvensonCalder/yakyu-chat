// @scope.file ui.file_attachments
// @hash sha256:c8fe65bbfcab5e06
// @implements spec.media_attachments sha256:9f279dacaf3b5697
// @ref default ui.reduced_motion sha256:9bd89b3cd55d5c8a
// @ref default ui.static_image_frame sha256:834e11c52f1c82ad
// @ref default ui.video_first_frame sha256:9eedce42b05a8df5
// @ref default ui.media_display_size sha256:cf2d4d283f716f4d
// @ref default ui.deferred_media_placeholder sha256:99e9274264c30c4e
// @ref default ui.unplayable_media_card sha256:457f3cd618d6a0a7
// @ref default app.hooks.use_context_menu sha256:6d1d328bbb8519e6
// @ref default app.hooks.use_deferred_media sha256:0260da26e67b8f02
// @ref default app.hooks.use_inline_gif_activity sha256:f234b3ee13bdae7b
// @ref default app.utils.download sha256:d88b71355bcb55ad
// @ref default app.utils.media_support sha256:7f82314839e23829
// @ref default app.utils.save_action sha256:7a4e114e3afdee5a
// @ref default app.utils.thumbnail sha256:44ad91d90d829a9a
// Render inline attachments within stable preview bounds. Only active, visible inline GIFs can fetch and animate, and manual playback stays independent of inline visibility.
import { useEffect, useRef, useState, memo } from 'react'
import { useTranslation } from 'react-i18next'
import { Music, Film, FileText, Archive, File, BookOpen, Loader2, ImageOff, FileX, Play, Image as ImageIcon } from 'lucide-react'
import { Tooltip } from './Tooltip'
import { AttachmentDownloadButton } from './AttachmentDownloadButton'
import { ImageLightbox } from './ImageLightbox'
import { ImageContextMenu } from './ImageContextMenu'
import { formatBytes, useAttachmentUrl, useCachedMediaUrl } from '@/hooks'
import { DeferredMediaPlaceholder } from './DeferredMediaPlaceholder'
import { UnplayableMediaCard } from './UnplayableMediaCard'
import { useDeferredMedia } from '@/hooks/useDeferredMedia'
import { useInlineGifActivity } from '@/hooks/useInlineGifActivity'
import { useContextMenu } from '@/hooks/useContextMenu'
import { useReducedMotion } from '@/hooks/useReducedMotion'
import { useStaticFrameState } from '@/utils/staticImageFrame'
import { isLocalMediaUrl, useIsBlankPoster, useVideoFirstFrame } from '@/utils/videoFirstFrame'
import { computeMediaDisplayBox, IMAGE_DISPLAY_BOUNDS, VIDEO_DISPLAY_BOUNDS } from '@/utils/mediaDisplaySize'
import { isPdfMimeType, isDocumentMimeType, isArchiveMimeType, isEbookMimeType, getFileTypeLabel, isRenderableImageMime } from '@/utils/thumbnail'
import { downloadAttachment } from '@/utils/download'
import { isUnsupportedMediaType } from '@/utils/mediaSupport'
import type { FileAttachment } from '@fluux/sdk'
import { saveActionLabelKey, SaveActionIcon } from '@/utils/saveAction'

/**
 * Shared file attachment components used by both ChatView and RoomView
 */

/**
 * Cache of URLs that failed to load. Prevents repeated retry attempts
 * when components are unmounted/remounted (e.g., during scrolling).
 * Uses a Set for O(1) lookup.
 */
const failedUrlCache = new Set<string>()

type MediaLoadFailure = 'unsupported' | 'unavailable'

const mediaFailureCache = new Map<string, MediaLoadFailure>()
const unsupportedMediaErrorCodes = new Set([3, 4])

function classifyMediaLoadFailure(error: MediaError | null): MediaLoadFailure {
  return error && unsupportedMediaErrorCodes.has(error.code) ? 'unsupported' : 'unavailable'
}

interface AttachmentProps {
  attachment: FileAttachment
  /** Called when image/video loads - useful for scroll adjustment */
  onLoad?: () => void
  /** When true (the local user's own message), bypass media-autoload deferral. */
  isOwnMessage?: boolean
}

function isSafeHttpUrl(url: string | undefined | null): boolean {
  if (typeof url !== 'string') return false
  const trimmed = url.trim()
  if (!trimmed || !/^https?:\/\//i.test(trimmed)) return false
  try {
    const parsed = new URL(trimmed)
    return parsed.protocol === 'https:' || parsed.protocol === 'http:'
  } catch {
    return false
  }
}

function isSafeMediaSrc(url: string | undefined | null): boolean {
  if (typeof url !== 'string') return false
  const trimmed = url.trim()
  if (!trimmed) return false
  if (/^(?:blob|asset|tauri):/i.test(trimmed)) return true
  if (/^data:image\/(?:png|jpeg|jpg|gif|webp|avif);base64,[A-Za-z0-9+/=\s]+$/i.test(trimmed)) {
    return true
  }
  return isSafeHttpUrl(trimmed)
}

function isGifMimeType(mediaType?: string): boolean {
  return mediaType?.split(';')[0]?.trim().toLowerCase() === 'image/gif'
}

/**
 * Image attachment preview with clickable link to full image.
 *
 * GIF previews keep a stable intersection target across load and pause states.
 */
export const ImageAttachment = memo(function ImageAttachment(props: AttachmentProps) {
  return isGifMimeType(props.attachment.mediaType)
    ? <InlineGifAttachment {...props} />
    : <ImageAttachmentPreview {...props} />
})

function InlineGifAttachment(props: AttachmentProps) {
  const { ref, inViewport, active } = useInlineGifActivity()
  return (
    <div ref={ref} className="flow-root">
      <ImageAttachmentPreview {...props} gifPaused={!active} gifInViewport={inViewport} />
    </div>
  )
}

function ImageAttachmentPreview({
  attachment, onLoad, isOwnMessage, gifPaused = false, gifInViewport = true,
}: AttachmentProps & { gifPaused?: boolean; gifInViewport?: boolean }) {
  const { t } = useTranslation()
  const isImage = isRenderableImageMime(attachment.mediaType)
  const isGif = isGifMimeType(attachment.mediaType)
  const reducedMotion = useReducedMotion()
  const [lightboxOpen, setLightboxOpen] = useState(false)
  const [downloadBusy, setDownloadBusy] = useState(false)
  const imageMenu = useContextMenu()

  // For standard images: prefer thumbnail when available (saves bandwidth).
  // For GIFs: use the main animated URL by default so GIFs play inline; switch
  // to a static non-GIF thumbnail when motion or visibility prevents playback.
  // Encryption params always track the chosen source (distinct keys per blob).
  const hasStaticThumbnail = Boolean(
    attachment.thumbnail?.uri && !isGifMimeType(attachment.thumbnail.mediaType),
  )
  const useThumbnail = isGif
    ? ((gifPaused || reducedMotion) && hasStaticThumbnail)
    : Boolean(attachment.thumbnail?.uri)
  const originalImageSrc = useThumbnail ? attachment.thumbnail!.uri : attachment.url
  const originalEncryption = useThumbnail
    ? attachment.thumbnail?.encryption
    : attachment.encryption

  // Track failed source URL so switching between animated GIF and static
  // thumbnail on live reduced-motion toggles never carries a stale error.
  const [failedSrc, setFailedSrc] = useState<string | null>(null)
  const loadError = failedSrc === originalImageSrc || failedUrlCache.has(originalImageSrc)
  // An unsized image has no box until it decodes; decodedMeta records its
  // decoded source + natural dimensions so tiny or oversized unsized images
  // map into IMAGE_DISPLAY_BOUNDS cleanly once decoded.
  const [decodedMeta, setDecodedMeta] = useState<{ src: string; width: number; height: number } | null>(null)

  // Key deferral by the canonical attachment URL so live reduced-motion toggles
  // do not re-lock an already approved GIF behind the tap-to-load placeholder.
  const { shouldLoad, approve } = useDeferredMedia(attachment.url, isOwnMessage)
  const shouldFetch = isImage && shouldLoad && !gifPaused
  const shouldPeek = isImage && (gifPaused ? gifInViewport && hasStaticThumbnail : !shouldLoad)

  // Fetch + decrypt if encrypted (XEP-0454), or proxy through the platform
  // cache for plaintext. Branches internal to the hook; renderer is
  // unaware.
  const { url: proxiedImageSrc, isLoading, error } = useAttachmentUrl(
    originalImageSrc,
    originalEncryption,
    shouldFetch,
  )

  // When deferred, peek the local cache (network-free). A hit means the bytes
  // were already fetched once under consent, so displaying them leaks nothing.
  const { cachedUrl, isPeeking } = useCachedMediaUrl(
    originalImageSrc,
    originalEncryption,
    shouldPeek,
  )

  // Source actually rendered: the consent-gated fetch result, or the cache hit.
  const effectiveSrc = shouldFetch ? proxiedImageSrc : shouldPeek ? cachedUrl : null
  // When reduced motion is active on a GIF without a static thumbnail, freeze
  // its first frame via canvas so it never auto-plays inline.
  const needsStaticFrameFreeze = isGif && reducedMotion && !gifPaused && !useThumbnail
  const { frame: frozenGifFrame, pending: freezingGif } = useStaticFrameState(
    effectiveSrc,
    needsStaticFrameFreeze,
  )
  const displaySrc = needsStaticFrameFreeze ? frozenGifFrame : effectiveSrc

  // Early return after hooks
  if (!isImage) {
    return null
  }

  // Prefer XEP-0446 original dimensions, fall back to thumbnail dimensions,
  // or natural dimensions once an unsized image decodes.
  const metaWidth = attachment.width ?? attachment.thumbnail?.width
  const metaHeight = attachment.height ?? attachment.thumbnail?.height
  const hasKnownDimensions = metaWidth !== undefined && metaHeight !== undefined
  const dimensionKey = isGif ? attachment.url : originalImageSrc
  const activeDecoded = decodedMeta?.src === dimensionKey ? decodedMeta : null
  const width = metaWidth ?? activeDecoded?.width
  const height = metaHeight ?? activeDecoded?.height
  const reserveBox = !hasKnownDimensions && !activeDecoded

  const displayBox = computeMediaDisplayBox({ width, height }, IMAGE_DISPLAY_BOUNDS)
  const boxAspectRatio = displayBox.widthPx / displayBox.heightPx
  const maxWidthPx = displayBox.widthPx

  // Show tap-to-load placeholder only when deferred AND nothing is cached.
  if (!shouldLoad && !effectiveSrc && (!shouldPeek || !isPeeking) && !lightboxOpen) {
    return (
      <DeferredMediaPlaceholder
        variant="box"
        icon={ImageIcon}
        label={t('chat.loadImage')}
        name={attachment.name}
        sizeLabel={attachment.size ? formatBytes(attachment.size) : undefined}
        aspectRatio={boxAspectRatio}
        maxWidthPx={maxWidthPx}
        maxHeightPx={IMAGE_DISPLAY_BOUNDS.maxHeight}
        onLoad={approve}
      />
    )
  }

  // Show loading placeholder while fetching (consent path), peeking the cache,
  // or extracting a frozen first frame for a GIF under reduced motion.
  const loadingPreview = (shouldFetch && isLoading) || (shouldPeek && isPeeking)
    || (needsStaticFrameFreeze && freezingGif)
  if (!gifPaused && !lightboxOpen && loadingPreview) {
    return (
      // The 8px top padding sits OUTSIDE the aspect-ratio box, exactly as on the shown image
      // below, so the row keeps its height when the image replaces the spinner.
      <div className="pt-2" style={{ width: `${maxWidthPx}px`, maxWidth: '100%' }}>
        <div
          className="rounded-lg bg-fluux-hover/60 flex items-center justify-center"
          style={{ aspectRatio: boxAspectRatio, maxHeight: `${IMAGE_DISPLAY_BOUNDS.maxHeight}px`, minHeight: `${IMAGE_DISPLAY_BOUNDS.minHeight}px` }}
        >
          <Loader2 className="size-6 text-fluux-muted animate-spin" />
        </div>
      </div>
    )
  }

  // Show error state if fetch failed or image failed to load (404, etc.).
  // Reserve the SAME aspect-ratio box the loading/loaded image uses: an image
  // whose blob URL is invalidated after it was displayed (sleep/wake, WebKit
  // blob reclaim) must not collapse to a compact card, or every row below it
  // shifts — and a burst of such invalidations feeds the message-list
  // ResizeObserver scroll-correction loop on WebKitGTK.
  const previewFailed = (shouldFetch && error) || !effectiveSrc || loadError
  if (!gifPaused && !lightboxOpen && previewFailed) {
    const inner = (
      <div
        className="flex flex-col items-center justify-center gap-2 px-3 rounded-lg bg-fluux-bg/60 border border-fluux-border hover:bg-fluux-hover/60 transition-colors text-fluux-muted"
        style={{ aspectRatio: boxAspectRatio, maxHeight: `${IMAGE_DISPLAY_BOUNDS.maxHeight}px`, minHeight: `${IMAGE_DISPLAY_BOUNDS.minHeight}px` }}
      >
        <ImageOff className="size-6 flex-shrink-0" />
        <p className="text-sm font-medium truncate max-w-full">
          {attachment.name || t('chat.attachment')}
        </p>
        <p className="text-xs">
          {t('chat.imageLoadFailed')}
          {attachment.size ? ` • ${formatBytes(attachment.size)}` : ''}
        </p>
        {downloadBusy
          ? <Loader2 className="size-4 animate-spin flex-shrink-0" />
          : <SaveActionIcon className="size-4 opacity-0 group-hover/file:opacity-100 transition-opacity flex-shrink-0" />}
      </div>
    )
    if (attachment.encryption) {
      return (
        <button
          type="button"
          disabled={downloadBusy}
          onClick={async () => {
            setDownloadBusy(true)
            try {
              await downloadAttachment(attachment, { errorMessage: t('common.downloadFailed') })
            } finally {
              setDownloadBusy(false)
            }
          }}
          className="block mt-2 rounded-lg group/file text-start disabled:opacity-70"
          style={{ width: `${maxWidthPx}px`, maxWidth: '100%' }}
          aria-label={t(saveActionLabelKey())}
          tabIndex={-1}
        >
          {inner}
        </button>
      )
    }
    if (!isSafeHttpUrl(attachment.url)) {
      return (
        <div
          className="block mt-2 rounded-lg group/file"
          style={{ width: `${maxWidthPx}px`, maxWidth: '100%' }}
        >
          {inner}
        </div>
      )
    }
    return (
      <a
        href={attachment.url}
        target="_blank"
        rel="noopener noreferrer"
        className="block mt-2 rounded-lg group/file"
        style={{ width: `${maxWidthPx}px`, maxWidth: '100%' }}
        tabIndex={-1}
      >
        {inner}
      </a>
    )
  }

  const safeDisplaySrc = isSafeMediaSrc(displaySrc) ? displaySrc : null
  const showImage = Boolean(safeDisplaySrc) && !previewFailed && !loadingPreview
  const showGifPlay = isGif && (reducedMotion || gifPaused)

  return (
    <>
      <button
        type="button"
        data-context-image=""
        data-intrinsic-image-size={activeDecoded ? '' : undefined}
        aria-label={showGifPlay ? t('chat.playGif') : attachment.name || t('chat.imageAttachment')}
        onClick={() => {
          if (imageMenu.isOpen || imageMenu.longPressTriggered.current) return
          setLightboxOpen(true)
        }}
        // A long press in the bubble opens the message's menu, which carries the image actions on
        // touch; the image's own menu is for the pointer's context click only.
        onContextMenu={(e) => {
          // Inside a message the bubble's menu carries the image items.
          if (!e.currentTarget.closest('[data-message-id]')) imageMenu.handleContextMenu(e)
        }}
        className={`relative block ${reserveBox ? 'w-full ' : ''}mt-2 rounded-lg overflow-hidden hover:opacity-90 transition-opacity cursor-pointer text-start${displayBox.isExtremeAspect ? ' bg-fluux-hover/40' : ''}`}
        style={{ width: `${displayBox.widthPx}px`, maxWidth: '100%' }}
        tabIndex={showGifPlay && gifInViewport ? 0 : -1}
      >
        <div
          style={{
            aspectRatio: boxAspectRatio,
            maxHeight: `${IMAGE_DISPLAY_BOUNDS.maxHeight}px`,
            minHeight: `${IMAGE_DISPLAY_BOUNDS.minHeight}px`,
          }}
          className={showImage ? undefined : 'rounded-lg bg-fluux-hover/60 flex items-center justify-center'}
        >
          {showImage ? <img
            src={safeDisplaySrc!}
            alt={attachment.name || t('chat.imageAttachment')}
            width={displayBox.widthPx}
            height={displayBox.heightPx}
            className="block w-full h-full rounded-lg object-contain"
            loading="lazy"
            // Notify the scroll layer ONLY when the load could shift layout. With known
            // dimensions the mapped box above was reserved before decode, so the load
            // moves nothing — and poking the scroll layer ran a non-idempotent re-anchor pass
            // that injected a small reading-position drift compounding across conversation
            // re-opens (cached <img>s re-fire onLoad on every re-mount). Unsized images fall
            // back to a default box that the real decode CAN resize, so those still notify.
            onLoad={hasKnownDimensions || (isGif && activeDecoded) ? undefined : (event) => {
              const img = event.currentTarget
              setDecodedMeta({
                src: dimensionKey,
                width: img.naturalWidth || IMAGE_DISPLAY_BOUNDS.maxWidth,
                height: img.naturalHeight || Math.round(IMAGE_DISPLAY_BOUNDS.maxWidth / IMAGE_DISPLAY_BOUNDS.defaultAspectRatio),
              })
              onLoad?.()
            }}
            onError={() => {
              failedUrlCache.add(originalImageSrc)
              setFailedSrc(originalImageSrc)
            }}
          /> : <ImageIcon className="size-6 text-fluux-muted" aria-hidden="true" />}
        </div>
        {showGifPlay && (
          <span
            data-gif-paused-badge=""
            aria-hidden="true"
            className="pointer-events-none absolute bottom-2 start-2 inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-black/70 text-[11px] font-semibold tracking-wide text-white"
          >
            <Play className="size-3 fill-current" />
            GIF
          </span>
        )}
      </button>
      <ImageContextMenu
        originalUrl={attachment.url}
        proxiedUrl={useThumbnail ? null : effectiveSrc}
        encryption={attachment.encryption}
        filename={attachment.name}
        menu={imageMenu}
      />
      {lightboxOpen && (isSafeHttpUrl(attachment.url) || Boolean(attachment.encryption)) && (
        <ImageLightbox
          src={attachment.url}
          placeholderSrc={displaySrc ?? undefined}
          alt={attachment.name || t('chat.imageAttachment')}
          downloadUrl={attachment.url}
          encryption={attachment.encryption}
          filename={attachment.name}
          allowFetch={isGif || shouldLoad}
          onClose={() => setLightboxOpen(false)}
        />
      )}
    </>
  )
}

/**
 * Video attachment with inline player and info bar
 */
export const VideoAttachment = memo(function VideoAttachment({ attachment, isOwnMessage }: AttachmentProps) {
  const { t } = useTranslation()
  const isVideo = attachment.mediaType?.startsWith('video/') ?? false

  const [loadFailure, setLoadFailure] = useState<MediaLoadFailure | null>(
    () => mediaFailureCache.get(attachment.url) ?? null,
  )
  const hasPlayedRef = useRef(false)

  // Media-autoload gating: defer fetch unless policy allows or user tapped
  const { shouldLoad, approve } = useDeferredMedia(attachment.url, isOwnMessage)

  // Resolve URL for video playback (only when it's a video). Both main
  // file and poster/thumbnail go through useAttachmentUrl so the
  // encrypted path is handled transparently.
  const { url: proxiedVideoUrl, isLoading, error, isDirectFallback } = useAttachmentUrl(
    attachment.url,
    attachment.encryption,
    isVideo && shouldLoad,
  )
  const { url: proxiedPosterUrl, isLoading: isPosterLoading } = useAttachmentUrl(
    attachment.thumbnail?.uri,
    attachment.thumbnail?.encryption,
    isVideo && shouldLoad && !!attachment.thumbnail?.uri,
  )

  const hasThumbnail = Boolean(attachment.thumbnail?.uri)
  const rawPosterUrl = hasThumbnail ? proxiedPosterUrl : null
  const isPosterBlank = useIsBlankPoster(isVideo ? rawPosterUrl : null)
  const hasUsableThumbnail = Boolean((rawPosterUrl && !isPosterBlank) || (hasThumbnail && isPosterLoading))
  const extractedPosterUrl = useVideoFirstFrame(
    proxiedVideoUrl,
    Boolean(isVideo && shouldLoad && proxiedVideoUrl && !isLoading && error === null && !hasUsableThumbnail),
  )
  // Monotonically latch the first extracted poster only if playback has not
  // started yet, and keep it latched after Play so starting playback never
  // changes the `<video>` key or interrupts the active stream.
  const [lockedExtractedPoster, setLockedExtractedPoster] = useState<string | null>(() => extractedPosterUrl)
  useEffect(() => {
    if (!extractedPosterUrl) {
      if (!hasPlayedRef.current) setLockedExtractedPoster(null)
      return
    }
    if (!hasPlayedRef.current) {
      setLockedExtractedPoster(extractedPosterUrl)
    }
  }, [extractedPosterUrl])
  useEffect(() => {
    hasPlayedRef.current = false
  }, [proxiedVideoUrl])

  // Early return after hooks
  if (!isVideo) {
    return null
  }

  // Compute stable aspect ratio from XEP-0446 dimensions or thumbnail dimensions.
  // Fall back to 16:9 (most common video ratio) when dimensions are unknown.
  // Applied to all render paths (loading, error, video) to prevent layout shifts
  // that trigger ResizeObserver → scroll correction feedback loops (especially on
  // Linux/KDE with WebKitGTK where video controls cause continuous height changes).
  const width = attachment.width ?? attachment.thumbnail?.width
  const height = attachment.height ?? attachment.thumbnail?.height
  const videoBox = computeMediaDisplayBox({ width, height }, VIDEO_DISPLAY_BOUNDS)
  const aspectRatio = videoBox.widthPx / videoBox.heightPx
  const maxWidthPx = videoBox.widthPx

  // Shared container style: stable dimensions + bounded height + layout containment
  // to isolate video control visibility changes from affecting parent layout measurements
  const containerStyle = {
    aspectRatio,
    maxHeight: `${VIDEO_DISPLAY_BOUNDS.maxHeight}px`,
    minHeight: `${VIDEO_DISPLAY_BOUNDS.minHeight}px`,
    contain: 'layout' as const,
  }

  // Show tap-to-load placeholder when media autoload is deferred
  if (isVideo && !shouldLoad) {
    return (
      <DeferredMediaPlaceholder
        variant="box"
        icon={Film}
        label={t('chat.loadVideo')}
        name={attachment.name}
        sizeLabel={attachment.size ? formatBytes(attachment.size) : undefined}
        aspectRatio={aspectRatio}
        maxWidthPx={maxWidthPx}
        maxHeightPx={VIDEO_DISPLAY_BOUNDS.maxHeight}
        onLoad={approve}
      />
    )
  }

  // Show loading state
  if (isLoading) {
    return (
      <div className="pt-2" style={{ maxWidth: `${maxWidthPx}px` }}>
        <div
          className="w-full rounded-lg overflow-hidden bg-black flex items-center justify-center"
          style={containerStyle}
        >
          <Loader2 className="size-8 text-fluux-muted animate-spin" />
        </div>
      </div>
    )
  }

  // Left unwrapped so TypeScript keeps narrowing `proxiedVideoUrl` through it:
  // a `Boolean(...)` call would break the aliased-condition narrowing the
  // `<video src>` below relies on.
  const retrievalFailed = error !== null || !proxiedVideoUrl

  // A direct web URL does not confirm retrieval: CORS can hide a missing file
  // behind the same media error as an unsupported format.
  if (!retrievalFailed && loadFailure === 'unsupported' &&
    (isDirectFallback || isUnsupportedMediaType(attachment.mediaType))) {
    return (
      <UnplayableMediaCard
        attachment={attachment}
        variant="box"
        icon={Film}
        message={t(isDirectFallback ? 'chat.mediaUnavailableOrUnsupported' : 'chat.videoFormatUnsupported')}
        aspectRatio={aspectRatio}
        maxWidthPx={maxWidthPx}
        maxHeightPx={VIDEO_DISPLAY_BOUNDS.maxHeight}
      />
    )
  }

  // Show error/fallback if fetch failed or video failed to load (404, etc.)
  if (retrievalFailed || loadFailure) {
    return (
      <div className="pt-2" style={{ maxWidth: `${maxWidthPx}px` }}>
        <div className="rounded-lg overflow-hidden bg-fluux-hover/60 border border-fluux-border">
          <div
            className="flex flex-col items-center justify-center text-fluux-muted text-sm py-8 gap-2"
            style={containerStyle}
          >
            <FileX className="size-8" />
            <span>{t('chat.videoUnavailable')}</span>
          </div>
          <div className="flex items-center gap-2 px-3 py-2 bg-fluux-bg/40">
            {attachment.name && (
              <div className="flex items-center gap-2 min-w-0">
              <Film className="size-4 text-fluux-muted flex-shrink-0" />
              <span className="text-sm text-fluux-muted truncate">{attachment.name}</span>
              </div>
            )}
            <Tooltip content={t(saveActionLabelKey())} position="top">
              <AttachmentDownloadButton
                attachment={attachment}
                className="ms-auto p-1 rounded hover:bg-fluux-bg transition-colors flex-shrink-0"
                iconClassName="size-4 text-fluux-muted hover:text-fluux-text"
              />
            </Tooltip>
          </div>
        </div>
      </div>
    )
  }

  // Without a usable poster image, WebKit/Safari/WKWebView with
  // preload="metadata" paints a solid black box until playback starts.
  // 1) Extract a real JPEG first-frame poster client-side (also self-healing
  //    previously uploaded solid-black thumbnails).
  // 2) Before playback starts, switching into a dedicated poster-backed mount
  //    (without `#t=0.001`) ensures WKWebView paints the JPEG poster even when
  //    extraction finishes after the initial `<video>` element mounted; once
  //    playback has started (`hasPlayed`), never remount or alter `src`.
  // 3) For locally cached files (`asset://`, `blob:`, etc.) with no poster yet,
  //    use `preload="auto"` — zero extra network traffic and immediate frame
  //    decoding while extraction runs (or if canvas readback is unavailable).
  // 4) Keep `#t=0.001` (and a guarded loadedmetadata seek nudge) as fallback
  //    for CORS-restricted remote URLs where canvas readback is blocked.
  const appliedExtractedPoster = lockedExtractedPoster
  const effectivePosterUrl = (!isPosterBlank && rawPosterUrl) || appliedExtractedPoster || null
  const usePosterMode = Boolean(hasUsableThumbnail || appliedExtractedPoster)
  const videoSrc = !usePosterMode && !proxiedVideoUrl.includes('#')
    ? `${proxiedVideoUrl}#t=0.001`
    : proxiedVideoUrl
  const preloadMode = !usePosterMode && isLocalMediaUrl(proxiedVideoUrl) ? 'auto' : 'metadata'
  const videoMountKey = appliedExtractedPoster ? 'extracted-poster' : 'default'

  return (
    <div className="pt-2" style={{ maxWidth: `${maxWidthPx}px` }}>
      <div className="rounded-lg overflow-hidden bg-black">
        {/* Height-locked video region: the box height is fixed by aspect-ratio and
            maxHeight, and the <video> is absolutely positioned to fill it, so native
            controls render as an overlay and can never change the box height. On
            WebKitGTK that height oscillation is what drives the message-list
            ResizeObserver scroll-correction feedback loop. */}
        <div className="relative w-full" style={containerStyle}>
          <video
            key={videoMountKey}
            src={videoSrc}
            controls
            playsInline
            preload={preloadMode}
            poster={effectivePosterUrl || undefined}
            className="absolute inset-0 h-full w-full object-contain"
            tabIndex={-1}
            onPlay={() => { hasPlayedRef.current = true }}
            // No scroll-notify on metadata load: the box is height-locked (see above), so the load
            // never shifts layout — poking the scroll layer would only run a spurious re-anchor that
            // drifts the reading position (the same creep the ImageAttachment onLoad gate prevents).
            onLoadedMetadata={(event) => {
              if (usePosterMode) return
              const video = event.currentTarget
              if (
                video.readyState < 2 &&
                video.currentTime <= 0.001 &&
                Number.isFinite(video.duration) &&
                video.duration > 0
              ) {
                try {
                  video.currentTime = video.currentTime === 0
                    ? Math.min(0.001, video.duration / 2)
                    : Math.min(0.05, video.duration / 2)
                } catch {
                  // Ignore engines that forbid seeking before HAVE_CURRENT_DATA.
                }
              }
            }}
            onError={(event) => {
              const failure = classifyMediaLoadFailure(event.currentTarget.error)
              mediaFailureCache.set(attachment.url, failure)
              setLoadFailure(failure)
            }}
          />
        </div>
        {/* Video info bar */}
        {attachment.name && (
          <div className="flex items-center gap-2 px-3 py-2 bg-fluux-bg/60 border-t border-fluux-border">
            <Film className="size-4 text-fluux-muted flex-shrink-0" />
            <span className="text-sm text-fluux-text truncate">{attachment.name}</span>
            {attachment.duration !== undefined && (
              <span className="text-xs text-fluux-muted ms-auto flex-shrink-0">
                {formatDuration(attachment.duration)}
              </span>
            )}
            <Tooltip content={t(saveActionLabelKey())} position="top">
              <AttachmentDownloadButton
                attachment={attachment}
                className="p-1 rounded hover:bg-fluux-bg transition-colors flex-shrink-0"
                iconClassName="size-4 text-fluux-muted hover:text-fluux-text"
              />
            </Tooltip>
          </div>
        )}
      </div>
    </div>
  )
})

/**
 * Audio attachment with inline player
 */
export function AudioAttachment({ attachment, isOwnMessage }: AttachmentProps) {
  const { t } = useTranslation()
  const isAudio = (attachment.mediaType?.startsWith('audio/') ?? false) && !attachment.thumbnail

  const [loadFailure, setLoadFailure] = useState<MediaLoadFailure | null>(
    () => mediaFailureCache.get(attachment.url) ?? null,
  )

  // Media-autoload gating: defer fetch unless policy allows or user tapped
  const { shouldLoad, approve } = useDeferredMedia(attachment.url, isOwnMessage)

  // Resolve URL for audio playback (only when it's audio). Encrypted
  // audio is transparently fetched + decrypted.
  const { url: proxiedAudioUrl, isLoading, error, isDirectFallback } = useAttachmentUrl(
    attachment.url,
    attachment.encryption,
    isAudio && shouldLoad,
  )

  // Early return after hooks
  if (!isAudio) {
    return null
  }

  // Show tap-to-load placeholder when media autoload is deferred
  if (isAudio && !shouldLoad) {
    return (
      <DeferredMediaPlaceholder
        variant="card"
        icon={Music}
        label={t('chat.loadAudio')}
        name={attachment.name}
        sizeLabel={attachment.size ? formatBytes(attachment.size) : undefined}
        onLoad={approve}
      />
    )
  }

  // Unwrapped for the same narrowing reason as the video path above: `hasError`
  // is what proves `proxiedAudioUrl` non-null for the `<audio src>` below.
  const retrievalFailed = error !== null || !proxiedAudioUrl
  const hasError = retrievalFailed || loadFailure !== null

  // Match the video card: direct web playback cannot confirm retrieval.
  if (!retrievalFailed && loadFailure === 'unsupported' &&
    (isDirectFallback || isUnsupportedMediaType(attachment.mediaType))) {
    return (
      <UnplayableMediaCard
        attachment={attachment}
        variant="card"
        icon={Music}
        message={t(isDirectFallback ? 'chat.mediaUnavailableOrUnsupported' : 'chat.audioFormatUnsupported')}
      />
    )
  }

  return (
    <div className="pt-2 max-w-sm">
      <div className={`flex items-center gap-3 p-3 rounded-t-lg border border-b-0 border-fluux-border ${hasError ? 'bg-fluux-hover/40' : 'bg-fluux-hover/60'}`}>
        <div className={`size-10 rounded-full flex items-center justify-center flex-shrink-0 ${hasError ? 'bg-fluux-muted/30' : 'bg-fluux-brand'}`}>
          {isLoading ? (
            <Loader2 className="size-5 text-fluux-text-on-accent animate-spin" />
          ) : hasError ? (
            <FileX className="size-5 text-fluux-muted" />
          ) : (
            <Music className="size-5 text-fluux-text-on-accent" />
          )}
        </div>
        <div className="flex-1 min-w-0">
          <p className={`text-sm font-medium truncate ${hasError ? 'text-fluux-muted' : 'text-fluux-text'}`}>
            {attachment.name || t('chat.audioFile')}
          </p>
          <p className="text-xs text-fluux-muted">
            {hasError
              ? t('chat.audioUnavailable')
              : attachment.duration !== undefined
                ? formatDuration(attachment.duration)
                : t('chat.audio')}
          </p>
        </div>
        {!hasError && (
          <Tooltip content={t(saveActionLabelKey())} position="top">
            <AttachmentDownloadButton
              attachment={attachment}
              className="p-1 rounded hover:bg-fluux-bg transition-colors flex-shrink-0"
              iconClassName="size-4 text-fluux-muted hover:text-fluux-text"
            />
          </Tooltip>
        )}
      </div>
      {hasError ? (
        <div className="w-full rounded-b-lg bg-fluux-bg/40 border border-t-0 border-fluux-border h-10" />
      ) : (
        <audio
          src={proxiedAudioUrl}
          controls
          preload="metadata"
          className="w-full rounded-b-lg"
          style={{ height: '40px' }}
          tabIndex={-1}
          onError={(event) => {
            const failure = classifyMediaLoadFailure(event.currentTarget.error)
            mediaFailureCache.set(attachment.url, failure)
            setLoadFailure(failure)
          }}
        />
      )}
    </div>
  )
}

/**
 * File attachment card for documents, archives, and other non-media files
 * Shows file type icon with appropriate color, filename, type label, and size
 */
export function FileAttachmentCard({ attachment }: AttachmentProps) {
  const { t } = useTranslation()
  const [busy, setBusy] = useState(false)
  const isEncrypted = Boolean(attachment.encryption)

  const iconWrap = (
    <div className={`size-10 rounded-lg flex items-center justify-center flex-shrink-0 ${
      isPdfMimeType(attachment.mediaType) ? 'bg-red-500/20 text-red-500' :
      isEbookMimeType(attachment.mediaType) ? 'bg-purple-500/20 text-purple-500' :
      isDocumentMimeType(attachment.mediaType) ? 'bg-blue-500/20 text-blue-500' :
      isArchiveMimeType(attachment.mediaType) ? 'bg-yellow-500/20 text-yellow-500' :
      'bg-fluux-muted/20 text-fluux-muted'
    }`}>
      {isPdfMimeType(attachment.mediaType) ? <FileText className="size-5" /> :
       isEbookMimeType(attachment.mediaType) ? <BookOpen className="size-5" /> :
       isDocumentMimeType(attachment.mediaType) ? <FileText className="size-5" /> :
       isArchiveMimeType(attachment.mediaType) ? <Archive className="size-5" /> :
       <File className="size-5" />}
    </div>
  )

  const info = (
    <div className="flex-1 min-w-0">
      <p className="text-sm font-medium text-fluux-text truncate">
        {attachment.name || t('chat.file')}
      </p>
      <p className="text-xs text-fluux-muted">
        {getFileTypeLabel(attachment.mediaType)}
        {attachment.size && ` • ${formatBytes(attachment.size)}`}
      </p>
    </div>
  )

  const cardClass =
    'flex items-center gap-3 p-3 mt-2 max-w-sm rounded-lg bg-fluux-bg/60 border border-fluux-border hover:bg-fluux-hover/60 transition-colors group/file'

  // Encrypted: the URL points at ciphertext, so a plain link would save
  // unusable bytes. Decrypt on click and save the plaintext instead.
  if (isEncrypted) {
    return (
      <button
        type="button"
        disabled={busy}
        onClick={async () => {
          setBusy(true)
          try {
            await downloadAttachment(attachment, { errorMessage: t('common.downloadFailed') })
          } finally {
            setBusy(false)
          }
        }}
        className={`${cardClass} w-full text-start disabled:opacity-70`}
        aria-label={t(saveActionLabelKey())}
        tabIndex={-1}
      >
        {iconWrap}
        {info}
        {busy
          ? <Loader2 className="size-4 text-fluux-muted animate-spin flex-shrink-0" />
          : <SaveActionIcon className="size-4 text-fluux-muted opacity-0 group-hover/file:opacity-100 transition-opacity flex-shrink-0" />}
      </button>
    )
  }

  // Plaintext: keep the anchor only for safe http(s) URLs (prevents React 19 javascript: DoS).
  if (!isSafeHttpUrl(attachment.url)) {
    return (
      <div className={cardClass}>
        {iconWrap}
        {info}
      </div>
    )
  }

  return (
    <a
      href={attachment.url}
      target="_blank"
      rel="noopener noreferrer"
      className={cardClass}
      tabIndex={-1}
    >
      {iconWrap}
      {info}
      <SaveActionIcon className="size-4 text-fluux-muted opacity-0 group-hover/file:opacity-100 transition-opacity flex-shrink-0" />
    </a>
  )
}

/**
 * Determines if an attachment should be rendered as a file card
 * (non-media, non-text files like PDFs, documents, archives)
 */
export function shouldShowFileCard(attachment: FileAttachment | undefined, canPreviewAsText: boolean): boolean {
  if (!attachment) return false
  if (isRenderableImageMime(attachment.mediaType)) return false
  if (attachment.mediaType?.startsWith('video/')) return false
  if (attachment.mediaType?.startsWith('audio/')) return false
  if (canPreviewAsText) return false
  return true
}

/**
 * Format duration in seconds to mm:ss or hh:mm:ss format.
 */
function formatDuration(seconds: number): string {
  const hrs = Math.floor(seconds / 3600)
  const mins = Math.floor((seconds % 3600) / 60)
  const secs = Math.floor(seconds % 60)

  if (hrs > 0) {
    return `${hrs}:${mins.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}`
  }
  return `${mins}:${secs.toString().padStart(2, '0')}`
}

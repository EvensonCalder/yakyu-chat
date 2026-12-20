import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { act, render, screen, fireEvent } from '@testing-library/react'
import { ImageAttachment, VideoAttachment, AudioAttachment, FileAttachmentCard } from './FileAttachments'
import { MessageAttachments } from './MessageAttachments'
import { MediaAutoloadProvider } from '@/contexts'
import { __resetApprovedMediaUrlsForTest } from '@/utils/mediaAutoload'
import { resetMediaSupportCache } from '@/utils/mediaSupport'
import { useSettingsStore } from '@/stores/settingsStore'
import { clearStaticFrameCacheForTests } from '@/utils/staticImageFrame'
import type { FileAttachment } from '@fluux/sdk'
import type { ComponentProps } from 'react'
import type { ImageLightbox } from './ImageLightbox'

const MEDIA_ERR_NETWORK = 2
const MEDIA_ERR_SRC_NOT_SUPPORTED = 4

function fireMediaError(element: HTMLMediaElement, code: number) {
  Object.defineProperty(element, 'error', {
    configurable: true,
    value: { code },
  })
  fireEvent.error(element)
}

// Spy created via vi.hoisted so it exists when the hoisted vi.mock factory runs.
const { useAttachmentUrlSpy, useCachedMediaUrlSpy, downloadAttachmentSpy, imageLightboxSpy } = vi.hoisted(() => ({
  useAttachmentUrlSpy: vi.fn(),
  useCachedMediaUrlSpy: vi.fn(),
  downloadAttachmentSpy: vi.fn(),
  imageLightboxSpy: vi.fn<(props: ComponentProps<typeof ImageLightbox>) => null>(() => null),
}))

// Mock react-i18next
vi.mock('react-i18next', () => ({
  useTranslation: () => ({
    t: (key: string) => key,
  }),
}))

// The component was refactored from `useProxiedUrl` to `useAttachmentUrl`
// (which branches internally to the decrypting path when `encryption` is
// present). These tests exercise only the plaintext renderer path, so one
// mock covers both — either hook resolves to the same stub state.
// useAttachmentUrlSpy records args for deferral tests; the spy's mockReturnValue
// controls the return for both legacy and deferral test suites.
vi.mock('@/hooks', () => ({
  useAttachmentUrl: (url: string | undefined, enc: unknown, enabled: boolean) => {
    return useAttachmentUrlSpy(url, enc, enabled)
  },
  useProxiedUrl: (url: string | undefined, enc: unknown, enabled: boolean) => {
    return useAttachmentUrlSpy(url, enc, enabled)
  },
  useCachedMediaUrl: (url: string | undefined, enc: unknown, enabled: boolean) =>
    useCachedMediaUrlSpy(url, enc, enabled),
  formatBytes: (bytes: number) => `${bytes} B`,
}))

// Isolate ImageAttachment from heavy children rendered on the success path.
vi.mock('./ImageLightbox', () => ({ ImageLightbox: imageLightboxSpy }))
vi.mock('./ImageContextMenu', () => ({ ImageContextMenu: () => null }))

vi.mock('@/utils/download', () => ({
  downloadAttachment: downloadAttachmentSpy,
}))

import { setPlatformForTesting } from '@/platform'

// One seam for the platform, shared with the app code under test.
let restorePlatform: (() => void) | undefined
function usePlatform(shell: 'desktop' | 'web', os: 'macos' | 'windows' | 'linux' = 'macos') {
  restorePlatform?.()
  restorePlatform = setPlatformForTesting({ shell, os })
}

describe('FileAttachments', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    usePlatform('web')
    __resetApprovedMediaUrlsForTest()
    // Default: return successful proxied URL
    useAttachmentUrlSpy.mockReturnValue({
      url: 'blob:http://localhost/image123',
      isLoading: false,
      error: null,
      isDirectFallback: false,
    })
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
  })

  describe('ImageAttachment', () => {
    const imageAttachment: FileAttachment = {
      url: 'https://example.com/image.jpg',
      mediaType: 'image/jpeg',
      name: 'test-image.jpg',
    }

    it('should render image when loaded successfully', () => {
      render(<ImageAttachment attachment={imageAttachment} />)

      const img = screen.getByRole('img')
      expect(img).toBeInTheDocument()
      expect(img).toHaveAttribute('src', 'blob:http://localhost/image123')
    })

    it('should show loading state', () => {
      useAttachmentUrlSpy.mockReturnValue({
        url: null,
        isLoading: true,
        error: null,
      })

      render(<ImageAttachment attachment={imageAttachment} />)

      // Loading spinner should be visible (Loader2 component)
      expect(screen.queryByRole('img')).not.toBeInTheDocument()
    })

    it('reports an image load failure when proxy fetch fails', () => {
      useAttachmentUrlSpy.mockReturnValue({
        url: null,
        isLoading: false,
        error: new Error('Failed to fetch'),
      })

      render(<ImageAttachment attachment={imageAttachment} />)

      expect(screen.getByText('chat.imageLoadFailed')).toBeInTheDocument()
    })

    it('reports an image load failure when the media element fails to decode', () => {
      render(<ImageAttachment attachment={imageAttachment} />)

      const img = screen.getByRole('img')
      fireEvent.error(img)

      expect(screen.getByText('chat.imageLoadFailed')).toBeInTheDocument()
    })

    it('should not render for non-image attachments', () => {
      const pdfAttachment: FileAttachment = {
        url: 'https://example.com/doc.pdf',
        mediaType: 'application/pdf',
        name: 'document.pdf',
      }

      const { container } = render(<ImageAttachment attachment={pdfAttachment} />)
      expect(container.firstChild).toBeNull()
    })

    it('reserves the default box again when a corrected attachment replaces a decoded unsized image', () => {
      // Review FLM-429 R1: decode state belongs to one image source, not to the component.
      // Own URLs: the failed-URL cache is shared across tests.
      const unsized = { ...imageAttachment, url: 'https://example.com/decode-me.jpg' }
      const { container, rerender } = render(<ImageAttachment attachment={unsized} />)
      const reserved = () => container.querySelector('button.w-full')
      expect(reserved()).toBeTruthy()

      fireEvent.load(screen.getByRole('img'))
      expect(reserved()).toBeNull()

      rerender(<ImageAttachment attachment={{ ...unsized, url: 'https://example.com/fixed.jpg' }} />)
      expect(reserved()).toBeTruthy()
    })

    it('reserves the aspect-ratio box in the error state to avoid a layout shift', () => {
      // When an image fails to load — or its blob URL is invalidated AFTER it was
      // displayed (sleep/wake, WebKit blob reclaim) — the error fallback must keep
      // the same reserved box the loading/loaded image used. Collapsing to a
      // compact card shifts every row below it; a burst of such invalidations
      // feeds the message-list ResizeObserver scroll-correction loop on WebKitGTK.
      useAttachmentUrlSpy.mockReturnValue({
        url: null,
        isLoading: false,
        error: new Error('Failed to fetch'),
      })

      const { container } = render(<ImageAttachment attachment={imageAttachment} />)

      const reserved = container.querySelector('[style*="aspect-ratio"]')
      expect(reserved).toBeTruthy()
    })
  })

  describe('VideoAttachment', () => {
    const videoAttachment: FileAttachment = {
      url: 'https://example.com/video.mp4',
      mediaType: 'video/mp4',
      name: 'test-video.mp4',
    }

    it('should render video when loaded successfully', () => {
      render(<VideoAttachment attachment={videoAttachment} />)

      const video = document.querySelector('video')
      expect(video).toBeInTheDocument()
      expect(video).toHaveAttribute('src', 'blob:http://localhost/image123#t=0.001')
      expect(video).toHaveAttribute('playsinline')
      expect(document.querySelector('source')).not.toBeInTheDocument()
    })

    it('nudges currentTime on loadedmetadata when no poster is present so WebKit paints frame 0', () => {
      render(<VideoAttachment attachment={videoAttachment} />)

      const video = document.querySelector('video') as HTMLVideoElement
      Object.defineProperty(video, 'readyState', { configurable: true, value: 1 })
      Object.defineProperty(video, 'duration', { configurable: true, value: 12 })
      video.currentTime = 0
      fireEvent.loadedMetadata(video)

      expect(video.currentTime).toBeCloseTo(0.001, 5)
    })

    it('keeps clean src without #t=0.001 when a thumbnail poster is available', () => {
      useAttachmentUrlSpy.mockImplementation((url: string | undefined) => ({
        url: url ? `blob:http://localhost/${encodeURIComponent(url)}` : null,
        isLoading: false,
        error: null,
        isDirectFallback: false,
      }))
      const withPoster: FileAttachment = {
        ...videoAttachment,
        thumbnail: {
          uri: 'https://example.com/poster.jpg',
          mediaType: 'image/jpeg',
          width: 320,
          height: 180,
        },
      }

      render(<VideoAttachment attachment={withPoster} />)
      const video = document.querySelector('video')!
      expect(video).toHaveAttribute('poster', 'blob:http://localhost/https%3A%2F%2Fexample.com%2Fposter.jpg')
      expect(video.getAttribute('src')).not.toContain('#t=')
      expect(video).toHaveAttribute('preload', 'metadata')
    })

    it('uses preload="auto" for locally cached videos without a poster and preload="metadata" for remote URLs', () => {
      useAttachmentUrlSpy.mockReturnValue({
        url: 'asset://localhost/media/cached-clip.mp4',
        isLoading: false,
        error: null,
        isDirectFallback: false,
      })
      const { unmount } = render(<VideoAttachment attachment={videoAttachment} />)
      expect(document.querySelector('video')).toHaveAttribute('preload', 'auto')
      unmount()

      useAttachmentUrlSpy.mockReturnValue({
        url: 'https://example.com/remote-clip.mp4',
        isLoading: false,
        error: null,
        isDirectFallback: true,
      })
      render(<VideoAttachment attachment={videoAttachment} />)
      expect(document.querySelector('video')).toHaveAttribute('preload', 'metadata')
    })

    it('should show loading state', () => {
      useAttachmentUrlSpy.mockReturnValue({
        url: null,
        isLoading: true,
        error: null,
      })

      render(<VideoAttachment attachment={videoAttachment} />)

      expect(document.querySelector('video')).not.toBeInTheDocument()
    })

    it('should show unavailable message when proxy fetch fails', () => {
      useAttachmentUrlSpy.mockReturnValue({
        url: null,
        isLoading: false,
        error: new Error('Failed to fetch'),
      })

      render(<VideoAttachment attachment={videoAttachment} />)

      expect(screen.getByText('chat.videoUnavailable')).toBeInTheDocument()
      expect(screen.getByLabelText('common.download')).toHaveAttribute('href', videoAttachment.url)
    })

    it('should show unavailable message when video fails to load (onError)', () => {
      render(<VideoAttachment attachment={videoAttachment} />)

      const video = document.querySelector('video')
      expect(video).not.toBeNull()
      fireEvent.error(video!)

      expect(screen.getByText('chat.videoUnavailable')).toBeInTheDocument()
    })

    describe('when the engine cannot decode the container', () => {
      const mkvAttachment: FileAttachment = {
        url: 'https://example.com/screencast.mkv',
        mediaType: 'video/x-matroska',
        name: 'screencast.mkv',
        size: 4096,
      }

      beforeEach(() => {
        resetMediaSupportCache()
        // A real engine: MP4 decodes, Matroska does not. jsdom answers '' for
        // everything, which the probe deliberately treats as no information.
        vi.spyOn(HTMLMediaElement.prototype, 'canPlayType').mockImplementation(
          (type: string) => (type === 'video/mp4' ? 'maybe' : '') as CanPlayTypeResult,
        )
      })

      afterEach(() => {
        vi.restoreAllMocks()
        resetMediaSupportCache()
      })

      it('should offer a download instead of claiming the file is gone', () => {
        render(<VideoAttachment attachment={mkvAttachment} />)

        const video = document.querySelector('video')
        expect(video).not.toBeNull()
        fireMediaError(video!, MEDIA_ERR_SRC_NOT_SUPPORTED)

        expect(screen.getByText('chat.videoFormatUnsupported')).toBeInTheDocument()
        expect(screen.queryByText('chat.videoUnavailable')).not.toBeInTheDocument()
        expect(screen.getByLabelText('common.download')).toHaveAttribute('href', mkvAttachment.url)
        expect(screen.getByText('screencast.mkv')).toBeInTheDocument()
      })

      it.each([[3, 'video/x-matroska'], [MEDIA_ERR_SRC_NOT_SUPPORTED, 'video/x-matroska'], [MEDIA_ERR_SRC_NOT_SUPPORTED, 'video/mp4']])('should cover both causes after a direct fallback (code %s, %s)', (code, mediaType) => {
        const attachment = { ...mkvAttachment, mediaType, url: `https://example.com/fallback-video-${code}-${mediaType}` }
        useAttachmentUrlSpy.mockReturnValue({
          url: attachment.url,
          isLoading: false,
          error: null,
          isDirectFallback: true,
        })

        render(<VideoAttachment attachment={attachment} />)
        fireMediaError(document.querySelector('video')!, code)

        expect(screen.getByText('chat.mediaUnavailableOrUnsupported')).toBeInTheDocument()
        expect(screen.queryByText('chat.videoFormatUnsupported')).not.toBeInTheDocument()
        expect(screen.queryByText('chat.videoUnavailable')).not.toBeInTheDocument()
        expect(screen.getByLabelText('common.download')).toHaveAttribute('href', attachment.url)
      })

      it('should still call an unsupported container unavailable when the fetch fails', () => {
        const error = new Error('Fetch failed: 404 Not Found')
        error.name = 'MediaRetrievalError'
        useAttachmentUrlSpy.mockReturnValue({
          url: null,
          isLoading: false,
          error,
          isDirectFallback: false,
        })

        render(<VideoAttachment attachment={mkvAttachment} />)

        expect(screen.getByText('chat.videoUnavailable')).toBeInTheDocument()
        expect(screen.queryByText('chat.videoFormatUnsupported')).not.toBeInTheDocument()
        expect(screen.queryByText('chat.mediaUnavailableOrUnsupported')).not.toBeInTheDocument()
      })

      it('should call a direct unsupported-format URL unavailable on a network error', () => {
        const missingAttachment = {
          ...mkvAttachment,
          url: 'https://example.com/missing-screencast.mkv',
        }
        render(<VideoAttachment attachment={missingAttachment} />)

        fireMediaError(document.querySelector('video')!, MEDIA_ERR_NETWORK)

        expect(screen.getByText('chat.videoUnavailable')).toBeInTheDocument()
        expect(screen.queryByText('chat.videoFormatUnsupported')).not.toBeInTheDocument()
      })

      it('should reserve the media shape so the row height does not shift', () => {
        // Own URL: the module-level failed-URL cache would otherwise skip the
        // <video> entirely on a second render of the same source.
        const { container } = render(
          <VideoAttachment
            attachment={{ ...mkvAttachment, url: 'https://example.com/sized.mkv', width: 1280, height: 720 }}
          />,
        )

        fireMediaError(container.querySelector('video')!, MEDIA_ERR_SRC_NOT_SUPPORTED)

        expect(container.querySelector('[style*="aspect-ratio"]')).toBeTruthy()
      })
    })

    it('should not render for non-video attachments', () => {
      const imageAttachment: FileAttachment = {
        url: 'https://example.com/image.jpg',
        mediaType: 'image/jpeg',
        name: 'image.jpg',
      }

      const { container } = render(<VideoAttachment attachment={imageAttachment} />)
      expect(container.firstChild).toBeNull()
    })

    it('should preserve Prosody-style file_share URL in fallback download link', () => {
      const prosodyVideoAttachment: FileAttachment = {
        url: 'https://upload.example.com:5281/file_share/019c54ed-91f2-7434-b717-6fdd8296c5b3/uuid=51B2BBEE-EAA7-4738-BEB6-F32AC33B16A2&code=001&library=1&type=3&mode=2&loc=true&cap=true.mov',
        mediaType: 'video/quicktime',
        name: 'uuid=51B2BBEE-EAA7-4738-BEB6-F32AC33B16A2&code=001&library=1&type=3&mode=2&loc=true&cap=true.mov',
      }

      useAttachmentUrlSpy.mockReturnValue({
        url: null,
        isLoading: false,
        error: new Error('Failed to fetch'),
      })

      render(<VideoAttachment attachment={prosodyVideoAttachment} />)

      expect(screen.getByLabelText('common.download')).toHaveAttribute('href', prosodyVideoAttachment.url)
    })
  })

  describe('AudioAttachment', () => {
    const audioAttachment: FileAttachment = {
      url: 'https://example.com/audio.mp3',
      mediaType: 'audio/mpeg',
      name: 'test-audio.mp3',
    }

    it('should render audio player when loaded successfully', () => {
      render(<AudioAttachment attachment={audioAttachment} />)

      const audio = document.querySelector('audio')
      expect(audio).toBeInTheDocument()
    })

    it('should show unavailable message when proxy fetch fails', () => {
      useAttachmentUrlSpy.mockReturnValue({
        url: null,
        isLoading: false,
        error: new Error('Failed to fetch'),
      })

      render(<AudioAttachment attachment={audioAttachment} />)

      expect(screen.getByText('chat.audioUnavailable')).toBeInTheDocument()
    })

    it('should show unavailable message when audio fails to load (onError)', () => {
      render(<AudioAttachment attachment={audioAttachment} />)

      const audio = document.querySelector('audio')
      expect(audio).not.toBeNull()
      fireEvent.error(audio!)

      expect(screen.getByText('chat.audioUnavailable')).toBeInTheDocument()
    })

    describe('when the engine cannot decode the container', () => {
      const wmaAttachment: FileAttachment = {
        url: 'https://example.com/voice-note.wma',
        mediaType: 'audio/x-ms-wma',
        name: 'voice-note.wma',
        size: 2048,
      }

      beforeEach(() => {
        resetMediaSupportCache()
        vi.spyOn(HTMLMediaElement.prototype, 'canPlayType').mockImplementation(
          (type: string) => (type === 'audio/mpeg' ? 'probably' : '') as CanPlayTypeResult,
        )
      })

      afterEach(() => {
        vi.restoreAllMocks()
        resetMediaSupportCache()
      })

      it('should offer a download instead of claiming the file is gone', () => {
        render(<AudioAttachment attachment={wmaAttachment} />)

        fireMediaError(document.querySelector('audio')!, MEDIA_ERR_SRC_NOT_SUPPORTED)

        expect(screen.getByText('chat.audioFormatUnsupported')).toBeInTheDocument()
        expect(screen.queryByText('chat.audioUnavailable')).not.toBeInTheDocument()
        expect(screen.getByLabelText('common.download')).toHaveAttribute('href', wmaAttachment.url)
        expect(screen.getByText('voice-note.wma')).toBeInTheDocument()
      })

      it.each([[3, 'audio/x-ms-wma'], [MEDIA_ERR_SRC_NOT_SUPPORTED, 'audio/x-ms-wma'], [MEDIA_ERR_SRC_NOT_SUPPORTED, 'audio/mpeg']])('should cover both causes after a direct fallback (code %s, %s)', (code, mediaType) => {
        const attachment = { ...wmaAttachment, mediaType, url: `https://example.com/fallback-audio-${code}-${mediaType}` }
        useAttachmentUrlSpy.mockReturnValue({
          url: attachment.url,
          isLoading: false,
          error: null,
          isDirectFallback: true,
        })

        render(<AudioAttachment attachment={attachment} />)
        fireMediaError(document.querySelector('audio')!, code)

        expect(screen.getByText('chat.mediaUnavailableOrUnsupported')).toBeInTheDocument()
        expect(screen.queryByText('chat.audioFormatUnsupported')).not.toBeInTheDocument()
        expect(screen.queryByText('chat.audioUnavailable')).not.toBeInTheDocument()
        expect(screen.getByLabelText('common.download')).toHaveAttribute('href', attachment.url)
      })

      it('should still call an unsupported container unavailable when the fetch fails', () => {
        const error = new Error('Fetch failed: 404 Not Found')
        error.name = 'MediaRetrievalError'
        useAttachmentUrlSpy.mockReturnValue({
          url: null,
          isLoading: false,
          error,
          isDirectFallback: false,
        })

        render(<AudioAttachment attachment={wmaAttachment} />)

        expect(screen.getByText('chat.audioUnavailable')).toBeInTheDocument()
        expect(screen.queryByText('chat.audioFormatUnsupported')).not.toBeInTheDocument()
        expect(screen.queryByText('chat.mediaUnavailableOrUnsupported')).not.toBeInTheDocument()
      })

      it('should call a direct unsupported-format URL unavailable on a network error', () => {
        const missingAttachment = {
          ...wmaAttachment,
          url: 'https://example.com/missing-voice-note.wma',
        }
        render(<AudioAttachment attachment={missingAttachment} />)

        fireMediaError(document.querySelector('audio')!, MEDIA_ERR_NETWORK)

        expect(screen.getByText('chat.audioUnavailable')).toBeInTheDocument()
        expect(screen.queryByText('chat.audioFormatUnsupported')).not.toBeInTheDocument()
      })
    })

    it('should not render for non-audio attachments', () => {
      const imageAttachment: FileAttachment = {
        url: 'https://example.com/image.jpg',
        mediaType: 'image/jpeg',
        name: 'image.jpg',
      }

      const { container } = render(<AudioAttachment attachment={imageAttachment} />)
      expect(container.firstChild).toBeNull()
    })

    it('should not render for audio with thumbnail (treated as voice message)', () => {
      const voiceMessage: FileAttachment = {
        url: 'https://example.com/voice.ogg',
        mediaType: 'audio/ogg',
        name: 'voice.ogg',
        thumbnail: {
          uri: 'https://example.com/waveform.png',
          mediaType: 'image/png',
          width: 200,
          height: 50,
        },
      }

      const { container } = render(<AudioAttachment attachment={voiceMessage} />)
      expect(container.firstChild).toBeNull()
    })
  })
})

// ── Deferral gating tests ────────────────────────────────────────────────────

const deferralImageAttachment = { url: 'https://x/a.jpg', name: 'a.jpg', mediaType: 'image/jpeg', size: 1234, width: 800, height: 600 }

describe('ImageAttachment deferral', () => {
  beforeEach(() => {
    useAttachmentUrlSpy.mockClear()
    __resetApprovedMediaUrlsForTest()
    // Deferral tests control return based on `enabled` arg in the mock factory above.
    // Override spy to return based on enabled flag.
    useAttachmentUrlSpy.mockImplementation((_url: string | undefined, _enc: unknown, enabled: boolean) => ({
      url: enabled ? 'blob:loaded' : null,
      isLoading: false,
      error: null,
    }))
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
  })

  it('defers (placeholder, no fetch) when autoLoad is false', () => {
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <ImageAttachment attachment={deferralImageAttachment} />
      </MediaAutoloadProvider>,
    )
    expect(screen.getByText('chat.loadImage')).toBeInTheDocument()
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
    expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith('https://x/a.jpg', undefined, false)
  })

  it('loads inline after the user taps', () => {
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <ImageAttachment attachment={deferralImageAttachment} />
      </MediaAutoloadProvider>,
    )
    fireEvent.click(screen.getByText('chat.loadImage'))
    expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith('https://x/a.jpg', undefined, true)
    expect(screen.getByRole('img')).toBeInTheDocument()
  })

  it('auto-loads when autoLoad is true (default, no provider)', () => {
    render(<ImageAttachment attachment={deferralImageAttachment} />)
    expect(screen.queryByText('chat.loadImage')).not.toBeInTheDocument()
    expect(screen.getByRole('img')).toBeInTheDocument()
  })
})

describe('ImageAttachment cached-while-deferred', () => {
  const attachment = { url: 'https://x/a.jpg', name: 'a.jpg', mediaType: 'image/jpeg', size: 1234, width: 800, height: 600 }

  beforeEach(() => {
    vi.clearAllMocks()
    __resetApprovedMediaUrlsForTest()
    // Deferred: the consent-gated fetch path returns nothing.
    useAttachmentUrlSpy.mockImplementation((_u: string | undefined, _e: unknown, enabled: boolean) => ({
      url: enabled ? 'blob:fetched' : null,
      isLoading: false,
      error: null,
    }))
  })

  it('renders the image from cache without entering the fetch path', () => {
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: 'blob:cached', isPeeking: false })
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <ImageAttachment attachment={attachment} />
      </MediaAutoloadProvider>,
    )
    const img = screen.getByRole('img')
    expect(img).toHaveAttribute('src', 'blob:cached')
    expect(screen.queryByText('chat.loadImage')).not.toBeInTheDocument()
    // Fetch path must be disabled while displaying from cache.
    expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith('https://x/a.jpg', undefined, false)
  })

  it('shows the placeholder on a cache miss', () => {
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <ImageAttachment attachment={attachment} />
      </MediaAutoloadProvider>,
    )
    expect(screen.getByText('chat.loadImage')).toBeInTheDocument()
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
  })

  it('shows neither image nor placeholder while peeking', () => {
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: true })
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <ImageAttachment attachment={attachment} />
      </MediaAutoloadProvider>,
    )
    expect(screen.queryByText('chat.loadImage')).not.toBeInTheDocument()
    expect(screen.queryByRole('img')).not.toBeInTheDocument()
  })

  it('peek is disabled (not called with enabled) once the user consents', () => {
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
    render(<ImageAttachment attachment={attachment} />) // no provider → autoLoad true
    expect(screen.getByRole('img')).toHaveAttribute('src', 'blob:fetched')
    // Peek must be disabled when the fetch path is active.
    expect(useCachedMediaUrlSpy).toHaveBeenLastCalledWith('https://x/a.jpg', undefined, false)
  })
})

describe('MessageAttachments own-message threading', () => {
  beforeEach(() => {
    __resetApprovedMediaUrlsForTest()
    useAttachmentUrlSpy.mockImplementation((_u: string | undefined, _e: unknown, enabled: boolean) => ({
      url: enabled ? 'blob:loaded' : null,
      isLoading: false,
      error: null,
    }))
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
  })

  it('loads an own-message image inline even when autoLoad is false', () => {
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <MessageAttachments attachment={deferralImageAttachment} isOwnMessage />
      </MediaAutoloadProvider>,
    )
    expect(screen.getByRole('img')).toBeInTheDocument()
    expect(screen.queryByText('chat.loadImage')).not.toBeInTheDocument()
  })

  it('defers a non-own image when autoLoad is false', () => {
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <MessageAttachments attachment={deferralImageAttachment} />
      </MediaAutoloadProvider>,
    )
    expect(screen.getByText('chat.loadImage')).toBeInTheDocument()
  })
})

// ── onMediaLoad notify gating ────────────────────────────────────────────────
//
// The scroll layer is poked (onLoad → onMediaLoad → handleMediaLoad) on EVERY
// image load, including re-mounts of cached images on conversation re-entry. When
// the image already has known dimensions, ImageAttachment reserves the exact
// aspect-ratio box BEFORE the image decodes, so the load shifts NOTHING — yet the
// scroll layer still ran a re-anchor pass, and that non-idempotent pass injected a
// small reading-position drift that compounded across re-opens (the reported
// "conversation drifts older every visit" bug). A load into an already-reserved box
// must NOT notify the scroll layer; only a genuinely-unsized image (whose decode
// can change the reserved box) should.
describe('ImageAttachment onMediaLoad notify gating', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    __resetApprovedMediaUrlsForTest()
    useAttachmentUrlSpy.mockReturnValue({
      url: 'blob:http://localhost/image123',
      isLoading: false,
      error: null,
    })
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
  })

  it('does NOT notify onLoad when XEP-0446 dimensions are known (box reserved, no shift)', () => {
    const onLoad = vi.fn()
    const sized: FileAttachment = {
      url: 'https://x/a.jpg', mediaType: 'image/jpeg', name: 'a.jpg', width: 800, height: 600,
    }
    render(<ImageAttachment attachment={sized} onLoad={onLoad} />)
    fireEvent.load(screen.getByRole('img'))
    expect(onLoad).not.toHaveBeenCalled()
  })

  it('notifies onLoad when dimensions are unknown (decode can shift the default box)', () => {
    const onLoad = vi.fn()
    const unsized: FileAttachment = {
      url: 'https://x/b.jpg', mediaType: 'image/jpeg', name: 'b.jpg',
    }
    render(<ImageAttachment attachment={unsized} onLoad={onLoad} />)
    fireEvent.load(screen.getByRole('img'))
    expect(onLoad).toHaveBeenCalledTimes(1)
  })

  it('treats thumbnail dimensions as known (also reserved, no shift)', () => {
    const onLoad = vi.fn()
    const thumbSized: FileAttachment = {
      url: 'https://x/c.jpg', mediaType: 'image/jpeg', name: 'c.jpg',
      thumbnail: { uri: 'https://x/c-thumb.jpg', mediaType: 'image/jpeg', width: 320, height: 240 },
    }
    render(<ImageAttachment attachment={thumbSized} onLoad={onLoad} />)
    fireEvent.load(screen.getByRole('img'))
    expect(onLoad).not.toHaveBeenCalled()
  })
})

// Video sits in an always-reserved, height-locked box (aspect-ratio container with the
// <video> absolutely positioned to fill it), so its metadata load can NEVER shift layout —
// it must not poke the scroll layer (which would run a spurious, drift-inducing re-anchor).
describe('VideoAttachment onMediaLoad notify gating', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    __resetApprovedMediaUrlsForTest()
    useAttachmentUrlSpy.mockReturnValue({
      url: 'blob:http://localhost/video123',
      isLoading: false,
      error: null,
    })
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
  })

  it('does NOT notify onLoad when video metadata loads (height-locked box never shifts)', () => {
    const onLoad = vi.fn()
    const video: FileAttachment = {
      url: 'https://x/v.mp4', mediaType: 'video/mp4', name: 'v.mp4', width: 1920, height: 1080,
    }
    render(<VideoAttachment attachment={video} onLoad={onLoad} />)
    const el = document.querySelector('video')
    expect(el).not.toBeNull()
    fireEvent.loadedMetadata(el!)
    expect(onLoad).not.toHaveBeenCalled()
  })
})

describe('FileAttachmentCard download', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    downloadAttachmentSpy.mockResolvedValue(undefined)
  })

  const encryption = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32), iv: new Uint8Array(12) }

  it('plaintext file → renders a link to the raw URL (in-browser preview preserved)', () => {
    const pdf: FileAttachment = {
      url: 'https://x/doc.pdf', mediaType: 'application/pdf', name: 'doc.pdf',
    }
    render(<FileAttachmentCard attachment={pdf} />)
    const link = screen.getByRole('link')
    expect(link).toHaveAttribute('href', 'https://x/doc.pdf')
    expect(downloadAttachmentSpy).not.toHaveBeenCalled()
  })

  it('encrypted file → clicking the card decrypts and downloads (no ciphertext link)', () => {
    const pdf: FileAttachment = {
      url: 'https://x/cipher.bin', mediaType: 'application/pdf', name: 'secret.pdf', encryption,
    }
    render(<FileAttachmentCard attachment={pdf} />)
    // Encrypted card is a button, not an anchor — never links to ciphertext.
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button'))
    expect(downloadAttachmentSpy).toHaveBeenCalledTimes(1)
    expect(downloadAttachmentSpy.mock.calls[0][0]).toMatchObject({
      url: 'https://x/cipher.bin', name: 'secret.pdf', encryption,
    })
  })

  it('encrypted → works for a non-PDF type too (type-agnostic)', () => {
    const zip: FileAttachment = {
      url: 'https://x/cipher.bin', mediaType: 'application/zip', name: 'bundle.zip', encryption,
    }
    render(<FileAttachmentCard attachment={zip} />)
    fireEvent.click(screen.getByRole('button'))
    expect(downloadAttachmentSpy).toHaveBeenCalledTimes(1)
  })
})

describe('encrypted media download controls', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    usePlatform('web')
    downloadAttachmentSpy.mockResolvedValue(undefined)
    useAttachmentUrlSpy.mockReturnValue({ url: 'blob:play', isLoading: false, error: null })
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
  })

  afterEach(() => {
    vi.restoreAllMocks()
    resetMediaSupportCache()
  })

  const encryption = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32), iv: new Uint8Array(12) }

  it('encrypted video info-bar download → button, decrypts (no ciphertext href)', () => {
    const video: FileAttachment = {
      url: 'https://x/cipher.bin', mediaType: 'video/mp4', name: 'clip.mp4', encryption,
    }
    render(<VideoAttachment attachment={video} />)
    const control = screen.getByLabelText('common.download')
    expect(control).not.toHaveAttribute('href')
    fireEvent.click(control)
    expect(downloadAttachmentSpy).toHaveBeenCalledTimes(1)
  })

  it('plaintext video info-bar download → still a link to the raw URL', () => {
    const video: FileAttachment = {
      url: 'https://x/clip.mp4', mediaType: 'video/mp4', name: 'clip.mp4',
    }
    render(<VideoAttachment attachment={video} />)
    expect(screen.getByLabelText('common.download')).toHaveAttribute('href', 'https://x/clip.mp4')
    expect(downloadAttachmentSpy).not.toHaveBeenCalled()
  })

  it('Tauri plaintext unsupported-media download → uses the native save path', () => {
    usePlatform('desktop')
    vi.spyOn(HTMLMediaElement.prototype, 'canPlayType').mockImplementation(
      (type: string) => (type === 'video/mp4' ? 'maybe' : '') as CanPlayTypeResult,
    )
    resetMediaSupportCache()
    const video: FileAttachment = {
      url: 'https://x/clip.mkv', mediaType: 'video/x-matroska', name: 'clip.mkv',
    }

    render(<VideoAttachment attachment={video} />)
    fireMediaError(document.querySelector('video')!, MEDIA_ERR_SRC_NOT_SUPPORTED)

    const control = screen.getByLabelText('common.download')
    expect(control).not.toHaveAttribute('href')
    fireEvent.click(control)
    expect(downloadAttachmentSpy).toHaveBeenCalledWith(
      video,
      { errorMessage: 'common.downloadFailed' },
    )
  })

  it('encrypted audio info-bar download → button, decrypts', () => {
    const audio: FileAttachment = {
      url: 'https://x/cipher.bin', mediaType: 'audio/mpeg', name: 'voice.mp3', encryption,
    }
    render(<AudioAttachment attachment={audio} />)
    fireEvent.click(screen.getByLabelText('common.download'))
    expect(downloadAttachmentSpy).toHaveBeenCalledTimes(1)
  })

  it('encrypted image error-fallback → button, decrypts (no ciphertext link)', () => {
    const image: FileAttachment = {
      url: 'https://x/cipher.bin', mediaType: 'image/jpeg', name: 'secret.jpg', encryption,
    }
    useAttachmentUrlSpy.mockReturnValue({ url: null, isLoading: false, error: new Error('Failed to fetch') })

    render(<ImageAttachment attachment={image} />)

    // Encrypted error-fallback is a button, not an anchor — never links to ciphertext.
    expect(screen.queryByRole('link')).not.toBeInTheDocument()
    const control = screen.getByRole('button')
    fireEvent.click(control)
    expect(downloadAttachmentSpy).toHaveBeenCalledTimes(1)
  })
})

describe('GIF inline playback and reduced-motion freezing', () => {
  const mainEnc = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32).fill(0xaa), iv: new Uint8Array(12).fill(0xbb) }
  const thumbEnc = { cipher: 'aes-256-gcm' as const, key: new Uint8Array(32).fill(0xcc), iv: new Uint8Array(12).fill(0xdd) }

  beforeEach(() => {
    vi.spyOn(document, 'hasFocus').mockReturnValue(true)
    vi.stubGlobal('IntersectionObserver', undefined)
    useSettingsStore.setState({ motionPreference: 'full' })
    clearStaticFrameCacheForTests()
    useAttachmentUrlSpy.mockReset()
    useAttachmentUrlSpy.mockImplementation((url: string | undefined) => ({
      url: url ?? null,
      isLoading: false,
      error: null,
      isDirectFallback: false,
    }))
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: null, isPeeking: false })
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
    useSettingsStore.setState({ motionPreference: 'system' })
  })

  it('unmounts the GIF and uses only a cached thumbnail on blur, then resumes on focus', () => {
    const gif: FileAttachment = {
      url: 'https://files.example/loop.gif',
      mediaType: 'image/gif',
      name: 'loop.gif',
      encryption: mainEnc,
      thumbnail: { uri: 'https://files.example/loop.jpg', mediaType: 'image/jpeg', width: 320, height: 240, encryption: thumbEnc },
    }
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: 'blob:static', isPeeking: false })
    const { container } = render(<ImageAttachment attachment={gif} />)
    expect(screen.getByRole('img')).toHaveAttribute('src', gif.url)
    vi.mocked(document.hasFocus).mockReturnValue(false)
    fireEvent.blur(window)
    expect(screen.getByRole('img')).toHaveAttribute('src', 'blob:static')
    expect(container.querySelector('[data-gif-paused-badge]')).toBeInTheDocument()
    expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith(gif.thumbnail!.uri, thumbEnc, false)
    expect(useCachedMediaUrlSpy).toHaveBeenLastCalledWith(gif.thumbnail!.uri, thumbEnc, true)
    vi.mocked(document.hasFocus).mockReturnValue(true)
    fireEvent.focus(window)
    expect(screen.getByRole('img')).toHaveAttribute('src', gif.url)
  })

  it('waits for intersection and stops thumbnail-less playback offscreen or while hidden', () => {
    let notify: IntersectionObserverCallback | undefined
    let target: Element | undefined
    const disconnect = vi.fn()
    vi.stubGlobal('IntersectionObserver', class {
      constructor(callback: IntersectionObserverCallback) { notify = callback }
      observe(element: Element) { target = element }
      unobserve() {}
      disconnect = disconnect
    })
    try {
      const visibility = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible')
      const gif: FileAttachment = { url: 'https://files.example/visible.gif', mediaType: 'image/gif' }
      const { unmount } = render(<ImageAttachment attachment={gif} />)
      const intersect = (isIntersecting: boolean, intersectionRatio = isIntersecting ? 1 : 0) => act(() => notify?.([{
        target, isIntersecting, intersectionRatio,
      } as IntersectionObserverEntry], {} as IntersectionObserver))
      expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith(gif.url, undefined, false)
      expect(screen.queryByRole('img')).toBeNull()
      intersect(true, 0)
      expect(screen.getByRole('img')).toHaveAttribute('src', gif.url)
      visibility.mockReturnValue('hidden')
      fireEvent(document, new Event('visibilitychange'))
      expect(screen.queryByRole('img')).toBeNull()
      expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith(gif.url, undefined, false)
      expect(useCachedMediaUrlSpy).toHaveBeenLastCalledWith(gif.url, undefined, false)
      intersect(false)
      visibility.mockReturnValue('visible')
      fireEvent(document, new Event('visibilitychange'))
      expect(screen.queryByRole('img')).toBeNull()
      intersect(true)
      expect(screen.getByRole('img')).toHaveAttribute('src', gif.url)
      unmount()
      expect(disconnect).toHaveBeenCalledOnce()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('animates GIFs by default using attachment.url (and main encryption) instead of the static JPEG thumbnail', () => {
    const gif: FileAttachment = {
      url: 'https://files.example/dance.gif',
      mediaType: 'image/gif',
      name: 'dance.gif',
      width: 320,
      height: 240,
      encryption: mainEnc,
      thumbnail: {
        uri: 'https://files.example/thumb_dance.jpg',
        mediaType: 'image/jpeg',
        width: 320,
        height: 240,
        encryption: thumbEnc,
      },
    }

    const { container } = render(<ImageAttachment attachment={gif} />)
    expect(useAttachmentUrlSpy).toHaveBeenCalledWith(gif.url, mainEnc, true)
    expect(container.querySelector('img')).toHaveAttribute('src', gif.url)
    expect(container.querySelector('[data-gif-paused-badge]')).toBeNull()
  })

  it('changes from the static thumbnail to the original GIF when full motion overrides the OS', () => {
    const matchMedia = window.matchMedia.bind(window)
    vi.stubGlobal('matchMedia', (query: string) => query === '(prefers-reduced-motion: reduce)'
      ? { matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() }
      : matchMedia(query))
    useSettingsStore.setState({ motionPreference: 'system' })
    const gif: FileAttachment = {
      url: 'https://files.example/motion-override.gif',
      mediaType: 'image/gif',
      thumbnail: { uri: 'https://files.example/motion-override.jpg', mediaType: 'image/jpeg', width: 320, height: 240 },
    }
    const { container } = render(<ImageAttachment attachment={gif} />)
    expect(screen.getByRole('img')).toHaveAttribute('src', gif.thumbnail!.uri)
    expect(container.querySelector('[data-gif-paused-badge]')).toBeInTheDocument()

    act(() => useSettingsStore.setState({ motionPreference: 'full' }))
    expect(screen.getByRole('img')).toHaveAttribute('src', gif.url)
    expect(container.querySelector('[data-gif-paused-badge]')).not.toBeInTheDocument()
  })

  it('switches GIFs to the static JPEG thumbnail (with thumbnail encryption) and shows GIF badge when reduced motion is enabled', () => {
    useSettingsStore.setState({ motionPreference: 'reduced' })
    const gif: FileAttachment = {
      url: 'https://files.example/dance.gif',
      mediaType: 'image/gif',
      name: 'dance.gif',
      width: 320,
      height: 240,
      encryption: mainEnc,
      thumbnail: {
        uri: 'https://files.example/thumb_dance.jpg',
        mediaType: 'image/jpeg',
        width: 320,
        height: 240,
        encryption: thumbEnc,
      },
    }

    const { container } = render(<ImageAttachment attachment={gif} />)
    expect(useAttachmentUrlSpy).toHaveBeenCalledWith(gif.thumbnail!.uri, thumbEnc, true)
    expect(container.querySelector('img')).toHaveAttribute('src', gif.thumbnail!.uri)
    expect(container.querySelector('[data-gif-paused-badge]')).toHaveTextContent('GIF')
  })

  it('allows an explicit GIF play without starting an automatic download from a cached thumbnail', () => {
    useSettingsStore.setState({ motionPreference: 'reduced' })
    imageLightboxSpy.mockClear()
    useCachedMediaUrlSpy.mockReturnValue({ cachedUrl: 'blob:cached-gif-thumbnail', isPeeking: false })
    const gif: FileAttachment = {
      url: 'https://files.example/manual-play.gif',
      mediaType: 'image/gif',
      encryption: mainEnc,
      thumbnail: { uri: 'https://files.example/manual-play.jpg', mediaType: 'image/jpeg', width: 320, height: 240, encryption: thumbEnc },
    }
    render(
      <MediaAutoloadProvider autoLoad={false}>
        <ImageAttachment attachment={gif} />
      </MediaAutoloadProvider>,
    )

    expect(screen.getByRole('img')).toHaveAttribute('src', 'blob:cached-gif-thumbnail')
    expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith(gif.thumbnail!.uri, thumbEnc, false)
    expect(imageLightboxSpy).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'chat.playGif' }))
    expect(imageLightboxSpy.mock.lastCall?.[0]).toMatchObject({
      src: gif.url,
      encryption: mainEnc,
      allowFetch: true,
    })
    expect(useAttachmentUrlSpy).toHaveBeenLastCalledWith(gif.thumbnail!.uri, thumbEnc, false)
  })

  it('freezes a thumbnail-less GIF to its first frame via staticImageFrame when reduced motion is enabled', async () => {
    useSettingsStore.setState({ motionPreference: 'reduced' })
    const gifBytes = new Uint8Array([0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 1, 0, 1, 0, 0, 0]).buffer
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      arrayBuffer: async () => gifBytes,
    } as Response)
    const origImage = globalThis.Image
    const getCtxSpy = vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
      drawImage: vi.fn(),
    } as unknown as CanvasRenderingContext2D)
    const toDataUrlSpy = vi.spyOn(HTMLCanvasElement.prototype, 'toDataURL').mockReturnValue('data:image/png;base64,FROZEN')
    class MockImage {
      naturalWidth = 64
      naturalHeight = 64
      onload: (() => void) | null = null
      onerror: (() => void) | null = null
      set src(_v: string) {
        queueMicrotask(() => { this.onload?.() })
      }
    }
    vi.stubGlobal('Image', MockImage)

    try {
      const gifNoThumb: FileAttachment = {
        url: 'https://files.example/raw.gif',
        mediaType: 'image/gif',
        name: 'raw.gif',
        width: 64,
        height: 64,
      }
      const { container } = render(<ImageAttachment attachment={gifNoThumb} />)
      // Holds loading spinner until frozen first frame is ready (no animated flash)
      expect(container.querySelector('img')).toBeNull()
      await vi.waitFor(() => {
        expect(container.querySelector('img')).toHaveAttribute('src', 'data:image/png;base64,FROZEN')
      })
      expect(container.querySelector('[data-gif-paused-badge]')).toHaveTextContent('GIF')
    } finally {
      vi.stubGlobal('Image', origImage)
      fetchSpy.mockRestore()
      getCtxSpy.mockRestore()
      toDataUrlSpy.mockRestore()
    }
  })

  it('still prefers thumbnail for non-GIF images even when full motion is enabled', () => {
    const jpg: FileAttachment = {
      url: 'https://files.example/photo.jpg',
      mediaType: 'image/jpeg',
      name: 'photo.jpg',
      width: 800,
      height: 600,
      thumbnail: {
        uri: 'https://files.example/thumb_photo.jpg',
        mediaType: 'image/jpeg',
        width: 320,
        height: 240,
      },
    }

    render(<ImageAttachment attachment={jpg} />)
    expect(useAttachmentUrlSpy).toHaveBeenCalledWith(jpg.thumbnail!.uri, undefined, true)
  })
})

describe('VideoAttachment responsive aspect-ratio sizing and no autoplay', () => {
  beforeEach(() => {
    useAttachmentUrlSpy.mockReset()
    useAttachmentUrlSpy.mockImplementation((url: string | undefined) => ({
      url: url ?? null,
      isLoading: false,
      error: null,
      isDirectFallback: false,
    }))
  })

  it('caps portrait 9:16 video height to 360px, narrows maxWidth to 240px, locks layout, and never sets autoPlay', () => {
    const portrait: FileAttachment = {
      url: 'https://files.example/reel.mp4',
      mediaType: 'video/mp4',
      name: 'reel.mp4',
      width: 1080,
      height: 1920,
    }

    const { container } = render(<VideoAttachment attachment={portrait} />)
    const outer = container.firstElementChild as HTMLElement
    expect(outer.style.maxWidth).toBe('240px')

    const video = container.querySelector('video')!
    expect(video).toBeTruthy()
    expect(video.autoplay).toBe(false)
    expect(video.hasAttribute('autoplay')).toBe(false)
    expect(video.parentElement!.style.maxHeight).toBe('360px')
    expect(video.parentElement!.style.contain).toBe('layout')
  })

  it('keeps landscape 16:9 video at 448px maxWidth and square 1:1 video at 360px maxWidth', () => {
    const landscape: FileAttachment = {
      url: 'https://files.example/wide.mp4',
      mediaType: 'video/mp4',
      name: 'wide.mp4',
      width: 1920,
      height: 1080,
    }
    const square: FileAttachment = {
      url: 'https://files.example/square.mp4',
      mediaType: 'video/mp4',
      name: 'square.mp4',
      width: 1080,
      height: 1080,
    }

    const wideRender = render(<VideoAttachment attachment={landscape} />)
    expect((wideRender.container.firstElementChild as HTMLElement).style.maxWidth).toBe('448px')
    expect(wideRender.container.querySelector('video')!.parentElement!.style.maxHeight).toBe('360px')

    const squareRender = render(<VideoAttachment attachment={square} />)
    expect((squareRender.container.firstElementChild as HTMLElement).style.maxWidth).toBe('360px')
    expect(squareRender.container.querySelector('video')!.parentElement!.style.maxHeight).toBe('360px')
  })

  it('maps tiny 32x32 image previews up to 120x120 and scales 1920x1080 images down to 384x216', () => {
    const tiny: FileAttachment = {
      url: 'https://files.example/icon.png',
      mediaType: 'image/png',
      name: 'icon.png',
      width: 32,
      height: 32,
    }
    const large: FileAttachment = {
      url: 'https://files.example/photo.jpg',
      mediaType: 'image/jpeg',
      name: 'photo.jpg',
      width: 1920,
      height: 1080,
    }

    const tinyRender = render(<ImageAttachment attachment={tiny} />)
    const tinyBtn = tinyRender.container.querySelector('button[data-context-image]') as HTMLElement
    expect(tinyBtn.style.width).toBe('120px')
    expect(tinyRender.container.querySelector('img')).toHaveAttribute('width', '120')
    expect(tinyRender.container.querySelector('img')).toHaveAttribute('height', '120')

    const largeRender = render(<ImageAttachment attachment={large} />)
    const largeBtn = largeRender.container.querySelector('button[data-context-image]') as HTMLElement
    expect(largeBtn.style.width).toBe('384px')
    expect(largeRender.container.querySelector('img')).toHaveAttribute('width', '384')
    expect(largeRender.container.querySelector('img')).toHaveAttribute('height', '216')
  })

  it.each([
    [1200, 400, 384, '80px'],
    [2000, 400, 512, '0px'],
    [821, 86, 640, '0px'],
    [4000, 100, 640, '0px'],
    [160, 20, 160, '0px'],
  ])('sizes wide %i × %i preview to %i px width with minHeight %s from loading through decode', (width, height, expectedWidth, expectedMinHeight) => {
    const attachment: FileAttachment = { url: 'https://x/wide.png', mediaType: 'image/png', width, height }
    useAttachmentUrlSpy.mockReturnValueOnce({ url: null, isLoading: true, error: null })
    const { container, rerender } = render(<ImageAttachment attachment={attachment} />)
    const placeholder = container.querySelector<HTMLElement>('[style*="aspect-ratio"]')!
    expect(placeholder.parentElement?.style.width).toBe(`${expectedWidth}px`)
    expect(placeholder.style.minHeight).toBe(expectedMinHeight)

    rerender(<ImageAttachment attachment={{ ...attachment }} />)
    const btn = container.querySelector('button[data-context-image]') as HTMLElement
    expect(btn.style.width).toBe(`${expectedWidth}px`)
    const box = btn.querySelector<HTMLElement>('[style*="aspect-ratio"]')!
    expect(box.style.minHeight).toBe(expectedMinHeight)
  })
})

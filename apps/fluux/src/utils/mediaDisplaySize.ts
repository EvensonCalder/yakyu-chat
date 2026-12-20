// @scope.file ui.media_display_size
// @hash sha256:cbda36d780d22421
// @implements spec.media_attachments sha256:9f279dacaf3b5697
// Pure aspect-ratio-preserving min/max display box mapper shared by ImageAttachment,
// VideoAttachment, and their deferred/loading/error placeholders so tiny media scales up
// cleanly to a readable minimum and oversized or extreme-ratio media stays bounded.

export interface MediaDisplayBounds {
  minWidth: number
  maxWidth: number
  minHeight: number
  maxHeight: number
  defaultAspectRatio: number
  /**
   * Optional upper bound on width for wide images/screenshots (`aspectRatio > 3`).
   * Expands smoothly from `maxWidth` at 3:1 up to `wideMaxWidth` at 7:1, capped at
   * the source pixel width so narrow strips do not upscale or shrink on decode.
   */
  wideMaxWidth?: number
  /** Optional relaxed minimum height for wide screenshots so thin banners keep their natural height. */
  wideMinHeight?: number
}

export const IMAGE_DISPLAY_BOUNDS: MediaDisplayBounds = {
  minWidth: 120,
  maxWidth: 384,
  minHeight: 80,
  maxHeight: 300,
  defaultAspectRatio: 4 / 3,
  wideMaxWidth: 640,
  wideMinHeight: 0,
}

export const VIDEO_DISPLAY_BOUNDS: MediaDisplayBounds = {
  minWidth: 240,
  maxWidth: 448,
  minHeight: 160,
  maxHeight: 360,
  defaultAspectRatio: 16 / 9,
}

export interface MediaDisplayBox {
  /** Intrinsic or fallback aspect ratio (`width / height`). */
  aspectRatio: number
  /** True when positive intrinsic dimensions were supplied. */
  hasKnownDimensions: boolean
  /** Mapped target box width in px, guaranteed within `[minWidth, effectiveMaxWidth]`. */
  widthPx: number
  /** Mapped target box height in px, guaranteed within `[minHeightPx, maxHeight]`. */
  heightPx: number
  /** Effective minimum height CSS floor in px (relaxed for wide screenshots). */
  minHeightPx: number
  /** True when wide-screenshot expansion (`aspectRatio > 3` with `wideMaxWidth`) applied. */
  isWide: boolean
  /** True when clamping an extreme aspect ratio required letterboxing/pillarboxing to satisfy min bounds. */
  isExtremeAspect: boolean
}

/**
 * Maps intrinsic media dimensions into `[minWidth..maxWidth] x [minHeight..maxHeight]`:
 * 1. Wide screenshots (`aspectRatio > 3` when `bounds.wideMaxWidth` is set) expand
 *    smoothly up to `wideMaxWidth` (capped at source width) with `wideMinHeight` so
 *    wide text captures stay readable without shrinking small strips on decode.
 * 2. Oversized media scales down uniformly to fit inside `effectiveMaxWidth x maxHeight`.
 * 3. Undersized media scales up uniformly to reach at least `minWidth` and `effectiveMinHeight`
 *    without exceeding `effectiveMaxWidth x maxHeight`.
 * 4. Extreme aspect ratios (e.g. 1:20 tall strips) clamp the box to the minimum edge so
 *    the hit target stays readable and clickable while `object-contain` preserves the true
 *    aspect ratio without distortion.
 */
export function computeMediaDisplayBox(
  dims: { width?: number | null; height?: number | null },
  bounds: MediaDisplayBounds,
): MediaDisplayBox {
  const rawW = dims.width
  const rawH = dims.height
  const hasKnownDimensions =
    typeof rawW === 'number' && Number.isFinite(rawW) && rawW > 0 &&
    typeof rawH === 'number' && Number.isFinite(rawH) && rawH > 0

  if (!hasKnownDimensions) {
    const aspectRatio = bounds.defaultAspectRatio
    const fitW = Math.min(bounds.maxWidth, bounds.maxHeight * aspectRatio)
    const fitH = fitW / aspectRatio
    return {
      aspectRatio,
      hasKnownDimensions: false,
      widthPx: Math.round(Math.min(bounds.maxWidth, Math.max(bounds.minWidth, fitW))),
      heightPx: Math.round(Math.min(bounds.maxHeight, Math.max(bounds.minHeight, fitH))),
      minHeightPx: bounds.minHeight,
      isWide: false,
      isExtremeAspect: false,
    }
  }

  const aspectRatio = rawW / rawH
  const isWide = bounds.wideMaxWidth !== undefined && aspectRatio > 3
  const effectiveMaxWidth = isWide
    ? Math.min(rawW, bounds.wideMaxWidth!, Math.round(bounds.maxWidth + (aspectRatio - 3) * 64))
    : bounds.maxWidth
  const effectiveMinWidth = isWide ? Math.min(bounds.minWidth, effectiveMaxWidth) : bounds.minWidth
  const effectiveMinHeight = isWide && bounds.wideMinHeight !== undefined
    ? bounds.wideMinHeight
    : bounds.minHeight

  let rw = rawW
  let rh = rawH

  // 1. Scale down oversized media proportionally.
  if (rw > effectiveMaxWidth || rh > bounds.maxHeight) {
    const downScale = Math.min(effectiveMaxWidth / rw, bounds.maxHeight / rh)
    rw *= downScale
    rh *= downScale
  }

  // 2. Scale up undersized media proportionally (up to max bounds).
  if (rw < effectiveMinWidth || rh < effectiveMinHeight) {
    const upNeeded = Math.max(effectiveMinWidth / rw, effectiveMinHeight / rh)
    const upCap = Math.min(effectiveMaxWidth / rw, bounds.maxHeight / rh)
    const upScale = Math.min(upNeeded, upCap)
    if (upScale > 1) {
      rw *= upScale
      rh *= upScale
    }
  }

  // 3. Clamp container box to [min, max] for extreme aspect ratios.
  const widthPx = Math.round(Math.min(effectiveMaxWidth, Math.max(effectiveMinWidth, rw)))
  const heightPx = Math.round(Math.min(bounds.maxHeight, Math.max(effectiveMinHeight, rh)))
  const isExtremeAspect = Math.abs(widthPx - rw) > 1 || Math.abs(heightPx - rh) > 1

  return {
    aspectRatio,
    hasKnownDimensions: true,
    widthPx,
    heightPx,
    minHeightPx: effectiveMinHeight,
    isWide,
    isExtremeAspect,
  }
}

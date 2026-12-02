// @scope.file ui.media_display_size
// @hash sha256:cf2d4d283f716f4d
// @implements spec.media_attachments sha256:664e9d761a017e9d
// Pure aspect-ratio-preserving min/max display box mapper shared by ImageAttachment,
// VideoAttachment, and their deferred/loading/error placeholders so tiny media scales up
// cleanly to a readable minimum and oversized or extreme-ratio media stays bounded.

export interface MediaDisplayBounds {
  minWidth: number
  maxWidth: number
  minHeight: number
  maxHeight: number
  defaultAspectRatio: number
}

export const IMAGE_DISPLAY_BOUNDS: MediaDisplayBounds = {
  minWidth: 120,
  maxWidth: 384,
  minHeight: 80,
  maxHeight: 300,
  defaultAspectRatio: 4 / 3,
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
  /** Mapped target box width in px, guaranteed within `[minWidth, maxWidth]`. */
  widthPx: number
  /** Mapped target box height in px, guaranteed within `[minHeight, maxHeight]`. */
  heightPx: number
  /** True when clamping an extreme aspect ratio required letterboxing/pillarboxing to satisfy min bounds. */
  isExtremeAspect: boolean
}

/**
 * Maps intrinsic media dimensions into `[minWidth..maxWidth] x [minHeight..maxHeight]`:
 * 1. Oversized media scales down uniformly to fit inside `maxWidth x maxHeight`.
 * 2. Undersized media scales up uniformly to reach at least `minWidth` and `minHeight`
 *    without exceeding `maxWidth x maxHeight`.
 * 3. Extreme aspect ratios (e.g. 20:1 banners or 1:20 tall strips) clamp the box to
 *    the minimum edge so the hit target stays readable and clickable while `object-contain`
 *    preserves the true aspect ratio without distortion.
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
      isExtremeAspect: false,
    }
  }

  const aspectRatio = rawW / rawH
  let rw = rawW
  let rh = rawH

  // 1. Scale down oversized media proportionally.
  if (rw > bounds.maxWidth || rh > bounds.maxHeight) {
    const downScale = Math.min(bounds.maxWidth / rw, bounds.maxHeight / rh)
    rw *= downScale
    rh *= downScale
  }

  // 2. Scale up undersized media proportionally (up to max bounds).
  if (rw < bounds.minWidth || rh < bounds.minHeight) {
    const upNeeded = Math.max(bounds.minWidth / rw, bounds.minHeight / rh)
    const upCap = Math.min(bounds.maxWidth / rw, bounds.maxHeight / rh)
    const upScale = Math.min(upNeeded, upCap)
    if (upScale > 1) {
      rw *= upScale
      rh *= upScale
    }
  }

  // 3. Clamp container box to [min, max] for extreme aspect ratios.
  const widthPx = Math.round(Math.min(bounds.maxWidth, Math.max(bounds.minWidth, rw)))
  const heightPx = Math.round(Math.min(bounds.maxHeight, Math.max(bounds.minHeight, rh)))
  const isExtremeAspect = Math.abs(widthPx - rw) > 1 || Math.abs(heightPx - rh) > 1

  return {
    aspectRatio,
    hasKnownDimensions: true,
    widthPx,
    heightPx,
    isExtremeAspect,
  }
}

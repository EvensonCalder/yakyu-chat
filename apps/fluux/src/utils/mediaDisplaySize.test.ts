import { describe, it, expect } from 'vitest'
import {
  computeMediaDisplayBox,
  IMAGE_DISPLAY_BOUNDS,
  VIDEO_DISPLAY_BOUNDS,
} from './mediaDisplaySize'

describe('computeMediaDisplayBox', () => {
  describe('images (120..384 x 80..300)', () => {
    it('scales tiny square images up to the minimum readable size while preserving 1:1', () => {
      const box = computeMediaDisplayBox({ width: 32, height: 32 }, IMAGE_DISPLAY_BOUNDS)
      expect(box.widthPx).toBe(120)
      expect(box.heightPx).toBe(120)
      expect(box.isExtremeAspect).toBe(false)
    })

    it('scales tiny landscape and portrait images up until both dimensions meet minimums', () => {
      const wide = computeMediaDisplayBox({ width: 80, height: 40 }, IMAGE_DISPLAY_BOUNDS)
      expect(wide.widthPx).toBe(160)
      expect(wide.heightPx).toBe(80)
      expect(wide.isExtremeAspect).toBe(false)

      const tall = computeMediaDisplayBox({ width: 40, height: 80 }, IMAGE_DISPLAY_BOUNDS)
      expect(tall.widthPx).toBe(120)
      expect(tall.heightPx).toBe(240)
      expect(tall.isExtremeAspect).toBe(false)
    })

    it('keeps medium images at their native size without unnecessary upscaling', () => {
      const box = computeMediaDisplayBox({ width: 200, height: 180 }, IMAGE_DISPLAY_BOUNDS)
      expect(box.widthPx).toBe(200)
      expect(box.heightPx).toBe(180)
      expect(box.isExtremeAspect).toBe(false)
    })

    it('scales oversized landscape and portrait photos down to max bounds preserving ratio', () => {
      const hd = computeMediaDisplayBox({ width: 1920, height: 1080 }, IMAGE_DISPLAY_BOUNDS)
      expect(hd.widthPx).toBe(384)
      expect(hd.heightPx).toBe(216)
      expect(hd.isExtremeAspect).toBe(false)

      const portrait = computeMediaDisplayBox({ width: 900, height: 1200 }, IMAGE_DISPLAY_BOUNDS)
      expect(portrait.widthPx).toBe(225)
      expect(portrait.heightPx).toBe(300)
      expect(portrait.isExtremeAspect).toBe(false)
    })

    it('expands wide screenshots up to 640px capped at source width with relaxed minHeight, and clamps ultra-tall strips', () => {
      expect(computeMediaDisplayBox({ width: 1200, height: 400 }, IMAGE_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 384,
        heightPx: 128,
        minHeightPx: 80,
        isWide: false,
        isExtremeAspect: false,
      })
      expect(computeMediaDisplayBox({ width: 2000, height: 400 }, IMAGE_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 512,
        heightPx: 102,
        minHeightPx: 0,
        isWide: true,
        isExtremeAspect: false,
      })
      expect(computeMediaDisplayBox({ width: 821, height: 86 }, IMAGE_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 640,
        heightPx: 67,
        minHeightPx: 0,
        isWide: true,
        isExtremeAspect: false,
      })
      expect(computeMediaDisplayBox({ width: 4000, height: 100 }, IMAGE_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 640,
        heightPx: 16,
        minHeightPx: 0,
        isWide: true,
        isExtremeAspect: false,
      })
      expect(computeMediaDisplayBox({ width: 160, height: 20 }, IMAGE_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 160,
        heightPx: 20,
        minHeightPx: 0,
        isWide: true,
        isExtremeAspect: false,
      })

      const strip = computeMediaDisplayBox({ width: 100, height: 2000 }, IMAGE_DISPLAY_BOUNDS)
      expect(strip.widthPx).toBe(120)
      expect(strip.heightPx).toBe(300)
      expect(strip.isExtremeAspect).toBe(true)
    })

    it('falls back to 4:3 bounded box when dimensions are missing or invalid', () => {
      const box = computeMediaDisplayBox({}, IMAGE_DISPLAY_BOUNDS)
      expect(box.hasKnownDimensions).toBe(false)
      expect(box.widthPx).toBe(384)
      expect(box.heightPx).toBe(288)
    })
  })

  describe('videos (240..448 x 160..360)', () => {
    it('maps landscape, square, portrait, and tiny videos cleanly', () => {
      expect(computeMediaDisplayBox({ width: 1920, height: 1080 }, VIDEO_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 448,
        heightPx: 252,
        isExtremeAspect: false,
      })
      expect(computeMediaDisplayBox({ width: 1080, height: 1080 }, VIDEO_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 360,
        heightPx: 360,
        isExtremeAspect: false,
      })
      expect(computeMediaDisplayBox({ width: 1080, height: 1920 }, VIDEO_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 240,
        heightPx: 360,
        isExtremeAspect: true,
      })
      expect(computeMediaDisplayBox({ width: 120, height: 80 }, VIDEO_DISPLAY_BOUNDS)).toMatchObject({
        widthPx: 240,
        heightPx: 160,
        isExtremeAspect: false,
      })
    })
  })
})

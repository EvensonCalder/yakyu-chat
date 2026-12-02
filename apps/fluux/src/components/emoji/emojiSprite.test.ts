import { afterEach, expect, it, vi } from 'vitest'

afterEach(() => {
  vi.unstubAllGlobals()
})

it('keeps successful atlas pages usable when another page fails to decode', async () => {
  const OriginalImage = Image
  const decode = vi.fn()
    .mockRejectedValueOnce(new Error('image unavailable'))
    .mockResolvedValueOnce(undefined)
  vi.stubGlobal('Image', class extends OriginalImage {
    override decode() { return decode() }
  })
  const { isEmojiSpritePageReady, loadEmojiSpritePage } = await import('./emojiSprite')
  const failed = loadEmojiSpritePage(0)
  const loaded = loadEmojiSpritePage(1)

  expect(loadEmojiSpritePage(0)).toBe(failed)
  await expect(failed).resolves.toBe(false)
  await expect(loaded).resolves.toBe(true)
  expect(isEmojiSpritePageReady(0)).toBe(false)
  expect(isEmojiSpritePageReady(1)).toBe(true)
  expect(decode).toHaveBeenCalledTimes(2)
})

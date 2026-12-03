# Emoji artwork

Graphics by Twitter, Inc. and the Twemoji contributors from [Twemoji v17.0.2](https://github.com/jdecked/twemoji/tree/v17.0.2), licensed under [CC BY 4.0](LICENSE-GRAPHICS).

The original PNGs were resized, packed into fixed-cell atlases, and encoded as WebP. The tiles cover the application's compact emoji dataset and its skin-tone variants. To regenerate, extract the pinned Twemoji source and run `python3 scripts/build-emoji-atlas.py <extracted-directory>` with Pillow installed. The app bundles the atlas locally.

The picker and shortcode autocomplete include additions through Emoji 17.0. To regenerate the additions catalog as well, pass `--unicode-data <emoji-test.txt>` using the [Emoji 17.0 test data](https://unicode.org/Public/17.0.0/emoji/emoji-test.txt), provided under the [Unicode License](https://www.unicode.org/license.txt). Mixed-tone sequences are included in the atlas and font for rendering pasted and received text.

`YakyuEmoji.woff2` uses the same source artwork for ordinary app text and text fields. Regenerate it after the atlas with `python3 scripts/build-emoji-font.py <extracted-directory>` and Pillow, FontTools, and Brotli installed.

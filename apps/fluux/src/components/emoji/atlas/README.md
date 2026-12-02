# Emoji artwork

Graphics by Twitter, Inc. and the Twemoji contributors from [Twemoji v17.0.2](https://github.com/jdecked/twemoji/tree/v17.0.2), licensed under [CC BY 4.0](LICENSE-GRAPHICS).

The original PNGs were resized, packed into fixed-cell atlases, and encoded as WebP. The tiles cover the application's compact emoji dataset and its skin-tone variants. To regenerate, extract the pinned Twemoji source and run `python3 scripts/build-emoji-atlas.py <extracted-directory>` with Pillow installed. The app bundles the atlas locally.

`YakyuEmoji.woff2` uses the same source artwork for ordinary app text and text fields. Regenerate it after the atlas with `python3 scripts/build-emoji-font.py <extracted-directory>` and Pillow, FontTools, and Brotli installed.

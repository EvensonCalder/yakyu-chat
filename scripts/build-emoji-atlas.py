#!/usr/bin/env python3
import argparse
import json
import re
from pathlib import Path

from PIL import Image


TILE = 48
COLUMNS = 32
ROWS = 32
PAGE_SIZE = COLUMNS * ROWS


def codepoints(glyph):
    return "-".join(f"{ord(char):x}" for char in glyph)


def main():
    parser = argparse.ArgumentParser(description="Generate the bundled emoji atlas.")
    parser.add_argument("twemoji", type=Path, help="Extracted Twemoji v17.0.2 source")
    args = parser.parse_args()
    emoji_dir = Path(__file__).resolve().parents[1] / "apps/fluux/src/components/emoji"
    data = (emoji_dir / "emojiData.ts").read_text()
    encoded = re.search(r'JSON\.parse\(("(?:[^"\\]|\\.)*")\)', data).group(1)
    dataset = json.loads(json.loads(encoded))
    assets = args.twemoji / "assets/72x72"
    artwork = {}
    glyph_indices = {}
    missing = []
    for _, skins, *_ in dataset["emojis"].values():
        for glyph in skins:
            if glyph in glyph_indices:
                continue
            filenames = [codepoints(glyph), codepoints(glyph.replace("\ufe0f", ""))]
            source = next((assets / f"{name}.png" for name in filenames if (assets / f"{name}.png").is_file()), None)
            if source is None:
                missing.append(repr(glyph))
                continue
            glyph_indices[glyph] = artwork.setdefault(source, len(artwork))
    if missing:
        raise SystemExit(f"Missing artwork for {len(missing)} glyphs: {', '.join(missing)}")

    output = emoji_dir / "atlas"
    output.mkdir(exist_ok=True)
    tiles = list(artwork.items())
    for page_start in range(0, len(artwork), PAGE_SIZE):
        atlas = Image.new("RGBA", (COLUMNS * TILE, ROWS * TILE))
        for source, index in tiles[page_start:page_start + PAGE_SIZE]:
            with Image.open(source) as image:
                glyph = image.convert("RGBA").resize((TILE, TILE), Image.Resampling.LANCZOS)
            atlas.paste(glyph, ((index % COLUMNS) * TILE, ((index - page_start) // COLUMNS) * TILE))
        atlas.save(output / f"page-{page_start // PAGE_SIZE}.webp", quality=88, alpha_quality=100, method=6)
    (output / "glyphs.json").write_text(json.dumps({
        "columns": COLUMNS,
        "rows": ROWS,
        "indices": glyph_indices,
    }, ensure_ascii=False, separators=(",", ":")) + "\n")
    print(f"{len(glyph_indices)} glyphs, {len(artwork)} tiles, {(len(artwork) + PAGE_SIZE - 1) // PAGE_SIZE} pages")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# @scope.file scripts.build_emoji_atlas
# @hash sha256:456d78f726390ae1
# @implements spec.chat_emoji_artwork sha256:283df51883e2099c
# Extend the compact catalog from pinned Unicode release data and compile the same Twemoji artwork for every supported sequence. Keep earlier tile indices stable.
import argparse
import json
import re
from pathlib import Path

from PIL import Image


TILE = 48
COLUMNS = 32
ROWS = 32
PAGE_SIZE = COLUMNS * ROWS
NEW_EMOJI = re.compile(r"^([A-F0-9 ]+)\s*; fully-qualified\s*# \S+ E(?:15\.1|16\.0|17\.0) (.+)$")
SKIN_TONES = re.compile(r"[\U0001F3FB-\U0001F3FF]")
GROUPS = {
    "Smileys & Emotion": "people",
    "People & Body": "people",
    "Animals & Nature": "nature",
    "Food & Drink": "foods",
    "Travel & Places": "places",
    "Activities": "activity",
    "Objects": "objects",
    "Symbols": "symbols",
    "Flags": "flags",
}


def codepoints(glyph):
    return "-".join(f"{ord(char):x}" for char in glyph)


def build_additions(unicode_data):
    text = unicode_data.read_text(encoding="utf-8")
    if "# Version: 17.0\n" not in text:
        raise ValueError("Expected emoji-test.txt from Unicode Emoji 17.0")
    emojis = {}
    base_ids = {}
    toned = []
    other_glyphs = []
    category = None
    for line in text.splitlines():
        if line.startswith("# group: "):
            category = GROUPS.get(line.removeprefix("# group: "))
        match = NEW_EMOJI.match(line)
        if not match:
            continue
        points, name = match.groups()
        if category is None:
            raise ValueError(f"Unmapped emoji category for {name}")
        glyph = "".join(chr(int(point, 16)) for point in points.split())
        tones = SKIN_TONES.findall(glyph)
        if tones:
            toned.append((glyph, tones))
            continue
        shortcode = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
        emojis[shortcode] = {"category": category, "name": name, "skins": [glyph]}
        base_ids[glyph.replace("\ufe0f", "")] = shortcode

    for glyph, tones in toned:
        base = SKIN_TONES.sub("", glyph).replace("\ufe0f", "")
        if base in base_ids and len(set(tones)) == 1:
            emojis[base_ids[base]]["skins"].append(glyph)
        else:
            other_glyphs.append(glyph)
    return {"emojis": emojis, "otherGlyphs": other_glyphs}


def main():
    parser = argparse.ArgumentParser(description="Generate the bundled emoji atlas.")
    parser.add_argument("twemoji", type=Path, help="Extracted Twemoji v17.0.2 source")
    parser.add_argument("--unicode-data", type=Path, help="Refresh additions from Unicode Emoji 17.0 emoji-test.txt")
    args = parser.parse_args()
    emoji_dir = Path(__file__).resolve().parents[1] / "apps/fluux/src/components/emoji"
    data = (emoji_dir / "emojiData.ts").read_text()
    encoded = re.search(r'JSON\.parse\(("(?:[^"\\]|\\.)*")\)', data).group(1)
    dataset = json.loads(json.loads(encoded))
    output = emoji_dir / "atlas"
    output.mkdir(exist_ok=True)
    additions_file = output / "standard-emoji-additions.json"
    additions = build_additions(args.unicode_data) if args.unicode_data else json.loads(additions_file.read_text())
    if dataset["emojis"].keys() & additions["emojis"].keys():
        raise ValueError("Emoji additions would replace entries in the compact dataset")
    assets = args.twemoji / "assets/72x72"
    artwork = {}
    glyph_indices = {}
    missing = []
    base_glyphs = [glyph for _, skins, *_ in dataset["emojis"].values() for glyph in skins]
    added_glyphs = [glyph for entry in additions["emojis"].values() for glyph in entry["skins"]]
    added_glyphs.extend(additions["otherGlyphs"])
    for glyph in dict.fromkeys(base_glyphs + added_glyphs):
        filenames = [codepoints(glyph), codepoints(glyph.replace("\ufe0f", ""))]
        source = next((assets / f"{name}.png" for name in filenames if (assets / f"{name}.png").is_file()), None)
        if source is None:
            missing.append(repr(glyph))
            continue
        glyph_indices[glyph] = artwork.setdefault(source, len(artwork))
    if missing:
        raise SystemExit(f"Missing artwork for {len(missing)} glyphs: {', '.join(missing)}")

    if args.unicode_data:
        additions_file.write_text(json.dumps(additions, ensure_ascii=False, separators=(",", ":")) + "\n")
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

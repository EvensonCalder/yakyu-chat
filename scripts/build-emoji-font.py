#!/usr/bin/env python3
# @scope.file scripts.build_emoji_font
# @hash sha256:971593c8b4808dd7
# @implements spec.chat_emoji_artwork sha256:283df51883e2099c
# Compile the bundled artwork into a color text face. Keep Unicode shaping in the
# browser, include drawable components for unknown combinations, and share tiles
# across qualified and minimally qualified spellings.

import argparse
from io import BytesIO
import json
from pathlib import Path

from fontTools.feaLib.builder import addOpenTypeFeaturesFromString
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import newTable
from fontTools.ttLib.tables.BitmapGlyphMetrics import SmallGlyphMetrics
from fontTools.ttLib.tables.C_B_D_T_ import cbdt_bitmap_format_17
from fontTools.ttLib.tables.E_B_L_C_ import SbitLineMetrics, Strike as BitmapStrike, eblc_index_sub_table_1
from fontTools.ttLib.tables.sbixGlyph import Glyph
from fontTools.ttLib.tables.sbixStrike import Strike
from PIL import Image


SIZE = 32
DESCENT = 6
EM = 1000
EMOJI_SELECTOR = "\ufe0f"


def artwork_path(assets, glyph):
    codepoints = "-".join(f"{ord(char):x}" for char in glyph)
    return assets / f"{codepoints}.png"


def add_color_bitmaps(font, bitmaps):
    apple_strike = Strike(ppem=SIZE, resolution=72)
    for name, png in bitmaps.items():
        apple_strike.glyphs[name] = Glyph(
            glyphName=name, originOffsetY=-DESCENT, graphicType="png ", imageData=png,
        )
    sbix = newTable("sbix")
    sbix.strikes[SIZE] = apple_strike
    font["sbix"] = sbix

    metrics = SmallGlyphMetrics()
    metrics.width = metrics.height = metrics.Advance = SIZE
    metrics.BearingX = 0
    metrics.BearingY = SIZE - DESCENT
    strike = BitmapStrike()
    size = strike.bitmapSizeTable
    size.ppemX = size.ppemY = SIZE
    size.bitDepth = 32
    size.flags = 1
    size.colorRef = 0
    line = SbitLineMetrics()
    line.ascender, line.descender, line.widthMax = SIZE - DESCENT, -DESCENT, SIZE
    line.caretSlopeNumerator, line.caretSlopeDenominator, line.caretOffset = 1, 0, 0
    line.minOriginSB, line.minAdvanceSB = 0, 0
    line.maxBeforeBL, line.minAfterBL = SIZE - DESCENT, -DESCENT
    line.pad1 = line.pad2 = 0
    size.hori = size.vert = line
    index = eblc_index_sub_table_1(None, font)
    index.indexFormat = 1
    index.imageFormat = 17
    index.names = list(bitmaps)
    strike.indexSubTables = [index]
    cblc = newTable("CBLC")
    cblc.version = 3.0
    cblc.strikes = [strike]
    font["CBLC"] = cblc

    cbdt = newTable("CBDT")
    cbdt.version = 3.0
    images = {}
    for name, png in bitmaps.items():
        bitmap = cbdt_bitmap_format_17(None, font)
        bitmap.metrics = metrics
        bitmap.imageData = png
        images[name] = bitmap
    cbdt.strikeData = [images]
    font["CBDT"] = cbdt


def create_font(index, assets, output):
    sequences = {glyph: tile for glyph, tile in index.items()}
    for glyph, tile in index.items():
        sequences.setdefault(glyph.replace(EMOJI_SELECTOR, ""), tile)

    points = {ord(char) for glyph in sequences for char in glyph}
    names = {point: f"u{point:04X}" for point in sorted(points)}
    tile_glyphs = {tile: f"emoji{tile:04d}" for tile in index.values()}
    for glyph, tile in sequences.items():
        if len(glyph) == 1:
            tile_glyphs[tile] = names[ord(glyph)]

    color_glyphs = {}
    for glyph, tile in index.items():
        source = artwork_path(assets, glyph)
        if not source.is_file():
            source = artwork_path(assets, glyph.replace(EMOJI_SELECTOR, ""))
        color_glyphs[tile_glyphs[tile]] = source
    for point, name in names.items():
        source = artwork_path(assets, chr(point))
        if source.is_file():
            color_glyphs.setdefault(name, source)

    glyph_order = [".notdef", *(name for name in names.values() if name not in color_glyphs), *color_glyphs]
    builder = FontBuilder(EM, isTTF=True)
    builder.setupGlyphOrder(glyph_order)
    builder.setupCharacterMap(names)
    glyphs = {name: TTGlyphPen(None).glyph() for name in glyph_order}
    missing = TTGlyphPen(None)
    missing.moveTo((100, 0))
    missing.lineTo((400, 0))
    missing.lineTo((400, 500))
    missing.lineTo((100, 500))
    missing.closePath()
    glyphs[".notdef"] = missing.glyph()
    builder.setupGlyf(glyphs)
    builder.setupHorizontalMetrics({
        name: (EM if name in color_glyphs else 0, 0) for name in glyph_order
    })
    builder.setupHorizontalHeader(ascent=800, descent=-200)
    builder.setupNameTable({
        "familyName": "Yakyu Emoji",
        "styleName": "Regular",
        "uniqueFontIdentifier": "Yakyu Emoji Regular",
        "fullName": "Yakyu Emoji Regular",
        "psName": "YakyuEmoji",
    })
    builder.setupOS2(
        sTypoAscender=800, sTypoDescender=-200, sTypoLineGap=0,
        usWinAscent=800, usWinDescent=200,
    )
    builder.setupPost()
    builder.setupMaxp()

    rules = []
    for glyph, tile in sorted(sequences.items(), key=lambda item: -len(item[0])):
        if len(glyph) > 1:
            parts = " ".join(names[ord(char)] for char in glyph)
            rules.append(f"sub {parts} by {tile_glyphs[tile]};")
    addOpenTypeFeaturesFromString(builder.font, "feature ccmp {\n" + "\n".join(rules) + "\n} ccmp;")

    bitmaps = {}
    for name, source in color_glyphs.items():
        with Image.open(source) as image:
            tile = image.convert("RGBA").resize((SIZE, SIZE), Image.Resampling.LANCZOS)
        png = BytesIO()
        tile.quantize(colors=96, method=Image.Quantize.FASTOCTREE).save(png, format="PNG", optimize=True)
        bitmaps[name] = png.getvalue()
    add_color_bitmaps(builder.font, bitmaps)
    builder.font.flavor = "woff2"
    builder.font.recalcTimestamp = False
    builder.font["head"].created = builder.font["head"].modified = 2082844800
    builder.save(output)


def main():
    parser = argparse.ArgumentParser(description="Build the app's Twemoji color font.")
    parser.add_argument("twemoji", type=Path, help="Extracted Twemoji v17.0.2 source")
    args = parser.parse_args()
    atlas = Path(__file__).resolve().parents[1] / "apps/fluux/src/components/emoji/atlas"
    index = json.loads((atlas / "glyphs.json").read_text())["indices"]
    create_font(index, args.twemoji / "assets/72x72", atlas / "YakyuEmoji.woff2")


if __name__ == "__main__":
    main()

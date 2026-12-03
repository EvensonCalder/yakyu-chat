#!/usr/bin/env python3
# @scope.file scripts.build_bundled_emojis
# @hash sha256:f193aff17d86d131
# @ref default spec.bundled_chat_emoji sha256:85624fd5dd6d9876
# Build one transparent first-frame atlas and preserve the original animations for named pack entries.
import argparse
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
from zipfile import ZipFile

from PIL import Image, ImageOps


ENTRY = re.compile(r"emotion/(\d+)/\[([a-z]+_\d+)\]\.gif", re.IGNORECASE)
TILE = 40
COLUMNS = 20


def build(archive_path, app):
    atlas_dir = app / "src/components/emoji/bundled"
    animations_dir = app / "public/emoji/emotion-v1"
    atlas_dir.mkdir(parents=True, exist_ok=True)
    animations_dir.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive_path) as archive:
        entries = []
        names = set()
        for entry in archive.infolist():
            match = ENTRY.fullmatch(entry.filename)
            if entry.is_dir() or entry.filename == "emotion/1.gif":
                continue
            if not match or entry.file_size > 512 * 1024:
                raise ValueError(f"Unexpected pack entry: {PurePosixPath(entry.filename)}")
            group, name = match.groups()
            name = name.lower()
            if name in names:
                raise ValueError(f"Duplicate shortcode: {name}")
            names.add(name)
            entries.append((int(group), name, entry))
        if not 1 <= len(entries) <= 1000:
            raise ValueError("Unexpected number of emoji")

        entries.sort(key=lambda item: (item[0], re.sub(r"\d+", lambda match: match[0].zfill(8), item[1])))
        rows = (len(entries) + COLUMNS - 1) // COLUMNS
        atlas = Image.new("RGBA", (COLUMNS * TILE, rows * TILE))
        metadata = {}
        for index, (_, name, entry) in enumerate(entries):
            raw = archive.read(entry)
            with Image.open(BytesIO(raw), formats=["GIF"]) as image:
                if max(image.size) > 512:
                    raise ValueError(f"Emoji exceeds image bounds: {name}")
                poster = ImageOps.contain(image.convert("RGBA"), (TILE, TILE), Image.Resampling.LANCZOS)
                x = index % COLUMNS * TILE + (TILE - poster.width) // 2
                y = index // COLUMNS * TILE + (TILE - poster.height) // 2
                atlas.alpha_composite(poster, (x, y))
                animated = image.n_frames > 1
            if animated:
                (animations_dir / f"{name}.gif").write_bytes(raw)
            metadata[name] = animated

    atlas.save(atlas_dir / "emotion-poster.webp", quality=88, method=6)
    (atlas_dir / "index.json").write_text(
        json.dumps({"columns": COLUMNS, "rows": rows, "entries": metadata}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build the bundled emotion pack from emotion.zip.")
    parser.add_argument("archive", type=Path)
    build(parser.parse_args().archive, Path(__file__).resolve().parents[1] / "apps/fluux")

#!/usr/bin/env python3
# @scope.file scripts.build_bundled_emojis
# @hash sha256:7c0ea1ca8fe6ef68
# @ref default spec.bundled_chat_emoji sha256:85624fd5dd6d9876
# Build a framing-normalized poster atlas and square-normalized animated GIFs for bundled chat emojis.
import argparse
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
from zipfile import ZipFile

from PIL import Image


ENTRY = re.compile(r"emotion/(\d+)/\[([a-z]+_\d+)\]\.gif", re.IGNORECASE)
TILE = 48
MAX_GIF_SIZE = 64
MAX_GIF_COLORS = 128
COLUMNS = 20
ALPHA_THRESHOLD = 16
MARGIN_RATIO = 0.04


def alpha_bbox(image: Image.Image, threshold: int = ALPHA_THRESHOLD) -> tuple[int, int, int, int] | None:
    return image.getchannel("A").point(lambda v: 255 if v > threshold else 0).getbbox()


def padded_square_side(bbox: tuple[int, int, int, int], margin_ratio: float = MARGIN_RATIO) -> int:
    side = max(bbox[2] - bbox[0], bbox[3] - bbox[1])
    margin = max(1, round(side * margin_ratio))
    return side + 2 * margin


def normalize_square(
    image: Image.Image,
    bbox: tuple[int, int, int, int] | None,
    target_size: int,
    margin_ratio: float = MARGIN_RATIO,
) -> Image.Image:
    if bbox is None:
        bbox = (0, 0, image.width, image.height)
    crop = image.crop(bbox)
    bw, bh = crop.size
    canvas_side = padded_square_side(bbox, margin_ratio)
    canvas = Image.new("RGBA", (canvas_side, canvas_side), (0, 0, 0, 0))
    canvas.paste(crop, ((canvas_side - bw) // 2, (canvas_side - bh) // 2))
    if canvas_side != target_size:
        canvas = canvas.resize((target_size, target_size), Image.Resampling.LANCZOS)
    return canvas


def decode_gif(image: Image.Image) -> tuple[list[Image.Image], list[int], int]:
    loop = int(image.info.get("loop", 0))
    frames: list[Image.Image] = []
    durations: list[int] = []
    for index in range(image.n_frames):
        image.seek(index)
        durations.append(int(image.info.get("duration", 100)))
        frames.append(image.convert("RGBA"))
    return frames, durations, loop


def union_alpha_bbox(frames: list[Image.Image]) -> tuple[int, int, int, int]:
    width, height = frames[0].size
    x0, y0, x1, y1 = width, height, 0, 0
    for frame in frames:
        bbox = alpha_bbox(frame)
        if bbox is None:
            continue
        x0 = min(x0, bbox[0])
        y0 = min(y0, bbox[1])
        x1 = max(x1, bbox[2])
        y1 = max(y1, bbox[3])
    return (x0, y0, x1, y1) if x1 > x0 and y1 > y0 else (0, 0, width, height)


def frame_ink_count(frame: Image.Image) -> int:
    data = frame.get_flattened_data()
    w, h = frame.size
    corners = (
        frame.getpixel((0, 0)),
        frame.getpixel((w - 1, 0)),
        frame.getpixel((0, h - 1)),
        frame.getpixel((w - 1, h - 1)),
    )
    if any(px[3] <= ALPHA_THRESHOLD for px in corners):
        return sum(1 for _, _, _, a in data if a > ALPHA_THRESHOLD)
    bg_r, bg_g, bg_b, _ = corners[0]
    return sum(
        1
        for r, g, b, a in data
        if a > ALPHA_THRESHOLD and abs(r - bg_r) + abs(g - bg_g) + abs(b - bg_b) > 24
    )


def pick_poster_frame(frames: list[Image.Image]) -> Image.Image:
    if len(frames) <= 1:
        return frames[0]
    alpha_counts = [
        sum(1 for _, _, _, a in f.get_flattened_data() if a > ALPHA_THRESHOLD)
        for f in frames
    ]
    max_alpha = max(alpha_counts)
    ink_counts = [frame_ink_count(f) for f in frames]
    max_ink = max(ink_counts)
    median_ink = sorted(ink_counts)[len(ink_counts) // 2]
    f0_alpha_ok = max_alpha == 0 or alpha_counts[0] >= 0.25 * max_alpha
    f0_ink_ok = max_ink == 0 or ink_counts[0] >= 0.25 * median_ink
    if f0_alpha_ok and f0_ink_ok:
        return frames[0]
    target_ink = max(0.25 * max_ink, 0.75 * median_ink)
    for frame, alpha_cnt, ink_cnt in zip(frames, alpha_counts, ink_counts):
        if (max_alpha == 0 or alpha_cnt >= 0.25 * max_alpha) and ink_cnt >= target_ink:
            return frame
    best_index = max(range(len(frames)), key=lambda i: ink_counts[i])
    return frames[best_index]


def save_normalized_gif(
    source_frames: list[Image.Image],
    frames: list[Image.Image],
    durations: list[int],
    loop: int,
    output_path: Path,
) -> None:
    masks = [f.getchannel("A").point(lambda v: 255 if v < 128 else 0) for f in frames]
    any_trans = any(mask.getbbox() is not None for mask in masks)

    step = max(1, len(frames) // 16)
    orig_colors = len({
        (r, g, b)
        for sample in source_frames[::step]
        for r, g, b, a in sample.get_flattened_data()
        if a >= 128
    })
    max_colors = max(2, min(MAX_GIF_COLORS, orig_colors, 255 if any_trans else 256))

    # Build a shared palette from opaque pixels across evenly sampled frames.
    opaque_rgb: list[tuple[int, int, int]] = []
    for sample in frames[::step]:
        opaque_rgb.extend(
            (r, g, b) for r, g, b, a in sample.get_flattened_data() if a >= 128
        )
    if not opaque_rgb:
        opaque_rgb = [(255, 255, 255)]
    sample_img = Image.new("RGB", (len(opaque_rgb), 1))
    sample_img.putdata(opaque_rgb)
    palette_img = sample_img.quantize(
        colors=max_colors,
        method=Image.Quantize.MEDIANCUT,
        dither=Image.Dither.NONE,
    )

    quantized: list[Image.Image] = []
    for frame, mask in zip(frames, masks):
        q = frame.convert("RGB").quantize(
            palette=palette_img,
            dither=Image.Dither.NONE,
        )
        if any_trans:
            q.paste(255, mask)
        quantized.append(q)

    # Collapse consecutive identical frames while preserving total timing.
    encoded = [quantized[0]]
    encoded_masks = [masks[0].tobytes()]
    encoded_durations = [durations[0]]
    for index in range(1, len(quantized)):
        if quantized[index].tobytes() == encoded[-1].tobytes():
            encoded_durations[-1] += durations[index]
        else:
            encoded.append(quantized[index])
            encoded_masks.append(masks[index].tobytes())
            encoded_durations.append(durations[index])

    if len(encoded) == 1:
        single_kwargs: dict[str, object] = {"optimize": True}
        if any_trans:
            single_kwargs["transparency"] = 255
        encoded[0].save(output_path, **single_kwargs)
        return

    # Use disposal=2 whenever alpha changes across frames to prevent ghosting;
    # use scalar disposal=1 when every frame shares the exact same alpha mask.
    same_mask = all(mask == encoded_masks[0] for mask in encoded_masks[1:])
    save_kwargs: dict[str, object] = {
        "save_all": True,
        "append_images": encoded[1:],
        "duration": encoded_durations,
        "loop": loop,
        "disposal": 1 if same_mask else 2,
        "optimize": True,
    }
    if any_trans:
        save_kwargs["transparency"] = 255
    encoded[0].save(output_path, **save_kwargs)


def process_gif_image(
    image: Image.Image,
    gif_output_path: Path | None,
) -> tuple[Image.Image, bool]:
    frames, durations, loop = decode_gif(image)
    bbox = union_alpha_bbox(frames)
    animated = len(frames) > 1
    poster_source = pick_poster_frame(frames)
    poster = normalize_square(poster_source, bbox, TILE)
    if animated and gif_output_path is not None:
        target_size = min(MAX_GIF_SIZE, padded_square_side(bbox))
        normalized_frames = [normalize_square(frame, bbox, target_size) for frame in frames]
        save_normalized_gif(frames, normalized_frames, durations, loop, gif_output_path)
    return poster, animated


def build(archive_path: Path, app: Path) -> None:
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
                poster, animated = process_gif_image(image, animations_dir / f"{name}.gif")
            atlas.alpha_composite(poster, (index % COLUMNS * TILE, index // COLUMNS * TILE))
            metadata[name] = animated

    atlas.save(atlas_dir / "emotion-poster.webp", quality=84, method=6)
    (atlas_dir / "index.json").write_text(
        json.dumps({"columns": COLUMNS, "rows": rows, "entries": metadata}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def normalize_existing(app: Path) -> None:
    atlas_dir = app / "src/components/emoji/bundled"
    animations_dir = app / "public/emoji/emotion-v1"
    catalog = json.loads((atlas_dir / "index.json").read_text(encoding="utf-8"))
    columns = int(catalog["columns"])
    rows = int(catalog["rows"])
    entries: dict[str, bool] = catalog["entries"]

    with Image.open(atlas_dir / "emotion-poster.webp") as existing_atlas:
        src_atlas = existing_atlas.convert("RGBA")
    src_tile_w = src_atlas.width // columns
    src_tile_h = src_atlas.height // rows

    new_atlas = Image.new("RGBA", (columns * TILE, rows * TILE))
    for index, (name, animated) in enumerate(entries.items()):
        col = index % columns
        row = index // columns
        if animated:
            gif_path = animations_dir / f"{name}.gif"
            raw = gif_path.read_bytes()
            with Image.open(BytesIO(raw), formats=["GIF"]) as image:
                poster, _ = process_gif_image(image, gif_path)
        else:
            tile = src_atlas.crop((
                col * src_tile_w,
                row * src_tile_h,
                (col + 1) * src_tile_w,
                (row + 1) * src_tile_h,
            ))
            poster = normalize_square(tile, alpha_bbox(tile), TILE)
        new_atlas.alpha_composite(poster, (col * TILE, row * TILE))

    new_atlas.save(atlas_dir / "emotion-poster.webp", quality=84, method=6)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build or normalize the bundled emotion pack.")
    parser.add_argument("archive", type=Path, nargs="?", help="Path to emotion.zip archive")
    parser.add_argument(
        "--normalize-existing",
        action="store_true",
        help="Normalize existing emotion-poster.webp and emotion-v1/*.gif assets in place.",
    )
    args = parser.parse_args()
    fluux_dir = Path(__file__).resolve().parents[1] / "apps/fluux"
    if args.normalize_existing:
        normalize_existing(fluux_dir)
    elif args.archive is not None:
        build(args.archive, fluux_dir)
    else:
        parser.error("Provide an archive path or --normalize-existing.")

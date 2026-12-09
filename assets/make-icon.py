#!/usr/bin/env python3
"""Regenerate assets/zword.ico from docs/assets/zword-logo.png.

    python assets/make-icon.py

Needs Pillow. The logo has a transparent background; it is cropped to the
drawn area, centred on a transparent square with a small margin, and scaled
with Lanczos resampling to 16, 24, 32, 48, 64, 128 and 256 pixels. The sizes
below 256 are stored as 32-bit bitmaps with an alpha channel, the 256 pixel
size as PNG, which is the layout every Windows resource compiler accepts.
"""

from io import BytesIO
from pathlib import Path
import struct

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "docs" / "assets" / "zword-logo.png"
OUTPUT = ROOT / "assets" / "zword.ico"
SIZES = (16, 24, 32, 48, 64, 128, 256)
# Transparent margin on each side, as a fraction of the square.
MARGIN = 0.02


def square_logo():
    logo = Image.open(SOURCE).convert("RGBA")
    logo = logo.crop(logo.getchannel("A").getbbox())
    side = round(max(logo.size) / (1 - 2 * MARGIN))
    square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    square.paste(logo, ((side - logo.width) // 2, (side - logo.height) // 2))
    return square


def bitmap_entry(image):
    """A 32-bit BGRA device-independent bitmap followed by its 1-bit mask."""
    size = image.width
    header = struct.pack("<IiiHHIIiiII", 40, size, 2 * size, 1, 32, 0, 0, 0, 0, 0, 0)
    rows = [
        image.crop((0, y, size, y + 1)).tobytes("raw", "BGRA") for y in reversed(range(size))
    ]
    alpha = image.getchannel("A")
    stride = (size + 31) // 32 * 4
    mask = []
    for y in reversed(range(size)):
        bits = bytearray(stride)
        for x in range(size):
            if alpha.getpixel((x, y)) == 0:
                bits[x // 8] |= 0x80 >> (x % 8)
        mask.append(bytes(bits))
    return header + b"".join(rows) + b"".join(mask)


def png_entry(image):
    data = BytesIO()
    image.save(data, "PNG", optimize=True)
    return data.getvalue()


def main():
    square = square_logo()
    entries = []
    for size in SIZES:
        image = square.resize((size, size), Image.LANCZOS)
        entries.append((size, png_entry(image) if size >= 256 else bitmap_entry(image)))
    offset = 6 + 16 * len(entries)
    directory = [struct.pack("<HHH", 0, 1, len(entries))]
    for size, data in entries:
        directory.append(
            struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset)
        )
        offset += len(data)
    OUTPUT.write_bytes(b"".join(directory) + b"".join(data for _, data in entries))
    print(f"wrote {OUTPUT} ({OUTPUT.stat().st_size} bytes, sizes {', '.join(map(str, SIZES))})")


if __name__ == "__main__":
    main()

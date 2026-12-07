#!/usr/bin/env python3
"""Give each screenshot a window title bar, a hairline border and a soft shadow.

    python3 scripts/frame-screenshot.py <png> [<png> ...]

Why: GitHub renders Markdown on a white (or dark) page and strips all CSS, so a
plain screenshot of a white web page melts into it. The frame lives in the image
itself, on a transparent margin, so it reads on both GitHub themes. The look
matches the Pitstop guides (scripts/frame-guide-images.py there).
Idempotent: a framed PNG carries the text chunk framed=1 and is skipped.
Needs Pillow. Rewrites the files in place; frame new screenshots before commit.
"""
import sys

from PIL import Image, ImageDraw, ImageFilter
from PIL.PngImagePlugin import PngInfo

PAD, BAR, RADIUS = 22, 40, 12
DOTS = ((255, 95, 86), (255, 189, 46), (39, 201, 63))


def rounded_mask(size, r):
    m = Image.new("L", size, 0)
    ImageDraw.Draw(m).rounded_rectangle((0, 0, size[0] - 1, size[1] - 1), radius=r, fill=255)
    return m


def frame(src):
    w, h = src.size
    W, H = w + 2 * PAD, h + BAR + 2 * PAD
    out = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    shadow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle(
        (PAD, PAD + 5, PAD + w, PAD + h + BAR + 5), radius=RADIUS, fill=(0, 0, 0, 85))
    out.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(10)))
    win = Image.new("RGB", (w, h + BAR), (236, 236, 238))
    d = ImageDraw.Draw(win)
    for i, col in enumerate(DOTS):
        d.ellipse((16 + i * 25, BAR // 2 - 8, 32 + i * 25, BAR // 2 + 8), fill=col)
    win.paste(src.convert("RGB"), (0, BAR))
    card = win.convert("RGBA")
    card.putalpha(rounded_mask(win.size, RADIUS))
    out.alpha_composite(card, (PAD, PAD))
    ImageDraw.Draw(out).rounded_rectangle(
        (PAD, PAD, PAD + w - 1, PAD + h + BAR - 1), radius=RADIUS, outline=(190, 194, 200, 255), width=2)
    return out


def main(paths):
    for f in paths:
        im = Image.open(f)
        if im.info.get("framed") == "1":
            print(f"{f}: skip (already framed)")
            continue
        meta = PngInfo()
        meta.add_text("framed", "1")
        frame(im).save(f, optimize=True, pnginfo=meta)
        print(f"{f}: framed")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])

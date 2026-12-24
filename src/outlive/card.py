"""Draw a picture of the score that is safe to share.

The card shows brands and counts only. It never shows device names, addresses
or anything else that describes your home.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import List

from outlive.model import Result, headline, score

WIDTH, HEIGHT = 1200, 675
INK, PAPER, FADED = "#16202c", "#f7f4ec", "#6b7280"
COLOURS = {"local": "#2f8f5b", "partly": "#d99a1c", "cloud": "#d1453b", "ended": "#4b5563"}
TITLES = {
    "local": "Likely to keep working",
    "partly": "Partly needs its maker",
    "cloud": "On borrowed time",
    "ended": "Already cut off",
}


class CardError(Exception):
    pass


def draw(results: List[Result], path: Path) -> None:
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        raise CardError('The picture needs Pillow. Install it with: pip install "pillow>=10.1"') from None

    def font(size: int) -> ImageFont.FreeTypeFont:
        return ImageFont.load_default(size)

    image = Image.new("RGB", (WIDTH, HEIGHT), PAPER)
    pen = ImageDraw.Draw(image)

    def fit(text: str, size: int, room: int) -> str:
        while text and pen.textlength(text, font(size)) > room:
            text = text[:-2].rstrip(" .,") + "\u2026"
        return text

    s = score(results)
    left, right = 70, WIDTH - 70
    pen.text((left, 52), "If the companies vanished tomorrow", INK, font(26), stroke_width=0)
    size = 54
    title = headline(s)
    while pen.textlength(title, font(size)) > right - left:
        size -= 2
    pen.text((left, 92), title, INK, font(size), stroke_width=1, stroke_fill=INK)

    # one block per gadget, so the picture reads before the words do
    counted = [r for verdict in COLOURS for r in results if r.counted and r.verdict == verdict]
    if counted:
        gap = 8 if len(counted) <= 40 else 2
        width = (right - left + gap) / len(counted)
        for i, result in enumerate(counted):
            x = left + i * width
            pen.rounded_rectangle((x, 190, x + max(width - gap, 1), 262), min(10, width / 4), COLOURS[result.verdict])

    groups = [(v, [r for r in counted if r.verdict == v]) for v in COLOURS]
    groups = [(v, g) for v, g in groups if g]
    if groups:
        column = (right - left) / len(groups)
        for i, (verdict, group) in enumerate(groups):
            x = left + i * column
            room = int(column - 30)
            pen.text(
                (x, 296), str(len(group)), COLOURS[verdict], font(56), stroke_width=1, stroke_fill=COLOURS[verdict]
            )
            pen.text((x, 368), fit(TITLES[verdict], 20, room), INK, font(20))
            brands = Counter(r.name for r in group).most_common()
            shown = brands[:6] if len(brands) <= 6 else brands[:5]
            for row, (brand, count) in enumerate(shown):
                text = brand + (f"  x{count}" if count > 1 else "")
                pen.text((x, 408 + row * 29), fit(text, 20, room), FADED, font(20))
            if len(brands) > len(shown):
                pen.text((x, 408 + len(shown) * 29), f"and {len(brands) - len(shown)} more", FADED, font(20))

    pen.text((left, HEIGHT - 58), "Likely outcome per brand, not a promise.", FADED, font(18))
    mark = "made with outlive"
    pen.text((right - pen.textlength(mark, font(18)), HEIGHT - 58), mark, FADED, font(18))
    image.save(path, "PNG")

# -*- coding: utf-8 -*-
"""สร้างไอคอนโล่ความละเอียดสูง (multi-size .ico + .png) สำหรับ NutScan"""

from pathlib import Path
from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)


def draw_shield(size=512):
    """วาดโล่ธีมสีเขียวมรกต-เข้ม พร้อมตัว N และเครื่องหมายถูกแบบ anti-aliased (supersampled 2x)"""
    s = size * 2
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    cx = s // 2
    outer = [
        (cx, int(s * 0.06)),
        (int(s * 0.88), int(s * 0.19)),
        (int(s * 0.85), int(s * 0.56)),
        (int(s * 0.72), int(s * 0.78)),
        (cx, int(s * 0.94)),
        (int(s * 0.28), int(s * 0.78)),
        (int(s * 0.15), int(s * 0.56)),
        (int(s * 0.12), int(s * 0.19)),
    ]
    shadow = [(x, y + int(s * 0.02)) for x, y in outer]
    d.polygon(shadow, fill=(6, 36, 26, 110))
    d.polygon(outer, fill=(224, 244, 236, 255))

    inner = [
        (cx, int(s * 0.11)),
        (int(s * 0.83), int(s * 0.23)),
        (int(s * 0.80), int(s * 0.55)),
        (int(s * 0.68), int(s * 0.74)),
        (cx, int(s * 0.88)),
        (int(s * 0.32), int(s * 0.74)),
        (int(s * 0.20), int(s * 0.55)),
        (int(s * 0.17), int(s * 0.23)),
    ]
    d.polygon(inner, fill=(11, 110, 79, 255))

    right_half = [
        (cx, int(s * 0.11)),
        (int(s * 0.83), int(s * 0.23)),
        (int(s * 0.80), int(s * 0.55)),
        (int(s * 0.68), int(s * 0.74)),
        (cx, int(s * 0.88)),
    ]
    d.polygon(right_half, fill=(9, 88, 63, 255))

    nx1, nx2 = int(s * 0.33), int(s * 0.67)
    ny1, ny2 = int(s * 0.31), int(s * 0.67)
    stroke = int(s * 0.085)
    d.rectangle((nx1, ny1, nx1 + stroke, ny2), fill=(255, 255, 255, 255))
    d.rectangle((nx2 - stroke, ny1, nx2, ny2), fill=(255, 255, 255, 255))
    d.polygon([(nx1, ny1), (nx1 + stroke, ny1), (nx2, ny2), (nx2 - stroke, ny2)], fill=(255, 255, 255, 255))

    bx, by, br = int(s * 0.72), int(s * 0.72), int(s * 0.15)
    d.ellipse((bx - br, by - br, bx + br, by + br), fill=(255, 255, 255, 255))
    ir = int(br * 0.80)
    d.ellipse((bx - ir, by - ir, bx + ir, by + ir), fill=(34, 197, 94, 255))
    p1 = (bx - int(ir * 0.48), by + int(ir * 0.02))
    p2 = (bx - int(ir * 0.12), by + int(ir * 0.38))
    p3 = (bx + int(ir * 0.52), by - int(ir * 0.34))
    w = max(4, int(s * 0.032))
    d.line([p1, p2, p3], fill=(255, 255, 255, 255), width=w, joint="curve")

    return img.resize((size, size), Image.Resampling.LANCZOS)


def main():
    base = draw_shield(512)
    base.save(ASSETS / "nutscan.png", format="PNG")
    base.save(
        ASSETS / "nutscan.ico",
        format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    print("Generated nutscan.ico and nutscan.png")


if __name__ == "__main__":
    main()

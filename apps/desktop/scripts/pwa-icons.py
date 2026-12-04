"""Home-screen icons for the web edition: the crescent from Logo.svelte.

    python scripts/pwa-icons.py

Draws the same mark the app shows (a crescent: the circle (30,34) r22 with
the circle (39,27) r18 cut out, on a 64-unit grid, filled with a gradient
from the accent to the "secure" colour) and writes static/icons/:

    icon-192.png, icon-512.png   on the app's background, rounded square
    maskable-512.png             full bleed, mark inside Android's 80% safe zone
    apple-touch-icon.png         180 px, opaque (iOS shows transparency as black)
"""

from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

APP = Path(__file__).resolve().parent.parent
OUT = APP / "static" / "icons"
BG = (14, 15, 23)  # #0e0f17: the app's background and theme colour
ACCENT = (157, 140, 255)  # --color-accent (dark theme)
SECURE = (79, 209, 184)  # --color-secure (dark theme)
SS = 4  # supersampling for smooth edges


def crescent(size: int) -> Image.Image:
    """The mark alone, transparent around it, `size` px square."""
    n = size * SS
    u = n / 64  # one grid unit
    outer = Image.new("L", (n, n), 0)
    ImageDraw.Draw(outer).ellipse([(30 - 22) * u, (34 - 22) * u, (30 + 22) * u, (34 + 22) * u], fill=255)
    bite = Image.new("L", (n, n), 0)
    ImageDraw.Draw(bite).ellipse([(39 - 18) * u, (27 - 18) * u, (39 + 18) * u, (27 + 18) * u], fill=255)
    mask = ImageChops.subtract(outer, bite)
    # Diagonal gradient, top left to bottom right.
    down = Image.linear_gradient("L").resize((n, n))  # 0 at the top, 255 at the bottom
    ramp = ImageChops.add(down, down.transpose(Image.Transpose.ROTATE_90), scale=2.0)  # (x + y) / 2
    grad = Image.composite(Image.new("RGB", (n, n), SECURE), Image.new("RGB", (n, n), ACCENT), ramp)
    out = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    out.paste(grad, (0, 0), mask)
    return out.resize((size, size), Image.LANCZOS)


def tile(size: int, mark_scale: float, radius: float) -> Image.Image:
    """The mark centred on the background colour; `radius` rounds the corners (0 = square)."""
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    if radius:
        shape = Image.new("L", (size * SS, size * SS), 0)
        ImageDraw.Draw(shape).rounded_rectangle([0, 0, size * SS - 1, size * SS - 1], radius=radius * size * SS, fill=255)
        canvas.paste(Image.new("RGBA", (size, size), BG + (255,)), (0, 0), shape.resize((size, size), Image.LANCZOS))
    else:
        canvas.paste(Image.new("RGBA", (size, size), BG + (255,)))
    inner = round(size * mark_scale)
    canvas.alpha_composite(crescent(inner), ((size - inner) // 2, (size - inner) // 2))
    return canvas


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    tile(192, 0.9, 0.22).save(OUT / "icon-192.png", optimize=True)
    tile(512, 0.9, 0.22).save(OUT / "icon-512.png", optimize=True)
    tile(512, 0.72, 0).save(OUT / "maskable-512.png", optimize=True)
    tile(180, 0.9, 0).convert("RGB").save(OUT / "apple-touch-icon.png", optimize=True)
    for f in sorted(OUT.iterdir()):
        print(f"{f.relative_to(APP)}  {f.stat().st_size // 1024} KiB")


if __name__ == "__main__":
    main()

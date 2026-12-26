"""Regenerate the FluxGate icon set from one procedural drawing."""
from PIL import Image, ImageDraw, ImageFilter
from pathlib import Path

HERE = Path(__file__).parent
BASE, SS = 1024, 2
S = BASE * SS


def lerp(a, b, t):
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


def master() -> Image.Image:
    canvas = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # Rounded tile with a deep indigo to midnight-blue gradient.
    tile = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    grad = ImageDraw.Draw(tile)
    top, mid, bottom = (0x24, 0x18, 0x5A), (0x14, 0x1B, 0x48), (0x07, 0x18, 0x33)
    for y in range(S):
        t = y / (S - 1)
        color = lerp(top, mid, t * 2) if t < 0.5 else lerp(mid, bottom, (t - 0.5) * 2)
        grad.line([(0, y), (S, y)], fill=color + (255,))
    # Soft neon glow blobs inside the tile.
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([S * 0.42, S * -0.10, S * 1.12, S * 0.60], fill=(0x7C, 0x5C, 0xFF, 150))
    gd.ellipse([S * -0.16, S * 0.52, S * 0.52, S * 1.14], fill=(0x2D, 0xE8, 0xD0, 125))
    glow = glow.filter(ImageFilter.GaussianBlur(S * 0.075))
    tile = Image.alpha_composite(tile, glow)

    # Subtle circuit grid.
    grid = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(grid)
    step = S // 14
    for i in range(1, 14):
        gdraw.line([(i * step, 0), (i * step, S)], fill=(255, 255, 255, 14), width=3)
        gdraw.line([(0, i * step), (S, i * step)], fill=(255, 255, 255, 14), width=3)
    tile = Image.alpha_composite(tile, grid)

    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([S * 0.055, S * 0.055, S * 0.945, S * 0.945], radius=S * 0.21, fill=255)
    canvas.paste(tile, (0, 0), mask)

    d = ImageDraw.Draw(canvas)

    def p(v):
        return round(v * S)

    # Neon rim.
    d.rounded_rectangle(
        [p(0.062), p(0.062), p(0.938), p(0.938)],
        radius=p(0.205),
        outline=(0x8B, 0xE9, 0xFF, 150),
        width=p(0.012),
    )

    # Two opposing flow arrows: request in (aqua) and translated flow out (white/violet).
    aqua = (0x72, 0xF5, 0xE2)
    white = (0xF4, 0xF8, 0xFF)
    d.rounded_rectangle([p(0.205), p(0.300), p(0.650), p(0.395)], radius=p(0.047), fill=aqua)
    d.polygon([(p(0.635), p(0.230)), (p(0.790), p(0.3475)), (p(0.635), p(0.465))], fill=aqua)

    d.rounded_rectangle([p(0.350), p(0.605), p(0.795), p(0.700)], radius=p(0.047), fill=white)
    d.polygon([(p(0.365), p(0.535)), (p(0.210), p(0.6525)), (p(0.365), p(0.770))], fill=white)

    # Central diamond spark connecting the two flows.
    cx, cy, r = p(0.500), p(0.500), p(0.072)
    d.polygon([(cx, cy - r), (cx + r, cy), (cx, cy + r), (cx - r, cy)], fill=(0xB7, 0x9C, 0xFF))
    d.ellipse([cx - p(0.020), cy - p(0.020), cx + p(0.020), cy + p(0.020)], fill=(255, 255, 255, 255))

    # Status nodes along the bottom.
    for x, color in [(0.36, (0x8B, 0xE9, 0xFF)), (0.50, (0x72, 0xF5, 0xE2)), (0.64, (0xFF, 0xFF, 0xFF))]:
        d.ellipse([p(x - 0.027), p(0.846), p(x + 0.027), p(0.900)], outline=color + (230,), width=p(0.017))
    return canvas


def sized(source: Image.Image, size: int) -> Image.Image:
    return source.resize((size, size), Image.LANCZOS)


source = master()
sized(source, 1024).save(HERE / "icon-1024.png")
sized(source, 256).save(HERE / "icon.png")
sized(source, 256).save(HERE / "icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("icon set written")

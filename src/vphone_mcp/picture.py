"""Pictures of the screen: reading them, drawing a grid, and turning a position in one into a place on the screen."""

from __future__ import annotations

import io
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

# Clients shrink larger images before the model sees them, and then its positions would no longer fit.
MAX_SIDE = 1500
MAX_IMAGE_BYTES = 5 << 20
GRID_STEP = 100
_FORMATS = {"JPEG": "jpeg", "PNG": "png"}


@dataclass(frozen=True)
class Shown:
    """The image for the model. Its size can differ from that of the saved one."""

    data: bytes
    kind: str
    width: int
    height: int
    changed: bool


@dataclass(frozen=True)
class Picture:
    """A picture whose positions can be touched. `width` and `height` are those of the image the model got."""

    width: int
    height: int
    # Size of the phone's own picture, and how far its interface was turned, clockwise in degrees.
    full: tuple[int, int]
    degrees: int
    # Pixels of the phone's own picture for each point of its interface, if the phone said so.
    scale: float | None = None
    id: str = field(default_factory=lambda: secrets.token_hex(4))
    taken: float = field(default_factory=time.monotonic)
    foreground: tuple[str, int | None] | None = None
    frame_digest: str | None = None

    def holds(self, x: float, y: float) -> bool:
        return 0 <= x < self.width and 0 <= y < self.height

    def upright(self, x: float, y: float) -> tuple[float, float]:
        """The middle of a pixel, as fractions of the upright picture."""
        return min((x + 0.5) / self.width, 1.0), min((y + 0.5) / self.height, 1.0)

    def panel(self, x: float, y: float) -> tuple[float, float]:
        """The same place as fractions of the touch panel, which stays in portrait however the interface is turned."""
        u, v = self.upright(x, y)
        across, down = {0: (u, v), 90: (v, 1 - u), 180: (1 - u, 1 - v), 270: (1 - v, u)}[self.degrees]
        return round(across, 5), round(down, 5)


def size_of(path: Path) -> tuple[int, int] | None:
    try:
        with Image.open(path, formats=list(_FORMATS)) as image:
            return image.size
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        return None


def prepare(path: Path, *, full: bool = False, grid: bool = False) -> Shown | None:
    """The saved image for the model: made smaller unless `full`, and with a grid if asked for."""
    try:
        with Image.open(path, formats=list(_FORMATS)) as image:
            kind, (width, height) = _FORMATS[image.format], image.size
            share = 1.0 if full else min(1.0, MAX_SIDE / max(width, height))
            if share == 1.0 and not grid and path.stat().st_size <= MAX_IMAGE_BYTES:
                image.load()
                return Shown(path.read_bytes(), kind, width, height, False)
            if share == 1.0 and path.stat().st_size > MAX_IMAGE_BYTES:
                share = min(1.0, MAX_SIDE / max(width, height))
            picture = image.convert("RGB")
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        return None
    if share < 1.0:
        size = max(1, round(width * share)), max(1, round(height * share))
        picture = picture.resize(size, Image.Resampling.LANCZOS)
    if grid:
        picture = _with_grid(picture)
    data = io.BytesIO()
    picture.save(data, "JPEG", quality=85)
    return Shown(data.getvalue(), "jpeg", *picture.size, True)


def _with_grid(picture: Image.Image) -> Image.Image:
    layer = Image.new("RGBA", picture.size)
    draw = ImageDraw.Draw(layer)
    font = ImageFont.load_default(size=16)
    width, height = picture.size

    def label(x: int, y: int, text: str) -> None:
        box = draw.textbbox((x + 3, y + 1), text, font=font)
        draw.rectangle((box[0] - 2, box[1] - 1, box[2] + 2, box[3] + 1), fill=(0, 0, 0, 190))
        draw.text((x + 3, y + 1), text, font=font, fill=(255, 230, 0, 255))

    lines: list[Callable[[], None]] = []
    for x in range(GRID_STEP, width, GRID_STEP):
        draw.line((x, 0, x, height), fill=(255, 0, 90, 130))
        lines.append(lambda x=x: label(x, 0, str(x)))
    for y in range(GRID_STEP, height, GRID_STEP):
        draw.line((0, y, width, y), fill=(255, 0, 90, 130))
        lines.append(lambda y=y: label(0, y, str(y)))
    # The numbers come last, so that no line crosses them.
    for write in lines:
        write()
    return Image.alpha_composite(picture.convert("RGBA"), layer).convert("RGB")

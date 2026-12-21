"""Render the original PyGuard mark as a multi-resolution Windows icon."""
from pathlib import Path
from struct import pack

from PySide6.QtCore import QBuffer, QIODevice
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer


def build():
    assets = Path(__file__).resolve().parent / "assets"
    renderer = QSvgRenderer(str(assets / "pyguard.svg"))
    if not renderer.isValid():
        raise ValueError("Cannot render the PyGuard logo")
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    table = bytearray(pack("<HHH", 0, 1, len(sizes)))
    images = bytearray()
    for size in sizes:
        image = QImage(size, size, QImage.Format.Format_ARGB32)
        image.fill(0)
        painter = QPainter(image)
        renderer.render(painter)
        painter.end()
        buffer = QBuffer()
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        if not image.save(buffer, "PNG"):
            raise OSError("Icon encoding failed")
        raw = bytes(buffer.data())
        offset = 6 + 16 * len(sizes) + len(images)
        table.extend(pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(raw), offset))
        images.extend(raw)
    path = assets / "PyGuard.ico"
    path.write_bytes(table + images)
    print("Created", path.name, "sizes:", sizes)


if __name__ == "__main__":
    build()

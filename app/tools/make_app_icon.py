"""Render the product icon (PNG master + multi-size Windows ICO).

The tile is drawn with QPainter so every size stays crisp and the artwork is
reproducible from source. Run from the repository root:

    python app/tools/make_app_icon.py

It writes ``app/src/campus_net_assistant/assets/app.png`` (1024 px master) and
``app/src/campus_net_assistant/assets/app.ico`` (16-256 px entries).
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPointF, QRectF, Qt  # noqa: E402
from PySide6.QtGui import (QColor, QGuiApplication, QImage, QLinearGradient,  # noqa: E402
                           QPainter, QPainterPath, QPen)

ASSETS = Path(__file__).resolve().parents[1] / "src" / "campus_net_assistant" / "assets"
MASTER = 1024
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)

# Palette: NJMU blue -> teal, the same family used by the app's light UI.
BLUE = QColor("#1C5BB8")
TEAL = QColor("#0FA8A2")
SEPARATOR = QColor("#125A9E")
CHECK = QColor("#0D7E86")
WIFI_WHITE = QColor(255, 255, 255)


def _tile_path() -> QPainterPath:
    margin = 48.0
    path = QPainterPath()
    path.addRoundedRect(QRectF(margin, margin, MASTER - 2 * margin, MASTER - 2 * margin),
                        MASTER * 0.203, MASTER * 0.203)
    return path


def _shield_path(cx: float, cy: float, width: float, height: float) -> QPainterPath:
    half_w, half_h = width / 2.0, height / 2.0
    path = QPainterPath(QPointF(cx, cy - half_h))
    path.lineTo(cx + half_w * 0.72, cy - half_h * 0.74)
    path.cubicTo(cx + half_w, cy - half_h * 0.5, cx + half_w, cy - half_h * 0.18,
                 cx + half_w, cy + half_h * 0.12)
    path.cubicTo(cx + half_w * 0.98, cy + half_h * 0.66, cx + half_w * 0.52,
                 cy + half_h * 0.94, cx, cy + half_h)
    path.cubicTo(cx - half_w * 0.52, cy + half_h * 0.94, cx - half_w * 0.98,
                 cy + half_h * 0.66, cx - half_w, cy + half_h * 0.12)
    path.cubicTo(cx - half_w, cy - half_h * 0.18, cx - half_w, cy - half_h * 0.5,
                 cx - half_w * 0.72, cy - half_h * 0.74)
    path.closeSubpath()
    return path


def render() -> QImage:
    image = QImage(MASTER, MASTER, QImage.Format_ARGB32_Premultiplied)
    image.fill(Qt.transparent)
    painter = QPainter(image)
    painter.setRenderHint(QPainter.Antialiasing, True)

    tile = _tile_path()
    gradient = QLinearGradient(0, 48, 0, MASTER - 48)
    gradient.setColorAt(0.0, BLUE)
    gradient.setColorAt(1.0, TEAL)
    painter.fillPath(tile, gradient)

    # Soft top highlight keeps the flat gradient from looking muddy at 256 px.
    painter.save()
    painter.setClipPath(tile)
    sheen = QLinearGradient(0, 48, 0, MASTER * 0.52)
    sheen.setColorAt(0.0, QColor(255, 255, 255, 46))
    sheen.setColorAt(1.0, QColor(255, 255, 255, 0))
    painter.fillRect(QRectF(48, 48, MASTER - 96, MASTER * 0.52), sheen)
    painter.restore()

    # Wi-Fi arcs: one dot plus three concentric arcs opening upward.
    dot_x, dot_y = MASTER * 0.472, MASTER * 0.645
    painter.setBrush(WIFI_WHITE)
    painter.setPen(Qt.NoPen)
    painter.drawEllipse(QPointF(dot_x, dot_y), MASTER * 0.049, MASTER * 0.049)
    pen = QPen(WIFI_WHITE, MASTER * 0.058, Qt.SolidLine, Qt.RoundCap)
    painter.setPen(pen)
    painter.setBrush(Qt.NoBrush)
    for radius in (MASTER * 0.118, MASTER * 0.203, MASTER * 0.288):
        box = QRectF(dot_x - radius, dot_y - radius, radius * 2, radius * 2)
        painter.drawArc(box, 42 * 16, 96 * 16)

    # "Verified connection" badge: blue separation ring, white shield, teal check.
    shield = _shield_path(MASTER * 0.740, MASTER * 0.725, MASTER * 0.300, MASTER * 0.352)
    painter.setPen(QPen(SEPARATOR, MASTER * 0.026, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    painter.setBrush(Qt.NoBrush)
    painter.drawPath(shield)
    painter.setPen(Qt.NoPen)
    painter.setBrush(WIFI_WHITE)
    painter.drawPath(shield)

    check_pen = QPen(CHECK, MASTER * 0.050, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    painter.setPen(check_pen)
    painter.drawPolyline([
        QPointF(MASTER * 0.696, MASTER * 0.722),
        QPointF(MASTER * 0.736, MASTER * 0.776),
        QPointF(MASTER * 0.812, MASTER * 0.664),
    ])

    painter.end()
    return image


def main() -> int:
    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])
    ASSETS.mkdir(parents=True, exist_ok=True)
    image = render()
    png_path = ASSETS / "app.png"
    image.save(str(png_path), "PNG")

    from PIL import Image  # Pillow writes BMP entries below 256 px and PNG at 256 px.

    ico_path = ASSETS / "app.ico"
    with Image.open(png_path) as master:
        master.load()
        master.save(ico_path, format="ICO", sizes=[(size, size) for size in ICO_SIZES])

    with Image.open(ico_path) as check:
        available = sorted(check.info.get("sizes", []))
    print(png_path)
    print(ico_path)
    print("ico sizes:", ", ".join(f"{w}x{h}" for w, h in available))
    del app
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

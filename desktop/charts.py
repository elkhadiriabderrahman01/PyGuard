from datetime import datetime
from math import ceil
import time

from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QWidget, QToolTip
from appearance import DARK
from widgets import Card, combo, label, row


class Bars(QWidget):
    def __init__(self):
        super().__init__()
        self.setMinimumHeight(128)
        self.setMouseTracking(True)
        self.bins, self.colors, self.zones = [], DARK, []

    def paintEvent(self, event):
        qp = QPainter(self)
        qp.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = qp.font()
        font.setPixelSize(11)
        qp.setFont(font)
        p = self.colors
        w, h = self.width(), self.height()
        self.zones = []
        peak = max((a+b for _, a, b in self.bins), default=0)
        if not peak:
            qp.setPen(QColor(p["muted"]))
            qp.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No decisions in this period")
            qp.end()
            return
        steps = min(3, peak)
        unit = ceil(peak / steps)
        bottom = h - 24
        scale = (bottom - 10) / (unit * steps)
        for i in range(steps + 1):
            y = round(bottom - i * unit * scale)
            qp.setPen(QColor(p["edge"]))
            qp.drawLine(36, y, w, y)
            qp.setPen(QColor(p["muted"]))
            qp.drawText(0, y + 4, str(unit * i))
        step = (w - 38) / len(self.bins)
        width = min(step * .68, 40)
        every = max(1, ceil(56 / step))
        for i, (name, allowed, blocked) in enumerate(self.bins):
            x = 36 + (i + .5) * step
            y = bottom
            for count, color in [(allowed, "green"), (blocked, "red")]:
                if count:
                    height = scale * count
                    y -= height
                    qp.fillRect(QRectF(x-width/2, y, width, height), QColor(p[color]))
            if i % every == 0:
                qp.setPen(QColor(p["muted"]))
                qp.drawText(QRectF(min(x-28, w-56), bottom+4, 56, 19),
                            Qt.AlignmentFlag.AlignCenter, name)
            self.zones.append((x-step/2, x+step/2,
                               f"{name}   ·   {allowed} allowed   ·   {blocked} blocked"))
        qp.end()

    def mouseMoveEvent(self, event):
        for start, end, text in self.zones:
            if start <= event.position().x() < end:
                QToolTip.showText(event.globalPosition().toPoint(), text, self)
                return
        QToolTip.hideText()


class Trend(Card):
    def __init__(self, web=False):
        super().__init__()
        self.web = web
        self.source = None
        self.period = combo(["7 days", "24 hours"])
        self.period.currentIndexChanged.connect(self.refresh)
        self.box.addLayout(row(label("HTTP activity" if web else "Network activity", "h2"),
                               None, self.period))
        self.bars = Bars()
        self.box.addWidget(self.bars, 1)
        self.allowed, self.blocked, self.note = label("●  Allowed"), label("●  Blocked"), label("", "muted")
        self.box.addLayout(row(self.allowed, self.blocked, None, self.note))

    def display(self, data, p):
        self.source = data
        self.bars.colors = p
        self.allowed.setStyleSheet("color:" + p["green"])
        self.blocked.setStyleSheet("color:" + p["red"])
        self.refresh()

    def refresh(self, *_):
        if self.source is None:
            return
        hourly = self.period.currentIndex() == 1
        if hourly:
            last = int(time.time() // 3600)
            bins = {i: [datetime.fromtimestamp(i*3600).strftime("%H:%M"), 0, 0]
                    for i in range(last-23, last+1)}
        else:
            last = datetime.now().date().toordinal()
            bins = {i: [datetime.fromordinal(i).strftime("%a %d"), 0, 0]
                    for i in range(last-6, last+1)}
        aggregate = hourly and not self.web
        for item in self.source["hours" if aggregate else "events"]:
            try:
                t = item["timestamp"] if self.web else datetime.fromisoformat(
                    item["hour" if aggregate else "timestamp"]).timestamp()
                key = int(t // 3600) if hourly else datetime.fromtimestamp(t).toordinal()
            except (ValueError, OverflowError, TypeError, OSError):
                continue
            if key in bins:
                blocked = item["blocked"] if aggregate else int(item["action"] == "BLOCK")
                bins[key][1] += (item["total"] if aggregate else 1) - blocked
                bins[key][2] += blocked
        self.bars.bins = list(bins.values())
        self.bars.update()
        self.note.setText("All hourly totals" if aggregate else "Latest 250 only")


class Ring(QWidget):
    def __init__(self):
        super().__init__()
        self.setMinimumHeight(104)
        self.share, self.p = None, DARK

    def paintEvent(self, event):
        qp = QPainter(self)
        qp.setRenderHint(QPainter.RenderHint.Antialiasing)
        d = min(self.width()-20, self.height()-18, 135)
        r = QRectF((self.width()-d)/2, (self.height()-d)/2, d, d)
        qp.setPen(QPen(QColor(self.p["edge" if self.share is None else "green"]), 10))
        qp.drawEllipse(r)
        if self.share:
            qp.setPen(QPen(QColor(self.p["red"]), 10))
            qp.drawArc(r, 90*16, -round(self.share*5760))
        font = qp.font()
        font.setBold(True)
        font.setPixelSize(18)
        qp.setFont(font)
        qp.setPen(QColor(self.p["text"]))
        value = "—" if self.share is None else f"{self.share:.1%}"
        qp.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, value)
        qp.end()


class Ratio(Card):
    def __init__(self):
        super().__init__()
        self.box.addWidget(label("Block rate", "h2"))
        self.ring = Ring()
        self.box.addWidget(self.ring, 1)
        self.note = label("", "muted")
        self.note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.box.addWidget(self.note)

    def display(self, total, blocked, p):
        self.ring.p = p
        self.ring.share = blocked / total if total else None
        self.ring.update()
        self.note.setText(f"{blocked:,} of {total:,} network events")

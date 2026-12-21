from datetime import datetime
from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QHeaderView, QHBoxLayout, QLabel,
    QLineEdit, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)
from appearance import icon


def stamp(value):
    try:
        if isinstance(value, (float, int)):
            moment = datetime.fromtimestamp(value)
        else:
            moment = datetime.fromisoformat(value).astimezone()
        return moment.strftime("%d %b %H:%M:%S")
    except (ValueError, OSError, TypeError, OverflowError):
        return "—"


def layout(parent=None, spacing=12, margin=0, horizontal=False):
    box = (QHBoxLayout if horizontal else QVBoxLayout)(parent)
    box.setContentsMargins(margin, margin, margin, margin)
    box.setSpacing(spacing)
    return box


def row(*items, spacing=10):
    box = layout(horizontal=True, spacing=spacing)
    for item in items:
        if item is None:
            box.addStretch(1)
        else:
            box.addWidget(item)
    return box


def label(text, kind=""):
    w = QLabel()
    w.setTextFormat(Qt.TextFormat.PlainText)
    w.setText(str(text))
    w.setObjectName(kind)
    return w


def button(text, func, style=""):
    w = QPushButton(text)
    w.setObjectName(style)
    w.setCursor(Qt.CursorShape.PointingHandCursor)
    w.clicked.connect(lambda checked=False: func())
    return w


def combo(options):
    w = QComboBox()
    w.addItems(options)
    return w


class Card(QFrame):
    def __init__(self, margin=16):
        super().__init__()
        self.setObjectName("card")
        self.box = layout(self, 8, margin)


class Metrics(QWidget):
    def __init__(self, names):
        super().__init__()
        box = layout(self, 12, horizontal=True)
        self.fields = []
        for name, symbol, color in names:
            card = Card(14)
            glyph = label("")
            number = label("—", "metric")
            card.box.addLayout(row(label(name, "muted"), None, glyph))
            card.box.addWidget(number)
            box.addWidget(card, 1)
            self.fields.append((number, glyph, symbol, color))

    def show_values(self, palette, values):
        for (number, glyph, symbol, key), value in zip(self.fields, values):
            number.setText(f"{value:,}" if isinstance(value, int) else str(value))
            glyph.setPixmap(icon(symbol, palette[key]).pixmap(19, 19))


class Records(Card):
    activated = Signal()
    changed = Signal()

    def __init__(self, title, fields, stretch, filters=None):
        super().__init__()
        self.keys = list(fields)
        self.rows = []
        self.last = None
        self.tools = row(label(title, "h2"), None)
        self.box.addLayout(self.tools)
        self.search = self.choice = None
        if filters:
            self.filterkey, options = filters
            self.search = QLineEdit()
            self.search.setPlaceholderText("Search records")
            self.search.setClearButtonEnabled(True)
            self.search.setMaximumWidth(225)
            self.search.textChanged.connect(self.filter)
            self.choice = combo(options)
            self.choice.currentIndexChanged.connect(self.filter)
            self.tools.addWidget(self.search)
            self.tools.addWidget(self.choice)
        table = self.table = QTableWidget(0, len(fields))
        table.setHorizontalHeaderLabels([text.upper() for text, width in fields.values()])
        table.verticalHeader().hide()
        table.verticalHeader().setDefaultSectionSize(38)
        table.setShowGrid(False)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        head = table.horizontalHeader()
        head.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        head.setMinimumSectionSize(90)
        for i, (key, (_, width)) in enumerate(fields.items()):
            table.setColumnWidth(i, width)
            if key == stretch:
                head.setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch)
        table.itemSelectionChanged.connect(self.changed.emit)
        table.cellDoubleClicked.connect(lambda r, c: self.activated.emit())
        self.box.addWidget(table, 1)
        self.count = label("Waiting for API…", "muted")
        self.box.addWidget(self.count)

    def selected(self):
        rows = self.table.selectionModel().selectedRows()
        if rows and rows[0].row() < len(self.rows) and not self.table.isRowHidden(rows[0].row()):
            return rows[0].row()
        return -1

    def set_rows(self, items, palette):
        if (items, palette) == self.last:
            return
        old = self.selected()
        identity = self.rows[old].get("id") if old >= 0 else None
        if identity is not None and self.keys[0] == "position" and items != self.rows:
            identity = None
        self.rows = items
        self.last = items, palette
        scroll = self.table.verticalScrollBar()
        prev = scroll.value()
        self.table.setUpdatesEnabled(False)
        self.table.clearSelection()
        self.table.setRowCount(len(items))
        for i, record in enumerate(items):
            for j, key in enumerate(self.keys):
                value = record.get(key)
                text = str(value) if value is not None and value != "" else "—"
                cell = QTableWidgetItem(text)
                cell.setToolTip(text.replace("<", "‹"))
                tone = {"ALLOW":"green", "BLOCK":"red", "HIGH":"hot", "CRITICAL":"red",
                        "RESOLVED":"green", "INVESTIGATING":"blue", "OPEN":"hot"}.get(text)
                if tone:
                    cell.setForeground(QColor(palette[tone]))
                self.table.setItem(i, j, cell)
            if identity is not None and identity == record.get("id"):
                self.table.selectRow(i)
        self.filter()
        scroll.setValue(prev)
        self.table.setUpdatesEnabled(True)
        self.changed.emit()

    def filter(self, *_):
        count = 0
        for i, item in enumerate(self.rows):
            keep = True
            if self.search is not None:
                term = self.search.text().strip().casefold()
                keep = (not self.choice.currentIndex() or item[self.filterkey] == self.choice.currentText())
                keep = keep and any(term in str(item.get(k)).casefold() for k in self.keys)
            self.table.setRowHidden(i, not keep)
            count += int(keep)
        if not count:
            message = "No matches for these filters." if self.rows else "No records yet."
        else:
            message = f"{count:,} of {len(self.rows):,} records"
        self.count.setText(message)
        self.changed.emit()

"""Shared PyGuard palette and line icons."""
from PySide6.QtCore import Qt, QByteArray
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

DARK = dict(bg="#111419", side="#171b21", card="#1b2027", field="#13171d", edge="#303741",
            text="#f0f3f6", muted="#a1adbd", hot="#ffa060", tint="#392c25", green="#56d8b6",
            red="#ff8088", blue="#82b6ff", select="#29394d", hover="#252d37")
LIGHT = dict(bg="#f3f5f8", side="#ffffff", card="#ffffff", field="#f7f9fc", edge="#dce2eb",
             text="#152033", muted="#536479", hot="#ae460c", tint="#ffecdf", green="#00775f",
             red="#c3364c", blue="#2563bc", select="#dcecff", hover="#edf2f9")

PATHS = {
    "Overview": "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "Network rules": "M2 5h20v14H2z M2 10h20 M2 15h20 M9 5v5 M16 10v5 M8 15v4",
    "Web firewall": "M2 12a10 10 0 1 0 20 0a10 10 0 1 0 -20 0 M2 12h20 M12 2Q3 12 12 22Q21 12 12 2Z",
    "Incidents": "M12 3L2 21h20z M12 9v5 M12 17v.3",
    "Event log": "M5 2h10l4 4v16H5z M14 2v5h5 M9 11h6 M9 15h6",
    "Refresh": "M20 4v6h-6 M20 10a8 8 0 1 0 -1 7",
    "Export": "M12 2v13 M7 10l5 5 5-5 M3 16v5h18v-5",
    "Theme": "M12 2a10 10 0 1 0 0 20a10 10 0 1 0 0 -20 M12 2v20 M15 5v14 M18 8v8",
    "Pulse": "M2 12h5l3-8 4 16 3-8h5",
    "Allow": "M3 12l6 6L21 5",
    "Block": "M5 5l14 14 M5 19L19 5",
}


def icon(key, color):
    source = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="{PATHS[key]}" fill="none" stroke="{color}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/></svg>'
    pix = QPixmap(64, 64)
    pix.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pix)
    QSvgRenderer(QByteArray(source.encode())).render(painter)
    painter.end()
    return QIcon(pix)


def stylesheet(p):
    sheet = """
    QWidget { color:$text; font: 10pt 'Segoe UI'; }
    QMainWindow, QDialog, QWidget#root { background:$bg; }
    QFrame#sidebar { background:$side; border-right:1px solid $edge; }
    QFrame#card { background:$card; border:1px solid $edge; border-radius:13px; }
    QLabel { background:transparent; border:none; }
    QLabel#brand { font-size:22px; font-weight:750; }
    QLabel#title { font-size:26px; font-weight:700; }
    QLabel#h2 { font-size:16px; font-weight:650; }
    QLabel#metric { font-size:28px; font-weight:700; }
    QLabel#muted { color:$muted; font-size:12px; }
    QLabel#eyebrow { color:$muted; font-size:11px; font-weight:700; letter-spacing:1px; }
    QLabel#notice { background:$tint; color:$hot; border-radius:8px; padding:8px 12px; }
    QPushButton, QToolButton { background:$card; border:1px solid $edge;
        border-radius:8px; padding:8px 13px; font-weight:600; }
    QPushButton:hover,QToolButton:hover { background:$hover; border-color:$muted; }
    QPushButton:focus { border:1px solid $hot; }
    QPushButton#nav { text-align:left; border:none; background:transparent;
        padding:12px 10px; color:$muted; }
    QPushButton#nav:hover { background:$hover; color:$text; }
    QPushButton#nav:checked { background:$tint; color:$hot; }
    QPushButton#primary { color:#221509; background:#ff974e; border-color:#ff974e; }
    QPushButton#primary:hover { background:#ffb271; }
    QPushButton#danger { color:$red; }
    QPushButton:disabled { background:$field; color:$muted; border-color:$edge; }
    QLineEdit, QPlainTextEdit, QComboBox, QSpinBox {
        background:$field; border:1px solid $edge; padding:7px 9px; border-radius:7px; }
    QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus { border-color:$hot; }
    QComboBox QAbstractItemView { background:$card; selection-background-color:$select; color:$text; }
    QTableWidget { background:$card; alternate-background-color:$field; border:none;
        selection-background-color:$select; selection-color:$text; outline:none; font-size:13px; }
    QTableWidget::item { padding:4px; border-bottom:1px solid $edge; }
    QTableWidget::item:hover { background:$hover; }
    QHeaderView, QHeaderView::section { background:$field; color:$muted; }
    QHeaderView::section { text-align:left; font-size:11px; font-weight:650; border:0;
        border-bottom:1px solid $edge; padding:8px 4px; }
    QScrollBar:vertical { background:$card; width:11px; }
    QScrollBar:horizontal { background:$card; height:11px; }
    QScrollBar::handle { background:$edge; border-radius:5px; min-height:22px; min-width:22px; }
    QScrollBar::add-line, QScrollBar::sub-line { width:0; height:0; }
    QScrollBar::add-page, QScrollBar::sub-page { background:transparent; }
    QToolTip { background:$card; color:$text; border:1px solid $edge; padding:7px; }
    """
    for key, value in p.items():
        sheet = sheet.replace("$" + key, value)
    return sheet

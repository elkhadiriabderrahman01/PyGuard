"""Native Windows entry point for PyGuard Desktop."""
import ctypes
from pathlib import Path
import sys

from PySide6.QtGui import QIcon, QFont
from PySide6.QtWidgets import QApplication
from window import Window


def main():
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("PyGuard.Desktop")
    app = QApplication(sys.argv)
    app.setApplicationName("PyGuard Desktop")
    app.setOrganizationName("PyGuard")
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    assets = Path(__file__).resolve().parent / "assets"
    logo = QIcon(str(assets / "PyGuard.ico"))
    if logo.isNull():
        logo = QIcon(str(assets / "pyguard.svg"))
    app.setWindowIcon(logo)
    window = Window()
    rect = app.primaryScreen().availableGeometry()
    window.resize(min(1270, rect.width()-36), min(820, rect.height()-62))
    if window.width() >= rect.width()-40 or window.height() >= rect.height()-65:
        window.showMaximized()
    else:
        window.move(rect.center() - window.rect().center())
        window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

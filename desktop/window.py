"""PyGuard Desktop. All data comes from the local WSL dashboard API."""
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QSize, QSettings, QTimer, QSaveFile, QIODevice
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QFrame, QFileDialog,
    QStackedWidget, QButtonGroup, QMessageBox,
)
from appearance import DARK, LIGHT, icon, stylesheet
from bridge import Bridge, DEMO
from manage import Cases, Rules
from monitor import Overview, EventLog, WebView
from widgets import label, button, layout, row

NETWORK = "/api/state"
WEB = "/api/waf/state"
PAGES = [
    ("Overview", "Network overview", "All recorded IPv4 decisions and active cases"),
    ("Network rules", "Network rules", "Saved IPv4 policy   /   First matching rule wins"),
    ("Web firewall", "Web application firewall", "HTTP decisions   /   Latest 250 logged requests"),
    ("Incidents", "Incidents", "Review findings, update severity and assign an analyst"),
    ("Event log", "Event log", "Latest 250 network decisions   /   CSV includes the full network log"),
]


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PyGuard Desktop | Demo" if DEMO else "PyGuard Desktop")
        self.settings = QSettings("PyGuard", "Demo" if DEMO else "Desktop")
        self.dark = self.settings.value("theme", "dark") == "dark"
        self.bridge = Bridge(self)
        self.snapshot = {}
        self.updated = {}
        self.errors = {}
        self.generation = {NETWORK: 0, WEB: 0}
        self.setMinimumSize(980, 640)
        self.resize(1270, 820)
        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        frame = layout(root, 0, horizontal=True)
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(200)
        frame.addWidget(self.sidebar)
        content = layout(margin=20)
        frame.addLayout(content, 1)

        self.title = label("", "title")
        self.subtitle = label("", "muted")
        self.subtitle.setWordWrap(True)
        heading = layout(spacing=3)
        heading.addWidget(self.title)
        heading.addWidget(self.subtitle)
        head = layout(horizontal=True)
        head.addLayout(heading, 1)
        self.time_label = label("Connecting…", "muted")
        self.refresh_button = button(" Refresh", self.poll)
        head.addWidget(self.time_label)
        head.addWidget(self.refresh_button)
        content.addLayout(head)
        self.warning = label("", "notice")
        self.notice = label("", "notice")
        self.notice_timer = QTimer(self)
        self.notice_timer.setSingleShot(True)
        self.notice_timer.timeout.connect(self.notice.hide)
        for item in (self.warning, self.notice):
            item.setWordWrap(True)
            item.hide()
            content.addWidget(item)
        self.pages = QStackedWidget()
        content.addWidget(self.pages, 1)
        self.overview = Overview(lambda: self.navigate(4))
        self.rules = Rules(self.commit)
        self.waf = WebView(self.commit)
        self.cases = Cases(self)
        self.log = EventLog(self.export)
        for page in (self.overview, self.rules, self.waf, self.cases, self.log):
            self.pages.addWidget(page)
        self.build_sidebar()
        self.apply_theme()
        self.navigate(0)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(5000)
        QTimer.singleShot(0, self.poll)

    def build_sidebar(self):
        bar = layout(self.sidebar, 5, 14)
        bar.addSpacing(8)
        logo = label("")
        logo.setPixmap(self.windowIcon().pixmap(36, 36))
        bar.addLayout(row(logo, label("PyGuard", "brand"), None))
        bar.addSpacing(25)
        self.group = QButtonGroup(self)
        for i, (name, _, _) in enumerate(PAGES):
            if i in (0, 3):
                bar.addWidget(label("MONITOR & PROTECT" if not i else "INVESTIGATE", "eyebrow"))
                bar.addSpacing(4)
            item = button("  " + name, lambda idx=i: self.navigate(idx), "nav")
            item.setCheckable(True)
            item.setIconSize(QSize(19, 19))
            self.group.addButton(item, i)
            bar.addWidget(item)
            if i == 2:
                bar.addSpacing(18)
        bar.addStretch()
        self.toggle = button("", self.toggle_theme, "nav")
        bar.addWidget(self.toggle)
        bar.addSpacing(10)
        self.status = label("Connecting…")
        bar.addWidget(self.status)
        bar.addWidget(label("Demo  /  127.0.0.1:18765" if DEMO else "Ubuntu  /  127.0.0.1:8765", "muted"))
        bar.addWidget(label("Simulated IPv4  ·  Local HTTP" if DEMO else "Dashboard API  ·  5 s", "muted"))
        bar.addSpacing(4)

    def navigate(self, i):
        self.group.button(i).setChecked(True)
        self.pages.setCurrentIndex(i)
        self.title.setText(PAGES[i][1])
        self.subtitle.setText(PAGES[i][2])
        self.nav_icons()
        self.update_status()

    def nav_icons(self):
        for i, (key, _, _) in enumerate(PAGES):
            control = self.group.button(i)
            control.setIcon(icon(key, self.p["hot" if control.isChecked() else "muted"]))

    def toggle_theme(self):
        self.dark = not self.dark
        self.settings.setValue("theme", "dark" if self.dark else "light")
        self.apply_theme()

    def apply_theme(self):
        self.p = DARK if self.dark else LIGHT
        QApplication.instance().setStyleSheet(stylesheet(self.p))
        self.toggle.setText("  Light mode" if self.dark else "  Dark mode")
        self.toggle.setIcon(icon("Theme", self.p["muted"]))
        self.refresh_button.setIcon(icon("Refresh", self.p["text"]))
        self.log.export.setIcon(icon("Export", self.p["text"]))
        self.nav_icons()
        for path, data in self.snapshot.items():
            self.present(path, data)
        self.update_status()

    def notify(self, message):
        self.notice.setText(message)
        self.notice.show()
        self.notice_timer.start(9000)

    def available(self, path):
        return path in self.updated and path not in self.errors

    def update_status(self):
        live = [self.available(path) for path in (NETWORK, WEB)]
        if all(live):
            caption, color = ("Demo connected" if DEMO else "WSL connected"), "green"
        elif any(live):
            caption, color = "Partial connection", "hot"
        elif self.errors:
            caption, color = "API offline", "red"
        else:
            caption, color = "Connecting…", "muted"
        self.status.setText("●  " + caption)
        self.status.setStyleSheet("color:" + self.p[color] + "; font-weight:600;")
        path = WEB if self.pages.currentWidget() is self.waf else NETWORK
        last = self.updated.get(path)
        self.time_label.setText("Updated " + last if last else "Waiting for data")
        error = self.errors.get(path)
        if error:
            self.warning.setText(("Stale data. " if last else "") + error + " Retrying automatically.")
        self.warning.setVisible(bool(error))
        for page in (self.rules, self.cases):
            page.online = live[0] and not self.bridge.writing
            page.update_actions()
        self.log.export.setEnabled(live[0])
        self.waf.edit.setEnabled(live[1] and not self.bridge.writing)

    def present(self, path, data):
        if path == NETWORK:
            for page in (self.overview, self.rules, self.cases, self.log):
                page.display(data, self.p)
        else:
            self.waf.display(data, self.p)

    def poll(self):
        for path in (NETWORK, WEB):
            version = self.generation[path]
            self.bridge.send(path, lambda data, err, url=path, rev=version:
                             self.receive(url, rev, data, err))

    def receive(self, path, version, data, error):
        if version != self.generation[path]:
            QTimer.singleShot(0, self.poll)
            return
        if not error:
            try:
                self.present(path, data)
            except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                error = "The dashboard data has an unexpected format."
        if error:
            self.errors[path] = error
        else:
            self.errors.pop(path, None)
            self.snapshot[path] = data
            self.updated[path] = datetime.now().strftime("%H:%M:%S")
        self.update_status()

    def commit(self, path, payload, message):
        source = WEB if path == "/api/waf/policy" else NETWORK
        if not self.available(source) or self.bridge.writing:
            self.notify("Save paused. Wait for a connection and reopen the editor.")
            return

        def finished(result, error):
            self.generation[source] += 1
            self.errors[source] = 'Refreshing the current record.'
            if error:
                self.notify(error + " Check the latest data before retrying.")
            else:
                backup = result.get("backup")
                self.notify(message + (" Backup: " + backup if backup else ""))
            self.update_status()
            self.poll()

        self.bridge.send(path, finished, payload)
        self.notify("Saving to local API…")
        self.update_status()

    def export(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Save full network event log", "pyguard-events.csv", "CSV files (*.csv)")
        if not path:
            return

        def finished(data, error):
            if error:
                self.notify(error)
                return
            file = QSaveFile(path)
            if not file.open(QIODevice.OpenModeFlag.WriteOnly):
                self.notify(file.errorString())
                return
            if file.write(data) != len(data) or not file.commit():
                self.notify("Could not save the complete CSV.")
                return
            self.notify("Saved " + Path(path).name)

        if not self.bridge.send("/report.csv", finished):
            self.notify("An export is already in progress.")

    def closeEvent(self, event):
        if self.bridge.writing or ("GET", "/report.csv") in self.bridge.jobs:
            QMessageBox.information(self, "PyGuard", "Wait for the current save or export to finish.")
            event.ignore()
            return
        self.timer.stop()
        event.accept()

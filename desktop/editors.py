"""Native dialogs for the fields accepted by the existing dashboard."""
from ipaddress import IPv4Network

from PySide6.QtWidgets import (
    QDialog, QDialogButtonBox, QFormLayout, QLineEdit, QPlainTextEdit, QSpinBox
)
from widgets import combo, label, layout, stamp


class Editor(QDialog):
    def __init__(self, parent, title, note):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(480)
        self.fields = {}
        self.values = None
        box = layout(self, 14, 22)
        box.addWidget(label(title, "title"))
        subtitle = label(note, "muted")
        subtitle.setWordWrap(True)
        box.addWidget(subtitle)
        self.form = QFormLayout()
        self.form.setSpacing(10)
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        box.addLayout(self.form)
        self.error = label("", "notice")
        self.error.setWordWrap(True)
        self.error.hide()
        box.addWidget(self.error)
        b = QDialogButtonBox.StandardButton
        buttons = QDialogButtonBox(b.Save | b.Cancel)
        buttons.button(b.Save).setObjectName("primary")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        box.addWidget(buttons)

    def field(self, key, title, value, choices=None, bounds=None, multiline=False):
        if choices:
            widget = combo(choices)
            widget.setCurrentText(value)
        elif bounds:
            widget = QSpinBox()
            widget.setRange(*bounds)
            widget.setValue(value)
        elif multiline:
            widget = QPlainTextEdit()
            widget.setPlainText(value)
            widget.setFixedHeight(90)
        else:
            widget = QLineEdit()
            widget.setText(str(value) if value is not None else "")
        self.form.addRow(title, widget)
        self.fields[key] = widget
        return widget

    def accept(self):
        result = {}
        for key, field in self.fields.items():
            if isinstance(field, QSpinBox):
                value = field.value()
            elif isinstance(field, QPlainTextEdit):
                value = field.toPlainText()
            elif isinstance(field, QLineEdit):
                value = field.text().strip()
            else:
                value = field.currentText()
            result[key] = value
        try:
            self.validate(result)
        except ValueError as error:
            self.error.setText(str(error))
            self.error.show()
            return
        self.values = result
        super().accept()

    def validate(self, data):
        pass


class RuleEditor(Editor):
    def __init__(self, parent, rule=None):
        super().__init__(parent, "Edit rule" if rule else "Add rule",
                         "Use ANY for all addresses and blank ports for any port. "
                         "Saving changes the next network policy load.")
        r = rule or {}
        self.field("action", "Decision", r.get("action", "BLOCK"), ["BLOCK", "ALLOW"])
        self.field("protocol", "Protocol", r.get("protocol", "TCP"), ["ANY", "TCP", "UDP", "ICMP"])
        for key in ("source", "destination"):
            self.field(key+"_ip", key.title()+" IPv4 / CIDR", r.get(key+"_ip", "ANY"))
            self.field(key+"_port", key.title()+" port", r.get(key+"_port")).setPlaceholderText("Any")
        self.field("connection_state", "State", r.get("connection_state", "ANY"),
                   ["ANY", "NEW", "ESTABLISHED"])

    def validate(self, data):
        for key in ("source", "destination"):
            ip, port = key+"_ip", key+"_port"
            if data[ip].upper() == "ANY":
                data[ip] = "ANY"
            else:
                IPv4Network(data[ip], strict=False)
            if data[port]:
                if data["protocol"] == "ICMP":
                    raise ValueError("Clear both ports for ICMP.")
                if not data[port].isascii() or not data[port].isdigit() or not 1 <= int(data[port]) <= 65535:
                    raise ValueError("Enter a port from 1 to 65535 or leave it blank.")
                data[port] = int(data[port])
            else:
                data[port] = None


class WebEditor(Editor):
    def __init__(self, parent, policy):
        super().__init__(parent, "Web firewall policy",
                         "Backed up on save. Restart the WAF separately to apply the saved policy.")
        self.field("allowed_methods", "Methods, comma separated", ", ".join(policy["allowed_methods"]))
        self.field("blocked_paths", "Blocked paths, one per line",
                   "\n".join(policy["blocked_paths"]), multiline=True)
        for key, caption, low, high in [
            ("request_limit", "Requests per client", 1, 10000),
            ("window_seconds", "Window (seconds)", 1, 3600),
            ("block_seconds", "Block for (seconds)", 1, 86400),
            ("max_body_bytes", "Body limit (bytes)", 0, 8388608),
        ]:
            if not low <= policy[key] <= high:
                raise ValueError("Current policy exceeds desktop limits.")
            self.field(key, caption, policy[key], bounds=(low, high))

    def validate(self, data):
        methods = [s.strip().upper() for s in data["allowed_methods"].split(",") if s.strip()]
        valid = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
        if not methods or not set(methods) <= valid:
            raise ValueError("Choose at least one of GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS.")
        data["allowed_methods"] = list(dict.fromkeys(methods))
        paths = [s.strip() for s in data["blocked_paths"].splitlines() if s.strip()]
        if len(paths) > 100 or any(not s.startswith("/") or len(s) > 512 or
                                   any(c in s for c in "?#%;\\") or
                                   set(s.split("/")) & {".", ".."} for s in paths):
            raise ValueError("Enter up to 100 absolute paths without query strings or dot segments.")
        data["blocked_paths"] = list(dict.fromkeys(paths))


class CaseEditor(Editor):
    def __init__(self, parent, case):
        super().__init__(parent, f"Incident #{case['id']}", str(case["source_ip"]))
        self.assigned = bool(case.get('assigned_to'))
        notes = QPlainTextEdit()
        notes.setReadOnly(True)
        notes.setPlainText(str(case.get("description", "")) + "\n\nHistory\n" +
                           "\n".join(f"{stamp(h['changed_at'])}   {h['action']}   {h.get('new_value') or ''}"
                                     for h in case["history"]))
        notes.setFixedHeight(160)
        self.form.addRow(notes)
        self.field("status", "Status", case["status"], ["OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"])
        self.field("severity", "Severity", case["severity"], ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
        self.field("assigned_to", "Assigned to", case["assigned_to"]).setMaxLength(100)

    def validate(self, data):
        if self.assigned and not data['assigned_to']:
            raise ValueError('Enter an analyst name. This API supports reassignment only.')

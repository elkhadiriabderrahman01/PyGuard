"""Network policy and incident management views."""
from PySide6.QtWidgets import QMessageBox
from bridge import DEMO
from editors import CaseEditor, RuleEditor
from widgets import Records, button, label, stamp


def endpoint(item, side):
    ip = item.get(side + "_ip", "ANY")
    port = item.get(side + "_port")
    return ip if port is None else f"{ip}:{port}"


class Rules(Records):
    def __init__(self, commit):
        super().__init__("Ordered rules", {
            "position": ("Priority", 90), "action": ("Decision", 103), "protocol": ("Protocol", 104),
            "source": ("Source", 155), "target": ("Destination", 180), "state": ("State", 128)
        }, "target")
        self.commit, self.original, self.online = commit, [], False
        self.controls = {}
        for action in ("Up", "Down", "Edit", "Remove", "Add rule"):
            style = {"Add rule": "primary", "Remove": "danger"}.get(action, "")
            control = button(action, lambda op=action: self.modify(op), style)
            self.controls[action] = control
            self.tools.addWidget(control)
        hint = label("First match wins. The default network decision is BLOCK. "
                     + ("Demo edits are temporary and do not change past decisions." if DEMO else
                        "Edits save the policy for the next load. They do not enable kernel filtering."), "muted")
        hint.setWordWrap(True)
        self.box.insertWidget(1, hint)
        self.changed.connect(self.update_actions)
        self.activated.connect(lambda: self.modify("Edit"))
        self.update_actions()

    def update_actions(self):
        index = self.selected()
        for action, widget in self.controls.items():
            valid = action == "Add rule" or index >= 0
            if action == "Up":
                valid = index > 0
            elif action == "Down":
                valid = 0 <= index < len(self.original)-1
            widget.setEnabled(self.online and valid)

    def display(self, data, palette):
        self.original = data["rules"]
        rows = [dict(id=i, position=i+1, source=endpoint(item, "source"),
                     target=endpoint(item, "destination"), action=item["action"],
                     protocol=item.get("protocol", "ANY"), state=item.get("connection_state", "ANY"))
                for i, item in enumerate(self.original)]
        self.set_rows(rows, palette)
        self.update_actions()

    def modify(self, action):
        if not self.controls[action].isEnabled():
            return
        previous = self.original
        rules = list(previous)
        i = self.selected()
        if action in ("Edit", "Add rule"):
            edit = action == "Edit"
            form = RuleEditor(self, rules[i] if edit else None)
            if not form.exec():
                return
            if edit:
                rules[i] = form.values
            else:
                rules.append(form.values)
        else:
            if action == "Remove":
                description = f"Remove rule #{i+1} and save the policy?"
                rules.pop(i)
            else:
                target = i + (1 if action == "Down" else -1)
                description = f"Move rule #{i+1} to position {target+1} and save the policy?"
                rules.insert(target, rules.pop(i))
            flags = QMessageBox.StandardButton
            if QMessageBox.question(self, "Network rules", description,
                                    flags.Yes | flags.No, flags.No) != flags.Yes:
                return
        if previous != rules:
            self.commit("/api/rules", dict(previous=previous, rules=rules),
                        "Temporary rules saved for this demo." if DEMO else
                        "Rules saved for the next network policy load.")


class Cases(Records):
    def __init__(self, shell):
        super().__init__("Incident register", {
            "id": ("Case", 90), "source_ip": ("Source", 140),
            "incident_type": ("Type", 170), "status": ("Status", 137),
            "severity": ("Severity", 100), "assigned_to": ("Analyst", 110),
            "time": ("Updated", 150)
        }, "incident_type", ("status", ["All statuses", "OPEN", "INVESTIGATING", "RESOLVED", "CLOSED"]))
        self.shell, self.online, self.loading = shell, False, False
        self.review = button("Review", self.open_selected, "primary")
        self.tools.addWidget(self.review)
        self.changed.connect(self.update_actions)
        self.activated.connect(self.open_selected)
        self.update_actions()

    def display(self, data, palette):
        self.set_rows([dict(r, time=stamp(r["updated_at"])) for r in data["cases"]], palette)

    def update_actions(self):
        self.review.setEnabled(self.online and not self.loading and self.selected() >= 0)

    def open_selected(self):
        if not self.review.isEnabled():
            return
        number = int(self.rows[self.selected()]["id"])
        path = f"/api/incidents/{number}"

        def loaded(data, error):
            self.loading = False
            self.update_actions()
            if error:
                self.shell.notify(error)
                return
            if not self.isVisible():
                return
            editor = CaseEditor(self, data)
            if editor.exec():
                self.shell.commit(path, dict(editor.values, version=data["updated_at"]),
                                  f"Incident #{number} updated.")

        self.loading = self.shell.bridge.send(path, loaded)
        self.update_actions()

"""Read-only monitoring views and WAF policy editor."""
from collections import Counter
from bridge import DEMO
from PySide6.QtWidgets import QWidget
from charts import Ratio, Trend
from editors import WebEditor
from widgets import Card, Metrics, Records, layout, row, stamp, label, button

NETWORK = {
    "time": ("Local time", 152), "action": ("Decision", 100),
    "protocol": ("Protocol", 90), "source_ip": ("Source", 135),
    "endpoint": ("Destination", 170), "reason": ("Reason", 150)
}
FILTER = ("action", ["All decisions", "ALLOW", "BLOCK"])


def events(snapshot):
    return [dict(item, time=stamp(item["timestamp"]),
                 endpoint=str(item["destination_ip"]) +
                 (f":{item['destination_port']}" if item.get("destination_port") else ""))
            for item in snapshot["events"]]


class Overview(QWidget):
    def __init__(self, go_to_log):
        super().__init__()
        box = layout(self)
        self.metrics = Metrics([
            ("Network events", "Pulse", "blue"), ("Allowed", "Allow", "green"),
            ("Blocked", "Block", "red"), ("Active incidents", "Incidents", "hot")])
        box.addWidget(self.metrics)
        self.trend, self.ratio = Trend(), Ratio()
        charts = layout(horizontal=True)
        charts.addWidget(self.trend, 5)
        charts.addWidget(self.ratio, 2)
        box.addLayout(charts, 2)
        self.log = Records("Recent decisions", NETWORK, "reason")
        self.log.tools.addWidget(button("View event log", go_to_log))
        box.addWidget(self.log, 3)

    def display(self, data, palette):
        total, blocked = data["stats"]["total"], data["stats"]["blocked"]
        active = sum(r["status"] in ("OPEN", "INVESTIGATING") for r in data["cases"])
        self.metrics.show_values(palette, [total, total-blocked, blocked, active])
        self.trend.display(data, palette)
        self.ratio.display(total, blocked, palette)
        self.log.set_rows(events(data)[:10], palette)


class EventLog(Records):
    def __init__(self, export):
        super().__init__("Network events", {**NETWORK, "threat_type": ("Alert", 165)}, "reason", FILTER)
        self.export = button("Export all CSV", export)
        self.tools.addWidget(self.export)

    def display(self, data, palette):
        self.set_rows(events(data), palette)


class WebView(QWidget):
    def __init__(self, commit):
        super().__init__()
        self.commit = commit
        self.snapshot = None
        box = layout(self)
        self.metrics = Metrics([
            ("HTTP requests", "Web firewall", "blue"), ("Allowed", "Allow", "green"),
            ("Blocked", "Block", "red"), ("Rate limited", "Pulse", "hot")])
        box.addWidget(self.metrics)
        self.trend = Trend(web=True)
        saved = Card()
        self.edit = button("Edit policy", self.open_policy, "primary")
        saved.box.addLayout(row(label("Saved policy", "h2"), None, self.edit))
        self.details = label("Waiting for policy…")
        self.details.setWordWrap(True)
        saved.box.addWidget(self.details)
        saved.box.addStretch()
        hint = label("Demo edits are temporary. The live policy stays unchanged." if DEMO
                     else "Changes apply at the next WAF start.", "muted")
        hint.setWordWrap(True)
        saved.box.addWidget(hint)
        charts = layout(horizontal=True)
        charts.addWidget(self.trend, 5)
        charts.addWidget(saved, 3)
        box.addLayout(charts, 2)
        self.log = Records("HTTP decisions", {
            "time": ("Local time", 152), "method": ("Method", 90), "action": ("Decision", 99),
            "category": ("Category", 162), "reason": ("Reason", 162), "status": ("HTTP", 90)
        }, "reason", FILTER)
        self.summary = label("", "muted")
        self.summary.setWordWrap(True)
        self.log.box.insertWidget(1, self.summary)
        box.addWidget(self.log, 3)

    def display(self, data, palette):
        self.snapshot = data
        records, p = data["events"], data["policy"]
        groups = Counter(x["category"] for x in records if x["action"] == "BLOCK")
        blocked = sum(groups.values())
        self.metrics.show_values(palette, [len(records), len(records)-blocked, blocked, groups["rate_limit"]])
        self.summary.setText("Top blocks    " + "    ·    ".join(
            f"{k.replace('_', ' ')}   {n}" for k, n in groups.most_common(3))
            if groups else "No blocks in the recent sample.")
        self.trend.display(data, palette)
        self.details.setText(
            f"Proxy :{p['listen_port']}   →   Site :{p['upstream_port']}\n"
            f"{', '.join(p['allowed_methods'])}\n"
            f"{p['request_limit']} requests / {p['window_seconds']} s per client\n"
            f"Block for {p['block_seconds']} s   ·   {len(p['blocked_paths'])} paths")
        self.log.set_rows([dict(item, time=stamp(item["timestamp"])) for item in records], palette)

    def open_policy(self):
        selected = self.snapshot
        if selected is None:
            return
        dialog = WebEditor(self, selected["policy"])
        if dialog.exec():
            self.commit("/api/waf/policy", dict(dialog.values, version=selected["version"]),
                        "Temporary copy saved. Active policy unchanged." if DEMO
                        else "WAF policy saved. Restart the WAF to apply it.")

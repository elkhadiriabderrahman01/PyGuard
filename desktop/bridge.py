"""Background I/O for the existing loopback-only PyGuard API."""
from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal, Slot, Qt
import os
import requests

DEMO = os.getenv("PYGUARD_DEMO") == "1"
ORIGIN = "http://127.0.0.1:18765" if DEMO else "http://127.0.0.1:8765"


class Delivery(QObject):
    done = Signal(object, object)


class Request(QRunnable):
    def __init__(self, path, payload):
        super().__init__()
        self.path, self.payload = path, payload
        self.result = Delivery()

    @Slot()
    def run(self):
        try:
            value = self.fetch()
        except requests.Timeout:
            message = "The local dashboard timed out."
        except requests.ConnectionError:
            message = f"Cannot reach the PyGuard dashboard on {ORIGIN}."
        except (requests.RequestException, ValueError, KeyError, TypeError, OSError) as error:
            message = str(error)[:260] or "Invalid response from the API."
        else:
            self.result.done.emit(value, None)
            return
        self.result.done.emit(None, message)

    def fetch(self):
        with requests.Session() as session:
            session.trust_env = False
            options = dict(timeout=(2, 6), allow_redirects=False)
            url = ORIGIN + self.path
            if self.payload is None:
                response = session.get(url, **options)
            else:
                response = session.post(url, json=self.payload, headers={
                    "Origin": ORIGIN, "X-PyGuard": "edit"
                }, **options)
            if response.status_code != 200:
                code = response.status_code
                if code == 409:
                    raise ValueError("Another edit was saved. Refresh and reopen this record.")
                if code == 422:
                    raise ValueError("The server rejected a field. Check the limits and formats.")
                raise ValueError(f"Dashboard returned HTTP {code}. Check the service and saved settings.")
            if self.path == "/report.csv":
                if "text/csv" not in response.headers.get("Content-Type", ""):
                    raise ValueError("Expected a CSV file from the dashboard.")
                return response.content
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError("Unexpected API response.")
            if self.path == "/api/state":
                for key in ("events", "rules", "hours", "cases"):
                    if not isinstance(data[key], list):
                        raise ValueError("Incomplete network snapshot.")
                for key in ("total", "blocked", "alerts"):
                    int(data["stats"][key])
            if self.path == "/api/waf/state":
                if not isinstance(data["events"], list) or not isinstance(data["policy"], dict):
                    raise ValueError("Incomplete WAF snapshot.")
                if not data.get("version"):
                    raise ValueError("Missing policy version.")
            return data


class Bridge(QObject):
    """Keep workers alive through queued delivery and avoid duplicate polling."""
    def __init__(self, parent):
        super().__init__(parent)
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(4)
        self.jobs = {}

    def send(self, path, callback, payload=None):
        key = ("POST" if payload is not None else "GET", path)
        if key in self.jobs:
            return False
        task = Request(path, payload)
        task.setAutoDelete(False)
        self.jobs[key] = (task, callback)
        task.result.done.connect(self.deliver, Qt.ConnectionType.QueuedConnection)
        self.pool.start(task)
        return True

    @Slot(object, object)
    def deliver(self, result, error):
        sender = self.sender()
        for key, (worker, callback) in list(self.jobs.items()):
            if worker.result is sender:
                del self.jobs[key]
                callback(result, error)
                break

    @property
    def writing(self):
        return any(method == "POST" for method, path in self.jobs)

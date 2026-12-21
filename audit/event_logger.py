
import sqlite3
from contextlib import closing
import json
from datetime import datetime, timezone
from pathlib import Path


class EventLogger:
    """
    Stores firewall decisions and security alerts in SQLite.
    """

    def __init__(self, database_path="data/pyguard.db"):

        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self._initialize_database()

    def _connect(self):
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize_database(self):

        with closing(self._connect()) as connection, connection:

            connection.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    source_port INTEGER,
                    destination_port INTEGER,
                    protocol TEXT NOT NULL,
                    connection_state TEXT,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    threat_type TEXT,
                    blocked INTEGER NOT NULL DEFAULT 0,
                    packet_details TEXT
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_events_source_ip
                ON security_events(source_ip)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_events_action
                ON security_events(action)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS idx_events_timestamp
                ON security_events(timestamp)
            """)

    def log_event(self, result):

        packet = result["packet"]
        alerts = result.get("alerts", [])

        threat_type = (
            ",".join(alert["threat_type"] for alert in alerts)
            if alerts
            else None
        )

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": packet["source_ip"],
            "destination_ip": packet["destination_ip"],
            "source_port": packet.get("source_port"),
            "destination_port": packet.get("destination_port"),
            "protocol": packet["protocol"],
            "connection_state": result.get("connection_state"),
            "action": result["action"],
            "reason": result["reason"],
            "threat_type": threat_type,
            "blocked": int(result.get("blocked", False)),
            "packet_details": json.dumps(packet)
        }

        with closing(self._connect()) as connection, connection:

            cursor = connection.execute("""
                INSERT INTO security_events (
                    timestamp,
                    source_ip,
                    destination_ip,
                    source_port,
                    destination_port,
                    protocol,
                    connection_state,
                    action,
                    reason,
                    threat_type,
                    blocked,
                    packet_details
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, tuple(event.values()))

            return cursor.lastrowid

    def get_events(self, limit=50):

        with closing(self._connect()) as connection, connection:

            rows = connection.execute("""
                SELECT *
                FROM security_events
                ORDER BY id DESC
                LIMIT ?
            """, (limit,)).fetchall()

            return [dict(row) for row in rows]

    def search_by_ip(self, ip_address):

        with closing(self._connect()) as connection, connection:

            rows = connection.execute("""
                SELECT *
                FROM security_events
                WHERE source_ip = ? OR destination_ip = ?
                ORDER BY id DESC
            """, (ip_address, ip_address)).fetchall()

            return [dict(row) for row in rows]

    def get_statistics(self):

        with closing(self._connect()) as connection, connection:

            total = connection.execute("""
                SELECT COUNT(*) FROM security_events
            """).fetchone()[0]

            allowed = connection.execute("""
                SELECT COUNT(*) FROM security_events
                WHERE action = 'ALLOW'
            """).fetchone()[0]

            blocked = connection.execute("""
                SELECT COUNT(*) FROM security_events
                WHERE action = 'BLOCK'
            """).fetchone()[0]

            threats = connection.execute("""
                SELECT COUNT(*) FROM security_events
                WHERE threat_type IS NOT NULL
            """).fetchone()[0]

            return {
                "total_events": total,
                "allowed_events": allowed,
                "blocked_events": blocked,
                "threat_events": threats
            }

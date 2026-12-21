
import json
import sqlite3
from contextlib import closing

from datetime import datetime, timezone
from pathlib import Path


class IncidentManager:
    """Persistent incident lifecycle management using SQLite."""

    STATUSES = (
        "OPEN",
        "INVESTIGATING",
        "RESOLVED",
        "CLOSED"
    )

    SEVERITIES = (
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    )

    SEVERITY_RANK = {
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4
    }

    def __init__(self, database_path):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )
        self._initialize_database()

    def _connect(self):
        connection = sqlite3.connect(str(self.database_path))
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    @staticmethod
    def _now():
        return datetime.now(timezone.utc).isoformat()

    def _initialize_database(self):
        with closing(self._connect()) as connection, connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL,
                    incident_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN',
                    description TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    assigned_to TEXT,
                    metadata TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    UNIQUE(source_ip, incident_type, status)
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS incident_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id INTEGER NOT NULL,
                    action TEXT NOT NULL,
                    old_value TEXT,
                    new_value TEXT,
                    changed_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id)
                        REFERENCES incidents(id)
                        ON DELETE CASCADE
                )
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_incidents_source_ip
                ON incidents(source_ip)
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_incidents_status
                ON incidents(status)
            """)

    def _record_history(
        self,
        connection,
        incident_id,
        action,
        old_value,
        new_value
    ):
        connection.execute("""
            INSERT INTO incident_history (
                incident_id,
                action,
                old_value,
                new_value,
                changed_at
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            incident_id,
            action,
            old_value,
            new_value,
            self._now()
        ))

    def create_from_report(self, report):
        if not isinstance(report, dict):
            raise ValueError("Incident report must be a dictionary.")

        findings = report.get("incidents", [])

        if not isinstance(findings, list):
            raise ValueError("Report incidents must be a list.")

        created = 0
        updated = 0

        with closing(self._connect()) as connection, connection:
            for finding in findings:
                source_ip = finding.get("source_ip")
                incident_type = finding.get("type")
                severity = str(
                    finding.get("severity", "MEDIUM")
                ).upper()

                if not source_ip or not incident_type:
                    continue

                if severity not in self.SEVERITIES:
                    severity = "MEDIUM"

                description = str(
                    finding.get("description", "")
                )

                event_count = int(
                    finding.get("event_count", 0)
                )

                metadata = json.dumps(finding)
                timestamp = self._now()

                existing = connection.execute("""
                    SELECT *
                    FROM incidents
                    WHERE source_ip = ?
                      AND incident_type = ?
                      AND status IN ('OPEN', 'INVESTIGATING')
                    ORDER BY id DESC
                    LIMIT 1
                """, (
                    source_ip,
                    incident_type
                )).fetchone()

                if existing:
                    incident_id = existing["id"]

                    old_severity = existing["severity"]

                    if (
                        self.SEVERITY_RANK[severity]
                        > self.SEVERITY_RANK[old_severity]
                    ):
                        connection.execute("""
                            UPDATE incidents
                            SET severity = ?,
                                updated_at = ?
                            WHERE id = ?
                        """, (
                            severity,
                            timestamp,
                            incident_id
                        ))

                        self._record_history(
                            connection,
                            incident_id,
                            "SEVERITY_ESCALATED",
                            old_severity,
                            severity
                        )

                    connection.execute("""
                        UPDATE incidents
                        SET event_count = MAX(event_count, ?),
                            description = ?,
                            metadata = ?,
                            updated_at = ?
                        WHERE id = ?
                    """, (
                        event_count,
                        description,
                        metadata,
                        timestamp,
                        incident_id
                    ))

                    updated += 1

                else:
                    cursor = connection.execute("""
                        INSERT INTO incidents (
                            source_ip,
                            incident_type,
                            severity,
                            status,
                            description,
                            event_count,
                            metadata,
                            created_at,
                            updated_at
                        )
                        VALUES (?, ?, ?, 'OPEN', ?, ?, ?, ?, ?)
                    """, (
                        source_ip,
                        incident_type,
                        severity,
                        description,
                        event_count,
                        metadata,
                        timestamp,
                        timestamp
                    ))

                    incident_id = cursor.lastrowid

                    self._record_history(
                        connection,
                        incident_id,
                        "INCIDENT_CREATED",
                        None,
                        severity
                    )

                    created += 1

        return {
            "created": created,
            "updated": updated
        }

    def list_incidents(self, status=None, limit=50):
        if limit < 1:
            raise ValueError("Limit must be positive.")

        query = "SELECT * FROM incidents"
        parameters = []

        if status is not None:
            status = status.upper()

            if status not in self.STATUSES:
                raise ValueError("Invalid incident status.")

            query += " WHERE status = ?"
            parameters.append(status)

        query += " ORDER BY updated_at DESC LIMIT ?"
        parameters.append(limit)

        with closing(self._connect()) as connection, connection:
            rows = connection.execute(
                query,
                parameters
            ).fetchall()

        return [dict(row) for row in rows]

    def get_incident(self, incident_id):
        with closing(self._connect()) as connection, connection:
            row = connection.execute("""
                SELECT * FROM incidents WHERE id = ?
            """, (incident_id,)).fetchone()

            if row is None:
                return None

            incident = dict(row)

            history = connection.execute("""
                SELECT *
                FROM incident_history
                WHERE incident_id = ?
                ORDER BY changed_at ASC
            """, (incident_id,)).fetchall()

            incident["history"] = [
                dict(item) for item in history
            ]

        return incident

    def update_incident(
        self,
        incident_id,
        status=None,
        severity=None,
        assigned_to=None
    ):
        if status is None and severity is None and assigned_to is None:
            raise ValueError("No incident changes were provided.")

        if status is not None:
            status = status.upper()

            if status not in self.STATUSES:
                raise ValueError("Invalid incident status.")

        if severity is not None:
            severity = severity.upper()

            if severity not in self.SEVERITIES:
                raise ValueError("Invalid incident severity.")

        if assigned_to is not None:
            assigned_to = assigned_to.strip()

            if not assigned_to:
                raise ValueError("Analyst name cannot be empty.")

        with closing(self._connect()) as connection, connection:
            incident = connection.execute("""
                SELECT * FROM incidents WHERE id = ?
            """, (incident_id,)).fetchone()

            if incident is None:
                raise ValueError(
                    f"Incident #{incident_id} does not exist."
                )

            updates = {}
            changes = []

            if status is not None and status != incident["status"]:
                updates["status"] = status
                changes.append((
                    "STATUS_CHANGED",
                    incident["status"],
                    status
                ))

            if severity is not None and severity != incident["severity"]:
                updates["severity"] = severity
                changes.append((
                    "SEVERITY_CHANGED",
                    incident["severity"],
                    severity
                ))

            if (
                assigned_to is not None
                and assigned_to != incident["assigned_to"]
            ):
                updates["assigned_to"] = assigned_to
                changes.append((
                    "ASSIGNED_TO_CHANGED",
                    incident["assigned_to"],
                    assigned_to
                ))

            if not updates:
                return self.get_incident(incident_id)

            updates["updated_at"] = self._now()

            assignments = ", ".join(
                f"{column} = ?" for column in updates
            )

            values = list(updates.values()) + [incident_id]

            connection.execute(
                f"UPDATE incidents SET {assignments} WHERE id = ?",
                values
            )

            for action, old_value, new_value in changes:
                self._record_history(
                    connection,
                    incident_id,
                    action,
                    old_value,
                    new_value
                )

        return self.get_incident(incident_id)

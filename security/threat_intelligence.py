
import os
import json
import sqlite3
from contextlib import closing
import ipaddress
import requests

from datetime import datetime, timezone, timedelta
from pathlib import Path


class ThreatIntelligence:
    API_URL = "https://api.abuseipdb.com/api/v2/check"
    CACHE_DURATION_HOURS = 24

    def __init__(self, database_path="data/pyguard.db"):
        self.database_path = database_path
        self.api_key = os.getenv("ABUSEIPDB_API_KEY")

        if not self.api_key:
            raise RuntimeError(
                "ABUSEIPDB_API_KEY environment variable is missing."
            )

        Path(database_path).parent.mkdir(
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
                CREATE TABLE IF NOT EXISTS threat_intelligence_cache (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL UNIQUE,
                    provider TEXT NOT NULL,
                    abuse_score INTEGER,
                    total_reports INTEGER,
                    country_code TEXT,
                    isp TEXT,
                    usage_type TEXT,
                    last_reported_at TEXT,
                    response_json TEXT NOT NULL,
                    checked_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
            """)

    @staticmethod
    def validate_public_ip(ip_address):
        """Return a normalized public unicast address or raise ValueError."""
        try:
            address = ipaddress.ip_address(ip_address)
        except ValueError:
            raise ValueError("Invalid IP address.")

        if (
            not address.is_global
            or address.is_multicast
            or address.is_reserved
            or getattr(address, "scope_id", None) is not None
        ):
            raise ValueError(
                "Only public global IP addresses can be investigated."
            )

        return str(address)

    def _get_cached_result(self, ip_address):
        now = datetime.now(timezone.utc)

        with closing(self._connect()) as connection, connection:
            row = connection.execute("""
                SELECT *
                FROM threat_intelligence_cache
                WHERE ip_address = ?
                  AND provider = 'AbuseIPDB'
            """, (ip_address,)).fetchone()

        if row is None:
            return None

        expires_at = datetime.fromisoformat(row["expires_at"])

        if now >= expires_at:
            return None

        result = json.loads(row["response_json"])
        result["cached"] = True
        return result

    def _save_cache(self, ip_address, data):
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(
            hours=self.CACHE_DURATION_HOURS
        )

        with closing(self._connect()) as connection, connection:
            connection.execute("""
                INSERT INTO threat_intelligence_cache (
                    ip_address,
                    provider,
                    abuse_score,
                    total_reports,
                    country_code,
                    isp,
                    usage_type,
                    last_reported_at,
                    response_json,
                    checked_at,
                    expires_at
                )
                VALUES (?, 'AbuseIPDB', ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    provider = excluded.provider,
                    abuse_score = excluded.abuse_score,
                    total_reports = excluded.total_reports,
                    country_code = excluded.country_code,
                    isp = excluded.isp,
                    usage_type = excluded.usage_type,
                    last_reported_at = excluded.last_reported_at,
                    response_json = excluded.response_json,
                    checked_at = excluded.checked_at,
                    expires_at = excluded.expires_at
            """, (
                ip_address,
                data.get("abuseConfidenceScore"),
                data.get("totalReports"),
                data.get("countryCode"),
                data.get("isp"),
                data.get("usageType"),
                data.get("lastReportedAt"),
                json.dumps(data),
                now.isoformat(),
                expires_at.isoformat()
            ))

    def lookup(self, ip_address, force_refresh=False):
        ip_address = self.validate_public_ip(ip_address)

        if not force_refresh:
            cached_result = self._get_cached_result(ip_address)

            if cached_result is not None:
                return cached_result

        headers = {
            "Key": self.api_key,
            "Accept": "application/json"
        }

        parameters = {
            "ipAddress": ip_address,
            "maxAgeInDays": 90
        }

        try:
            response = requests.get(
                self.API_URL,
                headers=headers,
                params=parameters,
                timeout=15
            )

            response.raise_for_status()

        except requests.Timeout:
            raise RuntimeError("AbuseIPDB request timed out.")

        except requests.RequestException as error:
            raise RuntimeError(
                f"AbuseIPDB request failed: {error}"
            )

        try:
            payload = response.json()
            data = payload["data"]
        except (ValueError, KeyError, TypeError):
            raise RuntimeError(
                "Invalid response received from AbuseIPDB."
            )

        self._save_cache(ip_address, data)

        data["cached"] = False
        return data

    def get_cache(self):
        with closing(self._connect()) as connection, connection:
            rows = connection.execute("""
                SELECT
                    ip_address,
                    abuse_score,
                    total_reports,
                    country_code,
                    checked_at,
                    expires_at
                FROM threat_intelligence_cache
                WHERE provider = 'AbuseIPDB'
                ORDER BY checked_at DESC
            """).fetchall()

        return [dict(row) for row in rows]

    def clear_cache(self):
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute("""
                DELETE FROM threat_intelligence_cache
                WHERE provider = 'AbuseIPDB'
            """)

        return cursor.rowcount

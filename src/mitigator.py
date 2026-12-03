"""Log alerts to PostgreSQL (or a JSONL file) and request SIMULATED mitigation."""
from __future__ import annotations

import ipaddress
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import pandas as pd
import requests

from .detector import ALERT_VERDICTS

# SYN and UDP sources are easy to spoof, so they get a softer action than
# HTTP floods, which need a completed TCP handshake.
ACTIONS = {"syn_flood": "rate_limit", "udp_flood": "rate_limit", "http_flood": "block"}
FIELDS = ["window_start", "src_ip", "dst_ip", "dst_port", "protocol", "verdict",
          "attack_type", "confidence", "anomaly_score", "action", "action_status"]


class AlertStorageError(RuntimeError):
    """PostgreSQL could not be reached or rejected a query."""


class ThreatLogger:
    def __init__(self, database_url: Optional[str] = None, webhook_url: Optional[str] = None,
                 threshold: float = 0.85, fallback_path: str = "logs/alerts.jsonl",
                 allowlist: Optional[str] = None, token: Optional[str] = None):
        self.database_url = database_url or os.getenv("DATABASE_URL")
        self.webhook_url = webhook_url or os.getenv("WEBHOOK_URL")
        self.token = token or os.getenv("WEBHOOK_TOKEN")
        self.threshold = threshold
        self.path = Path(fallback_path)
        raw = allowlist if allowlist is not None else os.getenv("ALLOWLIST", "")
        self.allowlist = [ipaddress.ip_network(x.strip(), strict=False)
                          for x in raw.split(",") if x.strip()]
        self._seen = set()
        if not self.database_url:
            for alert in self._read_file():
                self._seen.add(self._key(alert))

    @staticmethod
    def _key(alert: dict) -> tuple:
        return tuple(alert[k] for k in ["window_start", "src_ip", "dst_ip", "dst_port", "protocol"])

    def _read_file(self) -> list:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text().splitlines() if line]

    def _build(self, row) -> dict:
        known = row.verdict == "known_attack"
        action = ACTIONS.get(row.attack_type, "rate_limit") if known else "review"
        status = "pending" if known else "not_required"
        address = ipaddress.ip_address(row.src_ip)
        if known and any(address in net for net in self.allowlist):
            action, status = "review", "allowlisted"
        return {
            "window_start": datetime.fromtimestamp(row.window_start, tz=timezone.utc).isoformat(),
            "src_ip": str(row.src_ip), "dst_ip": str(row.dst_ip),
            "dst_port": int(row.dst_port), "protocol": str(row.protocol),
            "verdict": row.verdict, "attack_type": row.attack_type,
            # For unknown anomalies this is the classifier probability, so use
            # anomaly_score to rank them.
            "confidence": float(row.attack_probability),
            "anomaly_score": float(row.anomaly_score),
            "action": action, "action_status": status,
        }

    def _send(self, alert: dict) -> str:
        if not self.webhook_url:
            return "not_configured"
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            requests.post(self.webhook_url, json=alert, headers=headers, timeout=2).raise_for_status()
        except requests.RequestException:
            return "failed"
        return "sent"

    def log_threat_and_mitigate(self, results: pd.DataFrame) -> list:
        """Record new alerts; return them. Repeated windows are ignored."""
        if results.empty:
            return []
        keep = results["verdict"].isin(ALERT_VERDICTS) & (
            (results["verdict"] != "known_attack") | (results["attack_probability"] > self.threshold))
        alerts = [self._build(row) for row in results[keep].itertuples(index=False)]
        if not alerts:
            return []
        return self._to_postgres(alerts) if self.database_url else self._to_file(alerts)

    def _to_file(self, alerts: list) -> list:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        new = []
        with self.path.open("a") as handle:
            for alert in alerts:
                if self._key(alert) in self._seen:
                    continue
                if alert["action_status"] == "pending":
                    alert["action_status"] = self._send(alert)
                handle.write(json.dumps(alert) + "\n")
                self._seen.add(self._key(alert))
                new.append(alert)
        return new

    def _to_postgres(self, alerts: list) -> list:
        import psycopg

        columns = ", ".join(FIELDS)
        values = ", ".join(f"%({f})s" for f in FIELDS)
        insert = (f"INSERT INTO alerts ({columns}) VALUES ({values}) "
                  "ON CONFLICT (window_start, src_ip, dst_ip, dst_port, protocol) "
                  "DO NOTHING RETURNING id")
        new = []
        try:
            with psycopg.connect(self.database_url, autocommit=True, connect_timeout=3) as conn:
                for alert in alerts:
                    row = conn.execute(insert, alert).fetchone()
                    if row is None:
                        continue
                    if alert["action_status"] == "pending":  # log first, then act
                        alert["action_status"] = self._send(alert)
                        conn.execute("UPDATE alerts SET action_status = %s WHERE id = %s",
                                     (alert["action_status"], row[0]))
                    new.append(alert)
        except psycopg.Error as error:
            raise AlertStorageError(str(error)) from error
        return new

    def recent(self, limit: int = 50) -> list:
        if not self.database_url:
            return self._read_file()[::-1][:limit]
        import psycopg
        from psycopg.rows import dict_row

        try:
            with psycopg.connect(self.database_url, row_factory=dict_row, connect_timeout=3) as conn:
                rows = conn.execute(
                    f"SELECT {', '.join(FIELDS)} FROM alerts ORDER BY id DESC LIMIT %s", (limit,)
                ).fetchall()
        except psycopg.Error as error:
            raise AlertStorageError(str(error)) from error
        for row in rows:
            for key in ["src_ip", "dst_ip"]:
                row[key] = str(row[key])
            row["window_start"] = row["window_start"].isoformat()
        return rows

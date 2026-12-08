"""Banco SQLite da Central: alertas recebidos e estado dos módulos."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at   TEXT NOT NULL,
    wazuh_id      TEXT,
    rule_id       TEXT,
    level         INTEGER,
    description   TEXT,
    agent         TEXT,
    srcip         TEXT,
    raw           TEXT NOT NULL,
    ai_severity   TEXT,
    ai_summary    TEXT,
    ai_json       TEXT,
    status        TEXT NOT NULL DEFAULT 'novo',   -- novo | em_analise | resolvido | falso_positivo
    notified      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_received ON alerts(received_at);
CREATE TABLE IF NOT EXISTS module_state (
    module     TEXT PRIMARY KEY,
    updated_at TEXT NOT NULL,
    state      TEXT NOT NULL
);
"""


def now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


@contextmanager
def connect():
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(SCHEMA)
        yield conn
        conn.commit()
    finally:
        conn.close()


def insert_alert(alert: dict) -> int:
    rule = alert.get("rule", {})
    data = alert.get("data", {}) or {}
    with connect() as c:
        cur = c.execute(
            "INSERT INTO alerts (received_at, wazuh_id, rule_id, level, description, agent, srcip, raw) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (now(), alert.get("id"), str(rule.get("id", "")), int(rule.get("level", 0) or 0),
             rule.get("description", ""), (alert.get("agent") or {}).get("name", ""),
             data.get("srcip") or (data.get("win", {}).get("eventdata", {}) or {}).get("ipAddress", ""),
             json.dumps(alert, ensure_ascii=False)),
        )
        return int(cur.lastrowid)


def update_alert(alert_id: int, **fields) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k} = ?" for k in fields)
    with connect() as c:
        c.execute(f"UPDATE alerts SET {cols} WHERE id = ?", (*fields.values(), alert_id))


def get_alert(alert_id: int) -> dict | None:
    with connect() as c:
        row = c.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None


def list_alerts(limit: int = 200) -> list[dict]:
    with connect() as c:
        rows = c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def get_state(module: str) -> dict | None:
    with connect() as c:
        row = c.execute("SELECT state FROM module_state WHERE module = ?", (module,)).fetchone()
        return json.loads(row["state"]) if row else None


def set_state(module: str, state: dict) -> None:
    with connect() as c:
        c.execute(
            "INSERT INTO module_state (module, updated_at, state) VALUES (?,?,?) "
            "ON CONFLICT(module) DO UPDATE SET updated_at = excluded.updated_at, state = excluded.state",
            (module, now(), json.dumps(state, ensure_ascii=False, sort_keys=True)),
        )

"""SQLite storage for normalised events, alerts and triage notes."""

import json
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_type TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_ip TEXT,
    dest_ip TEXT,
    dest_port INTEGER,
    user TEXT,
    host TEXT,
    action TEXT,
    detail TEXT,
    raw TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    source_ip TEXT,
    user TEXT,
    host TEXT,
    first_seen TEXT,
    last_seen TEXT,
    count INTEGER,
    evidence TEXT,
    summary TEXT,
    status TEXT NOT NULL DEFAULT 'New'
);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    author TEXT,
    note TEXT,
    created_at TEXT DEFAULT (datetime('now'))
);
"""


def init_db(path):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def save_events(conn, events):
    conn.executemany(
        "INSERT INTO events (timestamp, source_type, event_type, source_ip, dest_ip,"
        " dest_port, user, host, action, detail, raw)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [(e.timestamp.strftime("%Y-%m-%d %H:%M:%S"), e.source_type, e.event_type,
          e.source_ip, e.dest_ip, e.dest_port, e.user, e.host, e.action,
          e.detail, e.raw) for e in events],
    )
    conn.commit()
    return conn.total_changes


def save_alerts(conn, alerts):
    """Insert alerts; returns the list of new alert ids in insertion order."""
    ids = []
    for alert in alerts:
        cur = conn.execute(
            "INSERT INTO alerts (rule, severity, title, source_ip, user, host,"
            " first_seen, last_seen, count, evidence, summary, status)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'New')",
            (alert.rule, alert.severity, alert.title, alert.source_ip, alert.user,
             alert.host, alert.first_seen, alert.last_seen, alert.count,
             json.dumps(alert.evidence), alert.summary),
        )
        ids.append(cur.lastrowid)
    conn.commit()
    return ids


def count_events(conn):
    return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]


def clear_all(conn):
    """Remove all stored events, alerts and notes, so re-running an
    analysis on the same database does not duplicate rows."""
    conn.execute("DELETE FROM notes")
    conn.execute("DELETE FROM alerts")
    conn.execute("DELETE FROM events")
    conn.commit()


def count_alerts(conn):
    return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


def search_events(conn, source_ip=None, user=None, event_type=None,
                  severity=None, start=None, end=None, limit=100):
    """Search stored events. All filters are optional; results are chronological.

    `severity` is not an event field — it is ignored here and kept in the
    signature so callers can pass a single filter dict; use list_alerts
    for severity filtering.
    """
    query = "SELECT timestamp, source_type, event_type, source_ip, dest_ip, dest_port, user, host, action, detail FROM events WHERE 1=1"
    params = []
    if source_ip:
        query += " AND source_ip = ?"
        params.append(source_ip)
    if user:
        query += " AND user = ?"
        params.append(user)
    if event_type:
        query += " AND event_type = ?"
        params.append(event_type)
    if start:
        query += " AND timestamp >= ?"
        params.append(start)
    if end:
        query += " AND timestamp <= ?"
        params.append(end)
    query += " ORDER BY timestamp LIMIT ?"
    params.append(limit)
    rows = conn.execute(query, params).fetchall()
    cols = ["timestamp", "source_type", "event_type", "source_ip", "dest_ip",
            "dest_port", "user", "host", "action", "detail"]
    return [dict(zip(cols, row)) for row in rows]


def list_alerts(conn, status=None, severity=None):
    query = ("SELECT id, rule, severity, title, source_ip, user, host, first_seen,"
             " last_seen, count, summary, status FROM alerts WHERE 1=1")
    params = []
    if status:
        query += " AND status = ?"
        params.append(status)
    if severity:
        query += " AND severity = ?"
        params.append(severity)
    query += " ORDER BY CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, id"
    rows = conn.execute(query, params).fetchall()
    cols = ["id", "rule", "severity", "title", "source_ip", "user", "host",
            "first_seen", "last_seen", "count", "summary", "status"]
    return [dict(zip(cols, row)) for row in rows]


def get_alert(conn, alert_id):
    row = conn.execute(
        "SELECT id, rule, severity, title, source_ip, user, host, first_seen,"
        " last_seen, count, evidence, summary, status FROM alerts WHERE id = ?",
        (alert_id,)).fetchone()
    if row is None:
        return None
    cols = ["id", "rule", "severity", "title", "source_ip", "user", "host",
            "first_seen", "last_seen", "count", "evidence", "summary", "status"]
    alert = dict(zip(cols, row))
    alert["evidence"] = json.loads(alert["evidence"])
    return alert

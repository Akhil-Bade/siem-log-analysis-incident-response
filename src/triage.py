"""Alert triage, incident timelines, and response playbooks.

Triage statuses: New -> Investigating -> Resolved, or False Positive.
Any status can be set from any other status — a Resolved alert can be
reopened to Investigating — but the status must be one of the four
allowed values, otherwise a ValueError is raised.
"""

TRIAGE_STATUSES = ("New", "Investigating", "Resolved", "False Positive")

PLAYBOOKS = {
    "BRUTE_FORCE": {
        "name": "Brute-force login attempts",
        "contain": [
            "Block the source IP at the firewall / WAF for a defined period.",
            "Lock or force a password reset for the targeted account(s).",
            "Do not delete the logs — preserve them as evidence.",
        ],
        "investigate": [
            "Check whether any login from that IP succeeded.",
            "List all users targeted and all hosts hit.",
            "Look for the same IP in other log sources (web, firewall).",
        ],
        "eradicate": [
            "Remove any attacker-created accounts or sessions.",
            "Rotate credentials that may have been guessed.",
        ],
        "recover": [
            "Unblock the IP only after the attack has stopped and the account is secured.",
            "Re-enable the account with MFA enforced.",
        ],
        "lessons_learned": [
            "Was account lockout / rate limiting in place? If not, add it.",
            "Should this IP range be blocklisted, or was it a shared NAT address?",
        ],
    },
    "PORT_SCAN": {
        "name": "Port scan / reconnaissance",
        "contain": [
            "Block the scanning IP at the perimeter firewall.",
            "Confirm no new services were exposed during the scan window.",
        ],
        "investigate": [
            "List every port probed and every host targeted.",
            "Check whether any probed port answered (a successful connection).",
            "Correlate with later brute-force or login alerts from the same IP.",
        ],
        "eradicate": [
            "Close any unintentionally open ports found during the scan.",
            "Remove any unauthorised service that answered the scan.",
        ],
        "recover": [
            "Restore normal firewall rules; keep the scan source blocked.",
            "Verify the affected hosts are still reachable for legitimate users.",
        ],
        "lessons_learned": [
            "Why was the scan visible — was firewall logging on?",
            "Add an alert for a high distinct-port count so the next scan is caught earlier.",
        ],
    },
    "SUSPICIOUS_OUTBOUND": {
        "name": "Suspicious outbound connection",
        "contain": [
            "Isolate the source host from the network if the connection looks like command-and-control.",
            "Block the destination IP / port at the firewall.",
        ],
        "investigate": [
            "Identify the process that made the connection and its parent process.",
            "Check what data, if any, was sent — look at byte counts and timing.",
            "Check the host for new or unusual processes, scheduled tasks, and persistence.",
        ],
        "eradicate": [
            "Kill the malicious process and remove its persistence mechanism.",
            "Remove any malware found; re-image the host if you cannot trust it.",
        ],
        "recover": [
            "Restore the host from a known-good image or backup.",
            "Change credentials used on that host.",
        ],
        "lessons_learned": [
            "Why could a host reach that destination at all — should egress be allow-listed?",
            "Should endpoint detection flag this process family in future?",
        ],
    },
    "REPEATED_FAILED_ACROSS_HOSTS": {
        "name": "Repeated failed logins across hosts (credential stuffing)",
        "contain": [
            "Lock the targeted account and force a password reset.",
            "Block the source IP(s) at the firewall.",
        ],
        "investigate": [
            "Check whether the password was reused on other systems.",
            "List every host the user tried, and whether any attempt succeeded.",
            "Check for the same user in other log sources.",
        ],
        "eradicate": [
            "Reset the password and revoke active sessions on all hosts.",
            "Remove any attacker session that did succeed.",
        ],
        "recover": [
            "Re-enable the account with MFA enforced.",
            "Monitor the account for a defined period after recovery.",
        ],
        "lessons_learned": [
            "Was MFA enforced for this account? If not, enforce it.",
            "Is this password used anywhere else? Push a password-manager rollout.",
        ],
    },
    "ODD_HOUR_LOGIN": {
        "name": "Odd-hour / unusual-source login",
        "contain": [
            "Ask the user whether the login was theirs; if not, revoke the session.",
            "Temporarily disable the account until the user confirms.",
        ],
        "investigate": [
            "Confirm the user's normal working hours and locations.",
            "Check what the session did after login — files, commands, connections.",
            "Look for other logins from the same IP.",
        ],
        "eradicate": [
            "Revoke the suspicious session and any tokens it created.",
            "Reset the password if the login was not the user's.",
        ],
        "recover": [
            "Restore access with MFA and, if available, a known-device check.",
        ],
        "lessons_learned": [
            "Should odd-hour logins require step-up authentication?",
            "Is the user's schedule documented anywhere, or is 'odd hour' just a guess?",
        ],
    },
}


def set_status(conn, alert_id, status):
    """Set an alert's triage status. Raises ValueError on a bad status or id."""
    if status not in TRIAGE_STATUSES:
        raise ValueError(f"Unknown triage status: {status!r}. "
                         f"Allowed: {', '.join(TRIAGE_STATUSES)}")
    cur = conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
    if cur.rowcount == 0:
        raise ValueError(f"No alert with id {alert_id}")
    conn.commit()
    return True


def add_note(conn, alert_id, author, note):
    """Attach a triage note to an alert. Raises ValueError if the alert is missing."""
    if conn.execute("SELECT 1 FROM alerts WHERE id = ?", (alert_id,)).fetchone() is None:
        raise ValueError(f"No alert with id {alert_id}")
    conn.execute("INSERT INTO notes (alert_id, author, note) VALUES (?, ?, ?)",
                 (alert_id, author, note))
    conn.commit()
    return True


def get_notes(conn, alert_id):
    rows = conn.execute(
        "SELECT author, note, created_at FROM notes WHERE alert_id = ? ORDER BY id",
        (alert_id,)).fetchall()
    return [{"author": r[0], "note": r[1], "created_at": r[2]} for r in rows]


def get_timeline(conn, alert_id):
    """Events for one alert: same source IP or same user, within a
    5-minute margin of the alert window, in time order.

    Returns (alert_dict, [event_dicts]) or (None, []) if the alert is missing.
    """
    from .database import get_alert  # local import to avoid a cycle at import time
    from datetime import datetime, timedelta
    alert = get_alert(conn, alert_id)
    if alert is None:
        return None, []
    start = (datetime.strptime(alert["first_seen"], "%Y-%m-%d %H:%M:%S")
             - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    end = (datetime.strptime(alert["last_seen"], "%Y-%m-%d %H:%M:%S")
           + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    query = ("SELECT timestamp, source_type, event_type, source_ip, dest_ip, dest_port,"
             " user, host, action, detail FROM events"
             " WHERE timestamp BETWEEN ? AND ? AND (source_ip = ? OR (user = ? AND user != ''))"
             " ORDER BY timestamp")
    rows = conn.execute(query, (start, end, alert["source_ip"], alert["user"])).fetchall()
    cols = ["timestamp", "source_type", "event_type", "source_ip", "dest_ip",
            "dest_port", "user", "host", "action", "detail"]
    return alert, [dict(zip(cols, row)) for row in rows]


def get_playbook(rule):
    """Return the playbook dict for a rule, or None if the rule is unknown."""
    return PLAYBOOKS.get(rule)

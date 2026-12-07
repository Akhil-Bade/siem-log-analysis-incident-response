"""Normalise synthetic security logs into a common event format.

Supported (synthetic) log lines — all invented data, no real logs:

Auth (sshd):
  2026-12-07 09:12:03 web01 sshd[2141]: Failed password for alice from 10.0.0.12 port 52441 ssh2
  2026-12-07 09:12:03 web01 sshd[2141]: Accepted password for bob from 10.0.0.5 port 52442 ssh2

Firewall:
  2026-12-07 09:12:03 fw01 firewall: ALLOW TCP 10.0.0.5:52341 -> 93.184.216.34:443
  2026-12-07 09:12:03 fw01 firewall: DENY TCP 203.0.113.45:40001 -> 10.0.0.8:22

Web (httpd):
  2026-12-07 09:12:03 web01 httpd: 10.0.0.5 GET /dashboard 200 2048
  2026-12-07 09:12:03 web01 httpd: 203.0.113.45 GET /login 401 512

Endpoint:
  2026-12-07 09:12:03 host01 endpoint: process powershell.exe started by alice parent=explorer.exe
  2026-12-07 09:12:03 host01 endpoint: outbound connection from 10.0.0.5 to 203.0.113.99:4444 by powershell.exe

A line that matches none of these returns None and is counted as skipped,
never silently forced into an event.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime

TIMESTAMP_FMT = "%Y-%m-%d %H:%M:%S"

AUTH_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?P<user>\S+) from "
    r"(?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+) ssh2$"
)
FIREWALL_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) firewall: "
    r"(?P<action>ALLOW|DENY) (?P<proto>TCP|UDP) (?P<src>\d+\.\d+\.\d+\.\d+):(?P<sport>\d+) "
    r"-> (?P<dst>\d+\.\d+\.\d+\.\d+):(?P<dport>\d+)$"
)
WEB_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) httpd: "
    r"(?P<ip>\d+\.\d+\.\d+\.\d+) (?P<method>GET|POST) (?P<path>\S+) "
    r"(?P<status>\d{3}) (?P<bytes>\d+)$"
)
ENDPOINT_PROC_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) endpoint: "
    r"process (?P<proc>\S+) started by (?P<user>\S+) parent=(?P<parent>\S+)$"
)
ENDPOINT_OUT_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) endpoint: "
    r"outbound connection from (?P<src>\d+\.\d+\.\d+\.\d+) to "
    r"(?P<dst>\d+\.\d+\.\d+\.\d+):(?P<dport>\d+) by (?P<proc>\S+)$"
)


@dataclass
class Event:
    """One normalised security event, whatever log it came from."""

    timestamp: datetime
    source_type: str  # auth | firewall | web | endpoint
    event_type: str  # login_failed | login_success | connection | http_request | process_start | outbound
    source_ip: str = ""
    dest_ip: str = ""
    dest_port: int = 0
    user: str = ""
    host: str = ""
    action: str = ""
    detail: str = ""
    raw: str = ""

    def to_dict(self):
        return {
            "timestamp": self.timestamp.strftime(TIMESTAMP_FMT),
            "source_type": self.source_type,
            "event_type": self.event_type,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "user": self.user,
            "host": self.host,
            "action": self.action,
            "detail": self.detail,
        }


def _ts(text):
    return datetime.strptime(text, TIMESTAMP_FMT)


def parse_line(line):
    """Parse one log line into an Event, or None if it matches no format."""
    line = line.strip()
    if not line:
        return None

    m = AUTH_RE.match(line)
    if m:
        failed = m.group("result") == "Failed"
        return Event(
            timestamp=_ts(m.group("ts")),
            source_type="auth",
            event_type="login_failed" if failed else "login_success",
            source_ip=m.group("ip"),
            dest_port=int(m.group("port")),
            user=m.group("user"),
            host=m.group("host"),
            action="Failed" if failed else "Accepted",
            detail=f"sshd password {'failed' if failed else 'accepted'} for {m.group('user')}",
            raw=line,
        )

    m = FIREWALL_RE.match(line)
    if m:
        return Event(
            timestamp=_ts(m.group("ts")),
            source_type="firewall",
            event_type="connection",
            source_ip=m.group("src"),
            dest_ip=m.group("dst"),
            dest_port=int(m.group("dport")),
            host=m.group("host"),
            action=m.group("action"),
            detail=f"{m.group('proto')} {m.group('src')}:{m.group('sport')} -> "
                   f"{m.group('dst')}:{m.group('dport')}",
            raw=line,
        )

    m = WEB_RE.match(line)
    if m:
        status = int(m.group("status"))
        is_login = m.group("path") == "/login"
        if is_login and status == 401:
            event_type = "login_failed"
        elif is_login and status == 200:
            event_type = "login_success"
        else:
            event_type = "http_request"
        return Event(
            timestamp=_ts(m.group("ts")),
            source_type="web",
            event_type=event_type,
            source_ip=m.group("ip"),
            host=m.group("host"),
            action=str(status),
            detail=f"{m.group('method')} {m.group('path')} {status}",
            raw=line,
        )

    m = ENDPOINT_OUT_RE.match(line)
    if m:
        return Event(
            timestamp=_ts(m.group("ts")),
            source_type="endpoint",
            event_type="outbound",
            source_ip=m.group("src"),
            dest_ip=m.group("dst"),
            dest_port=int(m.group("dport")),
            host=m.group("host"),
            action="outbound",
            detail=f"outbound to {m.group('dst')}:{m.group('dport')} by {m.group('proc')}",
            raw=line,
        )

    m = ENDPOINT_PROC_RE.match(line)
    if m:
        return Event(
            timestamp=_ts(m.group("ts")),
            source_type="endpoint",
            event_type="process_start",
            host=m.group("host"),
            user=m.group("user"),
            action="process_start",
            detail=f"{m.group('proc')} started by {m.group('user')} (parent {m.group('parent')})",
            raw=line,
        )

    return None


def parse_file(path):
    """Parse a whole log file. Returns (events, skipped_count)."""
    events = []
    skipped = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            event = parse_line(line)
            if event is None:
                skipped += 1
            else:
                events.append(event)
    events.sort(key=lambda e: e.timestamp)
    return events, skipped


def is_failed_login(event):
    return event.event_type == "login_failed"


def is_successful_login(event):
    return event.event_type == "login_success"

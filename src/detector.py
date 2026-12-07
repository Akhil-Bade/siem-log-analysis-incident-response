"""Detection rules over normalised events.

Each rule is a pure function: events in, alerts out. No I/O, no database,
so every rule can be unit-tested with hand-built events.

Rules (all thresholds are documented here, not hidden in code):
- BRUTE_FORCE: >=5 failed logins from one source IP in any 10-minute
  window. 5-9 failures -> High, >=10 -> Critical.
- PORT_SCAN: >=8 distinct destination ports from one source IP in any
  5-minute window (firewall connections only). -> High.
- SUSPICIOUS_OUTBOUND: a connection/outbound event to a known-bad
  destination IP, or to an external IP on a known-bad port
  (4444, 6667, 1337, 31337). -> High, one alert per source/dest/port.
- REPEATED_FAILED_ACROSS_HOSTS: one user fails to log in on >=3
  distinct hosts in any 10-minute window. -> High (credential stuffing).
- ODD_HOUR_LOGIN: a successful login between 00:00 and 04:59. -> Medium.

An alert is one row per rule + key (IP, or user, or IP/dest/port), using
the worst (largest) window found, so a long attack does not flood the
queue with one alert per minute.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import timedelta

BRUTE_FORCE_WINDOW = timedelta(minutes=10)
BRUTE_FORCE_HIGH = 5
BRUTE_FORCE_CRITICAL = 10
PORT_SCAN_WINDOW = timedelta(minutes=5)
PORT_SCAN_MIN_PORTS = 8
CROSS_HOST_WINDOW = timedelta(minutes=10)
CROSS_HOST_MIN_HOSTS = 3
ODD_HOUR_START = 0   # 00:00
ODD_HOUR_END = 5     # up to, not including, 05:00

# TEST-NET ranges, used in the synthetic data as "known-bad" destinations.
# These are documentation/reserved addresses, never real attacker IPs.
SUSPICIOUS_DEST_IPS = {"203.0.113.99", "198.51.100.77"}
SUSPICIOUS_PORTS = {4444, 6667, 1337, 31337}
INTERNAL_PREFIXES = ("10.", "192.168.", "172.16.", "172.17.", "172.18.",
                     "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
                     "172.24.", "172.25.", "172.26.", "172.27.", "172.28.",
                     "172.29.", "172.30.", "172.31.")


@dataclass
class Alert:
    rule: str
    severity: str  # Critical | High | Medium | Low
    title: str
    source_ip: str = ""
    user: str = ""
    host: str = ""
    first_seen: str = ""
    last_seen: str = ""
    count: int = 0
    evidence: list = field(default_factory=list)
    summary: str = ""

    def to_dict(self):
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "source_ip": self.source_ip,
            "user": self.user,
            "host": self.host,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "count": self.count,
            "evidence": self.evidence,
            "summary": self.summary,
        }


def _fmt(ts):
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def _max_in_window(timestamps, window):
    """Largest number of timestamps inside any `window` sliding window.

    Returns (max_count, first_ts_of_best_window, last_ts_of_best_window).
    """
    best = 0
    best_start = best_end = None
    start = 0
    for end, ts in enumerate(timestamps):
        while ts - timestamps[start] > window:
            start += 1
        count = end - start + 1
        if count > best:
            best = count
            best_start, best_end = timestamps[start], ts
    return best, best_start, best_end


def _distinct_ports_in_window(events, window):
    """Largest number of distinct dest ports in any `window` window."""
    best = 0
    best_start = best_end = None
    start = 0
    for end, ev in enumerate(events):
        while ev.timestamp - events[start].timestamp > window:
            start += 1
        ports = {e.dest_port for e in events[start:end + 1]}
        if len(ports) > best:
            best = len(ports)
            best_start, best_end = events[start].timestamp, ev.timestamp
    return best, best_start, best_end


def detect_brute_force(events):
    """>=5 failed logins from one IP in 10 minutes."""
    alerts = []
    by_ip = defaultdict(list)
    for ev in events:
        if ev.event_type == "login_failed" and ev.source_ip:
            by_ip[ev.source_ip].append(ev)
    for ip, evs in sorted(by_ip.items()):
        evs.sort(key=lambda e: e.timestamp)
        count, first, last = _max_in_window([e.timestamp for e in evs], BRUTE_FORCE_WINDOW)
        if count < BRUTE_FORCE_HIGH:
            continue
        severity = "Critical" if count >= BRUTE_FORCE_CRITICAL else "High"
        users = sorted({e.user for e in evs if first <= e.timestamp <= last})
        alerts.append(Alert(
            rule="BRUTE_FORCE",
            severity=severity,
            title=f"Brute-force login attempts from {ip}",
            source_ip=ip,
            user=users[0] if users else "",
            host=evs[0].host,
            first_seen=_fmt(first),
            last_seen=_fmt(last),
            count=count,
            evidence=[f"{count} failed logins in 10 minutes",
                      f"target user(s): {', '.join(users) or 'unknown'}"],
            summary=f"{count} failed logins from {ip} between {_fmt(first)} and {_fmt(last)}.",
        ))
    return alerts


def detect_port_scan(events):
    """One IP probing >=8 distinct destination ports in 5 minutes."""
    alerts = []
    by_ip = defaultdict(list)
    for ev in events:
        if ev.source_type == "firewall" and ev.event_type == "connection" and ev.source_ip:
            by_ip[ev.source_ip].append(ev)
    for ip, evs in sorted(by_ip.items()):
        evs.sort(key=lambda e: e.timestamp)
        count, first, last = _distinct_ports_in_window(evs, PORT_SCAN_WINDOW)
        if count < PORT_SCAN_MIN_PORTS:
            continue
        targets = sorted({e.dest_ip for e in evs if first <= e.timestamp <= last})
        alerts.append(Alert(
            rule="PORT_SCAN",
            severity="High",
            title=f"Port scan from {ip}",
            source_ip=ip,
            host=evs[0].host,
            first_seen=_fmt(first),
            last_seen=_fmt(last),
            count=count,
            evidence=[f"{count} distinct destination ports in 5 minutes",
                      f"target host(s): {', '.join(targets) or 'unknown'}"],
            summary=f"{ip} probed {count} distinct ports between {_fmt(first)} and {_fmt(last)}.",
        ))
    return alerts


def detect_suspicious_outbound(events):
    """Outbound to a known-bad IP, or to an external IP on a bad port."""
    alerts = []
    grouped = defaultdict(list)
    for ev in events:
        if ev.event_type not in ("connection", "outbound") or not ev.dest_ip:
            continue
        bad_ip = ev.dest_ip in SUSPICIOUS_DEST_IPS
        external = not ev.dest_ip.startswith(INTERNAL_PREFIXES)
        bad_port = external and ev.dest_port in SUSPICIOUS_PORTS
        if bad_ip or bad_port:
            grouped[(ev.source_ip, ev.dest_ip, ev.dest_port)].append(ev)
    for (src, dst, port), evs in sorted(grouped.items()):
        evs.sort(key=lambda e: e.timestamp)
        reason = ("known-bad destination" if dst in SUSPICIOUS_DEST_IPS
                  else f"external destination on suspicious port {port}")
        alerts.append(Alert(
            rule="SUSPICIOUS_OUTBOUND",
            severity="High",
            title=f"Suspicious outbound connection {src} -> {dst}:{port}",
            source_ip=src,
            host=evs[0].host,
            first_seen=_fmt(evs[0].timestamp),
            last_seen=_fmt(evs[-1].timestamp),
            count=len(evs),
            evidence=[reason, f"{len(evs)} connection(s) observed"],
            summary=f"{src} connected to {dst}:{port} ({reason}).",
        ))
    return alerts


def detect_repeated_failed_across_hosts(events):
    """One user failing on >=3 distinct hosts in 10 minutes."""
    alerts = []
    by_user = defaultdict(list)
    for ev in events:
        if ev.event_type == "login_failed" and ev.user and ev.host:
            by_user[ev.user].append(ev)
    for user, evs in sorted(by_user.items()):
        evs.sort(key=lambda e: e.timestamp)
        # Sliding window over distinct hosts, not just event count.
        # Among windows with the most distinct hosts, keep the one with
        # the most failed logins, so the count covers the whole attack.
        best = 0
        best_count = 0
        best_start = best_end = None
        start = 0
        for end, ev in enumerate(evs):
            while ev.timestamp - evs[start].timestamp > CROSS_HOST_WINDOW:
                start += 1
            hosts = {e.host for e in evs[start:end + 1]}
            count = end - start + 1
            if len(hosts) > best or (len(hosts) == best and count > best_count):
                best = len(hosts)
                best_count = count
                best_start, best_end = evs[start].timestamp, ev.timestamp
        if best < CROSS_HOST_MIN_HOSTS:
            continue
        window_evs = [e for e in evs if best_start <= e.timestamp <= best_end]
        ips = sorted({e.source_ip for e in window_evs if e.source_ip})
        alerts.append(Alert(
            rule="REPEATED_FAILED_ACROSS_HOSTS",
            severity="High",
            title=f"User {user} failed logins on {best} hosts",
            source_ip=ips[0] if ips else "",
            user=user,
            first_seen=_fmt(best_start),
            last_seen=_fmt(best_end),
            count=len(window_evs),
            evidence=[f"{len(window_evs)} failed logins across {best} hosts in 10 minutes",
                      f"source IP(s): {', '.join(ips) or 'unknown'}"],
            summary=f"User {user} failed to log in on {best} hosts "
                    f"between {_fmt(best_start)} and {_fmt(best_end)}.",
        ))
    return alerts


def detect_odd_hour_login(events):
    """Successful login between 00:00 and 04:59."""
    alerts = []
    grouped = defaultdict(list)
    for ev in events:
        if ev.event_type == "login_success" and ODD_HOUR_START <= ev.timestamp.hour < ODD_HOUR_END:
            grouped[(ev.user, ev.source_ip)].append(ev)
    for (user, ip), evs in sorted(grouped.items()):
        evs.sort(key=lambda e: e.timestamp)
        alerts.append(Alert(
            rule="ODD_HOUR_LOGIN",
            severity="Medium",
            title=f"Odd-hour login by {user} from {ip}",
            source_ip=ip,
            user=user,
            host=evs[0].host,
            first_seen=_fmt(evs[0].timestamp),
            last_seen=_fmt(evs[-1].timestamp),
            count=len(evs),
            evidence=[f"{len(evs)} successful login(s) between 00:00 and 05:00"],
            summary=f"User {user} logged in successfully from {ip} at {_fmt(evs[0].timestamp)} "
                    f"(odd hours).",
        ))
    return alerts


DETECTORS = [
    detect_brute_force,
    detect_port_scan,
    detect_suspicious_outbound,
    detect_repeated_failed_across_hosts,
    detect_odd_hour_login,
]

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def detect_all(events):
    """Run every rule and return alerts sorted Critical first, then by rule."""
    alerts = []
    for detector in DETECTORS:
        alerts.extend(detector(events))
    alerts.sort(key=lambda a: (SEVERITY_ORDER[a.severity], a.rule, a.source_ip))
    return alerts

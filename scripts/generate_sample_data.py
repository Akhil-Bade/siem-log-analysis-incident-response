#!/usr/bin/env python3
"""Generate the three synthetic log datasets in data/.

All users, hosts, IPs and times are invented. Internal addresses use
10.0.0.0/24; attacker-style addresses use the TEST-NET ranges
203.0.113.0/24 and 198.51.100.0/24, which are reserved for documentation
and are not real attacker IPs.

Deterministic: the same seed (42) always produces the same files, so
the alert counts in docs/TEST_RESULTS.md are reproducible.

Datasets:
- normal_day.log:      a normal working day, 09:00-17:00, no alert should fire.
- attack_scenario.log: normal background + brute force, port scan,
                       suspicious outbound, cross-host failures, odd-hour login.
- mixed_day.log:       normal background + a small brute force, one
                       suspicious outbound, one odd-hour login.
"""

import os
import random
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "data")

USERS = ["alice", "bob", "carol", "dave"]
INTERNAL_IPS = [f"10.0.0.{n}" for n in range(5, 21)]
HOSTS = ["web01", "web02", "db01"]
EXTERNAL_IPS = ["93.184.216.34", "142.250.80.46", "151.101.1.140"]
PATHS = ["/dashboard", "/profile", "/search", "/api/status", "/home"]


def _fmt(ts):
    return ts.strftime("%Y-%m-%d %H:%M:%S")


def auth_failed(ts, host, user, ip):
    return f"{_fmt(ts)} {host} sshd[2141]: Failed password for {user} from {ip} port {50000 + (sum(ip.encode()) % 1000)} ssh2"


def auth_ok(ts, host, user, ip):
    return f"{_fmt(ts)} {host} sshd[2141]: Accepted password for {user} from {ip} port {50000 + (sum(ip.encode()) % 1000)} ssh2"


def firewall(ts, action, src, sport, dst, dport):
    return f"{_fmt(ts)} fw01 firewall: {action} TCP {src}:{sport} -> {dst}:{dport}"


def web(ts, host, ip, path, status, size=2048):
    return f"{_fmt(ts)} {host} httpd: {ip} GET {path} {status} {size}"


def endpoint_out(ts, host, src, dst, dport, proc="powershell.exe"):
    return f"{_fmt(ts)} {host} endpoint: outbound connection from {src} to {dst}:{dport} by {proc}"


def endpoint_proc(ts, host, proc, user, parent="explorer.exe"):
    return f"{_fmt(ts)} {host} endpoint: process {proc} started by {user} parent={parent}"


def background(rng, day, start_hour, end_hour, count, user_ips):
    """Normal-looking traffic: logins, web requests, firewall allows."""
    lines = []
    start = datetime(2026, 12, 7, start_hour, 0, 0)
    span = (end_hour - start_hour) * 3600
    for _ in range(count):
        ts = start + timedelta(seconds=rng.randrange(span))
        user = rng.choice(USERS)
        ip = user_ips[user]
        host = rng.choice(HOSTS)
        kind = rng.random()
        if kind < 0.30:
            lines.append(auth_ok(ts, host, user, ip))
        elif kind < 0.65:
            lines.append(web(ts, host, ip, rng.choice(PATHS), 200))
        elif kind < 0.85:
            lines.append(firewall(ts, "ALLOW", ip, rng.randrange(40000, 60000),
                                  rng.choice(EXTERNAL_IPS), rng.choice([443, 80, 53])))
        else:
            lines.append(endpoint_proc(ts, host, rng.choice(["chrome.exe", "outlook.exe", "code.exe"]), user))
    return lines


def isolated_failures(rng, day):
    """A few single failed logins, far apart — below every threshold."""
    lines = []
    for hour, user, host in [(10, "alice", "web01"), (13, "bob", "web02"),
                             (15, "carol", "db01"), (16, "dave", "web01")]:
        ts = datetime(2026, 12, 7, hour, rng.randrange(60), rng.randrange(60))
        lines.append(auth_failed(ts, host, user, {"alice": "10.0.0.5", "bob": "10.0.0.6",
                                                  "carol": "10.0.0.7", "dave": "10.0.0.8"}[user]))
    return lines


def normal_day():
    rng = random.Random(42)
    user_ips = {"alice": "10.0.0.5", "bob": "10.0.0.6", "carol": "10.0.0.7", "dave": "10.0.0.8"}
    lines = background(rng, 7, 9, 17, 260, user_ips)
    lines += isolated_failures(rng, 7)
    lines.sort()
    return lines


def attack_scenario():
    rng = random.Random(42)
    user_ips = {"alice": "10.0.0.5", "bob": "10.0.0.6", "carol": "10.0.0.7", "dave": "10.0.0.8"}
    lines = background(rng, 7, 9, 17, 120, user_ips)
    lines += isolated_failures(rng, 7)

    # 1. Brute force: 25 failed logins for admin from 203.0.113.45, 10:00-10:09.
    for i in range(25):
        ts = datetime(2026, 12, 7, 10, 0, 0) + timedelta(seconds=i * 22)
        lines.append(auth_failed(ts, "web01", "admin", "203.0.113.45"))
    # 2. Port scan: 15 distinct ports to 10.0.0.8 from 198.51.100.23, 10:20-10:24.
    for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 5900, 8080, 8443]):
        ts = datetime(2026, 12, 7, 10, 20, 0) + timedelta(seconds=i * 16)
        lines.append(firewall(ts, "DENY", "198.51.100.23", 40000 + i, "10.0.0.8", port))
    # 3. Suspicious outbound: powershell on host01 to 203.0.113.99:4444, 3 times, 10:30.
    for i in range(3):
        ts = datetime(2026, 12, 7, 10, 30, 0) + timedelta(seconds=i * 30)
        lines.append(endpoint_out(ts, "host01", "10.0.0.9", "203.0.113.99", 4444))
        lines.append(firewall(ts, "ALLOW", "10.0.0.9", 51000 + i, "203.0.113.99", 4444))
    # 4. Repeated failed logins across hosts: user "deploy" fails 3x on each
    #    of web01, web02, db01, from a different source IP per host, 10:40-10:49.
    #    Each IP only fails 3 times, so this does NOT trigger BRUTE_FORCE.
    for j, host in enumerate(["web01", "web02", "db01"]):
        for i in range(3):
            ts = datetime(2026, 12, 7, 10, 40, 0) + timedelta(minutes=j * 3, seconds=i * 20)
            lines.append(auth_failed(ts, host, "deploy", f"203.0.113.{70 + j}"))
    # 5. Odd-hour login: bob logs in successfully at 02:14 from his normal IP.
    lines.append(auth_ok(datetime(2026, 12, 7, 2, 14, 0), "web01", "bob", "10.0.0.6"))

    lines.sort()
    return lines


def mixed_day():
    rng = random.Random(7)
    user_ips = {"alice": "10.0.0.5", "bob": "10.0.0.6", "carol": "10.0.0.7", "dave": "10.0.0.8"}
    lines = background(rng, 7, 9, 17, 200, user_ips)
    lines += isolated_failures(rng, 7)
    # Small brute force: 6 failed logins for alice from 203.0.113.60, 11:00-11:04.
    for i in range(6):
        ts = datetime(2026, 12, 7, 11, 0, 0) + timedelta(seconds=i * 45)
        lines.append(auth_failed(ts, "web01", "alice", "203.0.113.60"))
    # One suspicious outbound: 198.51.100.77:6667 from 10.0.0.11, 11:20.
    ts = datetime(2026, 12, 7, 11, 20, 0)
    lines.append(endpoint_out(ts, "host01", "10.0.0.11", "198.51.100.77", 6667, proc="cmd.exe"))
    lines.append(firewall(ts, "ALLOW", "10.0.0.11", 51234, "198.51.100.77", 6667))
    # Odd-hour login: carol at 03:30.
    lines.append(auth_ok(datetime(2026, 12, 7, 3, 30, 0), "web02", "carol", "10.0.0.7"))
    lines.sort()
    return lines


def main():
    os.makedirs(DATA, exist_ok=True)
    datasets = {
        "normal_day.log": normal_day(),
        "attack_scenario.log": attack_scenario(),
        "mixed_day.log": mixed_day(),
    }
    for name, lines in datasets.items():
        path = os.path.join(DATA, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"Wrote {len(lines)} synthetic log lines to {path}")


if __name__ == "__main__":
    main()

"""Tests for src/parser.py — normalisation of the four synthetic log types."""

import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import parse_line, parse_file, is_failed_login, is_successful_login

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

AUTH_FAIL = "2026-12-07 09:12:03 web01 sshd[2141]: Failed password for alice from 10.0.0.12 port 52441 ssh2"
AUTH_OK = "2026-12-07 09:12:03 web01 sshd[2141]: Accepted password for bob from 10.0.0.5 port 52442 ssh2"
FIREWALL = "2026-12-07 09:12:03 fw01 firewall: ALLOW TCP 10.0.0.5:52341 -> 93.184.216.34:443"
FIREWALL_DENY = "2026-12-07 09:12:03 fw01 firewall: DENY TCP 203.0.113.45:40001 -> 10.0.0.8:22"
WEB_401 = "2026-12-07 09:12:03 web01 httpd: 203.0.113.45 GET /login 401 512"
WEB_200 = "2026-12-07 09:12:03 web01 httpd: 10.0.0.5 GET /dashboard 200 2048"
ENDPOINT_OUT = "2026-12-07 09:12:03 host01 endpoint: outbound connection from 10.0.0.5 to 203.0.113.99:4444 by powershell.exe"
ENDPOINT_PROC = "2026-12-07 09:12:03 host01 endpoint: process powershell.exe started by alice parent=explorer.exe"


def test_auth_failed_parses():
    ev = parse_line(AUTH_FAIL)
    assert ev.source_type == "auth" and ev.event_type == "login_failed"
    assert ev.user == "alice" and ev.source_ip == "10.0.0.12" and ev.host == "web01"
    assert ev.timestamp == datetime(2026, 12, 7, 9, 12, 3)
    assert is_failed_login(ev) and not is_successful_login(ev)


def test_auth_success_parses():
    ev = parse_line(AUTH_OK)
    assert ev.event_type == "login_success" and ev.user == "bob"
    assert is_successful_login(ev) and not is_failed_login(ev)


def test_firewall_allow_parses():
    ev = parse_line(FIREWALL)
    assert ev.source_type == "firewall" and ev.event_type == "connection"
    assert ev.source_ip == "10.0.0.5" and ev.dest_ip == "93.184.216.34"
    assert ev.dest_port == 443 and ev.action == "ALLOW"


def test_firewall_deny_parses():
    ev = parse_line(FIREWALL_DENY)
    assert ev.action == "DENY" and ev.dest_port == 22 and ev.dest_ip == "10.0.0.8"


def test_web_login_401_is_failed_login():
    ev = parse_line(WEB_401)
    assert ev.source_type == "web" and ev.event_type == "login_failed"
    assert ev.source_ip == "203.0.113.45"


def test_web_dashboard_200_is_http_request():
    ev = parse_line(WEB_200)
    assert ev.event_type == "http_request" and ev.action == "200"


def test_endpoint_outbound_parses():
    ev = parse_line(ENDPOINT_OUT)
    assert ev.source_type == "endpoint" and ev.event_type == "outbound"
    assert ev.dest_ip == "203.0.113.99" and ev.dest_port == 4444


def test_endpoint_process_parses():
    ev = parse_line(ENDPOINT_PROC)
    assert ev.event_type == "process_start" and ev.user == "alice"
    assert "powershell.exe" in ev.detail


def test_unparseable_line_returns_none():
    assert parse_line("this is not a log line at all") is None
    assert parse_line("") is None
    assert parse_line("2026-12-07 09:12:03 web01 sshd: something else happened") is None


def test_parse_file_counts_and_sorts(tmp_path):
    path = tmp_path / "sample.log"
    path.write_text(f"{WEB_200}\n{AUTH_FAIL}\nnot a log line\n{FIREWALL}\n")
    events, skipped = parse_file(str(path))
    assert len(events) == 3 and skipped == 1
    assert events[0].timestamp <= events[1].timestamp <= events[2].timestamp

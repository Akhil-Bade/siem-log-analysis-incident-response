"""Tests for src/detector.py — each rule, thresholds, and the sample datasets."""

import os
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import Event, parse_file
from src.detector import (detect_all, detect_brute_force, detect_port_scan,
                          detect_suspicious_outbound,
                          detect_repeated_failed_across_hosts, detect_odd_hour_login)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = datetime(2026, 12, 7, 10, 0, 0)


def _failed(ip, user="alice", host="web01", at=None):
    return Event(timestamp=at or BASE, source_type="auth", event_type="login_failed",
                 source_ip=ip, user=user, host=host)


def _success(ip, user="bob", host="web01", at=None):
    return Event(timestamp=at or BASE, source_type="auth", event_type="login_success",
                 source_ip=ip, user=user, host=host)


def _conn(ip, dst, port, at=None):
    return Event(timestamp=at or BASE, source_type="firewall", event_type="connection",
                 source_ip=ip, dest_ip=dst, dest_port=port, host="fw01")


def test_brute_force_25_failures_is_critical():
    evs = [_failed("203.0.113.45", at=BASE + timedelta(seconds=i * 22)) for i in range(25)]
    alerts = detect_brute_force(evs)
    assert len(alerts) == 1
    assert alerts[0].severity == "Critical" and alerts[0].count == 25
    assert alerts[0].source_ip == "203.0.113.45"


def test_brute_force_6_failures_is_high():
    evs = [_failed("203.0.113.60", at=BASE + timedelta(seconds=i * 45)) for i in range(6)]
    alerts = detect_brute_force(evs)
    assert len(alerts) == 1 and alerts[0].severity == "High" and alerts[0].count == 6


def test_brute_force_4_failures_is_no_alert():
    evs = [_failed("10.0.0.5", at=BASE + timedelta(seconds=i * 30)) for i in range(4)]
    assert detect_brute_force(evs) == []


def test_brute_force_spread_over_an_hour_is_no_alert():
    evs = [_failed("10.0.0.5", at=BASE + timedelta(minutes=i * 15)) for i in range(6)]
    assert detect_brute_force(evs) == []


def test_brute_force_groups_by_ip():
    evs = ([_failed("1.1.1.1", at=BASE + timedelta(seconds=i * 20)) for i in range(6)] +
           [_failed("2.2.2.2", at=BASE + timedelta(seconds=i * 20)) for i in range(6)])
    alerts = detect_brute_force(evs)
    assert len(alerts) == 2
    assert {a.source_ip for a in alerts} == {"1.1.1.1", "2.2.2.2"}


def test_port_scan_15_ports_is_high():
    ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 3306, 3389, 5432, 5900, 8080, 8443]
    evs = [_conn("198.51.100.23", "10.0.0.8", p, at=BASE + timedelta(seconds=i * 16))
           for i, p in enumerate(ports)]
    alerts = detect_port_scan(evs)
    assert len(alerts) == 1 and alerts[0].severity == "High" and alerts[0].count == 15


def test_port_scan_3_ports_is_no_alert():
    evs = [_conn("10.0.0.5", "93.184.216.34", p, at=BASE + timedelta(seconds=i * 10))
           for i, p in enumerate([80, 443, 53])]
    assert detect_port_scan(evs) == []


def test_port_scan_counts_distinct_ports_not_events():
    # 20 events but only 3 distinct ports -> not a scan.
    evs = [_conn("10.0.0.5", "93.184.216.34", [80, 443, 53][i % 3],
                 at=BASE + timedelta(seconds=i * 5)) for i in range(20)]
    assert detect_port_scan(evs) == []


def test_suspicious_outbound_bad_ip():
    evs = [_conn("10.0.0.9", "203.0.113.99", 4444, at=BASE)]
    alerts = detect_suspicious_outbound(evs)
    assert len(alerts) == 1 and alerts[0].severity == "High"


def test_suspicious_outbound_bad_port_external():
    evs = [_conn("10.0.0.11", "198.51.100.77", 6667, at=BASE)]
    assert len(detect_suspicious_outbound(evs)) == 1


def test_suspicious_outbound_normal_https_is_no_alert():
    evs = [_conn("10.0.0.5", "93.184.216.34", 443, at=BASE)]
    assert detect_suspicious_outbound(evs) == []


def test_suspicious_outbound_internal_4444_is_no_alert():
    # Port 4444 to an internal host is not flagged — only external destinations.
    evs = [_conn("10.0.0.5", "10.0.0.9", 4444, at=BASE)]
    assert detect_suspicious_outbound(evs) == []


def test_cross_host_3_hosts_is_high():
    evs = []
    for j, host in enumerate(["web01", "web02", "db01"]):
        for i in range(3):
            evs.append(_failed(f"203.0.113.{70 + j}", user="deploy", host=host,
                               at=BASE + timedelta(minutes=j * 3, seconds=i * 20)))
    alerts = detect_repeated_failed_across_hosts(evs)
    assert len(alerts) == 1 and alerts[0].severity == "High" and alerts[0].user == "deploy"


def test_cross_host_2_hosts_is_no_alert():
    evs = []
    for host in ["web01", "web02"]:
        for i in range(4):
            evs.append(_failed("203.0.113.70", user="deploy", host=host,
                               at=BASE + timedelta(seconds=i * 20)))
    assert detect_repeated_failed_across_hosts(evs) == []


def test_odd_hour_login_is_medium():
    evs = [_success("10.0.0.6", at=datetime(2026, 12, 7, 2, 14, 0))]
    alerts = detect_odd_hour_login(evs)
    assert len(alerts) == 1 and alerts[0].severity == "Medium"


def test_daytime_login_is_no_odd_hour_alert():
    evs = [_success("10.0.0.6", at=datetime(2026, 12, 7, 10, 14, 0))]
    assert detect_odd_hour_login(evs) == []


def test_detect_all_sorted_critical_first():
    evs = ([_failed("203.0.113.45", at=BASE + timedelta(seconds=i * 22)) for i in range(25)] +
           [_success("10.0.0.6", at=datetime(2026, 12, 7, 2, 14, 0))])
    alerts = detect_all(evs)
    assert alerts[0].severity == "Critical" and alerts[0].rule == "BRUTE_FORCE"
    assert alerts[-1].severity == "Medium"


def test_normal_day_has_no_alerts():
    events, skipped = parse_file(os.path.join(ROOT, "data", "normal_day.log"))
    assert skipped == 0
    assert detect_all(events) == []


def test_attack_scenario_alert_counts():
    events, skipped = parse_file(os.path.join(ROOT, "data", "attack_scenario.log"))
    assert skipped == 0
    alerts = detect_all(events)
    by_rule = {a.rule: a for a in alerts}
    assert len(alerts) == 5
    assert by_rule["BRUTE_FORCE"].severity == "Critical" and by_rule["BRUTE_FORCE"].count == 25
    assert by_rule["PORT_SCAN"].count == 15
    assert by_rule["SUSPICIOUS_OUTBOUND"].count == 6  # 3 endpoint + 3 firewall
    assert by_rule["REPEATED_FAILED_ACROSS_HOSTS"].count == 9
    assert by_rule["ODD_HOUR_LOGIN"].severity == "Medium"


def test_mixed_day_alert_counts():
    events, skipped = parse_file(os.path.join(ROOT, "data", "mixed_day.log"))
    assert skipped == 0
    alerts = detect_all(events)
    by_rule = {a.rule: a for a in alerts}
    assert len(alerts) == 3
    assert by_rule["BRUTE_FORCE"].severity == "High" and by_rule["BRUTE_FORCE"].count == 6
    assert by_rule["SUSPICIOUS_OUTBOUND"].count == 2
    assert by_rule["ODD_HOUR_LOGIN"].severity == "Medium"

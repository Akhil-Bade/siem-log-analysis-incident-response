"""Tests for src/database.py and src/triage.py — storage, triage, timeline, playbooks."""

import os
import sys
from datetime import datetime

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import Event, parse_file
from src.detector import Alert, detect_all
from src.database import (init_db, save_events, save_alerts, count_events,
                          count_alerts, search_events, list_alerts, get_alert)
from src.triage import (set_status, add_note, get_notes, get_timeline,
                        get_playbook, TRIAGE_STATUSES, PLAYBOOKS)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = datetime(2026, 12, 7, 10, 0, 0)


def _conn(tmp_path):
    return init_db(str(tmp_path / "test.db"))


def _alert():
    return Alert(rule="BRUTE_FORCE", severity="Critical",
                 title="Brute-force login attempts from 203.0.113.45",
                 source_ip="203.0.113.45", user="admin", host="web01",
                 first_seen="2026-12-07 10:00:00", last_seen="2026-12-07 10:09:00",
                 count=25, evidence=["25 failed logins in 10 minutes"], summary="x")


def test_save_and_count_events(tmp_path):
    conn = _conn(tmp_path)
    ev = Event(timestamp=BASE, source_type="auth", event_type="login_failed",
               source_ip="10.0.0.5", user="alice", host="web01")
    save_events(conn, [ev])
    assert count_events(conn) == 1


def test_save_alerts_returns_ids_and_defaults_to_new(tmp_path):
    conn = _conn(tmp_path)
    ids = save_alerts(conn, [_alert()])
    assert len(ids) == 1
    stored = get_alert(conn, ids[0])
    assert stored["status"] == "New" and stored["severity"] == "Critical"
    assert stored["evidence"] == ["25 failed logins in 10 minutes"]


def test_search_events_by_ip_and_user(tmp_path):
    conn = _conn(tmp_path)
    events, _ = parse_file(os.path.join(ROOT, "data", "attack_scenario.log"))
    save_events(conn, events)
    by_ip = search_events(conn, source_ip="203.0.113.45")
    assert len(by_ip) == 25 and all(e["source_ip"] == "203.0.113.45" for e in by_ip)
    by_user = search_events(conn, user="deploy")
    assert len(by_user) == 9
    by_type = search_events(conn, event_type="login_failed")
    assert len(by_type) > 25
    empty = search_events(conn, source_ip="1.2.3.4")
    assert empty == []


def test_list_alerts_filters_by_severity(tmp_path):
    conn = _conn(tmp_path)
    events, _ = parse_file(os.path.join(ROOT, "data", "attack_scenario.log"))
    save_alerts(conn, detect_all(events))
    assert len(list_alerts(conn)) == 5
    assert len(list_alerts(conn, severity="Critical")) == 1
    assert len(list_alerts(conn, severity="High")) == 3
    assert len(list_alerts(conn, severity="Medium")) == 1
    assert len(list_alerts(conn, status="New")) == 5


def test_set_status_valid_and_invalid(tmp_path):
    conn = _conn(tmp_path)
    alert_id = save_alerts(conn, [_alert()])[0]
    assert set_status(conn, alert_id, "Investigating") is True
    assert get_alert(conn, alert_id)["status"] == "Investigating"
    assert set_status(conn, alert_id, "Resolved") is True
    with pytest.raises(ValueError):
        set_status(conn, alert_id, "Closed")
    with pytest.raises(ValueError):
        set_status(conn, 9999, "Resolved")


def test_all_triage_statuses_are_accepted(tmp_path):
    conn = _conn(tmp_path)
    alert_id = save_alerts(conn, [_alert()])[0]
    for status in TRIAGE_STATUSES:
        set_status(conn, alert_id, status)
        assert get_alert(conn, alert_id)["status"] == status


def test_add_note_and_get_notes(tmp_path):
    conn = _conn(tmp_path)
    alert_id = save_alerts(conn, [_alert()])[0]
    add_note(conn, alert_id, "analyst", "Confirmed with the user — not them.")
    notes = get_notes(conn, alert_id)
    assert len(notes) == 1 and notes[0]["author"] == "analyst"
    assert "not them" in notes[0]["note"]
    with pytest.raises(ValueError):
        add_note(conn, 9999, "analyst", "nope")


def test_timeline_contains_the_attack_events(tmp_path):
    conn = _conn(tmp_path)
    events, _ = parse_file(os.path.join(ROOT, "data", "attack_scenario.log"))
    save_events(conn, events)
    ids = save_alerts(conn, detect_all(events))
    # The brute-force alert is first (Critical, sorted first).
    alert, timeline = get_timeline(conn, ids[0])
    assert alert["rule"] == "BRUTE_FORCE"
    assert len(timeline) == 25
    assert all(e["source_ip"] == "203.0.113.45" for e in timeline)


def test_timeline_missing_alert(tmp_path):
    conn = _conn(tmp_path)
    alert, timeline = get_timeline(conn, 9999)
    assert alert is None and timeline == []


def test_playbook_exists_for_every_rule():
    for rule in ("BRUTE_FORCE", "PORT_SCAN", "SUSPICIOUS_OUTBOUND",
                 "REPEATED_FAILED_ACROSS_HOSTS", "ODD_HOUR_LOGIN"):
        playbook = get_playbook(rule)
        assert playbook is not None
        for phase in ("contain", "investigate", "eradicate", "recover", "lessons_learned"):
            assert playbook[phase], f"{rule} missing {phase}"
    assert get_playbook("NO_SUCH_RULE") is None
    assert set(PLAYBOOKS) == {"BRUTE_FORCE", "PORT_SCAN", "SUSPICIOUS_OUTBOUND",
                              "REPEATED_FAILED_ACROSS_HOSTS", "ODD_HOUR_LOGIN"}

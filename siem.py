#!/usr/bin/env python3
"""SIEM Log Analysis & Incident Response Lab — CLI.

Ingest a synthetic log file, normalise it, store events in SQLite,
run the detection rules, store the alerts, and print / write a report.

Exit codes: 0 = no Critical or High alert, 1 = at least one Critical
or High alert, 2 = the log file was missing or unusable.

Usage:
  python siem.py data/attack_scenario.log
  python siem.py data/normal_day.log --json reports/normal_day.json --md reports/normal_day.md
  python siem.py data/attack_scenario.log --quiet
  python siem.py data/attack_scenario.log --list-alerts
  python siem.py data/attack_scenario.log --timeline 1
  python siem.py data/attack_scenario.log --playbook BRUTE_FORCE
  python siem.py data/attack_scenario.log --triage 1 Investigating --note "Checking with bob"
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.parser import parse_file  # noqa: E402
from src.detector import detect_all  # noqa: E402
from src.database import init_db, save_events, save_alerts, list_alerts, clear_all  # noqa: E402
from src.report import build_summary, console_report, write_reports  # noqa: E402
from src.triage import get_playbook, get_timeline, set_status, add_note, TRIAGE_STATUSES  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description="SIEM log analysis (synthetic lab data only)")
    parser.add_argument("logfile", help="Path to a synthetic log file")
    parser.add_argument("--db", default=None, help="SQLite database path (default: data/siem.db)")
    parser.add_argument("--json", default=None, help="Write JSON report to this path")
    parser.add_argument("--md", default=None, help="Write Markdown report to this path")
    parser.add_argument("--quiet", action="store_true", help="Print only a one-line summary")
    parser.add_argument("--list-alerts", action="store_true", help="List stored alerts and exit")
    parser.add_argument("--timeline", type=int, default=None, metavar="ALERT_ID",
                        help="Show the incident timeline for an alert")
    parser.add_argument("--playbook", default=None, metavar="RULE",
                        help="Show the incident response playbook for a rule")
    parser.add_argument("--triage", nargs=2, default=None, metavar=("ALERT_ID", "STATUS"),
                        help="Set an alert's triage status")
    parser.add_argument("--note", default=None, help="Note text to attach with --triage")
    args = parser.parse_args(argv)

    if args.playbook:
        playbook = get_playbook(args.playbook)
        if playbook is None:
            print(f"Error: No playbook for rule {args.playbook!r}")
            return 2
        print(f"Playbook: {playbook['name']} ({args.playbook})")
        for phase in ("contain", "investigate", "eradicate", "recover", "lessons_learned"):
            print(f"\n{phase.replace('_', ' ').title()}:")
            for step in playbook[phase]:
                print(f"  - {step}")
        return 0

    if not os.path.isfile(args.logfile):
        print(f"Error: Log file not found: {args.logfile}")
        return 2

    db_path = args.db or os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      "data", "siem.db")
    conn = init_db(db_path)

    # Query modes work on what is already stored — they must NOT re-ingest,
    # or every run would duplicate the events and alerts in the database.
    is_query = args.triage or args.timeline is not None or args.list_alerts
    if is_query:
        if args.triage:
            try:
                alert_id = int(args.triage[0])
                set_status(conn, alert_id, args.triage[1])
                if args.note:
                    add_note(conn, alert_id, "analyst", args.note)
                print(f"Alert {alert_id} set to {args.triage[1]}")
            except ValueError as exc:
                print(f"Error: {exc}")
                return 2
            return 0
        if args.timeline is not None:
            alert, timeline = get_timeline(conn, args.timeline)
            if alert is None:
                print(f"Error: No alert with id {args.timeline}")
                return 2
            print(f"Timeline for alert {alert['id']}: [{alert['severity']}] {alert['title']}")
            print(f"Window: {alert['first_seen']} to {alert['last_seen']} (status: {alert['status']})")
            for ev in timeline:
                print(f"  {ev['timestamp']} {ev['source_type']}/{ev['event_type']} "
                      f"{ev['source_ip']} {ev['user']} {ev['host']} {ev['detail']}")
            print(f"  ({len(timeline)} events in timeline)")
            return 0
        if args.list_alerts:
            for alert in list_alerts(conn):
                print(f"  [{alert['severity']}] #{alert['id']} {alert['rule']}: {alert['title']} "
                      f"— {alert['status']}")
            return 0

    # Normal run: clear the old rows first, so re-running is idempotent.
    clear_all(conn)
    events, skipped = parse_file(args.logfile)
    if skipped:
        print(f"Warning: skipped {skipped} unparseable line(s)")
    save_events(conn, events)
    alerts = detect_all(events)
    save_alerts(conn, alerts)

    statuses = [a["status"] for a in list_alerts(conn)]
    summary = build_summary(events, alerts, triage_statuses=statuses)
    if args.quiet:
        by_sev = summary["by_severity"]
        print(f"{os.path.basename(args.logfile)}: {len(events)} events, {len(alerts)} alerts "
              f"(Critical {by_sev['Critical']}, High {by_sev['High']}, "
              f"Medium {by_sev['Medium']}, Low {by_sev['Low']})")
    else:
        print(console_report(summary))
    written = write_reports(summary, os.path.basename(args.logfile),
                            json_path=args.json, md_path=args.md)
    for path in written:
        print(f"Wrote {path}")

    has_serious = any(a.severity in ("Critical", "High") for a in alerts)
    return 1 if has_serious else 0


if __name__ == "__main__":
    sys.exit(main())

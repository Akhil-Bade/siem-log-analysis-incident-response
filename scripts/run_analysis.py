#!/usr/bin/env python3
"""Parse -> detect -> save alerts (CLI wrapper used in the docs).

Run from the project root:  python scripts/run_analysis.py [logfile]
Default: data/attack_scenario.log
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from src.parser import parse_file  # noqa: E402
from src.detector import detect_all  # noqa: E402
from src.database import init_db, save_events, save_alerts  # noqa: E402
from src.report import build_summary, console_report  # noqa: E402


def main():
    logfile = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "data", "attack_scenario.log")
    db_path = os.path.join(ROOT, "data", "siem.db")
    # Start from a fresh database each run so counts are reproducible.
    if os.path.exists(db_path):
        os.remove(db_path)
    conn = init_db(db_path)
    events, skipped = parse_file(logfile)
    save_events(conn, events)
    alerts = detect_all(events)
    save_alerts(conn, alerts)
    print(f"Parsed {len(events)} events, skipped {skipped} lines")
    print(console_report(build_summary(events, alerts)))
    return 0


if __name__ == "__main__":
    sys.exit(main())

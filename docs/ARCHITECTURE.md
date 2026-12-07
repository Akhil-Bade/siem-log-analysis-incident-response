# Architecture

## Overview

```
Synthetic log files (data/*.log)
  auth (sshd) / firewall / web (httpd) / endpoint
      |
      v
  CLI (siem.py) — argparse, exit codes 0 / 1 / 2
      |
      v
  Parser (src/parser.py) — parse_line / parse_file
  Normalises every log type into one Event dataclass:
  timestamp, source_type, event_type, source_ip, dest_ip,
  dest_port, user, host, action, detail, raw
      |
      v
  SQLite (src/database.py) — data/siem.db
  events | alerts | notes
      |
      v
  Detection rules (src/detector.py) — 5 pure functions
  BRUTE_FORCE | PORT_SCAN | SUSPICIOUS_OUTBOUND |
  REPEATED_FAILED_ACROSS_HOSTS | ODD_HOUR_LOGIN
      |
      +--> Triage (src/triage.py)
      |    statuses, notes, timeline, playbooks
      |
      +--> Reports (src/report.py)
           console / JSON / Markdown from one summary dict
```

See `docs/architecture.png` for the diagram.

## Components

### Parser — `src/parser.py`

Five regular expressions, tried in order: auth, firewall, web, endpoint
outbound, endpoint process. A line that matches none returns `None` and
is counted as skipped. `parse_file` returns `(events, skipped)` and sorts
events by timestamp, so detection always sees them in time order even if
a log file is out of order.

The normalisation is the point of a SIEM: an sshd failure, a web 401 on
`/login`, and a firewall connection are all different text, but after
parsing they are all `Event`s with the same fields, so one rule can look
at failed logins from both auth and web logs.

### Database — `src/database.py`

Three tables:

- `events` — one row per parsed event, with the raw line kept for evidence.
- `alerts` — one row per alert, with rule, severity, title, source IP,
  user, host, first/last seen, count, evidence (JSON), summary, status.
- `notes` — triage notes attached to an alert, with author and timestamp.

`search_events` filters by source IP, user, event type, and time range.
`list_alerts` filters by status and severity, ordered Critical first.
`clear_all` empties all three tables so re-running an analysis on the
same database does not duplicate rows.

### Detection rules — `src/detector.py`

Each rule is a pure function: a list of events in, a list of `Alert`s out.
No I/O, no database, so each rule is unit-testable with hand-built events.

| Rule | Trigger | Severity |
|---|---|---|
| BRUTE_FORCE | >=5 failed logins from one IP in 10 min (5-9 High, >=10 Critical) | High / Critical |
| PORT_SCAN | >=8 distinct destination ports from one IP in 5 min | High |
| SUSPICIOUS_OUTBOUND | Connection to a known-bad IP, or to an external IP on port 4444/6667/1337/31337 | High |
| REPEATED_FAILED_ACROSS_HOSTS | One user fails on >=3 distinct hosts in 10 min | High |
| ODD_HOUR_LOGIN | Successful login 00:00-04:59 | Medium |

Sliding windows are used, not fixed clock windows: the brute-force rule
finds the largest number of failures inside *any* 10-minute window, so
an attack that starts at 10:07 is not split across two clock buckets.
Each rule emits at most one alert per key (IP, or user, or IP/dest/port),
using the worst window found, so a long attack does not flood the queue.

"Known-bad" destinations are two TEST-NET addresses (203.0.113.99 and
198.51.100.77) used in the synthetic data. They are documentation
addresses, not a real threat-intelligence feed — see LIMITATIONS.md.

### Triage — `src/triage.py`

- Statuses: `New`, `Investigating`, `Resolved`, `False Positive`.
  Any status can be set from any other (a Resolved alert can be reopened);
  an unknown status raises `ValueError`.
- Notes: free-text notes with an author, stored per alert.
- Timeline: for an alert, all events with the same source IP or the same
  user, within 5 minutes either side of the alert window, in time order.
- Playbooks: for each rule, a five-phase checklist — contain, investigate,
  eradicate, recover, lessons learned. The playbook is a starting point
  for a human analyst, not an automated response; nothing here blocks an
  IP or resets a password on its own.

### Reports — `src/report.py`

`build_summary` produces one dict: event count, alert count, counts by
severity, counts by rule, top 5 source IPs, top 5 users, counts by
triage status, and the full alert list. The console, JSON and Markdown
renderers all read that one dict, so the three formats can never
disagree with each other.

### CLI — `siem.py`

- Normal run: ingest, detect, store, print the report, write `--json` /
  `--md` files if requested. Exit 0 if no Critical/High alert, 1 if
  there is one, 2 if the log file is missing.
- `--list-alerts`, `--timeline <id>`, `--triage <id> <status>` (with
  optional `--note`): query commands. They work on what is already
  stored and do **not** re-ingest the log — re-ingesting would duplicate
  every event and alert. This was a real bug during the build; see
  DEVELOPMENT_LOG.md.
- `--playbook <rule>`: prints the playbook without needing a log file
  or a database.

## Data flow for one run

1. `siem.py data/attack_scenario.log` — 180 lines read.
2. `parse_file` — 180 events, 0 skipped.
3. `clear_all` + `save_events` + `save_alerts` — 180 events, 5 alerts
   in `data/siem.db`.
4. `detect_all` — 1 Critical, 3 High, 1 Medium.
5. `build_summary` + renderers — console report printed, JSON and
   Markdown written if requested.

## Why SQLite, not a real SIEM

A real SIEM (Splunk, Sentinel) is a managed service with its own query
language and ingestion pipeline. For a lab project, SQLite gives the
same shape — a queryable event store, an alert table, a triage workflow —
with no account, no cost, and no credentials, and every part of it can
be read and explained in an interview.

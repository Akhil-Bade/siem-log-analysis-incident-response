# Development log

What I built, in order, and what actually happened — including the failures.
Dates are December 2026. All data is synthetic.

## 1. Scaffold and core modules

- Created the project layout, a virtual environment (Python 3.12.3,
  matplotlib 3.9.2, pytest 8.3.4), and a local git repo as Akhil Reddy Bade.
- Wrote `src/parser.py` first: five regexes for auth, firewall, web and
  endpoint lines, all normalised into one `Event` dataclass. A line that
  matches nothing returns `None` and is counted as skipped, never forced
  into an event.

## 2. Detection rules

- Wrote `src/detector.py` as pure functions (events in, alerts out) so
  every rule is unit-testable without a database.
- Thresholds were chosen deliberately and written in the module docstring:
  brute force >=5 failures in 10 minutes (5-9 High, >=10 Critical),
  port scan >=8 distinct ports in 5 minutes, cross-host >=3 hosts in
  10 minutes, odd-hour login 00:00-04:59, suspicious outbound to a
  known-bad IP or an external IP on ports 4444/6667/1337/31337.
- The cross-host rule first counted only the first window that reached
  3 hosts, so an attack with 9 failures was reported as 7. I found this
  by running the attack scenario and comparing the count with the
  generator (9 injected failures). Fixed the rule to keep, among windows
  with the most distinct hosts, the one with the most failed logins.
  The count is now 9, and a regression test pins it.

## 3. Storage, triage, reports, CLI

- `src/database.py`: SQLite tables for events, alerts and notes, plus
  search by IP/user/type/time and alert listing by status/severity.
- `src/triage.py`: four triage statuses, notes, a timeline query
  (same IP or user, ±5 minutes around the alert window), and a
  five-phase playbook for each of the five rules.
- `src/report.py`: one summary dict rendered as console, JSON and
  Markdown, so the three formats can never disagree.
- `siem.py`: CLI with exit codes (0 = no Critical/High, 1 = Critical/High
  found, 2 = missing file or bad input).

## 4. Two real bugs found by running the CLI (not by the tests)

- **Duplicate rows on re-run.** The first CLI version re-ingested the log
  on every invocation, including `--list-alerts`, `--timeline` and
  `--triage`. Running the attack scenario three times produced 15 alerts
  in the database and a timeline with every event three times. I found
  this by running those commands by hand and reading the output.
  Fix: query commands no longer ingest at all, and a normal run clears
  the old rows first (`clear_all` in `src/database.py`), so re-running is
  idempotent. Added a regression test that runs the CLI twice on the
  same database and checks the alert list still has 5 rows.
- **Default database path pointed at the wrong directory.** `siem.py`
  used `dirname(dirname(abspath(__file__)))`, which is correct for a
  script in `scripts/` but wrong for a script at the project root — it
  pointed at `<workspace>/data/siem.db`, which does not exist, so the
  CLI crashed with `sqlite3.OperationalError: unable to open database
  file` whenever `--db` was omitted. The pytest CLI tests had always
  passed `--db`, so they never caught it; I caught it by running the
  documented quick-start commands exactly as written. Fix: one
  `dirname` in `siem.py`, for both the database path and the `sys.path`
  insert. Added a regression test that runs the CLI without `--db` and
  checks `<project>/data/siem.db` is created.

## 5. Sample data

- `scripts/generate_sample_data.py` (seeded, deterministic) writes three
  datasets: `normal_day.log` (264 lines, no alert should fire),
  `attack_scenario.log` (180 lines, 5 alerts), `mixed_day.log`
  (213 lines, 3 alerts). The attack events are injected explicitly at
  fixed times, not left to chance, so the alert counts are reproducible.
- One early mistake: the generator used Python's `hash()` for a port
  number, which is randomised per process. It did not affect any alert
  count (the port is not used by any rule), but it made the files
  non-reproducible. Changed it to a deterministic sum of the IP's bytes.

## 6. Diagrams and reports

- `scripts/make_diagrams.py` generates `docs/architecture.png` from the
  actual module layout and `docs/screenshots/alerts-by-type.png` from
  the real attack-scenario run. I opened both images and checked them
  visually — the chart shows 1 alert per rule, 180 events, 5 alerts.
- Ran the CLI on all three datasets and saved the JSON/Markdown reports
  in `reports/`.

## 7. Tests

- 53 pytest tests, all passing (see `docs/TEST_RESULTS.md` for the full
  output). The tests cover parsing of all four log types, each rule with
  a triggering and a non-triggering case, the thresholds, triage status
  changes and invalid statuses, timelines, playbooks, report generation,
  and the CLI exit codes.

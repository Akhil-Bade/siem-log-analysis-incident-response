# SIEM Log Analysis & Incident Response Lab

A hands-on, SIEM-style security project built with Python and SQLite — using
**only synthetic log data**.

It ingests synthetic auth, firewall, web and endpoint logs, normalises them
into a common event format, stores them in SQLite, runs five detection rules
(brute force, port scan, suspicious outbound, repeated failures across hosts,
odd-hour login), and gives an analyst a triage queue, an incident timeline,
and a response playbook for each alert type.

## Why I built this

I am transitioning into cybersecurity. During my December 2026 job search I
kept seeing the same tools in postings — Splunk, Microsoft Sentinel, SIEM,
SOC monitoring, incident response — and I wanted hands-on practice with the
workflow a SOC analyst actually uses, not just theory: collect logs → look
for patterns → investigate alerts → triage → document what happened.

So I built a small SIEM myself: log parsing, a database, detection rules,
alert triage, timelines, playbooks, and reports. I used AI as a tutor /
pair-programmer to help me write and debug the code, and I ran it, tested
it, and can walk through every file live. I am still a beginner, and this
project is how I am learning that workflow.

I do not claim any prior security job, degree, or experience I do not have.
This project is the evidence of what I *can* do now.

## What it does

- Parses synthetic auth (`sshd`), firewall, web (`httpd`) and endpoint logs
- Normalises them into one event format and stores them in SQLite
- Detects: brute-force logins, port scans, suspicious outbound connections,
  repeated failed logins across hosts, odd-hour logins
- Severity: **Critical, High, Medium, Low**
- Alert triage queue: **New / Investigating / Resolved / False Positive**, with notes
- Incident timeline for any alert (matching events, ±5 minutes)
- Incident response playbook per alert type: contain, investigate, eradicate,
  recover, lessons learned
- Event search by IP, user, event type, and time range
- Reports: console, JSON, Markdown, with counts by severity, top source IPs,
  top alert types, and triage status

## Architecture

```
Synthetic log files (data/*.log)
      |
      v
  Parser (src/parser.py) — normalise to Event
      |
      v
  SQLite (data/siem.db) — events + alerts + notes
      |
      v
  Detection rules (src/detector.py) — 5 rules
      |
      +--> Triage (src/triage.py) — status, notes, timeline, playbooks
      +--> Reports (src/report.py) — console / JSON / Markdown
      |
      v
  CLI (siem.py)
```

See `docs/ARCHITECTURE.md` and `docs/architecture.png` for the full diagram.

## Quick start

```bash
git clone <your-repo-url>
cd siem-log-analysis-incident-response

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python scripts/generate_sample_data.py
python scripts/run_analysis.py data/attack_scenario.log
# Parsed 180 events, 5 alerts: Critical 1, High 3, Medium 1
```

Full steps: see `docs/INSTALLATION.md`.

## Using it

```bash
# Analyse a log file (exit 1 if a Critical/High alert is found, 0 if not)
python siem.py data/attack_scenario.log
python siem.py data/normal_day.log --quiet
python siem.py data/mixed_day.log --json reports/mixed_day.json --md reports/mixed_day.md

# Work the alert queue (these commands do NOT re-ingest the log)
python siem.py data/attack_scenario.log --list-alerts
python siem.py data/attack_scenario.log --timeline 1
python siem.py data/attack_scenario.log --triage 1 Investigating --note "Checking with the user"
python siem.py data/attack_scenario.log --playbook BRUTE_FORCE
```

## Run the tests

```bash
python -m pytest -v
```

53 tests. See `docs/TEST_CASES.md` and `docs/TEST_RESULTS.md` for what passed,
what failed during the build, and known limitations.

## Project layout

```
siem.py                         CLI: ingest, detect, triage, timeline, reports
src/parser.py                   Parse auth / firewall / web / endpoint logs
src/detector.py                 5 detection rules
src/database.py                 SQLite storage + event/alert search
src/triage.py                   Triage statuses, notes, timelines, playbooks
src/report.py                   Console / JSON / Markdown reports
scripts/generate_sample_data.py Make the 3 synthetic datasets (seeded)
scripts/run_analysis.py         Parse -> detect -> save alerts (CLI wrapper)
scripts/make_diagrams.py        Generate docs/architecture.png + chart
tests/                          pytest tests (parser, detector, triage, report)
docs/                           Architecture, install, technical, tests,
                                limitations, future work, interview prep
data/*.log                      Synthetic logs (264 / 180 / 213 lines)
reports/                        Generated JSON + Markdown reports
```

## Push to GitHub

This repo is ready to push. Create an **empty** repo on GitHub first (do not add a README there), then:

```bash
git remote add origin https://github.com/<your-username>/siem-log-analysis-incident-response.git
git branch -M main
git push -u origin main
```

Change the git user name/email to your own GitHub email first if needed:
```bash
git config user.name "Your Name"
git config user.email "you@example.com"
```

See `docs/OWNERSHIP.md` for how to make this project yours and prove it.

## Known limitations

- Synthetic data only — it does not prove the rules work on real logs.
- Detection is rule-based with fixed thresholds; there is no machine learning
  and no baseline of "normal" per user or host.
- No real-time log tailing; run `siem.py` again to refresh.
- The "known-bad" destination list is two invented TEST-NET addresses, not a
  real threat-intelligence feed.

Full list: `docs/LIMITATIONS.md`. Future ideas: `docs/FUTURE.md`.

## Safety

All data is synthetic. No real logs, credentials, or systems were used or
attacked. Do not point this at a real production log without permission and
a proper review.

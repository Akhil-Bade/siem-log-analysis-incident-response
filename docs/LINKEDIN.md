# LinkedIn portfolio — SIEM Log Analysis & Incident Response Lab

## Professional project description

A SIEM-style log analysis and incident response lab built in Python and
SQLite, using only synthetic log data. It ingests auth, firewall, web and
endpoint logs, normalises them into a common event format, stores them in
SQLite, and runs five detection rules — brute-force logins, port scans,
suspicious outbound connections, repeated failed logins across hosts, and
odd-hour logins. Alerts are severity-ranked and go into a triage queue
(New / Investigating / Resolved / False Positive) with analyst notes, an
incident timeline for each alert, and a five-phase response playbook per
alert type. Reports are available as console, JSON and Markdown output.
Three deterministic sample datasets (normal day, attack scenario, mixed
day) and 53 pytest tests document exactly what the system does and does
not do. No real logs, systems or incidents were used.

## Suggested LinkedIn project entry (copy-paste)

- **Project name:** SIEM Log Analysis & Incident Response Lab
- **Association:** Self-directed portfolio project
- **Date:** December 2026
- **Project URL:** https://github.com/Akhil-DSec/siem-log-analysis-incident-response
- **Description:** Python and SQLite SIEM lab: ingests synthetic auth,
  firewall, web and endpoint logs, normalises them into a common event
  format, and runs five detection rules (brute force, port scan,
  suspicious outbound, cross-host failures, odd-hour login) with
  severity-ranked alerts. Includes an alert triage queue, incident
  timelines, per-rule incident response playbooks, and console/JSON/
  Markdown reports. 53 pytest tests; three sample datasets (normal,
  attack, mixed). All data is synthetic lab data.
- **Skills to attach:** Python, SIEM, SOC Analysis, Incident Response,
  Log Analysis, SQLite, Detection Engineering, pytest

## GitHub repository description

> SIEM log analysis & incident response lab — synthetic auth, firewall,
> web and endpoint logs normalised into SQLite, five detection rules
> with severity-ranked alerts, triage queue, incident timelines and
> response playbooks. Python, SQLite, pytest.

**Suggested topics:** siem, soc, incident-response, log-analysis,
detection-engineering, python, sqlite, pytest, cybersecurity

## Technical skills demonstrated

| Skill | Evidence in the project |
|---|---|
| Python | `siem.py`, `src/parser.py`, `src/detector.py`, `src/triage.py` |
| SIEM / log normalisation | `src/parser.py` — four log types into one `Event` format |
| Detection engineering | `src/detector.py` — five rules, thresholds, sliding windows |
| SQLite | `src/database.py` — events, alerts, notes; search and listing |
| Incident response | `src/triage.py` — playbooks for all five rules |
| Alert triage | Statuses, notes, timelines in `src/triage.py` and the CLI |
| Testing | 53 pytest tests in `tests/`, full output in `docs/TEST_RESULTS.md` |
| Technical writing | `docs/` — architecture, technical, test cases, limitations |

## Suggested professional project announcement

> I built a small SIEM to practise the workflow a SOC analyst actually
> uses — and I wanted to learn it by doing, not just reading.
>
> The SIEM Log Analysis & Incident Response Lab (Python + SQLite) takes
> synthetic auth, firewall, web and endpoint logs, normalises them into
> one event format, and runs five detection rules: brute-force logins,
> port scans, suspicious outbound connections, repeated failures across
> hosts, and odd-hour logins.
>
> Each alert goes into a triage queue with notes, an incident timeline,
> and a response playbook — contain, investigate, eradicate, recover,
> lessons learned. Reports come out as console, JSON or Markdown.
>
> On the attack scenario it finds 5 alerts from 180 events (1 Critical,
> 3 High, 1 Medium); on a normal day it finds none. 53 pytest tests,
> three sample datasets, and honest documentation of the limits — all
> synthetic lab data, no real logs.
>
> Repo: https://github.com/Akhil-DSec/siem-log-analysis-incident-response
>
> Next in the series: a vulnerability assessment and remediation tracker.

### Shorter version

> Built a SIEM lab in Python + SQLite: synthetic logs in, five detection
> rules, a triage queue with timelines and playbooks out. 53 tests, 3
> datasets, and the failures I hit along the way documented in the repo.
> https://github.com/Akhil-DSec/siem-log-analysis-incident-response

## Pre-posting checklist

- [ ] The repo is public and the README renders correctly.
- [ ] `docs/architecture.png` and `docs/screenshots/alerts-by-type.png`
      are in the repo.
- [ ] You have run the attack scenario yourself and can explain the
      5 alerts without notes.
- [ ] You can answer the first 10 questions in `docs/INTERVIEW_PREP.md`.
- [ ] Nothing in the post claims real logs, real incidents, or a
      measured detection rate.

# Test results

All results below are real, from running the commands on this machine. Nothing here is estimated or copied from another project.

## Environment

- Python 3.12.3
- pytest 8.3.4, matplotlib 3.9.2
- Command: `python -m pytest -v` from the project root
- Date run: 7 December 2026

## Test run

```
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-8.3.4, pluggy-1.7.0 -- /home/hatch/workspace/siem-log-analysis-incident-response/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/hatch/workspace/siem-log-analysis-incident-response
collecting ... collected 53 items

tests/test_detector.py::test_brute_force_25_failures_is_critical PASSED  [  1%]
tests/test_detector.py::test_brute_force_6_failures_is_high PASSED       [  3%]
tests/test_detector.py::test_brute_force_4_failures_is_no_alert PASSED   [  5%]
tests/test_detector.py::test_brute_force_spread_over_an_hour_is_no_alert PASSED [  7%]
tests/test_detector.py::test_brute_force_groups_by_ip PASSED             [  9%]
tests/test_detector.py::test_port_scan_15_ports_is_high PASSED           [ 11%]
tests/test_detector.py::test_port_scan_3_ports_is_no_alert PASSED        [ 13%]
tests/test_detector.py::test_port_scan_counts_distinct_ports_not_events PASSED [ 15%]
tests/test_detector.py::test_suspicious_outbound_bad_ip PASSED           [ 16%]
tests/test_detector.py::test_suspicious_outbound_bad_port_external PASSED [ 18%]
tests/test_detector.py::test_suspicious_outbound_normal_https_is_no_alert PASSED [ 20%]
tests/test_detector.py::test_suspicious_outbound_internal_4444_is_no_alert PASSED [ 22%]
tests/test_detector.py::test_cross_host_3_hosts_is_high PASSED           [ 24%]
tests/test_detector.py::test_cross_host_2_hosts_is_no_alert PASSED       [ 26%]
tests/test_detector.py::test_odd_hour_login_is_medium PASSED             [ 28%]
tests/test_detector.py::test_daytime_login_is_no_odd_hour_alert PASSED   [ 30%]
tests/test_detector.py::test_detect_all_sorted_critical_first PASSED     [ 32%]
tests/test_detector.py::test_normal_day_has_no_alerts PASSED             [ 33%]
tests/test_detector.py::test_attack_scenario_alert_counts PASSED         [ 35%]
tests/test_detector.py::test_mixed_day_alert_counts PASSED               [ 37%]
tests/test_parser.py::test_auth_failed_parses PASSED                     [ 39%]
tests/test_parser.py::test_auth_success_parses PASSED                    [ 41%]
tests/test_parser.py::test_firewall_allow_parses PASSED                  [ 43%]
tests/test_parser.py::test_firewall_deny_parses PASSED                   [ 45%]
tests/test_parser.py::test_web_login_401_is_failed_login PASSED          [ 47%]
tests/test_parser.py::test_web_dashboard_200_is_http_request PASSED      [ 49%]
tests/test_parser.py::test_endpoint_outbound_parses PASSED               [ 50%]
tests/test_parser.py::test_endpoint_process_parses PASSED                [ 52%]
tests/test_parser.py::test_unparseable_line_returns_none PASSED          [ 54%]
tests/test_parser.py::test_parse_file_counts_and_sorts PASSED            [ 56%]
tests/test_report.py::test_summary_attack_scenario PASSED                [ 58%]
tests/test_report.py::test_summary_normal_day PASSED                     [ 60%]
tests/test_report.py::test_summary_mixed_day PASSED                      [ 62%]
tests/test_report.py::test_console_report_contains_counts PASSED         [ 64%]
tests/test_report.py::test_json_report_is_valid_json PASSED              [ 66%]
tests/test_report.py::test_markdown_report_has_tables PASSED             [ 67%]
tests/test_report.py::test_write_reports_creates_files PASSED            [ 69%]
tests/test_report.py::test_cli_exit_code_1_on_attack PASSED              [ 71%]
tests/test_report.py::test_cli_exit_code_0_on_normal PASSED              [ 73%]
tests/test_report.py::test_cli_default_db_path_is_inside_project PASSED  [ 75%]
tests/test_report.py::test_cli_missing_file_exit_code_2 PASSED           [ 77%]
tests/test_report.py::test_cli_repeated_runs_do_not_duplicate PASSED     [ 79%]
tests/test_report.py::test_cli_playbook_and_unknown_rule PASSED          [ 81%]
tests/test_triage.py::test_save_and_count_events PASSED                  [ 83%]
tests/test_triage.py::test_save_alerts_returns_ids_and_defaults_to_new PASSED [ 84%]
tests/test_triage.py::test_search_events_by_ip_and_user PASSED           [ 86%]
tests/test_triage.py::test_list_alerts_filters_by_severity PASSED        [ 88%]
tests/test_triage.py::test_set_status_valid_and_invalid PASSED           [ 90%]
tests/test_triage.py::test_all_triage_statuses_are_accepted PASSED       [ 92%]
tests/test_triage.py::test_add_note_and_get_notes PASSED                 [ 94%]
tests/test_triage.py::test_timeline_contains_the_attack_events PASSED    [ 96%]
tests/test_triage.py::test_timeline_missing_alert PASSED                 [ 98%]
tests/test_triage.py::test_playbook_exists_for_every_rule PASSED         [100%]

============================== 53 passed in 1.55s ==============================
```

**Result: 53 passed, 0 failed.**

## Real analysis results (from the actual CLI, not from the tests)

Commands: `python siem.py data/<file> --json reports/<file>.json --md reports/<file>.md --quiet`
for each sample, with the default database (`data/siem.db`).

| Sample file | Lines | Events | Critical | High | Medium | Low | Total alerts | Exit code |
|---|---|---|---|---|---|---|---|---|
| `data/normal_day.log` | 264 | 264 | 0 | 0 | 0 | 0 | 0 | 0 |
| `data/attack_scenario.log` | 180 | 180 | 1 | 3 | 1 | 0 | 5 | 1 |
| `data/mixed_day.log` | 213 | 213 | 0 | 2 | 1 | 0 | 3 | 1 |

### Attack scenario — alerts by rule (real output)

| Rule | Severity | Count | Detail |
|---|---|---|---|
| `BRUTE_FORCE` | Critical | 25 events | 203.0.113.45, admin, 10:00:00-10:08:48 |
| `PORT_SCAN` | High | 15 events | 198.51.100.23, 15 distinct ports, 10:20:00-10:23:44 |
| `REPEATED_FAILED_ACROSS_HOSTS` | High | 9 events | user deploy, 3 hosts, 10:40:00-10:46:40 |
| `SUSPICIOUS_OUTBOUND` | High | 6 events | 10.0.0.9 -> 203.0.113.99:4444, 10:30:00-10:31:00 |
| `ODD_HOUR_LOGIN` | Medium | 1 event | bob from 10.0.0.6 at 02:14:00 |

### Mixed day — alerts by rule (real output)

| Rule | Severity | Count | Detail |
|---|---|---|---|
| `BRUTE_FORCE` | High | 6 events | 203.0.113.60, alice, 11:00:00-11:03:45 |
| `SUSPICIOUS_OUTBOUND` | High | 2 events | 10.0.0.11 -> 198.51.100.77:6667, 11:20:00 |
| `ODD_HOUR_LOGIN` | Medium | 1 event | carol from 10.0.0.7 at 03:30:00 |

### Normal day — alerts by rule (real output)

No alerts. The 4 isolated failed logins are each below every threshold,
and no successful login falls in 00:00-04:59.

## CLI smoke test

```
$ python siem.py data/attack_scenario.log --quiet
attack_scenario.log: 180 events, 5 alerts (Critical 1, High 3, Medium 1, Low 0)
$ echo $?   # 1

$ python siem.py data/normal_day.log --quiet
normal_day.log: 264 events, 0 alerts (Critical 0, High 0, Medium 0, Low 0)
$ echo $?   # 0

$ python siem.py data/attack_scenario.log --list-alerts
  [Critical] #1 BRUTE_FORCE: Brute-force login attempts from 203.0.113.45 — New
  [High] #2 PORT_SCAN: Port scan from 198.51.100.23 — New
  [High] #3 REPEATED_FAILED_ACROSS_HOSTS: User deploy failed logins on 3 hosts — New
  [High] #4 SUSPICIOUS_OUTBOUND: Suspicious outbound connection 10.0.0.9 -> 203.0.113.99:4444 — New
  [Medium] #5 ODD_HOUR_LOGIN: Odd-hour login by bob from 10.0.0.6 — New

$ python siem.py data/attack_scenario.log --timeline 1
Timeline for alert 1: [Critical] Brute-force login attempts from 203.0.113.45
  (25 events in timeline)

$ python siem.py data/attack_scenario.log --triage 1 Investigating --note "Checking with bob"
Alert 1 set to Investigating

$ python siem.py data/attack_scenario.log --playbook PORT_SCAN
Playbook: Port scan / reconnaissance (PORT_SCAN)
  (contain / investigate / eradicate / recover / lessons learned printed)

$ python siem.py data/nope.log
Error: Log file not found: data/nope.log
$ echo $?   # 2
```

## Diagrams verified

- `docs/architecture.png` — generated by `python scripts/make_diagrams.py`, opened and checked visually.
- `docs/screenshots/alerts-by-type.png` — generated from the real attack-scenario run (1 alert per rule, 180 events, 5 alerts), opened and checked visually.

## Bugs found by running the CLI, and fixed

1. **Duplicate rows on re-run.** Query commands re-ingested the log, so
   running the attack scenario three times produced 15 alerts and a
   timeline with every event three times. Fixed: query commands never
   ingest, and a normal run clears the old rows first. Regression test:
   `test_cli_repeated_runs_do_not_duplicate`.
2. **Default database path.** `siem.py` pointed at `<workspace>/data/siem.db`
   instead of `<project>/data/siem.db`, so the CLI crashed with
   `sqlite3.OperationalError: unable to open database file` whenever
   `--db` was omitted. Fixed by using one `dirname` instead of two.
   Regression test: `test_cli_default_db_path_is_inside_project`.
3. **Cross-host count.** The rule reported 7 failures instead of the 9
   injected, because it kept the first window reaching 3 hosts. Fixed
   to keep the largest window among those with the most hosts.

## What these results do and do not prove

- They prove the parser, the five rules, the triage workflow, the
  reports and the CLI exit codes work on the three synthetic sample files.
- They do **not** prove the rules would catch a real attack — the samples
  were written by the same person who wrote the rules, so the counts are
  a self-consistency check, not an independent evaluation. No accuracy,
  precision, recall or false-positive rate was measured, and none is
  claimed.

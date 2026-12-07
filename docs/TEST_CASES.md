# Test cases

53 pytest tests in 4 files. Every test is listed in `docs/TEST_RESULTS.md`
with its real pass/fail output.

## tests/test_parser.py (10 tests)

| ID | Test | What it checks |
|---|---|---|
| P1 | test_auth_failed_parses | sshd Failed line -> login_failed, user/IP/host/timestamp |
| P2 | test_auth_success_parses | sshd Accepted line -> login_success |
| P3 | test_firewall_allow_parses | ALLOW line -> connection, IPs, port 443, action |
| P4 | test_firewall_deny_parses | DENY line -> action DENY, port 22 |
| P5 | test_web_login_401_is_failed_login | Web 401 on /login counts as a failed login |
| P6 | test_web_dashboard_200_is_http_request | Web 200 on /dashboard is an http_request, not a login |
| P7 | test_endpoint_outbound_parses | Endpoint outbound -> dest IP/port |
| P8 | test_endpoint_process_parses | Endpoint process start -> user, process name |
| P9 | test_unparseable_line_returns_none | Garbage, empty and unmatched lines return None |
| P10 | test_parse_file_counts_and_sorts | A file with 3 good lines + 1 bad line -> 3 events, 1 skipped, sorted |

## tests/test_detector.py (20 tests)

| ID | Test | What it checks |
|---|---|---|
| D1 | test_brute_force_25_failures_is_critical | 25 failures in 10 min -> Critical, count 25 |
| D2 | test_brute_force_6_failures_is_high | 6 failures -> High |
| D3 | test_brute_force_4_failures_is_no_alert | Below the threshold, no alert |
| D4 | test_brute_force_spread_over_an_hour_is_no_alert | 6 failures spread over an hour -> no alert (sliding window) |
| D5 | test_brute_force_groups_by_ip | Two IPs with 6 failures each -> 2 alerts |
| D6 | test_port_scan_15_ports_is_high | 15 distinct ports in 5 min -> High, count 15 |
| D7 | test_port_scan_3_ports_is_no_alert | 3 ports -> no alert |
| D8 | test_port_scan_counts_distinct_ports_not_events | 20 events on 3 ports -> no alert |
| D9 | test_suspicious_outbound_bad_ip | Connection to 203.0.113.99:4444 -> High |
| D10 | test_suspicious_outbound_bad_port_external | External IP on port 6667 -> High |
| D11 | test_suspicious_outbound_normal_https_is_no_alert | Normal HTTPS out -> no alert |
| D12 | test_suspicious_outbound_internal_4444_is_no_alert | Port 4444 to an internal host -> no alert |
| D13 | test_cross_host_3_hosts_is_high | One user fails on 3 hosts -> High |
| D14 | test_cross_host_2_hosts_is_no_alert | Failures on 2 hosts -> no alert |
| D15 | test_odd_hour_login_is_medium | Successful login at 02:14 -> Medium |
| D16 | test_daytime_login_is_no_odd_hour_alert | Login at 10:14 -> no alert |
| D17 | test_detect_all_sorted_critical_first | Critical sorts before Medium |
| D18 | test_normal_day_has_no_alerts | The normal dataset produces 0 alerts |
| D19 | test_attack_scenario_alert_counts | Attack dataset: 5 alerts, exact counts per rule |
| D20 | test_mixed_day_alert_counts | Mixed dataset: 3 alerts, exact counts per rule |

## tests/test_triage.py (10 tests)

| ID | Test | What it checks |
|---|---|---|
| T1 | test_save_and_count_events | Saving 1 event -> count 1 |
| T2 | test_save_alerts_returns_ids_and_defaults_to_new | Alert saved, status defaults to New |
| T3 | test_search_events_by_ip_and_user | Search by IP (25 rows), by user (9), by type, no match (0) |
| T4 | test_list_alerts_filters_by_severity | Attack alerts: 5 total, 1 Critical, 3 High, 1 Medium, 5 New |
| T5 | test_set_status_valid_and_invalid | Valid status changes work; bad status / bad id raise ValueError |
| T6 | test_all_triage_statuses_are_accepted | All four statuses can be set |
| T7 | test_add_note_and_get_notes | A note is stored and read back; bad alert id raises |
| T8 | test_timeline_contains_the_attack_events | Brute-force timeline has exactly 25 events |
| T9 | test_timeline_missing_alert | Unknown alert id -> (None, []) |
| T10 | test_playbook_exists_for_every_rule | A playbook with all 5 phases exists for every rule |

## tests/test_report.py (13 tests)

| ID | Test | What it checks |
|---|---|---|
| R1 | test_summary_attack_scenario | Summary counts: 5 alerts, 1 Critical / 3 High / 1 Medium |
| R2 | test_summary_normal_day | Summary counts: 0 alerts |
| R3 | test_summary_mixed_day | Summary counts: 3 alerts, 2 High / 1 Medium |
| R4 | test_console_report_contains_counts | Console text contains the severity counts and the attacker IP |
| R5 | test_json_report_is_valid_json | JSON parses, 5 alerts, >100 events |
| R6 | test_markdown_report_has_tables | Markdown has the severity table |
| R7 | test_write_reports_creates_files | JSON and Markdown files are written and readable |
| R8 | test_cli_exit_code_1_on_attack | CLI on the attack dataset exits 1, "5 alerts" |
| R9 | test_cli_exit_code_0_on_normal | CLI on the normal dataset exits 0, "0 alerts" |
| R10 | test_cli_missing_file_exit_code_2 | Missing log file exits 2 |
| R11 | test_cli_repeated_runs_do_not_duplicate | Two runs on the same DB still list 5 alerts |
| R12 | test_cli_default_db_path_is_inside_project | CLI without --db creates <project>/data/siem.db |
| R13 | test_cli_playbook_and_unknown_rule | Known playbook prints; unknown rule exits 2 |

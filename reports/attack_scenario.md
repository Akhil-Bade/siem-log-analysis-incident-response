# SIEM Log Analysis — Report (attack_scenario.log)

- Events analysed: **180**
- Alerts: **5**

## Alerts by severity

| Severity | Count |
|----------|-------|
| Critical | 1 |
| High | 3 |
| Medium | 1 |
| Low | 0 |

## Alerts by rule

| Rule | Count |
|------|-------|
| BRUTE_FORCE | 1 |
| ODD_HOUR_LOGIN | 1 |
| PORT_SCAN | 1 |
| REPEATED_FAILED_ACROSS_HOSTS | 1 |
| SUSPICIOUS_OUTBOUND | 1 |

## Top source IPs

- 203.0.113.45: 1 alert(s)
- 198.51.100.23: 1 alert(s)
- 203.0.113.70: 1 alert(s)
- 10.0.0.9: 1 alert(s)
- 10.0.0.6: 1 alert(s)

## Triage status

- New: 5
- Investigating: 0
- Resolved: 0
- False Positive: 0

## Alerts

- **[Critical] BRUTE_FORCE** — Brute-force login attempts from 203.0.113.45 (25 events, 2026-12-07 10:00:00 to 2026-12-07 10:08:48)
- **[High] PORT_SCAN** — Port scan from 198.51.100.23 (15 events, 2026-12-07 10:20:00 to 2026-12-07 10:23:44)
- **[High] REPEATED_FAILED_ACROSS_HOSTS** — User deploy failed logins on 3 hosts (9 events, 2026-12-07 10:40:00 to 2026-12-07 10:46:40)
- **[High] SUSPICIOUS_OUTBOUND** — Suspicious outbound connection 10.0.0.9 -> 203.0.113.99:4444 (6 events, 2026-12-07 10:30:00 to 2026-12-07 10:31:00)
- **[Medium] ODD_HOUR_LOGIN** — Odd-hour login by bob from 10.0.0.6 (1 events, 2026-12-07 02:14:00 to 2026-12-07 02:14:00)

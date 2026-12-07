# SIEM Log Analysis — Report (mixed_day.log)

- Events analysed: **213**
- Alerts: **3**

## Alerts by severity

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High | 2 |
| Medium | 1 |
| Low | 0 |

## Alerts by rule

| Rule | Count |
|------|-------|
| BRUTE_FORCE | 1 |
| ODD_HOUR_LOGIN | 1 |
| SUSPICIOUS_OUTBOUND | 1 |

## Top source IPs

- 203.0.113.60: 1 alert(s)
- 10.0.0.11: 1 alert(s)
- 10.0.0.7: 1 alert(s)

## Triage status

- New: 3
- Investigating: 0
- Resolved: 0
- False Positive: 0

## Alerts

- **[High] BRUTE_FORCE** — Brute-force login attempts from 203.0.113.60 (6 events, 2026-12-07 11:00:00 to 2026-12-07 11:03:45)
- **[High] SUSPICIOUS_OUTBOUND** — Suspicious outbound connection 10.0.0.11 -> 198.51.100.77:6667 (2 events, 2026-12-07 11:20:00 to 2026-12-07 11:20:00)
- **[Medium] ODD_HOUR_LOGIN** — Odd-hour login by carol from 10.0.0.7 (1 events, 2026-12-07 03:30:00 to 2026-12-07 03:30:00)

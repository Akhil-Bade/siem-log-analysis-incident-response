"""Reports: console, JSON and Markdown, all from the same summary dict."""

import json
from collections import Counter

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]


def build_summary(events, alerts, triage_statuses=None):
    """Summarise a run. `triage_statuses` is a list of alert statuses
    (e.g. from the database after triage); if omitted, all alerts count as New."""
    by_severity = Counter(a.severity for a in alerts)
    by_rule = Counter(a.rule for a in alerts)
    top_ips = Counter(a.source_ip for a in alerts if a.source_ip).most_common(5)
    top_users = Counter(a.user for a in alerts if a.user).most_common(5)
    if triage_statuses is None:
        triage_statuses = ["New"] * len(alerts)
    by_status = Counter(triage_statuses)
    return {
        "events": len(events),
        "alerts": len(alerts),
        "by_severity": {s: by_severity.get(s, 0) for s in SEVERITY_ORDER},
        "by_rule": dict(sorted(by_rule.items())),
        "top_source_ips": [{"ip": ip, "alerts": n} for ip, n in top_ips],
        "top_users": [{"user": u, "alerts": n} for u, n in top_users],
        "by_triage_status": {s: by_status.get(s, 0)
                             for s in ("New", "Investigating", "Resolved", "False Positive")},
        "alerts_detail": [a.to_dict() for a in alerts],
    }


def console_report(summary):
    lines = [
        "SIEM Log Analysis — Report",
        f"Events analysed: {summary['events']}",
        f"Alerts: {summary['alerts']}",
        "",
        "Alerts by severity:",
    ]
    for sev in SEVERITY_ORDER:
        lines.append(f"  {sev}: {summary['by_severity'][sev]}")
    lines.append("")
    lines.append("Alerts by rule:")
    for rule, count in summary["by_rule"].items():
        lines.append(f"  {rule}: {count}")
    lines.append("")
    lines.append("Top source IPs:")
    for item in summary["top_source_ips"] or [{"ip": "(none)", "alerts": 0}]:
        lines.append(f"  {item['ip']}: {item['alerts']} alert(s)")
    lines.append("")
    lines.append("Triage status:")
    for status, count in summary["by_triage_status"].items():
        lines.append(f"  {status}: {count}")
    if summary["alerts_detail"]:
        lines.append("")
        lines.append("Alerts:")
        for alert in summary["alerts_detail"]:
            lines.append(f"  [{alert['severity']}] {alert['rule']}: {alert['title']}"
                         f" ({alert['count']} events, {alert['first_seen']} - {alert['last_seen']})")
    return "\n".join(lines)


def json_report(summary):
    return json.dumps(summary, indent=2)


def markdown_report(summary, source_name=""):
    lines = [f"# SIEM Log Analysis — Report{f' ({source_name})' if source_name else ''}",
             "",
             f"- Events analysed: **{summary['events']}**",
             f"- Alerts: **{summary['alerts']}**",
             "",
             "## Alerts by severity",
             "",
             "| Severity | Count |",
             "|----------|-------|"]
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev} | {summary['by_severity'][sev]} |")
    lines += ["",
              "## Alerts by rule",
              "",
              "| Rule | Count |",
              "|------|-------|"]
    for rule, count in summary["by_rule"].items():
        lines.append(f"| {rule} | {count} |")
    lines += ["",
              "## Top source IPs",
              ""]
    for item in summary["top_source_ips"]:
        lines.append(f"- {item['ip']}: {item['alerts']} alert(s)")
    lines += ["",
              "## Triage status",
              ""]
    for status, count in summary["by_triage_status"].items():
        lines.append(f"- {status}: {count}")
    if summary["alerts_detail"]:
        lines += ["",
                  "## Alerts",
                  ""]
        for alert in summary["alerts_detail"]:
            lines.append(f"- **[{alert['severity']}] {alert['rule']}** — {alert['title']} "
                         f"({alert['count']} events, {alert['first_seen']} to {alert['last_seen']})")
    return "\n".join(lines) + "\n"


def write_reports(summary, source_name="", json_path=None, md_path=None):
    """Write the JSON and/or Markdown report files. Returns the paths written."""
    written = []
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            fh.write(json_report(summary))
        written.append(json_path)
    if md_path:
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write(markdown_report(summary, source_name))
        written.append(md_path)
    return written

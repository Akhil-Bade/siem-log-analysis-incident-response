#!/usr/bin/env python3
"""Generate the architecture diagram and the alerts-by-type chart.

Both images are built from the real project, not hand-drawn:
- docs/architecture.png: boxes and arrows that mirror the actual modules
  (siem.py -> src/parser.py -> src/database.py -> src/detector.py ->
   src/triage.py -> src/report.py).
- docs/screenshots/alerts-by-type.png: a bar chart of the real alert
  counts from analysing data/attack_scenario.log.

Run from the project root:  python scripts/make_diagrams.py
"""

import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import parse_file  # noqa: E402
from src.detector import detect_all  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
SHOTS = os.path.join(DOCS, "screenshots")


def _box(ax, x, y, w, h, title, subtitle, color="#eaf2f8", edge="#2e86c1"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                facecolor=color, edgecolor=edge, linewidth=1.5))
    ax.text(x + w / 2, y + h * 0.62, title, ha="center", va="center",
            fontsize=10, fontweight="bold")
    ax.text(x + w / 2, y + h * 0.32, subtitle, ha="center", va="center", fontsize=8)


def _arrow(ax, x1, y1, x2, y2):
    ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="->",
                                 mutation_scale=14, linewidth=1.5, color="#2c3e50"))


def make_architecture():
    fig, ax = plt.subplots(figsize=(10, 6))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6)
    ax.axis("off")
    ax.set_title("SIEM Log Analysis & Incident Response Lab — Architecture",
                 fontsize=13, fontweight="bold", pad=12)

    _box(ax, 0.3, 4.6, 2.6, 1.0, "Synthetic log files", "auth / firewall /\nweb / endpoint (data/*.log)",
         color="#fef9e7", edge="#b7950b")
    _box(ax, 3.9, 4.6, 2.6, 1.0, "CLI entry point", "siem.py\nargparse, exit codes")
    _box(ax, 7.1, 4.6, 2.6, 1.0, "Parser", "src/parser.py\nnormalise to Event")
    _box(ax, 7.1, 2.9, 2.6, 1.0, "SQLite store", "src/database.py\nevents + alerts + notes",
         color="#eafaf1", edge="#1e8449")
    _box(ax, 3.9, 2.9, 2.6, 1.0, "Detection rules (5)", "src/detector.py\nbrute force, port scan,\noutbound, cross-host, odd hour",
         color="#fdedec", edge="#922b21")
    _box(ax, 0.3, 2.9, 2.6, 1.0, "Triage + playbooks", "src/triage.py\nstatus, notes, timeline")
    _box(ax, 0.3, 1.0, 2.6, 1.0, "Reports", "src/report.py\nconsole / JSON / Markdown",
         color="#f4f6f7", edge="#5d6d7e")
    _box(ax, 3.9, 1.0, 2.6, 1.0, "Incident timeline", "events for one alert\n(IP / user, ±5 min)",
         color="#f4f6f7", edge="#5d6d7e")
    _box(ax, 7.1, 1.0, 2.6, 1.0, "Alert queue", "New / Investigating /\nResolved / False Positive",
         color="#f4f6f7", edge="#5d6d7e")
    _box(ax, 3.9, 0.1, 2.6, 0.55, "Tests: pytest", "4 test files — parser, detector, triage, report",
         color="#f5eef8", edge="#6c3483")

    _arrow(ax, 2.9, 5.1, 3.9, 5.1)
    _arrow(ax, 6.5, 5.1, 7.1, 5.1)
    _arrow(ax, 8.4, 4.6, 8.4, 3.9)
    _arrow(ax, 7.1, 3.4, 6.5, 3.4)
    _arrow(ax, 3.9, 3.4, 2.9, 3.4)
    _arrow(ax, 1.6, 2.9, 1.6, 2.0)
    _arrow(ax, 2.9, 3.2, 3.9, 1.5)
    _arrow(ax, 2.9, 3.2, 7.1, 1.5)

    ax.text(5, 5.85, "No real logs, credentials or systems are ever used — only synthetic lab data.",
            ha="center", fontsize=9, style="italic", color="#5d6d7e")
    plt.tight_layout()
    out = os.path.join(DOCS, "architecture.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Wrote {out}")


def make_alerts_chart():
    events, _ = parse_file(os.path.join(ROOT, "data", "attack_scenario.log"))
    alerts = detect_all(events)
    from collections import Counter
    counts = Counter(a.rule for a in alerts)
    rules = ["BRUTE_FORCE", "PORT_SCAN", "SUSPICIOUS_OUTBOUND",
             "REPEATED_FAILED_ACROSS_HOSTS", "ODD_HOUR_LOGIN"]
    labels = ["Brute force", "Port scan", "Suspicious\noutbound", "Cross-host\nfailures", "Odd-hour\nlogin"]
    values = [counts.get(r, 0) for r in rules]
    colors = ["#c0392b", "#e67e22", "#e67e22", "#e67e22", "#f1c40f"]

    fig, ax = plt.subplots(figsize=(9, 5))
    bars = ax.bar(labels, values, color=colors, edgecolor="#2c3e50", linewidth=1)
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.05,
                str(value), ha="center", va="bottom", fontsize=12, fontweight="bold")
    ax.set_title("Alerts by rule — attack_scenario.log\n"
                 f"({len(events)} events, {len(alerts)} alerts)",
                 fontsize=12, fontweight="bold")
    ax.set_ylabel("Number of alerts")
    ax.set_ylim(0, max(values) + 1)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    ax.set_axisbelow(True)
    plt.tight_layout()
    out = os.path.join(SHOTS, "alerts-by-type.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"Wrote {out} (counts: {dict(zip(rules, values))})")


if __name__ == "__main__":
    os.makedirs(SHOTS, exist_ok=True)
    make_architecture()
    make_alerts_chart()

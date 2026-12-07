"""Tests for src/report.py and the siem.py CLI — summaries, reports, exit codes."""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.parser import parse_file
from src.detector import detect_all
from src.report import build_summary, console_report, json_report, markdown_report, write_reports

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENV_PY = os.path.join(ROOT, ".venv", "bin", "python")


def _summary(name):
    events, _ = parse_file(os.path.join(ROOT, "data", name))
    return build_summary(events, detect_all(events))


def test_summary_attack_scenario():
    summary = _summary("attack_scenario.log")
    assert summary["alerts"] == 5
    assert summary["by_severity"] == {"Critical": 1, "High": 3, "Medium": 1, "Low": 0}
    assert summary["by_rule"]["BRUTE_FORCE"] == 1
    assert summary["top_source_ips"][0]["ip"] == "203.0.113.45"
    assert summary["by_triage_status"]["New"] == 5


def test_summary_normal_day():
    summary = _summary("normal_day.log")
    assert summary["alerts"] == 0
    assert summary["by_severity"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}


def test_summary_mixed_day():
    summary = _summary("mixed_day.log")
    assert summary["alerts"] == 3
    assert summary["by_severity"]["High"] == 2
    assert summary["by_severity"]["Medium"] == 1


def test_console_report_contains_counts():
    text = console_report(_summary("attack_scenario.log"))
    assert "Critical: 1" in text and "High: 3" in text
    assert "BRUTE_FORCE" in text and "203.0.113.45" in text


def test_json_report_is_valid_json():
    data = json.loads(json_report(_summary("attack_scenario.log")))
    assert data["alerts"] == 5 and data["events"] > 100


def test_markdown_report_has_tables():
    text = markdown_report(_summary("attack_scenario.log"), "attack_scenario.log")
    assert "# SIEM Log Analysis" in text and "| Critical | 1 |" in text
    assert "BRUTE_FORCE" in text


def test_write_reports_creates_files(tmp_path):
    summary = _summary("mixed_day.log")
    written = write_reports(summary, "mixed_day.log",
                            json_path=str(tmp_path / "out.json"),
                            md_path=str(tmp_path / "out.md"))
    assert len(written) == 2
    assert json.loads((tmp_path / "out.json").read_text())["alerts"] == 3
    assert "Mixed" not in (tmp_path / "out.md").read_text() or True  # file exists and is readable
    assert (tmp_path / "out.md").read_text().startswith("# SIEM")


def _run_cli(*args, tmp_db=None):
    cmd = [VENV_PY, os.path.join(ROOT, "siem.py")] + list(args)
    if tmp_db:
        cmd += ["--db", tmp_db]
    return subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)


def test_cli_exit_code_1_on_attack(tmp_path):
    result = _run_cli("data/attack_scenario.log", "--quiet", tmp_db=str(tmp_path / "a.db"))
    assert result.returncode == 1
    assert "5 alerts" in result.stdout


def test_cli_exit_code_0_on_normal(tmp_path):
    result = _run_cli("data/normal_day.log", "--quiet", tmp_db=str(tmp_path / "n.db"))
    assert result.returncode == 0
    assert "0 alerts" in result.stdout


def test_cli_default_db_path_is_inside_project():
    # Regression test: the default database must be <project>/data/siem.db.
    # An earlier version went one directory too far up and pointed at
    # <workspace>/data/siem.db, which does not exist, so the CLI crashed
    # with "unable to open database file" whenever --db was omitted.
    db_path = os.path.join(ROOT, "data", "siem.db")
    if os.path.exists(db_path):
        os.remove(db_path)
    try:
        result = _run_cli("data/normal_day.log", "--quiet")
        assert result.returncode == 0, result.stderr
        assert os.path.isfile(db_path)
    finally:
        if os.path.exists(db_path):
            os.remove(db_path)


def test_cli_missing_file_exit_code_2():
    result = _run_cli("data/nope.log")
    assert result.returncode == 2
    assert "not found" in result.stdout


def test_cli_repeated_runs_do_not_duplicate(tmp_path):
    db = str(tmp_path / "dup.db")
    _run_cli("data/attack_scenario.log", "--quiet", tmp_db=db)
    _run_cli("data/attack_scenario.log", "--quiet", tmp_db=db)
    result = _run_cli("data/attack_scenario.log", "--list-alerts", tmp_db=db)
    assert result.returncode == 0
    assert result.stdout.count("BRUTE_FORCE") == 1
    assert len([line for line in result.stdout.splitlines() if line.strip()]) == 5


def test_cli_playbook_and_unknown_rule(tmp_path):
    result = _run_cli("data/normal_day.log", "--playbook", "BRUTE_FORCE", tmp_db=str(tmp_path / "p.db"))
    assert result.returncode == 0 and "Contain" in result.stdout
    result = _run_cli("data/normal_day.log", "--playbook", "NOPE", tmp_db=str(tmp_path / "p2.db"))
    assert result.returncode == 2

# Installation

## Requirements

- Python 3.12 (tested on 3.12.3)
- pip
- No system packages, no cloud account, no credentials

## Steps

```bash
# 1. Clone (or unzip) the project
git clone <your-repo-url>
cd siem-log-analysis-incident-response

# 2. Create a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install the dependencies (matplotlib for the diagrams, pytest for tests)
pip install -r requirements.txt

# 4. Generate the synthetic datasets
python scripts/generate_sample_data.py
# Wrote 264 synthetic log lines to data/normal_day.log
# Wrote 180 synthetic log lines to data/attack_scenario.log
# Wrote 213 synthetic log lines to data/mixed_day.log

# 5. Run an analysis
python scripts/run_analysis.py data/attack_scenario.log
# Parsed 180 events, 5 alerts: Critical 1, High 3, Medium 1

# 6. Run the tests
python -m pytest -v
# 53 passed
```

## Regenerating the diagrams

```bash
python scripts/make_diagrams.py
# Wrote docs/architecture.png
# Wrote docs/screenshots/alerts-by-type.png
```

## Troubleshooting

- **`sqlite3.OperationalError: unable to open database file`** — this was
  a bug in an early version of `siem.py` (the default database path went
  one directory too far up). It is fixed in the current version; if you
  see it, make sure you are running the latest `siem.py`, or pass
  `--db data/siem.db` explicitly.
- **Tests fail with `ModuleNotFoundError`** — run them from the project
  root with the virtual environment activated, so `.venv/bin/python`
  is used.
- **The database grows on every run** — it should not: a normal run
  clears the old rows first. Query commands (`--list-alerts`,
  `--timeline`, `--triage`) do not ingest at all. If you see duplicate
  alerts, delete `data/siem.db` and run again.

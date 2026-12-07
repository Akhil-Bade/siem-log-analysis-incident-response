# Ownership — how to make this project yours

This project was built with AI as a tutor / pair-programmer. For a
recruiter to trust that it is your work, you need to be able to prove
it live. Do these steps, in order.

## 1. Run it yourself

```bash
python scripts/generate_sample_data.py
python scripts/run_analysis.py data/attack_scenario.log
python siem.py data/attack_scenario.log --list-alerts
python siem.py data/attack_scenario.log --timeline 1
python siem.py data/attack_scenario.log --triage 1 Investigating --note "First look — checking the target account"
python -m pytest -v
```

You should be able to say, without notes, what each command does and
what the output means.

## 2. Make 5 small changes yourself

Pick five, make them, and commit each one from your own machine with
your own git identity:

1. Add a sixth detection rule — for example, flag a successful login
   from an IP that has never logged in before (you will need to track
   "seen" IPs in the database or in memory).
2. Add a `--severity` filter to `--list-alerts`.
3. Change the brute-force High threshold from 5 to 4 and update the
   test that pins it — then explain why you did or did not keep it.
4. Add one more phase to a playbook, or write a playbook for a new rule.
5. Add a chart of events by hour to `scripts/make_diagrams.py`.

Each change should be small enough to explain in one minute. The point
is not the size of the change — it is that the git history shows *you*
changing the code after it was built.

## 3. Learn the 30-second-per-file explanations

- `siem.py` — the CLI: ingest, detect, store, report; exit codes.
- `src/parser.py` — five regexes, one Event format, unparseable lines
  are counted, not hidden.
- `src/detector.py` — five pure rules, sliding windows, one alert per key.
- `src/database.py` — SQLite: events, alerts, notes; search and listing.
- `src/triage.py` — four statuses, notes, timeline (±5 min), playbooks.
- `src/report.py` — one summary dict, three renderings.
- `scripts/generate_sample_data.py` — seeded generator, three datasets.

## 4. Practise the walkthroughs

Use `docs/INTERVIEW_PREP.md`: the 2-minute explanation first, then
the 5-minute technical walkthrough, then the 10-minute architecture
explanation. Practise out loud, with the terminal open, so you can
run a command when the interviewer asks "show me".

## 5. Do not claim what is not true

- Do not say this ran on real logs, real systems, or a real SOC.
- Do not quote accuracy, precision, recall, or a false-positive rate —
  none was measured.
- Do say: "synthetic lab data, 5 rules, 53 tests, 3 datasets, and here
  is the alert it produces on the attack scenario" — and then show it.

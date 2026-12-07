# Interview preparation

## Resume bullet (2–3 lines)

> Built a SIEM-style log analysis and incident response lab in Python and
> SQLite that ingests synthetic auth, firewall, web and endpoint logs,
> normalises them into a common event format, runs five detection rules
> (brute force, port scan, suspicious outbound, cross-host failures,
> odd-hour login), and gives an analyst a triage queue, incident timelines
> and per-rule response playbooks — console, JSON and Markdown reports,
> 53 pytest tests, and three sample datasets (normal, attack, mixed).
> All data is synthetic lab data; no real logs or systems were used.

## GitHub description (1–2 sentences)

> SIEM log analysis & incident response lab — synthetic auth, firewall, web
> and endpoint logs normalised into SQLite, five detection rules with
> severity-ranked alerts, triage queue, incident timelines and response
> playbooks. Python, SQLite, pytest.

## 2-minute recruiter explanation

> "I am transitioning into cybersecurity, and in my job search I kept
> seeing SIEM, SOC monitoring and incident response — Splunk, Sentinel,
> triage, playbooks — so I wanted hands-on practice with the workflow a
> SOC analyst actually uses. I built a small SIEM in Python. You give it
> a log file — auth logs, firewall logs, web logs, endpoint logs — and it
> normalises them all into one format, stores them in SQLite, and runs
> five detection rules: brute-force logins, port scans, suspicious
> outbound connections, the same user failing on several hosts, and
> logins at odd hours. Each alert gets a severity and goes into a triage
> queue — New, Investigating, Resolved, False Positive — with notes, an
> incident timeline, and a response playbook that says what to contain,
> investigate, eradicate and recover. It prints a report in the console
> and can write JSON and Markdown reports. Everything is synthetic lab
> data — no real logs — and I have 53 tests and documentation so I can
> explain every part."

## 5-minute technical explanation

> "The pipeline is: synthetic log file → CLI → parser → SQLite →
> detection rules → triage and reports.
>
> First, the input. I wrote a generator that makes three datasets: a
> normal working day with 264 events and no alerts, an attack scenario
> with 180 events and five alerts, and a mixed day with 213 events and
> three alerts. The logs are four types — sshd auth, firewall, web, and
> endpoint — all invented, with internal addresses in 10.0.0.0/24 and
> attacker-style addresses in the TEST-NET ranges.
>
> The parser, src/parser.py, has five regular expressions and normalises
> everything into one Event dataclass — timestamp, source type, event
> type, source and destination IP, port, user, host, action, detail.
> That normalisation is the point of a SIEM: an sshd failure and a web
> 401 on /login are different text, but after parsing they are both
> failed logins, so one rule can look at both.
>
> The database, src/database.py, is SQLite with three tables: events,
> alerts, and triage notes. It has search by IP, user, event type and
> time, and alert listing by status and severity.
>
> The rules, src/detector.py, are pure functions — events in, alerts out
> — so they are easy to test. Brute force is five or more failed logins
> from one IP in ten minutes, ten or more is Critical. Port scan is eight
> or more distinct ports in five minutes — distinct ports, not events,
> so normal web traffic does not trigger it. Suspicious outbound is a
> connection to a known-bad IP or an external IP on ports like 4444 or
> 6667. Cross-host is one user failing on three or more hosts in ten
> minutes. Odd-hour is a successful login between midnight and 5am.
> They use sliding windows, not fixed clock windows, and each rule makes
> at most one alert per key, so a long attack does not flood the queue.
>
> Triage is src/triage.py: four statuses, notes, a timeline that pulls
> the events for an alert's IP or user within five minutes either side
> of the alert window, and a five-phase playbook per rule — contain,
> investigate, eradicate, recover, lessons learned.
>
> On the real runs: the normal day has zero alerts and exits 0. The
> attack scenario has five — one Critical brute force with 25 failures,
> a port scan of 15 ports, a suspicious outbound to 203.0.113.99 on port
> 4444, a user failing on three hosts, and an odd-hour login — and exits
> 1. The mixed day has three. I tested it with pytest — 53 tests — every
> rule with a triggering and a non-triggering case, the thresholds, triage,
> timelines, playbooks, reports, and the CLI exit codes. The limits are
> honest: fixed thresholds, no baseline, no real threat intelligence,
> and the counts are a self-consistency check because I wrote the samples
> myself."

## 10-minute detailed architecture explanation

> **Minutes 0-1 — the problem.** "A SOC analyst's day is: logs come in
> from many systems in many formats, something looks wrong, you
> investigate it, you decide what it was, and you write down what you
> did. I built a lab version of that whole loop, so I could practise
> each step instead of just reading about it."
>
> **Minutes 1-3 — ingestion and normalisation.** "Four log types go in:
> sshd, firewall, web, endpoint. The parser has one regex per type and
> produces one Event — timestamp, source type, event type, source IP,
> destination IP and port, user, host, action, detail, and the raw line,
> which is kept for evidence. A line that matches nothing is counted as
> skipped, never silently dropped or forced into an event. parse_file
> sorts by timestamp, so detection always sees events in time order.
> The reason this matters: an sshd 'Failed password' and a web 401 on
> /login are the same thing after normalisation, so the brute-force rule
> can count both."
>
> **Minutes 3-5 — storage.** "SQLite, three tables. Events, alerts,
> notes. I chose SQLite because it is a real queryable store with no
> account, no cost and no credentials, and I can open the file and show
> you the rows. search_events filters by IP, user, type and time.
> list_alerts filters by status and severity and orders Critical first.
> One design decision worth mentioning: a normal run clears the old
> rows first, and the query commands — list, timeline, triage — never
> ingest at all. The first version re-ingested on every command, and
> running the attack scenario three times gave me 15 alerts and a
> timeline with every event three times. That was a real bug, found by
> running the commands by hand."
>
> **Minutes 5-7 — detection.** "Five rules, all pure functions. I will
> walk through two. Brute force: group failed logins by source IP, find
> the largest count in any ten-minute sliding window — sliding, not
> fixed clock windows, so an attack starting at 10:07 is not split
> across two buckets. Five to nine is High, ten or more is Critical.
> Port scan: group firewall connections by source IP, count distinct
> destination ports in any five-minute window. Distinct ports is the
> key detail — twenty connections to ports 80, 443 and 53 is normal,
> fifteen ports is a scan. The other three rules are: suspicious
> outbound to a known-bad IP or an external IP on a bad port; one user
> failing on three or more hosts in ten minutes, which catches
> credential stuffing even when each IP only fails three times; and
> odd-hour successful logins. Each rule emits at most one alert per key,
> using the worst window."
>
> **Minutes 7-9 — triage and response.** "An alert is not the end of
> the work, it is the start. The queue has four statuses, and any status
> can be set from any other, so a Resolved alert can be reopened. Notes
> attach to an alert with an author. The timeline pulls the events for
> the alert's IP or user within five minutes either side of the window —
> for the brute-force alert that is exactly the 25 failed logins. And
> each rule has a playbook: contain, investigate, eradicate, recover,
> lessons learned. The playbook is a checklist for a human, not
> automation — nothing here blocks an IP or resets a password by itself,
> and that is deliberate."
>
> **Minutes 9-10 — reports, tests, limits.** "One summary dict feeds
> the console, JSON and Markdown reports, so the formats cannot
> disagree. The CLI exits 0, 1 or 2 depending on what it found, so it
> could run in a pipeline. 53 pytest tests cover the parser, every rule
> with a triggering and a non-triggering case, triage, timelines,
> playbooks, reports and the exit codes. And the limits: synthetic data
> only, fixed thresholds with no per-user baseline, an invented
> known-bad list, no real-time ingestion, and no measured precision or
> recall — I do not claim any of those."

## Challenges

1. **Normalising four log formats into one event.** An sshd line, a
   firewall line, a web line and an endpoint line look nothing alike.
   The work was deciding what the common fields are — timestamp, source
   IP, destination, user, host, event type — and what to do with lines
   that do not fit. The answer was: return None and count them as
   skipped, so a bad line is visible instead of silently dropped.
2. **Sliding windows vs fixed windows.** My first brute-force check
   counted failures per calendar 10-minute block. An attack starting
   at 10:07 would be split across two blocks and missed. I rewrote it
   as a sliding window over sorted timestamps, which is also how the
   port-scan and cross-host rules work.
3. **Distinct ports, not events.** A port scan is about breadth, not
   volume. Counting events would flag normal web traffic. Counting
   distinct destination ports in the window is the correct signal, and
   it took a test with 20 events on 3 ports to prove the rule did not
   fire.
4. **The cross-host count bug.** The rule first kept the first window
   that reached 3 hosts, so 9 injected failures were reported as 7.
   I found it by comparing the alert count with the generator, and
   fixed the rule to keep the largest window among those with the most
   hosts.
5. **Duplicate rows on re-run.** The CLI re-ingested on every command,
   including `--list-alerts` and `--triage`, so the database grew every
   time I used it. The fix was a design change, not a patch: query
   commands never ingest, and a normal run clears the old rows first.
6. **The default database path.** `siem.py` went one directory too far
   up when computing the default database path, so it crashed whenever
   `--db` was omitted. The tests had always passed `--db`, so they
   never caught it — running the documented quick-start commands
   exactly as written did. Lesson: test the commands in the README,
   not just the code.

## Failures and what I learned

- **I first wrote the cross-host count from the generator's numbers
  into the test, and the test failed.** The code said 7, the generator
  said 9. The code was wrong, not the test — a reminder to trust a
  failing test over an assumption.
- **The timeline showed every event three times.** That was the
  duplicate-ingestion bug. Lesson: a triage tool that duplicates its
  own evidence is worse than no tool, because the analyst cannot trust
  the counts.
- **The default-database crash.** Lesson: a CLI's default paths are
  part of the product, and they need a test that runs the command
  exactly as a user would run it.
- **My first odd-hour rule flagged logins at 05:00 as well.** The
  boundary was inclusive on both ends. I changed it to "hour < 5"
  and added a test at 10:14 (no alert) and 02:14 (alert).

## Learnings

- A SIEM's core job is normalisation: different logs, one event format,
  so one rule can reason about all of them.
- A detection rule is a claim about a threshold, and the threshold is
  the part you have to defend in an interview — not the code.
- Sliding windows, distinct-value counting, and "one alert per key" are
  the three ideas that stop a rule from either missing attacks or
  flooding the queue.
- Triage is a workflow, not a label: status, notes, timeline and
  playbook together are what turn an alert into an incident.
- Running the documented commands by hand catches bugs that unit tests
  miss, because tests run the code the way the author expected it to
  be run.

## Q&A — 25 questions and answers

**1. What does this project do?**
It ingests synthetic auth, firewall, web and endpoint logs, normalises
them into one event format, stores them in SQLite, runs five detection
rules, and gives an analyst a triage queue, incident timelines and
response playbooks, with console, JSON and Markdown reports.

**2. Why did you build it?**
I am transitioning into cybersecurity and kept seeing SIEM, SOC
monitoring and incident response in job postings. I wanted hands-on
practice with the workflow a SOC analyst uses — collect, detect,
triage, investigate, document — not just reading about it.

**3. How does it work, end to end?**
A log file goes into the CLI, the parser normalises each line into an
Event, the events and the alerts are stored in SQLite, the five
detection rules run over the events, and the triage module and the
report module present the results as a queue, timelines, playbooks and
reports.

**4. What is a normalised event, and why does it matter?**
One dataclass with the same fields whatever log it came from:
timestamp, source type, event type, source/destination IP and port,
user, host, action, detail, and the raw line. It matters because a
rule can then count failed logins from both sshd and web logs, instead
of needing a separate rule per log type.

**5. What are the five detection rules?**
Brute force (>=5 failed logins from one IP in 10 minutes), port scan
(>=8 distinct ports from one IP in 5 minutes), suspicious outbound
(to a known-bad IP or an external IP on a bad port), repeated failed
logins across hosts (one user on >=3 hosts in 10 minutes), and
odd-hour login (successful login 00:00-04:59).

**6. How are severities decided?**
By how directly the activity indicates an attack in progress. >=10
failed logins in 10 minutes is Critical. The other attack patterns
are High. An odd-hour login is Medium because it may be legitimate —
a night-shift user, or a user in another time zone.

**7. Why sliding windows and not fixed clock windows?**
Because an attack does not respect the clock. An attack starting at
10:07 and running to 10:16 would be split across two fixed 10-minute
blocks and might stay under the threshold in both. A sliding window
finds the largest count inside *any* 10-minute window.

**8. Why does the port-scan rule count distinct ports, not events?**
Because a scan is about breadth. Twenty connections to ports 80, 443
and 53 is normal web traffic; fifteen connections to fifteen different
ports is reconnaissance. Counting events would flag the first and miss
the point of the second.

**9. What is the cross-host rule catching that brute force does not?**
Credential stuffing: one password tried against one user on many
hosts, or one user failing on many hosts. In the sample attack the
user "deploy" fails 3 times on each of 3 hosts, from a different IP
per host, so no single IP reaches the brute-force threshold of 5 —
but the pattern across hosts is still an attack, and this rule
catches it.

**10. What is in the three sample datasets, and why three?**
A normal day (264 events, 0 alerts) to show what good looks like and
that the rules do not fire on normal traffic; an attack scenario
(180 events, 5 alerts) to show every rule firing; and a mixed day
(213 events, 3 alerts) for a realistic middle ground. All generated
with fixed seeds, so the counts are reproducible.

**11. How does triage work?**
Four statuses: New, Investigating, Resolved, False Positive. Any
status can be set from any other, so a Resolved alert can be reopened.
Notes attach to an alert with an author. The timeline shows the events
for the alert's IP or user within 5 minutes either side of the alert
window.

**12. What is in a playbook?**
Five phases per rule: contain, investigate, eradicate, recover,
lessons learned. For brute force, for example: block the IP, lock the
account, check whether any login succeeded, rotate credentials, and
then ask whether lockout or rate limiting should have been in place.
The playbook is a checklist for a human, not automation.

**13. How did you test it?**
53 pytest tests: parsing of all four log types, each rule with a
triggering and a non-triggering case, the thresholds (including the
boundary cases — 4 failures is no alert, 5 is), triage status changes
and invalid statuses, timelines, playbooks, report generation, and the
CLI exit codes. The tests also assert the exact alert counts for each
sample dataset.

**14. What did the tests actually prove?**
That the parser, rules, triage, reports and exit codes work as
designed on the three synthetic samples. They do not prove the rules
would work on real logs — I wrote the samples myself, so the counts
are a self-consistency check, not an independent evaluation.

**15. What is the difference between a false positive and a true
positive that is not a threat?**
A false positive is when the rule is wrong — for example, flagging
normal traffic as a scan. A true positive that is not a threat is
when the rule is right but the activity is legitimate — for example,
an odd-hour login by a night-shift user. The triage status "False
Positive" is for the first case; the second case is a real event that
still needed checking, and the note should say why it was legitimate.

**16. Why SQLite instead of a real SIEM?**
Because it gives the same shape — a queryable event store, an alert
table, a triage workflow — with no account, no cost and no credentials,
and I can open the file and show the rows in an interview. A real SIEM
is the next step, not a replacement for understanding the workflow.

**17. How would you add a new rule?**
Write one function in `src/detector.py` that takes a list of events
and returns a list of Alerts, add it to the `DETECTORS` list, add a
playbook entry in `src/triage.py`, and add two tests — one that
triggers it and one that does not. Nothing else needs to change.

**18. What would you do differently if this ran on real logs?**
Ingest in real time instead of batch, handle far more log formats and
variations, build per-user baselines instead of fixed thresholds,
use a real threat-intelligence feed, add alerting (email/webhook),
and add an audit log of who changed each triage status.

**19. How does this relate to Splunk or Microsoft Sentinel?**
It is the same idea at a much smaller scale: ingest logs, normalise
them, run detections, triage the alerts. Splunk uses SPL and Sentinel
uses KQL to write detections; mine are Python functions. The concepts
— correlation, severity, triage, playbooks — are the same, which is
the point of building it.

**20. What is MITRE ATT&CK, and which techniques do your rules map to?**
ATT&CK is a catalogue of adversary tactics and techniques. Brute
force maps to T1110 (Brute Force), port scanning to T1046 (Network
Service Discovery), and a suspicious outbound connection to T1071
(Application Layer Protocol, for command-and-control). The mapping is
not yet in the code — it is listed as a future enhancement — and I
would not claim it is implemented.

**21. Why is the odd-hour rule only Medium?**
Because it has no baseline. It does not know whether the user
normally works nights, so a legitimate login can trigger it. A rule
that fires on legitimate behaviour should not be High, or analysts
learn to ignore it.

**22. What did the duplicate-ingestion bug teach you?**
That a triage tool must never duplicate its own evidence. If the
alert list grows every time you look at it, the analyst cannot trust
any count in it. The fix was a design change — query commands never
ingest, and a normal run clears the old rows first — plus a regression
test that runs the CLI twice on the same database.

**23. How would you investigate the Critical brute-force alert live?**
Open the timeline (25 failed logins from 203.0.113.45 for admin,
10:00-10:08), check whether any login from that IP succeeded, list
the users targeted, check the same IP in the firewall and web logs,
then follow the brute-force playbook: block the IP, lock the account,
rotate credentials if anything succeeded.

**24. What are the project's limitations?**
Synthetic data only; fixed thresholds with no per-user baseline; no
machine learning, so slow attacks are missed; an invented known-bad
list; no real-time ingestion or alerting; one alert per key, so a
second attack from the same IP in the same run is merged; and no
measured precision or recall.

**25. What would you build next?**
Per-user baselines, a slow brute-force rule, a real threat-intelligence
feed, DNS and cloud audit logs, alerting, a web dashboard, correlation
across rules (link a port scan and a later brute force from the same IP
into one incident), and MITRE ATT&CK mapping in the reports.

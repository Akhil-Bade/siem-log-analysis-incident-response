# Future enhancements

Ideas I have not built yet, in rough priority order. None of these is
claimed as done anywhere in this project.

1. **Per-user / per-host baselines.** Learn each user's normal login
   hours and normal source IPs, and only flag a login that deviates
   from that user's own baseline, instead of a fixed 00:00-05:00 window.
2. **Slow brute-force detection.** A second brute-force rule with a
   longer window (for example, >=20 failures in 24 hours) to catch
   low-and-slow password guessing.
3. **Real threat intelligence.** Replace the two invented TEST-NET
   addresses with a real feed (for example, a public blocklist) that is
   downloaded, versioned, and cited — and only in a lab, read-only.
4. **More log sources.** DNS query logs (to catch DNS tunnelling),
   proxy logs, and cloud audit logs (CloudTrail-style), each with its
   own parser and at least one rule.
5. **Alerting.** Send a notification (email or webhook) when a Critical
   alert is created, with the alert summary and a link to the timeline.
6. **A simple web dashboard.** A read-only Streamlit view of the alert
   queue, timelines and charts, like the dashboard in Project 1, so an
   analyst does not have to use the CLI for triage.
7. **Correlation across rules.** If the same IP triggers a port scan
   and then a brute force, link the two alerts into one incident
   instead of showing them as unrelated rows.
8. **Suppression and allow-listing.** A way to mark a known-good odd-hour
   login (for example, a night-shift user) as expected, with a reason
   and an expiry, so it stops alerting without deleting the rule.
9. **Log tailing.** Watch a log file as it grows and analyse new lines
   as they arrive, instead of batch runs.
10. **MITRE ATT&CK mapping.** Map each rule to a technique (for example,
    brute force -> T1110, port scan -> T1046, suspicious outbound ->
    T1071) and show the mapping in the report, as Project 1 does for
    brute force.

# SSH authentication telemetry

The owner approved monitoring the existing VPS SSH journal and showing attack-signal summaries in Watchtower. `config.SECURITY_PROBES` schedules `vps-ssh-security` every five minutes. `main.check_and_alert` persists its aggregate result and returns before external notification handling.

## Behavior and limits

`probes/ssh_security.py` reads only the active `ssh.service` system journal with the existing service account's permissions. Each observation covers the preceding 15 minutes, at most 10,000 journal records, with a sentinel to detect truncation and command timeouts. No account, firewall or SSH configuration is changed.

Rules `ssh-auth-v1`: 20 failed authentications from one source; 10 invalid-user attempts from one source; 100 failures across sources; or five earlier failures followed by a successful login for the same source/account in the window. These are investigation indicators, not proof of compromise. Slow attacks, other services, application requests and events outside the window are not covered. Overlapping windows must not be summed as unique event counts.

Malformed/future records, failed access checks, truncation and gaps longer than 15 minutes return `collection_error`. A quiet, successfully collected window returns `no_signal`; this does not establish a safe host. Restart gaps are visible in the first successful observation; there is no historical backfill. The initial observation establishes only its own window.

Raw journal text, addresses and usernames stay in process memory. Watchtower stores only counts, rule names and a diagnostic summary. `data/ssh-security-state.json` holds the last successful window end and rule version. Notifications and AI triage are disabled for this probe. Existing probes retain their behavior.

## Verification and operation

The synthetic suite covers bursts, legitimate logins, account/source/time correlation, IPv6, duplicate records, old/future records, malformed/truncated data, access failures, checkpoint gaps and notification suppression. Run all tests with `python -B -m unittest discover -s tests` in the trusted application environment.

Before deployment, compare existing deployed source with the expected Git baseline, test the candidate using the VPS venv in a separate staging directory, then use `deploy.ps1` from clean committed `origin/main`. Verify `/health`, the dashboard/API aggregate and a subsequent natural five-minute tick. Preserve the generated code backup. Rollback restores that backup and restarts `watchtower`; do not restore or delete `.env`, database records or the journal. The harmless unreferenced new module/state may remain after rollback.

Website request and WAF telemetry is a separate source described in `docs/web-security.md`. This SSH probe must never be described as website attack coverage.

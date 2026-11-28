# Website request and WAF telemetry

The owner authorized website request/WAF detection on 2026-11-28. The initial scope is the existing WinWin production Vercel project and its apex/www hostnames, using the already authenticated local account. This is read-only collection and dashboard reporting. No WAF rule, challenge setting, IP block, authentication, billing plan or website deployment changes are made.

## Data flow and rules

`WatchtowerWebSecurity` runs `relay/web_security.py` every five minutes on the Windows PC while its owner is logged on. The collector uses pinned local Vercel CLI 68.0.0, explicit project/team/host arguments and only the `action` and `rule` dimensions. It sends aggregate counts over the existing `vps` SSH alias to `~/watchtower/heartbeats/web-security.json`. The existing 30-minute relay and its triage remain separate. Configuration allows at most two hosts: four 45-second provider calls plus one 45-second upload fit the four-minute task cap.

`probes/web_security.py` runs every five minutes on the VPS. The `web-traffic-v1` rules identify any provider deny/challenge/rate-limit action, WAF rule matches, requests matching five fixed probe paths (`/.env`, `/.git/config`, `/wp-login.php`, `/xmlrpc.php`, `/actuator/env`), at least 50 mitigations or at least 1,000 requests in the observed 30-minute window. These thresholds are initial investigation indicators, not an adaptive baseline or proof of compromise. WAF rule counts can overlap requests. Rolling windows must not be summed as unique events.

Queries cover closed five-minute buckets, with a five-minute ingestion delay. Collection and the probe add further delay; this is periodic monitoring, not an inline detector. The provider's existing mitigations remain its own behavior. No SQLi/XSS body inspection, authenticated application events, origin bypass, other sites, all path variants or full Internet attack coverage is claimed. Provider-reported aggregates are not independently reconciled to raw requests; upstream omissions can remain undetected.

Provider filters, windows, granularity, time-series totals, action totals and required dimensions are checked. Unknown actions, malformed counters, a top list reaching 100 rows, missing dimensions, inconsistent subsets, CLI errors, source/config mismatch and telemetry older than 15 minutes fail closed. The VPS records gaps and rejects older-window replay. A successfully queried zero-traffic window is `no_signal`, not evidence of site safety. No backfill runs after the PC is offline.

Only counters, rule IDs and host identity pass through the relay; raw requests, client IPs, user agents, query strings and bodies are never requested. Dashboard rows contain counts and signal names. Owner-approved private notifications now cover collection errors, mitigation bursts and volume bursts; AI triage remains disabled. See `monitor-reliability.md`. Local/VPS login state, SSH and private scope configuration are trusted; this does not defend against an already compromised collector host or service account.

## Setup and recovery

Install with `relay/setup-web-tools.ps1`; it reconstructs the isolated CLI with the checked-in package/lock and `npm ci --ignore-scripts`. Do not upgrade the global CLI or log in again implicitly. The runtime verifies the CLI package version; npm integrity protects installation, not subsequent host compromise.

Private `data/web-security-config.json` on both machines must be identical. Shape: `{"schema_version":1,"site":"example","project":"prj_example","scope":"example-team","hosts":["example.invalid"]}`. The digest binds each report to this scope. Never commit actual infrastructure IDs or credentials. Preserve this file during code deployment.

Test the collector with `python -B relay/web_security.py --print` (no upload). Run `python -B -m unittest discover -s tests` with server requirements available. Production follows `deploy.ps1`: committed origin/main, source-baseline comparison, separate VPS staging tests, code backup, restart, health/dashboard/API and a natural tick. `relay/install-web-task.ps1` creates a limited interactive-user task with IgnoreNew, StartWhenAvailable and a four-minute execution cap; inspect an existing task before changing it.

Latest local receipts: `evidence/web-security/latest.json` and `upload.json`. The VPS stores only the aggregate heartbeat plus `data/web-security-state.json`. To roll back, stop/disable the new collector task and restore the recorded Watchtower code backup; preserve credentials, database and evidence. Restore the previous config only if its scope changed. Existing SSH and other probes are unaffected.

Official references verified 2026-11-28: [Vercel CLI firewall](https://vercel.com/docs/cli/firewall) and [Vercel firewall log interpretation](https://vercel.com/academy/vercel-firewall/read-the-logs). Actual read-only queries verified capability under the existing account; no paid upgrade or log drain was needed.


## Verified operation — 2026-11-28 HKT

Production runs `feb14c2` after initial `b431621`. All deployed source hashes matched the candidate; health, dashboard and API responded successfully through existing SSH. 38 tests passed both locally and in VPS staging, with nine focused local checks after the exact-window change. No public port or WAF rule was changed.

`WatchtowerWebSecurity` readback confirms five-minute repetition, Limited/Interactive principal, hidden pythonw, IgnoreNew, StartWhenAvailable and four-minute cap. Manual task trigger and natural 04:42:56/04:47:57 runs exited 0 and uploaded complete scoped aggregates. VPS startup 04:43:48 and natural 04:48:48 ticks were recorded; the latter observed the 04:10-04:40 HKT window: 162 requests, 71 mitigation actions and three sensitive-path requests. These are overlapping-window indicators, not confirmed exploitation or unique incident counts. Existing SSH continued at the same natural tick; web alert rows remained zero.

Receipts: `evidence/web-rollout-20261128/{baseline.json,final-startup-verification.json,natural-probe-verification.json,task-verification.json,task.xml,second-natural-task-aggregate.json}`. CLI discovery/query receipts and staging packages are retained. No task artifacts were deleted. Latest code rollback `~/watchtower/backups/monitor-code-20261128-044333.tgz` restores the first web version; `monitor-code-20261128-044116.tgz` restores the pre-web version. Disable the collector task for a full web-monitoring rollback and preserve runtime configuration/database/evidence.

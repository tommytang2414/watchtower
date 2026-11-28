# Monitoring reliability and private notifications

Owner approved on 28 November 2026 as Scanner improvements 4–6. Production uses the existing Watchtower Resend recipient and credential. No new account, token, public port, WAF action or automatic remediation is introduced. Runtime delivery evidence belongs in ignored `evidence/`; provider acceptance, recipient-server delivery and phone receipt are different observations.

## Signals and lifecycle

`config.SECURITY_PROBES` enables aggregate-only notification for SSH failure bursts, invalid-user bursts, distributed failures and failure-then-success correlation; web notification covers at least 50 mitigation actions or 1,000 requests per existing 30-minute window. Single mitigations, rule matches and sensitive-path requests remain dashboard indicators. Thresholds are investigation triggers, not compromise verdicts.

`main.alert_states` reconciles each rule separately. Collection errors notify but cannot clear an existing attack indicator. A complete later window can clear an absent rule even while another rule is active. SQLite deduplicates an open rule across rolling windows and restarts. Failed alert/recovery sends retry on subsequent ticks; a recovery is recorded only after the provider accepts it. A cleared observation does not establish incident remediation. Ordinary probes also require positive success evidence before clearing alerts. Historical Scanner `bad_output` alerts clear only after a fresh complete artifact, with the former alert type named in the notification.

New security and daily-result alerts are excluded from the relay AI-triage API. Other existing probes retain their channel and triage behavior. Aligned HTTP `slow_5s`/`slow_10s` thresholds use configured latency rather than HTTP timeout.

## Daily evidence and health

The existing Windows `WatchtowerWebSecurity` task also projects only run ID, result timestamp, complete/partial/failed, rehearsal flag and rule-review status from Scanner's atomic `latest.json`. It uploads through the existing SSH route; finding content, code, credentials and raw requests are excluded. The VPS `scanner_health` probe requires a relay younger than 15 minutes, a non-rehearsal run younger than 26 hours and a timezone-aware timestamp. Missing/malformed/future evidence fails closed. Partial scans and non-current rules notify separately from a missed run.

The collector still needs the Windows PC on and its owner logged in. VPS monitoring detects its absence; it does not backfill missed traffic or keep the PC scanning while off. `/health` includes scheduler state and overdue/failed probe pipelines, including unaccepted notifications. HTTP 200 is transport availability only: deployment validation must assert JSON `status == "ok"`. A completely stopped VPS cannot report its own outage; there is no independent external watchdog in this scope.

## Verification and recovery

Run `uv run --with-requirements requirements.txt python -B -m unittest discover -s tests` locally, plus the same suite in VPS staging using production Python. Tests use synthetic data and mocked providers. Verify the committed deployment hash, health JSON, a natural probe cycle, collector task readback and provider delivery receipts. Never generate a production attack for testing.

Rollback uses the deployment script's code backup, preserving `.env`, database, state and collected evidence. Setting per-probe `notifications_enabled=False` provides the previous dashboard-only behavior; it does not remove old alert history. Changes to recipients, credentials or enforcement require their own scope/approval.

# AI Handoff

Updated 2026-11-28 HKT by Codex. Branch `main`; deployed application commit `c0d6ef1` via `deploy.ps1`. Local documentation updates follow that runtime commit.

## Current operation

The owner-approved `vps-ssh-security` probe is live every five minutes over a 15-minute journal window. It records aggregate signals only; notifications and AI triage are disabled for this probe. No access, account, SSH or firewall changes. Rules, limits and maintenance: `docs/ssh-security.md`.

Existing output probes, relay and alert behavior remain in place. `docs/output-checks.md` owns their gaps. SmartFlow legacy cron is not probed; `mac-asset-radar` remains excluded from AI diagnosis. Old key-rotation and Telegram follow-ups remain separate owner decisions.

## Verification and recovery

29 synthetic tests passed on Windows and in a separate VPS staging directory using the production Python 3.10 venv. Existing deployed source matched baseline `ed98223` before deployment; changed runtime files match `c0d6ef1` after deployment. The service is active, localhost `/health` returns 200, and dashboard/API contain the aggregate SSH row. Startup 04:05 HKT and natural 04:10 HKT ticks both returned `no_signal`, with zero malformed records and zero SSH alert rows. Receipt: `evidence/ssh-rollout-20261128/live-verification.json`.

Backup: `~/watchtower/backups/monitor-code-20261128-040520.tgz`. Candidate/staging and local `evidence/ssh-rollout-20261128/` are retained; nothing was deleted. Direct public port 8080 is unavailable: Lightsail readback allows only 22/443. Verified dashboard/API through SSH; no firewall rule was changed.

## Next step

Review future `security_signal` or `collection_error` rows against their actual time windows. Website request/WAF telemetry is not connected. Do not describe SSH indicators as proof of compromise or website coverage. Keep raw journal data and private infrastructure details out of this public repository.

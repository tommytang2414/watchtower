# Watchtower agent guidance

Read `CLAUDE.md` and `AI_HANDOFF.md`; follow the shared workflow in `C:/Users/User/AGENTS.md`.

- Production is the existing `watchtower` systemd service. `deploy.ps1` requires committed code matching `origin/main`, backs up code, preserves `.env` and the database, then restarts and checks health.
- SSH telemetry is implemented in `probes/ssh_security.py`; its scope, thresholds and recovery are in `docs/ssh-security.md`. It is dashboard-only. Keep `notifications_enabled=False` unless the owner expands notification scope.
- Raw authentication messages, addresses and usernames must not enter stored results, source control, model prompts or external notifications. The state file contains only the last collection time and rule version.
- Run `python -B -m unittest discover -s tests` in an environment with `requirements.txt` installed. Synthetic tests must not invoke live attacks or real notifications.
- The public repository must contain no credentials or private infrastructure details. Ignored `evidence/` holds local deployment receipts.

## Changelog

### 2026-11-28 — Aggregate SSH authentication monitoring

- Added a five-minute probe over a bounded 15-minute SSH journal window, including failure bursts, invalid-user bursts, distributed failures and failure-then-success correlation.
- Missing access, malformed/truncated input and collection gaps remain errors. Stored summaries contain counts and signal names only.
- Registered dashboard-only operation, with synthetic regression coverage for detection, redaction, collection limits, checkpoints and notification suppression. Deployment verification is recorded in `AI_HANDOFF.md`.
- Deployed `c0d6ef1` through `deploy.ps1`; 29 tests passed both locally and in VPS staging, deployed hashes matched, and localhost health/dashboard/API verified. Existing Lightsail rules do not expose port 8080; use the existing SSH access, never open a port implicitly.

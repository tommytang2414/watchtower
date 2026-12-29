# AI Handoff

Updated 30 December 2026.

**Production** runs source `b6eabee`, deployed on 30 December with `deploy.ps1 -CodeOnly`. Rollback: `~/watchtower/backups/monitor-code-20261230-000250.tgz` holds the previous code, `5caabda`. The three TakerLongShort checks are off because the owner stopped those services.

**Website attack check.** `winwin-web-security` now counts the website's own access log on the server, after the site left Vercel. The first live count matched a separate reading. The limit of 50 different refused paths was carried over from blocked requests on Vercel; look again after a week of real traffic. Rules: `docs/web-security.md`. The Windows task `WatchtowerWebSecurity` only uploads the daily Scanner result.

**Dashboard.** The UI uplift is live. `dashboard()` passes 300 rows per probe, for the probes that are configured and have not ended. All 77 tests pass locally and on the server. Not checked on Safari or on a physical phone.

**Dependencies** (SEC-03-T007). The VPS has used the six-package profile since 16 December, all 18 known cases map to patched versions, and the deployed declaration now matches `main`. The live `venv` is a link into `~/watchtower/staging/dependency-review-20261213-330e694-8ci8s4s3`, so keep that folder. The environment before it was not found under `~/watchtower` on 26 December. The relay keeps its own. See [dependency inventory](DEPENDENCY_INVENTORY.md) and the private DEV-01-T009 manifest. DEV-02 owns AVM recording.

**Mac monitoring.** The Mac collector, Windows relay and VPS receiver run every five minutes. A missing active mapping reports a heartbeat gap. Mac probes stay outside AI triage. Windows logoff or shutdown and Mac logout can interrupt visibility, and the VPS cannot report its own outage. Evidence: `evidence/mac-health-rollout-20261202/`. OPS-10 owns operational acceptance through SEC-03.

**Backup** (DEV-01-T008). A one-time private database backup and an inert same-host restore are verified. The Windows journal pilot is blocked; its ACL decision and off-host recovery remain open.

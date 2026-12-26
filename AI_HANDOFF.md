# AI Handoff

Updated 26 December 2026.

**Production** runs source `32bf1ad`, deployed on 26 December with `deploy.ps1 -CodeOnly`. Rollback: `~/watchtower/backups/monitor-code-20261226-140454.tgz` holds the previous code, `d4c756d`. Older code backups are no longer on the server.

**Dashboard.** The UI uplift is live. `dashboard()` passes 300 rows per probe, for the probes that are configured and have not ended. Probes, notifications, database, `/health` and `/api/checks` are unchanged. All 75 tests pass locally and on the server with `requirements.txt` installed, and the page matched a separate reading of the production rows. Not checked on Safari or on a physical phone.

**Dependencies** (SEC-03-T007). The VPS has used the six-package profile since 16 December, all 18 known cases map to patched versions, and the deployed declaration now matches `main`. The live `venv` is a link into `~/watchtower/staging/dependency-review-20261213-330e694-8ci8s4s3`, so keep that folder. The environment before it was not found under `~/watchtower` on 26 December. The relay keeps its own. See [dependency inventory](DEPENDENCY_INVENTORY.md) and the private DEV-01-T009 manifest. DEV-02 owns AVM recording.

**Mac monitoring.** The Mac collector, Windows relay and VPS receiver run every five minutes. A missing active mapping reports a heartbeat gap. Mac probes stay outside AI triage. Windows logoff or shutdown and Mac logout can interrupt visibility, and the VPS cannot report its own outage. Evidence: `evidence/mac-health-rollout-20261202/`. OPS-10 owns operational acceptance through SEC-03.

**Backup** (DEV-01-T008). A one-time private database backup and an inert same-host restore are verified. The Windows journal pilot is blocked; its ACL decision and off-host recovery remain open.

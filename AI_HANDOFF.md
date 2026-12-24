# AI Handoff

Updated 25 December 2026.

**UI uplift**, branch `feat/ui-uplift` from `main` `e821813`. The owner accepted the 24-hour version on 25 December. Not pushed, merged or deployed; these wait for the owner's approval. `templates/dashboard.html` is rewritten, `tests/test_dashboard.py` is new, and `dashboard()` passes 300 rows per probe instead of 20. Probes, notifications, database, `/health` and `/api/checks` are unchanged. All 74 tests pass with `requirements.txt` installed. Not checked with production data, on Safari or on a physical phone, and not timed on the server. Pushing `main` also publishes three earlier local commits. Deploy with `-CodeOnly`, which leaves the live packages alone.

**Production** runs source `d4c756d`.

**Dependencies** (SEC-03-T007). The VPS has used the six-package profile since 16 December and all 18 known cases map to patched versions. The earlier environment is kept for rollback, the relay keeps its own, and the sampled deployed declaration still lists the older set. See [dependency inventory](DEPENDENCY_INVENTORY.md) and the private DEV-01-T009 manifest. DEV-02 owns AVM recording.

**Mac monitoring.** The Mac collector, Windows relay and VPS receiver run every five minutes. A missing active mapping reports a heartbeat gap. Mac probes stay outside AI triage. Windows logoff or shutdown and Mac logout can interrupt visibility, and the VPS cannot report its own outage. Evidence: `evidence/mac-health-rollout-20261202/`. OPS-10 owns operational acceptance through SEC-03.

**Backup** (DEV-01-T008). A one-time private database backup and an inert same-host restore are verified. The Windows journal pilot is blocked; its ACL decision and off-host recovery remain open.

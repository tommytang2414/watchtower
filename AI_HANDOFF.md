# AI Handoff

Updated 2026-11-28 HKT by Codex. Branch `main`; entry `f4f4674`. Website telemetry implementation is the commit containing this handoff. Production currently runs `c0d6ef1`; deployment receipt follows verification.

The authorized website adapter reads only existing Vercel action/rule aggregates for WinWin apex/www. The separate limited-user `WatchtowerWebSecurity` task collects every five minutes; the VPS probe is dashboard-only. No WAF rule, authentication, billing, website deployment, IP block, notification or AI triage change. Details and rollback: `docs/web-security.md`. Existing SSH/output/relay behavior remains in place.

38 synthetic tests passed locally and in separate VPS staging with production Python 3.10. Read-only live collection returned complete scoped aggregates (including provider mitigation). All 12 existing runtime files matched baseline `c0d6ef1` after newline normalization. Evidence: `evidence/web-rollout-20261128/`; baseline and staging receipts retained. Independent review's timing concern was fixed by limiting configuration to two hosts.

Private `data/web-security-config.json` and ignored CLI/tools/evidence remain local. Do not commit scope IDs or credentials. Collector requires existing local Vercel login and `vps` SSH access; it stores counts only. Initial source discovery receipts: `evidence/web-telemetry-20261128/`. No deletion performed.

Next: commit/push candidate, provision the approved scope file/aggregate heartbeat, deploy via `deploy.ps1`, register the task and verify task readback plus startup/natural five-minute probe ticks. Keep public port 8080 closed; inspect health/dashboard through existing SSH. Historical SSH rollback is `~/watchtower/backups/monitor-code-20261128-040520.tgz`.

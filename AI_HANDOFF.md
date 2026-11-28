# AI Handoff

Updated 2026-11-28 04:50 HKT by Codex. Branch `main`; production `feb14c2` after initial `b431621`; documentation follows. Git HEAD is authoritative.

WinWin apex/www request/WAF telemetry is live. `WatchtowerWebSecurity` collects every five minutes using the existing Windows Vercel login and SSH alias; the VPS probe is dashboard-only. The PC must be on and the owner logged in. Exact source scope, counters, time windows, stale/gap checks and recovery: `docs/web-security.md`. No WAF enforcement, website deployment, auth, billing or external notification changes.

38 tests passed locally and in VPS staging (production Python 3.10); nine focused checks passed after exact-window persistence. All deployed file hashes matched; localhost health/dashboard/API passed through SSH. Task readback: Limited/Interactive, hidden pythonw, IgnoreNew, StartWhenAvailable, four-minute cap. Natural 04:42:56/04:47:57 task runs exited 0; VPS startup 04:43:48 and natural 04:48:48 ticks recorded signals. Last observed window 04:10-04:40 HKT: 162 requests, 71 mitigations, three sensitive-path requests. These are indicators, not proof of compromise. Zero web alert rows; existing SSH continued normally.

Evidence: `evidence/web-rollout-20261128/`, including source/health, task and natural-tick receipts. Latest rollback `~/watchtower/backups/monitor-code-20261128-044333.tgz` restores first web version; `monitor-code-20261128-044116.tgz` restores pre-web. Disable the collector for full rollback; preserve credentials, config, database and evidence. Private `data/web-security-config.json`, CLI runtime, staging and receipts retained; no deletion.

Existing output/relay exceptions remain in `docs/output-checks.md`; SmartFlow legacy cron unprobed, asset-radar AI diagnosis excluded, older key-rotation/Telegram decisions remain separate. Public port 8080 stays closed.

Next: review actual future indicators or collection errors and tune thresholds only with evidence. No new external notifications or automatic blocking. DevOps-Scanner's separate daily source run completed 27/27 declared scopes; dependency/EPSS gaps remain there.

AWS relay update (SEC-02, 2026-11-28, main after 4b26ad0): explicit default profile applied to relay/triage; synthetic and real isolated log reads passed. IAM restriction/natural-cycle acceptance remain pending Owner login. VPS release unchanged. See C:/Users/User/ai-cloud-security-reviewer/AWS_ACCESS_ROLLOUT.md; local output-check suite lacked aiosqlite.

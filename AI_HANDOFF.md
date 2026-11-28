# AI Handoff

Updated28November2026 by DEV-01. Branch main; source inventory27c4c51; production implementation6293aa7, unrelated relay owner9adc11a preserved. Git HEAD is authoritative.

Owner-approved SSH/web private aggregate notifications, retry/recovery and daily Scanner reliability are live. docs/monitor-reliability.md defines26-hour artifact and15-minute relay freshness. Credentials, recipient, service settings, DB/state and WAF enforcement unchanged. Existing deploy.ps1 installs unlocked requirements.txt; do not use it for the prepared dependency-only cutover.

Production rollout verified47 synthetic checks locally/VPS, source hashes, startup/natural cycles, health and provider-delivered scan_partial alert. Final natural11:39:46 probe consumed afecddb44c8d44dfbb6367819553b702. Receipts: evidence/reliability-rollout-20261128. Phone receipt unverified. Code rollback: ~/watchtower/backups/monitor-code-20261128-111430.tgz. PC-off/logoff gaps and no independent external VPS watchdog remain.

Observed40-package requirements.lock is source inventory only. A separate candidate changes urllib3, certifi and idna;47 Windows plus47 isolated LinuxPython3.10.12 checks passed,40 installed versions exactly match and pip check succeeds. Old pip22 extras resolution required complete hash-locked --no-deps installation before pip check. Candidate staging retained at ~/watchtower/staging/dependency-review-20261128-0832; no production packages changed.

Private candidate lock, final verification and approval-ready rollout plan: C:/Users/User/DevOps-Scanner/evidence/inventory-closure-20261128/. Conditional response/TLS exposure remains in production; candidate advisory matches35→28, not zero. Next: explicit bounded dependency-cutover approval, current baseline/source/health preflight, retained old environment, brief stop/switch/start, health/natural-cycle verification and rollback on failure. Do not deploy before approval or overwrite concurrent source. First Scanner natural29November08:00 remains pending separately.

Canonical card: C:/Users/User/.codex/chat-management/work/01a21e7e-a694-7b31-b65f-e2d97442e1fb/T002.md. DEV-01 retains this delivery; no writer transfer. No files deleted; candidate environments and source snapshots retained as evidence.

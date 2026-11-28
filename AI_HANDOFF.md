# AI Handoff

Updated 28 November 2026 11:40 HKT by Codex. Branch main; production implementation 6293aa7, following unrelated owner commit 9adc11a. Git HEAD is authoritative.

Owner-approved Scanner 4–6 monitoring is live: aggregate per-rule SSH/web private notifications, provider-accepted recovery retry, daily Scanner artifact monitoring and scheduler/probe/delivery health. Guide docs/monitor-reliability.md. Existing production Resend recipient is preserved; no credential, firewall, WAF enforcement or application deployment changes. New security/daily alerts stay outside AI triage.

47 synthetic tests passed locally and on production Python 3.10 in isolated VPS staging. Predeployment source matched previous Git after line-ending normalization; deployed raw file hashes all match 6293aa7 checkout. Startup 11:14:46 and natural 11:19:46 ticks recorded SSH/web/Scanner observations; health JSON is ok with scheduler running and no stale/failed pipelines. Windows natural collector 11:17:57 exited 0. One real scan_partial email was provider-delivered to the configured owner recipient; phone receipt unverified. Receipts: evidence/reliability-rollout-20261128/{startup-receipt.json,natural-receipt.json,vps-tests.txt,deploy.txt}. Daily Scanner remained truthfullypartial.

The collector adds only run ID/status/time/rehearsal/rule state. VPS requires relay within 15 minutes and daily artifact within 26 hours. PC-off/logoff gaps and lack of an independent external VPS watchdog remain limitations. Cleared indicators do not establish remediation.

Rollback: ~/watchtower/backups/monitor-code-20261128-111430.tgz; preserve .env/database/state/evidence. No files deleted. Concurrent relay/triage changes committed by their owner as 9adc11a were preserved.

Canonical card: C:/Users/User/.codex/chat-management/work/01a21e7e-a694-7b31-b65f-e2d97442e1fb/T002.md. DEV-01 retains this batch; no writer transfer. Latest Scanner run afecddb44c8d44dfbb6367819553b702 reached the VPS and was correctly evaluated as scan_partial with CURRENT rules; final-scanner-receipt.json records the read-only probe evaluation. Natural Windows collector 11:37:57 exited 0; VPS natural probe 11:39:46 consumed the same run with health ok (final-natural-receipt.json). Next: retain parser/coverage gaps and observe future true outage/recovery without production fault injection; first daily 29 November 08:00 trigger remains pending in Scanner T001.

28 November DEV-01: added source inventory lock; see DEPENDENCY_INVENTORY.md. Resolution/parser verified; no installation or deployment. Existing runtime gates remain.

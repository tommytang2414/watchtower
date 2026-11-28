# AI Handoff

Updated 28 November 2026 HKT by Codex. Branch main; startup 9adc11a includes another chat's relay/triage AWS-profile fix. Current Git HEAD is authoritative.

Owner-approved Scanner items 4–6 add aggregate per-rule SSH/web private notifications, recovery-delivery retries, daily Scanner artifact monitoring and scheduler/probe/delivery health. See docs/monitor-reliability.md. Reuse production Resend configuration and owner recipient; no credential, firewall, WAF enforcement or website deployment changes. New security/daily alerts do not enter AI triage.

47 synthetic tests passed locally and on production Python 3.10 in isolated VPS staging. Existing deployed files match the pre-change Git source after line-ending normalization. Evidence: evidence/reliability-rollout-20261128/; local test log evidence/reliability-tests-20261128.txt. Production deployment, source readback, first natural cycle and delivery verification are still pending for this revision.

The existing Windows five-minute collector additionally exports only daily run ID/status/time/rehearsal/rule state. The VPS requires relay freshness within 15 minutes and daily completion evidence within 26 hours. Incomplete results remain partial; neither successful collection nor cleared indicators prove security. PC-off/logoff gaps and absence of an independent external VPS watchdog remain explicit.

Canonical card: C:/Users/User/.codex/chat-management/work/01a21e7e-a694-7b31-b65f-e2d97442e1fb/T002.md. DEV-01 remains writer for this monitoring batch. No application remediation ownership transferred. Pre-existing relay edits were committed by their owner as 9adc11a; preserved.

Next: deploy committed origin/main through deploy.ps1; assert health JSON, source hashes and actual private provider delivery, then observe a natural tick. Preserve .env/database/state/evidence and deployment backup.

# Output checks (audit-2 E01) — design note

Status: approved by the owner and deployed, 2026-11-08 (commits `66b525e`, `0975ae1`).

## Problem

Watchtower only checks whether Win Win URLs respond. Six live jobs ran on schedule
but produced nothing useful for days or months, and no alert fired. An output
check asks "did the job leave the evidence a good run leaves?" instead of
"is the process up?".

## Constraints

- Watchtower runs on the VPS as `ubuntu` (member of `adm`, so it can read the
  system journal). It cannot reach the Mac mini (LAN only) or the Windows PC.
- Lightsail exposes only 22, 443 and 5001. No new inbound port.
- The VPS AWS user (`smartflow-uploader`) has no CloudWatch Logs read right.
- No new credentials, no IAM change, no edits to other projects' job code.
- The repo is public: no LAN addresses, Mac user paths outside job names,
  secrets, or employer asset names. asset-radar is checked by aggregate counts only.

## Push versus pull, per job

| Job | Where | Mode | Evidence read | Bad output rule |
|---|---|---|---|---|
| HSI-ShortSell-git | VPS root cron 12:15/16:15 HKT | Pull (syslog) | `hsi-monitor` lines in `/var/log/syslog{,.1}` (the journal is capped at 50 MB, about 2-4 days): run start, `短倉: N/49`, `Z-Score sheet 更新：DATE` | On an HK trading day: by 13:00 no midday run or N < 47; by 17:00 no afternoon run, N < 47, or data date is not today |
| TakerLongShort opt/og (off since 2026-12-30) | VPS systemd | Pull (journal) | last `Running checks` line per unit | none in 2 h |
| TakerLongShort sheet (off since 2026-12-30) | VPS systemd | Pull (journal) | last `logged` line | none in 2 h |
| SmartFlow shadow collectors | VPS cron | Pull (files) | `~/SmartFlow-shadow/logs/*.log` last JSON block | last success older than 2 h (hourly/5-min collectors) or 26 h (daily SFC) |
| short-alpha Lambda | AWS | Relay | CloudWatch `Full scan done: N watch candidates`, `Price check unavailable` | 0 candidates in every scan for 14 days, no scans in 14 days, or any price-check failure in 4 days (covers weekends) |
| Mac launchd (5 jobs) | Mac mini | Relay | `launchctl print` last exit / running, stdout log mtime | exit != 0, or log older than schedule + slack |
| asset-radar | Mac mini | Relay | daily `ledger.json` status; `scan.json` `observations_complete`, tools ran/ok counts | run not complete, or tools ok < tools ran |
| DevOps-Scanner | Windows task | Relay | `LastTaskResult` | != 0 |
| Relay itself | Windows task | Pull (file) | `generated_at` in relay JSON | older than 2 h |

### Heartbeat contract

Every job is reduced to the same record, read from evidence it already leaves.
A probe is healthy only if the record is fresh and in range.

| Job | `finished_at` from | Status from | Key count and range | Max age |
|---|---|---|---|---|
| `hsi-shortsell` | syslog run start | `短倉` line present | stocks ≥ 47; close data date = today | 13:00 / 17:00 HKT deadline |
| `taker-opt`, `taker-og` | journal `Running checks` | line present | none: alert loop | 2 h |
| `taker-sheet` | journal `logged` | line present | the row is the output | 2 h |
| `smartflow-*` shadow (4) | log mtime | last JSON block `status` | none enforced | 2 h; SFC 26 h |
| `short-alpha-lambda` | `Full scan done` in 14 d | no `Price check unavailable` in 4 d | scans > 0 and max candidates > 0 | 14 d |
| `mac-asset-radar` | stdout mtime; run date | `last_exit` 0; run complete | providers ok = ran | 26 h |
| `mac-smartflow-research`, `mac-hk-civic-newsroom` | stdout mtime | `last_exit` 0 | none | 26 h |
| `mac-vulnpulse` / `mac-meme-agent` | stdout mtime | `last_exit` 0; meme-agent running | none | 7 h / 2 h |
| `devops-scanner` | Task Scheduler last run | last result 0 | none | 14 d (logon trigger) |
| `winwin-autopost-gha` | latest completed run | conclusion success/skipped | none | 50 h |
| `watchtower-relay` | `generated_at` | every section `ok` | none | 2 h |

Jobs with "none" can still exit 0 and produce nothing; see "Key counts not yet covered".

### The relay (recommended)

The Windows PC is the only machine that already reaches the Mac (pinned SSH key),
AWS (existing CLI profile) and the VPS (`ssh vps`). A Windows scheduled task,
`WatchtowerRelay`, runs `relay/relay.py` with `pythonw.exe` (no window) every
30 minutes. It only reads: `launchctl print`, `stat`, two small JSON summaries
on the Mac, `aws logs filter-log-events`, and `Get-ScheduledTaskInfo`. It writes
one JSON file of raw facts and copies it to the VPS at
`~/watchtower/heartbeats/relay.json` (scp to a temp name, then `mv`).
Watchtower applies every rule; the relay makes no decisions.

If the PC is off or asleep, one `watchtower-relay` alert fires and the
relay-fed checks pause instead of each raising its own alert.

Cost: one new Windows scheduled task (persistent configuration on the owner's PC).
No new port, key, token or IAM permission. Residual risk: the relay calls AWS
with the existing `claude-agent` profile, which is AdministratorAccess. The calls
are read-only, but a narrower read-only profile would be better (optional,
separate IAM approval).

### Alternatives considered

- **Mac pushes to the VPS**: needs a new SSH key in the VPS `authorized_keys`. New credential. Rejected.
- **Mac or Windows jobs send Telegram themselves**: copies the bot token to more machines and edits other projects' jobs. Rejected.
- **VPS pulls CloudWatch for short-alpha**: needs `logs:FilterLogEvents` on one log group for `smartflow-uploader`. IAM change. Possible later, independent of the PC.
- **Reading `ss_history.csv` directly**: `/opt/hsi-monitor` is `root 700`; it would need `sudo` from Watchtower. The journal already carries the stock count and data date, so not needed.

## Engine changes

- New probe type `output` (`probes/output_checks.py`) with checks `hsi`, `journal_fresh`, `json_log`, `relay_heartbeat`, `relay_launchd`, `relay_lambda`, `relay_win_task`.
- New alert type `bad_output`, deduplicated and recovered like the others.
- A check may return `skip` (relay stale, job past its end date). A skip neither alerts nor resolves.
- HK trading days: `holidays` package (HK public holidays) plus weekends. Typhoon closures will cause one false alert that clears on the next trading day.

## Not covered

- SmartFlow legacy cron (`~/SmartFlow/logs/cron.log`): fails daily with
  `Permission denied` since 2026-07-21 because `smartflow_vps.sh` is mode 664.
  Legacy collectors were disabled on purpose (SmartFlow P0-003), so this is not
  probed. The SmartFlow session should delete or fix that cron line.

## Later changes (2026-11-08)

- **Service**: Watchtower runs as systemd unit `watchtower` (`Restart=on-failure`,
  `RestartSec=60`, 5 starts per 10 min, journald, matching the Taker units). Same bind
  address, port, working directory and `.env`. Crash restart was tested with `kill -9`;
  a full VPS reboot was not.
- **`winwin-autopost-gha`**: had reported `GITHUB_TOKEN not configured` since about
  2026-04-10 and raised no alert. It now reads the latest run through the relay's
  existing `gh` login: alerts on a failed run or one older than 50 h. No new credential.
- **AI diagnosis** (`relay/triage.py`): each new alert gets one headless Claude Code run
  limited to `Read,Grep,Glob` in the job's project, with no shell, network tools or
  MCP, plus fixed read-only evidence collected by the relay. The report is emailed to
  the owner. It changes nothing. `mac-asset-radar` is excluded because its logs may name
  employer assets and the report leaves the machine by email; HTTP probes and the relay's
  own alert are excluded because a code diagnosis would not help. Canary tests confirmed
  that writes, shell, web, `.env` and files outside the project are refused. The first
  three real diagnoses ran through the scheduled task and reached the inbox.

- **Tests and alert-once fixes** (`tests/test_output_checks.py`, run with
  `python -m unittest discover -s tests`): a failing `json_log` tail seen first after a
  restart now returns `skip`, and a running Windows task returns `skip`. Both used to report
  healthy, which sent a false `RECOVERED` and then a second alert. `devops-scanner` also has a
  14-day age limit; the task runs at logon, so it has no fixed schedule to hold it to.

## Result of first deploy

Four probes fired on the known silent failures, and Resend accepted all four emails:
`mac-smartflow-research` (exit 1), `mac-asset-radar` (providers 19/21),
`short-alpha-lambda` (0 candidates in 170 scans, price check unavailable),
`devops-scanner` (exit 2).

Deploying also showed that no alert had ever been delivered: Resend's test sender
rejected `ALERT_EMAIL` with 403, and `TELEGRAM_CHAT_ID` was empty. `ALERT_EMAIL` now
holds the Resend account's address, and an alert is recorded only after delivery.

## Key counts not yet covered

These jobs are checked for exit status and freshness only, so a clean exit with empty
output stays silent: `mac-smartflow-research`, `mac-vulnpulse`, `mac-hk-civic-newsroom`,
`mac-meme-agent`, `devops-scanner`. Closing this needs a writer change in each project.
After each run, atomically write this file beside the job's stdout log (DevOps-Scanner:
beside its daily report):

```json
{"job": "<watchtower probe name>", "finished_at": 1794124474, "exit_status": 0, "key_count": 12}
```

`key_count` is the number of useful items that run produced (reports written, advisories
matched, stories published, findings evaluated); each project's session picks the unit and
its minimum. The relay read and range rule are added here once a job emits the file.

## Follow-ups for other projects

No job needs a heartbeat line for the current alerts; every check reads output the job
already writes. These are the fixes that will clear the alerts, each for that project's
own session:

| Project | Alert it clears | Change |
|---|---|---|
| SmartFlow | `mac-smartflow-research` | Find why the research job has exited 1 since 2026-11-06 |
| SmartFlow | none (legacy cron) | Remove the dead line: `crontab -l \| grep -v 'smartflow_vps.sh' \| crontab -`, or run it as `bash ~/SmartFlow/smartflow_vps.sh` if the daily restart is still wanted |
| short-alpha | `short-alpha-lambda` | Package `yfinance` in the Lambda or replace the price lookup |
| asset-radar | `mac-asset-radar` | Fix or retire the two degraded providers |
| DevOps-Scanner | `devops-scanner` | Find why `run_daily_scan.bat` exits 2 |
| HSI-ShortSell-git | prevents fake signals (A2-O2) | In `main()` right after `scraped = fetch_all()`: `if sum(d.get("ss_ratio") is not None for d in scraped) < 47: raise SystemExit(2)` |

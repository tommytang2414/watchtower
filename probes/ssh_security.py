"""Bounded SSH authentication event monitoring. No blocking or raw-log publication."""

import asyncio
from collections import Counter, defaultdict
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

WINDOW_SECONDS = 15 * 60
MAX_RECORDS = 10000
RULE_VERSION = "ssh-auth-v1"
STATE = Path(__file__).resolve().parents[1] / "data" / "ssh-security-state.json"
AUTH = re.compile(r"^(Failed|Accepted) (?:password|publickey|keyboard-interactive/pam|none) for "
                  r"(?:invalid user )?(\S+) from (\S+) port \d+(?:\s|$)")
INVALID = re.compile(r"^Invalid user \S+ from (\S+) port \d+(?:\s|$)")


def evaluate(records: list[dict], now: float) -> dict:
    failures, invalid = Counter(), Counter()
    failed_at = defaultdict(list)
    successes, correlations, malformed, duplicates = 0, 0, 0, 0
    seen, events = set(), []
    for row in records:
        try:
            cursor = row["__CURSOR"]
            stamp = int(row["__REALTIME_TIMESTAMP"]) / 1_000_000
            message = row["MESSAGE"]
            if not isinstance(cursor, str) or not cursor or not isinstance(message, str):
                raise ValueError("Invalid record")
            if cursor in seen:
                duplicates += 1
                continue
            seen.add(cursor)
            if stamp > now + 5:
                raise ValueError("Future timestamp")
            if stamp < now - WINDOW_SECONDS:
                continue
            events.append((stamp, message))
        except (KeyError, TypeError, ValueError):
            malformed += 1
    for stamp, message in sorted(events):
        match = AUTH.match(message)
        try:
            if match:
                outcome, user, address = match.groups()
                address = str(ipaddress.ip_address(address))
                if outcome == "Failed":
                    failures[address] += 1
                    failed_at[(address, user)].append(stamp)
                else:
                    successes += 1
                    if sum(t < stamp for t in failed_at[(address, user)]) >= 5:
                        correlations += 1
            elif match := INVALID.match(message):
                invalid[str(ipaddress.ip_address(match.group(1)))] += 1
            elif message.startswith(("Failed ", "Accepted ", "Invalid user ")):
                malformed += 1
        except ValueError:
            malformed += 1
    counts = {"failed_auth": sum(failures.values()), "invalid_users": sum(invalid.values()),
              "successful_auth": successes, "failure_burst_sources": sum(n >= 20 for n in failures.values()),
              "invalid_user_burst_sources": sum(n >= 10 for n in invalid.values()),
              "failure_then_success": correlations, "malformed_auth_records": malformed,
              "duplicates": duplicates, "journal_records": len(records)}
    signals = [name for name in ("failure_burst_sources", "invalid_user_burst_sources", "failure_then_success")
               if counts[name]]
    if counts["failed_auth"] >= 100:
        signals.append("distributed_failure_burst")
    status = "collection_error" if malformed or len(records) >= MAX_RECORDS + 1 else "security_signal" if signals else "no_signal"
    return {"up": status == "no_signal", "conclusion": status,
            "error_message": f"{RULE_VERSION}; window=15m; signals={','.join(signals) or 'none'}; "
                             f"failed={counts['failed_auth']}; successful={successes}; "
                             f"invalid_users={counts['invalid_users']}; malformed={malformed}; "
                             "indicators only, not proof of compromise",
            "matched_keywords": signals, "counts": counts, "rule_version": RULE_VERSION,
            "window_start": now - WINDOW_SECONDS, "window_end": now}


def collect(now: float | None = None, state: Path = STATE) -> dict:
    now = now if now is not None else time.time()
    try:
        active = subprocess.run(["systemctl", "is-active", "ssh.service"], capture_output=True, timeout=10)
        if active.returncode:
            raise ValueError("SSH unit not active")
        # Verify system-journal access even during a quiet window. Never publish the record.
        check = subprocess.run(["journalctl", "--system", "--no-pager", "-u", "ssh.service",
                                "-n", "1", "-o", "json"], capture_output=True, timeout=15)
        if check.returncode or check.stderr or not check.stdout.strip():
            raise ValueError("SSH journal access unverified")
        result = subprocess.run(["journalctl", "--system", "--no-pager", "-u", "ssh.service",
                                 "--since", f"@{int(now - WINDOW_SECONDS)}", "--until", f"@{int(now)}",
                                 "-n", str(MAX_RECORDS + 1), "-o", "json",
                                 "--output-fields=__CURSOR,__REALTIME_TIMESTAMP,MESSAGE"],
                                capture_output=True, timeout=20)
        if result.returncode or result.stderr or len(result.stdout) > 16 * 1024 * 1024:
            raise ValueError("SSH journal collection incomplete")
        records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        summary = evaluate(records, now)
        previous = json.loads(state.read_text()) if state.exists() else None
        gap = previous is not None and now - previous["last_window_end"] > WINDOW_SECONDS
        summary["coverage"] = "gap_before_window" if gap else "rolling_window_only"
        summary["initial_observation"] = previous is None
        if gap:
            summary.update(up=False, conclusion="collection_error")
            summary["error_message"] += "; monitoring gap before current window; no backfill"
        if summary["counts"]["malformed_auth_records"] == 0 and len(records) <= MAX_RECORDS:
            state.parent.mkdir(parents=True, exist_ok=True)
            temporary = state.with_suffix(".tmp")
            temporary.write_text(json.dumps({"last_window_end": now, "rule_version": RULE_VERSION}))
            temporary.replace(state)
        return summary
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        return {"up": False, "conclusion": "collection_error", "rule_version": RULE_VERSION,
                "error_message": f"SSH telemetry unavailable ({type(exc).__name__}); no clean result inferred"}


async def run_ssh_security_probe(probe: dict) -> dict:
    return await asyncio.to_thread(collect)

"""Mac collector and Watchtower receiver. Standard library only on the Mac."""
import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time


GIB = 1024 ** 3
FRESH_SECONDS = 15 * 60
HISTORY_LIMIT = 1024 * 1024
SNAPSHOT_LIMIT = 48 * 1024
MAX_JOBS = 48
ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
NOW_HK = timezone(timedelta(hours=8))
COLLECTOR = Path.home() / "Library/Application Support/WatchtowerMacHealth"
HEARTBEATS = Path.home() / "watchtower/heartbeats"
JOB_STATES = {"healthy", "failed", "degraded", "overdue", "not_loaded", "unknown", "waiting", "excluded"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON field")
    return obj


def no_constant(value):
    raise ValueError("Non-finite JSON number")


def decode(data):
    return json.loads(data, object_pairs_hook=unique_fields, parse_constant=no_constant)


def bounded_bytes(path, limit):
    require(stat.S_ISREG(path.lstat().st_mode), "Expected regular file")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    require(len(data) <= limit, "File exceeds limit")
    return data


def atomic_json(path, value, limit):
    data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
    require(len(data) <= limit, "Output exceeds limit")
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".mac-health-", delete=False) as f:
        temporary = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            f.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def history_rows(rows, now):
    require(isinstance(rows, list) and len(rows) <= 2200, "Invalid disk history")
    previous = 0
    for row in rows:
        require(isinstance(row, list) and len(row) == 2 and all(type(x) is int for x in row),
                "Invalid history row")
        tick, free = row
        require(previous < tick <= now and 0 <= free < 2 ** 60, "Invalid history order or capacity")
        previous = tick
    return [row for row in rows if now - row[0] <= 7 * 86400]


def disk_status(rows, prior):
    tick, free = rows[-1]
    pair = rows[-2:] if len(rows) > 1 and 180 <= tick - rows[-2][0] <= FRESH_SECONDS else []
    clear_warning = bool(pair) and all(x[1] > 35 * GIB for x in pair)
    clear_critical = bool(pair) and all(x[1] > 20 * GIB for x in pair)
    if free <= 15 * GIB or (prior == "critical" and not clear_critical):
        state = "critical"
    elif bool(pair) and all(x[1] <= 30 * GIB for x in pair):
        state = "warning"
    elif prior in {"warning", "critical"} and not clear_warning:
        state = "warning"
    else:
        state = "normal"

    # Qualify the trend using a contiguous recent span, with no missed quarter-hour.
    start = tick
    start_free = free
    for older, older_free in reversed(rows[:-1]):
        if start - older > FRESH_SECONDS or tick - older > 24 * 3600:
            break
        start, start_free = older, older_free
    elapsed, loss = tick - start, start_free - free
    trend = None
    if elapsed >= 6 * 3600:
        trend = loss >= 10 * GIB and max(0, free - 15 * GIB) * elapsed <= loss * 86400
    return {"free_bytes": free, "state": state, "clear_warning": clear_warning,
            "clear_critical": clear_critical, "trend": trend}


def field(doc, keys):
    for key in keys:
        doc = doc[key]
    return doc


def receipt_timestamp(value):
    if type(value) is int:
        return value
    if isinstance(value, str):
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(stamp.tzinfo is not None, "Receipt time requires a timezone")
        return int(stamp.timestamp())
    raise ValueError("Unsupported receipt timestamp")


def slots(schedule, now):
    """Return current and previous expected start. HKT calendar or fixed period."""
    if "period_seconds" in schedule:
        anchor, period = schedule["anchor"], schedule["period_seconds"]
        require(type(anchor) is int and type(period) is int and 300 <= period <= 31 * 86400,
                "Invalid interval")
        current = anchor + (now - anchor) // period * period
        return current, current - period
    ticks = []
    today = datetime.fromtimestamp(now, NOW_HK).replace(hour=0, minute=0, second=0, microsecond=0)
    for offset in range(15):
        day = today - timedelta(days=offset)
        for hour, minute in schedule["hkt_times"]:
            require(type(hour) is int and type(minute) is int and 0 <= hour < 24 and 0 <= minute < 60,
                    "Invalid calendar time")
            tick = int(day.replace(hour=hour, minute=minute).timestamp())
            if tick <= now and day.weekday() in schedule["weekdays"]:
                ticks.append(tick)
    require(len(set(ticks)) >= 2, "Invalid calendar schedule")
    return tuple(sorted(set(ticks), reverse=True)[:2])


def tail_line(path, limit):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode), "Expected regular log")
    with path.open("rb") as f:
        f.seek(max(0, st.st_size - limit))
        raw = f.read(limit)
    lines = raw.decode("utf-8").strip().splitlines()
    require(bool(lines) and (st.st_size <= limit or len(lines) >= 2), "No complete log line")
    return lines[-1]


def evidence(job, now, home, date):
    rule = job["receipt"]
    iso = datetime.fromisoformat(date).isocalendar()
    def locate(path):
        path = path.replace("{hkt_date}", date).replace("{iso_week}", f"{iso.year}-W{iso.week:02}")
        p = Path(path)
        require(not p.is_absolute() and ".." not in p.parts, "Invalid receipt location")
        return home / p

    path = locate(rule["path"])
    kind = rule.get("kind", "json")
    if kind == "mtime":
        st = path.lstat()
        require(stat.S_ISREG(st.st_mode), "Expected regular log")
        return int(st.st_mtime), "runtime_ok"
    if kind == "alive_log":
        line = tail_line(path, 8192)
        match = re.search(r"^\[(\d{4}-\d\d-\d\dT[0-9:]+Z)\].*\balive\b", line, re.I)
        require(match is not None, "Live marker missing")
        return receipt_timestamp(match[1]), "alive"
    receipt = decode(tail_line(path, 16384) if kind == "json_log" else bounded_bytes(path, HISTORY_LIMIT))
    if kind == "hermes_cron":
        rows = [row for row in receipt["jobs"] if row.get("name") == rule["name"]]
        require(len(rows) == 1 and rows[0]["no_agent"] is True, "Unexpected cron receipt")
        receipt = rows[0]
        if receipt["enabled"] is not True:
            return now, "disabled"
    stamp = int(path.lstat().st_mtime) if rule.get("time_from_mtime") else receipt_timestamp(field(receipt, rule["time_keys"]))
    status = field(receipt, rule["status_keys"]) if "status_keys" in rule else rule["constant_status"]
    require(isinstance(status, str) and 0 < stamp <= now, "Invalid receipt")
    if status not in rule["success"]:
        return stamp, status
    if rule.get("time_from_mtime") and rule["time_keys"]:
        proof_stamp = receipt_timestamp(field(receipt, rule["time_keys"]))
        require(0 < proof_stamp <= stamp + 2 and stamp - proof_stamp <= 600,
                "Structured proof timestamp differs from receipt completion")
        stamp = proof_stamp
    if rule.get("date_key"):
        require(receipt[rule["date_key"]] == date, "Receipt day mismatch")
    if rule.get("nonempty") is not None:
        require(all(isinstance(field(receipt, keys), (str, list)) and bool(field(receipt, keys))
                    for keys in rule["nonempty"]), "Missing completion evidence")
    for condition in rule.get("requirements", []):
        actual = field(receipt, condition["keys"])
        require(type(actual) is type(condition["equals"]) and actual == condition["equals"], "Incomplete receipt")
    if rule.get("peer"):
        peer = rule["peer"]
        other = decode(bounded_bytes(locate(peer["path"]), HISTORY_LIMIT))
        if peer.get("status_keys"):
            require(field(other, peer["status_keys"]) == peer["status"], "Peer receipt incomplete")
        for keys, peer_keys in peer.get("same", []):
            value, other_value = field(receipt, keys), field(other, peer_keys)
            require(isinstance(value, str) and bool(value) and value == other_value, "Peer receipt mismatch")
        if peer.get("coverage"):
            coverage = other["coverage"]
            complete, total = coverage["complete"], coverage["total"]
            require(type(complete) is int and type(total) is int and 0 <= complete <= total and total > 0,
                    "Invalid coverage counts")
            if complete < total:
                return stamp, "degraded"
    if rule.get("coverage"):
        checks = receipt["coverage"]
        require(isinstance(checks, dict) and set(checks) == set(rule["coverage"]), "Missing scan coverage")
        if any(row.get("status") != "ok" for row in checks.values()):
            return stamp, "degraded"
    return stamp, status


def job_outcome(job, now, home, launch_info, prior, consecutive):
    if job["mode"] in {"paused", "expired", "inventory_only"}:
        return "excluded"
    if job["mode"] not in {"active", "runtime", "resident"}:
        raise ValueError("Unknown job mode")
    if job.get("active_until") is not None and now >= job["active_until"]:
        return "excluded"
    grace = job["grace_seconds"]
    require(type(grace) is int and 0 <= grace <= 6 * 3600, "Invalid grace")
    if job["mode"] == "resident" and (launch_info["loaded"] is False or launch_info["running"] is False):
        return "not_loaded" if consecutive and prior.get("state") in {"waiting", "not_loaded"} else "waiting"
    if launch_info["loaded"] is False or launch_info["disabled"] is True:
        return "not_loaded"
    if launch_info["loaded"] is not True and job.get("label"):
        return "unknown"
    if job["mode"] == "runtime" and "counter" in job:
        runs = launch_info["runs"]
        if runs is None:
            return "unknown"
        if launch_info["running"] is not False:
            return "waiting"
        completed = prior.get("runs")
        if prior.get("pending_run") == runs or (completed is not None and runs > completed):
            exit_code = launch_info["last_exit"]
            return "unknown" if exit_code is None else ("healthy" if exit_code == 0 else "failed")
        if completed is None or runs < completed:
            return "waiting"
        if prior.get("progress_at") is None:
            return "waiting"
        if now - prior["progress_at"] >= grace:
            return "overdue"
        return "failed" if prior.get("state") == "failed" else "waiting"
    if job["mode"] == "resident" and launch_info["running"] is not True:
        return "unknown"
    rule = job["receipt"]
    if "interval_age_seconds" in job:
        date = datetime.fromtimestamp(now, NOW_HK).strftime("%Y-%m-%d")
        try:
            stamp, status = evidence(job, now, home, date)
        except FileNotFoundError:
            return "overdue"
        if status in rule["failed"]:
            return "failed"
        if status == "degraded":
            return "degraded"
        if status not in rule["success"]:
            return "unknown"
        return "healthy" if 0 <= now - stamp <= job["interval_age_seconds"] + grace else "overdue"
    current, previous = slots(job["schedule"], now)
    require(grace < current - previous, "Grace exceeds schedule interval")
    due = current if now >= current + grace else previous
    for tick in dict.fromkeys((current, due)):
        date = datetime.fromtimestamp(tick, NOW_HK).strftime("%Y-%m-%d")
        try:
            stamp, status = evidence(job, now, home, date)
            if stamp >= tick:
                if status == "degraded":
                    return "degraded"
                if status in rule["failed"]:
                    return "failed"
                if status in rule["success"]:
                    if rule.get("kind") == "mtime" and launch_info["last_exit"] != 0:
                        return "failed" if launch_info["last_exit"] is not None else "unknown"
                    return "healthy" if tick == current else "waiting"
                return "overdue" if status == "running" and now >= current + grace else "unknown"
        except FileNotFoundError:
            continue
    return "overdue"


def launch_info(job, disabled):
    label = job.get("label")
    unknown = {"loaded": None, "configured": None, "running": None, "disabled": None, "last_exit": None, "runs": None}
    if label is None:
        return unknown
    require(isinstance(label, str) and LABEL.fullmatch(label), "Invalid launchd label")
    domain = job.get("domain", "gui")
    require(domain in {"gui", "system"}, "Invalid launchd domain")
    domain = f"gui/{os.getuid()}" if domain == "gui" else "system"
    plist = Path.home() / "Library/LaunchAgents" if domain.startswith("gui/") else Path("/Library/LaunchDaemons")
    configured = (plist / f"{label}.plist").is_file()
    if domain not in disabled:
        proc = subprocess.run(["/bin/launchctl", "print-disabled", domain],
                              capture_output=True, timeout=3)
        disabled[domain] = proc.stdout.decode("utf-8", "replace")[:65536] if proc.returncode == 0 else None
    listing = disabled[domain]
    is_disabled = (bool(re.search(rf'"{re.escape(label)}"\s*=>\s*(?:true|disabled)\b', listing))
                   if listing is not None else None)
    proc = subprocess.run(["/bin/launchctl", "print", f"{domain}/{label}"],
                          capture_output=True, timeout=3)
    output = proc.stdout.decode("utf-8", "replace")[:65536]
    last_exit = re.search(r"^\s*last exit code = (-?\d{1,10})\s*$", output, re.M)
    runs = re.search(r"^\truns = (\d{1,12})\s*$", output, re.M)
    phase = re.search(r"^\tstate = ([a-z ]+)\s*$", output, re.M)
    running = {"running": True, "not running": False}.get(phase[1]) if phase else None
    loaded = True if proc.returncode == 0 else (False if b"Could not find service" in proc.stderr else None)
    return {"loaded": loaded, "configured": configured, "disabled": is_disabled,
            "running": running if loaded is True else None,
            "last_exit": int(last_exit[1]) if last_exit else None, "runs": int(runs[1]) if runs else None}


def valid_ids(ids):
    return (isinstance(ids, list) and 0 < len(ids) <= MAX_JOBS
            and all(isinstance(x, str) and ID.fullmatch(x) for x in ids) and len(set(ids)) == len(ids))


def job_progress(job, prior, info, state, now):
    runs = info["runs"]
    if job.get("counter") and (info["running"] is not False or info["last_exit"] is None):
        pending = prior.get("pending_run")
        if runs is not None and (prior.get("runs") is None or runs != prior["runs"]):
            pending = runs
        return {**prior, "pending_run": pending, "state": state}
    progress_at = prior.get("progress_at") if runs is not None and runs == prior.get("runs") else now if runs is not None else None
    return {"runs": runs, "progress_at": progress_at, "state": state}


def collect(root, now, home=Path.home(), volume=Path("/System/Volumes/Data")):
    raw = bounded_bytes(root / "jobs.json", SNAPSHOT_LIMIT)
    mapping = decode(raw)
    job_ids = [job["id"] for job in mapping["jobs"]]
    require(mapping["schema"] == 1 and valid_ids(job_ids), "Invalid job mapping")
    try:
        history = decode(bounded_bytes(root / "history.json", HISTORY_LIMIT))
        require(history["state"] in {"normal", "warning", "critical"}, "Invalid previous disk state")
    except FileNotFoundError:
        history = {"rows": [], "state": "normal"}
    rows = history_rows(history["rows"], now)
    if rows and now - rows[-1][0] < 180:
        return  # A repeated invocation is not a fresh observation.
    stats = os.statvfs(volume)
    rows.append([now, stats.f_bavail * stats.f_frsize])
    disk = disk_status(rows, history["state"])
    disabled = {}
    outcomes = {}
    progress = {}
    last_tick = rows[-2][0] if len(rows) > 1 else None
    consecutive = last_tick is not None and now - last_tick <= FRESH_SECONDS
    for job in mapping["jobs"]:
        prior = history.get("progress", {}).get(job["id"], {})
        info = launch_info({}, disabled)
        try:
            info = launch_info(job, disabled)
            state = job_outcome(job, now, home, info, prior, consecutive)
        except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError, subprocess.TimeoutExpired):
            state = "unknown"
        progress[job["id"]] = job_progress(job, prior, info, state, now)
        info.pop("runs")
        outcomes[job["id"]] = {**info, "state": state}
    snapshot = {"schema": 1, "sampled_at": now, "mapping_sha256": hashlib.sha256(raw).hexdigest(),
                "disk": disk, "jobs": outcomes}
    atomic_json(root / "history.json", {"rows": rows[-2200:], "state": disk["state"], "progress": progress}, HISTORY_LIMIT)
    atomic_json(root / "latest.json", snapshot, SNAPSHOT_LIMIT)


def validate_snapshot(snapshot, now, expected):
    require(set(snapshot) == {"schema", "sampled_at", "mapping_sha256", "disk", "jobs"}
            and type(snapshot["schema"]) is int and snapshot["schema"] == 1, "Invalid snapshot schema")
    sampled = snapshot["sampled_at"]
    require(type(sampled) is int and 0 <= now - sampled <= FRESH_SECONDS, "Sample unavailable or stale")
    ids = expected["jobs"]
    digest = snapshot["mapping_sha256"]
    require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) and
            digest == expected["mapping_sha256"] and valid_ids(ids) and set(snapshot["jobs"]) == set(ids),
            "Unexpected mapping or job set")
    disk = snapshot["disk"]
    require(set(disk) == {"free_bytes", "state", "clear_warning", "clear_critical", "trend"}
            and type(disk["free_bytes"]) is int and 0 <= disk["free_bytes"] < 2 ** 60
            and disk["state"] in {"normal", "warning", "critical"}
            and type(disk["clear_warning"]) is bool and type(disk["clear_critical"]) is bool
            and (disk["trend"] is None or type(disk["trend"]) is bool), "Invalid disk data")
    free = disk["free_bytes"]
    require((free > 15 * GIB or disk["state"] == "critical")
            and (not disk["clear_warning"] or (free > 35 * GIB and disk["clear_critical"]))
            and (not disk["clear_critical"] or free > 20 * GIB), "Contradictory disk data")
    for job in snapshot["jobs"].values():
        require(set(job) == {"state", "configured", "loaded", "disabled", "running", "last_exit"}
                and job["state"] in JOB_STATES
                and all(job[k] is None or type(job[k]) is bool for k in ("configured", "loaded", "disabled", "running"))
                and (job["last_exit"] is None or (type(job["last_exit"]) is int and
                     abs(job["last_exit"]) <= 2 ** 31)), "Invalid job data")
    return disk


def evaluate(snapshot, now, expected):
    disk = validate_snapshot(snapshot, now, expected)
    active = set()
    cleared = {"heartbeat_gap"}
    details = {}
    for level in ("warning", "critical"):
        key = f"disk_{level}"
        if disk["state"] == level:
            active.add(key)
            details[key] = f"Data volume has {disk['free_bytes'] / GIB:.2f} GiB usable free space."
        elif disk[f"clear_{level}"]:
            cleared.add(key)
    if disk["trend"] is True:
        active.add("disk_trend")
        details["disk_trend"] = "Qualified disk trend projects 15 GiB within 24 hours."
    elif disk["trend"] is False:
        cleared.add("disk_trend")
    unknown = waiting = 0
    for key, job in snapshot["jobs"].items():
        state = job["state"]
        kind = f"job:{key}"
        if state in {"failed", "degraded", "overdue", "not_loaded"}:
            active.add(kind)
            details[kind] = f"Scheduled job {key}: {state}. Last launch exit: {job['last_exit']}."
        elif state == "healthy":
            cleared.add(kind)
        elif state == "unknown":
            unknown += 1
            active.add(kind)
            details[kind] = f"Scheduled job {key}: receipt or runtime evidence unavailable."
        elif state == "waiting":
            waiting += 1
    return {"up": not active and not unknown, "conclusion": "mac_attention" if active else
            ("mac_partial" if unknown else "mac_observed"), "active": active, "cleared": cleared,
            "details": details, "matched_keywords": sorted(active),
            "error_message": f"Data free {disk['free_bytes'] / GIB:.2f} GiB, disk {disk['state']}, "
                             f"{unknown} unknown / {waiting} waiting job receipts."}


def receive(path=HEARTBEATS, now=None, *, required=False):
    try:
        expected = decode(bounded_bytes(path / "mac-health-expected.json", SNAPSHOT_LIMIT))
    except FileNotFoundError:
        if required:
            return gap_result()
        return {"skip": True, "error_message": "Mac health receiver awaits mapped activation"}
    except (OSError, ValueError, RecursionError):
        expected = None
    try:
        require(isinstance(expected, dict), "Invalid expected mapping")
        snapshot = decode(bounded_bytes(path / "mac-health.json", SNAPSHOT_LIMIT))
        return evaluate(snapshot, int(time.time()) if now is None else now, expected)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return gap_result()


def gap_result():
    return {"up": False, "conclusion": "collection_error", "active": {"heartbeat_gap"}, "cleared": set(),
            "matched_keywords": ["heartbeat_gap"], "error_message": "Mac health evidence missing, invalid or older than 15 minutes."}


async def run_mac_health_probe(probe):
    if not probe["expected_map_required"]:
        return {"skip": True, "error_message": "Mac health receiver awaits mapped activation"}
    return await asyncio.to_thread(receive, required=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=COLLECTOR)
    args = parser.parse_args()
    now = int(time.time())
    try:
        collect(args.root, now)
    except Exception as exc:
        atomic_json(args.root / "collector-last-run.json",
                    {"attempted_at": now, "status": "failed", "error_kind": type(exc).__name__}, 4096)
        raise SystemExit(2)
    atomic_json(args.root / "collector-last-run.json", {"attempted_at": now, "status": "ok"}, 4096)

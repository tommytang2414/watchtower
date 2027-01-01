"""
Monitor Framework — main.py
FastAPI app + APScheduler. Run probes periodically and store results.
"""
import asyncio
import logging
import time
import re
from datetime import datetime, timezone, timedelta
from contextlib import asynccontextmanager
from typing import Optional

from dotenv import load_dotenv
load_dotenv()

from fastapi import FastAPI, Response
from fastapi.responses import HTMLResponse
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger
from jinja2 import Environment, FileSystemLoader, select_autoescape
import httpx

from config import PROBES, ALERT_COOLDOWN_HOURS
from storage import (
    init_db,
    record_check,
    get_last_check,
    get_recent_checks_all,
    get_open_alerts,
    get_unresolved_alert,
    upsert_alert,
    resolve_alert,
)
from alerter import send_alert, send_recovered
from probes import run_http_probe, run_github_actions_probe, run_log_parser_probe, run_output_probe
from probes.ssh_security import run_ssh_security_probe
from probes.web_security import run_web_security_probe
from probes.scanner_health import run_scanner_health_probe
from probes.mac_health import gap_result, run_mac_health_probe

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

scheduler = AsyncIOScheduler(timezone="Asia/Hong_Kong")
probe_runtime = {}


# ─── Probe dispatch ────────────────────────────────────────────────────────────

def should_alert(probe: dict, check_result: dict) -> Optional[str]:
    """Return alert type string if alert should fire, else None."""
    up = check_result.get("up", False)
    alert_on = probe.get("alert_on", [])

    if probe["type"] == "output":
        return "bad_output" if not up and "bad_output" in alert_on else None

    if not up:
        if "down" in alert_on:
            return "down"

    # HTTP-specific checks
    if probe["type"] == "http":
        rt_ms = check_result.get("response_time_ms") or 0
        for kind in alert_on:
            match = re.fullmatch(r"slow_(\d+)s", kind)
            if match and rt_ms > int(match.group(1)) * 1000:
                return kind

        if check_result.get("stale") and "stale" in alert_on:
            return "stale"

        if probe.get("content_check"):
            content_ok = check_result.get("content_ok")
            if content_ok is False and "content_missing" in alert_on:
                return "content_missing"

    # GitHub Actions
    if probe["type"] == "github_actions":
        conclusion = check_result.get("conclusion")
        if conclusion == "failure" and "failure" in alert_on:
            return "failure"

    # Log parser
    if probe["type"] == "log_parser":
        if check_result.get("has_failure") and "keyword_found" in alert_on:
            return "keyword_found"

    return None


async def run_probe(probe: dict) -> dict:
    """Dispatch to the correct probe implementation."""
    ptype = probe["type"]

    if ptype == "http":
        return await run_http_probe(
            target=probe["target"],
            timeout_seconds=probe.get("timeout_seconds", 10),
            content_check=probe.get("content_check"),
        )
    elif ptype == "github_actions":
        return await run_github_actions_probe(
            owner=probe["owner"],
            repo=probe["repo"],
            workflow_filename=probe["workflow_filename"],
        )
    elif ptype == "output":
        return await run_output_probe(probe)
    elif ptype == "ssh_security":
        return await run_ssh_security_probe(probe)
    elif ptype == "web_security":
        return await run_web_security_probe(probe)
    elif ptype == "scanner_health":
        return await run_scanner_health_probe(probe)
    elif ptype == "mac_health":
        return await run_mac_health_probe(probe)
    elif ptype == "log_parser":
        return await run_log_parser_probe(
            log_path=probe["log_path"],
            keywords=probe.get("keywords", []),
        )
    else:
        return {"up": False, "error_message": f"Unknown probe type: {ptype}"}


async def check_and_alert(probe: dict):
    name = probe['name']
    try:
        delivery = await _check_and_alert(probe)
        probe_runtime[name] = {'finished_at': time.time(), 'status': 'notification_failed' if delivery is False else 'completed'}
    except Exception as exc:
        probe_runtime[name] = {'finished_at': time.time(), 'status': 'failed', 'error_kind': type(exc).__name__}
        logger.error('Probe pipeline failed: %s (%s)', name, type(exc).__name__)


def alert_states(probe, result):
    """Return active and provably cleared types; missing telemetry clears nothing."""
    if probe['type'] == 'mac_health':
        states = result if 'active' in result else gap_result()
        return states['active'], states['cleared']
    if probe['type'] in {'ssh_security', 'web_security', 'scanner_health'}:
        allowed = set(probe.get('alert_on', []))
        conclusion = result.get('conclusion')
        if conclusion == 'collection_error' or conclusion not in {'security_signal', 'no_signal', 'scan_partial', 'scan_failed'}:
            return {'collection_error'} & allowed, set()
        active = set(result.get('matched_keywords') or []) & allowed
        cleared = allowed - active
        # Prior task-exit alerts are cleared only by a fresh, fully completed result.
        if probe['type'] == 'scanner_health' and not active and result.get('up') is True:
            cleared.add('bad_output')
        return active, cleared
    current = should_alert(probe, result)
    healthy = result.get('up') is True
    if probe['type'] == 'github_actions':
        healthy = healthy and result.get('conclusion') == 'success'
    return ({current}, set()) if current else (set(), set(probe.get('alert_on', [])) if healthy else set())


async def _check_and_alert(probe: dict):
    """Run a probe, record result, fire or resolve alerts."""
    name = probe["name"]
    logger.info(f"Running probe: {name}")

    try:
        result = await run_probe(probe)
    except Exception as e:
        logger.error('Probe %s raised %s', name, type(e).__name__)
        result = {"up": False, "conclusion": "collection_error", "error_message": f"Probe unavailable ({type(e).__name__})"}

    # Output checks that cannot judge right now neither alert nor resolve.
    if result.get("skip"):
        logger.info(f"Probe {name} skipped: {result.get('error_message')}")
        return

    # Record to SQLite
    await record_check(
        probe_name=name,
        probe_type=probe["type"],
        up=result.get("up", False),
        response_time_ms=result.get("response_time_ms"),
        status_code=result.get("status_code"),
        stale=result.get("stale"),
        rates_count=result.get("rates_count"),
        content_ok=result.get("content_ok"),
        error_message=result.get("error_message"),
        conclusion=result.get("conclusion"),
        matched_keywords=result.get("matched_keywords"),
    )

    # Explicit per-probe opt-out remains available.
    if probe.get("notifications_enabled") is False:
        return

    # Determine if alert should fire
    active, cleared = alert_states(probe, result)
    delivered = True
    for alert_type in sorted(active):
        # Check dedup cooldown
        unresolved = await get_unresolved_alert(name, alert_type)
        if not unresolved:
            # Mark as sent only once delivered, so a failed send retries next run.
            detail = result.get('details', {}).get(alert_type)
            alert_result = {**result, 'error_message': detail} if detail else result
            if await send_alert(probe, alert_result, alert_type):
                await upsert_alert(name, alert_type)
                logger.warning(f"ALERT fired: {name} [{alert_type}]")
            else:
                delivered = False
                logger.error(f"ALERT NOT DELIVERED, will retry: {name} [{alert_type}]")
        else:
            logger.info(f"Alert suppressed (dedup): {name} [{alert_type}]")
    for kind in sorted(cleared):
        if await get_unresolved_alert(name, kind):
            if await send_recovered(probe, {**result, 'recovered_alert_type': kind}):
                await resolve_alert(name, kind)
                logger.info('RECOVERED notification accepted: %s [%s]', name, kind)
            else:
                delivered = False
    return delivered


async def run_all_probes():
    """Run all probes concurrently."""
    tasks = [check_and_alert(probe) for probe in PROBES]
    await asyncio.gather(*tasks, return_exceptions=True)


# ─── FastAPI app ───────────────────────────────────────────────────────────────

# Jinja2 template loader — reads from templates/ directory
import os as _os
_templates_dir = _os.path.join(_os.path.dirname(__file__), "templates")
_jinja_env = Environment(
    loader=FileSystemLoader(_templates_dir),
    autoescape=select_autoescape(["html", "xml"]),
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    logger.info("Database initialized")

    # Schedule all probes
    for probe in PROBES:
        interval = probe.get("interval_minutes", 5)
        scheduler.add_job(
            check_and_alert,
            IntervalTrigger(minutes=interval),
            args=[probe],
            id=probe["name"],
            replace_existing=True,
        )
        logger.info(f"Scheduled probe: {probe['name']} every {interval}m")

    scheduler.start()
    logger.info("Scheduler started")

    # Run all probes once at startup
    await run_all_probes()

    import_evidence_task = None
    import_evidence_control = None
    try:
        # A private one-shot permit enables this only for an approved startup.
        if _os.path.lexists(_os.path.join(_os.path.dirname(__file__), ".runtime-import-review")):
            from pathlib import Path
            from probes.runtime_import_evidence import CaptureControl, record_once, stop_capture

            import_evidence_control = CaptureControl()
            import_evidence_task = asyncio.create_task(
                asyncio.to_thread(record_once, Path(__file__).resolve().parent, import_evidence_control)
            )
    except Exception:
        pass  # Diagnostic startup must not affect the service.
    try:
        yield
    finally:
        if import_evidence_control is not None:
            try:
                if not await stop_capture(import_evidence_control, import_evidence_task):
                    logger.warning("Watchtower import evidence drain unconfirmed")
            except Exception:
                logger.warning("Watchtower import evidence drain unconfirmed")

    scheduler.shutdown()


app = FastAPI(title="Watchtower", lifespan=lifespan)


@app.get("/", response_class=HTMLResponse)
async def dashboard():
    """Serve the HTML dashboard."""
    now = datetime.now(timezone(timedelta(hours=8)))
    # A five-minute probe stores 288 rows a day. With fewer, the page cannot say when an older fault began.
    stored = await get_recent_checks_all(hours=24, limit_per_probe=300)
    # List what is being checked now. The database also keeps the names of probes that ended or were removed.
    names = sorted(p["name"] for p in PROBES if not p.get("active_until") or datetime.fromisoformat(p["active_until"]) > now)
    tmpl = _jinja_env.get_template("dashboard.html")
    return tmpl.render(checks={name: stored.get(name, []) for name in names}, now=now.strftime("%Y-%m-%d %H:%M:%S HKT"))


@app.get("/health")
async def health():
    """Self health check."""
    now = time.time()
    incomplete = [p['name'] for p in PROBES if p['name'] not in probe_runtime
                  or probe_runtime[p['name']]['status'] != 'completed'
                  or now - probe_runtime[p['name']]['finished_at'] > p.get('interval_minutes', 5) * 120 + 60]
    return {"status": "ok" if scheduler.running and not incomplete else "degraded",
            "time": datetime.now(timezone(timedelta(hours=8))).isoformat(),
            "scheduler_running": scheduler.running, "stale_or_failed_probes": incomplete}


@app.get("/api/alerts/open")
async def api_open_alerts():
    """Unresolved alerts; read by the relay's AI triage."""
    excluded = {p['name'] for p in PROBES if p.get('triage_enabled') is False}
    return [row for row in await get_open_alerts() if row['probe_name'] not in excluded]


@app.get("/api/checks")
async def api_checks(probe: Optional[str] = None, hours: int = 24):
    """JSON endpoint for check history."""
    if probe:
        checks = await get_recent_checks_all(hours=hours, limit_per_probe=100)
        return {probe: checks.get(probe, [])}
    checks = await get_recent_checks_all(hours=hours, limit_per_probe=100)
    return checks


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8080, reload=False)

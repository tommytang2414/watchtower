"""Attack indicators from the website's own access log. Counts only: nothing is blocked and no request is stored."""
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import time

RULE_VERSION = 'web-traffic-v2'
WINDOW = 1800
# Watchtower itself opens the site every five minutes, so a longer silence means the log stopped, not that nobody came.
SILENCE = 900
REQUEST_VOLUME = 3000
SCANNED_PATHS = 50
SENSITIVE = {'/.env', '/.git/config', '/wp-login.php', '/xmlrpc.php', '/actuator/env'}


def read(log, since):
    """Yield (time, path, status) from `since` on. Caddy starts a new file by size, so an older one may hold part of it."""
    for file in log.parent.glob(f'{log.stem}*{log.suffix}'):
        if file.stat().st_mtime < since:
            continue
        with file.open(encoding='utf-8', errors='replace') as lines:
            for line in lines:
                try:
                    row = json.loads(line)
                    request = float(row['ts']), str(row['path']), int(row['status'])
                except (ValueError, KeyError, TypeError):
                    continue  # one broken line, as after a power cut; if none can be read, evaluate() refuses to judge
                if request[0] >= since:
                    yield request


def evaluate(requests, now):
    total = sensitive = refused = 0
    latest, missing = 0, set()
    for stamp, path, status in requests:
        total += 1
        latest = max(latest, stamp)
        sensitive += path in SENSITIVE
        if 400 <= status < 499:  # 499 is a visitor who left before the answer
            refused += 1
            missing.add(path)
    if now - latest > SILENCE:
        raise ValueError('Access log is silent')
    signals = [name for name, found in (('sensitive_path_probe', sensitive), ('path_scan', len(missing) >= SCANNED_PATHS),
                                        ('request_volume', total >= REQUEST_VOLUME)) if found]
    window = '..'.join(datetime.fromtimestamp(t, timezone.utc).isoformat(timespec='seconds') for t in (now - WINDOW, now))
    return {'up': not signals, 'conclusion': 'security_signal' if signals else 'no_signal', 'matched_keywords': signals,
            'error_message': f'{RULE_VERSION}; window={window}; requests={total}; refused={refused}; '
                             f'refused_paths={len(missing)}; probe_paths={sensitive}; '
                             f'signals={",".join(signals) or "none"}; indicators only, not proof of compromise'}


def collect(log, now=None):
    now = time.time() if now is None else now
    try:
        return evaluate(read(Path(log), now - WINDOW), now)
    except (OSError, ValueError) as exc:
        return {'up': False, 'conclusion': 'collection_error',
                'error_message': f'Website access log unavailable ({type(exc).__name__}); no clean result inferred'}


async def run_web_security_probe(probe):
    return await asyncio.to_thread(collect, probe['log'])

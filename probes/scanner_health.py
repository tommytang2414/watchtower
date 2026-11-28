"""Bounded daily-result heartbeat, relayed over the existing private SSH channel."""
import asyncio
from datetime import datetime
import json
import math
from pathlib import Path
import time

REPORT = Path.home() / 'watchtower/heartbeats/web-security.json'
MAX_RUN_AGE = 26 * 3600


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('Missing timezone')
    return parsed.timestamp()


def evaluate(report, now):
    generated = report['generated_at']
    if type(generated) not in (float, int) or not math.isfinite(generated) or not -60 <= now - generated <= 900:
        raise ValueError('Relay missing or stale')
    row = report['scanner']
    if row.get('schema_version') != 1 or row.get('rehearsal') is not False:
        raise ValueError('Invalid daily result')
    age = now - timestamp(row['generated_at'])
    if not -60 <= age <= MAX_RUN_AGE:
        raise ValueError('Daily scan missing or stale')
    if row['status'] not in {'complete', 'partial', 'failed'}:
        raise ValueError('Unknown daily status')
    if not isinstance(row['run_id'], str) or len(row['run_id']) != 32 or any(c not in '0123456789abcdef' for c in row['run_id']):
        raise ValueError('Invalid run id')
    signals = []
    if row['status'] != 'complete':
        signals.append('scan_' + row['status'])
    if row.get('rule_status') != 'CURRENT':
        signals.append('rules_not_current')
    return {'up': not signals, 'conclusion': 'security_signal' if signals else 'no_signal',
            'matched_keywords': signals,
            'error_message': f"daily run={row['run_id']}; status={row['status']}; age_hours={age / 3600:.1f}; "
                             f"rules_current={row.get('rule_status') == 'CURRENT'}; completion is not a clean finding verdict"}


def collect(path=REPORT, now=None):
    try:
        if path.stat().st_size > 128 * 1024:
            raise ValueError('Oversize heartbeat')
        return evaluate(json.loads(path.read_text(encoding='utf-8')), time.time() if now is None else now)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return {'up': False, 'conclusion': 'collection_error',
                'error_message': f'Daily Scanner evidence unavailable ({type(exc).__name__}); no successful run inferred'}


async def run_scanner_health_probe(probe):
    return await asyncio.to_thread(collect)

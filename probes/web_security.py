"""Aggregate website traffic indicators; no client records, enforcement or notifications."""
import asyncio
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / 'data/web-security-config.json'
STATE = ROOT / 'data/web-security-state.json'
REPORT = Path.home() / 'watchtower/heartbeats/web-security.json'
RULE_VERSION = 'web-traffic-v1'
ACTIONS = {'allow', 'deny', 'challenge', 'log', 'bypass', 'rate_limit'}
WINDOW = 1800
MAX_AGE = 900


def config_digest(config):
    if (config['schema_version'] != 1 or not re.fullmatch(r'[a-z0-9-]{1,50}', config['site'])
            or not re.fullmatch(r'prj_[A-Za-z0-9]+', config['project'])
            or not re.fullmatch(r'[A-Za-z0-9_-]+', config['scope'])
            or not 1 <= len(config['hosts']) <= 2
            or len(set(config['hosts'])) != len(config['hosts'])
            or any(not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)+', h) for h in config['hosts'])):
        raise ValueError('Invalid site scope')
    return hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest()


def counts(values, allowed=None):
    if not isinstance(values, dict) or len(values) > 100:
        raise ValueError('Invalid counters')
    for key, value in values.items():
        if (not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}', key)
                or allowed is not None and key not in allowed
                or type(value) is not int or not 0 <= value <= 1_000_000_000):
            raise ValueError('Invalid counter')
    return values


def evaluate(report, config, now):
    if (report['schema_version'] != 1 or report['rule_version'] != RULE_VERSION
            or report['site'] != config['site'] or report['scope_sha256'] != config_digest(config)
            or report['status'] != 'complete'):
        raise ValueError('Collection or source scope invalid')
    generated, start, end = (report[k] for k in ('generated_at','window_start','window_end'))
    if (any(type(t) not in (int, float) for t in (generated, start, end))
            or not -60 <= now-generated <= MAX_AGE or not 0 <= generated-end <= MAX_AGE
            or end-start != WINDOW or start % 300 or end % 300):
        raise ValueError('Stale or invalid window')
    hosts = report['hosts']
    if sorted(row['host'] for row in hosts) != sorted(config['hosts']):
        raise ValueError('Incomplete host scope')
    actions, probes, rules = Counter(), Counter(), Counter()
    for row in hosts:
        request = counts(row['request_actions'], ACTIONS)
        probing = counts(row['probe_actions'], ACTIONS)
        matched = counts(row['rule_counts'])
        if any(value > request.get(action, 0) for action, value in probing.items()):
            raise ValueError('Inconsistent probe totals')
        if any(value > sum(request.values()) for value in matched.values()):
            raise ValueError('Inconsistent rule totals')
        actions.update(request); probes.update(probing); rules.update(matched)
    total = sum(actions.values())
    mitigated = sum(actions[a] for a in ('deny','challenge','rate_limit'))
    signals = []
    if mitigated:
        signals.append('waf_mitigation')
    if sum(rules.values()):
        signals.append('waf_rule_match')
    if sum(probes.values()):
        signals.append('sensitive_path_probe')
    if mitigated >= 50:
        signals.append('mitigation_burst')
    if total >= 1000:
        signals.append('request_volume')
    summary = {'requests': total, 'mitigated': mitigated, 'sensitive_path_requests': sum(probes.values()),
               'rule_matches': sum(rules.values())}
    window = '..'.join(datetime.fromtimestamp(t, timezone.utc).isoformat() for t in (start, end))
    return {'up': not signals, 'conclusion': 'security_signal' if signals else 'no_signal',
            'matched_keywords': signals, 'counts': summary, 'rule_version': RULE_VERSION,
            'window_start': start, 'window_end': end,
            'error_message': f'{RULE_VERSION}; window={window}; requests={total}; mitigated={mitigated}; '
                             f'probe_paths={summary["sensitive_path_requests"]}; '
                             f'signals={",".join(signals) or "none"}; indicators only, not proof of compromise'}


def collect(now=None, report_path=REPORT, config_path=CONFIG, state_path=STATE):
    now = now if now is not None else time.time()
    try:
        if report_path.stat().st_size > 128 * 1024 or config_path.stat().st_size > 4096:
            raise ValueError('Oversize telemetry')
        config = json.loads(config_path.read_text(encoding='utf-8'))
        report = json.loads(report_path.read_text(encoding='utf-8'))
        result = evaluate(report, config, now)
        previous = json.loads(state_path.read_text()) if state_path.exists() else None
        if previous and result['window_end'] < previous['last_window_end']:
            raise ValueError('Replayed older window')
        if previous and result['window_start'] > previous['last_window_end']:
            result.update(up=False, conclusion='collection_error')
            result['error_message'] += '; gap before observed window; no backfill'
        state_path.parent.mkdir(parents=True, exist_ok=True)
        temp = state_path.with_suffix('.tmp')
        temp.write_text(json.dumps({'last_window_end': result['window_end'], 'rule_version': RULE_VERSION}))
        temp.replace(state_path)
        return result
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return {'up': False, 'conclusion': 'collection_error', 'rule_version': RULE_VERSION,
                'error_message': f'Website telemetry unavailable ({type(exc).__name__}); no clean result inferred'}


async def run_web_security_probe(probe):
    return await asyncio.to_thread(collect)

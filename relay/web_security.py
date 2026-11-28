"""Read Vercel action/rule aggregates using the existing local login, then relay counts."""
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
# Load the stdlib-only schema/probe without importing the server's optional probe dependencies.
sys.path.insert(0, str(ROOT / 'probes'))
from web_security import CONFIG, RULE_VERSION, ACTIONS, WINDOW, config_digest, counts, evaluate

CLI = ROOT / 'tools/vercel-cli/node_modules/vercel/dist/vc.js'
OUTPUT = ROOT / 'evidence/web-security/latest.json'
PROBE_QUERY = ' OR '.join(f'requestPath:"{p}"' for p in
                          ('/.env', '/.git/config', '/wp-login.php', '/xmlrpc.php', '/actuator/env'))
SCANNER_REPORT = ROOT.parent / 'DevOps-Scanner/evidence/daily-detection/latest.json'


def scanner_heartbeat(path=SCANNER_REPORT):
    try:
        if path.stat().st_size > 2 * 1024 * 1024:
            raise ValueError('Oversize daily report')
        row = json.loads(path.read_text(encoding='utf-8'))
        return {'schema_version': 1, 'run_id': Path(row['run']).name,
                'generated_at': row['generated_at'], 'status': row['status'],
                'rehearsal': row['rehearsal'], 'rule_status': row.get('rule_review', {}).get('status')}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return {'schema_version': 1, 'error_kind': type(exc).__name__}


def command(args, stdin=None):
    result = subprocess.run(args, input=stdin, capture_output=True, text=True, encoding='utf-8',
                            timeout=45, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    if result.returncode or len(result.stdout) > 256 * 1024:
        raise ValueError('Provider or relay command failed')
    return result.stdout


def stamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace('+00:00', 'Z')


def timestamp(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('Missing timestamp timezone')
    return parsed.timestamp()


def parse_traffic(raw, host, start, end, probe=False):
    row = json.loads(raw)
    period = row['period']
    if (timestamp(period['start']) != start or timestamp(period['end']) != end
            or period['granularity'] != {'minutes': 5}):
        raise ValueError('Provider window mismatch')
    host_filter = f'requestHostname:"{host}"'
    expected_filter = f'({host_filter}) AND ({PROBE_QUERY})' if probe else host_filter
    if row['filter'] != expected_filter:
        raise ValueError('Provider filter mismatch')
    stats = counts(row['stats'], ACTIONS)
    series = {}
    expected_stamps = set(range(start, end, 300))
    for item in row['series']:
        action = item['action']
        if action in series or action not in ACTIONS:
            raise ValueError('Invalid action series')
        points = item['timeseries']
        if len(points) != len(expected_stamps) or {timestamp(p['timestamp']) for p in points} != expected_stamps:
            raise ValueError('Incomplete time series')
        series[action] = sum(counts({'value': p['value']})['value'] for p in points)
    if series != stats:
        raise ValueError('Inconsistent provider totals')
    tables = row['topLists']
    if sorted(t['dimension'] for t in tables) != ['action','rule']:
        raise ValueError('Missing aggregate dimension')
    totals = {}
    for table in tables:
        if table.get('available') is False or len(table['rows']) >= 100:
            raise ValueError('Unavailable or truncated aggregate')
        values = {}
        for entry in table['rows']:
            key = entry['value']
            if key in values:
                raise ValueError('Duplicate aggregate')
            values[key] = entry['total']
        totals[table['dimension']] = counts(values, ACTIONS if table['dimension']=='action' else None)
    if totals['action'] != stats:
        raise ValueError('Inconsistent action list')
    return stats, totals['rule']


def collect(config, now=None):
    now = now if now is not None else time.time()
    digest = config_digest(config)
    # Closed five-minute buckets, with at least five minutes for provider ingestion.
    end = math.floor(now / 300) * 300 - 300
    start = end - WINDOW
    report = {'schema_version':1, 'rule_version':RULE_VERSION, 'site':config['site'],
              'scope_sha256':digest, 'generated_at':now, 'window_start':start, 'window_end':end,
              'status':'collection_error', 'hosts':[]}
    try:
        if json.loads((CLI.parents[1]/'package.json').read_text())['version'] != '68.0.0':
            raise ValueError('CLI version drift')
        node = shutil.which('node')
        if not node:
            raise ValueError('Node unavailable')
        for host in config['hosts']:
            base = [node, str(CLI), 'firewall','traffic','list','--project',config['project'],
                    '--scope',config['scope'],'--host',host,'--since',stamp(start),'--until',stamp(end),
                    '--dimension','action','--dimension','rule','--limit','100','--json','--non-interactive']
            normal, rules = parse_traffic(command(base), host, start, end)
            probing, _ = parse_traffic(command(base+['--query',PROBE_QUERY]), host, start, end, True)
            report['hosts'].append({'host':host,'request_actions':normal,'probe_actions':probing,'rule_counts':rules})
        report['status'] = 'complete'
        evaluate(report, config, now)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        report.update(status='collection_error', hosts=[], error_kind=type(exc).__name__)
    report['generated_at'] = time.time()
    return report


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    try:
        config = json.loads(CONFIG.read_text(encoding='utf-8'))
        report = collect(config)
        report['scanner'] = scanner_heartbeat()
        payload = json.dumps(report, indent=2)
        temp = OUTPUT.with_suffix('.tmp'); temp.write_text(payload,encoding='utf-8'); temp.replace(OUTPUT)
        if '--print' in sys.argv:
            print(payload)
            return 0 if report['status']=='complete' else 2
        command(['ssh','-o','BatchMode=yes','-o','ConnectTimeout=10','vps',
                 'umask 077; mkdir -p ~/watchtower/heartbeats && cat > ~/watchtower/heartbeats/web-security.json.tmp'
                 ' && mv ~/watchtower/heartbeats/web-security.json.tmp ~/watchtower/heartbeats/web-security.json'],payload)
        receipt = {'uploaded_at':time.time(),'status':report['status']}
        (OUTPUT.parent/'upload.json').write_text(json.dumps(receipt))
        return 0 if report['status']=='complete' else 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
        (OUTPUT.parent/'upload.json').write_text(json.dumps({'failed_at':time.time(),'error_kind':type(exc).__name__}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

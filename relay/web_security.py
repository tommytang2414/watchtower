"""Send the daily Scanner result to the server, over the existing SSH route.

Until December 2026 this also collected the website's traffic from Vercel. The server now reads that from its own log,
see docs/web-security.md. The script, its task and the uploaded file keep their names, because the installed task and
probes/scanner_health.py use them.
"""
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
RECEIPT = ROOT / 'evidence/web-security/upload.json'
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


def main():
    payload = json.dumps({'generated_at': time.time(), 'scanner': scanner_heartbeat()}, indent=2)
    if '--print' in sys.argv:
        print(payload)
        return 0
    try:
        done = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', 'vps',
                               'umask 077; mkdir -p ~/watchtower/heartbeats && cat > ~/watchtower/heartbeats/web-security.json.tmp'
                               ' && mv ~/watchtower/heartbeats/web-security.json.tmp ~/watchtower/heartbeats/web-security.json'],
                              input=payload, capture_output=True, text=True, encoding='utf-8', timeout=45,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)).returncode == 0
        receipt = {'uploaded_at': time.time()} if done else {'failed_at': time.time(), 'error_kind': 'UploadRefused'}
    except (OSError, subprocess.TimeoutExpired) as exc:
        receipt = {'failed_at': time.time(), 'error_kind': type(exc).__name__}
    RECEIPT.parent.mkdir(parents=True, exist_ok=True)
    RECEIPT.write_text(json.dumps(receipt))
    return 0 if 'uploaded_at' in receipt else 2


if __name__ == '__main__':
    raise SystemExit(main())

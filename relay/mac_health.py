"""One bounded Mac snapshot read and one atomic VPS upload per task tick."""
import argparse
import json
import os
from pathlib import Path
import sys
import time

from relay import load_settings, mac_ssh, run

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "probes"))
from mac_health import SNAPSHOT_LIMIT, atomic_json, bounded_bytes, decode, validate_snapshot


MAC_READ = 'head -c 49153 "$HOME/Library/Application Support/WatchtowerMacHealth/latest.json"'
VPS_WRITE = (
    'umask 077; cd "$HOME/watchtower/heartbeats" || exit 1; '
    'f=$(mktemp .mac-health.XXXXXXXX) || exit 1; trap \'rm -f -- "$f"\' EXIT; '
    'cat > "$f" && mv -f -- "$f" mac-health.json'
)


def transfer(expected, settings, now):
    for key in ("RELAY_MAC_KNOWN_HOSTS", "RELAY_MAC_SSH_KEY"):
        if not settings.get(key) or not Path(settings[key]).is_file():
            raise ValueError("Pinned Mac transport unavailable")
    output = run(mac_ssh(settings) + [MAC_READ], timeout=25)
    raw = output.encode("utf-8")
    if not 0 < len(raw) <= SNAPSHOT_LIMIT:
        raise ValueError("Mac snapshot exceeds transport bounds")
    snapshot = decode(raw)
    validate_snapshot(snapshot, now(), expected)
    vps = settings["RELAY_VPS_SSH_TARGET"]
    if vps != "vps":
        raise ValueError("Expected existing VPS SSH alias")
    run(["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o",
         "IdentitiesOnly=yes", "-o", "ConnectTimeout=10", vps, VPS_WRITE],
        stdin=json.dumps(snapshot, separators=(",", ":"), allow_nan=False), timeout=25)
    return snapshot["sampled_at"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected", type=Path, required=True)
    args = parser.parse_args()
    receipt = {"attempted_at": int(time.time()), "status": "failed"}
    try:
        expected = decode(bounded_bytes(args.expected, SNAPSHOT_LIMIT))
        receipt["sampled_at"] = transfer(expected, load_settings(), lambda: int(time.time()))
        receipt["status"] = "uploaded"
    except Exception as exc:
        receipt["error_kind"] = type(exc).__name__
    path = args.expected.with_name("relay-last-run.json")
    atomic_json(path, receipt, 4096)
    return 0 if receipt["status"] == "uploaded" else 2


if __name__ == "__main__":
    sys.exit(main())

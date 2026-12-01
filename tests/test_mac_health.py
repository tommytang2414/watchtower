from datetime import datetime
import asyncio
import json
from pathlib import Path
import importlib.util
import runpy
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("mac_health", Path(__file__).resolve().parents[1] / "probes/mac_health.py")
mac = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mac)


NOW = int(datetime.fromisoformat("2026-12-02T09:32:00+08:00").timestamp())
EXPECTED = {"mapping_sha256": "a" * 64, "jobs": ["daily"]}
LAUNCH = {"loaded": True, "running": False, "configured": True, "disabled": False, "last_exit": 0, "runs": 1}


def snapshot(now=NOW, state="healthy"):
    return {"schema": 1, "sampled_at": now, "mapping_sha256": "a" * 64,
            "disk": mac.disk_status([[now - 300, 40 * mac.GIB], [now, 40 * mac.GIB]], "normal"),
            "jobs": {"daily": {**{k: v for k, v in LAUNCH.items() if k != "runs"}, "state": state}}}


class MacHealthTests(unittest.TestCase):
    def test_thresholds_and_hysteresis(self):
        def check(frees, prior="normal", step=300):
            return mac.disk_status([[NOW + step * i, free * mac.GIB] for i, free in enumerate(frees)], prior)
        self.assertEqual(check([30])["state"], "normal")
        self.assertEqual(check([30, 30])["state"], "warning")
        self.assertEqual(check([15])["state"], "critical")
        self.assertEqual(check([21, 20], "critical")["state"], "critical")
        self.assertEqual(check([21, 21], "critical")["state"], "warning")
        self.assertEqual(check([36, 35], "warning")["state"], "warning")
        self.assertEqual(check([36, 36], "warning")["state"], "normal")
        self.assertFalse(check([36, 36], "critical", step=30)["clear_critical"])
        self.assertFalse(check([36, 36], "critical", step=901)["clear_critical"])

    def test_trend_requires_duration_loss_and_continuity(self):
        rows = [[NOW - (72 - i) * 300, (42 - i / 6) * mac.GIB] for i in range(73)]
        self.assertIs(mac.disk_status(rows, "normal")["trend"], True)
        self.assertIsNone(mac.disk_status(rows[1:], "normal")["trend"])
        self.assertIsNone(mac.disk_status(rows[:20] + rows[25:], "normal")["trend"])
        self.assertIs(mac.disk_status([[t, 40 * mac.GIB] for t, _ in rows], "normal")["trend"], False)

    def test_unknown_and_excluded_never_clear_job(self):
        for state in ("failed", "degraded", "overdue", "unknown", "not_loaded"):
            with self.subTest(state=state):
                result = mac.evaluate(snapshot(state=state), NOW, EXPECTED)
                self.assertIn("job:daily", result["active"])
                self.assertNotIn("job:daily", result["cleared"])
        for state in ("waiting", "excluded"):
            result = mac.evaluate(snapshot(state=state), NOW, EXPECTED)
            self.assertNotIn("job:daily", result["active"] | result["cleared"])
        self.assertIn("job:daily", mac.evaluate(snapshot(), NOW, EXPECTED)["cleared"])

    def test_bounded_receiver_and_fail_closed(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            self.assertTrue(mac.receive(root, NOW)["skip"])
            mac.atomic_json(root / "mac-health-expected.json", EXPECTED, 4096)
            path = root / "mac-health.json"
            self.assertEqual(mac.receive(root, NOW)["active"], {"heartbeat_gap"})
            for stamp in (NOW - 901, NOW + 1):
                mac.atomic_json(path, snapshot(stamp), 4096)
                self.assertEqual(mac.receive(root, NOW)["cleared"], set())
            for bad in (b'{"jobs": {}, "jobs": {}}', b'{"disk":NaN}', b'{' * (mac.SNAPSHOT_LIMIT + 1)):
                path.write_bytes(bad)
                self.assertEqual(mac.receive(root, NOW)["active"], {"heartbeat_gap"})
            mac.atomic_json(path, snapshot(NOW - 900), 4096)
            self.assertIn("heartbeat_gap", mac.receive(root, NOW)["cleared"])
            invalid = snapshot()
            invalid["jobs"].clear()
            mac.atomic_json(path, invalid, 4096)
            self.assertEqual(mac.receive(root, NOW)["active"], {"heartbeat_gap"})

    def test_job_needs_current_receipt_and_paired_scope(self):
        job = {"mode": "active", "label": "job.test", "grace_seconds": 1800,
               "schedule": {"hkt_times": [[9, 0]], "weekdays": list(range(7))},
               "receipt": {"path": "{hkt_date}.json", "time_keys": ["time"], "status_keys": ["outcome"],
                           "success": ["sent"], "failed": ["failed"],
                           "peer": {"path": "peer.json", "same": [[["id"], ["id"]]], "coverage": True}}}
        with TemporaryDirectory() as d:
            root = Path(d)
            def outcome():
                return mac.job_outcome(job, NOW, root, LAUNCH, {}, True)
            self.assertEqual(outcome(), "overdue")
            state = root / "2026-12-02.json"
            state.write_text(json.dumps({"time": NOW - 60, "outcome": "failed"}))
            self.assertEqual(outcome(), "failed")
            state.write_text(json.dumps({"time": NOW - 60, "outcome": "sent", "id": "test"}))
            with self.assertRaises(FileNotFoundError):
                mac.evidence(job, NOW, root, "2026-12-02")
            peer = root / "peer.json"
            peer.write_text(json.dumps({"id": "test", "coverage": {"complete": 16, "total": 21}}))
            self.assertEqual(outcome(), "degraded")
            peer.write_text(json.dumps({"id": "test", "coverage": {"complete": 21, "total": 21}}))
            self.assertEqual(outcome(), "healthy")
            peer.write_text(json.dumps({"id": "wrong", "coverage": {"complete": 21, "total": 21}}))
            with self.assertRaises(ValueError):
                outcome()
            self.assertEqual(mac.job_outcome({**job, "mode": "paused"}, NOW, root, LAUNCH, {}, True), "excluded")
            self.assertEqual(mac.job_outcome({**job, "mode": "expired"}, NOW, root, LAUNCH, {}, True), "excluded")

    def test_launch_counters_resident_and_retention(self):
        runtime = {"mode": "runtime", "label": "job.test", "counter": True, "grace_seconds": 600}
        root = Path(".")
        self.assertEqual(mac.job_outcome(runtime, NOW, root, LAUNCH, {"runs": 0}, True), "healthy")
        self.assertEqual(mac.job_outcome(runtime, NOW, root, LAUNCH, {"runs": 1, "progress_at": NOW - 601}, True), "overdue")
        resident = {"mode": "resident", "grace_seconds": 600}
        self.assertEqual(mac.job_outcome(resident, NOW, root, LAUNCH, {}, True), "waiting")
        self.assertEqual(mac.job_outcome(resident, NOW, root, LAUNCH, {"state": "waiting"}, True), "not_loaded")
        self.assertEqual(mac.history_rows([[NOW - 8 * 86400, 1], [NOW, 2]], NOW), [[NOW, 2]])
        with TemporaryDirectory() as d:
            target = Path(d) / "latest"
            mac.atomic_json(target, {"previous": True}, 1024)
            with self.assertRaises(ValueError):
                mac.atomic_json(target, {"big": "x" * 4096}, 1024)
            self.assertEqual(mac.decode(target.read_bytes()), {"previous": True})

    def test_running_counter_cannot_recover_before_new_exit_is_observed(self):
        job = {"mode": "runtime", "label": "job.test", "counter": True, "grace_seconds": 600}
        prior = {"runs": 1, "progress_at": NOW - 300, "state": "failed"}
        running = {**LAUNCH, "runs": 2, "running": True, "last_exit": 0}
        state = mac.job_outcome(job, NOW, Path("."), running, prior, True)
        self.assertEqual(state, "waiting")
        pending = mac.job_progress(job, prior, running, state, NOW)
        self.assertEqual((pending["runs"], pending["pending_run"]), (1, 2))
        finished = {**running, "running": False, "last_exit": 3}
        state = mac.job_outcome(job, NOW + 300, Path("."), finished, pending, True)
        self.assertEqual(state, "failed")
        self.assertEqual(mac.job_progress(job, pending, finished, state, NOW + 300)["runs"], 2)

    def test_activated_marker_removal_and_recovery(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            marker = root / "mac-health-expected.json"
            self.assertTrue(mac.receive(root, NOW)["skip"])
            mac.atomic_json(marker, EXPECTED, 4096)
            mac.atomic_json(root / "mac-health.json", snapshot(), 4096)
            self.assertIn("heartbeat_gap", mac.receive(root, NOW, required=True)["cleared"])
            marker.rename(root / "parked.json")
            result = mac.receive(root, NOW, required=True)
            self.assertEqual((result["active"], result["cleared"]), ({"heartbeat_gap"}, set()))
            (root / "parked.json").rename(marker)
            self.assertIn("heartbeat_gap", mac.receive(root, NOW, required=True)["cleared"])

    def test_receiver_and_legacy_alerts_share_startup_activation(self):
        config_path = Path(__file__).resolve().parents[1] / "config.py"
        with TemporaryDirectory() as d, patch.object(Path, "home", return_value=Path(d)):
            root = Path(d) / "watchtower/heartbeats"
            root.mkdir(parents=True)
            for active in (False, True):
                if active:
                    mac.atomic_json(root / "mac-health-expected.json", EXPECTED, 4096)
                probes = runpy.run_path(str(config_path))["PROBES"]
                receiver = next(p for p in probes if p["type"] == "mac_health")
                self.assertIs(receiver["expected_map_required"], active)
                self.assertFalse(receiver["triage_enabled"])
                for probe in (p for p in probes if p.get("check") == "relay_launchd"):
                    self.assertIs(probe.get("notifications_enabled", True), not active)
                    self.assertFalse(probe["triage_enabled"])
            with patch.object(mac, "receive", return_value=mac.gap_result()) as receive:
                self.assertTrue(asyncio.run(mac.run_mac_health_probe({"expected_map_required": False}))["skip"])
                receive.assert_not_called()
                self.assertEqual(asyncio.run(mac.run_mac_health_probe(receiver))["active"], {"heartbeat_gap"})
                receive.assert_called_once_with(required=True)

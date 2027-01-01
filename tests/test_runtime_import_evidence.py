import asyncio
import ast
from contextlib import asynccontextmanager
"""Offline startup-provenance tests. Do not import the Watchtower app."""
import base64
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from importlib.util import module_from_spec, spec_from_file_location
from tempfile import TemporaryDirectory
from types import ModuleType
import unittest
from unittest.mock import AsyncMock, Mock, patch

_spec = spec_from_file_location("runtime_import_evidence", Path(__file__).resolve().parents[1]
                                / "probes" / "runtime_import_evidence.py")
probe = module_from_spec(_spec)
_spec.loader.exec_module(probe)


class RuntimeImportEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Path(self.temp.name) / "app"
        self.app.mkdir()
        self.site = Path(self.temp.name) / "site"
        self.site.mkdir()
        self.origin = self.site / "anyio" / "__init__.py"
        self.origin.parent.mkdir()
        self.body = b"raise RuntimeError('must not be executed')\n"
        self.origin.write_bytes(self.body)
        self.dist = self.site / "anyio-4.14.2.dist-info"
        self.dist.mkdir()
        (self.dist / "METADATA").write_text("Name: anyio\nVersion: 4.14.2\n", encoding="utf-8")
        encoded = base64.urlsafe_b64encode(sha256(self.body).digest()).decode().rstrip("=")
        self.record = f"anyio/__init__.py,sha256={encoded},{len(self.body)}\n"
        (self.dist / "RECORD").write_text(self.record, encoding="utf-8")
        self.origin_module = module_from_spec(spec_from_file_location("anyio", self.origin))

    def capture(self, modules=None, deadline=float("inf")):
        if modules is None:
            modules = {"anyio": self.origin_module}
        return probe.collect(modules, self.site, self.site.resolve(), deadline)

    def test_real_spec_and_bytes_observed_without_module_execution(self):
        self.origin_module.__version__ = "4.14.2"
        row = self.capture()["anyio"]
        self.assertEqual(row["status"], "loaded_origin_file_verified")
        self.assertEqual(row["origin_file_sha256"], sha256(self.body).hexdigest())
        self.assertEqual(row["module_reported_version"], "4.14.2")
        self.assertEqual(row["site_relative_member"], "anyio/__init__.py")

    def test_actual_distribution_and_module_reported_version_are_distinct(self):
        row = self.capture()["anyio"]
        self.assertEqual(row["distribution_version"], "4.14.2")
        self.assertIsNone(row["module_reported_version"])
        self.origin_module.__version__ = "4.13.0"
        self.assertEqual(self.capture()["anyio"]["reason"], "LOADED_VERSION_CONFLICT")

    def test_missing_and_late_import_remain_not_observed_in_first_snapshot(self):
        runtime_modules = {}
        first = self.capture(dict(runtime_modules))
        self.assertEqual({v["status"] for v in first.values()}, {"not_observed"})
        runtime_modules["anyio"] = self.origin_module
        self.assertEqual(first["anyio"], {"status": "not_observed"})
        self.assertEqual(self.capture(runtime_modules)["anyio"]["status"], "loaded_origin_file_verified")

    def test_fake_object_and_namespace_spec_rejected(self):
        self.assertEqual(self.capture({"anyio": object()})["anyio"]["reason"], "NOT_A_MODULE")
        self.assertEqual(self.capture({"anyio": ModuleType("anyio")})["anyio"]["reason"], "MODULE_SPEC_OR_NAMESPACE")

    def test_displaced_and_mismatched_origins_are_rejected(self):
        displaced = self.app / "__init__.py"
        displaced.write_bytes(self.body)
        module = module_from_spec(spec_from_file_location("anyio", displaced))
        self.assertEqual(self.capture({"anyio": module})["anyio"]["reason"], "ORIGIN_OUTSIDE_SITE")
        self.origin_module.__file__ = str(displaced)
        self.assertEqual(self.capture()["anyio"]["reason"], "MODULE_SPEC_OR_NAMESPACE")

    def test_symlink_origin_is_rejected(self):
        symlink = self.origin.parent / "alias.py"
        try:
            symlink.symlink_to(self.origin)
        except OSError:
            # Windows hosts may deny creating a symlink. Exercise the exact predicate in that case.
            path_is_symlink = Path.is_symlink
            with patch.object(Path, "is_symlink", lambda p: p == symlink or path_is_symlink(p)):
                with self.assertRaisesRegex(probe.Incomplete, "ORIGIN_SYMLINK"):
                    probe.normalized_member(str(symlink), self.site, self.site.resolve(), "anyio")
        else:
            module = module_from_spec(spec_from_file_location("anyio", symlink))
            self.assertEqual(self.capture({"anyio": module})["anyio"]["reason"], "ORIGIN_SYMLINK")

    def test_duplicate_distribution_and_duplicate_record_are_rejected(self):
        duplicate = self.site / "AnyIO-4.13.0.dist-info"
        duplicate.mkdir()
        self.assertEqual(self.capture()["anyio"]["reason"], "DISTRIBUTION_MISSING_OR_AMBIGUOUS")
        duplicate.rmdir()
        (self.dist / "RECORD").write_text(self.record * 2, encoding="utf-8")
        self.assertEqual(self.capture()["anyio"]["reason"], "MEMBER_RECORD_MISSING_OR_AMBIGUOUS")

    def test_record_mismatch_and_over_budget_fail_closed(self):
        self.origin.write_bytes(b"X" * len(self.body))
        self.assertEqual(self.capture()["anyio"]["reason"], "MEMBER_RECORD_MISMATCH")
        with patch.object(probe, "MAX_FILE_BYTES", 4):
            self.assertEqual(self.capture()["anyio"]["reason"], "MEMBER_BYTE_LIMIT")
        self.assertEqual(self.capture(deadline=-1)["anyio"]["reason"], "TIME_LIMIT")
        with patch.object(probe, "MAX_SCAN_ENTRIES", 0):
            with self.assertRaisesRegex(probe.Incomplete, "DISTRIBUTION_SCAN_LIMIT"):
                self.capture()

    def test_member_io_error_reports_fixed_reason(self):
        old = probe.read_limited

        def read(path, limit):
            if path == self.origin:
                raise PermissionError("private-content-should-not-escape")
            return old(path, limit)

        with patch.object(probe, "read_limited", side_effect=read):
            self.assertEqual(self.capture()["anyio"], {"status": "unverified", "reason": "EVIDENCE_READ_FAILED"})

    def test_ticket_cannot_be_claimed_a_second_time_after_restart(self):
        self.assertTrue(probe.claim(self.app, "a" * 32, "b" * 32))
        self.assertFalse(probe.claim(self.app, "a" * 32, "c" * 32))
        self.assertEqual(json.loads((self.app / ("used-" + "a" * 32)).read_text()), "b" * 32)

    def test_unexpected_import_search_path_is_rejected(self):
        prefix = Path(self.temp.name) / "venv"
        stdlib = Path(self.temp.name) / "stdlib"
        base = Path(self.temp.name) / "base"
        prefix.mkdir()
        stdlib.mkdir()
        base.mkdir()
        version = f"python{sys.version_info.major}.{sys.version_info.minor}"
        site = prefix / "lib" / version / "site-packages"
        site.mkdir(parents=True)
        with patch.object(probe.sys, "prefix", str(prefix)), patch.object(probe.sys, "base_prefix", str(base)), \
             patch.object(probe.sysconfig, "get_path", side_effect=lambda key: str(site if key == "purelib" else stdlib)):
            self.assertEqual(probe.checked_site(self.app, [str(site), str(self.app)])[1], site)
            with self.assertRaisesRegex(probe.Incomplete, "UNAPPROVED_IMPORT_SEARCH_ROOT"):
                probe.checked_site(self.app, [str(site), str(self.app), str(self.site)])



    def make_window(self):
        directory = self.app / probe.PRIVATE_DIR
        directory.mkdir()
        identity = {"pid": 23, "invocation_id": "b" * 32, "start_ticks": 340, "unit": probe.UNIT}
        old = {**identity, "pid": 10, "invocation_id": "a" * 32, "start_ticks": 21}
        self.now = {"wall_ns": 1_800_000_000 * probe.NANOSECOND, "boot_ns": 1000 * probe.NANOSECOND}
        row = self.capture()["anyio"]
        expected = {"site_root_sha256": probe.digest(str(self.site.resolve()).encode()),
                    "members": {label: {"site_relative_member": label.split(".")[0] + "/__init__.py",
                                        "origin_file_sha256": "a" * 64, "metadata_sha256": "b" * 64,
                                        "record_sha256": "c" * 64, "version": "4.14.2"} for label in probe.MEMBERS}}
        for k in ("site_relative_member", "origin_file_sha256", "metadata_sha256", "record_sha256"):
            expected["members"]["anyio"][k] = row[k]
        expected_bytes = json.dumps(expected).encode()
        stage = {"schema": 4, "ticket": "d" * 32, "before": old, "from_utc": 1_799_999_990, "until_utc": 1_800_000_120,
                 "from_boot_ns": 990 * probe.NANOSECOND, "until_boot_ns": 1120 * probe.NANOSECOND, "boot_id_sha256": "f" * 64,
                 "pins": {k: "e" * 64 for k in probe.PIN_NAMES}, "expected_sha256": probe.digest(expected_bytes)}
        stage_bytes = json.dumps(stage).encode()
        permit = {"schema": 4, "ticket": stage["ticket"], "stage_sha256": probe.digest(stage_bytes),
                  "identity": identity, "until_utc": 1_800_000_110, "until_boot_ns": 1110 * probe.NANOSECOND}
        for name, data in (("stage", stage_bytes), ("permit", json.dumps(permit).encode()), ("expected", expected_bytes)):
            (directory / (name + ".json")).write_bytes(data)
        return directory, stage, identity, expected

    def synthetic_platform(self):
        return patch.multiple(probe, private=Mock(), sync_directory=Mock(),
                              selected_unit_still_active=Mock(return_value=True), boot_id_hash=Mock(return_value="f" * 64),
                              clock=Mock(side_effect=lambda: dict(self.now)))

    def provision(self, directory, stage, identity):
        control = probe.CaptureControl()
        _, stamp = probe.stage_at(directory, identity, probe.clock())
        lease = probe.lease_at(directory, identity, stamp, float("inf"), control)
        boot = stage["boot_id_sha256"]
        binding = probe.lease_hashes(lease[3])
        dates = probe.clock()
        used = {"identity": identity, "ticket": stage["ticket"], "boot_id_sha256": boot,
                "lease": binding, "started": dates, "claimed": dates}
        probe.claim(directory, stage["ticket"], used)
        control.claimed = (directory, stage["ticket"])
        _, used_stamp = probe.load_private(directory, "used-" + stage["ticket"])
        capture = {"schema": 4, "state": "provisional", "identity": identity, "ticket": stage["ticket"],
                   "boot_id_sha256": boot, "lease": binding, "claim_sha256": used_stamp[-1],
                   "source_pins": stage["pins"], "started": dates, "sampled": dates,
                   "valid_until": probe.capture_expiry(lease[1], dates),
                   "markers": self.marker_values(), "import_root_count": 2, "members": self.capture()}
        return control, lease, capture

    @staticmethod
    def marker_values():
        return {"implementation_name": "cpython", "python_version": "3.10", "python_full_version": "3.10.12",
                "os_name": "posix", "sys_platform": "linux", "platform_machine": "x86_64", "platform_system": "Linux"}

    def test_wrong_and_old_instances_leave_ticket_unconsumed(self):
        directory, stage, wanted, _ = self.make_window()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe.sys, "platform", "linux"):
            for identity in (stage["before"], {**wanted, "start_ticks": 995}, {**wanted, "invocation_id": "c" * 32}):
                with patch.object(probe, "current_identity", return_value=identity):
                    probe.record_once(self.app, probe.CaptureControl())
        self.assertFalse((directory / ("used-" + stage["ticket"])).exists())

    def test_no_permit_times_out_without_claim_or_restart(self):
        directory, stage, identity, _ = self.make_window()
        (directory / "permit.json").unlink()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe.sys, "platform", "linux"), patch.object(probe, "WAIT_SECONDS", 0.02), \
             patch.object(probe, "current_identity", return_value=identity):
            probe.record_once(self.app, probe.CaptureControl())
        self.assertFalse((directory / ("used-" + stage["ticket"])).exists())

    def test_source_drift_does_not_consume_ticket(self):
        directory, stage, identity, _ = self.make_window()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe.sys, "platform", "linux"), patch.object(probe, "current_identity", return_value=identity), \
             patch.object(probe, "source_pins", return_value={}):
            probe.record_once(self.app, probe.CaptureControl())
        self.assertFalse((directory / ("used-" + stage["ticket"])).exists())

    def test_valid_invocation_captures_once_and_only_operator_can_bind_it(self):
        directory, stage, identity, _ = self.make_window()
        members = self.capture()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe.sys, "platform", "linux"), patch.object(probe, "current_identity", return_value=identity), \
             patch.object(probe, "source_pins", return_value=stage["pins"]), \
             patch.object(probe, "checked_site", return_value=(self.site, self.site.resolve(), 1)), \
             patch.object(probe, "markers", return_value=self.marker_values()), \
             patch.object(probe, "collect", return_value=members) as collect:
            for _ in range(2):
                probe.record_once(self.app, probe.CaptureControl())
            candidate = json.loads((directory / ("candidate-" + stage["ticket"] + ".json")).read_bytes())
            self.assertEqual(candidate["state"], "provisional")
            self.assertEqual(list(directory.glob("publication-*.json")), [])
            with probe.fence(directory):
                result = probe.review_result(directory, identity)
            with patch.object(probe, "selected_unit_still_active", side_effect=[True, False]):
                with probe.fence(directory), self.assertRaisesRegex(probe.Incomplete, "OPERATOR_SELECTED_SERVICE_CHANGED"):
                    probe.review_result(directory, identity)
        self.assertEqual(result["positive_members"], ["anyio"])
        self.assertEqual(result["status"], "BOUND_FOR_INDEPENDENT_REVIEW_ONLY")
        collect.assert_called_once()

    def test_operator_rejects_missing_members_and_wrong_fields(self):
        directory, stage, identity, _ = self.make_window()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True):
            _, _, valid = self.provision(directory, stage, identity)
            path = directory / ("candidate-" + stage["ticket"] + ".json")
            no_members = {k: v for k, v in valid.items() if k != "members"}
            extra = {**valid, "members": {**valid["members"], "unlisted": {"status": "not_observed"}}}
            wrong = {**valid, "members": {**valid["members"], "anyio": {
                **valid["members"]["anyio"], "origin_file_sha256": "2" * 64}}}
            invalid_status = {**valid, "members": {**valid["members"], "anyio": {"status": "closed"}}}
            wrong_identity_type = {**valid, "identity": {**identity, "pid": float(identity["pid"])}}
            for fixture, reason in ((no_members, "CAPTURE_ENVELOPE_SCHEMA"), (extra, "CAPTURE_MEMBER_SCOPE"),
                                    (wrong, "CAPTURE_MEMBER_PROVENANCE"), (invalid_status, "CAPTURE_MEMBER_SCHEMA"),
                                    (wrong_identity_type, "CAPTURE_ENVELOPE_SCHEMA")):
                path.write_bytes(probe.canonical_json(fixture))
                with probe.fence(directory), self.assertRaisesRegex(probe.Incomplete, reason):
                    probe.review_result(directory, identity)

    def test_wall_rollback_cannot_extend_boottime_permit_capture_or_review(self):
        directory, stage, identity, _ = self.make_window()
        original = dict(self.now)
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe, "current_identity", return_value=identity):
            control, lease, capture = self.provision(directory, stage, identity)
            original_link = probe.os.link

            def delayed_link(source, dest):
                result = original_link(source, dest)
                self.now = {"wall_ns": original["wall_ns"] - probe.NANOSECOND,
                            "boot_ns": capture["valid_until"]["boot_ns"] + 1}
                return result

            with patch.object(probe.os, "link", side_effect=delayed_link):
                with self.assertRaisesRegex(probe.Incomplete, "CAPTURE_DUAL_CLOCK_WINDOW"):
                    probe.publish(directory, identity, lease, float("inf"), control, capture)
            self.assertTrue((directory / ("revoked-" + stage["ticket"])).is_file())
            with probe.fence(directory), self.assertRaisesRegex(probe.Incomplete, "TICKET_REVOKED"):
                probe.review_result(directory, identity)

    def test_operator_cannot_extend_completed_capture_on_a_still_active_permit(self):
        directory, _, identity, _ = self.make_window()
        stage = json.loads((directory / "stage.json").read_bytes())
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe, "current_identity", return_value=identity):
            control, lease, capture = self.provision(directory, stage, identity)
            probe.publish(directory, identity, lease, float("inf"), control, capture)
            self.now["boot_ns"] = capture["valid_until"]["boot_ns"]
            self.assertLess(self.now["boot_ns"], lease[1]["until_boot_ns"])
            with probe.fence(directory), self.assertRaisesRegex(probe.Incomplete, "CAPTURE_DUAL_CLOCK_WINDOW"):
                probe.review_result(directory, identity)

    def test_permit_is_bounded_by_boottime_when_wall_has_not_expired(self):
        directory, stage, identity, _ = self.make_window()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True):
            _, stamp = probe.stage_at(directory, identity, probe.clock())
            self.now["boot_ns"] = 1110 * probe.NANOSECOND
            with self.assertRaisesRegex(probe.Incomplete, "PERMIT_OUTSIDE_DUAL_CLOCK_WINDOW"):
                probe.lease_at(directory, identity, stamp, float("inf"), probe.CaptureControl())
            with patch.object(probe, "boot_id_hash", return_value="c" * 64):
                with self.assertRaisesRegex(probe.Incomplete, "INVALID_STAGE_OR_BOOT"):
                    probe.stage_at(directory, identity, probe.clock())

    def test_stop_during_last_durable_write_never_qualifies_and_timeout_does_not_ack(self):
        import threading
        directory, stage, identity, _ = self.make_window()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True):
            control, lease, capture = self.provision(directory, stage, identity)
            paused, release = threading.Event(), threading.Event()

            def sync(path):
                if (path / ("candidate-" + stage["ticket"] + ".json")).exists() and not paused.is_set():
                    paused.set()
                    self.assertTrue(release.wait(2))

            def worker():
                try:
                    probe.publish(directory, identity, lease, float("inf"), control, capture)
                except probe.Incomplete:
                    pass
                finally:
                    control.finished.set()

            async def run():
                task = asyncio.create_task(asyncio.to_thread(worker))
                try:
                    self.assertTrue(await asyncio.to_thread(paused.wait, 2))
                    self.assertFalse(await probe.stop_capture(control, task, timeout=0))
                    self.assertFalse(control.acknowledge_stop())
                    with self.assertRaisesRegex(probe.Incomplete, "PUBLICATION_FENCE_BUSY"):
                        with probe.fence(directory):
                            probe.review_result(directory, identity)
                finally:
                    release.set()
                await asyncio.wait_for(task, 3)
                self.assertTrue(await probe.stop_capture(control, task))

            with patch.object(probe, "current_identity", return_value=identity), \
                 patch.object(probe, "sync_directory", side_effect=sync):
                asyncio.run(run())
            self.assertTrue((directory / ("candidate-" + stage["ticket"] + ".json")).is_file())
            self.assertEqual(json.loads((directory / ("revoked-" + stage["ticket"])).read_bytes())["state"], "revoked")
            with probe.fence(directory), self.assertRaisesRegex(probe.Incomplete, "TICKET_REVOKED"):
                probe.review_result(directory, identity)

    def test_successful_claim_then_stop_or_disarm_revokes_pending_review(self):
        directory, stage, identity, _ = self.make_window()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe.sys, "platform", "linux"), patch.object(probe, "current_identity", return_value=identity):
            control, lease, capture = self.provision(directory, stage, identity)
            probe.publish(directory, identity, lease, float("inf"), control, capture)
            probe.operator("disarm", directory)
            with probe.fence(directory), self.assertRaisesRegex(probe.Incomplete, "TICKET_REVOKED"):
                probe.review_result(directory, identity)

    def test_ambiguous_veto_retains_fence_no_affirmative_review(self):
        directory, stage, identity, _ = self.make_window()
        with self.synthetic_platform(), patch.object(probe.os, "geteuid", return_value=1, create=True), \
             patch.object(probe, "current_identity", return_value=identity):
            control, lease, capture = self.provision(directory, stage, identity)
            write = probe.link_private
            def stop_during_write(*args):
                write(*args)
                control.stop.set()
            with patch.object(probe, "link_private", side_effect=stop_during_write), \
                 patch.object(probe, "claim", side_effect=OSError("synthetic veto write failure")):
                with self.assertRaisesRegex(probe.PublicationUncertain, "REVOCATION_DURABILITY_UNCERTAIN"):
                    probe.publish(directory, identity, lease, float("inf"), control, capture)
            self.assertTrue((directory / ".publication-lock").is_dir())
            with self.assertRaisesRegex(probe.Incomplete, "PUBLICATION_FENCE_BUSY"):
                with probe.fence(directory):
                    self.fail("An uncertain capture fence was reopened")

    def test_lifespan_cooperatively_stops_optional_worker_without_extra_probe(self):
        import threading

        tree = ast.parse((Path(__file__).resolve().parents[1] / "main.py").read_bytes())
        lifespan = next(node for node in tree.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "lifespan")
        order = []
        entered = threading.Event()

        async def existing_probes():
            order.append("normal-probes")

        def callback(_app, control):
            entered.set()
            try:
                if control.stop.wait(1):
                    order.append("cooperative-stop")
            finally:
                control.finished.set()

        async def verify():
            fake = ModuleType("probes.runtime_import_evidence")
            fake.CaptureControl = probe.CaptureControl
            fake.record_once = Mock(side_effect=callback)
            fake.stop_capture = probe.stop_capture
            ns = {"asynccontextmanager": asynccontextmanager, "FastAPI": object, "init_db": AsyncMock(),
                  "logger": Mock(), "PROBES": [], "scheduler": Mock(), "run_all_probes": existing_probes,
                  "_os": os, "asyncio": asyncio, "__file__": str(self.app / "main.py")}
            exec(compile(ast.Module(body=[lifespan], type_ignores=[]), "isolated_lifespan.py", "exec"), ns)
            (self.app / probe.PRIVATE_DIR).mkdir()
            with patch.dict(sys.modules, {"probes.runtime_import_evidence": fake}):
                async with ns["lifespan"](object()):
                    self.assertEqual(order, ["normal-probes"])
                    self.assertTrue(await asyncio.to_thread(entered.wait, 1))
            ns["scheduler"].shutdown.assert_called_once()
            ns["logger"].warning.assert_not_called()

        asyncio.run(verify())
        self.assertEqual(order, ["normal-probes", "cooperative-stop"])


if __name__ == '__main__':
    unittest.main()

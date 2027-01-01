"""Synthetic local preflight checks. No SSH or deployment commands."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import stat
import subprocess
import sys
import tarfile
import unittest

_guard_path = Path(__file__).resolve().parents[1] / "tools/watchtower_import_preflight.py"
spec = spec_from_file_location("watchtower_import_preflight", _guard_path)
guard = module_from_spec(spec)
spec.loader.exec_module(guard)


class TransferGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "reviewed"
        self.root.mkdir()
        self.files = {f: b"baseline\n" for f in guard.ROOT_FILES}
        self.files.update({"probes/a.py": b"first\n", "probes/child/b.py": b"nested\n",
                           "templates/page.html": b"html\n"})
        for rel, data in self.files.items():
            p = self.root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        paths = ", ".join('"' + p + '"' for p in sorted(guard.ROOT_FILES | guard.ROOT_DIRS))
        self.deploy = ("$Files = @(" + paths + ")\n").encode()
        (self.root / "deploy.ps1").write_bytes(self.deploy)
        (self.root / ".gitignore").write_bytes(b"probes/ignored.log\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@invalid", "commit", "-qm", "fixture")
        self.commit = self.git("rev-parse", "HEAD").decode().strip()
        self.manifest = {"schema": "watchtower-copy-set/2", "deploy_ps1_git_sha256": guard.digest(self.deploy),
                         "files": {f: {"size": len(b), "sha256": guard.digest(b), "git_sha256": guard.digest(b),
                                       "git_mode": "100644", "packaging": "git_bytes"} for f, b in self.files.items()}}

    def git(self, *args):
        return subprocess.check_output(["git", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false",
                                        "-C", str(self.root), *args], stderr=subprocess.DEVNULL, timeout=10)

    def verify(self):
        return guard.verify_release(self.root, self.root, self.commit, self.manifest)

    def test_complete_tree_and_explicit_raw_crlf_selection(self):
        self.verify()
        rel = "probes/a.py"
        data = b"first\r\n"
        (self.root / rel).write_bytes(data)
        with self.assertRaisesRegex(guard.Hold, "RAW_WORKING_TREE_DRIFT"):
            self.verify()
        self.manifest["files"][rel].update(size=len(data), sha256=guard.digest(data), packaging="crlf")
        self.verify()
        self.manifest["files"][rel]["git_sha256"] = "a" * 64
        with self.assertRaisesRegex(guard.Hold, "REVIEWED_RELEASE_BLOB_DRIFT"):
            self.verify()

    def test_ignored_untracked_nested_files_and_empty_directories_rejected(self):
        for name in ("probes/ignored.log", "probes/child/extra.txt", "templates/.hidden"):
            target = self.root / name
            target.write_bytes(b"unapproved")
            with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_RECURSIVE_FILE"):
                self.verify()
            target.unlink()
        empty = self.root / "probes/empty"
        empty.mkdir()
        with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_RECURSIVE_DIRECTORY"):
            self.verify()

    def test_link_and_reparse_rejected_before_reading_target(self):
        target = self.root / "probes/bad.py"
        try:
            target.symlink_to(self.root / "config.py")
        except OSError:
            with patch.object(Path, "lstat") as info:
                info.return_value.st_mode = stat.S_IFREG
                info.return_value.st_file_attributes = 0x400
                with self.assertRaisesRegex(guard.Hold, "LINK_OR_REPARSE_POINT"):
                    guard.plain(target)
        else:
            with self.assertRaisesRegex(guard.Hold, "LINK_OR_REPARSE_POINT"):
                self.verify()

    def test_deploy_script_byte_drift_and_missing_file_fail(self):
        (self.root / "deploy.ps1").write_bytes(self.deploy + b"extra\n")
        with self.assertRaisesRegex(guard.Hold, "WORKTREE_DEPLOY_SCRIPT_DRIFT"):
            self.verify()
        (self.root / "deploy.ps1").write_bytes(self.deploy)
        (self.root / "probes/child/b.py").unlink()
        with self.assertRaisesRegex(guard.Hold, "MISSING_APPROVED_FILES"):
            self.verify()

    def backup(self, variant):
        expected = {"schema": "watchtower-live-preimage/2", "files": {}}
        archive_path = Path(self.temp.name) / "preimage.tar.gz"
        with tarfile.open(archive_path, "w:gz") as archive:
            for directory in sorted(guard.expected_directories(self.files)):
                member = tarfile.TarInfo(directory)
                member.type = tarfile.DIRTYPE
                archive.addfile(member)
            for rel, content in self.files.items():
                entry = tarfile.TarInfo(rel)
                entry.mode = stat.S_IMODE((self.root / rel).stat().st_mode)
                entry.size = len(content)
                expected["files"][rel] = {"size": entry.size, "sha256": sha256(content).hexdigest(), "mode": entry.mode}
                if rel == "main.py" and variant == "corrupt":
                    content = b"x" * len(content)
                if rel == "main.py" and variant == "mode":
                    entry.mode ^= 0o100
                archive.addfile(entry, BytesIO(content))
            if variant == "link":
                extra = tarfile.TarInfo("probes/link")
                extra.type = tarfile.SYMTYPE
                extra.linkname = "../main.py"
                archive.addfile(extra)
        return archive_path, expected

    def test_archive_and_restore_verify_exact_preimage_without_extraction(self):
        good, expected = self.backup("good")
        guard.verify_archive(good, expected)
        guard.actual_tree(self.root, expected["files"])
        self.assertFalse((self.root / "probes/link").exists())
        leftover = self.root / "probes/runtime_import_evidence.py"
        leftover.write_bytes(b"inactive leftover")
        with self.assertRaisesRegex(guard.Hold, "UNREVIEWED_RECURSIVE_FILE"):
            guard.actual_tree(self.root, expected["files"])
        leftover.unlink()
        (self.root / "main.py").write_bytes(b"changed\n")
        with self.assertRaises(guard.Hold):
            guard.actual_tree(self.root, expected["files"])

    def test_preimage_archive_rejects_changed_member_mode_or_link(self):
        for variant, reason in (("corrupt", "ARCHIVE_PREIMAGE_BYTES_MISMATCH"), ("mode", "ARCHIVE_MEMBER_SIZE_OR_MODE"),
                                ("link", "ARCHIVE_EXTRA_PATH_LINK_OR_SPECIAL_FILE")):
            bad, original = self.backup(variant)
            with self.assertRaisesRegex(guard.Hold, reason):
                guard.verify_archive(bad, original)

    def test_checkout_cli_validates_explicit_manifest_sha(self):
        path = Path(self.temp.name) / "approved.json"
        payload = json.dumps(self.manifest).encode()
        path.write_bytes(payload)
        args = [sys.executable, "-I", "-B", str(_guard_path), "checkout",
                "--target", str(self.root), "--git-root", str(self.root), "--reviewed-commit", self.commit,
                "--manifest", str(path), "--manifest-sha256"]
        result = subprocess.run(args + [guard.digest(payload)], capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stdout)
        result = subprocess.run(args + ["f" * 64], capture_output=True, text=True, timeout=12)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["reason"], "APPROVED_MANIFEST_HASH_MISMATCH")


if __name__ == "__main__":
    unittest.main()

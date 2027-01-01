"""Local-only verification of Watchtower copy trees and preimage archives."""
import argparse
from hashlib import sha256
import json
import os
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tarfile

ROOT_FILES = {"main.py", "config.py", "storage.py", "alerter.py", "requirements.txt"}
ROOT_DIRS = {"probes", "templates"}
MAX_FILES = 512
MAX_BYTES = 32 * 1024 * 1024
HEX = re.compile(r"[a-f0-9]{64}\Z")
OID = re.compile(r"[a-f0-9]{40}\Z")
DEPLOY_LIST = re.compile(rb'^\$Files = @\(([^)\r\n]+)\)\s*$', re.MULTILINE)


class Hold(Exception):
    pass


def run_git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.DEVNULL, timeout=10)


def digest(data):
    return sha256(data).hexdigest()


def plain(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise Hold("LINK_OR_REPARSE_POINT")
    return info


def read_file(path, limit=MAX_BYTES):
    before = plain(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise Hold("FILE_TYPE_OR_SIZE")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        handle_before = os.fstat(stream.fileno())
        if not os.path.samestat(before, handle_before) or (before.st_size, before.st_mtime_ns) != (
            handle_before.st_size, handle_before.st_mtime_ns
        ):
            raise Hold("FILE_REPLACED_WHILE_OPENING")
        raw = stream.read(limit + 1)
        handle_after = os.fstat(stream.fileno())
    after = plain(path)
    if len(raw) != before.st_size or not same_stat(handle_before, handle_after) or not same_stat(before, after):
        raise Hold("FILE_CHANGED_WHILE_READING")
    return raw


def same_stat(left, right):
    return (left.st_dev, left.st_ino, left.st_size, left.st_mtime_ns, left.st_ctime_ns) == (
        right.st_dev, right.st_ino, right.st_size, right.st_mtime_ns, right.st_ctime_ns)


def path_allowed(relative):
    parsed = PurePosixPath(relative)
    return (str(parsed) == relative and not parsed.is_absolute() and ".." not in parsed.parts
            and "\\" not in relative and ":" not in relative
            and (relative in ROOT_FILES or len(parsed.parts) > 1 and parsed.parts[0] in ROOT_DIRS))


def expected_directories(paths):
    return ROOT_DIRS | {str(parent) for rel in paths for parent in PurePosixPath(rel).parents if str(parent) != "."}


def manifest_at(path, pin, schema):
    data = read_file(path, 256 * 1024)
    if digest(data) != pin:
        raise Hold("APPROVED_MANIFEST_HASH_MISMATCH")
    manifest = json.loads(data)
    if manifest["schema"] != schema:
        raise Hold("MANIFEST_SCHEMA")
    files = manifest["files"]
    if not isinstance(files, dict) or not ROOT_FILES <= files.keys() or not len(files) <= MAX_FILES:
        raise Hold("MANIFEST_SCOPE_OR_COUNT")
    keys = set()
    for name, row in files.items():
        if (not path_allowed(name) or name.casefold() in keys or type(row["size"]) is not int
                or not 0 <= row["size"] <= MAX_BYTES or not HEX.fullmatch(row["sha256"])):
            raise Hold("INVALID_MANIFEST_ENTRY")
        keys.add(name.casefold())
    if sum(item["size"] for item in files.values()) > MAX_BYTES:
        raise Hold("TOTAL_FILE_BYTES_LIMIT")
    return manifest


def actual_tree(root, expected):
    if not stat.S_ISDIR(plain(root).st_mode) or root.absolute() != root.resolve(strict=True):
        raise Hold("ROOT_MUST_BE_REGULAR_DIRECTORY")
    wanted_dirs = expected_directories(expected)
    observed = set()

    def visit(path, relative):
        info = plain(path)
        if stat.S_ISDIR(info.st_mode):
            if relative not in wanted_dirs:
                raise Hold("UNREVIEWED_RECURSIVE_DIRECTORY")
            for child in path.iterdir():
                visit(child, relative + "/" + child.name)
        elif stat.S_ISREG(info.st_mode):
            if relative not in expected:
                raise Hold("UNREVIEWED_RECURSIVE_FILE")
            if info.st_size != expected[relative]["size"]:
                raise Hold("RAW_WORKING_TREE_DRIFT")
            if "mode" in expected[relative] and stat.S_IMODE(info.st_mode) != expected[relative]["mode"]:
                raise Hold("RESTORE_MODE_DRIFT")
            raw = read_file(path, expected[relative]["size"])
            if len(raw) != expected[relative]["size"] or digest(raw) != expected[relative]["sha256"]:
                raise Hold("RAW_WORKING_TREE_DRIFT")
            observed.add(relative)
        else:
            raise Hold("UNREVIEWED_SPECIAL_FILE")
    for name in sorted(ROOT_FILES | ROOT_DIRS):
        visit(root / name, name)
    if observed != expected.keys():
        raise Hold("MISSING_APPROVED_FILES")


def release_files(repo, revision):
    if not isinstance(revision, str) or not OID.fullmatch(revision):
        raise Hold("EXACT_REVIEWED_COMMIT_REQUIRED")
    out = run_git(repo, "ls-tree", "-rz", "--full-tree", revision, "--", *sorted(ROOT_FILES | ROOT_DIRS))
    result = {}
    for item in out.decode("utf-8").strip("\0").split("\0"):
        header, path = item.split("\t", 1)
        mode, kind, oid = header.split()
        if mode not in {"100644", "100755"} or kind != "blob" or not path_allowed(path):
            raise Hold("GIT_TREE_TYPE_OR_PATH")
        result[path] = (mode, oid)
    return result


def verify_release(root, repo, revision, expected, staging=False):
    commit = run_git(repo, "rev-parse", "--verify", revision + "^{commit}").decode().strip()
    if revision != commit:
        raise Hold("RELEASE_REVISION_NOT_EXACT")
    if not staging and (root.resolve() != repo.resolve()
                        or run_git(repo, "rev-parse", "HEAD").decode().strip() != revision):
        raise Hold("CHECKOUT_HEAD_OR_ROOT_MISMATCH")
    script = run_git(repo, "show", revision + ":deploy.ps1")
    pinned_script = expected["deploy_ps1_git_sha256"]
    if digest(script) != pinned_script:
        raise Hold("DEPLOY_SCRIPT_DRIFT")
    if not staging:
        copy_script = read_file(root / "deploy.ps1")
        if copy_script.replace(b"\r\n", b"\n") != script:
            raise Hold("WORKTREE_DEPLOY_SCRIPT_DRIFT")
    match = DEPLOY_LIST.findall(script)
    if len(match) != 1 or set(re.findall(rb'"([^"]+)"', match[0])) != {p.encode() for p in ROOT_FILES | ROOT_DIRS}:
        raise Hold("COPY_ALLOWLIST_DRIFT")
    expected_files = expected["files"]
    git_files = release_files(repo, revision)
    if git_files.keys() != expected_files.keys():
        raise Hold("RELEASE_TREE_PATH_DRIFT")
    for name, (mode, oid) in git_files.items():
        canonical = run_git(repo, "cat-file", "blob", oid)
        row = expected_files[name]
        if row["git_sha256"] != digest(canonical) or row["git_mode"] != mode:
            raise Hold("REVIEWED_RELEASE_BLOB_DRIFT")
        eol = row["packaging"]
        if eol not in {"git_bytes", "crlf"} or (eol == "crlf" and (b"\r" in canonical or b"\0" in canonical)):
            raise Hold("INVALID_REVIEWED_EOL_PACKAGING")
        packaged = canonical if eol == "git_bytes" else canonical.replace(b"\n", b"\r\n")
        if digest(packaged) != row["sha256"] or len(packaged) != row["size"]:
            raise Hold("APPROVED_PACKAGING_MISMATCH")
    actual_tree(root, expected_files)


def verify_archive(path, expected):
    files = expected["files"]
    directories = expected_directories(files)
    names = set()
    found_dirs = set()
    with tarfile.open(fileobj=BytesIO(read_file(path)), mode="r|gz") as archive:
        for count, item in enumerate(archive, 1):
            if count > 2 * MAX_FILES or item.name in names or item.name in found_dirs:
                raise Hold("ARCHIVE_MEMBER_DUPLICATE_OR_LIMIT")
            if item.isdir() and item.name in directories:
                found_dirs.add(item.name)
                continue
            if item.type not in {tarfile.REGTYPE, tarfile.AREGTYPE} or item.name not in files:
                raise Hold("ARCHIVE_EXTRA_PATH_LINK_OR_SPECIAL_FILE")
            row = files[item.name]
            if item.size != row["size"] or item.mode & 0o7777 != row["mode"]:
                raise Hold("ARCHIVE_MEMBER_SIZE_OR_MODE")
            if digest(archive.extractfile(item).read()) != row["sha256"]:
                raise Hold("ARCHIVE_PREIMAGE_BYTES_MISMATCH")
            names.add(item.name)
    if names != files.keys() or found_dirs != directories:
        raise Hold("ARCHIVE_PREIMAGE_PATHS_INCOMPLETE")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=("checkout", "staged", "backup", "restored"))
    cli.add_argument("--target", type=Path, required=True)
    cli.add_argument("--manifest", type=Path, required=True)
    cli.add_argument("--manifest-sha256", required=True)
    cli.add_argument("--git-root", type=Path)
    cli.add_argument("--reviewed-commit")
    args = cli.parse_args()
    try:
        release = args.mode in {"checkout", "staged"}
        expected = manifest_at(args.manifest, args.manifest_sha256,
                               "watchtower-copy-set/2" if release else "watchtower-live-preimage/2")
        if release:
            verify_release(args.target, args.git_root, args.reviewed_commit, expected, args.mode == "staged")
        elif args.mode == "backup":
            verify_archive(args.target, expected)
        else:
            actual_tree(args.target, expected["files"])
        print(json.dumps({"status": "PASS_LOCAL_ONLY", "mode": args.mode, "members": len(expected["files"])}))
    except (Hold, ValueError, TypeError, AttributeError, KeyError, OSError, subprocess.SubprocessError, tarfile.TarError) as exc:
        reason = str(exc) if isinstance(exc, Hold) else "VERIFICATION_ERROR"
        print(json.dumps({"status": "HOLD", "reason": reason}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

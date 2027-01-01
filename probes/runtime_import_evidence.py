"""Single-use provenance evidence for modules already present at ordinary startup."""
import asyncio
import csv
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import sysconfig
import threading
import tempfile
from contextlib import contextmanager
import time
from base64 import urlsafe_b64encode
from email.parser import BytesParser
from importlib.machinery import ExtensionFileLoader, ModuleSpec, SourceFileLoader
from pathlib import Path
from types import ModuleType

PRIVATE_DIR = ".runtime-import-review"
EVENT = "watchtower_module_provenance_v1"
MEMBERS = {
    "anyio": "anyio",
    "certifi": "certifi",
    "cryptography": "cryptography",
    "cryptography.hazmat.bindings._rust": "cryptography",
    "jwt": "pyjwt",
    "starlette": "starlette",
    "urllib3": "urllib3",
}
DISTRIBUTIONS = frozenset(MEMBERS.values())
PIN_NAMES = {
    "main.py", "config.py", "probes/mac_health.py", "probes/runtime_import_evidence.py",
    "requirements.txt", "interpreter",
}
HEX32 = re.compile(r"[a-f0-9]{32}\Z")
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"[0-9][0-9A-Za-z.!+_-]{0,39}\Z")
MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_OUTPUT_BYTES = 6144
MAX_SCAN_ENTRIES = 2048


class Incomplete(Exception):
    """The caller may report the fixed reason code without exposing paths."""


class PublicationUncertain(Incomplete):
    """A failed write could not be rolled back durably. Keep the fence closed."""


def read_limited(path, limit):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
            raise Incomplete("FILE_LIMIT_OR_TYPE")
        contents = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        if len(contents) != before.st_size or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
            before.st_size, before.st_mtime_ns, before.st_ctime_ns
        ):
            raise Incomplete("FILE_CHANGED")
        return contents


def unique_json_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Incomplete("DUPLICATE_PERMIT_KEY")
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private(path, owner, mode, type_check):
    info = path.lstat()
    if not type_check(info.st_mode) or info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode:
        raise Incomplete("UNSAFE_PRIVATE_EVIDENCE_PATH")


WAIT_SECONDS = 90
POLL_SECONDS = 0.25
UNIT = "watchtower.service"
IDENTITY_KEYS = {"pid", "invocation_id", "start_ticks", "unit"}


class CaptureControl:
    def __init__(self):
        self.stop = threading.Event()
        self.publication = threading.Lock()
        self.started = threading.Lock()
        self.finished = threading.Event()
        self.claimed = None

    def acknowledge_stop(self):
        if not self.stop.is_set() or not self.finished.is_set():
            return False
        if not self.publication.acquire(blocking=False):
            return False
        try:
            if self.claimed is not None:
                directory, ticket = self.claimed
                with fence(directory):
                    revoked(directory, ticket, "STOP_ACKNOWLEDGED")
            return True
        except (Incomplete, OSError):
            return False
        finally:
            self.publication.release()


async def stop_capture(control, worker, timeout=2):
    """Request stop immediately. A budget expiry is never a stop acknowledgement."""
    control.stop.set()
    end = asyncio.get_running_loop().time() + timeout
    if worker is not None and not worker.done():
        await asyncio.wait({worker}, timeout=timeout)
    left = end - asyncio.get_running_loop().time()
    if not control.finished.is_set() or left <= 0:
        return False
    if control.claimed is None:
        return control.acknowledge_stop()
    stopper = asyncio.create_task(asyncio.to_thread(control.acknowledge_stop))
    completed, _ = await asyncio.wait({stopper}, timeout=left)
    return stopper in completed and stopper.result()


@contextmanager
def fence(directory):
    private(directory, os.geteuid(), 0o700, stat.S_ISDIR)
    path = directory / ".publication-lock"
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        raise Incomplete("PUBLICATION_FENCE_BUSY") from None
    lock_id = path.stat().st_ino
    uncertain = False
    try:
        yield
    except PublicationUncertain:
        uncertain = True
        raise
    finally:
        if not uncertain and path.lstat().st_ino == lock_id:
            path.rmdir()


def load_private(directory, name, limit=32768):
    owner = os.geteuid()
    private(directory, owner, 0o700, stat.S_ISDIR)
    path = directory / name
    private(path, owner, 0o600, stat.S_ISREG)
    before = path.lstat()
    raw = read_limited(path, limit)
    after = path.lstat()
    identity = (before.st_dev, before.st_ino, before.st_ctime_ns, digest(raw))
    if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
        raise Incomplete("PRIVATE_FILE_REPLACED")
    return json.loads(raw, object_pairs_hook=unique_json_keys), identity


def valid_id(value):
    return (isinstance(value, dict) and set(value) == IDENTITY_KEYS and value["unit"] == UNIT
            and type(value["pid"]) is int and value["pid"] > 1
            and isinstance(value["invocation_id"], str) and HEX32.fullmatch(value["invocation_id"])
            and type(value["start_ticks"]) is int and value["start_ticks"] > 0)


def proc_metadata(name, pid="self"):
    with (Path("/proc") / str(pid) / name).open("rb") as source:
        value = source.read(8193)
    if len(value) > 8192:
        raise Incomplete("PROCESS_METADATA_LIMIT")
    return value.decode("ascii")


def current_identity():
    raw = proc_metadata("stat").rsplit(") ", 1)[-1]
    groups = proc_metadata("cgroup").splitlines()
    if not any(line.split(":", 2)[-1] == "/system.slice/" + UNIT for line in groups):
        raise Incomplete("NOT_NAMED_UNIT")
    identity = {"pid": os.getpid(), "invocation_id": os.getenv("INVOCATION_ID", ""),
                "start_ticks": int(raw.split()[19]), "unit": UNIT}
    if not valid_id(identity):
        raise Incomplete("INVALID_INVOCATION_IDENTITY")
    return identity


def as_hex(value):
    return isinstance(value, str) and bool(HEX64.fullmatch(value))


NANOSECOND = 1_000_000_000
CLOCK_KEYS = {"wall_ns", "boot_ns"}
STAGE_KEYS = {"schema", "ticket", "before", "from_utc", "until_utc", "from_boot_ns", "until_boot_ns",
              "boot_id_sha256", "pins", "expected_sha256"}
PERMIT_KEYS = {"schema", "ticket", "stage_sha256", "identity", "until_utc", "until_boot_ns"}


def boot_id_hash():
    with Path("/proc/sys/kernel/random/boot_id").open("rb") as source:
        raw = source.read(65).strip()
    if not re.fullmatch(rb"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", raw):
        raise Incomplete("INVALID_BOOT_IDENTITY")
    return digest(raw)


def clock():
    return {"wall_ns": time.time_ns(), "boot_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME)}


def valid_clock(value):
    return (isinstance(value, dict) and set(value) == CLOCK_KEYS
            and all(type(v) is int and 0 < v < 2**63 for v in value.values()))


def before_or_at(earlier, later):
    return all(earlier[key] <= later[key] for key in CLOCK_KEYS)


def within(now, lower, upper):
    return before_or_at(lower, now) and all(now[key] < upper[key] for key in CLOCK_KEYS)


def stage_start(stage):
    return {"wall_ns": stage["from_utc"] * NANOSECOND, "boot_ns": stage["from_boot_ns"]}


def expiry(window):
    return {"wall_ns": window["until_utc"] * NANOSECOND, "boot_ns": window["until_boot_ns"]}


def capture_expiry(permit, started):
    return {key: min(value, started[key] + WAIT_SECONDS * NANOSECOND) for key, value in expiry(permit).items()}


def stage_at(directory, identity, now):
    stage, stamp = load_private(directory, "stage.json")
    if not isinstance(stage, dict) or set(stage) != STAGE_KEYS:
        raise Incomplete("INVALID_STAGE")
    if (type(stage["schema"]) is not int or stage["schema"] != 4 or not isinstance(stage["ticket"], str) or not HEX32.fullmatch(stage["ticket"])
            or any(type(stage[k]) is not int for k in ("from_utc", "until_utc", "from_boot_ns", "until_boot_ns"))
            or not as_hex(stage["boot_id_sha256"]) or stage["boot_id_sha256"] != boot_id_hash()):
        raise Incomplete("INVALID_STAGE_OR_BOOT")
    start, end = stage_start(stage), expiry(stage)
    if (not valid_clock(start) or not valid_clock(end) or not within(now, start, end)
            or any(end[k] - start[k] > 900 * NANOSECOND for k in CLOCK_KEYS)):
        raise Incomplete("STAGE_OUTSIDE_WINDOW")
    if not valid_id(stage["before"]) or stage["before"]["invocation_id"] == identity["invocation_id"]:
        raise Incomplete("OLD_OR_INVALID_INVOCATION")
    if (not isinstance(stage["pins"], dict) or set(stage["pins"]) != PIN_NAMES
            or not all(as_hex(v) for v in stage["pins"].values())):
        raise Incomplete("INVALID_SOURCE_PINS")
    if not as_hex(stage["expected_sha256"]):
        raise Incomplete("INVALID_EXPECTED_PROVENANCE_PIN")
    return stage, stamp


def check_permit(permit, stage, stamp, identity, now):
    if (not isinstance(permit, dict) or set(permit) != PERMIT_KEYS
            or type(permit["schema"]) is not int or permit["schema"] != 4
            or permit["ticket"] != stage["ticket"] or permit["stage_sha256"] != stamp[-1]
            or not valid_id(permit["identity"]) or permit["identity"] != identity
            or type(permit["until_utc"]) is not int or type(permit["until_boot_ns"]) is not int):
        raise Incomplete("PERMIT_NOT_VALID_FOR_THIS_INVOCATION")
    end = expiry(permit)
    if not valid_clock(end) or not before_or_at(end, expiry(stage)) or not within(now, stage_start(stage), end):
        raise Incomplete("PERMIT_OUTSIDE_DUAL_CLOCK_WINDOW")


def member_path(label, path):
    return (isinstance(path, str) and len(path) <= 200 and re.fullmatch(r"[A-Za-z0-9_./-]+", path)
            and path.split("/")[0] == label.split(".")[0]
            and all(p and p not in {".", ".."} for p in path.split("/")))


def lease_at(directory, identity, stage_stamp, deadline, control):
    if control.stop.is_set() or time.monotonic() >= deadline:
        raise Incomplete("CANCELLED_OR_TIMED_OUT")
    now = clock()
    stage, current_stamp = stage_at(directory, identity, now)
    if current_stamp != stage_stamp:
        raise Incomplete("STAGE_REPLACED")
    if os.path.lexists(directory / ("revoked-" + stage["ticket"])):
        raise Incomplete("TICKET_REVOKED")
    permit, permit_stamp = load_private(directory, "permit.json")
    check_permit(permit, stage, stage_stamp, identity, now)
    expected, expected_stamp = load_private(directory, "expected.json")
    if expected_stamp[-1] != stage["expected_sha256"]:
        raise Incomplete("EXPECTED_PROVENANCE_REPLACED")
    if (not isinstance(expected, dict) or set(expected) != {"site_root_sha256", "members"}
            or not as_hex(expected["site_root_sha256"])):
        raise Incomplete("INVALID_EXPECTED_PROVENANCE")
    if not isinstance(expected["members"], dict) or set(expected["members"]) != MEMBERS.keys():
        raise Incomplete("EXPECTED_MEMBER_SCOPE_MISMATCH")
    for label, row in expected["members"].items():
        if (not isinstance(row, dict)
                or set(row) != {"site_relative_member", "origin_file_sha256", "version", "metadata_sha256", "record_sha256"}
                or not all(as_hex(row[key]) for key in ("origin_file_sha256", "metadata_sha256", "record_sha256"))
                or not isinstance(row["version"], str) or not VERSION.fullmatch(row["version"])
                or not member_path(label, row["site_relative_member"])):
            raise Incomplete("INVALID_EXPECTED_MEMBER")
    return stage, permit, expected, (current_stamp, permit_stamp, expected_stamp)


def sync_directory(directory):
    if os.name == "posix":
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def claim(directory, ticket, identity, prefix="used-"):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(directory / (prefix + ticket), flags, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "wb") as output:
        output.write(json.dumps(identity, sort_keys=True).encode("ascii"))
        output.flush()
        os.fsync(output.fileno())
    sync_directory(directory)
    return True


def write_temporary(directory, data):
    fd, name = tempfile.mkstemp(prefix=".evidence-", dir=directory)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return path

def checked_site(app, search_path):
    prefix = Path(sys.prefix).resolve(strict=True)
    if prefix == Path(sys.base_prefix).resolve(strict=True):
        raise Incomplete("VENV_NOT_ACTIVE")
    configured = Path(sysconfig.get_path("purelib"))
    site = configured.resolve(strict=True)
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    if site != prefix / "lib" / version / "site-packages" or not site.is_dir():
        raise Incomplete("SITE_ROOT_UNAPPROVED")
    stdlib = Path(sysconfig.get_path("stdlib")).resolve(strict=True)
    stock_zip = stdlib.parent / f"python{sys.version_info.major}{sys.version_info.minor}.zip"
    if len(search_path) > 16 or any(not isinstance(entry, str) for entry in search_path):
        raise Incomplete("IMPORT_PATH_LIMIT_OR_TYPE")
    roots = {Path(entry or ".").resolve() for entry in search_path}
    if site not in roots or not roots <= {app, site, stdlib, stdlib / "lib-dynload", stock_zip}:
        raise Incomplete("UNAPPROVED_IMPORT_SEARCH_ROOT")
    return configured, site, len(roots)


def distribution_dirs(site):
    index = {name: [] for name in DISTRIBUTIONS}
    with os.scandir(site) as entries:
        for count, entry in enumerate(entries, 1):
            if count > MAX_SCAN_ENTRIES:
                raise Incomplete("DISTRIBUTION_SCAN_LIMIT")
            root = entry.name.lower().split("-", 1)[0]
            if root in index and entry.name.endswith(".dist-info"):
                index[root].append(Path(entry.path))
    return index


def normalized_member(filename, configured, site, label):
    path = Path(filename)
    if not path.is_absolute() or ".." in path.parts:
        raise Incomplete("ORIGIN_PATH_INVALID")
    for prefix in (configured, site):
        if path.is_relative_to(prefix):
            relative = path.relative_to(prefix)
            break
    else:
        raise Incomplete("ORIGIN_OUTSIDE_SITE")
    if not relative.parts or relative.parts[0] != label.split(".", 1)[0]:
        raise Incomplete("ORIGIN_PACKAGE_MISMATCH")
    cursor = site
    for part in relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise Incomplete("ORIGIN_SYMLINK")
    if cursor.resolve(strict=True) != cursor:
        raise Incomplete("ORIGIN_DISPLACED")
    return cursor, relative.as_posix()


def module_identity(module, label):
    if type(module) is not ModuleType:
        raise Incomplete("NOT_A_MODULE")
    attrs = vars(module)
    spec = attrs.get("__spec__")
    filename = attrs.get("__file__")
    if (
        type(spec) is not ModuleSpec or spec.name != label or attrs.get("__name__") != label
        or type(spec.loader) not in (SourceFileLoader, ExtensionFileLoader)
        or not spec.has_location or spec.loader.name != label
        or not isinstance(filename, str) or filename != spec.origin or spec.loader.path != filename
    ):
        raise Incomplete("MODULE_SPEC_OR_NAMESPACE")
    version = attrs.get("__version__")
    return filename, version if type(version) is str and VERSION.fullmatch(version) else None


def distribution_identity(distribution, choices, site):
    if len(choices) != 1:
        raise Incomplete("DISTRIBUTION_MISSING_OR_AMBIGUOUS")
    directory = choices[0]
    if directory.is_symlink() or directory.resolve(strict=True).parent != site:
        raise Incomplete("DISTRIBUTION_PATH_UNAPPROVED")
    metadata = read_limited(directory / "METADATA", 256 * 1024)
    parsed = BytesParser().parsebytes(metadata)
    name, version = parsed.get("Name", ""), parsed.get("Version", "")
    if len(parsed.get_all("Name", [])) != 1 or len(parsed.get_all("Version", [])) != 1:
        raise Incomplete("DISTRIBUTION_METADATA_FIELDS")
    if name.lower().replace("_", "-") != distribution or not VERSION.fullmatch(version):
        raise Incomplete("DISTRIBUTION_METADATA_IDENTITY")
    record = read_limited(directory / "RECORD", 512 * 1024)
    return version, metadata, record


def collect(modules, configured, site, deadline, stop=None):
    distributions = distribution_dirs(site)
    bound = {}
    remaining = MAX_FILE_BYTES
    evidence = {}
    for label, distribution in MEMBERS.items():
        if label not in modules:
            evidence[label] = {"status": "not_observed"}
            continue
        try:
            if time.monotonic() >= deadline or (stop is not None and stop.is_set()):
                raise Incomplete("TIME_LIMIT")
            filename, loaded_version = module_identity(modules[label], label)
            path, relative = normalized_member(filename, configured, site, label)
            if distribution not in bound:
                bound[distribution] = distribution_identity(distribution, distributions[distribution], site)
            version, metadata, record = bound[distribution]
            if loaded_version is not None and loaded_version != version:
                raise Incomplete("LOADED_VERSION_CONFLICT")
            rows = [row for row in csv.reader(io.StringIO(record.decode("utf-8"))) if row and row[0] == relative]
            if len(rows) != 1 or len(rows[0]) != 3:
                raise Incomplete("MEMBER_RECORD_MISSING_OR_AMBIGUOUS")
            _, expected_hash, size = rows[0]
            if not size.isascii() or not size.isdecimal() or len(size) > 9 or int(size) > remaining:
                raise Incomplete("MEMBER_BYTE_LIMIT")
            body = read_limited(path, int(size))
            remaining -= len(body)
            checksum = hashlib.sha256(body)
            encoded = "sha256=" + urlsafe_b64encode(checksum.digest()).decode("ascii").rstrip("=")
            if len(body) != int(size) or encoded != expected_hash:
                raise Incomplete("MEMBER_RECORD_MISMATCH")
            evidence[label] = {
                "status": "loaded_origin_file_verified",
                "distribution": distribution,
                "distribution_version": version,
                "module_reported_version": loaded_version,
                "site_relative_member": relative,
                "origin_file_sha256": checksum.hexdigest(),
                "metadata_sha256": digest(metadata),
                "record_sha256": digest(record),
            }
        except Incomplete as exc:
            evidence[label] = {"status": "unverified", "reason": str(exc)}
        except (OSError, ValueError, UnicodeError, csv.Error):
            evidence[label] = {"status": "unverified", "reason": "EVIDENCE_READ_FAILED"}
    return evidence


def markers():
    uname = os.uname()
    return {
        "implementation_name": sys.implementation.name,
        "python_version": f"{sys.version_info.major}.{sys.version_info.minor}",
        "python_full_version": ".".join(map(str, sys.version_info[:3])),
        "os_name": os.name,
        "sys_platform": sys.platform,
        "platform_machine": uname.machine if uname.machine in {"x86_64", "aarch64"} else "other",
        "platform_system": "Linux",
    }



def source_pins(app):
    proc_exe = Path("/proc/self/exe")
    paths = {name: app / name for name in PIN_NAMES - {"interpreter"}}
    paths["interpreter"] = proc_exe.resolve(strict=True)
    result = {name: digest(read_limited(path, MAX_FILE_BYTES)) for name, path in paths.items()}
    if not os.path.samestat(proc_exe.stat(), paths["interpreter"].stat()):
        raise Incomplete("EXECUTABLE_IDENTITY_DRIFT")
    return result


def verify_expected(evidence, expected):
    for label, row in evidence.items():
        if row["status"] != "loaded_origin_file_verified":
            continue
        bound = expected["members"][label]
        expected_values = {key: row[key] for key in
                           ("site_relative_member", "origin_file_sha256", "metadata_sha256", "record_sha256")}
        expected_values["version"] = row["distribution_version"]
        if bound != expected_values:
            evidence[label] = {"status": "unverified", "reason": "INDEPENDENT_MEMBER_PIN_MISMATCH"}
    return evidence


def wait_for_lease(directory, identity, stamp, deadline, control):
    while not control.stop.is_set() and time.monotonic() < deadline:
        try:
            with fence(directory):
                return lease_at(directory, identity, stamp, deadline, control)
        except FileNotFoundError:
            pass
        except Incomplete as exc:
            if str(exc) != "PUBLICATION_FENCE_BUSY":
                raise
        control.stop.wait(min(POLL_SECONDS, max(0, deadline - time.monotonic())))
    raise Incomplete("CANCELLED_OR_TIMED_OUT")


@contextmanager
def provisional_bytes(directory, data):
    temp = write_temporary(directory, data)
    try:
        yield temp
    finally:
        try:
            temp.unlink(missing_ok=True)
        except OSError:
            pass  # A private temporary name is never eligible.


def link_private(directory, name, temp):
    final = directory / name
    os.link(temp, final)
    try:
        sync_directory(directory)
    except OSError:
        try:
            final.unlink()
            sync_directory(directory)
        except OSError as error:
            raise PublicationUncertain("PUBLICATION_ROLLBACK_UNCERTAIN") from error
        raise


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def revoked(directory, ticket, reason):
    # A negative veto is the only terminal state ever written by the collector.
    try:
        claim(directory, ticket, {"state": "revoked", "reason": reason}, prefix="revoked-")
    except OSError as exc:
        raise PublicationUncertain("REVOCATION_DURABILITY_UNCERTAIN") from exc


def lease_hashes(stamps):
    return dict(zip(("stage_sha256", "permit_sha256", "expectations_sha256"), (stamp[-1] for stamp in stamps)))


POSITIVE_KEYS = {
    "status", "distribution", "distribution_version", "module_reported_version",
    "site_relative_member", "origin_file_sha256", "metadata_sha256", "record_sha256",
}
MEMBER_HOLD_REASONS = {
    "NOT_A_MODULE", "MODULE_SPEC_OR_NAMESPACE", "ORIGIN_PATH_INVALID", "ORIGIN_OUTSIDE_SITE",
    "ORIGIN_PACKAGE_MISMATCH", "ORIGIN_SYMLINK", "ORIGIN_DISPLACED", "DISTRIBUTION_MISSING_OR_AMBIGUOUS",
    "DISTRIBUTION_PATH_UNAPPROVED", "DISTRIBUTION_METADATA_FIELDS", "DISTRIBUTION_METADATA_IDENTITY",
    "FILE_LIMIT_OR_TYPE", "FILE_CHANGED", "TIME_LIMIT", "LOADED_VERSION_CONFLICT",
    "MEMBER_RECORD_MISSING_OR_AMBIGUOUS", "MEMBER_BYTE_LIMIT", "MEMBER_RECORD_MISMATCH",
    "EVIDENCE_READ_FAILED", "INDEPENDENT_MEMBER_PIN_MISMATCH",
}
CANDIDATE_KEYS = {
    "schema", "state", "identity", "ticket", "boot_id_sha256", "lease", "claim_sha256", "source_pins",
    "started", "sampled", "valid_until", "markers", "import_root_count", "members",
}


def validate_markers(values):
    if (not isinstance(values, dict) or set(values) != {
        "implementation_name", "python_version", "python_full_version",
        "os_name", "sys_platform", "platform_machine", "platform_system",
    } or values["implementation_name"] != "cpython" or values["os_name"] != "posix"
            or values["sys_platform"] != "linux" or values["platform_system"] != "Linux"
            or not isinstance(values["platform_machine"], str)
            or values["platform_machine"] not in {"x86_64", "aarch64", "other"}
            or not isinstance(values["python_full_version"], str)
            or not re.fullmatch(r"3\.10\.[0-9]{1,3}", values["python_full_version"])
            or values["python_version"] != "3.10"):
        raise Incomplete("CAPTURE_MARKER_SCHEMA")


def validate_members(members, expected):
    if not isinstance(members, dict) or set(members) != MEMBERS.keys():
        raise Incomplete("CAPTURE_MEMBER_SCOPE")
    positives = []
    for label, row in members.items():
        if not isinstance(row, dict):
            raise Incomplete("CAPTURE_MEMBER_SCHEMA")
        status = row.get("status")
        if status == "not_observed" and set(row) == {"status"}:
            continue
        if (status == "unverified" and set(row) == {"status", "reason"}
                and isinstance(row["reason"], str) and row["reason"] in MEMBER_HOLD_REASONS):
            continue
        if status != "loaded_origin_file_verified" or set(row) != POSITIVE_KEYS:
            raise Incomplete("CAPTURE_MEMBER_SCHEMA")
        bound = expected["members"][label]
        if (row["distribution"] != MEMBERS[label] or not member_path(label, row["site_relative_member"])
                or row["site_relative_member"] != bound["site_relative_member"]
                or row["distribution_version"] != bound["version"]
                or (row["module_reported_version"] is not None and row["module_reported_version"] != bound["version"])
                or any(row[key] != bound[key] for key in ("origin_file_sha256", "metadata_sha256", "record_sha256"))):
            raise Incomplete("CAPTURE_MEMBER_PROVENANCE")
        positives.append(label)
    return positives


def checked_capture(directory, identity, lease, candidate, now):
    stage, permit, expected, stamps = lease
    ticket = stage["ticket"]
    binding = lease_hashes(stamps)
    used, used_stamp = load_private(directory, "used-" + ticket, 4096)
    if (not isinstance(used, dict) or set(used) != {"identity", "ticket", "boot_id_sha256", "lease", "started", "claimed"}
            or not valid_id(used["identity"]) or used["identity"] != identity or used["ticket"] != ticket or used["lease"] != binding
            or used["boot_id_sha256"] != stage["boot_id_sha256"]
            or not all(valid_clock(used[key]) for key in ("started", "claimed"))):
        raise Incomplete("CAPTURE_CLAIM_SCHEMA")
    if (not isinstance(candidate, dict) or set(candidate) != CANDIDATE_KEYS
            or type(candidate["schema"]) is not int or candidate["schema"] != 4
            or candidate["state"] != "provisional" or not valid_id(candidate["identity"]) or candidate["identity"] != identity
            or candidate["ticket"] != ticket or candidate["boot_id_sha256"] != stage["boot_id_sha256"]
            or candidate["lease"] != binding or candidate["claim_sha256"] != used_stamp[-1]
            or candidate["source_pins"] != stage["pins"] or type(candidate["import_root_count"]) is not int
            or not 1 <= candidate["import_root_count"] <= 16
            or not all(valid_clock(candidate[key]) for key in ("started", "sampled", "valid_until"))):
        raise Incomplete("CAPTURE_ENVELOPE_SCHEMA")
    validate_markers(candidate["markers"])
    end = capture_expiry(permit, used["started"])
    if (candidate["started"] != used["started"] or candidate["valid_until"] != end
            or not before_or_at(stage_start(stage), used["started"])
            or not before_or_at(used["started"], used["claimed"])
            or not before_or_at(used["claimed"], candidate["sampled"])
            or not within(now, candidate["sampled"], end)):
        raise Incomplete("CAPTURE_DUAL_CLOCK_WINDOW")
    return validate_members(candidate["members"], expected)


def publish(directory, identity, lease, deadline, control, result):
    stage, _, _, stamps = lease
    payload = canonical_json(result)
    if len(payload) > MAX_OUTPUT_BYTES:
        raise Incomplete("OUTPUT_LIMIT")
    ticket = stage["ticket"]
    with provisional_bytes(directory, payload) as temp, fence(directory), control.publication:
        if (current_identity() != identity
                or lease_at(directory, identity, stamps[0], deadline, control)[3] != stamps):
            raise Incomplete("INSTANCE_OR_LEASE_CHANGED_BEFORE_WRITE")
        checked_capture(directory, identity, lease, result, clock())
        link_private(directory, "candidate-" + ticket + ".json", temp)
        try:
            # The single write is always provisional. A fence can be released
            # only after post-sync reconciliation or a durable negative veto.
            if (current_identity() != identity
                    or lease_at(directory, identity, stamps[0], deadline, control)[3] != stamps):
                raise Incomplete("INSTANCE_OR_LEASE_CHANGED_DURING_WRITE")
            if control.stop.is_set():
                raise Incomplete("STOPPED_DURING_WRITE")
            checked_capture(directory, identity, lease, result, clock())
            if control.stop.is_set() or not within(clock(), result["sampled"], result["valid_until"]):
                raise Incomplete("WRITE_COMPLETION_NOT_RECONCILED")
        except BaseException:
            revoked(directory, ticket, "WRITE_NOT_RECONCILED")
            raise


def selected_unit_still_active(identity):
    names = ("MainPID", "InvocationID", "ActiveState", "SubState")
    raw = subprocess.check_output(
        ["/usr/bin/systemctl", "show", UNIT, *("--property=" + name for name in names)],
        stderr=subprocess.DEVNULL, timeout=2, text=True,
    )
    fields = dict(line.split("=", 1) for line in raw.splitlines())
    if fields != {"MainPID": str(identity["pid"]), "InvocationID": identity["invocation_id"],
                  "ActiveState": "active", "SubState": "running"}:
        return False
    ticks = proc_metadata("stat", identity["pid"]).rsplit(") ", 1)[-1].split()[19]
    return int(ticks) == identity["start_ticks"]


def review_result(directory, identity):
    """The only affirmative evidence boundary, under the operator's shared fence."""
    control = CaptureControl()
    deadline = time.monotonic() + 3
    if not valid_id(identity) or not selected_unit_still_active(identity):
        raise Incomplete("OPERATOR_SELECTED_SERVICE_NOT_ACTIVE")
    stage, stamp = stage_at(directory, identity, clock())
    lease = lease_at(directory, identity, stamp, deadline, control)
    ticket = stage["ticket"]
    name = "candidate-" + ticket + ".json"
    candidate, candidate_stamp = load_private(directory, name, MAX_OUTPUT_BYTES)
    if not selected_unit_still_active(identity):
        raise Incomplete("OPERATOR_SELECTED_SERVICE_CHANGED")
    if lease_at(directory, identity, stamp, deadline, control)[3] != lease[3] or load_private(
        directory, name, MAX_OUTPUT_BYTES
    )[1] != candidate_stamp:
        raise Incomplete("LEASE_OR_CANDIDATE_CHANGED_DURING_REVIEW")
    positives = checked_capture(directory, identity, lease, candidate, clock())
    reviewed = clock()
    if not positives or not within(reviewed, candidate["sampled"], candidate["valid_until"]) or time.monotonic() >= deadline:
        raise Incomplete("NO_REVIEWABLE_POSITIVE_MEMBER_OR_REVIEW_TIMEOUT")
    return {"schema": 4, "status": "BOUND_FOR_INDEPENDENT_REVIEW_ONLY", "ticket": ticket, "identity": identity,
            "candidate_sha256": candidate_stamp[-1], "claim_sha256": candidate["claim_sha256"],
            "lease": candidate["lease"], "boot_id_sha256": stage["boot_id_sha256"],
            "positive_members": positives, "reviewed": reviewed, "valid_until": candidate["valid_until"]}


def record_once(app, control):
    """Wait once for approval of this ordinary startup; never run a periodic job."""
    if not control.started.acquire(blocking=False):
        return
    directory = app / PRIVATE_DIR
    deadline = time.monotonic() + WAIT_SECONDS
    try:
        if sys.platform != "linux" or control.stop.is_set():
            return
        started = clock()
        identity = current_identity()
        _, stamp = stage_at(directory, identity, started)
        lease = wait_for_lease(directory, identity, stamp, deadline, control)
        stage, permit, expected, stamps = lease
        pinned = source_pins(app)
        if pinned != stage["pins"]:
            raise Incomplete("SOURCE_OR_INTERPRETER_PIN_MISMATCH")
        configured, site, root_count = checked_site(app, tuple(sys.path))
        if digest(str(site).encode()) != expected["site_root_sha256"]:
            raise Incomplete("SITE_ROOT_PIN_MISMATCH")
        ticket = stage["ticket"]
        binding = lease_hashes(stamps)
        end = capture_expiry(permit, started)
        with fence(directory):
            if (current_identity() != identity
                    or lease_at(directory, identity, stamp, deadline, control)[3] != stamps):
                raise Incomplete("INSTANCE_OR_LEASE_CHANGED_BEFORE_CLAIM")
            claimed = clock()
            if not within(claimed, started, end):
                raise Incomplete("CLAIM_OUTSIDE_DUAL_CLOCK_WINDOW")
            claim_record = {"identity": identity, "ticket": ticket, "boot_id_sha256": stage["boot_id_sha256"],
                            "lease": binding, "started": started, "claimed": claimed}
            if not claim(directory, ticket, claim_record):
                return
            control.claimed = (directory, ticket)
            _, claim_stamp = load_private(directory, "used-" + ticket, 4096)
        modules = {name: sys.modules[name] for name in MEMBERS if name in sys.modules}
        sampled = clock()
        members = collect(modules, configured, site, min(deadline, time.monotonic() + 3), control.stop)
        result = {"schema": 4, "state": "provisional", "identity": identity, "ticket": ticket,
                  "boot_id_sha256": stage["boot_id_sha256"], "source_pins": pinned, "lease": binding,
                  "claim_sha256": claim_stamp[-1], "started": started, "sampled": sampled, "valid_until": end,
                  "markers": markers(), "import_root_count": root_count, "members": verify_expected(members, expected)}
        if source_pins(app) != pinned:
            raise Incomplete("SOURCE_PIN_DRIFT_DURING_CAPTURE")
        publish(directory, identity, lease, deadline, control, result)
    except Exception:
        # Preserve ordinary startup. A missing, rejected or provisional file is not an admission.
        return
    finally:
        control.finished.set()


def operator(action, directory):
    """Local to the named service host, only when separately authorized."""
    if sys.platform != "linux":
        raise Incomplete("OPERATOR_REQUIRES_LINUX")
    with fence(directory):
        if action == "disarm":
            stage, _ = load_private(directory, "stage.json")
            ticket = stage["ticket"]
            if not isinstance(ticket, str) or not HEX32.fullmatch(ticket):
                raise Incomplete("OPERATOR_INVALID_TICKET")
            revoked(directory, ticket, "OPERATOR_DISARM")
            (directory / "permit.json").unlink(missing_ok=True)
            sync_directory(directory)
            return
        if action not in {"arm", "review"}:
            raise Incomplete("UNKNOWN_OPERATOR_ACTION")
        data = sys.stdin.buffer.read(4097)
        if len(data) > 4096:
            raise Incomplete("PERMIT_BYTE_LIMIT")
        permit = json.loads(data, object_pairs_hook=unique_json_keys)
        if action == "review":
            if not valid_id(permit):
                raise Incomplete("OPERATOR_INVALID_IDENTITY")
            return review_result(directory, permit)
        identity = permit["identity"]
        if not valid_id(identity):
            raise Incomplete("OPERATOR_INVALID_IDENTITY")
        stage, stamp = stage_at(directory, identity, clock())
        check_permit(permit, stage, stamp, identity, clock())
        temp = write_temporary(directory, data)
        try:
            # Refuse a second arm. Disarm is explicit and serialized with publication.
            if (directory / ("used-" + stage["ticket"])).exists() or os.path.lexists(directory / ("revoked-" + stage["ticket"])):
                raise Incomplete("TICKET_ALREADY_CLAIMED_OR_REVOKED")
            os.link(temp, directory / "permit.json")
            sync_directory(directory)
        finally:
            temp.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2:
            raise Incomplete("OPERATOR_ARGUMENT_COUNT")
        result = operator(sys.argv[1], Path(__file__).resolve().parents[1] / PRIVATE_DIR)
        if result is not None:
            print(json.dumps(result, sort_keys=True))
    except (Incomplete, OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError):
        sys.exit("WATCHTOWER_IMPORT_OPERATOR_HOLD")

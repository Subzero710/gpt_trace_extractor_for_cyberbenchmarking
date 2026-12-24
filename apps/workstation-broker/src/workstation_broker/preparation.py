# GPT_TRACE_PERSISTENT_TEMPLATE_RESUME_V1
"""Finite admin-only local preparation jobs. Durable identity, no command RPC.

One inherited flock protects the whole build across broker restarts. The child
claims its PID/start-time/session before constructing anything. A lost response
is rediscovered by ID; only an explicit later fetch may retry a proved-dead job.
"""
from __future__ import annotations
import contextlib
import ctypes
import errno
import fcntl
import hashlib
import importlib.util
import json
import logging
import math
import os
import select
import shutil
import signal
import subprocess
import stat
import struct
import sys
import tempfile
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace

from gpt_trace_transport.operation_watch import host_operation
from gpt_trace_transport.object_store import ObjectStore
from gpt_trace_transport.local_templates import (ROOT, SHA, atomic_json, canonical,
    file_signature, golden_dependency_identity, safe, activate, FETCH_SOURCE_FILES,
    digest, relative as pool_relative, pool_acquisition,
    fetch_runtime_executables, fetch_runtime_build_identity_path,
    verify_fetch_runtime_build_identity, pool_contract, seal,
    sync_directory, namespace_rx_bytes, namespace_rx_delta, fetch_download_limit, FETCH_BUDGET_EXIT_CODE, NATIVE_METADATA_EXIT_CODE)

from workstation_broker.preparation_resources import JobScope, source_containers, remove_source_containers

TERMINAL = frozenset({"ready", "failed", "interrupted", "canceled"})
PHASES = TERMINAL | {"starting", "running", "validating"}

def locked_python_minors(source_root):
    lock = Path(source_root) / "apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/conda-lock.json"
    payload = json.loads(lock.read_bytes())
    values = sorted({".".join(str(item["version"]).split(".")[:2])
                     for item in payload.get("artifacts", {}).values()
                     if item.get("name") == "python"})
    if not values:
        raise RuntimeError("pinned Conda lock has no Python identities")
    return values


def contract_counts(source_root):
    contract = json.loads((Path(source_root) / "apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym/contract.json").read_bytes())
    tasks = contract.get("tasks", {})
    repos = {row.get("repo") for row in tasks.values()}
    environments = contract.get("environments", {})
    if not tasks or not repos or not environments:
        raise RuntimeError("pinned benchmark contract is empty")
    return len(tasks), len(repos), len(environments)


def trusted_fetch_python():
    """Return the root-owned system interpreter used after dropping privileges."""
    executable = shutil.which("python3", path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    if not executable:
        raise RuntimeError("trusted system Python for dependency fetch is unavailable")
    interpreter = Path(executable).resolve(strict=True)
    info = interpreter.stat()
    if (not interpreter.is_file() or not info.st_mode & 0o111 or info.st_uid != 0
            or info.st_mode & 0o022):
        raise RuntimeError("trusted system Python for dependency fetch is unavailable")
    for parent in interpreter.parents:
        parent_info = parent.stat()
        if parent_info.st_uid != 0 or parent_info.st_mode & 0o022:
            raise RuntimeError("trusted system Python path is writable by a non-root principal")
    probe = subprocess.run(
        [str(interpreter), "-I", "-B", "-m", "pip", "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"},
    )
    if probe.returncode != 0:
        detail = (probe.stderr.strip() or probe.stdout.strip())[:500]
        raise RuntimeError(
            "trusted system Python cannot import pip required by dependency fetch"
            + (": " + detail if detail else "")
        )
    return interpreter


def _copy_fetch_sources(repository, snapshot, expected_sources):
    if set(expected_sources) != set(FETCH_SOURCE_FILES):
        raise RuntimeError('admitted fetch source contract is incomplete')
    if snapshot.exists() or snapshot.is_symlink():
        raise RuntimeError("per-attempt source snapshot already exists; refusing overwrite: " + str(snapshot))
    snapshot.mkdir(mode=0o755)
    for relative in FETCH_SOURCE_FILES:
        source = repository / relative
        if source.is_symlink() or not source.is_file():
            raise RuntimeError("missing/untrusted fetch source: " + relative)
        resolved = source.resolve(strict=True)
        if not resolved.is_relative_to(repository):
            raise RuntimeError("fetch source escapes repository: " + relative)
        target = snapshot / relative
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected_sources[relative]:
            raise RuntimeError('fetch source changed after admission: '+relative)
        target.write_bytes(data)
        os.chown(target, 0, 0)
        target.chmod(0o444)


def stage_fetch_sources(manager, pool_root, operation_id=None, attempt=None, golden_dependency=None, *, expected_sources=None, native_requests=None, native_optional=(), exploration_round=0):
    """Copy exact worker inputs plus the verified dependency target into a sealed snapshot."""
    repository = manager.source_root.resolve(strict=True)
    expected_sources = pool_contract(repository)['fetch_sources'] if expected_sources is None else expected_sources
    if operation_id is None or attempt is None:
        snapshot = pool_root / "source"
    else:
        snapshot = pool_root / ("source-" + identifier(operation_id) + "-" + str(attempt) + _exploration_suffix(exploration_round))
    _copy_fetch_sources(repository, snapshot, expected_sources)
    # Fossil-only artifact and build attestation: neither is required on Acer.
    # Re-derive the source and executable digests in the installed tree.
    verify_fetch_runtime_build_identity(repository)
    binaries = fetch_runtime_executables(repository)
    identity_relative = fetch_runtime_build_identity_path(repository)
    for relative in (*binaries, identity_relative):
        executable = repository / relative
        if executable.is_symlink() or not executable.is_file():
            raise RuntimeError('mandatory Fossil Rust build artifact is missing: ' + relative)
        resolved = executable.resolve(strict=True)
        if not resolved.is_relative_to(repository):
            raise RuntimeError('Fossil Rust build artifact escapes source repository')
        info = executable.stat()
        is_binary = relative in binaries
        if (info.st_uid != 0 or not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o022 or (is_binary and not info.st_mode & 0o111)
                or (not is_binary and info.st_mode & 0o222)):
            raise RuntimeError('mandatory Fossil Rust build artifact has untrusted permissions')
        target = snapshot / relative
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        descriptor = os.open(executable, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            before = os.fstat(descriptor)
            if ((before.st_uid != 0 or not stat.S_ISREG(before.st_mode)
                 or before.st_mode & 0o022 or (is_binary and not before.st_mode & 0o111)
                 or (not is_binary and before.st_mode & 0o222))):
                raise RuntimeError('Fossil Rust build artifact changed permissions before staging')
            with os.fdopen(descriptor, 'rb', closefd=False) as stream:
                data = stream.read()
            after = os.fstat(descriptor)
            if ((before.st_dev, before.st_ino, before.st_size,
                 before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size,
                 after.st_mtime_ns, after.st_ctime_ns)):
                raise RuntimeError('Fossil Rust build artifact changed while staging')
        finally:
            os.close(descriptor)
        target.write_bytes(data)
        os.chown(target, 0, 0)
        target.chmod(0o555 if is_binary else 0o444)
    verify_fetch_runtime_build_identity(snapshot)
    dependency = golden_dependency_identity(manager.base, manager.source_root) if golden_dependency is None else golden_dependency
    if dependency != golden_dependency_identity(manager.base, manager.source_root):
        raise RuntimeError("golden dependency identity changed before fetch source staging")
    target = snapshot / "golden-dependency.json"
    target.write_bytes(canonical(dependency) + b"\n")
    os.chown(target, 0, 0)
    target.chmod(0o444)
    # Stage the ACTUAL golden package inventory, not an Ubuntu host guess.
    packages = safe(manager.base.parent / "kali-packages.txt", immutable=True)
    if hashlib.sha256(packages.read_bytes()).hexdigest() != dependency["apt_package_manifest_sha256"]:
        raise RuntimeError("sealed golden APT package inventory differs")
    inventory = snapshot / "golden-packages.txt"
    inventory.write_bytes(packages.read_bytes())
    os.chown(inventory, 0, 0)
    inventory.chmod(0o444)
    # Read the complete dpkg database from the authenticated immutable image.
    # The unprivileged fetcher never opens a host QCOW2 or the host dpkg database.
    controls = tomllib.loads((manager.source_root / 'config/preparation.toml').read_text())['acquisition']
    limit = controls['timeout_seconds']
    if type(limit) is not int or not 1 <= limit <= 180:
        raise RuntimeError('invalid golden dpkg status extraction deadline')
    status = subprocess.check_output(['virt-cat', '--format=qcow2', '-a',
        str(safe(manager.base, immutable=True)), '/var/lib/dpkg/status'], timeout=limit)
    if not status:
        raise RuntimeError('empty Golden dpkg status')
    for name, data in (('golden-dpkg-status', status),
                       ('native-requests.json', canonical(_native_request_batch(manager, native_requests if native_requests is not None else {}, native_optional)) + b"\n")):
        exported = snapshot / name
        with exported.open('xb') as stream:
            stream.write(data)
        os.chown(exported, 0, 0)
        exported.chmod(0o444)
    for directory in sorted((p for p in snapshot.rglob("*") if p.is_dir()),
                            key=lambda p: len(p.parts), reverse=True):
        os.chown(directory, 0, 0)
        directory.chmod(0o555)
    os.chown(snapshot, 0, 0)
    snapshot.chmod(0o555)
    return snapshot, snapshot / "scripts/superbench_pool.py"


def remove_fetch_sources(snapshot):
    """Remove only the finite source snapshot after a successful worker exit."""
    snapshot = Path(snapshot)
    if snapshot.is_symlink() or not snapshot.is_dir():
        raise RuntimeError("unsafe fetch source snapshot")
    for item in (snapshot, *snapshot.rglob("*")):
        if item.is_symlink():
            raise RuntimeError("unsafe symlink in fetch source snapshot")
    for item in sorted(snapshot.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        # Unlinking a file only requires a writable parent directory. Source
        # files can share an immutable inode with the historical source CAS.
        if item.is_dir():
            item.chmod(0o700)
    snapshot.chmod(0o700)
    shutil.rmtree(snapshot)


def pre_download_fetch_retryable(state, base):
    """Allow explicit retry only for known failures before any pool byte exists."""
    if state.get("phase") not in {"failed", "interrupted"} or state.get("result") is not None:
        return False
    error = state.get("error")
    known = (
        isinstance(error, str)
        and (
            (
                error.startswith("PermissionError: [Errno 13] Permission denied:")
                and "/.venv-workstation-broker/bin/python" in error
            )
            or error.startswith(
                "RuntimeError: trusted system Python for dependency fetch is unavailable"
            )
            or error.startswith(
                "RuntimeError: trusted system Python path is writable by a non-root principal"
            )
            or error.startswith(
                "RuntimeError: trusted system Python cannot import pip required by dependency fetch"
            )
        )
    )
    if not known:
        return False
    pool = Path(base).parent / "dependency-pool"
    if pool.is_symlink() or not pool.is_dir() or pool.stat().st_uid != 0:
        return False
    return not any(pool.iterdir())

def configured_base_image():
    source = ROOT / "config/distributed.toml"
    if source.is_symlink() or not source.is_file():
        raise RuntimeError("missing/unsafe distributed configuration")
    with source.open("rb") as stream:
        config = tomllib.load(stream)
    value = config.get("paths", {}).get("base_image")
    if not isinstance(value, str) or not value or not Path(value).is_absolute():
        raise RuntimeError("config/distributed.toml paths.base_image must be an absolute path")
    return Path(value)


BASE = configured_base_image()
PROC = Path("/proc")  # Fixed host process table; never configurable through RPC.


def identifier(value):
    if not isinstance(value, str) or SHA.fullmatch(value) is None:
        raise ValueError("invalid preparation ID")
    return value


def boot_id():
    return (PROC / "sys/kernel/random/boot_id").read_text().strip()


def process_identity(pid):
    try:
        raw = (PROC / str(pid) / "stat").read_text()
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ESRCH):
            return None
        raise
    tail = raw[raw.rfind(")") + 2:].split()
    if len(tail) < 20: raise RuntimeError("invalid process identity record")
    return {"boot_id": boot_id(), "pid": int(pid), "start_ticks": int(tail[19]),
            "pgid": int(tail[2]), "session": int(tail[3]), "state": tail[0]}


def same_process(stamp):
    if not isinstance(stamp, dict) or not {"boot_id", "pid", "start_ticks", "pgid", "session"} <= set(stamp):
        raise ValueError("unverified preparation process identity")
    if stamp["boot_id"] != boot_id(): return False
    current = process_identity(stamp["pid"])
    return current is not None and current["state"] != "Z" and all(current[k] == stamp[k]
        for k in ("boot_id", "pid", "start_ticks", "pgid", "session"))


def group_members(stamp, operation_id):
    """Audit only the recorded session/group; never signal an unowned process."""
    if stamp["boot_id"] != boot_id(): return []
    if stamp["pgid"] != stamp["pid"] or stamp["session"] != stamp["pid"]:
        raise RuntimeError("preparation is not a private process session")
    members = []
    for path in PROC.iterdir():
        if not path.name.isdigit(): continue
        current = process_identity(int(path.name))
        if current is None or current["state"] == "Z" or current["pgid"] != stamp["pgid"]:
            continue
        if current["session"] != stamp["session"] or current["start_ticks"] < stamp["start_ticks"]:
            raise RuntimeError("preparation group ownership is uncertain")
        try:
            owner = path.stat().st_uid
            environment = (path / "environ").read_bytes().split(b"\0")
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                continue
            raise
        if owner != 0 or ("GPT_TRACE_PREPARATION_ID=" + operation_id).encode() not in environment:
            raise RuntimeError("foreign process in recorded preparation group; preserved")
        members.append(current)
    return members


def state_path(operation_id):
    return BASE.parent / "preparations" / identifier(operation_id) / "state.json"


def verify_worker_claim(operation_id):
    operation_id = identifier(operation_id)
    if os.geteuid() != 0 or os.environ.get("GPT_TRACE_PREPARATION_ID") != operation_id:
        raise RuntimeError("template construction requires its authenticated administrative job")
    path = safe(state_path(operation_id))
    state = json.loads(path.read_bytes())
    stamp = state.get("worker")
    if state.get("operation_id") != operation_id or not same_process(stamp) or stamp["pid"] != os.getpid():
        raise RuntimeError("local builder does not own the recorded preparation")
    if state["phase"] not in {"running", "validating"}:
        raise RuntimeError("local preparation is not authorized to build")
    JobScope.require_current(state)
    return state


def record_built_generation(operation_id, generation):
    state = verify_worker_claim(operation_id)
    identifier(generation)
    if state.get('acquisition_plan') is None or (state.get('publication_verified') or {}).get('runtime_integrated') != 'pending':
        raise RuntimeError('generation publication requires a locked acquired pool')
    atomic_json(state_path(operation_id), {**state, "phase": "validating",
        "built_generation": generation, "updated_at": time.time()}, 0o600)


def record_rejected_generation(operation_id, generation):
    state = verify_worker_claim(operation_id)
    if state.get('built_generation') != identifier(generation):
        raise RuntimeError('rejected generation does not match the recorded candidate')
    atomic_json(state_path(operation_id), {**state, 'phase': 'running',
        'built_generation': None, 'rejected_generation': generation,
        'updated_at': time.time()}, 0o600)


def generation_signature(root, base, generation):
    folder = safe(Path(root) / "swe-gym-lite/generations" / identifier(generation), immutable=True, directory=True)
    result = {}
    for path in sorted(folder.rglob("*")):
        safe(path, immutable=True, directory=path.is_dir())
        result[path.relative_to(folder).as_posix()] = list(file_signature(path))
    result["."] = list(file_signature(folder))
    for path in (base, base.with_suffix(".provenance.json"), base.parent / "kali-packages.txt", base.parent / "kali-python-packages.txt"):
        safe(path, immutable=True)
        result["golden:" + path.name] = list(file_signature(path))
    return result


class _PreparationSnapshotEvents:
    """Wait on named atomic publications without polling workers or holding locks."""

    _MOVED_TO = 0x00000080
    _CREATE = 0x00000100
    _DELETE = 0x00000200
    _ATTRIB = 0x00000004
    _DELETE_SELF = 0x00000400
    _MOVE_SELF = 0x00000800
    _Q_OVERFLOW = 0x00004000
    _IGNORED = 0x00008000
    _WATCH_MASK = (_MOVED_TO | _CREATE | _DELETE | _ATTRIB |
                   _DELETE_SELF | _MOVE_SELF)

    def __init__(self, root, pool_root, operation_id, attempt, *, exploration_round=0):
        stage_name = _incoming_name({'operation_id': operation_id, 'attempt': attempt,
                                     'exploration_round': exploration_round})
        stage = pool_root / stage_name
        self.paths = (
            (root / operation_id, b'state.json'),
            (pool_root, os.fsencode(stage_name)),
            (stage, b'metadata'),
            (stage / 'metadata', b'fetch-progress.json'),
        )
        self.api = ctypes.CDLL(None, use_errno=True)
        self.api.inotify_init1.argtypes = [ctypes.c_int]
        self.api.inotify_init1.restype = ctypes.c_int
        self.api.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.api.inotify_add_watch.restype = ctypes.c_int
        self.fd = self.api.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if self.fd < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        self.watches = {}
        self.poller = select.poll()
        self.poller.register(self.fd, select.POLLIN)

    def __enter__(self):
        try:
            self.refresh()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, _type, _value, _traceback):
        os.close(self.fd)

    def refresh(self):
        for directory, name in self.paths:
            if directory in self.watches:
                continue
            if directory.is_symlink():
                raise RuntimeError('untrusted preparation progress watch directory')
            if not directory.is_dir():
                continue
            watch_id = self.api.inotify_add_watch(
                self.fd, os.fsencode(directory), self._WATCH_MASK)
            if watch_id < 0:
                code = ctypes.get_errno()
                if code == errno.ENOENT:
                    continue
                raise OSError(code, os.strerror(code), str(directory))
            self.watches[directory] = (watch_id, name)

    def changed(self, seconds):
        deadline = time.monotonic() + seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            ready = self.poller.poll(max(1, int(remaining * 1000)))
            if not ready:
                return False
            if any(mask & (select.POLLERR | select.POLLHUP | select.POLLNVAL)
                   for _descriptor, mask in ready):
                raise RuntimeError('preparation inotify observation failed')
            try:
                events = os.read(self.fd, 65536)
            except BlockingIOError:
                continue
            offset = 0
            watched_names = {number: name for number, name in self.watches.values()}
            while offset < len(events):
                if len(events) - offset < 16:
                    raise RuntimeError('truncated preparation inotify event')
                watch_id, mask, _cookie, length = struct.unpack_from('iIII', events, offset)
                offset += 16
                if offset + length > len(events):
                    raise RuntimeError('invalid preparation inotify event size')
                name = events[offset:offset + length].split(b'\0', 1)[0]
                offset += length
                if mask & self._IGNORED:
                    for directory, (number, _wanted) in tuple(self.watches.items()):
                        if number == watch_id:
                            del self.watches[directory]
                    return True
                if mask & (self._Q_OVERFLOW | self._DELETE_SELF | self._MOVE_SELF):
                    return True
                if (watch_id in watched_names and name == watched_names[watch_id]
                        and mask & (self._MOVED_TO | self._CREATE |
                                    self._DELETE | self._ATTRIB)):
                    return True

def _validate_fetch_progress(data, operation_id, reject, observed=None):
    required = {
        'schema', 'operation_id', 'stage', 'completed', 'total', 'unit',
        'network_bytes', 'pip_bytes', 'pip_active'
    }
    if isinstance(data,dict) and data.get('schema') == 2:
        required |= {'details','stage_epoch','volume','rx_bytes'}
        volume=data.get('volume')
        if (not isinstance(volume,dict) or set(volume)!={'identified_bytes','acquired_bytes','artifacts','complete'}
                or any(type(volume[key]) is not int or volume[key]<0 for key in ('identified_bytes','acquired_bytes','artifacts'))
                or type(volume['complete']) is not bool or volume['acquired_bytes']>volume['identified_bytes']
                or volume['complete'] and volume['acquired_bytes']!=volume['identified_bytes']
                or type(data.get('stage_epoch')) is not int or data['stage_epoch']<0
                or type(data.get('rx_bytes')) is not int or data['rx_bytes']<0
                or not isinstance(data.get('details'),str) or len(data['details'])>1024
                or any(ord(ch)<32 for ch in data['details'])):
            reject('invalid fetch volume or phase identity','volume_validation',rejected_payload=data)
    if (not isinstance(data, dict) or set(data) != required
            or data['schema'] not in (1,2) or data['operation_id'] != operation_id
            or not isinstance(data['stage'], str) or not 0 < len(data['stage']) <= 160
            or not isinstance(data['unit'], str) or len(data['unit']) > 64
            or any(ord(ch) < 32 for ch in data['stage'] + data['unit'])
            or any(type(data[key]) is not int or data[key] < 0
                   for key in ('network_bytes', 'pip_bytes', 'pip_active'))
            or any(data[key] is not None and (type(data[key]) is not int or data[key] < 0)
                   for key in ('completed', 'total'))
            or (data['completed'] is not None and data['total'] is not None
                and data['completed'] > data['total'])):
        reject('invalid verified fetch progress data', 'payload_validation',
               rejected_payload=data, expected_keys=sorted(required),
               expected_operation_id=operation_id, opened=observed)
    return data


class PreparationManager:
    def __init__(self, base, template_root, templates, *, source_root=ROOT, deployment=None):
        self.base, self.template_root, self.templates = Path(base), Path(template_root), templates
        self.source_root = Path(source_root)
        self.root = self.base.parent / "preparations"
        self.deployment = deployment if deployment is not None else {"control_id": os.environ["WORKSTATION_BROKER_CONTROL_ID"],
            "execution_id": os.environ["WORKSTATION_BROKER_EXECUTION_ID"]}
        if os.geteuid() != 0: raise RuntimeError("preparations require execution host root")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        safe(self.root, directory=True)
        if self.root.stat().st_mode & 0o077: raise ValueError("preparation root must be private")
        self._children = {}

    @contextlib.contextmanager
    def lock(self):
        fd = self._lock_file("manager.lock")
        try:
            with host_operation("preparation-manager-lock"):
                fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally: os.close(fd)

    def _lock_file(self, name):
        fd = os.open(self.root / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & 0o077:
            os.close(fd)
            raise RuntimeError("untrusted preparation lock")
        return fd

    def slot_busy(self):
        fd = self._lock_file("build-slot.lock")
        try:
            try: fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError: return True
            return False
        finally: os.close(fd)

    def expected(self):
        # Control/execution agree on versioned acquisition sources. The execution
        # host then binds the operation to the exact immutable golden target/npm
        # identity that changes dependency resolution.
        from gpt_trace_transport.local_templates import pool_contract
        return {**pool_contract(self.source_root),
                "golden_dependency": golden_dependency_identity(self.base, self.source_root)}

    def probe(self, payload):
        from gpt_trace_transport.local_templates import pool_contract
        source_contract = pool_contract(self.source_root)
        if set(payload) != {"source_contract"} or payload["source_contract"] != source_contract:
            raise ValueError("control/execution pinned preparation sources differ")
        expected = self.expected()
        return {"operation_id": hashlib.sha256(canonical(expected)).hexdigest(),
                "compatibility": expected, "deployment": self.deployment}

    def storage_capacity(self):
        """Measure the execution host's configured image volume."""
        policy = self.source_root / 'config/preparation.toml'
        if policy.is_symlink() or not policy.is_file():
            raise RuntimeError('missing versioned preparation storage policy')
        with policy.open('rb') as stream:
            gib = tomllib.load(stream)['build']['free_space_gib']
        if type(gib) is not int or gib <= 0:
            raise RuntimeError('invalid preparation free-space safety margin')
        path = self.base.parent
        return {'path': str(path), 'free_bytes': shutil.disk_usage(path).free,
                'minimum_bytes': gib * 1024**3}

    def require_storage_capacity(self, *, additional_bytes=0):
        if type(additional_bytes) is not int or additional_bytes < 0:
            raise ValueError('invalid additional storage requirement')
        capacity = self.storage_capacity()
        required = capacity['minimum_bytes'] + additional_bytes
        if capacity['free_bytes'] < required:
            raise RuntimeError('host free-space safety margin reached before preparation: '
                f"{capacity['free_bytes']} < {required} bytes on {capacity['path']} "
                f"(margin={capacity['minimum_bytes']}, additional={additional_bytes})")

    def _path(self, operation_id):
        return self.root / identifier(operation_id) / "state.json"

    def _read(self, operation_id):
        path = self._path(operation_id)
        if not path.exists():
            if path.is_symlink(): raise ValueError("unsafe preparation state")
            return None
        safe(path)
        state = json.loads(path.read_bytes())
        if (state.get("schema") != 1 or state.get("operation_id") != operation_id or state.get("phase") not in PHASES
                or state.get("deployment") != self.deployment or type(state.get("attempt")) is not int
                or state["attempt"] < 1 or hashlib.sha256(canonical(state.get("compatibility"))).hexdigest() != operation_id):
            raise ValueError("unexpected durable preparation state")
        JobScope.path(state)
        return state

    def _write(self, state):
        atomic_json(self._path(state["operation_id"]), {**state, "updated_at": time.time()}, 0o600)

    def _progress(self, state):
        """Read a verified atomic snapshot, retrying only a proven inode replacement."""
        attempt = state.get('attempt')
        operation_id = state.get('operation_id')
        if type(attempt) is not int or attempt < 1 or not isinstance(operation_id, str):
            return None
        logger = logging.getLogger(__name__)

        def reject(message, reason, **values):
            logger.error('fetch progress snapshot rejected: operation_id=%s '
                         'attempt=%s reason=%s rejected_values=%r',
                         operation_id, attempt, reason, values)
            raise RuntimeError(message)

        if 'integration_progress' in state:
            return _validate_fetch_progress(state['integration_progress'], operation_id, reject)
        stage = self.base.parent / 'dependency-pool' / _incoming_name(state)
        metadata = stage/'metadata'
        if (not stage.is_dir() or stage.is_symlink()
                or not metadata.is_dir() or metadata.is_symlink()):
            return None
        path = metadata/'fetch-progress.json'
        owner = stage.stat().st_uid
        def attributes(info):
            return {'device': info.st_dev, 'inode': info.st_ino,
                    'uid': info.st_uid, 'gid': info.st_gid,
                    'mode': oct(stat.S_IMODE(info.st_mode)),
                    'regular': stat.S_ISREG(info.st_mode),
                    'links': info.st_nlink, 'size': info.st_size}

        try:
            named = path.lstat()
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(named.st_mode):
            reject('untrusted fetch progress symlink', 'symlink',
                   current=attributes(named), expected_uid=owner)

        retry_deadline = None
        while True:
            try:
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            except OSError as exc:
                reject('untrusted fetch progress snapshot', 'open_failed',
                       errno=exc.errno, error=str(exc), expected_uid=owner)
            try:
                info = os.fstat(descriptor)
                observed = attributes(info)
                if (not stat.S_ISREG(info.st_mode)
                        or info.st_uid != owner
                        or info.st_mode & 0o077
                        or info.st_size > 8192
                        or info.st_nlink not in (0, 1)):
                    reject('untrusted fetch progress snapshot', 'file_attributes',
                           opened=observed, expected_uid=owner,
                           expected_mode='owner-only', expected_links=1,
                           maximum_size=8192)

                if info.st_nlink == 0:
                    # os.replace() unlinks the previously named inode. The open
                    # descriptor can legitimately observe zero links. Never accept
                    # that descriptor: prove a different trusted inode is now
                    # published, then reopen it and repeat every security check.
                    try:
                        current = path.lstat()
                    except OSError as exc:
                        reject('untrusted fetch progress snapshot',
                               'detached_inode_without_replacement',
                               opened=observed, errno=exc.errno, error=str(exc))
                    replacement = attributes(current)
                    if (not stat.S_ISREG(current.st_mode) or current.st_nlink != 1
                            or current.st_uid != owner or current.st_mode & 0o077
                            or current.st_size > 8192
                            or (info.st_dev, info.st_ino) == (current.st_dev, current.st_ino)):
                        reject('untrusted fetch progress snapshot',
                               'invalid_replacement_inode', opened=observed,
                               current=replacement, expected_uid=owner)
                    if retry_deadline is None:
                        policy = self.source_root / 'config/preparation.toml'
                        if policy.is_symlink() or not policy.is_file():
                            raise RuntimeError('missing versioned broker read controls')
                        with policy.open('rb') as stream:
                            read_seconds = tomllib.load(stream)['acquisition']['broker_read_timeout_seconds']
                        if type(read_seconds) is not int or read_seconds < 1:
                            raise RuntimeError('invalid versioned broker read timeout')
                        retry_deadline = time.monotonic() + read_seconds
                        logger.warning('fetch progress snapshot inode replaced during read: '
                                       'operation_id=%s attempt=%s opened=%r current=%r',
                                       operation_id, attempt, observed, replacement)
                    if time.monotonic() >= retry_deadline:
                        reject('untrusted fetch progress snapshot',
                               'replacement_did_not_stabilize_before_broker_read_deadline',
                               opened=observed, current=replacement)
                    continue

                with os.fdopen(descriptor, 'rb', closefd=False) as stream:
                    value = stream.read(8193)
            finally:
                os.close(descriptor)
            break

        if not value or len(value) > 8192:
            reject('invalid fetch progress snapshot size', 'payload_size',
                   read_bytes=len(value), opened=observed, payload=value)
        try:
            data = json.loads(value)
        except (ValueError, UnicodeError) as exc:
            reject('invalid verified fetch progress data', 'json_decode',
                   error_type=type(exc).__name__, error=str(exc), payload=value)
        return _validate_fetch_progress(data, operation_id, reject, observed)

    def _public(self, state):
        if state['phase'] == 'ready' and (JobScope.members(state) or self._containers(state)):
            state = {**state, 'phase': 'validating'}  # Wait for the finite worker/helpers to exit.
        result = {k: state[k] for k in ("operation_id", "phase", "attempt", "created_at", "updated_at",
            "result", "error", "deployment") if k in state}
        progress = self._progress(state)
        if progress is not None:
            result["progress"] = progress
        # Read-only, bounded tail of the durable child log. No mutations, no
        # additional RPC, and no guessed progress based on wall-clock time.
        if isinstance(state.get("attempt"), int):
            log = self._path(state["operation_id"]).parent / f"attempt-{state['attempt']:04d}.log"
            if log.is_file() and not log.is_symlink():
                info = log.stat()
                if info.st_uid != 0 or info.st_mode & 0o022:
                    raise RuntimeError("untrusted preparation log permissions")
                start = max(0, info.st_size - 65536)
                with log.open("rb") as stream:
                    stream.seek(start)
                    raw = stream.read(65536)
                result["live_log"] = {"start": start, "end": start + len(raw),
                                      "total": info.st_size,
                                      "content_b64": __import__("base64").b64encode(raw).decode("ascii")}
        return result

    def _reap(self):
        for pid, process in list(self._children.items()):
            if process.poll() is not None: del self._children[pid]

    def _containers(self, state):
        return [row for row in source_containers(self.deployment) if row['operation_id'] == state['operation_id']]

    def _reconcile(self, state, *, exclusive_slot=False):
        self._reap()
        stamp = state.get('worker')
        members = JobScope.members(state)
        containers = self._containers(state)
        if members or containers:
            if stamp is not None and not same_process(stamp) and state['phase'] not in TERMINAL:
                state = {**state, 'phase': 'interrupted', 'error':
                    'preparation leader died; owned descendants/containers remain; make down must reconcile them before retry'}
                self._write(state)
            return state
        if stamp is None and state['phase'] == 'starting' and not exclusive_slot and self.slot_busy():
            if time.time() - state['updated_at'] > 30:
                raise RuntimeError('preparation spawn has no claimed identity; slot is still held; no duplicate permitted')
            return state
        # Recovery is allowed ONLY for an already-verified, atomically
        # published result. Only its small inventory is rehashed; no downloads,
        # process restart or full CAS scan is performed by status.
        proof = state.get('publication_verified')
        if state['phase'] in {'running', 'validating', 'interrupted', 'canceled'} and isinstance(proof, dict):
            ready = self.base.parent / 'dependency-pool' / 'ready'
            retired = _retired_pool(ready.parent,state['operation_id'])
            publication = retired if retired.exists() or retired.is_symlink() else ready
            if publication.exists() or publication.is_symlink():
                inventory = verify_published_inventory(publication, state, proof)
                if (proof.get('kind') != 'download-only-pool' or proof.get('complete') is not True
                        or proof.get('pool_directory') != str(ready)
                        or inventory.get('operation_id') != state['operation_id']
                        or inventory.get('complete') is not True
                        or inventory.get('tasks') != proof.get('tasks')
                        or inventory.get('repos') != proof.get('repos')
                        or inventory.get('conda_recipes') != proof.get('conda_recipes')):
                    raise RuntimeError('published pool does not match the durable verified publication record')
                if proof.get('runtime_integrated') is not True:
                    if state['phase'] not in TERMINAL:
                        state = {**state, 'phase': 'interrupted',
                                 'error': state.get('error') or 'runtime integration remains incomplete; sealed pool retained'}
                        self._write(state)
                else:
                    if proof.get('prepared_setups') is not True or not isinstance(proof.get('generation'), str):
                        raise RuntimeError('published pool does not match the durable verified publication record')
                    state = {**state, 'phase': 'ready', 'result': proof, 'error': None}
                    self._write(state)
        if state['phase'] not in TERMINAL:
            if not exclusive_slot and self.slot_busy(): raise RuntimeError('unidentified active build slot; outcome unconfirmed')
            state = {**state, 'phase': 'interrupted', 'error': 'worker/descendants absent; interrupted preparation retained'}
        closed = JobScope.close(state)
        if closed != state or state['phase'] not in TERMINAL: self._write(closed)
        # Also persist an interrupted state even when its scope was already closed.
        if closed['phase'] == 'interrupted': self._write(closed)
        return closed

    def _verify_ready(self, state):
        """Rebind the inventory proof without rescanning sealed pool artifacts."""
        result = state.get("result")
        task_count, repo_count, env_count = contract_counts(self.source_root)
        if (not isinstance(result, dict) or result.get("kind") != "download-only-pool"
                or result.get("complete") is not True or result.get("tasks") != task_count
                or result.get("repos") != repo_count or result.get("conda_recipes") != env_count
                or result.get("python_versions") != locked_python_minors(self.source_root)
                or result.get("runtime_integrated") is not True
                or result.get("prepared_setups") is not True
                or not isinstance(result.get("generation"), str)
                or state.get("compatibility") != self.expected()):
            self._write({**state, "phase": "failed", "error": "invalid pool publication record"})
            return {**state, "phase": "failed", "error": "invalid pool publication record"}
        # Sealed artifacts are immutable; verify the inventory's exact identity.
        folder = self.base.parent / "dependency-pool" / "ready"
        verify_published_inventory(folder, state, result)
        return state

    def _status_now(self, operation_id):
        with self.lock():
            state = self._read(operation_id)
            if state is None:
                return {"operation_id": operation_id, "phase": "not_started",
                        "deployment": self.deployment, "storage_capacity": self.storage_capacity()}
            if (state['phase'] in {'starting', 'running', 'validating'}
                    and JobScope.leader_active(state)):
                return self._public(state)
            state = self._reconcile(state)
            if state['phase'] == 'ready':
                state = self._verify_ready(state)
            result = self._public(state)
            if result['phase'] in {'failed', 'interrupted', 'canceled'}:
                result['storage_capacity'] = self.storage_capacity()
            return result

    @staticmethod
    def _status_observation(status):
        return {field: status.get(field) for field in ('phase', 'attempt', 'progress')}

    def status(self, payload):
        """Wait for a newly published progress or state event via inotify."""
        if set(payload) not in ({'operation_id'}, {'operation_id', 'after'}):
            raise ValueError('invalid preparation status fields')
        operation_id = identifier(payload['operation_id'])
        if 'after' not in payload:
            return self._status_now(operation_id)
        after = payload['after']
        if (not isinstance(after, dict) or set(after) != {'phase', 'attempt', 'progress'}
                or after['phase'] not in {'starting', 'running', 'validating'}
                or type(after['attempt']) is not int or after['attempt'] < 1
                or after['progress'] is not None and not isinstance(after['progress'], dict)
                or len(canonical(after)) > 8192):
            raise ValueError('invalid preparation progress observation')
        policy = self.source_root / 'config/preparation.toml'
        if policy.is_symlink() or not policy.is_file():
            raise RuntimeError('missing versioned preparation observation policy')
        with policy.open('rb') as stream:
            acquisition = tomllib.load(stream)['acquisition']
        interval = acquisition['progress_interval_seconds']
        read_timeout = acquisition['broker_read_timeout_seconds']
        if (type(interval) is not int or interval < 1
                or type(read_timeout) is not int or read_timeout <= 1):
            raise RuntimeError('invalid versioned preparation observation controls')
        deadline = time.monotonic() + min(interval, read_timeout / 2)
        with self.lock():
            observed = self._read(operation_id)
        round_number = (observed.get('exploration_round', 0)
                        if observed and observed['attempt'] == after['attempt'] else 0)
        with _PreparationSnapshotEvents(self.root, self.base.parent / 'dependency-pool',
                                        operation_id, after['attempt'], exploration_round=round_number) as events:
            while True:
                latest = self._status_now(operation_id)
                if (self._status_observation(latest) != after
                        or latest['phase'] not in {'starting', 'running', 'validating'}):
                    return latest
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return latest
                if events.changed(remaining):
                    events.refresh()


    def _audit_idle_preparations(self):
        """Called under the manager lock and the exclusive build slot."""
        states = [self._read(identifier(p.name)) for p in self.root.iterdir() if p.is_dir()]
        if any(state is None for state in states):
            raise RuntimeError('unowned preparation directory')
        JobScope.audit_unknown(states)
        for state in states:
            if JobScope.members(state) or self._containers(state):
                raise RuntimeError('owned preparation children remain; reconcile before a new build')
        for state in states:
            if state['phase'] not in TERMINAL:
                self._reconcile(state, exclusive_slot=True)

    def preflight(self, payload):
        """Explicit administrative reconciliation before control-host acquisition."""
        if set(payload) != {'operation_id'}:
            raise ValueError('invalid preparation preflight fields')
        operation_id = identifier(payload['operation_id'])
        if operation_id != hashlib.sha256(canonical(self.expected())).hexdigest():
            raise ValueError('preflight identity is not the exact local recipe/golden')
        with self.lock():
            slot = self._lock_file('build-slot.lock')
            try:
                try:
                    fcntl.flock(slot, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    raise RuntimeError('another local preparation is active; preflight blocked') from None
                self._audit_idle_preparations()
                _reconcile_metadata_workspaces(self, None)
                return {'operation_id': operation_id, 'deployment': self.deployment,
                        'storage_capacity': self.storage_capacity()}
            finally:
                os.close(slot)

    def start(self, payload):
        if set(payload) != {"operation_id", "compatibility", "retry"} or type(payload["retry"]) is not bool:
            raise ValueError("invalid preparation start fields")
        expected = self.expected()
        operation_id = identifier(payload["operation_id"])
        if payload["compatibility"] != expected or operation_id != hashlib.sha256(canonical(expected)).hexdigest():
            raise ValueError("preparation identity is not the exact local recipe/golden")
        with self.lock():
            previous = self._read(operation_id)
            if previous is not None:
                previous = self._reconcile(previous)
                if previous["phase"] == "ready":
                    previous = self._verify_ready(previous)
                if previous["phase"] == "ready" or previous["phase"] not in TERMINAL:
                    return self._public(previous)
                # An explicit operator retry is safe only after _reconcile
                # verified the previous worker and all descendants are absent.
                pending_integration = (isinstance(previous.get('publication_verified'), dict)
                    and previous['publication_verified'].get('runtime_integrated') != True)
                if not (payload['retry'] and previous['phase'] in {'failed','interrupted','canceled'}
                        and previous.get('result') is None
                        and (previous.get('publication_verified') is None or pending_integration)
                        and (pending_integration or not (self.base.parent/'dependency-pool'/'ready').exists()
                             or _locked_publication_matches(self, previous, self.base.parent/'dependency-pool'/'ready')
                             or _apt_repair_source(self, self.base.parent / 'dependency-pool', previous) is not None)):
                    raise RuntimeError('explicit retry of failed/unpublished preparation required')
                if JobScope.members(previous) or self._containers(previous):
                    raise RuntimeError("previous preparation process group remains; duplicate blocked")
            elif payload["retry"]:
                raise ValueError("cannot retry an operation that has never been started")
            slot = self._lock_file("build-slot.lock")
            try:
                try: fcntl.flock(slot, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError: raise RuntimeError("another local preparation is active; no duplicate build") from None
                self._audit_idle_preparations()
                _reconcile_metadata_workspaces(self, previous)
                self.require_storage_capacity()
                directory = self._path(operation_id).parent
                directory.mkdir(mode=0o700, exist_ok=True)
                safe(directory, directory=True)
                now = time.time()
                attempt = (previous["attempt"] + 1) if previous is not None else 1
                if previous is not None:
                    atomic_json(directory / f"attempt-{previous['attempt']:04d}.json", previous, 0o600)
                state = {"schema": 1, "operation_id": operation_id, "compatibility": expected,
                    "deployment": self.deployment, "attempt": attempt, "phase": "starting",
                    "created_at": previous["created_at"] if previous else now, "updated_at": now,
                    "worker": None, "result": None, "error": None,
                    "scope": JobScope.create(operation_id, attempt),
                    "publication_verified": previous.get("publication_verified") if previous else None,
                    "built_generation": previous.get("built_generation") if previous else None,
                    **({key: previous[key] for key in ('native_requests', 'native_optional', 'exploration_round', 'exploration_retained',
                                     'exploration_candidate', 'exploration_donor', 'exploration_proof',
                                     'exploration_sealing', 'materialization_observations',
                                     'acquisition_candidate', 'acquisition_plan', 'acquisition_final', 'integration_progress')
                        if key in previous} if previous else {})}
                self._write(state)
                environment = dict(os.environ, GPT_TRACE_PREPARATION_ID=operation_id, LIBGUESTFS_BACKEND="direct")
                python = self.source_root / ".venv-workstation-broker/bin/python"
                script = self.source_root / "scripts/prepare_local_templates.py"
                with (directory / f"attempt-{attempt:04d}.log").open("ab") as log:
                    process = subprocess.Popen([str(python), "-B", str(script), operation_id, "--slot-fd", str(slot)],
                        cwd=self.source_root, env=environment, stdin=subprocess.DEVNULL,
                        stdout=log, stderr=subprocess.STDOUT, start_new_session=True, pass_fds=(slot,))
                self._children[process.pid] = process
                # The child waits for this manager lock before claiming/building.
                # Attach before unlocking; an unassigned child can never build.
                try:
                    deadline = time.monotonic() + 3
                    stamp = process_identity(process.pid)
                    while stamp is None and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                        stamp = process_identity(process.pid)
                    if stamp is None or stamp['pgid'] != process.pid or stamp['session'] != process.pid:
                        raise RuntimeError('spawned preparation has no verified private identity')
                    JobScope.attach(state, process.pid)
                    state = {**state, 'worker': stamp}
                    self._write(state)
                except BaseException:
                    if process.poll() is None:
                        process.terminate()
                        try: process.wait(timeout=5)
                        except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=5)
                    raise
                return self._public(state)
            except BaseException as exc:
                # A failed spawn has no child. Keep a durable explicit error.
                current = self._read(operation_id)
                if current is not None and current["phase"] == "starting":
                    self._write({**current, "phase": "failed", "error": "spawn rejected: " + str(exc)})
                raise
            finally: os.close(slot)

    def inventory(self):
        self._reap()
        active = []
        with self.lock():
            for directory in self.root.iterdir():
                if directory.is_symlink(): raise ValueError("symlink in preparation root")
                if not directory.is_dir(): continue
                state = self._read(identifier(directory.name))
                if state is None: raise ValueError("unowned preparation directory")
                state = self._reconcile(state)
                members = JobScope.members(state)
                containers = self._containers(state)
                if members or containers or state["phase"] not in TERMINAL:
                    active.append({"operation_id": state["operation_id"], "phase": state["phase"],
                                   "processes": [{k: p[k] for k in ("pid", "start_ticks", "pgid")} for p in members],
                                   "source_containers": containers})
            known = {identifier(p.name) for p in self.root.iterdir() if p.is_dir()}
            JobScope.audit_unknown([self._read(operation_id) for operation_id in known])
            if any(row['operation_id'] not in known for row in source_containers(self.deployment)):
                raise RuntimeError('source container has no durable verified preparation; preserved')
            if self.slot_busy() and not active:
                raise RuntimeError("build slot held without a verified job; absence unconfirmed")
        return active

    def cancel_all(self):
        """Drain only verified preparation cgroups and labelled source containers."""
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with self.lock():
                waiting = [self._read(identifier(p.name)) for p in self.root.iterdir() if p.is_dir()]
                unclaimed = any(s and s["phase"] == "starting" and s.get("worker") is None for s in waiting)
            if not unclaimed: break
            time.sleep(0.05)

        # No process is treated as absent when cgroup.events still says populated.
        # The exceptional value permits force-killing this exact validated scope
        # only during the authenticated shutdown barrier, not status/retry.
        def busy(state):
            try:
                return bool(JobScope.members(state))
            except RuntimeError as exc:
                if str(exc) == 'cgroup still populated; absence unconfirmed':
                    return True
                raise

        with self.lock():
            states = [self._read(identifier(p.name)) for p in self.root.iterdir() if p.is_dir()]
            for state in states:
                if state is None: raise RuntimeError("unowned preparation state")
                forced_drain = False
                try:
                    state = self._reconcile(state)
                except RuntimeError as exc:
                    if str(exc) != 'cgroup still populated; absence unconfirmed':
                        raise
                    forced_drain = True

                if state.get('worker') is None and state['phase'] not in TERMINAL:
                    raise RuntimeError('unclaimed spawning job; outcome unconfirmed')
                try:
                    members = JobScope.members(state)
                except RuntimeError as exc:
                    if str(exc) != 'cgroup still populated; absence unconfirmed':
                        raise
                    members = []
                    forced_drain = True
                if members:
                    with host_operation("terminate-preparation-scope"):
                        JobScope.terminate(state)
                        deadline = time.monotonic() + 30
                        while busy(state) and time.monotonic() < deadline:
                            self._reap()
                            time.sleep(0.1)
                if busy(state):
                    # The cgroup path comes only from the durable operation ID,
                    # attempt and current boot and is checked before signalling.
                    forced_drain = True
                    with host_operation("reap-preparation-scope"):
                        JobScope.kill(state)
                        deadline = time.monotonic() + 10
                        while busy(state) and time.monotonic() < deadline:
                            self._reap()
                            time.sleep(0.1)
                if busy(state):
                    raise RuntimeError('owned preparation cgroup remained populated after kill')
                state = self._reconcile(self._read(state['operation_id']))
                containers = self._containers(state)
                if forced_drain or members or containers or state['phase'] not in TERMINAL:
                    state = {**self._read(state['operation_id']), 'phase': 'canceled',
                        'error': 'canceled by make down; stages and diagnostics preserved', 'result': None}
                self._write(JobScope.close(state))
            known = {s['operation_id'] for s in states}
            remove_source_containers(self.deployment, known)
        if self.inventory(): raise RuntimeError("preparation absence unconfirmed")


    def throw_persistent_storage(self, payload):
        """Explicit THROW-only destruction of persistent SWE-Gym template state."""
        if payload != {"confirmation": "THROW"}:
            raise ValueError("persistent template deletion requires explicit THROW confirmation")
        if self.slot_busy():
            raise RuntimeError("template build slot is active; drain/cancel before THROW")
        if self.inventory():
            raise RuntimeError("active template preparation remains; drain before THROW")
        namespace = self.template_root / "swe-gym-lite"
        if namespace.exists() or namespace.is_symlink():
            if namespace.is_symlink() or not namespace.is_dir():
                raise RuntimeError("unsafe SWE-Gym template namespace")
            for item in (namespace, *namespace.rglob("*")):
                if item.is_symlink() or item.is_mount():
                    raise RuntimeError("unsafe persistent template entry; refusing THROW")
            # This is intentionally the sole persistent-template tree deletion.
            for directory in sorted((p for p in namespace.rglob("*") if p.is_dir()),
                                    key=lambda p: len(p.parts), reverse=True):
                directory.chmod(0o700)
            namespace.chmod(0o700)
            shutil.rmtree(namespace)
        with self.lock():
            for directory in list(self.root.iterdir()):
                if not directory.is_dir():
                    continue
                state = self._read(identifier(directory.name))
                if state is None or JobScope.members(state) or self._containers(state):
                    raise RuntimeError("preparation history is still active; refusing THROW")
                shutil.rmtree(directory)
        return {"thrown": True, "template_namespace": str(namespace)}



# GPT_TRACE_SWEGYM_VERIFIED_RESUME_V1
# Select only a terminal predecessor with the same persisted pool layout. The
# new worker re-verifies every reusable byte against the CURRENT lock/plan.
def _salvage_identity(value):
    """Return only compatibility fields that govern retained-stage layout.

    Contract, resolver, fetch-source and golden identities may change between
    attempts. They determine what the new worker may *use*, not whether old
    content-addressed bytes are safe to re-verify and salvage.
    """
    if not isinstance(value,dict):
        raise ValueError('invalid preparation compatibility identity')
    return {key:value.get(key) for key in ('fetch_kind','pool_schema','platform')}


def _retained_stage_score(path):
    """Prefer the retained stage with the largest structurally valid CAS corpus."""
    path=Path(path);count=0;size=0
    cas=path/'objects'/'sha256'
    if cas.is_dir() and not cas.is_symlink():
        for prefix in cas.iterdir():
            try:prefix_info=prefix.lstat()
            except FileNotFoundError:continue
            if not stat.S_ISDIR(prefix_info.st_mode) or stat.S_ISLNK(prefix_info.st_mode):
                continue
            for obj in prefix.iterdir():
                try:info=obj.lstat()
                except FileNotFoundError:continue
                if (not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)
                        or SHA.fullmatch(obj.name) is None or prefix.name!=obj.name[:2]):
                    continue
                count+=1;size+=info.st_size
    return (count,size,path.stat().st_mtime_ns,str(path))


def retained_dependency_stage(manager, pool_root, state, account, *, all_stages=False):
    # Recovery copies only SHA-verified CAS bytes and mutable Git mirrors into a
    # fresh stage. Logical plans remain separately schema/target/requirement keyed.
    wanted=_salvage_identity(state['compatibility'])
    candidates=[]
    for entry in manager.root.iterdir():
        if not entry.is_dir() or entry.is_symlink() or SHA.fullmatch(entry.name) is None:
            continue
        latest = manager._read(entry.name)
        if latest is None:
            raise RuntimeError('missing retained preparation state')
        histories = [latest]
        for attempt in range(1, latest['attempt']):
            journal = safe(entry / f'attempt-{attempt:04d}.json')
            previous = json.loads(journal.read_bytes())
            if (previous.get('schema') != 1 or previous.get('operation_id') != entry.name
                    or previous.get('attempt') != attempt or previous.get('deployment') != manager.deployment
                    or hashlib.sha256(canonical(previous.get('compatibility'))).hexdigest() != entry.name):
                raise RuntimeError('invalid retained preparation attempt journal')
            histories.append(previous)
        for previous in histories:
            if (previous['phase'] not in TERMINAL or previous.get('result') is not None
                    or previous.get('publication_verified') is not None or
                    _salvage_identity(previous['compatibility']) != wanted):
                continue
            if JobScope.members(previous) or manager._containers(previous):
                raise RuntimeError('retained dependency stage has active owners')
            candidates.append((previous, pool_root / 'incoming'))
            stage_name = _incoming_name(previous)
            sealed = [previous.get(key) or {} for key in
                      ('exploration_candidate', 'exploration_donor', 'exploration_sealing')]
            if stage_name not in {record.get('stage') for record in sealed}:
                candidates.append((previous, pool_root / stage_name))
            for stage_name in previous.get('exploration_retained', ()):
                candidates.append((previous, _exploration_path(pool_root, previous, stage_name)))
    matches=[]
    for previous,path in candidates:
        if path.is_symlink():raise RuntimeError('unsafe retained dependency stage symlink')
        if not path.exists():continue
        info=path.stat()
        if (not path.is_dir() or info.st_uid!=account.pw_uid or info.st_mode & 0o077 or
                (path/'STAGING').is_symlink() or not (path/'STAGING').is_file()):
            raise RuntimeError('untrusted retained dependency stage')
        if path.name=='incoming':
            # The legacy stage has no recorded ID. A surviving source snapshot
            # ties it to the verified old fetcher hash where available.
            snapshot=pool_root/'source'/'scripts'/'superbench_pool.py'
            if snapshot.is_file() and not snapshot.is_symlink():
                if hashlib.sha256(snapshot.read_bytes()).hexdigest()!=previous['compatibility']['fetcher_sha256']:
                    continue
        matches.append(path)
    matches = tuple(sorted(set(matches)))
    if all_stages:
        return matches
    return max(matches, key=_retained_stage_score) if matches else None

def _retained_apt_metadata_sources(manager, root, state):
    """Locate historical signed bytes, not historical optimizer decisions."""
    sources = set()
    wanted = _salvage_identity(state['compatibility'])
    for directory in manager.root.iterdir():
        if not directory.is_dir() or directory.is_symlink() or SHA.fullmatch(directory.name) is None:
            continue
        latest = manager._read(directory.name)
        histories = [latest] + [json.loads(safe(directory / f'attempt-{n:04d}.json').read_bytes())
                                for n in range(1, latest['attempt'])]
        for previous in histories:
            if (previous['phase'] not in TERMINAL or _salvage_identity(previous['compatibility']) != wanted):
                continue
            if (previous['operation_id'] != directory.name
                    or hashlib.sha256(canonical(previous['compatibility'])).hexdigest() != directory.name
                    or previous['deployment'] != manager.deployment):
                raise RuntimeError('invalid historical APT metadata journal')
            if JobScope.members(previous) or manager._containers(previous):
                raise RuntimeError('historical APT metadata still has active owners')
            for field in ('exploration_candidate', 'exploration_donor', 'exploration_sealing'):
                candidate = previous.get(field)
                if candidate is None:
                    continue
                path = _candidate_path(root, previous, candidate)
                if not path.exists():
                    continue
                if path.is_symlink() or not path.is_dir():
                    raise RuntimeError('unsafe historical exploration candidate')
                if path.stat().st_uid != 0 or path.stat().st_mode & 0o222:
                    continue  # Unsealed stages are handled by retained_dependency_stage.
                verify_published_inventory(path, previous, candidate['proof'])
                sources.add(path)
    return sources


def _retain_acquisition_corpus(manager, root, account, stages):
    store = ObjectStore(manager.base.parent)
    corpora = [root / 'knowledge/objects/sha256', *(stage / 'objects/sha256' for stage in stages)]
    for corpus in corpora:
        rejected = store.retain_completed(corpus, producer_uid=account.pw_uid)
        for sha in sorted(rejected):
            print('[pool] retained unverified object, not admitted: ' + sha, flush=True)
    for stage in stages:
        _retain_stopped_computations(manager, root, account, stage, store)


def verify_published_inventory(folder, state, proof):
    """Bind every reused publication to its durable byte and operation identity."""
    safe(folder, immutable=True, directory=True)
    raw = safe(Path(folder) / 'inventory.json', immutable=True).read_bytes()
    if (not isinstance(proof, dict) or
            hashlib.sha256(raw).hexdigest() != proof.get('manifest_sha256')):
        raise RuntimeError('published pool inventory differs from its publication proof')
    inventory = json.loads(raw)
    if (inventory.get('operation_id') != state['operation_id'] or
            inventory.get('complete') is not True or inventory.get('issues') or
            any(inventory.get(key) != proof.get(key)
                for key in ('kind', 'tasks', 'repos', 'conda_recipes', 'python_versions'))):
        raise RuntimeError('published pool identity differs from its publication proof')
    return inventory


def _computation_result_address(relative, value):
    """Map a sealed inventory member to its typed computation identity."""
    kind = relative.parent.name
    identity = relative.stem
    if kind == 'source-compilations' and identity.endswith('-native'):
        kind = 'source-compilation-native'
        identity = identity.removesuffix('-native')
    if (relative.suffix != '.json' or not SHA.fullmatch(identity)
            or not isinstance(value, dict)):
        raise ValueError('invalid computation result path or receipt')
    if kind == 'compiled-wheels':
        inputs = value.get('inputs')
        if (set(value) != {'inputs'} or not isinstance(inputs, dict)
                or set(inputs) != {'source_sha256', 'target', 'filename', 'wheel_sha256', 'size'}
                or not all(isinstance(inputs[field], str) and SHA.fullmatch(inputs[field])
                           for field in ('source_sha256', 'wheel_sha256'))
                or not isinstance(inputs['target'], dict)
                or not isinstance(inputs['filename'], str) or Path(inputs['filename']).name != inputs['filename']
                or not inputs['filename'].endswith('.whl')
                or type(inputs['size']) is not int or inputs['size'] <= 0
                or hashlib.sha256(canonical(inputs) + b'\n').hexdigest() != identity):
            raise ValueError('invalid compiled wheel evidence')
    elif kind == 'local-projects':
        if set(value) == {'dependencies', 'vcs', 'build_requirements'}:
            return None  # The legacy format never bound the Git ref population.
        inputs, metadata = value.get('inputs'), value.get('metadata')
        if (set(value) != {'inputs', 'metadata'} or not isinstance(inputs, dict)
                or not isinstance(inputs.get('computation'), dict) or not isinstance(inputs.get('git'), dict)
                or not isinstance(metadata, dict) or set(metadata) != {'dependencies', 'vcs', 'build_requirements'}
                or any(not isinstance(metadata[key], list) or not all(isinstance(row, str) for row in metadata[key])
                       for key in ('dependencies', 'vcs'))
                or not isinstance(metadata['build_requirements'], list)
                or any(not isinstance(group, list) or not all(isinstance(row, str) for row in group)
                       for group in metadata['build_requirements'])
                or hashlib.sha256(canonical(inputs) + b'\n').hexdigest() != identity):
            raise ValueError('invalid local project result identity')
    elif kind == 'conda-abi-checkpoints':
        if (set(value) != {'identity', 'receipt'} or value['identity'] != identity
                or not isinstance(value['receipt'], dict)
                or set(value['receipt']) != {'original', 'validated', 'conflicts'}
                or not all(isinstance(value['receipt'][key], dict) for key in ('original', 'validated'))
                or not isinstance(value['receipt']['conflicts'], list)):
            raise ValueError('invalid ABI result checkpoint identity')
        kind = 'conda-abi'
    elif kind in {'static-recipes', 'pip-solutions'}:
        if value.get('identity') != identity:
            raise ValueError('computation result identity differs')
        if kind == 'pip-solutions':
            if (set(value) != {'identity', 'packages', 'runtime'}
                    or not isinstance(value['runtime'], dict) or not isinstance(value['packages'], list)
                    or not all(isinstance(row, dict) for row in value['packages'])):
                raise ValueError('invalid Pip solution result')
            identity = hashlib.sha256(canonical([identity, value['runtime']]) + b'\n').hexdigest()
        elif (set(value) != {'identity', 'task', 'plan', 'groups', 'apt', 'upgrades', 'vcs', 'issues', 'native'}
              or not isinstance(value['task'], str) or not isinstance(value['plan'], dict)
              or not isinstance(value['groups'], dict) or value['issues'] != []
              or any(not isinstance(value[field], list) for field in ('apt', 'upgrades', 'vcs'))
              or value['native'] is not None and (not isinstance(value['native'], list) or len(value['native']) != 5)):
            raise ValueError('incomplete static recipe result')
    elif kind == 'native-loading-probes':
        if (set(value) != {'identity', 'probe'} or not isinstance(value['identity'], dict)
                or not isinstance(value['probe'], dict)
                or hashlib.sha256(canonical(value['identity']) + b'\n').hexdigest() != identity):
            raise ValueError('invalid native loading result identity')
    else:
        inputs = value.get('inputs')
        if not isinstance(inputs, dict):
            raise ValueError('invalid source result inputs')
        # Only the new source receipt schema has a scoped computation proof.
        if 'computation' not in inputs:
            return None
        if hashlib.sha256(canonical(inputs) + b'\n').hexdigest() != identity:
            raise ValueError('source result identity differs')
        if kind == 'source-builds':
            if (set(value) != {'inputs', 'metadata', 'compilation_probe'}
                    or type(value['compilation_probe']) is not bool
                    or not isinstance(value['metadata'], dict)
                    or value['metadata'].get('sha256') != inputs.get('archive')
                    or not isinstance(inputs.get('archive'), str) or not SHA.fullmatch(inputs['archive'])):
                raise ValueError('incomplete source metadata result')
        elif kind == 'source-compilations':
            success = (set(value) == {'inputs', 'wheel_sha256'} and isinstance(value['wheel_sha256'], str)
                       and SHA.fullmatch(value['wheel_sha256']))
            rejected = (set(value) == {'inputs', 'compiler_rejection'}
                        and isinstance(value['compiler_rejection'], str) and value['compiler_rejection'])
            if not (success or rejected):
                raise ValueError('incomplete source compilation result')
        elif kind == 'source-compilation-native':
            failure = value.get('native_failure')
            if (set(value) != {'inputs', 'native_failure'} or not isinstance(failure, dict)
                    or set(failure) != {'requirements', 'diagnostics'}
                    or not isinstance(failure['requirements'], dict) or not failure['requirements']
                    or not isinstance(failure['diagnostics'], list) or not failure['diagnostics']):
                raise ValueError('incomplete native compilation observation')
        else:
            raise ValueError('unknown source computation result kind')
    return kind, identity


def _computation_result_kinds():
    return ('static-recipes', 'pip-solutions', 'source-compilations',
            'source-compilation-native', 'source-builds', 'native-loading-probes',
            'local-projects', 'compiled-wheels')


def _publish_computation_receipt(results, relative, raw, *, sealed_path=None):
    value = json.loads(raw)
    address = _computation_result_address(relative, value)
    if address is None:
        return
    kind, identity = address
    if kind == 'compiled-wheels':
        inputs = value['inputs']
        if (results.objects.find(inputs['wheel_sha256'], size=inputs['size']) is None
                or results.objects.find(inputs['source_sha256']) is None):
            raise ValueError('compiled wheel receipt has no retained content')
    previous = results.find(kind, identity)
    if previous is not None:
        if json.loads(previous.read_bytes()) != value:
            raise ValueError('conflicting results for one semantic identity: ' + identity)
        return
    encoded = canonical(value) + b'\n'
    sha = hashlib.sha256(encoded).hexdigest()
    if sealed_path is not None and raw == encoded:
        results.publish(kind, identity, sealed_path, sha, size=len(encoded))
    else:
        with tempfile.TemporaryDirectory(dir=results.objects.storage) as folder:
            source = Path(folder) / 'receipt.json'
            source.write_bytes(encoded)
            source.chmod(0o444)
            results.publish(kind, identity, source, sha, size=len(encoded))


def _stopped_computation_contract(manager, root, stage, store):
    """An interrupted stage must have an authenticated historical producer."""
    if stage.parent != root or stage.name == 'incoming':
        return None
    prefix, separator, suffix = stage.name.partition('incoming-')
    operation, dash, attempt = suffix.partition('-')
    number, round_separator, round_number = attempt.partition('-round-')
    if (prefix or not separator or not dash or not SHA.fullmatch(operation)
            or not number.isascii() or not number.isdecimal() or int(number) < 1
            or (round_separator and (not round_number.isascii() or not round_number.isdecimal()
                                     or int(round_number) < 1))):
        raise ValueError('invalid stopped computation stage identity')
    latest = manager._read(operation)
    if latest is None or int(number) > latest['attempt']:
        raise ValueError('stopped computation stage has no admitted attempt')
    previous = latest if int(number) == latest['attempt'] else json.loads(
        safe(manager.root / operation / f'attempt-{int(number):04d}.json').read_bytes())
    compatibility = previous['compatibility']
    if (previous['operation_id'] != operation or previous['attempt'] != int(number)
            or hashlib.sha256(canonical(compatibility)).hexdigest() != operation):
        raise ValueError('stopped computation source contract differs')
    if any(member['pid'] != os.getpid() for member in JobScope.members(previous)) or manager._containers(previous):
        raise RuntimeError('cannot retain computation receipts with active writers')
    sources = compatibility['fetch_sources']
    # The source snapshot is admitted into the root CAS before starting the
    # worker. Older stages lacking that provenance remain historical, not
    # promoted merely because they contain a JSON file with a plausible name.
    if not sources or any(store.find(sha) is None for sha in sources.values()):
        return None
    return compatibility


def _retain_stopped_computations(manager, root, account, stage, store):
    from gpt_trace_transport.result_store import ResultStore
    stage = Path(stage)
    if stage.name == 'incoming' or not stage.exists() and not stage.is_symlink():
        return
    if (stage.is_symlink() or not stage.is_dir() or stage.stat().st_uid != account.pw_uid
            or stage.stat().st_mode & 0o077):
        raise ValueError('unsafe stopped computation stage')
    metadata = stage / 'metadata'
    if not metadata.exists() and not metadata.is_symlink():
        return
    safe(metadata, directory=True, owner=account.pw_uid)
    marker = safe(stage / 'STAGING', owner=account.pw_uid)
    if marker.read_bytes() != b'Uncommitted, verified-resumable dependency acquisition.\n':
        raise ValueError('invalid stopped computation staging marker')
    if _stopped_computation_contract(manager, root, stage, store) is None:
        return
    results = ResultStore(store.storage)
    for kind in (*_computation_result_kinds(), 'conda-abi-checkpoints'):
        directory = metadata / kind
        if not directory.exists() and not directory.is_symlink():
            continue
        safe(directory, directory=True, owner=account.pw_uid)
        for path in sorted(directory.iterdir()):
            if path.name.startswith('.'):
                continue  # write_new has not committed a named result.
            relative = path.relative_to(stage)
            if path.suffix != '.json':
                raise ValueError('unexpected stopped computation receipt path')
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, account.pw_uid)
                    or info.st_mode & 0o022):
                raise ValueError('unsafe stopped computation receipt')
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(descriptor, 'rb') as stream:
                before = os.fstat(stream.fileno())
                signature = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns,
                                         row.st_ctime_ns, row.st_uid, row.st_mode)
                if signature(info) != signature(before):
                    raise ValueError('stopped computation receipt changed before opening')
                raw = stream.read()
                if len(raw) != before.st_size or signature(before) != signature(os.fstat(stream.fileno())):
                    raise ValueError('stopped computation receipt changed while reading')
            _publish_computation_receipt(results, relative, raw)


def _retain_computation_results(results, stage, inventory):
    kinds = set(_computation_result_kinds())
    for row in inventory['files']:
        relative = pool_relative(row['path'])
        if relative.parent.parent != Path('metadata') or relative.parent.name not in kinds:
            continue
        path = safe(stage / relative, immutable=True)
        raw = path.read_bytes()
        if len(raw) != row['size'] or hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('computation result differs from its sealed inventory')
        _publish_computation_receipt(results, relative, raw, sealed_path=path)


def _stage_computation_results(manager, snapshot):
    from gpt_trace_transport.result_store import ResultStore
    results = ResultStore(manager.base.parent)
    directory = snapshot / 'checkpoint-results'
    directory.mkdir(mode=0o755)
    for kind in _computation_result_kinds():
        target = directory / kind
        target.mkdir(mode=0o755)
        for identity, source in results.entries(kind):
            os.link(source, target / (identity + '.json'), follow_symlinks=False)
        target.chmod(0o555)
        sync_directory(target)
    directory.chmod(0o555)
    sync_directory(directory)
    sync_directory(snapshot)


def _retain_authenticated_objects(storage, stage, inventory):
    store = ObjectStore(storage)
    checksums = {}
    for sha, algorithm, value in inventory.get('integrity_checksums', ()):
        if sha not in inventory['objects']:
            raise RuntimeError('checksum proof has no sealed object')
        checksums.setdefault(sha, []).append((algorithm, value))
    for sha, row in inventory['objects'].items():
        if row['path'] != f'objects/sha256/{sha[:2]}/{sha}' or row['sha256'] != sha:
            raise RuntimeError('sealed exploration object identity differs: ' + sha)
        store.publish(stage / pool_relative(row['path']), sha, size=row['size'], checksums=checksums.get(sha, ()))


    # The ABI transaction receipt is keyed by the exact target, immutable
    # Conda lock, verifier and scoped native closure. Only sealed inventory
    # members are eligible; a partial exploration cannot publish a result.
    from gpt_trace_transport.result_store import ResultStore
    results = ResultStore(storage)
    for row in inventory['files']:
        relative = pool_relative(row['path'])
        if relative.parent != Path('metadata/conda-abi-checkpoints'):
            continue
        identity = relative.stem
        if relative.suffix != '.json' or not SHA.fullmatch(identity):
            raise RuntimeError('invalid ABI result checkpoint path')
        path = safe(stage / relative, immutable=True)
        evidence = json.loads(path.read_bytes())
        if set(evidence) != {'identity', 'receipt'} or evidence['identity'] != identity:
            raise RuntimeError('invalid ABI result checkpoint identity')
        raw = path.read_bytes()
        if len(raw) != row['size'] or hashlib.sha256(raw).hexdigest() != row['sha256']:
            raise ValueError('ABI computation result differs from its sealed inventory')
        _publish_computation_receipt(results, relative, raw, sealed_path=path)
    _retain_computation_results(results, stage, inventory)


def _retain_predecessor_objects(storage, stage, inventory):
    # Historical Pip projections could retain checksum receipts for retired
    # objects. A verified predecessor authorizes only its declared objects.
    # Project the receipts without changing the sealed predecessor or importing
    # any bytes not named by its authenticated inventory.
    checksums = [[sha, algorithm, value]
                 for sha, algorithm, value in inventory.get('integrity_checksums', ())
                 if sha in inventory['objects']]
    _retain_authenticated_objects(storage, stage, {**inventory, 'integrity_checksums': checksums})


def _retired_pool(root, operation_id):
    return root / ('retired-'+identifier(operation_id))


def _metadata_artifact_compatible(previous, current):
    # Only immutable artifact bytes cross this boundary. Neither old resolver
    # decisions nor old build-layer observations authorize target metadata.
    keys = {'fetch_kind', 'pool_schema', 'pins', 'platform', 'coverage',
            'conda_lock_sha256', 'golden_dependency'}
    return (isinstance(previous, dict) and isinstance(current, dict)
            and previous != current and keys <= previous.keys() and keys <= current.keys()
            and all(previous[key] == current[key] for key in keys))


def _apt_repair_source(manager, root, state):
    ready = root/'ready'
    candidates = []
    if ready.exists() or ready.is_symlink():
        safe(ready, immutable=True, directory=True)
        published = json.loads(safe(ready/'inventory.json', immutable=True).read_bytes())
        prior_id = identifier(published['operation_id'])
        # The inventory names its actual owner. Never pair ready with an unrelated journal.
        directories = [(prior_id, ready)]
    else:
        directories = [(entry.name, _retired_pool(root, entry.name))
                       for entry in manager.root.iterdir()
                       if entry.is_dir() and not entry.is_symlink() and SHA.fullmatch(entry.name)]
    for prior_id, candidate in directories:
        if not candidate.exists() and not candidate.is_symlink():
            continue
        prior = manager._read(prior_id)
        if prior is None or prior['operation_id'] != prior_id:
            raise RuntimeError('published pool has no authenticated preparation owner')
        if not _metadata_artifact_compatible(prior['compatibility'], state['compatibility']):
            continue
        proof = prior.get('publication_verified')
        if prior['phase'] not in TERMINAL or not isinstance(proof, dict):
            continue
        if prior['phase'] == 'ready':
            if (prior.get('result') != proof or proof.get('runtime_integrated') is not True
                    or proof.get('prepared_setups') is not True or not SHA.fullmatch(str(proof.get('generation', '')))):
                raise RuntimeError('ready predecessor has an invalid integration proof')
        elif prior.get('result') is not None or proof.get('runtime_integrated') != 'pending':
            continue
        if JobScope.members(prior) or manager._containers(prior):
            raise RuntimeError('APT repair predecessor still has active owners')
        inventory = verify_published_inventory(candidate, prior, proof)
        current = state['compatibility']
        if (inventory.get('schema') != 2 or inventory.get('kind') != 'download-only-pool'
                or inventory.get('conda_lock_sha256') != current['conda_lock_sha256']
                or any(inventory.get(key) != value for key, value in current['coverage'].items())):
            raise RuntimeError('prior inventory differs from the current pool contract')
        raw = safe(candidate/'metadata/apt-closure.json', immutable=True).read_bytes()
        rows = [row for row in inventory['files'] if row['path'] == 'metadata/apt-closure.json']
        closure = json.loads(raw)
        if (len(rows) != 1 or rows[0]['sha256'] != hashlib.sha256(raw).hexdigest()
                or rows[0]['size'] != len(raw)
                or not SHA.fullmatch(str(closure.get('golden_dpkg_status_sha256', '')))
                or closure.get('golden_package_inventory_sha256') != current['golden_dependency']['apt_package_manifest_sha256']):
            raise RuntimeError('prior APT closure does not match repair contract')
        candidates.append((candidate, prior, inventory))
    if len(candidates) > 1:
        raise RuntimeError('ambiguous sealed APT repair predecessor')
    return candidates[0] if candidates else None


def _published_progress(ready, state, proof):
    inventory = verify_published_inventory(ready, state, proof)
    relative = 'metadata/fetch-progress.json'
    entries = [row for row in inventory['files'] if row['path'] == relative]
    if len(entries) != 1:
        raise RuntimeError('published pool lacks its final progress inventory entry')
    raw = safe(Path(ready) / relative, immutable=True).read_bytes()
    if len(raw) != entries[0]['size'] or hashlib.sha256(raw).hexdigest() != entries[0]['sha256']:
        raise RuntimeError('published pool progress differs from its verified inventory')
    def reject(message, _reason, **_values):
        raise RuntimeError(message)
    progress = _validate_fetch_progress(json.loads(raw), state['operation_id'], reject)
    if (progress.get('operation_id') != state['operation_id'] or progress.get('schema') != 2
            or progress.get('volume', {}).get('complete') is not True):
        raise RuntimeError('published pool lacks final measured acquisition progress')
    return progress


def _integration_progress(prior, stage, completed=None, total=None, unit='', details=''):
    if (completed is not None and (type(completed) is not int or completed < 0)
            or total is not None and (type(total) is not int or total < 0)
            or completed is not None and total is not None and completed > total):
        raise RuntimeError('invalid integration progress counters')
    return {**prior, 'stage': stage, 'completed': completed, 'total': total, 'unit': unit,
            'details': ''.join(ch for ch in details if ch.isprintable())[:1024],
            'stage_epoch': prior['stage_epoch'] + int((stage, unit) != (prior['stage'], prior['unit'])),
            'pip_active': 0}


class NativeResolutionRequired(RuntimeError):
    def __init__(self, requirements, *, retained=None, optional=()):
        super().__init__('exploration observed unsatisfied native requirements')
        self.requirements = requirements
        self.retained = retained
        self.optional = optional


def _native_requirements(manager, requirements):
    import runpy
    adapter = manager.source_root / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    return runpy.run_path(str(adapter/'os_packages.py'))['native_requirement_paths'](requirements)


def _native_request_batch(manager, requirements, optional):
    import runpy
    adapter = manager.source_root / 'apps/runner/src/gpt_trace_runner/superbench/adapters/swe_gym'
    return runpy.run_path(str(adapter/'os_packages.py'))['native_request_batch'](requirements, optional)


def _exploration_suffix(round_number):
    if type(round_number) is not int or round_number < 0:
        raise RuntimeError('invalid native exploration round')
    return '-round-' + str(round_number) if round_number else ''


def _incoming_name(state):
    return ('incoming-' + identifier(state['operation_id']) + '-' + str(state['attempt'])
            + _exploration_suffix(state.get('exploration_round', 0)))


def _exploration_path(root, state, name):
    prefix = 'incoming-' + identifier(state['operation_id']) + '-'
    if not isinstance(name, str) or not name.startswith(prefix):
        raise RuntimeError('invalid exploration stage')
    attempt, separator, round_number = name[len(prefix):].partition('-round-')
    if (not attempt.isascii() or not attempt.isdecimal() or not 1 <= int(attempt) <= state['attempt']
            or separator and (not round_number.isascii() or not round_number.isdecimal()
                              or not 1 <= int(round_number) <= state.get('exploration_round', 0))):
        raise RuntimeError('invalid exploration stage attempt or round')
    return root / name


def _candidate_path(root, state, candidate):
    if candidate['stage'] == _optimized_pool_name(state, candidate['proof']['manifest_sha256']):
        return root / candidate['stage']
    return _exploration_path(root, state, candidate['stage'])


def _candidate_inventory(root, state, candidate):
    proof = candidate['proof']
    stage = _candidate_path(root, state, candidate)
    if proof['pool_directory'] != str(stage):
        raise RuntimeError('exploration candidate path differs from its proof')
    return stage, verify_published_inventory(stage, state, proof)


def _record_native_exploration(manager, state, demand, *, retained=None):
    if any(member['pid'] != os.getpid() for member in JobScope.members(state)) or manager._containers(state):
        raise RuntimeError('native exploration requires all guest descendants to be stopped')
    batch = _native_request_batch(manager, demand.requirements, demand.optional)
    discovered = batch['requirements']
    with manager.lock():
        current = manager._read(state['operation_id'])
        if (current['attempt'] != state['attempt'] or current.get('acquisition_plan') is not None
                or current.get('exploration_proof') is not None):
            raise RuntimeError('native requirement belongs to a closed exploration')
        prior_batch = _native_request_batch(manager, current.get('native_requests', {}), current.get('native_optional', ()))
        prior = prior_batch['requirements']
        if any(key in prior and prior[key] != paths for key, paths in discovered.items()):
            raise RuntimeError('target native observation changed an existing lookup') from demand
        merged = {**prior, **discovered}
        mandatory = (prior.keys() - set(prior_batch['optional'])) | (discovered.keys() - set(batch['optional']))
        optional = sorted(merged.keys() - mandatory)
        if merged == prior and optional == prior_batch['optional']:
            raise RuntimeError('native exploration made no progress: ' + ', '.join(sorted(discovered))) from demand
        updated = {**current, 'phase': 'running', 'native_requests': merged, 'native_optional': optional,
                   'exploration_round': current.get('exploration_round', 0) + 1}
        candidate = updated.pop('exploration_candidate', None)
        if candidate is not None:
            updated['exploration_donor'] = candidate
        if retained is not None:
            updated['exploration_retained'] = [*current.get('exploration_retained', ()), retained.name]
        updated.pop('integration_progress', None)
        updated.pop('exploration_build', None)
        updated.pop('exploration_observations', None)
        updated.pop('built_generation', None)
        manager._write(updated)
        return updated


def _template_registry(manager):
    from workstation_broker.templates import TemplateRegistry
    limit = _preparation_timeout(manager.source_root, 'timeout_seconds')
    checked = {}

    def image_info(path):
        value = json.loads(subprocess.check_output(
            ['qemu-img', 'info', '--output=json', str(path)], timeout=limit))
        signature = file_signature(path)
        if checked.get(path) != signature:
            subprocess.run(['qemu-img', 'check', str(path)], check=True, timeout=limit)
            checked[path] = signature
        return value

    return TemplateRegistry(manager.template_root, manager.base, image_info, source_root=manager.source_root)


def _check_materialized_generation(manager, generation, proof, operation_id):
    registry = _template_registry(manager)
    manifest = registry.validate_generation(generation, complete=True, check_images=True)
    identity = manifest['dependency_pool']
    if (identity['inventory_sha256'] != proof['manifest_sha256']
            or identity['operation_id'] != operation_id):
        raise RuntimeError('template generation belongs to another locked acquisition')
    for template_id in manifest['templates']:
        record = registry.select(template_id, generation)
        for logical, row in manifest['task_artifacts'].items():
            if row['template_id'] == template_id:
                registry.task_scope(record, logical)


def _build_locked_templates(manager, state, ready, result, plan):
    operation_id = state['operation_id']
    def active(current):
        publication = current.get('publication_verified')
        return (current['attempt'] == state['attempt']
                and current.get('acquisition_plan') == state['acquisition_plan']
                and publication == result and publication.get('runtime_integrated') == 'pending')

    with manager.lock():
        current = manager._read(operation_id)
        if not active(current):
            raise RuntimeError('template construction requires a published locked acquisition')
        state = {**current, 'integration_progress': _integration_progress(
            current['integration_progress'], 'Matérialisation des recettes sélectionnées')}
        manager._write(state)

    def report(stage, completed=None, total=None, unit='', details=''):
        with manager.lock():
            current = manager._read(operation_id)
            if not active(current):
                raise RuntimeError('template progress no longer belongs to the locked acquisition')
            prior = current['integration_progress']
            updated = _integration_progress(prior, stage, completed, total, unit, details)
            if updated != prior:
                manager._write({**current, 'integration_progress': updated})

    def observe_native(logical, requirements):
        requirements = _native_requirements(manager, requirements)
        with manager.lock():
            current = manager._read(operation_id)
            if not active(current):
                raise RuntimeError('native evidence belongs to a different locked acquisition')
            observed = current.get('materialization_observations', {})
            if logical in observed and observed[logical] != requirements:
                raise RuntimeError('conflicting native observations for ' + logical)
            manager._write({**current, 'materialization_observations': {**observed, logical: requirements}})
        raise NativeResolutionRequired(requirements)

    builder = _preparation_source_module(manager, 'build_local_templates.py')
    generation = state.get('built_generation')
    if generation is not None:
        final = manager.template_root / 'swe-gym-lite' / 'generations' / identifier(generation)
        if final.exists() or final.is_symlink():
            safe(final, directory=True)
            if final.stat().st_mode & 0o222:
                final.chmod(0o555)
                sync_directory(final)
                sync_directory(final.parent)
            _check_materialized_generation(manager, generation, result, operation_id)
            return generation
    inventory = verify_published_inventory(ready, state, result)
    sources = _preparation_source_module(manager, 'superbench_pool.py',
        state['compatibility']['fetch_sources']['scripts/superbench_pool.py'])
    sources.verify_locked_pip_archives(ready, inventory)
    archives = {sha: safe(ready / pool_relative(row['path']), immutable=True)
                for sha, row in inventory['objects'].items()}
    args = SimpleNamespace(operation_id=operation_id, virtual_gib=builder.VIRTUAL_GIB,
                           free_space_gib=builder.FREE_SPACE_GIB)
    try:
        generation = Path(builder.build(args, progress=report, observe_native=observe_native,
                                  recipe_options=plan['recipes'], recipe_archives=archives)).name
    except NativeResolutionRequired as demand:
        raise RuntimeError('locked materialization discovered unresolved native requirements; '
                           'acquisition plan retained unchanged: ' + json.dumps(demand.requirements, sort_keys=True)) from demand
    generation = identifier(generation)
    _check_materialized_generation(manager, generation, result, operation_id)
    return generation


def _preparation_source_module(manager, filename, expected=None):
    source = manager.source_root / 'scripts' / filename
    raw = source.read_bytes()
    if expected is not None and hashlib.sha256(raw).hexdigest() != expected:
        raise RuntimeError('preparation source changed after admission: ' + filename)
    name = Path(filename).stem
    spec = importlib.util.spec_from_file_location('swegym_' + name, source)
    if spec is None or spec.loader is None:
        raise RuntimeError('preparation source module is unavailable: ' + filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(raw, str(source), 'exec'), module.__dict__)
    return module


def _plan_file(manager, state):
    return manager.root / identifier(state['operation_id']) / 'acquisition-plan.json'


def _available_candidate_files(stage, inventory, retained, *, storage=None):
    available = set()
    for row in inventory['files']:
        name = row['path']
        relative = pool_relative(name)
        try:
            path = safe(stage / relative, immutable=True)
        except FileNotFoundError:
            if inventory['objects'].get(row['sha256']) != row:
                continue
            try:
                source = safe(retained / relative, immutable=True)
            except FileNotFoundError:
                source = None if storage is None else ObjectStore(storage).find(row['sha256'], size=row['size'])
                if source is None:
                    continue
            if source.stat().st_size != row['size']:
                raise RuntimeError('retained exploration archive size differs: ' + name)
            path = stage / relative
            _make_pool_parent(path, stage)
            os.link(source, path)
            sync_directory(path.parent)
        if path.stat().st_size != row['size']:
            raise RuntimeError('explored artifact size differs from its inventory: ' + name)
        available.add(name)
    return available


def _optimized_pool_name(state, manifest_sha):
    return 'planned-' + identifier(state['operation_id']) + '-' + identifier(manifest_sha)


def _discovery_metadata(donor, inventory, name, *, sealed=True):
    receipt, = [row for row in inventory['files'] if row['path'] == name]
    path = safe(donor / pool_relative(name), immutable=True) if sealed else donor / pool_relative(name)
    raw = path.read_bytes()
    if len(raw) != receipt['size'] or hashlib.sha256(raw).hexdigest() != receipt['sha256']:
        raise RuntimeError('discovery plan differs from its inventory: ' + name)
    return json.loads(raw)


def _project_conda_discovery(sources, donor, inventory, *, sealed=True):
    return sources.project_conda_inventory(inventory, _discovery_metadata(
        donor, inventory, 'metadata/conda-acquisition.json', sealed=sealed))


def _project_system_discovery(sources, donor, inventory):
    planned = _project_conda_discovery(sources, donor, inventory)
    planned = sources.project_apt_inventory(planned,
        _discovery_metadata(donor, inventory, 'metadata/apt-acquisition.json'),
        _discovery_metadata(donor, inventory, 'metadata/apt-closure.json'))
    return sources.project_bootstrap_inventory(planned,
        _discovery_metadata(donor, inventory, 'metadata/bootstrap-acquisition.json'))


def _pip_exploration_inputs(manager, state, donor, inventory):
    expected = state['compatibility']['fetch_sources']['scripts/superbench_pool.py']
    sources = _preparation_source_module(manager, 'superbench_pool.py', expected)
    files = {row['path']: row for row in inventory['files']}
    def pip_evidence(name):
        receipt = files[name]
        raw = safe(donor / pool_relative(name), immutable=True).read_bytes()
        if len(raw) != receipt['size'] or hashlib.sha256(raw).hexdigest() != receipt['sha256']:
            raise RuntimeError('sealed Pip exploration evidence changed: ' + name)
        return raw
    plans = {Path(name).stem.removeprefix('pip-plan-'): pip_evidence(name)
             for name in files if Path(name).parent == Path('metadata') and Path(name).match('pip-plan-*.json')}
    catalog = json.loads(pip_evidence('metadata/pip-exploration.json'))
    roots, frozen = sources.pip_exploration_roots(inventory, catalog, plans)
    candidates, task_roots, frozen = sources.pip_recipe_scopes(inventory, catalog, plans, roots, frozen)
    return sources, catalog, plans, roots, candidates, task_roots, frozen


def _exploration_objects(root, state):
    return root / ('explored-objects-' + identifier(state['operation_id']))


def _available_pip_objects(donor, inventory, catalog, retained, *, storage=None):
    """Measure admitted local bytes after the exploration, not before it."""
    artifacts = catalog['artifacts']
    available = set()
    for row in inventory['files']:
        sha = row['sha256']
        if sha not in artifacts or not (row == inventory['objects'].get(sha)
                                        or row['path'].startswith('downloads/')):
            continue
        path = donor / pool_relative(row['path'])
        if path.exists() or path.is_symlink():
            if safe(path, immutable=True).stat().st_size != artifacts[sha]['size']:
                raise RuntimeError('explored Pip object size differs: ' + sha)
            available.add(sha)
    for sha, record in sorted(artifacts.items()):
        identifier(sha)
        path = retained / pool_relative(f'objects/sha256/{sha[:2]}/{sha}')
        if path.exists() or path.is_symlink():
            if safe(path, immutable=True).stat().st_size != record['size']:
                raise RuntimeError('retained Pip object size differs: ' + sha)
            available.add(sha)
    if storage is not None:
        store = ObjectStore(storage)
        for sha, row in artifacts.items():
            if sha not in available and store.find(sha, size=row['size']) is not None:
                available.add(sha)
    return available


def _stage_pip_assignment(state, root, candidate, donor, inventory, projected, generated):
    if projected is inventory:
        return candidate, donor, inventory

    files = {row['path']: row for row in inventory['files']}
    manifest_sha = hashlib.sha256(canonical(projected) + b"\n").hexdigest()
    folder = root / _optimized_pool_name(state, manifest_sha)
    proof = {**candidate['proof'], 'manifest_sha256': manifest_sha, 'pool_directory': str(folder),
             'file_count': len(projected['files'])}
    optimized = {'stage': folder.name, 'proof': proof}
    if folder.exists() or folder.is_symlink():
        verify_published_inventory(folder, state, proof)
        return optimized, folder, projected

    with tempfile.TemporaryDirectory(prefix='.planned-pool-', dir=root) as temporary:
        stage = Path(temporary)
        for row in projected['files']:
            name = row['path']
            path = stage / pool_relative(name)
            if name in generated:
                path.parent.mkdir(parents=True, exist_ok=True)
                atomic_json(path, generated[name])
            elif name in files:
                if files[name] != row:
                    raise RuntimeError('explored file differs from its retained input: ' + name)
                source = donor / pool_relative(name)
                if not (source.exists() or source.is_symlink()):
                    # Only registered archive bytes can be absent from an
                    # otherwise sealed inventory and acquired by the plan.
                    obj = projected['objects'].get(row['sha256'])
                    if (obj is not None and obj['size'] == row['size']
                            and (obj == row or name.startswith(('downloads/', 'apt/archives/')))):
                        continue
                source = safe(source, immutable=True)
                if source.stat().st_size != row['size']:
                    raise RuntimeError('explored file size differs: ' + name)
                path.parent.mkdir(parents=True, exist_ok=True)
                os.link(source, path)
            else:
                obj = projected['objects'].get(row['sha256'])
                if obj is None or obj['size'] != row['size'] or (obj != row and not name.startswith('apt/archives/')):
                    raise RuntimeError('projected file lacks an acquisition identity: ' + name)
        atomic_json(stage / 'inventory.json', projected)
        for directory in sorted((path for path in stage.rglob('*') if path.is_dir()), reverse=True):
            directory.chmod(0o555)
            sync_directory(directory)
        stage.chmod(0o555)
        sync_directory(stage)
        os.rename(stage, folder)
        sync_directory(root)
    return optimized, folder, projected


def _exploration_journal(manager, state):
    baseline = state['exploration_candidate']['proof']['manifest_sha256']
    return _plan_file(manager, state).parent / ('exploration-' + identifier(baseline))


def _read_exploration_proof(manager, state):
    path = _exploration_journal(manager, state) / 'complete.json'
    raw = safe(path, immutable=True).read_bytes()
    proof = json.loads(raw)
    if (hashlib.sha256(raw).hexdigest() != state['exploration_proof'] or proof['schema'] != 3
            or set(proof) != {'schema', 'exploration', 'optimizer_seed', 'recipes'}
            or not isinstance(proof.get('optimizer_seed'), dict)
            or proof['exploration'] != state['exploration_candidate'] or not proof['recipes']):
        raise RuntimeError('completed exploration proof differs from its sealed journal')
    return proof


def _sri_discovery_plan(sources, donor, inventory):
    name = 'metadata/npm-acquisition.json'
    row, = [row for row in inventory['files'] if row['path'] == name]
    raw = safe(donor / name, immutable=True).read_bytes()
    if len(raw) != row['size'] or hashlib.sha256(raw).hexdigest() != row['sha256']:
        raise RuntimeError('registry discovery manifest differs from sealed inventory')
    return sources.validate_sri_plan(json.loads(raw))


def _locked_volume(plan):
    extra = sum(row['size'] for row in plan['sri_transfers'].values())
    return plan['unique_bytes'] + extra, plan['remaining_bytes'] + extra


def _lock_acquisition_plan(manager, state, root, migration):
    if state.get('exploration_proof') is None or state.get('acquisition_plan') is not None:
        raise RuntimeError('optimization requires completed, unlocked exploration')
    predecessor = (None if migration is None or migration[0] != root / 'ready' else
                   {'operation_id': migration[1]['operation_id'],
                    'proof': migration[1]['publication_verified']})
    explored = state['exploration_candidate']
    proof_identity = state['exploration_proof']
    certified = _read_exploration_proof(manager, state)
    path = _plan_file(manager, state)
    if path.exists() or path.is_symlink():
        encoded = safe(path, immutable=True).read_bytes()
        plan = json.loads(encoded)
        if (plan.get('schema') != 3 or plan['predecessor'] != predecessor or plan['exploration'] != explored
                or plan['exploration_proof'] != proof_identity
                or plan['recipe_proofs'].keys() != certified['recipes'].keys()
                or any(identity not in certified['recipes'][task] for task, identity in plan['recipe_proofs'].items())):
            raise RuntimeError('persisted acquisition plan differs from validated exploration')
    else:
        donor, inventory = _candidate_inventory(root, state, explored)
        sources, catalog, plans, roots, candidates, task_roots, frozen = _pip_exploration_inputs(
            manager, state, donor, inventory)
        available_objects = _available_pip_objects(donor, inventory, catalog, _exploration_objects(root, state), storage=root.parent)
        indexes, recipes = sources.choose_certified_pip_assignment(
            catalog, roots, candidates, task_roots, frozen, certified['recipes'],
            seed=certified['optimizer_seed'], available=available_objects,
            fixed_objects=sources.pip_fixed_objects(inventory, catalog, frozen))
        system_inventory = _project_system_discovery(sources, donor, inventory)
        projected, generated = sources.project_pip_inventory(system_inventory, catalog, plans, indexes, frozen)
        native_options = _discovery_metadata(donor, inventory, 'metadata/native-loading-options.json')
        projected, native_generated = sources.project_native_loading_plan(projected, native_options, recipes)
        generated.update(native_generated)
        candidate, stage, projected = _stage_pip_assignment(
            state, root, explored, donor, inventory, projected, generated)
        scopes = sources.selected_pip_recipe_options(candidates, task_roots, indexes, recipes)
        available = _available_candidate_files(stage, projected, _exploration_objects(root, state), storage=root.parent)
        plan = {**pool_acquisition(projected, available),
                'schema': 3, 'candidate': candidate, 'exploration': explored,
                'exploration_proof': proof_identity, 'recipe_proofs': recipes,
                'recipes': scopes, 'predecessor': predecessor,
                'sri_transfers': _sri_discovery_plan(sources, donor, inventory)}
        encoded = canonical(plan) + b"\n"
        atomic_json(path, plan)
    with manager.lock():
        current = manager._read(state['operation_id'])
        if (current.get('exploration_candidate') != explored or current.get('exploration_proof') != proof_identity
                or current.get('acquisition_plan') is not None or current['attempt'] != state['attempt']):
            raise RuntimeError('exploration changed before plan locking')
        current = {**current, 'acquisition_plan': hashlib.sha256(encoded).hexdigest(),
                   'acquisition_candidate': plan['candidate'], 'built_generation': None,
                   'integration_progress': _integration_progress(
                       {**current['integration_progress'], 'volume': {'identified_bytes': _locked_volume(plan)[0], 'acquired_bytes': plan['unique_bytes'] - plan['remaining_bytes'], 'artifacts': len(plan['objects']) + len(plan['sri_transfers']), 'complete': False}}, 'Plan d’acquisition verrouillé',
                       0, _locked_volume(plan)[1], 'bytes')}
        manager._write(current)
        return current


def _acquire_plan_transfers(manager, state, root, account, plan, path, candidate_stage):
    """Acquire frozen objects as the dedicated fetch account, outside the resolver."""
    manifest = safe(path, immutable=True)
    plan_sha = hashlib.sha256(canonical(plan) + b'\n').hexdigest()
    if digest(manifest) != plan_sha:
        raise RuntimeError('acquisition transfer plan differs from its manifest')
    store = ObjectStore(root.parent)
    pending = {}
    for sha, row in plan['transfers'].items():
        target = candidate_stage / pool_relative(plan['objects'][sha]['path'])
        if target.exists() or target.is_symlink():
            store.publish(safe(target, immutable=True), sha, size=row['size'])
            continue
        source = store.find(sha, size=row['size'])
        if source is None:
            pending[sha] = row
        else:
            _make_pool_parent(target, candidate_stage)
            os.link(source, target)
            sync_directory(target.parent)
    if not pending:
        return

    staging = root / 'transfer-objects'
    if not staging.exists() and not staging.is_symlink():
        staging.mkdir(mode=0o700)
    info = staging.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or staging.is_mount():
        raise RuntimeError('invalid locked transfer stage')
    if info.st_uid == 0 and account.pw_uid != 0 and not any(staging.iterdir()):
        # A previous attempt can stop after mkdir, before assigning the stage.
        os.chown(staging, account.pw_uid, account.pw_gid)
        sync_directory(staging)
        sync_directory(root)
    if staging.stat().st_uid != account.pw_uid:
        raise RuntimeError('invalid locked transfer stage')

    def transferred(sha):
        return staging / 'objects' / 'sha256' / sha[:2] / sha

    # A previous version names its transfer directory by this exact frozen
    # plan. Move its authenticated complete objects or resumable partials on
    # the same filesystem before attempting any network transfer.
    legacy = root / ('transfer-' + identifier(state['operation_id']) + '-' + plan_sha)
    if legacy.exists() or legacy.is_symlink():
        info = legacy.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid or info.st_mode & 0o077:
            raise RuntimeError('untrusted historical transfer stage')
        for sha, row in pending.items():
            target = transferred(sha)
            for suffix in ('', '.part'):
                previous = legacy / 'objects' / 'sha256' / sha[:2] / (sha + suffix)
                destination = target.with_name(sha + suffix)
                if not previous.exists() and not previous.is_symlink():
                    continue
                for directory in previous.parents:
                    if directory == legacy:
                        break
                    info = directory.lstat()
                    if not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid or info.st_mode & 0o077:
                        raise RuntimeError('untrusted historical transfer directory')
                info = previous.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != account.pw_uid
                        or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > row['size']):
                    raise RuntimeError('untrusted historical transfer member')
                if suffix == '' and (info.st_size != row['size'] or digest(previous) != sha):
                    raise RuntimeError('historical complete transfer differs from its plan')
                if target.exists() or destination.exists() or destination.is_symlink():
                    continue
                for directory in (staging / 'objects', staging / 'objects' / 'sha256', target.parent):
                    if not directory.exists() and not directory.is_symlink():
                        directory.mkdir(mode=0o700)
                        os.chown(directory, account.pw_uid, account.pw_gid)
                        sync_directory(directory.parent)
                    info = directory.lstat()
                    if not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid or info.st_mode & 0o077:
                        raise RuntimeError('untrusted transfer destination')
                os.rename(previous, destination)
                sync_directory(previous.parent)
                sync_directory(destination.parent)

    # Reserve the complete known missing payload. Unverified partial lengths
    # do not prove that the corresponding bytes will remain reusable.
    additional = 0
    for sha, row in pending.items():
        received = transferred(sha)
        if received.exists() or received.is_symlink():
            info = received.lstat()
            if (not stat.S_ISREG(info.st_mode)
                    or not (info.st_uid == account.pw_uid and stat.S_IMODE(info.st_mode) in (0o444, 0o600)
                            or info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o444)
                    or info.st_nlink != 1 or info.st_size != row['size'] or digest(received) != sha):
                raise RuntimeError('retained transfer does not match frozen acquisition')
        else:
            additional += row['size']
    manager.require_storage_capacity(additional_bytes=additional)

    # The unprivileged transfer worker may be interrupted between atomic writes.
    # Fully received objects remain available even before publication.
    if any(not transferred(sha).exists() for sha in pending):
        satisfied = canonical(sorted(plan['transfers'].keys() - pending.keys()))
        snapshot = root / ('transfer-source-' + identifier(state['operation_id']) + '-' + str(state['attempt']) + '-' + plan_sha)
        _copy_fetch_sources(manager.source_root.resolve(strict=True), snapshot, state['compatibility']['fetch_sources'])
        for directory in sorted((path for path in snapshot.rglob('*') if path.is_dir()), reverse=True):
            directory.chmod(0o555)
        snapshot.chmod(0o555)
        memfd = os.memfd_create('acquisition-satisfied', os.MFD_CLOEXEC)
        with os.fdopen(memfd, 'wb') as available:
            available.write(satisfied)
            available.flush()
            os.fchmod(memfd, 0o400)
            evidence = os.open(PROC / 'self' / 'fd' / str(memfd), os.O_RDONLY | os.O_CLOEXEC)
        with os.fdopen(evidence, 'rb'), manifest.open('rb') as stream:
            descriptor = stream.fileno()
            status = _run_fetch_worker(manager, state, root, account, trusted_fetch_python(),
                                       snapshot, snapshot / 'scripts/superbench_pool.py', staging, [
                '--execute-acquisition', '--plan-fd', str(descriptor),
                '--plan-sha256', plan_sha, '--stage', str(staging),
                '--satisfied-fd', str(evidence),
            ], extra_fds=(descriptor, evidence))
        if status != 0 or any(member['pid'] != os.getpid() for member in JobScope.members(state)):
            _kill_verified_fetch_descendants(state, _broker_cleanup_timeout(manager.source_root),
                                             _preparation_timeout(manager.source_root, 'progress_interval_seconds'))
            raise RuntimeError('locked acquisition did not complete cleanly, status ' + str(status))
        remove_fetch_sources(snapshot)

    for sha, row in pending.items():
        target = candidate_stage / pool_relative(plan['objects'][sha]['path'])
        received = transferred(sha)
        for directory in received.parents:
            if directory == staging:
                break
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid
                    or info.st_mode & 0o077 or directory.is_mount()):
                raise RuntimeError('unsafe locked acquisition directory')
        info = received.lstat()
        mode = stat.S_IMODE(info.st_mode)
        admitted = mode == 0o444 if info.st_uid == 0 else info.st_uid == account.pw_uid and mode in (0o444, 0o600)
        if (not stat.S_ISREG(info.st_mode) or info.st_size != row['size'] or info.st_nlink != 1 or not admitted):
            raise RuntimeError('locked acquisition bytes differ: ' + sha)
        _make_pool_parent(target, candidate_stage)
        received.chmod(0o444)
        os.chown(received, 0, 0)
        source = store.publish(received, sha, size=row['size'])
        os.link(source, target)
        sync_directory(target.parent)
        # The canonical store and the candidate are durable. The transfer name
        # is no longer needed, and could otherwise retain a duplicate inode.
        received.unlink()
        sync_directory(received.parent)


def _make_pool_parent(path, stage):
    for directory in reversed(path.parent.relative_to(stage).parents):
        if directory != Path('.'):
            entry = stage / directory
            if not entry.exists():
                entry.mkdir(mode=0o555)
                sync_directory(entry.parent)
            safe(entry, immutable=True, directory=True)
    if not path.parent.exists():
        path.parent.mkdir(mode=0o555)
        sync_directory(path.parent.parent)
    safe(path.parent, immutable=True, directory=True)


def _acquire_sri_plan(manager, state, root, account, plan):
    """Resolve SRI to SHA-256 without any registry resolution after lock."""
    sources = _preparation_source_module(manager, 'superbench_pool.py',
                                         state['compatibility']['fetch_sources']['scripts/superbench_pool.py'])
    rows = sources.validate_sri_plan(plan['sri_transfers'])
    store = ObjectStore(root.parent)
    staging = root / 'transfer-objects'
    if not staging.exists() and not staging.is_symlink():
        staging.mkdir(mode=0o700)
    info = staging.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or staging.is_mount():
        raise RuntimeError('unsafe locked registry transfer stage')
    if info.st_uid == 0 and account.pw_uid != 0 and not any(staging.iterdir()):
        os.chown(staging, account.pw_uid, account.pw_gid)
        sync_directory(staging)
        sync_directory(root)
    if staging.stat().st_uid != account.pw_uid:
        raise RuntimeError('unsafe locked registry transfer owner')
    resolved, pending = {}, {}

    def record(identity, source):
        row = rows[identity]
        if source.stat().st_size != row['size']:
            raise RuntimeError('locked registry artifact has different length')
        checksums = [(algorithm, value.hex()) for algorithm, value in sources.verify_sri(source, row['integrity'])]
        sha = digest(source)
        resolved[identity] = {'sha256': sha, 'size': row['size'], 'checksums': checksums}
        return store.publish(source, sha, size=row['size'],
                             checksums=[check for check in checksums if check[0] != 'sha256'])

    for identity, row in sorted(rows.items()):
        cached = None
        for algorithm, value in sources.sri_parts(row['integrity']):
            cached = store.find_checksum(algorithm, value.hex())
            if cached is not None:
                break
        if cached is None:
            pending[identity] = row
        else:
            record(identity, cached)
    if not pending:
        return resolved
    directory = staging / 'sri'
    if directory.exists() or directory.is_symlink():
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid or info.st_mode & 0o077 or directory.is_mount():
            raise RuntimeError('unsafe registry transfer directory')
    additional = 0
    for identity, row in pending.items():
        path = directory / identity
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size != row['size'] or info.st_uid not in (0, account.pw_uid) or info.st_mode & 0o022:
                raise RuntimeError('untrusted retained registry transfer')
            sources.verify_sri(path, row['integrity'])
        else:
            additional += row['size']
    manager.require_storage_capacity(additional_bytes=additional)
    manifest = safe(_plan_file(manager, state), immutable=True)
    plan_sha = state['acquisition_plan']
    if digest(manifest) != plan_sha:
        raise RuntimeError('locked registry transfer manifest changed')
    snapshot = root / ('sri-transfer-source-' + identifier(state['operation_id']) + '-' + str(state['attempt']) + '-' + plan_sha)
    _copy_fetch_sources(manager.source_root.resolve(strict=True), snapshot, state['compatibility']['fetch_sources'])
    for directory in sorted((path for path in snapshot.rglob('*') if path.is_dir()), reverse=True):
        directory.chmod(0o555)
    snapshot.chmod(0o555)
    fd = os.memfd_create('registry-acquisition-satisfied', os.MFD_CLOEXEC)
    with os.fdopen(fd, 'wb') as available:
        available.write(canonical(sorted(resolved)))
        available.flush()
        os.fchmod(fd, 0o400)
        evidence = os.open(PROC / 'self' / 'fd' / str(fd), os.O_RDONLY | os.O_CLOEXEC)
    with os.fdopen(evidence, 'rb'), manifest.open('rb') as stream:
        descriptor = stream.fileno()
        status = _run_fetch_worker(manager, state, root, account, trusted_fetch_python(),
            snapshot, snapshot / 'scripts/superbench_pool.py', staging, [
                '--execute-acquisition', '--plan-fd', str(descriptor), '--plan-sha256', plan_sha,
                '--stage', str(staging), '--satisfied-fd', str(evidence), '--sri-only'],
                extra_fds=(descriptor, evidence))
    if status != 0 or any(member['pid'] != os.getpid() for member in JobScope.members(state)):
        _kill_verified_fetch_descendants(state, _broker_cleanup_timeout(manager.source_root),
                                         _preparation_timeout(manager.source_root, 'progress_interval_seconds'))
        raise RuntimeError('locked registry acquisition did not complete cleanly')
    remove_fetch_sources(snapshot)
    directory = staging / 'sri'
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != account.pw_uid or info.st_mode & 0o077 or directory.is_mount():
        raise RuntimeError('unsafe registry transfer directory')
    for identity in pending:
        path = directory / identity
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, account.pw_uid)
                or stat.S_IMODE(info.st_mode) not in (0o444, 0o600)):
            raise RuntimeError('untrusted locked registry transfer')
        if info.st_nlink != 1:
            if info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o444:
                raise RuntimeError('shared registry transfer is not immutable')
            canonical_object = store.find(digest(path), size=rows[identity]['size'])
            if canonical_object is None or not canonical_object.samefile(path):
                raise RuntimeError('shared registry transfer has no canonical owner')
        else:
            path.chmod(0o444)
            os.chown(path, 0, 0)
        record(identity, path)
        path.unlink()
        sync_directory(directory)
    return resolved


def _finalize_sri_acquisition(manager, state, root, account, plan, candidate, stage, inventory):
    if not plan['sri_transfers']:
        return candidate, stage, inventory
    sources = _preparation_source_module(manager, 'superbench_pool.py',
                                         state['compatibility']['fetch_sources']['scripts/superbench_pool.py'])
    resolved = _acquire_sri_plan(manager, state, root, account, plan)
    final = sources.project_sri_inventory(inventory, plan['sri_transfers'], resolved)
    receipt_name = 'metadata/npm-acquisition-results.json'
    receipt = {'plan': state['acquisition_plan'], 'resolved': resolved}
    raw = canonical(receipt) + b'\n'
    final['files'] = sorted([*final['files'], {'path': receipt_name, 'size': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest()}], key=lambda row: row['path'])
    candidate, folder, final = _stage_pip_assignment(state, root, candidate, stage, inventory,
                                                     final, {receipt_name: receipt})
    _available_candidate_files(folder, final, _exploration_objects(root, state), storage=root.parent)
    _verify_acquired_inventory(folder, final)
    with manager.lock():
        current = manager._read(state['operation_id'])
        if current.get('acquisition_plan') != state['acquisition_plan'] or current['attempt'] != state['attempt']:
            raise RuntimeError('locked acquisition changed before registry publication')
        manager._write({**current, 'acquisition_final': candidate})
    return candidate, folder, final


def _read_locked_acquisition(manager, state):
    raw = safe(_plan_file(manager, state), immutable=True).read_bytes()
    if hashlib.sha256(raw).hexdigest() != state['acquisition_plan']:
        raise RuntimeError('locked acquisition plan identity differs')
    plan = json.loads(raw)
    if (plan.get('schema') != 3
            or plan['candidate'] != state['acquisition_candidate']
            or plan['exploration'] != state['exploration_candidate']
            or plan['exploration_proof'] != state['exploration_proof']
            or plan['recipes'].keys() != plan['recipe_proofs'].keys()
            or any(set(options) != {plan['recipe_proofs'][task]}
                   for task, options in plan['recipes'].items())):
        raise RuntimeError('locked acquisition plan identity differs')
    for options in plan['recipes'].values():
        for scope, files in options.items():
            if hashlib.sha256(canonical(files) + b'\n').hexdigest() != scope:
                raise RuntimeError('locked recipe wheelhouse differs from its identity')
    return plan


def _locked_publication_matches(manager, state, ready):
    if state.get('acquisition_plan') is None:
        return False
    plan = _read_locked_acquisition(manager, state)
    proof = state.get('acquisition_final', plan['candidate'])['proof']
    raw = safe(ready / 'inventory.json', immutable=True).read_bytes()
    if hashlib.sha256(raw).hexdigest() != proof['manifest_sha256']:
        return False
    verify_published_inventory(ready, state, proof)
    return True


def _publish_acquisition_plan(manager, state, root, account):
    """Finish the locked plan and publish its verified pool."""
    plan = _read_locked_acquisition(manager, state)
    candidate = state.get('acquisition_final', plan['candidate'])
    stage = _candidate_path(root, state, candidate)
    proof = candidate['proof']
    ready = root / 'ready'
    if stage.exists() or stage.is_symlink():
        _, inventory = _candidate_inventory(root, state, candidate)
        if state.get('acquisition_final') is None and plan['transfers']:
            _acquire_plan_transfers(manager, state, root, account, plan, _plan_file(manager, state), stage)
        references = {}
        for sha, row in plan['objects'].items():
            reference = safe(stage / pool_relative(row['path']), immutable=True)
            if reference.stat().st_size != row['size']:
                raise RuntimeError('acquisition plan file size differs')
            references[sha] = reference
        for row in plan['aliases']:
            current = stage / pool_relative(row['path'])
            sha = row['sha256']
            reference = references[sha]
            if current.exists() or current.is_symlink():
                safe(current, immutable=True)
                if current.stat().st_size != plan['objects'][sha]['size']:
                    raise RuntimeError('acquisition alias size differs')
                if current.samefile(reference):
                    continue
            else:
                _make_pool_parent(current, stage)
            temporary = current.with_name('.acquisition-' + hashlib.sha256(
                row['path'].encode()).hexdigest())
            if temporary.exists() or temporary.is_symlink():
                safe(temporary, immutable=True)
                if not temporary.samefile(reference):
                    raise RuntimeError('incomplete acquisition link differs from locked plan')
            else:
                os.link(reference, temporary)
            os.replace(temporary, current)
            sync_directory(current.parent)
        _verify_acquired_inventory(stage, verify_published_inventory(stage, state, proof))
        if state.get('acquisition_final') is None:
            candidate, stage, inventory = _finalize_sri_acquisition(manager, state, root, account, plan, candidate, stage, inventory)
            proof = candidate['proof']
        predecessor = plan['predecessor']
        if predecessor is not None:
            retired = _retired_pool(root, predecessor['operation_id'])
            if retired.exists() or retired.is_symlink():
                verify_published_inventory(retired, predecessor, predecessor['proof'])
                if ready.exists() or ready.is_symlink():
                    raise RuntimeError('acquisition has two predecessor publications')
            else:
                verify_published_inventory(ready, predecessor, predecessor['proof'])
                os.rename(ready, retired)
                sync_directory(root)
        elif ready.exists() or ready.is_symlink():
            raise RuntimeError('acquisition would replace an unplanned pool')
        os.rename(stage, ready)
        sync_directory(root)
    result = {**proof, 'pool_directory': str(ready), 'runtime_integrated': 'pending'}
    inventory = verify_published_inventory(ready, state, result)
    _verify_acquired_inventory(ready, inventory)
    published = pool_acquisition(inventory, {row['path'] for row in inventory['files']})
    published_volume = {'identified_bytes': published['unique_bytes'],
                        'acquired_bytes': published['unique_bytes'],
                        'artifacts': len(published['objects']), 'complete': True}
    with manager.lock():
        current = manager._read(state['operation_id'])
        if current.get('acquisition_plan') != state['acquisition_plan'] or current['attempt'] != state['attempt']:
            raise RuntimeError('locked plan changed during publication')
        manager._write({**current, 'phase': 'validating', 'publication_verified': result,
                        'integration_progress': _integration_progress(
                            {**current['integration_progress'], 'volume': published_volume}, 'Pool publié',
                            _locked_volume(plan)[1], _locked_volume(plan)[1], 'bytes')})
    return ready, result


def _verify_acquired_inventory(folder, inventory):
    """Check every declared file before allowing a builder to consume the pool."""
    if any(sha not in inventory['objects'] for sha, _, _ in inventory.get('integrity_checksums', ())):
        raise RuntimeError('checksum proof has no sealed object')
    seen = {}
    expected = set()
    for row in inventory['files']:
        relative = pool_relative(row['path'])
        path = safe(folder / relative, immutable=True)
        if relative in expected or path.stat().st_size != row['size']:
            raise RuntimeError('acquired inventory file differs: ' + str(relative))
        expected.add(relative)
        signature = tuple(file_signature(path))
        if signature not in seen:
            seen[signature] = digest(path)
        if seen[signature] != row['sha256']:
            raise RuntimeError('acquired inventory digest differs: ' + str(relative))
    actual = set()
    for path in folder.rglob('*'):
        safe(path, immutable=True, directory=path.is_dir())
        if path.is_file():
            actual.add(path.relative_to(folder))
    if actual != expected | {Path('inventory.json')}:
        raise RuntimeError('acquired inventory file coverage differs')


def _materialize_templates(manager, state, ready, result):
    current = manager._read(state['operation_id'])
    plan = _read_locked_acquisition(manager, current)
    if current.get('publication_verified') != result:
        raise RuntimeError('materialization requires the exact published acquisition')
    generation = _build_locked_templates(manager, current, ready, result, plan)
    registry = _template_registry(manager)
    try:
        activate(manager.template_root, manager.base, generation, lambda root, base: registry,
                 manager.source_root)
    except (OSError, ValueError) as exc:
        raise RuntimeError('materialization violated the locked acquisition contract: ' + str(exc)) from exc
    integrated = {**result, 'runtime_integrated': True, 'generation': generation,
                  'prepared_setups': True, 'pool_directory': str(ready)}
    with manager.lock():
        current = manager._read(state['operation_id'])
        if current.get('acquisition_plan') != state['acquisition_plan'] or current.get('built_generation') != generation:
            raise RuntimeError('materialized generation differs from its locked preparation')
        manager._write({**current, 'phase': 'validating', 'publication_verified': integrated,
                        'integration_progress': _integration_progress(
                            current['integration_progress'], 'Templates intégrés')})
    return integrated


def _preparation_timeout(source_root, key):
    source = Path(source_root) / 'config/preparation.toml'
    if source.is_symlink() or not source.is_file():
        raise RuntimeError('missing versioned preparation timeouts')
    with source.open('rb') as stream:
        seconds = tomllib.load(stream)['acquisition'][key]
    if type(seconds) is not int or not 1 <= seconds <= 180:
        raise RuntimeError('invalid versioned preparation timeout for ' + key)
    return seconds


def _broker_cleanup_timeout(source_root):
    return _preparation_timeout(source_root, 'broker_read_timeout_seconds')


def _kill_verified_fetch_descendants(state, timeout, cadence):
    # Rust and metadata subprocesses can start their own sessions. Killing only
    # the downloader PGID does not prove that those scoped descendants exited.
    deadline = time.monotonic() + timeout
    while True:
        members = [stamp for stamp in JobScope.members(state) if stamp['pid'] != os.getpid()]
        if not members:
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('verified preparation descendants survived cleanup deadline')
        for stamp in members:
            try:
                descriptor = os.pidfd_open(stamp['pid'])
            except ProcessLookupError:
                continue
            try:
                if same_process(stamp):
                    signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            finally:
                os.close(descriptor)
        time.sleep(min(remaining, cadence))


class _FetchOperationWatch:
    def __init__(self, pid, maximum, cleanup_limit):
        self.pid = pid
        self.maximum = maximum
        self.cleanup_limit = cleanup_limit
        self.active = {}
        self.latest_by_thread = {}
        self.last_transition = time.monotonic()
        self.pending = bytearray()
        self.missing = {}

    def feed(self, chunk):
        self.pending.extend(chunk)
        while b'\n' in self.pending:
            line, _, remainder = self.pending.partition(b'\n')
            self.pending = bytearray(remainder)
            if len(line) > 4096:
                raise RuntimeError('oversized acquisition operation event')
            event = json.loads(line)
            if not isinstance(event, dict):
                raise RuntimeError('invalid acquisition operation event')
            kind, operation, thread = (event.get(name) for name in ('event', 'operation', 'thread'))
            if type(operation) is not int or operation < 1 or type(thread) is not int or thread < 1:
                raise RuntimeError('invalid acquisition operation identity')
            if kind == 'begin':
                started, limit = event.get('started'), event.get('limit')
                label, process = event.get('label'), event.get('process')
                supervised = event.get('supervised')
                if (set(event) != {'event', 'operation', 'thread', 'label', 'started', 'limit', 'process', 'supervised'}
                        or operation in self.active or operation <= self.latest_by_thread.get(thread, 0)
                        or not isinstance(label, str)
                        or not label or len(label) > 512 or type(started) is not float
                        or not math.isfinite(started) or started > time.monotonic()
                        or type(limit) is not int or not 1 <= limit <= self.maximum
                        or (process is not None and (type(process) is not int or process < 1))
                        or type(supervised) is not bool):
                    raise RuntimeError('invalid acquisition operation registration')
                self.active[operation] = event
                self.latest_by_thread[thread] = operation
            elif kind in {'end', 'failed'}:
                owner = self.active.pop(operation, None)
                self.missing.pop(operation, None)
                finished = event.get('finished')
                if (set(event) != {'event', 'operation', 'thread', 'finished'}
                        or owner is None or owner['thread'] != thread or type(finished) is not float
                        or not owner['started'] <= finished <= time.monotonic()):
                    raise RuntimeError('unmatched acquisition operation result')
                if (finished >= owner['started'] + owner['limit']
                        and (kind == 'end' or not owner['supervised'])):
                    raise TimeoutError('acquisition operation exceeded its deadline: ' + owner['label'])
            else:
                raise RuntimeError('unknown acquisition operation transition')
            self.last_transition = time.monotonic()
        if len(self.pending) > 4096:
            raise RuntimeError('oversized acquisition operation event')

    def deadline(self, event):
        reaping = event['process'] is None or event['operation'] in self.missing
        cleanup = self.cleanup_limit if event['supervised'] and reaping else 0
        return event['started'] + event['limit'] + cleanup

    def next_deadline(self, ordinary_check):
        return min(ordinary_check, min(map(self.deadline, self.active.values()), default=ordinary_check))

    def inspect(self, *, idle_limit, descendants):
        now = time.monotonic()
        for operation, event in self.active.items():
            owner = PROC / str(self.pid) / 'task' / str(event['thread'])
            if not owner.is_dir():
                raise RuntimeError('acquisition operation has no live thread: ' + event['label'])
            if event['process'] is not None and event['process'] not in descendants:
                # The supervising thread may still be reaping an exited leaf.
                absent_since = self.missing.setdefault(operation, now)
                if now - absent_since >= self.cleanup_limit:
                    raise RuntimeError('acquisition operation lost its process: ' + event['label'])
            else:
                self.missing.pop(operation, None)
            if now >= self.deadline(event):
                raise TimeoutError('acquisition operation exceeded its deadline: ' + event['label'])
        if not self.active and now - self.last_transition >= idle_limit:
            raise TimeoutError('acquisition worker blocked outside a registered operation')


def _reconcile_metadata_workspaces(manager, state):
    from gpt_trace_transport.resource_lifecycle import metadata_owner, retire_metadata_workspace
    storage = manager.base.parent
    for directory in sorted(storage.glob('.native-guest-*')):
        marker = directory / 'owner.json'
        if not marker.exists() and not marker.is_symlink():
            # Historical unregistered guests require the offline migration's
            # reference analysis; their names alone grant no deletion authority.
            continue
        owner = metadata_owner(directory)
        previous = manager._read(owner['operation_id'])
        if previous is None or previous['attempt'] < owner['attempt']:
            raise RuntimeError('metadata workspace lacks a matching preparation journal')
        if previous['attempt'] > owner['attempt']:
            journal = manager._path(owner['operation_id']).parent / f"attempt-{owner['attempt']:04d}.json"
            previous = json.loads(safe(journal).read_bytes())
        if (previous['operation_id'] != owner['operation_id'] or previous['attempt'] != owner['attempt']
                or previous['phase'] not in TERMINAL or JobScope.members(previous) or manager._containers(previous)):
            raise RuntimeError('metadata workspace producer is not proven stopped')
        retire_metadata_workspace(storage, directory, manager.base, owner=owner,
                                  timeout=_preparation_timeout(manager.source_root, 'timeout_seconds'))


def _prepare(manager, state):
    _reconcile_metadata_workspaces(manager, state)
    manager.require_storage_capacity()
    import pwd

    name = "gpttrace-fetch"
    try:
        account = pwd.getpwnam(name)
    except KeyError:
        # Administrative one-time account provisioning happens in the broker,
        # not in the unprivileged dependency downloader.
        subprocess.run(["useradd", "--system", "--no-create-home",
                        "--shell", "/usr/sbin/nologin", name], check=True,
                       timeout=_broker_cleanup_timeout(manager.source_root))
        account = pwd.getpwnam(name)
    if account.pw_uid == 0:
        raise RuntimeError("refusing root pool download account")
    root = manager.base.parent / "dependency-pool"
    root.mkdir(mode=0o770, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != 0:
        raise RuntimeError("untrusted dependency pool root")
    os.chown(root, 0, account.pw_gid)
    # Sticky root-owned directory: workers can create a new stage, but cannot
    # delete/replace root-owned sealed pool files from a previous fetch.
    root.chmod(0o1770)
    if state.get('acquisition_plan') is None:
        migration = _apt_repair_source(manager, root, state)
        ready = root / 'ready'
        if (ready.exists() or ready.is_symlink()) and (migration is None or migration[0] != ready):
            raise RuntimeError('published pool is incompatible with the admitted preparation')
        if migration is not None:
            predecessor, _, previous_inventory = migration
            _retain_predecessor_objects(manager.base.parent, predecessor, previous_inventory)
        if state.get('exploration_proof') is None:
            state = _explore_preparation(manager, state, root, account, migration)
        state = _lock_acquisition_plan(manager, state, root, migration)
    ready, result = _publish_acquisition_plan(manager, state, root, account)
    return _materialize_templates(manager, state, ready, result)


def _fetch_resolver_runtime(manager):
    # The fetch worker uses the trusted system interpreter with isolated imports,
    # not the broker's virtualenv. Measure the same producer identity before
    # sealing exploration, using the existing identity function.
    interpreter = trusted_fetch_python()
    program = manager.source_root / 'scripts/superbench_pool.py'
    with host_operation('inspect-fetch-resolver-runtime'):
        raw = subprocess.check_output([str(interpreter), '-I', '-B', '-c',
            'import json, runpy, sys; print(json.dumps(runpy.run_path(sys.argv[1])["_resolver_runtime_identity"]()))',
            str(program)], cwd=manager.source_root,
            env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'},
            timeout=_preparation_timeout(manager.source_root, 'timeout_seconds'))
    return json.loads(raw)


def _seal_recipe_discovery(manager, state, root):
    baseline = state['exploration_candidate']
    donor, inventory = _candidate_inventory(root, state, baseline)
    sources, catalog, plans, roots, candidates, task_roots, frozen = _pip_exploration_inputs(manager, state, donor, inventory)
    sources.verify_pip_projection_inputs(inventory, catalog, plans, frozen,
                                         expected_runtime=_fetch_resolver_runtime(manager))
    recipes = sources.pip_recipe_options(candidates, task_roots, frozen)
    native_options = _discovery_metadata(donor, inventory, 'metadata/native-loading-options.json')
    recipes = sources.native_loading_admissible_options(recipes, native_options)
    seed = sources.certified_pip_seed(catalog, roots, candidates, task_roots, frozen, recipes)
    journal = _exploration_journal(manager, state)
    journal.mkdir(mode=0o700, exist_ok=True)
    safe(journal, directory=True)
    sync_directory(journal.parent)
    complete = journal / 'complete.json'
    receipt = {'schema': 3, 'exploration': baseline, 'optimizer_seed': seed,
               'recipes': {task: sorted(options) for task, options in recipes.items()}}
    if complete.exists() or complete.is_symlink():
        if json.loads(safe(complete, immutable=True).read_bytes()) != receipt:
            raise RuntimeError('retained discovery receipt differs')
    else:
        atomic_json(complete, receipt)
    with manager.lock():
        current = manager._read(state['operation_id'])
        if (current['attempt'] != state['attempt'] or current['exploration_candidate'] != baseline
                or current.get('acquisition_plan') is not None or current.get('built_generation') is not None):
            raise RuntimeError('exploration changed before sealing its proof')
        current = {**current, 'exploration_proof': digest(complete),
                   'integration_progress': _integration_progress(current['integration_progress'],
                       'Exploration terminée', len(recipes), len(recipes), 'tâches')}
        manager._write(current)
        return current


def _explore_preparation(manager, state, root, account, migration):
    if state.get('exploration_proof') is not None or state.get('acquisition_plan') is not None:
        raise RuntimeError('cannot reopen completed exploration')
    if migration is not None and not state.get('native_requests'):
        prior = _native_request_batch(manager, migration[1].get('native_requests', {}), migration[1].get('native_optional', ()))
        # Cross-revision migration transports admitted artifacts, not negative
        # judgments about an exploratory source in another resolver revision.
        requested = {key: paths for key, paths in prior['requirements'].items() if key not in prior['optional']}
        if requested:
            with manager.lock():
                state = {**manager._read(state['operation_id']), 'native_requests': requested, 'native_optional': []}
                manager._write(state)
    while True:
        try:
            candidate = state.get('exploration_candidate')
            if candidate is None:
                if state.get('exploration_sealing') is None:
                    state = _acquire_exploration_candidate(manager, state, root, account, migration)
                state = _seal_exploration_candidate(manager, state, root)
            return _seal_recipe_discovery(manager, state, root)
        except NativeResolutionRequired as demand:
            previous = _exploration_path(root, state, demand.retained) if demand.retained else None
            state = _record_native_exploration(manager, state, demand, retained=previous)


def _stage_checkpoint_history(manager, root, snapshot, current, retained, donor):
    """Admit historical source bytes by their durable preparation contracts."""
    store = ObjectStore(manager.base.parent)
    worker = 'scripts/superbench_pool.py'
    # Successful attempts remove their source snapshots. Keep the authenticated
    # source content independently of that disposable directory.
    for relative, sha in current['fetch_sources'].items():
        path = safe(snapshot / pool_relative(relative), immutable=True)
        store.publish(path, sha, size=path.stat().st_size)
    origins = {}
    for stage in retained:
        prefix, separator, suffix = stage.name.partition('incoming-')
        operation, dash, attempt = suffix.partition('-')
        if prefix or not separator or not dash or not SHA.fullmatch(operation):
            # Unidentified legacy directories have no source provenance.
            continue
        previous = manager._read(operation)
        if previous is None:
            raise RuntimeError('missing retained checkpoint source contract')
        number, separator, round_number = attempt.partition('-round-')
        if (not number.isascii() or not number.isdecimal() or not 1 <= int(number) <= previous['attempt']
                or (separator and (not round_number.isascii() or not round_number.isdecimal() or int(round_number) < 1))):
            raise RuntimeError('invalid retained checkpoint source attempt')
        if previous['phase'] not in TERMINAL and operation != hashlib.sha256(canonical(current)).hexdigest():
            raise RuntimeError('checkpoint source belongs to an active preparation')
        origins[stage] = (previous['compatibility'], root / ('source-' + suffix))
    if donor is not None:
        stage, previous, _inventory = donor
        origins[stage] = (previous['compatibility'], None)
    history = []
    source_directory = snapshot / 'checkpoint-sources'
    source_directory.mkdir(mode=0o755)
    for stage, (compatibility, previous_snapshot) in sorted(origins.items()):
        sources = compatibility['fetch_sources']
        sha = sources[worker]
        canonical_source = store.find(sha)
        if canonical_source is None and previous_snapshot is not None:
            old = previous_snapshot / worker
            if old.exists() or old.is_symlink():
                safe(old, immutable=True)
                canonical_source = store.publish(old, sha, size=old.stat().st_size)
        if canonical_source is None:
            print('[pool] historical checkpoint source unavailable: ' + stage.name, flush=True)
            continue
        destination = source_directory / sha
        if destination.exists():
            if not destination.samefile(canonical_source):
                raise RuntimeError('historical checkpoint source inode differs')
        else:
            os.link(canonical_source, destination, follow_symlinks=False)
        history.append({'stage': str(stage), 'worker': destination.relative_to(snapshot).as_posix(),
                        'sources': sources, 'golden': compatibility['golden_dependency'],
                        'operation_id': hashlib.sha256(canonical(compatibility)).hexdigest()})
    source_directory.chmod(0o555)
    sync_directory(source_directory)
    atomic_json(snapshot / 'checkpoint-history.json', history)
    sync_directory(snapshot)


def _acquire_exploration_candidate(manager, state, root, account, migration):
    stage = root / _incoming_name(state)
    if stage.exists() or stage.is_symlink():
        raise RuntimeError('exploration candidate stage already exists; preserve for reconciliation')
    donor = migration
    if state.get('exploration_donor') is not None:
        previous, inventory = _candidate_inventory(root, state, state['exploration_donor'])
        donor = previous, state, inventory
    previous_stages = tuple(_exploration_path(root, state, name)
                            for name in state.get('exploration_retained', ()))
    for previous in previous_stages:
        if (previous.is_symlink() or not previous.is_dir() or previous.stat().st_uid != account.pw_uid
                or previous.stat().st_mode & 0o077 or (previous / 'STAGING').is_symlink()
                or not (previous / 'STAGING').is_file()):
            raise RuntimeError('invalid retained metadata exploration stage')
    retained = tuple(sorted(set(retained_dependency_stage(manager, root, state, account, all_stages=True))
                            | set(previous_stages)))
    reuse = max(retained, key=_retained_stage_score) if retained else None
    # All admitted stopped stages contribute content to one durable corpus,
    # even if their exploration never produced a complete inventory.
    _retain_acquisition_corpus(manager, root, account, retained)
    apt_metadata_sources = tuple(sorted(_retained_apt_metadata_sources(manager, root, state)))
    source_program = manager.source_root / "scripts/superbench_pool.py"
    if source_program.is_symlink() or not source_program.is_file():
        raise RuntimeError("missing/untrusted download-only fetch worker")
    interpreter = trusted_fetch_python()
    current = manager.expected()
    if state['compatibility'] != current:
        raise RuntimeError("preparation dependency identity changed after admission")
    # The legacy call shape ``stage_fetch_sources(manager, root)`` remains a
    # documented read-only fixture; production passes the durable identity.
    try:
        source_root, program = stage_fetch_sources(
            manager, root, state['operation_id'], state['attempt'],
            state['compatibility']['golden_dependency'], expected_sources=current['fetch_sources'],
            native_requests=_native_requirements(manager, state.get('native_requests', {})),
            native_optional=state.get('native_optional', ()),
            exploration_round=state.get('exploration_round', 0))
        _stage_checkpoint_history(manager, root, source_root, current, retained, donor)
        _stage_computation_results(manager, source_root)
    except BaseException:
        controls = tomllib.loads((manager.source_root / 'config/preparation.toml').read_text())['acquisition']
        _kill_verified_fetch_descendants(state, _broker_cleanup_timeout(manager.source_root),
                                         controls['progress_interval_seconds'])
        raise
    guest_path = source_root / 'scripts/native_guest_broker.py'
    guest_spec = importlib.util.spec_from_file_location('metadata_guest_broker', guest_path)
    guest_broker = importlib.util.module_from_spec(guest_spec)
    guest_spec.loader.exec_module(guest_broker)
    retained_cas = (*retained, _exploration_objects(root, state))
    owner = {'operation_id': state['operation_id'], 'attempt': state['attempt'],
             'round': state.get('exploration_round', 0), 'uid': account.pw_uid}
    try:
        with guest_broker.metadata_guest(manager, stage, source_root, account, owner=owner,
                                         donor=donor, reuse=reuse, retained=retained_cas) as guest_env:
            exitcode = _run_fetch_worker(manager, state, root, account, interpreter, source_root, program, stage, [
                '--repo-root', str(source_root), '--stage', str(stage), '--operation-id', state['operation_id'],
                *(['--reuse-from', str(reuse)] if reuse is not None else []),
                *(['--reuse-sealed-from', str(donor[0])] if donor is not None else []),
                *(value for retained_stage in retained for value in ('--reuse-apt-from', str(retained_stage))),
                *(value for retained_stage in apt_metadata_sources for value in ('--reuse-signed-metadata-from', str(retained_stage))),
            ], guest_env=guest_env)
    except BaseException:
        if not any(member['pid'] != os.getpid() for member in JobScope.members(state)) and not manager._containers(state):
            _retain_acquisition_corpus(manager, root, account, (stage,))
        raise
    cleanup_timeout = _broker_cleanup_timeout(manager.source_root)
    cadence = _preparation_timeout(manager.source_root, 'progress_interval_seconds')
    if exitcode != 0:
        _kill_verified_fetch_descendants(state, cleanup_timeout, cadence)
        _retain_acquisition_corpus(manager, root, account, (stage,))
        if exitcode == NATIVE_METADATA_EXIT_CODE:
            report_path = stage / 'metadata/target-metadata-native.json'
            if (report_path.is_symlink() or not report_path.is_file()
                    or report_path.stat().st_uid != account.pw_uid or report_path.stat().st_size > 1048576):
                raise RuntimeError('missing or unsafe target metadata native requirement report')
            report = json.loads(report_path.read_bytes())
            if set(report) != {'requirements', 'optional'}:
                raise RuntimeError('invalid target native lookup batch')
            report = _native_request_batch(manager, **report)
            remove_fetch_sources(source_root)
            raise NativeResolutionRequired(report['requirements'], retained=stage.name, optional=report['optional'])
        raise subprocess.CalledProcessError(exitcode, (str(program),))
    # Package build backends may spawn children. A successful downloader exit
    # cannot authorize publication while any descendant can still write bytes.
    if any(member['pid'] != os.getpid() for member in JobScope.members(state)):
        _kill_verified_fetch_descendants(state, cleanup_timeout, cadence)
        raise RuntimeError('acquisition descendants remain; pool publication refused')
    _retain_acquisition_corpus(manager, root, account, (stage,))
    remove_fetch_sources(source_root)
    inventory_path = stage / "inventory.json"
    if inventory_path.is_symlink() or not inventory_path.is_file():
        raise RuntimeError("download worker returned no pool inventory")
    raw = inventory_path.read_bytes()
    inventory = json.loads(raw)
    task_count, repo_count, env_count = contract_counts(manager.source_root)
    if (inventory.get("schema") != 2 or inventory.get("complete") is not True
            or inventory.get("tasks") != task_count or inventory.get("repos") != repo_count
             or inventory.get("conda_recipes") != env_count
            or inventory.get("operation_id") != state["operation_id"]
             or inventory.get("conda_lock_sha256") != state["compatibility"].get("conda_lock_sha256")
             or inventory.get("python_versions") != locked_python_minors(manager.source_root)
             or inventory.get("issues") or not isinstance(inventory.get("files"),list)
             or not isinstance(inventory.get("task_plan"),dict)
             or len(inventory["task_plan"]) != task_count
             or not isinstance(inventory.get("objects"),dict)):
        raise RuntimeError("incomplete/unverified downloaded dependency pool")
    checked_inodes = {}
    expected = set()
    for entry in inventory["files"]:
        relative = entry["path"]
        if (not isinstance(relative,str) or not relative or Path(relative).is_absolute()
                or ".." in Path(relative).parts or relative in expected):
            raise RuntimeError("unsafe/duplicate pool entry")
        expected.add(relative)
        item = stage / relative
        if entry.get("type") == "symlink":
            if (not item.is_symlink() or os.readlink(item) != entry.get("target")
                    or os.path.isabs(os.readlink(item))
                    or not (item.parent / os.readlink(item)).resolve().is_relative_to(stage.resolve())):
                raise RuntimeError("unsafe pool symlink: " + relative)
            continue
        if item.is_symlink() or not item.is_file() or item.stat().st_size != entry["size"]:
            raise RuntimeError("pool artifact mismatch: " + relative)
        ino = (item.stat().st_dev, item.stat().st_ino)
        actual = checked_inodes.get(ino)
        if actual is None:
            digest = hashlib.sha256()
            with item.open("rb") as stream:
                for block in iter(lambda: stream.read(1048576), b""):
                    digest.update(block)
            actual = digest.hexdigest()
            checked_inodes[ino] = actual
        if actual != entry["sha256"]:
            raise RuntimeError("pool artifact digest mismatch: " + relative)
    # The worker inventory must cover every file in the stage, with no
    # concealed unlisted payload. inventory.json was created last by the worker.
    actual_files = set()
    for item in stage.rglob("*"):
        if item.is_symlink() or (not item.is_file() and not item.is_dir()):
            raise RuntimeError("unexpected pool filesystem entry: " + str(item))
        if item.is_file(): actual_files.add(item.relative_to(stage).as_posix())
    if actual_files != expected | {"inventory.json"}:
        raise RuntimeError("unlisted/missing pool artifacts: " +
                           str(sorted(actual_files ^ (expected | {"inventory.json"}))[:12]))
    abi = _preparation_source_module(manager, 'conda_abi_lock.py', current['fetch_sources']['scripts/conda_abi_lock.py'])
    sources = _preparation_source_module(manager, 'superbench_pool.py', current['fetch_sources']['scripts/superbench_pool.py'])
    abi.verify_pool_lock(manager.source_root, stage, _project_conda_discovery(sources, stage, inventory, sealed=False))
    result = {'kind': 'download-only-pool', 'complete': True,
              'tasks': task_count, 'repos': repo_count, 'conda_recipes': env_count,
              'python_versions': inventory['python_versions'],
              'file_count': len(inventory['files']), 'manifest_sha256': hashlib.sha256(raw).hexdigest(),
              'pool_directory': str(stage), 'runtime_integrated': 'pending'}
    # Status reads hold the same lock. Stop reading worker-owned metadata before
    # any ownership, mode or inode changes during deduplication and sealing.
    with manager.lock():
        state = manager._read(state['operation_id'])
        final_progress = manager._progress(state)
        if (final_progress is None or final_progress.get('schema') != 2
                or final_progress.get('volume', {}).get('complete') is not True):
            raise RuntimeError('completed fetch lacks its final measured progress')
        state = {**state, 'integration_progress':
                 _integration_progress(final_progress, 'Vérification du pool exploratoire')}
        state['exploration_sealing'] = {'stage': stage.name, 'proof': result}
        manager._write(state)
    return state


def _run_fetch_worker(manager, state, root, account, interpreter, source_root, program, stage,
                      argv, *, guest_env=None, extra_fds=()):
    # Strict allowlist: administrative bearer tokens, service credentials,
    # cloud tunnel configuration and deployment secrets must never reach the
    # unprivileged downloader or any of its subprocesses. No proxy/auth env.
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": str(root),
        "XDG_CACHE_HOME": str(stage / "metadata"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_NO_CACHE_DIR": "1",
        "NPM_CONFIG_USERCONFIG": "/dev/null",
        "NPM_CONFIG_GLOBALCONFIG": "/dev/null",
    }

    # Use only the local audited worker file, with fixed validated arguments.
    # The broker owns the offline metadata VM; the acquisition worker owns no host VM.
    policy = manager.source_root / 'config/preparation.toml'
    if policy.is_symlink() or not policy.is_file():
        raise RuntimeError('missing versioned preparation watchdog policy')
    with policy.open('rb') as stream:
        acquisition = tomllib.load(stream)['acquisition']
    cadence = acquisition['progress_interval_seconds']
    idle_limit = acquisition['unregistered_work_timeout_seconds']
    elementary_limit = acquisition['timeout_seconds']
    cleanup_timeout = _broker_cleanup_timeout(manager.source_root)
    if (type(cadence) is not int or type(idle_limit) is not int or not 1 <= cadence < idle_limit <= 180
            or type(elementary_limit) is not int or not 1 <= elementary_limit <= 180):
        raise RuntimeError('invalid versioned preparation watchdog controls')
    from workstation_broker.fetch_egress import FETCH_WORKER_UMASK, fetch_worker_command, source_network
    download_limit = fetch_download_limit(acquisition)
    def received():
        with host_operation('read-fetch-namespace-rx'):
            result = subprocess.run(['ip', 'netns', 'exec', source_network(), 'cat', '/proc/net/dev'],
                                    capture_output=True, text=True, check=True, timeout=cleanup_timeout)
        return namespace_rx_bytes(result.stdout)
    baseline = state.get('native_rx_baseline')
    if baseline is None:
        baseline = received()
        with manager.lock():
            state = {**manager._read(state['operation_id']), 'native_rx_baseline': baseline}
            manager._write(state)
    def enforce_download_limit():
        amount = namespace_rx_delta(baseline, received())
        if amount >= download_limit:
            raise RuntimeError('fetch download budget reached: %.3f/%.3f GiB received in fetch namespace' %
                               (amount / 1024 ** 3, download_limit / 1024 ** 3))
    if guest_env is not None:
        env.update(guest_env)
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    try:
        try:
            child = subprocess.Popen(fetch_worker_command(account, interpreter,
                        [str(program), *argv, '--operation-events-fd', str(write_fd),
                         *(['--network-rx-baseline', json.dumps(baseline, sort_keys=True)] if guest_env is not None else [])]),
                           cwd=source_root, env=env, pass_fds=(write_fd, *extra_fds),
                           stdin=subprocess.DEVNULL, start_new_session=True,
                           umask=FETCH_WORKER_UMASK)
        finally:
            os.close(write_fd)
        watch = _FetchOperationWatch(child.pid, elementary_limit, cleanup_timeout)
        last_observation = None
        next_check = time.monotonic() + cadence
        try:
            while True:
                check_at = watch.next_deadline(next_check)
                readable, _, _ = select.select([read_fd], [], [], max(0, check_at - time.monotonic()))
                if readable:
                    chunk = os.read(read_fd, 65536)
                    if chunk:
                        watch.feed(chunk)
                    else:
                        exitcode = child.wait(timeout=cleanup_timeout)
                        enforce_download_limit()
                        if exitcode == 0 and (watch.active or watch.pending):
                            raise RuntimeError('acquisition worker exited with unresolved operation records')
                        break
                if time.monotonic() < watch.next_deadline(next_check):
                    continue
                enforce_download_limit()
                progress = manager._progress(state)
                if progress is not None:
                    observation = (progress['stage'], progress['completed'],
                                   progress['network_bytes'], progress['pip_bytes'])
                    if observation != last_observation:
                        last_observation = observation
                        watch.last_transition = time.monotonic()
                descendants = {stamp['pid'] for stamp in JobScope.members(state)}
                watch.inspect(idle_limit=idle_limit, descendants=descendants)
                next_check = time.monotonic() + cadence
        except BaseException as failure:
            if child.poll() is None and isinstance(failure, TimeoutError):
                # The worker's signal handler dumps all Python threads to the
                # existing durable attempt log. Check it is installed before
                # signaling; the cleanup window is not a new work deadline.
                try:
                    status = (PROC / str(child.pid) / 'status').read_text()
                    caught = next(line.split(':', 1)[1] for line in status.splitlines()
                                  if line.startswith('SigCgt:'))
                    if int(caught, 16) & (1 << (signal.SIGUSR1 - 1)):
                        child.send_signal(signal.SIGUSR1)
                        try:
                            child.wait(timeout=min(cadence, cleanup_timeout))
                        except subprocess.TimeoutExpired:
                            pass
                except (OSError, StopIteration, ValueError) as diagnostic:
                    print('[pool] acquisition stack request failed: ' + str(diagnostic), file=sys.stderr, flush=True)
            if child.poll() is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            try:
                child.wait(timeout=cleanup_timeout)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError('download worker remained unreaped after group SIGKILL; stage preserved') from exc
            _kill_verified_fetch_descendants(state, cleanup_timeout, cadence)
            raise
    finally:
        os.close(read_fd)
    if exitcode == FETCH_BUDGET_EXIT_CODE:
        _kill_verified_fetch_descendants(state, cleanup_timeout, cadence)
        progress = manager._progress(state)
        if (progress is None or progress['unit'] != 'bytes' or progress['total'] is None
                or progress['completed'] is None):
            raise RuntimeError('download budget refusal lacks measured archive volume')
        remaining = progress['total'] - progress['completed']
        amount = namespace_rx_delta(baseline, received())
        raise RuntimeError('planned archive download exceeds fetch budget: %.3f GiB received + '
                           '%.3f GiB remaining > %.3f GiB limit' %
                           (amount / 1024**3, remaining / 1024**3, download_limit / 1024**3))
    return exitcode


def _seal_exploration_candidate(manager, state, root):
    candidate = state['exploration_sealing']
    stage = _exploration_path(root, state, candidate['stage'])
    path = stage / 'inventory.json'
    if (stage.is_symlink() or stage.is_mount() or path.is_symlink() or not path.is_file()
            or hashlib.sha256(path.read_bytes()).hexdigest() != candidate['proof']['manifest_sha256']):
        raise RuntimeError('exploration candidate changed before sealing')
    # Seal as root. The unprivileged worker is not allowed to publish/mutate a
    # ready pool: it only downloads into an append-only staging namespace.
    for item in sorted(stage.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        if item.is_symlink() or item.is_mount() or not (item.is_dir() or item.is_file()):
            raise RuntimeError("unsafe exploration candidate entry: " + str(item))
        mode=0o555 if item.is_dir() else 0o444
        info=item.stat()
        if (info.st_uid,info.st_gid)!=(0,0):
            os.chown(item,0,0)
        if stat.S_IMODE(info.st_mode)!=mode:
            item.chmod(mode)
    os.chown(stage, 0, 0)
    stage.chmod(0o555)
    # File contents, directory entries and permission changes must all be
    # durable before a state record can authorize recovery of this generation.
    seal(stage)
    _, inventory = _candidate_inventory(root, state, candidate)
    _retain_authenticated_objects(root.parent, stage, inventory)
    with manager.lock():
        updated = {**manager._read(state['operation_id']), 'exploration_candidate': candidate}
        if updated.pop('exploration_sealing') != candidate:
            raise RuntimeError('exploration candidate sealing identity changed')
        manager._write(updated)
        return updated


def worker(operation_id, slot_fd):
    operation_id = identifier(operation_id)
    if os.geteuid() != 0 or os.environ.get("GPT_TRACE_PREPARATION_ID") != operation_id:
        raise RuntimeError("unauthorized local preparation worker")
    # The descriptor must be the private fixed slot inherited from the broker.
    slot_path = safe(BASE.parent / "preparations/build-slot.lock")
    held, expected_slot = os.fstat(slot_fd), slot_path.lstat()
    if ((held.st_dev, held.st_ino) != (expected_slot.st_dev, expected_slot.st_ino)
            or held.st_uid != 0 or held.st_mode & 0o077):
        raise RuntimeError("worker has no inherited build slot")
    fcntl.flock(slot_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    from workstation_broker.templates import TemplateRegistry
    templates = TemplateRegistry(BASE.parent / "templates", BASE, lambda p: {})
    manager = PreparationManager(BASE, templates.root, templates)
    stamp = process_identity(os.getpid())
    if stamp is None: raise RuntimeError("execution host process identity is unavailable; no construction permitted")
    if stamp["pgid"] != os.getpid() or stamp["session"] != os.getpid():
        raise RuntimeError("worker has no private process session")
    with manager.lock():
        state = manager._read(operation_id)
        if (state is None or state["phase"] != "starting"
                or (state["worker"] is not None and any(state['worker'][key] != stamp[key]
                    for key in ('pid', 'boot_id', 'start_ticks', 'pgid', 'session')))):
            raise RuntimeError("worker cannot claim an existing preparation")
        JobScope.require_current(state)
        from workstation_broker.admission import read_barrier
        marker = BASE.parent / "broker-drain.json"
        if marker.exists():
            read_barrier(marker, manager.deployment)
            manager._write({**state, "phase": "canceled", "worker": stamp,
                "error": "broker drain established before worker construction"})
            os.close(slot_fd)
            return
        manager._write({**state, "phase": "running", "worker": stamp})
    try:
        state = verify_worker_claim(operation_id)
        result = _prepare(manager, state)
        state = verify_worker_claim(operation_id)
        manager._write({**state, "phase": "ready", "result": result, "error": None})
    except BaseException as exc:
        state = manager._read(operation_id)
        # Every template-build failure preserves durable bytes/checkpoints.  A later
        # explicit fetch may continue after code/network/operator repair.
        manager._write({**state, "phase": "interrupted", "result": None,
            "error": type(exc).__name__ + ": " + str(exc)[:3000]})
        raise
    finally: os.close(slot_fd)

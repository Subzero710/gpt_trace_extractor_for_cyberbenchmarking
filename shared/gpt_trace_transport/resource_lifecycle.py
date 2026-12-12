"""Retirement of explicitly owned transient metadata guests."""
from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from .workspace import durable_file
from pathlib import Path

from .local_templates import SHA, atomic_json, digest, safe, sync_directory


def _owner(value):
    if (not isinstance(value, dict) or set(value) != {'operation_id', 'attempt', 'round', 'uid'}
            or not isinstance(value['operation_id'], str) or not SHA.fullmatch(value['operation_id'])
            or type(value['attempt']) is not int or value['attempt'] < 1
            or type(value['round']) is not int or value['round'] < 0
            or type(value['uid']) is not int or value['uid'] < 0):
        raise ValueError('invalid metadata workspace owner')
    return value


def metadata_owner(directory):
    directory = safe(directory, directory=True)
    record = json.loads(safe(directory / 'owner.json', immutable=True).read_bytes())
    if (record.get('schema') != 1 or record.get('directory') != directory.name
            or set(record) != {'schema', 'directory', 'owner'}):
        raise ValueError('invalid metadata workspace ownership record')
    return _owner(record['owner'])


def _private_member(path, owners):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in owners
            or info.st_mode & 0o022 or info.st_nlink != 1 or path.is_mount()):
        raise ValueError('untrusted metadata workspace member: ' + str(path))
    return info


def verify_disposable_backing(image, backing, *, timeout):
    """Verify a stopped local leaf against its declared immutable base."""
    result = subprocess.run(['qemu-img', 'info', '-f', 'qcow2', '--output=json', str(image)],
                            capture_output=True, check=True, timeout=timeout)
    header = json.loads(result.stdout)
    name = header.get('full-backing-filename') or header.get('backing-filename')
    if (header.get('format') != 'qcow2' or not isinstance(name, str) or not name
            or header.get('backing-filename-format') != 'qcow2'
            or header.get('format-specific', {}).get('data', {}).get('data-file')
            or not (Path(image).parent / name).samefile(backing)):
        raise ValueError('disposable image backing differs: ' + str(image))


def retire_metadata_workspace(storage, directory, backing, *, timeout, owner, validate_image=verify_disposable_backing):
    """Called only with the build slot held and the producer/descendants stopped."""
    storage = safe(storage, directory=True)
    directory = safe(directory, directory=True)
    if directory.parent != storage or metadata_owner(directory) != _owner(owner):
        raise ValueError('metadata workspace owner differs')
    allowed = {'owner.json', 'metadata.qcow2', 'serial.log'}
    if directory.is_mount() or any(p.name not in allowed for p in directory.iterdir()):
        raise ValueError('metadata workspace contains unclassified resources')
    image, serial = directory / 'metadata.qcow2', directory / 'serial.log'
    for path in (image, serial):
        if path.exists() or path.is_symlink():
            _private_member(path, {0, owner['uid']})
    if image.exists():
        validate_image(image, backing, timeout=timeout)
    journal = safe(storage / 'preparations' / owner['operation_id'], directory=True)
    name = f"metadata-{owner['attempt']}-{owner['round']}-{directory.name}"
    log = journal / (name + '.serial.log')
    receipt = journal / (name + '.retired.json')
    if serial.exists():
        if not log.exists():
            fd, raw = tempfile.mkstemp(dir=journal, prefix='.metadata-log-')
            tmp = Path(raw)
            try:
                with os.fdopen(fd, 'wb') as output, serial.open('rb') as source:
                    shutil.copyfileobj(source, output)
                    output.flush()
                    os.fchmod(output.fileno(), 0o444)
                    os.fsync(output.fileno())
                os.link(tmp, log)
                sync_directory(journal)
            finally:
                tmp.unlink(missing_ok=True)
        safe(log, immutable=True)
        import hashlib
        value = hashlib.sha256()
        with serial.open('rb') as source:
            for block in iter(lambda: source.read(1024 * 1024), b''):
                value.update(block)
        if digest(log) != value.hexdigest():
            raise ValueError('metadata serial log differs from retirement evidence')
    data = {'schema': 1, 'owner': owner, 'directory': directory.name,
            'log_sha256': digest(log) if log.exists() else None}
    if receipt.exists() or receipt.is_symlink():
        if json.loads(safe(receipt, immutable=True).read_bytes()) != data:
            raise ValueError('metadata workspace retirement receipt differs')
    else:
        atomic_json(receipt, data)
    for path in (image, serial, directory / 'owner.json'):
        path.unlink(missing_ok=True)
        sync_directory(directory)
    directory.rmdir()
    sync_directory(storage)


@contextlib.contextmanager
def metadata_workspace(storage, backing, *, owner, timeout):
    """Persist ownership before allocating a guest image; never rely on __del__."""
    owner = _owner(owner)
    storage = safe(storage, directory=True)
    directory = Path(tempfile.mkdtemp(prefix='.native-guest-', dir=storage))
    atomic_json(directory / 'owner.json', {'schema': 1, 'directory': directory.name, 'owner': owner})
    sync_directory(storage)
    try:
        yield directory
    finally:
        retire_metadata_workspace(storage, directory, backing, owner=owner, timeout=timeout)


def preserve_rejected_workspace(storage, image, logical, scope, evidence_dir, *, timeout):
    # Retain exact captured wheel bytes and logs, not the entire failed
    # installation. These objects convey no semantic reuse authority.
    from gpt_trace_transport.object_store import ObjectStore
    store = ObjectStore(storage)
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    safe(evidence_dir, directory=True)
    entries = {}
    def export(guest_path, filename, expected=None):
        path = evidence_dir / filename
        if not path.exists():
            with tempfile.NamedTemporaryFile(dir=evidence_dir, delete=False) as output:
                temporary = Path(output.name)
                try:
                    subprocess.run(['virt-cat', '-a', str(image), guest_path], stdout=output,
                        check=True, timeout=timeout)
                    output.flush()
                    os.fsync(output.fileno())
                    if expected is not None and digest(temporary) != expected:
                        raise RuntimeError('captured wheel differs from its content identity')
                    temporary.chmod(0o444)
                    os.link(temporary, path)
                finally:
                    temporary.unlink(missing_ok=True)
        durable_file(safe(path, immutable=True))
        sha = digest(path)
        if expected is not None and sha != expected:
            raise RuntimeError('retained wheel differs from its content identity')
        entries[guest_path] = {'sha256': sha, 'size': path.stat().st_size}
        return path, sha

    def names(folder):
        return set(subprocess.check_output(['virt-ls', '-a', str(image), folder], timeout=timeout).decode().splitlines())

    task = '/opt/swe-gym-task'
    capture_root = task + '/installed-wheel-capture'
    if 'swe-gym-task' in names('/opt') and 'installed-wheel-capture' in names(task):
        if 'objects' in names(capture_root):
            for sha in sorted(names(capture_root + '/objects')):
                if not SHA.fullmatch(sha):
                    # Uncommitted temporary wheel writes do not provide
                    # an authenticated object identity.
                    continue
                found = store.find(sha)
                guest_path = capture_root + '/objects/' + sha
                if found is None:
                    path, _ = export(guest_path, sha, expected=sha)
                    found = store.publish(path, sha, size=path.stat().st_size)
                    path.unlink()
                entries[guest_path] = {'sha256': sha, 'size': found.stat().st_size}
        if 'receipts' in names(capture_root):
            for name in sorted(names(capture_root + '/receipts')):
                if Path(name).name != name or not name.endswith('.json'):
                    continue
                export(capture_root + '/receipts/' + name, 'receipt-' + name)
    if 'swe-gym-lite' in names('/opt'):
        root_names = names('/opt/swe-gym-lite')
        if 'caches' in root_names and 'wheels' in names('/opt/swe-gym-lite/caches'):
            pool = '/opt/swe-gym-lite/caches/wheels'
            for sha in sorted(names(pool)):
                if not SHA.fullmatch(sha):
                    raise RuntimeError('invalid retained wheel object identity')
                guest_path = pool + '/' + sha
                found = store.find(sha)
                if found is None:
                    path, _ = export(guest_path, sha, expected=sha)
                    found = store.publish(path, sha, size=path.stat().st_size)
                    path.unlink()
                entries[guest_path] = {'sha256': sha, 'size': found.stat().st_size}
        if 'task-provenance' in root_names:
            provenance = '/opt/swe-gym-lite/task-provenance'
            for name in sorted(names(provenance)):
                if Path(name).name == name and name.startswith(logical + '.') and name.endswith('.json'):
                    export(provenance + '/' + name, 'provenance-' + name)
    logs = '/opt/swe-gym-lite/logs'
    if 'swe-gym-lite' in names('/opt') and 'logs' in names('/opt/swe-gym-lite'):
        for name in sorted(names(logs)):
            if Path(name).name != name or not name.endswith('.log'):
                continue
            export(logs + '/' + name, 'guest-' + name)
    if 'swe-gym-lite-builder.log' in names('/var/log'):
        export('/var/log/swe-gym-lite-builder.log', 'builder.log')
    proof = evidence_dir / 'retirement.json'
    atomic_json(proof, {'schema': 1, 'logical_task_id': logical, 'scope': scope,
        'reason': 'pre-recovery evidence', 'image_inode': [image.stat().st_dev, image.stat().st_ino],
        'files': entries})
    return proof

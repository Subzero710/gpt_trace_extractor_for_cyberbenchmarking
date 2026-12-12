#!/usr/bin/env python3
"""Offline, proof-based migration of historical resource allocations."""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from xml.etree import ElementTree
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'shared'))
from gpt_trace_transport.local_templates import SHA, atomic_json, digest, safe, sync_directory
from gpt_trace_transport.object_store import ObjectStore
from gpt_trace_transport.resource_inventory import inode_identity, read_qcow2_info
from gpt_trace_transport.resource_lifecycle import verify_disposable_backing, preserve_rejected_workspace


def run(argv, timeout):
    return subprocess.check_output(list(map(str, argv)), timeout=timeout)


@contextlib.contextmanager
def exclusive(path):
    safe(path.parent, directory=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
            raise ValueError('unsafe migration lock: ' + str(path))
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def local_files(root):
    """Never follow symlinks or cross a nested mount."""
    device = root.stat().st_dev
    for folder, dirs, names in os.walk(root, followlinks=False):
        folder = Path(folder)
        for name in list(dirs):
            child = folder / name
            info = child.lstat()
            if child.is_symlink() or child.is_mount() or info.st_dev != device:
                raise RuntimeError('unclassified storage subtree: ' + str(child))
        for name in names:
            path = folder / name
            info = path.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_dev == device:
                yield path, info
            elif name.endswith(('.qcow2', '.qcow2.part')):
                raise RuntimeError('unsafe image path: ' + str(path))


def image_graph(storage, *, timeout):
    images = {}
    for path, info in local_files(storage):
        if not path.name.endswith(('.qcow2', '.qcow2.part')):
            continue
        header = read_qcow2_info(path, timeout=timeout)
        if (header.get('format') != 'qcow2' or
                header.get('format-specific', {}).get('data', {}).get('data-file')):
            raise ValueError('unclassified image storage: ' + str(path))
        backing = header.get('backing-filename')
        parent = None
        if backing is not None:
            if (not isinstance(backing, str) or not backing or ':' in backing.partition('/')[0]
                    or header.get('backing-filename-format') != 'qcow2'):
                raise ValueError('unverified backing: ' + str(path))
            parent = (path.parent / backing).resolve(strict=True)
            if not parent.is_relative_to(storage) or not stat.S_ISREG(parent.stat().st_mode):
                raise ValueError('backing escapes inventoried storage: ' + str(parent))
        images[path] = {'backing': parent, 'inode': inode_identity(info),
                        'allocated': info.st_blocks * 512}
    for path in images:
        seen = set()
        current = path
        while current is not None:
            if current not in images or images[current]['inode'] in seen:
                raise RuntimeError('unclassified or cyclic backing chain: ' + str(path))
            seen.add(images[current]['inode'])
            current = images[current]['backing']
    return images


def require_stopped(storage, timeout):
    # Offline migration cannot be mixed with broker admission or guest execution.
    status = run(['systemctl', 'show', '-p', 'ActiveState', '-p', 'MainPID',
                  'gpt-trace-distributed-broker.service'], timeout).decode().splitlines()
    if dict(line.split('=', 1) for line in status) != {'MainPID': '0', 'ActiveState': 'inactive'}:
        raise RuntimeError('stop the distributed broker before storage migration')
    if run(['virsh', '-c', 'qemu:///system', 'list', '--name'], timeout).strip():
        raise RuntimeError('active libvirt guests prevent offline migration')
    protected = set()
    for name in run(['virsh', '-c', 'qemu:///system', 'list', '--all', '--name'], timeout).decode().splitlines():
        if not name:
            continue
        xml = ElementTree.fromstring(run(['virsh', '-c', 'qemu:///system', 'dumpxml', name], timeout))
        for entry in xml.findall('.//disk/source'):
            if 'file' in entry.attrib:
                protected.add(Path(entry.attrib['file']).resolve(strict=True))
    # Libvirt does not own every preparation QEMU. Also exclude independent
    # guestfs, maintenance and build processes, not merely registered guests.
    for proc in Path('/proc').iterdir():
        if not proc.name.isdecimal() or int(proc.name) == os.getpid():
            continue
        try:
            command = (proc / 'cmdline').read_bytes().split(b'\0')
            names = [Path(os.fsdecode(value)).name for value in command[:2] if value]
            if any(name.startswith(('qemu-system-', 'virt-', 'guestfish', 'libguestfs-test-tool'))
                   or name in {'build_local_templates.py', 'generate_swegym_conda_lock.py', 'prepare_local_templates.py',
                               'golden_runtime_versioned_migration.py', 'burn_fetch_zombies.py', 'throw_volumes.py'}
                   for name in names):
                raise RuntimeError('independent image producer is active: ' + proc.name)
            for fd in (proc / 'fd').iterdir():
                try:
                    target = os.readlink(fd)
                except FileNotFoundError:
                    continue
                if target.startswith(str(storage) + '/') and target.endswith(('.qcow2', '.qcow2 (deleted)', '.qcow2.part')):
                    raise RuntimeError('image is open by process ' + proc.name + ': ' + target)
        except (FileNotFoundError, ProcessLookupError):
            continue
    return protected


def identity(path):
    info = path.lstat()
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_mode, info.st_uid]


def same_bytes(path, expected):
    return digest(safe(path, immutable=True)) == expected


def replacement(source, target, sha):
    """Keep every old path and all content identities; replace only its inode."""
    source, target = safe(source, immutable=True), safe(target, immutable=True)
    if source.samefile(target):
        return
    if source.stat().st_dev != target.stat().st_dev or not same_bytes(source, sha) or not same_bytes(target, sha):
        raise ValueError('deduplication inputs do not have the same verified bytes')
    before = identity(target)
    fd, name = tempfile.mkstemp(prefix='.resource-link-', dir=target.parent)
    os.close(fd)
    temp = Path(name)
    temp.unlink()
    try:
        os.link(source, temp, follow_symlinks=False)
        if identity(target) != before:
            raise RuntimeError('deduplication destination changed')
        os.replace(temp, target)
        sync_directory(target.parent)
    finally:
        temp.unlink(missing_ok=True)


def plan_images(images, *, graph=None):
    # A hardlinked backing layer may itself have a relative parent. Compare
    # the complete inode ancestry, not only the first backing file.
    graph = images if graph is None else graph

    def ancestry(parent):
        chain = []
        while parent is not None:
            if parent not in graph:
                return (*chain, ('path', str(parent)))
            record = graph[parent]
            node = ('inode', *record['inode'])
            if node in chain:
                raise RuntimeError('cyclic image ancestry')
            chain.append(node)
            parent = record['backing']
        return tuple(chain)

    groups = {}
    for path, row in images.items():
        info = path.lstat()
        if info.st_uid != 0 or info.st_mode & 0o222 or path.is_symlink():
            continue
        parent = row['backing']
        key = (info.st_dev, info.st_size, ancestry(parent))
        groups.setdefault(key, []).append(path)
    for group in groups.values():
        if len({images[path]['inode'] for path in group}) < 2:
            continue
        by_digest = {}
        hashes = {}
        for path in sorted(group):
            node = images[path]['inode']
            if node not in hashes:
                hashes[node] = digest(safe(path, immutable=True))
            sha = hashes[node]
            source = by_digest.setdefault(sha, path)
            if not source.samefile(path):
                yield {'kind': 'link-image', 'source': str(source), 'target': str(path), 'sha256': sha,
                       'backing': str(images[path]['backing']) if images[path]['backing'] else None}


def plan_objects(storage):
    pool = storage / 'dependency-pool'
    if not pool.exists():
        return
    info = pool.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o007 or not info.st_mode & stat.S_ISVTX:
        raise ValueError('untrusted dependency pool storage')
    store = ObjectStore(storage)
    for stage in sorted(pool.iterdir()):
        manifest = stage / 'inventory.json'
        if not manifest.is_file() or stage.is_symlink():
            continue
        # Only complete inventories with an exact durable publication proof are
        # accepted here. Partial work remains available to its original producer.
        if stage.stat().st_mode & 0o222:
            continue
        raw = safe(manifest, immutable=True).read_bytes()
        inventory = json.loads(raw)
        operation = inventory.get('operation_id')
        if not isinstance(operation, str) or not SHA.fullmatch(operation) or inventory.get('complete') is not True or inventory.get('issues'):
            continue
        job = storage / 'preparations' / operation
        paths = [job / 'state.json', *sorted(job.glob('attempt-*.json'))]
        manifest_hash = hashlib.sha256(raw).hexdigest()
        bound = False
        for path in paths:
            if not path.exists():
                continue
            state = json.loads(safe(path).read_bytes())
            if state.get('operation_id') != operation:
                raise ValueError('publication owner differs')
            if any(isinstance(state.get(key), dict) and state[key].get('manifest_sha256') == manifest_hash
                   for key in ('result', 'publication_verified')):
                bound = True
        if not bound:
            continue
        for sha, row in sorted(inventory['objects'].items()):
            if not SHA.fullmatch(sha) or row['sha256'] != sha or row['path'] != f'objects/sha256/{sha[:2]}/{sha}':
                raise ValueError('invalid authenticated pool object')
            path = safe(stage / row['path'], immutable=True)
            if path.stat().st_size != row['size']:
                raise ValueError('authenticated pool object size differs')
            existing = store.find(sha, size=row['size'])
            if existing is None or not existing.samefile(path):
                if digest(path) != sha:
                    raise ValueError('authenticated pool object bytes differ')
                yield {'kind': 'publish-object', 'target': str(path), 'sha256': sha, 'size': row['size']}


def leaf(images, path, protected):
    if path not in images or path in protected or any(row['backing'] == path for row in images.values()):
        return False
    return path.lstat().st_nlink == 1 and not path.is_mount()


def plan_golden_extraction(storage, base, images, protected):
    journal = storage / 'golden-install.json'
    if not journal.is_file():
        return
    state = json.loads(safe(journal).read_bytes())
    if state.get('schema') != 2 or state.get('status') != 'installed' or state.get('phase') != 'installed':
        return
    stage_name = state.get('stage')
    fingerprint = state.get('fingerprint')
    if (not isinstance(fingerprint, str) or not SHA.fullmatch(fingerprint)
            or not isinstance(stage_name, str) or not re.fullmatch(r'\.golden-build-(?:[0-9a-f]{32}|[0-9a-f]{64})', stage_name)):
        raise ValueError('invalid installed Golden journal identity')
    stage = safe(storage / stage_name, directory=True)
    extracted = stage / 'extracted'
    if not extracted.exists():
        return
    safe(extracted, directory=True)
    if not safe(stage / base.name, immutable=True).samefile(base):
        return
    # The installed record binds all output bytes, not just the image name.
    for name, row in state['files'].items():
        if Path(name).name != name or name in {'.', '..'}:
            raise ValueError('invalid Golden publication member')
        installed = safe(storage / name, immutable=True)
        if installed.stat().st_size != row['size'] or digest(installed) != row['sha256']:
            raise ValueError('installed Golden publication differs from its journal')
    conversion = safe(stage / 'conversion.json')
    if json.loads(conversion.read_bytes()).get('fingerprint') != fingerprint:
        return
    provenance = json.loads(safe(base.with_suffix('.provenance.json'), immutable=True).read_bytes())
    sha = provenance['source_sha256']
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise ValueError('invalid Golden source identity')
    store = ObjectStore(storage)
    archive = store.find(sha)
    if archive is None:
        name = provenance['source'].rsplit('/', 1)[-1]
        if Path(name).name != name or name in {'.', '..'}:
            raise ValueError('invalid Golden source filename')
        legacy = storage / 'cache' / name
        if not legacy.is_file() or digest(safe(legacy)) != sha:
            return
    candidates = [path for path in images if path.is_relative_to(extracted)]
    if len(candidates) != 1:
        return
    path, = candidates
    if images[path]['backing'] is not None or not leaf(images, path, protected):
        return
    yield {'kind': 'retire-golden-extraction', 'target': str(path), 'identity': identity(path),
           'journal_sha256': digest(journal), 'conversion_sha256': digest(conversion),
           'source_sha256': sha, 'conversion': str(conversion)}


def completed_warm_export(path, backing, item, scope, timeout):
    """Return the durable export evidence for an exact historical task leaf.

    Never remove an exportable guest merely because it has a completion marker.
    The backing stage must still own the exact checkpoint, archive and wheels.
    """
    from gpt_trace_transport.local_templates import TASK_RUNTIME_SCHEMA, wheel_files as checked_wheel_files, relative
    from build_local_templates import prepared_setup_proof, TASK_COMPLETION, GUEST, load_module
    task_sources = load_module('historical_retirement_task_sources', GUEST.with_name('task_sources.py'))
    logical = item['instance_id']
    variant = task_sources.artifact_id('setup_cache', logical) + '-' + scope
    stage = backing.parent
    checkpoint = stage / '.checkpoints' / ('task-v' + str(TASK_RUNTIME_SCHEMA) + '-' + variant + '.json')
    downloads = stage / 'audit/recipe-downloads' / (variant + '.json')
    if not checkpoint.is_file() or not downloads.is_file():
        return None
    done = json.loads(safe(checkpoint, immutable=True).read_bytes())
    cache = done['cache_record']
    if (done['logical_task_id'] != logical or done['scope'] != scope
            or done['task_runtime_schema'] != TASK_RUNTIME_SCHEMA
            or cache['kind'] != 'setup_cache' or cache['logical_task_id'] != logical
            or cache['allowed_template_id'] != item['template_id'] or cache.get('cache_format') != 2
            or cache['source_identity'] != {key: item[key] for key in ('instance_id', 'repo', 'base_commit')}
            or done['prepared'] != prepared_setup_proof(item, cache)
            or cache['path'] != 'setup-caches/' + variant + '.tar.gz'):
        return None
    archive = safe(stage / relative(cache['path']), immutable=True)
    if archive.stat().st_size != cache['size'] or digest(archive) != cache['sha256']:
        raise ValueError('historical warm export archive differs')
    wheels = checked_wheel_files(cache['wheel_files'])
    for wheel in wheels.values():
        source = safe(stage / 'wheel-cas' / wheel['sha256'], immutable=True)
        if source.stat().st_size != wheel['size'] or digest(source) != wheel['sha256']:
            raise ValueError('historical warm export wheel differs')
    def guest(name):
        return json.loads(run(['virt-cat', '-a', path, name], timeout))
    if (run(['virt-cat', '-a', path, '/etc/gpt-trace-image-build-complete'], timeout).strip() != b'ok'
            or guest(TASK_COMPLETION) != {'schema': TASK_RUNTIME_SCHEMA, 'kind': 'task-warm',
                'logical_task_id': logical, 'scope': scope, 'cache_format': 2}
            or guest('/opt/swe-gym-task/item.json') != item):
        return None
    proof = guest('/opt/swe-gym-task/cache-proof.json')
    if (proof['sha256'] != cache['sha256'] or proof['size'] != cache['size']
            or checked_wheel_files(proof['wheel_files']) != wheels
            or proof['files'] != json.loads(safe(downloads, immutable=True).read_bytes())):
        return None
    return {'checkpoint': str(checkpoint), 'checkpoint_sha256': digest(checkpoint),
            'downloads_sha256': digest(downloads), 'item': item}


def plan_retirements(storage, base, images, protected, timeout, *, contract=None):
    # Only independently proved terminal resources. Unique old environments
    # without a durable proof are reported, not destroyed on a filename guess.
    for path, row in sorted(images.items()):
        if not leaf(images, path, protected):
            continue
        parent = path.parent
        if (parent.parent == storage and parent.name.startswith('.native-guest-')
                and path.name == 'metadata.qcow2' and row['backing'] == base):
            safe(parent, directory=True)
            allowed = {'metadata.qcow2', 'serial.log', 'owner.json'}
            if not {p.name for p in parent.iterdir()} <= allowed:
                continue
            if (parent / 'owner.json').exists():
                # Registered workspaces are reconciled by the broker with their
                # exact operation journals rather than adopted as legacy data.
                continue
            # Positive evidence of the original metadata guest's purpose.
            listing = run(['virt-ls', '-a', path, '/var/tmp'], timeout).decode().splitlines()
            if 'gpttrace-native-metadata' not in listing:
                continue
            yield {'kind': 'retire-metadata', 'target': str(path), 'backing': str(base),
                   'identity': identity(path)}
        elif (contract is not None and row['backing'] is not None
                and row['backing'].name == 'common.qcow2'
                and re.fullmatch(r'warm(?:\.retry-[1-9][0-9]*|\.active)?\.qcow2', path.name)
                and parent.parent.parent.name == 'tasks'
                and parent.parent.parent.parent.name == '.scratch'
                and SHA.fullmatch(parent.name)):
            safe(path)
            if 'swe-gym-task' not in run(['virt-ls', '-a', path, '/opt'], timeout).decode().splitlines():
                continue
            task_files = set(run(['virt-ls', '-a', path, '/opt/swe-gym-task'], timeout).decode().splitlines())
            # The production warm_task_ready predicate cannot recover a warm
            # environment without this marker. Completed/exportable work is
            # not retired by this rule. Preserve its independently identified
            # wheel objects and provenance before deleting the private leaf.
            if 'item.json' not in task_files:
                continue
            if path.with_suffix(path.suffix + '.lease.json').exists():
                # Registered work is reconciled under its own lifecycle journal.
                continue
            item = json.loads(run(['virt-cat', '-a', path, '/opt/swe-gym-task/item.json'], timeout))
            logical = item['instance_id']
            expected = contract['tasks'].get(logical)
            if (not isinstance(expected, dict) or any(item.get(k) != v for k, v in expected.items())
                    or parent.parent.name != 'task-' + quote(logical, safe='-_.')):
                continue
            action = {'target': str(path), 'backing': str(row['backing']),
                      'identity': identity(path), 'logical_task_id': logical, 'scope': parent.name}
            if {'build-complete.json', 'cache-proof.json'} <= task_files:
                evidence = completed_warm_export(path, row['backing'], item, parent.name, timeout)
                if evidence is not None:
                    yield {**action, 'kind': 'retire-completed-warm', 'export': evidence}
            elif not {'warm-state.json', 'build-complete.json', 'cache-proof.json'} & task_files:
                yield {**action, 'kind': 'retire-warm'}
        elif parent.name.startswith('.conda-abi-validation-') and path.name == 'validation.qcow2':
            request, result = parent / 'request.json', parent / 'result.json'
            if not request.is_file() or not result.is_file() or row['backing'] is None:
                continue
            from conda_abi_lock import integrate_abi_result
            safe(parent, directory=True)
            request_value = json.loads(safe(request).read_bytes())
            result_value = json.loads(safe(result).read_bytes())
            guest_work = '/opt/' + parent.name
            if json.loads(run(['virt-cat', '-a', path, guest_work + '/result.json'], timeout)) != result_value:
                raise ValueError('ABI result differs from the original guest')
            target = hashlib.sha256(run(['virt-cat', '-a', row['backing'], '/opt/swe-gym-lite/os-manifest.json'], timeout)).hexdigest()
            if result_value['target']['os_manifest_sha256'] != target:
                raise ValueError('ABI validation target changed')
            integrate_abi_result(request_value['lock'], result_value)
            yield {'kind': 'retire-abi', 'target': str(path), 'backing': str(row['backing']),
                   'identity': identity(path), 'request_sha256': digest(request), 'result_sha256': digest(result)}


def retain_log(data, path):
    if path.exists() or path.is_symlink():
        if safe(path, immutable=True).read_bytes() != data:
            raise ValueError('migration evidence changed')
        return
    fd, raw = tempfile.mkstemp(prefix='.evidence-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), 0o444)
            os.fsync(output.fileno())
        os.link(raw, path)
        sync_directory(path.parent)
    finally:
        Path(raw).unlink(missing_ok=True)


def retire(action, journal, images, protected, timeout):
    path = Path(action['target'])
    if not path.exists():
        return
    if not leaf(images, path, protected) or identity(path) != action['identity']:
        raise RuntimeError('retirement leaf changed: ' + str(path))
    if action['kind'] == 'retire-golden-extraction':
        if images[path]['backing'] is not None or digest(journal.parent / 'golden-install.json') != action['journal_sha256'] or digest(Path(action['conversion'])) != action['conversion_sha256']:
            raise RuntimeError('Golden extraction retirement evidence differs')
    else:
        verify_disposable_backing(path, Path(action['backing']), timeout=timeout)
    directory = path.parent
    safe(directory, directory=True)
    key = hashlib.sha256(os.fsencode(str(path))).hexdigest()
    log = journal / (key + '.log')
    if action['kind'] == 'retire-golden-extraction':
        retain_log(Path(action['conversion']).read_bytes(), log)
    elif action['kind'] == 'retire-metadata':
        serial = directory / 'serial.log'
        if serial.exists() or serial.is_symlink():
            info = serial.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != path.stat().st_uid and info.st_uid != 0:
                raise RuntimeError('untrusted metadata serial evidence')
            retain_log(serial.read_bytes(), log)
    elif action['kind'] == 'retire-completed-warm':
        expected = action['export']
        actual = completed_warm_export(path, Path(action['backing']), expected['item'], action['scope'], timeout)
        if actual != expected:
            raise RuntimeError('historical completed warm retirement evidence differs')
        retain_log(Path(actual['checkpoint']).read_bytes(), log)
    elif action['kind'] == 'retire-warm':
        evidence = journal / (key + '.warm')
        proof = preserve_rejected_workspace(journal.parent, path, action['logical_task_id'],
                                            action['scope'], evidence, timeout=timeout)
        retain_log(proof.read_bytes(), log)
    else:
        for name in ('request', 'result'):
            evidence = safe(directory / (name + '.json'))
            if digest(evidence) != action[name + '_sha256']:
                raise RuntimeError('ABI retirement proof changed')
            retain_log(evidence.read_bytes(), journal / (key + '.' + name + '.json'))
        retain_log(run(['virt-cat', '-a', path, '/opt/' + directory.name + '/validation.log'], timeout), log)
    atomic_json(journal / (key + '.retired.json'), {**action, 'log_sha256': digest(log) if log.exists() else None})
    path.unlink()
    sync_directory(directory)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true', help='apply the freshly verified plan under exclusive locks')
    args = parser.parse_args(argv)
    import distributed
    cfg = distributed.config('execution', credentials=False)
    base = safe(cfg['paths']['base_image'], immutable=True)
    storage = safe(base.parent, directory=True)
    if os.geteuid() != 0 or not storage.is_mount():
        raise RuntimeError('migration requires root on the configured dedicated mount')
    timeout = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']['timeout_seconds']
    if type(timeout) is not int or timeout <= 0:
        raise ValueError('invalid operation timeout')
    with contextlib.ExitStack() as locks:
        for path in (storage / 'preparations' / 'manager.lock', storage / 'preparations' / 'build-slot.lock', storage / 'golden-build.lock'):
            locks.enter_context(exclusive(path))
        templates = storage / 'templates'
        for path in sorted(templates.glob('*/build.lock')):
            locks.enter_context(exclusive(path))
        protected = require_stopped(storage, timeout)
        images = image_graph(storage, timeout=timeout)
        from gpt_trace_transport.local_templates import template_contract, RUNTIME
        template_contract(ROOT)
        contract = json.loads((ROOT / RUNTIME / 'contract.json').read_bytes())
        actions = [*plan_images({path: row for path, row in images.items() if path.name == 'common.qcow2'}, graph=images),
                   *plan_objects(storage), *plan_golden_extraction(storage, base, images, protected),
                   *plan_retirements(storage, base, images, protected, timeout, contract=contract)]
        # Counting expected releases is done per inode; publishing another
        # reference is not equivalent to freeing an allocation.
        targets = {Path(action['target']) for action in actions}
        # Publishing a new canonical object does not itself free any blocks.
        releases = {Path(action['target']) for action in actions if action['kind'] != 'publish-object'}
        groups = {}
        for path, info in local_files(storage):
            key = inode_identity(info)
            if path in releases:
                record = groups.setdefault(key, {'links': info.st_nlink, 'targets': 0, 'allocated': info.st_blocks * 512})
                record['targets'] += 1
        expected = sum(row['allocated'] for row in groups.values() if row['targets'] == row['links'])
        report = {'schema': 1, 'actions': actions, 'candidate_inode_bytes': expected, 'object_deduplication_bytes_not_estimated': True,
                  'retained_images': [str(path) for path in images if path not in targets]}
        print(json.dumps(report, indent=2), flush=True)
        if not args.apply:
            return
        journal = storage / 'resource-migration'
        journal.mkdir(mode=0o700, exist_ok=True)
        safe(journal, directory=True)
        plan_id = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
        atomic_json(journal / (plan_id + '.json'), report)
        store = ObjectStore(storage)
        for action in actions:
            kind = action['kind']
            if kind == 'link-image':
                replacement(Path(action['source']), Path(action['target']), action['sha256'])
            elif kind == 'publish-object':
                target = Path(action['target'])
                source = store.publish(target, action['sha256'], size=action['size'])
                replacement(source, target, action['sha256'])
            else:
                retire(action, journal, images, protected, timeout)
        atomic_json(journal / (plan_id + '.complete.json'), {'plan': plan_id, 'actions': len(actions)})


if __name__ == '__main__':
    main()

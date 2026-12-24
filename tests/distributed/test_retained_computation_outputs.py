"""Durable build outputs and independently completed computation receipts."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
import zipfile

import pytest
import superbench_pool as pool
from gpt_trace_transport.object_store import ObjectStore
from gpt_trace_transport.result_store import ResultStore
from workstation_broker import preparation as broker


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_wheel(path):
    with zipfile.ZipFile(path, 'w') as archive:
        archive.writestr('fixture-1.0.dist-info/METADATA',
                         'Metadata-Version: 2.1\nName: fixture\nVersion: 1.0\n')
        archive.writestr('fixture-1.0.dist-info/WHEEL',
                         'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n')
    return path


def test_wheel_content_survives_scratch_and_unselected_alias_removal(tmp_path):
    knowledge = tmp_path / 'knowledge'
    knowledge.mkdir()
    worker = pool.Pool(tmp_path / 'stage', knowledge_objects=knowledge)
    scratch = tmp_path / 'scratch'
    scratch.mkdir()
    wheel = write_wheel(scratch / 'fixture-1.0-py3-none-any.whl')
    raw = wheel.read_bytes()
    expected = sha(raw)
    retained = pool._retain_exploratory_wheel(worker, wheel, expected)
    assert retained.read_bytes() == raw and not retained.samefile(wheel)
    assert not retained.stat().st_mode & 0o222
    assert not worker.links and not worker.provenance
    # The backend scratch is not a trusted alias of the retained content.
    wheel.write_bytes(b'changed scratch')
    assert retained.read_bytes() == raw
    shutil.rmtree(scratch)
    retained.unlink()
    storage = tmp_path / 'persistent'
    storage.mkdir()
    store = ObjectStore(storage)
    assert store.retain_completed(knowledge, producer_uid=os.geteuid()) == set()
    assert store.find(expected).read_bytes() == raw
    worker._pip_cache_context.cleanup()


def test_wrong_compiled_bytes_are_never_committed(tmp_path):
    worker = pool.Pool(tmp_path / 'stage')
    wheel = write_wheel(tmp_path / 'fixture-1.0-py3-none-any.whl')
    expected = sha(b'wrong')
    with pytest.raises(RuntimeError, match='changed before retention'):
        pool._retain_exploratory_wheel(worker, wheel, expected)
    assert not list(worker.objects.glob('*/*'))
    worker._pip_cache_context.cleanup()


def test_source_wheel_retained_before_compilation_proof(tmp_path, monkeypatch):
    knowledge = tmp_path / 'knowledge'
    knowledge.mkdir()
    worker = pool.Pool(tmp_path / 'stage', knowledge_objects=knowledge)
    worker.operation_id = sha(b'operation')
    worker.native_inputs = None
    target = pool._target_environment_module().capture_current()
    source = tmp_path / 'fixture-1.0.tar.gz'
    source.write_bytes(b'fixture source archive')
    source_sha = worker.put(source, 'python-source', 'fixture')
    record = {'name': 'fixture', 'version': '1.0', 'filename': source.name, 'sha256': source_sha,
              'kind': 'sdist', 'requirements': [], 'provides_extra': [], 'build_requirements': []}
    scratch = worker.stage / '.native-pip-fixture'
    scratch.mkdir()
    runtime = {'root': scratch}
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda *_: runtime)
    monkeypatch.setattr(pool, '_native_locked_python', lambda *_: Path(sys.executable))
    monkeypatch.setattr(pool, '_native_metadata_runtime', lambda *_: runtime)
    monkeypatch.setattr(pool, '_pip_checkpoint_scope', lambda *_: ({'component': 'source-compilations'}, []))
    def build(argv, *_):
        write_wheel(Path(argv[argv.index('--wheel-dir') + 1]) / 'fixture-1.0-py3-none-any.whl')
        return []
    monkeypatch.setattr(pool, '_native_metadata_command', build)
    assert pool._prove_pip_source_compilation(worker, target, record) is None
    evidence, = (worker.stage / 'metadata/compiled-wheels').glob('*.json')
    inputs = json.loads(evidence.read_bytes())['inputs']
    proof, = (worker.stage / 'metadata/source-compilations').glob('*.json')
    assert json.loads(proof.read_bytes())['wheel_sha256'] == inputs['wheel_sha256']
    assert inputs['source_sha256'] == source_sha
    assert pool._scoped_checkpoint_key(inputs) == evidence.stem
    assert inputs['wheel_sha256'] not in worker.links
    shutil.rmtree(scratch)
    retained = knowledge / inputs['wheel_sha256'][:2] / inputs['wheel_sha256']
    assert sha(retained.read_bytes()) == inputs['wheel_sha256']
    worker._pip_cache_context.cleanup()


def git(*args):
    return subprocess.check_output(['git', *map(str, args)], text=True).strip()


def make_repo(tmp_path):
    working = tmp_path / 'working'
    working.mkdir()
    git('-C', working, 'init', '--quiet')
    git('-C', working, 'config', 'user.email', 'fixture@example.invalid')
    git('-C', working, 'config', 'user.name', 'Fixture')
    (working / 'pyproject.toml').write_text('[project]\nname="fixture"\nversion="1.0"\n')
    git('-C', working, 'add', '.')
    git('-C', working, 'commit', '--quiet', '-m', 'fixture')
    return working, git('-C', working, 'rev-parse', 'HEAD')


def test_local_metadata_reused_between_operations_and_ref_changes_invalidate(tmp_path, monkeypatch):
    working, commit = make_repo(tmp_path)
    target = pool._target_environment_module().capture_current()
    storage = tmp_path / 'store'
    storage.mkdir()
    results = ResultStore(storage)
    builds = []
    runtimes = {}
    def worker(name):
        value = pool.Pool(tmp_path / name)
        value.operation_id = sha(name.encode())
        value.native_inputs = None
        mirror = value.stage / 'git/fixture_project.git'
        mirror.parent.mkdir()
        git('clone', '--quiet', '--bare', working, mirror)
        scratch = value.stage / '.native-pip-fixture'
        scratch.mkdir()
        runtimes[value.stage] = {'root': scratch, 'env': {}, 'submodule_lock': threading.RLock()}
        return value, mirror
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda value: runtimes[value.stage])
    monkeypatch.setattr(pool, '_native_locked_python', lambda *_: Path(sys.executable))
    monkeypatch.setattr(pool, '_native_metadata_runtime', lambda *args: args[2])
    monkeypatch.setattr(pool, '_native_run', lambda argv, *args, **kwargs:
                        subprocess.check_output(list(map(str, argv))))
    monkeypatch.setattr(pool, '_native_acquire_build_dependencies', lambda *args, **kwargs: {})
    # The real computation graph is exercised separately. Keep this fixture
    # focused on source inputs, persistent receipt admission and lookup.
    computation = pool._local_project_computation(SimpleNamespace())
    monkeypatch.setattr(pool, '_local_project_computation', lambda *_: computation)
    def metadata(argv, *_):
        builds.append(argv)
        Path(argv[argv.index('--report') + 1]).write_text(json.dumps({'install': [{'metadata': {
            'name': 'fixture', 'version': '1.0', 'requires_dist': ['dependency>=1']}}]}))
        return []
    monkeypatch.setattr(pool, '_native_metadata_command', metadata)
    def stored(kind, identity):
        path = results.find(kind, identity)
        return None if path is None else json.loads(path.read_bytes())
    monkeypatch.setattr(pool, '_persistent_computation_result', stored)
    first, mirror = worker('first')
    assert pool._native_local_metadata(first, target, mirror, commit, [], ()) == ({'dependency>=1'}, set())
    path, = (first.stage / 'metadata/local-projects').glob('*.json')
    raw = path.read_bytes()
    broker._publish_computation_receipt(results, path.relative_to(first.stage), raw)
    assert len(builds) == 1
    shutil.rmtree(first.stage)
    second, mirror = worker('second')
    assert pool._native_local_metadata(second, target, mirror, commit, [], ()) == ({'dependency>=1'}, set())
    assert len(builds) == 1
    third, mirror = worker('third')
    git('--git-dir', mirror, 'tag', 'changed-ref', commit)
    assert pool._native_local_metadata(third, target, mirror, commit, [], ()) == ({'dependency>=1'}, set())
    assert len(builds) == 2
    for value in (first, second, third):
        value._pip_cache_context.cleanup()


def stopped_fixture(tmp_path, monkeypatch, *, authenticated=True):
    storage = tmp_path / 'storage'
    storage.mkdir()
    root = storage / 'dependency-pool'
    root.mkdir()
    store = ObjectStore(storage)
    source = tmp_path / 'source.py'
    source.write_bytes(b'def verified(): return True\n')
    source.chmod(0o444)
    token = sha(source.read_bytes())
    if authenticated:
        store.publish(source, token)
    compatibility = {'fetch_sources': {'scripts/superbench_pool.py': token}}
    operation = sha(broker.canonical(compatibility))
    stage = root / ('incoming-' + operation + '-1')
    stage.mkdir(mode=0o700)
    (stage / 'STAGING').write_bytes(b'Uncommitted, verified-resumable dependency acquisition.\n')
    state = {'operation_id': operation, 'attempt': 1, 'compatibility': compatibility}
    manager = SimpleNamespace(base=storage/'golden.qcow2', _read=lambda _: state, _containers=lambda _: [])
    monkeypatch.setattr(broker.JobScope, 'members', lambda _: [])
    account = SimpleNamespace(pw_uid=os.geteuid())
    return store, manager, root, account, stage


def static_receipt(stage):
    identity = sha(b'inputs')
    path = stage / 'metadata/static-recipes' / (identity + '.json')
    row = {'identity': identity, 'task': 'fixture', 'plan': {}, 'groups': {}, 'apt': [],
           'upgrades': [], 'vcs': [], 'issues': [], 'native': None}
    pool.write_new(path, pool._planned_json(row))
    return path, row


def test_stopped_stage_publishes_only_committed_receipt_and_keeps_original(tmp_path, monkeypatch):
    store, manager, root, account, stage = stopped_fixture(tmp_path, monkeypatch)
    path, row = static_receipt(stage)
    raw = path.read_bytes()
    (path.parent / '.uncommitted').write_bytes(b'{')
    broker._retain_stopped_computations(manager, root, account, stage, store)
    results = ResultStore(store.storage)
    published = results.find('static-recipes', row['identity'])
    assert published.read_bytes() == raw and not published.samefile(path)
    assert path.read_bytes() == raw and path.stat().st_mode & 0o200
    # An interrupted stage is independent of the persistent immutable copy.
    path.unlink()
    assert published.read_bytes() == raw
    assert not (stage / 'inventory.json').exists()


def test_stopped_stage_without_producer_sources_not_admitted(tmp_path, monkeypatch):
    store, manager, root, account, stage = stopped_fixture(tmp_path, monkeypatch, authenticated=False)
    path, row = static_receipt(stage)
    broker._retain_stopped_computations(manager, root, account, stage, store)
    assert ResultStore(store.storage).find('static-recipes', row['identity']) is None
    assert path.is_file()


def test_active_writer_blocks_stopped_stage_publication(tmp_path, monkeypatch):
    store, manager, root, account, stage = stopped_fixture(tmp_path, monkeypatch)
    path, row = static_receipt(stage)
    monkeypatch.setattr(broker.JobScope, 'members', lambda _: [{'pid': os.getpid()+1}])
    with pytest.raises(RuntimeError, match='active writers'):
        broker._retain_stopped_computations(manager, root, account, stage, store)
    assert ResultStore(store.storage).find('static-recipes', row['identity']) is None
    assert path.exists()


def test_named_incomplete_receipt_is_not_published(tmp_path, monkeypatch):
    store, manager, root, account, stage = stopped_fixture(tmp_path, monkeypatch)
    path, row = static_receipt(stage)
    path.write_text(json.dumps({'identity': row['identity']}))
    with pytest.raises(ValueError, match='incomplete static recipe'):
        broker._retain_stopped_computations(manager, root, account, stage, store)
    assert ResultStore(store.storage).find('static-recipes', row['identity']) is None


def test_existing_abi_result_encoding_is_preserved(tmp_path):
    results = ResultStore(tmp_path)
    identity = sha(b'abi inputs')
    value = {'identity': identity, 'receipt': {'original': {}, 'validated': {}, 'conflicts': []}}
    raw = json.dumps(value, indent=2).encode()
    path = tmp_path / 'old.json'
    path.write_bytes(raw)
    path.chmod(0o444)
    results.publish('conda-abi', identity, path, sha(raw), size=len(raw))
    broker._publish_computation_receipt(results, Path('metadata/conda-abi-checkpoints') / (identity + '.json'),
                                        pool._planned_json(value))
    assert results.find('conda-abi', identity).samefile(path)
    assert path.read_bytes() == raw


def test_compiled_wheel_evidence_requires_retained_source_and_output(tmp_path):
    results = ResultStore(tmp_path)
    source = tmp_path / 'source'
    source.write_bytes(b'source')
    source.chmod(0o444)
    source_sha = sha(source.read_bytes())
    wheel = write_wheel(tmp_path / 'fixture-1.0-py3-none-any.whl')
    wheel.chmod(0o444)
    wheel_sha = sha(wheel.read_bytes())
    inputs = {'source_sha256': source_sha, 'wheel_sha256': wheel_sha, 'filename': wheel.name,
              'size': wheel.stat().st_size, 'target': {}}
    relative = Path('metadata/compiled-wheels') / (pool._scoped_checkpoint_key(inputs) + '.json')
    raw = pool._planned_json({'inputs': inputs})
    with pytest.raises(ValueError, match='no retained content'):
        broker._publish_computation_receipt(results, relative, raw)
    results.objects.publish(source, source_sha)
    results.objects.publish(wheel, wheel_sha)
    broker._publish_computation_receipt(results, relative, raw)
    assert results.find('compiled-wheels', relative.stem).read_bytes() == raw

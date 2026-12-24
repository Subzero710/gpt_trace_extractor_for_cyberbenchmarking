"""Exercise scoped source identities and non-destructive checkpoint migration."""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import checkpoint_identity as identities
import superbench_pool as pool
from test_conda_abi_lock import exploration_fixture, result_for

ROOT = Path(__file__).resolve().parents[2]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def alter_function(raw, name, statement):
    tree = ast.parse(raw)
    node, = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
    lines = raw.decode().splitlines(keepends=True)
    start = node.body[0].lineno - 1
    lines.insert(start, ' ' * node.body[0].col_offset + statement + '\n')
    return ''.join(lines).encode()


def inputs(kind):
    roots, paths = identities._COMPONENTS[kind]
    return (ROOT / identities.WORKER).read_bytes(), {p: (ROOT / p).read_bytes() for p in paths}, roots


@pytest.mark.parametrize('kind', tuple(identities._COMPONENTS))
def test_scope_ignores_unrelated_npm_and_detects_transitive_change(kind):
    worker, external, roots = inputs(kind)
    original = identities.component_graph(worker, external, roots)
    changed = alter_function(worker, '_registry_archive_content_length', 'raise RuntimeError("changed NPM")')
    assert identities.component_graph(changed, external, roots) == original
    changed = alter_function(worker, '_native_elementary_subprocess', 'raise RuntimeError("changed execution")')
    assert identities.component_graph(changed, external, roots) != original
    changed = alter_function(worker, roots[0], 'globals()')
    with pytest.raises(identities.DependencyBoundaryError):
        identities.component_graph(changed, external, roots)


@pytest.mark.parametrize('kind', tuple(identities._COMPONENTS))
def test_admit_only_source_bound_compatible_history(tmp_path, kind):
    worker, external, roots = inputs(kind)
    root = tmp_path / 'source'
    for relative, raw in {**external, identities.WORKER: worker}.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    old = alter_function(worker, '_registry_archive_content_length', 'raise RuntimeError("old NPM")')
    if kind == 'conda-abi':
        old = old.replace(b'context, identities = _conda_abi_checkpoint_context(',
                          b'context, identities = _conda_abi_context(')
    historical = root / 'old.py'
    historical.write_bytes(old)
    historical.chmod(0o444)
    source_map = {relative: sha(raw) for relative, raw in external.items()}
    origin = tmp_path / 'retained'
    row = {'stage': str(origin), 'worker': historical.name,
           'sources': {**source_map, identities.WORKER: sha(old)}, 'golden': {'fixture': True}}
    path = root / 'checkpoint-history.json'
    def history(rows):
        if path.exists():
            path.unlink()
        path.write_text(json.dumps(rows))
        path.chmod(0o444)
    history([row])
    identity, admitted = identities.component_identity(root, kind, [origin])
    assert admitted == [(origin, row['sources'], row['golden'])]
    assert identities.component_identity(root, kind, [tmp_path / 'other']) == (identity, [])
    changed = alter_function(old, '_native_elementary_subprocess', 'raise RuntimeError("old execution")')
    historical.unlink()
    historical.write_bytes(changed)
    historical.chmod(0o444)
    with pytest.raises(ValueError, match='admitted digest'):
        identities.component_identity(root, kind, [origin])
    history([{**row, 'sources': {**row['sources'], identities.WORKER: sha(changed)}}])
    assert identities.component_identity(root, kind, [origin]) == (identity, [])
    history([{**row, 'sources': {**row['sources'], next(iter(external)): sha(b'changed')}}])
    assert identities.component_identity(root, kind, [origin]) == (identity, [])


def test_legacy_conda_receipt_migrates_without_replaying(tmp_path, monkeypatch):
    lock, *_ = exploration_fixture()
    candidate = pool.Pool(tmp_path / 'stage')
    candidate.conda_lock = lock
    origin = tmp_path / 'retained'
    candidate.checkpoint_sources = (origin,)
    golden = {'fixture': 'target'}
    monkeypatch.setattr(pool, '_golden_dependency', lambda: golden)
    closure = {'resolved': [], 'golden_dpkg_status_sha256': sha(b'dpkg')}
    lock_sha = sha(pool._planned_json(lock))
    common, keys = pool._conda_abi_context(candidate, lock_sha, closure)
    old_sources = {**common['sources'], identities.WORKER: sha(b'historical worker')}
    old_keys = pool._conda_abi_context_keys(candidate, closure, {**common, 'sources': old_sources})
    receipts = result_for(lock)['transactions']
    paths = {}
    for key, old_key in old_keys.items():
        path = origin / 'metadata/conda-abi-checkpoints' / (old_key + '.json')
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({'identity': old_key, 'receipt': receipts[key]}, sort_keys=True))
        paths[path] = path.read_bytes()
    monkeypatch.setattr(pool, '_scoped_checkpoint_identity', lambda *_: ({'graph': sha(b'scoped')}, [(origin, old_sources)]))
    try:
        _, new_keys = pool._conda_abi_checkpoint_context(candidate, lock_sha, closure)
        assert all(keys[key] != new_keys[key] for key in keys)
        for key, identity in new_keys.items():
            value = pool._checkpoint_from_origin(candidate.checkpoint_sources[-1],
                Path('metadata/conda-abi-checkpoints') / (identity + '.json'))
            assert value == {'identity': identity, 'receipt': receipts[key]}
        assert all(path.read_bytes() == raw for path, raw in paths.items())
    finally:
        candidate._pip_cache_context.cleanup()


def test_historical_source_retention_does_not_unseal_cas(tmp_path):
    from gpt_trace_transport.object_store import ObjectStore
    from workstation_broker import preparation as broker
    storage = tmp_path / 'storage'
    root = storage / 'dependency-pool'
    root.mkdir(parents=True)
    old, new = b'old worker source', b'new worker source'
    previous = {'fetch_sources': {identities.WORKER: sha(old)}, 'golden_dependency': {'target': 1}}
    current = {'fetch_sources': {identities.WORKER: sha(new)}, 'golden_dependency': {'target': 1}}
    operation = sha(broker.canonical(previous))
    origin = root / ('incoming-' + operation + '-1')
    origin.mkdir()
    old_snapshot = root / ('source-' + operation + '-1')
    snapshot = root / 'current'
    for folder, raw in [(old_snapshot, old), (snapshot, new)]:
        path = folder / identities.WORKER
        path.parent.mkdir(parents=True)
        path.write_bytes(raw)
        path.chmod(0o444)
    manager = SimpleNamespace(base=storage / 'base.qcow2', _read=lambda _: {
        'compatibility': previous, 'attempt': 1, 'phase': next(iter(broker.TERMINAL))})
    broker._stage_checkpoint_history(manager, root, snapshot, current, [origin], None)
    row, = json.loads((snapshot / 'checkpoint-history.json').read_bytes())
    assert row['sources'] == previous['fetch_sources']
    assert (snapshot / row['worker']).read_bytes() == old
    store = ObjectStore(storage)
    assert store.find(sha(old)).samefile(old_snapshot / identities.WORKER)
    broker.remove_fetch_sources(snapshot)
    broker.remove_fetch_sources(old_snapshot)
    for raw in (old, new):
        path = store.find(sha(raw))
        assert path.read_bytes() == raw and not path.stat().st_mode & 0o222


def test_legacy_native_probe_migrates_without_replaying(tmp_path, monkeypatch):
    import tomllib
    candidate = pool.Pool(tmp_path / 'stage')
    origin = tmp_path / 'retained'
    candidate.checkpoint_sources = (origin,)
    candidate.native_inputs = {'targets': {'fixture': sha(b'conda and apt')}}
    metadata = candidate.stage / 'metadata'
    metadata.mkdir()
    (metadata / 'native-archive-evidence.json').write_text('{}')
    (metadata / 'pip-exploration.json').write_text('{}')
    context = {'packages': [{'sha256': sha(b'wheel')}], 'conflicts': []}
    budget = tomllib.loads((ROOT / 'config/preparation.toml').read_text())['acquisition']['native_loading_max_configurations']
    paths = (identities.WORKER, 'scripts/native_guest_execution.py', 'scripts/native_requirements.py',
             identities.ADAPTER + 'guest_runtime.py', identities.ADAPTER + 'os_packages.py')
    sources = {relative: sha((ROOT / relative).read_bytes()) for relative in paths}
    sources[identities.WORKER] = sha(b'historical worker')
    old = {'schema': 2, 'context': context, 'validator': sources,
           'native_inputs': candidate.native_inputs, 'budget': budget}
    key = pool.pip_assignment_identity(old)
    relative = Path('metadata/native-loading-probes') / (key + '.json')
    path = origin / relative
    path.parent.mkdir(parents=True)
    probe = {'result': {'schema': 1, 'coverage': 'observed-python-extension-roots',
                        'unresolved_executables': [], 'roots': {}, 'alternatives': []}, 'installed': {}}
    path.write_text(json.dumps({'identity': old, 'probe': probe}))
    original = path.read_bytes()
    scoped = {'graph': sha(b'scoped')}
    monkeypatch.setattr(pool, '_scoped_checkpoint_identity', lambda *_: (scoped, [(origin, sources)]))
    monkeypatch.setattr(pool, '_native_requirements_module', lambda: SimpleNamespace(
        read_native_archive_evidence=lambda *a, **k: ({}, {})))
    monkeypatch.setattr(pool, '_native_loading_recipe_contexts', lambda *a: {'task': {'scope': {'population': context}}})
    monkeypatch.setattr(pool, '_native_cross_wheel_edges', lambda *a: (['edge'], []))
    monkeypatch.setattr(pool, '_probe_native_loading_population', lambda *a, **k: pytest.fail('replayed admitted probe'))
    try:
        pool._collect_native_loading_options(candidate, {})
        new = {**old, 'schema': 3, 'validator': scoped}
        new_key = pool.pip_assignment_identity(new)
        assert json.loads((candidate.stage / relative.with_name(new_key + '.json')).read_bytes()) == {
            'identity': new, 'probe': probe}
        assert path.read_bytes() == original
        options = json.loads((metadata / 'native-loading-options.json').read_bytes())['options']
        assert options['task']['scope']['probe'] == new_key
    finally:
        candidate._pip_cache_context.cleanup()

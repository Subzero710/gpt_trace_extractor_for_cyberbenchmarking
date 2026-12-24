"""Exercise inter-operation checkpoint identities and sealed result reuse."""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import checkpoint_identity as base
import pip_checkpoint_identity as scoped
import pytest
import superbench_pool as pool

ROOT = Path(__file__).resolve().parents[2]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def source_inputs():
    return ((ROOT / base.WORKER).read_bytes(),
            {path: (ROOT / path).read_bytes() for path in (*base._COMMON, base.ADAPTER + 'conda-lock.json')})


def changed_function(raw, name):
    tree = ast.parse(raw)
    function = scoped._definition(tree, name)
    function.body.insert(0, ast.parse('raise RuntimeError("changed producer")').body[0])
    return ast.unparse(tree).encode()


def legacy_source(raw):
    tree = ast.parse(raw)
    scoped._legacy_projection(tree)
    function = scoped._definition(tree, '_resolve_registry_plan')
    del function.body[-2]
    function.body[-1].value.args[0] = ast.parse('globals()', mode='eval').body
    return ast.unparse(tree).encode()


@pytest.mark.parametrize('kind', tuple(scoped._ROOTS))
def test_scoped_graph_ignores_npm_and_detects_changed_producer(kind):
    worker, external = source_inputs()
    graph = scoped._graph(worker, external, kind, base)
    assert scoped._graph(changed_function(worker, '_registry_archive_content_length'), external, kind, base) == graph
    assert scoped._graph(changed_function(worker, scoped._ROOTS[kind][0]), external, kind, base) != graph
    assert scoped._graph(legacy_source(worker), external, kind, base, historical=True) == scoped._graph(
        worker, external, kind, base, legacy=True)


def test_rust_bridge_capability_set_is_closed():
    worker, external = source_inputs()
    raw = external['scripts/verified_resolver_bridge.py']
    assert '__file__' in scoped.bridge_host_names(raw)
    assert '_native_sdist_graph_metadata' in scoped.bridge_host_names(raw)
    tree = ast.parse(worker)
    scoped._bridge_projection(tree, raw, historical=False)
    with pytest.raises(ValueError, match='nonliteral'):
        scoped.bridge_host_names(raw + b'\ndef bad(host, key):\n    return host[key]\n')
    with pytest.raises(ValueError, match='namespace use'):
        scoped.bridge_host_names(raw + b'\ndef bad(host):\n    return host\n')


def test_authenticated_history_binds_source_operation_and_golden(tmp_path):
    worker, external = source_inputs()
    root = tmp_path / 'source'
    paths, _, _ = scoped._source_contract(ROOT, base)
    source_map = {path: (ROOT / path).read_bytes() for path in paths}
    for relative, raw in source_map.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    old = legacy_source(worker)
    historical = root / 'historical.py'
    historical.write_bytes(old)
    historical.chmod(0o444)
    golden = {'target_environment': {'python': 'fixture'}, 'apt_package_manifest_sha256': sha(b'apt')}
    (root / 'golden-dependency.json').write_text(json.dumps(golden))
    origin = tmp_path / 'retained'
    operation = sha(b'old operation')
    row = {'stage': str(origin), 'worker': historical.name,
           'sources': {**{path: sha(raw) for path, raw in source_map.items()}, base.WORKER: sha(old)},
           'golden': golden, 'operation_id': operation}
    history = root / 'checkpoint-history.json'
    def publish(value):
        history.unlink(missing_ok=True)
        history.write_text(json.dumps([value]))
        history.chmod(0o444)
    publish(row)
    identity, admitted = scoped.scoped_identity(root, 'pip-solutions', [origin], base)
    assert admitted == [(origin, operation)]
    assert identity['golden'] == golden
    assert scoped.scoped_identity(root, 'pip-solutions', [tmp_path / 'elsewhere'], base) == (identity, [])
    changed = changed_function(old, '_candidate_satisfies')
    historical.unlink()
    historical.write_bytes(changed)
    historical.chmod(0o444)
    with pytest.raises(ValueError, match='admitted identity'):
        scoped.scoped_identity(root, 'pip-solutions', [origin], base)
    publish({**row, 'sources': {**row['sources'], base.WORKER: sha(changed)}})
    assert scoped.scoped_identity(root, 'pip-solutions', [origin], base) == (identity, [])
    publish({**row, 'golden': {'other': True}})
    assert scoped.scoped_identity(root, 'pip-solutions', [origin], base) == (identity, [])


def _write(stage, relative, value):
    path = stage / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pool._planned_json(value))
    return path


def test_all_legacy_receipt_keys_migrate_without_changing_originals(tmp_path, monkeypatch):
    origin = tmp_path / 'old'
    current = SimpleNamespace(stage=tmp_path / 'new', operation_id=sha(b'new'), checkpoint_sources=(origin,), native_inputs=sha(b'apt'))
    old_operation = sha(b'old')
    computation = {'graph': sha(b'computation')}
    monkeypatch.setattr(pool, '_pip_checkpoint_scope', lambda *_: (computation, [(origin, old_operation)]))
    target = pool._target_environment_module().capture_current()
    static_inputs = ['task', {'base_commit': 'a' * 40}, [target.as_dict()], pool._resolver_runtime_identity()]
    old_static = pool._legacy_checkpoint_key([old_operation, *static_inputs])
    static = {'identity': old_static, 'task': 'task', 'plan': {}, 'groups': {}, 'apt': [],
              'upgrades': [], 'vcs': [], 'issues': [], 'native': None}
    old_static_path = _write(origin, Path('metadata/static-recipes') / (old_static + '.json'), static)
    key, relative, value = pool._recipe_checkpoint(current, static_inputs)
    assert key != old_static and value == {**static, 'identity': key}
    _write(current.stage, relative, value)
    other = SimpleNamespace(stage=tmp_path / 'later', operation_id=sha(b'later'), checkpoint_sources=(current.stage,), native_inputs=current.native_inputs)
    assert pool._recipe_checkpoint(other, static_inputs) == (key, relative, value)

    graph_inputs = ['group', target.as_dict(), [], [], False, None]
    old_graph = pool._legacy_checkpoint_key([old_operation, *graph_inputs])
    graph = {'identity': old_graph, 'packages': [], 'runtime': pool._resolver_runtime_identity()}
    old_graph_path = _write(origin, Path('metadata/pip-solutions') / (old_graph + '.json'), graph)
    key, relative, value = pool._solution_checkpoint(current, graph_inputs)
    assert key != old_graph and value == {**graph, 'identity': key}
    _write(current.stage, relative, value)
    assert pool._solution_checkpoint(other, graph_inputs) == (key, relative, value)

    legacy = {'operation_id': old_operation, 'target': target.as_dict(), 'source': {'sha256': sha(b'source')},
              'runtime': pool._pip_runtime(({'kind': 'sdist'},), current.native_inputs, target)}
    old_compile = pool._scoped_checkpoint_key(legacy)
    compile_value = {'inputs': legacy, 'wheel_sha256': sha(b'wheel')}
    old_compile_path = _write(origin, Path('metadata/source-compilations') / (old_compile + '.json'), compile_value)
    inputs, relative, value = pool._compilation_checkpoint(current, {**legacy, 'operation_id': current.operation_id})
    assert 'operation_id' not in inputs and inputs['computation'] == computation
    assert value == {**compile_value, 'inputs': inputs}
    _write(current.stage, relative, value)
    assert pool._compilation_checkpoint(other, {**legacy, 'operation_id': other.operation_id}) == (inputs, relative, value)
    assert pool._compilation_checkpoint(other, {**legacy, 'runtime': {**legacy['runtime'], 'target_metadata_os_sha256': sha(b'changed')}})[2] is None

    metadata_inputs = {'archive': sha(b'source'), 'filename': 'source.tar.gz', 'target': target.as_dict(), 'runtime': legacy['runtime']}
    old_metadata = pool._legacy_checkpoint_key(metadata_inputs)
    metadata = {'inputs': metadata_inputs, 'metadata': {'sha256': sha(b'source')}, 'compilation_probe': False}
    old_metadata_path = _write(origin, Path('metadata/source-builds') / (old_metadata + '.json'), metadata)
    inputs, relative, value = pool._source_metadata_checkpoint(current, metadata_inputs)
    assert value == {**metadata, 'inputs': inputs}
    _write(current.stage, relative, value)
    assert pool._source_metadata_checkpoint(other, metadata_inputs) == (inputs, relative, value)
    for path, expected in ((old_static_path, static), (old_graph_path, graph), (old_compile_path, compile_value), (old_metadata_path, metadata)):
        assert path.read_bytes() == pool._planned_json(expected)


def test_persistent_store_reuses_sealed_computation_without_previous_stage(tmp_path, monkeypatch):
    from gpt_trace_transport.result_store import ResultStore
    from workstation_broker import preparation as broker
    storage = tmp_path / 'storage'
    storage.mkdir()
    snapshot = tmp_path / 'snapshot'
    snapshot.mkdir()
    first = SimpleNamespace(stage=tmp_path / 'first', checkpoint_sources=(), operation_id=sha(b'first'))
    second = SimpleNamespace(stage=tmp_path / 'second', checkpoint_sources=(), operation_id=sha(b'second'))
    computation = {'graph': sha(b'computation')}
    monkeypatch.setattr(pool, '_pip_checkpoint_scope', lambda *_: (computation, []))
    inputs = ['fixture', {'base_commit': 'a' * 40}, [], {}]
    identity, relative, previous = pool._recipe_checkpoint(first, inputs)
    assert previous is None
    value = {'identity': identity, 'task': 'fixture', 'plan': {}, 'groups': {}, 'apt': [],
             'upgrades': [], 'vcs': [], 'issues': [], 'native': None}
    path = _write(first.stage, relative, value)
    path.chmod(0o444)
    raw = path.read_bytes()
    inventory = {'files': [{'path': relative.as_posix(), 'sha256': sha(raw), 'size': len(raw)}]}
    results = ResultStore(storage)
    broker._retain_computation_results(results, first.stage, inventory)
    sealed = results.find('static-recipes', identity)
    assert sealed.samefile(path)
    # The next operation has no retained stage. The broker supplies only its
    # sealed read-only result view; removing the old stage cannot lose it.
    path.unlink()
    broker._stage_computation_results(SimpleNamespace(base=storage / 'base.qcow2'), snapshot)
    monkeypatch.setattr(pool, '__file__', str(snapshot / 'scripts/superbench_pool.py'))
    assert pool._recipe_checkpoint(second, inputs) == (identity, relative, value)
    broker.remove_fetch_sources(snapshot)
    assert sealed.read_bytes() == raw and not sealed.stat().st_mode & 0o222


def test_pip_result_addresses_separate_runtime_and_native_probe_identity():
    from workstation_broker import preparation as broker
    identity = sha(b'request')
    path = Path('metadata/pip-solutions') / (identity + '.json')
    for runtime in ({'target_metadata_os_sha256': None}, {'target_metadata_os_sha256': sha(b'apt')}):
        value = {'identity': identity, 'runtime': runtime, 'packages': []}
        assert broker._computation_result_address(path, value) == ('pip-solutions', pool._scoped_checkpoint_key([identity, runtime]))
    probe = {'identity': {'context': {}}, 'probe': {}}
    key = pool.pip_assignment_identity(probe['identity'])
    assert broker._computation_result_address(Path('metadata/native-loading-probes') / (key + '.json'), probe) == ('native-loading-probes', key)

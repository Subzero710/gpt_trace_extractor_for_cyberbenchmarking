"""Check phase boundaries without using the network, Conda or a VM."""
from __future__ import annotations

import importlib.util
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    'pool_phase_boundaries_under_test', ROOT / 'scripts/superbench_pool.py')
pool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)


def test_completed_recipe_counts_are_not_transfer_counts():
    stages = []
    tasks = [(str(i), i) for i in range(7)]
    with patch.object(pool, '_pool_progress', side_effect=lambda *args: stages.append(args)):
        with pool._static_task_completions(tasks, 3, lambda item: item) as results:
            assert list(results) == tasks
    updates = [args for args in stages if args[0] == 'Static task analysis']
    assert sorted(args[1] for args in updates) == list(range(1, len(tasks) + 1))
    assert all(args[2:] == (len(tasks), 'recipes') for args in updates)


def test_reassembly_does_not_claim_static_task_progress():
    observed = []
    with patch.object(pool, '_pool_progress', side_effect=lambda *args: observed.append(args)):
        with pool._static_task_completions(
                list(range(5)), 2, lambda item: item,
                stage='Dependency plan assembly') as results:
            assert list(results) == list(range(5))
    assert len(observed) == 5
    assert all(row[0] == 'Dependency plan assembly' for row in observed)


def test_native_build_requirements_are_queued_for_one_global_plan():
    target = SimpleNamespace(as_dict=lambda: {'python': 'locked'})
    worker = SimpleNamespace(_state_lock=threading.RLock())
    artifact = {'kind': 'sdist', 'build_requirements': [
        ['wheel>=0.1', 'setuptools>=60'], ['setuptools>=60', 'wheel>=0.1']]}
    with (patch.object(pool, 'pip_group_key', return_value='verified-build-identity'),
          patch.object(pool, 'acquire_pip_group', side_effect=AssertionError('premature closure'))):
        assert pool._native_acquire_build_dependencies(worker, target, [artifact], defer=True) == {}
        assert pool._native_acquire_build_dependencies(worker, target, [artifact], defer=True) == {}
    pending = worker._deferred_build_groups
    assert len(pending) == 1
    assert pending['verified-build-identity'] == {
        'target': target.as_dict(), 'requirements': ['setuptools>=60', 'wheel>=0.1'],
        'constraints': [], 'preferred_versions': {}, 'no_deps': False,
        'required': True, 'tasks': [],
        'steps': ['observed PEP517 build environment'],
    }


def test_invalid_native_build_requirements_do_not_get_registered():
    worker = SimpleNamespace(_state_lock=threading.RLock())
    target = SimpleNamespace(as_dict=lambda: {'python': 'locked'})
    with pytest.raises(RuntimeError, match='invalid observed build dependency group'):
        pool._native_acquire_build_dependencies(worker, target, [{
            'kind': 'sdist', 'build_requirements': [['wheel', 42]],
        }], defer=True)
    assert not hasattr(worker, '_deferred_build_groups')


def test_deferred_pep517_groups_merge_into_existing_global_roots():
    build={'target': {'python':'locked'}, 'requirements':['setuptools>=60'],
           'constraints':[], 'preferred_versions':{},'no_deps':False,
           'required':True,'tasks':[], 'steps':['observed PEP517 build environment']}
    worker=SimpleNamespace(_deferred_build_groups={'same-id': build})
    existing={**build,'required':False,'tasks':['recipe-1'], 'steps':['static project']}
    groups={'same-id':existing}
    pool._merge_deferred_build_groups(worker,groups)
    assert groups['same-id']['tasks']==['recipe-1']
    assert groups['same-id']['required'] is True
    assert groups['same-id']['steps']==['static project','observed PEP517 build environment']


def test_deferred_pep517_group_conflict_fails_closed():
    build={'target': {'python':'locked'}, 'requirements':['setuptools>=60'],
           'constraints':[], 'preferred_versions':{},'no_deps':False,
           'required':True,'tasks':[], 'steps':['observed PEP517 build environment']}
    worker=SimpleNamespace(_deferred_build_groups={'same-id': build})
    inconsistent={**build,'requirements':['different-package']}
    with pytest.raises(RuntimeError,match='inconsistent deferred PEP 517 closure identity'):
        pool._merge_deferred_build_groups(worker,{'same-id':inconsistent})


def test_static_recipe_deadline_is_not_extended_by_partial_activity(monkeypatch):
    import time
    monkeypatch.setattr(pool, '_operation_timeout', lambda: 0.02)
    with pytest.raises(TimeoutError, match='static recipe exceeded versioned total deadline'):
        with pool._static_task_completions([('recipe', None)], 1,
                                           lambda item: time.sleep(0.03)) as results:
            list(results)
    assert pool._STATIC_RECIPE_DEADLINE.get() is None


def test_static_subprocess_timeout_consumes_shared_recipe_budget(monkeypatch):
    import time
    monkeypatch.setattr(pool, '_operation_timeout', lambda: 0.1)
    with pool._static_task_completions([('recipe', None)], 1,
                                       lambda item: (time.sleep(0.04), pool._static_recipe_timeout(0.1))) as results:
        (_ignored, remaining), = list(results)
    assert 0 < remaining < 0.1


def test_wheel_checkpoint_survives_apt_changes_without_resolving(tmp_path, monkeypatch):
    import hashlib
    import json

    target = pool._target_environment_module().capture_current()
    old = tmp_path / 'old'
    stage = tmp_path / 'new'
    candidate = pool.Pool(stage)
    candidate.native_inputs = 'b' * 64
    payload = b'wheel bytes'
    sha = hashlib.sha256(payload).hexdigest()
    archive = candidate.objects / sha[:2] / sha
    archive.parent.mkdir(parents=True)
    archive.write_bytes(payload)
    requests = ['fixture==1.0']
    package = {'kind': 'wheel', 'name': 'fixture', 'version': '1.0',
               'filename': 'fixture-1.0-py3-none-any.whl', 'requirements': [],
               'provides_extra': [], 'sha256': sha,
               'url': 'https://files.pythonhosted.org/packages/fixture-1.0-py3-none-any.whl'}
    previous_runtime = {**pool._resolver_runtime_identity(), 'target_metadata_os_sha256': 'a' * 64}
    old_key = pool._pip_group_key(target, requests, (), False, None, previous_runtime)
    key = pool.pip_group_key(target, requests)
    assert key != old_key
    plan = {'artifact_model': pool.PIP_ARTIFACT_MODEL, 'plan_schema': pool.PIP_PLAN_SCHEMA,
            'target': target.as_dict(), 'requested': requests, 'constraints': [], 'no_deps': False,
            'packages': [package], 'files': [{'filename': package['filename'], 'sha256': sha}],
            'source_archives': [], 'build_plans': {},
            'resolver_policy': {'schema': pool.PIP_PLAN_SCHEMA, 'name': pool.PIP_RESOLVER_POLICY,
                'target_fingerprint': pool._target_fingerprint(target), 'runtime': previous_runtime}}
    pool.write_new(pool._pip_plan_path(old, old_key), json.dumps(plan))
    monkeypatch.setattr(pool, '_native_resolve_registry', lambda *args, **kwargs: pytest.fail('resolver called'))
    pool.salvage_pip_plans(old, stage, {sha}, native_inputs=candidate.native_inputs)
    assert pool.reuse_pip_plan(candidate, target, requests, key)
    assert not pool._pip_plan_path(stage, old_key).exists()
    assert json.loads(pool._pip_plan_path(old, old_key).read_bytes()) == plan

    source_row = {**package, 'kind': 'sdist', 'filename': 'fixture-1.0.tar.gz',
                  'url': 'https://files.pythonhosted.org/packages/fixture-1.0.tar.gz'}
    source_plan = {**plan, 'packages': [source_row], 'files': [], 'source_archives': [source_row]}
    with pytest.raises(ValueError, match='runtime differs'):
        pool._pip_plan_artifact_shas(source_plan, native_inputs=candidate.native_inputs, migrate=True)


def test_pip_exploration_drains_independent_jobs_and_recovers_their_graphs(tmp_path, monkeypatch):
    target = pool._target_environment_module().capture_current()
    old = pool.Pool(tmp_path / 'previous')
    old.operation_id = 'c' * 64
    old.native_inputs = 'a' * 64
    group = {'target': target.as_dict(), 'constraints': [], 'no_deps': False, 'required': True,
             'tasks': [], 'steps': []}
    groups = {name: {**group, 'requirements': [name]} for name in ('blocked', 'independent')}
    demands = pool._native_guest_module().NativeGuestRequired
    request = {'header:fixture.h': ['usr/include/fixture.h']}
    calls = []

    def resolve(_, __, requirements, constraints, key, **options):
        calls.append(key)
        if key == 'blocked':
            raise demands(request)
        return [{'kind': 'wheel', 'name': key, 'version': '1', 'requirements': [],
                 'sha256': 'd' * 64, 'filename': key + '-1-py3-none-any.whl',
                 'url': 'https://files.pythonhosted.org/packages/' + key + '-1-py3-none-any.whl'}]

    monkeypatch.setattr(pool, '_native_resolve_registry', resolve)
    with pytest.raises(demands) as caught:
        pool.acquire_pip_groups(old, groups)
    assert caught.value.requirements == request
    assert sorted(calls) == ['blocked', 'independent']
    assert len(list((old.stage / 'metadata/native-observations').glob('*.json'))) == 1

    new = pool.Pool(tmp_path / 'new')
    new.operation_id = old.operation_id
    new.native_inputs = 'e' * 64
    new.checkpoint_sources = (old.stage,)
    assert pool.acquire_pip_group(new, 'independent', groups['independent'], phase='plan')['status'] == 'planned'
    assert sorted(calls) == ['blocked', 'independent']


def test_static_sdist_graph_restart_keeps_verified_resolution_after_apt_change(tmp_path, monkeypatch):
    target = pool._target_environment_module().capture_current()
    before = pool.Pool(tmp_path / 'old')
    after = pool.Pool(tmp_path / 'new')
    before.operation_id = after.operation_id = 'a' * 64
    before.native_inputs, after.native_inputs = 'b' * 64, 'c' * 64
    after.checkpoint_sources = (before.stage,)
    package = {'name': 'demo', 'kind': 'sdist', 'version': '1.0', 'sha256': 'd' * 64,
               'url': 'https://files.pythonhosted.org/packages/demo-1.0.tar.gz',
               'filename': 'demo-1.0.tar.gz', 'requirements': [],
               'provides_extra': [], '_verified_static_sdist': True}
    group = {'target': target.as_dict(), 'requirements': ['demo==1.0'],
             'constraints': [], 'no_deps': False}
    monkeypatch.setattr(pool, '_native_resolve_registry', lambda *args, **kwargs: [package])
    assert pool._explore_pip_selection(before, target, 'demo', group, None) == [package]
    monkeypatch.setattr(pool, '_native_resolve_registry', lambda *args, **kwargs: pytest.fail('resolver called'))
    assert pool._explore_pip_selection(after, target, 'demo', group, None) == [package]
    assert pool._pip_runtime([package], before.native_inputs) != pool._pip_runtime([package], after.native_inputs)


@pytest.mark.parametrize('metadata_changed', [False, True])
def test_apt_change_rechecks_dynamic_metadata_before_resolving_its_graph(tmp_path, monkeypatch, metadata_changed):
    target = pool._target_environment_module().capture_current()
    before = pool.Pool(tmp_path / 'old')
    after = pool.Pool(tmp_path / 'new')
    before.operation_id = after.operation_id = 'a' * 64
    before.native_inputs, after.native_inputs = 'b' * 64, 'c' * 64
    after.checkpoint_sources = (before.stage,)
    package = {'name': 'demo', 'kind': 'sdist', 'version': '1.0', 'sha256': 'd' * 64,
               'url': 'https://files.pythonhosted.org/packages/demo-1.0.tar.gz',
               'filename': 'demo-1.0.tar.gz', 'requirements': [],
               'provides_extra': [], 'build_requirements': [['builder==1']]}
    selected = {'name': 'demo', 'kind': 'wheel', 'version': '1.0', 'sha256': 'e' * 64,
                'url': 'https://files.pythonhosted.org/packages/demo-1.0-py3-none-any.whl',
                'filename': 'demo-1.0-py3-none-any.whl', 'requirements': [], 'provides_extra': []}
    group = {'target': target.as_dict(), 'requirements': ['demo==1.0'],
             'constraints': [], 'no_deps': False}
    solves, probes = [], []

    def solve(candidate, *args, **kwargs):
        solves.append(candidate.stage)
        return [package] if candidate is before else [selected]

    def probe(candidate, locked, *args):
        assert candidate is after
        assert pool._candidate_artifact_identity(locked) == (package['sha256'], package['url'])
        probes.append(locked)
        return {**package, 'requirements': ['new-dependency==2'] if metadata_changed else [],
                'build_requirements': [['builder==2']]}

    monkeypatch.setattr(pool, '_native_resolve_registry', solve)
    monkeypatch.setattr(pool, '_verified_pip_source_metadata', probe)
    assert pool._explore_pip_selection(before, target, 'demo', group, None) == [package]
    current = pool._explore_pip_selection(after, target, 'demo', group, None)
    assert current == ([selected] if metadata_changed else [{**package, 'build_requirements': [['builder==2']]}])
    assert solves == ([before.stage, after.stage] if metadata_changed else [before.stage])
    assert len(probes) == 1
    assert pool._explore_pip_selection(after, target, 'demo', group, None) == current
    assert len(probes) == 1


def test_apt_digest_retains_only_the_activated_private_provider_records():
    scope, unrelated = 'a' * 64, 'b' * 64
    active_key, inactive_key = ('soname:libfixture.so#' + key for key in (scope, unrelated))
    system = {'package': 'build-tools', 'architecture': 'all', 'version': '1', 'sha256': 'c' * 64}
    closure = {'golden_dpkg_status_sha256': 'd' * 64, 'resolved': [system]}
    private = {'package': 'legacy-libraries', 'architecture': 'amd64', 'version': '1',
               'sha256': 'e' * 64, 'private_libraries': {active_key: {}, inactive_key: {}}}
    active = {**closure, 'resolved': [system, private],
              'native_discovery': {'providers': {key: {'placement': 'isolated'}
                                                 for key in private['private_libraries']}}}
    source_scope = 'f' * 64
    assert pool._scoped_metadata_apt_identity(closure, source_scope) == pool._scoped_metadata_apt_identity(active, source_scope)
    assert pool._scoped_metadata_apt_identity(closure, scope) != pool._scoped_metadata_apt_identity(active, scope)
    modified = {**closure, 'resolved': [{**system, 'sha256': '0' * 64}]}
    assert pool._scoped_metadata_apt_identity(closure, source_scope) != pool._scoped_metadata_apt_identity(modified, source_scope)


def test_alternate_source_compilation_reuses_only_an_identical_target_proof(tmp_path, monkeypatch):
    target = pool._target_environment_module().capture_current()
    before = pool.Pool(tmp_path / 'old')
    same = pool.Pool(tmp_path / 'same')
    changed = pool.Pool(tmp_path / 'changed')
    for candidate in (before, same, changed):
        candidate.operation_id = 'a' * 64
        candidate.native_inputs = 'b' * 64
    same.checkpoint_sources = changed.checkpoint_sources = (before.stage,)
    changed.native_inputs = 'c' * 64
    compiled = []
    def compile_source(candidate, target, runtime, record):
        compiled.append(candidate.stage)
        return tmp_path / 'proven.whl', 'd' * 64
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda *args: {})
    monkeypatch.setattr(pool, '_native_source_wheel', compile_source)
    record = {'kind': 'sdist', 'sha256': 'e' * 64}
    for candidate in (before, same, changed):
        pool._prove_pip_source_compilation(candidate, target, record)
    assert compiled == [before.stage, changed.stage]


def test_signed_apt_candidate_reuses_exact_unchanged_transaction(tmp_path):
    import hashlib
    import json

    before = tmp_path / 'first-trial'
    after = pool.Pool(tmp_path / 'next-trial')
    after.operation_id = 'c' * 64
    archive = b'fixture archive'
    sha = hashlib.sha256(archive).hexdigest()
    path = after.objects / sha[:2] / sha
    path.parent.mkdir(parents=True)
    path.write_bytes(archive)
    evidence = {'declared': ['fixture']}
    files = []
    for name, payload in (
        ('metadata/apt-exploration-inputs.json', json.dumps(evidence).encode()),
        ('metadata/apt-closure.json', json.dumps({'resolved': [{'sha256': sha}]}).encode()),
        ('metadata/apt-acquisition.json', json.dumps({}).encode()),
        ('apt/archives/fixture.deb', archive),
    ):
        pool.write_new(before / name, payload)
        files.append({'path': name, 'size': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()})
    uri = 'https://fixture.invalid/fixture.deb'
    pool.write_new(before / 'inventory.json', json.dumps({
        'operation_id': after.operation_id, 'complete': True, 'files': files,
        'provenance': {'apt': {'fixture': [sha]}}, 'url_index': {uri: sha},
    }))
    assert not pool._restore_explored_apt(after, before, {'declared': ['modified']})
    assert pool._restore_explored_apt(after, before, evidence)
    assert (after.stage / 'apt/archives/fixture.deb').read_bytes() == archive
    assert after.by_url == {uri: sha}
    assert after.provenance['apt'] == {'fixture': [sha]}


def test_frozen_git_refs_are_verified_locally(tmp_path, monkeypatch):
    refs = {'refs/tags/v1': 'a' * 40, 'refs/tags/v1^{}': 'b' * 40}

    def show(argv, **kwargs):
        assert argv[-3:] == ['show-ref', '--tags', '-d']
        return ''.join(f'{sha} {name}\n' for name, sha in refs.items())

    monkeypatch.setattr(pool, 'invoke', show)
    monkeypatch.setattr(pool, '_git_fetch', lambda *args, **kwargs: pytest.fail('Git fetch called'))
    assert pool.ensure_version_refs(tmp_path, 'fixture/source', ['c' * 40], retained=refs) == refs
    with pytest.raises(RuntimeError, match='retained Git version refs differ'):
        pool.ensure_version_refs(tmp_path, 'fixture/source', ['c' * 40],
                                 retained={**refs, 'refs/tags/v2': 'd' * 40})


def test_static_checkpoint_is_bound_to_both_certified_conda_targets(tmp_path, monkeypatch):
    import hashlib
    import json

    model = pool._target_environment_module()
    base = model.capture_current()
    def target(version):
        return model.conda_target(full_version=version, base_target=base,
            python_artifact_sha256=hashlib.sha256(version.encode()).hexdigest(),
            source='locked-conda:fixture:fixture')
    older, newer = target('3.8.15'), target('3.8.19')
    item = ('fixture-task', {'env_hash': 'fixture'})
    calls = []
    def analyze(targets):
        def run(task):
            calls.append(tuple(t.python_full_version for t in targets))
            logical, _ = task
            # These are genuine target-specific Pip group identities.
            groups = {pool.pip_group_key(t, ['fixture']): t.as_dict() for t in targets}
            return logical, {'target': targets[0].as_dict(), 'environment_pip_target': targets[1].as_dict()}, groups, set(), set(), set(), [], None
        return run
    def acquire(name, targets, donors=()):
        stage = tmp_path / name
        stage.mkdir()
        worker = SimpleNamespace(stage=stage, operation_id='a'*64, checkpoint_sources=donors)
        result = pool._explore_static_task(worker, item, analyze(targets), targets=targets)
        path, = (stage / 'metadata/static-recipes').glob('*.json')
        return stage, path.name, json.loads(path.read_bytes()), result
    first, key, proof, _ = acquire('first', (newer, newer))
    second, changed, updated, _ = acquire('second', (older, newer), (first,))
    third, changed_base, final, _ = acquire('third', (older, older), (first, second))
    _, same, replayed, _ = acquire('fourth', (older, older), (third,))
    assert len({key, changed, changed_base}) == 3
    assert same == changed_base and replayed == final
    assert calls == [('3.8.19', '3.8.19'), ('3.8.15', '3.8.19'), ('3.8.15', '3.8.15')]
    assert proof['plan']['target']['python_artifact_sha256'] == newer.python_artifact_sha256
    assert updated['plan']['target']['python_artifact_sha256'] == older.python_artifact_sha256
    assert final['plan']['environment_pip_target']['python_artifact_sha256'] == older.python_artifact_sha256
    assert set(proof['groups']) != set(final['groups'])

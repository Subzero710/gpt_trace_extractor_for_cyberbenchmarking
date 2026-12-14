"""Global verified Pip planner, mocked at the external Rust/network boundary."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
from unittest.mock import patch

import pytest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('global_pip_under_test',ROOT/'scripts/superbench_pool.py')
pool=importlib.util.module_from_spec(spec)
spec.loader.exec_module(pool)


def target():
    model=pool._target_environment_module()
    import hashlib
    base=model.TargetEnvironment(
        markers={'implementation_name':'cpython','implementation_version':'3.10.14',
                 'os_name':'posix','platform_machine':'x86_64','platform_release':'test',
                 'platform_system':'Linux','platform_version':'test',
                 'python_full_version':'3.10.14','python_version':'3.10',
                 'platform_python_implementation':'CPython','sys_platform':'linux'},
        tags=('cp310-cp310-manylinux_2_17_x86_64','py3-none-any'), implementation='cpython',abi='cp310',architecture='x86_64',
        source='verified-target-interpreter',interpreter_sha256='f'*64)
    return model.conda_target(full_version='3.10.14',base_target=base,
        python_artifact_sha256=hashlib.sha256(b'python').hexdigest(),source='test')


def record(name,version,requires=()):
    raw=f'{name}=={version}'.encode()
    sha=hashlib.sha256(raw).hexdigest()
    return {'kind':'wheel','name':name,'version':str(version),
            'filename':f'{name}-{version}-py3-none-any.whl',
            'sha256':sha,'url':f'https://files.pythonhosted.org/{name}-{version}-py3-none-any.whl',
            'requirements':list(requires),'provides_extra':[], 'download_size':len(raw)}


def group(env,name):
    return {'target':env.as_dict(), 'requirements':[name+'>=1'],
            'constraints':[], 'no_deps':False, 'required':True,
            'tasks':[name], 'steps':['install']}


@pytest.fixture
def candidate(tmp_path):
    selected=pool.Pool(tmp_path)
    yield selected
    selected._pip_cache_context.cleanup()


@pytest.mark.parametrize('variants', [1, 2])
def test_exploration_discovers_alternatives_without_acquiring_wheels(tmp_path, candidate, variants):
    candidate.operation_id = 'a' * 64
    env=target()
    (tmp_path/'metadata').mkdir()
    initial={'left':group(env,'left'),'right':group(env,'right')}
    events=[]
    mutex=threading.Lock()
    def resolve(_pool,_target,reqs,_constraints,key,*,preferred_versions=None,materialize=True,**kw):
        assert materialize is False, 'planning must never materialize winner wheels'
        with mutex:events.append(('plan',key))
        name=next(iter(reqs)).split('>=')[0]
        version=('1' if name=='left' else '2')
        if preferred_versions and 'common' in preferred_versions:
            version=preferred_versions['common'][0]
        return sorted([record(name,'1',['common>=1']),record('common',version)],key=lambda x:x['name'])
    def materialize(_pool,rows,key,_target,_cache,**kw):
        with mutex:
            assert sum(1 for e in events if e[0]=='plan') >= len(initial)
            events.append(('download',key))
        for row in rows:
            blob=f"{row['name']}=={row['version']}".encode()
            folder=_pool.objects/row['sha256'][:2]
            folder.mkdir(exist_ok=True)
            output=folder/row['sha256']
            with mutex:
                if not output.exists():output.write_bytes(blob)
            _pool.reference(row['sha256'],'python',key,len(blob))
        return rows
    with patch.object(pool,'_pip_worker_controls',return_value=(2,2)), \
         patch.object(pool,'_global_pip_policy',return_value=variants), \
         patch.object(pool,'_native_resolve_registry',side_effect=resolve), \
         patch.object(pool,'_materialize_solution',side_effect=materialize), \
         patch.object(pool,'_resolver_runtime_identity',return_value={'test':'sealed'}):
        pool.acquire_pip_groups(candidate,initial)
    assert not [event for event in events if event[0]=='download']
    assert not list((tmp_path/'metadata').glob('pip-plan-*.json'))
    assert not list(candidate.objects.glob('*/*'))
    catalog = json.loads((tmp_path/'metadata/pip-exploration.json').read_bytes())
    assert any(len(options) > 1 for options in catalog['candidates'].values()) == (variants > 1)


def test_failed_required_planning_publishes_nothing(tmp_path, candidate):
    env=target()
    (tmp_path/'metadata').mkdir()
    groups={'broken':group(env,'broken'),'working':group(env,'working')}
    calls=[]
    def resolve(_pool,_target,reqs,_constraints,key,**kwargs):
        calls.append(key)
        if key=='broken':raise RuntimeError('registry metadata corrupt')
        return [record('working','1')]
    with patch.object(pool,'_pip_worker_controls',return_value=(2,2)), \
         patch.object(pool,'_native_resolve_registry',side_effect=resolve), \
         pytest.raises(RuntimeError, match='registry metadata corrupt'):
        pool.acquire_pip_groups(candidate,groups)
    assert not list((tmp_path/'metadata').glob('pip-plan-*.json'))
    assert not list(candidate.objects.glob('*/*'))


def test_trial_preference_changes_the_real_registry_candidate_order(candidate, monkeypatch):
    env = target()
    active = group(env, 'demo')
    planned = {
        'first': {'status': 'planned', 'packages': [record('demo', '10')]},
        'second': {'status': 'planned', 'packages': [record('demo', '2')]},
        'third': {'status': 'planned', 'packages': [record('demo', '4')]},
    }
    Version = pool._packaging_symbols()[2]

    def release_index(*args, **kwargs):
        return [(Version(version), {'name': 'demo', 'kind': 'wheel', 'version': version,
                                    'item': {'yanked': False}}) for version in ('2', '4', '10')]

    monkeypatch.setattr(pool, '_registry_release_candidates', release_index)
    roots = [pool._parse_registry_requirement('demo>=1')]
    for variant, version in enumerate(('2', '4'), start=1):
        preferences = pool._pip_trial_preferences('first', active, planned, variant)
        assert preferences == {'demo': [version]}
        ranked = pool._candidate_versions(candidate, 'demo', roots, [], env,
                                          preferred_versions=preferences, include_all=True)
        assert ranked[0]['version'] == version


def test_optimizer_combines_independent_choices_and_counts_shared_archives_once():
    def option(*names, children=()):
        return {'status': 'planned', 'packages': [{'sha256': name} for name in names],
                'build_groups': list(children)}

    candidates = {
        'first': [option('shared'), option('expensive')],
        'second': [option('original'), option('new')],
        'third': [option('original'), option('shared')],
        'unused': [option('unrelated')],
    }
    sizes = {'shared': 3, 'expensive': 15, 'original': 8, 'new': 2, 'unrelated': 11}
    artifacts = {sha: {'size': size} for sha, size in sizes.items()}
    roots = ['first', 'second', 'third']
    selected = pool._global_pip_choose(candidates, roots, artifacts, set(), seed=dict.fromkeys(candidates, 0))
    assert selected == {'first': candidates['first'][0], 'second': candidates['second'][1],
                        'third': candidates['third'][1]}
    constrained = pool._global_pip_choose(candidates, roots, artifacts, set(), {'second'}, seed=dict.fromkeys(candidates, 0))
    assert constrained['second'] == candidates['second'][0]
    cyclic = {'first': [option('original'), option('new', children=['build'])],
              'build': [option('shared', children=['first'])]}
    assert pool._global_pip_choose(cyclic, ['first'], artifacts, set(), seed=dict.fromkeys(cyclic, 0)) == {'first': cyclic['first'][0]}


def test_optimizer_only_considers_complete_recipe_proofs():
    def option(sha, *, children=(), status='planned'):
        return {'status': status, 'packages': [{'sha256': sha}] if sha else [], 'build_groups': list(children)}

    candidates = {'left': [option('large'), option('shared', children=['backend'])],
                  'right': [option('medium'), option('shared')],
                  'backend': [option(None, status='optional-failed'), option('small'),
                              option('small', children=['left'])],
                  'unreachable': [option('medium'), option('large')]}
    catalog = {'candidates': candidates}
    roots = ['left', 'right']
    assignments = list(pool.pip_exploration_assignments(catalog, roots, set()))
    assert assignments == [{'left': 0, 'right': 0}, {'left': 0, 'right': 1},
                           {'left': 1, 'backend': 1, 'right': 0}, {'left': 1, 'backend': 1, 'right': 1}]
    assert list(pool.pip_exploration_assignments(catalog, roots, {'right'})) == assignments[::2]
    artifacts = {sha: {'size': size} for sha, size in [('large', 12), ('medium', 8), ('shared', 4), ('small', 1)]}
    certified = {pool.pip_assignment_identity(row) for row in assignments[:2]}
    selected = pool._global_pip_choose(
        candidates, roots, artifacts, set(), seed=dict.fromkeys(candidates, 0),
        admissible=lambda indexes: pool.pip_assignment_identity({key: indexes[key] for key in roots}) in certified)
    assert selected == {'left': candidates['left'][0], 'right': candidates['right'][1]}


def test_scoped_recipe_proofs_scale_with_independent_closures():
    roots = [str(index) for index in range(343)]
    artifacts = {}
    candidates = {}
    for key in roots:
        candidates[key] = []
        for index in range(2):
            sha = f'{key}-{index}'
            artifacts[sha] = {'size': 2 - index}
            candidates[key].append({'status': 'planned', 'build_groups': [],
                                    'packages': [{'filename': key + '.whl', 'sha256': sha}]})
    task_roots = {task: [task] for task in roots}
    proofs = pool.pip_recipe_options(candidates, task_roots, set())
    assert sum(map(len, proofs.values())) == 2 * len(roots)
    catalog = {'candidates': candidates, 'artifacts': artifacts}
    seed = pool.certified_pip_seed(catalog, roots, candidates, task_roots, set(), proofs)
    selected, receipts = pool.choose_certified_pip_assignment(
        catalog, roots, candidates, task_roots, set(), proofs, seed=seed, available=set(), fixed_objects=set())
    assert selected == dict.fromkeys(roots, 1)
    assert all(proofs[task][scope] == {task + '.whl': task + '-1'} for task, scope in receipts.items())


def test_build_graph_cycle_refused_before_materialization():
    with pytest.raises(RuntimeError,match='cyclic'):
        pool._global_pip_levels({'a':{},'b':{}},{'a':{'b'},'b':{'a'}})


def test_source_build_closures_become_required_and_preserve_target():
    env=target()
    main=group(env,'main')
    row=record('main','1')
    row.update(kind='sdist',filename='main-1.tar.gz',
               build_requirements=[['build-backend>=1','wheel>=1'],['wheel>=1']])
    with patch.object(pool,'_resolver_runtime_identity',return_value={'test':'sealed'}):
        children=pool._global_pip_child_groups('main',main,{'status':'planned','packages':[row]})
    assert len(children)==2
    assert all(info['required'] and info['target']==env.as_dict() for info in children.values())
    assert all(info['constraints']==[] for info in children.values())


def test_incompatible_literal_pin_has_empty_domain_without_pypi(candidate):
    env=target()
    reqs=[pool._parse_registry_requirement('botocore==1.25.7'),
          pool._parse_registry_requirement('botocore>=1.36.10,<1.37.0')]
    with patch.object(pool,'_registry_release_candidates',side_effect=AssertionError('unexpected full PyPI index')), \
         patch.object(pool,'_registry_exact_release_candidate',side_effect=AssertionError('unexpected exact PyPI query')):
        assert pool._candidate_versions(candidate,'botocore',reqs,[],env)==[]


def test_recursive_build_dependency_discovered_without_wheel_acquisition(tmp_path, candidate):
    env=target()
    (tmp_path/'metadata').mkdir()
    groups={'root':group(env,'root')}
    events=[]
    lock=threading.Lock()
    build_rows=['builder>=1']
    with patch.object(pool,'_resolver_runtime_identity',return_value={'test':'sealed'}):
        child_key=pool.pip_group_key(env,build_rows)
        def solve(_pool,_target,reqs,_constraints,key,*,materialize,**kwargs):
            assert materialize is False
            with lock:events.append(('plan',key))
            if key=='root':
                row=record('root','1')
                row['kind']='sdist'
                row['filename']='root-1.tar.gz'
                row['build_requirements']=[build_rows]
                return [row]
            assert key==child_key
            return [record('builder','1')]
        def materialize(_pool,rows,key,_target,_cache,**kwargs):
            with lock:events.append(('materialize',key))
            for row in rows:
                body=f"{row['name']}=={row['version']}".encode()
                path=_pool.objects/row['sha256'][:2]/row['sha256']
                path.parent.mkdir(exist_ok=True)
                if not path.exists():path.write_bytes(body)
                _pool.reference(row['sha256'],'python',key,len(body))
            return rows
        with patch.object(pool,'_pip_worker_controls',return_value=(2,2)), \
             patch.object(pool,'_native_resolve_registry',side_effect=solve), \
             patch.object(pool,'_materialize_solution',side_effect=materialize):
            pool.acquire_pip_groups(candidate,groups)
    assert ('plan',child_key) in events
    assert ('materialize',child_key) not in events
    assert not list((tmp_path/'metadata').glob('pip-plan-*.json'))
    assert set(candidate._metadata_only_pip) == {'root', child_key}


def test_phase_budget_rejects_before_any_materialization(tmp_path, candidate):
    env = target()
    groups = {'left': group(env, 'left'), 'right': group(env, 'right')}
    planned = {key: {'status': 'planned', 'packages': [record('shared', '1'), record(key, '1')]}
               for key in groups}
    candidate.operation_id = 'a' * 64
    observed = []
    def reject(remaining):
        observed.append(remaining)
        raise RuntimeError('budget exhausted')
    candidate.download_budget = reject
    checkpoint = pool._pip_plan_checkpoint(candidate, groups)
    with pytest.raises(RuntimeError, match='budget exhausted'):
        pool._publish_pip_materialization_plan(candidate, groups, planned, groups, {}, checkpoint)
    report = json.loads(checkpoint.with_name(checkpoint.stem + '-volume.json').read_text())
    assert report['unique_archives'] == 3
    assert observed == [sum(len(f'{name}==1'.encode()) for name in ('shared', 'left', 'right'))]
    assert report['remaining_bytes'] == observed[0]
    assert checkpoint.is_file()
    assert not list(candidate.objects.glob('*/*'))


def test_selected_checkpoint_and_partial_download_reused(tmp_path):
    env = target()
    initial = {'demo': group(env, 'demo')}
    selected = {'demo': {'status': 'planned', 'packages': [record('demo', '1')]}}
    old = pool.Pool(tmp_path / 'old')
    new = pool.Pool(tmp_path / 'new')
    try:
        old.operation_id = new.operation_id = 'b' * 64
        new.resume_from = old.stage
        checkpoint = pool._pip_plan_checkpoint(old, initial)
        pool._publish_pip_materialization_plan(old, initial, selected, initial, {}, checkpoint)
        artifact = selected['demo']['packages'][0]
        raw_name = hashlib.sha256(artifact['url'].encode()).hexdigest()
        (old.stage / 'downloads').mkdir()
        (old.stage / 'downloads' / raw_name).write_bytes(b'demo')
        with patch.object(pool, '_resolver_runtime_identity', return_value={'test': 'sealed'}):
            restored, groups, edges = pool._read_global_pip_checkpoint(new, initial,
                                pool._pip_plan_checkpoint(new, initial))
        assert restored == selected
        report = pool._publish_pip_materialization_plan(new, initial, restored, groups, edges,
                                 pool._pip_plan_checkpoint(new, initial))
        assert report['retained_bytes'] == 4
        assert report['remaining_bytes'] == artifact['download_size'] - 4
        assert (new.stage / 'downloads' / raw_name).read_bytes() == b'demo'
        assert (old.stage / 'downloads' / raw_name).read_bytes() == b'demo'
    finally:
        old._pip_cache_context.cleanup()
        new._pip_cache_context.cleanup()


def test_missing_pypi_size_refuses_materialization(tmp_path, candidate):
    env = target()
    initial = {'demo': group(env, 'demo')}
    row = record('demo', '1')
    del row['download_size']
    selected = {'demo': {'status': 'planned', 'packages': [row]}}
    with pytest.raises(RuntimeError, match='size unavailable'):
        pool._publish_pip_materialization_plan(candidate, initial, selected, initial, {},
                                              pool._pip_plan_checkpoint(candidate, initial))


def test_exploration_certifies_a_mixed_seed_when_both_original_starts_are_invalid():
    first, second = 'first', 'second'
    def option(sha):
        return {'status': 'planned', 'build_groups': [],
                'packages': [{'filename': 'shared.whl', 'sha256': sha}]}
    candidates = {first: [option('a'), option('b')], second: [option('b'), option('a')]}
    catalog = {'candidates': candidates, 'artifacts': {'a': {'size': 1}, 'b': {'size': 2}}}
    roots = list(candidates)
    task_roots = {'joint': roots}
    proofs = pool.pip_recipe_options(candidates, task_roots, set())
    assert len(proofs['joint']) == 2
    seed = pool.certified_pip_seed(catalog, roots, candidates, task_roots, set(), proofs)
    assert seed == {first: 0, second: 1}
    selected, receipts = pool.choose_certified_pip_assignment(
        catalog, roots, candidates, task_roots, set(), proofs, seed=seed, available=set(), fixed_objects=set())
    assert selected == seed
    assert proofs['joint'][receipts['joint']] == {'shared.whl': 'a'}
    with pytest.raises(ValueError, match='seed is not admissible'):
        pool.choose_certified_pip_assignment(catalog, roots, candidates, task_roots, set(), proofs,
                                            seed=dict.fromkeys(roots, 0), available=set(), fixed_objects=set())


def test_exploration_rejects_locally_proved_but_globally_inconsistent_choices():
    def option(sha):
        return {'status': 'planned', 'build_groups': [], 'packages': [{'filename': 'shared.whl', 'sha256': sha}]}
    candidates = {'shared': [option('a'), option('b')]}
    roots = list(candidates)
    task_roots = {'left': roots, 'right': roots}
    proofs = {'left': [pool.pip_assignment_identity({'shared.whl': 'a'})],
              'right': [pool.pip_assignment_identity({'shared.whl': 'b'})]}
    with pytest.raises(RuntimeError, match='no globally consistent'):
        pool.certified_pip_seed({'candidates': candidates}, roots, candidates, task_roots, set(), proofs)


def test_seed_includes_build_dependencies_of_metadata_only_roots():
    def option(children=(), status='planned'):
        return {'status': status, 'build_groups': list(children), 'packages': []}
    candidates = {'root': [option(['backend'])],
                  'backend': [option(status='optional-failed'), option(), option(['root'])],
                  'recipe': [option()]}
    roots = ['root', 'recipe']
    task_roots = {'task': ['recipe']}
    proofs = pool.pip_recipe_options(candidates, task_roots, set())
    catalog = {'candidates': candidates, 'artifacts': {}}
    seed = pool.certified_pip_seed(catalog, roots, candidates, task_roots, set(), proofs)
    assert seed == {'root': 0, 'backend': 1, 'recipe': 0}
    selected, _ = pool.choose_certified_pip_assignment(catalog, roots, candidates, task_roots, set(), proofs, seed=seed, available=set(), fixed_objects=set())
    assert selected == seed
    with pytest.raises(RuntimeError, match='no certified Pip assignment'):
        pool.certified_pip_seed(catalog, roots, candidates, task_roots, {'backend'}, proofs)


def test_seed_constraint_join_matches_exhaustive_feasibility_on_small_graphs():
    from itertools import product
    from random import Random

    random = Random(213)
    for _ in range(160):
        keys = ['a', 'b', 'c', 'd']
        candidates = {key: [{'status': 'planned', 'build_groups': [],
                            'packages': [{'filename': 'shared.whl', 'sha256': str(index ^ random.randrange(2))}]}
                           for index in range(2)] for key in keys}
        task_roots = {str(number): sorted(random.sample(keys, random.randint(1, len(keys))))
                      for number in range(4)}
        frozen = {key for key in keys if random.randrange(5) == 0}
        proofs = {}
        for task, roots in task_roots.items():
            options = []
            for row in pool.pip_exploration_assignments({'candidates': candidates}, roots, frozen):
                files = pool._pip_recipe_wheelhouse(candidates, roots, row)
                if files is not None and random.randrange(3):
                    options.append(pool.pip_assignment_identity(files))
            proofs[task] = options
        expected = []
        for values in product(*[(0,) if key in frozen else (0, 1) for key in keys]):
            indexes = dict(zip(keys, values))
            if all(pool._pip_recipe_proof(candidates, roots, indexes) in proofs[task]
                   for task, roots in task_roots.items()):
                expected.append(indexes)
        if expected:
            assert pool.certified_pip_seed({'candidates': candidates}, keys, candidates, task_roots, frozen, proofs) in expected
        else:
            with pytest.raises(RuntimeError, match='no certified Pip assignment|no globally consistent'):
                pool.certified_pip_seed({'candidates': candidates}, keys, candidates, task_roots, frozen, proofs)


def test_projection_of_baseline_removes_unused_exploration_objects_without_revalidating(monkeypatch):
    env = target()
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: {'test': 'sealed'})
    spec = group(env, 'demo')
    key = pool.pip_group_key(env, spec['requirements'], spec['constraints'], False)
    first, second = record('demo', '1'), record('demo', '2')
    choices = [{'status': 'planned', 'packages': [row], 'build_groups': []} for row in (first, second)]
    artifacts = {row['sha256']: {'size': row['download_size'], 'urls': [row['url']]} for row in (first, second)}
    runtime = pool._resolver_runtime_identity()
    catalog = {'groups': {key: spec}, 'candidates': {key: choices}, 'artifacts': artifacts,
               'native_inputs': None, 'resolver_runtime': runtime}
    objects = {sha: {'path': f'objects/sha256/{sha[:2]}/{sha}', 'sha256': sha, 'size': row['size']}
               for sha, row in artifacts.items()}
    plan = pool._pip_plan_data(env, spec['requirements'], [first], constraints=[], no_deps=False,
                               build_plans={}, preferred_versions=None, native_inputs=None)
    raw = json.dumps(plan, indent=2).encode()
    path = pool._pip_plan_path(Path('.'), key).as_posix()
    receipt = {'path': path, 'sha256': hashlib.sha256(raw).hexdigest(), 'size': len(raw)}
    inventory = {'objects': objects, 'files': [*objects.values(), receipt],
                 'url_index': {row['url']: row['sha256'] for row in (first, second)},
                 'provenance': {'python': {key: [first['sha256']]},
                                'python-exploration': {'verified-cas': list(objects)}}}
    plans = {key: raw}
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: {'test': 'different broker'})
    pool.verify_pip_projection_inputs(inventory, catalog, plans, set(), expected_runtime=runtime)
    monkeypatch.setattr(pool, '_validate_pip_plan_graph', lambda *a, **k: pytest.fail('late logical validation'))
    projected, generated = pool.project_pip_inventory(inventory, catalog, plans, {key: 0}, set())
    assert projected['objects'] == {first['sha256']: objects[first['sha256']]}
    assert receipt in projected['files']
    assert generated == {}
    assert 'python-exploration' in inventory['provenance']
    assert second['sha256'] in inventory['objects']


def test_projection_preserves_producer_runtime_for_new_source_and_build_plans(candidate, monkeypatch):
    env = target()
    runtime = pool._resolver_runtime_identity()
    parent = group(env, 'demo')
    key = pool.pip_group_key(env, parent['requirements'])
    baseline = record('demo', '1')
    source = record('demo', '2')
    source.update(kind='sdist', filename='demo-2.tar.gz',
                  url='https://files.pythonhosted.org/demo-2.tar.gz', build_requirements=[['builder>=1']])
    alternate = {'status': 'planned', 'packages': [source]}
    children = pool._global_pip_child_groups(key, parent, alternate)
    child, = children
    builder = record('builder', '1')
    groups = {key: parent, **children}
    choices = {key: [{'status': 'planned', 'packages': [baseline], 'build_groups': []},
                     {**alternate, 'build_groups': [child]}],
               child: [{'status': 'planned', 'packages': [builder], 'build_groups': []}]}
    candidate.operation_id = hashlib.sha256(b'operation').hexdigest()
    candidate.native_inputs = hashlib.sha256(b'native inputs').hexdigest()
    (candidate.stage/'metadata').mkdir()
    pool._write_pip_exploration(candidate, [key], groups, choices, [key])
    catalog = json.loads((candidate.stage/'metadata/pip-exploration.json').read_bytes())
    assert catalog['resolver_runtime'] == runtime
    inventory = {'operation_id': candidate.operation_id, 'task_plan': {}, 'files': [],
                 'objects': {}, 'url_index': {}, 'provenance': {}}
    assert pool.pip_exploration_roots(inventory, catalog, {}) == ([key], set())
    broker_runtime = {**runtime, 'packaging': '0.0'}
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: broker_runtime)
    assert pool.pip_group_key(env, parent['requirements']) != key
    with pytest.raises(RuntimeError, match='resolver runtime differs'):
        pool.verify_pip_projection_inputs(inventory, catalog, {}, set(), expected_runtime=broker_runtime)
    invalid = {**catalog, 'groups': {**groups, key: {**parent, 'constraints': ['demo<2']}}}
    with pytest.raises(RuntimeError, match='closure key differs'):
        pool.verify_pip_projection_inputs(inventory, invalid, {}, set(), expected_runtime=runtime)
    pool.verify_pip_projection_inputs(inventory, catalog, {}, set(), expected_runtime=runtime)
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: pytest.fail('consumer runtime used'))
    monkeypatch.setattr(pool, '_validate_pip_plan_graph', lambda *args, **kwargs: pytest.fail('late logical validation'))
    projected, generated = pool.project_pip_inventory(inventory, catalog, {}, {key: 1, child: 0}, set())
    parent_plan = generated[pool._pip_plan_path(Path('.'), key).as_posix()]
    child_plan = generated[pool._pip_plan_path(Path('.'), child).as_posix()]
    assert parent_plan['resolver_policy']['runtime'] == {
        **runtime, 'target_metadata_os_sha256': candidate.native_inputs}
    assert child_plan['resolver_policy']['runtime'] == runtime
    assert parent_plan['build_plans'] == {child: hashlib.sha256(pool._planned_json(child_plan)).hexdigest()}
    assert set(projected['objects']) == {source['sha256'], builder['sha256']}
    monkeypatch.undo()
    assert pool._plan_group_key(parent_plan) == key
    assert pool._plan_group_key(child_plan) == child
    assert pool._pip_plan_artifact_shas(parent_plan, native_inputs=candidate.native_inputs) == [source['sha256']]


def test_recipe_identity_ignores_planner_only_changes_but_binds_visible_inputs():
    builder_spec = importlib.util.spec_from_file_location('recipe_identity_under_test', ROOT / 'scripts/build_local_templates.py')
    builder = importlib.util.module_from_spec(builder_spec)
    builder_spec.loader.exec_module(builder)
    sha = hashlib.sha256(b'fixture').hexdigest()
    task = {'repo': 'fixture/repo', 'base_commit': 'a' * 40, 'env_hash': 'env', 'vcs': [],
            'pip_steps': ['before']}
    inventory = {'provenance': {}, 'objects': {}, 'url_index': {}, 'files': [],
                 'task_plan': {'task': task}, 'environment_plan': {}, 'git_plan': {},
                 'conda_transactions': {}, 'conda_lock_sha256': sha}
    closure = {'requested': [], 'resolved': [], 'golden_dpkg_status_sha256': sha,
               'golden_package_inventory_sha256': sha}
    before = builder.effective_pool_inputs(inventory, closure, {})
    task['pip_steps'] = ['after']
    after = builder.effective_pool_inputs(inventory, closure, {})
    assert after['nonapt_inputs_sha256'] != before['nonapt_inputs_sha256']
    assert after['recipe_inputs_sha256'] == before['recipe_inputs_sha256']
    assert after['pool_inputs_sha256'] == before['pool_inputs_sha256']
    task['vcs'] = ['git+https://github.com/fixture/extra.git@' + 'b' * 40]
    assert builder.effective_pool_inputs(inventory, closure, {})['recipe_inputs_sha256'] != after['recipe_inputs_sha256']


@pytest.mark.parametrize('available,fixed,expected', [
    ({'large'}, set(), 'large'),
    ({'large', 'small'}, set(), 'small'),
    (set(), {'large'}, 'large'),
    ({'large', 'small'}, {'large'}, 'large'),
])
def test_pip_cost_uses_current_cas_and_marginal_selected_bytes(available, fixed, expected):
    choices = [{'status': 'planned', 'build_groups': [],
                'packages': [{'sha256': sha, 'filename': sha + '.whl'}]}
               for sha in ('large', 'small')]
    candidates = {'root': choices}
    roots = list(candidates)
    task_roots = {'task': roots}
    catalog = {'candidates': candidates, 'artifacts': {'large': {'size': 10}, 'small': {'size': 1}}}
    certified = pool.pip_recipe_options(candidates, task_roots, set())
    seed = pool.certified_pip_seed(catalog, roots, candidates, task_roots, set(), certified)
    selected, receipts = pool.choose_certified_pip_assignment(
        catalog, roots, candidates, task_roots, set(), certified, seed=seed,
        available=available, fixed_objects=fixed)
    assert candidates['root'][selected['root']]['packages'][0]['sha256'] == expected
    assert certified['task'][receipts['task']] == {expected + '.whl': expected}


def test_fixed_pip_objects_are_derived_from_the_projected_provenance():
    inventory = {'provenance': {'python': {'changing': ['old'], 'frozen': ['keep'], 'external': ['shared']},
                                'python-source': {'changing': ['source']},
                                'python-exploration': {'verified-cas': ['only-explored']},
                                'conda': {'locked': ['system']}}}
    catalog = {'groups': {'changing': {}, 'frozen': {}}}
    assert pool.pip_fixed_objects(inventory, catalog, {'frozen'}) == {'keep', 'shared', 'system'}


@pytest.mark.parametrize('fatal', [None, RuntimeError('CAS digest mismatch'), TimeoutError('compiler timeout')])
def test_alternative_source_rejection_prunes_all_consumers_and_orphan_build_groups(fatal):
    env = target()
    # The same immutable source can be valid on a different locked target.
    other = {**env.as_dict(), 'source': 'another verified target'}
    assert pool._target_fingerprint(other) != pool._target_fingerprint(env)
    source = {**record('extension', '1'), 'kind': 'sdist', 'filename': 'extension-1.tar.gz'}
    wheel = record('extension', '2')
    baseline_choice = {'status': 'planned', 'packages': [wheel]}
    baseline = dict.fromkeys(('first', 'second', 'other', 'parent'), baseline_choice)
    groups = {key: {'target': env.as_dict()} for key in (*baseline, 'child', 'orphan')}
    groups['other'] = {'target': other}
    def choice(rows, children=()):
        return {'status': 'planned', 'packages': rows, 'build_groups': list(children)}
    candidates = {key: [choice([wheel])] for key in baseline}
    candidates['first'].append(choice([source], ['orphan']))
    candidates['second'].append(choice([source]))
    candidates['other'].append(choice([source]))
    candidates['parent'].append(choice([record('extension', '3')], ['child']))
    candidates['child'] = [choice([source])]
    candidates['orphan'] = [choice([record('backend', '1')])]
    diagnostic = "src/fixture.c:1:2: error: 'struct fixture' has no member named 'missing'"
    def batch(inputs, **kwargs):
        if fatal is not None:
            raise fatal
        assert kwargs['phase'] == 'compile'
        # Single flight for the same source and target; a different target is
        # exercised independently.
        assert set(inputs) == {'child', 'other'}
        return {'child': {source['sha256']: diagnostic}, 'other': {}}
    if fatal is not None:
        with pytest.raises(type(fatal), match=str(fatal)):
            pool._compile_alternate_pip_sources(groups, baseline, candidates, batch)
        assert set(candidates) == set(groups)
        assert len(candidates['first']) == 2
        return
    pool._compile_alternate_pip_sources(groups, baseline, candidates, batch)
    assert set(candidates) == set(groups) == set(baseline)
    assert all(candidates[key] == [choice([wheel])] for key in ('first', 'second', 'parent'))
    assert candidates['other'] == [choice([wheel]), choice([source])]


@pytest.mark.parametrize('diagnostic', [
    "src/fixture.c:1:2: error: 'struct fixture' has no member named 'missing'",
    "src/fixture.h:11:15: error: cannot use keyword ‘false’ as enumeration constant",
])
def test_source_compilation_rejection_is_bound_to_exact_inputs(candidate, monkeypatch, diagnostic):
    env = target()
    candidate.operation_id = 'a' * 64
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: {'fixture': 'sealed'})
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda _: {})
    row = {**record('extension', '1'), 'kind': 'sdist'}
    rejected = pool._native_guest_module().NativeSourceCompilationRejected
    def reject(*args):
        raise rejected(diagnostic, 'fixture build failed',
                       context=pool._native_source_build_context(env, row))
    monkeypatch.setattr(pool, '_native_source_wheel', reject)
    assert pool._prove_pip_source_compilation(candidate, env, row) == diagnostic
    def forbid(*args):
        pytest.fail('repeated a completed source compilation proof')
    monkeypatch.setattr(pool, '_native_source_wheel', forbid)
    assert pool._prove_pip_source_compilation(candidate, env, row) == diagnostic
    def fail(*args):
        raise TimeoutError('fixture compiler timed out')
    monkeypatch.setattr(pool, '_native_source_wheel', fail)
    with pytest.raises(TimeoutError, match='timed out'):
        pool._prove_pip_source_compilation(candidate, env, {**row, 'version': '2'})
    assert len(list((candidate.stage/'metadata/source-compilations').glob('*.json'))) == 1
    monkeypatch.setattr(pool, '_native_source_wheel', lambda *args: (None, 'b'*64))
    assert pool._prove_pip_source_compilation(candidate, env, {**row, 'version': '2'}) is None
    assert len(list((candidate.stage/'metadata/source-compilations').glob('*.json'))) == 2


@pytest.mark.parametrize('message', [
    "‘struct example’ has no member named ‘absent’",
    "no member named 'absent' in 'struct example'",
    "cannot use keyword ‘false’ as enumeration constant",
    "expected identifier before 'false'",
    "expected ‘;’, identifier or ‘(’ before ‘bool’",
    "expected expression before ‘;’ token",
    "expected identifier",
    "conflicting types for ‘fixture’; have ‘double(int)’",
    "incompatible types when returning type ‘struct example’ but ‘int’ was expected",
    "too few arguments to function ‘fixture’",
    "‘fixture’ undeclared (first use in this function)",
    "implicit declaration of function ‘Py_SET_REFCNT’; did you mean ‘Py_REFCNT’? [-Wimplicit-function-declaration]",
    "implicit declaration of function 'fixture' [-Werror=implicit-function-declaration]",
])
def test_source_compilation_language_diagnostics(message):
    assert pool._source_compilation_error('  src/fixture.h:11:15: error: ' + message)


@pytest.mark.parametrize('diagnostic', [
    'src/fixture.c:1:2: fatal error: missing.h: No such file or directory',
    'src/fixture.c:1:2: error: unable to open output file: No space left on device',
    'src/fixture.c:1:2: error: writing to /tmp/fixture: Input/output error',
    'src/fixture.c:1:2: error: expected response before timeout',
    'src/fixture.c:1:2: warning: expected identifier',
    'gcc: internal compiler error: Killed (program cc1)',
    'error: command "/usr/bin/gcc" failed with exit code 1',
    'TimeoutError: compiler exceeded deadline',
])
def test_nonlanguage_failures_are_not_source_rejections(diagnostic):
    assert not pool._source_compilation_error(diagnostic)


@pytest.mark.parametrize('context_matches,diagnostics_match', [(False, True), (True, False), (True, True)])
def test_alternative_native_failure_requires_actual_source_and_signed_absence(candidate, monkeypatch, context_matches, diagnostics_match):
    env = target()
    candidate.operation_id = 'a' * 64
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: {'fixture': 'sealed'})
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda _: {})
    row = {**record('extension', '1'), 'kind': 'sdist'}
    other = {**row, 'version': '2'}
    paths = ['usr/include/fixture.h']
    key = 'header:fixture.h@' + hashlib.sha256(json.dumps(paths, separators=(',', ':')).encode()).hexdigest()
    requirements = {key: paths}
    diagnostic = 'src/fixture.c:1:2: fatal error: fixture.h: No such file or directory'
    transport = pool._native_guest_module()
    calls = []
    def fail(*args):
        calls.append(args[-1])
        raise transport.NativeGuestRequired(requirements, detail='compiler failed',
            context=pool._native_source_build_context(env, row if context_matches else other),
            header_failures=[diagnostic] if diagnostics_match else [])
    monkeypatch.setattr(pool, '_native_source_wheel', fail)
    with pytest.raises(transport.NativeGuestRequired) as first:
        pool._prove_pip_source_compilation(candidate, env, row)
    eligible = context_matches and diagnostics_match
    assert first.value.optional == (frozenset(requirements) if eligible else frozenset())
    assert len(list((candidate.stage/'metadata/source-compilations').glob('*.json'))) == int(eligible)
    candidate.native_unavailable = requirements
    if not eligible:
        with pytest.raises(transport.NativeGuestRequired) as second:
            pool._prove_pip_source_compilation(candidate, env, row)
        assert not second.value.optional
        assert not list((candidate.stage/'metadata/source-compilations').glob('*.json'))
        return
    assert pool._prove_pip_source_compilation(candidate, env, row) == diagnostic
    assert pool._prove_pip_source_compilation(candidate, env, row) == diagnostic
    assert len(calls) == 1
    assert len(list((candidate.stage/'metadata/source-compilations').glob('*.json'))) == 1
    candidate.native_unavailable = {**requirements, 'header:unrelated.h': ['usr/include/unrelated.h']}
    assert pool._prove_pip_source_compilation(candidate, env, row) == diagnostic
    assert len(calls) == 1
    candidate.native_unavailable = {}
    with pytest.raises(transport.NativeGuestRequired) as repeated:
        pool._prove_pip_source_compilation(candidate, env, row)
    assert repeated.value.optional == frozenset(requirements)
    assert len(calls) == 1
    # A different installed native context cannot inherit the prior failure.
    candidate.native_inputs = 'c' * 64
    with pytest.raises(transport.NativeGuestRequired):
        pool._prove_pip_source_compilation(candidate, env, row)
    assert len(calls) == 2



def test_mandatory_native_observation_overrides_exploratory_lookup(candidate):
    transport = pool._native_guest_module()
    requirements = {'header:fixture.h': ['usr/include/fixture.h']}
    aggregate, mandatory = {}, set()
    pool._persist_native_observation(candidate, 'alternative',
        transport.NativeGuestRequired(requirements, optional=requirements), aggregate, mandatory)
    assert aggregate.keys() - mandatory == requirements.keys()
    pool._persist_native_observation(candidate, 'required',
        transport.NativeGuestRequired(requirements), aggregate, mandatory)
    assert aggregate.keys() - mandatory == set()
    pool._persist_native_observation(candidate, 'alternative-again',
        transport.NativeGuestRequired(requirements, optional=requirements), aggregate, mandatory)
    assert aggregate.keys() - mandatory == set()


@pytest.mark.parametrize('versions,requires,needed', [
    (['3.11', '3.12'], None, True),
    (['3.11', '3.9'], None, False),
    (['3.10', '3.11'], None, False),
    (['3.8'], None, False),
    ([], None, False),
    (['3'], None, False),
    (['3.11'], '>=3.8', False),
    (['2.7', '3.11'], None, True),
])
def test_source_classifier_gap_is_only_a_probe_trigger(versions, requires, needed):
    classifiers = ['Programming Language :: Python :: ' + version for version in versions]
    assert pool._source_python_classifier_gap(classifiers, requires, target()) is needed


def test_source_compilation_cannot_reject_another_build_dependency(candidate, monkeypatch):
    env = target()
    candidate.operation_id = 'a' * 64
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: {'fixture': 'sealed'})
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda _: {})
    row = {**record('extension', '1'), 'kind': 'sdist'}
    dependency = {**record('dependency', '1'), 'kind': 'sdist'}
    context = pool._native_source_build_context(env, dependency)
    rejected = pool._native_guest_module().NativeSourceCompilationRejected
    def reject(*args):
        raise rejected("src/fixture.c:1:2: error: implicit declaration of function 'absent'",
                       'nested build failed', context=context)
    monkeypatch.setattr(pool, '_native_source_wheel', reject)
    with pytest.raises(rejected, match='nested build failed'):
        pool._require_source_compilation(candidate, env, row)
    assert not list((candidate.stage / 'metadata/source-compilations').glob('*.json'))


def _source_support_fixture(candidate, *, requires=None, classifiers=(), broken=False):
    import io
    import tarfile
    import textwrap
    name = 'fixture-native'
    version = '1.0'
    filename = name + '-' + version + '.tar.gz'
    info = 'fixture_native-' + version + '.dist-info'
    metadata = ('Metadata-Version: 2.2\nName: ' + name + '\nVersion: ' + version + '\n'
                + ''.join('Classifier: Programming Language :: Python :: ' + value + '\n' for value in classifiers)
                + ('Requires-Python: ' + requires + '\n' if requires is not None else '') + '\n')
    wheel = 'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n'
    source = ('int fixture(void) { return fixture_missing_api(); }\n' if broken else
              'int fixture(void) { return 1; }\n')
    backend = textwrap.dedent(f'''\
        from pathlib import Path
        import subprocess
        import zipfile

        def get_requires_for_build_wheel(config_settings=None):
            return []

        def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
            root = Path(metadata_directory) / {info!r}
            root.mkdir()
            (root / 'METADATA').write_text({metadata!r})
            (root / 'WHEEL').write_text({wheel!r})
            return root.name

        def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
            subprocess.run(['gcc', '-Werror=implicit-function-declaration',
                            '-fsyntax-only', 'fixture.c'], check=True)
            filename = 'fixture_native-{version}-py3-none-any.whl'
            with zipfile.ZipFile(Path(wheel_directory) / filename, 'w') as archive:
                archive.writestr({(info + '/METADATA')!r}, {metadata!r})
                archive.writestr({(info + '/WHEEL')!r}, {wheel!r})
                archive.writestr({(info + '/RECORD')!r}, '')
            return filename
        ''')
    files = {'PKG-INFO': metadata, 'pyproject.toml': '[build-system]\nrequires=[]\nbuild-backend="fixture_backend"\nbackend-path=["."]\n',
             'fixture_backend.py': backend, 'fixture.c': source}
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode='w:gz') as archive:
        for path, content in files.items():
            raw = content.encode()
            item = tarfile.TarInfo(name + '-' + version + '/' + path)
            item.size = len(raw)
            archive.addfile(item, io.BytesIO(raw))
    raw = data.getvalue()
    sha = hashlib.sha256(raw).hexdigest()
    obj = candidate.objects / sha[:2] / sha
    obj.parent.mkdir(exist_ok=True)
    obj.write_bytes(raw)
    return {'kind': 'sdist', 'name': name, 'version': version, 'filename': filename,
            'item': {'url': 'https://files.pythonhosted.org/' + filename, 'digests': {'sha256': sha}}}


@pytest.mark.parametrize('gap,broken', [(True, True), (True, False), (False, True)])
def test_target_source_compatibility_probe_executes_real_pip_only_when_justified(candidate, monkeypatch, gap, broken):
    import os
    import sys
    import shutil
    if shutil.which('gcc') is None:
        pytest.skip('real compiler required for source compatibility integration')
    env = pool._target_environment_module().capture_current()
    major, minor = map(int, env.python_version.split('.'))
    classifiers = [f'{major}.{minor + 1}'] if gap else [env.python_version]
    source = _source_support_fixture(candidate, classifiers=classifiers, broken=broken)
    candidate.operation_id = 'a' * 64
    root = candidate.stage / 'native-fixture'
    root.mkdir()
    runtime = {'root': root, 'env': {
        'PATH': os.environ['PATH'], 'HOME': str(root), 'LANG': 'C', 'LC_ALL': 'C',
        'PIP_CONFIG_FILE': '/dev/null', 'PIP_DISABLE_PIP_VERSION_CHECK': '1',
        'PIP_NO_INPUT': '1', 'PYTHONDONTWRITEBYTECODE': '1'},
        '_pip_byte_progress': pool._NativePipByteProgress(1)}
    monkeypatch.setattr(pool, '_native_pool_runtime', lambda _: runtime)
    monkeypatch.setattr(pool, '_native_locked_python', lambda *_: Path(sys.executable))
    monkeypatch.setattr(pool, '_native_interpreter_has_stdlib_distutils', lambda *_: False)
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: {'fixture': 'sealed'})
    monkeypatch.setattr(pool, 'fetch', lambda *args, **kwargs: pytest.fail('network used for authenticated fixture'))
    actual = pool._native_metadata_command
    calls = []
    def command(argv, *args):
        calls.append(argv[3])
        return actual(argv, *args)
    monkeypatch.setattr(pool, '_native_metadata_command', command)
    try:
        graph = pool._native_sdist_graph_metadata(candidate, source, 'closure', env)
        assert (graph is None) is gap
        assert not calls
        if gap and broken:
            for _ in range(2):
                with pytest.raises(pool._IncompatibleSourceCandidate, match='fixture_missing_api'):
                    pool._native_source_candidate_metadata(candidate, source, 'closure', env)
            assert calls == ['install', 'wheel']
            proof, = (candidate.stage / 'metadata/source-compilations').glob('*.json')
            result = json.loads(proof.read_bytes())
            assert 'implicit declaration of function' in result['compiler_rejection']
            assert result['inputs']['source']['sha256'] == source['item']['digests']['sha256']
            assert result['inputs']['target'] == env.as_dict()
        else:
            first = pool._native_source_candidate_metadata(candidate, source, 'closure', env)
            second = pool._native_source_candidate_metadata(candidate, source, 'closure', env)
            assert first == second
            assert calls == (['install', 'wheel'] if gap else ['install'])
            assert len(list((candidate.stage / 'metadata/source-compilations').glob('*.json'))) == int(gap)
    finally:
        runtime['_pip_byte_progress'].close()

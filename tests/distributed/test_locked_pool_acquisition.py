from __future__ import annotations

import hashlib

import pytest

from gpt_trace_transport.local_templates import acquire_locked_objects, pool_acquisition


def inventory_for(*payloads):
    objects = {}
    files = []
    urls = {}
    for payload in payloads:
        sha = hashlib.sha256(payload).hexdigest()
        cas = f'objects/sha256/{sha[:2]}/{sha}'
        row = {'path': cas, 'size': len(payload), 'sha256': sha}
        objects[sha] = row
        files.append(row)
        files.append({**row, 'path': 'downloads/' + sha})
        urls[f'https://files.pythonhosted.org/packages/{sha}.whl'] = sha
    return {'objects': objects, 'files': files, 'url_index': urls}


def test_only_absent_unique_bytes_are_planned():
    inventory = inventory_for(b'present', b'pending')
    local, missing = inventory['objects'].values()
    present = {local['path']}
    plan = pool_acquisition(inventory, present)
    assert plan['unique_bytes'] == len(b'presentpending')
    assert plan['remaining_bytes'] == len(b'pending')
    assert set(plan['transfers']) == {missing['sha256']}
    assert plan == pool_acquisition({**inventory, 'files': inventory['files'][::-1]}, present)


def test_locked_worker_verifies_and_resumes_each_planned_object(tmp_path):
    payloads = {hashlib.sha256(data).hexdigest(): data for data in (b'alpha', b'beta')}
    plan = pool_acquisition(inventory_for(*payloads.values()), set())
    ordered = sorted(payloads)
    calls = []

    def interrupted(url, path, *, sha, limit):
        calls.append((url, sha, limit))
        if sha == ordered[1]:
            path.write_bytes(payloads[sha][:1])
            raise OSError('interrupted transfer')
        path.write_bytes(payloads[sha])

    with pytest.raises(OSError, match='interrupted transfer'):
        acquire_locked_objects(plan, tmp_path, interrupted)

    def resumed(url, path, *, sha, limit):
        assert sha == ordered[1]
        assert path.read_bytes() == payloads[sha][:1]
        assert limit == len(payloads[sha])
        assert url == plan['transfers'][sha]['url']
        calls.append((url, sha, limit))
        path.write_bytes(payloads[sha])

    acquire_locked_objects(plan, tmp_path, resumed)
    acquire_locked_objects(plan, tmp_path, lambda *args, **kwargs: pytest.fail('transfer repeated'))
    assert [sha for _, sha, _ in calls] == [*ordered, ordered[1]]


def test_locked_worker_rejects_bad_bytes_and_volume(tmp_path):
    plan = pool_acquisition(inventory_for(b'fixture'), set())
    with pytest.raises(ValueError, match='planned volume'):
        acquire_locked_objects({**plan, 'remaining_bytes': 0}, tmp_path,
                               lambda *args, **kwargs: pytest.fail('invalid plan started'))

    def corrupt(url, path, *, sha, limit):
        path.write_bytes(b'corrupt')

    with pytest.raises(ValueError, match='differs from locked artifact'):
        acquire_locked_objects(plan, tmp_path, corrupt)
    sha, = plan['transfers']
    assert not (tmp_path / 'objects' / 'sha256' / sha[:2] / sha).exists()


def test_fetch_worker_consumes_a_nonempty_manifest_without_resolution(tmp_path, monkeypatch):
    import io
    import json
    import os
    from types import SimpleNamespace

    import superbench_pool as pool

    payload = b'authenticated wheel bytes'
    plan = {**pool_acquisition(inventory_for(payload), set()), 'schema': 2}
    source = tmp_path / 'plan.json'
    raw = json.dumps(plan).encode()
    source.write_bytes(raw)
    source.chmod(0o444)
    stage = tmp_path / 'stage'
    stage.mkdir(mode=0o700)
    if os.geteuid() == 0:
        os.chown(stage, 1, -1)
        monkeypatch.setattr(pool.os, 'geteuid', lambda: stage.stat().st_uid)
    sha, = plan['transfers']
    object_path = stage / 'objects' / 'sha256' / sha[:2] / sha
    object_path.parent.mkdir(parents=True, mode=0o700)
    prefix = payload[:len(payload) // 2]
    object_path.with_name(sha + '.part').write_bytes(prefix)
    descriptor = os.open(source, os.O_RDONLY)
    read_events, write_events = os.pipe()
    original_stat = os.fstat
    plan_stat = original_stat(descriptor)

    def stat_plan(fd):
        result = original_stat(fd)
        if (result.st_dev, result.st_ino) == (plan_stat.st_dev, plan_stat.st_ino):
            return SimpleNamespace(st_mode=result.st_mode, st_uid=0)
        return result

    calls = []

    def open_https(request, **kwargs):
        calls.append((request.full_url, request.get_header('Range')))
        body = io.BytesIO(payload[len(prefix):])
        body.status = 206
        body.url = request.full_url
        body.headers = {'Content-Length': str(len(payload) - len(prefix)),
                        'Content-Range': f'bytes {len(prefix)}-{len(payload) - 1}/{len(payload)}'}
        return body

    monkeypatch.setattr(pool.os, 'fstat', stat_plan)
    monkeypatch.setattr(pool, '_OPERATION_EVENT_FD', None)
    monkeypatch.setattr(pool, '_POOL_PROGRESS', None)
    monkeypatch.setattr(pool, '_open_https', open_https)
    monkeypatch.setattr(pool, '_native_resolve_registry', lambda *args, **kwargs: pytest.fail('resolver called'))
    try:
        pool.execute_locked_acquisition([
            '--plan-fd', str(descriptor), '--plan-sha256', hashlib.sha256(raw).hexdigest(),
            '--stage', str(stage), '--operation-events-fd', str(write_events),
        ])
    finally:
        os.close(read_events)
        os.close(write_events)
    assert calls == [(plan['transfers'][sha]['url'], f'bytes={len(prefix)}-')]
    assert object_path.read_bytes() == payload


def test_fetch_resolver_runtime_uses_the_worker_interpreter(monkeypatch):
    import sys
    from pathlib import Path
    from types import SimpleNamespace
    import superbench_pool as pool
    from workstation_broker import preparation as broker

    monkeypatch.setattr(broker, 'trusted_fetch_python', lambda: Path(sys.executable))
    expected = pool._resolver_runtime_identity()
    monkeypatch.setattr(pool, '_resolver_runtime_identity', lambda: pytest.fail('broker runtime used'))
    manager = SimpleNamespace(source_root=Path(pool.__file__).resolve().parents[1])
    assert broker._fetch_resolver_runtime(manager) == expected


@pytest.mark.parametrize('scenario', [None, 'exploration', 'proof-changed', 'seed-changed', 'lock', 'publication',
                                       'missing-object', 'native-round'])
def test_pip_assignment_is_exercised_before_lock_and_published_without_building(tmp_path, monkeypatch, scenario):
    from contextlib import nullcontext
    import io
    import json
    import os
    from pathlib import Path
    from types import SimpleNamespace
    import zipfile

    import superbench_pool as pool
    from workstation_broker import preparation as broker

    operation = 'a' * 64
    baseline_generation, final_generation = 'b' * 64, 'c' * 64
    root = tmp_path / 'dependency-pool'
    root.mkdir()
    fetch_sha = hashlib.sha256(Path(pool.__file__).read_bytes()).hexdigest()
    state = {'operation_id': operation, 'attempt': 1,
             'integration_progress': {'stage': 'plan', 'stage_epoch': 1, 'unit': 'bytes'},
             'compatibility': {'fetch_sources': {'scripts/superbench_pool.py': fetch_sha}}}
    stage = root / broker._incoming_name(state)
    stage.mkdir()
    target = pool._target_environment_module().capture_current()
    payloads = {}

    def wheel(name, version, requirements=(), extras=(), padding=0):
        body = io.BytesIO()
        fields = ['Metadata-Version: 2.3', f'Name: {name}', f'Version: {version}']
        fields.extend('Requires-Dist: ' + row for row in requirements)
        fields.extend('Provides-Extra: ' + row for row in extras)
        with zipfile.ZipFile(body, 'w') as archive:
            archive.writestr(f'{name}-{version}.dist-info/METADATA', '\n'.join(fields) + '\n')
            if padding:
                archive.writestr(f'{name}/payload', b'x' * padding)
        raw = body.getvalue()
        sha = hashlib.sha256(raw).hexdigest()
        payloads[sha] = raw
        filename = f'{name}-{version}-py3-none-any.whl'
        return {'kind': 'wheel', 'name': name, 'version': version, 'filename': filename,
                'url': 'https://files.pythonhosted.org/packages/' + filename, 'sha256': sha,
                'requirements': list(requirements), 'provides_extra': list(extras), 'download_size': len(raw)}

    left = wheel('left', '1', ['common[feature]>=1'])
    right = wheel('right', '1', ['common==1'])
    metadata_only = wheel('envonly', '1', ['common[catalogue]>=1'])
    common_one = wheel('common', '1', ['small==1; extra == "feature"', 'late==1; extra == "catalogue"'],
                       ['feature', 'catalogue'])
    common_two = wheel('common', '2', ['large==1; extra == "feature"', 'heavy==1; extra == "catalogue"'],
                       ['feature', 'catalogue'])
    small = wheel('small', '1')
    large = wheel('large', '1', padding=16384)
    late = wheel('late', '1')
    heavy = wheel('heavy', '1', padding=16384)

    def group(name):
        roots = [name + '==1']
        key = pool.pip_group_key(target, roots)
        return key, {'target': target.as_dict(), 'requirements': roots, 'constraints': [], 'no_deps': False,
                     'preferred_versions': {}, 'required': True, 'tasks': [name], 'steps': []}

    groups = dict(group(name) for name in ('left', 'right', 'envonly'))
    left_key = pool.pip_group_key(target, ['left==1'])
    right_key = pool.pip_group_key(target, ['right==1'])
    env_key = pool.pip_group_key(target, ['envonly==1'])
    events = []

    def resolve(_, __, requirements, constraints, key, *, preferred_versions, materialize, **kwargs):
        assert not materialize
        events.append(('resolve', key))
        if key == right_key:
            return [common_one, right]
        if key == env_key:
            if preferred_versions and preferred_versions.get('common') == ['1']:
                return [common_one, metadata_only, late]
            return [common_two, metadata_only, heavy]
        if preferred_versions and preferred_versions.get('common') == ['1']:
            return [common_one, left, small]
        return [common_two, large, left]

    def materialize(candidate, rows, key, *args, **kwargs):
        for row in rows:
            sha = row['sha256']
            path = candidate.objects / sha[:2] / sha
            with candidate._state_lock:
                if not path.exists():
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(payloads[sha])
                candidate.reference(sha, 'python', key, len(payloads[sha]))
                candidate.by_url[row['url']] = sha
        return rows

    monkeypatch.setattr(pool, '_native_resolve_registry', resolve)
    monkeypatch.setattr(pool, '_materialize_solution', materialize)
    monkeypatch.setattr(pool, '_global_pip_policy', lambda: 2)
    monkeypatch.setattr(pool, '_pip_worker_controls', lambda: (1, 1))
    real_choose = pool._global_pip_choose

    def choose(*args, **kwargs):
        assert state['exploration_proof']
        events.append(('optimize', None))
        return real_choose(*args, **kwargs)

    monkeypatch.setattr(pool, '_global_pip_choose', choose)
    manager = broker.PreparationManager.__new__(broker.PreparationManager)
    manager.root, manager.source_root = tmp_path / 'journal', Path(pool.__file__).resolve().parents[1]
    manager.template_root, manager.base = tmp_path, tmp_path / 'base'
    manager.lock, manager._containers = nullcontext, lambda state: []
    # The fixture exercises the actual admission contract with sufficient
    # capacity for its small, generated archive population.
    capacity = manager.storage_capacity
    def fixture_capacity():
        current = capacity()
        return {**current, 'free_bytes': current['minimum_bytes'] + sum(map(len, payloads.values()))}
    manager.storage_capacity = fixture_capacity
    manager._read = lambda _: state.copy()
    def write(value):
        value = value.copy()
        state.clear()
        state.update(value)
    manager._write = write
    (manager.root / operation).mkdir(parents=True)
    def test_safe(path, **kwargs):
        path.lstat()
        assert not path.is_symlink()
        return path
    monkeypatch.setattr(broker, 'safe', test_safe)
    monkeypatch.setattr(broker.os, 'chown', lambda *args: None)
    monkeypatch.setattr(broker.JobScope, 'members', lambda _: [])
    monkeypatch.setattr(broker, '_copy_fetch_sources', lambda repository, snapshot, expected: snapshot.mkdir())
    monkeypatch.setattr(broker, 'remove_fetch_sources', lambda snapshot: snapshot.rmdir())
    if os.geteuid() != 0:
        monkeypatch.setattr(broker, '_make_pool_parent', lambda target, _: target.parent.mkdir(parents=True, exist_ok=True))
    monkeypatch.setattr(broker, 'trusted_fetch_python', lambda: 'trusted')
    monkeypatch.setattr(broker, '_fetch_resolver_runtime', lambda _: pool._resolver_runtime_identity())
    def compose(template_root, base, source_root, witness, recipes, proof, inventory):
        assert witness == baseline_generation
        chosen = (common_two, left, large) if scenario == 'missing-object' else (common_one, left, small)
        assert recipes['left'] == pool.pip_assignment_identity({row['filename']: row['sha256'] for row in chosen})
        assert late['sha256'] in inventory['objects']
        events.append(('compose', None))
        return final_generation

    builder = SimpleNamespace(compose_generation=compose)
    monkeypatch.setattr(broker, '_preparation_source_module',
                        lambda manager, filename, expected=None: pool if filename == 'superbench_pool.py' else builder)
    original_chmod = Path.chmod

    def chmod_fixture(path, mode):
        if mode == 0o555 and path.is_dir() and os.geteuid() != 0:
            return
        original_chmod(path, mode)

    monkeypatch.setattr(Path, 'chmod', chmod_fixture)

    def acquire(manager, current, root, account, migration):
        folder = root / broker._incoming_name(current)
        experiment = pool.Pool(folder)
        experiment.operation_id = operation
        if current.get('exploration_donor'):
            previous, _ = broker._candidate_inventory(root, current, current['exploration_donor'])
            experiment.checkpoint_sources = (previous,)
            for donor in (previous, broker._exploration_objects(root, current)):
                for path in (donor / 'objects' / 'sha256').glob('*/*'):
                    destination = folder / path.relative_to(donor)
                    destination.parent.mkdir(exist_ok=True, parents=True)
                    if not destination.exists():
                        os.link(path, destination)
        pool.acquire_pip_groups(experiment, groups, metadata_only={env_key})
        expected = [file for file in sorted(folder.rglob('*')) if file.is_file()]
        inventory = {'kind': 'download-only-pool', 'complete': True, 'issues': [], 'operation_id': operation,
                     'objects': experiment.links, 'url_index': experiment.by_url, 'provenance': experiment.provenance,
                     'task_plan': {'left': {'pip_steps': [left_key], 'environment_pip_steps': [env_key]},
                                   'right': {'pip_steps': [right_key], 'environment_pip_steps': []}},
                     'files': [{'path': file.relative_to(folder).as_posix(), 'size': file.stat().st_size,
                                'sha256': hashlib.sha256(file.read_bytes()).hexdigest()} for file in expected]}
        broker.atomic_json(folder / 'inventory.json', inventory)
        proof = {'kind': inventory['kind'], 'pool_directory': str(folder),
                 'manifest_sha256': hashlib.sha256((folder / 'inventory.json').read_bytes()).hexdigest()}
        state['exploration_sealing'] = {'stage': folder.name, 'proof': proof}
        state['integration_progress'] = {'stage': 'plan', 'stage_epoch': 1, 'unit': 'bytes'}
        if not current.get('exploration_round'):
            assert small['sha256'] not in inventory['objects']
            assert heavy['sha256'] not in inventory['objects']
        return state.copy()

    def seal(manager, current, root):
        state['exploration_candidate'] = state.pop('exploration_sealing')
        return state.copy()

    baseline_native = {'header:first.h': ['usr/include/first.h']}
    alternate_native = {'tool:other': ['usr/bin/other']}

    def exercise(manager, current, folder, candidate, recipes, archives):
        assert current.get('acquisition_plan') is None
        assert current.get('exploration_proof') is None
        assert candidate['proof']['pool_directory'] == str(folder)
        assert {task: len(options) for task, options in recipes.items()} == {'left': 2, 'right': 1}
        assert {frozenset(files.values()) for files in recipes['left'].values()} == {
            frozenset(row['sha256'] for row in (common_one, left, small)),
            frozenset(row['sha256'] for row in (common_two, left, large))}
        assert late['sha256'] not in archives and heavy['sha256'] not in archives
        for sha, path in archives.items():
            assert path.read_bytes() == payloads[sha]
        if scenario == 'native-round':
            if not current.get('exploration_round'):
                events.append(('native', None))
                raise broker.NativeResolutionRequired({**baseline_native, **alternate_native})
            assert current['exploration_round'] == 1
            assert current['native_requests'] == {**baseline_native, **alternate_native}
        if current.get('built_generation') is None:
            events.append(('recipes', None))
            state['built_generation'] = baseline_generation
        return baseline_generation

    monkeypatch.setattr(broker, '_acquire_exploration_candidate', acquire)
    monkeypatch.setattr(broker, '_seal_exploration_candidate', seal)
    monkeypatch.setattr(broker, '_build_proved_templates', exercise)

    def run(manager, state, root, account, interpreter, source, program, output, argv, *, extra_fds):
        assert argv[0] == '--execute-acquisition'
        assert interpreter == 'trusted'
        raw = os.read(extra_fds[0], os.fstat(extra_fds[0]).st_size)
        assert hashlib.sha256(raw).hexdigest() == argv[4]
        plan = json.loads(raw)
        phase = 'publication' if state.get('acquisition_plan') else 'exploration'
        expected = [small] if phase == 'exploration' else [metadata_only, late]
        records = {row['sha256']: row for row in expected}
        assert plan['remaining_bytes'] == sum(row['download_size'] for row in records.values())

        def fetch(url, path, *, sha, limit):
            assert (url, limit) == (records[sha]['url'], records[sha]['download_size'])
            events.append(('transfer', phase))
            path.write_bytes(payloads[sha])
            path.chmod(0o600 if os.geteuid() else 0o444)

        acquire_locked_objects(plan, output, fetch)
        return 0

    monkeypatch.setattr(broker, '_run_fetch_worker', run)
    account = SimpleNamespace(pw_uid=os.geteuid(), pw_gid=os.getegid())
    if scenario == 'exploration':
        original_atomic_json = broker.atomic_json

        def interrupt_after_receipt(path, value):
            original_atomic_json(path, value)
            if value.get('generation') == baseline_generation:
                raise OSError('fixture interruption after the first recipe proof')

        with monkeypatch.context() as harness:
            harness.setattr(broker, 'atomic_json', interrupt_after_receipt)
            with pytest.raises(OSError, match='interruption'):
                broker._explore_preparation(manager, state.copy(), root, account, None)
    explored = broker._explore_preparation(manager, state.copy(), root, account, None)
    certified = broker._read_exploration_proof(manager, explored)
    assert certified['schema'] == 2
    assert certified['optimizer_seed']
    assert {task: len(rows) for task, rows in certified['recipes'].items()} == {'left': 2, 'right': 1}
    assert not list(root.rglob(late['sha256']))
    if scenario in ('proof-changed', 'seed-changed'):
        path = broker._exploration_journal(manager, explored) / 'complete.json'
        original = json.loads(path.read_bytes())
        field = 'recipes' if scenario == 'proof-changed' else 'optimizer_seed'
        broker.atomic_json(path, {**original, field: {}})
        with pytest.raises(RuntimeError, match='exploration proof differs'):
            broker._lock_acquisition_plan(manager, explored, root, None)
        broker.atomic_json(path, original)
    def no_graph_validation(*args, **kwargs):
        pytest.fail('Pip closure validation after exploration sealing')
    monkeypatch.setattr(pool, '_pip_plan_data', no_graph_validation)
    monkeypatch.setattr(pool, '_validate_pip_plan_graph', no_graph_validation)
    if scenario == 'missing-object':
        # A storage loss before locking changes cost, never the set of certified solutions.
        for path in root.rglob(small['sha256']):
            path.unlink()
    if scenario == 'lock':
        def interrupt_lock(value):
            if value.get('acquisition_plan'):
                raise OSError('fixture interruption after the plan journal is durable')
            write(value)

        with monkeypatch.context() as harness:
            harness.setattr(manager, '_write', interrupt_lock)
            with pytest.raises(OSError, match='interruption'):
                broker._lock_acquisition_plan(manager, explored, root, None)
    locked = broker._lock_acquisition_plan(manager, explored, root, None)
    lock_bytes = broker._plan_file(manager, state).read_bytes()
    manifest = json.loads(lock_bytes)
    assert manifest['generation'] == final_generation
    expected_size = late['download_size'] + metadata_only['download_size']
    assert manifest['remaining_bytes'] == expected_size
    assert manifest['proof_generation'] == certified['generation']
    def no_functional_work(*args, **kwargs):
        pytest.fail('functional work after acquisition lock')
    monkeypatch.setattr(broker, '_build_proved_templates', no_functional_work)
    monkeypatch.setattr(broker, '_preparation_source_module', no_functional_work)
    if scenario == 'publication':
        def interrupt_publication(value):
            if 'publication_verified' in value:
                raise OSError('fixture interruption after the atomic rename')
            write(value)

        with monkeypatch.context() as harness:
            harness.setattr(manager, '_write', interrupt_publication)
            with pytest.raises(OSError, match='interruption'):
                broker._publish_acquisition_plan(manager, locked, root, account)
        assert broker._locked_publication_matches(manager, state, root / 'ready')
    ready, proof = broker._publish_acquisition_plan(manager, state.copy(), root, account)
    assert proof['generation'] == final_generation
    unused = small['sha256'] if scenario == 'missing-object' else large['sha256']
    assert unused not in json.loads((ready / 'inventory.json').read_bytes())['objects']
    if scenario != 'missing-object':
        assert (stage / f'objects/sha256/{unused[:2]}/{unused}').read_bytes() == payloads[unused]
    late_path = manifest['objects'][late['sha256']]['path']
    assert (ready / late_path).read_bytes() == payloads[late['sha256']]
    assert broker._publish_acquisition_plan(manager, state.copy(), root, account) == (ready, proof)
    assert broker._plan_file(manager, state).read_bytes() == lock_bytes
    expected = [('transfer', 'exploration'), ('recipes', None), ('optimize', None), ('compose', None),
                ('transfer', 'publication'), ('transfer', 'publication')]
    if scenario == 'native-round':
        expected.insert(1, ('native', None))
        assert len([event for event in events if event[0] == 'resolve']) == 6
    assert [event for event in events if event[0] != 'resolve'] == expected
    with pytest.raises(RuntimeError, match='cannot reopen completed exploration'):
        broker._explore_preparation(manager, explored, root, account, None)


def test_composition_seals_selected_cache_with_existing_disk_chain(tmp_path, monkeypatch):
    import json
    import os
    from pathlib import Path
    from gpt_trace_transport import local_templates as local
    from template_fixtures import fixture, load
    from workstation_broker import templates

    def workspace_owned(path, *, immutable=False, directory=False):
        path = Path(path).absolute()
        assert all(not parent.is_symlink() for parent in (path, *path.parents))
        info = path.stat()
        assert info.st_uid == os.geteuid() and not info.st_mode & 0o022
        assert path.is_dir() if directory else path.is_file()
        assert not immutable or not info.st_mode & 0o222
        return path

    monkeypatch.setattr(local, 'safe', workspace_owned)
    def fixture_template_path(path, root):
        assert path.is_relative_to(root)
        return workspace_owned(path, directory=path.is_dir())
    monkeypatch.setattr(templates, 'trusted', fixture_template_path)
    def fixture_chain(registry, folder, chain):
        for row in chain[:-1]:
            path = workspace_owned(folder / row['path'], immutable=True)
            assert local.digest(path) == row['sha256']
        assert workspace_owned(registry.base, immutable=True) == Path(chain[-1]['path'])
    monkeypatch.setattr(templates.TemplateRegistry, '_verify_chain', fixture_chain)
    witness = fixture(tmp_path, activate=False, scoped=True)
    builder = load('scoped_recipe_composition_fixture', local.ROOT / 'scripts/build_local_templates.py')
    selected = {**witness.scopes, witness.alternate_task: witness.alternate_scope}
    proof = {'manifest_sha256': hashlib.sha256(b'final selected pool').hexdigest()}
    inventory = {'operation_id': hashlib.sha256(b'current preparation').hexdigest(), 'objects': {}}
    generation = builder.compose_generation(witness.root, witness.base, local.ROOT, witness.generation,
                                            selected, proof, inventory)
    final = witness.folder.parent / generation
    manifest = local.verify_manifest(final, witness.expected, source_root=local.ROOT)
    local.verify_local_validation(final, manifest, expected=witness.expected)
    assert (final / 'common.qcow2').samefile(witness.common)
    assert (final / 'repos/python_mypy.qcow2').samefile(witness.repo)
    assert manifest['dependency_pool']['inventory_sha256'] == proof['manifest_sha256']
    chosen = manifest['artifacts'][witness.task_artifacts[witness.alternate_task]['setup_cache']]
    assert (final / chosen['path']).read_bytes() == b'verified alternate setup for the same task'
    assert len(list((final / 'setup-caches').iterdir())) == len(witness.scopes)
    assert json.loads((final / 'resolved-inputs.json').read_bytes())['selected_recipe_scopes'] == selected
    assert builder.compose_generation(witness.root, witness.base, local.ROOT, witness.generation,
                                      selected, proof, inventory) == generation



def test_native_round_preserves_mandatory_precedence_across_requests(monkeypatch):
    import contextlib
    from pathlib import Path
    from types import SimpleNamespace
    from workstation_broker import preparation as broker
    state = {'operation_id': 'a' * 64, 'attempt': 1, 'phase': 'running'}
    manager = SimpleNamespace(source_root=Path(__file__).resolve().parents[2],
        lock=contextlib.nullcontext, _read=lambda _: state.copy(),
        _write=lambda updated: state.update(updated), _containers=lambda _: [])
    monkeypatch.setattr(broker.JobScope, 'members', lambda _: [])
    requests = {'header:fixture.h': ['usr/include/fixture.h']}
    exploratory = broker.NativeResolutionRequired(requests, optional=list(requests))
    first = broker._record_native_exploration(manager, state.copy(), exploratory)
    assert first['native_optional'] == list(requests)
    assert first['exploration_round'] == 1
    mandatory = broker.NativeResolutionRequired(requests)
    second = broker._record_native_exploration(manager, first, mandatory)
    assert second['native_optional'] == []
    assert second['native_requests'] == requests
    assert second['exploration_round'] == 2
    with pytest.raises(RuntimeError, match='made no progress'):
        broker._record_native_exploration(manager, second, exploratory)

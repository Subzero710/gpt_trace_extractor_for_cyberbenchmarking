import os
import hashlib
from pathlib import Path
import pytest
import migrate_resource_storage as migration


def sealed(path, value):
    path.write_bytes(value)
    path.chmod(0o444)
    return path


def test_image_dedup_requires_identical_backing(tmp_path):
    a = sealed(tmp_path / 'a.qcow2', b'identical')
    b = sealed(tmp_path / 'b.qcow2', b'identical')
    c = sealed(tmp_path / 'c.qcow2', b'identical')
    base = sealed(tmp_path / 'base.qcow2', b'base')
    other = sealed(tmp_path / 'other.qcow2', b'other')
    rows = {path: {'inode': migration.inode_identity(path.stat()), 'backing': backing}
            for path, backing in [(a, base), (b, base), (c, other)]}
    actions = list(migration.plan_images(rows))
    assert len(actions) == 1
    action, = actions
    migration.replacement(Path(action['source']), Path(action['target']), action['sha256'])
    assert a.samefile(b) and not a.samefile(c)
    migration.replacement(a, b, action['sha256'])
    assert a.read_bytes() == b.read_bytes() == c.read_bytes()


def test_never_replace_different_bytes(tmp_path):
    a = sealed(tmp_path / 'a', b'a')
    b = sealed(tmp_path / 'b', b'b')
    with pytest.raises(ValueError, match='same verified bytes'):
        migration.replacement(a, b, hashlib.sha256(b'a').hexdigest())
    assert not a.samefile(b)
    assert b.read_bytes() == b'b'


def test_backing_and_inactive_domain_protected(tmp_path):
    a = sealed(tmp_path / 'a.qcow2', b'a')
    b = sealed(tmp_path / 'b.qcow2', b'b')
    rows = {a: {'backing': None}, b: {'backing': a}}
    assert not migration.leaf(rows, a, set())
    assert not migration.leaf(rows, b, {b})
    assert migration.leaf(rows, b, set())
    os.link(b, tmp_path / 'retained')
    assert not migration.leaf(rows, b, set())


def test_migration_log_is_durable_and_idempotent(tmp_path):
    path = tmp_path / 'log'
    migration.retain_log(b'proof', path)
    migration.retain_log(b'proof', path)
    with pytest.raises(ValueError, match='evidence changed'):
        migration.retain_log(b'other', path)
    assert path.read_bytes() == b'proof'


def test_golden_extraction_requires_installed_bytes_and_pinned_archive(tmp_path):
    import json
    fingerprint = hashlib.sha256(b'input').hexdigest()
    stage = tmp_path / ('.golden-build-' + fingerprint)
    extracted = stage / 'extracted'
    extracted.mkdir(parents=True)
    base = sealed(tmp_path / 'base.qcow2', b'installed base')
    os.link(base, stage / base.name)
    source = sealed(extracted / 'source.qcow2', b'old extraction')
    archive = b'authenticated original archive'
    sha = hashlib.sha256(archive).hexdigest()
    (tmp_path / 'cache').mkdir()
    sealed(tmp_path / 'cache' / 'source.archive', archive)
    provenance = sealed(base.with_suffix('.provenance.json'), json.dumps({'source': 'https://example.invalid/source.archive', 'source_sha256': sha}).encode())
    sealed(stage / 'conversion.json', json.dumps({'fingerprint': fingerprint}).encode())
    state = {'schema': 2, 'status': 'installed', 'phase': 'installed', 'stage': stage.name,
             'fingerprint': fingerprint, 'files': {p.name: {'sha256': migration.digest(p), 'size': p.stat().st_size} for p in (base, provenance)}}
    sealed(tmp_path / 'golden-install.json', json.dumps(state).encode())
    graph = {source: {'backing': None}, base: {'backing': None}}
    action, = migration.plan_golden_extraction(tmp_path, base, graph, set())
    assert action['target'] == str(source)
    assert list(migration.plan_golden_extraction(tmp_path, base, graph, {source})) == []
    (tmp_path / 'cache' / 'source.archive').unlink()
    assert list(migration.plan_golden_extraction(tmp_path, base, graph, set())) == []


def test_image_dedup_checks_full_ancestry_of_hardlinked_parents(tmp_path):
    base = sealed(tmp_path / 'base', b'base')
    other = sealed(tmp_path / 'other', b'other')
    a = sealed(tmp_path / 'parent-a', b'parent')
    b = tmp_path / 'parent-b'
    os.link(a, b)
    x = sealed(tmp_path / 'leaf-a', b'leaf')
    y = sealed(tmp_path / 'leaf-b', b'leaf')
    graph = {p: {'inode': migration.inode_identity(p.stat()), 'backing': q}
             for p, q in ((base, None), (other, None), (a, base), (b, other), (x, a), (y, b))}
    candidates = {x: graph[x], y: graph[y]}
    assert not list(migration.plan_images(candidates, graph=graph))
    graph[b]['backing'] = base
    assert len(list(migration.plan_images(candidates, graph=graph))) == 1


def test_completed_warm_retirement_requires_durable_exact_export(tmp_path, monkeypatch):
    import json
    import build_local_templates as builder
    from gpt_trace_transport.local_templates import atomic_json, TASK_RUNTIME_SCHEMA
    item = {'instance_id': 'fixture', 'repo': 'fixture/repo', 'base_commit': 'a' * 40,
            'env_hash': 'b' * 64, 'template_id': 'swe-gym-lite/fixture_repo'}
    scope = hashlib.sha256(b'input scope').hexdigest()
    sources = builder.load_module('migration_test_sources', builder.GUEST.with_name('task_sources.py'))
    variant = sources.artifact_id('setup_cache', item['instance_id']) + '-' + scope
    stage = tmp_path / 'stage'
    for subdir in ('.checkpoints', 'audit/recipe-downloads', 'setup-caches', 'wheel-cas'):
        (stage / subdir).mkdir(parents=True, exist_ok=True)
    backing = sealed(stage / 'common.qcow2', b'base')
    warm = sealed(tmp_path / 'warm.qcow2', b'warm')
    archive = sealed(stage / 'setup-caches' / (variant + '.tar.gz'), b'exported recipe')
    wheel = b'wheel contents'
    sha = hashlib.sha256(wheel).hexdigest()
    wheel_path = sealed(stage / 'wheel-cas' / sha, wheel)
    cache = {'kind': 'setup_cache', 'logical_task_id': item['instance_id'],
             'allowed_template_id': item['template_id'], 'cache_format': 2,
             'source_identity': {k: item[k] for k in ('instance_id', 'repo', 'base_commit')},
             'path': archive.relative_to(stage).as_posix(), 'sha256': migration.digest(archive),
             'size': archive.stat().st_size, 'wheel_files': {'fixture.whl': {'sha256': sha, 'size': len(wheel)}}}
    checkpoint = stage / '.checkpoints' / ('task-v' + str(TASK_RUNTIME_SCHEMA) + '-' + variant + '.json')
    downloads = {'test-file': {'sha256': hashlib.sha256(b'file').hexdigest(), 'size': 4}}
    atomic_json(checkpoint, {'logical_task_id': item['instance_id'], 'scope': scope,
                'task_runtime_schema': TASK_RUNTIME_SCHEMA, 'cache_record': cache,
                'prepared': builder.prepared_setup_proof(item, cache)})
    atomic_json(stage / 'audit/recipe-downloads' / (variant + '.json'), downloads)
    guests = {builder.TASK_COMPLETION: {'schema': TASK_RUNTIME_SCHEMA, 'kind': 'task-warm',
                'logical_task_id': item['instance_id'], 'cache_format': 2, 'scope': scope},
              '/opt/swe-gym-task/item.json': item,
              '/opt/swe-gym-task/cache-proof.json': {**cache, 'files': downloads}}
    def run(argv, timeout):
        if argv[-1] == '/etc/gpt-trace-image-build-complete':
            return b'ok\n'
        return json.dumps(guests[argv[-1]]).encode()
    monkeypatch.setattr(migration, 'run', run)
    evidence = migration.completed_warm_export(warm, backing, item, scope, 1)
    assert evidence['checkpoint_sha256'] == migration.digest(checkpoint)
    guests['/opt/swe-gym-task/cache-proof.json']['files'] = {}
    assert migration.completed_warm_export(warm, backing, item, scope, 1) is None
    guests['/opt/swe-gym-task/cache-proof.json']['files'] = downloads
    wheel_path.chmod(0o600)
    wheel_path.write_bytes(b'wrong wheel')
    wheel_path.chmod(0o444)
    with pytest.raises(ValueError, match='wheel differs'):
        migration.completed_warm_export(warm, backing, item, scope, 1)
    assert warm.exists()

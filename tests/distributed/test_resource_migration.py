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
